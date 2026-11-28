//! Stateless `wasm32-unknown-unknown` binary ABI for Cloudflare Workers & Durable Objects.
//!
//! Zero JSON, zero `serde_wasm_bindgen`, zero persistent mutable state across calls
//! (`panic = "abort"` in release; TS host re-instantiates cleanly on any `WebAssembly.RuntimeError`).
//!
//! ABI Contract:
//! - Host allocates input buffer via `mp_alloc(len)`, writes binary request, invokes an `mp_*`
//!   entrypoint, IMMEDIATELY copies packed binary response from `(mp_result_ptr(), mp_result_len())`
//!   BEFORE calling any other `mp_*` function (since the next call clears/replaces `RESULT_BUF`),
//!   and frees input via `mp_dealloc(ptr, len)`.
//! - Every `mp_*` entrypoint clears `RESULT_BUF` on entry so failed/void calls NEVER expose stale data.
//! - Live allocations are tracked in `ALLOC_MAP` so mismatched `len` on `mp_dealloc` is UB-impossible.
//! - Return code `0` = OK; non-zero `u32` = typed protocol error code.

#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use mp_mls::{
    AccountDeviceListV1, AckStatus, CommitAckV1, MpAppAadV1, MpCryptoProvider, MpGroupId,
    MpMlsDeviceBindingV1, MpMlsError, MpMlsLeafCredV1, MpMlsPublicDs, QuorumOutcome,
    RootRotationStmtV1, WIRE_BUCKETS, sha256 as mls_sha256, validate_key_package_admission,
};
use mp_protocol::{
    Ed25519PubKey, Ed25519Sig, EndpointDescriptor, Handle, HttpMethod, MAX_SAFE_ID, RelayPolicy,
    Rfc9421Error, Rfc9421Request, SocketRole, compute_safety_number, decode_frame,
    validate_corporate_relay_url, validate_ed25519_pubkey_strict, verify_device_cwt,
    verify_ed25519_strict, verify_enc_subkey_cert, verify_iroh_relay_challenge,
    verify_rfc9421_request,
};
use openmls::prelude::{
    ContentType, LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
};
use openmls_traits::OpenMlsProvider;
use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;
use std::collections::BTreeMap;
use tls_codec::DeserializeBytes;
use zeroize::Zeroize;

const MAX_WASM_BUF_LEN: usize = 2 * 1024 * 1024;

#[cfg(target_arch = "wasm32")]
mod wasm_rng {
    #[link(wasm_import_module = "mp_host")]
    unsafe extern "C" {
        fn random_fill(ptr: *mut u8, len: usize);
    }

    fn custom_getrandom(buf: &mut [u8]) -> Result<(), getrandom_02::Error> {
        if !buf.is_empty() {
            // SAFETY: `buf` points to `buf.len()` writable bytes in WASM linear memory.
            unsafe { random_fill(buf.as_mut_ptr(), buf.len()) };
        }
        Ok(())
    }

    getrandom_02::register_custom_getrandom!(custom_getrandom);
}

thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ALLOC_MAP: RefCell<BTreeMap<usize, usize>> = const { RefCell::new(BTreeMap::new()) };
}

fn clear_result() {
    RESULT_BUF.with(|b| {
        let mut guard = b.borrow_mut();
        guard.zeroize();
        guard.clear();
    });
}

fn set_result(bytes: Vec<u8>) {
    RESULT_BUF.with(|b| {
        let mut guard = b.borrow_mut();
        guard.zeroize();
        *guard = bytes;
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn mp_result_ptr() -> *const u8 {
    RESULT_BUF.with(|b| b.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn mp_result_len() -> usize {
    RESULT_BUF.with(|b| b.borrow().len())
}

/// Allocates `len` bytes in WASM linear memory (aligned to 8 bytes). Returns null on 0 or > 2 MiB.
#[unsafe(no_mangle)]
pub extern "C" fn mp_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_BUF_LEN {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 8) else {
        return core::ptr::null_mut();
    };
    // SAFETY: layout has non-zero size and power-of-two alignment.
    let ptr = unsafe { alloc(layout) };
    if !ptr.is_null() {
        ALLOC_MAP.with(|m| {
            m.borrow_mut().insert(ptr as usize, len);
        });
    }
    ptr
}

/// Frees a buffer allocated by `mp_alloc(len)`.
/// Uses the tracked allocation size from `ALLOC_MAP` so a mismatched `len` cannot cause allocator UB.
///
/// # Safety
/// `ptr` must have been returned by `mp_alloc` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_dealloc(ptr: *mut u8, _len: usize) {
    if ptr.is_null() {
        return;
    }
    let recorded = ALLOC_MAP.with(|m| m.borrow_mut().remove(&(ptr as usize)));
    if let Some(real_len) = recorded
        && let Ok(layout) = Layout::from_size_align(real_len, 8)
    {
        // SAFETY: `ptr` and `real_len` came directly from `mp_alloc` and were removed from `ALLOC_MAP`.
        unsafe {
            core::slice::from_raw_parts_mut(ptr, real_len).zeroize();
            dealloc(ptr, layout);
        }
    }
}

unsafe fn read_input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > MAX_WASM_BUF_LEN {
        return None;
    }
    // SAFETY: host allocated valid contiguous slice of `len` bytes.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn bool_strict(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u16(&mut self) -> Option<u16> {
        let arr: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(u16::from_le_bytes(arr))
    }

    fn u32(&mut self) -> Option<u32> {
        let arr: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(arr))
    }

    fn i64(&mut self) -> Option<i64> {
        let arr: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(i64::from_le_bytes(arr))
    }

    fn u64(&mut self) -> Option<u64> {
        let arr: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(arr))
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn bytes_u16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn bytes_u32(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    fn str_u16(&mut self) -> Option<&'a str> {
        core::str::from_utf8(self.bytes_u16()?).ok()
    }
}

/// Validates a 32-byte Ed25519 public key strictly (rejects non-canonical, small-order, and mixed-order points).
/// Returns 0 = valid, 1 = bad length, 2 = invalid encoding, 3 = weak/torsion point.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_pubkey(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let Ok(pk): Result<Ed25519PubKey, _> = bytes.try_into() else {
        return 1;
    };
    match validate_ed25519_pubkey_strict(&pk) {
        Ok(_) => 0,
        Err(mp_protocol::CryptoError::WeakPublicKey) => 3,
        Err(_) => 2,
    }
}

/// Strictly verifies a raw Ed25519 signature (`pubkey[32] || sig[64] || msg[...]`).
/// Returns 0 = valid, non-zero = rejected.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_verify_ed25519_strict(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    if bytes.len() < 96 {
        return 1;
    }
    let Some(pk_s) = bytes.get(0..32) else {
        return 1;
    };
    let Some(sig_s) = bytes.get(32..96) else {
        return 1;
    };
    let Some(msg) = bytes.get(96..) else {
        return 1;
    };
    let Ok(pk): Result<Ed25519PubKey, _> = pk_s.try_into() else {
        return 1;
    };
    let Ok(sig): Result<Ed25519Sig, _> = sig_s.try_into() else {
        return 1;
    };
    match verify_ed25519_strict(&pk, msg, &sig) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Verifies an RFC 8392/8747/9052/9864 device CWT (`COSE_Sign1`, `alg = Ed25519 = -19`).
/// Binary input:
///   `root_pubkey[32] || has_expected_dev(0|1) || expected_dev_pk[32] || now_s(i64 LE) || cwt_len(u16 LE) || cwt_bytes`
/// On success (return 0), writes result buffer: `exp_s(i64 LE) || iat_s(i64 LE) || device_pubkey[32]` (48 bytes).
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_verify_cwt(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(root_s) = r.take(32) else { return 1 };
    let Ok(root_pk): Result<Ed25519PubKey, _> = root_s.try_into() else {
        return 1;
    };
    let Some(has_dev) = r.bool_strict() else {
        return 1;
    };
    let Some(dev_s) = r.take(32) else { return 1 };
    let Ok(dev_pk): Result<Ed25519PubKey, _> = dev_s.try_into() else {
        return 1;
    };
    let Some(now_s) = r.i64() else { return 1 };
    let Some(cwt_bytes) = r.bytes_u16() else { return 1 };
    if r.pos != bytes.len() {
        return 1;
    }

    let expected_dev = if has_dev { Some(&dev_pk) } else { None };
    match verify_device_cwt(cwt_bytes, &root_pk, expected_dev, now_s) {
        Ok(claims) => {
            let mut out = Vec::with_capacity(48);
            out.extend_from_slice(&claims.exp.to_le_bytes());
            out.extend_from_slice(&claims.iat.to_le_bytes());
            out.extend_from_slice(&claims.device_pubkey);
            set_result(out);
            0
        }
        Err(_) => 2,
    }
}

/// Synchronously verifies an RFC 9421 + RFC 9530 HTTP/WS request inside `AccountDO.transactionSync`.
/// Binary input:
///   `pubkey[32] || now_s(i64 LE) || method_str(u16) || expected_authority(u16) || authority(u16) ||`
///   `path(u16) || query(u16) || has_ct(0|1) || ct(u16) || has_cd(0|1) || cd(u16) || has_ce(0|1) ||`
///   `sig_input(u16) || sig_header(u16) || body(u32)`
/// Return codes:
///   0  = valid (result buffer: `retain_until_ms(i64 LE) || nonce_len(u16 LE) || nonce_bytes || keyid_len(u16 LE) || keyid_bytes`)
///   10 = ClockSkew
///   11 = Expired
///   other non-zero = rejected
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_verify_rfc9421(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(pk_s) = r.take(32) else { return 1 };
    let Ok(pubkey): Result<Ed25519PubKey, _> = pk_s.try_into() else {
        return 1;
    };
    let Some(now_s) = r.i64() else { return 1 };
    let Some(method_s) = r.str_u16() else { return 1 };
    let Ok(method) = HttpMethod::parse(method_s) else {
        return 2;
    };
    let Some(expected_authority) = r.str_u16() else {
        return 1;
    };
    let Some(authority) = r.str_u16() else { return 1 };
    let Some(path) = r.str_u16() else { return 1 };
    let Some(query) = r.str_u16() else { return 1 };
    let Some(has_ct) = r.bool_strict() else {
        return 1;
    };
    let Some(ct_s) = r.str_u16() else { return 1 };
    let Some(has_cd) = r.bool_strict() else {
        return 1;
    };
    let Some(cd_s) = r.str_u16() else { return 1 };
    let Some(has_ce) = r.bool_strict() else {
        return 1;
    };
    let Some(sig_input) = r.str_u16() else { return 1 };
    let Some(sig_header) = r.str_u16() else { return 1 };
    let Some(body) = r.bytes_u32() else { return 1 };
    if r.pos != bytes.len() {
        return 1;
    }

    let req = Rfc9421Request {
        method,
        authority,
        path,
        query,
        content_type: if has_ct { Some(ct_s) } else { None },
        content_digest: if has_cd { Some(cd_s) } else { None },
        has_content_encoding: has_ce,
        body,
        signature_input: sig_input,
        signature: sig_header,
    };

    match verify_rfc9421_request(&req, expected_authority, &pubkey, now_s) {
        Ok(verified) => {
            let nb = verified.nonce.as_bytes();
            let keyid_str = verified.keyid.format();
            let kb = keyid_str.as_bytes();
            let (Ok(nlen), Ok(klen)) = (u16::try_from(nb.len()), u16::try_from(kb.len())) else {
                return 3;
            };
            let mut out = Vec::with_capacity(12 + nb.len() + kb.len());
            out.extend_from_slice(&verified.retain_until_ms.to_le_bytes());
            out.extend_from_slice(&nlen.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(&klen.to_le_bytes());
            out.extend_from_slice(kb);
            set_result(out);
            0
        }
        Err(Rfc9421Error::ClockSkew) => 10,
        Err(Rfc9421Error::Expired) => 11,
        Err(_) => 12,
    }
}

/// Validates a handle string (UTF-8 input). Returns 0 = valid (normalized lowercase in result_buf),
/// 2 = invalid format, 3 = reserved handle.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_handle(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let Ok(s) = core::str::from_utf8(bytes) else {
        return 2;
    };
    match Handle::parse(s) {
        Ok(h) => {
            set_result(h.normalized().as_bytes().to_vec());
            0
        }
        Err(mp_protocol::CryptoError::ReservedHandle) => 3,
        Err(_) => 2,
    }
}

/// Validates a binary `EndpointDescriptor` against `(policy: u8, pinned_relay_url)`.
/// Input: `policy(u8) || pinned_url_len(u16 LE) || pinned_url || ep_len(u16 LE) || ep_bytes`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_endpoint(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(pol_b) = r.u8() else { return 1 };
    let Ok(policy) = RelayPolicy::from_u8(pol_b) else {
        return 2;
    };
    let Some(pinned) = r.str_u16() else { return 1 };
    let Some(ep_bytes) = r.bytes_u16() else { return 1 };
    if r.pos != bytes.len() {
        return 1;
    }
    let Ok(ep) = EndpointDescriptor::decode(ep_bytes) else {
        return 3;
    };
    match ep.validate_against_policy(policy, pinned) {
        Ok(()) => 0,
        Err(_) => 4,
    }
}

/// Validates any `MP1` binary frame (`<= 8192 B`) — used for server outbound self-checks & generic decode.
/// On success (0), writes `opcode(u16 LE) || seq(u32 LE)` (6 bytes) to result buffer.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_mp1_frame(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    match decode_frame(bytes) {
        Ok((hdr, _)) => {
            let mut out = Vec::with_capacity(6);
            out.extend_from_slice(&(hdr.opcode as u16).to_le_bytes());
            out.extend_from_slice(&hdr.seq.to_le_bytes());
            set_result(out);
            0
        }
        Err(_) => 2,
    }
}

/// Strictly validates an INBOUND client-originated `MP1` frame for a given socket role.
/// Input: `socket_role(u8: 1=Account, 2=Party) || frame_bytes`.
/// Return codes: 0 = valid (result: `opcode(u16 LE) || seq(u32 LE)`), 1 = bad input, 2 = malformed frame,
/// 3 = opcode forbidden from client on this socket role.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_mp1_client_frame(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let Some(&role_b) = bytes.first() else {
        return 1;
    };
    let Ok(role) = SocketRole::from_u8(role_b) else {
        return 1;
    };
    let Some(frame_bytes) = bytes.get(1..) else {
        return 1;
    };
    match decode_frame(frame_bytes) {
        Ok((hdr, _)) => {
            if !hdr.opcode.is_allowed_from_client(role) {
                return 3;
            }
            let mut out = Vec::with_capacity(6);
            out.extend_from_slice(&(hdr.opcode as u16).to_le_bytes());
            out.extend_from_slice(&hdr.seq.to_le_bytes());
            set_result(out);
            0
        }
        Err(_) => 2,
    }
}

/// Strictly verifies an `iroh-relay` v1/v2 `ClientAuth` handshake signature:
/// Input: `challenge[16] || pubkey[32] || signature[64]` (exact 112 bytes).
/// Verifies Ed25519 (`verify_strict`, torsion-free pubkey, canonical R/S) over
/// `blake3::derive_key("iroh-relay handshake v1 challenge signature", challenge)`.
/// Returns 0 = valid, 1 = bad length/input, 2 = invalid signature/key.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_verify_iroh_relay_auth(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    if bytes.len() != 112 {
        return 1;
    }
    let Some(ch_s) = bytes.get(0..16) else {
        return 1;
    };
    let Some(pk_s) = bytes.get(16..48) else {
        return 1;
    };
    let Some(sig_s) = bytes.get(48..112) else {
        return 1;
    };
    let Ok(challenge): Result<[u8; 16], _> = ch_s.try_into() else {
        return 1;
    };
    let Ok(pk): Result<Ed25519PubKey, _> = pk_s.try_into() else {
        return 1;
    };
    let Ok(sig): Result<Ed25519Sig, _> = sig_s.try_into() else {
        return 1;
    };
    match verify_iroh_relay_challenge(&pk, &challenge, &sig) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Computes the canonical 39-character Crockford Base32 Safety Number for `(account_id, root_pubkey)`.
/// Input: `account_id(u64 LE, 8B) || root_pubkey[32]` (exact 40 bytes).
/// Returns 0 = valid (39-byte ASCII result in result_buf), 1 = bad input/range, 2 = invalid pubkey.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_compute_safety_number(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    if bytes.len() != 40 {
        return 1;
    }
    let Some(id_s) = bytes.get(0..8) else {
        return 1;
    };
    let Some(pk_s) = bytes.get(8..40) else {
        return 1;
    };
    let Ok(id_arr): Result<[u8; 8], _> = id_s.try_into() else {
        return 1;
    };
    let Ok(pk): Result<Ed25519PubKey, _> = pk_s.try_into() else {
        return 1;
    };
    let account_id = u64::from_le_bytes(id_arr);
    if account_id == 0 || account_id > MAX_SAFE_ID {
        return 1;
    }
    if validate_ed25519_pubkey_strict(&pk).is_err() {
        return 2;
    }
    let sn = compute_safety_number(account_id, &pk);
    set_result(sn.into_bytes());
    0
}

/// Validates a non-empty customer self-hosted corporate relay URL (UTF-8 input).
/// Enforces SSRF/private-suffix/punycode/privileged-port rejection and rejects `*.multiplayer.tech`.
/// Returns 0 = valid, 1 = bad input, 2 = rejected corporate relay URL.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_validate_corporate_relay_url(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let Ok(s) = core::str::from_utf8(bytes) else {
        return 2;
    };
    match validate_corporate_relay_url(s) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Strictly verifies a canonical `161 B` per-device X25519 encryption subkey cert.
/// Input: `expected_account_id(u64 LE) || expected_device_id(u64 LE) || expected_root_pk[32] || expected_device_pk[32] || now_s(i64 LE) || cert[161]` (exact 249 bytes).
/// On success (0), writes `iat_s(i64 LE) || exp_s(i64 LE) || enc_pk[32]` (48 bytes) to result_buf.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_verify_enc_subkey_cert(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    if bytes.len() != 249 {
        return 1;
    }
    let mut r = BinReader::new(bytes);
    let Some(acc_s) = r.take(8) else { return 1 };
    let Ok(acc_arr): Result<[u8; 8], _> = acc_s.try_into() else { return 1 };
    let expected_account_id = u64::from_le_bytes(acc_arr);
    let Some(dev_s) = r.take(8) else { return 1 };
    let Ok(dev_arr): Result<[u8; 8], _> = dev_s.try_into() else { return 1 };
    let expected_device_id = u64::from_le_bytes(dev_arr);
    let Some(root_s) = r.take(32) else { return 1 };
    let Ok(expected_root_pk): Result<Ed25519PubKey, _> = root_s.try_into() else { return 1 };
    let Some(dpk_s) = r.take(32) else { return 1 };
    let Ok(expected_device_pk): Result<Ed25519PubKey, _> = dpk_s.try_into() else { return 1 };
    let Some(now_s) = r.i64() else { return 1 };
    let Some(cert) = r.take(161) else { return 1 };

    match verify_enc_subkey_cert(
        cert,
        expected_account_id,
        expected_device_id,
        &expected_root_pk,
        &expected_device_pk,
        now_s,
    ) {
        Ok(claims) => {
            let mut out = Vec::with_capacity(48);
            out.extend_from_slice(&claims.iat_s.to_le_bytes());
            out.extend_from_slice(&claims.exp_s.to_le_bytes());
            out.extend_from_slice(&claims.enc_pk);
            set_result(out);
            0
        }
        Err(mp_protocol::CryptoError::WeakPublicKey) => 3,
        Err(_) => 2,
    }
}

// ============================================================================
// Stateless `mp-mls` Delivery Service (`PartyDO`) & Identity Bridge (§2A)
// ============================================================================
//
// Return codes for all `mp_mls_*` entrypoints:
//   0 = OK (binary result in `RESULT_BUF`)
//   1 = malformed ABI input buffer
//   2 = codec / length / version / range / bucket error
//   3 = invalid / weak / torsion Ed25519 key or point
//   4 = signature / MAC / commit-ack verification failure
//   5 = not valid at admission wall-clock time (`now_s`)
//   6 = policy / proposal / tree / continuity / bootstrap / AAD violation
//   7 = tentative commit / quorum state error
//   8 = OpenMLS engine error

const fn map_mls_error(err: &MpMlsError) -> u32 {
    match err {
        MpMlsError::InvalidLength { .. }
        | MpMlsError::TruncatedInput
        | MpMlsError::TrailingBytes
        | MpMlsError::UnsupportedVersion(_)
        | MpMlsError::InvalidSafeId(_)
        | MpMlsError::InvalidSafeCounter(_)
        | MpMlsError::InvalidEnumValue { .. }
        | MpMlsError::InvalidBase64
        | MpMlsError::InvalidPolicyBits(_)
        | MpMlsError::DuplicateOrUnsortedStorageKey
        | MpMlsError::SnapshotCorrupted(_)
        | MpMlsError::InvalidGeneration { .. }
        | MpMlsError::InvalidTimestampWindow { .. }
        | MpMlsError::TtlExceeded { .. }
        | MpMlsError::UnsortedOrDuplicateDeviceList
        | MpMlsError::TooManyDevicesInList { .. }
        | MpMlsError::InvalidGroupId
        | MpMlsError::InvalidAppAad
        | MpMlsError::PayloadExceedsMaxBucket
        | MpMlsError::InvalidAppPayload(_)
        | MpMlsError::WireBucketSizeMismatch { .. }
        | MpMlsError::InvalidCatchupLimit(_) => 2,

        MpMlsError::InvalidPublicKey | MpMlsError::WeakOrTorsionPoint => 3,

        MpMlsError::InvalidSignature
        | MpMlsError::InvalidMac
        | MpMlsError::LeafSignatureKeyMismatch
        | MpMlsError::InvalidCommitAck(_) => 4,

        MpMlsError::NotValidAtAdmissionTime { .. } => 5,

        MpMlsError::StaleDeviceList { .. }
        | MpMlsError::DeviceListEquivocation { .. }
        | MpMlsError::CustodyModeFlipUnderSameRoot
        | MpMlsError::PinnedRootMismatch
        | MpMlsError::RootGenMismatch
        | MpMlsError::InvalidRootRotation(_)
        | MpMlsError::MissingLeafDeviceListExtension
        | MpMlsError::InvalidLeafDeviceList(_)
        | MpMlsError::MissingRoomPolicyExtension
        | MpMlsError::InvalidRoomPolicy(_)
        | MpMlsError::ForbiddenProposal(_)
        | MpMlsError::ExtensionPolicyViolation(_)
        | MpMlsError::IdentityContinuityViolation(_)
        | MpMlsError::RoomPolicyViolation(_)
        | MpMlsError::TreeInvariantViolation(_)
        | MpMlsError::MissingUpdatePath
        | MpMlsError::KeyPackageAdmissionRejected(_)
        | MpMlsError::InviteExhaustedOrExpired
        | MpMlsError::UnknownOrRevokedInvite(_)
        | MpMlsError::WelcomeKeyPackageMismatch
        | MpMlsError::AadMismatch(_)
        | MpMlsError::FrameLimitExceeded { .. }
        | MpMlsError::SendBlockedByLocalPolicy(_)
        | MpMlsError::ClonedDeviceKeySuspected
        | MpMlsError::OwnPrivateMessageEcho
        | MpMlsError::InvalidBootstrap(_) => 6,

        MpMlsError::TentativeCommitError(_) | MpMlsError::CannotEvaluateTentativeCommit(_) => 7,

        MpMlsError::HkdfError | MpMlsError::OpenMls(_) => 8,
    }
}

fn push_u32_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), u32> {
    let Ok(len) = u32::try_from(bytes.len()) else {
        return Err(2);
    };
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Encodes all active members in `ds.public_group()` as:
/// `count(u16 LE) || [leaf_index(u32 LE) || account_id(u64 LE) || device_id(u64 LE) ||
///  device_gen(u32 LE) || client_class(u8) || agent_capable(u8) || custody_mode(u8) || mls_sig_pubkey[32]]*`
/// (59 bytes per member).
fn encode_ds_members(ds: &MpMlsPublicDs) -> Result<Vec<u8>, u32> {
    let mut members: Vec<(u32, MpMlsLeafCredV1)> = Vec::new();
    for m in ds.public_group().members() {
        let cred = MpMlsLeafCredV1::from_openmls_credential(&m.credential)
            .map_err(|e| map_mls_error(&e))?;
        if m.signature_key.as_slice() != cred.binding.body.mls_sig_pubkey {
            return Err(4);
        }
        members.push((m.index.u32(), cred));
    }
    members.sort_by_key(|(idx, _)| *idx);
    let Ok(count) = u16::try_from(members.len()) else {
        return Err(2);
    };
    let mut out = Vec::with_capacity(2 + members.len() * 59);
    out.extend_from_slice(&count.to_le_bytes());
    for (idx, cred) in members {
        let b = &cred.binding.body;
        out.extend_from_slice(&idx.to_le_bytes());
        out.extend_from_slice(&b.account_id.to_le_bytes());
        out.extend_from_slice(&b.device_id.to_le_bytes());
        out.extend_from_slice(&b.device_gen.to_le_bytes());
        out.push(b.client_class as u8);
        out.push(u8::from(b.agent_capable));
        out.push(b.custody_mode as u8);
        out.extend_from_slice(&b.mls_sig_pubkey);
    }
    Ok(out)
}

/// Verifies a canonical 236-byte `MpMlsDeviceBindingV1` (strict Ed25519 + optional wall-clock gate).
/// Input: `check_time(u8: 0|1) || now_s(u64 LE) || binding_len(u32 LE) || binding_bytes`.
/// Result (108 bytes): `version(u8) || account_id(u64 LE) || root_gen(u32 LE) || device_id(u64 LE) ||
/// device_gen(u32 LE) || client_class(u8) || agent_capable(u8) || custody_mode(u8) ||
/// iat_s(u64 LE) || exp_s(u64 LE) || root_pubkey[32] || mls_sig_pubkey[32]`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_verify_device_binding(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(check_time) = r.bool_strict() else {
        return 1;
    };
    let Some(now_s) = r.u64() else { return 1 };
    let Some(binding_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let binding = match MpMlsDeviceBindingV1::decode_and_verify(binding_bytes) {
        Ok(b) => b,
        Err(e) => return map_mls_error(&e),
    };
    if check_time
        && let Err(e) = binding.verify_at_admission(now_s)
    {
        return map_mls_error(&e);
    }

    let b = &binding.body;
    let mut out = Vec::with_capacity(108);
    out.push(b.version);
    out.extend_from_slice(&b.account_id.to_le_bytes());
    out.extend_from_slice(&b.root_gen.to_le_bytes());
    out.extend_from_slice(&b.device_id.to_le_bytes());
    out.extend_from_slice(&b.device_gen.to_le_bytes());
    out.push(b.client_class as u8);
    out.push(u8::from(b.agent_capable));
    out.push(b.custody_mode as u8);
    out.extend_from_slice(&b.iat_s.to_le_bytes());
    out.extend_from_slice(&b.exp_s.to_le_bytes());
    out.extend_from_slice(&b.root_pubkey);
    out.extend_from_slice(&b.mls_sig_pubkey);
    set_result(out);
    0
}

/// Verifies a canonical root-signed `AccountDeviceListV1`.
/// Input: `expected_root_pubkey[32] || check_time(u8: 0|1) || now_s(u64 LE) || list_len(u32 LE) || list_bytes`.
/// Result (`71 + entry_count * 44` bytes):
///   `version(u8) || account_id(u64 LE) || root_gen(u32 LE) || list_version(u64 LE) ||
///    iat_s(u64 LE) || exp_s(u64 LE) || list_hash[32] || entry_count(u16 LE) ||
///    [device_id(u64 LE) || device_gen(u32 LE) || mls_sig_pubkey[32]]*`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_verify_device_list(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(expected_root_pk) = r.array::<32>() else {
        return 1;
    };
    let Some(check_time) = r.bool_strict() else {
        return 1;
    };
    let Some(now_s) = r.u64() else { return 1 };
    let Some(list_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let list = match AccountDeviceListV1::decode(list_bytes) {
        Ok(l) => l,
        Err(e) => return map_mls_error(&e),
    };
    if let Err(e) = list.verify(&expected_root_pk) {
        return map_mls_error(&e);
    }
    if check_time && (now_s < list.iat_s || now_s >= list.exp_s) {
        return 5;
    }
    let list_hash = match list.list_hash() {
        Ok(h) => h,
        Err(e) => return map_mls_error(&e),
    };
    let Ok(entry_count) = u16::try_from(list.entries.len()) else {
        return 2;
    };

    let mut out = Vec::with_capacity(71 + list.entries.len() * 44);
    out.push(list.version);
    out.extend_from_slice(&list.account_id.to_le_bytes());
    out.extend_from_slice(&list.root_gen.to_le_bytes());
    out.extend_from_slice(&list.list_version.to_le_bytes());
    out.extend_from_slice(&list.iat_s.to_le_bytes());
    out.extend_from_slice(&list.exp_s.to_le_bytes());
    out.extend_from_slice(&list_hash);
    out.extend_from_slice(&entry_count.to_le_bytes());
    for entry in &list.entries {
        out.extend_from_slice(&entry.device_id.to_le_bytes());
        out.extend_from_slice(&entry.device_gen.to_le_bytes());
        out.extend_from_slice(&entry.mls_sig_pubkey);
    }
    set_result(out);
    0
}

/// Verifies a canonical 219-byte `RootRotationStmtV1` (both old and new root strict Ed25519 signatures).
/// Input: `stmt_len(u32 LE) || stmt_bytes`.
/// Result (91 bytes):
///   `version(u8) || account_id(u64 LE) || old_root_gen(u32 LE) || new_root_gen(u32 LE) ||
///    old_custody_mode(u8) || new_custody_mode(u8) || old_root_pubkey[32] || new_root_pubkey[32] ||
///    rotated_at_s(u64 LE)`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_verify_root_rotation(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(stmt_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let stmt = match RootRotationStmtV1::decode_and_verify(stmt_bytes) {
        Ok(s) => s,
        Err(e) => return map_mls_error(&e),
    };

    let mut out = Vec::with_capacity(91);
    out.push(stmt.version);
    out.extend_from_slice(&stmt.account_id.to_le_bytes());
    out.extend_from_slice(&stmt.old_root_gen.to_le_bytes());
    out.extend_from_slice(&stmt.new_root_gen.to_le_bytes());
    out.push(stmt.old_custody_mode as u8);
    out.push(stmt.new_custody_mode as u8);
    out.extend_from_slice(&stmt.old_root_pubkey);
    out.extend_from_slice(&stmt.new_root_pubkey);
    out.extend_from_slice(&stmt.rotated_at_s.to_le_bytes());
    set_result(out);
    0
}

/// Bootstraps an epoch-0 `MpMlsPublicDs` from creator's signed `GroupInfo` (empty 0-byte
/// `confirmed_transcript_hash`, reconstructed `interim_transcript_hash`) and returns the
/// serialized `public_group_blob` Snapshot v2 (containing NO `ds_privkey`).
/// Input:
///   `party_id(u64 LE) || expected_group_id[24] || ds_pubkey[32] ||
///    group_info_len(u32 LE) || group_info_bytes`.
/// Result:
///   `epoch(u64 LE) || confirmed_hash_len(u32 LE) || confirmed_hash || interim_hash[32] ||
///    members_bin || public_group_blob_len(u32 LE) || public_group_blob`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_init_public_group(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(party_id) = r.u64() else { return 1 };
    let Some(expected_group_id) = r.array::<24>() else {
        return 1;
    };
    let Some(ds_pubkey) = r.array::<32>() else {
        return 1;
    };
    let Some(group_info_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let ds = match MpMlsPublicDs::bootstrap_epoch0(
        party_id,
        expected_group_id,
        ds_pubkey,
        group_info_bytes,
    ) {
        Ok(d) => d,
        Err(e) => return map_mls_error(&e),
    };

    let members_bin = match encode_ds_members(&ds) {
        Ok(m) => m,
        Err(code) => return code,
    };
    let snapshot = match ds.export_snapshot() {
        Ok(s) => s,
        Err(e) => return map_mls_error(&e),
    };

    let confirmed = ds.confirmed_transcript_hash();
    let interim = ds.interim_transcript_hash();
    let mut out = Vec::with_capacity(8 + 4 + confirmed.len() + 32 + members_bin.len() + 4 + snapshot.len());
    out.extend_from_slice(&ds.epoch().to_le_bytes());
    if let Err(code) = push_u32_bytes(&mut out, confirmed) {
        return code;
    }
    out.extend_from_slice(&interim);
    out.extend_from_slice(&members_bin);
    if let Err(code) = push_u32_bytes(&mut out, &snapshot) {
        return code;
    }
    set_result(out);
    0
}

/// Validates an incoming RFC 9420 `KeyPackage` against the room's current `PublicGroup` policy
/// and wall-clock `now_s` admission gate.
/// Input:
///   `now_s(u64 LE) || public_group_blob_len(u32 LE) || public_group_blob || kp_len(u32 LE) || kp_bytes`.
/// Result (179 bytes):
///   `kp_ref[32] || account_id(u64 LE) || root_gen(u32 LE) || device_id(u64 LE) ||
///    device_gen(u32 LE) || client_class(u8) || agent_capable(u8) || custody_mode(u8) ||
///    iat_s(u64 LE) || exp_s(u64 LE) || list_version(u64 LE) || root_pubkey[32] ||
///    mls_sig_pubkey[32] || list_hash[32]`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_validate_key_package(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(now_s) = r.u64() else { return 1 };
    let Some(pg_blob) = r.bytes_u32() else {
        return 1;
    };
    let Some(kp_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let ds = match MpMlsPublicDs::import_snapshot(pg_blob) {
        Ok(d) => d,
        Err(e) => return map_mls_error(&e),
    };
    let policy = match ds.room_policy() {
        Ok(p) => p,
        Err(e) => return map_mls_error(&e),
    };
    let kp_msg = match MlsMessageIn::tls_deserialize_exact_bytes(kp_bytes) {
        Ok(m) => m,
        Err(_) => return 2,
    };
    let kp_in = match kp_msg.extract() {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => return 6,
    };
    let provider = MpCryptoProvider::new();
    let kp = match kp_in.validate(provider.crypto(), ProtocolVersion::Mls10) {
        Ok(k) => k,
        Err(_) => return 8,
    };
    let kp_ref_raw = match kp.hash_ref(provider.crypto()) {
        Ok(hr) => hr,
        Err(_) => return 8,
    };
    let Ok(kp_ref): Result<[u8; 32], _> = kp_ref_raw.as_slice().try_into() else {
        return 2;
    };
    let (cred, _device_list) = match validate_key_package_admission(&kp, now_s, &policy, None, None) {
        Ok(c) => c,
        Err(e) => return map_mls_error(&e),
    };

    let b = &cred.binding.body;
    let mut out = Vec::with_capacity(179);
    out.extend_from_slice(&kp_ref);
    out.extend_from_slice(&b.account_id.to_le_bytes());
    out.extend_from_slice(&b.root_gen.to_le_bytes());
    out.extend_from_slice(&b.device_id.to_le_bytes());
    out.extend_from_slice(&b.device_gen.to_le_bytes());
    out.push(b.client_class as u8);
    out.push(u8::from(b.agent_capable));
    out.push(b.custody_mode as u8);
    out.extend_from_slice(&b.iat_s.to_le_bytes());
    out.extend_from_slice(&b.exp_s.to_le_bytes());
    out.extend_from_slice(&cred.list_version.to_le_bytes());
    out.extend_from_slice(&b.root_pubkey);
    out.extend_from_slice(&b.mls_sig_pubkey);
    out.extend_from_slice(&cred.list_hash);
    set_result(out);
    0
}

/// Synchronously signs an RFC 9420 `PublicMessage` External `Remove` proposal using the caller-supplied
/// DS signing key (never persisted in Snapshot v2), ingests it into `PublicGroup`'s proposal store,
/// and returns `(proposal_ref, proposal_blob, updated_public_group_blob)`.
/// Input: `public_group_blob_len(u32 LE) || public_group_blob || target_leaf_index(u32 LE) || ds_privkey[32]`.
/// Result:
///   `epoch(u64 LE) || proposal_ref_len(u32 LE) || proposal_ref || proposal_blob_len(u32 LE) ||
///    proposal_blob || updated_public_group_blob_len(u32 LE) || updated_public_group_blob`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_sign_external_remove(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(pg_blob) = r.bytes_u32() else {
        return 1;
    };
    let Some(target_leaf_index) = r.u32() else {
        return 1;
    };
    let Some(ds_privkey) = r.array::<32>() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let mut ds = match MpMlsPublicDs::import_snapshot(pg_blob) {
        Ok(d) => d,
        Err(e) => return map_mls_error(&e),
    };
    let epoch = ds.epoch();
    let (proposal_ref, proposal_blob) =
        match ds.create_external_remove(LeafNodeIndex::new(target_leaf_index), &ds_privkey) {
            Ok(res) => res,
            Err(e) => return map_mls_error(&e),
        };
    let updated_blob = match ds.export_snapshot() {
        Ok(s) => s,
        Err(e) => return map_mls_error(&e),
    };

    let mut out = Vec::with_capacity(
        8 + 4 + proposal_ref.len() + 4 + proposal_blob.len() + 4 + updated_blob.len(),
    );
    out.extend_from_slice(&epoch.to_le_bytes());
    if let Err(code) = push_u32_bytes(&mut out, &proposal_ref) {
        return code;
    }
    if let Err(code) = push_u32_bytes(&mut out, &proposal_blob) {
        return code;
    }
    if let Err(code) = push_u32_bytes(&mut out, &updated_blob) {
        return code;
    }
    set_result(out);
    0
}

/// Validates an incoming MLS Commit against `public_group_blob` (including deterministic proposal,
/// policy, tree invariants, `committer_device_id`, wall-clock `now_s` admission checks on Adds &
/// changed Updates, and pending DS removal coverage), advances the ephemeral snapshot, and returns
/// metadata + `next_public_group_blob`.
/// Input:
///   `public_group_blob_len(u32 LE) || public_group_blob || committer_device_id(u64 LE) ||
///    now_s(u64 LE) || commit_len(u32 LE) || commit_bytes`.
/// Result:
///   `parent_epoch(u64 LE) || new_epoch(u64 LE) || commit_sha256[32] ||
///    confirmed_hash_len(u32 LE) || confirmed_hash || interim_hash[32] ||
///    mls_rekey_required(u8) || members_bin || next_public_group_blob_len(u32 LE) || next_public_group_blob`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_verify_commit(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(pg_blob) = r.bytes_u32() else {
        return 1;
    };
    let Some(committer_device_id) = r.u64() else {
        return 1;
    };
    let Some(now_s) = r.u64() else {
        return 1;
    };
    let Some(commit_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let mut ds = match MpMlsPublicDs::import_snapshot(pg_blob) {
        Ok(d) => d,
        Err(e) => return map_mls_error(&e),
    };
    let parent_epoch = ds.epoch();
    let commit_sha256 = mls_sha256(commit_bytes);
    let outcome = match ds.stage_tentative_commit(commit_bytes, committer_device_id, &[], now_s, 0) {
        Ok(o) => o,
        Err(e) => return map_mls_error(&e),
    };
    let QuorumOutcome::Finalized {
        new_epoch,
        confirmed_transcript_hash,
        interim_transcript_hash,
    } = outcome
    else {
        return 7;
    };

    let members_bin = match encode_ds_members(&ds) {
        Ok(m) => m,
        Err(code) => return code,
    };
    let next_blob = match ds.export_snapshot() {
        Ok(s) => s,
        Err(e) => return map_mls_error(&e),
    };

    let mut out = Vec::with_capacity(
        8 + 8 + 32 + 4 + confirmed_transcript_hash.len() + 32 + 1 + members_bin.len() + 4 + next_blob.len(),
    );
    out.extend_from_slice(&parent_epoch.to_le_bytes());
    out.extend_from_slice(&new_epoch.to_le_bytes());
    out.extend_from_slice(&commit_sha256);
    if let Err(code) = push_u32_bytes(&mut out, &confirmed_transcript_hash) {
        return code;
    }
    out.extend_from_slice(&interim_transcript_hash);
    out.push(u8::from(ds.mls_rekey_required()));
    out.extend_from_slice(&members_bin);
    if let Err(code) = push_u32_bytes(&mut out, &next_blob) {
        return code;
    }
    set_result(out);
    0
}

/// Strictly verifies a member-signed `CommitAckV1` against the authoritative leaf key in `public_group_blob`.
/// Input:
///   `public_group_blob_len(u32 LE) || public_group_blob || expected_group_id[24] ||
///    expected_parent_epoch(u64 LE) || expected_target_epoch(u64 LE) || expected_commit_sha256[32] ||
///    account_id(u64 LE) || device_id(u64 LE) || status(u8: 1=Ok, 2=Reject) ||
///    has_epoch_auth_hash(u8: 0|1) || epoch_auth_hash[32] || ack_sig[64]`.
/// Result (37 bytes): `leaf_index(u32 LE) || status(u8) || mls_sig_pubkey[32]`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_verify_commit_ack(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(pg_blob) = r.bytes_u32() else {
        return 1;
    };
    let Some(expected_group_id) = r.array::<24>() else {
        return 1;
    };
    let Some(expected_parent_epoch) = r.u64() else {
        return 1;
    };
    let Some(expected_target_epoch) = r.u64() else {
        return 1;
    };
    let Some(expected_commit_sha256) = r.array::<32>() else {
        return 1;
    };
    let Some(account_id) = r.u64() else { return 1 };
    let Some(device_id) = r.u64() else { return 1 };
    let Some(status_raw) = r.u8() else { return 1 };
    let Some(has_auth_hash) = r.bool_strict() else {
        return 1;
    };
    let Some(auth_hash_raw) = r.array::<32>() else {
        return 1;
    };
    let Some(ack_sig) = r.array::<64>() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    let status = match AckStatus::from_u8(status_raw) {
        Ok(s) => s,
        Err(e) => return map_mls_error(&e),
    };
    let ds = match MpMlsPublicDs::import_snapshot(pg_blob) {
        Ok(d) => d,
        Err(e) => return map_mls_error(&e),
    };
    if expected_group_id != ds.group_id()
        || expected_parent_epoch != ds.epoch()
        || expected_target_epoch != expected_parent_epoch.saturating_add(1)
    {
        return 4;
    }

    let mut found: Option<(u32, [u8; 32])> = None;
    for m in ds.public_group().members() {
        let cred = match MpMlsLeafCredV1::from_openmls_credential(&m.credential) {
            Ok(c) => c,
            Err(e) => return map_mls_error(&e),
        };
        if m.signature_key.as_slice() != cred.binding.body.mls_sig_pubkey {
            return 4;
        }
        if cred.binding.body.account_id == account_id && cred.binding.body.device_id == device_id {
            found = Some((m.index.u32(), cred.binding.body.mls_sig_pubkey));
            break;
        }
    }
    let Some((leaf_index, mls_sig_pubkey)) = found else {
        return 4;
    };

    let ack = CommitAckV1 {
        group_id: expected_group_id,
        parent_epoch: expected_parent_epoch,
        target_epoch: expected_target_epoch,
        commit_sha256: expected_commit_sha256,
        account_id,
        device_id,
        status,
        epoch_auth_hash: if has_auth_hash {
            Some(auth_hash_raw)
        } else {
            None
        },
        ack_sig,
    };
    if let Err(e) = ack.verify(&mls_sig_pubkey) {
        return map_mls_error(&e);
    }

    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&leaf_index.to_le_bytes());
    out.push(status as u8);
    out.extend_from_slice(&mls_sig_pubkey);
    set_result(out);
    0
}

/// Inspects an encrypted `MLSMessage(PrivateMessage(Application))` wire bucket and validates its
/// exact bucket size (`512`, `2048`, `8192`, `24000` B), `group_id`, `epoch`, and clear `MpAppAadV1`.
/// Input:
///   `has_expected_group_id(u8: 0|1) || expected_group_id[24] || mls_msg_len(u32 LE) || mls_msg_bytes`.
/// Result (64 bytes):
///   `group_id[24] || party_id(u64 LE) || mls_epoch(u64 LE) || sender_device_id(u64 LE) ||
///    device_epoch_seq(u64 LE) || msg_class(u32 LE) || wire_bucket_len(u32 LE)`.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_ds_inspect_app_aad(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return 1;
    };
    let mut r = BinReader::new(bytes);
    let Some(has_expected_gid) = r.bool_strict() else {
        return 1;
    };
    let Some(expected_gid) = r.array::<24>() else {
        return 1;
    };
    let Some(mls_msg_bytes) = r.bytes_u32() else {
        return 1;
    };
    if r.pos != bytes.len() {
        return 1;
    }

    if !WIRE_BUCKETS.contains(&mls_msg_bytes.len()) {
        return 2;
    }
    let msg_in = match MlsMessageIn::tls_deserialize_exact_bytes(mls_msg_bytes) {
        Ok(m) => m,
        Err(_) => return 2,
    };
    let pm = match msg_in.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => pm,
        _ => return 2,
    };
    if pm.content_type() != ContentType::Application {
        return 6;
    }
    let gid_slice = pm.group_id().as_slice();
    let parsed_gid = match MpGroupId::parse(gid_slice) {
        Ok(g) => g,
        Err(e) => return map_mls_error(&e),
    };
    let Ok(gid_arr): Result<[u8; 24], _> = gid_slice.try_into() else {
        return 2;
    };
    if has_expected_gid && gid_arr != expected_gid {
        return 6;
    }
    let aad = match MpAppAadV1::decode(pm.aad()) {
        Ok(a) => a,
        Err(e) => return map_mls_error(&e),
    };
    if aad.party_id != parsed_gid.party_id || aad.mls_epoch != pm.epoch().as_u64() {
        return 6;
    }
    let Ok(bucket_len) = u32::try_from(mls_msg_bytes.len()) else {
        return 2;
    };

    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&gid_arr);
    out.extend_from_slice(&aad.party_id.to_le_bytes());
    out.extend_from_slice(&aad.mls_epoch.to_le_bytes());
    out.extend_from_slice(&aad.sender_device_id.to_le_bytes());
    out.extend_from_slice(&aad.device_epoch_seq.to_le_bytes());
    out.extend_from_slice(&u32::from(aad.msg_class as u8).to_le_bytes());
    out.extend_from_slice(&bucket_len.to_le_bytes());
    set_result(out);
    0
}

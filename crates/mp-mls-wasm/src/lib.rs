//! Browser WASM crate (`mp-mls-wasm`) for the isolated `room.multiplayer.tech` E2EE origin
//! aligned with Spec v3.1 hardened `mp-mls` (`openmls = "=0.9.2"`).
//!
//! Stateless snapshot-in / snapshot-out binary ABI (`mp_alloc`, `mp_dealloc`, `mp_result_ptr`,
//! `mp_result_len`), zero JSON internals:
//! - Mandatory `0xFF02` `AccountDeviceListV1` leaf extension on every KeyPackage and LeafNode.
//! - `MpRoomPolicyExtV1` with `banned_account_ids` + `invite_epoch` (auto-bumped on Remove).
//! - 114-byte `InviteFragmentV2`, 93-byte `InviteRecordV1`, 177-byte fixed `WelcomeAuthV1`.
//! - Isolated storage staging on Welcome, Encrypt, Decrypt, Tentative Commit, and Finalized Commit.
//! - Honest own-leaf Commit clone detection (never triggered by unverified `OwnPrivateMessage` echo).
//! - `500`-frame PCS self-Update trigger, `900`-frame hard send cap, and deterministic `120 s`
//!   `PastEpochDeletion` tracking via `mp_mls_web_prune_past_epochs`.

#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};

use ed25519_dalek::SigningKey;
use mp_mls::{
    AccountDeviceListV1, AccountRootPinStore, AckStatus, CommitAckV1, CustodyMode, DeviceIdentity,
    DeviceListTracker, Ed25519PubKey, InviteFragmentV2, InviteRecordV1, LEAF_CRED_LEN,
    MP_GROUP_ID_LEN, MP_MAX_FRAMES_PER_EPOCH, MP_MAX_PAST_EPOCHS, MP_PAST_EPOCH_RETENTION_SECS,
    MP_PCS_UPDATE_FRAME_THRESHOLD, MpAppAadV1, MpAppPayloadV1, MpCryptoProvider, MpGroupId,
    MpMlsError, MpMlsLeafCredV1, MpRoomPolicyExtV1, MsgClass, PinnedAccountRoot, RoomTrustTier,
    Sha256Digest, WIRE_BUCKETS, WelcomeAuthV1, check_safe_counter, compute_join_proof,
    compute_room_trust_tier, ct_eq_bytes, evaluate_local_policy, extract_commit_confirmation_tag,
    extract_public_group_leaves, format_epoch_authenticator, generate_single_use_key_package,
    hash_epoch_authenticator_for_ack, leaf_capabilities, leaf_device_list_extensions,
    mp_join_config, sha256, sign_ed25519, validate_commit_deterministic,
    validate_ed25519_pubkey_strict, validate_key_package_admission, validate_leaf_node_credential,
    validate_proposal_deterministic, validate_staged_welcome, validate_welcome_public_group_leaves,
    verify_join_proof, verify_own_leaf_commit_signature,
};
use openmls::prelude::{
    ConfirmationTag, GroupId, KeyPackageIn, LeafNodeParameters, MlsGroup, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, PastEpochDeletion, ProcessMessageError, ProcessedMessageContent,
    Proposal, ProtocolMessage, ProtocolVersion, Sender, StageCommitError, StagedCommit,
    StagedWelcome, ValidationError,
};
use openmls_traits::{OpenMlsProvider, random::OpenMlsRand};
use tls_codec::{DeserializeBytes, Serialize as TlsSerialize, VLBytes};
use zeroize::Zeroize;

/// Hard outbound frame cap per epoch (Spec v3.1 §7.2: `900 < maximum_forward_distance = 1024`).
pub const MP_EPOCH_FRAME_HARD_CAP: u64 = MP_MAX_FRAMES_PER_EPOCH;

/// Maximum allocation ceiling (4 MiB) for snapshot + commit/welcome payloads.
const MAX_WASM_BUF_BYTES: usize = 4 * 1024 * 1024;

const SNAPSHOT_MAGIC: &[u8; 4] = b"MPWS";
const SNAPSHOT_VERSION: u8 = 2;
const MAX_SNAPSHOT_PINS: usize = 256;
const MAX_SNAPSHOT_DEVICE_LISTS: usize = 256;

// Typed u32 ABI error codes (0 = OK).
pub const ERR_OK: u32 = 0;
pub const ERR_INVALID_INPUT: u32 = 1;
pub const ERR_BAD_SNAPSHOT: u32 = 2;
pub const ERR_NO_ACTIVE_GROUP: u32 = 3;
pub const ERR_NO_PENDING_JOIN: u32 = 4;
pub const ERR_INVALID_INVITE: u32 = 5;
pub const ERR_INVALID_MAC: u32 = 6;
pub const ERR_POLICY_VIOLATION: u32 = 7;
pub const ERR_CREDENTIAL_INVALID: u32 = 8;
pub const ERR_BUCKET_OVERFLOW: u32 = 9;
pub const ERR_EPOCH_FRAME_HARD_CAP: u32 = 10;
pub const ERR_CLONE_SUSPECTED: u32 = 11;
pub const ERR_INVITER_UNCONFIRMED: u32 = 12;
pub const ERR_OWN_ECHO_MESSAGE: u32 = 13;
pub const ERR_OPENMLS: u32 = 14;
pub const ERR_CRYPTO: u32 = 15;
pub const ERR_STORAGE: u32 = 16;
pub const ERR_CANNOT_EVALUATE_TENTATIVE: u32 = 17;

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

/// Allocates `len` bytes in WASM linear memory (8-byte aligned). Returns null on `0` or `> 4 MiB`.
#[unsafe(no_mangle)]
pub extern "C" fn mp_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_BUF_BYTES {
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

/// Frees a buffer allocated by `mp_alloc`. Uses tracked size from `ALLOC_MAP`.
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
    if ptr.is_null() || len > MAX_WASM_BUF_BYTES {
        return None;
    }
    // SAFETY: host allocated contiguous slice of `len` bytes inside linear memory.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

// ---------------------------------------------------------------------------
// Zero-panic Binary Reader / Writer (big-endian canonical wire framing)
// ---------------------------------------------------------------------------

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn take_arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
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

    fn u32_be(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take_arr::<4>()?))
    }

    fn u64_be(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take_arr::<8>()?))
    }

    fn bytes_u32(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32_be()?).ok()?;
        if n > MAX_WASM_BUF_BYTES {
            return None;
        }
        self.take(n)
    }

    fn str_u32(&mut self) -> Option<&'a str> {
        core::str::from_utf8(self.bytes_u32()?).ok()
    }
}

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn push_u32_be(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u64_be(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn push_raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn push_bytes_u32(&mut self, b: &[u8]) -> Result<(), u32> {
        let len = u32::try_from(b.len()).map_err(|_| ERR_INVALID_INPUT)?;
        self.push_u32_be(len);
        self.push_raw(b);
        Ok(())
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

fn map_mls_err(e: &MpMlsError) -> u32 {
    match e {
        MpMlsError::InvalidMac | MpMlsError::WelcomeKeyPackageMismatch => ERR_INVALID_MAC,
        MpMlsError::PayloadExceedsMaxBucket | MpMlsError::WireBucketSizeMismatch { .. } => {
            ERR_BUCKET_OVERFLOW
        }
        MpMlsError::FrameLimitExceeded { .. } => ERR_EPOCH_FRAME_HARD_CAP,
        MpMlsError::ClonedDeviceKeySuspected => ERR_CLONE_SUSPECTED,
        MpMlsError::OwnPrivateMessageEcho => ERR_OWN_ECHO_MESSAGE,
        MpMlsError::CannotEvaluateTentativeCommit(_) => ERR_CANNOT_EVALUATE_TENTATIVE,
        MpMlsError::ForbiddenProposal(_)
        | MpMlsError::ExtensionPolicyViolation(_)
        | MpMlsError::RoomPolicyViolation(_)
        | MpMlsError::TreeInvariantViolation(_)
        | MpMlsError::InvalidRoomPolicy(_)
        | MpMlsError::MissingRoomPolicyExtension
        | MpMlsError::MissingLeafDeviceListExtension
        | MpMlsError::InvalidLeafDeviceList(_)
        | MpMlsError::MissingUpdatePath
        | MpMlsError::KeyPackageAdmissionRejected(_)
        | MpMlsError::SendBlockedByLocalPolicy(_) => ERR_POLICY_VIOLATION,
        MpMlsError::InvalidPublicKey
        | MpMlsError::WeakOrTorsionPoint
        | MpMlsError::InvalidSignature
        | MpMlsError::LeafSignatureKeyMismatch
        | MpMlsError::IdentityContinuityViolation(_)
        | MpMlsError::CustodyModeFlipUnderSameRoot
        | MpMlsError::PinnedRootMismatch
        | MpMlsError::RootGenMismatch
        | MpMlsError::StaleDeviceList { .. }
        | MpMlsError::DeviceListEquivocation { .. }
        | MpMlsError::NotValidAtAdmissionTime { .. } => ERR_CREDENTIAL_INVALID,
        MpMlsError::InviteExhaustedOrExpired
        | MpMlsError::UnknownOrRevokedInvite(_)
        | MpMlsError::InvalidGroupId
        | MpMlsError::InvalidBase64
        | MpMlsError::InvalidPolicyBits(_) => ERR_INVALID_INVITE,
        MpMlsError::OpenMls(_) => ERR_OPENMLS,
        _ => ERR_CRYPTO,
    }
}

fn confirmation_tag_32(tag: &ConfirmationTag) -> Result<[u8; 32], u32> {
    let encoded = tag.tls_serialize_detached().map_err(|_| ERR_OPENMLS)?;
    let vl = VLBytes::tls_deserialize_exact_bytes(&encoded).map_err(|_| ERR_OPENMLS)?;
    vl.as_slice().try_into().map_err(|_| ERR_OPENMLS)
}

// ---------------------------------------------------------------------------
// Stateless Browser MLS Snapshot (`BrowserMlsSnapshotV2`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PendingJoinState {
    party_id: u64,
    group_id: [u8; MP_GROUP_ID_LEN],
    invite_id: u64,
    invite_epoch: u64,
    expires_at_s: u64,
    policy_bits: u8,
    inviter_root_pk: Ed25519PubKey,
    member_join_mac_key: [u8; 32],
    kp_ref: [u8; 32],
}

impl Drop for PendingJoinState {
    fn drop(&mut self) {
        self.member_join_mac_key.zeroize();
        self.kp_ref.zeroize();
        self.inviter_root_pk.zeroize();
        self.group_id.zeroize();
    }
}

#[derive(Clone)]
struct ActiveInviteEntry {
    record: InviteRecordV1,
    uses_seen: u32,
}

#[derive(Clone)]
struct ActiveGroupMeta {
    party_id: u64,
    group_id: [u8; MP_GROUP_ID_LEN],
    device_epoch_seq: u64,
    total_sent_frames_in_epoch: u64,
    cloned_suspected: bool,
    local_cache_wiped: bool,
    inviter_unconfirmed: bool,
    join_epoch: u64,
    inviter_root_pk: Ed25519PubKey,
    pending_commit_sha256: Option<Sha256Digest>,
    pending_consumed_kp_ref: Option<[u8; 32]>,
    pins: Vec<(u64, Ed25519PubKey, u32, u8, bool, bool)>,
    device_lists: Vec<Vec<u8>>,
    active_invites: Vec<ActiveInviteEntry>,
    consumed_kp_refs: Vec<([u8; 32], u64)>,
    seen_inner_msg_ids: Vec<(u64, [u8; 16], u64)>,
    epoch_retired_at_s: Vec<(u64, u64)>,
}

struct BrowserSnapshot {
    device_sk: [u8; 32],
    leaf_cred: Option<MpMlsLeafCredV1>,
    device_list: Option<AccountDeviceListV1>,
    pending_join: Option<PendingJoinState>,
    group_meta: Option<ActiveGroupMeta>,
    provider: MpCryptoProvider,
}

impl Drop for BrowserSnapshot {
    fn drop(&mut self) {
        self.device_sk.zeroize();
    }
}

impl BrowserSnapshot {
    fn encode(&self) -> Result<Vec<u8>, u32> {
        let storage_blob = self
            .provider
            .export_storage_binary()
            .map_err(|_| ERR_STORAGE)?;
        let mut w = BinWriter::with_capacity(512 + storage_blob.len());
        w.push_raw(SNAPSHOT_MAGIC);
        w.push_u8(SNAPSHOT_VERSION);
        w.push_raw(&self.device_sk);

        match (&self.leaf_cred, &self.device_list) {
            (Some(cred), Some(dl)) => {
                let cred_bytes = cred.encode().map_err(|_| ERR_CREDENTIAL_INVALID)?;
                let dl_bytes = dl.encode().map_err(|_| ERR_CREDENTIAL_INVALID)?;
                w.push_bool(true);
                w.push_raw(&cred_bytes);
                w.push_bytes_u32(&dl_bytes)?;
            }
            _ => w.push_bool(false),
        }

        match &self.pending_join {
            Some(pj) => {
                w.push_bool(true);
                w.push_u64_be(pj.party_id);
                w.push_raw(&pj.group_id);
                w.push_u64_be(pj.invite_id);
                w.push_u64_be(pj.invite_epoch);
                w.push_u64_be(pj.expires_at_s);
                w.push_u8(pj.policy_bits);
                w.push_raw(&pj.inviter_root_pk);
                w.push_raw(&pj.member_join_mac_key);
                w.push_raw(&pj.kp_ref);
            }
            None => w.push_bool(false),
        }

        match &self.group_meta {
            Some(gm) => {
                w.push_bool(true);
                w.push_u64_be(gm.party_id);
                w.push_raw(&gm.group_id);
                w.push_u64_be(gm.device_epoch_seq);
                w.push_u64_be(gm.total_sent_frames_in_epoch);
                w.push_bool(gm.cloned_suspected);
                w.push_bool(gm.local_cache_wiped);
                w.push_bool(gm.inviter_unconfirmed);
                w.push_u64_be(gm.join_epoch);
                w.push_raw(&gm.inviter_root_pk);
                match gm.pending_commit_sha256 {
                    Some(h) => {
                        w.push_bool(true);
                        w.push_raw(&h);
                    }
                    None => w.push_bool(false),
                }
                match gm.pending_consumed_kp_ref {
                    Some(kpr) => {
                        w.push_bool(true);
                        w.push_raw(&kpr);
                    }
                    None => w.push_bool(false),
                }

                if gm.pins.len() > MAX_SNAPSHOT_PINS
                    || gm.device_lists.len() > MAX_SNAPSHOT_DEVICE_LISTS
                {
                    return Err(ERR_STORAGE);
                }

                let pins_len = u32::try_from(gm.pins.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(pins_len);
                for &(acct, pk, rgen, cmode, verified, pending_reverify) in &gm.pins {
                    w.push_u64_be(acct);
                    w.push_raw(&pk);
                    w.push_u32_be(rgen);
                    w.push_u8(cmode);
                    w.push_bool(verified);
                    w.push_bool(pending_reverify);
                }

                let dl_len = u32::try_from(gm.device_lists.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(dl_len);
                for encoded_list in &gm.device_lists {
                    w.push_bytes_u32(encoded_list)?;
                }

                let inv_len = u32::try_from(gm.active_invites.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(inv_len);
                for entry in &gm.active_invites {
                    let rec_bytes = entry.record.encode().map_err(|_| ERR_STORAGE)?;
                    w.push_raw(&rec_bytes);
                    w.push_u32_be(entry.uses_seen);
                }

                let kp_len = u32::try_from(gm.consumed_kp_refs.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(kp_len);
                for &(kpr, ep) in &gm.consumed_kp_refs {
                    w.push_raw(&kpr);
                    w.push_u64_be(ep);
                }

                let seen_len = u32::try_from(gm.seen_inner_msg_ids.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(seen_len);
                for &(dev_id, mid, ep) in &gm.seen_inner_msg_ids {
                    w.push_u64_be(dev_id);
                    w.push_raw(&mid);
                    w.push_u64_be(ep);
                }

                let ret_len = u32::try_from(gm.epoch_retired_at_s.len()).map_err(|_| ERR_STORAGE)?;
                w.push_u32_be(ret_len);
                for &(ep, retired_at) in &gm.epoch_retired_at_s {
                    w.push_u64_be(ep);
                    w.push_u64_be(retired_at);
                }
            }
            None => w.push_bool(false),
        }

        w.push_bytes_u32(&storage_blob)?;
        Ok(w.finish())
    }

    fn decode(bytes: &[u8]) -> Result<Self, u32> {
        let mut r = BinReader::new(bytes);
        let magic = r.take_arr::<4>().ok_or(ERR_BAD_SNAPSHOT)?;
        if &magic != SNAPSHOT_MAGIC {
            return Err(ERR_BAD_SNAPSHOT);
        }
        let ver = r.u8().ok_or(ERR_BAD_SNAPSHOT)?;
        if ver != SNAPSHOT_VERSION {
            return Err(ERR_BAD_SNAPSHOT);
        }
        let device_sk = r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?;

        let (leaf_cred, device_list) = if r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)? {
            let raw_cred = r.take(LEAF_CRED_LEN).ok_or(ERR_BAD_SNAPSHOT)?;
            let cred = MpMlsLeafCredV1::decode_and_verify(raw_cred).map_err(|_| ERR_BAD_SNAPSHOT)?;
            let raw_dl = r.bytes_u32().ok_or(ERR_BAD_SNAPSHOT)?;
            let dl = AccountDeviceListV1::decode(raw_dl).map_err(|_| ERR_BAD_SNAPSHOT)?;
            (Some(cred), Some(dl))
        } else {
            (None, None)
        };

        let pending_join = if r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)? {
            Some(PendingJoinState {
                party_id: r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?,
                group_id: r.take_arr::<MP_GROUP_ID_LEN>().ok_or(ERR_BAD_SNAPSHOT)?,
                invite_id: r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?,
                invite_epoch: r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?,
                expires_at_s: r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?,
                policy_bits: r.u8().ok_or(ERR_BAD_SNAPSHOT)?,
                inviter_root_pk: r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?,
                member_join_mac_key: r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?,
                kp_ref: r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?,
            })
        } else {
            None
        };

        let group_meta = if r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)? {
            let party_id = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
            let group_id = r.take_arr::<MP_GROUP_ID_LEN>().ok_or(ERR_BAD_SNAPSHOT)?;
            let device_epoch_seq = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
            let total_sent_frames_in_epoch = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
            let cloned_suspected = r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)?;
            let local_cache_wiped = r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)?;
            let inviter_unconfirmed = r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)?;
            let join_epoch = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
            let inviter_root_pk = r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?;
            let pending_commit_sha256 = if r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)? {
                Some(r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?)
            } else {
                None
            };
            let pending_consumed_kp_ref = if r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)? {
                Some(r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?)
            } else {
                None
            };

            let pins_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if pins_len > 256 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut pins = Vec::with_capacity(pins_len);
            for _ in 0..pins_len {
                let acct = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                let pk = r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?;
                let rgen = r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?;
                let cmode = r.u8().ok_or(ERR_BAD_SNAPSHOT)?;
                let verified = r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)?;
                let pending_reverify = r.bool_strict().ok_or(ERR_BAD_SNAPSHOT)?;
                pins.push((acct, pk, rgen, cmode, verified, pending_reverify));
            }

            let dl_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if dl_len > 256 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut device_lists = Vec::with_capacity(dl_len);
            for _ in 0..dl_len {
                device_lists.push(r.bytes_u32().ok_or(ERR_BAD_SNAPSHOT)?.to_vec());
            }

            let inv_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if inv_len > 256 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut active_invites = Vec::with_capacity(inv_len);
            for _ in 0..inv_len {
                let raw_rec = r
                    .take(mp_mls::INVITE_RECORD_V1_LEN)
                    .ok_or(ERR_BAD_SNAPSHOT)?;
                let record = InviteRecordV1::decode(raw_rec).map_err(|_| ERR_BAD_SNAPSHOT)?;
                let uses_seen = r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?;
                active_invites.push(ActiveInviteEntry { record, uses_seen });
            }

            let kp_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if kp_len > 4096 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut consumed_kp_refs = Vec::with_capacity(kp_len);
            for _ in 0..kp_len {
                let kpr = r.take_arr::<32>().ok_or(ERR_BAD_SNAPSHOT)?;
                let ep = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                consumed_kp_refs.push((kpr, ep));
            }

            let seen_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if seen_len > 16_384 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut seen_inner_msg_ids = Vec::with_capacity(seen_len);
            for _ in 0..seen_len {
                let dev_id = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                let mid = r.take_arr::<16>().ok_or(ERR_BAD_SNAPSHOT)?;
                let ep = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                seen_inner_msg_ids.push((dev_id, mid, ep));
            }

            let ret_len = usize::try_from(r.u32_be().ok_or(ERR_BAD_SNAPSHOT)?)
                .map_err(|_| ERR_BAD_SNAPSHOT)?;
            if ret_len > 64 {
                return Err(ERR_BAD_SNAPSHOT);
            }
            let mut epoch_retired_at_s = Vec::with_capacity(ret_len);
            for _ in 0..ret_len {
                let ep = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                let ts = r.u64_be().ok_or(ERR_BAD_SNAPSHOT)?;
                epoch_retired_at_s.push((ep, ts));
            }

            Some(ActiveGroupMeta {
                party_id,
                group_id,
                device_epoch_seq,
                total_sent_frames_in_epoch,
                cloned_suspected,
                local_cache_wiped,
                inviter_unconfirmed,
                join_epoch,
                inviter_root_pk,
                pending_commit_sha256,
                pending_consumed_kp_ref,
                pins,
                device_lists,
                active_invites,
                consumed_kp_refs,
                seen_inner_msg_ids,
                epoch_retired_at_s,
            })
        } else {
            None
        };

        let storage_blob = r.bytes_u32().ok_or(ERR_BAD_SNAPSHOT)?;
        if !r.is_eof() {
            return Err(ERR_BAD_SNAPSHOT);
        }

        let provider =
            MpCryptoProvider::import_storage_binary(storage_blob).map_err(|_| ERR_BAD_SNAPSHOT)?;

        Ok(Self {
            device_sk,
            leaf_cred,
            device_list,
            pending_join,
            group_meta,
            provider,
        })
    }

    fn device_identity(&self) -> Result<DeviceIdentity, u32> {
        let cred = self.leaf_cred.ok_or(ERR_CREDENTIAL_INVALID)?;
        let dl = self
            .device_list
            .as_ref()
            .ok_or(ERR_CREDENTIAL_INVALID)?
            .clone();
        let sk = SigningKey::from_bytes(&self.device_sk);
        DeviceIdentity::new(cred, dl, sk).map_err(|e| map_mls_err(&e))
    }

    fn load_group(&self, provider: &MpCryptoProvider) -> Result<(MlsGroup, &ActiveGroupMeta), u32> {
        let meta = self.group_meta.as_ref().ok_or(ERR_NO_ACTIVE_GROUP)?;
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&meta.group_id))
            .map_err(|_| ERR_OPENMLS)?
            .ok_or(ERR_NO_ACTIVE_GROUP)?;
        Ok((group, meta))
    }
}

fn build_pin_store(
    pins: &[(u64, Ed25519PubKey, u32, u8, bool, bool)],
) -> Result<AccountRootPinStore, u32> {
    let mut store = AccountRootPinStore::new();
    for &(acct, pk, rgen, cmode_raw, verified_oob, pending_oob_reverify) in pins {
        let cmode = CustodyMode::from_u8(cmode_raw).map_err(|_| ERR_BAD_SNAPSHOT)?;
        store
            .restore_pin(PinnedAccountRoot {
                account_id: acct,
                root_pubkey: pk,
                root_gen: rgen,
                custody_mode: cmode,
                verified_oob,
                pending_oob_reverify,
            })
            .map_err(|e| map_mls_err(&e))?;
    }
    Ok(store)
}

fn upsert_device_list_bounded(
    device_lists: &mut Vec<Vec<u8>>,
    account_id: u64,
    encoded_list: Vec<u8>,
    active_accounts: &HashSet<u64>,
) {
    // Replace any existing entry (or legacy duplicates) for the same `account_id`.
    let mut replaced = false;
    let mut next = Vec::with_capacity(device_lists.len().min(MAX_SNAPSHOT_DEVICE_LISTS) + 1);
    for existing in device_lists.drain(..) {
        let same_acct = AccountDeviceListV1::decode(&existing)
            .map(|dl| dl.account_id == account_id)
            .unwrap_or(false);
        if same_acct {
            if !replaced {
                next.push(encoded_list.clone());
                replaced = true;
            }
        } else {
            next.push(existing);
        }
    }
    if !replaced {
        while next.len() >= MAX_SNAPSHOT_DEVICE_LISTS {
            let evict_idx = next
                .iter()
                .position(|raw| {
                    AccountDeviceListV1::decode(raw)
                        .map(|dl| !active_accounts.contains(&dl.account_id))
                        .unwrap_or(true)
                })
                .unwrap_or(0);
            next.remove(evict_idx);
        }
        next.push(encoded_list);
    }
    *device_lists = next;
}

fn upsert_pin_bounded(
    pins: &mut Vec<(u64, Ed25519PubKey, u32, u8, bool, bool)>,
    new_pin: (u64, Ed25519PubKey, u32, u8, bool, bool),
    active_accounts: &HashSet<u64>,
) {
    if pins.iter().any(|(acct, _, _, _, _, _)| *acct == new_pin.0) {
        return;
    }
    while pins.len() >= MAX_SNAPSHOT_PINS {
        // Prefer evicting departed unverified accounts without pending OOB re-verification.
        let evict_idx = pins
            .iter()
            .position(|(acct, _, _, _, verified, pending_reverify)| {
                !active_accounts.contains(acct) && !*verified && !*pending_reverify
            })
            .or_else(|| {
                pins.iter()
                    .position(|(acct, _, _, _, _, pending_reverify)| {
                        !active_accounts.contains(acct) && !*pending_reverify
                    })
            })
            .or_else(|| {
                pins.iter()
                    .position(|(acct, _, _, _, _, _)| !active_accounts.contains(acct))
            });
        let Some(idx) = evict_idx else {
            break;
        };
        pins.remove(idx);
    }
    if pins.len() < MAX_SNAPSHOT_PINS {
        pins.push(new_pin);
    }
}

fn build_device_list_tracker(
    entries: &[Vec<u8>],
    pins: &AccountRootPinStore,
) -> Result<DeviceListTracker, u32> {
    let mut tracker = DeviceListTracker::new();
    for encoded in entries {
        let list = AccountDeviceListV1::decode(encoded).map_err(|e| map_mls_err(&e))?;
        match tracker.observe(list, pins, None) {
            Ok(_) | Err(MpMlsError::StaleDeviceList { .. }) => {}
            Err(e) => return Err(map_mls_err(&e)),
        }
    }
    Ok(tracker)
}

fn tier_to_u8(tier: RoomTrustTier) -> u8 {
    match tier {
        RoomTrustTier::Tier0UnverifiedPostWipe => 0,
        RoomTrustTier::Tier1CloudOrBrowserPresent => 1,
        RoomTrustTier::Tier2SelfCustodyNativeUnverified => 2,
        RoomTrustTier::Tier3SelfCustodyNativeAllVerified => 3,
    }
}

fn write_room_status_fields(
    w: &mut BinWriter,
    group: &MlsGroup,
    meta: &ActiveGroupMeta,
    has_pending_removals: bool,
) -> Result<(), u32> {
    let leaves_map =
        extract_public_group_leaves(group.public_group()).map_err(|e| map_mls_err(&e))?;
    let leaves_vec: Vec<MpMlsLeafCredV1> = leaves_map.values().map(|l| l.cred).collect();
    let pin_store = build_pin_store(&meta.pins)?;
    let (tier, has_agent) = compute_room_trust_tier(
        &leaves_vec,
        &pin_store,
        meta.local_cache_wiped,
        meta.inviter_unconfirmed,
    );
    let tier_u8 = tier_to_u8(tier);
    let auth_code =
        format_epoch_authenticator(group.epoch_authenticator().as_slice()).map_err(|_| ERR_CRYPTO)?;
    let leaf_count = u32::try_from(leaves_vec.len()).map_err(|_| ERR_OPENMLS)?;

    w.push_raw(&meta.group_id);
    w.push_u64_be(group.epoch().as_u64());
    w.push_u8(tier_u8);
    w.push_bool(has_agent);
    w.push_bool(meta.inviter_unconfirmed);
    w.push_bool(has_pending_removals);
    w.push_bool(meta.cloned_suspected);
    w.push_u32_be(leaf_count);
    w.push_bytes_u32(auth_code.as_bytes())?;
    Ok(())
}

fn apply_proposals_isolated(
    isolated: &MpCryptoProvider,
    iso_group: &mut MlsGroup,
    proposals: &[&[u8]],
) -> Result<(), u32> {
    for prop_bytes in proposals {
        let prev_leaves =
            extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;
        let msg_in = MlsMessageIn::tls_deserialize_exact_bytes(prop_bytes).map_err(|_| ERR_OPENMLS)?;
        let proto_msg: ProtocolMessage = msg_in
            .try_into_protocol_message()
            .map_err(|_| ERR_OPENMLS)?;
        let processed = iso_group
            .process_message(isolated, proto_msg)
            .map_err(|_| ERR_OPENMLS)?;
        let sender = processed.sender().clone();
        let queued = match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(qp) => *qp,
            ProcessedMessageContent::ExternalJoinProposalMessage(qp) => *qp,
            _ => return Err(ERR_POLICY_VIOLATION),
        };
        validate_proposal_deterministic(
            &sender,
            queued.proposal(),
            iso_group.public_group().group_context(),
            &prev_leaves,
        )
        .map_err(|e| map_mls_err(&e))?;
        iso_group
            .store_pending_proposal(isolated.storage(), queued)
            .map_err(|_| ERR_OPENMLS)?;
    }
    Ok(())
}

fn stage_commit_isolated(
    snap: &BrowserSnapshot,
    proposals: &[&[u8]],
    commit_bytes: &[u8],
) -> Result<(MpCryptoProvider, MlsGroup, StagedCommit, Sender), u32> {
    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let (mut iso_group, _) = snap.load_group(&isolated)?;
    apply_proposals_isolated(&isolated, &mut iso_group, proposals)?;

    let prev_leaves =
        extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;
    let msg_in = MlsMessageIn::tls_deserialize_exact_bytes(commit_bytes)
        .map_err(|_| ERR_CANNOT_EVALUATE_TENTATIVE)?;
    let proto_msg: ProtocolMessage = msg_in
        .try_into_protocol_message()
        .map_err(|_| ERR_CANNOT_EVALUATE_TENTATIVE)?;
    let processed = iso_group.process_message(&isolated, proto_msg).map_err(|e| match e {
        ProcessMessageError::ValidationError(ValidationError::WrongEpoch)
        | ProcessMessageError::ValidationError(ValidationError::WrongGroupId)
        | ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal) => {
            ERR_CANNOT_EVALUATE_TENTATIVE
        }
        _ => ERR_OPENMLS,
    })?;

    let sender = processed.sender().clone();
    let staged = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(sc) => *sc,
        _ => return Err(ERR_POLICY_VIOLATION),
    };

    let _ = validate_commit_deterministic(
        &sender,
        &staged,
        iso_group.public_group().group_context(),
        &prev_leaves,
    )
    .map_err(|e| map_mls_err(&e))?;

    Ok((isolated, iso_group, staged, sender))
}

fn read_proposals_vec<'a>(r: &mut BinReader<'a>) -> Option<Vec<&'a [u8]>> {
    let count = usize::try_from(r.u32_be()?).ok()?;
    if count > 256 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.bytes_u32()?);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Exported Stateless Snapshot-In / Snapshot-Out Browser WASM ABI
// ---------------------------------------------------------------------------

/// 1. `mp_mls_web_init_device`
///
/// Initializes a browser device snapshot with a fresh or explicit Ed25519 signing key and
/// optional verified `(MpMlsLeafCredV1[276], AccountDeviceListV1)` identity bundle.
///
/// Input:
///   `has_seed(u8: 0|1) || [seed[32]] || has_identity(u8: 0|1) || [leaf_cred[276] || device_list(u32_bytes)]`
/// Output (on 0 = OK):
///   `mls_sig_pubkey[32] || snapshot(u32_bytes)`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_init_device(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match init_device_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn init_device_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let has_seed = r.bool_strict().ok_or(ERR_INVALID_INPUT)?;
    let provider = MpCryptoProvider::new();
    let device_sk = if has_seed {
        r.take_arr::<32>().ok_or(ERR_INVALID_INPUT)?
    } else {
        provider
            .rand()
            .random_array::<32>()
            .map_err(|_| ERR_CRYPTO)?
    };
    let sk = SigningKey::from_bytes(&device_sk);
    let mls_sig_pubkey = sk.verifying_key().to_bytes();

    let has_identity = r.bool_strict().ok_or(ERR_INVALID_INPUT)?;
    let (leaf_cred, device_list) = if has_identity {
        let raw_cred = r.take(LEAF_CRED_LEN).ok_or(ERR_INVALID_INPUT)?;
        let cred = MpMlsLeafCredV1::decode_and_verify(raw_cred).map_err(|e| map_mls_err(&e))?;
        let raw_dl = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
        let dl = AccountDeviceListV1::decode(raw_dl).map_err(|e| map_mls_err(&e))?;
        let _ = DeviceIdentity::new(cred, dl.clone(), sk).map_err(|e| map_mls_err(&e))?;
        (Some(cred), Some(dl))
    } else {
        (None, None)
    };

    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let snap = BrowserSnapshot {
        device_sk,
        leaf_cred,
        device_list,
        pending_join: None,
        group_meta: None,
        provider,
    };
    let snap_bytes = snap.encode()?;
    let mut w = BinWriter::with_capacity(32 + 4 + snap_bytes.len());
    w.push_raw(&mls_sig_pubkey);
    w.push_bytes_u32(&snap_bytes)?;
    Ok(w.finish())
}

/// 2. `mp_mls_web_prepare_join`
///
/// Parses a 114-byte `InviteFragmentV2` (`#fragment`, never sent to any server!), derives
/// `server_invite_token` and `member_join_mac_key`, generates a single-use RFC 9420 `KeyPackage`
/// carrying mandatory `0xFF02` `AccountDeviceListV1`, and computes `invite_epoch`-bound `join_proof`.
///
/// Input:
///   `snapshot(u32_bytes) || expected_party_id(u64 BE) || invite_fragment_b64url(u32_str)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || invite_id(u64 BE) || invite_epoch(u64 BE) || expires_at_s(u64 BE)`
///   `|| policy_bits(u8) || inviter_root_pk[32] || server_invite_token[32] || kp_ref[32]`
///   `|| join_proof[32] || kp_bytes(u32_bytes)`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_prepare_join(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match prepare_join_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn prepare_join_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let expected_party_id = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    let fragment_str = r.str_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;

    let fragment = InviteFragmentV2::decode_b64url(fragment_str).map_err(|e| map_mls_err(&e))?;
    let parsed_gid = MpGroupId::parse(&fragment.group_id).map_err(|e| map_mls_err(&e))?;
    if parsed_gid.party_id != expected_party_id {
        return Err(ERR_INVALID_INVITE);
    }

    let secrets = fragment.derive_secrets().map_err(|e| map_mls_err(&e))?;

    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let (kp_bytes, kp_ref) =
        generate_single_use_key_package(&identity, &isolated).map_err(|e| map_mls_err(&e))?;
    let join_proof = compute_join_proof(
        &secrets.member_join_mac_key,
        &fragment.group_id,
        fragment.invite_id,
        fragment.invite_epoch,
        fragment.expires_at_s,
        identity.account_id(),
        identity.device_id(),
        &kp_ref,
    )
    .map_err(|e| map_mls_err(&e))?;

    snap.provider
        .commit_from_isolated(isolated)
        .map_err(|_| ERR_STORAGE)?;
    snap.pending_join = Some(PendingJoinState {
        party_id: expected_party_id,
        group_id: fragment.group_id,
        invite_id: fragment.invite_id,
        invite_epoch: fragment.invite_epoch,
        expires_at_s: fragment.expires_at_s,
        policy_bits: fragment.policy_bits,
        inviter_root_pk: fragment.inviter_root_pk,
        member_join_mac_key: secrets.member_join_mac_key,
        kp_ref,
    });

    let next_snap = snap.encode()?;
    let mut w = BinWriter::with_capacity(next_snap.len() + kp_bytes.len() + 216);
    w.push_bytes_u32(&next_snap)?;
    w.push_u64_be(fragment.invite_id);
    w.push_u64_be(fragment.invite_epoch);
    w.push_u64_be(fragment.expires_at_s);
    w.push_u8(fragment.policy_bits);
    w.push_raw(&fragment.inviter_root_pk);
    w.push_raw(&secrets.server_invite_token);
    w.push_raw(&kp_ref);
    w.push_raw(&join_proof);
    w.push_bytes_u32(&kp_bytes)?;
    Ok(w.finish())
}

/// 3. `mp_mls_web_process_welcome`
///
/// Atomic isolated-snapshot Welcome processing (Spec v3.1 §4.2.4):
/// verifies 177-byte `WelcomeAuthV1`, `Welcome.secrets()` targeting `expected_joiner_kp_ref`,
/// `invite_epoch` floor, `0xFF01`/`0xFF02` on every leaf, and root pins BEFORE committing!
///
/// Input:
///   `snapshot(u32_bytes) || expected_party_id(u64 BE) || expected_ds_pubkey[32] || welcome(u32_bytes) || welcome_auth(u32_bytes)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || room_status_fields`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_process_welcome(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match process_welcome_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn process_welcome_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let expected_party_id = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    let expected_ds_pubkey = r.take_arr::<32>().ok_or(ERR_INVALID_INPUT)?;
    let welcome_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let welcome_auth_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    validate_ed25519_pubkey_strict(&expected_ds_pubkey).map_err(|e| map_mls_err(&e))?;

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;
    let pj = snap.pending_join.clone().ok_or(ERR_NO_PENDING_JOIN)?;
    if pj.party_id != expected_party_id {
        return Err(ERR_INVALID_INVITE);
    }

    // Step 1: Verify 177-byte `WelcomeAuthV1` MAC & pinned fields BEFORE touching storage!
    let welcome_auth = WelcomeAuthV1::decode(welcome_auth_bytes).map_err(|e| map_mls_err(&e))?;
    if welcome_auth.group_id != pj.group_id
        || welcome_auth.joiner_kp_ref != pj.kp_ref
        || welcome_auth.invite_id != pj.invite_id
        || welcome_auth.invite_epoch < pj.invite_epoch
    {
        return Err(ERR_INVALID_MAC);
    }
    welcome_auth
        .verify(&pj.member_join_mac_key)
        .map_err(|e| map_mls_err(&e))?;

    // Step 2: Decode Welcome and verify it explicitly targets `pj.kp_ref`!
    let mls_msg =
        MlsMessageIn::tls_deserialize_exact_bytes(welcome_bytes).map_err(|_| ERR_OPENMLS)?;
    let welcome = match mls_msg.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => return Err(ERR_OPENMLS),
    };
    let targets_expected_kp = welcome
        .secrets()
        .iter()
        .any(|egs| egs.new_member().as_slice() == pj.kp_ref);
    if !targets_expected_kp {
        return Err(ERR_INVALID_MAC);
    }

    // Step 3: Fork isolated OpenMLS storage so ANY failure leaves KeyPackage untouched!
    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let join_cfg = mp_join_config();
    let staged = StagedWelcome::build_from_welcome(&isolated, &join_cfg, welcome)
        .map_err(|_| ERR_OPENMLS)?
        .skip_lifetime_validation()
        .build()
        .map_err(|_| ERR_OPENMLS)?;

    // Step 4: Deterministic Welcome policy, RequiredCapabilities (0xFF01+0xFF02), invite_epoch floor, & signer check.
    let (policy, inviter_unconfirmed) = validate_staged_welcome(
        &staged,
        &pj.group_id,
        expected_party_id,
        &expected_ds_pubkey,
        pj.policy_bits,
        pj.invite_epoch,
        &pj.inviter_root_pk,
    )
    .map_err(|e| map_mls_err(&e))?;

    // Step 5: Verify our own leaf matches our credential AND 0xFF02 device list.
    let own_leaf = staged.own_leaf_node().ok_or(ERR_OPENMLS)?;
    let (own_cred, own_list) =
        validate_leaf_node_credential(own_leaf).map_err(|e| map_mls_err(&e))?;
    if own_cred != identity.cred || own_list != identity.device_list {
        return Err(ERR_CREDENTIAL_INVALID);
    }

    let group = staged.into_group(&isolated).map_err(|_| ERR_OPENMLS)?;

    // Step 6: Cross-check decrypted GroupInfo against 177-byte `WelcomeAuthV1`.
    let ctx = group.public_group().group_context();
    let gi_tag = confirmation_tag_32(group.confirmation_tag())?;
    if ctx.group_id().as_slice() != welcome_auth.group_id
        || ctx.epoch().as_u64() != welcome_auth.target_epoch
        || ctx.tree_hash() != welcome_auth.tree_hash
        || gi_tag != welcome_auth.confirmation_tag
    {
        return Err(ERR_INVALID_MAC);
    }

    // Step 7: Validate EVERY leaf in the installed ratchet tree (including 0xFF02!) & tree invariants.
    let leaves_map = validate_welcome_public_group_leaves(group.public_group(), &policy)
        .map_err(|e| map_mls_err(&e))?;

    // Step 8: Build AccountRootPinStore (own identity FIRST!) & DeviceListTracker BEFORE committing storage!
    let mut pins_store = AccountRootPinStore::new();
    let own_b = &identity.cred.binding.body;
    pins_store
        .check_or_pin(
            own_b.account_id,
            own_b.root_pubkey,
            own_b.root_gen,
            own_b.custody_mode,
        )
        .map_err(|e| map_mls_err(&e))?;
    pins_store
        .mark_verified_oob(own_b.account_id)
        .map_err(|e| map_mls_err(&e))?;

    let mut pins_map: BTreeMap<u64, (Ed25519PubKey, u32, u8, bool, bool)> = BTreeMap::new();
    pins_map.insert(
        own_b.account_id,
        (
            own_b.root_pubkey,
            own_b.root_gen,
            own_b.custody_mode as u8,
            true,
            false,
        ),
    );
    for info in leaves_map.values() {
        let b = &info.cred.binding.body;
        pins_store
            .check_or_pin(b.account_id, b.root_pubkey, b.root_gen, b.custody_mode)
            .map_err(|e| map_mls_err(&e))?;
        pins_map.entry(b.account_id).or_insert((
            b.root_pubkey,
            b.root_gen,
            b.custody_mode as u8,
            false,
            false,
        ));
    }

    let mut dl_tracker = DeviceListTracker::new();
    let mut dl_encoded_by_acct: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let _ = dl_tracker
        .observe(identity.device_list.clone(), &pins_store, None)
        .map_err(|e| map_mls_err(&e))?;
    dl_encoded_by_acct.insert(
        identity.account_id(),
        identity.device_list.encode().map_err(|e| map_mls_err(&e))?,
    );
    for info in leaves_map.values() {
        match dl_tracker.observe(info.device_list.clone(), &pins_store, None) {
            Ok(true) => {
                dl_encoded_by_acct.insert(
                    info.device_list.account_id,
                    info.device_list.encode().map_err(|e| map_mls_err(&e))?,
                );
            }
            Ok(false) | Err(MpMlsError::StaleDeviceList { .. }) => {}
            Err(e) => return Err(map_mls_err(&e)),
        }
    }

    // Step 9: Commit isolated storage atomically!
    snap.provider
        .commit_from_isolated(isolated)
        .map_err(|_| ERR_STORAGE)?;
    snap.pending_join = None;

    let join_epoch = group.epoch().as_u64();
    let pins: Vec<(u64, Ed25519PubKey, u32, u8, bool, bool)> = pins_map
        .into_iter()
        .map(|(a, (pk, rg, cm, v, pr))| (a, pk, rg, cm, v, pr))
        .collect();
    let device_lists: Vec<Vec<u8>> = dl_encoded_by_acct.into_values().collect();

    snap.group_meta = Some(ActiveGroupMeta {
        party_id: expected_party_id,
        group_id: pj.group_id,
        device_epoch_seq: 0,
        total_sent_frames_in_epoch: 0,
        cloned_suspected: false,
        local_cache_wiped: false,
        inviter_unconfirmed,
        join_epoch,
        inviter_root_pk: pj.inviter_root_pk,
        pending_commit_sha256: None,
        pending_consumed_kp_ref: None,
        pins,
        device_lists,
        active_invites: Vec::new(),
        consumed_kp_refs: Vec::new(),
        seen_inner_msg_ids: Vec::new(),
        epoch_retired_at_s: Vec::new(),
    });

    let welcome_local_report = evaluate_local_policy(&leaves_map, &pins_store, &dl_tracker, None);
    let has_pending_removals = !welcome_local_report.pending_removal_leaves.is_empty();

    let next_snap = snap.encode()?;
    let meta_ref = snap.group_meta.as_ref().ok_or(ERR_NO_ACTIVE_GROUP)?;
    let mut w = BinWriter::with_capacity(next_snap.len() + 128);
    w.push_bytes_u32(&next_snap)?;
    write_room_status_fields(&mut w, &group, meta_ref, has_pending_removals)?;
    Ok(w.finish())
}

/// 4. `mp_mls_web_encrypt_app`
///
/// Encrypts an application message into an exact-bucket (`512`, `2048`, `8192`, `24000` B)
/// `MLSMessage(PrivateMessage)` on an **isolated storage snapshot** (zero ratchet advancement on
/// any error!), enforcing `total_sent_frames_in_epoch < 900`, `!cloned_suspected`,
/// `!inviter_unconfirmed`, and `!evaluate_local_policy().should_block_send()`.
///
/// Input:
///   `snapshot(u32_bytes) || msg_class(u8: 1..4) || has_inner_msg_id(u8: 0|1) || [inner_msg_id[16]] || plaintext(u32_bytes) || now_s(u64 BE)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || epoch(u64 BE) || device_epoch_seq(u64 BE) || total_sent_frames(u64 BE)`
///   `|| needs_pcs_self_update(u8) || inner_msg_id[16] || wire_bytes(u32_bytes)`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_encrypt_app(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match encrypt_app_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn encrypt_app_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let msg_class_raw = r.u8().ok_or(ERR_INVALID_INPUT)?;
    let msg_class = MsgClass::from_u8(msg_class_raw).map_err(|_| ERR_INVALID_INPUT)?;
    let has_mid = r.bool_strict().ok_or(ERR_INVALID_INPUT)?;
    let explicit_mid = if has_mid {
        Some(r.take_arr::<16>().ok_or(ERR_INVALID_INPUT)?)
    } else {
        None
    };
    let plaintext = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let now_s = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }
    check_safe_counter(now_s).map_err(|e| map_mls_err(&e))?;

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;
    let (live_group, meta_ro) = snap.load_group(&snap.provider)?;

    if meta_ro.cloned_suspected {
        return Err(ERR_CLONE_SUSPECTED);
    }
    if meta_ro.inviter_unconfirmed {
        return Err(ERR_INVITER_UNCONFIRMED);
    }
    if meta_ro.total_sent_frames_in_epoch >= MP_EPOCH_FRAME_HARD_CAP {
        return Err(ERR_EPOCH_FRAME_HARD_CAP);
    }

    // Check local policy before encrypting (including wall-clock binding/device-list expiry!).
    let leaves =
        extract_public_group_leaves(live_group.public_group()).map_err(|e| map_mls_err(&e))?;
    let pin_store = build_pin_store(&meta_ro.pins)?;
    let dl_tracker = build_device_list_tracker(&meta_ro.device_lists, &pin_store)?;
    if evaluate_local_policy(&leaves, &pin_store, &dl_tracker, Some(now_s)).should_block_send() {
        return Err(ERR_POLICY_VIOLATION);
    }

    let inner_msg_id = match explicit_mid {
        Some(id) => id,
        None => snap
            .provider
            .rand()
            .random_array::<16>()
            .map_err(|_| ERR_CRYPTO)?,
    };

    // Validate & pad BEFORE touching OpenMLS ratchet state!
    let (padded_bytes, expected_wire_len) =
        MpAppPayloadV1::encode_padded_slice(msg_class, inner_msg_id, plaintext)
            .map_err(|e| map_mls_err(&e))?;

    let epoch = live_group.epoch().as_u64();
    let seq = meta_ro.device_epoch_seq;
    let aad = MpAppAadV1 {
        party_id: meta_ro.party_id,
        mls_epoch: epoch,
        sender_device_id: identity.device_id(),
        device_epoch_seq: seq,
        msg_class,
    };
    let aad_bytes = aad.encode().map_err(|e| map_mls_err(&e))?;

    // Stage encryption on an isolated storage snapshot (zero ratchet advancement on any error!).
    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let (mut iso_group, _) = snap.load_group(&isolated)?;
    let signer = identity.openmls_signer();
    iso_group.set_aad(aad_bytes.to_vec());
    let msg_out = iso_group
        .create_message(&isolated, &signer, &padded_bytes)
        .map_err(|_| ERR_OPENMLS)?;
    let wire_bytes = msg_out.tls_serialize_detached().map_err(|_| ERR_OPENMLS)?;

    if wire_bytes.len() != expected_wire_len || !WIRE_BUCKETS.contains(&wire_bytes.len()) {
        return Err(ERR_BUCKET_OVERFLOW);
    }

    snap.provider
        .commit_from_isolated(isolated)
        .map_err(|_| ERR_STORAGE)?;

    let meta = snap.group_meta.as_mut().ok_or(ERR_NO_ACTIVE_GROUP)?;
    meta.device_epoch_seq = meta.device_epoch_seq.saturating_add(1);
    meta.total_sent_frames_in_epoch = meta.total_sent_frames_in_epoch.saturating_add(1);
    let total_sent = meta.total_sent_frames_in_epoch;
    let needs_pcs = total_sent >= MP_PCS_UPDATE_FRAME_THRESHOLD;

    let next_snap = snap.encode()?;
    let mut w = BinWriter::with_capacity(next_snap.len() + wire_bytes.len() + 64);
    w.push_bytes_u32(&next_snap)?;
    w.push_u64_be(epoch);
    w.push_u64_be(seq);
    w.push_u64_be(total_sent);
    w.push_bool(needs_pcs);
    w.push_raw(&inner_msg_id);
    w.push_bytes_u32(&wire_bytes)?;
    Ok(w.finish())
}

/// 5. `mp_mls_web_decrypt_app`
///
/// Decrypts and verifies an inbound `MLSMessage(PrivateMessage)` on an isolated snapshot:
/// - Returns `ERR_OWN_ECHO_MESSAGE` WITHOUT setting `cloned_suspected` on `OwnPrivateMessage` (Spec v3.1 §7.2).
/// - Clears `inviter_unconfirmed` when a verified peer message in `epoch >= join_epoch` chains to `inviter_root_pk`.
///
/// Input:
///   `snapshot(u32_bytes) || wire_bytes(u32_bytes)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || epoch(u64 BE) || auth_account_id(u64 BE) || auth_device_id(u64 BE)`
///   `|| device_epoch_seq(u64 BE) || msg_class(u8) || is_duplicate(u8) || sender_client_class(u8)`
///   `|| sender_custody_mode(u8) || sender_agent_capable(u8) || inner_msg_id[16] || body(u32_bytes)`
///   `|| room_status_fields`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_decrypt_app(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match decrypt_app_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn decrypt_app_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let wire_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    if !WIRE_BUCKETS.contains(&wire_bytes.len()) {
        return Err(ERR_BUCKET_OVERFLOW);
    }

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;
    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let (mut iso_group, meta_ro) = snap.load_group(&isolated)?;
    let party_id = meta_ro.party_id;
    let inviter_root_pk = meta_ro.inviter_root_pk;
    let join_epoch = meta_ro.join_epoch;

    let msg_in = MlsMessageIn::tls_deserialize_exact_bytes(wire_bytes).map_err(|_| ERR_OPENMLS)?;
    let proto_msg: ProtocolMessage = msg_in
        .try_into_protocol_message()
        .map_err(|_| ERR_OPENMLS)?;
    let processed = iso_group
        .process_message(&isolated, proto_msg)
        .map_err(|_| ERR_OPENMLS)?;

    let msg_epoch = processed.epoch().as_u64();
    let aad_raw = processed.aad().to_vec();
    let sender_cred_raw = processed.credential().clone();

    let app_bytes = match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(app) => app.into_bytes(),
        ProcessedMessageContent::OwnPrivateMessage => {
            // Spec v3.1 §7.2: NEVER flag clone on unverified OwnPrivateMessage echo!
            return Err(ERR_OWN_ECHO_MESSAGE);
        }
        _ => return Err(ERR_POLICY_VIOLATION),
    };

    let sender_cred =
        MpMlsLeafCredV1::from_openmls_credential(&sender_cred_raw).map_err(|e| map_mls_err(&e))?;
    let auth_account_id = sender_cred.binding.body.account_id;
    let auth_device_id = sender_cred.binding.body.device_id;

    if auth_device_id == identity.device_id() {
        return Err(ERR_CLONE_SUSPECTED);
    }

    let aad = MpAppAadV1::decode(&aad_raw).map_err(|e| map_mls_err(&e))?;
    if aad.party_id != party_id
        || aad.mls_epoch != msg_epoch
        || aad.sender_device_id != auth_device_id
    {
        return Err(ERR_POLICY_VIOLATION);
    }

    let payload = MpAppPayloadV1::decode_padded(&app_bytes).map_err(|e| map_mls_err(&e))?;
    if payload.msg_class != aad.msg_class {
        return Err(ERR_POLICY_VIOLATION);
    }

    snap.provider
        .commit_from_isolated(isolated)
        .map_err(|_| ERR_STORAGE)?;

    let meta = snap.group_meta.as_mut().ok_or(ERR_NO_ACTIVE_GROUP)?;
    if meta.inviter_unconfirmed
        && msg_epoch >= join_epoch
        && sender_cred.binding.body.root_pubkey == inviter_root_pk
    {
        meta.inviter_unconfirmed = false;
    }

    let is_duplicate = meta
        .seen_inner_msg_ids
        .iter()
        .any(|&(d, m, _)| d == auth_device_id && m == payload.inner_msg_id);
    if !is_duplicate {
        if meta.seen_inner_msg_ids.len() >= 8192 {
            meta.seen_inner_msg_ids.remove(0);
        }
        meta.seen_inner_msg_ids
            .push((auth_device_id, payload.inner_msg_id, msg_epoch));
    }

    let leaves =
        extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;
    let pin_store = build_pin_store(&meta.pins)?;
    let dl_tracker = build_device_list_tracker(&meta.device_lists, &pin_store)?;
    let has_pending_removals = !evaluate_local_policy(&leaves, &pin_store, &dl_tracker, None)
        .pending_removal_leaves
        .is_empty();

    let next_snap = snap.encode()?;
    let meta_ref = snap.group_meta.as_ref().ok_or(ERR_NO_ACTIVE_GROUP)?;
    let mut w = BinWriter::with_capacity(next_snap.len() + payload.body.len() + 192);
    w.push_bytes_u32(&next_snap)?;
    w.push_u64_be(msg_epoch);
    w.push_u64_be(auth_account_id);
    w.push_u64_be(auth_device_id);
    w.push_u64_be(aad.device_epoch_seq);
    w.push_u8(payload.msg_class as u8);
    w.push_bool(is_duplicate);
    w.push_u8(sender_cred.binding.body.client_class as u8);
    w.push_u8(sender_cred.binding.body.custody_mode as u8);
    w.push_bool(sender_cred.binding.body.agent_capable);
    w.push_raw(&payload.inner_msg_id);
    w.push_bytes_u32(&payload.body)?;
    write_room_status_fields(&mut w, &iso_group, meta_ref, has_pending_removals)?;
    Ok(w.finish())
}

/// 6. `mp_mls_web_stage_tentative`
///
/// Validates an incoming tentative `Commit` on an isolated snapshot and emits a signed
/// `CommitAckV1` (`"mp-mls-ack-v1:"`):
/// - Returns `ERR_CANNOT_EVALUATE_TENTATIVE` (DOES NOT sign `REJECT`) on decode/group/epoch/missing-proposal errors!
/// - Emits `AckStatus::Ok` with `hash_epoch_authenticator_for_ack` on valid Commit.
/// - Emits `AckStatus::Reject` ONLY on genuine crypto/path/policy failures.
///
/// Input:
///   `snapshot(u32_bytes) || proposal_count(u32 BE) || [proposal(u32_bytes)...] || commit_bytes(u32_bytes)`
/// Output (on 0 = OK):
///   `group_id[24] || parent_epoch(u64 BE) || target_epoch(u64 BE) || commit_sha256[32]`
///   `|| account_id(u64 BE) || device_id(u64 BE) || status(u8: 1=OK, 2=REJECT)`
///   `|| has_epoch_auth_hash(u8) || [epoch_auth_hash[32]] || ack_sig[64]`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_stage_tentative(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match stage_tentative_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn stage_tentative_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let proposals = read_proposals_vec(&mut r).ok_or(ERR_INVALID_INPUT)?;
    let commit_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;
    let (live_group, meta) = snap.load_group(&snap.provider)?;

    // Pre-check wire framing, group_id, and parent_epoch BEFORE signing any REJECT!
    let msg_in = MlsMessageIn::tls_deserialize_exact_bytes(commit_bytes)
        .map_err(|_| ERR_CANNOT_EVALUATE_TENTATIVE)?;
    let proto_msg: ProtocolMessage = msg_in
        .try_into_protocol_message()
        .map_err(|_| ERR_CANNOT_EVALUATE_TENTATIVE)?;
    let parent_epoch = live_group.epoch().as_u64();
    if proto_msg.group_id().as_slice() != meta.group_id || proto_msg.epoch().as_u64() != parent_epoch
    {
        return Err(ERR_CANNOT_EVALUATE_TENTATIVE);
    }

    let target_epoch = parent_epoch.saturating_add(1);
    let commit_sha256 = sha256(commit_bytes);

    let ack = match stage_commit_isolated(&snap, &proposals, commit_bytes) {
        Ok((_iso_prov, _iso_group, staged, _sender)) => {
            let auth_hash = staged
                .epoch_authenticator()
                .map(|a| hash_epoch_authenticator_for_ack(a.as_slice()));
            CommitAckV1::sign(
                meta.group_id,
                parent_epoch,
                target_epoch,
                commit_sha256,
                identity.account_id(),
                identity.device_id(),
                AckStatus::Ok,
                auth_hash,
                &identity.device_sk,
            )
            .map_err(|e| map_mls_err(&e))?
        }
        Err(ERR_CANNOT_EVALUATE_TENTATIVE) => return Err(ERR_CANNOT_EVALUATE_TENTATIVE),
        Err(_) => CommitAckV1::sign(
            meta.group_id,
            parent_epoch,
            target_epoch,
            commit_sha256,
            identity.account_id(),
            identity.device_id(),
            AckStatus::Reject,
            None,
            &identity.device_sk,
        )
        .map_err(|e| map_mls_err(&e))?,
    };

    let mut w = BinWriter::with_capacity(200);
    w.push_raw(&ack.group_id);
    w.push_u64_be(ack.parent_epoch);
    w.push_u64_be(ack.target_epoch);
    w.push_raw(&ack.commit_sha256);
    w.push_u64_be(ack.account_id);
    w.push_u64_be(ack.device_id);
    w.push_u8(ack.status as u8);
    match ack.epoch_auth_hash {
        Some(h) => {
            w.push_bool(true);
            w.push_raw(&h);
        }
        None => w.push_bool(false),
    }
    w.push_raw(&ack.ack_sig);
    Ok(w.finish())
}

/// 7. `mp_mls_web_finalize_commit`
///
/// Applies a finalized `Commit` (plus any referenced proposals) at explicit `now_s`:
/// - Runs identical `validate_commit_deterministic` for both authors and recipients.
/// - Inspects own-leaf sender BEFORE calling OpenMLS `process_message` for reliable clone detection.
/// - Tracks `epoch_retired_at_s` and purges past epochs older than `120 s` (`MP_PAST_EPOCH_RETENTION_SECS`).
///
/// Input:
///   `snapshot(u32_bytes) || proposal_count(u32 BE) || [proposal(u32_bytes)...] || commit_bytes(u32_bytes) || now_s(u64 BE)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || room_status_fields`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_finalize_commit(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match finalize_commit_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn apply_epoch_pruning(
    group: &mut MlsGroup,
    provider: &MpCryptoProvider,
    epoch_retired_at_s: &mut Vec<(u64, u64)>,
    now_s: u64,
) -> Result<(), u32> {
    epoch_retired_at_s
        .retain(|&(_, retired_at)| now_s.saturating_sub(retired_at) < MP_PAST_EPOCH_RETENTION_SECS);
    while epoch_retired_at_s.len() > MP_MAX_PAST_EPOCHS {
        epoch_retired_at_s.remove(0);
    }
    let keep = epoch_retired_at_s.len().min(MP_MAX_PAST_EPOCHS);
    let policy = if keep == 0 {
        PastEpochDeletion::delete_all()
    } else {
        PastEpochDeletion::delete_all_without_timestamps().max_past_epochs(keep)
    };
    group
        .delete_past_epoch_secrets(provider, policy)
        .map_err(|_| ERR_OPENMLS)
}

fn finalize_commit_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let proposals = read_proposals_vec(&mut r).ok_or(ERR_INVALID_INPUT)?;
    let commit_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let now_s = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let _identity = snap.device_identity()?;
    let commit_hash = sha256(commit_bytes);
    let (live_group, meta_ro) = snap.load_group(&snap.provider)?;
    let prev_epoch = live_group.epoch().as_u64();
    let own_leaf_idx = live_group.own_leaf_index();
    let join_epoch = meta_ro.join_epoch;
    let inv_pk = meta_ro.inviter_root_pk;
    let pending_match = meta_ro.pending_commit_sha256 == Some(commit_hash);

    let (mut final_group, had_remove, inviter_confirmed_now, merged_kp_ref) = if pending_match {
        let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
        let (mut iso_group, _) = snap.load_group(&isolated)?;
        let prev_leaves =
            extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;
        let pending_staged = iso_group.pending_commit().ok_or(ERR_OPENMLS)?;
        let own_sender = Sender::Member(iso_group.own_leaf_index());
        let _ = validate_commit_deterministic(
            &own_sender,
            pending_staged,
            iso_group.public_group().group_context(),
            &prev_leaves,
        )
        .map_err(|e| map_mls_err(&e))?;
        let had_remove = pending_staged.remove_proposals().next().is_some();
        iso_group
            .merge_pending_commit(&isolated)
            .map_err(|_| ERR_OPENMLS)?;
        snap.provider
            .commit_from_isolated(isolated)
            .map_err(|_| ERR_STORAGE)?;
        let kpr = snap
            .group_meta
            .as_ref()
            .and_then(|m| m.pending_consumed_kp_ref);
        (iso_group, had_remove, false, kpr)
    } else {
        // Clone detection BEFORE calling OpenMLS `process_message` (Fable H3 / Astra §6 / P0-9):
        // Cryptographically verify the PublicMessage's Ed25519 signature over RFC 9420
        // `FramedContentTBS` against own `mls_sig_pubkey` BEFORE flagging `ERR_CLONE_SUSPECTED`!
        if verify_own_leaf_commit_signature(
            live_group.public_group(),
            snap.provider.crypto(),
            own_leaf_idx,
            commit_bytes,
        )
        .map_err(|e| map_mls_err(&e))?
        {
            return Err(ERR_CLONE_SUSPECTED);
        }

        let (isolated, mut iso_group, staged, sender) =
            stage_commit_isolated(&snap, &proposals, commit_bytes)?;
        let prev_leaves =
            extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;

        let inviter_confirmed_now = if let Sender::Member(committer_idx) = sender {
            staged.epoch().as_u64() >= join_epoch
                && prev_leaves
                    .get(&committer_idx.u32())
                    .is_some_and(|l| l.cred.binding.body.root_pubkey == inv_pk)
        } else {
            false
        };

        let had_remove = staged.remove_proposals().next().is_some();
        iso_group
            .merge_staged_commit(&isolated, staged)
            .map_err(|_| ERR_OPENMLS)?;
        snap.provider
            .commit_from_isolated(isolated)
            .map_err(|_| ERR_STORAGE)?;
        (iso_group, had_remove, inviter_confirmed_now, None)
    };

    let new_epoch = final_group.epoch().as_u64();
    let meta = snap.group_meta.as_mut().ok_or(ERR_NO_ACTIVE_GROUP)?;
    meta.pending_commit_sha256 = None;
    meta.pending_consumed_kp_ref = None;
    meta.device_epoch_seq = 0;
    meta.total_sent_frames_in_epoch = 0;
    if let Some(kpr) = merged_kp_ref {
        meta.consumed_kp_refs.push((kpr, new_epoch));
    }
    if had_remove {
        meta.active_invites.clear();
    }
    if inviter_confirmed_now {
        meta.inviter_unconfirmed = false;
    }

    // Track retired epoch for deterministic 120s PastEpochDeletion pruning!
    meta.epoch_retired_at_s.push((prev_epoch, now_s));
    if now_s > 0 {
        apply_epoch_pruning(&mut final_group, &snap.provider, &mut meta.epoch_retired_at_s, now_s)?;
    }

    let min_keep = new_epoch.saturating_sub(MP_MAX_PAST_EPOCHS as u64);
    meta.seen_inner_msg_ids.retain(|&(_, _, ep)| ep >= min_keep);
    meta.consumed_kp_refs.retain(|&(_, ep)| ep >= min_keep);

    // Observe valid newer 0xFF02 device lists under EXISTING pins BEFORE `evaluate_local_policy`,
    // then evaluate local policy, then TOFU-pin unseen accounts & observe their 0xFF02 lists!
    let leaves =
        extract_public_group_leaves(final_group.public_group()).map_err(|e| map_mls_err(&e))?;
    let active_accounts: HashSet<u64> = leaves
        .values()
        .map(|info| info.cred.binding.body.account_id)
        .collect();
    let mut pin_store = build_pin_store(&meta.pins)?;
    let mut dl_tracker = build_device_list_tracker(&meta.device_lists, &pin_store)?;
    for info in leaves.values() {
        let acct = info.cred.binding.body.account_id;
        if pin_store.get(acct).is_some()
            && let Ok(true) = dl_tracker.observe(info.device_list.clone(), &pin_store, None)
            && let Ok(enc_dl) = info.device_list.encode()
        {
            upsert_device_list_bounded(&mut meta.device_lists, acct, enc_dl, &active_accounts);
        }
    }
    let local_report = evaluate_local_policy(
        &leaves,
        &pin_store,
        &dl_tracker,
        if now_s > 0 { Some(now_s) } else { None },
    );
    let has_pending_removals = !local_report.pending_removal_leaves.is_empty();

    for info in leaves.values() {
        let b = &info.cred.binding.body;
        if pin_store.get(b.account_id).is_none() {
            upsert_pin_bounded(
                &mut meta.pins,
                (
                    b.account_id,
                    b.root_pubkey,
                    b.root_gen,
                    b.custody_mode as u8,
                    false,
                    false,
                ),
                &active_accounts,
            );
            let _ = pin_store.check_or_pin(b.account_id, b.root_pubkey, b.root_gen, b.custody_mode);
            if let Ok(true) = dl_tracker.observe(info.device_list.clone(), &pin_store, None)
                && let Ok(enc_dl) = info.device_list.encode()
            {
                upsert_device_list_bounded(
                    &mut meta.device_lists,
                    b.account_id,
                    enc_dl,
                    &active_accounts,
                );
            }
        }
    }

    let next_snap = snap.encode()?;
    let meta_ref = snap.group_meta.as_ref().ok_or(ERR_NO_ACTIVE_GROUP)?;
    let mut w = BinWriter::with_capacity(next_snap.len() + 128);
    w.push_bytes_u32(&next_snap)?;
    write_room_status_fields(&mut w, &final_group, meta_ref, has_pending_removals)?;
    Ok(w.finish())
}

/// 8. `mp_mls_web_commit_update_or_add`
///
/// Builds a path-bearing Commit (`force_self_update(true)`):
/// - `mode == 0`: PCS self-Update Commit carrying mandatory `0xFF02` leaf extension.
/// - `mode == 1`: Rekey Commit consuming supplied proposals (automatically bumping `invite_epoch + 1`
///   whenever a `Remove` proposal is present, per Spec v3.1 §4.1!).
/// - `mode == 2`: Invite-keyed `Add` Commit (`consume_proposal_store(false)`, verifies `invite_epoch`
///   & `join_proof`, emits inline-tree `Welcome` + fixed 177-byte `WelcomeAuthV1`).
///
/// Input:
///   `snapshot(u32_bytes) || mode(u8: 0|1|2) || now_s(u64 BE)`
///   `|| proposal_count(u32 BE) || [proposal(u32_bytes)...]`
///   `|| if mode==2: kp_bytes(u32_bytes) || invite_id(u64 BE) || invite_epoch(u64 BE) || expires_at_s(u64 BE) || member_join_mac_key[32] || join_proof[32]`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || commit_bytes(u32_bytes) || welcome_bytes(u32_bytes) || welcome_auth_bytes(u32_bytes)`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_commit_update_or_add(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match commit_update_or_add_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn commit_update_or_add_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let mode = r.u8().ok_or(ERR_INVALID_INPUT)?;
    let now_s = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    let proposals = read_proposals_vec(&mut r).ok_or(ERR_INVALID_INPUT)?;

    let add_params = if mode == 2 {
        let kp_bytes = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
        let invite_id = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
        let invite_epoch = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
        let expires_at_s = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
        let mac_key = r.take_arr::<32>().ok_or(ERR_INVALID_INPUT)?;
        let join_proof = r.take_arr::<32>().ok_or(ERR_INVALID_INPUT)?;
        Some((kp_bytes, invite_id, invite_epoch, expires_at_s, mac_key, join_proof))
    } else if mode <= 1 {
        None
    } else {
        return Err(ERR_INVALID_INPUT);
    };

    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }
    check_safe_counter(now_s).map_err(|e| map_mls_err(&e))?;

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    let identity = snap.device_identity()?;
    let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
    let (mut iso_group, meta_ro) = snap.load_group(&isolated)?;

    if meta_ro.cloned_suspected {
        return Err(ERR_CLONE_SUSPECTED);
    }
    if meta_ro.inviter_unconfirmed {
        return Err(ERR_INVITER_UNCONFIRMED);
    }

    let leaves =
        extract_public_group_leaves(iso_group.public_group()).map_err(|e| map_mls_err(&e))?;
    let pin_store = build_pin_store(&meta_ro.pins)?;
    let dl_tracker = build_device_list_tracker(&meta_ro.device_lists, &pin_store)?;
    let local_report = evaluate_local_policy(&leaves, &pin_store, &dl_tracker, Some(now_s));
    if mode != 1 && local_report.should_block_send() {
        return Err(ERR_POLICY_VIOLATION);
    }

    let signer = identity.openmls_signer();
    let leaf_exts =
        leaf_device_list_extensions(&identity.device_list).map_err(|e| map_mls_err(&e))?;

    let (commit_bytes, welcome_bytes, welcome_auth_bytes, newly_consumed_kp, used_invite_id) =
        match mode {
            0 => {
                let params = LeafNodeParameters::builder()
                    .with_capabilities(leaf_capabilities())
                    .with_extensions(leaf_exts)
                    .build();
                let bundle = iso_group
                    .commit_builder()
                    .consume_proposal_store(false)
                    .force_self_update(true)
                    .leaf_node_parameters(params)
                    .load_psks(isolated.storage())
                    .map_err(|_| ERR_OPENMLS)?
                    .build(isolated.rand(), isolated.crypto(), &signer, |_| true)
                    .map_err(|_| ERR_OPENMLS)?
                    .stage_commit(&isolated)
                    .map_err(|_| ERR_OPENMLS)?;
                let commit_bytes = bundle
                    .into_commit()
                    .tls_serialize_detached()
                    .map_err(|_| ERR_OPENMLS)?;
                (commit_bytes, Vec::new(), Vec::new(), None, None)
            }
            1 => {
                apply_proposals_isolated(&isolated, &mut iso_group, &proposals)?;
                let removed_leaves: HashSet<u32> = iso_group
                    .pending_proposals()
                    .filter_map(|qp| match qp.proposal() {
                        Proposal::Remove(rem) => Some(rem.removed().u32()),
                        _ => None,
                    })
                    .collect();
                let has_remove = !removed_leaves.is_empty();

                // Enforce local policy on all surviving leaves (allows rekeying out a revoked
                // peer leaf via Remove, while still blocking any unresolved policy violation!).
                let surviving_blocked = local_report
                    .pending_removal_leaves
                    .iter()
                    .any(|idx| !removed_leaves.contains(idx))
                    || local_report
                        .pin_violations
                        .iter()
                        .any(|(idx, _)| !removed_leaves.contains(idx))
                    || local_report
                        .expired_binding_leaves
                        .iter()
                        .any(|idx| !removed_leaves.contains(idx))
                    || local_report
                        .expired_list_leaves
                        .iter()
                        .any(|idx| !removed_leaves.contains(idx))
                    || local_report
                        .equivocation_leaves
                        .iter()
                        .any(|idx| !removed_leaves.contains(idx));
                if surviving_blocked {
                    return Err(ERR_POLICY_VIOLATION);
                }

                let next_exts_opt = if has_remove {
                    let cur_ctx = iso_group.public_group().group_context();
                    let cur_policy = MpRoomPolicyExtV1::from_group_context(cur_ctx)
                        .map_err(|e| map_mls_err(&e))?;
                    let next_policy = cur_policy
                        .with_bumped_invite_epoch()
                        .map_err(|e| map_mls_err(&e))?;
                    let mut next_exts = cur_ctx.extensions().clone();
                    next_exts
                        .add_or_replace(next_policy.to_extension().map_err(|e| map_mls_err(&e))?)
                        .map_err(|_| ERR_OPENMLS)?;
                    Some(next_exts)
                } else {
                    None
                };

                let params = LeafNodeParameters::builder()
                    .with_capabilities(leaf_capabilities())
                    .with_extensions(leaf_exts)
                    .build();

                let mut builder = iso_group
                    .commit_builder()
                    .consume_proposal_store(true)
                    .force_self_update(true)
                    .leaf_node_parameters(params);

                if let Some(next_exts) = next_exts_opt {
                    builder = builder
                        .propose_group_context_extensions(next_exts)
                        .map_err(|_| ERR_OPENMLS)?;
                }

                let bundle = builder
                    .load_psks(isolated.storage())
                    .map_err(|_| ERR_OPENMLS)?
                    .build(isolated.rand(), isolated.crypto(), &signer, |qp| {
                        !matches!(qp.proposal(), Proposal::Add(_))
                    })
                    .map_err(|_| ERR_OPENMLS)?
                    .stage_commit(&isolated)
                    .map_err(|_| ERR_OPENMLS)?;
                let commit_bytes = bundle
                    .into_commit()
                    .tls_serialize_detached()
                    .map_err(|_| ERR_OPENMLS)?;
                (commit_bytes, Vec::new(), Vec::new(), None, None)
            }
            2 => {
                let (kp_bytes, invite_id, invite_epoch, expires_at_s, mac_key, join_proof) =
                    add_params.ok_or(ERR_INVALID_INPUT)?;
                let inv_entry = meta_ro
                    .active_invites
                    .iter()
                    .find(|e| e.record.invite_id == invite_id)
                    .ok_or(ERR_INVALID_INVITE)?;
                let inv_rec = &inv_entry.record;
                if now_s >= inv_rec.expires_at_s || inv_entry.uses_seen >= inv_rec.max_uses {
                    return Err(ERR_INVALID_INVITE);
                }
                if inv_rec.inviter_root_pk != identity.cred.binding.body.root_pubkey {
                    return Err(ERR_CREDENTIAL_INVALID);
                }
                if invite_epoch != inv_rec.invite_epoch
                    || expires_at_s != inv_rec.expires_at_s
                    || !ct_eq_bytes(&mac_key, &inv_rec.member_join_mac_key)
                {
                    return Err(ERR_INVALID_INVITE);
                }

                let policy = MpRoomPolicyExtV1::from_group_context(
                    iso_group.public_group().group_context(),
                )
                .map_err(|e| map_mls_err(&e))?;
                if inv_rec.invite_epoch != policy.invite_epoch {
                    return Err(ERR_INVALID_INVITE);
                }

                let kp_msg = MlsMessageIn::tls_deserialize_exact_bytes(kp_bytes)
                    .map_err(|_| ERR_OPENMLS)?;
                let kp_in: KeyPackageIn = match kp_msg.extract() {
                    MlsMessageBodyIn::KeyPackage(kp) => kp,
                    _ => return Err(ERR_POLICY_VIOLATION),
                };
                let kp = kp_in
                    .validate(isolated.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| ERR_OPENMLS)?;
                let kp_ref: [u8; 32] = kp
                    .hash_ref(isolated.crypto())
                    .map_err(|_| ERR_OPENMLS)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ERR_OPENMLS)?;

                if meta_ro.consumed_kp_refs.iter().any(|&(k, _)| k == kp_ref) {
                    return Err(ERR_POLICY_VIOLATION);
                }

                let (joiner_cred, _joiner_list) = validate_key_package_admission(
                    &kp,
                    now_s,
                    &policy,
                    Some(&pin_store),
                    Some(&dl_tracker),
                )
                .map_err(|e| map_mls_err(&e))?;

                verify_join_proof(
                    &inv_rec.member_join_mac_key,
                    &meta_ro.group_id,
                    invite_id,
                    inv_rec.invite_epoch,
                    inv_rec.expires_at_s,
                    joiner_cred.binding.body.account_id,
                    joiner_cred.binding.body.device_id,
                    &kp_ref,
                    &join_proof,
                )
                .map_err(|e| map_mls_err(&e))?;

                let params = LeafNodeParameters::builder()
                    .with_capabilities(leaf_capabilities())
                    .with_extensions(leaf_exts)
                    .build();
                let bundle = iso_group
                    .commit_builder()
                    .consume_proposal_store(false)
                    .propose_adds([kp])
                    .force_self_update(true)
                    .leaf_node_parameters(params)
                    .load_psks(isolated.storage())
                    .map_err(|_| ERR_OPENMLS)?
                    .use_ratchet_tree_extension(true)
                    .build(isolated.rand(), isolated.crypto(), &signer, |_| true)
                    .map_err(|_| ERR_OPENMLS)?
                    .stage_commit(&isolated)
                    .map_err(|_| ERR_OPENMLS)?;

                let (commit_msg, welcome_opt, gi_opt) = bundle.into_contents();
                let welcome = welcome_opt.ok_or(ERR_OPENMLS)?;
                let gi = gi_opt.ok_or(ERR_OPENMLS)?;
                let commit_bytes = commit_msg
                    .tls_serialize_detached()
                    .map_err(|_| ERR_OPENMLS)?;
                let welcome_msg = MlsMessageOut::from_welcome(welcome, ProtocolVersion::Mls10);
                let welcome_bytes = welcome_msg
                    .tls_serialize_detached()
                    .map_err(|_| ERR_OPENMLS)?;

                let tree_hash: [u8; 32] = gi
                    .group_context()
                    .tree_hash()
                    .try_into()
                    .map_err(|_| ERR_OPENMLS)?;
                let conf_tag =
                    extract_commit_confirmation_tag(&commit_bytes).map_err(|e| map_mls_err(&e))?;
                let welcome_auth = WelcomeAuthV1::new(
                    &inv_rec.member_join_mac_key,
                    meta_ro.group_id,
                    gi.group_context().epoch().as_u64(),
                    invite_id,
                    inv_rec.invite_epoch,
                    kp_ref,
                    tree_hash,
                    conf_tag,
                )
                .map_err(|e| map_mls_err(&e))?;
                let welcome_auth_bytes = welcome_auth
                    .encode()
                    .map_err(|e| map_mls_err(&e))?
                    .to_vec();
                (
                    commit_bytes,
                    welcome_bytes,
                    welcome_auth_bytes,
                    Some(kp_ref),
                    Some(invite_id),
                )
            }
            _ => return Err(ERR_INVALID_INPUT),
        };

    snap.provider
        .commit_from_isolated(isolated)
        .map_err(|_| ERR_STORAGE)?;
    let meta = snap.group_meta.as_mut().ok_or(ERR_NO_ACTIVE_GROUP)?;
    meta.pending_commit_sha256 = Some(sha256(&commit_bytes));
    meta.pending_consumed_kp_ref = newly_consumed_kp;
    if let Some(inv_id) = used_invite_id
        && let Some(entry) = meta
            .active_invites
            .iter_mut()
            .find(|e| e.record.invite_id == inv_id)
    {
        entry.uses_seen = entry.uses_seen.saturating_add(1);
    }

    let next_snap = snap.encode()?;
    let mut w = BinWriter::with_capacity(
        next_snap.len() + commit_bytes.len() + welcome_bytes.len() + welcome_auth_bytes.len() + 32,
    );
    w.push_bytes_u32(&next_snap)?;
    w.push_bytes_u32(&commit_bytes)?;
    w.push_bytes_u32(&welcome_bytes)?;
    w.push_bytes_u32(&welcome_auth_bytes)?;
    Ok(w.finish())
}

/// 9. `mp_mls_web_prune_past_epochs`
///
/// Invoked by the `SharedWorker` 30-second wall-clock timer (plus startup) with explicit `now_s`
/// to enforce deterministic `120 s` `PastEpochDeletion` even when a room is idle (Spec v3.1 §7.2).
///
/// Input:
///   `snapshot(u32_bytes) || now_s(u64 BE)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes)`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_prune_past_epochs(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match prune_past_epochs_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn prune_past_epochs_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let now_s = r.u64_be().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    if snap.group_meta.is_some() {
        let isolated = snap.provider.fork_isolated().map_err(|_| ERR_STORAGE)?;
        let (mut iso_group, _) = snap.load_group(&isolated)?;
        let mut retired = snap
            .group_meta
            .as_ref()
            .map(|m| m.epoch_retired_at_s.clone())
            .unwrap_or_default();
        apply_epoch_pruning(&mut iso_group, &isolated, &mut retired, now_s)?;
        snap.provider
            .commit_from_isolated(isolated)
            .map_err(|_| ERR_STORAGE)?;
        if let Some(meta) = snap.group_meta.as_mut() {
            meta.epoch_retired_at_s = retired;
        }
    }
    let next_snap = snap.encode()?;
    let mut w = BinWriter::with_capacity(next_snap.len() + 4);
    w.push_bytes_u32(&next_snap)?;
    Ok(w.finish())
}

/// 10. `mp_mls_web_sign_handoff_pop`
///
/// Signs the `room.multiplayer.tech` 60-second login handoff Proof-of-Possession using the
/// device's Ed25519 signing key held strictly inside the snapshot (`mp-room-handoff-pop-v1:`).
///
/// Input:
///   `snapshot(u32_bytes) || challenge_bytes(u32_bytes)`
/// Output (on 0 = OK):
///   `mls_sig_pubkey[32] || signature[64]`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_sign_handoff_pop(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match sign_handoff_pop_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn sign_handoff_pop_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    let challenge = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() || challenge.is_empty() || challenge.len() > 2048 {
        return Err(ERR_INVALID_INPUT);
    }

    let snap = BrowserSnapshot::decode(snap_raw)?;
    let sk = SigningKey::from_bytes(&snap.device_sk);
    let pk = sk.verifying_key().to_bytes();
    let mut msg = Vec::with_capacity(23 + challenge.len());
    msg.extend_from_slice(b"mp-room-handoff-pop-v1:");
    msg.extend_from_slice(challenge);
    let sig = sign_ed25519(&sk, &msg);

    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&pk);
    out.extend_from_slice(&sig);
    Ok(out)
}

/// 11. `mp_mls_web_mark_clone_suspected`
///
/// Persists `cloned_suspected = true` into the active group snapshot so tab reload cannot
/// unblock outbound sends after clone detection (`ERR_CLONE_SUSPECTED`).
///
/// Input:
///   `snapshot(u32_bytes)`
/// Output (on 0 = OK):
///   `new_snapshot(u32_bytes) || room_status_fields`
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mp_mls_web_mark_clone_suspected(ptr: *const u8, len: usize) -> u32 {
    clear_result();
    let Some(bytes) = (unsafe { read_input(ptr, len) }) else {
        return ERR_INVALID_INPUT;
    };
    match mark_clone_suspected_impl(bytes) {
        Ok(out) => {
            set_result(out);
            ERR_OK
        }
        Err(code) => code,
    }
}

fn mark_clone_suspected_impl(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut r = BinReader::new(bytes);
    let snap_raw = r.bytes_u32().ok_or(ERR_INVALID_INPUT)?;
    if !r.is_eof() {
        return Err(ERR_INVALID_INPUT);
    }

    let mut snap = BrowserSnapshot::decode(snap_raw)?;
    {
        let meta = snap.group_meta.as_mut().ok_or(ERR_NO_ACTIVE_GROUP)?;
        meta.cloned_suspected = true;
    }
    let (group, meta_ref) = snap.load_group(&snap.provider)?;
    let leaves =
        extract_public_group_leaves(group.public_group()).map_err(|e| map_mls_err(&e))?;
    let pin_store = build_pin_store(&meta_ref.pins)?;
    let dl_tracker = build_device_list_tracker(&meta_ref.device_lists, &pin_store)?;
    let has_pending_removals = !evaluate_local_policy(&leaves, &pin_store, &dl_tracker, None)
        .pending_removal_leaves
        .is_empty();

    let next_snap = snap.encode()?;
    let meta_ref = snap.group_meta.as_ref().ok_or(ERR_NO_ACTIVE_GROUP)?;
    let mut w = BinWriter::with_capacity(next_snap.len() + 128);
    w.push_bytes_u32(&next_snap)?;
    write_room_status_fields(&mut w, &group, meta_ref, has_pending_removals)?;
    Ok(w.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp_mls::{
        ActiveDeviceEntryV1, ClientClass, InviteRecordV1, MpMlsClient, MpMlsDeviceBindingBodyV1,
        MpMlsDeviceBindingV1,
    };

    fn make_identity_parts(
        account_id: u64,
        device_id: u64,
        client_class: ClientClass,
        custody_mode: CustodyMode,
        agent_capable: bool,
        root_sk: &SigningKey,
        device_sk: &SigningKey,
    ) -> (MpMlsLeafCredV1, AccountDeviceListV1) {
        let dl = AccountDeviceListV1::sign(
            account_id,
            1,
            1,
            1_700_000_000,
            1_700_500_000,
            vec![ActiveDeviceEntryV1 {
                device_id,
                device_gen: 1,
                mls_sig_pubkey: device_sk.verifying_key().to_bytes(),
            }],
            root_sk,
        )
        .expect("sign device list");
        let list_hash = dl.list_hash().expect("list hash");
        let body = MpMlsDeviceBindingBodyV1 {
            version: 1,
            account_id,
            root_gen: 1,
            device_id,
            device_gen: 1,
            client_class,
            agent_capable,
            custody_mode,
            iat_s: 1_700_000_000,
            exp_s: 1_700_500_000,
            root_pubkey: root_sk.verifying_key().to_bytes(),
            mls_sig_pubkey: device_sk.verifying_key().to_bytes(),
        };
        let binding = MpMlsDeviceBindingV1::sign(body, root_sk, device_sk).expect("sign binding");
        let cred = MpMlsLeafCredV1::new(binding, 1, list_hash).expect("leaf cred");
        (cred, dl)
    }

    #[test]
    fn full_browser_wasm_v31_stateless_lifecycle_and_negative_checks() {
        let now_s = 1_700_100_000u64;
        let party_id = 42u64;
        let ds_sk = SigningKey::from_bytes(&[0x11; 32]);
        let ds_pk = ds_sk.verifying_key().to_bytes();

        // 1. Native host creates room via Spec v3.1 MpMlsClient (with 0xFF02 leaf extension)
        let host_root = SigningKey::from_bytes(&[0x21; 32]);
        let host_dev = SigningKey::from_bytes(&[0x22; 32]);
        let (host_cred, host_dl) = make_identity_parts(
            100,
            1001,
            ClientClass::Blackbird,
            CustodyMode::SelfCustody,
            false,
            &host_root,
            &host_dev,
        );
        let policy = MpRoomPolicyExtV1 {
            version: 1,
            party_id,
            e2ee_mode: 1,
            require_self_custody: false,
            allow_browser_devices: true,
            org_id: 0,
            host_account_ids: vec![100],
            banned_account_ids: vec![],
            invite_epoch: 0,
        };
        let (mut host, _gi0) = MpMlsClient::create_room(
            party_id,
            [0xaa; 8],
            &ds_pk,
            policy.clone(),
            DeviceIdentity::new(host_cred, host_dl, host_dev).expect("host id"),
        )
        .expect("create room");

        let invite_seed = [0x99; 32];
        let frag = InviteFragmentV2 {
            group_id: host.group_id(),
            invite_id: 777,
            invite_epoch: 0,
            expires_at_s: now_s + 3600,
            policy_bits: policy.policy_bits(),
            inviter_root_pk: host_root.verifying_key().to_bytes(),
            invite_seed,
        };
        let secrets = frag.derive_secrets().expect("derive secrets");
        host.register_active_invite(InviteRecordV1 {
            invite_id: 777,
            invite_epoch: 0,
            max_uses: 2,
            expires_at_s: now_s + 3600,
            inviter_root_pk: host_root.verifying_key().to_bytes(),
            member_join_mac_key: secrets.member_join_mac_key,
        });

        // 2. Browser device init_device with (cred, 0xFF02 device_list)
        let br_root = SigningKey::from_bytes(&[0x31; 32]);
        let br_seed = [0x32; 32];
        let br_dev = SigningKey::from_bytes(&br_seed);
        let (br_cred, br_dl) = make_identity_parts(
            200,
            2001,
            ClientClass::Browser,
            CustodyMode::CloudManaged,
            false,
            &br_root,
            &br_dev,
        );
        let mut init_in = BinWriter::with_capacity(600);
        init_in.push_bool(true);
        init_in.push_raw(&br_seed);
        init_in.push_bool(true);
        init_in.push_raw(&br_cred.encode().expect("enc cred"));
        init_in
            .push_bytes_u32(&br_dl.encode().expect("enc dl"))
            .expect("dl");
        let init_out = init_device_impl(&init_in.finish()).expect("init_device");
        let mut ir = BinReader::new(&init_out);
        let pk_out = ir.take_arr::<32>().expect("pk");
        assert_eq!(pk_out, br_dev.verifying_key().to_bytes());
        let snap0 = ir.bytes_u32().expect("snap0").to_vec();

        // 3. Browser prepare_join from 114-byte InviteFragmentV2
        let frag_b64 = frag.encode_b64url().expect("b64");
        let mut pj_in = BinWriter::with_capacity(snap0.len() + 256);
        pj_in.push_bytes_u32(&snap0).expect("snap0");
        pj_in.push_u64_be(party_id);
        pj_in.push_bytes_u32(frag_b64.as_bytes()).expect("frag");
        let pj_out = prepare_join_impl(&pj_in.finish()).expect("prepare_join");
        let mut pjr = BinReader::new(&pj_out);
        let snap1 = pjr.bytes_u32().expect("snap1").to_vec();
        assert_eq!(pjr.u64_be().expect("inv_id"), 777);
        assert_eq!(pjr.u64_be().expect("inv_epoch"), 0);
        let _exp = pjr.u64_be().expect("exp");
        let _pbits = pjr.u8().expect("pbits");
        let _inv_pk = pjr.take_arr::<32>().expect("inv_pk");
        let srv_tok = pjr.take_arr::<32>().expect("srv_tok");
        assert_eq!(srv_tok, secrets.server_invite_token);
        let _kp_ref = pjr.take_arr::<32>().expect("kp_ref");
        let join_proof = pjr.take_arr::<32>().expect("join_proof");
        let kp_bytes = pjr.bytes_u32().expect("kp_bytes").to_vec();

        // 4. Host commits Add + 177-byte WelcomeAuthV1
        let add_out = host
            .commit_add_member_with_invite(&kp_bytes, 777, &join_proof, now_s, false)
            .expect("host add");
        host.apply_finalized_commit(&add_out.commit_bytes, now_s)
            .expect("host finalize");

        // 5. Negative check: forged WelcomeAuth MAC leaves KeyPackage unconsumed in snap1!
        let mut bad_auth = add_out.welcome_auth;
        bad_auth.welcome_mac[0] ^= 0xff;
        let mut bad_w_in = BinWriter::with_capacity(snap1.len() + 4096);
        bad_w_in.push_bytes_u32(&snap1).expect("snap1");
        bad_w_in.push_u64_be(party_id);
        bad_w_in.push_raw(&ds_pk);
        bad_w_in.push_bytes_u32(&add_out.welcome_bytes).expect("w");
        bad_w_in
            .push_bytes_u32(&bad_auth.encode().expect("enc bad"))
            .expect("wa");
        assert_eq!(
            process_welcome_impl(&bad_w_in.finish()).unwrap_err(),
            ERR_INVALID_MAC
        );

        // 6. Valid process_welcome succeeds using the EXACT same snap1!
        let mut w_in = BinWriter::with_capacity(snap1.len() + 4096);
        w_in.push_bytes_u32(&snap1).expect("snap1");
        w_in.push_u64_be(party_id);
        w_in.push_raw(&ds_pk);
        w_in.push_bytes_u32(&add_out.welcome_bytes).expect("w");
        w_in.push_bytes_u32(&add_out.welcome_auth.encode().expect("enc wa"))
            .expect("wa");
        let w_out = process_welcome_impl(&w_in.finish()).expect("process_welcome");
        let mut wr = BinReader::new(&w_out);
        let snap2 = wr.bytes_u32().expect("snap2").to_vec();
        let _gid = wr.take_arr::<24>().expect("gid");
        assert_eq!(wr.u64_be().expect("epoch"), 1);
        assert_eq!(wr.u8().expect("tier"), 1); // Browser present -> Tier 1
        assert!(!wr.bool_strict().expect("has_agent"));
        assert!(!wr.bool_strict().expect("unconfirmed"));
        let _pending_rem = wr.bool_strict().expect("pending_rem");
        let _cloned = wr.bool_strict().expect("cloned");
        assert_eq!(wr.u32_be().expect("leaf_count"), 2);
        let auth_b32 = wr.str_u32().expect("auth_b32");
        assert_eq!(auth_b32, host.epoch_authenticator_code().expect("host code"));

        // 7. Browser encrypt_app -> Host decrypt_app (exact 512 B wire bucket!)
        let mut enc_in = BinWriter::with_capacity(snap2.len() + 72);
        enc_in.push_bytes_u32(&snap2).expect("snap2");
        enc_in.push_u8(MsgClass::DurableChat as u8);
        enc_in.push_bool(false);
        enc_in
            .push_bytes_u32(b"hello from hardened room.multiplayer.tech")
            .expect("pt");
        enc_in.push_u64_be(now_s);
        let enc_out = encrypt_app_impl(&enc_in.finish()).expect("encrypt_app");
        let mut er = BinReader::new(&enc_out);
        let snap3 = er.bytes_u32().expect("snap3").to_vec();
        assert_eq!(er.u64_be().expect("ep"), 1);
        assert_eq!(er.u64_be().expect("seq"), 0);
        assert_eq!(er.u64_be().expect("total"), 1);
        assert!(!er.bool_strict().expect("pcs"));
        let _mid = er.take_arr::<16>().expect("mid");
        let wire = er.bytes_u32().expect("wire").to_vec();
        assert_eq!(wire.len(), 512);

        let host_dec = host.decrypt_app_message(&wire).expect("host decrypt");
        assert_eq!(host_dec.body, b"hello from hardened room.multiplayer.tech");
        assert_eq!(host_dec.auth_account_id, 200);
        assert_eq!(host_dec.auth_device_id, 2001);

        // 8. Host encrypt -> Browser decrypt_app
        let host_entry = host
            .encrypt_app_message([0x7a; 16], MsgClass::DurableChat, b"welcome v3.1", now_s)
            .expect("host encrypt");
        let mut dec_in = BinWriter::with_capacity(snap3.len() + host_entry.wire_bytes.len() + 16);
        dec_in.push_bytes_u32(&snap3).expect("snap3");
        dec_in.push_bytes_u32(&host_entry.wire_bytes).expect("wire");
        let dec_out = decrypt_app_impl(&dec_in.finish()).expect("decrypt_app");
        let mut dr = BinReader::new(&dec_out);
        let snap4 = dr.bytes_u32().expect("snap4").to_vec();
        assert_eq!(dr.u64_be().expect("ep"), 1);
        assert_eq!(dr.u64_be().expect("acct"), 100);
        assert_eq!(dr.u64_be().expect("dev"), 1001);
        assert_eq!(dr.u64_be().expect("seq"), 0);
        assert_eq!(dr.u8().expect("cls"), 1);
        assert!(!dr.bool_strict().expect("dup"));
        assert_eq!(dr.u8().expect("cc"), ClientClass::Blackbird as u8);
        assert_eq!(dr.u8().expect("cm"), CustodyMode::SelfCustody as u8);
        assert!(!dr.bool_strict().expect("agent"));
        assert_eq!(dr.take_arr::<16>().expect("mid"), [0x7a; 16]);
        assert_eq!(dr.bytes_u32().expect("body"), b"welcome v3.1");

        // 9. Host self-update -> Browser stage_tentative -> finalize_commit
        let upd_commit = host.commit_self_update(None).expect("host self update");
        let mut st_in = BinWriter::with_capacity(snap4.len() + upd_commit.len() + 16);
        st_in.push_bytes_u32(&snap4).expect("snap4");
        st_in.push_u32_be(0);
        st_in.push_bytes_u32(&upd_commit).expect("commit");
        let st_out = stage_tentative_impl(&st_in.finish()).expect("stage_tentative");
        let mut sr = BinReader::new(&st_out);
        let _agid = sr.take_arr::<24>().expect("gid");
        assert_eq!(sr.u64_be().expect("p_ep"), 1);
        assert_eq!(sr.u64_be().expect("t_ep"), 2);
        let _csha = sr.take_arr::<32>().expect("csha");
        assert_eq!(sr.u64_be().expect("acct"), 200);
        assert_eq!(sr.u64_be().expect("dev"), 2001);
        assert_eq!(sr.u8().expect("status"), AckStatus::Ok as u8);
        assert!(sr.bool_strict().expect("has_hash"));

        let mut fin_in = BinWriter::with_capacity(snap4.len() + upd_commit.len() + 24);
        fin_in.push_bytes_u32(&snap4).expect("snap4");
        fin_in.push_u32_be(0);
        fin_in.push_bytes_u32(&upd_commit).expect("commit");
        fin_in.push_u64_be(now_s);
        let fin_out = finalize_commit_impl(&fin_in.finish()).expect("finalize_commit");
        let mut fr = BinReader::new(&fin_out);
        let snap5 = fr.bytes_u32().expect("snap5").to_vec();
        let _fgid = fr.take_arr::<24>().expect("gid");
        assert_eq!(fr.u64_be().expect("ep"), 2);

        // 10. Browser self-Update commit_update_or_add(mode=0) -> finalize own pending commit
        let mut cu_in = BinWriter::with_capacity(snap5.len() + 32);
        cu_in.push_bytes_u32(&snap5).expect("snap5");
        cu_in.push_u8(0);
        cu_in.push_u64_be(now_s);
        cu_in.push_u32_be(0);
        let cu_out = commit_update_or_add_impl(&cu_in.finish()).expect("commit self update");
        let mut cur = BinReader::new(&cu_out);
        let snap6 = cur.bytes_u32().expect("snap6").to_vec();
        let br_commit = cur.bytes_u32().expect("br_commit").to_vec();
        assert!(!br_commit.is_empty());

        let mut fin2_in = BinWriter::with_capacity(snap6.len() + br_commit.len() + 24);
        fin2_in.push_bytes_u32(&snap6).expect("snap6");
        fin2_in.push_u32_be(0);
        fin2_in.push_bytes_u32(&br_commit).expect("br_commit");
        fin2_in.push_u64_be(now_s + 10);
        let fin2_out = finalize_commit_impl(&fin2_in.finish()).expect("finalize own commit");
        let mut f2r = BinReader::new(&fin2_out);
        let snap7 = f2r.bytes_u32().expect("snap7").to_vec();
        let _f2gid = f2r.take_arr::<24>().expect("gid");
        assert_eq!(f2r.u64_be().expect("ep"), 3);

        // 11. Deterministic PastEpochDeletion prune at now_s + 200 (> 120s retention window)
        let mut pr_in = BinWriter::with_capacity(snap7.len() + 16);
        pr_in.push_bytes_u32(&snap7).expect("snap7");
        pr_in.push_u64_be(now_s + 200);
        let pr_out = prune_past_epochs_impl(&pr_in.finish()).expect("prune");
        assert!(!pr_out.is_empty());

        // 12. P1-8: Expired `now_s` in encrypt_app_impl blocks with ERR_POLICY_VIOLATION
        let mut exp_enc = BinWriter::with_capacity(snap7.len() + 64);
        exp_enc.push_bytes_u32(&snap7).expect("snap7");
        exp_enc.push_u8(MsgClass::DurableChat as u8);
        exp_enc.push_bool(false);
        exp_enc.push_bytes_u32(b"expired send").expect("pt");
        exp_enc.push_u64_be(1_700_600_000);
        assert_eq!(
            encrypt_app_impl(&exp_enc.finish()).unwrap_err(),
            ERR_POLICY_VIOLATION
        );

        // 13. P0-9: Forged own-leaf Commit is rejected cleanly WITHOUT ERR_CLONE_SUSPECTED,
        //     whereas an authentic cloned own-leaf Commit DOES return ERR_CLONE_SUSPECTED!
        let mut cu_clone_in = BinWriter::with_capacity(snap7.len() + 32);
        cu_clone_in.push_bytes_u32(&snap7).expect("snap7");
        cu_clone_in.push_u8(0);
        cu_clone_in.push_u64_be(now_s + 20);
        cu_clone_in.push_u32_be(0);
        let cu_clone_out = commit_update_or_add_impl(&cu_clone_in.finish()).expect("clone commit");
        let mut ccr = BinReader::new(&cu_clone_out);
        let _snap_with_pending = ccr.bytes_u32().expect("snap_pending");
        let authentic_cloned_commit = ccr.bytes_u32().expect("authentic commit").to_vec();

        let mut forged_own_commit = authentic_cloned_commit.clone();
        let flip_idx = forged_own_commit.len().saturating_sub(80);
        if let Some(b) = forged_own_commit.get_mut(flip_idx) {
            *b ^= 0xff;
        }
        let mut forged_fin = BinWriter::with_capacity(snap7.len() + forged_own_commit.len() + 24);
        forged_fin.push_bytes_u32(&snap7).expect("snap7");
        forged_fin.push_u32_be(0);
        forged_fin
            .push_bytes_u32(&forged_own_commit)
            .expect("forged");
        forged_fin.push_u64_be(now_s + 20);
        assert_eq!(
            finalize_commit_impl(&forged_fin.finish()).unwrap_err(),
            ERR_CREDENTIAL_INVALID
        );

        let mut real_clone_fin =
            BinWriter::with_capacity(snap7.len() + authentic_cloned_commit.len() + 24);
        real_clone_fin.push_bytes_u32(&snap7).expect("snap7");
        real_clone_fin.push_u32_be(0);
        real_clone_fin
            .push_bytes_u32(&authentic_cloned_commit)
            .expect("real clone");
        real_clone_fin.push_u64_be(now_s + 20);
        assert_eq!(
            finalize_commit_impl(&real_clone_fin.finish()).unwrap_err(),
            ERR_CLONE_SUSPECTED
        );

        // 14. P1-9: mark_clone_suspected persists cloned_suspected = true into snapshot!
        let mut mc_in = BinWriter::with_capacity(snap7.len() + 8);
        mc_in.push_bytes_u32(&snap7).expect("snap7");
        let mc_out = mark_clone_suspected_impl(&mc_in.finish()).expect("mark clone");
        let mut mcr = BinReader::new(&mc_out);
        let snap_cloned = mcr.bytes_u32().expect("snap_cloned").to_vec();
        let _mc_gid = mcr.take_arr::<24>().expect("gid");
        let _mc_ep = mcr.u64_be().expect("ep");
        let _mc_tier = mcr.u8().expect("tier");
        let _mc_agent = mcr.bool_strict().expect("agent");
        let _mc_unconf = mcr.bool_strict().expect("unconf");
        let _mc_prem = mcr.bool_strict().expect("prem");
        assert!(mcr.bool_strict().expect("cloned flag must be true"));

        let mut blocked_enc = BinWriter::with_capacity(snap_cloned.len() + 64);
        blocked_enc.push_bytes_u32(&snap_cloned).expect("snap_cloned");
        blocked_enc.push_u8(MsgClass::DurableChat as u8);
        blocked_enc.push_bool(false);
        blocked_enc.push_bytes_u32(b"blocked after reload").expect("pt");
        blocked_enc.push_u64_be(now_s + 25);
        assert_eq!(
            encrypt_app_impl(&blocked_enc.finish()).unwrap_err(),
            ERR_CLONE_SUSPECTED
        );

        // 15. P1-13: commit_update_or_add blocks on inviter_unconfirmed, expired policy,
        //     and validates mode == 2 against active_invites (max_uses + inviter_root_pk)!
        let mut snap_unconf = BrowserSnapshot::decode(&snap7).expect("dec snap7");
        if let Some(meta) = snap_unconf.group_meta.as_mut() {
            meta.inviter_unconfirmed = true;
        }
        let snap_unconf_bytes = snap_unconf.encode().expect("enc unconf");
        let mut cu_unconf = BinWriter::with_capacity(snap_unconf_bytes.len() + 32);
        cu_unconf.push_bytes_u32(&snap_unconf_bytes).expect("snap");
        cu_unconf.push_u8(0);
        cu_unconf.push_u64_be(now_s + 30);
        cu_unconf.push_u32_be(0);
        assert_eq!(
            commit_update_or_add_impl(&cu_unconf.finish()).unwrap_err(),
            ERR_INVITER_UNCONFIRMED
        );

        let mut cu_expired = BinWriter::with_capacity(snap7.len() + 32);
        cu_expired.push_bytes_u32(&snap7).expect("snap7");
        cu_expired.push_u8(0);
        cu_expired.push_u64_be(1_700_600_000);
        cu_expired.push_u32_be(0);
        assert_eq!(
            commit_update_or_add_impl(&cu_expired.finish()).unwrap_err(),
            ERR_POLICY_VIOLATION
        );
    }

    #[test]
    fn p1_6_p1_7_snapshot_bounds_and_pending_oob_reverify_roundtrip() {
        let root_sk = SigningKey::from_bytes(&[0x41; 32]);
        let dev_sk = SigningKey::from_bytes(&[0x42; 32]);
        let root_pk = root_sk.verifying_key().to_bytes();

        // P1-7: pending_oob_reverify MUST survive build_pin_store restoration!
        let pins = vec![(500u64, root_pk, 2u32, CustodyMode::SelfCustody as u8, false, true)];
        let store = build_pin_store(&pins).expect("build_pin_store");
        let restored = store.get(500).expect("restored pin");
        assert!(restored.pending_oob_reverify);
        assert!(!restored.verified_oob);

        // P1-6: >256 device-list updates for same account deduplicate cleanly; >256 pins prune departed!
        let mut active = HashSet::new();
        active.insert(100u64);
        let mut dls: Vec<Vec<u8>> = Vec::new();
        for ver in 1u64..=300u64 {
            let dl = AccountDeviceListV1::sign(
                100,
                1,
                ver,
                1_700_000_000,
                1_700_500_000,
                vec![ActiveDeviceEntryV1 {
                    device_id: 1001,
                    device_gen: 1,
                    mls_sig_pubkey: dev_sk.verifying_key().to_bytes(),
                }],
                &root_sk,
            )
            .expect("sign dl");
            let enc = dl.encode().expect("enc dl");
            upsert_device_list_bounded(&mut dls, 100, enc, &active);
        }
        assert_eq!(dls.len(), 1);
        let latest = AccountDeviceListV1::decode(dls.first().expect("one dl")).expect("dec");
        assert_eq!(latest.list_version, 300);

        let mut pin_vec = Vec::new();
        for acct in 1u64..=300u64 {
            upsert_pin_bounded(
                &mut pin_vec,
                (acct, root_pk, 1, CustodyMode::CloudManaged as u8, false, false),
                &active,
            );
        }
        assert_eq!(pin_vec.len(), MAX_SNAPSHOT_PINS);
        assert!(pin_vec.iter().any(|(a, _, _, _, _, _)| *a == 100));
    }

    #[test]
    fn p1_13_mode2_validates_active_invites_max_uses_and_inviter_root_pk() {
        let now_s = 1_700_100_000u64;
        let party_id = 42u64;
        let ds_sk = SigningKey::from_bytes(&[0x51; 32]);
        let ds_pk = ds_sk.verifying_key().to_bytes();

        let host_root = SigningKey::from_bytes(&[0x61; 32]);
        let host_dev = SigningKey::from_bytes(&[0x62; 32]);
        let (host_cred, host_dl) = make_identity_parts(
            100,
            1001,
            ClientClass::Blackbird,
            CustodyMode::SelfCustody,
            false,
            &host_root,
            &host_dev,
        );
        let policy = MpRoomPolicyExtV1 {
            version: 1,
            party_id,
            e2ee_mode: 1,
            require_self_custody: false,
            allow_browser_devices: true,
            org_id: 0,
            host_account_ids: vec![100],
            banned_account_ids: vec![],
            invite_epoch: 0,
        };
        let (mut host, _gi0) = MpMlsClient::create_room(
            party_id,
            [0xbb; 8],
            &ds_pk,
            policy.clone(),
            DeviceIdentity::new(host_cred, host_dl, host_dev).expect("host id"),
        )
        .expect("create room");

        let frag = InviteFragmentV2 {
            group_id: host.group_id(),
            invite_id: 1,
            invite_epoch: 0,
            expires_at_s: now_s + 3600,
            policy_bits: policy.policy_bits(),
            inviter_root_pk: host_root.verifying_key().to_bytes(),
            invite_seed: [0x66; 32],
        };
        let secrets = frag.derive_secrets().expect("sec");
        host.register_active_invite(InviteRecordV1 {
            invite_id: 1,
            invite_epoch: 0,
            max_uses: 2,
            expires_at_s: now_s + 3600,
            inviter_root_pk: host_root.verifying_key().to_bytes(),
            member_join_mac_key: secrets.member_join_mac_key,
        });

        // Browser joins room first
        let br_root = SigningKey::from_bytes(&[0x71; 32]);
        let br_seed = [0x72; 32];
        let br_dev = SigningKey::from_bytes(&br_seed);
        let (br_cred, br_dl) = make_identity_parts(
            200,
            2001,
            ClientClass::Browser,
            CustodyMode::CloudManaged,
            false,
            &br_root,
            &br_dev,
        );
        let mut init_in = BinWriter::with_capacity(600);
        init_in.push_bool(true);
        init_in.push_raw(&br_seed);
        init_in.push_bool(true);
        init_in.push_raw(&br_cred.encode().expect("enc cred"));
        init_in.push_bytes_u32(&br_dl.encode().expect("enc dl")).expect("dl");
        let init_out = init_device_impl(&init_in.finish()).expect("init");
        let mut ir = BinReader::new(&init_out);
        let _ = ir.take_arr::<32>().expect("pk");
        let snap0 = ir.bytes_u32().expect("snap0").to_vec();

        let mut pj_in = BinWriter::with_capacity(snap0.len() + 256);
        pj_in.push_bytes_u32(&snap0).expect("snap0");
        pj_in.push_u64_be(party_id);
        pj_in
            .push_bytes_u32(frag.encode_b64url().expect("b64").as_bytes())
            .expect("frag");
        let pj_out = prepare_join_impl(&pj_in.finish()).expect("pj");
        let mut pjr = BinReader::new(&pj_out);
        let snap1 = pjr.bytes_u32().expect("snap1").to_vec();
        let _ = pjr.u64_be();
        let _ = pjr.u64_be();
        let _ = pjr.u64_be();
        let _ = pjr.u8();
        let _ = pjr.take_arr::<32>();
        let _ = pjr.take_arr::<32>();
        let _ = pjr.take_arr::<32>();
        let jp1 = pjr.take_arr::<32>().expect("jp");
        let kp1 = pjr.bytes_u32().expect("kp").to_vec();

        let add1 = host
            .commit_add_member_with_invite(&kp1, 1, &jp1, now_s, false)
            .expect("host add");
        host.apply_finalized_commit(&add1.commit_bytes, now_s)
            .expect("host fin");
        let mut w_in = BinWriter::with_capacity(snap1.len() + 4096);
        w_in.push_bytes_u32(&snap1).expect("snap1");
        w_in.push_u64_be(party_id);
        w_in.push_raw(&ds_pk);
        w_in.push_bytes_u32(&add1.welcome_bytes).expect("w");
        w_in.push_bytes_u32(&add1.welcome_auth.encode().expect("wa"))
            .expect("wa");
        let w_out = process_welcome_impl(&w_in.finish()).expect("welcome");
        let mut wr = BinReader::new(&w_out);
        let snap2 = wr.bytes_u32().expect("snap2").to_vec();

        // Carol prepares a KeyPackage + join_proof for invite_id = 55
        let carol_root = SigningKey::from_bytes(&[0x81; 32]);
        let carol_dev = SigningKey::from_bytes(&[0x82; 32]);
        let (carol_cred, carol_dl) = make_identity_parts(
            300,
            3001,
            ClientClass::Browser,
            CustodyMode::CloudManaged,
            false,
            &carol_root,
            &carol_dev,
        );
        let carol_id = DeviceIdentity::new(carol_cred, carol_dl, carol_dev).expect("carol");
        let carol_prov = MpCryptoProvider::new();
        let (carol_kp, carol_kp_ref) =
            generate_single_use_key_package(&carol_id, &carol_prov).expect("carol kp");
        let mac_key = [0x55; 32];
        let carol_jp = compute_join_proof(
            &mac_key,
            &host.group_id(),
            55,
            0,
            now_s + 3600,
            300,
            3001,
            &carol_kp_ref,
        )
        .expect("carol jp");

        let build_mode2 = |snap_bytes: &[u8]| {
            let mut w = BinWriter::with_capacity(snap_bytes.len() + carol_kp.len() + 128);
            w.push_bytes_u32(snap_bytes).expect("snap");
            w.push_u8(2);
            w.push_u64_be(now_s + 5);
            w.push_u32_be(0);
            w.push_bytes_u32(&carol_kp).expect("kp");
            w.push_u64_be(55);
            w.push_u64_be(0);
            w.push_u64_be(now_s + 3600);
            w.push_raw(&mac_key);
            w.push_raw(&carol_jp);
            w.finish()
        };

        // Unregistered invite MUST fail with ERR_INVALID_INVITE
        assert_eq!(
            commit_update_or_add_impl(&build_mode2(&snap2)).unwrap_err(),
            ERR_INVALID_INVITE
        );

        // Wrong inviter_root_pk MUST fail with ERR_CREDENTIAL_INVALID
        let mut snap_wrong_inviter = BrowserSnapshot::decode(&snap2).expect("dec");
        if let Some(meta) = snap_wrong_inviter.group_meta.as_mut() {
            meta.active_invites.push(ActiveInviteEntry {
                record: InviteRecordV1 {
                    invite_id: 55,
                    invite_epoch: 0,
                    max_uses: 1,
                    expires_at_s: now_s + 3600,
                    inviter_root_pk: host_root.verifying_key().to_bytes(),
                    member_join_mac_key: mac_key,
                },
                uses_seen: 0,
            });
        }
        assert_eq!(
            commit_update_or_add_impl(&build_mode2(&snap_wrong_inviter.encode().expect("enc")))
                .unwrap_err(),
            ERR_CREDENTIAL_INVALID
        );

        // Matching active invite with max_uses=1 succeeds once and increments uses_seen to 1,
        // blocking a second attempt with ERR_INVALID_INVITE!
        let mut snap_valid_inv = BrowserSnapshot::decode(&snap2).expect("dec");
        if let Some(meta) = snap_valid_inv.group_meta.as_mut() {
            meta.active_invites.push(ActiveInviteEntry {
                record: InviteRecordV1 {
                    invite_id: 55,
                    invite_epoch: 0,
                    max_uses: 1,
                    expires_at_s: now_s + 3600,
                    inviter_root_pk: br_root.verifying_key().to_bytes(),
                    member_join_mac_key: mac_key,
                },
                uses_seen: 0,
            });
        }
        let add_out = commit_update_or_add_impl(&build_mode2(
            &snap_valid_inv.encode().expect("enc"),
        ))
        .expect("valid registered invite add");
        let mut ar = BinReader::new(&add_out);
        let snap_after_add = ar.bytes_u32().expect("snap_after_add").to_vec();
        let decoded_after = BrowserSnapshot::decode(&snap_after_add).expect("dec after");
        assert_eq!(
            decoded_after
                .group_meta
                .as_ref()
                .and_then(|m| m.active_invites.first())
                .map(|e| e.uses_seen),
            Some(1)
        );
        // Second call with exhausted max_uses=1 MUST fail with ERR_INVALID_INVITE!
        assert_eq!(
            commit_update_or_add_impl(&build_mode2(&snap_after_add)).unwrap_err(),
            ERR_INVALID_INVITE
        );
    }
}

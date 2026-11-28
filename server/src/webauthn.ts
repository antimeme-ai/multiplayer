/**
 * Zero-dependency, standards-strict W3C WebAuthn L2/L3 verifier using native WebCrypto.
 *
 * Supported COSE algorithms:
 * - ES256 (alg = -7): ECDSA over P-256 (secp256r1) with SHA-256
 * - EdDSA (alg = -8): Ed25519
 *
 * Security invariants enforced:
 * - Exact `clientDataJSON.type`, exact single-use `challenge`, exact `origin`, `crossOrigin !== true`.
 * - Exact `rpIdHash === SHA-256(expectedRpId)` (constant-time comparison).
 * - Mandatory User Present (`UP`, 0x01) AND User Verified (`UV`, 0x04) flags on BOTH
 *   registration and authentication (plus `AT`, 0x40 on registration).
 * - Strict definite-length CBOR parsing (no indefinite lengths, max depth 16, no trailing bytes).
 * - Strict ASN.1 DER ECDSA signature parser -> raw 64-byte `r || s` for WebCrypto P-256.
 * - Curve point / public key validated via WebCrypto `importKey` before persistence.
 * - Sign counter monotonicity enforced whenever stored or incoming counter is non-zero
 *   (compatible with synced passkeys reporting signCount == 0 per WebAuthn L3).
 */

import { base64UrlToBytes, bytesEqual, sha256 } from "./binary";

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_EDDSA = -8;

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// P-256 curve order n (big-endian bytes) for strict ECDSA scalar range validation
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

// ---------------------------------------------------------------------------
// Minimal Strict Definite-Length CBOR Decoder
// ---------------------------------------------------------------------------

type CborValue =
  | number
  | string
  | Uint8Array
  | boolean
  | null
  | CborValue[]
  | Map<string | number, CborValue>;

interface CborDecodeState {
  bytes: Uint8Array;
  offset: number;
}

function readCborArg(st: CborDecodeState, ai: number): number | null {
  if (ai < 24) return ai;
  if (ai === 24) {
    if (st.offset + 1 > st.bytes.byteLength) return null;
    return st.bytes[st.offset++]!;
  }
  if (ai === 25) {
    if (st.offset + 2 > st.bytes.byteLength) return null;
    const v = (st.bytes[st.offset]! << 8) | st.bytes[st.offset + 1]!;
    st.offset += 2;
    return v;
  }
  if (ai === 26) {
    if (st.offset + 4 > st.bytes.byteLength) return null;
    const dv = new DataView(st.bytes.buffer, st.bytes.byteOffset + st.offset, 4);
    st.offset += 4;
    return dv.getUint32(0, false);
  }
  // Reject 64-bit args and indefinite lengths (ai === 31) in WebAuthn attestation/COSE_Key
  return null;
}

function decodeCborValue(st: CborDecodeState, depth: number): CborValue | undefined {
  if (depth > 16 || st.offset >= st.bytes.byteLength) return undefined;
  const first = st.bytes[st.offset++]!;
  const major = first >> 5;
  const ai = first & 0x1f;

  if (major === 0) {
    const n = readCborArg(st, ai);
    return n === null ? undefined : n;
  }
  if (major === 1) {
    const n = readCborArg(st, ai);
    return n === null ? undefined : -1 - n;
  }
  if (major === 2) {
    const len = readCborArg(st, ai);
    if (len === null || st.offset + len > st.bytes.byteLength) return undefined;
    const slice = st.bytes.slice(st.offset, st.offset + len);
    st.offset += len;
    return slice;
  }
  if (major === 3) {
    const len = readCborArg(st, ai);
    if (len === null || st.offset + len > st.bytes.byteLength) return undefined;
    const slice = st.bytes.subarray(st.offset, st.offset + len);
    st.offset += len;
    try {
      return dec.decode(slice);
    } catch {
      return undefined;
    }
  }
  if (major === 4) {
    const len = readCborArg(st, ai);
    if (len === null || len > 128) return undefined;
    const arr: CborValue[] = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCborValue(st, depth + 1);
      if (item === undefined) return undefined;
      arr.push(item);
    }
    return arr;
  }
  if (major === 5) {
    const len = readCborArg(st, ai);
    if (len === null || len > 128) return undefined;
    const map = new Map<string | number, CborValue>();
    for (let i = 0; i < len; i++) {
      const k = decodeCborValue(st, depth + 1);
      if (typeof k !== "string" && typeof k !== "number") return undefined;
      if (map.has(k)) return undefined; // reject duplicate keys
      const v = decodeCborValue(st, depth + 1);
      if (v === undefined) return undefined;
      map.set(k, v);
    }
    return map;
  }
  if (major === 7) {
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22) return null;
    return undefined;
  }
  return undefined;
}

function decodeCborExact(bytes: Uint8Array): CborValue | null {
  const st: CborDecodeState = { bytes, offset: 0 };
  const val = decodeCborValue(st, 0);
  if (val === undefined || st.offset !== bytes.byteLength) return null;
  return val;
}

function decodeCborPrefix(bytes: Uint8Array): { value: CborValue; consumed: number } | null {
  const st: CborDecodeState = { bytes, offset: 0 };
  const val = decodeCborValue(st, 0);
  if (val === undefined) return null;
  return { value: val, consumed: st.offset };
}

// ---------------------------------------------------------------------------
// Strict ASN.1 DER ECDSA P-256 -> Raw 64-byte (r || s) Converter
// ---------------------------------------------------------------------------

function bytesToBigInt(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < b.byteLength; i++) {
    v = (v << 8n) | BigInt(b[i]!);
  }
  return v;
}

function readDerIntTo32(bytes: Uint8Array, offset: number): { scalar: Uint8Array; next: number } | null {
  if (offset + 2 > bytes.byteLength || bytes[offset] !== 0x02) return null;
  const len = bytes[offset + 1]!;
  if (len === 0 || len > 33 || offset + 2 + len > bytes.byteLength) return null;
  const raw = bytes.subarray(offset + 2, offset + 2 + len);
  // Reject negative integers (high bit set) and non-minimal leading zeros
  if ((raw[0]! & 0x80) !== 0) return null;
  if (len > 1 && raw[0] === 0x00 && (raw[1]! & 0x80) === 0) return null;
  const stripped = raw[0] === 0x00 ? raw.subarray(1) : raw;
  if (stripped.byteLength === 0 || stripped.byteLength > 32) return null;
  const val = bytesToBigInt(stripped);
  if (val <= 0n || val >= P256_ORDER) return null;
  const out = new Uint8Array(32);
  out.set(stripped, 32 - stripped.byteLength);
  return { scalar: out, next: offset + 2 + len };
}

export function derEcdsaToP256Raw(der: Uint8Array): Uint8Array | null {
  if (der.byteLength < 8 || der.byteLength > 72 || der[0] !== 0x30) return null;
  const seqLen = der[1]!;
  if ((seqLen & 0x80) !== 0 || seqLen + 2 !== der.byteLength) return null;
  const r = readDerIntTo32(der, 2);
  if (!r) return null;
  const s = readDerIntTo32(der, r.next);
  if (!s || s.next !== der.byteLength) return null;
  const out = new Uint8Array(64);
  out.set(r.scalar, 0);
  out.set(s.scalar, 32);
  return out;
}

// ---------------------------------------------------------------------------
// Shared ClientDataJSON Validation
// ---------------------------------------------------------------------------

function verifyClientDataJson(
  clientDataBytes: Uint8Array,
  expectedType: "webauthn.create" | "webauthn.get",
  expectedChallenge: string,
  expectedOrigin: string,
): { ok: true } | { ok: false; error: string } {
  if (clientDataBytes.byteLength === 0 || clientDataBytes.byteLength > 4096) {
    return { ok: false, error: "invalid_client_data" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(dec.decode(clientDataBytes));
  } catch {
    return { ok: false, error: "invalid_client_data" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "invalid_client_data" };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.type !== expectedType) return { ok: false, error: "invalid_client_data_type" };
  if (typeof obj.challenge !== "string" || obj.challenge !== expectedChallenge) {
    return { ok: false, error: "challenge_mismatch" };
  }
  if (typeof obj.origin !== "string" || obj.origin !== expectedOrigin) {
    return { ok: false, error: "origin_mismatch" };
  }
  if (obj.crossOrigin === true) {
    return { ok: false, error: "cross_origin_forbidden" };
  }
  return { ok: true };
}

async function importWebAuthnPublicKey(alg: number, rawKey: Uint8Array): Promise<CryptoKey | null> {
  try {
    if (alg === COSE_ALG_ES256) {
      if (rawKey.byteLength !== 65 || rawKey[0] !== 0x04) return null;
      return await crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
    }
    if (alg === COSE_ALG_EDDSA) {
      if (rawKey.byteLength !== 32) return null;
      return await crypto.subtle.importKey("raw", rawKey, "Ed25519", false, ["verify"]);
    }
    return null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Registration Verification (W3C WebAuthn §7.1)
// ---------------------------------------------------------------------------

export async function verifyPasskeyRegistration(params: {
  attestationObjectB64u: string;
  clientDataJsonB64u: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
}): Promise<
  | {
      ok: true;
      credentialId: Uint8Array;
      alg: number;
      publicKeyBytes: Uint8Array;
      signCount: number;
      backedUp: boolean;
    }
  | { ok: false; error: string }
> {
  const clientDataBytes = base64UrlToBytes(params.clientDataJsonB64u);
  const attBytes = base64UrlToBytes(params.attestationObjectB64u);
  if (!clientDataBytes || !attBytes || attBytes.byteLength > 8192) {
    return { ok: false, error: "invalid_encoding" };
  }

  const cdCheck = verifyClientDataJson(
    clientDataBytes,
    "webauthn.create",
    params.expectedChallenge,
    params.expectedOrigin,
  );
  if (!cdCheck.ok) return cdCheck;

  const attCbor = decodeCborExact(attBytes);
  if (!(attCbor instanceof Map)) {
    return { ok: false, error: "invalid_attestation" };
  }
  const authData = attCbor.get("authData");
  if (!(authData instanceof Uint8Array) || authData.byteLength < 55) {
    return { ok: false, error: "invalid_auth_data" };
  }

  const expectedRpHash = await sha256(enc.encode(params.expectedRpId));
  if (!bytesEqual(authData.subarray(0, 32), expectedRpHash)) {
    return { ok: false, error: "rpid_mismatch" };
  }

  const flags = authData[32]!;
  const up = (flags & 0x01) !== 0;
  const uv = (flags & 0x04) !== 0;
  const bs = (flags & 0x10) !== 0; // Backup State (BS)
  const at = (flags & 0x40) !== 0; // Attested Credential Data included
  if (!up || !uv || !at) {
    return { ok: false, error: "user_verification_required" };
  }

  const dv = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const signCount = dv.getUint32(33, false);
  // Bytes 37..53 = AAGUID (16 bytes), bytes 53..55 = credentialIdLength (u16 BE)
  const credIdLen = dv.getUint16(53, false);
  if (credIdLen < 16 || credIdLen > 1023 || 55 + credIdLen >= authData.byteLength) {
    return { ok: false, error: "invalid_credential_id" };
  }
  const credentialId = authData.slice(55, 55 + credIdLen);

  // Parse COSE_Key immediately following credentialId (allow optional WebAuthn extensions after key if ED flag set)
  const coseSlice = authData.subarray(55 + credIdLen);
  const decodedKey = decodeCborPrefix(coseSlice);
  if (!decodedKey || !(decodedKey.value instanceof Map)) {
    return { ok: false, error: "invalid_cose_key" };
  }
  const hasExtensions = (flags & 0x80) !== 0;
  if (!hasExtensions && decodedKey.consumed !== coseSlice.byteLength) {
    return { ok: false, error: "trailing_auth_data" };
  }

  const keyMap = decodedKey.value;
  const kty = keyMap.get(1);
  const alg = keyMap.get(3);
  const crv = keyMap.get(-1);
  const x = keyMap.get(-2);

  let publicKeyBytes: Uint8Array;
  if (kty === 2 && alg === COSE_ALG_ES256 && crv === 1) {
    const y = keyMap.get(-3);
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.byteLength !== 32 || y.byteLength !== 32) {
      return { ok: false, error: "invalid_p256_key" };
    }
    publicKeyBytes = new Uint8Array(65);
    publicKeyBytes[0] = 0x04;
    publicKeyBytes.set(x, 1);
    publicKeyBytes.set(y, 33);
  } else if (kty === 1 && alg === COSE_ALG_EDDSA && crv === 6) {
    if (!(x instanceof Uint8Array) || x.byteLength !== 32) {
      return { ok: false, error: "invalid_ed25519_key" };
    }
    publicKeyBytes = new Uint8Array(x);
  } else {
    return { ok: false, error: "unsupported_algorithm" };
  }

  // Strictly validate key material via WebCrypto importKey before persisting!
  const imported = await importWebAuthnPublicKey(alg, publicKeyBytes);
  if (!imported) {
    return { ok: false, error: "invalid_public_key" };
  }

  return {
    ok: true,
    credentialId,
    alg,
    publicKeyBytes,
    signCount,
    backedUp: bs,
  };
}

// ---------------------------------------------------------------------------
// Authentication Assertion Verification (W3C WebAuthn §7.2)
// ---------------------------------------------------------------------------

export async function verifyPasskeyAssertion(params: {
  authenticatorDataB64u: string;
  clientDataJsonB64u: string;
  signatureB64u: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  storedAlg: number;
  storedPublicKeyBytes: Uint8Array;
  storedSignCount: number;
}): Promise<{ ok: true; newSignCount: number } | { ok: false; error: string }> {
  const authData = base64UrlToBytes(params.authenticatorDataB64u);
  const clientDataBytes = base64UrlToBytes(params.clientDataJsonB64u);
  const sigBytes = base64UrlToBytes(params.signatureB64u);
  if (
    !authData ||
    !clientDataBytes ||
    !sigBytes ||
    authData.byteLength < 37 ||
    authData.byteLength > 2048 ||
    sigBytes.byteLength > 128
  ) {
    return { ok: false, error: "invalid_encoding" };
  }

  const cdCheck = verifyClientDataJson(
    clientDataBytes,
    "webauthn.get",
    params.expectedChallenge,
    params.expectedOrigin,
  );
  if (!cdCheck.ok) return cdCheck;

  const expectedRpHash = await sha256(enc.encode(params.expectedRpId));
  if (!bytesEqual(authData.subarray(0, 32), expectedRpHash)) {
    return { ok: false, error: "rpid_mismatch" };
  }

  const flags = authData[32]!;
  const up = (flags & 0x01) !== 0;
  const uv = (flags & 0x04) !== 0;
  if (!up || !uv) {
    return { ok: false, error: "user_verification_required" };
  }

  const dv = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const newSignCount = dv.getUint32(33, false);

  // Enforce strict monotonicity whenever either counter is non-zero (WebAuthn L3 §7.2.17)
  if ((params.storedSignCount > 0 || newSignCount > 0) && newSignCount <= params.storedSignCount) {
    return { ok: false, error: "sign_count_regression" };
  }

  const key = await importWebAuthnPublicKey(params.storedAlg, params.storedPublicKeyBytes);
  if (!key) {
    return { ok: false, error: "invalid_stored_key" };
  }

  const cdHash = await sha256(clientDataBytes);
  const signedData = new Uint8Array(authData.byteLength + cdHash.byteLength);
  signedData.set(authData, 0);
  signedData.set(cdHash, authData.byteLength);

  let verified = false;
  if (params.storedAlg === COSE_ALG_ES256) {
    const rawSig = derEcdsaToP256Raw(sigBytes);
    if (!rawSig) return { ok: false, error: "invalid_signature" };
    verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      rawSig,
      signedData,
    );
  } else if (params.storedAlg === COSE_ALG_EDDSA) {
    if (sigBytes.byteLength !== 64) return { ok: false, error: "invalid_signature" };
    verified = await crypto.subtle.verify("Ed25519", key, sigBytes, signedData);
  } else {
    return { ok: false, error: "unsupported_algorithm" };
  }

  if (!verified) {
    return { ok: false, error: "invalid_signature" };
  }
  return { ok: true, newSignCount };
}

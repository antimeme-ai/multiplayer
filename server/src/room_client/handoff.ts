/**
 * Canonical 60-second single-use room login handoff token, Ed25519 device Proof-of-Possession,
 * `__Host-room_session` cookie codec, and HMAC-signed `x-mp-room-assertion` header
 * shared between `multiplayer-portal` (`POST /account/room-handoff`) and `multiplayer-room`
 * (`POST /auth/handoff/exchange` + `/api/v1/*` + `/ws/v2/*`).
 *
 * Binary token format (exact 169 bytes, base64url encoded, zero JSON internals):
 *   version(1B=1) || account_id(8B BE) || party_id(8B BE) || exp_ms(8B BE)
 *   || nonce(16B) || device_pubkey(32B) || origin_sha256(32B) || session_tag(32B) || hmac_sha256(32B)
 */

import { base64UrlToBytes, bytesEqual, bytesToBase64Url, isValidSafeId, sha256 } from "../binary";
import { isDevFallbackHostAllowed } from "../cloud_crypto";

export { isDevFallbackHostAllowed };

export const ROOM_HANDOFF_TTL_MS = 60_000;
export const ROOM_HANDOFF_MAX_CLOCK_SKEW_MS = 5_000;
export const ROOM_ORIGIN = "https://room.multiplayer.tech";

const HANDOFF_VERSION = 1;
const HANDOFF_BODY_LEN = 1 + 8 + 8 + 8 + 16 + 32 + 32 + 32; // 137 bytes
const HANDOFF_TOTAL_LEN = HANDOFF_BODY_LEN + 32; // 169 bytes
const HANDOFF_HMAC_DOMAIN = "mp-room-handoff-v1:";
const HANDOFF_SESS_DOMAIN = "mp-room-handoff-sess-v1:";
const HANDOFF_POP_DOMAIN = "mp-room-handoff-pop-v1:";
const ROOM_SESSION_DOMAIN = "mp-room-session-v2:";
const ROOM_ASSERTION_DOMAIN = "mp-room-assertion-v1:";

const SESSION_BODY_LEN = 1 + 8 + 8 + 8 + 16 + 32 + 32; // 105 bytes (includes 32B session_tag)
const SESSION_TOTAL_LEN = SESSION_BODY_LEN + 32; // 137 bytes

const enc = new TextEncoder();

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy.buffer;
}

function bytesToHex(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.byteLength; i++) {
    out += (b[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

// Fail-closed dev fallback host check is re-exported from `../cloud_crypto` (`isDevFallbackHostAllowed`).

async function importHmacKey(secret: string, usages: ("sign" | "verify")[]): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(enc.encode(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages,
  );
}

function withDomain(domain: string, body: Uint8Array): Uint8Array {
  const prefix = enc.encode(domain);
  const msg = new Uint8Array(prefix.byteLength + body.byteLength);
  msg.set(prefix, 0);
  msg.set(body, prefix.byteLength);
  return msg;
}

async function signHmac(secret: string, domain: string, body: Uint8Array): Promise<Uint8Array> {
  const key = await importHmacKey(secret, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, toArrayBuffer(withDomain(domain, body)));
  return new Uint8Array(sig);
}

/** Constant-time HMAC verification via WebCrypto `crypto.subtle.verify`. */
async function verifyHmac(
  secret: string,
  domain: string,
  body: Uint8Array,
  providedMac: Uint8Array,
): Promise<boolean> {
  if (providedMac.byteLength !== 32) return false;
  const key = await importHmacKey(secret, ["verify"]);
  return crypto.subtle.verify(
    "HMAC",
    key,
    toArrayBuffer(providedMac),
    toArrayBuffer(withDomain(domain, body)),
  );
}

export function buildHandoffPopMessage(
  tokenB64u: string,
  expectedOrigin: string,
  devicePubkeyB64u: string,
): Uint8Array {
  return enc.encode(`${HANDOFF_POP_DOMAIN}${tokenB64u}|${expectedOrigin}|${devicePubkeyB64u}`);
}

export async function deriveHandoffSessionTag(sessionCookieValue: string): Promise<Uint8Array> {
  return sha256(enc.encode(`${HANDOFF_SESS_DOMAIN}${sessionCookieValue}`));
}

export async function mintRoomHandoffToken(params: {
  accountId: number;
  partyId: number;
  devicePubkeyB64u?: string;
  allowDeferredDeviceKey?: boolean;
  targetOrigin: string;
  sessionCookieValue: string;
  secret: string;
  nowMs?: number;
}): Promise<{ ok: true; token: string; expiresAtMs: number } | { ok: false; error: string }> {
  if (!isValidSafeId(params.accountId) || !isValidSafeId(params.partyId)) {
    return { ok: false, error: "invalid_id" };
  }
  let devPk: Uint8Array;
  if (params.devicePubkeyB64u && params.devicePubkeyB64u.length > 0) {
    const parsed = base64UrlToBytes(params.devicePubkeyB64u);
    if (!parsed || parsed.byteLength !== 32 || parsed.every((b) => b === 0)) {
      return { ok: false, error: "invalid_device_pubkey" };
    }
    devPk = parsed;
  } else if (params.allowDeferredDeviceKey) {
    // Server-initiated redirect handoff: binds on first-and-only PoP exchange at room.multiplayer.tech.
    devPk = new Uint8Array(32);
  } else {
    return { ok: false, error: "invalid_device_pubkey" };
  }
  if (!params.secret || params.secret.length < 16) {
    return { ok: false, error: "handoff_secret_unconfigured" };
  }
  if (!params.sessionCookieValue) {
    return { ok: false, error: "missing_session" };
  }
  const nowMs = params.nowMs ?? Date.now();
  const expiresAtMs = nowMs + ROOM_HANDOFF_TTL_MS;
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);

  const [originHash, sessionTag] = await Promise.all([
    sha256(enc.encode(params.targetOrigin)),
    deriveHandoffSessionTag(params.sessionCookieValue),
  ]);

  const body = new Uint8Array(HANDOFF_BODY_LEN);
  const dv = new DataView(body.buffer);
  body[0] = HANDOFF_VERSION;
  dv.setBigUint64(1, BigInt(params.accountId), false);
  dv.setBigUint64(9, BigInt(params.partyId), false);
  dv.setBigUint64(17, BigInt(expiresAtMs), false);
  body.set(nonce, 25);
  body.set(devPk, 41);
  body.set(originHash, 73);
  body.set(sessionTag, 105);

  const mac = await signHmac(params.secret, HANDOFF_HMAC_DOMAIN, body);
  const full = new Uint8Array(HANDOFF_TOTAL_LEN);
  full.set(body, 0);
  full.set(mac, HANDOFF_BODY_LEN);
  return { ok: true, token: bytesToBase64Url(full), expiresAtMs };
}

export async function verifyRoomHandoffAndPop(params: {
  tokenB64u: string;
  devicePubkeyB64u: string;
  popSigB64u: string;
  expectedOrigin: string;
  secret: string;
  expectedSessionTag?: Uint8Array;
  nowMs?: number;
}): Promise<
  | {
      ok: true;
      accountId: number;
      partyId: number;
      nonceHex: string;
      nonceB64u: string;
      sessionTag: Uint8Array;
      expiresAtMs: number;
    }
  | { ok: false; status: number; error: string }
> {
  if (!params.secret || params.secret.length < 16) {
    return { ok: false, status: 503, error: "handoff_secret_unconfigured" };
  }
  const raw = base64UrlToBytes(params.tokenB64u);
  if (!raw || raw.byteLength !== HANDOFF_TOTAL_LEN) {
    return { ok: false, status: 400, error: "invalid_handoff_token" };
  }
  const devPk = base64UrlToBytes(params.devicePubkeyB64u);
  const popSig = base64UrlToBytes(params.popSigB64u);
  if (!devPk || devPk.byteLength !== 32 || devPk.every((b) => b === 0) || !popSig || popSig.byteLength !== 64) {
    return { ok: false, status: 400, error: "invalid_device_pop" };
  }

  const body = raw.subarray(0, HANDOFF_BODY_LEN);
  const providedMac = raw.subarray(HANDOFF_BODY_LEN, HANDOFF_TOTAL_LEN);
  const macValid = await verifyHmac(params.secret, HANDOFF_HMAC_DOMAIN, body, providedMac);
  if (!macValid) {
    return { ok: false, status: 401, error: "invalid_handoff_token" };
  }

  if (body[0] !== HANDOFF_VERSION) {
    return { ok: false, status: 400, error: "unsupported_handoff_version" };
  }
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const accountId = Number(dv.getBigUint64(1, false));
  const partyId = Number(dv.getBigUint64(9, false));
  const expiresAtMs = Number(dv.getBigUint64(17, false));
  if (!isValidSafeId(accountId) || !isValidSafeId(partyId)) {
    return { ok: false, status: 400, error: "invalid_handoff_claims" };
  }

  const nowMs = params.nowMs ?? Date.now();
  if (nowMs > expiresAtMs || expiresAtMs - nowMs > ROOM_HANDOFF_TTL_MS + ROOM_HANDOFF_MAX_CLOCK_SKEW_MS) {
    return { ok: false, status: 401, error: "handoff_expired" };
  }

  const nonceBytes = body.subarray(25, 41);
  const boundDevPk = body.subarray(41, 73);
  const boundOriginHash = body.subarray(73, 105);
  const sessionTag = body.subarray(105, 137).slice();

  // Verify non-zero session_tag and optional exact expectedSessionTag binding.
  if (sessionTag.every((b) => b === 0)) {
    return { ok: false, status: 401, error: "invalid_session_tag" };
  }
  if (params.expectedSessionTag && !bytesEqual(sessionTag, params.expectedSessionTag)) {
    return { ok: false, status: 403, error: "session_tag_mismatch" };
  }

  const isDeferredKey = boundDevPk.every((b) => b === 0);
  if (!isDeferredKey && !bytesEqual(boundDevPk, devPk)) {
    return { ok: false, status: 403, error: "device_pubkey_mismatch" };
  }
  const expectedOriginHash = await sha256(enc.encode(params.expectedOrigin));
  if (!bytesEqual(boundOriginHash, expectedOriginHash)) {
    return { ok: false, status: 403, error: "handoff_origin_mismatch" };
  }

  // Verify Ed25519 device Proof-of-Possession signature over the handoff token & origin.
  try {
    const pubKey = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(devPk),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const popMsg = buildHandoffPopMessage(
      params.tokenB64u,
      params.expectedOrigin,
      params.devicePubkeyB64u,
    );
    const validPop = await crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      toArrayBuffer(popSig),
      toArrayBuffer(popMsg),
    );
    if (!validPop) {
      return { ok: false, status: 403, error: "invalid_device_pop_signature" };
    }
  } catch {
    return { ok: false, status: 403, error: "invalid_device_pop_signature" };
  }

  return {
    ok: true,
    accountId,
    partyId,
    nonceHex: bytesToHex(nonceBytes),
    nonceB64u: bytesToBase64Url(nonceBytes),
    sessionTag,
    expiresAtMs,
  };
}

/**
 * Signs a same-origin `__Host-room_session` cookie value bound to
 * `(accountId, partyId, devicePubkey, sessionTag)`.
 */
export async function mintRoomSessionCookieValue(params: {
  accountId: number;
  partyId: number;
  devicePubkeyB64u: string;
  sessionTag: Uint8Array;
  secret: string;
  ttlSec?: number;
  nowMs?: number;
}): Promise<{ value: string; maxAgeSec: number; expiresAtMs: number }> {
  const ttlSec = Math.max(60, Math.min(86_400, Math.trunc(params.ttlSec ?? 3600)));
  const nowMs = params.nowMs ?? Date.now();
  const expiresAtMs = nowMs + ttlSec * 1000;
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  const devPk = base64UrlToBytes(params.devicePubkeyB64u);
  if (!devPk || devPk.byteLength !== 32 || params.sessionTag.byteLength !== 32) {
    throw new Error("invalid_room_session_params");
  }

  const body = new Uint8Array(SESSION_BODY_LEN);
  const dv = new DataView(body.buffer);
  body[0] = 2;
  dv.setBigUint64(1, BigInt(params.accountId), false);
  dv.setBigUint64(9, BigInt(params.partyId), false);
  dv.setBigUint64(17, BigInt(expiresAtMs), false);
  body.set(nonce, 25);
  body.set(devPk, 41);
  body.set(params.sessionTag, 73);

  const mac = await signHmac(params.secret, ROOM_SESSION_DOMAIN, body);
  const full = new Uint8Array(SESSION_TOTAL_LEN);
  full.set(body, 0);
  full.set(mac, SESSION_BODY_LEN);
  return { value: bytesToBase64Url(full), maxAgeSec: ttlSec, expiresAtMs };
}

export async function verifyRoomSessionCookieValue(
  cookieVal: string,
  secret: string,
  nowMs = Date.now(),
): Promise<
  | {
      ok: true;
      accountId: number;
      partyId: number;
      devicePubkeyB64u: string;
      sessionTagB64u: string;
    }
  | { ok: false }
> {
  if (!secret || secret.length < 16) return { ok: false };
  const raw = base64UrlToBytes(cookieVal);
  if (!raw || raw.byteLength !== SESSION_TOTAL_LEN) return { ok: false };
  const body = raw.subarray(0, SESSION_BODY_LEN);
  const mac = raw.subarray(SESSION_BODY_LEN, SESSION_TOTAL_LEN);
  const macOk = await verifyHmac(secret, ROOM_SESSION_DOMAIN, body, mac);
  if (!macOk) return { ok: false };
  if (body[0] !== 2) return { ok: false };
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const accountId = Number(dv.getBigUint64(1, false));
  const partyId = Number(dv.getBigUint64(9, false));
  const expiresAtMs = Number(dv.getBigUint64(17, false));
  if (!isValidSafeId(accountId) || !isValidSafeId(partyId) || nowMs > expiresAtMs) {
    return { ok: false };
  }
  const devPk = body.subarray(41, 73);
  const sessionTag = body.subarray(73, 105);
  if (sessionTag.every((b) => b === 0)) return { ok: false };
  return {
    ok: true,
    accountId,
    partyId,
    devicePubkeyB64u: bytesToBase64Url(devPk),
    sessionTagB64u: bytesToBase64Url(sessionTag),
  };
}

/**
 * Signs an authenticated `x-mp-room-assertion` header for `API_SVC` requests bound to
 * `(accountId, devicePubkeyB64u, partyId, tsMs)` using HMAC-SHA256 so upstream handlers
 * never trust bare unauthenticated identity headers.
 */
export async function mintRoomAssertionHeader(params: {
  accountId: number;
  devicePubkeyB64u: string;
  partyId: number;
  tsMs: number;
  secret: string;
}): Promise<string> {
  const payloadStr = `${params.accountId}|${params.devicePubkeyB64u}|${params.partyId}|${Math.trunc(params.tsMs)}`;
  const mac = await signHmac(params.secret, ROOM_ASSERTION_DOMAIN, enc.encode(payloadStr));
  return `v1.${params.accountId}.${params.devicePubkeyB64u}.${params.partyId}.${Math.trunc(params.tsMs)}.${bytesToBase64Url(mac)}`;
}

export async function verifyRoomAssertionHeader(
  headerValue: string,
  secret: string,
  nowMs = Date.now(),
  maxAgeMs = 30_000,
): Promise<
  | { ok: true; accountId: number; devicePubkeyB64u: string; partyId: number; tsMs: number }
  | { ok: false }
> {
  if (!secret || secret.length < 16 || !headerValue) return { ok: false };
  const parts = headerValue.split(".");
  if (parts.length !== 6 || parts[0] !== "v1") return { ok: false };
  const accountId = Number(parts[1]);
  const devicePubkeyB64u = parts[2] ?? "";
  const partyId = Number(parts[3]);
  const tsMs = Number(parts[4]);
  const sigB64u = parts[5] ?? "";
  if (
    !isValidSafeId(accountId) ||
    !isValidSafeId(partyId) ||
    !Number.isSafeInteger(tsMs) ||
    Math.abs(nowMs - tsMs) > maxAgeMs
  ) {
    return { ok: false };
  }
  const devPk = base64UrlToBytes(devicePubkeyB64u);
  const sigBytes = base64UrlToBytes(sigB64u);
  if (!devPk || devPk.byteLength !== 32 || !sigBytes || sigBytes.byteLength !== 32) {
    return { ok: false };
  }
  const payloadStr = `${accountId}|${devicePubkeyB64u}|${partyId}|${tsMs}`;
  const valid = await verifyHmac(secret, ROOM_ASSERTION_DOMAIN, enc.encode(payloadStr), sigBytes);
  if (!valid) return { ok: false };
  return { ok: true, accountId, devicePubkeyB64u, partyId, tsMs };
}

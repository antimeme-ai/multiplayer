/**
 * Cloud-managed Ed25519 envelope encryption, server-side COSE_Sign1 CWT minting,
 * 4-char unambiguous room code helpers, cloud session bearer token helpers, and
 * room-scoped HMAC-SHA256 guest tokens for Multiplayer Room Protocol v2 (`mp2`).
 */

import {
  base64UrlToBytes,
  bytesEqual,
  bytesToBase64Url,
  isValidSafeId,
  parseDecimalSafeId,
  sha256,
} from "./binary";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// Unambiguous 31-character uppercase room code alphabet (excludes 0/O/1/I/L).
export const ROOM_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
export const ROOM_CODE_REGEX = /^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}$/;

export const MP2_PING_TEXT = "MP2:PING";
export const MP2_PONG_TEXT = "MP2:PONG";

export const CLOUD_CWT_TTL_SEC = 7 * 24 * 60 * 60; // 7 days
export const CLOUD_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const GUEST_TOKEN_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
export const WS_TICKET_TTL_MS = 90 * 1000; // 90 seconds
export const PENDING_INVITE_TTL_MS = 15 * 60 * 1000; // 15 minutes

// Deterministic dev/test fallback when Workers secret CLOUD_ACCOUNT_KEK is not bound.
const DEV_FALLBACK_KEK = "mp-dev-cloud-kek-v2-deterministic-test-secret-do-not-use-in-prod";

/**
 * Universal fail-closed dev/test host allowlist for fallback secrets and test overrides.
 * Returns `true` ONLY for explicit loopback or RFC 2606/6762 local/test hostnames
 * (`localhost`, `127.0.0.1`, `[::1]`/`::1`, `*.test`, `*.local`).
 * Returns `false` for all production, staging, `*.workers.dev`, empty, or malformed hosts.
 */
export function isDevFallbackHostAllowed(rawHostOrUrl: string | undefined | null): boolean {
  if (typeof rawHostOrUrl !== "string") return false;
  const trimmed = rawHostOrUrl.trim().toLowerCase();
  if (!trimmed) return false;
  let host: string;
  if (trimmed.includes("://")) {
    try {
      const u = new URL(trimmed);
      host = u.hostname.toLowerCase();
    } catch {
      return false;
    }
  } else {
    if (
      trimmed.includes("/") ||
      trimmed.includes("?") ||
      trimmed.includes("#") ||
      /\s/.test(trimmed)
    ) {
      return false;
    }
    if (trimmed.startsWith("[")) {
      const close = trimmed.indexOf("]");
      if (close < 0) return false;
      const rest = trimmed.slice(close + 1);
      if (rest !== "" && !/^:\d+$/.test(rest)) return false;
      host = trimmed.slice(1, close);
    } else {
      host = trimmed.replace(/:\d+$/, "");
    }
  }
  if (!host) return false;
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return true;
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:test|local)$/.test(host)) return true;
  return false;
}

/**
 * Fail-closed guard for `ALLOW_DEV_FALLBACK_KEK === "1"`: only permitted when
 * every configured authority/origin on the env is a loopback/local/test host.
 */
export function isDevFallbackKekAllowed(env: {
  ALLOW_DEV_FALLBACK_KEK?: string;
  EXPECTED_AUTHORITY?: string;
  PUBLIC_SITE_URL?: string;
}): boolean {
  if (env.ALLOW_DEV_FALLBACK_KEK !== "1") return false;
  if (!isDevFallbackHostAllowed(env.EXPECTED_AUTHORITY)) return false;
  if (env.PUBLIC_SITE_URL && !isDevFallbackHostAllowed(env.PUBLIC_SITE_URL)) return false;
  return true;
}

// RFC 8410 PKCS#8 v1 prefix for a 32-byte raw Ed25519 private seed.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export function generateRoomCode(): string {
  const alphaLen = ROOM_CODE_ALPHABET.length; // 31
  const limit = Math.floor(256 / alphaLen) * alphaLen; // 248 (zero modulo bias)
  const buf = new Uint8Array(16);
  let out = "";
  while (out.length < 4) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.byteLength && out.length < 4; i++) {
      const b = buf[i]!;
      if (b < limit) {
        out += ROOM_CODE_ALPHABET[b % alphaLen]!;
      }
    }
  }
  return out;
}

export function normalizeRoomCode(raw: string): string | null {
  const trimmed = raw.trim().toUpperCase();
  if (!ROOM_CODE_REGEX.test(trimmed)) return null;
  return trimmed;
}

export function sanitizeClientKind(raw: unknown): "blackbird" | "outpost" | "web" {
  if (raw === "outpost") return "outpost";
  if (raw === "web") return "web";
  return "blackbird";
}

export function sanitizePrintableText(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") return "";
  let out = "";
  for (let i = 0; i < raw.length && out.length < maxLen; i++) {
    const c = raw.charCodeAt(i);
    // Strictly printable ASCII 0x20..0x7e (blocks C0/C1/CSI/OSC/BiDi overrides)
    if (c >= 0x20 && c <= 0x7e) {
      out += raw[i]!;
    }
  }
  return out.trim();
}

export function sanitizeGuestDisplayName(raw: unknown): string | null {
  const clean = sanitizePrintableText(raw, 24).replace(/[<>"'`&]/g, "");
  if (clean.length < 2 || clean.length > 24) return null;
  return clean;
}

/** Builds a valid relay-only EndpointDescriptor for mp2 server-hosted rooms so mp1 tables stay valid. */
export function makeDefaultMp2Endpoint(relayUrl: string): Uint8Array {
  const safeUrl =
    relayUrl && relayUrl.startsWith("https://") && relayUrl.length <= 100
      ? relayUrl
      : "https://relay.multiplayer.tech";
  const rb = enc.encode(safeUrl);
  const out = new Uint8Array(1 + 2 + rb.byteLength + 1);
  out[0] = 1; // TransportKind::IrohQuic
  new DataView(out.buffer).setUint16(1, rb.byteLength, true);
  out.set(rb, 3);
  out[3 + rb.byteLength] = 0; // direct_count = 0
  return out;
}

// ---------------------------------------------------------------------------
// Ed25519 Cloud Keypair + AES-256-GCM Seed Envelope Encryption
// ---------------------------------------------------------------------------

export async function generateCloudEd25519Keypair(): Promise<{
  seed32: Uint8Array;
  publicKey: Uint8Array;
  privateKey: CryptoKey;
}> {
  const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(
    (await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer,
  );
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer,
  );
  if (pkcs8.byteLength < 32) {
    throw new Error("unexpected_ed25519_pkcs8_length");
  }
  const seed32 = pkcs8.slice(pkcs8.byteLength - 32);
  return { seed32, publicKey, privateKey: kp.privateKey };
}

export async function importEd25519Seed(seed32: Uint8Array): Promise<CryptoKey> {
  if (seed32.byteLength !== 32) {
    throw new Error("invalid_ed25519_seed_length");
  }
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.byteLength + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed32, ED25519_PKCS8_PREFIX.byteLength);
  return crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
}

export class MissingCryptoSecretError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MissingCryptoSecretError";
  }
}

async function importCloudKek(
  kekSecret: string | undefined,
  allowDevFallback = false,
): Promise<CryptoKey> {
  const trimmed = (kekSecret ?? "").trim();
  if (!trimmed && !allowDevFallback) {
    throw new MissingCryptoSecretError("missing_cloud_kek_secret");
  }
  const rawMaterial = await sha256(
    enc.encode(`mpcloudkek1:${trimmed || DEV_FALLBACK_KEK}`),
  );
  return crypto.subtle.importKey("raw", rawMaterial, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptCloudSigningSeed(
  seed32: Uint8Array,
  kekSecret: string | undefined,
  accountId: number,
  allowDevFallback = false,
): Promise<Uint8Array> {
  if (seed32.byteLength !== 32) throw new Error("invalid_seed_length");
  const key = await importCloudKek(kekSecret, allowDevFallback);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = enc.encode(`mpcloudseed1:${accountId}`);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      seed32,
    ),
  );
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

export async function decryptCloudSigningSeed(
  encBlob: Uint8Array,
  kekSecret: string | undefined,
  accountId: number,
  allowDevFallback = false,
): Promise<Uint8Array> {
  if (encBlob.byteLength !== 60) {
    throw new Error("invalid_encrypted_seed_blob");
  }
  const key = await importCloudKek(kekSecret, allowDevFallback);
  const iv = encBlob.slice(0, 12);
  const ct = encBlob.slice(12);
  const aad = enc.encode(`mpcloudseed1:${accountId}`);
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      ct,
    ),
  );
  if (plain.byteLength !== 32) throw new Error("invalid_decrypted_seed_length");
  return plain;
}

// ---------------------------------------------------------------------------
// Server-Side RFC 8392/8747/9052/9864 COSE_Sign1 Device CWT Minter
// ---------------------------------------------------------------------------

function cborUint(major: number, n: number): Uint8Array {
  const prefix = major << 5;
  if (n < 24) return new Uint8Array([prefix | n]);
  if (n < 256) return new Uint8Array([prefix | 24, n]);
  if (n < 65536) return new Uint8Array([prefix | 25, n >> 8, n & 0xff]);
  const b = new Uint8Array(5);
  b[0] = prefix | 26;
  new DataView(b.buffer).setUint32(1, n >>> 0, false);
  return b;
}

function cborInt(n: number): Uint8Array {
  if (n >= 0) return cborUint(0, n);
  return cborUint(1, -1 - n);
}

function cborBytes(b: Uint8Array): Uint8Array {
  const hdr = cborUint(2, b.byteLength);
  const out = new Uint8Array(hdr.byteLength + b.byteLength);
  out.set(hdr, 0);
  out.set(b, hdr.byteLength);
  return out;
}

function cborText(s: string): Uint8Array {
  const tb = enc.encode(s);
  const hdr = cborUint(3, tb.byteLength);
  const out = new Uint8Array(hdr.byteLength + tb.byteLength);
  out.set(hdr, 0);
  out.set(tb, hdr.byteLength);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, b) => a + b.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function bytesToHexLower(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.byteLength; i++) {
    out += (b[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

export async function mintServerDeviceCwt(params: {
  rootSeed32: Uint8Array;
  rootPubkey: Uint8Array;
  devicePubkey: Uint8Array;
  nowMs: number;
  ttlSec?: number;
}): Promise<{ cwtBytes: Uint8Array; cwtExpiresMs: number }> {
  const ttlSec = params.ttlSec ?? CLOUD_CWT_TTL_SEC;
  const nowSec = Math.floor(params.nowMs / 1000);
  const iatSec = Math.max(0, nowSec - 5);
  const expSec = nowSec + ttlSec;

  const iss = bytesToHexLower(await sha256(params.rootPubkey));
  const coseKey = concatBytes([
    new Uint8Array([0xa4]),
    cborInt(1),
    cborInt(1),
    cborInt(3),
    cborInt(-19),
    cborInt(-1),
    cborInt(6),
    cborInt(-2),
    cborBytes(params.devicePubkey),
  ]);
  const cnf = concatBytes([new Uint8Array([0xa1]), cborInt(1), coseKey]);
  const payload = concatBytes([
    new Uint8Array([0xa4]),
    cborInt(1),
    cborText(iss),
    cborInt(4),
    cborInt(expSec),
    cborInt(6),
    cborInt(iatSec),
    cborInt(8),
    cnf,
  ]);
  const protectedHdr = new Uint8Array([0xa1, 0x01, 0x32]); // {1: -19}
  const sigStruct = concatBytes([
    new Uint8Array([0x84]),
    cborText("Signature1"),
    cborBytes(protectedHdr),
    cborBytes(new Uint8Array(0)),
    cborBytes(payload),
  ]);
  const rootPrivKey = await importEd25519Seed(params.rootSeed32);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", rootPrivKey, sigStruct));
  const cwtBytes = concatBytes([
    new Uint8Array([0xd2, 0x84]),
    cborBytes(protectedHdr),
    new Uint8Array([0xa0]),
    cborBytes(payload),
    cborBytes(sig),
  ]);
  return { cwtBytes, cwtExpiresMs: expSec * 1000 };
}

// ---------------------------------------------------------------------------
// Cloud Session Bearer Tokens (`mpcs1_<accountId>.<43-char-b64url>`)
// ---------------------------------------------------------------------------

export function generateCloudSessionToken(accountId: number): {
  token: string;
  rawSecret: Uint8Array;
} {
  const rawSecret = new Uint8Array(32);
  crypto.getRandomValues(rawSecret);
  return {
    token: `mpcs1_${accountId}.${bytesToBase64Url(rawSecret)}`,
    rawSecret,
  };
}

export function parseCloudSessionToken(
  raw: string,
): { accountId: number; rawSecret: Uint8Array } | null {
  if (!raw.startsWith("mpcs1_") || raw.length > 80) return null;
  const rest = raw.slice(6);
  const dot = rest.indexOf(".");
  if (dot <= 0 || dot >= rest.length - 1) return null;
  const accountId = parseDecimalSafeId(rest.slice(0, dot));
  if (accountId === null) return null;
  const b64Part = rest.slice(dot + 1);
  if (b64Part.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(b64Part)) return null;
  const rawSecret = base64UrlToBytes(b64Part);
  if (!rawSecret || rawSecret.byteLength !== 32) return null;
  if (bytesToBase64Url(rawSecret) !== b64Part) return null;
  return { accountId, rawSecret };
}

export async function hashCloudSessionSecret(rawSecret: Uint8Array): Promise<Uint8Array> {
  const prefix = enc.encode("mpcloudsess1:");
  const buf = new Uint8Array(prefix.byteLength + rawSecret.byteLength);
  buf.set(prefix, 0);
  buf.set(rawSecret, prefix.byteLength);
  return sha256(buf);
}

export async function hashAuthFlowPollToken(pollToken: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpauthpoll1:${pollToken}`));
}

export async function hashEmailNormalized(email: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpemail1:${email.trim().toLowerCase()}`));
}

export async function hashEmailMagicCode(emailNorm: string, code: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpemailcode1:${emailNorm}\0${code.trim()}`));
}

// ---------------------------------------------------------------------------
// Room-Scoped HMAC-SHA256 Browser Guest Tokens (`mpguest1_<b64url>.<b64url>`)
// ---------------------------------------------------------------------------

async function importGuestHmacKey(
  secret: string | undefined,
  allowDevFallback = false,
): Promise<CryptoKey> {
  const trimmed = (secret ?? "").trim();
  if (!trimmed && !allowDevFallback) {
    throw new MissingCryptoSecretError("missing_guest_token_secret");
  }
  const mat = await sha256(
    enc.encode(`mpguestkey1:${trimmed || DEV_FALLBACK_KEK}`),
  );
  return crypto.subtle.importKey(
    "raw",
    mat,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export interface GuestTokenClaims {
  partyId: number;
  guestId: number;
  displayName: string;
  expiresAtMs: number;
}

export async function signGuestRoomToken(
  claims: GuestTokenClaims,
  secret: string | undefined,
  allowDevFallback = false,
): Promise<string> {
  const payloadBytes = enc.encode(
    JSON.stringify({
      p: claims.partyId,
      g: claims.guestId,
      n: claims.displayName,
      e: claims.expiresAtMs,
    }),
  );
  const payloadB64u = bytesToBase64Url(payloadBytes);
  const key = await importGuestHmacKey(secret, allowDevFallback);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`mpguest1:${payloadB64u}`)),
  );
  return `mpguest1_${payloadB64u}.${bytesToBase64Url(sig)}`;
}

export async function verifyGuestRoomToken(
  token: string,
  expectedPartyId: number,
  secret: string | undefined,
  nowMs: number,
  allowDevFallback = false,
): Promise<{ ok: true; claims: GuestTokenClaims } | { ok: false }> {
  if (!token.startsWith("mpguest1_") || token.length > 512) return { ok: false };
  const rest = token.slice("mpguest1_".length);
  const dot = rest.indexOf(".");
  if (dot <= 0 || dot >= rest.length - 1) return { ok: false };
  const payloadB64u = rest.slice(0, dot);
  const sigB64u = rest.slice(dot + 1);
  const providedSig = base64UrlToBytes(sigB64u);
  if (!providedSig || providedSig.byteLength !== 32) return { ok: false };

  const key = await importGuestHmacKey(secret, allowDevFallback);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`mpguest1:${payloadB64u}`)),
  );
  if (!bytesEqual(providedSig, expectedSig)) return { ok: false };

  const payloadBytes = base64UrlToBytes(payloadB64u);
  if (!payloadBytes || payloadBytes.byteLength > 256) return { ok: false };
  try {
    const obj = JSON.parse(dec.decode(payloadBytes)) as Record<string, unknown>;
    const partyId = typeof obj.p === "number" ? obj.p : -1;
    const guestId = typeof obj.g === "number" ? obj.g : -1;
    const displayName = sanitizeGuestDisplayName(obj.n);
    const expiresAtMs = typeof obj.e === "number" ? obj.e : 0;
    if (
      partyId !== expectedPartyId ||
      !isValidSafeId(partyId) ||
      !isValidSafeId(guestId) ||
      !displayName ||
      !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= nowMs
    ) {
      return { ok: false };
    }
    return {
      ok: true,
      claims: { partyId, guestId, displayName, expiresAtMs },
    };
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// Wave 1: HKDF AES-256-GCM Cookie Sealing, Single-Use `mpws1_` WS Tickets,
// and Canonical 256-Bit `#fragment` Invite Link Parsing
// ---------------------------------------------------------------------------

export async function deriveHkdfAesGcmKey(
  kekSecret: string | undefined,
  infoLabel: string,
  allowDevFallback = false,
): Promise<CryptoKey> {
  const trimmed = (kekSecret ?? "").trim();
  if (!trimmed && !allowDevFallback) {
    throw new MissingCryptoSecretError("missing_cloud_account_kek");
  }
  const ikmBytes = enc.encode(trimmed || DEV_FALLBACK_KEK);
  const baseKey = await crypto.subtle.importKey("raw", ikmBytes, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: enc.encode("multiplayer.tech/hkdf/v1"),
      info: enc.encode(infoLabel),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const PENDING_INVITE_INFO = "mp-pending-invite-cookie-v1";
const PENDING_INVITE_AAD = enc.encode(PENDING_INVITE_INFO);
const AUTH_FLOW_SESSION_INFO = "mp-auth-flow-session-v1";

/**
 * Seals a cloud session bearer token (`mpcs1_...`) with AES-256-GCM bound via AAD to `flowId`
 * before storing it in D1 `auth_session_flows.session_token`, eliminating plaintext bearer tokens at rest.
 */
export async function sealAuthFlowSessionToken(
  sessionToken: string,
  flowId: string,
  kekSecret: string | undefined,
  allowDevFallback = false,
): Promise<string> {
  if (!sessionToken || !flowId) throw new Error("invalid_auth_flow_session_token");
  const key = await deriveHkdfAesGcmKey(kekSecret, AUTH_FLOW_SESSION_INFO, allowDevFallback);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = enc.encode(`${AUTH_FLOW_SESSION_INFO}:${flowId}`);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      enc.encode(sessionToken),
    ),
  );
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(ct, 12);
  return `enc1:${bytesToBase64Url(out)}`;
}

/**
 * Unseals `auth_session_flows.session_token`. Supports `enc1:...` AEAD ciphertexts and
 * backwards-compatible reads of in-flight legacy plaintext `mpcs1_...` rows during deploy rollout.
 */
export async function unsealAuthFlowSessionToken(
  storedValue: string,
  flowId: string,
  kekSecret: string | undefined,
  allowDevFallback = false,
): Promise<string | null> {
  if (!storedValue || !flowId) return null;
  if (storedValue.startsWith("mpcs1_")) {
    return storedValue;
  }
  if (!storedValue.startsWith("enc1:")) return null;
  const blob = base64UrlToBytes(storedValue.slice("enc1:".length));
  if (!blob || blob.byteLength < 12 + 16 + 1) return null;
  const iv = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  const key = await deriveHkdfAesGcmKey(kekSecret, AUTH_FLOW_SESSION_INFO, allowDevFallback);
  try {
    const aad = enc.encode(`${AUTH_FLOW_SESSION_INFO}:${flowId}`);
    const pt = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        key,
        ct,
      ),
    );
    const decoded = dec.decode(pt);
    return decoded.startsWith("mpcs1_") ? decoded : null;
  } catch {
    return null;
  }
}

export interface PendingInviteCookieClaims {
  partyId: number;
  secretB64u: string; // canonical 32-byte base64url (43 chars)
  expiresAtMs: number;
}

export async function sealPendingInviteCookie(
  claims: PendingInviteCookieClaims,
  kekSecret: string | undefined,
  allowDevFallback = false,
): Promise<string> {
  const rawSec = base64UrlToBytes(claims.secretB64u);
  if (!isValidSafeId(claims.partyId) || !rawSec || rawSec.byteLength !== 32) {
    throw new Error("invalid_pending_invite_claims");
  }
  const key = await deriveHkdfAesGcmKey(kekSecret, PENDING_INVITE_INFO, allowDevFallback);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = enc.encode(
    JSON.stringify({
      p: claims.partyId,
      s: claims.secretB64u,
      e: claims.expiresAtMs,
    }),
  );
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: PENDING_INVITE_AAD }, key, pt),
  );
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(ct, 12);
  return bytesToBase64Url(out);
}

export async function unsealPendingInviteCookie(
  cookieValue: string,
  kekSecret: string | undefined,
  nowMs: number,
  allowDevFallback = false,
): Promise<{ ok: true; claims: PendingInviteCookieClaims } | { ok: false }> {
  if (!cookieValue || cookieValue.length > 512) return { ok: false };
  const blob = base64UrlToBytes(cookieValue);
  if (!blob || blob.byteLength < 12 + 16 + 2) return { ok: false };
  const iv = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  try {
    const key = await deriveHkdfAesGcmKey(kekSecret, PENDING_INVITE_INFO, allowDevFallback);
    const pt = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: PENDING_INVITE_AAD }, key, ct),
    );
    const obj = JSON.parse(dec.decode(pt)) as Record<string, unknown>;
    const partyId = typeof obj.p === "number" ? obj.p : -1;
    const secretB64u = typeof obj.s === "string" ? obj.s : "";
    const expiresAtMs = typeof obj.e === "number" ? obj.e : 0;
    const rawSec = base64UrlToBytes(secretB64u);
    if (
      !isValidSafeId(partyId) ||
      !rawSec ||
      rawSec.byteLength !== 32 ||
      !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= nowMs
    ) {
      return { ok: false };
    }
    return { ok: true, claims: { partyId, secretB64u, expiresAtMs } };
  } catch {
    return { ok: false };
  }
}

export async function generateWsTicketToken(): Promise<{
  ticket: string;
  ticketHash: Uint8Array;
}> {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const ticket = `mpws1_${bytesToBase64Url(raw)}`;
  const ticketHash = await hashWsTicketToken(ticket);
  return { ticket, ticketHash: ticketHash! };
}

export async function hashWsTicketToken(ticket: string): Promise<Uint8Array | null> {
  if (!ticket.startsWith("mpws1_") || ticket.length !== 49) return null;
  const raw = base64UrlToBytes(ticket.slice("mpws1_".length));
  if (!raw || raw.byteLength !== 32) return null;
  const pre = new Uint8Array(6 + 32);
  pre.set(enc.encode("mpws1:"), 0);
  pre.set(raw, 6);
  return sha256(pre);
}

/**
 * Parses canonical fragment invite URLs:
 * - `https://multiplayer.tech/p/i/<party_id>#<43-char-b64url-32B>`
 * - `https://clank.party/i/<party_id>#<43-char-b64url-32B>`
 * (also accepts scheme-less `multiplayer.tech/p/i/...` or `clank.party/i/...`).
 */
export function parseFragmentInviteUrl(raw: string): {
  partyId: number;
  rawSecret: Uint8Array;
  secretB64u: string;
} | null {
  const trimmed = raw.trim();
  let candidate = trimmed;
  if (/^(multiplayer\.tech|clank\.party)\//i.test(trimmed)) {
    candidate = `https://${trimmed}`;
  }
  if (!/^https:\/\//i.test(candidate)) return null;
  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  let m: RegExpMatchArray | null = null;
  if (host === "multiplayer.tech") {
    m = u.pathname.match(/^\/p\/i\/([1-9][0-9]{0,15})\/?$/);
  } else if (host === "clank.party") {
    m = u.pathname.match(/^\/i\/([1-9][0-9]{0,15})\/?$/);
  }
  if (!m) return null;
  const partyId = parseDecimalSafeId(m[1]!);
  if (partyId === null) return null;
  const frag = u.hash.startsWith("#") ? u.hash.slice(1) : "";
  if (frag.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(frag)) return null;
  const rawSecret = base64UrlToBytes(frag);
  if (!rawSecret || rawSecret.byteLength !== 32) return null;
  return { partyId, rawSecret, secretB64u: frag };
}

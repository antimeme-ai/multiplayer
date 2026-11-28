/**
 * Binary MP1 wire helpers, safe 52/53-bit integer ID helpers, SHA-256 helpers,
 * and battle-tested `partyserver` WebSocket Hibernation safeguards.
 */

export const MAX_SAFE_ID = 9_007_199_254_740_991; // 2^53 - 1
export const MAX_MP1_FRAME_BYTES = 8192;
export const MP1_HEADER_BYTES = 16;
export const MP1_VERSION = 1;

export const MP1_PING_TEXT = "MP1:PING";
export const MP1_PONG_TEXT = "MP1:PONG";

export const OP = {
  HELLO_ACK: 0x0001,
  ERROR: 0x0002,
  PRESENCE_SET: 0x0101,
  PRESENCE_SNAPSHOT: 0x0102,
  PRESENCE_DELTA: 0x0103,
  SOCIAL_EVENT: 0x0104,
  PARTY_INVITE_NOTIFY: 0x0105,
  INBOX_NOTIFY: 0x0106,
  INBOX_ACKED: 0x0107,
  PARTY_SNAPSHOT: 0x0201,
  PARTY_MEMBER_JOINED: 0x0202,
  PARTY_ENDPOINT_UPDATE: 0x0203,
  PARTY_MEMBER_UPDATED: 0x0204,
  PARTY_MEMBER_LEFT: 0x0205,
  PARTY_LEADER_CHANGED: 0x0206,
  PARTY_JOIN_REQUEST_EVENT: 0x0207,
  PARTY_DISBANDED: 0x0208,
} as const;

const enc = new TextEncoder();

export function isValidSafeId(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 1 && n <= MAX_SAFE_ID;
}

export function parseDecimalSafeId(raw: string): number | null {
  if (!/^[1-9][0-9]{0,15}$/.test(raw)) return null;
  const n = Number(raw);
  return isValidSafeId(n) ? n : null;
}

/** Generates a 52-bit non-sequential random positive integer in `[1, 2^52 - 1]`. */
export function randomGlobalId(): number {
  const buf = new Uint32Array(2);
  for (;;) {
    crypto.getRandomValues(buf);
    const hi = (buf[0] ?? 0) & 0x000f_ffff; // 20 bits
    const lo = (buf[1] ?? 0) >>> 0; // 32 bits
    const v = hi * 0x1_0000_0000 + lo;
    if (v >= 1 && v <= 4_503_599_627_370_495) return v;
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

export async function hashAccountInviteSecret(rawSecret: Uint8Array): Promise<Uint8Array> {
  const prefix = enc.encode("mpinv1:");
  const buf = new Uint8Array(prefix.byteLength + rawSecret.byteLength);
  buf.set(prefix, 0);
  buf.set(rawSecret, prefix.byteLength);
  return sha256(buf);
}

export async function hashPartyInviteSecret(
  partyId: number,
  rawSecret: Uint8Array,
): Promise<Uint8Array> {
  const prefix = enc.encode("mppi1:");
  const buf = new Uint8Array(prefix.byteLength + 8 + rawSecret.byteLength);
  buf.set(prefix, 0);
  new DataView(buf.buffer).setBigUint64(prefix.byteLength, BigInt(partyId), true);
  buf.set(rawSecret, prefix.byteLength + 8);
  return sha256(buf);
}

export async function hashNonce(keyTag: string, nonce: string): Promise<Uint8Array> {
  const data = enc.encode(`${keyTag}\0${nonce}`);
  return sha256(data);
}

export function base64ToBytes(b64: string): Uint8Array | null {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function base64UrlToBytes(b64u: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(b64u)) return null;
  const pad = (4 - (b64u.length % 4)) % 4;
  const std = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
  return base64ToBytes(std);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.byteLength; i++) s += String.fromCharCode(bytes[i] ?? 0);
  return btoa(s);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

/** Normalize SQLite BLOB / cross-realm ArrayBuffer / TypedArray values to Uint8Array. */
export function toUint8Array(val: unknown): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (ArrayBuffer.isView(val)) {
    return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
  }
  if (
    val instanceof ArrayBuffer ||
    Object.prototype.toString.call(val) === "[object ArrayBuffer]"
  ) {
    return new Uint8Array(val as ArrayBuffer);
  }
  if (Array.isArray(val)) return new Uint8Array(val as number[]);
  return new Uint8Array(0);
}

// ---------------------------------------------------------------------------
// partyserver-derived WebSocket Hibernation Safeguards
// ---------------------------------------------------------------------------

/** Reserved synthetic close codes that cause uncaught async rejections in workerd. */
const RESERVED_CLOSE_CODES = new Set([1005, 1006, 1015]);

export function closeQuietly(ws: WebSocket, code = 1000, reason = ""): void {
  if (RESERVED_CLOSE_CODES.has(code)) return;
  try {
    const isStandardValid =
      (code >= 1000 && code <= 1003) ||
      (code >= 1007 && code <= 1011) ||
      (code >= 3000 && code <= 4999);
    const safeCode = isStandardValid ? code : 1000;
    const safeReason = reason.length > 100 ? reason.slice(0, 100) : reason;
    ws.close(safeCode, safeReason);
  } catch {
    // Already closed or invalid state in workerd teardown; intentionally ignored.
  }
}

export const WS_OPEN = 1;
export const WS_CLOSING = 2;
export const WS_CLOSED = 3;

export function isBenignTeardownError(ws: WebSocket, error: unknown): boolean {
  if (ws.readyState !== WS_CLOSING && ws.readyState !== WS_CLOSED) {
    return false;
  }
  if (typeof error === "object" && error !== null && (error as { retryable?: boolean }).retryable === true) {
    return true;
  }
  const msg = error instanceof Error ? error.message : String(error ?? "");
  return /Network connection lost|WebSocket peer disconnected/i.test(msg);
}

export function sendBinarySafe(ws: WebSocket, frame: Uint8Array): boolean {
  if (ws.readyState === WS_CLOSING || ws.readyState === WS_CLOSED) return false;
  try {
    ws.send(frame);
    return true;
  } catch {
    closeQuietly(ws, 1011, "send_failed");
    return false;
  }
}

// Compact 28-byte binary WebSocket hibernation attachment (<< 2 KiB workerd limit).
// Layout: magic("MPAT", 4B) || account_id(u64) || device_id(u64) || session_id(u64) || connected_at_ms(u64) = 36 B.
export interface WsAttachment {
  accountId: number;
  deviceId: number;
  sessionId: number;
  connectedAtMs: number;
}

export function encodeAttachment(att: WsAttachment): Uint8Array {
  const buf = new Uint8Array(36);
  buf[0] = 0x4d; // M
  buf[1] = 0x50; // P
  buf[2] = 0x41; // A
  buf[3] = 0x54; // T
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(4, BigInt(att.accountId), true);
  dv.setBigUint64(12, BigInt(att.deviceId), true);
  dv.setBigUint64(20, BigInt(att.sessionId), true);
  dv.setBigUint64(28, BigInt(att.connectedAtMs), true);
  return buf;
}

export function decodeAttachment(raw: unknown): WsAttachment | null {
  const b = toUint8Array(raw);
  if (b.byteLength !== 36) return null;
  if (b[0] !== 0x4d || b[1] !== 0x50 || b[2] !== 0x41 || b[3] !== 0x54) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const accountId = Number(dv.getBigUint64(4, true));
  const deviceId = Number(dv.getBigUint64(12, true));
  const sessionId = Number(dv.getBigUint64(20, true));
  const connectedAtMs = Number(dv.getBigUint64(28, true));
  if (!isValidSafeId(accountId) || !isValidSafeId(deviceId) || !isValidSafeId(sessionId)) {
    return null;
  }
  return { accountId, deviceId, sessionId, connectedAtMs };
}

// ---------------------------------------------------------------------------
// MP1 Binary Frame Encoders (byte-exact match to `crates/mp-protocol/src/mp1.rs`)
// ---------------------------------------------------------------------------

export function packMp1Frame(opcode: number, seq: number, payload: Uint8Array): Uint8Array {
  const total = MP1_HEADER_BYTES + payload.byteLength;
  if (total > MAX_MP1_FRAME_BYTES) {
    throw new Error(`MP1 frame exceeds 8192 bytes: ${total}`);
  }
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  out[0] = MP1_VERSION;
  out[1] = 0; // flags
  dv.setUint16(2, opcode, true);
  dv.setUint32(4, 0, true); // reserved
  dv.setUint32(8, seq >>> 0, true);
  dv.setUint32(12, payload.byteLength >>> 0, true);
  out.set(payload, MP1_HEADER_BYTES);
  return out;
}

export function encodeHelloAck(
  sessionId: number,
  serverNowMs: number,
  pingIntervalMs: number,
): Uint8Array {
  const p = new Uint8Array(20);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(sessionId), true);
  dv.setBigUint64(8, BigInt(serverNowMs), true);
  dv.setUint32(16, pingIntervalMs >>> 0, true);
  return packMp1Frame(OP.HELLO_ACK, 0, p);
}

export function encodeErrorFrame(refSeq: number, code: number, retryAfterMs = 0): Uint8Array {
  const p = new Uint8Array(10);
  const dv = new DataView(p.buffer);
  dv.setUint32(0, refSeq >>> 0, true);
  dv.setUint16(4, code & 0xffff, true);
  dv.setUint32(6, retryAfterMs >>> 0, true);
  return packMp1Frame(OP.ERROR, 0, p);
}

export interface WirePresenceEntry {
  accountId: number;
  status: number;
  joinablePartyId: number; // 0 = none
  updatedMs: number;
}

export function encodePresenceSnapshot(entries: WirePresenceEntry[]): Uint8Array {
  const count = Math.min(entries.length, 256);
  const p = new Uint8Array(2 + count * 25);
  const dv = new DataView(p.buffer);
  dv.setUint16(0, count, true);
  for (let i = 0; i < count; i++) {
    const e = entries[i]!;
    const off = 2 + i * 25;
    dv.setBigUint64(off, BigInt(e.accountId), true);
    p[off + 8] = e.status & 0xff;
    dv.setBigUint64(off + 9, BigInt(e.joinablePartyId), true);
    dv.setBigUint64(off + 17, BigInt(e.updatedMs), true);
  }
  return packMp1Frame(OP.PRESENCE_SNAPSHOT, 0, p);
}

export function encodePresenceDelta(e: WirePresenceEntry): Uint8Array {
  const p = new Uint8Array(25);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(e.accountId), true);
  p[8] = e.status & 0xff;
  dv.setBigUint64(9, BigInt(e.joinablePartyId), true);
  dv.setBigUint64(17, BigInt(e.updatedMs), true);
  return packMp1Frame(OP.PRESENCE_DELTA, 0, p);
}

export function encodeSocialEvent(kind: number, peerAccountId: number): Uint8Array {
  const p = new Uint8Array(9);
  p[0] = kind & 0xff;
  new DataView(p.buffer).setBigUint64(1, BigInt(peerAccountId), true);
  return packMp1Frame(OP.SOCIAL_EVENT, 0, p);
}

export function encodePartyInviteNotify(
  partyInviteId: number,
  partyId: number,
  fromAccountId: number,
  expiresAtMs: number,
): Uint8Array {
  const p = new Uint8Array(32);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(partyInviteId), true);
  dv.setBigUint64(8, BigInt(partyId), true);
  dv.setBigUint64(16, BigInt(fromAccountId), true);
  dv.setBigUint64(24, BigInt(expiresAtMs), true);
  return packMp1Frame(OP.PARTY_INVITE_NOTIFY, 0, p);
}

export interface WireMemberRecord {
  deviceId: number;
  accountId: number;
  rootPubkey: Uint8Array;
  devicePubkey: Uint8Array;
  deviceCwt: Uint8Array;
  endpointBlob: Uint8Array;
  joinedSeq: number;
  connected: boolean;
}

function encodeMemberRecordBytes(m: WireMemberRecord): Uint8Array {
  const len = 8 + 8 + 32 + 32 + 2 + m.deviceCwt.byteLength + 2 + m.endpointBlob.byteLength + 8 + 1;
  const buf = new Uint8Array(len);
  const dv = new DataView(buf.buffer);
  let off = 0;
  dv.setBigUint64(off, BigInt(m.deviceId), true);
  off += 8;
  dv.setBigUint64(off, BigInt(m.accountId), true);
  off += 8;
  buf.set(m.rootPubkey, off);
  off += 32;
  buf.set(m.devicePubkey, off);
  off += 32;
  dv.setUint16(off, m.deviceCwt.byteLength, true);
  off += 2;
  buf.set(m.deviceCwt, off);
  off += m.deviceCwt.byteLength;
  dv.setUint16(off, m.endpointBlob.byteLength, true);
  off += 2;
  buf.set(m.endpointBlob, off);
  off += m.endpointBlob.byteLength;
  dv.setBigUint64(off, BigInt(m.joinedSeq), true);
  off += 8;
  buf[off] = m.connected ? 1 : 0;
  return buf;
}

export function encodePartySnapshot(args: {
  partyId: number;
  partyEpoch: number;
  leaderAccountId: number;
  leaderDeviceId: number;
  visibility: number;
  joinMode: number;
  relayPolicy: number;
  maxMembers: number;
  pinnedRelayUrl: string;
  members: WireMemberRecord[];
}): Uint8Array {
  const urlBytes = enc.encode(args.pinnedRelayUrl);
  const memberChunks = args.members.map(encodeMemberRecordBytes);
  const membersLen = memberChunks.reduce((a, b) => a + b.byteLength, 0);
  const headerLen = 8 + 8 + 8 + 8 + 4 + 2 + urlBytes.byteLength + 1;
  const p = new Uint8Array(headerLen + membersLen);
  const dv = new DataView(p.buffer);
  let off = 0;
  dv.setBigUint64(off, BigInt(args.partyId), true);
  off += 8;
  dv.setBigUint64(off, BigInt(args.partyEpoch), true);
  off += 8;
  dv.setBigUint64(off, BigInt(args.leaderAccountId), true);
  off += 8;
  dv.setBigUint64(off, BigInt(args.leaderDeviceId), true);
  off += 8;
  p[off++] = args.visibility & 0xff;
  p[off++] = args.joinMode & 0xff;
  p[off++] = args.relayPolicy & 0xff;
  p[off++] = args.maxMembers & 0xff;
  dv.setUint16(off, urlBytes.byteLength, true);
  off += 2;
  p.set(urlBytes, off);
  off += urlBytes.byteLength;
  p[off++] = args.members.length & 0xff;
  for (const chunk of memberChunks) {
    p.set(chunk, off);
    off += chunk.byteLength;
  }
  return packMp1Frame(OP.PARTY_SNAPSHOT, 0, p);
}

export function encodePartyMemberJoined(partyEpoch: number, m: WireMemberRecord): Uint8Array {
  const mBytes = encodeMemberRecordBytes(m);
  const p = new Uint8Array(8 + mBytes.byteLength);
  new DataView(p.buffer).setBigUint64(0, BigInt(partyEpoch), true);
  p.set(mBytes, 8);
  return packMp1Frame(OP.PARTY_MEMBER_JOINED, 0, p);
}

export function encodePartyMemberUpdated(
  partyEpoch: number,
  deviceId: number,
  connected: boolean,
  deviceCwt: Uint8Array,
  endpointBlob: Uint8Array,
): Uint8Array {
  const p = new Uint8Array(8 + 8 + 1 + 2 + deviceCwt.byteLength + 2 + endpointBlob.byteLength);
  const dv = new DataView(p.buffer);
  let off = 0;
  dv.setBigUint64(off, BigInt(partyEpoch), true);
  off += 8;
  dv.setBigUint64(off, BigInt(deviceId), true);
  off += 8;
  p[off++] = connected ? 1 : 0;
  dv.setUint16(off, deviceCwt.byteLength, true);
  off += 2;
  p.set(deviceCwt, off);
  off += deviceCwt.byteLength;
  dv.setUint16(off, endpointBlob.byteLength, true);
  off += 2;
  p.set(endpointBlob, off);
  return packMp1Frame(OP.PARTY_MEMBER_UPDATED, 0, p);
}

export function encodePartyMemberLeft(
  partyEpoch: number,
  deviceId: number,
  accountId: number,
  reason: number,
): Uint8Array {
  const p = new Uint8Array(25);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(partyEpoch), true);
  dv.setBigUint64(8, BigInt(deviceId), true);
  dv.setBigUint64(16, BigInt(accountId), true);
  p[24] = reason & 0xff;
  return packMp1Frame(OP.PARTY_MEMBER_LEFT, 0, p);
}

export function encodePartyLeaderChanged(
  partyEpoch: number,
  newLeaderAccountId: number,
  newLeaderDeviceId: number,
  reason: number,
): Uint8Array {
  const p = new Uint8Array(25);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(partyEpoch), true);
  dv.setBigUint64(8, BigInt(newLeaderAccountId), true);
  dv.setBigUint64(16, BigInt(newLeaderDeviceId), true);
  p[24] = reason & 0xff;
  return packMp1Frame(OP.PARTY_LEADER_CHANGED, 0, p);
}

export function encodePartyJoinRequestEvent(
  requestId: number,
  accountId: number,
  deviceId: number,
  rootPubkey: Uint8Array,
  devicePubkey: Uint8Array,
): Uint8Array {
  const p = new Uint8Array(88);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(requestId), true);
  dv.setBigUint64(8, BigInt(accountId), true);
  dv.setBigUint64(16, BigInt(deviceId), true);
  p.set(rootPubkey, 24);
  p.set(devicePubkey, 56);
  return packMp1Frame(OP.PARTY_JOIN_REQUEST_EVENT, 0, p);
}

export function encodePartyDisbanded(partyEpoch: number, reason: number): Uint8Array {
  const p = new Uint8Array(9);
  new DataView(p.buffer).setBigUint64(0, BigInt(partyEpoch), true);
  p[8] = reason & 0xff;
  return packMp1Frame(OP.PARTY_DISBANDED, 0, p);
}

export function encodeInboxNotify(
  dropId: number,
  senderAccountId: number,
  createdAtMs: number,
  expiresAtMs: number,
  ciphertextLen: number,
): Uint8Array {
  const p = new Uint8Array(36);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(dropId), true);
  dv.setBigUint64(8, BigInt(senderAccountId), true);
  dv.setBigUint64(16, BigInt(createdAtMs), true);
  dv.setBigUint64(24, BigInt(expiresAtMs), true);
  dv.setUint32(32, ciphertextLen >>> 0, true);
  return packMp1Frame(OP.INBOX_NOTIFY, 0, p);
}

export function encodeInboxAcked(dropId: number, deviceId: number): Uint8Array {
  const p = new Uint8Array(16);
  const dv = new DataView(p.buffer);
  dv.setBigUint64(0, BigInt(dropId), true);
  dv.setBigUint64(8, BigInt(deviceId), true);
  return packMp1Frame(OP.INBOX_ACKED, 0, p);
}

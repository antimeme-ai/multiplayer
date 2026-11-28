import { WorkerEntrypoint } from "cloudflare:workers";
import { AccountDO } from "./account_do";
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToBase64Url,
  hashAccountInviteSecret,
  hashPartyInviteSecret,
  isValidSafeId,
  parseDecimalSafeId,
  randomGlobalId,
  sha256,
  toUint8Array,
} from "./binary";
import {
  evaluateAccountAccessToOrgParty,
  isRelayAllowedForOrg,
  OPERATOR_RELAYS,
  OPERATOR_RELAY_URLS,
} from "./org_policy";
import {
  addOrgRelay,
  createOrgGroup,
  grantOrgGuest,
  listAccountOrgs,
  offboardOrgMember,
  removeOrgRelay,
  retryPendingOrgEnforcements,
  revokeOrgGuest,
  updateGroupPolicy,
  updateOrgPolicy,
} from "./org_service";
import { PartyDO } from "./party_do";
import { verifyRoomAssertionHeader } from "./room_client/handoff";
import type {
  PortalAccountEmailRemoveResult,
  PortalAccountEmailVerifyResult,
  PortalApproveCliFlowResult,
  PortalAuthFlowInspectResult,
  PortalAuthJoinResult,
  PortalCompleteLoginResult,
  PortalEmailLoginVerifyResult,
  PortalEmailStartResult,
  PortalGuestJoinResult,
  PortalHasSessionResult,
  PortalInviteQuotaView,
  PortalIssuedInviteView,
  PortalLiveStatsResult,
  PortalLoginStatusResult,
  PortalMemberPartySummaryResult,
  PortalMintInviteResult,
  PortalOAuthCallbackResult,
  PortalOAuthClaimCompleteResult,
  PortalOAuthClaimInspectResult,
  PortalOAuthIdentityView,
  PortalOAuthStartResult,
  PortalOrgActionResult,
  PortalPartyActionResult,
  PortalPartyInviteMintResult,
  PortalPartyView,
  PortalPasskeyDeleteResult,
  PortalPasskeyLoginBeginResult,
  PortalPasskeyRegisterBeginResult,
  PortalPasskeyRegisterFinishResult,
  PortalPasskeySignupBeginResult,
  PortalPasskeySignupFinishResult,
  PortalPublicRoomResult,
  PortalRevokeInviteResult,
  PortalRevokeResult,
  PortalRpcClient,
  PortalSessionMeResult,
  PortalSnapshotResult,
  PortalSocialActionResult,
  PortalSocialEdgeView,
  PortalStageInviteResult,
  PortalStartLoginContext,
  PortalStartLoginResult,
  PortalWsTicketResult,
} from "./portal_types";
import {
  approveAuthSessionFlowForAccount,
  authenticateCloudBearerToken,
  consumeEmailMagicCodeAtomically,
  createMp2RoomForCaller,
  extractBearerToken,
  getPublicRoomByCode,
  getPublicRoomByHandle,
  handleAuthEmailStart,
  handleAuthEmailVerify,
  handleAuthSessionPoll,
  handleAuthSessionStart,
  handleFriendsLive,
  handlePartyInviteMint,
  handlePartyInviteRevoke,
  handlePartySummary,
  handleRoomsCreate,
  handleRoomsEnter,
  handleRoomsInvite,
  handleRoomsLeave,
  inspectAuthSessionFlow,
  isEmailLoginConfigured,
  issueRoomGuestToken,
  linkAccountRecoveryEmail,
  maskRecoveryEmail,
  normalizeUserCode8,
  startEmailMagicCode,
  verifyEmailMagicCodeOnly,
  verifyMp2WsGuestOrBearer,
} from "./rooms_and_cloud";
import {
  generateCloudEd25519Keypair,
  generateRoomCode,
  hashWsTicketToken,
  isDevFallbackKekAllowed,
  makeDefaultMp2Endpoint,
  MissingCryptoSecretError,
  normalizeRoomCode,
  PENDING_INVITE_TTL_MS,
  sanitizePrintableText,
  sealPendingInviteCookie,
  unsealPendingInviteCookie,
} from "./cloud_crypto";
import {
  buildOAuthAuthorizeUrl,
  exchangeOAuthCodeForIdentity,
  generatePkcePair,
  getOAuthProviderCredentials,
  hashOAuthBinding,
  hashOAuthState,
  listConfiguredOAuthProviders,
  OAUTH_CLAIM_TTL_MS,
  OAUTH_PROVIDER_IDS,
  OAUTH_STATE_TTL_MS,
  oauthCallbackUrl,
  parseOAuthProviderSlug,
  providerSlugFromId,
  sealOAuthClaimCookie,
  unsealOAuthClaimCookie,
} from "./oauth";
import type { AuthResult, Env } from "./types";
import { classifyRouteFamily, emitTelemetry } from "./telemetry";
import { fontSrcOrigin, renderBrowserLoginPage, renderPublicPartyPage } from "./web_party_ui";
import { verifyPasskeyAssertion, verifyPasskeyRegistration } from "./webauthn";
import {
  wasmComputeSafetyNumber,
  wasmValidateEndpoint,
  wasmValidateHandle,
  wasmValidatePubkeyStrict,
  wasmVerifyDeviceCwt,
  wasmVerifyEncSubkeyCert,
  wasmVerifyRfc9421,
} from "./wasm_bridge";

export { AccountDO, PartyDO };

const MAX_BODY_BYTES = 16 * 1024;
const MAX_INBOX_BODY_BYTES = 96 * 1024;
const MAX_MLS_BODY_BYTES = 256 * 1024;
const MIN_INBOX_TTL_MS = 5 * 60 * 1000;
const MAX_INBOX_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_HEADER_BYTES = 4096;
const MAX_LED_PARTIES = 6;
const HANDLE_HOLD_MS = 30 * 24 * 60 * 60 * 1000;
const WEB_LOGIN_TTL_MS = 5 * 60 * 1000;
const MAX_PENDING_WEB_LOGINS = 5000;
const MAX_PENDING_LOGINS_PER_IP = 5;
const WEB_LOGIN_PRUNE_INTERVAL_MS = 15_000;
const DEVICE_LINK_PRUNE_INTERVAL_MS = 15_000;
const PASSKEY_CHAL_TTL_MS = 5 * 60 * 1000;
const MAX_PASSKEY_CHALS_PER_IP = 10;
const MAX_SIGNUPS_PER_IP_24H = 5;
const SIGNUP_RATE_WINDOW_MS = 24 * 60 * 60 * 1000;
const PASSKEY_RP_ID = "multiplayer.tech";
const PASSKEY_ORIGIN = "https://multiplayer.tech";
const MEMBER_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MEMBER_INVITE_COOLDOWN_MS = 60_000;
const MEMBER_INVITE_GLOBAL_24H_CAP = 50;
const HEALTH_DB_OK_CACHE_MS = 10_000;
const HEALTH_DB_FAIL_CACHE_MS = 2_000;

const VALID_DO_HINTS = new Set(["wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"]);

function doCreationOptions(env: Env): DurableObjectNamespaceGetDurableObjectOptions | undefined {
  const hint = (env.DO_LOCATION_HINT ?? "").trim().toLowerCase();
  if (hint && VALID_DO_HINTS.has(hint)) {
    return { locationHint: hint as DurableObjectLocationHint };
  }
  return undefined;
}

let cachedDbHealth: { ok: boolean; expiresAtMs: number } | null = null;
let inFlightDbHealth: Promise<boolean> | null = null;

async function probeControlDbHealth(env: Env, nowMs: number): Promise<boolean> {
  if (cachedDbHealth && nowMs < cachedDbHealth.expiresAtMs) {
    return cachedDbHealth.ok;
  }
  if (!inFlightDbHealth) {
    inFlightDbHealth = (async () => {
      try {
        const row = await env.CONTROL_DB.prepare("SELECT 1 AS ok").first<{ ok: number }>();
        const ok = Number(row?.ok) === 1;
        cachedDbHealth = {
          ok,
          expiresAtMs: Date.now() + (ok ? HEALTH_DB_OK_CACHE_MS : HEALTH_DB_FAIL_CACHE_MS),
        };
        return ok;
      } catch {
        cachedDbHealth = { ok: false, expiresAtMs: Date.now() + HEALTH_DB_FAIL_CACHE_MS };
        return false;
      } finally {
        inFlightDbHealth = null;
      }
    })();
  }
  return inFlightDbHealth;
}
const MEMBER_INVITE_GLOBAL_WINDOW_MS = 24 * 60 * 60 * 1000;
const CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const enc = new TextEncoder();

let lastWebLoginPruneMs = 0;
let lastDeviceLinkPruneMs = 0;
let lastPasskeyChalPruneMs = 0;

function normalizeIpForRateLimit(rawIp: string): string {
  const ip = rawIp.trim().toLowerCase();
  if (!ip || ip === "unknown") return "unknown";
  if (ip.startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v4)) return v4;
  }
  if (!ip.includes(":")) return ip;
  const halves = ip.split("::");
  let groups: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const fill = Math.max(0, 8 - left.length - right.length);
    groups = [...left, ...Array<string>(fill).fill("0"), ...right];
  } else {
    groups = ip.split(":");
  }
  return groups.slice(0, 4).map((g) => g.padStart(4, "0")).join(":") + "::/64";
}

function encodeCrockford8(fiveBytes: Uint8Array): { canonical: string; formatted: string } {
  const bits =
    (BigInt(fiveBytes[0]!) << 32n) |
    (BigInt(fiveBytes[1]!) << 24n) |
    (BigInt(fiveBytes[2]!) << 16n) |
    (BigInt(fiveBytes[3]!) << 8n) |
    BigInt(fiveBytes[4]!);
  let canonical = "";
  for (let i = 0; i < 8; i++) {
    const shift = BigInt(35 - i * 5);
    const idx = Number((bits >> shift) & 0x1fn);
    canonical += CROCKFORD_B32[idx]!;
  }
  return { canonical, formatted: `${canonical.slice(0, 4)}-${canonical.slice(4)}` };
}

async function deriveUserCodeFromBinding(
  browserBinding: string,
): Promise<{ canonical: string; formatted: string }> {
  // Deterministic 40-bit Crockford code derived from 256-bit browserBinding (preimage-resistant).
  const digest = await sha256(enc.encode(`mpwebcode1:${browserBinding}`));
  return encodeCrockford8(digest.subarray(0, 5));
}

function normalizeWebUserCode(raw: string): string | null {
  if (raw.length > 32) return null;
  // Require strictly printable ASCII before folding
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return null;
  }
  const stripped = raw
    .trim()
    .toUpperCase()
    .replace(/[-\s]/g, "")
    .replace(/[IL]/g, "1")
    .replace(/O/g, "0");
  if (stripped.length !== 8) return null;
  if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(stripped)) return null;
  return stripped;
}

async function hashWebUserCode(canonical8: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpweblogin1:${canonical8}`));
}

async function hashWebBrowserBinding(binding: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpwebbind1:${binding}`));
}

async function hashWebIpPrefix(normIp: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpwebip1:${normIp}`));
}

async function computeDeviceFingerprint(devicePubkey: Uint8Array): Promise<string> {
  const prefix = enc.encode("mpdevfp2:");
  const buf = new Uint8Array(prefix.byteLength + devicePubkey.byteLength);
  buf.set(prefix, 0);
  buf.set(devicePubkey, prefix.byteLength);
  const digest = await sha256(buf);
  const hex = bytesToHex(digest.subarray(0, 16));
  return `${hex.slice(0, 8)}-${hex.slice(8, 16)}-${hex.slice(16, 24)}-${hex.slice(24, 32)}`;
}

async function hashDeviceLinkCode(canonical8: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpdevlink1:${canonical8}`));
}

async function hashDevicePollToken(pollToken: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpdevpoll1:${pollToken}`));
}

async function hashDeviceLinkNonce(
  devicePubkey: Uint8Array,
  path: string,
  nonce: string,
): Promise<Uint8Array> {
  const prefix = enc.encode("mpdevnonce1:");
  const suffix = enc.encode(`\0${path}\0${nonce}`);
  const buf = new Uint8Array(prefix.byteLength + devicePubkey.byteLength + suffix.byteLength);
  buf.set(prefix, 0);
  buf.set(devicePubkey, prefix.byteLength);
  buf.set(suffix, prefix.byteLength + devicePubkey.byteLength);
  return sha256(buf);
}

function sanitizeDeviceLabel(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length > 64) return null;
  // Strictly printable ASCII (0x20..0x7e) to block C0/C1 terminal controls & BiDi overrides!
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return null;
  }
  return trimmed;
}

function extractRequestCountry(request: Request): string {
  const cf = (request as Request & { cf?: { country?: unknown } }).cf;
  const c = typeof cf?.country === "string" ? cf.country.trim().toUpperCase() : "";
  return /^[A-Z]{2}$/.test(c) ? c : "";
}

function parseDeviceLinkPollToken(raw: string): string | null {
  if (!raw.startsWith("mpdl1_") || raw.length !== 6 + 43) return null;
  const b64Part = raw.slice(6);
  if (!/^[A-Za-z0-9_-]{43}$/.test(b64Part)) return null;
  const bytes = base64UrlToBytes(b64Part);
  if (!bytes || bytes.byteLength !== 32 || bytesToBase64Url(bytes) !== b64Part) return null;
  return raw;
}

async function hashWebSessionToken(rawToken: Uint8Array): Promise<Uint8Array> {
  const prefix = enc.encode("mpwebsess1:");
  const buf = new Uint8Array(prefix.byteLength + rawToken.byteLength);
  buf.set(prefix, 0);
  buf.set(rawToken, prefix.byteLength);
  return sha256(buf);
}

async function hashPasskeyCredId(credId: Uint8Array): Promise<Uint8Array> {
  const prefix = enc.encode("mppkcred1:");
  const buf = new Uint8Array(prefix.byteLength + credId.byteLength);
  buf.set(prefix, 0);
  buf.set(credId, prefix.byteLength);
  return sha256(buf);
}

async function hashPasskeyChallenge(challengeB64u: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mppkchal1:${challengeB64u}`));
}

async function hashPasskeyBinding(bindingB64u: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mppkbind1:${bindingB64u}`));
}

function parsePasskeyChallengeCookie(
  raw: string,
): { challenge: string; binding: string } | null {
  const dot = raw.indexOf(".");
  if (dot !== 43 || raw.length !== 87) return null;
  const challenge = raw.slice(0, 43);
  const binding = raw.slice(44);
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge) || !/^[A-Za-z0-9_-]{43}$/.test(binding)) return null;
  return { challenge, binding };
}

function parseSessionCookieValue(raw: string): { accountId: number; rawToken: Uint8Array } | null {
  if (raw.length > 64) return null;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot >= raw.length - 1) return null;
  const accountId = parseDecimalSafeId(raw.slice(0, dot));
  if (accountId === null) return null;
  const b64Part = raw.slice(dot + 1);
  if (b64Part.length !== 43 || !/^[A-Za-z0-9_-]{43}$/.test(b64Part)) return null;
  const rawToken = base64UrlToBytes(b64Part);
  if (!rawToken || rawToken.byteLength !== 32) return null;
  // Canonical base64url round-trip check
  if (bytesToBase64Url(rawToken) !== b64Part) return null;
  return { accountId, rawToken };
}

// ---------------------------------------------------------------------------
// Edge IP / Target-Account In-Isolate True-LRU Sliding-Window Rate Limiter
// (Dedicated Map for portal/approval routes so /v1/health cannot evict auth buckets!)
// ---------------------------------------------------------------------------

interface EdgeBucket {
  tokens: number;
  lastMs: number;
}
const edgeBuckets = new Map<string, EdgeBucket>();
const portalAuthBuckets = new Map<string, EdgeBucket>();
const MAX_EDGE_BUCKETS = 4096;

function allowRateInMap(
  map: Map<string, EdgeBucket>,
  key: string,
  cap: number,
  refillPerSec: number,
  nowMs: number,
): boolean {
  let b = map.get(key);
  if (!b) {
    if (map.size >= MAX_EDGE_BUCKETS) {
      const firstKey = map.keys().next().value;
      if (firstKey !== undefined) map.delete(firstKey);
    }
    b = { tokens: cap - 1, lastMs: nowMs };
    map.set(key, b);
    return true;
  }
  // True LRU: refresh insertion order on hit!
  map.delete(key);
  const elapsedSec = Math.max(0, (nowMs - b.lastMs) / 1000);
  b.tokens = Math.min(cap, b.tokens + elapsedSec * refillPerSec);
  b.lastMs = Math.max(b.lastMs, nowMs);
  if (b.tokens < 1) {
    map.set(key, b);
    return false;
  }
  b.tokens -= 1;
  map.set(key, b);
  return true;
}

function allowEdgeRate(key: string, cap: number, refillPerSec: number, nowMs: number): boolean {
  return allowRateInMap(edgeBuckets, key, cap, refillPerSec, nowMs);
}

function allowPortalAuthRate(
  key: string,
  cap: number,
  refillPerSec: number,
  nowMs: number,
): boolean {
  return allowRateInMap(portalAuthBuckets, key, cap, refillPerSec, nowMs);
}

function getClientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "local";
}

function jsonResp(status: number, body: unknown, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

function bytesToHex(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.byteLength; i++) {
    out += (b[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function hasPathHygieneViolation(rawUrl: string): boolean {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd < 0) return true;
  const pathStart = rawUrl.indexOf("/", schemeEnd + 3);
  if (pathStart < 0) return false;
  const qIdx = rawUrl.indexOf("?", pathStart);
  const rawPath = qIdx >= 0 ? rawUrl.slice(pathStart, qIdx) : rawUrl.slice(pathStart);
  if (rawPath.includes("//") || rawPath.includes("\\") || rawPath.includes("%")) {
    return true;
  }
  for (const s of rawPath.split("/")) {
    if (s === "." || s === "..") return true;
  }
  return false;
}

function extractKeyIdFromSigInput(sigInput: string): string | null {
  if (sigInput.length > MAX_HEADER_BYTES) return null;
  // Reject multi-label Signature-Input headers (commas outside quotes) at gateway!
  const closeParen = sigInput.indexOf(")");
  if (closeParen < 0 || sigInput.slice(closeParen + 1).includes(",")) return null;
  // Support RFC 8941 optional SP after `;` before `keyid=`!
  const m = sigInput.match(/;\s*keyid="([^"]{1,64})"/);
  return m ? m[1]! : null;
}

function parseAccountIdFromKeyId(keyid: string): number | null {
  const dot = keyid.indexOf(".");
  if (dot <= 0) return null;
  const prefix = keyid.slice(0, dot);
  if (prefix === "reg" || prefix === "rec" || prefix === "link") return null;
  return parseDecimalSafeId(prefix);
}

async function readBoundedBody(
  request: Request,
  maxBytes: number = MAX_BODY_BYTES,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; error: string }> {
  if (request.headers.get("content-encoding") !== null) {
    return { ok: false, status: 415, error: "content_encoding_forbidden" };
  }
  const contentLen = request.headers.get("content-length");
  if (contentLen !== null) {
    const n = Number(contentLen);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large" };
    }
  }
  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413, error: "payload_too_large" };
      }
      chunks.push(value);
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, bytes: out };
}

function parseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  if (bytes.byteLength === 0) return {};
  try {
    const v = JSON.parse(new TextDecoder().decode(bytes));
    if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
    return v as Record<string, unknown>;
  } catch {
    return null;
  }
}

function hasUnknownKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) return true;
  }
  return false;
}

async function accountExistsInD1(env: Env, accountId: number): Promise<boolean> {
  const row = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
  )
    .bind(accountId)
    .first();
  return row !== null;
}

async function lookupPeerInfoBatch(
  env: Env,
  peerIds: number[],
): Promise<Map<number, { handle: string; rootPubkey: Uint8Array }>> {
  const peerInfoById = new Map<number, { handle: string; rootPubkey: Uint8Array }>();
  if (peerIds.length === 0) return peerInfoById;
  const uniqueIds = Array.from(new Set(peerIds));
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < uniqueIds.length; i += 50) {
    const chunk = uniqueIds.slice(i, i + 50);
    const placeholders = chunk.map(() => "?").join(",");
    stmts.push(
      env.CONTROL_DB.prepare(
        `SELECT account_id, handle, root_pubkey FROM accounts_index WHERE status = 0 AND account_id IN (${placeholders})`,
      ).bind(...chunk),
    );
  }
  const batchRes = await env.CONTROL_DB.batch(stmts);
  for (const res of batchRes) {
    for (const r of (res.results ?? []) as Array<Record<string, unknown>>) {
      peerInfoById.set(Number(r.account_id), {
        handle: String(r.handle),
        rootPubkey: toUint8Array(r.root_pubkey),
      });
    }
  }
  return peerInfoById;
}

async function partyIsActiveInD1(env: Env, partyId: number): Promise<boolean> {
  const row = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  return row !== null;
}

function isPartyRequestsPath(path: string): boolean {
  return /^\/v1\/parties\/[1-9][0-9]{0,15}\/requests$/.test(path);
}

// ---------------------------------------------------------------------------
// POST /v1/accounts/register (Atomic D1 batch() + Kill-After-Commit Resume)
// ---------------------------------------------------------------------------

const REGISTER_KEYS = new Set([
  "invite_secret",
  "handle",
  "root_pubkey_b64",
  "device_pubkey_b64",
  "device_label",
  "device_cwt_b64",
]);

async function resumeExistingRedemption(
  env: Env,
  existing: Record<string, unknown>,
  rootPk: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const storedRoot = toUint8Array(existing.root_pubkey);
  if (!bytesEqual(storedRoot, rootPk)) {
    return jsonResp(409, { error: "idempotency_key_conflict" });
  }
  const accountId = Number(existing.account_id);
  const deviceId = Number(existing.device_id);
  const storedHandle = String(existing.handle);
  const storedDevPk = toUint8Array(existing.device_pubkey);
  const storedCwt = toUint8Array(existing.device_cwt);

  // Gate #2 H3 / GLM M8: derive cwtExpiresMs from the STORED CWT, never mixing incoming request's CWT expiry!
  const verifiedStoredCwt = wasmVerifyDeviceCwt(
    storedRoot,
    storedDevPk,
    Math.floor(nowMs / 1000),
    storedCwt,
  );
  const storedCwtExpiresMs = verifiedStoredCwt.ok
    ? verifiedStoredCwt.expSec * 1000
    : nowMs + 86_400_000;

  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const initRes = await acctStub.initAccount({
    accountId,
    rootPubkey: storedRoot,
    handle: storedHandle,
    deviceId,
    devicePubkey: storedDevPk,
    deviceLabel: "",
    deviceCwt: storedCwt,
    cwtExpiresMs: storedCwtExpiresMs,
    nowMs,
  });
  if (!initRes.ok) {
    return jsonResp(500, { error: initRes.error });
  }
  return jsonResp(201, {
    account_id: accountId,
    device_id: deviceId,
    handle: storedHandle,
  });
}

async function handleRegister(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  // Edge IP rate limit before any WASM crypto or D1 reads (Gate #2 H2 / Claude H1)!
  if (!allowEdgeRate(`reg:${getClientIp(request)}`, 20, 0.5, nowMs)) {
    return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
  }

  const idemKey = request.headers.get("idempotency-key") ?? "";
  if (idemKey.length < 16 || idemKey.length > 64) {
    return jsonResp(400, { error: "missing_or_invalid_idempotency_key" });
  }
  const obj = parseJsonObject(body);
  if (!obj || hasUnknownKeys(obj, REGISTER_KEYS)) {
    return jsonResp(400, { error: "invalid_json" });
  }

  const inviteSecretStr = typeof obj.invite_secret === "string" ? obj.invite_secret : "";
  const rawHandle = typeof obj.handle === "string" ? obj.handle : "";
  const rootPkB64 = typeof obj.root_pubkey_b64 === "string" ? obj.root_pubkey_b64 : "";
  const devPkB64 = typeof obj.device_pubkey_b64 === "string" ? obj.device_pubkey_b64 : "";
  const devLabel = obj.device_label === undefined ? "" : sanitizeDeviceLabel(obj.device_label);
  if (devLabel === null) {
    return jsonResp(400, { error: "invalid_device_label" });
  }
  const devCwtB64 = typeof obj.device_cwt_b64 === "string" ? obj.device_cwt_b64 : "";

  const handleRes = wasmValidateHandle(rawHandle);
  if (!handleRes.ok) {
    return jsonResp(400, { error: handleRes.reserved ? "handle_reserved" : "invalid_handle" });
  }
  const rootPk = base64ToBytes(rootPkB64);
  const devPk = base64ToBytes(devPkB64);
  const devCwt = base64ToBytes(devCwtB64);
  if (
    !rootPk ||
    !devPk ||
    !devCwt ||
    !wasmValidatePubkeyStrict(rootPk) ||
    !wasmValidatePubkeyStrict(devPk)
  ) {
    return jsonResp(400, { error: "invalid_key_material" });
  }

  const sigInput = request.headers.get("signature-input") ?? "";
  const sigHeader = request.headers.get("signature") ?? "";
  if (sigInput.length > MAX_HEADER_BYTES || sigHeader.length > MAX_HEADER_BYTES) {
    return jsonResp(401, { error: "invalid_signature" });
  }
  const keyid = extractKeyIdFromSigInput(sigInput);
  const rootSha = await sha256(rootPk);
  const expectedRegKeyId = `reg.${bytesToHex(rootSha.subarray(0, 16))}`;
  if (keyid !== expectedRegKeyId) {
    return jsonResp(401, { error: "invalid_registration_keyid" });
  }

  const rfcRes = wasmVerifyRfc9421({
    pubkey: rootPk,
    nowSec: Math.floor(nowMs / 1000),
    method: request.method,
    expectedAuthority: env.EXPECTED_AUTHORITY,
    authority: url.host,
    path: url.pathname,
    query: url.search.length > 0 ? url.search : "?",
    contentType: request.headers.get("content-type"),
    contentDigest: request.headers.get("content-digest"),
    hasContentEncoding: request.headers.get("content-encoding") !== null,
    signatureInput: sigInput,
    signatureHeader: sigHeader,
    body,
  });
  if (!rfcRes.ok) {
    if (rfcRes.code === "clock_skew" || rfcRes.code === "expired") {
      return jsonResp(401, { error: rfcRes.code, server_now_ms: nowMs });
    }
    return jsonResp(401, { error: "invalid_signature" });
  }
  // Cross-check WASM-parsed keyid against expectedRegKeyId!
  if (rfcRes.keyid !== expectedRegKeyId) {
    return jsonResp(401, { error: "invalid_registration_keyid" });
  }

  const cwtRes = wasmVerifyDeviceCwt(rootPk, devPk, Math.floor(nowMs / 1000), devCwt);
  if (!cwtRes.ok) {
    return jsonResp(400, { error: "invalid_device_cwt" });
  }
  const cwtExpiresMs = cwtRes.expSec * 1000;

  const idemHash = await sha256(enc.encode(`reg:${idemKey}`));
  const existingRedemption = await env.CONTROL_DB.prepare(
    `SELECT account_id, root_pubkey, device_id, device_pubkey, device_cwt, handle
     FROM account_invite_redemptions WHERE idempotency_hash = ?`,
  )
    .bind(idemHash)
    .first();

  if (existingRedemption) {
    return resumeExistingRedemption(env, existingRedemption, rootPk, nowMs);
  }

  if (!inviteSecretStr.startsWith("mpinv1_")) {
    return jsonResp(403, { error: "invalid_invite" });
  }
  const rawInviteBytes = base64UrlToBytes(inviteSecretStr.slice("mpinv1_".length));
  if (!rawInviteBytes || rawInviteBytes.byteLength !== 32) {
    return jsonResp(403, { error: "invalid_invite" });
  }
  const inviteSecretHash = await hashAccountInviteSecret(rawInviteBytes);

  const hold = await env.CONTROL_DB.prepare(
    "SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?",
  )
    .bind(handleRes.normalized)
    .first();
  if (hold) {
    const exp = Number(hold.expires_at_ms);
    if (exp === 0 || exp > nowMs) {
      return jsonResp(409, { error: "handle_unavailable" });
    }
  }

  const invRow = await env.CONTROL_DB.prepare(
    `SELECT invite_id FROM account_invites
     WHERE secret_hash = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses`,
  )
    .bind(inviteSecretHash, nowMs)
    .first();
  if (!invRow) {
    return jsonResp(403, { error: "invalid_or_expired_invite" });
  }
  const inviteId = Number(invRow.invite_id);

  // Check if this invite is an org-bound preprovisioned invite (invite_kind = 2)
  const orgBinding = await env.CONTROL_DB.prepare(
    "SELECT org_id, initial_org_role FROM org_invite_bindings WHERE invite_id = ?",
  )
    .bind(inviteId)
    .first();
  const boundOrgId = orgBinding ? Number(orgBinding.org_id) : null;
  const boundOrgRole = orgBinding ? Number(orgBinding.initial_org_role) : 0;

  const accountId = randomGlobalId();
  const deviceId = randomGlobalId();

  // Single atomic D1 batch() enforcing handle_holds, issuer status=0, AND (for org invites)
  // org status=0, active seat cap < max_seats, and all bound groups status=0 inside Statement 2!
  const batchStmts: D1PreparedStatement[] = [
    env.CONTROL_DB.prepare(
      "UPDATE account_invites SET use_count = use_count + 1 WHERE invite_id = ?",
    ).bind(inviteId),
    boundOrgId !== null
      ? env.CONTROL_DB.prepare(
          `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
           SELECT ?, ?, ?, ?, 0, ?, ?
           FROM account_invites
           WHERE invite_id = ?
             AND revoked_at_ms IS NULL
             AND expires_at_ms > ?
             AND (
               account_invites.issuer_account_id IS NULL
               OR EXISTS (
                 SELECT 1 FROM accounts_index issuer
                 WHERE issuer.account_id = account_invites.issuer_account_id
                   AND issuer.status = 0
               )
             )
             AND EXISTS (
               SELECT 1 FROM orgs o
               WHERE o.org_id = ?
                 AND o.status = 0
                 AND (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.org_id AND m.status = 0) < o.max_seats
             )
             AND NOT EXISTS (
               SELECT 1 FROM org_invite_binding_groups bg
               JOIN org_groups g ON g.group_id = bg.group_id AND g.org_id = bg.org_id
               WHERE bg.invite_id = ? AND g.status != 0
             )
             AND NOT EXISTS (
               SELECT 1 FROM handle_holds h
               WHERE h.handle_norm = ? AND (h.expires_at_ms = 0 OR h.expires_at_ms > ?)
             )`,
        ).bind(
          accountId,
          rawHandle,
          handleRes.normalized,
          rootPk,
          nowMs,
          nowMs,
          inviteId,
          nowMs,
          boundOrgId,
          inviteId,
          handleRes.normalized,
          nowMs,
        )
      : env.CONTROL_DB.prepare(
          `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
           SELECT ?, ?, ?, ?, 0, ?, ?
           FROM account_invites
           WHERE invite_id = ?
             AND revoked_at_ms IS NULL
             AND expires_at_ms > ?
             AND (
               account_invites.issuer_account_id IS NULL
               OR EXISTS (
                 SELECT 1 FROM accounts_index issuer
                 WHERE issuer.account_id = account_invites.issuer_account_id
                   AND issuer.status = 0
               )
             )
             AND NOT EXISTS (
               SELECT 1 FROM handle_holds h
               WHERE h.handle_norm = ? AND (h.expires_at_ms = 0 OR h.expires_at_ms > ?)
             )`,
        ).bind(
          accountId,
          rawHandle,
          handleRes.normalized,
          rootPk,
          nowMs,
          nowMs,
          inviteId,
          nowMs,
          handleRes.normalized,
          nowMs,
        ),
    env.CONTROL_DB.prepare(
      `INSERT INTO account_invite_redemptions
         (invite_id, account_id, idempotency_hash, root_pubkey, device_id, device_pubkey, device_cwt, handle, redeemed_at_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      inviteId,
      accountId,
      idemHash,
      rootPk,
      deviceId,
      devPk,
      devCwt,
      rawHandle,
      nowMs,
    ),
  ];

  if (boundOrgId !== null) {
    batchStmts.push(
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, ?, ?, 0, ?, ?)`,
      ).bind(boundOrgId, accountId, boundOrgRole, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_group_members (group_id, org_id, account_id, role, joined_at_ms)
         SELECT group_id, org_id, ?, group_role, ?
         FROM org_invite_binding_groups
         WHERE invite_id = ?`,
      ).bind(accountId, nowMs, inviteId),
    );
  }

  try {
    await env.CONTROL_DB.batch(batchStmts);
  } catch {
    // Gate #2 H3 / Kimi M5 / GLM L2: deterministic post-failure classification (zero error-string matching!)
    const concurrentRedemption = await env.CONTROL_DB.prepare(
      `SELECT account_id, root_pubkey, device_id, device_pubkey, device_cwt, handle
       FROM account_invite_redemptions WHERE idempotency_hash = ?`,
    )
      .bind(idemHash)
      .first();
    if (concurrentRedemption) {
      return resumeExistingRedemption(env, concurrentRedemption, rootPk, nowMs);
    }
    const handleTaken = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM accounts_index WHERE handle_norm = ?",
    )
      .bind(handleRes.normalized)
      .first();
    if (handleTaken) return jsonResp(409, { error: "handle_taken" });

    const holdHit = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM handle_holds WHERE handle_norm = ? AND (expires_at_ms = 0 OR expires_at_ms > ?)",
    )
      .bind(handleRes.normalized, nowMs)
      .first();
    if (holdHit) return jsonResp(409, { error: "handle_unavailable" });

    const pkTaken = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM accounts_index WHERE root_pubkey = ?",
    )
      .bind(rootPk)
      .first();
    if (pkTaken) return jsonResp(409, { error: "root_pubkey_already_registered" });

    return jsonResp(403, { error: "invite_redemption_failed" });
  }

  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const initRes = await acctStub.initAccount({
    accountId,
    rootPubkey: rootPk,
    handle: rawHandle,
    deviceId,
    devicePubkey: devPk,
    deviceLabel: devLabel,
    deviceCwt: devCwt,
    cwtExpiresMs,
    nowMs,
  });
  if (!initRes.ok) {
    return jsonResp(500, { error: initRes.error });
  }

  return jsonResp(201, {
    account_id: accountId,
    device_id: deviceId,
    handle: rawHandle,
  });
}

// ---------------------------------------------------------------------------
// POST /v1/accounts/recover-lookup (Root-key PoP lookup without knowing account_id)
// ---------------------------------------------------------------------------

async function handleRecoverLookup(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const normIp = normalizeIpForRateLimit(getClientIp(request));
  if (!allowPortalAuthRate(`reclookup:${normIp}`, 10, 0.2, nowMs)) {
    return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
  }
  const obj = parseJsonObject(body);
  if (
    !obj ||
    hasUnknownKeys(obj, new Set(["root_pubkey_b64"])) ||
    typeof obj.root_pubkey_b64 !== "string"
  ) {
    return jsonResp(400, { error: "invalid_json" });
  }
  const rootPk = base64ToBytes(obj.root_pubkey_b64);
  if (!rootPk || !wasmValidatePubkeyStrict(rootPk)) {
    return jsonResp(400, { error: "invalid_key_material" });
  }

  const sigInput = request.headers.get("signature-input") ?? "";
  const sigHeader = request.headers.get("signature") ?? "";
  if (sigInput.length > MAX_HEADER_BYTES || sigHeader.length > MAX_HEADER_BYTES) {
    return jsonResp(401, { error: "invalid_signature" });
  }
  const keyid = extractKeyIdFromSigInput(sigInput);
  const rootSha = await sha256(rootPk);
  const expectedRecKeyId = `rec.${bytesToHex(rootSha.subarray(0, 16))}`;
  if (keyid !== expectedRecKeyId) {
    return jsonResp(401, { error: "invalid_recovery_keyid" });
  }

  // ALWAYS verify Ed25519 signature BEFORE touching D1 (zero account-existence oracle!)
  const rfcRes = wasmVerifyRfc9421({
    pubkey: rootPk,
    nowSec: Math.floor(nowMs / 1000),
    method: request.method,
    expectedAuthority: env.EXPECTED_AUTHORITY,
    authority: url.host,
    path: url.pathname,
    query: url.search.length > 0 ? url.search : "?",
    contentType: request.headers.get("content-type"),
    contentDigest: request.headers.get("content-digest"),
    hasContentEncoding: request.headers.get("content-encoding") !== null,
    signatureInput: sigInput,
    signatureHeader: sigHeader,
    body,
  });
  if (!rfcRes.ok) {
    if (rfcRes.code === "clock_skew" || rfcRes.code === "expired") {
      return jsonResp(401, { error: rfcRes.code, server_now_ms: nowMs });
    }
    return jsonResp(401, { error: "invalid_signature" });
  }
  if (rfcRes.keyid !== expectedRecKeyId) {
    return jsonResp(401, { error: "invalid_recovery_keyid" });
  }

  const row = await env.CONTROL_DB.prepare(
    "SELECT account_id, status FROM accounts_index WHERE root_pubkey = ?",
  )
    .bind(rootPk)
    .first();
  if (!row) {
    return jsonResp(404, { error: "not_found" });
  }
  if (Number(row.status) !== 0) {
    return jsonResp(403, { error: "revoked" });
  }
  const accountId = Number(row.account_id);
  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const rec = await acctStub.consumeRootRecoveryLookup({
    expectedRootPubkey: rootPk,
    nonce: rfcRes.nonce,
    retainUntilMs: rfcRes.retainUntilMs,
    nowMs,
  });
  if (!rec.ok) {
    const headers: Record<string, string> = {};
    if (rec.retryAfterMs !== undefined) {
      headers["retry-after"] = String(Math.max(1, Math.ceil(rec.retryAfterMs / 1000)));
    }
    return jsonResp(rec.status, { error: rec.error }, headers);
  }
  return jsonResp(200, {
    account_id: rec.accountId,
    handle: rec.handle,
    root_pubkey_b64: bytesToBase64(rec.rootPubkey),
    safety_number: rec.safetyNumber,
    devices: rec.devices.map((d) => ({
      device_id: d.device_id,
      pubkey_b64: bytesToBase64(d.pubkey),
      label: d.label,
      cwt_expires_ms: d.cwt_expires_ms,
      generation: d.generation,
      pop_verified: d.pop_verified,
      created_at_ms: d.created_at_ms,
      revoked_at_ms: d.revoked_at_ms,
    })),
  });
}

// ---------------------------------------------------------------------------
// POST /v1/device-links/claim & /poll (New-device PoP via keyid="link.<32hex>")
// ---------------------------------------------------------------------------

async function verifyDeviceLinkPop(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  devicePubkey: Uint8Array,
  nowMs: number,
): Promise<{ ok: true; nonce: string; retainUntilMs: number } | { ok: false; response: Response }> {
  const sigInput = request.headers.get("signature-input") ?? "";
  const sigHeader = request.headers.get("signature") ?? "";
  if (sigInput.length > MAX_HEADER_BYTES || sigHeader.length > MAX_HEADER_BYTES) {
    return { ok: false, response: jsonResp(401, { error: "invalid_signature" }) };
  }
  const keyid = extractKeyIdFromSigInput(sigInput);
  const devSha = await sha256(devicePubkey);
  const expectedLinkKeyId = `link.${bytesToHex(devSha.subarray(0, 16))}`;
  if (keyid !== expectedLinkKeyId) {
    return { ok: false, response: jsonResp(401, { error: "invalid_link_keyid" }) };
  }
  const rfcRes = wasmVerifyRfc9421({
    pubkey: devicePubkey,
    nowSec: Math.floor(nowMs / 1000),
    method: request.method,
    expectedAuthority: env.EXPECTED_AUTHORITY,
    authority: url.host,
    path: url.pathname,
    query: url.search.length > 0 ? url.search : "?",
    contentType: request.headers.get("content-type"),
    contentDigest: request.headers.get("content-digest"),
    hasContentEncoding: request.headers.get("content-encoding") !== null,
    signatureInput: sigInput,
    signatureHeader: sigHeader,
    body,
  });
  if (!rfcRes.ok) {
    if (rfcRes.code === "clock_skew" || rfcRes.code === "expired") {
      return {
        ok: false,
        response: jsonResp(401, { error: rfcRes.code, server_now_ms: nowMs }),
      };
    }
    return { ok: false, response: jsonResp(401, { error: "invalid_signature" }) };
  }
  if (rfcRes.keyid !== expectedLinkKeyId) {
    return { ok: false, response: jsonResp(401, { error: "invalid_link_keyid" }) };
  }
  return { ok: true, nonce: rfcRes.nonce, retainUntilMs: rfcRes.retainUntilMs };
}

async function handleDeviceLinkClaim(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const normIp = normalizeIpForRateLimit(getClientIp(request));
  if (!allowPortalAuthRate(`dlink_claim:${normIp}`, 10, 0.2, nowMs)) {
    return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
  }
  const obj = parseJsonObject(body);
  if (
    !obj ||
    hasUnknownKeys(obj, new Set(["link_code", "device_pubkey_b64", "device_label"])) ||
    typeof obj.link_code !== "string" ||
    typeof obj.device_pubkey_b64 !== "string"
  ) {
    return jsonResp(400, { error: "invalid_json" });
  }
  const canonical = normalizeWebUserCode(obj.link_code);
  if (!canonical) {
    return jsonResp(400, { error: "invalid_link_code" });
  }
  const devLabel = obj.device_label === undefined ? "" : sanitizeDeviceLabel(obj.device_label);
  if (devLabel === null) {
    return jsonResp(400, { error: "invalid_device_label" });
  }
  const devPk = base64ToBytes(obj.device_pubkey_b64);
  if (!devPk || !wasmValidatePubkeyStrict(devPk)) {
    return jsonResp(400, { error: "invalid_key_material" });
  }

  const pop = await verifyDeviceLinkPop(request, env, url, body, devPk, nowMs);
  if (!pop.ok) return pop.response;

  const codeHash = await hashDeviceLinkCode(canonical);
  const route = await env.CONTROL_DB.prepare(
    "SELECT account_id FROM device_link_routes WHERE link_code_hash = ? AND expires_at_ms > ?",
  )
    .bind(codeHash, nowMs)
    .first();
  if (!route) {
    return jsonResp(404, { error: "invalid_or_expired_link" });
  }
  const accountId = Number(route.account_id);
  if (!isValidSafeId(accountId)) {
    return jsonResp(404, { error: "invalid_or_expired_link" });
  }

  const rawPoll = new Uint8Array(32);
  crypto.getRandomValues(rawPoll);
  const pollToken = `mpdl1_${bytesToBase64Url(rawPoll)}`;
  const [pollHash, nonceHash, deviceFingerprint] = await Promise.all([
    hashDevicePollToken(pollToken),
    hashDeviceLinkNonce(devPk, url.pathname, pop.nonce),
    computeDeviceFingerprint(devPk),
  ]);

  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const claim = await acctStub.claimDeviceLink({
    linkCodeHash: codeHash,
    devicePubkey: devPk,
    deviceLabel: devLabel,
    requesterCountry: extractRequestCountry(request),
    pollTokenHash: pollHash,
    nonceHash,
    nonceRetainUntilMs: pop.retainUntilMs,
  });
  if (!claim.ok) {
    const headers: Record<string, string> = {};
    if (claim.retryAfterMs !== undefined) {
      headers["retry-after"] = String(Math.max(1, Math.ceil(claim.retryAfterMs / 1000)));
    }
    return jsonResp(claim.status, { error: claim.error }, headers);
  }

  // Zero account_id / handle / root_pubkey leaked prior to explicit .root approval!
  return jsonResp(200, {
    poll_token: pollToken,
    device_fingerprint: deviceFingerprint,
    expires_at_ms: claim.expiresAtMs,
  });
}

async function handleDeviceLinkPoll(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const normIp = normalizeIpForRateLimit(getClientIp(request));
  if (!allowPortalAuthRate(`dlink_poll:${normIp}`, 30, 1, nowMs)) {
    return jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" });
  }
  const obj = parseJsonObject(body);
  if (
    !obj ||
    hasUnknownKeys(obj, new Set(["link_code", "poll_token", "device_pubkey_b64"])) ||
    typeof obj.link_code !== "string" ||
    typeof obj.poll_token !== "string" ||
    typeof obj.device_pubkey_b64 !== "string"
  ) {
    return jsonResp(400, { error: "invalid_json" });
  }
  const canonical = normalizeWebUserCode(obj.link_code);
  const pollToken = parseDeviceLinkPollToken(obj.poll_token);
  const devPk = base64ToBytes(obj.device_pubkey_b64);
  if (!canonical || !pollToken || !devPk || !wasmValidatePubkeyStrict(devPk)) {
    return jsonResp(400, { error: "invalid_request" });
  }

  const pop = await verifyDeviceLinkPop(request, env, url, body, devPk, nowMs);
  if (!pop.ok) return pop.response;

  const [codeHash, pollHash, nonceHash] = await Promise.all([
    hashDeviceLinkCode(canonical),
    hashDevicePollToken(pollToken),
    hashDeviceLinkNonce(devPk, url.pathname, pop.nonce),
  ]);

  const route = await env.CONTROL_DB.prepare(
    "SELECT account_id FROM device_link_routes WHERE link_code_hash = ? AND expires_at_ms > ?",
  )
    .bind(codeHash, nowMs)
    .first();
  if (!route) {
    return jsonResp(404, { error: "invalid_or_expired_link" });
  }
  const accountId = Number(route.account_id);
  if (!isValidSafeId(accountId) || !(await accountExistsInD1(env, accountId))) {
    return jsonResp(404, { error: "invalid_or_expired_link" });
  }

  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const polled = await acctStub.pollDeviceLink({
    linkCodeHash: codeHash,
    pollTokenHash: pollHash,
    devicePubkey: devPk,
    nonceHash,
    nonceRetainUntilMs: pop.retainUntilMs,
  });
  if (!polled.ok) {
    const headers: Record<string, string> = {};
    if (polled.retryAfterMs !== undefined) {
      headers["retry-after"] = String(Math.max(1, Math.ceil(polled.retryAfterMs / 1000)));
    }
    return jsonResp(polled.status, { error: polled.error }, headers);
  }
  if (polled.state === "pending") {
    return jsonResp(202, {
      status: "pending",
      expires_at_ms: polled.expiresAtMs,
    });
  }

  return jsonResp(200, {
    status: "approved",
    account_id: polled.accountId,
    handle: polled.handle,
    device_id: polled.deviceId,
    root_pubkey_b64: bytesToBase64(polled.rootPubkey),
    device_cwt_b64: bytesToBase64(polled.deviceCwt),
    cwt_expires_ms: polled.cwtExpiresMs,
    safety_number: polled.safetyNumber,
  });
}

// ---------------------------------------------------------------------------
// Authenticated Gateway Helper
// ---------------------------------------------------------------------------

async function authenticateCaller(
  request: Request,
  env: Env,
  url: URL,
  body: Uint8Array,
  nowMs: number,
  isPriorityRevoke: boolean,
): Promise<{ ok: true; auth: AuthResult } | { ok: false; response: Response }> {
  const ip = getClientIp(request);
  if (!isPriorityRevoke && !allowEdgeRate(`ip:${ip}`, 120, 20, nowMs)) {
    return {
      ok: false,
      response: jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" }),
    };
  }

  const sigInput = request.headers.get("signature-input") ?? "";
  const sigHeader = request.headers.get("signature") ?? "";
  if (
    !sigInput ||
    !sigHeader ||
    sigInput.length > MAX_HEADER_BYTES ||
    sigHeader.length > MAX_HEADER_BYTES
  ) {
    return { ok: false, response: jsonResp(401, { error: "missing_signature" }) };
  }
  const keyid = extractKeyIdFromSigInput(sigInput);
  if (!keyid) {
    return { ok: false, response: jsonResp(401, { error: "invalid_keyid" }) };
  }
  const accountId = parseAccountIdFromKeyId(keyid);
  if (accountId === null) {
    return { ok: false, response: jsonResp(401, { error: "invalid_keyid" }) };
  }

  // Per-target-account edge rate shield against unauthenticated DO flood (bypassed for .root priority revoke!)
  if (!isPriorityRevoke && !allowEdgeRate(`acct:${accountId}:${ip}`, 90, 15, nowMs)) {
    return {
      ok: false,
      response: jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" }),
    };
  }

  // Primary-only D1 existence gate BEFORE touching AccountDO!
  const exists = await accountExistsInD1(env, accountId);
  if (!exists) {
    return { ok: false, response: jsonResp(401, { error: "unauthorized" }) };
  }

  const acctStub = env.ACCOUNT_DO.get(
    env.ACCOUNT_DO.idFromName(String(accountId)),
    doCreationOptions(env),
  );
  const outcome = await acctStub.authenticateRequest({
    keyid,
    method: request.method,
    authority: url.host,
    path: url.pathname,
    query: url.search.length > 0 ? url.search : "?",
    contentType: request.headers.get("content-type"),
    contentDigest: request.headers.get("content-digest"),
    hasContentEncoding: request.headers.get("content-encoding") !== null,
    signatureInput: sigInput,
    signatureHeader: sigHeader,
    body,
    nowMs,
    isPriorityRevoke,
  });

  if (!outcome.ok) {
    const respBody: Record<string, unknown> = { error: outcome.error };
    if (outcome.serverNowMs !== undefined) respBody.server_now_ms = outcome.serverNowMs;
    if (outcome.retryAfterMs !== undefined) respBody.retry_after_ms = outcome.retryAfterMs;
    const headers: Record<string, string> = {};
    if (outcome.retryAfterMs !== undefined) {
      headers["retry-after"] = String(Math.max(1, Math.ceil(outcome.retryAfterMs / 1000)));
    }
    return { ok: false, response: jsonResp(outcome.status, respBody, headers) };
  }
  return { ok: true, auth: outcome };
}

async function authenticateRoomAssertion(params: {
  assertionHeader: string;
  env: Env;
  pathPartyId: number | null;
  nowMs: number;
}): Promise<
  | { ok: true; auth: AuthResult; handle: string }
  | { ok: false; response: Response }
> {
  const secret = params.env.ROOM_HANDOFF_SECRET ?? "";
  if (!secret || secret.length < 16) {
    return { ok: false, response: jsonResp(401, { error: "unauthorized" }) };
  }
  const verified = await verifyRoomAssertionHeader(params.assertionHeader, secret, params.nowMs);
  if (!verified.ok) {
    return { ok: false, response: jsonResp(401, { error: "invalid_room_assertion" }) };
  }
  if (params.pathPartyId !== null && verified.partyId !== params.pathPartyId) {
    return { ok: false, response: jsonResp(403, { error: "room_assertion_party_mismatch" }) };
  }
  if (!(await accountExistsInD1(params.env, verified.accountId))) {
    return { ok: false, response: jsonResp(401, { error: "unauthorized" }) };
  }
  const devPkBytes = base64UrlToBytes(verified.devicePubkeyB64u);
  if (!devPkBytes || devPkBytes.byteLength !== 32) {
    return { ok: false, response: jsonResp(401, { error: "invalid_room_assertion" }) };
  }
  const acctStub = params.env.ACCOUNT_DO.get(
    params.env.ACCOUNT_DO.idFromName(String(verified.accountId)),
    doCreationOptions(params.env),
  );
  let resolved = await acctStub.resolveDeviceByPubkey(devPkBytes, params.nowMs);
  if (!resolved.ok && resolved.error === "unknown_device") {
    // Cloud-managed browser E2EE handoff: auto-enroll the PoP-verified browser Ed25519 key
    // (fails closed with 403 self_custody_account for self-custody accounts!).
    const enrolled = await acctStub.enrollCloudDevice({
      devicePubkey: devPkBytes,
      deviceLabel: "Browser E2EE",
      clientKind: "web",
      nowMs: params.nowMs,
    });
    if (enrolled.ok) {
      resolved = {
        ok: true,
        accountId: enrolled.accountId,
        deviceId: enrolled.deviceId,
        deviceGen: 1,
        handle: enrolled.handle,
      };
    }
  }
  if (!resolved.ok) {
    return { ok: false, response: jsonResp(resolved.status, { error: resolved.error }) };
  }
  return {
    ok: true,
    auth: {
      ok: true,
      accountId: resolved.accountId,
      deviceId: resolved.deviceId,
      deviceGen: resolved.deviceGen,
      isRoot: false,
      isCloudSession: false,
      nonce: "",
      retainUntilMs: params.nowMs,
    },
    handle: resolved.handle,
  };
}

// ---------------------------------------------------------------------------
// Worker Fetch Entrypoint
// ---------------------------------------------------------------------------

async function routeApiRequest(request: Request, env: Env, reqStartMs: number): Promise<Response> {
    if (hasPathHygieneViolation(request.url)) {
      return jsonResp(400, { error: "invalid_url_path" });
    }
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // 1. Unauthenticated liveness (incl. 10s cached single-flight D1 SELECT 1 probe) & public relay catalog
    if (method === "GET" && path === "/v1/health") {
      if (url.search !== "") return jsonResp(400, { error: "query_forbidden" });
      if (!allowEdgeRate(`health:${getClientIp(request)}`, 60, 10, reqStartMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" });
      }
      const dbOk = await probeControlDbHealth(env, reqStartMs);
      return jsonResp(dbOk ? 200 : 503, { ok: dbOk, db_ok: dbOk, server_now_ms: reqStartMs });
    }
    if (method === "GET" && path === "/v1/stats") {
      if (url.search !== "") return jsonResp(400, { error: "query_forbidden" });
      if (!allowEdgeRate(`stats:${getClientIp(request)}`, 60, 10, reqStartMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" });
      }
      const stats = await queryLiveStats(env, reqStartMs);
      if (!stats.ok) {
        return jsonResp(
          503,
          { ok: false, error: "stats_unavailable", updated_at_ms: stats.updatedAtMs },
          {
            "cache-control": "no-store",
            "access-control-allow-origin": "*",
          },
        );
      }
      return jsonResp(
        200,
        {
          ok: true,
          online: stats.online,
          active_rooms: stats.activeRooms,
          updated_at_ms: stats.updatedAtMs,
        },
        {
          "cache-control": "public, max-age=5",
          "access-control-allow-origin": "*",
        },
      );
    }
    if (method === "GET" && path === "/v1/relays") {
      if (url.search !== "") return jsonResp(400, { error: "query_forbidden" });
      if (!allowEdgeRate(`relays:${getClientIp(request)}`, 60, 10, reqStartMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" });
      }
      return jsonResp(
        200,
        {
          default_relay_url: env.DEFAULT_RELAY_URL || "https://relay.multiplayer.tech",
          relays: OPERATOR_RELAYS,
        },
        { "cache-control": "public, max-age=300" },
      );
    }

    // Wave 0 containment: direct API Worker never renders public party metadata pages.
    const directHandleMatch =
      method === "GET" ? path.match(/^\/@([A-Za-z0-9][A-Za-z0-9_-]{2,31})$/) : null;
    const directCodeMatch = method === "GET" ? path.match(/^\/p\/([A-Za-z0-9]{4})$/) : null;
    const directRootCodeRaw = method === "GET" ? path.match(/^\/([A-Za-z0-9]{4})$/) : null;
    const directRootCode = directRootCodeRaw ? normalizeRoomCode(directRootCodeRaw[1]!) : null;
    if (directHandleMatch || directCodeMatch || directRootCode) {
      return jsonResp(404, { error: "not_found" });
    }
    if (method === "GET" && path === "/login") {
      // P2-5: Never render `'unsafe-inline'` HTML on `api.multiplayer.tech`; safely 302-redirect to portal `/login`.
      const siteUrl = (env.PUBLIC_SITE_URL || "https://multiplayer.tech").replace(/\/+$/, "");
      const rawCode = (url.searchParams.get("code") ?? "").trim().toUpperCase().slice(0, 16);
      const safeCode = /^[A-Z0-9-]{1,16}$/.test(rawCode) ? rawCode : "";
      const rawNext = url.searchParams.get("next") ?? "";
      const safeNext =
        rawNext.startsWith("/") && !rawNext.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(rawNext)
          ? rawNext
          : "";
      const target = new URL(`${siteUrl}/login`);
      if (safeCode) target.searchParams.set("code", safeCode);
      if (safeNext) target.searchParams.set("next", safeNext);
      return new Response(null, {
        status: 302,
        headers: {
          location: target.toString(),
          "strict-transport-security": "max-age=31536000",
          "cross-origin-opener-policy": "same-origin",
          "cross-origin-resource-policy": "same-origin",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          "cache-control": "no-store",
        },
      });
    }

    const isWsUpgrade = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    const reqWsProtos = (request.headers.get("sec-websocket-protocol") ?? "")
      .split(",")
      .map((s) => s.trim());
    const partyWsMatchPre =
      method === "GET" ? path.match(/^\/v1\/parties\/([1-9][0-9]{0,15})\/ws$/) : null;
    const roomWsV2Match =
      method === "GET" ? path.match(/^\/ws\/v2\/([1-9][0-9]{0,15})$/) : null;
    const isMp2PartyWs =
      isWsUpgrade &&
      ((partyWsMatchPre !== null && reqWsProtos.includes("mp2")) ||
        (roomWsV2Match !== null &&
          (reqWsProtos.includes("mp2") || !request.headers.get("sec-websocket-protocol"))));

    // Forbid query strings on every endpoint except GET /v1/accounts/resolve, GET /v1/parties/<id>/requests,
    // GET /v1/parties/<id>/mls/commits, and mp2 WebSocket upgrades (?token=...&client=...&agent_name=...)
    const isMlsCommitsGet =
      method === "GET" && /^\/v1\/parties\/[1-9][0-9]{0,15}\/mls\/commits$/.test(path);
    if (url.search !== "") {
      const allowedQuery =
        (method === "GET" &&
          (path === "/v1/accounts/resolve" || isPartyRequestsPath(path) || isMlsCommitsGet)) ||
        isMp2PartyWs;
      if (!allowedQuery) {
        return jsonResp(400, { error: "query_forbidden" });
      }
    }

    const isInboxPost = method === "POST" && /^\/v1\/inbox\/[1-9][0-9]{0,15}$/.test(path);
    const isMlsControlPost =
      method === "POST" &&
      (/^\/v1\/parties\/[1-9][0-9]{0,15}\/mls\//.test(path) ||
        path === "/v1/accounts/me/mls/cloud-bind" ||
        path === "/v1/devices/reserve" ||
        path === "/v1/devices/binding" ||
        path === "/v1/devices/list" ||
        path === "/v1/devices/rotate-root");
    const bodyLimit = isMlsControlPost
      ? MAX_MLS_BODY_BYTES
      : isInboxPost
        ? MAX_INBOX_BODY_BYTES
        : MAX_BODY_BYTES;
    const bodyRes = await readBoundedBody(request, bodyLimit);
    if (!bodyRes.ok) {
      return jsonResp(bodyRes.status, { error: bodyRes.error });
    }
    const body = bodyRes.bytes;
    if (method === "GET" && body.byteLength > 0) {
      return jsonResp(400, { error: "get_body_forbidden" });
    }
    // Recompute current timestamp AFTER bounded body read so slow streams cannot skew replay/expiry windows!
    const nowMs = Date.now();

    // 2. Pre-account-id routes (strict RFC 9421 PoP + cloud login + room guest join)
    if (method === "POST" && path === "/v1/accounts/register") {
      return handleRegister(request, env, url, body, nowMs);
    }
    if (method === "POST" && path === "/v1/accounts/recover-lookup") {
      return handleRecoverLookup(request, env, url, body, nowMs);
    }
    if (method === "POST" && path === "/v1/device-links/claim") {
      return handleDeviceLinkClaim(request, env, url, body, nowMs);
    }
    if (method === "POST" && path === "/v1/device-links/poll") {
      return handleDeviceLinkPoll(request, env, url, body, nowMs);
    }
    if (method === "POST" && path === "/v1/auth/session/start") {
      const ip = getClientIp(request);
      if (!allowPortalAuthRate(`authstart:${normalizeIpForRateLimit(ip)}`, 15, 0.5, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      return handleAuthSessionStart(env, body, ip, nowMs);
    }
    if (method === "POST" && path === "/v1/auth/session/poll") {
      const ip = getClientIp(request);
      if (!allowPortalAuthRate(`authpoll:${normalizeIpForRateLimit(ip)}`, 60, 2, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "2" });
      }
      return handleAuthSessionPoll(env, body, nowMs);
    }
    if (method === "POST" && path === "/v1/auth/email/start") {
      const ip = getClientIp(request);
      if (!allowPortalAuthRate(`emailstart:${normalizeIpForRateLimit(ip)}`, 10, 0.2, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      return handleAuthEmailStart(env, body, nowMs);
    }
    if (method === "POST" && path === "/v1/auth/email/verify") {
      const ip = getClientIp(request);
      if (!allowPortalAuthRate(`emailver:${normalizeIpForRateLimit(ip)}`, 15, 0.5, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      return handleAuthEmailVerify(env, body, nowMs, ip);
    }
    if (method === "POST" && path === "/v1/rooms/guest-join") {
      return jsonResp(404, { error: "not_found" });
    }

    if (isWsUpgrade) {
      const sfs = request.headers.get("sec-fetch-site");
      if (isMp2PartyWs) {
        if (sfs !== null && sfs !== "none" && sfs !== "same-origin" && sfs !== "same-site") {
          return jsonResp(403, { error: "cross_site_ws_forbidden" });
        }
      } else {
        if (sfs !== null && sfs !== "none") {
          return jsonResp(403, { error: "cross_site_ws_forbidden" });
        }
        if (!reqWsProtos.includes("mp1")) {
          return jsonResp(400, { error: "missing_mp1_subprotocol" });
        }
      }
    }

    // Handle mp2 Party WebSocket with Single-Use Browser Ticket or Cloud Session Bearer BEFORE RFC 9421 gate!
    if (isMp2PartyWs && partyWsMatchPre) {
      const partyId = parseDecimalSafeId(partyWsMatchPre[1]!);
      if (partyId === null || !(await partyIsActiveInD1(env, partyId))) {
        return jsonResp(404, { error: "not_found" });
      }
      if (url.searchParams.has("ticket")) {
        if (url.searchParams.has("token") || Array.from(url.searchParams.keys()).length !== 1) {
          return jsonResp(401, { error: "unauthorized" });
        }
        const expectedOrigin = (env.PUBLIC_SITE_URL || "https://multiplayer.tech").replace(/\/+$/, "");
        if (request.headers.get("origin") !== expectedOrigin) {
          return jsonResp(403, { error: "invalid_origin" });
        }
        const rawTicket = url.searchParams.get("ticket") ?? "";
        const ticketHashBytes = await hashWsTicketToken(rawTicket);
        if (!ticketHashBytes) {
          return jsonResp(401, { error: "unauthorized" });
        }
        const ticketHashHex = bytesToHex(ticketHashBytes);
        const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
        const fwdHeaders = new Headers();
        fwdHeaders.set("upgrade", "websocket");
        fwdHeaders.set("connection", "Upgrade");
        fwdHeaders.set("sec-websocket-protocol", "mp2");
        fwdHeaders.set("x-mp-browser", "1");
        fwdHeaders.set("x-mp-ws-ticket-hash", ticketHashHex);
        // Strip `?ticket=...` before forwarding to PartyDO so raw tickets never appear in DO request URLs
        return partyStub.fetch(new Request(`https://${url.host}${url.pathname}`, { headers: fwdHeaders }));
      }
      const tokenAuth = await verifyMp2WsGuestOrBearer(request, env, url, partyId, nowMs);
      if (tokenAuth !== null) {
        if (!tokenAuth.ok) {
          return jsonResp(tokenAuth.status, { error: tokenAuth.error });
        }
        const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
        const fwdHeaders = new Headers();
        fwdHeaders.set("upgrade", "websocket");
        fwdHeaders.set("connection", "Upgrade");
        fwdHeaders.set("sec-websocket-protocol", "mp2");
        if (tokenAuth.isGuest) {
          return jsonResp(404, { error: "not_found" });
        }
        fwdHeaders.set("x-mp-account-id", String(tokenAuth.accountId));
        fwdHeaders.set("x-mp-device-id", String(tokenAuth.deviceId));
        if (tokenAuth.deviceGen !== undefined) {
          fwdHeaders.set("x-mp-device-gen", String(tokenAuth.deviceGen));
        }
        fwdHeaders.set("x-mp-handle", tokenAuth.handle);
        fwdHeaders.set("x-mp-client", url.searchParams.get("client") ?? tokenAuth.client);
        const ag = url.searchParams.get("agent_name");
        if (ag) fwdHeaders.set("x-mp-agent-name", ag);
        return partyStub.fetch(new Request(request.url, { headers: fwdHeaders }));
      }
    }

    const revokeMatch =
      method === "DELETE" ? path.match(/^\/v1\/devices\/([1-9][0-9]{0,15})$/) : null;
    const isPriorityRevoke = revokeMatch !== null;

    // 3. Authenticate remaining /v1/* & /ws/v2/* routes
    //    (HMAC-signed x-mp-room-assertion on proxied room routes, Bearer cloud session on v2 routes, OR RFC 9421)
    let auth: AuthResult;
    let bearerHandle: string | undefined;
    let bearerClientKind: string | undefined;
    let bearerDeviceLabel: string | undefined;
    const mlsPartyPathMatch = path.match(/^\/v1\/parties\/([1-9][0-9]{0,15})\/mls\/.+$/);
    const isAccountMlsListPath =
      path === "/v1/accounts/me/mls/device-list" ||
      path === "/v1/accounts/me/mls/cloud-bind" ||
      /^\/v1\/accounts\/[1-9][0-9]{0,15}\/mls\/device-list$/.test(path);
    // P1-1: Strictly narrow `x-mp-room-assertion` eligible paths (never blanket `/v1/devices/*`!).
    const isRoomAssertionEligiblePath =
      mlsPartyPathMatch !== null ||
      isAccountMlsListPath ||
      roomWsV2Match !== null;
    const roomAssertionHeader = request.headers.get("x-mp-room-assertion");
    const isRoomAssertionAuth = roomAssertionHeader !== null && isRoomAssertionEligiblePath;
    const bearerTok = extractBearerToken(request);
    const bearerEligible =
      path.startsWith("/v1/rooms/") ||
      path === "/v1/friends/live" ||
      path === "/v1/auth/session/approve" ||
      path === "/v1/accounts/me" ||
      isAccountMlsListPath ||
      path === "/v1/devices/reserve" ||
      path === "/v1/devices/binding" ||
      path === "/v1/devices/list" ||
      /^\/v1\/parties\/[1-9][0-9]{0,15}\/(summary|invites\/mint|invites\/[1-9][0-9]{0,15}|mls\/.+)$/.test(
        path,
      ) ||
      isMp2PartyWs;
    if (roomAssertionHeader !== null && isRoomAssertionEligiblePath) {
      const expectedPathPartyId = mlsPartyPathMatch
        ? parseDecimalSafeId(mlsPartyPathMatch[1]!)
        : roomWsV2Match
          ? parseDecimalSafeId(roomWsV2Match[1]!)
          : null;
      const roomAuth = await authenticateRoomAssertion({
        assertionHeader: roomAssertionHeader,
        env,
        pathPartyId: expectedPathPartyId,
        nowMs,
      });
      if (!roomAuth.ok) return roomAuth.response;
      auth = roomAuth.auth;
      bearerHandle = roomAuth.handle;
      bearerClientKind = "web-e2ee";
    } else if (roomWsV2Match !== null) {
      return jsonResp(401, { error: "unauthorized" });
    } else if (bearerTok && bearerEligible) {
      const bRes = await authenticateCloudBearerToken(bearerTok, env, nowMs);
      if (!bRes.ok) return jsonResp(bRes.status, { error: bRes.error });
      auth = bRes.auth;
      bearerHandle = bRes.auth.handle;
      bearerClientKind = bRes.auth.clientKind;
      bearerDeviceLabel = bRes.auth.deviceLabel;
    } else {
      const authRes = await authenticateCaller(request, env, url, body, nowMs, isPriorityRevoke);
      if (!authRes.ok) return authRes.response;
      auth = authRes.auth;
    }

    const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(auth.accountId)));

    // -----------------------------------------------------------------------
    // Room Protocol v2 REST Routes (`/v1/rooms/*`, `/v1/friends/live`) & Cloud Auth
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/auth/session/approve") {
      if (bearerDeviceLabel === "Web Party") {
        return jsonResp(403, { error: "web_party_session_forbidden" });
      }
      const obj = parseJsonObject(body);
      if (!obj || typeof obj.user_code !== "string") {
        return jsonResp(400, { error: "invalid_json" });
      }
      const res = await approveAuthSessionFlowForAccount(env, auth.accountId, obj.user_code, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, { approved: true, handle: res.handle, device_id: res.deviceId });
    }

    if (method === "POST" && path === "/v1/devices/me/renew") {
      if (auth.isRoot || auth.isCloudSession || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const res = await selfAcctStub.renewCloudDeviceCwt({ deviceId: auth.deviceId, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        device_id: res.deviceId,
        device_cwt_b64: bytesToBase64(res.deviceCwt),
        cwt_expires_ms: res.cwtExpiresMs,
      });
    }

    if (method === "POST" && path === "/v1/rooms/create") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      return handleRoomsCreate(
        env,
        {
          accountId: auth.accountId,
          deviceId: auth.deviceId,
          handle: bearerHandle,
          clientKind: bearerClientKind,
          isCloudSession: Boolean(auth.isCloudSession),
        },
        body,
        nowMs,
      );
    }

    if (method === "POST" && path === "/v1/rooms/invite") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      return handleRoomsInvite(
        env,
        {
          accountId: auth.accountId,
          deviceId: auth.deviceId,
          handle: bearerHandle,
          clientKind: bearerClientKind,
          isCloudSession: Boolean(auth.isCloudSession),
        },
        body,
        nowMs,
      );
    }

    if (method === "POST" && path === "/v1/rooms/enter") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      return handleRoomsEnter(
        env,
        {
          accountId: auth.accountId,
          deviceId: auth.deviceId,
          handle: bearerHandle,
          clientKind: bearerClientKind,
          isCloudSession: Boolean(auth.isCloudSession),
        },
        body,
        nowMs,
      );
    }

    if (method === "POST" && path === "/v1/rooms/leave") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      return handleRoomsLeave(
        env,
        {
          accountId: auth.accountId,
          deviceId: auth.deviceId,
          handle: bearerHandle,
          clientKind: bearerClientKind,
          isCloudSession: Boolean(auth.isCloudSession),
        },
        body,
        nowMs,
      );
    }

    if (method === "GET" && path === "/v1/friends/live") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      return handleFriendsLive(
        env,
        {
          accountId: auth.accountId,
          deviceId: auth.deviceId,
          handle: bearerHandle,
          clientKind: bearerClientKind,
          isCloudSession: Boolean(auth.isCloudSession),
        },
        nowMs,
      );
    }

    // -----------------------------------------------------------------------
    // WebSocket Routes
    // -----------------------------------------------------------------------
    if (method === "GET" && path === "/v1/ws") {
      if (!isWsUpgrade) return jsonResp(426, { error: "upgrade_required" });
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const fwdHeaders = new Headers();
      fwdHeaders.set("upgrade", "websocket");
      fwdHeaders.set("connection", "Upgrade");
      fwdHeaders.set("sec-websocket-protocol", "mp1");
      fwdHeaders.set("x-mp-device-id", String(auth.deviceId));
      return selfAcctStub.fetch(new Request(request.url, { headers: fwdHeaders }));
    }

    const partyWsMatch =
      method === "GET"
        ? (path.match(/^\/v1\/parties\/([1-9][0-9]{0,15})\/ws$/) ?? roomWsV2Match)
        : null;
    if (partyWsMatch) {
      if (!isWsUpgrade) return jsonResp(426, { error: "upgrade_required" });
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const partyId = parseDecimalSafeId(partyWsMatch[1]!);
      if (partyId === null || !(await partyIsActiveInD1(env, partyId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
      const fwdHeaders = new Headers();
      fwdHeaders.set("upgrade", "websocket");
      fwdHeaders.set("connection", "Upgrade");
      if (isMp2PartyWs) {
        fwdHeaders.set("sec-websocket-protocol", "mp2");
        let resolvedHandle = bearerHandle ?? "";
        if (!resolvedHandle) {
          const me = await selfAcctStub.getMe();
          if (me.ok) resolvedHandle = me.handle;
        }
        fwdHeaders.set("x-mp-handle", resolvedHandle);
        const explicitClient = url.searchParams.get("client") ?? bearerClientKind ?? "";
        if (explicitClient) fwdHeaders.set("x-mp-client", explicitClient);
        const ag = url.searchParams.get("agent_name");
        if (ag) fwdHeaders.set("x-mp-agent-name", ag);
      } else {
        fwdHeaders.set("sec-websocket-protocol", "mp1");
      }
      fwdHeaders.set("x-mp-account-id", String(auth.accountId));
      fwdHeaders.set("x-mp-device-id", String(auth.deviceId));
      if (auth.deviceGen !== undefined) {
        fwdHeaders.set("x-mp-device-gen", String(auth.deviceGen));
      }
      const upstreamWsUrl = roomWsV2Match
        ? `https://${url.host}/v1/parties/${partyId}/ws`
        : request.url;
      return partyStub.fetch(new Request(upstreamWsUrl, { headers: fwdHeaders }));
    }

    // -----------------------------------------------------------------------
    // Accounts & Devices REST
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/accounts/me/mls/cloud-bind") {
      const obj = parseJsonObject(body);
      if (!obj) return jsonResp(400, { error: "invalid_json" });

      let targetDeviceId: number | null = null;
      if (!auth.isRoot && auth.deviceId !== null) {
        targetDeviceId = auth.deviceId;
        if (obj.device_id !== undefined) {
          const reqDevId =
            typeof obj.device_id === "string"
              ? parseDecimalSafeId(obj.device_id)
              : typeof obj.device_id === "number" && isValidSafeId(obj.device_id)
                ? obj.device_id
                : null;
          if (reqDevId === null || reqDevId !== auth.deviceId) {
            return jsonResp(403, { error: "device_id_mismatch" });
          }
        }
      } else {
        targetDeviceId =
          typeof obj.device_id === "string"
            ? parseDecimalSafeId(obj.device_id)
            : typeof obj.device_id === "number" && isValidSafeId(obj.device_id)
              ? obj.device_id
              : null;
        if (targetDeviceId === null) {
          return jsonResp(400, { error: "invalid_device_id" });
        }
      }

      const mlsSigPubkey =
        typeof obj.mls_sig_pubkey_b64 === "string"
          ? base64ToBytes(obj.mls_sig_pubkey_b64)
          : typeof obj.mls_sig_pubkey_b64u === "string"
            ? base64UrlToBytes(obj.mls_sig_pubkey_b64u)
            : null;
      if (!mlsSigPubkey || mlsSigPubkey.byteLength !== 32) {
        return jsonResp(400, { error: "invalid_mls_sig_pubkey" });
      }

      // P1-1: Browser-originated sessions (`x-mp-room-assertion` or `web`/`web-e2ee`) MUST be
      // locked to clientClass = 3 (Browser) and agentCapable = false regardless of caller input!
      const isWebClientOrigin =
        isRoomAssertionAuth || bearerClientKind === "web-e2ee" || bearerClientKind === "web";
      let clientClass: number;
      let agentCapable: boolean | null;
      if (isWebClientOrigin) {
        clientClass = 3;
        agentCapable = false;
      } else {
        const defaultClientClass = bearerClientKind === "outpost" ? 2 : 1;
        clientClass =
          obj.client_class === undefined
            ? defaultClientClass
            : typeof obj.client_class === "number" && Number.isInteger(obj.client_class)
              ? obj.client_class
              : -1;
        if (clientClass !== 1 && clientClass !== 2 && clientClass !== 3) {
          return jsonResp(400, { error: "invalid_client_class" });
        }
        agentCapable =
          obj.agent_capable === undefined
            ? false
            : typeof obj.agent_capable === "boolean"
              ? obj.agent_capable
              : null;
        if (agentCapable === null) {
          return jsonResp(400, { error: "invalid_agent_capable" });
        }
      }

      let iatSec: number | undefined;
      if (obj.iat_s !== undefined) {
        if (typeof obj.iat_s !== "number" || !Number.isSafeInteger(obj.iat_s)) {
          return jsonResp(400, { error: "invalid_iat_s" });
        }
        iatSec = obj.iat_s;
      }
      let expSec: number | undefined;
      if (obj.exp_s !== undefined) {
        if (typeof obj.exp_s !== "number" || !Number.isSafeInteger(obj.exp_s)) {
          return jsonResp(400, { error: "invalid_exp_s" });
        }
        expSec = obj.exp_s;
      }

      let devicePopSig: Uint8Array | undefined;
      const rawSigField =
        obj.device_sig_b64 !== undefined
          ? { val: obj.device_sig_b64, url: false }
          : obj.device_sig_b64u !== undefined
            ? { val: obj.device_sig_b64u, url: true }
            : obj.device_pop_sig_b64 !== undefined
              ? { val: obj.device_pop_sig_b64, url: false }
              : obj.device_pop_sig_b64u !== undefined
                ? { val: obj.device_pop_sig_b64u, url: true }
                : null;
      if (rawSigField !== null) {
        if (typeof rawSigField.val !== "string") {
          return jsonResp(400, { error: "invalid_device_sig" });
        }
        const decoded = rawSigField.url
          ? base64UrlToBytes(rawSigField.val)
          : base64ToBytes(rawSigField.val) ?? base64UrlToBytes(rawSigField.val);
        if (!decoded || decoded.byteLength !== 64) {
          return jsonResp(400, { error: "invalid_device_sig" });
        }
        devicePopSig = decoded;
      }

      const bindRes = await selfAcctStub.issueCloudMlsDeviceBinding({
        deviceId: targetDeviceId,
        mlsSigPubkey,
        clientClass,
        agentCapable,
        ...(iatSec !== undefined ? { iatSec } : {}),
        ...(expSec !== undefined ? { expSec } : {}),
        ...(devicePopSig !== undefined ? { devicePopSig } : {}),
        nowMs,
      });
      if (!bindRes.ok) return jsonResp(bindRes.status, { error: bindRes.error });

      if (bindRes.step === "sign_pop") {
        return jsonResp(200, {
          ok: true,
          step: "sign_pop",
          account_id: String(bindRes.accountId),
          device_id: String(bindRes.deviceId),
          device_gen: bindRes.deviceGen,
          root_gen: bindRes.rootGen,
          root_pubkey_b64: bytesToBase64(bindRes.rootPubkey),
          custody_mode: 0,
          client_class: bindRes.clientClass,
          agent_capable: bindRes.agentCapable,
          iat_s: bindRes.iatSec,
          exp_s: bindRes.expSec,
          body_b64: bytesToBase64(bindRes.bodyBytes),
          root_sig_b64: bytesToBase64(bindRes.rootSigBytes),
          pop_message_b64: bytesToBase64(bindRes.popMessageBytes),
          pop_message_b64u: bytesToBase64Url(bindRes.popMessageBytes),
        });
      }

      return jsonResp(200, {
        ok: true,
        account_id: String(bindRes.accountId),
        device_id: String(bindRes.deviceId),
        device_gen: bindRes.deviceGen,
        root_gen: bindRes.rootGen,
        root_pubkey_b64: bytesToBase64(bindRes.rootPubkey),
        custody_mode: 0,
        binding_b64: bytesToBase64(bindRes.bindingBytes),
        binding_b64u: bytesToBase64Url(bindRes.bindingBytes),
        leaf_cred_b64: bytesToBase64(bindRes.leafCredBytes),
        leaf_cred_b64u: bytesToBase64Url(bindRes.leafCredBytes),
        device_list_b64: bytesToBase64(bindRes.deviceListBytes),
        device_list_b64u: bytesToBase64Url(bindRes.deviceListBytes),
        list_version: bindRes.listVersion,
        list_hash_b64: bytesToBase64(bindRes.listHash),
        exp_s: bindRes.expSec,
      });
    }

    if (method === "GET" && path === "/v1/accounts/me/mls/device-list") {
      const dl = await selfAcctStub.getLatestMlsDeviceList();
      if (!dl.ok) return jsonResp(dl.status, { error: dl.error });
      return jsonResp(200, {
        account_id: dl.accountId,
        root_gen: dl.rootGen,
        custody_mode: dl.custodyMode,
        root_pubkey_b64: bytesToBase64(dl.rootPubkey),
        device_list: dl.list
          ? {
              root_gen: dl.list.rootGen,
              list_version: dl.list.listVersion,
              list_hash_b64: bytesToBase64(dl.list.listHash),
              exp_s: dl.list.expSec,
              list_b64: bytesToBase64(dl.list.listBlob),
              list_b64u: bytesToBase64Url(dl.list.listBlob),
            }
          : null,
      });
    }

    const acctMlsListMatch =
      method === "GET" ? path.match(/^\/v1\/accounts\/([1-9][0-9]{0,15})\/mls\/device-list$/) : null;
    if (acctMlsListMatch) {
      const targetId = parseDecimalSafeId(acctMlsListMatch[1]!);
      if (targetId === null || !(await accountExistsInD1(env, targetId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const targetStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(targetId)));
      if (targetId !== auth.accountId) {
        const [relSelf, relTarget] = await Promise.all([
          selfAcctStub.getRelationshipTo(targetId),
          targetStub.getRelationshipTo(auth.accountId),
        ]);
        if (relSelf.isBlocked || relTarget.isBlocked || !relSelf.isFriend || !relTarget.isFriend) {
          return jsonResp(404, { error: "not_found" });
        }
      }
      const dl = await targetStub.getLatestMlsDeviceList();
      if (!dl.ok) return jsonResp(dl.status, { error: dl.error });
      return jsonResp(200, {
        account_id: dl.accountId,
        root_gen: dl.rootGen,
        custody_mode: dl.custodyMode,
        root_pubkey_b64: bytesToBase64(dl.rootPubkey),
        device_list: dl.list
          ? {
              root_gen: dl.list.rootGen,
              list_version: dl.list.listVersion,
              list_hash_b64: bytesToBase64(dl.list.listHash),
              exp_s: dl.list.expSec,
              list_b64: bytesToBase64(dl.list.listBlob),
              list_b64u: bytesToBase64Url(dl.list.listBlob),
            }
          : null,
      });
    }

    if (method === "GET" && path === "/v1/accounts/me") {
      const me = await selfAcctStub.getMe();
      if (!me.ok) return jsonResp(me.status, { error: me.error });
      return jsonResp(200, {
        account_id: me.accountId,
        handle: me.handle,
        root_pubkey_b64: bytesToBase64(me.rootPubkey),
        devices: me.devices.map((d) => ({
          device_id: d.device_id,
          pubkey_b64: bytesToBase64(d.pubkey),
          label: d.label,
          cwt_expires_ms: d.cwt_expires_ms,
          generation: d.generation,
          pop_verified: d.pop_verified,
          created_at_ms: d.created_at_ms,
          revoked_at_ms: d.revoked_at_ms,
        })),
        active_party_ids: me.activePartyIds,
      });
    }

    if (method === "GET" && path === "/v1/accounts/resolve") {
      // Strictly reject duplicate or unknown query params (Gate #2 M6 / Kimi L7)!
      const entries = Array.from(url.searchParams.entries());
      if (entries.length !== 1 || entries[0]![0] !== "handle") {
        return jsonResp(400, { error: "invalid_query" });
      }
      const hv = wasmValidateHandle(entries[0]![1]);
      if (!hv.ok) return jsonResp(404, { error: "not_found" });
      const row = await env.CONTROL_DB.prepare(
        "SELECT account_id, handle, root_pubkey FROM accounts_index WHERE handle_norm = ? AND status = 0",
      )
        .bind(hv.normalized)
        .first();
      if (!row) return jsonResp(404, { error: "not_found" });
      return jsonResp(200, {
        account_id: Number(row.account_id),
        handle: String(row.handle),
        root_pubkey_b64: bytesToBase64(toUint8Array(row.root_pubkey)),
      });
    }

    const acctGetMatch =
      method === "GET" ? path.match(/^\/v1\/accounts\/([1-9][0-9]{0,15})$/) : null;
    if (acctGetMatch) {
      const targetId = parseDecimalSafeId(acctGetMatch[1]!);
      if (targetId === null || !(await accountExistsInD1(env, targetId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const targetStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(targetId)));
      const prof = await targetStub.getPublicProfileFor(auth.accountId, nowMs);
      if (!prof.ok) return jsonResp(prof.status, { error: prof.error });
      return jsonResp(200, {
        account_id: prof.accountId,
        handle: prof.handle,
        root_pubkey_b64: bytesToBase64(prof.rootPubkey),
        ...(prof.devices
          ? {
              devices: prof.devices.map((d) => ({
                device_id: d.device_id,
                pubkey_b64: bytesToBase64(d.pubkey),
                cwt_b64: bytesToBase64(d.cwt_bytes),
              })),
            }
          : {}),
      });
    }

    if (method === "PATCH" && path === "/v1/accounts/me/handle") {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["handle"])) || typeof obj.handle !== "string") {
        return jsonResp(400, { error: "invalid_json" });
      }
      const hv = wasmValidateHandle(obj.handle);
      if (!hv.ok) {
        return jsonResp(400, { error: hv.reserved ? "handle_reserved" : "invalid_handle" });
      }
      // Acquire serialized handle-change lock inside AccountDO (closes Gate #2 C4 TOCTOU!)
      const lock = await selfAcctStub.beginHandleChange(nowMs);
      if (!lock.ok) return jsonResp(lock.status, { error: lock.error });

      try {
        const oldHv = wasmValidateHandle(lock.currentHandle);
        const oldNorm = oldHv.ok ? oldHv.normalized : lock.currentHandle.toLowerCase();

        // Atomic D1 batch enforcing CAS oldNorm, handle_holds NOT EXISTS, and preserving permanent holds!
        const results = await env.CONTROL_DB.batch([
          env.CONTROL_DB.prepare(
            `UPDATE accounts_index
             SET handle = ?, handle_norm = ?, updated_at_ms = ?
             WHERE account_id = ?
               AND handle_norm = ?
               AND NOT EXISTS (
                 SELECT 1 FROM handle_holds h
                 WHERE h.handle_norm = ?
                   AND (h.expires_at_ms = 0 OR (h.expires_at_ms > ? AND h.former_account_id != ?))
               )`,
          ).bind(
            obj.handle,
            hv.normalized,
            nowMs,
            auth.accountId,
            oldNorm,
            hv.normalized,
            nowMs,
            auth.accountId,
          ),
          env.CONTROL_DB.prepare(
            `INSERT INTO handle_holds (handle_norm, former_account_id, expires_at_ms)
             SELECT ?, ?, ?
             WHERE EXISTS (SELECT 1 FROM accounts_index WHERE account_id = ? AND handle_norm = ?)
             ON CONFLICT(handle_norm) DO UPDATE SET
               former_account_id = excluded.former_account_id,
               expires_at_ms = excluded.expires_at_ms
             WHERE handle_holds.expires_at_ms != 0`,
          ).bind(oldNorm, auth.accountId, nowMs + HANDLE_HOLD_MS, auth.accountId, hv.normalized),
        ]);
        const updatedRows = results[0]?.meta?.changes ?? 0;
        if (updatedRows !== 1) {
          await selfAcctStub.abortHandleChange();
          return jsonResp(409, { error: "handle_unavailable" });
        }
        await selfAcctStub.commitHandleChange(obj.handle, nowMs);
        return jsonResp(200, { account_id: auth.accountId, handle: obj.handle });
      } catch {
        await selfAcctStub.abortHandleChange();
        return jsonResp(409, { error: "handle_taken" });
      }
    }

    if (method === "POST" && path === "/v1/devices") {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(obj, new Set(["device_pubkey_b64", "device_label", "device_cwt_b64"]))
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const devPk =
        typeof obj.device_pubkey_b64 === "string" ? base64ToBytes(obj.device_pubkey_b64) : null;
      const devCwt =
        typeof obj.device_cwt_b64 === "string" ? base64ToBytes(obj.device_cwt_b64) : null;
      const label = obj.device_label === undefined ? "" : sanitizeDeviceLabel(obj.device_label);
      if (label === null) return jsonResp(400, { error: "invalid_device_label" });
      if (!devPk || !devCwt) return jsonResp(400, { error: "invalid_key_material" });

      const res = await selfAcctStub.enrollDevice({
        devicePubkey: devPk,
        deviceLabel: label,
        deviceCwt: devCwt,
        nowMs,
      });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(201, { device_id: res.deviceId, cwt_expires_ms: res.cwtExpiresMs });
    }

    // -----------------------------------------------------------------------
    // Phase 1 MLS Device Identity Routes (`/v1/devices/reserve|binding|list|rotate-root`)
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/devices/reserve") {
      if (!auth.isRoot && !auth.isCloudSession) {
        return jsonResp(403, { error: "root_key_required" });
      }
      const res = await selfAcctStub.reserveDeviceId(nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(201, {
        device_id: res.deviceId,
        expires_at_ms: res.expiresAtMs,
      });
    }

    if (method === "POST" && path === "/v1/devices/binding") {
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["binding_b64", "binding_b64u"]))) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const bindingBytes =
        typeof obj.binding_b64 === "string"
          ? base64ToBytes(obj.binding_b64)
          : typeof obj.binding_b64u === "string"
            ? base64UrlToBytes(obj.binding_b64u)
            : null;
      if (!bindingBytes) return jsonResp(400, { error: "invalid_device_binding" });
      const res = await selfAcctStub.registerMlsDeviceBinding({ bindingBytes, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        device_id: res.deviceId,
        root_gen: res.rootGen,
        device_gen: res.deviceGen,
        client_class: res.clientClass,
        agent_capable: res.agentCapable,
        custody_mode: res.custodyMode,
        exp_s: res.expSec,
        mls_sig_pubkey_b64: bytesToBase64(res.mlsSigPubkey),
      });
    }

    if (method === "POST" && path === "/v1/devices/list") {
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["list_b64", "list_b64u"]))) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const listBytes =
        typeof obj.list_b64 === "string"
          ? base64ToBytes(obj.list_b64)
          : typeof obj.list_b64u === "string"
            ? base64UrlToBytes(obj.list_b64u)
            : null;
      if (!listBytes) return jsonResp(400, { error: "invalid_device_list" });
      const res = await selfAcctStub.publishMlsDeviceList({ listBytes, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        root_gen: res.rootGen,
        list_version: res.listVersion,
        list_hash_b64: bytesToBase64(res.listHash),
        exp_s: res.expSec,
        entry_count: res.entryCount,
      });
    }

    if (method === "POST" && path === "/v1/devices/rotate-root") {
      if (!auth.isRoot && !auth.isCloudSession) {
        return jsonResp(403, { error: "root_key_required" });
      }
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["stmt_b64", "stmt_b64u"]))) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const stmtBytes =
        typeof obj.stmt_b64 === "string"
          ? base64ToBytes(obj.stmt_b64)
          : typeof obj.stmt_b64u === "string"
            ? base64UrlToBytes(obj.stmt_b64u)
            : null;
      if (!stmtBytes) return jsonResp(400, { error: "invalid_root_rotation" });
      const res = await selfAcctStub.publishMlsRootRotation({ stmtBytes, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      if (res.newCustodyMode === 1) {
        // P1-4: Purge cloud email & OAuth login bindings from D1 when account is self-custody.
        try {
          await env.CONTROL_DB.prepare("DELETE FROM cloud_account_emails WHERE account_id = ?")
            .bind(auth.accountId)
            .run();
        } catch {
          // Non-fatal in minimal test schemas
        }
        try {
          await env.CONTROL_DB.prepare("DELETE FROM oauth_identities WHERE account_id = ?")
            .bind(auth.accountId)
            .run();
        } catch {
          // Non-fatal in minimal test schemas
        }
      }
      return jsonResp(200, {
        old_root_gen: res.oldRootGen,
        new_root_gen: res.newRootGen,
        new_custody_mode: res.newCustodyMode,
        new_root_pubkey_b64: bytesToBase64(res.newRootPubkey),
      });
    }

    const cwtRenewMatch =
      method === "PUT" ? path.match(/^\/v1\/devices\/([1-9][0-9]{0,15})\/cwt$/) : null;
    if (cwtRenewMatch) {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      const devId = parseDecimalSafeId(cwtRenewMatch[1]!);
      if (devId === null) return jsonResp(404, { error: "not_found" });
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["device_cwt_b64"]))) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const devCwt =
        typeof obj.device_cwt_b64 === "string" ? base64ToBytes(obj.device_cwt_b64) : null;
      if (!devCwt) return jsonResp(400, { error: "invalid_cwt" });
      const res = await selfAcctStub.renewDeviceCwt({ deviceId: devId, deviceCwt: devCwt, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, { device_id: devId, cwt_expires_ms: res.cwtExpiresMs });
    }

    if (revokeMatch) {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      const devId = parseDecimalSafeId(revokeMatch[1]!);
      if (devId === null) return jsonResp(404, { error: "not_found" });
      const res = await selfAcctStub.revokeDevice(devId, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        revoked: true,
        evicted_parties: res.evictedParties,
        pending_retries: res.pendingRetries,
      });
    }

    // -----------------------------------------------------------------------
    // RFC 8628-Style Device-Approved Ephemeral Web Session Inspect & Approval
    // (Authenticated strictly via RFC 9421 device or .root signature; grants
    //  read-only web portal access ONLY, zero browser root keys!)
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/web-sessions/inspect") {
      if (!allowPortalAuthRate(`webinspect:${auth.accountId}`, 10, 0.5, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["user_code"])) || typeof obj.user_code !== "string") {
        return jsonResp(400, { error: "invalid_json" });
      }
      const canonical = normalizeWebUserCode(obj.user_code);
      if (!canonical) {
        return jsonResp(400, { error: "invalid_user_code" });
      }
      const codeHash = await hashWebUserCode(canonical);
      const row = await env.CONTROL_DB.prepare(
        `SELECT browser_binding_hash, requester_country, requester_client, created_at_ms, expires_at_ms
         FROM web_login_requests
         WHERE user_code_hash = ? AND status = 0 AND expires_at_ms > ?`,
      )
        .bind(codeHash, nowMs)
        .first();
      if (!row) {
        return jsonResp(404, { error: "invalid_or_expired_code" });
      }
      const bindingHash = toUint8Array(row.browser_binding_hash);
      return jsonResp(200, {
        pending: true,
        scope: "web_account_portal",
        browser_fingerprint: bytesToHex(bindingHash.subarray(0, 4)),
        requester_country: String(row.requester_country),
        requester_client: String(row.requester_client),
        created_at_ms: Number(row.created_at_ms),
        expires_at_ms: Number(row.expires_at_ms),
      });
    }

    if (method === "POST" && path === "/v1/web-sessions/approve") {
      if (!allowPortalAuthRate(`webapprove:${auth.accountId}`, 5, 0.2, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["user_code"])) || typeof obj.user_code !== "string") {
        return jsonResp(400, { error: "invalid_json" });
      }
      const canonical = normalizeWebUserCode(obj.user_code);
      if (!canonical) {
        return jsonResp(400, { error: "invalid_user_code" });
      }
      const ctxRes = await selfAcctStub.getWebApprovalContext({
        deviceId: auth.isRoot ? null : auth.deviceId,
        isRoot: auth.isRoot,
      });
      if (!ctxRes.ok) {
        return jsonResp(ctxRes.status, { error: ctxRes.error });
      }
      const codeHash = await hashWebUserCode(canonical);
      const upd = await env.CONTROL_DB.prepare(
        `UPDATE web_login_requests
         SET status = 1,
             account_id = ?,
             approved_device_id = ?,
             approved_by_root = ?,
             approved_session_epoch = ?,
             approved_cwt_expires_ms = ?
         WHERE user_code_hash = ? AND status = 0 AND expires_at_ms > ?
         RETURNING browser_binding_hash, requester_country, requester_client`,
      )
        .bind(
          auth.accountId,
          auth.isRoot ? null : auth.deviceId,
          auth.isRoot ? 1 : 0,
          ctxRes.sessionEpoch,
          ctxRes.deviceCwtExpiresMs,
          codeHash,
          nowMs,
        )
        .first();
      if (!upd) {
        return jsonResp(404, { error: "invalid_or_expired_code" });
      }
      const bindingHash = toUint8Array(upd.browser_binding_hash);
      return jsonResp(200, {
        approved: true,
        scope: "web_account_portal",
        account_id: auth.accountId,
        approved_device_id: auth.isRoot ? null : auth.deviceId,
        approved_by_root: auth.isRoot,
        browser_fingerprint: bytesToHex(bindingHash.subarray(0, 4)),
        requester_country: String(upd.requester_country),
        requester_client: String(upd.requester_client),
      });
    }

    // -----------------------------------------------------------------------
    // Primary-Initiated, AccountDO-Authoritative Device Linking
    // (Strictly .root RFC 9421 signed; zero root key leaves the primary machine!)
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/device-links/create") {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      if (!allowPortalAuthRate(`dlink_create:${auth.accountId}`, 10, 0.2, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["device_label"]))) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const suggestedLabel =
        obj.device_label === undefined ? "" : sanitizeDeviceLabel(obj.device_label);
      if (suggestedLabel === null) {
        return jsonResp(400, { error: "invalid_device_label" });
      }

      if (nowMs - lastDeviceLinkPruneMs >= DEVICE_LINK_PRUNE_INTERVAL_MS) {
        lastDeviceLinkPruneMs = nowMs;
        await env.CONTROL_DB.prepare(
          `DELETE FROM device_link_routes
           WHERE link_code_hash IN (
             SELECT link_code_hash FROM device_link_routes WHERE expires_at_ms <= ? LIMIT 250
           )`,
        )
          .bind(nowMs)
          .run();
      }

      for (let attempt = 0; attempt < 4; attempt++) {
        const rand5 = new Uint8Array(5);
        crypto.getRandomValues(rand5);
        const { canonical, formatted } = encodeCrockford8(rand5);
        const codeHash = await hashDeviceLinkCode(canonical);

        const created = await selfAcctStub.createDeviceLink({
          linkCodeHash: codeHash,
          suggestedLabel,
        });
        if (!created.ok) {
          return jsonResp(created.status, { error: created.error });
        }

        try {
          await env.CONTROL_DB.prepare(
            "INSERT INTO device_link_routes (link_code_hash, account_id, expires_at_ms) VALUES (?, ?, ?)",
          )
            .bind(codeHash, auth.accountId, created.expiresAtMs)
            .run();
          return jsonResp(201, {
            link_code: formatted,
            expires_at_ms: created.expiresAtMs,
          });
        } catch {
          await selfAcctStub.cancelDeviceLink(codeHash);
        }
      }
      return jsonResp(500, { error: "link_create_failed" });
    }

    if (method === "POST" && path === "/v1/device-links/inspect") {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      if (!allowPortalAuthRate(`dlink_inspect:${auth.accountId}`, 10, 0.5, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(obj, new Set(["link_code"])) ||
        typeof obj.link_code !== "string"
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const canonical = normalizeWebUserCode(obj.link_code);
      if (!canonical) {
        return jsonResp(400, { error: "invalid_link_code" });
      }
      const codeHash = await hashDeviceLinkCode(canonical);
      const insp = await selfAcctStub.inspectDeviceLink({ linkCodeHash: codeHash });
      if (!insp.ok) {
        return jsonResp(insp.status, { error: insp.error });
      }
      if (insp.state === "waiting_for_device") {
        return jsonResp(200, {
          state: "waiting_for_device",
          suggested_label: insp.suggestedLabel,
          created_at_ms: insp.createdAtMs,
          expires_at_ms: insp.expiresAtMs,
        });
      }
      const deviceFingerprint = await computeDeviceFingerprint(insp.devicePubkey);
      return jsonResp(200, {
        state: "pending_approval",
        device_pubkey_b64: bytesToBase64(insp.devicePubkey),
        device_fingerprint: deviceFingerprint,
        device_label: insp.deviceLabel,
        requester_country: insp.requesterCountry,
        created_at_ms: insp.createdAtMs,
        expires_at_ms: insp.expiresAtMs,
      });
    }

    if (method === "POST" && path === "/v1/device-links/approve") {
      if (!auth.isRoot) return jsonResp(403, { error: "root_key_required" });
      if (!allowPortalAuthRate(`dlink_approve:${auth.accountId}`, 5, 0.2, nowMs)) {
        return jsonResp(429, { error: "rate_limited" }, { "retry-after": "5" });
      }
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(
          obj,
          new Set(["link_code", "device_pubkey_b64", "device_cwt_b64", "device_label"]),
        ) ||
        typeof obj.link_code !== "string" ||
        typeof obj.device_pubkey_b64 !== "string" ||
        typeof obj.device_cwt_b64 !== "string"
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const canonical = normalizeWebUserCode(obj.link_code);
      if (!canonical) {
        return jsonResp(400, { error: "invalid_link_code" });
      }
      const reqDevPk = base64ToBytes(obj.device_pubkey_b64);
      const devCwt = base64ToBytes(obj.device_cwt_b64);
      if (!reqDevPk || !devCwt || !wasmValidatePubkeyStrict(reqDevPk)) {
        return jsonResp(400, { error: "invalid_key_material" });
      }
      let overrideLabel: string | null = null;
      if (obj.device_label !== undefined) {
        overrideLabel = sanitizeDeviceLabel(obj.device_label);
        if (overrideLabel === null) {
          return jsonResp(400, { error: "invalid_device_label" });
        }
      }

      const codeHash = await hashDeviceLinkCode(canonical);
      const approved = await selfAcctStub.approveDeviceLink({
        linkCodeHash: codeHash,
        expectedDevicePubkey: reqDevPk,
        deviceCwt: devCwt,
        overrideLabel,
      });
      if (!approved.ok) {
        return jsonResp(approved.status, { error: approved.error });
      }

      const deviceFingerprint = await computeDeviceFingerprint(approved.devicePubkey);
      return jsonResp(200, {
        approved: true,
        account_id: approved.accountId,
        device_id: approved.deviceId,
        device_label: approved.deviceLabel,
        device_fingerprint: deviceFingerprint,
        cwt_expires_ms: approved.cwtExpiresMs,
      });
    }

    // -----------------------------------------------------------------------
    // Social Graph (Friends & Blocks)
    // -----------------------------------------------------------------------
    if (method === "GET" && path === "/v1/friends") {
      const res = await selfAcctStub.listFriends();
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      const peerInfoById = await lookupPeerInfoBatch(
        env,
        res.edges.map((e) => e.peer_account_id),
      );
      const friends = res.edges.map((e) => {
        const info = peerInfoById.get(e.peer_account_id);
        const entry: {
          peer_account_id: number;
          state: number;
          updated_at_ms: number;
          peer_handle?: string;
          peer_root_pubkey_b64?: string;
          peer_safety_number?: string;
        } = {
          peer_account_id: e.peer_account_id,
          state: e.state,
          updated_at_ms: e.updated_at_ms,
        };
        if (info) {
          entry.peer_handle = info.handle;
          if (e.state !== 3) {
            entry.peer_root_pubkey_b64 = bytesToBase64(info.rootPubkey);
            const sn = wasmComputeSafetyNumber(e.peer_account_id, info.rootPubkey);
            if (sn) entry.peer_safety_number = sn;
          }
        }
        return entry;
      });
      return jsonResp(200, { friends });
    }

    if (method === "POST" && path === "/v1/friends/requests") {
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(obj, new Set(["target_account_id"])) ||
        !isValidSafeId(obj.target_account_id)
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const targetId = obj.target_account_id;
      if (!(await accountExistsInD1(env, targetId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const res = await selfAcctStub.sendOrAcceptFriendRequest(targetId, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(res.status, { target_account_id: targetId, state: res.state });
    }

    const blockMatch =
      method === "POST" ? path.match(/^\/v1\/friends\/([1-9][0-9]{0,15})\/block$/) : null;
    if (blockMatch) {
      const targetId = parseDecimalSafeId(blockMatch[1]!);
      if (targetId === null || !(await accountExistsInD1(env, targetId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const res = await selfAcctStub.blockPeer(targetId, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, { target_account_id: targetId, state: 3 });
    }

    const delFriendMatch =
      method === "DELETE" ? path.match(/^\/v1\/friends\/([1-9][0-9]{0,15})$/) : null;
    if (delFriendMatch) {
      const targetId = parseDecimalSafeId(delFriendMatch[1]!);
      if (targetId === null) return jsonResp(404, { error: "not_found" });
      const res = await selfAcctStub.removeFriendOrUnblock(targetId, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, { removed: true });
    }

    // -----------------------------------------------------------------------
    // Parties (Making & Unmaking)
    // -----------------------------------------------------------------------
    if (method === "POST" && path === "/v1/parties") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(
          obj,
          new Set([
            "visibility",
            "join_mode",
            "relay_policy",
            "max_members",
            "endpoint_b64",
            "relay_url",
            "org_id",
            "group_id",
            "e2ee_mode",
          ]),
        )
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const visibility = obj.visibility === undefined ? 0 : obj.visibility;
      const joinMode = obj.join_mode === undefined ? 0 : obj.join_mode;
      const relayPolicy = obj.relay_policy === undefined ? 0 : obj.relay_policy;
      const maxMembers = obj.max_members === undefined ? 12 : obj.max_members;
      const e2eeModeRaw = obj.e2ee_mode === undefined ? 0 : obj.e2ee_mode;
      if (
        typeof visibility !== "number" ||
        !Number.isSafeInteger(visibility) ||
        (visibility !== 0 && visibility !== 1) ||
        typeof joinMode !== "number" ||
        !Number.isSafeInteger(joinMode) ||
        (joinMode !== 0 && joinMode !== 1) ||
        typeof relayPolicy !== "number" ||
        !Number.isSafeInteger(relayPolicy) ||
        relayPolicy < 0 ||
        relayPolicy > 2 ||
        typeof maxMembers !== "number" ||
        !Number.isSafeInteger(maxMembers) ||
        maxMembers < 2 ||
        maxMembers > 12 ||
        (e2eeModeRaw !== 0 && e2eeModeRaw !== 1)
      ) {
        return jsonResp(400, { error: "invalid_party_params" });
      }
      const e2eeMode: 0 | 1 = e2eeModeRaw;

      // Optional Unit 4 org / group scope on party creation
      let partyOrgId: number | null = null;
      let partyGroupId: number | null = null;
      let partyPolicyVersion = 0;
      let orgAllowedRelays: string[] = [];
      if (obj.org_id !== undefined && obj.org_id !== null) {
        if (typeof obj.org_id !== "number" || !isValidSafeId(obj.org_id)) {
          return jsonResp(400, { error: "invalid_org_id" });
        }
        partyOrgId = obj.org_id;
        if (obj.group_id !== undefined && obj.group_id !== null) {
          if (typeof obj.group_id !== "number" || !isValidSafeId(obj.group_id)) {
            return jsonResp(400, { error: "invalid_group_id" });
          }
          partyGroupId = obj.group_id;
        }
        const orgDec = await evaluateAccountAccessToOrgParty(
          env.CONTROL_DB,
          partyOrgId,
          partyGroupId,
          auth.accountId,
          nowMs,
        );
        if (!orgDec.allowed || !orgDec.isOrgMember) {
          return jsonResp(403, { error: "not_org_member" });
        }
        if (orgDec.effective.requireForceRelays && relayPolicy !== 1) {
          return jsonResp(400, { error: "org_requires_force_relays" });
        }
        partyPolicyVersion = orgDec.effective.policyVersion;
        orgAllowedRelays = orgDec.effective.allowedRelays;
      } else if (obj.group_id !== undefined && obj.group_id !== null) {
        return jsonResp(400, { error: "group_requires_org_id" });
      }

      const endpointBlob =
        typeof obj.endpoint_b64 === "string" ? base64ToBytes(obj.endpoint_b64) : null;
      if (!endpointBlob) return jsonResp(400, { error: "invalid_endpoint_descriptor" });

      // Enforce operator + org-allowed relay allowlist under force_relays AND org AllowRelays!
      const allowedRelays = new Set<string>(OPERATOR_RELAY_URLS);
      if (env.DEFAULT_RELAY_URL) allowedRelays.add(env.DEFAULT_RELAY_URL);
      const defaultRelayForParty =
        orgAllowedRelays.length > 0 ? orgAllowedRelays[0]! : env.DEFAULT_RELAY_URL;
      const pinnedRelayUrl =
        relayPolicy === 1
          ? typeof obj.relay_url === "string" && obj.relay_url.length > 0
            ? obj.relay_url
            : defaultRelayForParty
          : "";
      if (partyOrgId !== null) {
        const epRelay =
          endpointBlob.byteLength >= 4
            ? (() => {
                const rl = (endpointBlob[1]! | (endpointBlob[2]! << 8)) >>> 0;
                return rl > 0 && rl <= 100 && 3 + rl <= endpointBlob.byteLength
                  ? new TextDecoder().decode(endpointBlob.subarray(3, 3 + rl))
                  : "";
              })()
            : "";
        if (
          !isRelayAllowedForOrg(
            relayPolicy,
            relayPolicy === 1 ? pinnedRelayUrl : epRelay,
            orgAllowedRelays,
            allowedRelays,
          )
        ) {
          return jsonResp(400, { error: "relay_origin_not_allowed" });
        }
      } else if (relayPolicy === 1 && !allowedRelays.has(pinnedRelayUrl)) {
        return jsonResp(400, { error: "relay_origin_not_allowed" });
      }

      // Validate EndpointDescriptor BEFORE touching AccountDO or D1 (Gate #2 H4)!
      if (!wasmValidateEndpoint(relayPolicy, pinnedRelayUrl, endpointBlob)) {
        return jsonResp(400, { error: "invalid_endpoint_descriptor" });
      }

      const devInfo = await selfAcctStub.getDeviceForParty(auth.deviceId, nowMs);
      if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });

      // Pre-check AccountDO party cap (with ghost-membership self-healing) before D1 write
      const partyId = randomGlobalId();
      if (!(await selfAcctStub.canJoinParty(partyId))) {
        return jsonResp(409, { error: "party_limit_reached" });
      }

      // Atomic D1 led-party cap check (<= 3 active led parties) AND org policy_version fence!
      let dirInsert: D1Result<unknown>;
      if (e2eeMode === 1) {
        try {
          dirInsert =
            partyOrgId !== null
              ? await env.CONTROL_DB.prepare(
                  `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
                   SELECT ?, ?, 0, ?, NULL, ?, ?, ?, 1
                   WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?
                     AND EXISTS (SELECT 1 FROM orgs WHERE org_id = ? AND status = 0 AND policy_version = ?)`,
                )
                  .bind(
                    partyId,
                    auth.accountId,
                    nowMs,
                    partyOrgId,
                    partyGroupId,
                    partyPolicyVersion,
                    auth.accountId,
                    MAX_LED_PARTIES,
                    partyOrgId,
                    partyPolicyVersion,
                  )
                  .run()
              : await env.CONTROL_DB.prepare(
                  `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
                   SELECT ?, ?, 0, ?, NULL, ?, ?, ?, 1
                   WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
                )
                  .bind(
                    partyId,
                    auth.accountId,
                    nowMs,
                    partyOrgId,
                    partyGroupId,
                    partyPolicyVersion,
                    auth.accountId,
                    MAX_LED_PARTIES,
                  )
                  .run();
        } catch {
          return jsonResp(503, { error: "e2ee_schema_unavailable" });
        }
      } else {
        dirInsert =
          partyOrgId !== null
            ? await env.CONTROL_DB.prepare(
                `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
                 SELECT ?, ?, 0, ?, NULL, ?, ?, ?
                 WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?
                   AND EXISTS (SELECT 1 FROM orgs WHERE org_id = ? AND status = 0 AND policy_version = ?)`,
              )
                .bind(
                  partyId,
                  auth.accountId,
                  nowMs,
                  partyOrgId,
                  partyGroupId,
                  partyPolicyVersion,
                  auth.accountId,
                  MAX_LED_PARTIES,
                  partyOrgId,
                  partyPolicyVersion,
                )
                .run()
            : await env.CONTROL_DB.prepare(
                `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
                 SELECT ?, ?, 0, ?, NULL, ?, ?, ?
                 WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
              )
                .bind(
                  partyId,
                  auth.accountId,
                  nowMs,
                  partyOrgId,
                  partyGroupId,
                  partyPolicyVersion,
                  auth.accountId,
                  MAX_LED_PARTIES,
                )
                .run();
      }
      if ((dirInsert.meta?.changes ?? 0) !== 1) {
        if (partyOrgId !== null) {
          const curOrg = await env.CONTROL_DB.prepare(
            "SELECT status, policy_version FROM orgs WHERE org_id = ?",
          )
            .bind(partyOrgId)
            .first();
          if (
            !curOrg ||
            Number(curOrg.status) !== 0 ||
            Number(curOrg.policy_version) !== partyPolicyVersion
          ) {
            return jsonResp(409, { error: "org_policy_stale" });
          }
        }
        return jsonResp(409, { error: "led_party_limit_reached" });
      }

      // Create PartyDO inside try/catch with guaranteed compensation rollback on throw OR error (Gate #2 H4 / GLM M3)!
      const partyStub = env.PARTY_DO.get(
        env.PARTY_DO.idFromName(String(partyId)),
        doCreationOptions(env),
      );
      let created:
        | { ok: true; partyId: number; partyEpoch: number; e2eeMode: number; partyDsPubkey?: Uint8Array }
        | { ok: false; status: number; error: string };
      try {
        created = await partyStub.createParty({
          partyId,
          leaderAccountId: auth.accountId,
          leaderDeviceId: auth.deviceId,
          leaderDeviceGen: devInfo.deviceGen,
          leaderRootPubkey: devInfo.rootPubkey,
          leaderDevicePubkey: devInfo.devicePubkey,
          leaderDeviceCwt: devInfo.deviceCwt,
          leaderEndpoint: endpointBlob,
          visibility,
          joinMode,
          relayPolicy,
          pinnedRelayUrl,
          maxMembers,
          orgId: partyOrgId,
          groupId: partyGroupId,
          policyVersion: partyPolicyVersion,
          orgAllowedRelays,
          e2eeMode,
          mp2Enabled: e2eeMode === 1,
          nowMs,
        });
      } catch {
        await env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?")
          .bind(partyId)
          .run();
        return jsonResp(503, { error: "party_create_failed" });
      }

      if (!created.ok) {
        await env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?")
          .bind(partyId)
          .run();
        return jsonResp(created.status, { error: created.error });
      }

      const memRes = await selfAcctStub.registerPartyMembership({
        deviceId: auth.deviceId,
        partyId,
        partyEpoch: created.partyEpoch,
        visibility,
        nowMs,
      });
      if (!memRes.ok) {
        await partyStub.disbandParty({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          expectedPartyEpoch: created.partyEpoch,
          nowMs,
        });
        return jsonResp(409, { error: memRes.error });
      }

      return jsonResp(201, {
        party_id: created.partyId,
        party_epoch: created.partyEpoch,
        pinned_relay_url: pinnedRelayUrl,
        e2ee_mode: created.e2eeMode,
        ...(created.partyDsPubkey
          ? { party_ds_pubkey_b64: bytesToBase64(created.partyDsPubkey) }
          : {}),
      });
    }

    // -----------------------------------------------------------------------
    // All /v1/parties/<party_id>... routes:
    //   1. D1 existence gate BEFORE touching PartyDO.
    //   2. Authorization/membership gate BEFORE returning 400/403 (Uniform 404 privacy!).
    // -----------------------------------------------------------------------
    const partySubMatch = path.match(/^\/v1\/parties\/([1-9][0-9]{0,15})(\/.*)?$/);
    if (partySubMatch) {
      const partyId = parseDecimalSafeId(partySubMatch[1]!);
      const sub = partySubMatch[2] ?? "";
      if (partyId === null || !(await partyIsActiveInD1(env, partyId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));

      if (method === "GET" && sub === "") {
        const [leaderAcctId, orgScope] = await Promise.all([
          partyStub.getLeaderAccountId(),
          partyStub.getOrgScope(),
        ]);
        if (leaderAcctId === null) {
          // Lazily tombstone orphaned party_directory row!
          await env.CONTROL_DB.prepare(
            "UPDATE party_directory SET state = 1, disbanded_at_ms = ? WHERE party_id = ? AND state = 0",
          )
            .bind(nowMs, partyId)
            .run();
          return jsonResp(404, { error: "not_found" });
        }
        // H1: Enforce org/group policy on GET /v1/parties/:id BEFORE returning summary (uniform 404)!
        let orgAccessAllowed = true;
        if (orgScope && orgScope.orgId !== null) {
          const dec = await evaluateAccountAccessToOrgParty(
            env.CONTROL_DB,
            orgScope.orgId,
            orgScope.groupId,
            auth.accountId,
            nowMs,
          );
          orgAccessAllowed = dec.allowed;
          if (!orgAccessAllowed) {
            return jsonResp(404, { error: "not_found" });
          }
        }
        let isFriend = false;
        let blocked = false;
        if (leaderAcctId !== auth.accountId) {
          const leaderStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(leaderAcctId)));
          const [relFromLeader, relFromCaller] = await Promise.all([
            leaderStub.getRelationshipTo(auth.accountId),
            selfAcctStub.getRelationshipTo(leaderAcctId),
          ]);
          isFriend = relFromLeader.isFriend && relFromCaller.isFriend;
          blocked = relFromLeader.isBlocked || relFromCaller.isBlocked;
        }
        const sum = await partyStub.getSummaryFor({
          callerAccountId: auth.accountId,
          expectedLeaderAccountId: leaderAcctId,
          isFriendOfLeader: isFriend,
          blockedByLeader: blocked,
          orgAccessAllowed,
          nowMs,
        });
        if (!sum.ok) return jsonResp(sum.status, { error: sum.error });
        const { ok: _ok, ...rest } = sum;
        return jsonResp(200, rest);
      }

      if (method === "GET" && sub === "/summary") {
        return handlePartySummary(env, auth.accountId, partyId);
      }

      if (method === "POST" && sub === "/invites/mint") {
        return handlePartyInviteMint(env, auth.accountId, partyId, body, nowMs);
      }

      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }

      // ---------------------------------------------------------------------
      // Phase 1 MLS Party Control-Plane Routes (`/v1/parties/:id/mls/*`)
      // ---------------------------------------------------------------------
      if (sub.startsWith("/mls/")) {
        if (!isValidSafeId(auth.deviceId)) {
          return jsonResp(403, { error: "e2ee_device_id_required" });
        }

        const decodeB64Opt = (
          obj: Record<string, unknown>,
          kStd: string,
          kUrl: string,
        ): Uint8Array | null => {
          if (typeof obj[kStd] === "string") return base64ToBytes(obj[kStd] as string);
          if (typeof obj[kUrl] === "string") return base64UrlToBytes(obj[kUrl] as string);
          return null;
        };

        if (method === "POST" && sub === "/mls/init") {
          const obj = parseJsonObject(body);
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const groupId = decodeB64Opt(obj, "group_id_b64", "group_id_b64u");
          const groupInfoBytes = decodeB64Opt(obj, "group_info_b64", "group_info_b64u");
          if (!groupId || !groupInfoBytes) {
            return jsonResp(400, { error: "invalid_mls_init_params" });
          }
          const res = await partyStub.initMlsGroup({
            callerAccountId: auth.accountId,
            callerDeviceId: auth.deviceId,
            groupId,
            groupInfoBytes,
            nowMs,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            mls_epoch: res.mlsEpoch,
            group_id_b64: bytesToBase64(res.groupId),
            party_ds_pubkey_b64: bytesToBase64(res.partyDsPubkey),
            interim_transcript_hash_b64: bytesToBase64(res.interimTranscriptHash),
          });
        }

        if (method === "POST" && sub === "/mls/invites") {
          const obj = parseJsonObject(body);
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const tokenHash = decodeB64Opt(obj, "token_hash_b64", "token_hash_b64u");
          const maxUses =
            typeof obj.max_uses === "number" && Number.isSafeInteger(obj.max_uses)
              ? obj.max_uses
              : 1;
          const expiresAtMs =
            typeof obj.expires_at_ms === "number" && Number.isSafeInteger(obj.expires_at_ms)
              ? obj.expires_at_ms
              : typeof obj.ttl_sec === "number" && Number.isSafeInteger(obj.ttl_sec) && obj.ttl_sec > 0
                ? nowMs + Math.min(obj.ttl_sec, 7 * 86400) * 1000
                : nowMs + 86400 * 1000;
          if (!tokenHash || tokenHash.byteLength !== 32) {
            return jsonResp(400, { error: "invalid_mls_invite" });
          }
          const res = await partyStub.registerMlsInvite({
            callerAccountId: auth.accountId,
            callerDeviceId: auth.deviceId,
            tokenHash,
            maxUses,
            expiresAtMs,
            nowMs,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(201, {
            invite_id: res.inviteId,
            invite_epoch: res.inviteEpoch,
            expires_at_ms: res.expiresAtMs,
          });
        }

        if (method === "POST" && (sub === "/mls/join" || sub === "/mls/join-request")) {
          const obj = parseJsonObject(body);
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const kpBlob = decodeB64Opt(obj, "kp_blob_b64", "kp_blob_b64u");
          if (!kpBlob) return jsonResp(400, { error: "invalid_key_package" });
          const serverInviteToken = decodeB64Opt(
            obj,
            "server_invite_token_b64",
            "server_invite_token_b64u",
          );
          const joinProof = decodeB64Opt(obj, "join_proof_b64", "join_proof_b64u");
          const inviteId =
            typeof obj.invite_id === "number" && Number.isSafeInteger(obj.invite_id) && obj.invite_id >= 1
              ? obj.invite_id
              : null;
          const expiresAtMs =
            typeof obj.expires_at_ms === "number" && Number.isSafeInteger(obj.expires_at_ms)
              ? obj.expires_at_ms
              : nowMs + 7 * 86400 * 1000;

          // 1. Validate KeyPackage & extract canonical 32-byte kp_ref WITHOUT mutating invites/DB/broadcast!
          const preview = await partyStub.previewMlsKeyPackageRef({
            accountId: auth.accountId,
            deviceId: auth.deviceId,
            kpBlob,
            nowMs,
          });
          if (!preview.ok) return jsonResp(preview.status, { error: preview.error });

          // 2. Claim cross-room single-use KeyPackageRef fence in D1 BEFORE spending invite or broadcasting!
          // Fail closed on ANY D1 error (409 on UNIQUE, 503 otherwise; NEVER fall through to 201).
          try {
            await env.CONTROL_DB.prepare(
              `INSERT INTO mls_consumed_key_packages (kp_ref, account_id, device_id, party_id, created_at_ms)
               VALUES (?, ?, ?, ?, ?)`,
            )
              .bind(preview.kpRef, auth.accountId, auth.deviceId, partyId, nowMs)
              .run();
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/UNIQUE/i.test(msg)) {
              return jsonResp(409, { error: "kp_ref_reused_cross_room" });
            }
            return jsonResp(503, { error: "kp_fence_unavailable" });
          }

          // 3. Admit KeyPackage in PartyDO; roll back OUR D1 claim ONLY if PartyDO rejects or throws!
          let res: Awaited<ReturnType<typeof partyStub.submitMlsKeyPackage>>;
          try {
            res = await partyStub.submitMlsKeyPackage({
              accountId: auth.accountId,
              deviceId: auth.deviceId,
              inviteId,
              serverInviteToken,
              kpBlob,
              joinProof,
              expiresAtMs,
              nowMs,
            });
          } catch {
            try {
              await env.CONTROL_DB.prepare(
                "DELETE FROM mls_consumed_key_packages WHERE kp_ref = ? AND party_id = ?",
              )
                .bind(preview.kpRef, partyId)
                .run();
            } catch {
              // Best-effort rollback on DO throw
            }
            return jsonResp(503, { error: "mls_join_failed" });
          }

          if (!res.ok) {
            try {
              await env.CONTROL_DB.prepare(
                "DELETE FROM mls_consumed_key_packages WHERE kp_ref = ? AND party_id = ?",
              )
                .bind(preview.kpRef, partyId)
                .run();
            } catch {
              // Best-effort rollback on DO rejection
            }
            return jsonResp(res.status, { error: res.error });
          }

          return jsonResp(201, {
            kp_id: res.kpId,
            kp_ref_b64: bytesToBase64(res.kpRef),
            kp_ref_b64u: bytesToBase64Url(res.kpRef),
            account_id: res.accountId,
            device_id: res.deviceId,
          });
        }

        if (method === "POST" && (sub === "/mls/commit" || sub === "/mls/commits")) {
          const obj = parseJsonObject(body);
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const commitBytes =
            decodeB64Opt(obj, "commit_blob_b64", "commit_blob_b64u") ??
            decodeB64Opt(obj, "commit_b64", "commit_b64u");
          if (!commitBytes) return jsonResp(400, { error: "invalid_commit" });

          const welcomes: Array<{
            targetDeviceId: number;
            kpRef: Uint8Array;
            welcomeBlob: Uint8Array;
            welcomeAuthBlob: Uint8Array;
          }> = [];
          if (Array.isArray(obj.welcomes)) {
            for (const item of obj.welcomes) {
              if (typeof item !== "object" || item === null || Array.isArray(item)) {
                return jsonResp(400, { error: "invalid_welcome_entry" });
              }
              const wObj = item as Record<string, unknown>;
              const targetDeviceId =
                typeof wObj.target_device_id === "number" ? wObj.target_device_id : -1;
              const kpRef = decodeB64Opt(wObj, "kp_ref_b64", "kp_ref_b64u");
              const welcomeBlob = decodeB64Opt(wObj, "welcome_blob_b64", "welcome_blob_b64u");
              const welcomeAuthBlob =
                decodeB64Opt(wObj, "welcome_auth_blob_b64", "welcome_auth_blob_b64u") ??
                decodeB64Opt(wObj, "welcome_auth_b64", "welcome_auth_b64u");
              if (!isValidSafeId(targetDeviceId) || !kpRef || !welcomeBlob || !welcomeAuthBlob) {
                return jsonResp(400, { error: "invalid_welcome_entry" });
              }
              welcomes.push({ targetDeviceId, kpRef, welcomeBlob, welcomeAuthBlob });
            }
          } else if (obj.welcome_blob_b64 !== undefined || obj.welcome_blob_b64u !== undefined) {
            const targetDeviceId =
              typeof obj.target_device_id === "number" ? obj.target_device_id : -1;
            const kpRef = decodeB64Opt(obj, "kp_ref_b64", "kp_ref_b64u");
            const welcomeBlob = decodeB64Opt(obj, "welcome_blob_b64", "welcome_blob_b64u");
            const welcomeAuthBlob =
              decodeB64Opt(obj, "welcome_auth_blob_b64", "welcome_auth_blob_b64u") ??
              decodeB64Opt(obj, "welcome_auth_b64", "welcome_auth_b64u");
            if (isValidSafeId(targetDeviceId) && kpRef && welcomeBlob && welcomeAuthBlob) {
              welcomes.push({ targetDeviceId, kpRef, welcomeBlob, welcomeAuthBlob });
            }
          }

          // P0-8: Defense-in-depth org access verification before forwarding MLS commit to PartyDO
          const commitOrgScope = await partyStub.getOrgScope();
          if (commitOrgScope && commitOrgScope.orgId !== null) {
            const commitOrgDec = await evaluateAccountAccessToOrgParty(
              env.CONTROL_DB,
              commitOrgScope.orgId,
              commitOrgScope.groupId,
              auth.accountId,
              nowMs,
            );
            if (!commitOrgDec.allowed) {
              await partyStub.enforceOrgPolicy(nowMs).catch(() => undefined);
              return jsonResp(403, { error: "org_access_denied" });
            }
          }

          const res = await partyStub.submitMlsCommit({
            callerAccountId: auth.accountId,
            callerDeviceId: auth.deviceId,
            commitBytes,
            welcomes,
            nowMs,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(res.status === "tentative" ? 202 : 200, {
            status: res.status,
            parent_epoch: res.parentEpoch,
            mls_epoch: res.mlsEpoch,
            commit_sha256_b64: bytesToBase64(res.commitSha256),
            commit_sha256_b64u: bytesToBase64Url(res.commitSha256),
            ...(res.seq !== undefined ? { seq: res.seq } : {}),
            ...(res.deadlineMs !== undefined ? { deadline_ms: res.deadlineMs } : {}),
          });
        }

        if (method === "POST" && (sub === "/mls/ack" || sub === "/mls/commits/ack")) {
          const obj = parseJsonObject(body);
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const targetEpoch =
            typeof obj.target_epoch === "number" && Number.isSafeInteger(obj.target_epoch)
              ? obj.target_epoch
              : -1;
          const commitSha256 = decodeB64Opt(obj, "commit_sha256_b64", "commit_sha256_b64u");
          const status = obj.status === 1 || obj.status === 2 ? obj.status : null;
          const epochAuthHash =
            decodeB64Opt(obj, "epoch_auth_hash_b64", "epoch_auth_hash_b64u") ??
            decodeB64Opt(obj, "ack_auth_hash_b64", "ack_auth_hash_b64u");
          const ackSig = decodeB64Opt(obj, "ack_sig_b64", "ack_sig_b64u");
          if (targetEpoch < 1 || !commitSha256 || !status || !ackSig) {
            return jsonResp(400, { error: "invalid_commit_ack" });
          }
          const res = await partyStub.submitMlsCommitAck({
            accountId: auth.accountId,
            deviceId: auth.deviceId,
            targetEpoch,
            commitSha256,
            status,
            epochAuthHash,
            ackSig,
            nowMs,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            outcome: res.outcome,
            ...(res.mlsEpoch !== undefined ? { mls_epoch: res.mlsEpoch } : {}),
            ...(res.seq !== undefined ? { seq: res.seq } : {}),
            ...(res.ackedAccounts !== undefined ? { acked_accounts: res.ackedAccounts } : {}),
            ...(res.requiredAccounts !== undefined ? { required_accounts: res.requiredAccounts } : {}),
            ...(res.reason !== undefined ? { reason: res.reason } : {}),
            ...(res.strikes5m !== undefined ? { strikes_5m: res.strikes5m } : {}),
          });
        }

        const mlsCommitsPathMatch =
          method === "GET"
            ? sub.match(/^\/mls\/commits(?:\/([1-9][0-9]{0,15})(?:\/([1-9][0-9]?))?)?$/)
            : null;
        if (mlsCommitsPathMatch) {
          const rawFrom = mlsCommitsPathMatch[1] ?? url.searchParams.get("from_epoch");
          const rawLimit = mlsCommitsPathMatch[2] ?? url.searchParams.get("limit");
          const fromEpoch = rawFrom !== null ? Number(rawFrom) : 1;
          const limit = rawLimit !== null ? Number(rawLimit) : 32;
          if (
            !Number.isSafeInteger(fromEpoch) ||
            fromEpoch < 1 ||
            !Number.isSafeInteger(limit) ||
            limit < 1 ||
            limit > 32
          ) {
            return jsonResp(400, { error: "invalid_pagination" });
          }
          const res = await partyStub.getMlsCommits(fromEpoch, limit, nowMs, {
            accountId: auth.accountId,
            deviceId: auth.deviceId,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            current_epoch: res.currentEpoch,
            min_allowed_mls_epoch: res.minAllowedEpoch,
            mls_rekey_required: res.mlsRekeyRequired,
            commits: res.commits.map((c) => ({
              mls_epoch: c.mlsEpoch,
              seq: c.seq,
              committer_device_id: c.committerDeviceId,
              confirmed_transcript_hash_b64: bytesToBase64(c.confirmedTranscriptHash),
              commit_blob_b64: bytesToBase64(c.commitBlob),
              commit_blob_b64u: bytesToBase64Url(c.commitBlob),
              proposals_b64: c.referencedProposals.map((p) => bytesToBase64(p)),
              proposals_b64u: c.referencedProposals.map((p) => bytesToBase64Url(p)),
              created_at_ms: c.createdAtMs,
            })),
          });
        }

        if (method === "GET" && sub === "/mls/key-packages") {
          const res = await partyStub.listPendingMlsJoinRequests(nowMs, {
            accountId: auth.accountId,
            deviceId: auth.deviceId,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            ok: true,
            key_packages: res.keyPackages.map((kp) => ({
              kp_id: kp.kpId,
              account_id: kp.accountId,
              device_id: kp.deviceId,
              invite_id: kp.inviteId,
              kp_ref_b64: bytesToBase64(kp.kpRef),
              kp_ref_b64u: bytesToBase64Url(kp.kpRef),
              kp_blob_b64: bytesToBase64(kp.kpBlob),
              kp_blob_b64u: bytesToBase64Url(kp.kpBlob),
              key_package_b64: bytesToBase64(kp.kpBlob),
              ...(kp.joinProof
                ? {
                    join_proof_b64: bytesToBase64(kp.joinProof),
                    join_proof_b64u: bytesToBase64Url(kp.joinProof),
                  }
                : {}),
              expires_at_ms: kp.expiresAtMs,
              created_at_ms: kp.createdAtMs,
            })),
          });
        }

        if (method === "GET" && sub === "/mls/proposals/pending") {
          const res = await partyStub.getPendingMlsProposals(nowMs, {
            accountId: auth.accountId,
            deviceId: auth.deviceId,
          });
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            mls_epoch: res.mlsEpoch,
            min_allowed_mls_epoch: res.minAllowedEpoch,
            mls_rekey_required: res.mlsRekeyRequired,
            proposals_b64: res.proposals.map((p) => bytesToBase64(p.proposalBlob)),
            proposals_b64u: res.proposals.map((p) => bytesToBase64Url(p.proposalBlob)),
          });
        }

        if (method === "GET" && sub === "/mls/welcome") {
          const res = await partyStub.getMlsWelcome(auth.deviceId, nowMs, auth.accountId);
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, {
            ...(res.partyDsPubkey
              ? {
                  party_ds_pubkey_b64: bytesToBase64(res.partyDsPubkey),
                  party_ds_pubkey_b64u: bytesToBase64Url(res.partyDsPubkey),
                }
              : {}),
            welcome: res.welcome
              ? {
                  welcome_id: res.welcome.welcomeId,
                  mls_epoch: res.welcome.mlsEpoch,
                  kp_ref_b64: bytesToBase64(res.welcome.kpRef),
                  welcome_blob_b64: bytesToBase64(res.welcome.welcomeBlob),
                  welcome_blob_b64u: bytesToBase64Url(res.welcome.welcomeBlob),
                  welcome_auth_blob_b64: bytesToBase64(res.welcome.welcomeAuthBlob),
                  welcome_auth_blob_b64u: bytesToBase64Url(res.welcome.welcomeAuthBlob),
                  created_at_ms: res.welcome.createdAtMs,
                }
              : null,
          });
        }

        if (method === "POST" && sub === "/mls/welcome/ack") {
          const obj = body.byteLength > 0 ? parseJsonObject(body) : {};
          if (!obj) return jsonResp(400, { error: "invalid_json" });
          const welcomeId =
            typeof obj.welcome_id === "number" && Number.isSafeInteger(obj.welcome_id)
              ? obj.welcome_id
              : 0;
          const res = await partyStub.ackMlsWelcome(auth.deviceId, welcomeId, auth.accountId);
          if (!res.ok) return jsonResp(res.status, { error: res.error });
          return jsonResp(200, { acked: true, deleted: res.deleted });
        }

        if (method === "GET" && sub === "/mls/device-lists") {
          const mems = await partyStub.getMlsMemberAccountIds(nowMs, {
            accountId: auth.accountId,
            deviceId: auth.deviceId,
          });
          if (!mems.ok) return jsonResp(mems.status, { error: mems.error });
          const results = await Promise.all(
            mems.accountIds.map(async (aid) => {
              const stub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(aid)));
              const dl = await stub.getLatestMlsDeviceList();
              if (!dl.ok || !dl.list) return null;
              return {
                account_id: dl.accountId,
                root_gen: dl.rootGen,
                custody_mode: dl.custodyMode,
                root_pubkey_b64: bytesToBase64(dl.rootPubkey),
                list_version: dl.list.listVersion,
                list_hash_b64: bytesToBase64(dl.list.listHash),
                exp_s: dl.list.expSec,
                list_b64: bytesToBase64(dl.list.listBlob),
                list_b64u: bytesToBase64Url(dl.list.listBlob),
              };
            }),
          );
          return jsonResp(200, {
            device_lists: results.filter((x): x is NonNullable<typeof x> => x !== null),
          });
        }

        if (method === "GET" && sub === "/mls/rotations") {
          const mems = await partyStub.getMlsMemberAccountIds(nowMs, {
            accountId: auth.accountId,
            deviceId: auth.deviceId,
          });
          if (!mems.ok) return jsonResp(mems.status, { error: mems.error });
          const allRots = await Promise.all(
            mems.accountIds.map(async (aid) => {
              const stub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(aid)));
              const r = await stub.getMlsRootRotations();
              if (!r.ok) return [];
              return r.rotations.map((rot) => ({
                account_id: r.accountId,
                old_root_gen: rot.oldRootGen,
                new_root_gen: rot.newRootGen,
                new_custody_mode: rot.newCustodyMode,
                old_root_pubkey_b64: bytesToBase64(rot.oldRootPubkey),
                new_root_pubkey_b64: bytesToBase64(rot.newRootPubkey),
                stmt_b64: bytesToBase64(rot.stmtBlob),
                created_at_ms: rot.createdAtMs,
              }));
            }),
          );
          return jsonResp(200, { rotations: allRots.flat() });
        }

        return jsonResp(404, { error: "not_found" });
      }

      // Join has its own uniform-404 authorization inside PartyDO; check caller's membership on all other mutations FIRST!
      if (method === "POST" && sub === "/join") {
        const [leaderAcctId, orgScope] = await Promise.all([
          partyStub.getLeaderAccountId(),
          partyStub.getOrgScope(),
        ]);
        if (leaderAcctId === null) return jsonResp(404, { error: "not_found" });

        let orgDecision:
          | {
              orgPolicyVersion: number;
              orgAccessAllowed: boolean;
              orgIsMember: boolean;
              orgGuestExpiresAtMs: number | null;
              orgAllowedRelays: string[];
              orgRequireForceRelays: boolean;
            }
          | undefined;
        if (orgScope && orgScope.orgId !== null) {
          const dec = await evaluateAccountAccessToOrgParty(
            env.CONTROL_DB,
            orgScope.orgId,
            orgScope.groupId,
            auth.accountId,
            nowMs,
          );
          orgDecision = {
            orgPolicyVersion: dec.effective.policyVersion,
            orgAccessAllowed: dec.allowed,
            orgIsMember: dec.isOrgMember,
            orgGuestExpiresAtMs: dec.guestExpiresAtMs,
            orgAllowedRelays: dec.effective.allowedRelays,
            orgRequireForceRelays: dec.effective.requireForceRelays,
          };
          // H4: Reject unauthorized org-party joiners with uniform 404 BEFORE AccountDO quota checks!
          if (!orgDecision.orgAccessAllowed) {
            if (await partyStub.isDeviceMember(auth.deviceId)) {
              await partyStub.enforceOrgPolicy(nowMs);
            }
            return jsonResp(404, { error: "not_found" });
          }
        }

        let isFriend = false;
        let blocked = false;
        if (leaderAcctId !== auth.accountId) {
          const leaderStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(leaderAcctId)));
          const [relFromLeader, relFromCaller] = await Promise.all([
            leaderStub.getRelationshipTo(auth.accountId),
            selfAcctStub.getRelationshipTo(leaderAcctId),
          ]);
          isFriend = relFromLeader.isFriend && relFromCaller.isFriend;
          blocked = relFromLeader.isBlocked || relFromCaller.isBlocked;
        }
        if (blocked) return jsonResp(404, { error: "not_found" });

        const obj = parseJsonObject(body);
        if (!obj || hasUnknownKeys(obj, new Set(["invite_link", "endpoint_b64"]))) {
          // Do not leak party existence to unauthorized strangers with malformed JSON!
          if (orgDecision && !orgDecision.orgAccessAllowed) {
            return jsonResp(404, { error: "not_found" });
          }
          const callerMember = await partyStub.isDeviceMember(auth.deviceId);
          if (!callerMember && !isFriend && leaderAcctId !== auth.accountId) {
            return jsonResp(404, { error: "not_found" });
          }
          return jsonResp(400, { error: "invalid_json" });
        }

        let inviteSecretHash: Uint8Array | null = null;
        if (typeof obj.invite_link === "string" && obj.invite_link.length > 0) {
          const prefix = `mppi1_${partyId}_`;
          if (!obj.invite_link.startsWith(prefix)) {
            return jsonResp(404, { error: "not_found" });
          }
          const rawSec = base64UrlToBytes(obj.invite_link.slice(prefix.length));
          if (!rawSec || rawSec.byteLength !== 32) {
            return jsonResp(404, { error: "not_found" });
          }
          inviteSecretHash = await hashPartyInviteSecret(partyId, rawSec);
        }

        const endpointBlob =
          typeof obj.endpoint_b64 === "string" ? base64ToBytes(obj.endpoint_b64) : null;
        if (!endpointBlob) {
          // Still pass empty bytes to PartyDO so PartyDO checks authorization BEFORE returning 400!
          const devInfo = await selfAcctStub.getDeviceForParty(auth.deviceId, nowMs);
          if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });
          const probe = await partyStub.joinParty({
            accountId: auth.accountId,
            deviceId: auth.deviceId,
            rootPubkey: devInfo.rootPubkey,
            devicePubkey: devInfo.devicePubkey,
            deviceCwt: devInfo.deviceCwt,
            endpoint: new Uint8Array(0),
            inviteSecretHash,
            expectedLeaderAccountId: leaderAcctId,
            isFriendOfLeader: isFriend,
            blockedByLeader: blocked,
            ...orgDecision,
            nowMs,
          });
          if (!probe.ok) return jsonResp(probe.status, { error: probe.error });
          return jsonResp(400, { error: "invalid_endpoint_descriptor" });
        }

        const devInfo = await selfAcctStub.getDeviceForParty(auth.deviceId, nowMs);
        if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });

        // GPT #1: Reserve AccountDO party quota (private visibility=0 => zero presence leak)
        // AND verify device still non-revoked BEFORE PartyDO consumes invite or broadcasts roster!
        const wasAlreadyMember = await partyStub.isDeviceMember(auth.deviceId);
        const reserveRes = await selfAcctStub.registerPartyMembership({
          deviceId: auth.deviceId,
          partyId,
          partyEpoch: 0,
          visibility: 0,
          nowMs,
        });
        if (!reserveRes.ok) {
          return jsonResp(
            reserveRes.error === "device_revoked" || reserveRes.error === "account_suspended"
              ? 403
              : 409,
            { error: reserveRes.error },
          );
        }

        let joinRes:
          | { ok: true; status: "joined"; partyEpoch: number; visibility: number }
          | { ok: true; status: "pending_approval"; requestId: number }
          | {
              ok: false;
              status: number;
              error: string;
              relayPolicy?: number;
              pinnedRelayUrl?: string;
            };
        try {
          joinRes = await partyStub.joinParty({
            accountId: auth.accountId,
            deviceId: auth.deviceId,
            deviceGen: devInfo.deviceGen,
            rootPubkey: devInfo.rootPubkey,
            devicePubkey: devInfo.devicePubkey,
            deviceCwt: devInfo.deviceCwt,
            endpoint: endpointBlob,
            inviteSecretHash,
            expectedLeaderAccountId: leaderAcctId,
            isFriendOfLeader: isFriend,
            blockedByLeader: blocked,
            ...orgDecision,
            nowMs,
          });
        } catch {
          if (!wasAlreadyMember) {
            await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs);
          }
          return jsonResp(503, { error: "party_join_failed" });
        }
        if (!joinRes.ok) {
          if (!wasAlreadyMember) {
            await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs);
          }
          const errBody: Record<string, unknown> = { error: joinRes.error };
          if (joinRes.relayPolicy !== undefined) errBody.relay_policy = joinRes.relayPolicy;
          if (joinRes.pinnedRelayUrl !== undefined) errBody.pinned_relay_url = joinRes.pinnedRelayUrl;
          return jsonResp(joinRes.status, errBody);
        }

        if (joinRes.status === "pending_approval") {
          if (!wasAlreadyMember) {
            await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs);
          }
          return jsonResp(202, { status: "pending_approval", request_id: joinRes.requestId });
        }

        // Commit real epoch & visibility so presence updates ONLY AFTER PartyDO admission succeeds!
        await selfAcctStub.registerPartyMembership({
          deviceId: auth.deviceId,
          partyId,
          partyEpoch: joinRes.partyEpoch,
          visibility: joinRes.visibility,
          nowMs,
        });
        return jsonResp(200, { status: "joined", party_epoch: joinRes.partyEpoch });
      }

      // Gate #2 H1 / Claude M1: verify caller is an active member BEFORE parsing body on ALL other party routes!
      // Non-members ALWAYS receive uniform 404 not_found (even on empty/malformed JSON!).
      if (!(await partyStub.isDeviceMember(auth.deviceId))) {
        return jsonResp(404, { error: "not_found" });
      }

      if (method === "POST" && sub === "/invites") {
        const obj = parseJsonObject(body);
        if (!obj || hasUnknownKeys(obj, new Set(["target_account_id", "max_uses", "ttl_sec"]))) {
          return jsonResp(400, { error: "invalid_json" });
        }
        let targetAccountId: number | null = null;
        if (obj.target_account_id !== undefined && obj.target_account_id !== null) {
          if (!isValidSafeId(obj.target_account_id)) {
            return jsonResp(400, { error: "invalid_target_account_id" });
          }
          targetAccountId = obj.target_account_id;
          if (!(await accountExistsInD1(env, targetAccountId))) {
            return jsonResp(404, { error: "not_found" });
          }
          // Gate #2 H3 / GLM M1: check BOTH directions of social relationship (friend & not blocked)!
          const targetStub = env.ACCOUNT_DO.get(
            env.ACCOUNT_DO.idFromName(String(targetAccountId)),
          );
          const [relSelf, relTarget] = await Promise.all([
            selfAcctStub.getRelationshipTo(targetAccountId),
            targetStub.getRelationshipTo(auth.accountId),
          ]);
          if (relSelf.isBlocked || relTarget.isBlocked || !relSelf.isFriend || !relTarget.isFriend) {
            return jsonResp(404, { error: "not_found" });
          }
        }
        const maxUses =
          obj.max_uses === undefined
            ? 1
            : typeof obj.max_uses === "number" && Number.isSafeInteger(obj.max_uses)
              ? obj.max_uses
              : -1;
        const ttlSec =
          obj.ttl_sec === undefined
            ? 3600
            : typeof obj.ttl_sec === "number" && Number.isSafeInteger(obj.ttl_sec)
              ? obj.ttl_sec
              : -1;
        if (maxUses < 1 || maxUses > 12 || ttlSec < 60 || ttlSec > 86400) {
          return jsonResp(400, { error: "invalid_invite_params" });
        }
        const res = await partyStub.createInvite({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          targetAccountId,
          maxUses,
          ttlSec,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(201, {
          party_invite_id: res.partyInviteId,
          expires_at_ms: res.expiresAtMs,
          promoted_to_multi: res.promotedToMulti,
          ...(res.rawSecret
            ? { invite_link: `mppi1_${partyId}_${bytesToBase64Url(res.rawSecret)}` }
            : {}),
        });
      }

      const delInvMatch =
        method === "DELETE" ? sub.match(/^\/invites\/([1-9][0-9]{0,15})$/) : null;
      if (delInvMatch) {
        const invId = parseDecimalSafeId(delInvMatch[1]!);
        if (invId === null) return jsonResp(404, { error: "not_found" });
        const res = await partyStub.revokeInvite(auth.accountId, auth.deviceId, invId, nowMs);
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { revoked: true });
      }

      if (method === "GET" && sub === "/requests") {
        let cursor = 0;
        if (url.search !== "") {
          const entries = Array.from(url.searchParams.entries());
          if (entries.length !== 1 || entries[0]![0] !== "cursor") {
            return jsonResp(400, { error: "invalid_query" });
          }
          const parsedCursor = parseDecimalSafeId(entries[0]![1]);
          if (parsedCursor === null) return jsonResp(400, { error: "invalid_cursor" });
          cursor = parsedCursor;
        }
        const res = await partyStub.listJoinRequests(auth.accountId, auth.deviceId, cursor, nowMs);
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, {
          requests: res.requests.map((r) => ({
            request_id: r.request_id,
            account_id: r.account_id,
            device_id: r.device_id,
            root_pubkey_b64: bytesToBase64(r.root_pubkey),
            device_pubkey_b64: bytesToBase64(r.device_pubkey),
            requested_at_ms: r.requested_at_ms,
            reserved_until_ms: r.reserved_until_ms,
          })),
        });
      }

      const approveMatch =
        method === "POST" ? sub.match(/^\/requests\/([1-9][0-9]{0,15})\/approve$/) : null;
      if (approveMatch) {
        const reqId = parseDecimalSafeId(approveMatch[1]!);
        if (reqId === null) return jsonResp(404, { error: "not_found" });
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(
            obj,
            new Set([
              "expected_party_epoch",
              "account_id",
              "device_id",
              "device_pubkey_sha256_hex",
            ]),
          ) ||
          !isValidSafeId(obj.expected_party_epoch) ||
          !isValidSafeId(obj.account_id) ||
          !isValidSafeId(obj.device_id) ||
          typeof obj.device_pubkey_sha256_hex !== "string"
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const shaBytes = hexToBytes(obj.device_pubkey_sha256_hex);
        if (!shaBytes || shaBytes.byteLength !== 32) {
          return jsonResp(400, { error: "invalid_device_pubkey_sha256" });
        }
        const res = await partyStub.approveJoinRequest({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          requestId: reqId,
          expectedPartyEpoch: obj.expected_party_epoch,
          expectedAccountId: obj.account_id,
          expectedDeviceId: obj.device_id,
          expectedDevicePubkeySha256: shaBytes,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { approved: true, reserved_until_ms: res.reservedUntilMs });
      }

      const rejectMatch =
        method === "POST" ? sub.match(/^\/requests\/([1-9][0-9]{0,15})\/reject$/) : null;
      if (rejectMatch) {
        const reqId = parseDecimalSafeId(rejectMatch[1]!);
        if (reqId === null) return jsonResp(404, { error: "not_found" });
        const obj = parseJsonObject(body);
        if (!obj || hasUnknownKeys(obj, new Set(["expected_party_epoch"]))) {
          return jsonResp(400, { error: "invalid_json" });
        }
        let expectedEpoch: number | null = null;
        if (obj.expected_party_epoch !== undefined) {
          if (!isValidSafeId(obj.expected_party_epoch)) {
            return jsonResp(400, { error: "invalid_json" });
          }
          expectedEpoch = obj.expected_party_epoch;
        }
        const res = await partyStub.rejectJoinRequest(
          auth.accountId,
          auth.deviceId,
          reqId,
          expectedEpoch,
        );
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { rejected: true });
      }

      if (method === "POST" && sub === "/kick") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["target_account_id", "expected_party_epoch"])) ||
          !isValidSafeId(obj.target_account_id) ||
          !isValidSafeId(obj.expected_party_epoch)
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res = await partyStub.kickMember({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          targetAccountId: obj.target_account_id,
          expectedPartyEpoch: obj.expected_party_epoch,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { kicked: true, party_epoch: res.partyEpoch });
      }

      if (method === "POST" && sub === "/promote") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["target_device_id", "expected_party_epoch"])) ||
          !isValidSafeId(obj.target_device_id) ||
          !isValidSafeId(obj.expected_party_epoch)
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res = await partyStub.promoteMember({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          targetDeviceId: obj.target_device_id,
          expectedPartyEpoch: obj.expected_party_epoch,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { promoted: true, party_epoch: res.partyEpoch });
      }

      if (method === "POST" && sub === "/leave") {
        const res = await partyStub.leaveParty(auth.accountId, auth.deviceId, nowMs);
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { left: true, party_epoch: res.partyEpoch });
      }

      if (method === "POST" && sub === "/disband") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["expected_party_epoch"])) ||
          !isValidSafeId(obj.expected_party_epoch)
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res = await partyStub.disbandParty({
          callerAccountId: auth.accountId,
          callerDeviceId: auth.deviceId,
          expectedPartyEpoch: obj.expected_party_epoch,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, { disbanded: true, party_epoch: res.partyEpoch });
      }
    }

    // -----------------------------------------------------------------------
    // Organizations & Nested Groups-of-Groups API (`/v1/orgs/*`, Unit 4)
    // Owner-only mutations require `auth.isRoot` (Ed25519 .root RFC 9421 sig).
    // -----------------------------------------------------------------------
    if (method === "GET" && path === "/v1/orgs") {
      const orgs = await listAccountOrgs(env, auth.accountId, nowMs);
      return jsonResp(200, { orgs });
    }

    const orgMatch = path.match(/^\/v1\/orgs\/([1-9][0-9]{0,15})(\/.*)?$/);
    if (orgMatch) {
      const orgId = parseDecimalSafeId(orgMatch[1]!);
      const sub = orgMatch[2] ?? "";
      if (orgId === null) return jsonResp(404, { error: "not_found" });

      if (method === "PATCH" && sub === "/policy") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["external_policy", "require_force_relays"])) ||
          typeof obj.external_policy !== "number" ||
          typeof obj.require_force_relays !== "boolean"
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res = await updateOrgPolicy(env, {
          orgId,
          actorAccountId: auth.accountId,
          isRootOrOwnerTrusted: auth.isRoot,
          externalPolicy: obj.external_policy,
          requireForceRelays: obj.require_force_relays,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, {
          updated: true,
          org_id: res.orgId,
          evicted_count: res.evictedCount,
          disbanded_count: res.disbandedCount,
        });
      }

      if ((method === "POST" || method === "DELETE") && sub === "/relays") {
        const obj = parseJsonObject(body);
        if (!obj || hasUnknownKeys(obj, new Set(["relay_url"])) || typeof obj.relay_url !== "string") {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res =
          method === "POST"
            ? await addOrgRelay(env, {
                orgId,
                actorAccountId: auth.accountId,
                isRootOrOwnerTrusted: auth.isRoot,
                relayUrl: obj.relay_url,
                nowMs,
              })
            : await removeOrgRelay(env, {
                orgId,
                actorAccountId: auth.accountId,
                isRootOrOwnerTrusted: auth.isRoot,
                relayUrl: obj.relay_url,
                nowMs,
              });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(method === "POST" ? 201 : 200, {
          ok: true,
          org_id: res.orgId,
          evicted_count: res.evictedCount,
          disbanded_count: res.disbandedCount,
        });
      }

      if (method === "POST" && sub === "/groups") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(
            obj,
            new Set(["parent_group_id", "slug", "display_name", "external_policy", "require_force_relays"]),
          ) ||
          typeof obj.slug !== "string" ||
          typeof obj.display_name !== "string"
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const parentGroupId =
          obj.parent_group_id === undefined || obj.parent_group_id === null
            ? null
            : typeof obj.parent_group_id === "number"
              ? obj.parent_group_id
              : -1;
        const extPol =
          obj.external_policy === undefined || obj.external_policy === null
            ? null
            : typeof obj.external_policy === "number"
              ? obj.external_policy
              : -1;
        const reqForce =
          obj.require_force_relays === undefined || obj.require_force_relays === null
            ? null
            : typeof obj.require_force_relays === "boolean"
              ? obj.require_force_relays
              : null;
        if (
          (obj.require_force_relays !== undefined &&
            obj.require_force_relays !== null &&
            typeof obj.require_force_relays !== "boolean")
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const res = await createOrgGroup(env, {
          orgId,
          actorAccountId: auth.accountId,
          parentGroupId,
          slug: obj.slug,
          displayName: obj.display_name,
          externalPolicy: extPol,
          requireForceRelays: reqForce,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(201, { group_id: res.id, org_id: res.orgId });
      }

      const grpPolMatch =
        method === "PATCH" ? sub.match(/^\/groups\/([1-9][0-9]{0,15})\/policy$/) : null;
      if (grpPolMatch) {
        const groupId = parseDecimalSafeId(grpPolMatch[1]!);
        if (groupId === null) return jsonResp(404, { error: "not_found" });
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["external_policy", "require_force_relays"]))
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const extPol =
          obj.external_policy === undefined || obj.external_policy === null
            ? null
            : typeof obj.external_policy === "number"
              ? obj.external_policy
              : -1;
        if (
          obj.require_force_relays !== undefined &&
          obj.require_force_relays !== null &&
          typeof obj.require_force_relays !== "boolean"
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const reqForce =
          obj.require_force_relays === undefined || obj.require_force_relays === null
            ? null
            : obj.require_force_relays;
        const res = await updateGroupPolicy(env, {
          orgId,
          groupId,
          actorAccountId: auth.accountId,
          externalPolicy: extPol,
          requireForceRelays: reqForce,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, {
          updated: true,
          org_id: res.orgId,
          evicted_count: res.evictedCount,
          disbanded_count: res.disbandedCount,
        });
      }

      const offboardMatch =
        method === "DELETE" ? sub.match(/^\/members\/([1-9][0-9]{0,15})$/) : null;
      if (offboardMatch) {
        const targetAccountId = parseDecimalSafeId(offboardMatch[1]!);
        if (targetAccountId === null) return jsonResp(404, { error: "not_found" });
        const res = await offboardOrgMember(env, {
          orgId,
          actorAccountId: auth.accountId,
          isRootOrOwnerTrusted: auth.isRoot,
          targetAccountId,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, {
          removed: true,
          org_id: res.orgId,
          evicted_count: res.evictedCount,
          disbanded_count: res.disbandedCount,
          ...(res.enforcementId !== undefined ? { enforcement_id: res.enforcementId } : {}),
          ...(res.pendingCount !== undefined ? { pending_count: res.pendingCount } : {}),
          ...(res.converged !== undefined ? { converged: res.converged } : {}),
        });
      }

      if (method === "POST" && sub === "/guests") {
        const obj = parseJsonObject(body);
        if (
          !obj ||
          hasUnknownKeys(obj, new Set(["account_id", "group_id", "ttl_sec"])) ||
          !isValidSafeId(obj.account_id)
        ) {
          return jsonResp(400, { error: "invalid_json" });
        }
        const groupId =
          obj.group_id === undefined || obj.group_id === null
            ? null
            : isValidSafeId(obj.group_id)
              ? (obj.group_id as number)
              : -1;
        const ttlSec = typeof obj.ttl_sec === "number" ? obj.ttl_sec : 24 * 3600;
        const res = await grantOrgGuest(env, {
          orgId,
          groupId,
          actorAccountId: auth.accountId,
          targetAccountId: obj.account_id as number,
          ttlMs: ttlSec * 1000,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(201, { guest_grant_id: res.id, org_id: res.orgId });
      }

      const revokeGuestMatch =
        method === "DELETE" ? sub.match(/^\/guests\/([1-9][0-9]{0,15})$/) : null;
      if (revokeGuestMatch) {
        const guestGrantId = parseDecimalSafeId(revokeGuestMatch[1]!);
        if (guestGrantId === null) return jsonResp(404, { error: "not_found" });
        const res = await revokeOrgGuest(env, {
          orgId,
          guestGrantId,
          actorAccountId: auth.accountId,
          nowMs,
        });
        if (!res.ok) return jsonResp(res.status, { error: res.error });
        return jsonResp(200, {
          revoked: true,
          org_id: res.orgId,
          evicted_count: res.evictedCount,
          disbanded_count: res.disbandedCount,
          ...(res.enforcementId !== undefined ? { enforcement_id: res.enforcementId } : {}),
          ...(res.pendingCount !== undefined ? { pending_count: res.pendingCount } : {}),
          ...(res.converged !== undefined ? { converged: res.converged } : {}),
        });
      }
    }

    // -----------------------------------------------------------------------
    // E2EE Encrypted Async Dead-Drop Inbox (Unit 5)
    // -----------------------------------------------------------------------
    const encKeyPutMatch =
      method === "PUT" ? path.match(/^\/v1\/devices\/([1-9][0-9]{0,15})\/enc-key$/) : null;
    if (encKeyPutMatch) {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const targetDevId = parseDecimalSafeId(encKeyPutMatch[1]!);
      if (targetDevId === null || targetDevId !== auth.deviceId) {
        return jsonResp(403, { error: "device_mismatch" });
      }
      const obj = parseJsonObject(body);
      if (!obj || hasUnknownKeys(obj, new Set(["enc_cert_b64"])) || typeof obj.enc_cert_b64 !== "string") {
        return jsonResp(400, { error: "invalid_json" });
      }
      const encCert = base64ToBytes(obj.enc_cert_b64);
      if (!encCert || encCert.byteLength !== 161) {
        return jsonResp(400, { error: "invalid_enc_cert" });
      }
      const res = await selfAcctStub.setDeviceEncKey({ deviceId: auth.deviceId, encCert, nowMs });
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        device_id: auth.deviceId,
        enc_pk_b64: bytesToBase64(res.encPk),
        expires_at_ms: res.expiresAtMs,
      });
    }

    const encKeysGetMatch =
      method === "GET" ? path.match(/^\/v1\/accounts\/([1-9][0-9]{0,15})\/enc-keys$/) : null;
    if (encKeysGetMatch) {
      const targetAcctId = parseDecimalSafeId(encKeysGetMatch[1]!);
      if (targetAcctId === null || !(await accountExistsInD1(env, targetAcctId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const targetStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(targetAcctId)));
      if (targetAcctId !== auth.accountId) {
        const [relFromTarget, relFromSelf, coOrg] = await Promise.all([
          targetStub.getRelationshipTo(auth.accountId),
          selfAcctStub.getRelationshipTo(targetAcctId),
          env.CONTROL_DB.prepare(
            `SELECT 1 AS ok
             FROM org_members a
             JOIN org_members b ON b.org_id = a.org_id
             JOIN orgs o ON o.org_id = a.org_id
             WHERE a.account_id = ? AND b.account_id = ? AND a.status = 0 AND b.status = 0 AND o.status = 0
             LIMIT 1`,
          )
            .bind(auth.accountId, targetAcctId)
            .first(),
        ]);
        const blocked = relFromTarget.isBlocked || relFromSelf.isBlocked;
        const mutualFriend = relFromTarget.isFriend && relFromSelf.isFriend;
        if (blocked || (!mutualFriend && !coOrg)) {
          return jsonResp(404, { error: "not_found" });
        }
      }
      const keysRes = await targetStub.getActiveEncKeys(nowMs);
      if (!keysRes.ok) return jsonResp(404, { error: "not_found" });
      return jsonResp(200, {
        account_id: targetAcctId,
        root_pubkey_b64: bytesToBase64(keysRes.rootPubkey),
        devices: keysRes.devices.map((d) => ({
          device_id: d.deviceId,
          device_pubkey_b64: bytesToBase64(d.devicePubkey),
          device_cwt_b64: bytesToBase64(d.deviceCwt),
          enc_pk_b64: bytesToBase64(d.encPk),
          enc_cert_b64: bytesToBase64(d.encCert),
          expires_at_ms: d.expiresAtMs,
        })),
      });
    }

    const inboxPostMatch =
      method === "POST" ? path.match(/^\/v1\/inbox\/([1-9][0-9]{0,15})$/) : null;
    if (inboxPostMatch) {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const recipientId = parseDecimalSafeId(inboxPostMatch[1]!);
      if (recipientId === null || !(await accountExistsInD1(env, recipientId))) {
        return jsonResp(404, { error: "not_found" });
      }
      const recipientStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(recipientId)));
      if (recipientId !== auth.accountId) {
        const [relFromRecip, relFromSelf, coOrg] = await Promise.all([
          recipientStub.getRelationshipTo(auth.accountId),
          selfAcctStub.getRelationshipTo(recipientId),
          env.CONTROL_DB.prepare(
            `SELECT 1 AS ok
             FROM org_members a
             JOIN org_members b ON b.org_id = a.org_id
             JOIN orgs o ON o.org_id = a.org_id
             WHERE a.account_id = ? AND b.account_id = ? AND a.status = 0 AND b.status = 0 AND o.status = 0
             LIMIT 1`,
          )
            .bind(auth.accountId, recipientId)
            .first(),
        ]);
        const blocked = relFromRecip.isBlocked || relFromSelf.isBlocked;
        const mutualFriend = relFromRecip.isFriend && relFromSelf.isFriend;
        if (blocked || (!mutualFriend && !coOrg)) {
          return jsonResp(404, { error: "not_found" });
        }
      }

      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(
          obj,
          new Set([
            "msg_id_b64",
            "suite",
            "sender_cwt_b64",
            "sender_enc_cert_b64",
            "ciphertext_b64",
            "wrapped_keys",
            "expires_at_ms",
          ]),
        ) ||
        typeof obj.msg_id_b64 !== "string" ||
        obj.suite !== 1 ||
        typeof obj.sender_cwt_b64 !== "string" ||
        typeof obj.sender_enc_cert_b64 !== "string" ||
        typeof obj.ciphertext_b64 !== "string" ||
        !Array.isArray(obj.wrapped_keys) ||
        typeof obj.expires_at_ms !== "number" ||
        !Number.isSafeInteger(obj.expires_at_ms)
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }

      const ttl = obj.expires_at_ms - nowMs;
      if (ttl < MIN_INBOX_TTL_MS || ttl > MAX_INBOX_TTL_MS) {
        return jsonResp(400, { error: "invalid_expires_at_ms" });
      }

      const msgId = base64ToBytes(obj.msg_id_b64);
      const senderCwt = base64ToBytes(obj.sender_cwt_b64);
      const senderEncCert = base64ToBytes(obj.sender_enc_cert_b64);
      const ciphertext = base64ToBytes(obj.ciphertext_b64);
      if (
        !msgId ||
        msgId.byteLength !== 16 ||
        !senderCwt ||
        senderCwt.byteLength < 1 ||
        senderCwt.byteLength > 256 ||
        !senderEncCert ||
        senderEncCert.byteLength !== 161 ||
        !ciphertext ||
        !(
          ciphertext.byteLength === 1024 ||
          ciphertext.byteLength === 4096 ||
          ciphertext.byteLength === 16384 ||
          ciphertext.byteLength === 65536
        )
      ) {
        return jsonResp(400, { error: "invalid_envelope" });
      }

      if (obj.wrapped_keys.length < 1 || obj.wrapped_keys.length > 8) {
        return jsonResp(400, { error: "invalid_wrapped_keys" });
      }
      const wrappedKeys: Array<{ targetDeviceId: number; wrappedKey: Uint8Array }> = [];
      const seenTargets = new Set<number>();
      for (const item of obj.wrapped_keys) {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          return jsonResp(400, { error: "invalid_wrapped_keys" });
        }
        const rec = item as Record<string, unknown>;
        if (
          hasUnknownKeys(rec, new Set(["device_id", "wrapped_key_b64"])) ||
          !isValidSafeId(rec.device_id) ||
          typeof rec.wrapped_key_b64 !== "string"
        ) {
          return jsonResp(400, { error: "invalid_wrapped_keys" });
        }
        const wk = base64ToBytes(rec.wrapped_key_b64);
        if (!wk || wk.byteLength < 32 || wk.byteLength > 256 || seenTargets.has(rec.device_id)) {
          return jsonResp(400, { error: "invalid_wrapped_keys" });
        }
        seenTargets.add(rec.device_id);
        wrappedKeys.push({ targetDeviceId: rec.device_id, wrappedKey: wk });
      }

      // Verify bundled sender_cwt + sender_enc_cert against authoritative selfAcctStub keys AND consume outbound sender bucket!
      const senderMat = await selfAcctStub.getSenderInboxAuthMaterial(auth.deviceId, nowMs);
      if (!senderMat.ok) {
        const hdrs =
          senderMat.retryAfterMs !== undefined
            ? { "retry-after": String(Math.max(1, Math.ceil(senderMat.retryAfterMs / 1000))) }
            : undefined;
        return jsonResp(senderMat.status, { error: senderMat.error }, hdrs);
      }
      const nowSec = Math.floor(nowMs / 1000);
      const cwtOk = wasmVerifyDeviceCwt(
        senderMat.rootPubkey,
        senderMat.devicePubkey,
        nowSec,
        senderCwt,
      );
      if (!cwtOk.ok) {
        return jsonResp(400, { error: "invalid_sender_cwt" });
      }
      const certOk = wasmVerifyEncSubkeyCert({
        expectedAccountId: auth.accountId,
        expectedDeviceId: auth.deviceId,
        expectedRootPubkey: senderMat.rootPubkey,
        expectedDevicePubkey: senderMat.devicePubkey,
        nowSec,
        cert: senderEncCert,
      });
      if (!certOk.ok) {
        return jsonResp(400, { error: "invalid_sender_enc_cert" });
      }

      const bodyHash = await sha256(body);
      const delivered = await recipientStub.receiveDeadDrop({
        senderAccountId: auth.accountId,
        senderDeviceId: auth.deviceId,
        msgId,
        bodyHash,
        suite: 1,
        senderCwt,
        senderEncCert,
        ciphertext,
        wrappedKeys,
        expiresAtMs: obj.expires_at_ms,
        nowMs,
      });
      if (!delivered.ok) {
        return jsonResp(delivered.status, { error: delivered.error });
      }
      return jsonResp(delivered.idempotent ? 200 : 201, {
        drop_id: delivered.dropId,
        delivered_devices: delivered.deliveredDevices,
        idempotent: delivered.idempotent,
      });
    }

    if (method === "GET" && path === "/v1/inbox") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const res = await selfAcctStub.listInboxForDevice(auth.deviceId, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, {
        drops: res.drops.map((d) => ({
          drop_id: d.dropId,
          sender_account_id: d.senderAccountId,
          sender_device_id: d.senderDeviceId,
          msg_id_b64: bytesToBase64(d.msgId),
          suite: d.suite,
          sender_cwt_b64: bytesToBase64(d.senderCwt),
          sender_enc_cert_b64: bytesToBase64(d.senderEncCert),
          ciphertext_b64: bytesToBase64(d.ciphertext),
          wrapped_key_b64: bytesToBase64(d.wrappedKey),
          created_at_ms: d.createdAtMs,
          expires_at_ms: d.expiresAtMs,
        })),
      });
    }

    if (method === "POST" && path === "/v1/inbox/ack") {
      if (auth.isRoot || auth.deviceId === null) {
        return jsonResp(403, { error: "device_key_required" });
      }
      const obj = parseJsonObject(body);
      if (
        !obj ||
        hasUnknownKeys(obj, new Set(["drop_ids"])) ||
        !Array.isArray(obj.drop_ids) ||
        obj.drop_ids.length < 1 ||
        obj.drop_ids.length > 16
      ) {
        return jsonResp(400, { error: "invalid_json" });
      }
      const dropIds: number[] = [];
      for (const id of obj.drop_ids) {
        if (!isValidSafeId(id)) return jsonResp(400, { error: "invalid_drop_id" });
        dropIds.push(id);
      }
      const res = await selfAcctStub.ackInboxDrops(auth.deviceId, dropIds, nowMs);
      if (!res.ok) return jsonResp(res.status, { error: res.error });
      return jsonResp(200, { acked: res.ackedCount, pruned_drops: res.prunedDrops });
    }

    return jsonResp(404, { error: "not_found" });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const reqStartMs = Date.now();
    let route = "/other";
    try {
      route = classifyRouteFamily(new URL(request.url).pathname);
    } catch {
      route = "/invalid";
    }
    try {
      const resp = await routeApiRequest(request, env, reqStartMs);
      const latencyMs = Math.max(0, Date.now() - reqStartMs);
      emitTelemetry(env.TELEMETRY, {
        service: "api",
        event: route,
        detail: request.method,
        status: resp.status,
        latencyMs,
      });
      if (resp.status >= 500) {
        console.error(
          JSON.stringify({
            event: "api_5xx",
            route,
            method: request.method,
            status: resp.status,
            latency_ms: latencyMs,
            ray: request.headers.get("cf-ray") ?? "",
          }),
        );
      }
      return resp;
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - reqStartMs);
      emitTelemetry(env.TELEMETRY, {
        service: "api",
        event: route,
        detail: "exception",
        status: 500,
        latencyMs,
      });
      console.error(
        JSON.stringify({
          event: "api_exception",
          route,
          method: request.method,
          latency_ms: latencyMs,
          ray: request.headers.get("cf-ray") ?? "",
          err: err instanceof Error ? err.name : "unknown",
        }),
      );
      throw err;
    }
  },
  async scheduled(
    _controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    await retryPendingOrgEnforcements(env, Date.now());
  },
};

// ---------------------------------------------------------------------------
// Internal-Only Service Binding Entrypoint for `multiplayer-portal`
// (NEVER exposed on public HTTPS `api.multiplayer.tech`!)
// ---------------------------------------------------------------------------

export class PortalRpc extends WorkerEntrypoint<Env> implements PortalRpcClient {
  async startLogin(ctx: PortalStartLoginContext): Promise<PortalStartLoginResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(ctx.clientIp);
    if (!allowPortalAuthRate(`pstart:${normIp}`, 10, 0.2, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const ipPrefixHash = await hashWebIpPrefix(normIp);

    // Throttle bounded expired-row cleanup to at most once every 15s per isolate
    if (nowMs - lastWebLoginPruneMs >= WEB_LOGIN_PRUNE_INTERVAL_MS) {
      lastWebLoginPruneMs = nowMs;
      await this.env.CONTROL_DB.prepare(
        `DELETE FROM web_login_requests
         WHERE user_code_hash IN (
           SELECT user_code_hash FROM web_login_requests WHERE expires_at_ms <= ? LIMIT 250
         )`,
      )
        .bind(nowMs)
        .run();
    }

    // If global cap is reached, evict oldest UNAPPROVED (status = 0) rows rather than locking out real users!
    const cntRow = await this.env.CONTROL_DB.prepare(
      "SELECT COUNT(*) AS c FROM web_login_requests WHERE expires_at_ms > ?",
    )
      .bind(nowMs)
      .first();
    if (Number(cntRow?.c ?? 0) >= MAX_PENDING_WEB_LOGINS) {
      await this.env.CONTROL_DB.prepare(
        `DELETE FROM web_login_requests
         WHERE user_code_hash IN (
           SELECT user_code_hash FROM web_login_requests
           WHERE status = 0
           ORDER BY created_at_ms ASC
           LIMIT 16
         )`,
      ).run();
    }

    const country = ctx.country.slice(0, 8);
    const clientSummary = ctx.clientSummary.slice(0, 48);
    const expiresAtMs = nowMs + WEB_LOGIN_TTL_MS;

    for (let attempt = 0; attempt < 4; attempt++) {
      const bindingBytes = new Uint8Array(32);
      crypto.getRandomValues(bindingBytes);
      const browserBinding = bytesToBase64Url(bindingBytes);
      const { canonical, formatted } = await deriveUserCodeFromBinding(browserBinding);
      const [codeHash, bindingHash] = await Promise.all([
        hashWebUserCode(canonical),
        hashWebBrowserBinding(browserBinding),
      ]);
      try {
        // Atomic durable per-IP-prefix cap inside the INSERT!
        const ins = await this.env.CONTROL_DB.prepare(
          `INSERT INTO web_login_requests
             (user_code_hash, browser_binding_hash, ip_prefix_hash, status, requester_country, requester_client,
              account_id, approved_device_id, approved_by_root, approved_session_epoch, approved_cwt_expires_ms,
              created_at_ms, expires_at_ms)
           SELECT ?, ?, ?, 0, ?, ?, NULL, NULL, 0, 0, NULL, ?, ?
           WHERE (SELECT COUNT(*) FROM web_login_requests WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
        )
          .bind(
            codeHash,
            bindingHash,
            ipPrefixHash,
            country,
            clientSummary,
            nowMs,
            expiresAtMs,
            ipPrefixHash,
            nowMs,
            MAX_PENDING_LOGINS_PER_IP,
          )
          .run();
        if ((ins.meta?.changes ?? 0) !== 1) {
          return { ok: false, status: 429, error: "rate_limited" };
        }
        return {
          ok: true,
          userCode: formatted,
          browserBinding,
          browserFingerprint: bytesToHex(bindingHash.subarray(0, 4)),
          expiresAtMs,
        };
      } catch {
        // collision retry
      }
    }
    return { ok: false, status: 500, error: "login_create_failed" };
  }

  async getLoginStatus(browserBinding: string, clientIp: string): Promise<PortalLoginStatusResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    if (!allowPortalAuthRate(`plogin:${normIp}`, 60, 2, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!/^[A-Za-z0-9_-]{43}$/.test(browserBinding)) {
      return { ok: true, status: "none" };
    }
    const [bindingHash, derived] = await Promise.all([
      hashWebBrowserBinding(browserBinding),
      deriveUserCodeFromBinding(browserBinding),
    ]);
    const row = await this.env.CONTROL_DB.prepare(
      "SELECT status, expires_at_ms FROM web_login_requests WHERE browser_binding_hash = ? AND expires_at_ms > ?",
    )
      .bind(bindingHash, nowMs)
      .first();
    if (!row) return { ok: true, status: "none" };
    const st = Number(row.status);
    const fp = bytesToHex(bindingHash.subarray(0, 4));
    if (st === 1) {
      return {
        ok: true,
        status: "approved",
        userCode: derived.formatted,
        browserFingerprint: fp,
        expiresAtMs: Number(row.expires_at_ms),
      };
    }
    if (st === 0) {
      return {
        ok: true,
        status: "pending",
        userCode: derived.formatted,
        browserFingerprint: fp,
        expiresAtMs: Number(row.expires_at_ms),
      };
    }
    return { ok: true, status: "none" };
  }

  async cancelLogin(browserBinding: string, clientIp: string): Promise<void> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    if (!allowPortalAuthRate(`pcancel:${normIp}`, 30, 1, nowMs)) return;
    if (!/^[A-Za-z0-9_-]{43}$/.test(browserBinding)) return;
    const bindingHash = await hashWebBrowserBinding(browserBinding);
    await this.env.CONTROL_DB.prepare(
      "DELETE FROM web_login_requests WHERE browser_binding_hash = ?",
    )
      .bind(bindingHash)
      .run();
  }

  async completeLogin(
    browserBinding: string,
    clientIp: string,
  ): Promise<PortalCompleteLoginResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    if (!allowPortalAuthRate(`pcomp:${normIp}`, 20, 1, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!/^[A-Za-z0-9_-]{43}$/.test(browserBinding)) {
      return { ok: false, status: 400, error: "login_expired" };
    }
    const bindingHash = await hashWebBrowserBinding(browserBinding);

    // Atomic single-consumption DELETE ... RETURNING prevents double-minting under concurrent POSTs!
    const consumed = await this.env.CONTROL_DB.prepare(
      `DELETE FROM web_login_requests
       WHERE browser_binding_hash = ? AND status = 1 AND expires_at_ms > ?
       RETURNING account_id, approved_device_id, approved_by_root, approved_session_epoch, approved_cwt_expires_ms, requester_country, requester_client`,
    )
      .bind(bindingHash, nowMs)
      .first();

    if (!consumed) {
      const pending = await this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM web_login_requests WHERE browser_binding_hash = ? AND expires_at_ms > ?",
      )
        .bind(bindingHash, nowMs)
        .first();
      if (pending) {
        return { ok: false, status: 202, error: "approval_pending" };
      }
      return { ok: false, status: 400, error: "login_expired" };
    }

    const accountId = Number(consumed.account_id);
    if (!isValidSafeId(accountId) || !(await accountExistsInD1(this.env, accountId))) {
      return { ok: false, status: 401, error: "account_unavailable" };
    }
    const approvedByRoot = Number(consumed.approved_by_root) === 1;
    const approvedDeviceId =
      consumed.approved_device_id === null ? null : Number(consumed.approved_device_id);
    const approvedSessionEpoch = Number(consumed.approved_session_epoch ?? 1);
    const approvedCwtExpiresMs =
      consumed.approved_cwt_expires_ms === null ? null : Number(consumed.approved_cwt_expires_ms);

    const rawToken = new Uint8Array(32);
    crypto.getRandomValues(rawToken);
    const tokenHash = await hashWebSessionToken(rawToken);

    const acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(accountId)));
    const created = await acctStub.createWebSession({
      approvedDeviceId,
      approvedByRoot,
      expectedSessionEpoch: approvedSessionEpoch,
      approvedCwtExpiresMs,
      requesterCountry: String(consumed.requester_country ?? ""),
      requesterClient: String(consumed.requester_client ?? ""),
      tokenHash,
    });
    if (!created.ok) {
      return { ok: false, status: created.status, error: created.error };
    }

    return {
      ok: true,
      sessionCookieValue: `${accountId}.${bytesToBase64Url(rawToken)}`,
      expiresAtMs: created.expiresAtMs,
      maxAgeSec: created.maxAgeSec,
    };
  }

  async hasValidSession(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalHasSessionResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    const parsed = parseSessionCookieValue(sessionCookieValue);
    if (!parsed) return { ok: false, status: 401, error: "session_invalid" };
    if (!allowPortalAuthRate(`pcheck:${parsed.accountId}:${normIp}`, 60, 2, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!(await accountExistsInD1(this.env, parsed.accountId))) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const tokenHash = await hashWebSessionToken(parsed.rawToken);
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(parsed.accountId)),
    );
    return acctStub.validateWebSession({ tokenHash });
  }

  async getSessionMe(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalSessionMeResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    const parsed = parseSessionCookieValue(sessionCookieValue);
    if (!parsed) return { ok: true, signedIn: false };
    if (!allowPortalAuthRate(`pme:${parsed.accountId}:${normIp}`, 80, 3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!(await accountExistsInD1(this.env, parsed.accountId))) {
      return { ok: true, signedIn: false };
    }
    const tokenHash = await hashWebSessionToken(parsed.rawToken);
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(parsed.accountId)),
    );
    const res = await acctStub.validateWebSession({ tokenHash });
    if (!res.ok || !res.handle) {
      return { ok: true, signedIn: false };
    }
    return { ok: true, signedIn: true, accountId: parsed.accountId, handle: res.handle };
  }

  async getSessionSnapshot(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalSnapshotResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    const parsed = parseSessionCookieValue(sessionCookieValue);
    if (!parsed) return { ok: false, status: 401, error: "session_invalid" };
    if (!allowPortalAuthRate(`psnap:${parsed.accountId}:${normIp}`, 40, 2, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!(await accountExistsInD1(this.env, parsed.accountId))) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const tokenHash = await hashWebSessionToken(parsed.rawToken);
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(parsed.accountId)),
    );
    const snap = await acctStub.getWebPortalSnapshot({ tokenHash });
    if (!snap.ok) return snap;

    // Fetch live active party details (bounded <= 8; max 2 solo + 4 multi = 6 active parties per account)
    const checkedPartyIds = snap.activePartyIds.slice(0, 8);
    const observedAtMs = Date.now();
    const [rawPartyViewsAll, initialAcctQuotas, ledRow] = await Promise.all([
      Promise.all(
        checkedPartyIds.map(async (pid) => {
          const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(pid)));
          return pStub.getPortalPartyView(parsed.accountId);
        }),
      ),
      acctStub.getPartyQuotas(),
      this.env.CONTROL_DB.prepare(
        "SELECT COUNT(*) AS c FROM party_directory WHERE leader_account_id = ? AND state = 0",
      )
        .bind(parsed.accountId)
        .first()
        .catch(() => null),
    ]);
    const stalePartyIds: number[] = [];
    const rawPartyViews: NonNullable<(typeof rawPartyViewsAll)[number]>[] = [];
    for (let i = 0; i < checkedPartyIds.length; i++) {
      const pv = rawPartyViewsAll[i];
      if (pv === null || pv === undefined) {
        stalePartyIds.push(checkedPartyIds[i]!);
      } else {
        rawPartyViews.push(pv);
      }
    }
    // Self-heal any stale/disbanded ghost memberships in AccountDO so quotas and active_party_ids always match active_parties!
    const acctQuotas =
      stalePartyIds.length > 0
        ? await acctStub.pruneStalePartyMemberships(stalePartyIds, observedAtMs, Date.now())
        : initialAcctQuotas;
    const ledUsed = Number(ledRow?.c ?? 0);
    const partyQuotas = {
      solo: acctQuotas.solo,
      multi: acctQuotas.multi,
      led: {
        used: ledUsed,
        max: MAX_LED_PARTIES,
        remaining: Math.max(0, MAX_LED_PARTIES - ledUsed),
      },
      total: acctQuotas.total,
    };

    // Enrich peer handles, Safety Numbers, party member handles, and active invite targets in ONE single D1 batch() roundtrip
    const lookupIds: number[] = snap.socialEdges.map((e) => e.peer_account_id);
    for (const pv of rawPartyViews) {
      lookupIds.push(pv.leader_account_id);
      for (const m of pv.member_accounts) {
        lookupIds.push(m.account_id);
      }
      for (const inv of pv.active_invites) {
        if (inv.target_account_id !== null) {
          lookupIds.push(inv.target_account_id);
        }
      }
    }
    const peerInfoById = await lookupPeerInfoBatch(this.env, lookupIds);

    const socialEdges: PortalSocialEdgeView[] = snap.socialEdges.map((e) => {
      const info = peerInfoById.get(e.peer_account_id);
      const showSafetyNumber = info !== undefined && (e.state === 0 || e.state === 2);
      return {
        peer_account_id: e.peer_account_id,
        peer_handle: info?.handle ?? null,
        peer_safety_number: showSafetyNumber
          ? (wasmComputeSafetyNumber(e.peer_account_id, info.rootPubkey) ?? null)
          : null,
        state: e.state,
        presence_status: e.presence_status,
        joinable_party_id: e.joinable_party_id,
        updated_at_ms: e.updated_at_ms,
      };
    });

    const activeParties: PortalPartyView[] = rawPartyViews.map((pv) => ({
      party_id: pv.party_id,
      name: pv.name,
      kind: pv.party_kind === 1 ? "solo" : "multi",
      party_kind: pv.party_kind,
      e2ee_mode: pv.e2ee_mode,
      leader_account_id: pv.leader_account_id,
      leader_handle: peerInfoById.get(pv.leader_account_id)?.handle ?? null,
      is_leader: pv.leader_account_id === parsed.accountId,
      visibility: pv.visibility,
      join_mode: pv.join_mode,
      relay_policy: pv.relay_policy,
      member_count: pv.member_count,
      device_count: pv.device_count,
      online_device_count: pv.online_device_count,
      max_members: pv.max_members,
      members: pv.member_accounts.map((m) => ({
        account_id: m.account_id,
        handle: peerInfoById.get(m.account_id)?.handle ?? null,
        device_count: m.device_count,
        online_count: m.online_count,
        has_browser: m.has_browser,
        is_leader: m.account_id === pv.leader_account_id,
        devices: m.devices,
      })),
      active_invites: pv.active_invites.map((inv) => ({
        invite_id: inv.invite_id,
        max_uses: inv.max_uses,
        use_count: inv.use_count,
        expires_at_ms: inv.expires_at_ms,
        created_at_ms: inv.created_at_ms,
        target_account_id: inv.target_account_id,
        target_handle:
          inv.target_account_id !== null
            ? (peerInfoById.get(inv.target_account_id)?.handle ?? null)
            : null,
      })),
      created_at_ms: pv.created_at_ms,
      open_url: `/p/${pv.party_id}`,
    }));

    // Fetch member referral invite quota + issued member referral invites (strictly invite_kind = 1)
    const [quotaRow, issuedRowsRes] = await Promise.all([
      this.env.CONTROL_DB.prepare(
        "SELECT max_total, max_active FROM account_invite_quotas WHERE account_id = ?",
      )
        .bind(parsed.accountId)
        .first(),
      this.env.CONTROL_DB.prepare(
        `SELECT i.invite_id, i.max_uses, i.use_count, i.expires_at_ms, i.revoked_at_ms, i.created_at_ms,
                r.handle AS redeemed_handle, r.redeemed_at_ms
         FROM account_invites i
         LEFT JOIN account_invite_redemptions r ON r.invite_id = i.invite_id
         WHERE i.issuer_account_id = ? AND i.invite_kind = 1
         ORDER BY i.created_at_ms DESC
         LIMIT 50`,
      )
        .bind(parsed.accountId)
        .all(),
    ]);
    const issuedRows = issuedRowsRes.results ?? [];
    const maxTotal = quotaRow ? Number(quotaRow.max_total) : 0;
    const maxActive = quotaRow ? Number(quotaRow.max_active) : 2;
    let activeCount = 0;
    const issuedInvites: PortalIssuedInviteView[] = issuedRows.map((row) => {
      const revokedAtMs = row.revoked_at_ms !== null && row.revoked_at_ms !== undefined ? Number(row.revoked_at_ms) : null;
      const useCount = Number(row.use_count);
      const maxUses = Number(row.max_uses);
      const expiresAtMs = Number(row.expires_at_ms);
      let status: "active" | "used" | "revoked" | "expired";
      if (revokedAtMs !== null) {
        status = "revoked";
      } else if (useCount >= maxUses) {
        status = "used";
      } else if (expiresAtMs <= nowMs) {
        status = "expired";
      } else {
        status = "active";
        activeCount++;
      }
      return {
        invite_id: Number(row.invite_id),
        status,
        created_at_ms: Number(row.created_at_ms),
        expires_at_ms: expiresAtMs,
        revoked_at_ms: revokedAtMs,
        redeemed_handle: row.redeemed_handle ? String(row.redeemed_handle) : null,
        redeemed_at_ms: row.redeemed_at_ms !== null && row.redeemed_at_ms !== undefined ? Number(row.redeemed_at_ms) : null,
      };
    });
    const usedTotal = issuedInvites.length;
    const inviteQuota: PortalInviteQuotaView = {
      max_total: maxTotal,
      used_total: usedTotal,
      remaining_total: Math.max(0, maxTotal - usedTotal),
      max_active: maxActive,
      active_count: activeCount,
    };

    const [orgs, sessCheck] = await Promise.all([
      listAccountOrgs(this.env, parsed.accountId, nowMs),
      acctStub.validateWebSession({ tokenHash }),
    ]);

    let oauthIdentities: PortalOAuthIdentityView[] = [];
    try {
      const oauthRes = await this.env.CONTROL_DB.prepare(
        `SELECT provider_id, provider_label, created_at_ms
         FROM oauth_identities
         WHERE account_id = ?
         ORDER BY provider_id ASC`,
      )
        .bind(parsed.accountId)
        .all();
      for (const r of (oauthRes.results ?? []) as Array<Record<string, unknown>>) {
        const slug = providerSlugFromId(Number(r.provider_id));
        if (slug) {
          oauthIdentities.push({
            provider: slug,
            provider_label: String(r.provider_label || ""),
            created_at_ms: Number(r.created_at_ms),
          });
        }
      }
    } catch {
      // Pre-0010 test databases do not have oauth_identities yet.
      oauthIdentities = [];
    }
    const configuredOAuthProviders = listConfiguredOAuthProviders(this.env);

    return {
      ok: true,
      snapshot: {
        account_id: snap.accountId,
        handle: snap.handle,
        custody_mode: snap.custodyMode,
        recovery_email_masked: snap.recoveryEmailMasked,
        oauth_identities: oauthIdentities,
        configured_oauth_providers: configuredOAuthProviders,
        root_pubkey_b64: bytesToBase64(snap.rootPubkey),
        safety_number: snap.safetyNumber,
        created_at_ms: snap.createdAtMs,
        is_owner_trusted: sessCheck.ok ? sessCheck.isOwnerTrusted : snap.currentSession.approved_by_root,
        current_session: snap.currentSession,
        devices: snap.devices,
        social_edges: socialEdges,
        active_party_ids: activeParties.map((p) => p.party_id),
        active_parties: activeParties,
        party_quotas: partyQuotas,
        web_sessions: snap.webSessions,
        passkeys: snap.passkeys,
        invite_quota: inviteQuota,
        issued_invites: issuedInvites,
        orgs,
      },
    };
  }

  async revokeSession(
    sessionCookieValue: string,
    clientIp: string,
    targetSessionId: number | null,
    revokeAll: boolean,
  ): Promise<PortalRevokeResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    const parsed = parseSessionCookieValue(sessionCookieValue);
    if (!parsed) return { ok: false, status: 401, error: "session_invalid" };
    if (!allowPortalAuthRate(`prevoke:${parsed.accountId}:${normIp}`, 30, 1, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!(await accountExistsInD1(this.env, parsed.accountId))) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const tokenHash = await hashWebSessionToken(parsed.rawToken);
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(parsed.accountId)),
    );
    const res = await acctStub.revokeWebSession({
      tokenHash,
      targetSessionId,
      revokeAll,
    });
    if (!res.ok) return res;
    if (res.activePartyIds.length > 0) {
      const fanout: Array<Promise<void>> = [];
      for (const pid of res.activePartyIds) {
        const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(pid)));
        if (res.revokeAllSessions) {
          fanout.push(
            pStub
              .closePortalSessionSockets(parsed.accountId, null, 4401, "session_revoked")
              .catch(() => undefined),
          );
        } else {
          for (const hashHex of res.revokedSessionHashesHex) {
            fanout.push(
              pStub
                .closePortalSessionSockets(parsed.accountId, hashHex, 4401, "session_revoked")
                .catch(() => undefined),
            );
          }
        }
      }
      await Promise.all(fanout);
    }
    return {
      ok: true,
      revokedCurrent: res.revokedCurrent,
      revokedCount: res.revokedCount,
    };
  }

  async #authenticatePortalMutation(
    sessionCookieValue: string,
    clientIp: string,
    bucketPrefix: string,
  ): Promise<
    | {
        ok: true;
        accountId: number;
        tokenHash: Uint8Array;
        isOwnerTrusted: boolean;
        custodyMode: number;
        acctStub: DurableObjectStub<AccountDO>;
        nowMs: number;
      }
    | { ok: false; status: number; error: string }
  > {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    const parsed = parseSessionCookieValue(sessionCookieValue);
    if (!parsed) return { ok: false, status: 401, error: "session_invalid" };
    if (!allowPortalAuthRate(`${bucketPrefix}:${parsed.accountId}:${normIp}`, 20, 0.5, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    if (!(await accountExistsInD1(this.env, parsed.accountId))) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const tokenHash = await hashWebSessionToken(parsed.rawToken);
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(parsed.accountId)),
    );
    const valid = await acctStub.validateWebSession({ tokenHash });
    if (!valid.ok) {
      return { ok: false, status: valid.status, error: valid.error };
    }
    return {
      ok: true,
      accountId: parsed.accountId,
      tokenHash,
      isOwnerTrusted: valid.isOwnerTrusted,
      custodyMode: valid.custodyMode,
      acctStub,
      nowMs,
    };
  }

  async addFriendByHandle(
    sessionCookieValue: string,
    clientIp: string,
    rawHandle: string,
  ): Promise<PortalSocialActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "psocial");
    if (!auth.ok) return auth;

    const cleaned = rawHandle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(cleaned);
    if (!hv.ok) {
      return { ok: false, status: 400, error: "invalid_handle" };
    }
    const row = await this.env.CONTROL_DB.prepare(
      "SELECT account_id FROM accounts_index WHERE handle_norm = ? AND status = 0",
    )
      .bind(hv.normalized)
      .first();
    if (!row) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const targetId = Number(row.account_id);
    if (!isValidSafeId(targetId)) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const res = await auth.acctStub.sendOrAcceptFriendRequest(targetId, auth.nowMs);
    if (!res.ok) return res;
    return {
      ok: true,
      action: res.state === 0 ? "accepted" : "sent",
      peerAccountId: targetId,
    };
  }

  async acceptFriendRequest(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "psocial");
    if (!auth.ok) return auth;
    if (!isValidSafeId(targetAccountId) || !(await accountExistsInD1(this.env, targetAccountId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const res = await auth.acctStub.sendOrAcceptFriendRequest(targetAccountId, auth.nowMs);
    if (!res.ok) return res;
    return {
      ok: true,
      action: res.state === 0 ? "accepted" : "sent",
      peerAccountId: targetAccountId,
    };
  }

  async removeFriendOrUnblock(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "psocial");
    if (!auth.ok) return auth;
    if (!isValidSafeId(targetAccountId)) {
      return { ok: false, status: 400, error: "invalid_target" };
    }
    const rel = await auth.acctStub.getRelationshipTo(targetAccountId);
    const res = await auth.acctStub.removeFriendOrUnblock(targetAccountId, auth.nowMs);
    if (!res.ok) return res;
    return {
      ok: true,
      action: rel.isBlocked ? "unblocked" : "removed",
      peerAccountId: targetAccountId,
    };
  }

  async blockPeer(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "psocial");
    if (!auth.ok) return auth;
    if (!isValidSafeId(targetAccountId) || !(await accountExistsInD1(this.env, targetAccountId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const res = await auth.acctStub.blockPeer(targetAccountId, auth.nowMs);
    if (!res.ok) return res;
    return {
      ok: true,
      action: "blocked",
      peerAccountId: targetAccountId,
    };
  }

  async leavePartyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    partyId: number,
  ): Promise<PortalPartyActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pparty");
    if (!auth.ok) return auth;
    if (!isValidSafeId(partyId) || !(await partyIsActiveInD1(this.env, partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(partyId)));
    const res = await pStub.leavePartyForAccount(auth.accountId, auth.nowMs);
    if (!res.ok) return res;
    return { ok: true, action: "left", partyId };
  }

  async disbandPartyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    partyId: number,
  ): Promise<PortalPartyActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pparty");
    if (!auth.ok) return auth;
    if (!isValidSafeId(partyId) || !(await partyIsActiveInD1(this.env, partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(partyId)));
    const res = await pStub.disbandPartyForLeaderAccount(auth.accountId, auth.nowMs);
    if (!res.ok) return res;
    return { ok: true, action: "disbanded", partyId };
  }

  async mintMemberInvite(
    sessionCookieValue: string,
    clientIp: string,
    mintNonce: string,
  ): Promise<PortalMintInviteResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pinvite");
    if (!auth.ok) return auth;
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(mintNonce)) {
      return { ok: false, status: 400, error: "invalid_mint_nonce" };
    }
    const nowMs = auth.nowMs;
    const mintNonceHash = await sha256(enc.encode(`mpmintnonce1:${mintNonce}`));

    // Idempotent duplicate-submit guard (prevents browser F5 from burning a second lifetime quota slot)
    const dup = await this.env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM account_invites WHERE issuer_account_id = ? AND mint_nonce_hash = ?",
    )
      .bind(auth.accountId, mintNonceHash)
      .first();
    if (dup) {
      return { ok: false, status: 409, error: "duplicate_mint_nonce" };
    }

    const inviteId = randomGlobalId();
    const rawSecret = new Uint8Array(32);
    crypto.getRandomValues(rawSecret);
    const secretHash = await hashAccountInviteSecret(rawSecret);
    const expiresAtMs = nowMs + MEMBER_INVITE_TTL_MS;
    const cooldownSinceMs = nowMs - MEMBER_INVITE_COOLDOWN_MS;
    const globalSinceMs = nowMs - MEMBER_INVITE_GLOBAL_WINDOW_MS;

    // Single atomic SQL INSERT ... SELECT enforcing EVERY invariant strictly on invite_kind = 1!
    let inserted = 0;
    try {
      const res = await this.env.CONTROL_DB.prepare(
        `INSERT INTO account_invites
           (invite_id, issuer_account_id, waitlist_id, secret_hash, max_uses, use_count,
            expires_at_ms, revoked_at_ms, created_at_ms, invite_kind, mint_nonce_hash)
         SELECT ?, ?, NULL, ?, 1, 0, ?, NULL, ?, 1, ?
         FROM account_invite_quotas q
         WHERE q.account_id = ?
           AND q.max_total > 0
           AND EXISTS (
             SELECT 1 FROM accounts_index a
             WHERE a.account_id = q.account_id AND a.status = 0
           )
           AND (
             SELECT COUNT(*) FROM account_invites i
             WHERE i.issuer_account_id = q.account_id AND i.invite_kind = 1
           ) < q.max_total
           AND (
             SELECT COUNT(*) FROM account_invites i
             WHERE i.issuer_account_id = q.account_id
               AND i.invite_kind = 1
               AND i.revoked_at_ms IS NULL
               AND i.use_count < i.max_uses
               AND i.expires_at_ms > ?
           ) < q.max_active
           AND NOT EXISTS (
             SELECT 1 FROM account_invites i
             WHERE i.issuer_account_id = q.account_id
               AND i.invite_kind = 1
               AND i.created_at_ms > ?
           )
           AND (
             SELECT COUNT(*) FROM account_invites i
             WHERE i.invite_kind = 1 AND i.created_at_ms > ?
           ) < ?`,
      )
        .bind(
          inviteId,
          auth.accountId,
          secretHash,
          expiresAtMs,
          nowMs,
          mintNonceHash,
          auth.accountId,
          nowMs,
          cooldownSinceMs,
          globalSinceMs,
          MEMBER_INVITE_GLOBAL_24H_CAP,
        )
        .run();
      inserted = res.meta?.changes ?? 0;
    } catch {
      const replay = await this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM account_invites WHERE issuer_account_id = ? AND mint_nonce_hash = ?",
      )
        .bind(auth.accountId, mintNonceHash)
        .first();
      if (replay) {
        return { ok: false, status: 409, error: "duplicate_mint_nonce" };
      }
      return { ok: false, status: 500, error: "invite_mint_failed" };
    }

    if (inserted !== 1) {
      // Deterministic classification without error-string parsing
      const [quota, counts] = await Promise.all([
        this.env.CONTROL_DB.prepare(
          "SELECT max_total, max_active FROM account_invite_quotas WHERE account_id = ?",
        )
          .bind(auth.accountId)
          .first(),
        this.env.CONTROL_DB.prepare(
          `SELECT
             (SELECT COUNT(*) FROM account_invites WHERE issuer_account_id = ? AND invite_kind = 1) AS total_used,
             (SELECT COUNT(*) FROM account_invites WHERE issuer_account_id = ? AND invite_kind = 1 AND revoked_at_ms IS NULL AND use_count < max_uses AND expires_at_ms > ?) AS active_cnt,
             (SELECT COUNT(*) FROM account_invites WHERE issuer_account_id = ? AND invite_kind = 1 AND created_at_ms > ?) AS recent_cnt,
             (SELECT COUNT(*) FROM account_invites WHERE invite_kind = 1 AND created_at_ms > ?) AS global_cnt`,
        )
          .bind(auth.accountId, auth.accountId, nowMs, auth.accountId, cooldownSinceMs, globalSinceMs)
          .first(),
      ]);
      const maxTotal = quota ? Number(quota.max_total) : 0;
      const maxActive = quota ? Number(quota.max_active) : 2;
      const totalUsed = counts ? Number(counts.total_used) : 0;
      const activeCnt = counts ? Number(counts.active_cnt) : 0;
      const recentCnt = counts ? Number(counts.recent_cnt) : 0;
      const globalCnt = counts ? Number(counts.global_cnt) : 0;

      if (maxTotal <= 0 || totalUsed >= maxTotal) {
        return { ok: false, status: 403, error: "quota_exhausted" };
      }
      if (activeCnt >= maxActive) {
        return { ok: false, status: 409, error: "max_active_reached" };
      }
      if (recentCnt > 0) {
        return { ok: false, status: 429, error: "cooldown_active" };
      }
      if (globalCnt >= MEMBER_INVITE_GLOBAL_24H_CAP) {
        return { ok: false, status: 429, error: "global_limit_reached" };
      }
      return { ok: false, status: 403, error: "quota_exhausted" };
    }

    return {
      ok: true,
      inviteId,
      inviteToken: `mpinv1_${bytesToBase64Url(rawSecret)}`,
      expiresAtMs,
    };
  }

  async revokeMemberInvite(
    sessionCookieValue: string,
    clientIp: string,
    inviteId: number,
  ): Promise<PortalRevokeInviteResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pinvite");
    if (!auth.ok) return auth;
    if (!isValidSafeId(inviteId)) {
      return { ok: false, status: 400, error: "invalid_invite_id" };
    }
    const upd = await this.env.CONTROL_DB.prepare(
      `UPDATE account_invites
       SET revoked_at_ms = ?
       WHERE invite_id = ?
         AND issuer_account_id = ?
         AND invite_kind = 1
         AND revoked_at_ms IS NULL
         AND use_count < max_uses`,
    )
      .bind(auth.nowMs, inviteId, auth.accountId)
      .run();
    if ((upd.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 404, error: "not_found" };
    }
    return { ok: true, inviteId };
  }

  async updateOrgPolicyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; externalPolicy: number; requireForceRelays: boolean },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return updateOrgPolicy(this.env, {
      orgId: params.orgId,
      actorAccountId: auth.accountId,
      isRootOrOwnerTrusted: auth.isOwnerTrusted,
      externalPolicy: params.externalPolicy,
      requireForceRelays: params.requireForceRelays,
      nowMs: auth.nowMs,
    });
  }

  async updateGroupPolicyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; groupId: number; externalPolicy: number | null; requireForceRelays: boolean | null },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return updateGroupPolicy(this.env, {
      orgId: params.orgId,
      groupId: params.groupId,
      actorAccountId: auth.accountId,
      externalPolicy: params.externalPolicy,
      requireForceRelays: params.requireForceRelays,
      nowMs: auth.nowMs,
    });
  }

  async offboardOrgMemberFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; targetAccountId: number },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return offboardOrgMember(this.env, {
      orgId: params.orgId,
      actorAccountId: auth.accountId,
      isRootOrOwnerTrusted: auth.isOwnerTrusted,
      targetAccountId: params.targetAccountId,
      nowMs: auth.nowMs,
    });
  }

  async grantOrgGuestFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; groupId: number | null; rawHandle: string; ttlHours: number },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    const cleaned = params.rawHandle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(cleaned);
    if (!hv.ok) return { ok: false, status: 400, error: "invalid_handle" };
    const row = await this.env.CONTROL_DB.prepare(
      "SELECT account_id FROM accounts_index WHERE handle_norm = ? AND status = 0",
    )
      .bind(hv.normalized)
      .first();
    if (!row) return { ok: false, status: 404, error: "target_not_found" };
    return grantOrgGuest(this.env, {
      orgId: params.orgId,
      groupId: params.groupId,
      actorAccountId: auth.accountId,
      targetAccountId: Number(row.account_id),
      ttlMs: Math.trunc(params.ttlHours) * 60 * 60 * 1000,
      nowMs: auth.nowMs,
    });
  }

  async revokeOrgGuestFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; guestGrantId: number },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return revokeOrgGuest(this.env, {
      orgId: params.orgId,
      guestGrantId: params.guestGrantId,
      actorAccountId: auth.accountId,
      nowMs: auth.nowMs,
    });
  }

  async createOrgGroupFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: {
      orgId: number;
      parentGroupId: number | null;
      slug: string;
      displayName: string;
      externalPolicy: number | null;
      requireForceRelays: boolean | null;
    },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return createOrgGroup(this.env, {
      orgId: params.orgId,
      actorAccountId: auth.accountId,
      parentGroupId: params.parentGroupId,
      slug: params.slug,
      displayName: params.displayName,
      externalPolicy: params.externalPolicy,
      requireForceRelays: params.requireForceRelays,
      nowMs: auth.nowMs,
    });
  }

  async addOrgRelayFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; relayUrl: string },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return addOrgRelay(this.env, {
      orgId: params.orgId,
      actorAccountId: auth.accountId,
      isRootOrOwnerTrusted: auth.isOwnerTrusted,
      relayUrl: params.relayUrl,
      nowMs: auth.nowMs,
    });
  }

  async removeOrgRelayFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; relayUrl: string },
  ): Promise<PortalOrgActionResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "porg");
    if (!auth.ok) return auth;
    return removeOrgRelay(this.env, {
      orgId: params.orgId,
      actorAccountId: auth.accountId,
      isRootOrOwnerTrusted: auth.isOwnerTrusted,
      relayUrl: params.relayUrl,
      nowMs: auth.nowMs,
    });
  }

  async #issuePasskeyChallenge(
    normIp: string,
    purpose: 0 | 1,
    accountId: number | null,
    nowMs: number,
  ): Promise<{ ok: true; challenge: string; browserBinding: string } | { ok: false; status: number; error: string }> {
    if (nowMs - lastPasskeyChalPruneMs >= WEB_LOGIN_PRUNE_INTERVAL_MS) {
      lastPasskeyChalPruneMs = nowMs;
      await this.env.CONTROL_DB.prepare(
        `DELETE FROM web_passkey_challenges
         WHERE challenge_hash IN (
           SELECT challenge_hash FROM web_passkey_challenges WHERE expires_at_ms <= ? LIMIT 250
         )`,
      )
        .bind(nowMs)
        .run();
    }

    const ipPrefixHash = await hashWebIpPrefix(normIp);
    const chalBytes = new Uint8Array(32);
    const bindBytes = new Uint8Array(32);
    crypto.getRandomValues(chalBytes);
    crypto.getRandomValues(bindBytes);
    const challenge = bytesToBase64Url(chalBytes);
    const binding = bytesToBase64Url(bindBytes);
    const [chalHash, bindHash] = await Promise.all([
      hashPasskeyChallenge(challenge),
      hashPasskeyBinding(binding),
    ]);
    const expiresAtMs = nowMs + PASSKEY_CHAL_TTL_MS;

    const ins = await this.env.CONTROL_DB.prepare(
      `INSERT INTO web_passkey_challenges
         (challenge_hash, browser_binding_hash, ip_prefix_hash, purpose, account_id, created_at_ms, expires_at_ms)
       SELECT ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
    )
      .bind(
        chalHash,
        bindHash,
        ipPrefixHash,
        purpose,
        accountId,
        nowMs,
        expiresAtMs,
        ipPrefixHash,
        nowMs,
        MAX_PASSKEY_CHALS_PER_IP,
      )
      .run();
    if ((ins.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    return { ok: true, challenge, browserBinding: `${challenge}.${binding}` };
  }

  async beginPasskeyLogin(clientIp: string): Promise<PortalPasskeyLoginBeginResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(clientIp);
    if (!allowPortalAuthRate(`pklogb:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    const issued = await this.#issuePasskeyChallenge(normIp, 0, null, nowMs);
    if (!issued.ok) return issued;
    return {
      ok: true,
      challenge: issued.challenge,
      browserBinding: issued.browserBinding,
      rpId: PASSKEY_RP_ID,
      timeoutMs: PASSKEY_CHAL_TTL_MS,
    };
  }

  async finishPasskeyLogin(params: {
    browserBinding: string;
    clientIp: string;
    country: string;
    clientSummary: string;
    credentialIdB64u: string;
    authenticatorDataB64u: string;
    clientDataJsonB64u: string;
    signatureB64u: string;
    userCode?: string;
  }): Promise<PortalCompleteLoginResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`pklogf:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    const parsedChal = parsePasskeyChallengeCookie(params.browserBinding);
    if (!parsedChal) return { ok: false, status: 400, error: "challenge_expired" };

    const credId = base64UrlToBytes(params.credentialIdB64u);
    if (!credId || credId.byteLength < 16 || credId.byteLength > 1023) {
      return { ok: false, status: 400, error: "invalid_credential" };
    }

    const [chalHash, bindHash, credIdHash] = await Promise.all([
      hashPasskeyChallenge(parsedChal.challenge),
      hashPasskeyBinding(parsedChal.binding),
      hashPasskeyCredId(credId),
    ]);

    // Single-use atomic challenge consumption bound to browser cookie!
    const consumed = await this.env.CONTROL_DB.prepare(
      `DELETE FROM web_passkey_challenges
       WHERE challenge_hash = ? AND browser_binding_hash = ? AND purpose = 0 AND expires_at_ms > ?
       RETURNING 1 AS ok`,
    )
      .bind(chalHash, bindHash, nowMs)
      .first();
    if (!consumed) {
      return { ok: false, status: 400, error: "challenge_expired" };
    }

    const route = await this.env.CONTROL_DB.prepare(
      "SELECT account_id FROM web_passkey_routes WHERE cred_id_hash = ?",
    )
      .bind(credIdHash)
      .first();
    if (!route) return { ok: false, status: 401, error: "passkey_invalid" };
    const accountId = Number(route.account_id);
    if (!isValidSafeId(accountId) || !(await accountExistsInD1(this.env, accountId))) {
      return { ok: false, status: 401, error: "passkey_invalid" };
    }

    const acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(accountId)));
    const pkRec = await acctStub.getPasskeyForAuth({ credIdHash });
    if (!pkRec.ok) return { ok: false, status: pkRec.status, error: pkRec.error };
    if (!bytesEqual(pkRec.credId, credId)) {
      return { ok: false, status: 401, error: "passkey_invalid" };
    }

    const verified = await verifyPasskeyAssertion({
      authenticatorDataB64u: params.authenticatorDataB64u,
      clientDataJsonB64u: params.clientDataJsonB64u,
      signatureB64u: params.signatureB64u,
      expectedChallenge: parsedChal.challenge,
      expectedOrigin: PASSKEY_ORIGIN,
      expectedRpId: PASSKEY_RP_ID,
      storedAlg: pkRec.alg,
      storedPublicKeyBytes: pkRec.publicKey,
      storedSignCount: pkRec.signCount,
    });
    if (!verified.ok) {
      return { ok: false, status: 401, error: verified.error };
    }

    const rawToken = new Uint8Array(32);
    crypto.getRandomValues(rawToken);
    const tokenHash = await hashWebSessionToken(rawToken);
    const created = await acctStub.completePasskeyAuth({
      passkeyId: pkRec.passkeyId,
      expectedSignCount: pkRec.signCount,
      newSignCount: verified.newSignCount,
      requesterCountry: params.country.slice(0, 8),
      requesterClient: params.clientSummary.slice(0, 48),
      tokenHash,
    });
    if (!created.ok) return created;

    let cliApproved = false;
    let cliError: string | undefined;
    let handle: string | undefined;
    if (typeof params.userCode === "string" && params.userCode.trim().length > 0) {
      const appRes = await approveAuthSessionFlowForAccount(
        this.env,
        accountId,
        params.userCode,
        nowMs,
      );
      if (appRes.ok) {
        cliApproved = true;
        handle = appRes.handle;
      } else {
        cliError = appRes.error;
      }
    }

    return {
      ok: true,
      sessionCookieValue: `${accountId}.${bytesToBase64Url(rawToken)}`,
      expiresAtMs: created.expiresAtMs,
      maxAgeSec: created.maxAgeSec,
      ...(cliApproved ? { cliApproved, handle } : {}),
      ...(cliError ? { cliError } : {}),
    };
  }

  async #importSignupCookieHmacKey(): Promise<CryptoKey> {
    // Wave 0 key hygiene: never fall back to GUEST_TOKEN_SECRET so removing it cannot break signup cookies.
    const rawSecret = (this.env.CLOUD_ACCOUNT_KEK ?? "").trim();
    const allowFallback = isDevFallbackKekAllowed(this.env);
    if (!rawSecret && !allowFallback) {
      throw new MissingCryptoSecretError("missing_signup_cookie_secret");
    }
    const mat = await sha256(
      enc.encode(
        `mpsignupkey1:${rawSecret || "mp-dev-cloud-kek-v2-deterministic-test-secret-do-not-use-in-prod"}`,
      ),
    );
    return crypto.subtle.importKey(
      "raw",
      mat,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
  }

  async #signSignupChallengeCookie(claims: {
    challenge: string;
    accountId: number;
    handle: string;
    label: string;
    userCode: string;
    expiresAtMs: number;
  }): Promise<string> {
    const payloadBytes = enc.encode(
      JSON.stringify({
        c: claims.challenge,
        a: claims.accountId,
        h: claims.handle,
        l: claims.label,
        u: claims.userCode,
        e: claims.expiresAtMs,
      }),
    );
    const payloadB64u = bytesToBase64Url(payloadBytes);
    const key = await this.#importSignupCookieHmacKey();
    const sig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, enc.encode(`mpsignup1:${payloadB64u}`)),
    );
    return `mpsu1_${payloadB64u}.${bytesToBase64Url(sig)}`;
  }

  async #verifySignupChallengeCookie(
    rawCookie: string,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        challenge: string;
        accountId: number;
        handle: string;
        label: string;
        userCode: string;
        expiresAtMs: number;
      }
    | { ok: false; status: number; error: string }
  > {
    if (!rawCookie.startsWith("mpsu1_") || rawCookie.length > 768) {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
    const rest = rawCookie.slice("mpsu1_".length);
    const dot = rest.indexOf(".");
    if (dot <= 0 || dot >= rest.length - 1) {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
    const payloadB64u = rest.slice(0, dot);
    const sigB64u = rest.slice(dot + 1);
    const providedSig = base64UrlToBytes(sigB64u);
    if (!providedSig || providedSig.byteLength !== 32 || bytesToBase64Url(providedSig) !== sigB64u) {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
    let key: CryptoKey;
    try {
      key = await this.#importSignupCookieHmacKey();
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "signup_crypto_unconfigured" };
      }
      throw err;
    }
    const expectedSig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, enc.encode(`mpsignup1:${payloadB64u}`)),
    );
    if (!bytesEqual(providedSig, expectedSig)) {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
    const payloadBytes = base64UrlToBytes(payloadB64u);
    if (!payloadBytes || payloadBytes.byteLength > 512) {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
    try {
      const parsed = JSON.parse(
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payloadBytes),
      ) as Record<
        string,
        unknown
      >;
      const challenge = typeof parsed.c === "string" ? parsed.c : "";
      const accountId = typeof parsed.a === "number" ? parsed.a : -1;
      const handle = typeof parsed.h === "string" ? parsed.h : "";
      const label = typeof parsed.l === "string" ? parsed.l : "";
      const userCode = typeof parsed.u === "string" ? parsed.u : "";
      const expiresAtMs = typeof parsed.e === "number" ? parsed.e : 0;
      if (
        !/^[A-Za-z0-9_-]{43}$/.test(challenge) ||
        !isValidSafeId(accountId) ||
        !handle ||
        !Number.isSafeInteger(expiresAtMs)
      ) {
        return { ok: false, status: 401, error: "invalid_signup_challenge" };
      }
      if (expiresAtMs <= nowMs) {
        return { ok: false, status: 400, error: "challenge_expired" };
      }
      return {
        ok: true,
        challenge,
        accountId,
        handle,
        label,
        userCode,
        expiresAtMs,
      };
    } catch {
      return { ok: false, status: 401, error: "invalid_signup_challenge" };
    }
  }

  async beginPasskeySignup(params: {
    handle: string;
    label?: string;
    userCode?: string;
    clientIp: string;
  }): Promise<PortalPasskeySignupBeginResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`pksignb:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const rawHandle = params.handle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(rawHandle);
    if (!hv.ok) {
      return { ok: false, status: 400, error: hv.reserved ? "handle_reserved" : "invalid_handle" };
    }

    const safeLabel = sanitizeDeviceLabel(params.label ?? "");
    if (safeLabel === null) {
      return { ok: false, status: 400, error: "invalid_label" };
    }

    let canonicalUserCode = "";
    if (typeof params.userCode === "string" && params.userCode.trim().length > 0) {
      const normCode = normalizeUserCode8(params.userCode);
      if (!normCode) {
        return { ok: false, status: 400, error: "invalid_user_code" };
      }
      canonicalUserCode = normCode;
    }

    const signupRateIpHash = await sha256(enc.encode(`mpsignupip24h1:${normIp}`));
    const [existingAcct, holdRow, recentSignupsRow] = await Promise.all([
      this.env.CONTROL_DB.prepare("SELECT 1 AS ok FROM accounts_index WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
      this.env.CONTROL_DB.prepare("SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
      this.env.CONTROL_DB.prepare(
        "SELECT COUNT(*) AS c FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?",
      )
        .bind(signupRateIpHash, nowMs)
        .first(),
    ]);
    if (Number(recentSignupsRow?.c ?? 0) >= MAX_SIGNUPS_PER_IP_24H) {
      return { ok: false, status: 429, error: "signup_rate_limited" };
    }
    if (existingAcct) {
      return { ok: false, status: 409, error: "handle_taken" };
    }
    if (holdRow && (Number(holdRow.expires_at_ms) === 0 || Number(holdRow.expires_at_ms) > nowMs)) {
      return { ok: false, status: 409, error: "handle_taken" };
    }

    if (nowMs - lastPasskeyChalPruneMs >= WEB_LOGIN_PRUNE_INTERVAL_MS) {
      lastPasskeyChalPruneMs = nowMs;
      await this.env.CONTROL_DB.prepare(
        `DELETE FROM web_passkey_challenges
         WHERE challenge_hash IN (
           SELECT challenge_hash FROM web_passkey_challenges WHERE expires_at_ms <= ? LIMIT 250
         )`,
      )
        .bind(nowMs)
        .run();
    }

    const accountId = randomGlobalId();
    const chalBytes = new Uint8Array(32);
    crypto.getRandomValues(chalBytes);
    const challenge = bytesToBase64Url(chalBytes);
    const expiresAtMs = nowMs + PASSKEY_CHAL_TTL_MS;

    let signupCookie: string;
    try {
      signupCookie = await this.#signSignupChallengeCookie({
        challenge,
        accountId,
        handle: rawHandle,
        label: safeLabel,
        userCode: canonicalUserCode,
        expiresAtMs,
      });
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "signup_crypto_unconfigured" };
      }
      throw err;
    }

    const [ipPrefixHash, chalHash, bindHash] = await Promise.all([
      hashWebIpPrefix(normIp),
      hashPasskeyChallenge(challenge),
      sha256(enc.encode(`mpsignupbind1:${signupCookie}`)),
    ]);

    const ins = await this.env.CONTROL_DB.prepare(
      `INSERT INTO web_passkey_challenges
         (challenge_hash, browser_binding_hash, ip_prefix_hash, purpose, account_id, created_at_ms, expires_at_ms)
       SELECT ?, ?, ?, 1, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
    )
      .bind(
        chalHash,
        bindHash,
        ipPrefixHash,
        accountId,
        nowMs,
        expiresAtMs,
        ipPrefixHash,
        nowMs,
        MAX_PASSKEY_CHALS_PER_IP,
      )
      .run();
    if ((ins.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const userIdBytes = new Uint8Array(8);
    new DataView(userIdBytes.buffer).setBigUint64(0, BigInt(accountId), false);
    return {
      ok: true,
      challenge,
      signupCookie,
      rpId: PASSKEY_RP_ID,
      rpName: "multiplayer.tech",
      userIdB64u: bytesToBase64Url(userIdBytes),
      userName: `@${rawHandle}`,
      userDisplayName: `@${rawHandle}`,
      algs: [-7, -8],
      timeoutMs: PASSKEY_CHAL_TTL_MS,
    };
  }

  async finishPasskeySignup(params: {
    signupCookie: string;
    clientIp: string;
    country: string;
    clientSummary: string;
    label?: string;
    attestationObjectB64u: string;
    clientDataJsonB64u: string;
  }): Promise<PortalPasskeySignupFinishResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`pksignf:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const safeOverrideLabel = sanitizeDeviceLabel(params.label ?? "");
    if (safeOverrideLabel === null) {
      return { ok: false, status: 400, error: "invalid_label" };
    }

    const verifiedCookie = await this.#verifySignupChallengeCookie(params.signupCookie, nowMs);
    if (!verifiedCookie.ok) {
      return verifiedCookie;
    }

    const [chalHash, bindHash] = await Promise.all([
      hashPasskeyChallenge(verifiedCookie.challenge),
      sha256(enc.encode(`mpsignupbind1:${params.signupCookie}`)),
    ]);

    const consumed = await this.env.CONTROL_DB.prepare(
      `DELETE FROM web_passkey_challenges
       WHERE challenge_hash = ? AND browser_binding_hash = ? AND purpose = 1 AND account_id = ? AND expires_at_ms > ?
       RETURNING 1 AS ok`,
    )
      .bind(chalHash, bindHash, verifiedCookie.accountId, nowMs)
      .first();
    if (!consumed) {
      return { ok: false, status: 400, error: "challenge_expired" };
    }

    const reg = await verifyPasskeyRegistration({
      attestationObjectB64u: params.attestationObjectB64u,
      clientDataJsonB64u: params.clientDataJsonB64u,
      expectedChallenge: verifiedCookie.challenge,
      expectedOrigin: PASSKEY_ORIGIN,
      expectedRpId: PASSKEY_RP_ID,
    });
    if (!reg.ok) {
      return { ok: false, status: 400, error: reg.error };
    }

    const hv = wasmValidateHandle(verifiedCookie.handle);
    if (!hv.ok) {
      return { ok: false, status: 400, error: hv.reserved ? "handle_reserved" : "invalid_handle" };
    }
    const credIdHash = await hashPasskeyCredId(reg.credentialId);

    const [holdRow, existingCred] = await Promise.all([
      this.env.CONTROL_DB.prepare("SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
      this.env.CONTROL_DB.prepare("SELECT 1 AS ok FROM web_passkey_routes WHERE cred_id_hash = ?")
        .bind(credIdHash)
        .first(),
    ]);
    if (holdRow && (Number(holdRow.expires_at_ms) === 0 || Number(holdRow.expires_at_ms) > nowMs)) {
      return { ok: false, status: 409, error: "handle_taken" };
    }
    if (existingCred) {
      return { ok: false, status: 409, error: "passkey_already_registered" };
    }

    const accountId = verifiedCookie.accountId;

    // Durable D1 per-IP 24h signup cap (atomic across all isolates & PoPs; prevents handle squatting!)
    const rateRand = new Uint8Array(16);
    crypto.getRandomValues(rateRand);
    const [signupRateIpHash, rateMarkerHash, rateMarkerBindHash] = await Promise.all([
      sha256(enc.encode(`mpsignupip24h1:${normIp}`)),
      sha256(enc.encode(`mpsignuprate1:${accountId}:${bytesToBase64Url(rateRand)}`)),
      sha256(enc.encode("mpsignuprate_marker1")),
    ]);
    const rateIns = await this.env.CONTROL_DB.prepare(
      `INSERT INTO web_passkey_challenges
         (challenge_hash, browser_binding_hash, ip_prefix_hash, purpose, account_id, created_at_ms, expires_at_ms)
       SELECT ?, ?, ?, 1, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
    )
      .bind(
        rateMarkerHash,
        rateMarkerBindHash,
        signupRateIpHash,
        accountId,
        nowMs,
        nowMs + SIGNUP_RATE_WINDOW_MS,
        signupRateIpHash,
        nowMs,
        MAX_SIGNUPS_PER_IP_24H,
      )
      .run();
    if ((rateIns.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 429, error: "signup_rate_limited" };
    }

    const rollbackSignupRateMarker = async (): Promise<void> => {
      await this.env.CONTROL_DB.prepare(
        "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
      )
        .bind(rateMarkerHash)
        .run();
    };

    const [rootKp, browserKp] = await Promise.all([
      generateCloudEd25519Keypair(),
      generateCloudEd25519Keypair(),
    ]);

    try {
      await this.env.CONTROL_DB.prepare(
        `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
         VALUES (?, ?, ?, ?, 0, ?, ?)`,
      )
        .bind(accountId, verifiedCookie.handle, hv.normalized, rootKp.publicKey, nowMs, nowMs)
        .run();
    } catch {
      await rollbackSignupRateMarker();
      return { ok: false, status: 409, error: "handle_taken" };
    }

    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(accountId)),
      doCreationOptions(this.env),
    );
    const created = await acctStub.initCloudAccount({
      accountId,
      handle: verifiedCookie.handle,
      rootPubkey: rootKp.publicKey,
      rootSeed32: rootKp.seed32,
      devicePubkey: browserKp.publicKey,
      deviceLabel: "Web Session",
      clientKind: "web",
      nowMs,
    });
    if (!created.ok) {
      await Promise.all([
        this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?")
          .bind(accountId)
          .run(),
        rollbackSignupRateMarker(),
      ]);
      return { ok: false, status: created.status, error: created.error };
    }

    const rawSessionToken = new Uint8Array(32);
    crypto.getRandomValues(rawSessionToken);
    const sessionTokenHash = await hashWebSessionToken(rawSessionToken);
    const sess = await acctStub.createWebSession({
      approvedDeviceId: created.deviceId,
      approvedByRoot: false,
      expectedSessionEpoch: 1,
      approvedCwtExpiresMs: created.cwtExpiresMs,
      requesterCountry: params.country.slice(0, 8),
      requesterClient: params.clientSummary.slice(0, 48),
      tokenHash: sessionTokenHash,
    });
    if (!sess.ok) {
      await Promise.all([
        this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?")
          .bind(accountId)
          .run(),
        rollbackSignupRateMarker(),
      ]);
      return { ok: false, status: sess.status, error: sess.error };
    }

    const finalLabel = safeOverrideLabel || verifiedCookie.label || "Passkey";
    const pkSaved = await acctStub.registerPasskey({
      tokenHash: sessionTokenHash,
      credId: reg.credentialId,
      credIdHash,
      alg: reg.alg,
      publicKey: reg.publicKeyBytes,
      signCount: reg.signCount,
      backedUp: reg.backedUp,
      label: finalLabel,
    });
    if (!pkSaved.ok) {
      await Promise.all([
        acctStub.revokeWebSession({
          tokenHash: sessionTokenHash,
          targetSessionId: sess.sessionId,
          revokeAll: false,
        }),
        this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?")
          .bind(accountId)
          .run(),
        rollbackSignupRateMarker(),
      ]);
      return pkSaved;
    }

    try {
      await this.env.CONTROL_DB.prepare(
        "INSERT INTO web_passkey_routes (cred_id_hash, account_id, created_at_ms) VALUES (?, ?, ?)",
      )
        .bind(credIdHash, accountId, nowMs)
        .run();
    } catch {
      await Promise.all([
        acctStub.cancelPasskeyRegistration(credIdHash),
        acctStub.revokeWebSession({
          tokenHash: sessionTokenHash,
          targetSessionId: sess.sessionId,
          revokeAll: false,
        }),
        this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?")
          .bind(accountId)
          .run(),
        rollbackSignupRateMarker(),
      ]);
      return { ok: false, status: 409, error: "passkey_already_registered" };
    }

    let cliApproved = false;
    let cliError: string | undefined;
    if (verifiedCookie.userCode) {
      const appRes = await approveAuthSessionFlowForAccount(
        this.env,
        accountId,
        verifiedCookie.userCode,
        nowMs,
      );
      if (appRes.ok) {
        cliApproved = true;
      } else {
        cliError = appRes.error;
      }
    }

    return {
      ok: true,
      accountId,
      handle: verifiedCookie.handle,
      passkeyId: pkSaved.passkeyId,
      sessionCookieValue: `${accountId}.${bytesToBase64Url(rawSessionToken)}`,
      expiresAtMs: sess.expiresAtMs,
      maxAgeSec: sess.maxAgeSec,
      cliApproved,
      ...(cliError ? { cliError } : {}),
    };
  }

  async isEmailLoginConfigured(): Promise<boolean> {
    return isEmailLoginConfigured(this.env);
  }

  async portalEmailStart(params: {
    email: string;
    clientIp: string;
  }): Promise<PortalEmailStartResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`pems:${normIp}`, 12, 0.25, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    return startEmailMagicCode(this.env, params.email, nowMs);
  }

  async portalEmailVerify(params: {
    email: string;
    code: string;
    handle?: string;
    userCode?: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalEmailLoginVerifyResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`pemv:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const verified = await verifyEmailMagicCodeOnly(this.env, params.email, params.code, nowMs);
    if (!verified.ok) return verified;
    const { emailNorm, emailHash, codeHash } = verified;

    const existingEmail = await this.env.CONTROL_DB.prepare(
      "SELECT account_id FROM cloud_account_emails WHERE email_hash = ?",
    )
      .bind(emailHash)
      .first();

    let accountId: number;
    let handle: string;
    let approvedDeviceId: number;
    let approvedCwtExpiresMs: number;
    let acctStub: DurableObjectStub<AccountDO>;

    if (existingEmail) {
      accountId = Number(existingEmail.account_id);
      const acctRow = await this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
      )
        .bind(accountId)
        .first();
      if (!acctRow) {
        return { ok: false, status: 403, error: "account_suspended" };
      }
      acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(accountId)));
      const custodyCheck = await acctStub.getCustodyMode();
      if (!custodyCheck.ok || custodyCheck.status !== 0) {
        return { ok: false, status: 403, error: "account_suspended" };
      }
      if (custodyCheck.custodyMode !== 0) {
        return { ok: false, status: 403, error: "self_custody_account" };
      }
      // P1-2: Atomically consume magic code BEFORE enrolling device / issuing session!
      const consumed = await consumeEmailMagicCodeAtomically(
        this.env,
        emailHash,
        codeHash,
        nowMs,
      );
      if (!consumed) {
        return { ok: false, status: 401, error: "invalid_or_expired_code" };
      }
      const browserKp = await generateCloudEd25519Keypair();
      const enrolled = await acctStub.enrollCloudDevice({
        devicePubkey: browserKp.publicKey,
        deviceLabel: "Web Session",
        clientKind: "web",
        nowMs,
      });
      if (!enrolled.ok) {
        return enrolled;
      }
      handle = enrolled.handle;
      approvedDeviceId = enrolled.deviceId;
      approvedCwtExpiresMs = enrolled.cwtExpiresMs;
    } else {
      const rawHandle = (params.handle ?? "").trim().replace(/^@+/, "");
      if (!rawHandle) {
        return { ok: true, status: "needs_handle" };
      }
      const hv = wasmValidateHandle(rawHandle);
      if (!hv.ok) {
        return {
          ok: false,
          status: 400,
          error: hv.reserved ? "handle_reserved" : "invalid_handle",
        };
      }
      const [hold, existingHandle] = await Promise.all([
        this.env.CONTROL_DB.prepare("SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?")
          .bind(hv.normalized)
          .first(),
        this.env.CONTROL_DB.prepare("SELECT 1 AS ok FROM accounts_index WHERE handle_norm = ?")
          .bind(hv.normalized)
          .first(),
      ]);
      if (hold && (Number(hold.expires_at_ms) === 0 || Number(hold.expires_at_ms) > nowMs)) {
        return { ok: false, status: 409, error: "handle_taken" };
      }
      if (existingHandle) {
        return { ok: false, status: 409, error: "handle_taken" };
      }

      accountId = randomGlobalId();
      const rateRand = new Uint8Array(16);
      crypto.getRandomValues(rateRand);
      const [signupRateIpHash, rateMarkerHash, rateMarkerBindHash] = await Promise.all([
        sha256(enc.encode(`mpsignupip24h1:${normIp}`)),
        sha256(enc.encode(`mpsignuprate1:${accountId}:${bytesToBase64Url(rateRand)}`)),
        sha256(enc.encode("mpsignuprate_marker1")),
      ]);
      const rateIns = await this.env.CONTROL_DB.prepare(
        `INSERT INTO web_passkey_challenges
           (challenge_hash, browser_binding_hash, ip_prefix_hash, purpose, account_id, created_at_ms, expires_at_ms)
         SELECT ?, ?, ?, 1, ?, ?, ?
         WHERE (SELECT COUNT(*) FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
      )
        .bind(
          rateMarkerHash,
          rateMarkerBindHash,
          signupRateIpHash,
          accountId,
          nowMs,
          nowMs + SIGNUP_RATE_WINDOW_MS,
          signupRateIpHash,
          nowMs,
          MAX_SIGNUPS_PER_IP_24H,
        )
        .run();
      if ((rateIns.meta?.changes ?? 0) !== 1) {
        return { ok: false, status: 429, error: "signup_rate_limited" };
      }

      // P1-2: Atomically consume magic code BEFORE creating new account!
      const consumed = await consumeEmailMagicCodeAtomically(
        this.env,
        emailHash,
        codeHash,
        nowMs,
      );
      if (!consumed) {
        await this.env.CONTROL_DB.prepare(
          "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
        )
          .bind(rateMarkerHash)
          .run();
        return { ok: false, status: 401, error: "invalid_or_expired_code" };
      }

      const [rootKp, browserKp] = await Promise.all([
        generateCloudEd25519Keypair(),
        generateCloudEd25519Keypair(),
      ]);

      try {
        await this.env.CONTROL_DB.batch([
          this.env.CONTROL_DB.prepare(
            `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
             VALUES (?, ?, ?, ?, 0, ?, ?)`,
          ).bind(accountId, rawHandle, hv.normalized, rootKp.publicKey, nowMs, nowMs),
          this.env.CONTROL_DB.prepare(
            `INSERT INTO cloud_account_emails (email_hash, account_id, created_at_ms)
             VALUES (?, ?, ?)`,
          ).bind(emailHash, accountId, nowMs),
        ]);
      } catch {
        await this.env.CONTROL_DB.prepare(
          "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
        )
          .bind(rateMarkerHash)
          .run();
        return { ok: false, status: 409, error: "handle_taken" };
      }

      acctStub = this.env.ACCOUNT_DO.get(
        this.env.ACCOUNT_DO.idFromName(String(accountId)),
        doCreationOptions(this.env),
      );
      const created = await acctStub.initCloudAccount({
        accountId,
        handle: rawHandle,
        rootPubkey: rootKp.publicKey,
        rootSeed32: rootKp.seed32,
        devicePubkey: browserKp.publicKey,
        deviceLabel: "Web Session",
        clientKind: "web",
        nowMs,
      });
      if (!created.ok) {
        await this.env.CONTROL_DB.batch([
          this.env.CONTROL_DB.prepare("DELETE FROM cloud_account_emails WHERE account_id = ?").bind(
            accountId,
          ),
          this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?").bind(
            accountId,
          ),
          this.env.CONTROL_DB.prepare(
            "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
          ).bind(rateMarkerHash),
        ]);
        return { ok: false, status: created.status, error: created.error };
      }
      await acctStub.setRecoveryEmailMasked(maskRecoveryEmail(emailNorm));
      handle = created.handle;
      approvedDeviceId = created.deviceId;
      approvedCwtExpiresMs = created.cwtExpiresMs;
    }

    const rawSessionToken = new Uint8Array(32);
    crypto.getRandomValues(rawSessionToken);
    const sessionTokenHash = await hashWebSessionToken(rawSessionToken);
    const sess = await acctStub.createCloudWebSession({
      approvedDeviceId,
      approvedCwtExpiresMs,
      requesterCountry: params.country.slice(0, 8),
      requesterClient: params.clientSummary.slice(0, 48),
      tokenHash: sessionTokenHash,
    });
    if (!sess.ok) {
      return sess;
    }

    let cliApproved = false;
    let cliError: string | undefined;
    if (params.userCode && params.userCode.trim().length > 0) {
      const appRes = await approveAuthSessionFlowForAccount(
        this.env,
        accountId,
        params.userCode,
        nowMs,
      );
      if (appRes.ok) {
        cliApproved = true;
      } else {
        cliError = appRes.error;
      }
    }

    return {
      ok: true,
      status: "signed_in",
      accountId,
      handle,
      sessionCookieValue: `${accountId}.${bytesToBase64Url(rawSessionToken)}`,
      expiresAtMs: sess.expiresAtMs,
      maxAgeSec: sess.maxAgeSec,
      cliApproved,
      ...(cliError ? { cliError } : {}),
    };
  }

  async startAccountRecoveryEmail(params: {
    sessionCookieValue: string;
    clientIp: string;
    email: string;
  }): Promise<PortalEmailStartResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pacems",
    );
    if (!auth.ok) return auth;
    if (auth.custodyMode !== 0) {
      return {
        ok: false,
        status: 403,
        error: "self_custody_account",
        message:
          "Self-custody accounts recover using your .mpkey backup or Ed25519 root key — recovery email is only for cloud-managed accounts.",
      };
    }
    return startEmailMagicCode(
      this.env,
      params.email,
      auth.nowMs,
      "Your multiplayer.tech recovery email code",
    );
  }

  async verifyAccountRecoveryEmail(params: {
    sessionCookieValue: string;
    clientIp: string;
    email: string;
    code: string;
  }): Promise<PortalAccountEmailVerifyResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pacemv",
    );
    if (!auth.ok) return auth;
    if (auth.custodyMode !== 0) {
      return { ok: false, status: 403, error: "self_custody_account" };
    }
    return linkAccountRecoveryEmail(
      this.env,
      auth.accountId,
      params.email,
      params.code,
      auth.nowMs,
    );
  }

  async removeAccountRecoveryEmail(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalAccountEmailRemoveResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pacemr");
    if (!auth.ok) return auth;
    const safe = await auth.acctStub.removeRecoveryEmailIfSafe({ tokenHash: auth.tokenHash });
    if (!safe.ok) return safe;
    await this.env.CONTROL_DB.prepare("DELETE FROM cloud_account_emails WHERE account_id = ?")
      .bind(auth.accountId)
      .run();
    return { ok: true };
  }

  async beginPasskeyRegister(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalPasskeyRegisterBeginResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pkregb");
    if (!auth.ok) return auth;

    const ctx = await auth.acctStub.getPasskeyRegisterContext({ tokenHash: auth.tokenHash });
    if (!ctx.ok) return ctx;

    const normIp = normalizeIpForRateLimit(clientIp);
    const issued = await this.#issuePasskeyChallenge(normIp, 1, auth.accountId, auth.nowMs);
    if (!issued.ok) return issued;

    const userIdBytes = new Uint8Array(8);
    new DataView(userIdBytes.buffer).setBigUint64(0, BigInt(ctx.accountId), false);
    return {
      ok: true,
      challenge: issued.challenge,
      browserBinding: issued.browserBinding,
      rpId: PASSKEY_RP_ID,
      rpName: "multiplayer.tech",
      userIdB64u: bytesToBase64Url(userIdBytes),
      userName: `@${ctx.handle}`,
      userDisplayName: `@${ctx.handle}`,
      excludeCredentialIdsB64u: ctx.excludeCredentialIdsB64u,
      timeoutMs: PASSKEY_CHAL_TTL_MS,
    };
  }

  async finishPasskeyRegister(params: {
    sessionCookieValue: string;
    browserBinding: string;
    clientIp: string;
    label: string;
    attestationObjectB64u: string;
    clientDataJsonB64u: string;
  }): Promise<PortalPasskeyRegisterFinishResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pkregf",
    );
    if (!auth.ok) return auth;

    const safeLabel = sanitizeDeviceLabel(params.label);
    if (safeLabel === null) {
      return { ok: false, status: 400, error: "invalid_label" };
    }
    const parsedChal = parsePasskeyChallengeCookie(params.browserBinding);
    if (!parsedChal) return { ok: false, status: 400, error: "challenge_expired" };

    const [chalHash, bindHash] = await Promise.all([
      hashPasskeyChallenge(parsedChal.challenge),
      hashPasskeyBinding(parsedChal.binding),
    ]);
    const consumed = await this.env.CONTROL_DB.prepare(
      `DELETE FROM web_passkey_challenges
       WHERE challenge_hash = ? AND browser_binding_hash = ? AND purpose = 1 AND account_id = ? AND expires_at_ms > ?
       RETURNING 1 AS ok`,
    )
      .bind(chalHash, bindHash, auth.accountId, auth.nowMs)
      .first();
    if (!consumed) {
      return { ok: false, status: 400, error: "challenge_expired" };
    }

    const reg = await verifyPasskeyRegistration({
      attestationObjectB64u: params.attestationObjectB64u,
      clientDataJsonB64u: params.clientDataJsonB64u,
      expectedChallenge: parsedChal.challenge,
      expectedOrigin: PASSKEY_ORIGIN,
      expectedRpId: PASSKEY_RP_ID,
    });
    if (!reg.ok) return { ok: false, status: 400, error: reg.error };

    const credIdHash = await hashPasskeyCredId(reg.credentialId);
    const saved = await auth.acctStub.registerPasskey({
      tokenHash: auth.tokenHash,
      credId: reg.credentialId,
      credIdHash,
      alg: reg.alg,
      publicKey: reg.publicKeyBytes,
      signCount: reg.signCount,
      backedUp: reg.backedUp,
      label: safeLabel || "Passkey",
    });
    if (!saved.ok) return saved;

    try {
      await this.env.CONTROL_DB.prepare(
        "INSERT INTO web_passkey_routes (cred_id_hash, account_id, created_at_ms) VALUES (?, ?, ?)",
      )
        .bind(credIdHash, auth.accountId, auth.nowMs)
        .run();
    } catch {
      await auth.acctStub.cancelPasskeyRegistration(credIdHash);
      return { ok: false, status: 409, error: "passkey_already_registered" };
    }
    return { ok: true, passkeyId: saved.passkeyId };
  }

  async deletePasskey(
    sessionCookieValue: string,
    clientIp: string,
    passkeyId: number,
  ): Promise<PortalPasskeyDeleteResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pkdel");
    if (!auth.ok) return auth;
    if (!isValidSafeId(passkeyId)) {
      return { ok: false, status: 400, error: "invalid_passkey_id" };
    }
    let hasRecoveryEmail = false;
    try {
      const [emailRow, oauthRow] = await Promise.all([
        this.env.CONTROL_DB.prepare(
          "SELECT 1 AS ok FROM cloud_account_emails WHERE account_id = ? LIMIT 1",
        )
          .bind(auth.accountId)
          .first(),
        this.env.CONTROL_DB.prepare(
          "SELECT 1 AS ok FROM oauth_identities WHERE account_id = ? LIMIT 1",
        )
          .bind(auth.accountId)
          .first()
          .catch(() => null),
      ]);
      hasRecoveryEmail = Boolean(emailRow || oauthRow);
    } catch {
      // Pre-0007 databases (e.g. legacy self-custody unit tests) have no cloud_account_emails table.
      hasRecoveryEmail = false;
    }
    const del = await auth.acctStub.deletePasskey({
      tokenHash: auth.tokenHash,
      passkeyId,
      hasRecoveryEmail,
    });
    if (!del.ok) return del;
    if (del.credIdHash) {
      await this.env.CONTROL_DB.prepare(
        "DELETE FROM web_passkey_routes WHERE cred_id_hash = ? AND account_id = ?",
      )
        .bind(del.credIdHash, auth.accountId)
        .run();
    }
    return { ok: true, revokedCurrent: del.revokedCurrent };
  }

  async revokeDeviceFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    deviceId: number,
  ): Promise<{ ok: true; evictedParties: number[] } | { ok: false; status: number; error: string }> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "devrev");
    if (!auth.ok) return auth;
    if (!isValidSafeId(deviceId)) {
      return { ok: false, status: 400, error: "invalid_device_id" };
    }
    const perm = await auth.acctStub.checkCanRevokeDeviceFromPortal({
      tokenHash: auth.tokenHash,
      nowMs: auth.nowMs,
    });
    if (!perm.ok) return perm;
    const rev = await auth.acctStub.revokeDevice(deviceId, auth.nowMs);
    if (!rev.ok) return rev;
    return { ok: true, evictedParties: rev.evictedParties };
  }

  async getPublicRoomByHandle(rawHandle: string): Promise<PortalPublicRoomResult> {
    return getPublicRoomByHandle(this.env, rawHandle);
  }

  async getPublicRoomByCode(rawCode: string): Promise<PortalPublicRoomResult> {
    return getPublicRoomByCode(this.env, rawCode);
  }

  async guestJoinRoom(_params: {
    partyId: number;
    displayName: string;
    clientIp: string;
  }): Promise<PortalGuestJoinResult> {
    return { ok: false, status: 404, error: "not_found" };
  }

  async stagePendingInvite(params: {
    partyId: number;
    secret: string;
  }): Promise<PortalStageInviteResult> {
    if (!isValidSafeId(params.partyId) || !/^[A-Za-z0-9_-]{43}$/.test(params.secret)) {
      return { ok: false, status: 400, error: "invalid_invite" };
    }
    const nowMs = Date.now();
    try {
      const cookieValue = await sealPendingInviteCookie(
        {
          partyId: params.partyId,
          secretB64u: params.secret,
          expiresAtMs: nowMs + PENDING_INVITE_TTL_MS,
        },
        this.env.CLOUD_ACCOUNT_KEK,
        isDevFallbackKekAllowed(this.env),
      );
      return {
        ok: true,
        cookieValue,
        maxAgeSec: Math.floor(PENDING_INVITE_TTL_MS / 1000),
      };
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "invite_crypto_unconfigured" };
      }
      throw err;
    }
  }

  async hasStagedInviteForParty(params: {
    partyId: number;
    pendingInviteCookie: string;
  }): Promise<{ ok: boolean }> {
    if (!isValidSafeId(params.partyId) || !params.pendingInviteCookie) {
      return { ok: false };
    }
    const unsealed = await unsealPendingInviteCookie(
      params.pendingInviteCookie,
      this.env.CLOUD_ACCOUNT_KEK,
      Date.now(),
      isDevFallbackKekAllowed(this.env),
    );
    return { ok: unsealed.ok && unsealed.claims.partyId === params.partyId };
  }

  async authJoinRoom(params: {
    sessionCookieValue: string;
    partyId: number;
    pendingInviteCookie?: string | null;
    clientIp: string;
  }): Promise<PortalAuthJoinResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pjoin",
    );
    if (!auth.ok) return auth;
    if (auth.custodyMode !== 0) {
      return { ok: false, status: 403, error: "self_custody_browser_party_unsupported" };
    }
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }

    let inviteSecretHash: Uint8Array | null = null;
    if (params.pendingInviteCookie) {
      const unsealed = await unsealPendingInviteCookie(
        params.pendingInviteCookie,
        this.env.CLOUD_ACCOUNT_KEK,
        auth.nowMs,
        isDevFallbackKekAllowed(this.env),
      );
      if (unsealed.ok && unsealed.claims.partyId === params.partyId) {
        const rawSec = base64UrlToBytes(unsealed.claims.secretB64u);
        if (rawSec && rawSec.byteLength === 32) {
          inviteSecretHash = await hashPartyInviteSecret(params.partyId, rawSec);
        }
      }
    }

    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    const partyInfo = await partyStub.getPartyE2eeInfo();
    const joinPartyKind: 0 | 1 = partyInfo.ok && partyInfo.partyKind === 1 ? 1 : 0;

    const opId = `bjoin:${auth.accountId}:${params.partyId}:${randomGlobalId()}`;
    const slot = await auth.acctStub.reservePartySlot({
      opId,
      partyId: params.partyId,
      partyKind: joinPartyKind,
      nowMs: auth.nowMs,
    });
    if (!slot.ok) return slot;

    let admitted: Awaited<ReturnType<typeof partyStub.admitAccountViaInvite>>;
    try {
      admitted = await partyStub.admitAccountViaInvite({
        accountId: auth.accountId,
        handle: slot.handle,
        inviteSecretHash,
        isBrowser: true,
        nowMs: auth.nowMs,
      });
    } catch (err) {
      await auth.acctStub.releasePartySlot(opId);
      throw err;
    }
    if (!admitted.ok) {
      await auth.acctStub.releasePartySlot(opId);
      return admitted;
    }

    const committed = await auth.acctStub.commitBrowserPartyMembership({
      opId,
      partyId: params.partyId,
      partyEpoch: admitted.partyEpoch,
      partyKind: joinPartyKind,
      nowMs: auth.nowMs,
    });
    if (!committed.ok) {
      return { ok: false, status: 409, error: committed.error };
    }
    await auth.acctStub.consumePendingInvite(params.partyId);

    const ticketRes = await partyStub.mintBrowserWsTicket({
      accountId: auth.accountId,
      portalSessionHashHex: bytesToHex(auth.tokenHash),
      nowMs: auth.nowMs,
    });
    if (!ticketRes.ok) return ticketRes;

    const apiHost = (this.env.EXPECTED_AUTHORITY || "api.multiplayer.tech").replace(/^https?:\/\//, "");
    const wsPath = `/v1/parties/${params.partyId}/ws`;
    return {
      ok: true,
      partyId: params.partyId,
      roomCode: "",
      name: admitted.partyName || "Party",
      accountId: auth.accountId,
      handle: slot.handle,
      wsPath,
      wsUrl: `wss://${apiHost}${wsPath}?ticket=${encodeURIComponent(ticketRes.ticket)}`,
      wsTicket: ticketRes.ticket,
      expiresAtMs: ticketRes.expiresAtMs,
    };
  }

  async authCreateRoom(params: {
    sessionCookieValue: string;
    partyName?: string;
    partyKind?: 0 | 1;
    operationId?: string;
    e2eeMode?: 0 | 1;
    clientIp: string;
  }): Promise<PortalAuthJoinResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pcreate",
    );
    if (!auth.ok) return auth;
    if (auth.custodyMode !== 0) {
      return { ok: false, status: 403, error: "self_custody_browser_party_unsupported" };
    }
    const e2eeMode: 0 | 1 = params.e2eeMode === 1 ? 1 : 0;
    const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;

    const rawOpId = typeof params.operationId === "string" ? params.operationId.trim() : "";
    let opHash: Uint8Array | null = null;
    if (rawOpId.length > 0 && rawOpId.length <= 128) {
      opHash = await sha256(enc.encode(`mpcreateop1:${auth.accountId}:${rawOpId}`));
      const prev = await this.env.CONTROL_DB.prepare(
        `SELECT party_id FROM party_create_idempotency
         WHERE op_hash = ? AND account_id = ? AND expires_at_ms > ?`,
      )
        .bind(opHash, auth.accountId, auth.nowMs)
        .first();
      if (prev) {
        const existingId = Number(prev.party_id);
        if (await partyIsActiveInD1(this.env, existingId)) {
          const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(existingId)));
          const sum = await pStub.getMemberOnlySummary(auth.accountId);
          if (sum.ok) {
            const apiHost = (this.env.EXPECTED_AUTHORITY || "api.multiplayer.tech").replace(/^https?:\/\//, "");
            const wsPath = `/v1/parties/${existingId}/ws`;
            if (sum.e2eeMode === 1) {
              return Object.assign(
                {
                  ok: true as const,
                  partyId: existingId,
                  roomCode: "",
                  name: sum.partyName,
                  accountId: auth.accountId,
                  handle: sum.hostHandle,
                  wsPath,
                  wsUrl: "",
                },
                {
                  e2eeMode: 1,
                  ...(sum.partyDsPubkey
                    ? { partyDsPubkeyB64: bytesToBase64(sum.partyDsPubkey) }
                    : {}),
                },
              );
            }
            const ticketRes = await pStub.mintBrowserWsTicket({
              accountId: auth.accountId,
              portalSessionHashHex: bytesToHex(auth.tokenHash),
              nowMs: auth.nowMs,
            });
            if (ticketRes.ok) {
              return Object.assign(
                {
                  ok: true as const,
                  partyId: existingId,
                  roomCode: "",
                  name: sum.partyName,
                  accountId: auth.accountId,
                  handle: sum.hostHandle,
                  wsPath,
                  wsUrl: `wss://${apiHost}${wsPath}?ticket=${encodeURIComponent(ticketRes.ticket)}`,
                  wsTicket: ticketRes.ticket,
                  expiresAtMs: ticketRes.expiresAtMs,
                },
                { e2eeMode: 0 },
              );
            }
          }
        }
      }
    }

    const partyId = randomGlobalId();
    const opId = `bcreate:${auth.accountId}:${partyId}`;
    const slot = await auth.acctStub.reservePartySlot({
      opId,
      partyId,
      partyKind,
      nowMs: auth.nowMs,
    });
    if (!slot.ok) return slot;

    const partyName =
      sanitizePrintableText(params.partyName ?? "", 64) ||
      (partyKind === 1 ? `${slot.handle}'s fleet` : `${slot.handle}'s party`);
    let dirInsert: D1Result<unknown>;
    if (e2eeMode === 1) {
      try {
        dirInsert = await this.env.CONTROL_DB.prepare(
          `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
           SELECT ?, ?, 0, ?, NULL, NULL, NULL, 0, 1
           WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
        )
          .bind(partyId, auth.accountId, auth.nowMs, auth.accountId, MAX_LED_PARTIES)
          .run();
      } catch {
        await auth.acctStub.releasePartySlot(opId);
        return { ok: false, status: 503, error: "e2ee_schema_unavailable" };
      }
    } else {
      dirInsert = await this.env.CONTROL_DB.prepare(
        `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
         SELECT ?, ?, 0, ?, NULL, NULL, NULL, 0
         WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
      )
        .bind(partyId, auth.accountId, auth.nowMs, auth.accountId, MAX_LED_PARTIES)
        .run();
    }
    if ((dirInsert.meta?.changes ?? 0) !== 1) {
      await auth.acctStub.releasePartySlot(opId);
      return { ok: false, status: 409, error: "led_party_limit_reached" };
    }

    try {
      await this.env.CONTROL_DB.prepare(
        `INSERT INTO room_directory (
           party_id, room_code, leader_account_id, leader_handle_norm, party_name,
           visibility, mp2_enabled, state, created_at_ms, updated_at_ms
         ) VALUES (?, NULL, ?, ?, ?, 0, 1, 0, ?, ?)`,
      )
        .bind(partyId, auth.accountId, slot.handle.toLowerCase(), partyName, auth.nowMs, auth.nowMs)
        .run();
    } catch {
      try {
        await this.env.CONTROL_DB.prepare(
          `INSERT INTO room_directory (
             party_id, room_code, leader_account_id, leader_handle_norm, party_name,
             visibility, mp2_enabled, state, created_at_ms, updated_at_ms
           ) VALUES (?, ?, ?, ?, ?, 0, 1, 0, ?, ?)`,
        )
          .bind(partyId, generateRoomCode(), auth.accountId, slot.handle.toLowerCase(), partyName, auth.nowMs, auth.nowMs)
          .run();
      } catch {
        await Promise.all([
          auth.acctStub.releasePartySlot(opId),
          this.env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?").bind(partyId).run(),
        ]);
        return { ok: false, status: 503, error: "party_create_failed" };
      }
    }

    const partyStub = this.env.PARTY_DO.get(
      this.env.PARTY_DO.idFromName(String(partyId)),
      doCreationOptions(this.env),
    );
    const created = await partyStub.createBrowserParty({
      partyId,
      leaderAccountId: auth.accountId,
      leaderHandle: slot.handle,
      partyName,
      partyKind,
      e2eeMode,
      nowMs: auth.nowMs,
    });
    if (!created.ok) {
      await Promise.all([
        auth.acctStub.releasePartySlot(opId),
        this.env.CONTROL_DB.batch([
          this.env.CONTROL_DB.prepare("DELETE FROM room_directory WHERE party_id = ?").bind(partyId),
          this.env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?").bind(partyId),
        ]),
      ]);
      return created;
    }

    const committed = await auth.acctStub.commitBrowserPartyMembership({
      opId,
      partyId,
      partyEpoch: created.partyEpoch,
      partyKind,
      nowMs: auth.nowMs,
    });
    if (!committed.ok) {
      await partyStub.disbandPartyForLeaderAccount(auth.accountId, auth.nowMs);
      return { ok: false, status: 409, error: committed.error };
    }

    if (opHash) {
      try {
        await this.env.CONTROL_DB.prepare(
          `INSERT OR REPLACE INTO party_create_idempotency (op_hash, account_id, party_id, created_at_ms, expires_at_ms)
           VALUES (?, ?, ?, ?, ?)`,
        )
          .bind(opHash, auth.accountId, partyId, auth.nowMs, auth.nowMs + 24 * 60 * 60 * 1000)
          .run();
      } catch {
        // non-fatal
      }
    }

    const apiHost = (this.env.EXPECTED_AUTHORITY || "api.multiplayer.tech").replace(/^https?:\/\//, "");
    const wsPath = `/v1/parties/${partyId}/ws`;
    if (created.e2eeMode === 1) {
      return Object.assign(
        {
          ok: true as const,
          partyId,
          roomCode: "",
          name: partyName,
          accountId: auth.accountId,
          handle: slot.handle,
          wsPath,
          wsUrl: "",
        },
        {
          e2eeMode: 1,
          ...(created.partyDsPubkey
            ? { partyDsPubkeyB64: bytesToBase64(created.partyDsPubkey) }
            : {}),
        },
      );
    }

    const ticketRes = await partyStub.mintBrowserWsTicket({
      accountId: auth.accountId,
      portalSessionHashHex: bytesToHex(auth.tokenHash),
      nowMs: auth.nowMs,
    });
    if (!ticketRes.ok) return ticketRes;

    return Object.assign(
      {
        ok: true as const,
        partyId,
        roomCode: "",
        name: partyName,
        accountId: auth.accountId,
        handle: slot.handle,
        wsPath,
        wsUrl: `wss://${apiHost}${wsPath}?ticket=${encodeURIComponent(ticketRes.ticket)}`,
        wsTicket: ticketRes.ticket,
        expiresAtMs: ticketRes.expiresAtMs,
      },
      { e2eeMode: 0 },
    );
  }

  async mintBrowserWsTicket(params: {
    sessionCookieValue: string;
    partyId: number;
    clientIp: string;
  }): Promise<PortalWsTicketResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "pticket",
    );
    if (!auth.ok) return auth;
    if (auth.custodyMode !== 0) {
      return { ok: false, status: 403, error: "self_custody_browser_party_unsupported" };
    }
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    const res = await partyStub.mintBrowserWsTicket({
      accountId: auth.accountId,
      portalSessionHashHex: bytesToHex(auth.tokenHash),
      nowMs: auth.nowMs,
    });
    if (!res.ok) return res;
    const apiHost = (this.env.EXPECTED_AUTHORITY || "api.multiplayer.tech").replace(/^https?:\/\//, "");
    return {
      ok: true,
      wsTicket: res.ticket,
      wsUrl: `wss://${apiHost}/v1/parties/${params.partyId}/ws?ticket=${encodeURIComponent(res.ticket)}`,
      expiresAtMs: res.expiresAtMs,
    };
  }

  async getMemberPartySummary(params: {
    sessionCookieValue: string;
    partyId: number;
    clientIp: string;
  }): Promise<PortalMemberPartySummaryResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "psummary",
    );
    if (!auth.ok) return auth;
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    const [sum, sess] = await Promise.all([
      partyStub.getMemberOnlySummary(auth.accountId),
      auth.acctStub.validateWebSession({ tokenHash: auth.tokenHash }),
    ]);
    if (!sum.ok) return sum;
    return Object.assign(
      {
        ok: true as const,
        partyId: sum.partyId,
        partyName: sum.partyName,
        partyKind: sum.partyKind,
        hostAccountId: sum.hostAccountId,
        hostHandle: sum.hostHandle,
        participantCount: sum.participantCount,
        isLeader: sum.isLeader,
        handle: sess.ok && sess.handle ? sess.handle : "",
        accountId: auth.accountId,
      },
      {
        e2eeMode: sum.e2eeMode,
        ...(sum.partyDsPubkey
          ? { partyDsPubkeyB64: bytesToBase64(sum.partyDsPubkey) }
          : {}),
      },
    );
  }

  async mintPartyInviteFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    maxUses?: number;
    ttlSec?: number;
    clientIp: string;
  }): Promise<PortalPartyInviteMintResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "ppinvmint",
    );
    if (!auth.ok) return auth;
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    const res = await partyStub.mintPartyInviteLink({
      callerAccountId: auth.accountId,
      maxUses: params.maxUses ?? 1,
      ttlSec: params.ttlSec ?? 3600,
      nowMs: auth.nowMs,
    });
    if (!res.ok) return res;
    const site = (this.env.PUBLIC_SITE_URL || "https://multiplayer.tech").replace(/\/+$/, "");
    return {
      ok: true,
      partyInviteId: res.partyInviteId,
      partyId: res.partyId,
      inviteUrl: `${site}/p/i/${res.partyId}#${res.rawSecretB64u}`,
      shortInviteUrl: `https://clank.party/i/${res.partyId}#${res.rawSecretB64u}`,
      maxUses: res.maxUses,
      expiresAtMs: res.expiresAtMs,
      promotedToMulti: res.promotedToMulti,
    };
  }

  async revokePartyInviteFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    partyInviteId: number;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "ppinvrev",
    );
    if (!auth.ok) return auth;
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    return partyStub.revokePartyInviteByHost({
      callerAccountId: auth.accountId,
      partyInviteId: params.partyInviteId,
      nowMs: auth.nowMs,
    });
  }

  async kickMemberFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    targetAccountId: number;
    ban?: boolean;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "ppkick",
    );
    if (!auth.ok) return auth;
    if (
      !isValidSafeId(params.partyId) ||
      !isValidSafeId(params.targetAccountId) ||
      !(await partyIsActiveInD1(this.env, params.partyId))
    ) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    return partyStub.kickAccountForHost({
      callerAccountId: auth.accountId,
      targetAccountId: params.targetAccountId,
      ban: Boolean(params.ban),
      nowMs: auth.nowMs,
    });
  }

  async updatePartyFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    name?: string;
    partyKind?: 0 | 1;
    clientIp: string;
  }): Promise<import("./portal_types").PortalUpdatePartyResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "ppupdate",
    );
    if (!auth.ok) return auth;
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    if (params.name === undefined && params.partyKind === undefined) {
      return { ok: false, status: 400, error: "nothing_to_update" };
    }

    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    if (params.partyKind !== undefined) {
      const targetKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
      // Check leader + member preconditions before reserving target quota bucket.
      const pre = await partyStub.getPortalPartyView(auth.accountId);
      if (!pre) return { ok: false, status: 404, error: "not_found" };
      if (pre.leader_account_id !== auth.accountId) {
        return { ok: false, status: 403, error: "not_leader" };
      }
      if (targetKind !== pre.party_kind) {
        const quotaRes = await auth.acctStub.updateActivePartyKind(params.partyId, targetKind);
        if (!quotaRes.ok) return quotaRes;
        const updated = await partyStub.updatePartySettings({
          callerAccountId: auth.accountId,
          ...(params.name !== undefined ? { name: params.name } : {}),
          partyKind: targetKind,
          nowMs: auth.nowMs,
        });
        if (!updated.ok) {
          // Roll back AccountDO bucket change on failure (e.g. multi_has_other_members)
          await auth.acctStub.updateActivePartyKind(params.partyId, pre.party_kind).catch(() => undefined);
          return updated;
        }
        if (params.name !== undefined) {
          await this.env.CONTROL_DB.prepare(
            "UPDATE room_directory SET party_name = ?, updated_at_ms = ? WHERE party_id = ?",
          )
            .bind(updated.name, auth.nowMs, params.partyId)
            .run()
            .catch(() => undefined);
        }
        const [acctQuotas, ledRow] = await Promise.all([
          auth.acctStub.getPartyQuotas(),
          this.env.CONTROL_DB.prepare(
            "SELECT COUNT(*) AS c FROM party_directory WHERE leader_account_id = ? AND state = 0",
          )
            .bind(auth.accountId)
            .first(),
        ]);
        const ledUsed = Number(ledRow?.c ?? 0);
        return {
          ok: true,
          partyId: updated.partyId,
          name: updated.name,
          kind: updated.partyKind === 1 ? "solo" : "multi",
          partyKind: updated.partyKind,
          quotas: {
            solo: acctQuotas.solo,
            multi: acctQuotas.multi,
            led: { used: ledUsed, max: MAX_LED_PARTIES, remaining: Math.max(0, MAX_LED_PARTIES - ledUsed) },
            total: acctQuotas.total,
          },
        };
      }
    }

    const updated = await partyStub.updatePartySettings({
      callerAccountId: auth.accountId,
      ...(params.name !== undefined ? { name: params.name } : {}),
      nowMs: auth.nowMs,
    });
    if (!updated.ok) return updated;
    if (params.name !== undefined) {
      await this.env.CONTROL_DB.prepare(
        "UPDATE room_directory SET party_name = ?, updated_at_ms = ? WHERE party_id = ?",
      )
        .bind(updated.name, auth.nowMs, params.partyId)
        .run()
        .catch(() => undefined);
    }
    const [acctQuotas, ledRow] = await Promise.all([
      auth.acctStub.getPartyQuotas(),
      this.env.CONTROL_DB.prepare(
        "SELECT COUNT(*) AS c FROM party_directory WHERE leader_account_id = ? AND state = 0",
      )
        .bind(auth.accountId)
        .first(),
    ]);
    const ledUsed = Number(ledRow?.c ?? 0);
    return {
      ok: true,
      partyId: updated.partyId,
      name: updated.name,
      kind: updated.partyKind === 1 ? "solo" : "multi",
      partyKind: updated.partyKind,
      quotas: {
        solo: acctQuotas.solo,
        multi: acctQuotas.multi,
        led: { used: ledUsed, max: MAX_LED_PARTIES, remaining: Math.max(0, MAX_LED_PARTIES - ledUsed) },
        total: acctQuotas.total,
      },
    };
  }

  async inviteFriendToPartyFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    handle: string;
    ttlSec?: number;
    clientIp: string;
  }): Promise<import("./portal_types").PortalInviteFriendToPartyResult> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "ppfinv",
    );
    if (!auth.ok) return auth;
    if (!isValidSafeId(params.partyId) || !(await partyIsActiveInD1(this.env, params.partyId))) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const cleaned = params.handle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(cleaned);
    if (!hv.ok) return { ok: false, status: 400, error: "invalid_handle" };

    const targetRow = await this.env.CONTROL_DB.prepare(
      "SELECT account_id, handle FROM accounts_index WHERE handle_norm = ? AND status = 0",
    )
      .bind(hv.normalized)
      .first();
    if (!targetRow) return { ok: false, status: 404, error: "user_not_found" };
    const targetAccountId = Number(targetRow.account_id);
    if (targetAccountId === auth.accountId) {
      return { ok: false, status: 400, error: "cannot_invite_self" };
    }

    const targetStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(targetAccountId)));
    const [relSelf, relTarget] = await Promise.all([
      auth.acctStub.getRelationshipTo(targetAccountId),
      targetStub.getRelationshipTo(auth.accountId),
    ]);
    if (relSelf.isBlocked || relTarget.isBlocked) {
      return { ok: false, status: 404, error: "user_not_found" };
    }

    const partyStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(params.partyId)));
    const invRes = await partyStub.createRoomInvite({
      callerAccountId: auth.accountId,
      targetAccountId,
      ttlSec: params.ttlSec ?? 3600,
      nowMs: auth.nowMs,
    });
    if (!invRes.ok) return invRes;

    return {
      ok: true,
      partyId: params.partyId,
      partyInviteId: invRes.partyInviteId,
      invitedHandle: String(targetRow.handle),
      expiresAtMs: invRes.expiresAtMs,
      promotedToMulti: invRes.promotedToMulti,
    };
  }

  async inspectAuthSessionFlow(rawCode: string): Promise<PortalAuthFlowInspectResult> {
    return inspectAuthSessionFlow(this.env, rawCode, Date.now());
  }

  async approveAuthSessionFlowFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    rawCode: string,
  ): Promise<PortalApproveCliFlowResult> {
    const auth = await this.#authenticatePortalMutation(sessionCookieValue, clientIp, "pcliapp");
    if (!auth.ok) return auth;
    return approveAuthSessionFlowForAccount(this.env, auth.accountId, rawCode, auth.nowMs);
  }

  async getLiveStats(): Promise<PortalLiveStatsResult> {
    const stats = await queryLiveStats(this.env, Date.now());
    return {
      ok: stats.ok,
      online: stats.online,
      activeRooms: stats.activeRooms,
      updatedAtMs: stats.updatedAtMs,
    };
  }

  async listConfiguredOAuthProviders(): Promise<Array<"github" | "google" | "x">> {
    return listConfiguredOAuthProviders(this.env);
  }

  async startOAuthFlow(params: {
    provider: string;
    mode: "login" | "link";
    sessionCookieValue?: string;
    nextPath?: string;
    userCode?: string;
    clientIp: string;
  }): Promise<PortalOAuthStartResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`poauths:${normIp}`, 15, 0.3, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    const slug = parseOAuthProviderSlug(params.provider);
    if (!slug) return { ok: false, status: 404, error: "unknown_provider" };
    const creds = getOAuthProviderCredentials(this.env, slug);
    if (!creds) return { ok: false, status: 503, error: "oauth_provider_unconfigured" };

    let linkAccountId: number | null = null;
    if (params.mode === "link") {
      if (!params.sessionCookieValue) {
        return { ok: false, status: 401, error: "session_invalid" };
      }
      const auth = await this.#authenticatePortalMutation(
        params.sessionCookieValue,
        params.clientIp,
        "poauthlink",
      );
      if (!auth.ok) return auth;
      if (auth.custodyMode !== 0) {
        return { ok: false, status: 403, error: "self_custody_account" };
      }
      linkAccountId = auth.accountId;
    }

    const rawNext = typeof params.nextPath === "string" ? params.nextPath : "";
    const safeNext =
      rawNext.startsWith("/") && !rawNext.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(rawNext)
        ? rawNext.slice(0, 128)
        : "/account/";
    let canonicalUserCode = "";
    if (typeof params.userCode === "string" && params.userCode.trim().length > 0) {
      const norm = normalizeUserCode8(params.userCode);
      if (norm) canonicalUserCode = norm;
    }

    const stateBytes = new Uint8Array(32);
    const bindBytes = new Uint8Array(32);
    const nonceBytes = new Uint8Array(24);
    crypto.getRandomValues(stateBytes);
    crypto.getRandomValues(bindBytes);
    crypto.getRandomValues(nonceBytes);
    const rawState = bytesToBase64Url(stateBytes);
    const browserBinding = bytesToBase64Url(bindBytes);
    const oidcNonce = slug === "google" ? bytesToBase64Url(nonceBytes) : "";
    const pkce = await generatePkcePair();
    const [stateHash, bindHash, ipHash] = await Promise.all([
      hashOAuthState(rawState),
      hashOAuthBinding(browserBinding),
      hashWebIpPrefix(normIp),
    ]);

    const stateId = randomGlobalId();
    const expiresAtMs = nowMs + OAUTH_STATE_TTL_MS;

    await this.env.CONTROL_DB.prepare("DELETE FROM oauth_auth_states WHERE expires_at_ms <= ?")
      .bind(nowMs)
      .run();

    const ins = await this.env.CONTROL_DB.prepare(
      `INSERT INTO oauth_auth_states (
         state_id, state_hash, browser_binding_hash, provider_id, mode, link_account_id,
         pkce_verifier, oidc_nonce, next_path, cli_user_code, ip_prefix_hash, created_at_ms, expires_at_ms
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM oauth_auth_states WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < 15`,
    )
      .bind(
        stateId,
        stateHash,
        bindHash,
        OAUTH_PROVIDER_IDS[slug],
        params.mode === "link" ? 1 : 0,
        linkAccountId,
        pkce.verifier,
        oidcNonce,
        safeNext,
        canonicalUserCode,
        ipHash,
        nowMs,
        expiresAtMs,
        ipHash,
        nowMs,
      )
      .run();
    if ((ins.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 429, error: "rate_limited" };
    }

    const authorizeUrl = buildOAuthAuthorizeUrl({
      provider: slug,
      clientId: creds.clientId,
      redirectUri: oauthCallbackUrl(this.env, slug),
      state: rawState,
      codeChallenge: pkce.challenge,
      oidcNonce,
    });

    return {
      ok: true,
      authorizeUrl,
      stateBindingCookie: browserBinding,
      maxAgeSec: Math.floor(OAUTH_STATE_TTL_MS / 1000),
    };
  }

  async completeOAuthCallback(params: {
    provider: string;
    code: string;
    state: string;
    stateBindingCookie: string;
    sessionCookieValue?: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalOAuthCallbackResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`poauthcb:${normIp}`, 20, 0.5, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    const slug = parseOAuthProviderSlug(params.provider);
    if (!slug) return { ok: false, status: 404, error: "unknown_provider" };
    if (
      !params.code ||
      params.code.length > 2048 ||
      !/^[A-Za-z0-9_-]{43}$/.test(params.state) ||
      !/^[A-Za-z0-9_-]{43}$/.test(params.stateBindingCookie)
    ) {
      return { ok: false, status: 400, error: "oauth_state_invalid" };
    }

    const [stateHash, bindHash] = await Promise.all([
      hashOAuthState(params.state),
      hashOAuthBinding(params.stateBindingCookie),
    ]);

    // Single-use atomic state consumption bound to both state & browser cookie!
    const consumed = await this.env.CONTROL_DB.prepare(
      `DELETE FROM oauth_auth_states
       WHERE state_hash = ? AND browser_binding_hash = ? AND provider_id = ? AND expires_at_ms > ?
       RETURNING mode, link_account_id, pkce_verifier, oidc_nonce, next_path, cli_user_code`,
    )
      .bind(stateHash, bindHash, OAUTH_PROVIDER_IDS[slug], nowMs)
      .first();
    if (!consumed) {
      return { ok: false, status: 400, error: "oauth_state_expired" };
    }

    const mode = Number(consumed.mode);
    const linkAccountId =
      consumed.link_account_id === null || consumed.link_account_id === undefined
        ? null
        : Number(consumed.link_account_id);
    const pkceVerifier = String(consumed.pkce_verifier || "");
    const oidcNonce = String(consumed.oidc_nonce || "");
    const nextPath = String(consumed.next_path || "/account/");
    const cliUserCode = String(consumed.cli_user_code || "");

    const exchanged = await exchangeOAuthCodeForIdentity({
      env: this.env,
      provider: slug,
      code: params.code,
      codeVerifier: pkceVerifier,
      redirectUri: oauthCallbackUrl(this.env, slug),
      expectedNonce: oidcNonce,
      nowMs,
    });
    if (!exchanged.ok) return exchanged;
    const { identity } = exchanged;

    // Mode 1: Explicit link from signed-in /account/ page
    if (mode === 1) {
      if (!params.sessionCookieValue || linkAccountId === null) {
        return { ok: false, status: 401, error: "session_invalid" };
      }
      const auth = await this.#authenticatePortalMutation(
        params.sessionCookieValue,
        params.clientIp,
        "poauthlinkcb",
      );
      if (!auth.ok) return auth;
      if (auth.accountId !== linkAccountId) {
        return { ok: false, status: 403, error: "oauth_session_mismatch" };
      }
      if (auth.custodyMode !== 0) {
        return { ok: false, status: 403, error: "self_custody_account" };
      }
      const existing = await this.env.CONTROL_DB.prepare(
        "SELECT account_id FROM oauth_identities WHERE provider_id = ? AND provider_subject_hash = ?",
      )
        .bind(identity.providerId, identity.subjectHash)
        .first();
      if (existing && Number(existing.account_id) !== auth.accountId) {
        return { ok: false, status: 409, error: "oauth_already_linked" };
      }
      if (existing && Number(existing.account_id) === auth.accountId) {
        await this.env.CONTROL_DB.prepare(
          "UPDATE oauth_identities SET provider_label = ?, updated_at_ms = ? WHERE account_id = ? AND provider_id = ?",
        )
          .bind(identity.providerLabel, nowMs, auth.accountId, identity.providerId)
          .run();
        return { ok: true, outcome: "linked", provider: slug };
      }
      try {
        await this.env.CONTROL_DB.batch([
          this.env.CONTROL_DB.prepare(
            "DELETE FROM oauth_identities WHERE account_id = ? AND provider_id = ?",
          ).bind(auth.accountId, identity.providerId),
          this.env.CONTROL_DB.prepare(
            `INSERT INTO oauth_identities (
               oauth_link_id, account_id, provider_id, provider_subject_hash, provider_label, created_at_ms, updated_at_ms
             ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ).bind(
            randomGlobalId(),
            auth.accountId,
            identity.providerId,
            identity.subjectHash,
            identity.providerLabel,
            nowMs,
            nowMs,
          ),
        ]);
      } catch {
        return { ok: false, status: 409, error: "oauth_already_linked" };
      }
      return { ok: true, outcome: "linked", provider: slug };
    }

    // Mode 0: Login / Signup strictly by immutable (provider_id, provider_subject_hash) — ZERO email auto-linking!
    const linked = await this.env.CONTROL_DB.prepare(
      "SELECT account_id FROM oauth_identities WHERE provider_id = ? AND provider_subject_hash = ?",
    )
      .bind(identity.providerId, identity.subjectHash)
      .first();

    if (linked) {
      const accountId = Number(linked.account_id);
      const acctRow = await this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
      )
        .bind(accountId)
        .first();
      if (!acctRow) {
        return { ok: false, status: 403, error: "account_suspended" };
      }
      const browserKp = await generateCloudEd25519Keypair();
      const acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(accountId)));
      const enrolled = await acctStub.enrollCloudDevice({
        devicePubkey: browserKp.publicKey,
        deviceLabel: "Web Session",
        clientKind: "web",
        nowMs,
      });
      if (!enrolled.ok) return enrolled;

      const rawSessionToken = new Uint8Array(32);
      crypto.getRandomValues(rawSessionToken);
      const sessionTokenHash = await hashWebSessionToken(rawSessionToken);
      const sess = await acctStub.createCloudWebSession({
        approvedDeviceId: enrolled.deviceId,
        approvedCwtExpiresMs: enrolled.cwtExpiresMs,
        requesterCountry: params.country.slice(0, 8),
        requesterClient: params.clientSummary.slice(0, 48),
        tokenHash: sessionTokenHash,
      });
      if (!sess.ok) return sess;

      // Refresh display label best-effort
      await this.env.CONTROL_DB.prepare(
        "UPDATE oauth_identities SET provider_label = ?, updated_at_ms = ? WHERE account_id = ? AND provider_id = ?",
      )
        .bind(identity.providerLabel, nowMs, accountId, identity.providerId)
        .run();

      let cliApproved = false;
      let cliError: string | undefined;
      if (cliUserCode) {
        const appRes = await approveAuthSessionFlowForAccount(
          this.env,
          accountId,
          cliUserCode,
          nowMs,
        );
        if (appRes.ok) cliApproved = true;
        else cliError = appRes.error;
      }

      return {
        ok: true,
        outcome: "signed_in",
        accountId,
        handle: enrolled.handle,
        sessionCookieValue: `${accountId}.${bytesToBase64Url(rawSessionToken)}`,
        expiresAtMs: sess.expiresAtMs,
        maxAgeSec: sess.maxAgeSec,
        nextPath,
        cliApproved,
        ...(cliError ? { cliError } : {}),
      };
    }

    // Unlinked OAuth identity -> seal pending claim cookie and let user choose a fresh @handle!
    try {
      const claimCookieValue = await sealOAuthClaimCookie(
        {
          providerId: identity.providerId,
          subjectHashHex: bytesToHex(identity.subjectHash),
          providerLabel: identity.providerLabel,
          suggestedHandle: identity.suggestedHandle,
          nextPath,
          cliUserCode,
          expiresAtMs: nowMs + OAUTH_CLAIM_TTL_MS,
        },
        this.env.CLOUD_ACCOUNT_KEK,
        isDevFallbackKekAllowed(this.env),
      );
      return {
        ok: true,
        outcome: "needs_handle",
        provider: slug,
        providerLabel: identity.providerLabel,
        suggestedHandle: identity.suggestedHandle,
        claimCookieValue,
        claimMaxAgeSec: Math.floor(OAUTH_CLAIM_TTL_MS / 1000),
      };
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "oauth_crypto_unconfigured" };
      }
      throw err;
    }
  }

  async inspectOAuthClaimCookie(claimCookieValue: string): Promise<PortalOAuthClaimInspectResult> {
    const unsealed = await unsealOAuthClaimCookie(
      claimCookieValue,
      this.env.CLOUD_ACCOUNT_KEK,
      Date.now(),
      isDevFallbackKekAllowed(this.env),
    );
    if (!unsealed.ok) {
      return { ok: false, status: 400, error: "oauth_claim_expired" };
    }
    const slug = providerSlugFromId(unsealed.payload.providerId);
    if (!slug) return { ok: false, status: 400, error: "oauth_claim_expired" };
    return {
      ok: true,
      provider: slug,
      providerLabel: unsealed.payload.providerLabel,
      suggestedHandle: unsealed.payload.suggestedHandle,
      nextPath: unsealed.payload.nextPath,
      cliUserCode: unsealed.payload.cliUserCode,
    };
  }

  async completeOAuthSignup(params: {
    claimCookieValue: string;
    handle: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalOAuthClaimCompleteResult> {
    const nowMs = Date.now();
    const normIp = normalizeIpForRateLimit(params.clientIp);
    if (!allowPortalAuthRate(`poauthreg:${normIp}`, 12, 0.25, nowMs)) {
      return { ok: false, status: 429, error: "rate_limited" };
    }
    const unsealed = await unsealOAuthClaimCookie(
      params.claimCookieValue,
      this.env.CLOUD_ACCOUNT_KEK,
      nowMs,
      isDevFallbackKekAllowed(this.env),
    );
    if (!unsealed.ok) {
      return { ok: false, status: 400, error: "oauth_claim_expired" };
    }
    const claim = unsealed.payload;
    const subjectHash = hexToBytes(claim.subjectHashHex);
    if (!subjectHash || subjectHash.byteLength !== 32) {
      return { ok: false, status: 400, error: "oauth_claim_expired" };
    }

    const rawHandle = params.handle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(rawHandle);
    if (!hv.ok) {
      return { ok: false, status: 400, error: hv.reserved ? "handle_reserved" : "invalid_handle" };
    }
    const [hold, existingLink] = await Promise.all([
      this.env.CONTROL_DB.prepare("SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
      this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM oauth_identities WHERE provider_id = ? AND provider_subject_hash = ?",
      )
        .bind(claim.providerId, subjectHash)
        .first(),
    ]);
    if (hold && (Number(hold.expires_at_ms) === 0 || Number(hold.expires_at_ms) > nowMs)) {
      return { ok: false, status: 409, error: "handle_taken" };
    }
    if (existingLink) {
      return { ok: false, status: 409, error: "oauth_already_linked" };
    }

    const accountId = randomGlobalId();
    const rateRand = new Uint8Array(16);
    crypto.getRandomValues(rateRand);
    const [signupRateIpHash, rateMarkerHash, rateMarkerBindHash] = await Promise.all([
      sha256(enc.encode(`mpsignupip24h1:${normIp}`)),
      sha256(enc.encode(`mpsignuprate1:${accountId}:${bytesToBase64Url(rateRand)}`)),
      sha256(enc.encode("mpsignuprate_marker1")),
    ]);
    const rateIns = await this.env.CONTROL_DB.prepare(
      `INSERT INTO web_passkey_challenges
         (challenge_hash, browser_binding_hash, ip_prefix_hash, purpose, account_id, created_at_ms, expires_at_ms)
       SELECT ?, ?, ?, 1, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM web_passkey_challenges WHERE ip_prefix_hash = ? AND expires_at_ms > ?) < ?`,
    )
      .bind(
        rateMarkerHash,
        rateMarkerBindHash,
        signupRateIpHash,
        accountId,
        nowMs,
        nowMs + SIGNUP_RATE_WINDOW_MS,
        signupRateIpHash,
        nowMs,
        MAX_SIGNUPS_PER_IP_24H,
      )
      .run();
    if ((rateIns.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 429, error: "signup_rate_limited" };
    }

    const [rootKp, browserKp] = await Promise.all([
      generateCloudEd25519Keypair(),
      generateCloudEd25519Keypair(),
    ]);
    try {
      await this.env.CONTROL_DB.batch([
        this.env.CONTROL_DB.prepare(
          `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
           VALUES (?, ?, ?, ?, 0, ?, ?)`,
        ).bind(accountId, rawHandle, hv.normalized, rootKp.publicKey, nowMs, nowMs),
        this.env.CONTROL_DB.prepare(
          `INSERT INTO oauth_identities (
             oauth_link_id, account_id, provider_id, provider_subject_hash, provider_label, created_at_ms, updated_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          randomGlobalId(),
          accountId,
          claim.providerId,
          subjectHash,
          claim.providerLabel,
          nowMs,
          nowMs,
        ),
      ]);
    } catch {
      await this.env.CONTROL_DB.prepare(
        "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
      )
        .bind(rateMarkerHash)
        .run();
      return { ok: false, status: 409, error: "handle_taken" };
    }

    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(accountId)),
      doCreationOptions(this.env),
    );
    const created = await acctStub.initCloudAccount({
      accountId,
      handle: rawHandle,
      rootPubkey: rootKp.publicKey,
      rootSeed32: rootKp.seed32,
      devicePubkey: browserKp.publicKey,
      deviceLabel: "Web Session",
      clientKind: "web",
      nowMs,
    });
    if (!created.ok) {
      await this.env.CONTROL_DB.batch([
        this.env.CONTROL_DB.prepare("DELETE FROM oauth_identities WHERE account_id = ?").bind(
          accountId,
        ),
        this.env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?").bind(
          accountId,
        ),
        this.env.CONTROL_DB.prepare(
          "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
        ).bind(rateMarkerHash),
      ]);
      return { ok: false, status: created.status, error: created.error };
    }

    const rawSessionToken = new Uint8Array(32);
    crypto.getRandomValues(rawSessionToken);
    const sessionTokenHash = await hashWebSessionToken(rawSessionToken);
    const sess = await acctStub.createCloudWebSession({
      approvedDeviceId: created.deviceId,
      approvedCwtExpiresMs: created.cwtExpiresMs,
      requesterCountry: params.country.slice(0, 8),
      requesterClient: params.clientSummary.slice(0, 48),
      tokenHash: sessionTokenHash,
    });
    if (!sess.ok) return sess;

    let cliApproved = false;
    let cliError: string | undefined;
    if (claim.cliUserCode) {
      const appRes = await approveAuthSessionFlowForAccount(
        this.env,
        accountId,
        claim.cliUserCode,
        nowMs,
      );
      if (appRes.ok) cliApproved = true;
      else cliError = appRes.error;
    }

    return {
      ok: true,
      accountId,
      handle: created.handle,
      sessionCookieValue: `${accountId}.${bytesToBase64Url(rawSessionToken)}`,
      expiresAtMs: sess.expiresAtMs,
      maxAgeSec: sess.maxAgeSec,
      nextPath: claim.nextPath,
      cliApproved,
      ...(cliError ? { cliError } : {}),
    };
  }

  async unlinkOAuthProvider(params: {
    sessionCookieValue: string;
    provider: string;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    const auth = await this.#authenticatePortalMutation(
      params.sessionCookieValue,
      params.clientIp,
      "poauthun",
    );
    if (!auth.ok) return auth;
    const slug = parseOAuthProviderSlug(params.provider);
    if (!slug) return { ok: false, status: 400, error: "unknown_provider" };
    const providerId = OAUTH_PROVIDER_IDS[slug];

    // Lockout protection: ensure at least 1 other sign-in method (Passkey, recovery email, or another OAuth provider) remains!
    const [snap, emailRow, oauthRows] = await Promise.all([
      auth.acctStub.getWebPortalSnapshot({ tokenHash: auth.tokenHash }),
      this.env.CONTROL_DB.prepare(
        "SELECT 1 AS ok FROM cloud_account_emails WHERE account_id = ? LIMIT 1",
      )
        .bind(auth.accountId)
        .first(),
      this.env.CONTROL_DB.prepare("SELECT provider_id FROM oauth_identities WHERE account_id = ?")
        .bind(auth.accountId)
        .all(),
    ]);
    if (!snap.ok) return snap;
    const otherOAuthCount = (oauthRows.results ?? []).filter(
      (r) => Number(r.provider_id) !== providerId,
    ).length;
    const hasOtherAuth = snap.passkeys.length > 0 || Boolean(emailRow) || otherOAuthCount > 0;
    if (!hasOtherAuth) {
      return { ok: false, status: 409, error: "last_login_method" };
    }

    await this.env.CONTROL_DB.prepare(
      "DELETE FROM oauth_identities WHERE account_id = ? AND provider_id = ?",
    )
      .bind(auth.accountId, providerId)
      .run();
    return { ok: true };
  }

  async consumeRoomHandoffNonce(
    accountId: number,
    nonceB64u: string,
    expiresAtMs: number,
  ): Promise<{ ok: true } | { ok: false; error?: string }> {
    if (!isValidSafeId(accountId) || !nonceB64u || !Number.isSafeInteger(expiresAtMs)) {
      return { ok: false, error: "invalid_handoff_nonce" };
    }
    if (!(await accountExistsInD1(this.env, accountId))) {
      return { ok: false, error: "not_found" };
    }
    const acctStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(accountId)),
      doCreationOptions(this.env),
    );
    return acctStub.consumeRoomHandoffNonce(nonceB64u, expiresAtMs, Date.now());
  }
}

async function queryLiveStats(
  env: Env,
  nowMs: number,
): Promise<{ ok: boolean; online: number; activeRooms: number; updatedAtMs: number }> {
  try {
    const [acctRow, roomRow] = await Promise.all([
      env.CONTROL_DB.prepare(
        "SELECT COUNT(*) AS c FROM online_accounts WHERE expires_at_ms > ?",
      )
        .bind(nowMs)
        .first<{ c: number }>(),
      env.CONTROL_DB.prepare(
        "SELECT COALESCE(SUM(guest_count), 0) AS guests, COUNT(*) AS rooms FROM online_rooms WHERE expires_at_ms > ? AND (guest_count > 0 OR member_count > 0)",
      )
        .bind(nowMs)
        .first<{ guests: number; rooms: number }>(),
    ]);
    const onlineAccounts = Math.max(0, Number(acctRow?.c ?? 0));
    const onlineGuests = Math.max(0, Number(roomRow?.guests ?? 0));
    const activeRooms = Math.max(0, Number(roomRow?.rooms ?? 0));
    return {
      ok: true,
      online: onlineAccounts + onlineGuests,
      activeRooms,
      updatedAtMs: nowMs,
    };
  } catch {
    return { ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs };
  }
}

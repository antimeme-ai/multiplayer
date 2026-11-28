/**
 * Multiplayer Room Protocol v2 (`mp2`) REST handlers, Non-Device-Bound Cloud Auth
 * (`/v1/auth/session/*`, `/v1/auth/email/*`, `/v1/devices/me/renew`), and Browser
 * Live Party Front Door helpers (`/@:handle`, `/p/:code`, `/v1/rooms/guest-join`).
 */

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  hashPartyInviteSecret,
  isValidSafeId,
  parseDecimalSafeId,
  randomGlobalId,
  sha256,
  toUint8Array,
} from "./binary";
import {
  generateCloudEd25519Keypair,
  generateRoomCode,
  GUEST_TOKEN_TTL_MS,
  hashAuthFlowPollToken,
  hashCloudSessionSecret,
  hashEmailMagicCode,
  hashEmailNormalized,
  isDevFallbackKekAllowed,
  makeDefaultMp2Endpoint,
  MissingCryptoSecretError,
  normalizeRoomCode,
  parseCloudSessionToken,
  parseFragmentInviteUrl,
  sanitizeClientKind,
  sanitizeGuestDisplayName,
  sanitizePrintableText,
  sealAuthFlowSessionToken,
  signGuestRoomToken,
  unsealAuthFlowSessionToken,
  verifyGuestRoomToken,
} from "./cloud_crypto";
import { evaluateAccountAccessToOrgParty } from "./org_policy";
import type {
  PortalAccountEmailVerifyResult,
  PortalApproveCliFlowResult,
  PortalAuthFlowInspectResult,
  PortalEmailStartResult,
  PortalGuestJoinResult,
  PortalPublicRoomResult,
} from "./portal_types";
import type { AuthResult, Env } from "./types";
import { wasmValidateHandle, wasmValidatePubkeyStrict } from "./wasm_bridge";

const enc = new TextEncoder();
const AUTH_FLOW_TTL_MS = 10 * 60 * 1000;
const AUTH_FLOW_COLLECTED_RETRY_MS = 60 * 1000;
const EMAIL_MAGIC_TTL_MS = 10 * 60 * 1000;
const EMAIL_MAGIC_COOLDOWN_MS = 30 * 1000;
const MAX_EMAIL_MAGIC_ATTEMPTS = 5;
const MAX_SIGNUPS_PER_IP_24H = 5;
const SIGNUP_RATE_WINDOW_MS = 24 * 60 * 60 * 1000;
const PRINTABLE_ASCII_EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const MAX_LED_PARTIES = 6;
const CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function normalizeIpPrefix(rawIp: string): string {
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

export interface RoomAuthContext {
  accountId: number;
  deviceId: number;
  handle?: string;
  clientKind?: string;
  isCloudSession: boolean;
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

function publicSiteUrl(env: Env): string {
  return (env.PUBLIC_SITE_URL || "https://multiplayer.tech").replace(/\/+$/, "");
}

function apiBaseUrl(env: Env): string {
  const auth = env.EXPECTED_AUTHORITY || "api.multiplayer.tech";
  return auth.startsWith("http") ? auth.replace(/\/+$/, "") : `https://${auth}`;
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

export function normalizeUserCode8(raw: string): string | null {
  if (raw.length > 32) return null;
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
  if (stripped.length !== 8 || !/^[0-9A-HJKMNP-TV-Z]{8}$/.test(stripped)) return null;
  return stripped;
}

function formatUserCode8(canonical: string): string {
  return `${canonical.slice(0, 4)}-${canonical.slice(4)}`;
}

async function hashIpPrefix(rawIp: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpauthflowip1:${rawIp.trim().toLowerCase()}`));
}

export function extractBearerToken(request: Request): string | null {
  const authz = request.headers.get("authorization");
  if (!authz) return null;
  const m = authz.match(/^Bearer\s+(\S+)$/i);
  return m ? m[1]! : null;
}

export async function authenticateCloudBearerToken(
  token: string,
  env: Env,
  nowMs: number,
): Promise<
  | { ok: true; auth: AuthResult & { handle: string; clientKind: string; deviceLabel: string } }
  | { ok: false; status: number; error: string }
> {
  const parsed = parseCloudSessionToken(token);
  if (!parsed) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const exists = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
  )
    .bind(parsed.accountId)
    .first();
  if (!exists) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const tokenHash = await hashCloudSessionSecret(parsed.rawSecret);
  const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(parsed.accountId)));
  const res = await acctStub.authenticateCloudSession({ tokenHash, nowMs });
  if (!res.ok) return res;
  return {
    ok: true,
    auth: {
      ok: true,
      accountId: res.accountId,
      deviceId: res.deviceId,
      deviceGen: res.deviceGen,
      isRoot: false,
      isCloudSession: true,
      nonce: "",
      retainUntilMs: nowMs,
      handle: res.handle,
      clientKind: res.clientKind,
      deviceLabel: res.deviceLabel,
    },
  };
}

// ---------------------------------------------------------------------------
// Cloud Auth: Browser-First CLI Login & Email Magic Code
// ---------------------------------------------------------------------------

export async function handleAuthSessionStart(
  env: Env,
  body: Uint8Array,
  clientIp: string,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj || typeof obj.device_pubkey_b64 !== "string") {
    return jsonResp(400, { error: "invalid_json" });
  }
  const devPk = base64ToBytes(obj.device_pubkey_b64);
  if (!devPk || !wasmValidatePubkeyStrict(devPk)) {
    return jsonResp(400, { error: "invalid_device_pubkey" });
  }
  const deviceLabel = sanitizePrintableText(obj.device_label ?? "", 64) || "CLI Device";
  const clientKind = sanitizeClientKind(obj.client);

  // Prune expired flows lazily
  await env.CONTROL_DB.prepare("DELETE FROM auth_session_flows WHERE expires_at_ms <= ?")
    .bind(nowMs)
    .run();

  const ipHash = await hashIpPrefix(clientIp);
  const flowRand = new Uint8Array(16);
  const pollRand = new Uint8Array(32);
  const codeRand = new Uint8Array(5);
  crypto.getRandomValues(flowRand);
  crypto.getRandomValues(pollRand);
  crypto.getRandomValues(codeRand);

  const flowId = `mpaf_${bytesToBase64Url(flowRand)}`;
  const pollToken = `mpas1_${bytesToBase64Url(pollRand)}`;
  const pollHash = await hashAuthFlowPollToken(pollToken);
  const { canonical, formatted } = encodeCrockford8(codeRand);
  const expiresAtMs = nowMs + AUTH_FLOW_TTL_MS;

  await env.CONTROL_DB.prepare(
    `INSERT INTO auth_session_flows (
       flow_id, poll_token_hash, user_code_norm, device_pubkey, device_label,
       client_kind, status, ip_prefix_hash, created_at_ms, expires_at_ms
     ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
  )
    .bind(
      flowId,
      pollHash,
      canonical,
      devPk,
      deviceLabel,
      clientKind,
      ipHash,
      nowMs,
      expiresAtMs,
    )
    .run();

  return jsonResp(200, {
    flow_id: flowId,
    poll_token: pollToken,
    user_code: formatted,
    verify_url: `${publicSiteUrl(env)}/login?code=${formatted}`,
    expires_at_ms: expiresAtMs,
  });
}

export async function handleAuthSessionPoll(
  env: Env,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (
    !obj ||
    typeof obj.flow_id !== "string" ||
    typeof obj.poll_token !== "string" ||
    obj.flow_id.length < 8 ||
    obj.flow_id.length > 64 ||
    obj.poll_token.length < 16 ||
    obj.poll_token.length > 128
  ) {
    return jsonResp(400, { error: "invalid_json" });
  }

  const pollHash = await hashAuthFlowPollToken(obj.poll_token);
  const row = await env.CONTROL_DB.prepare(
    `SELECT flow_id, status, account_id, handle, device_id, root_pubkey,
            device_cwt, cwt_expires_ms, session_token, expires_at_ms
     FROM auth_session_flows
     WHERE flow_id = ? AND poll_token_hash = ? AND expires_at_ms > ?`,
  )
    .bind(obj.flow_id, pollHash, nowMs)
    .first();

  if (!row) {
    return jsonResp(404, { error: "invalid_or_expired_flow" });
  }

  const status = Number(row.status);
  if (status === 0) {
    return jsonResp(200, {
      status: "pending",
      expires_at_ms: Number(row.expires_at_ms),
    });
  }

  let unsealedSessionToken: string | null;
  try {
    unsealedSessionToken = await unsealAuthFlowSessionToken(
      String(row.session_token ?? ""),
      obj.flow_id,
      env.CLOUD_ACCOUNT_KEK,
      isDevFallbackKekAllowed(env),
    );
  } catch (err) {
    if (err instanceof MissingCryptoSecretError) {
      return jsonResp(503, { error: "cloud_crypto_unconfigured" });
    }
    throw err;
  }
  if (!unsealedSessionToken) {
    return jsonResp(500, { error: "session_token_invalid" });
  }

  if (status === 1) {
    const retryExp = Math.min(Number(row.expires_at_ms), nowMs + AUTH_FLOW_COLLECTED_RETRY_MS);
    await env.CONTROL_DB.prepare(
      "UPDATE auth_session_flows SET status = 2, expires_at_ms = ? WHERE flow_id = ? AND status = 1",
    )
      .bind(retryExp, obj.flow_id)
      .run();
  }

  return jsonResp(200, {
    status: "approved",
    account_id: Number(row.account_id),
    handle: String(row.handle),
    device_id: Number(row.device_id),
    root_pubkey_b64: bytesToBase64(toUint8Array(row.root_pubkey)),
    device_cwt_b64: bytesToBase64(toUint8Array(row.device_cwt)),
    cwt_expires_ms: Number(row.cwt_expires_ms),
    session_token: unsealedSessionToken,
  });
}

export async function inspectAuthSessionFlow(
  env: Env,
  rawCode: string,
  nowMs: number,
): Promise<PortalAuthFlowInspectResult> {
  const canonical = normalizeUserCode8(rawCode);
  if (!canonical) {
    return { found: false, userCode: "", clientKind: "", deviceLabel: "", expiresAtMs: 0 };
  }
  const row = await env.CONTROL_DB.prepare(
    `SELECT user_code_norm, client_kind, device_label, expires_at_ms
     FROM auth_session_flows
     WHERE user_code_norm = ? AND status = 0 AND expires_at_ms > ?`,
  )
    .bind(canonical, nowMs)
    .first();
  if (!row) {
    return { found: false, userCode: formatUserCode8(canonical), clientKind: "", deviceLabel: "", expiresAtMs: 0 };
  }
  return {
    found: true,
    userCode: formatUserCode8(String(row.user_code_norm)),
    clientKind: String(row.client_kind || "blackbird"),
    deviceLabel: String(row.device_label || ""),
    expiresAtMs: Number(row.expires_at_ms),
  };
}

export async function approveAuthSessionFlowForAccount(
  env: Env,
  accountId: number,
  rawUserCode: string,
  nowMs: number,
): Promise<PortalApproveCliFlowResult> {
  const canonical = normalizeUserCode8(rawUserCode);
  if (!canonical) {
    return { ok: false, status: 400, error: "invalid_user_code" };
  }
  const flow = await env.CONTROL_DB.prepare(
    `SELECT flow_id, device_pubkey, device_label, client_kind
     FROM auth_session_flows
     WHERE user_code_norm = ? AND status = 0 AND expires_at_ms > ?`,
  )
    .bind(canonical, nowMs)
    .first();
  if (!flow) {
    return { ok: false, status: 404, error: "invalid_or_expired_code" };
  }

  const devPk = toUint8Array(flow.device_pubkey);
  const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
  const enrolled = await acctStub.enrollCloudDevice({
    devicePubkey: devPk,
    deviceLabel: String(flow.device_label || "CLI Device"),
    clientKind: String(flow.client_kind || "blackbird"),
    nowMs,
  });
  if (!enrolled.ok) {
    return enrolled;
  }

  let sealedSessionToken: string;
  try {
    sealedSessionToken = await sealAuthFlowSessionToken(
      enrolled.sessionToken,
      String(flow.flow_id),
      env.CLOUD_ACCOUNT_KEK,
      isDevFallbackKekAllowed(env),
    );
  } catch (err) {
    if (err instanceof MissingCryptoSecretError) {
      return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
    }
    throw err;
  }

  const upd = await env.CONTROL_DB.prepare(
    `UPDATE auth_session_flows
     SET status = 1,
         account_id = ?,
         handle = ?,
         device_id = ?,
         root_pubkey = ?,
         device_cwt = ?,
         cwt_expires_ms = ?,
         session_token = ?
     WHERE flow_id = ? AND status = 0 AND expires_at_ms > ?`,
  )
    .bind(
      enrolled.accountId,
      enrolled.handle,
      enrolled.deviceId,
      enrolled.rootPubkey,
      enrolled.deviceCwt,
      enrolled.cwtExpiresMs,
      sealedSessionToken,
      String(flow.flow_id),
      nowMs,
    )
    .run();

  if ((upd.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "flow_already_approved" };
  }
  return { ok: true, handle: enrolled.handle, deviceId: enrolled.deviceId };
}

export function isEmailLoginConfigured(env: Env): boolean {
  return Boolean((env.RESEND_API_KEY ?? "").trim() || env.ALLOW_TEST_EMAIL_CODE === "1");
}

/**
 * Masks an email address for display in `/account/` without ever exposing the raw email.
 * Example: `alice@example.com` -> `a***@example.com`.
 */
export function maskRecoveryEmail(emailNorm: string): string {
  const at = emailNorm.indexOf("@");
  if (at <= 0 || at >= emailNorm.length - 1) return "***";
  const local = emailNorm.slice(0, at);
  const domain = emailNorm.slice(at + 1);
  if (local.length <= 1) return `*@${domain}`;
  return `${local[0]}***@${domain}`;
}

export async function startEmailMagicCode(
  env: Env,
  rawEmail: string,
  nowMs: number,
  subjectPrefix = "Your multiplayer.tech sign-in code",
): Promise<PortalEmailStartResult> {
  const emailNorm = rawEmail.trim().toLowerCase();
  if (
    emailNorm.length < 5 ||
    emailNorm.length > 254 ||
    !PRINTABLE_ASCII_EMAIL_RE.test(emailNorm)
  ) {
    return { ok: false, status: 400, error: "invalid_email" };
  }

  const resendKey = (env.RESEND_API_KEY ?? "").trim();
  const allowTestWithoutProvider = env.ALLOW_TEST_EMAIL_CODE === "1";
  if (!resendKey && !allowTestWithoutProvider) {
    return {
      ok: false,
      status: 503,
      error: "email_provider_unconfigured",
      message:
        "Email login is not configured on this server. Use a Passkey to create an account or sign in.",
    };
  }

  const emailHash = await hashEmailNormalized(emailNorm);
  const existingCode = await env.CONTROL_DB.prepare(
    "SELECT created_at_ms FROM email_magic_codes WHERE email_hash = ?",
  )
    .bind(emailHash)
    .first();
  if (existingCode) {
    const elapsedMs = nowMs - Number(existingCode.created_at_ms);
    if (elapsedMs >= 0 && elapsedMs < EMAIL_MAGIC_COOLDOWN_MS) {
      const retryAfterSec = Math.max(1, Math.ceil((EMAIL_MAGIC_COOLDOWN_MS - elapsedMs) / 1000));
      return {
        ok: false,
        status: 429,
        error: "email_cooldown_active",
        retryAfterSec,
      };
    }
  }

  const rand = new Uint32Array(1);
  crypto.getRandomValues(rand);
  const code = String(rand[0]! % 1_000_000).padStart(6, "0");
  const codeHash = await hashEmailMagicCode(emailNorm, code);
  const expiresAtMs = nowMs + EMAIL_MAGIC_TTL_MS;

  await env.CONTROL_DB.prepare(
    `INSERT INTO email_magic_codes (email_hash, code_hash, attempts, created_at_ms, expires_at_ms)
     VALUES (?, ?, 0, ?, ?)
     ON CONFLICT(email_hash) DO UPDATE SET
       code_hash = excluded.code_hash,
       attempts = 0,
       created_at_ms = excluded.created_at_ms,
       expires_at_ms = excluded.expires_at_ms`,
  )
    .bind(emailHash, codeHash, nowMs, expiresAtMs)
    .run();

  if (resendKey) {
    const fromAddr =
      (env.RESEND_FROM ?? "").trim() || "multiplayer.tech <login@mail.multiplayer.tech>";
    try {
      const resp = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          authorization: `Bearer ${resendKey}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          from: fromAddr,
          to: [emailNorm],
          subject: `${subjectPrefix}: ${code}`,
          text: `Your 6-digit multiplayer.tech verification code is: ${code}\n\nThis code expires in 10 minutes. If you did not request this, you can safely ignore this email.`,
        }),
        signal: AbortSignal.timeout(8_000),
      });
      if (!resp.ok) {
        await env.CONTROL_DB.prepare("DELETE FROM email_magic_codes WHERE email_hash = ?")
          .bind(emailHash)
          .run();
        return {
          ok: false,
          status: 502,
          error: "email_delivery_failed",
          message:
            "Could not deliver verification email right now. Please try Passkey sign-in or retry shortly.",
        };
      }
    } catch {
      await env.CONTROL_DB.prepare("DELETE FROM email_magic_codes WHERE email_hash = ?")
        .bind(emailHash)
        .run();
      return {
        ok: false,
        status: 502,
        error: "email_delivery_failed",
        message:
          "Could not deliver verification email right now. Please try Passkey sign-in or retry shortly.",
      };
    }
  }

  return { ok: true, sent: true, expiresAtMs };
}

export async function consumeEmailMagicCodeAtomically(
  env: Env,
  emailHash: Uint8Array,
  codeHash: Uint8Array,
  nowMs: number,
): Promise<boolean> {
  const deleted = await env.CONTROL_DB.prepare(
    `DELETE FROM email_magic_codes
     WHERE email_hash = ? AND code_hash = ? AND expires_at_ms > ?
     RETURNING email_hash`,
  )
    .bind(emailHash, codeHash, nowMs)
    .first();
  return deleted !== null;
}

export async function verifyEmailMagicCodeOnly(
  env: Env,
  rawEmail: string,
  rawCode: string,
  nowMs: number,
): Promise<
  | { ok: true; emailNorm: string; emailHash: Uint8Array; codeHash: Uint8Array }
  | { ok: false; status: number; error: string }
> {
  const emailNorm = rawEmail.trim().toLowerCase();
  const code = rawCode.trim();
  if (
    emailNorm.length < 5 ||
    emailNorm.length > 254 ||
    !PRINTABLE_ASCII_EMAIL_RE.test(emailNorm) ||
    code.length < 4 ||
    code.length > 16
  ) {
    return { ok: false, status: 400, error: "invalid_credentials" };
  }

  const [emailHash, codeHash] = await Promise.all([
    hashEmailNormalized(emailNorm),
    hashEmailMagicCode(emailNorm, code),
  ]);

  // P1-2: Atomic attempt budget claim prevents concurrent brute-force past MAX_EMAIL_MAGIC_ATTEMPTS!
  const claimed = await env.CONTROL_DB.prepare(
    `UPDATE email_magic_codes
     SET attempts = attempts + 1
     WHERE email_hash = ? AND expires_at_ms > ? AND attempts < ?
     RETURNING code_hash`,
  )
    .bind(emailHash, nowMs, MAX_EMAIL_MAGIC_ATTEMPTS)
    .first();
  if (!claimed) {
    const existing = await env.CONTROL_DB.prepare(
      "SELECT attempts, expires_at_ms FROM email_magic_codes WHERE email_hash = ?",
    )
      .bind(emailHash)
      .first();
    if (
      existing &&
      Number(existing.expires_at_ms) > nowMs &&
      Number(existing.attempts) >= MAX_EMAIL_MAGIC_ATTEMPTS
    ) {
      return { ok: false, status: 429, error: "too_many_attempts" };
    }
    return { ok: false, status: 401, error: "invalid_or_expired_code" };
  }
  const storedHash = toUint8Array(claimed.code_hash);
  let diff = storedHash.byteLength ^ codeHash.byteLength;
  for (let i = 0; i < Math.min(storedHash.byteLength, codeHash.byteLength); i++) {
    diff |= (storedHash[i] ?? 0) ^ (codeHash[i] ?? 0);
  }
  if (diff !== 0) {
    return { ok: false, status: 401, error: "invalid_or_expired_code" };
  }

  return { ok: true, emailNorm, emailHash, codeHash };
}

export async function linkAccountRecoveryEmail(
  env: Env,
  accountId: number,
  rawEmail: string,
  rawCode: string,
  nowMs: number,
): Promise<PortalAccountEmailVerifyResult> {
  const verified = await verifyEmailMagicCodeOnly(env, rawEmail, rawCode, nowMs);
  if (!verified.ok) return verified;
  const { emailNorm, emailHash, codeHash } = verified;

  const existing = await env.CONTROL_DB.prepare(
    "SELECT account_id FROM cloud_account_emails WHERE email_hash = ?",
  )
    .bind(emailHash)
    .first();
  if (existing && Number(existing.account_id) !== accountId) {
    return { ok: false, status: 409, error: "email_already_in_use" };
  }

  // Atomic single-use consumption BEFORE mutating cloud_account_emails
  const consumed = await consumeEmailMagicCodeAtomically(env, emailHash, codeHash, nowMs);
  if (!consumed) {
    return { ok: false, status: 401, error: "invalid_or_expired_code" };
  }

  if (!existing) {
    // Strict INSERT (no ON CONFLICT clause) inside an atomic D1 batch:
    // if another account concurrently claims email_hash, SQLite throws UNIQUE
    // constraint failed and atomically rolls back the DELETE of any prior email!
    try {
      await env.CONTROL_DB.batch([
        env.CONTROL_DB.prepare(
          "DELETE FROM cloud_account_emails WHERE account_id = ? AND email_hash != ?",
        ).bind(accountId, emailHash),
        env.CONTROL_DB.prepare(
          `INSERT INTO cloud_account_emails (email_hash, account_id, created_at_ms)
           VALUES (?, ?, ?)`,
        ).bind(emailHash, accountId, nowMs),
      ]);
    } catch {
      return { ok: false, status: 409, error: "email_already_in_use" };
    }
  }

  const maskedEmail = maskRecoveryEmail(emailNorm);
  const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
  await acctStub.setRecoveryEmailMasked(maskedEmail);
  return { ok: true, maskedEmail };
}

export async function handleAuthEmailStart(
  env: Env,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj || typeof obj.email !== "string") {
    return jsonResp(400, { error: "invalid_json" });
  }
  const res = await startEmailMagicCode(env, obj.email, nowMs);
  if (!res.ok) {
    const extraHeaders = res.retryAfterSec
      ? { "retry-after": String(res.retryAfterSec) }
      : undefined;
    return jsonResp(
      res.status,
      {
        error: res.error,
        ...(res.retryAfterSec ? { retry_after_sec: res.retryAfterSec } : {}),
        ...(res.message ? { message: res.message } : {}),
      },
      extraHeaders,
    );
  }
  return jsonResp(200, { sent: true, expires_at_ms: res.expiresAtMs });
}

export async function handleAuthEmailVerify(
  env: Env,
  body: Uint8Array,
  nowMs: number,
  clientIp = "local",
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj || typeof obj.email !== "string" || typeof obj.code !== "string") {
    return jsonResp(400, { error: "invalid_json" });
  }
  const verified = await verifyEmailMagicCodeOnly(env, obj.email, obj.code, nowMs);
  if (!verified.ok) {
    return jsonResp(verified.status, { error: verified.error });
  }
  const { emailNorm, emailHash, codeHash } = verified;

  // Check if this email already has a cloud account
  const existingEmail = await env.CONTROL_DB.prepare(
    "SELECT account_id FROM cloud_account_emails WHERE email_hash = ?",
  )
    .bind(emailHash)
    .first();

  let accountId: number;
  let handle: string;
  let deviceId: number;
  let sessionToken: string;

  if (existingEmail) {
    accountId = Number(existingEmail.account_id);
    const acctRow = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
    )
      .bind(accountId)
      .first();
    if (!acctRow) {
      return jsonResp(403, { error: "account_suspended" });
    }
    const consumed = await consumeEmailMagicCodeAtomically(env, emailHash, codeHash, nowMs);
    if (!consumed) {
      return jsonResp(401, { error: "invalid_or_expired_code" });
    }
    const browserKp = await generateCloudEd25519Keypair();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
    const enrolled = await acctStub.enrollCloudDevice({
      devicePubkey: browserKp.publicKey,
      deviceLabel: "Web Session",
      clientKind: "web",
      nowMs,
    });
    if (!enrolled.ok) {
      return jsonResp(enrolled.status, { error: enrolled.error });
    }
    handle = enrolled.handle;
    deviceId = enrolled.deviceId;
    sessionToken = enrolled.sessionToken;
  } else {
    // New cloud account signup requires handle claim
    const rawHandle = typeof obj.handle === "string" ? obj.handle.trim().replace(/^@+/, "") : "";
    if (!rawHandle) {
      return jsonResp(200, { status: "needs_handle" });
    }
    const hv = wasmValidateHandle(rawHandle);
    if (!hv.ok) {
      return jsonResp(400, { error: hv.reserved ? "handle_reserved" : "invalid_handle" });
    }
    const [hold, existingHandle] = await Promise.all([
      env.CONTROL_DB.prepare("SELECT expires_at_ms FROM handle_holds WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
      env.CONTROL_DB.prepare("SELECT 1 AS ok FROM accounts_index WHERE handle_norm = ?")
        .bind(hv.normalized)
        .first(),
    ]);
    if (hold && (Number(hold.expires_at_ms) === 0 || Number(hold.expires_at_ms) > nowMs)) {
      return jsonResp(409, { error: "handle_unavailable" });
    }
    if (existingHandle) {
      return jsonResp(409, { error: "handle_taken" });
    }

    accountId = randomGlobalId();
    const normIp = normalizeIpPrefix(clientIp);
    const rateRand = new Uint8Array(16);
    crypto.getRandomValues(rateRand);
    const [signupRateIpHash, rateMarkerHash, rateMarkerBindHash] = await Promise.all([
      sha256(enc.encode(`mpsignupip24h1:${normIp}`)),
      sha256(enc.encode(`mpsignuprate1:${accountId}:${bytesToBase64Url(rateRand)}`)),
      sha256(enc.encode("mpsignuprate_marker1")),
    ]);
    const rateIns = await env.CONTROL_DB.prepare(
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
      return jsonResp(429, { error: "signup_rate_limited" });
    }

    const consumed = await consumeEmailMagicCodeAtomically(env, emailHash, codeHash, nowMs);
    if (!consumed) {
      await env.CONTROL_DB.prepare(
        "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
      )
        .bind(rateMarkerHash)
        .run();
      return jsonResp(401, { error: "invalid_or_expired_code" });
    }

    const rootKp = await generateCloudEd25519Keypair();
    const browserKp = await generateCloudEd25519Keypair();

    try {
      await env.CONTROL_DB.batch([
        env.CONTROL_DB.prepare(
          `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
           VALUES (?, ?, ?, ?, 0, ?, ?)`,
        ).bind(accountId, rawHandle, hv.normalized, rootKp.publicKey, nowMs, nowMs),
        env.CONTROL_DB.prepare(
          `INSERT INTO cloud_account_emails (email_hash, account_id, created_at_ms)
           VALUES (?, ?, ?)`,
        ).bind(emailHash, accountId, nowMs),
      ]);
    } catch {
      await env.CONTROL_DB.prepare(
        "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
      )
        .bind(rateMarkerHash)
        .run();
      return jsonResp(409, { error: "handle_taken" });
    }

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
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
      await env.CONTROL_DB.batch([
        env.CONTROL_DB.prepare("DELETE FROM cloud_account_emails WHERE account_id = ?").bind(
          accountId,
        ),
        env.CONTROL_DB.prepare("DELETE FROM accounts_index WHERE account_id = ?").bind(accountId),
        env.CONTROL_DB.prepare(
          "DELETE FROM web_passkey_challenges WHERE challenge_hash = ?",
        ).bind(rateMarkerHash),
      ]);
      return jsonResp(created.status, { error: created.error });
    }
    await acctStub.setRecoveryEmailMasked(maskRecoveryEmail(emailNorm));
    handle = created.handle;
    deviceId = created.deviceId;
    sessionToken = created.sessionToken;
  }

  let cliApproved = false;
  if (typeof obj.user_code === "string" && obj.user_code.trim().length > 0) {
    const appRes = await approveAuthSessionFlowForAccount(env, accountId, obj.user_code, nowMs);
    if (!appRes.ok) {
      return jsonResp(appRes.status, { error: appRes.error });
    }
    cliApproved = true;
  }

  return jsonResp(200, {
    status: "signed_in",
    account_id: accountId,
    handle,
    device_id: deviceId,
    session_token: sessionToken,
    cli_approved: cliApproved,
  });
}

// ---------------------------------------------------------------------------
// Room Helpers & Username-Only REST Endpoints (`/v1/rooms/*`, `/v1/friends/live`)
// ---------------------------------------------------------------------------

async function allocateUniqueRoomCode(env: Env): Promise<string> {
  for (let i = 0; i < 12; i++) {
    const code = generateRoomCode();
    const row = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM room_directory WHERE room_code = ? AND state = 0",
    )
      .bind(code)
      .first();
    if (!row) return code;
  }
  return generateRoomCode();
}

export async function createMp2RoomForCaller(params: {
  env: Env;
  accountId: number;
  deviceId: number;
  handle: string;
  client: "blackbird" | "outpost" | "web";
  agentName: string;
  partyName: string;
  partyKind?: 0 | 1;
  e2eeMode?: 0 | 1;
  nowMs: number;
}): Promise<
  | {
      ok: true;
      partyId: number;
      roomCode: string;
      partyName: string;
      partyKind: 0 | 1;
      e2eeMode: number;
      partyDsPubkey?: Uint8Array;
    }
  | { ok: false; status: number; error: string }
> {
  const { env, accountId, deviceId, handle, client, agentName, nowMs } = params;
  const e2eeMode: 0 | 1 = params.e2eeMode === 1 ? 1 : 0;
  const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
  const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
  const devInfo = await selfAcctStub.getDeviceForRoom(deviceId, nowMs);
  if (!devInfo.ok) return { ok: false, status: 403, error: devInfo.error };

  const partyId = randomGlobalId();
  const opId = `create:${accountId}:${partyId}`;
  const slot = await selfAcctStub.reservePartySlot({ opId, partyId, partyKind, nowMs });
  if (!slot.ok) {
    return { ok: false, status: slot.status, error: slot.error };
  }

  const partyName = sanitizePrintableText(params.partyName, 64) || `${handle}'s party`;
  const handleNorm = handle.toLowerCase();
  const endpointBlob = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

  let dirInsert: D1Result<unknown>;
  if (e2eeMode === 1) {
    try {
      dirInsert = await env.CONTROL_DB.prepare(
        `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
         SELECT ?, ?, 0, ?, NULL, NULL, NULL, 0, 1
         WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
      )
        .bind(partyId, accountId, nowMs, accountId, MAX_LED_PARTIES)
        .run();
    } catch {
      await selfAcctStub.releasePartySlot(opId);
      return { ok: false, status: 503, error: "e2ee_schema_unavailable" };
    }
  } else {
    dirInsert = await env.CONTROL_DB.prepare(
      `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
       SELECT ?, ?, 0, ?, NULL, NULL, NULL, 0
       WHERE (SELECT COUNT(*) FROM party_directory WHERE leader_account_id = ? AND state = 0) < ?`,
    )
      .bind(partyId, accountId, nowMs, accountId, MAX_LED_PARTIES)
      .run();
  }
  if ((dirInsert.meta?.changes ?? 0) !== 1) {
    await selfAcctStub.releasePartySlot(opId);
    return { ok: false, status: 409, error: "led_party_limit_reached" };
  }

  try {
    await env.CONTROL_DB.prepare(
      `INSERT INTO room_directory (
         party_id, room_code, leader_account_id, leader_handle_norm, party_name,
         visibility, mp2_enabled, state, created_at_ms, updated_at_ms
       ) VALUES (?, NULL, ?, ?, ?, 0, 1, 0, ?, ?)`,
    )
      .bind(partyId, accountId, handleNorm, partyName, nowMs, nowMs)
      .run();
  } catch {
    // Mixed-version safety: pre-0009 schemas had `room_code TEXT NOT NULL UNIQUE CHECK (length(room_code) = 4)`
    try {
      const legacyCompatCode = await allocateUniqueRoomCode(env);
      await env.CONTROL_DB.prepare(
        `INSERT INTO room_directory (
           party_id, room_code, leader_account_id, leader_handle_norm, party_name,
           visibility, mp2_enabled, state, created_at_ms, updated_at_ms
         ) VALUES (?, ?, ?, ?, ?, 0, 1, 0, ?, ?)`,
      )
        .bind(partyId, legacyCompatCode, accountId, handleNorm, partyName, nowMs, nowMs)
        .run();
    } catch {
      await Promise.all([
        selfAcctStub.releasePartySlot(opId),
        env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?").bind(partyId).run(),
      ]);
      return { ok: false, status: 503, error: "room_directory_insert_failed" };
    }
  }

  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const created = await partyStub.createParty({
    partyId,
    leaderAccountId: accountId,
    leaderDeviceId: deviceId,
    leaderDeviceGen: devInfo.deviceGen,
    leaderRootPubkey: devInfo.rootPubkey,
    leaderDevicePubkey: devInfo.devicePubkey,
    leaderDeviceCwt: devInfo.deviceCwt,
    leaderEndpoint: endpointBlob,
    visibility: 0, // Invite-only by default
    joinMode: 0,
    relayPolicy: 0,
    pinnedRelayUrl: "",
    maxMembers: 12,
    roomCode: "",
    partyName,
    partyKind,
    mp2Enabled: true,
    e2eeMode,
    leaderHandle: handle,
    leaderClient: client,
    leaderAgentName: e2eeMode === 1 ? "" : agentName,
    nowMs,
  });

  if (!created.ok) {
    await Promise.all([
      selfAcctStub.releasePartySlot(opId),
      env.CONTROL_DB.batch([
        env.CONTROL_DB.prepare("DELETE FROM room_directory WHERE party_id = ?").bind(partyId),
        env.CONTROL_DB.prepare("DELETE FROM party_directory WHERE party_id = ?").bind(partyId),
      ]),
    ]);
    return { ok: false, status: created.status, error: created.error };
  }

  const memRes = await selfAcctStub.registerPartyMembership({
    deviceId,
    partyId,
    partyEpoch: created.partyEpoch,
    visibility: 0,
    partyKind,
    nowMs,
  });
  await selfAcctStub.releasePartySlot(opId);
  if (!memRes.ok) {
    await partyStub.disbandParty({
      callerAccountId: accountId,
      callerDeviceId: deviceId,
      expectedPartyEpoch: created.partyEpoch,
      nowMs,
    });
    return { ok: false, status: 409, error: memRes.error };
  }

  return {
    ok: true,
    partyId,
    roomCode: "",
    partyName,
    partyKind,
    e2eeMode: created.e2eeMode,
    ...(created.partyDsPubkey ? { partyDsPubkey: created.partyDsPubkey } : {}),
  };
}

export async function handleRoomsCreate(
  env: Env,
  auth: RoomAuthContext,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj) return jsonResp(400, { error: "invalid_json" });

  const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(auth.accountId)));
  const devInfo = await selfAcctStub.getDeviceForRoom(auth.deviceId, nowMs);
  if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });

  const rawOpId = typeof obj.operation_id === "string" ? obj.operation_id.trim() : "";
  if (rawOpId.length > 128) {
    return jsonResp(400, { error: "invalid_operation_id" });
  }
  const site = publicSiteUrl(env);
  let opHash: Uint8Array | null = null;
  if (rawOpId.length > 0) {
    opHash = await sha256(enc.encode(`mpcreateop1:${auth.accountId}:${rawOpId}`));
    const prev = await env.CONTROL_DB.prepare(
      `SELECT party_id FROM party_create_idempotency
       WHERE op_hash = ? AND account_id = ? AND expires_at_ms > ?`,
    )
      .bind(opHash, auth.accountId, nowMs)
      .first();
    if (prev) {
      const existingPartyId = Number(prev.party_id);
      const roomRow = await env.CONTROL_DB.prepare(
        "SELECT party_name FROM room_directory WHERE party_id = ? AND state = 0",
      )
        .bind(existingPartyId)
        .first();
      if (roomRow) {
        const existingStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(existingPartyId)));
        const e2eeInfo = await existingStub.getPartyE2eeInfo();
        return jsonResp(200, {
          party_id: existingPartyId,
          room_code: "",
          name: String(roomRow.party_name || `${devInfo.handle}'s party`),
          e2ee_mode: e2eeInfo.ok ? e2eeInfo.e2eeMode : 0,
          ...(e2eeInfo.ok && e2eeInfo.partyDsPubkey
            ? { party_ds_pubkey_b64: bytesToBase64(e2eeInfo.partyDsPubkey) }
            : {}),
          share_url: `${site}/p/${existingPartyId}`,
          ws_path: `/v1/parties/${existingPartyId}/ws`,
        });
      }
    }
  }

  const requestedName =
    typeof obj.name === "string" ? sanitizePrintableText(obj.name, 64) : "";
  const clientKind = sanitizeClientKind(obj.client ?? auth.clientKind);
  const agentName = sanitizePrintableText(obj.agent_name ?? "", 64);
  const rawE2ee = obj.e2ee_mode === undefined ? 1 : obj.e2ee_mode;
  if (rawE2ee !== 0 && rawE2ee !== 1) {
    return jsonResp(400, { error: "invalid_e2ee_mode" });
  }
  const e2eeMode: 0 | 1 = rawE2ee;
  let partyKind: 0 | 1 = 0;
  if (obj.solo === true || obj.kind === "solo" || obj.party_kind === 1) {
    partyKind = 1;
  } else if (
    obj.solo !== undefined &&
    obj.solo !== false &&
    obj.kind !== undefined &&
    obj.kind !== "multi"
  ) {
    return jsonResp(400, { error: "invalid_party_kind" });
  }

  const created = await createMp2RoomForCaller({
    env,
    accountId: auth.accountId,
    deviceId: auth.deviceId,
    handle: devInfo.handle,
    client: clientKind,
    agentName,
    partyName: requestedName || (partyKind === 1 ? `${devInfo.handle}'s fleet` : `${devInfo.handle}'s party`),
    partyKind,
    e2eeMode,
    nowMs,
  });
  if (!created.ok) return jsonResp(created.status, { error: created.error });

  if (opHash) {
    try {
      await env.CONTROL_DB.prepare(
        `INSERT OR REPLACE INTO party_create_idempotency (op_hash, account_id, party_id, created_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?)`,
      )
        .bind(opHash, auth.accountId, created.partyId, nowMs, nowMs + 24 * 60 * 60 * 1000)
        .run();
    } catch {
      // non-fatal
    }
  }

  return jsonResp(200, {
    party_id: created.partyId,
    room_code: "",
    name: created.partyName,
    kind: created.partyKind === 1 ? "solo" : "multi",
    party_kind: created.partyKind,
    e2ee_mode: created.e2eeMode,
    ...(created.partyDsPubkey
      ? { party_ds_pubkey_b64: bytesToBase64(created.partyDsPubkey) }
      : {}),
    share_url: `${site}/p/${created.partyId}`,
    ws_path: `/v1/parties/${created.partyId}/ws`,
  });
}

export async function handlePartySummary(
  env: Env,
  accountId: number,
  partyId: number,
): Promise<Response> {
  const activeDir = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  if (!activeDir) return jsonResp(404, { error: "not_found" });
  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const sum = await partyStub.getMemberOnlySummary(accountId);
  if (!sum.ok) return jsonResp(sum.status, { error: sum.error });
  return jsonResp(200, {
    party_id: sum.partyId,
    name: sum.partyName,
    host_account_id: sum.hostAccountId,
    host_handle: sum.hostHandle,
    participant_count: sum.participantCount,
    is_leader: sum.isLeader,
    e2ee_mode: sum.e2eeMode,
    ...(sum.partyDsPubkey ? { party_ds_pubkey_b64: bytesToBase64(sum.partyDsPubkey) } : {}),
  });
}

export async function handlePartyInviteMint(
  env: Env,
  accountId: number,
  partyId: number,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj) return jsonResp(400, { error: "invalid_json" });
  const activeDir = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  if (!activeDir) return jsonResp(404, { error: "not_found" });

  const maxUses =
    typeof obj.max_uses === "number" && Number.isSafeInteger(obj.max_uses) ? obj.max_uses : 1;
  const ttlSec =
    typeof obj.ttl_sec === "number" && Number.isSafeInteger(obj.ttl_sec) ? obj.ttl_sec : 3600;
  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const minted = await partyStub.mintPartyInviteLink({
    callerAccountId: accountId,
    maxUses,
    ttlSec,
    nowMs,
  });
  if (!minted.ok) return jsonResp(minted.status, { error: minted.error });

  const site = publicSiteUrl(env);
  return jsonResp(200, {
    party_invite_id: minted.partyInviteId,
    party_id: minted.partyId,
    invite_url: `${site}/p/i/${minted.partyId}#${minted.rawSecretB64u}`,
    short_invite_url: `https://clank.party/i/${minted.partyId}#${minted.rawSecretB64u}`,
    max_uses: minted.maxUses,
    expires_at_ms: minted.expiresAtMs,
  });
}

export async function handlePartyInviteRevoke(
  env: Env,
  accountId: number,
  partyId: number,
  partyInviteId: number,
  nowMs: number,
): Promise<Response> {
  const activeDir = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  if (!activeDir) return jsonResp(404, { error: "not_found" });
  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const res = await partyStub.revokePartyInviteByHost({
    callerAccountId: accountId,
    partyInviteId,
    nowMs,
  });
  if (!res.ok) return jsonResp(res.status, { error: res.error });
  return jsonResp(200, { revoked: true, party_invite_id: partyInviteId });
}

export async function handleRoomsInvite(
  env: Env,
  auth: RoomAuthContext,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj) return jsonResp(400, { error: "invalid_json" });

  const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(auth.accountId)));
  const devInfo = await selfAcctStub.getDeviceForRoom(auth.deviceId, nowMs);
  if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });
  const callerHandle = devInfo.handle;

  const requestedName =
    typeof obj.name === "string" ? sanitizePrintableText(obj.name, 64) : "";
  const clientKind = sanitizeClientKind(obj.client ?? auth.clientKind);
  const agentName = sanitizePrintableText(obj.agent_name ?? "", 64);
  const rawE2ee = obj.e2ee_mode === undefined ? 1 : obj.e2ee_mode;
  if (rawE2ee !== 0 && rawE2ee !== 1) {
    return jsonResp(400, { error: "invalid_e2ee_mode" });
  }
  const requestedE2eeMode: 0 | 1 = rawE2ee;

  let partyId: number | null = null;
  let roomCode = "";
  let resolvedE2eeMode = 0;
  let resolvedPartyDsPubkey: Uint8Array | undefined;

  if (obj.party_id !== undefined && obj.party_id !== null) {
    if (!isValidSafeId(obj.party_id)) {
      return jsonResp(400, { error: "invalid_party_id" });
    }
    const activeDir = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
    )
      .bind(obj.party_id)
      .first();
    if (!activeDir) return jsonResp(404, { error: "not_found" });

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(obj.party_id)));
    const freshCode = await allocateUniqueRoomCode(env);
    const [metaRes, e2eeInfo] = await Promise.all([
      partyStub.ensureMp2RoomMetadata({
        callerAccountId: auth.accountId,
        roomCode: freshCode,
        ...(requestedName ? { partyName: requestedName } : {}),
        callerHandle,
      }),
      partyStub.getPartyE2eeInfo(),
    ]);
    if (!metaRes.ok) return jsonResp(metaRes.status, { error: metaRes.error });

    partyId = metaRes.partyId;
    roomCode = metaRes.roomCode;
    if (e2eeInfo.ok) {
      resolvedE2eeMode = e2eeInfo.e2eeMode;
      resolvedPartyDsPubkey = e2eeInfo.partyDsPubkey;
    }
    await env.CONTROL_DB.prepare(
      `INSERT INTO room_directory (
         party_id, room_code, leader_account_id, leader_handle_norm, party_name,
         visibility, mp2_enabled, state, created_at_ms, updated_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
       ON CONFLICT(party_id) DO UPDATE SET
         room_code = excluded.room_code,
         party_name = excluded.party_name,
         mp2_enabled = 1,
         updated_at_ms = excluded.updated_at_ms`,
    )
      .bind(
        partyId,
        roomCode,
        auth.accountId,
        callerHandle.toLowerCase(),
        metaRes.partyName,
        metaRes.visibility,
        nowMs,
        nowMs,
      )
      .run();
  } else {
    // Reuse caller's active led mp2 room if caller is still a member, else create a new persistent mp2 room!
    const existingRoom = await env.CONTROL_DB.prepare(
      `SELECT party_id, room_code, party_name
       FROM room_directory
       WHERE leader_account_id = ? AND state = 0 AND mp2_enabled = 1
       ORDER BY updated_at_ms DESC LIMIT 1`,
    )
      .bind(auth.accountId)
      .first();

    if (existingRoom) {
      const candidateId = Number(existingRoom.party_id);
      const pStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(candidateId)));
      if (await pStub.isAccountMember(auth.accountId)) {
        partyId = candidateId;
        roomCode = String(existingRoom.room_code);
        const e2eeInfo = await pStub.getPartyE2eeInfo();
        if (e2eeInfo.ok) {
          resolvedE2eeMode = e2eeInfo.e2eeMode;
          resolvedPartyDsPubkey = e2eeInfo.partyDsPubkey;
        }
        if (requestedName) {
          await pStub.ensureMp2RoomMetadata({
            callerAccountId: auth.accountId,
            roomCode,
            partyName: requestedName,
            callerHandle,
          });
          await env.CONTROL_DB.prepare(
            "UPDATE room_directory SET party_name = ?, updated_at_ms = ? WHERE party_id = ?",
          )
            .bind(requestedName, nowMs, partyId)
            .run();
        }
      }
    }

    if (partyId === null) {
      const created = await createMp2RoomForCaller({
        env,
        accountId: auth.accountId,
        deviceId: auth.deviceId,
        handle: callerHandle,
        client: clientKind,
        agentName,
        partyName: requestedName || `${callerHandle}'s party`,
        e2eeMode: requestedE2eeMode,
        nowMs,
      });
      if (!created.ok) return jsonResp(created.status, { error: created.error });
      partyId = created.partyId;
      roomCode = created.roomCode;
      resolvedE2eeMode = created.e2eeMode;
      resolvedPartyDsPubkey = created.partyDsPubkey;
    }
  }

  let invitedHandle: string | null = null;
  let promotedToMulti = false;
  if (typeof obj.handle === "string" && obj.handle.trim().length > 0) {
    const cleaned = obj.handle.trim().replace(/^@+/, "");
    const hv = wasmValidateHandle(cleaned);
    if (!hv.ok) return jsonResp(400, { error: "invalid_handle" });

    const targetRow = await env.CONTROL_DB.prepare(
      "SELECT account_id, handle FROM accounts_index WHERE handle_norm = ? AND status = 0",
    )
      .bind(hv.normalized)
      .first();
    if (!targetRow) return jsonResp(404, { error: "user_not_found" });

    const targetAccountId = Number(targetRow.account_id);
    if (targetAccountId === auth.accountId) {
      return jsonResp(400, { error: "cannot_invite_self" });
    }
    const targetStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(targetAccountId)));
    const [relSelf, relTarget] = await Promise.all([
      selfAcctStub.getRelationshipTo(targetAccountId),
      targetStub.getRelationshipTo(auth.accountId),
    ]);
    if (relSelf.isBlocked || relTarget.isBlocked) {
      return jsonResp(404, { error: "user_not_found" });
    }

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const invRes = await partyStub.createRoomInvite({
      callerAccountId: auth.accountId,
      targetAccountId,
      ttlSec: 3600,
      nowMs,
    });
    if (!invRes.ok) return jsonResp(invRes.status, { error: invRes.error });
    invitedHandle = String(targetRow.handle);
    promotedToMulti = invRes.promotedToMulti;
  }

  const site = publicSiteUrl(env);
  // Wave 0 containment: keep string `room_code: ""` and canonical `ws_path` for Blackbird v0.8.1 / Outpost v0.6.0 wire compatibility; never emit 4-char public room codes.
  return jsonResp(200, {
    party_id: partyId,
    room_code: "",
    e2ee_mode: resolvedE2eeMode,
    ...(resolvedPartyDsPubkey
      ? { party_ds_pubkey_b64: bytesToBase64(resolvedPartyDsPubkey) }
      : {}),
    share_url: `${site}/account/`,
    handle_url: `${site}/account/`,
    ws_path: `/v1/parties/${partyId}/ws`,
    invited_handle: invitedHandle,
    promoted_to_multi: promotedToMulti,
  });
}

async function findOwnNewestActivePartyId(
  env: Env,
  selfAcctStub: DurableObjectStub<import("./account_do").AccountDO>,
  accountId: number,
): Promise<number | null> {
  const activeIds = await selfAcctStub.listActivePartyIds();
  let row: Record<string, unknown> | null = null;
  if (activeIds.length > 0) {
    const placeholders = activeIds.map(() => "?").join(",");
    row = await env.CONTROL_DB.prepare(
      `SELECT party_id FROM party_directory
       WHERE state = 0 AND (leader_account_id = ? OR party_id IN (${placeholders}))
       ORDER BY created_at_ms DESC LIMIT 1`,
    )
      .bind(accountId, ...activeIds)
      .first();
  } else {
    row = await env.CONTROL_DB.prepare(
      `SELECT party_id FROM party_directory
       WHERE state = 0 AND leader_account_id = ?
       ORDER BY created_at_ms DESC LIMIT 1`,
    )
      .bind(accountId)
      .first();
  }
  return row ? Number(row.party_id) : null;
}

function extractTargetFromUrl(raw: string): string {
  const trimmed = raw.trim();
  let candidateUrl = trimmed;
  if (/^(multiplayer\.tech|clank\.party)\//i.test(trimmed)) {
    candidateUrl = `https://${trimmed}`;
  }
  if (/^https?:\/\//i.test(candidateUrl)) {
    try {
      const u = new URL(candidateUrl);
      const p = u.pathname.replace(/\/+$/, "");
      const mHandle = p.match(/^\/@([A-Za-z0-9][A-Za-z0-9_-]{2,31})$/);
      if (mHandle) return `@${mHandle[1]!}`;
      const mCode = p.match(/^\/p\/([A-Za-z0-9]{4})$/);
      if (mCode) return mCode[1]!.toUpperCase();
      const mRootCode = p.match(/^\/([A-Za-z0-9]{4})$/);
      if (mRootCode) {
        const norm = normalizeRoomCode(mRootCode[1]!);
        if (norm) return norm;
      }
    } catch {
      // fall through
    }
  }
  return trimmed;
}

export async function handleRoomsEnter(
  env: Env,
  auth: RoomAuthContext,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj) return jsonResp(400, { error: "invalid_json" });

  const rawTarget = typeof obj.target === "string" ? obj.target.trim() : "";
  const client = sanitizeClientKind(obj.client ?? auth.clientKind);
  const agentName = sanitizePrintableText(obj.agent_name ?? "", 64);

  const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(auth.accountId)));
  const devInfo = await selfAcctStub.getDeviceForRoom(auth.deviceId, nowMs);
  if (!devInfo.ok) return jsonResp(403, { error: devInfo.error });

  let partyId: number | null = null;
  let inviteSecretHash: Uint8Array | null = null;
  let byRoomCode = false;

  const fragInvite = parseFragmentInviteUrl(rawTarget);
  const target = extractTargetFromUrl(rawTarget);

  if (fragInvite) {
    partyId = fragInvite.partyId;
    inviteSecretHash = await hashPartyInviteSecret(fragInvite.partyId, fragInvite.rawSecret);
  } else if (target === "") {
    // Rule 1: Empty target -> newest unexpired pending_party_invites entry,
    // falling back to caller's own newest active party (1-user multi-server fleet join!).
    const pending = await selfAcctStub.getLatestPendingInvite(nowMs);
    if (pending) {
      partyId = pending.partyId;
    } else {
      const ownPartyId = await findOwnNewestActivePartyId(env, selfAcctStub, auth.accountId);
      if (ownPartyId !== null) {
        partyId = ownPartyId;
      } else {
        return jsonResp(404, {
          error: "no_pending_invite",
          message: "No pending party invites right now.",
        });
      }
    }
  } else if (target.startsWith("mppi1_")) {
    // Rule 5a: Legacy mppi1_<pid>_<secret>
    const rest = target.slice("mppi1_".length);
    const sep = rest.indexOf("_");
    if (sep <= 0) return jsonResp(404, { error: "not_found" });
    const pid = parseDecimalSafeId(rest.slice(0, sep));
    const rawSec = base64UrlToBytes(rest.slice(sep + 1));
    if (pid === null || !rawSec || rawSec.byteLength !== 32) {
      return jsonResp(404, { error: "not_found" });
    }
    partyId = pid;
    inviteSecretHash = await hashPartyInviteSecret(pid, rawSec);
  } else if (/^[1-9][0-9]{0,15}$/.test(target)) {
    // Rule 5b: Numeric party_id
    partyId = parseDecimalSafeId(target);
  } else {
    // Wave 0 containment: 4-char room codes and unrestricted @handle public lookups are disabled.
    // Own @handle resolves to caller's newest active party; other @handles require an explicit pending invite.
    const cleanedHandle = target.replace(/^@+/, "");
    const hv = wasmValidateHandle(cleanedHandle);
    if (hv.ok) {
      const hostRow = await env.CONTROL_DB.prepare(
        "SELECT account_id FROM accounts_index WHERE handle_norm = ? AND status = 0",
      )
        .bind(hv.normalized)
        .first();
      if (hostRow) {
        const hostAccountId = Number(hostRow.account_id);
        if (hostAccountId === auth.accountId) {
          partyId = await findOwnNewestActivePartyId(env, selfAcctStub, auth.accountId);
        } else {
          const invFromHost = await selfAcctStub.getLatestPendingInvite(nowMs, hostAccountId);
          if (invFromHost) {
            partyId = invFromHost.partyId;
          }
        }
      }
    }
  }

  if (partyId === null) {
    return jsonResp(404, { error: "not_found", message: "Could not find an active party for that target." });
  }

  const activeDir = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  if (!activeDir) {
    return jsonResp(404, { error: "not_found" });
  }

  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const [leaderAcctId, orgScope] = await Promise.all([
    partyStub.getLeaderAccountId(),
    partyStub.getOrgScope(),
  ]);
  if (leaderAcctId === null) {
    return jsonResp(404, { error: "not_found" });
  }

  let orgDecision:
    | {
        orgPolicyVersion: number;
        orgAccessAllowed: boolean;
        orgIsMember: boolean;
        orgGuestExpiresAtMs: number | null;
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
    if (!dec.allowed) return jsonResp(404, { error: "not_found" });
    orgDecision = {
      orgPolicyVersion: dec.effective.policyVersion,
      orgAccessAllowed: dec.allowed,
      orgIsMember: dec.isOrgMember,
      orgGuestExpiresAtMs: dec.guestExpiresAtMs,
    };
  }

  let isFriendOfLeader = false;
  let blockedByLeader = false;
  if (leaderAcctId !== auth.accountId) {
    const leaderStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(leaderAcctId)));
    const [relFromLeader, relFromCaller] = await Promise.all([
      leaderStub.getRelationshipTo(auth.accountId),
      selfAcctStub.getRelationshipTo(leaderAcctId),
    ]);
    isFriendOfLeader = relFromLeader.isFriend && relFromCaller.isFriend;
    blockedByLeader = relFromLeader.isBlocked || relFromCaller.isBlocked;
  }
  if (blockedByLeader) return jsonResp(404, { error: "not_found" });

  const partyInfo = await partyStub.getPartyE2eeInfo();
  const enterPartyKind: 0 | 1 = partyInfo.ok && partyInfo.partyKind === 1 ? 1 : 0;

  const enterOpId = `enter:${auth.accountId}:${partyId}:${randomGlobalId()}`;
  const slot = await selfAcctStub.reservePartySlot({
    opId: enterOpId,
    partyId,
    partyKind: enterPartyKind,
    nowMs,
  });
  if (!slot.ok) {
    return jsonResp(slot.status, { error: slot.error });
  }

  // Astra P1 fix: Register device membership in AccountDO BEFORE activating in PartyDO so any
  // concurrent revokeDevice immediately discovers this partyId and pushes evictRevokedDevice!
  const wasAlreadyMember = await partyStub.isDeviceMember(auth.deviceId);
  const reserveMem = await selfAcctStub.registerPartyMembership({
    deviceId: auth.deviceId,
    partyId,
    partyEpoch: 0,
    visibility: 0,
    partyKind: enterPartyKind,
    nowMs,
  });
  if (!reserveMem.ok) {
    await selfAcctStub.releasePartySlot(enterOpId);
    return jsonResp(
      reserveMem.error === "device_revoked" || reserveMem.error === "account_suspended" ? 403 : 409,
      { error: reserveMem.error },
    );
  }

  const endpointBlob = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
  let entered: Awaited<ReturnType<typeof partyStub.enterRoomMp2>>;
  try {
    entered = await partyStub.enterRoomMp2({
      accountId: auth.accountId,
      deviceId: auth.deviceId,
      deviceGen: devInfo.deviceGen,
      handle: devInfo.handle,
      client,
      agentName,
      rootPubkey: devInfo.rootPubkey,
      devicePubkey: devInfo.devicePubkey,
      deviceCwt: devInfo.deviceCwt,
      endpoint: endpointBlob,
      inviteSecretHash,
      byRoomCode,
      isFriendOfLeader,
      blockedByLeader,
      ...orgDecision,
      nowMs,
    });
  } catch (err) {
    if (!wasAlreadyMember) {
      await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs).catch(() => undefined);
    }
    await selfAcctStub.releasePartySlot(enterOpId);
    throw err;
  }
  if (!entered.ok) {
    if (!wasAlreadyMember) {
      await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs).catch(() => undefined);
    }
    await selfAcctStub.releasePartySlot(enterOpId);
    return jsonResp(entered.status, { error: entered.error });
  }

  const [commitMem] = await Promise.all([
    selfAcctStub.registerPartyMembership({
      deviceId: auth.deviceId,
      partyId,
      partyEpoch: entered.partyEpoch,
      visibility: entered.visibility,
      partyKind: enterPartyKind,
      nowMs,
    }),
    selfAcctStub.consumePendingInvite(partyId),
  ]);
  await selfAcctStub.releasePartySlot(enterOpId);
  if (!commitMem.ok) {
    if (!wasAlreadyMember) {
      await partyStub.leaveParty(auth.accountId, auth.deviceId, nowMs).catch(() => undefined);
      await selfAcctStub.removePartyMembership(auth.deviceId, partyId, nowMs).catch(() => undefined);
    }
    return jsonResp(
      commitMem.error === "device_revoked" || commitMem.error === "account_suspended" ? 403 : 409,
      { error: commitMem.error },
    );
  }

  const site = publicSiteUrl(env);
  return jsonResp(200, {
    party_id: entered.partyId,
    room_code: "",
    name: entered.name || "Party",
    e2ee_mode: entered.e2eeMode,
    ...(entered.partyDsPubkey
      ? { party_ds_pubkey_b64: bytesToBase64(entered.partyDsPubkey) }
      : {}),
    share_url: `${site}/p/${entered.partyId}`,
    ws_path: `/v1/parties/${entered.partyId}/ws`,
    members: entered.members.map((m) => ({
      account_id: Number(m.account_id),
      ...(m.device_id !== undefined ? { device_id: m.device_id } : {}),
      handle: m.handle,
      ...(m.nick ? { nick: m.nick } : {}),
      client: m.client,
      agent_name: m.agent_name,
      status: m.status,
    })),
  });
}

export async function handleRoomsLeave(
  env: Env,
  auth: RoomAuthContext,
  body: Uint8Array,
  nowMs: number,
): Promise<Response> {
  const obj = parseJsonObject(body);
  if (!obj || !isValidSafeId(obj.party_id)) {
    return jsonResp(400, { error: "invalid_party_id" });
  }
  const partyId = obj.party_id;
  const activeDir = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM party_directory WHERE party_id = ? AND state = 0",
  )
    .bind(partyId)
    .first();
  if (!activeDir) return jsonResp(404, { error: "not_found" });

  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const res = await partyStub.leavePartyForAccount(auth.accountId, nowMs);
  if (!res.ok) return jsonResp(res.status, { error: res.error });

  return jsonResp(200, { left: true, party_id: partyId });
}

export async function handleFriendsLive(
  env: Env,
  auth: RoomAuthContext,
  nowMs: number,
): Promise<Response> {
  const selfAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(auth.accountId)));
  const live = await selfAcctStub.getFriendsLive(nowMs);
  if (!live.ok) return jsonResp(live.status, { error: live.error });

  const acctIds = Array.from(
    new Set([
      ...live.friends.map((f) => f.accountId),
      ...live.pendingInvites.map((p) => p.fromAccountId),
    ]),
  );
  const handleByAcct = new Map<number, string>();
  if (acctIds.length > 0) {
    const placeholders = acctIds.map(() => "?").join(",");
    const rows = await env.CONTROL_DB.prepare(
      `SELECT account_id, handle FROM accounts_index WHERE status = 0 AND account_id IN (${placeholders})`,
    )
      .bind(...acctIds)
      .all();
    for (const r of (rows.results ?? []) as Array<Record<string, unknown>>) {
      handleByAcct.set(Number(r.account_id), String(r.handle));
    }
  }

  // Wave 0 containment: never project personal rooms as public/joinable or expose 4-char room codes.
  const friends = live.friends.map((f) => {
    const stateStr =
      f.state === 0 ? "friend" : f.state === 1 ? "outgoing_request" : "incoming_request";
    const presence =
      f.presenceStatus === 1
        ? "online"
        : f.presenceStatus === 2
          ? "away"
          : f.presenceStatus === 3
            ? "busy"
            : "offline";

    return {
      account_id: f.accountId,
      handle: handleByAcct.get(f.accountId) ?? "",
      state: stateStr,
      presence,
      client: "blackbird",
      party_room_code: null,
      joinable: false,
    };
  });

  const pendingInvites = live.pendingInvites.map((p) => ({
    party_id: p.partyId,
    room_code: "",
    from_handle: handleByAcct.get(p.fromAccountId) ?? "",
    created_at_ms: p.createdAtMs,
  }));

  return jsonResp(200, { friends, pending_invites: pendingInvites });
}

// ---------------------------------------------------------------------------
// Public Browser Front Door Lookup & Guest Join (Removed in Wave 0)
// ---------------------------------------------------------------------------

export async function getPublicRoomByHandle(
  _env: Env,
  _rawHandle: string,
): Promise<PortalPublicRoomResult> {
  return {
    found: false,
    hostHandle: null,
    partyId: null,
    roomCode: null,
    partyName: null,
    memberCount: 0,
    liveCount: 0,
    members: [],
  };
}

export async function getPublicRoomByCode(
  _env: Env,
  _rawCode: string,
): Promise<PortalPublicRoomResult> {
  return {
    found: false,
    hostHandle: null,
    partyId: null,
    roomCode: null,
    partyName: null,
    memberCount: 0,
    liveCount: 0,
    members: [],
  };
}

export async function issueRoomGuestToken(
  _env: Env,
  _params: { partyId: number; displayName: string },
  _nowMs: number,
): Promise<PortalGuestJoinResult> {
  return { ok: false, status: 404, error: "not_found" };
}

export async function verifyMp2WsGuestOrBearer(
  request: Request,
  env: Env,
  url: URL,
  _partyId: number,
  nowMs: number,
): Promise<
  | {
      ok: true;
      isGuest: true;
      guestId: number;
      displayName: string;
    }
  | {
      ok: true;
      isGuest: false;
      accountId: number;
      deviceId: number;
      deviceGen?: number;
      handle: string;
      client: string;
    }
  | { ok: false; status: number; error: string }
  | null
> {
  // Wave 0 containment: query-string WS bearers and guest tokens are forbidden.
  if (url.searchParams.has("token")) {
    return { ok: false, status: 401, error: "query_token_forbidden" };
  }
  const token = extractBearerToken(request);
  if (!token) return null;

  if (token.startsWith("mpguest1_")) {
    return { ok: false, status: 401, error: "guest_access_removed" };
  }

  if (token.startsWith("mpcs1_")) {
    const bearer = await authenticateCloudBearerToken(token, env, nowMs);
    if (!bearer.ok) return bearer;
    return {
      ok: true,
      isGuest: false,
      accountId: bearer.auth.accountId,
      deviceId: bearer.auth.deviceId!,
      deviceGen: bearer.auth.deviceGen,
      handle: bearer.auth.handle,
      client: bearer.auth.clientKind,
    };
  }

  return { ok: false, status: 401, error: "unauthorized" };
}

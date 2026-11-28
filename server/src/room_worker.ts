/**
 * Isolated E2EE Room Origin Worker (`https://room.multiplayer.tech`, `multiplayer-room`).
 *
 * Security invariants (Spec v3.1 §8 + Fable JSMNTL review fixes):
 * - Dedicated origin isolated from `multiplayer.tech` marketing/portal surfaces.
 * - Exact §8 CSP with `form-action 'none'` and Trusted Types (`require-trusted-types-for 'script';
 *   trusted-types mp-room-worker`), zero inline `<script>`, zero inline `<style>`, zero import maps.
 * - `COOP: same-origin`, `CORP: same-origin`, `Referrer-Policy: no-referrer`,
 *   `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `HSTS`.
 * - Cross-isolate atomic handoff replay protection via `PORTAL_RPC.consumeRoomHandoffNonce`
 *   (fails closed on production hosts when unconfigured; non-evicting reject-at-cap Map in tests).
 * - Refuses `ALLOW_DEV_FALLBACK_HANDOFF=1` on `room.multiplayer.tech` or any `*.multiplayer.tech` host.
 * - Requires valid `__Host-room_session` + exact `partyId` match on ALL `/api/v1/*` and `/ws/v2/*`
 *   proxy calls, forwards HMAC-SHA256 signed `x-mp-room-assertion` header (zero bare identity headers),
 *   stream-caps request bodies at 512 KiB, and sets `redirect: "manual"` on upstream fetches.
 */

import { parseDecimalSafeId } from "./binary";
import type { PortalRpcClient } from "./portal_types";
import {
  getRoomFontBytes,
  getRoomWasmBytes,
  ROOM_APP_JS,
  ROOM_ASSET_URLS,
  ROOM_CSS,
  ROOM_WASM_SRI,
  ROOM_WORKER_JS,
} from "./room_client/embedded_assets";
import { MP_MARK_INLINE_SVG } from "./ui/mark";
import {
  isDevFallbackHostAllowed,
  mintRoomAssertionHeader,
  mintRoomSessionCookieValue,
  verifyRoomHandoffAndPop,
  verifyRoomSessionCookieValue,
} from "./room_client/handoff";
import { emitTelemetry } from "./telemetry";

export interface RoomPortalRpc extends Partial<PortalRpcClient> {
  consumeRoomHandoffNonce?(
    accountId: number,
    nonceB64u: string,
    expiresAtMs: number,
  ): Promise<{ ok: true } | { ok: false; error?: string }>;
}

export interface RoomEnv {
  API_SVC: Fetcher;
  PORTAL_RPC?: RoomPortalRpc;
  TELEMETRY?: AnalyticsEngineDataset;
  ALLOWED_ROOM_HOST: string;
  PORTAL_ORIGIN?: string;
  ROOM_HANDOFF_SECRET?: string;
  ALLOW_DEV_FALLBACK_HANDOFF?: string;
  /** Strictly for isolated unit tests lacking a DO-backed `PORTAL_RPC.consumeRoomHandoffNonce`. */
  ALLOW_TEST_LOCAL_NONCE_STORE?: string;
}

export const ROOM_SESSION_COOKIE = "__Host-room_session";

/** Hardened Spec v3.1 §8 Content-Security-Policy header (including `form-action 'none'`). */
export const ROOM_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' wss://room.multiplayer.tech; style-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types mp-room-worker";

const BASE_SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy": ROOM_CSP,
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
};

const MAX_HANDOFF_BODY_BYTES = 4096;
const MAX_PROXY_BODY_BYTES = 512 * 1024;
const MAX_COOKIE_HEADER_BYTES = 8192;
const DEV_FALLBACK_HANDOFF_SECRET = "mp-dev-only-room-handoff-secret-do-not-use-in-prod";

// Non-evicting reject-at-cap local nonce set (used ONLY when `consumeRoomHandoffNonce` is unstubbed in tests).
const consumedHandoffNonces = new Map<string, number>();
const MAX_CONSUMED_NONCES = 8192;

function pruneExpiredNonces(nowMs: number): void {
  for (const [k, exp] of consumedHandoffNonces) {
    if (exp <= nowMs) consumedHandoffNonces.delete(k);
  }
}

/**
 * P0-10 FIX: Universal fail-closed dev fallback guard — refuse `ALLOW_DEV_FALLBACK_HANDOFF=1`
 * on EVERY non-loopback/non-local host (including production, staging, and preview origins)!
 */
function resolveHandoffSecret(env: RoomEnv, requestHost: string): string {
  if (env.ROOM_HANDOFF_SECRET && env.ROOM_HANDOFF_SECRET.length >= 16) {
    return env.ROOM_HANDOFF_SECRET;
  }
  if (env.ALLOW_DEV_FALLBACK_HANDOFF === "1" && isDevFallbackHostAllowed(requestHost)) {
    return DEV_FALLBACK_HANDOFF_SECRET;
  }
  return "";
}

function hasPathHygieneViolation(rawUrl: string): boolean {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd < 0) return true;
  const pathStart = rawUrl.indexOf("/", schemeEnd + 3);
  if (pathStart < 0) return false;
  const qIdx = rawUrl.indexOf("?", pathStart);
  const rawPath = qIdx >= 0 ? rawUrl.slice(pathStart, qIdx) : rawUrl.slice(pathStart);
  if (rawPath.includes("//") || rawPath.includes("\\") || rawPath.includes("%")) return true;
  for (const seg of rawPath.split("/")) {
    if (seg === "." || seg === "..") return true;
  }
  return false;
}

function trimAsciiWs(s: string): string {
  return s.replace(/^[ \t]+|[ \t]+$/g, "");
}

/**
 * Non-blocking fix: counts ALL occurrences of `__Host-room_session` regardless of value validity
 * so an invalid first value followed by a valid second value is strictly rejected as duplicate!
 */
function parseRoomSessionCookie(
  header: string | null,
): { tooLarge: boolean; duplicate: boolean; value: string | null } {
  if (!header) return { tooLarge: false, duplicate: false, value: null };
  if (header.length > MAX_COOKIE_HEADER_BYTES) {
    return { tooLarge: true, duplicate: false, value: null };
  }
  let count = 0;
  let validValue: string | null = null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = trimAsciiWs(part.slice(0, eq));
    if (name !== ROOM_SESSION_COOKIE) continue;
    count += 1;
    const val = trimAsciiWs(part.slice(eq + 1));
    if (count === 1 && /^[A-Za-z0-9_-]{64,256}$/.test(val)) {
      validValue = val;
    }
  }
  if (count > 1) {
    return { tooLarge: false, duplicate: true, value: null };
  }
  return { tooLarge: false, duplicate: false, value: validValue };
}

function makeRoomSessionSetCookie(value: string, maxAgeSec: number): string {
  return `${ROOM_SESSION_COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${Math.max(1, Math.trunc(maxAgeSec))}`;
}

function clearRoomSessionCookie(): string {
  return `${ROOM_SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

function verifySameOrigin(request: Request, allowedHost: string, requireOriginHeader: boolean): boolean {
  const expectedOrigin = `https://${allowedHost}`;
  const origin = request.headers.get("origin");
  const sfs = request.headers.get("sec-fetch-site");
  if (sfs !== null && sfs !== "same-origin") return false;
  if (origin !== null) {
    return origin === expectedOrigin;
  }
  return !requireOriginHeader;
}

function htmlResponse(status: number, body: string, headOnly = false): Response {
  return new Response(headOnly ? null : body, {
    status,
    headers: {
      ...BASE_SECURITY_HEADERS,
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      vary: "Cookie",
    },
  });
}

function jsonResponse(
  status: number,
  body: unknown,
  setCookies: string[] = [],
): Response {
  const headers = new Headers({
    ...BASE_SECURITY_HEADERS,
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    vary: "Cookie",
  });
  for (const c of setCookies) headers.append("set-cookie", c);
  return new Response(JSON.stringify(body), { status, headers });
}

/**
 * Stream-caps a request body at `maxBytes` (cancels the reader immediately upon overflow
 * without buffering unbounded payloads into memory).
 */
async function readBoundedBytes(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number }> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) return { ok: false, status: 413 };
  }
  if (!request.body) return { ok: true, bytes: new Uint8Array(0) };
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
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  }
  if (total === 0) return { ok: true, bytes: new Uint8Array(0) };
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, bytes: buf };
}

async function readBoundedJson(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; obj: Record<string, unknown> } | { ok: false; status: number }> {
  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!ct.startsWith("application/json")) return { ok: false, status: 415 };
  const bodyRes = await readBoundedBytes(request, maxBytes);
  if (!bodyRes.ok) return bodyRes;
  if (bodyRes.bytes.byteLength === 0) return { ok: true, obj: {} };
  try {
    const parsed = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, status: 400 };
    }
    return { ok: true, obj: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400 };
  }
}

/**
 * Extracts `partyId` from `/api/v1/parties/:party_id/...` or `/ws/v2/:party_id`.
 */
function extractPathPartyId(path: string): { hasPartySegment: boolean; partyId: number | null } {
  const apiMatch = path.match(/^\/api\/v1\/parties\/([^/]+)(?:\/|$)/);
  if (apiMatch) {
    return { hasPartySegment: true, partyId: parseDecimalSafeId(apiMatch[1]!) };
  }
  const wsMatch = path.match(/^\/ws\/v2\/([^/]+)(?:\/|$)/);
  if (wsMatch) {
    return { hasPartySegment: true, partyId: parseDecimalSafeId(wsMatch[1]!) };
  }
  return { hasPartySegment: false, partyId: null };
}

/** The blue bar every page on this origin opens with. Links leave for multiplayer.tech without a referrer. */
const ROOM_TOPBAR_HTML = `<header class="topbar">
      <div class="brand">
        <a class="brand-link" href="https://multiplayer.tech/" rel="noreferrer">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      </div>
      <div class="actions">
        <a class="btn btn-sm" href="https://multiplayer.tech/account/" rel="noreferrer">Account</a>
      </div>
    </header>`;

/**
 * Renders the zero-inline-script E2EE invite landing page (`/i/:party_id`).
 * Strictly NEVER embeds or reflects query strings, fragments, or invite secrets.
 */
export function renderInviteLandingHtml(partyId: number): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Encrypted room invite · room.multiplayer.tech</title>
  <link rel="stylesheet" href="${ROOM_ASSET_URLS.css}">
  <script type="module" src="${ROOM_ASSET_URLS.app}" defer></script>
</head>
<body>
  <main id="mp-room-root" class="shell" data-mode="invite" data-party-id="${partyId}">
    ${ROOM_TOPBAR_HTML}

    <div id="mp-security-alert" class="room-banner hidden" data-level="danger" role="alert"></div>

    <section class="card invite-card">
      <h1 class="card-title">Invite to encrypted room #${partyId}</h1>
      <span id="mp-trust-tier" class="badge badge-tier-1">Tier 1 — Browser E2EE Client</span>
      <p id="mp-invite-status">Starting encryption on this device…</p>
      <div id="mp-room-banner" class="room-banner hidden" role="status"></div>
      <div class="invite-actions">
        <button id="mp-accept-invite-btn" class="btn btn-primary" type="button" disabled>Verify and join encrypted room</button>
      </div>
      <p class="disclosure-note">
        Your browser reads the secret in your invite link. Neither multiplayer.tech nor room.multiplayer.tech receives that secret.
        A browser trusts the code this site delivers. To protect against a malicious server, use verified native clients with self-custody accounts and verify each peer.
      </p>
    </section>
  </main>
</body>
</html>`;
}

/**
 * Renders the zero-inline-script E2EE room UI page (`/r/:party_id`): the party window of
 * `ui/party_window.css`, with this origin's trust tier and verification code where the
 * server-hosted room shows its storage disclosure.
 */
export function renderRoomUiHtml(partyId: number): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Encrypted room #${partyId} · room.multiplayer.tech</title>
  <link rel="stylesheet" href="${ROOM_ASSET_URLS.css}">
  <script type="module" src="${ROOM_ASSET_URLS.app}" defer></script>
</head>
<body>
  <main id="mp-room-root" class="shell" data-mode="room" data-party-id="${partyId}">
    ${ROOM_TOPBAR_HTML}

    <div class="pw">
      <div id="mp-topic-bar" class="pw-topic" aria-label="Encrypted room topic">
        <strong>Encrypted room</strong>
        <span>#${partyId}</span>
        <span id="mp-topic-value" class="pw-topic-text is-empty">No topic. Set one with /topic &lt;text&gt;</span>
        <span class="pw-topic-end">room.multiplayer.tech</span>
      </div>

      <div class="pw-notices">
        <div id="mp-security-alert" class="room-banner hidden" data-level="danger" role="alert"></div>
        <div id="mp-room-banner" class="room-banner hidden" role="status"></div>
      </div>

      <section class="pw-trust" aria-label="Room trust and verification">
        <p id="mp-trust-tier" class="badge badge-tier-0">Tier 0 — Initializing MLS</p>
        <p id="mp-agent-badge" class="badge badge-agent hidden"></p>
        <p id="mp-epoch-badge" class="pw-fact">Epoch —</p>
        <p class="pw-fact" aria-label="Out-of-band room verification code">
          <span class="auth-code-label">Epoch authenticator (RFC 9420 §8.7)</span>
          <code id="mp-epoch-auth-code" class="auth-code-value">----</code>
        </p>
      </section>

      <div id="mp-messages-pane" class="pw-log meta-below" role="log" aria-label="Encrypted messages"></div>

      <form id="mp-composer-form" class="pw-input">
        <label class="pw-prompt" for="mp-composer-input">&gt;</label>
        <input id="mp-composer-input" class="pw-field" type="text" maxlength="16000" placeholder="Send an end-to-end encrypted message, or /nick, /color, /me, /topic, /names" autocomplete="off">
        <button id="mp-send-btn" class="btn btn-primary btn-sm" type="submit">Send</button>
      </form>

      <aside class="pw-side" aria-label="Members and session controls">
        <section class="pw-sec">
          <h2 class="pw-h">In the room <b id="mp-roster-count"></b></h2>
          <ul id="mp-roster-list" class="pw-roster"></ul>
        </section>
        <section class="pw-sec">
          <h2 class="pw-h">Your color <b id="mp-self-color-label">auto</b></h2>
          <div id="mp-color-swatches" class="pw-swatches"></div>
        </section>
        <section class="pw-sec">
          <h2 class="pw-h">Session controls</h2>
          <button id="mp-pcs-refresh-btn" class="btn btn-sm" type="button">Rotate this device’s keys</button>
          <p class="pw-note">
            Your browser trusts the code delivered by room.multiplayer.tech.
            An AI agent in the room sends decrypted text to its model provider.
          </p>
        </section>
      </aside>
    </div>
  </main>
</body>
</html>`;
}

export function renderNotFoundHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Not found · room.multiplayer.tech</title>
  <link rel="stylesheet" href="${ROOM_ASSET_URLS.css}">
</head>
<body>
  <main class="shell">
    ${ROOM_TOPBAR_HTML}
    <section class="card invite-card">
      <h1 class="card-title">Not found</h1>
      <p>Open the room again from <a href="https://multiplayer.tech/account/">your account</a> or use the full invite link your host sent.</p>
    </section>
  </main>
</body>
</html>`;
}

function classifyRoomRouteForTelemetry(path: string): string {
  if (path.startsWith("/i/")) return "/i/:id";
  if (path.startsWith("/r/")) return "/r/:id";
  if (path.startsWith("/p/")) return "/p/:id";
  if (path.startsWith("/assets/")) return "/assets/*";
  if (path === "/auth/handoff/exchange" || path === "/handoff") return "/auth/handoff/exchange";
  if (path.startsWith("/api/v1/")) return "/api/v1/*";
  if (path.startsWith("/ws/v2/")) return "/ws/v2/*";
  return "/other";
}

async function consumeHandoffNonce(
  env: RoomEnv,
  allowedHost: string,
  accountId: number,
  nonceB64u: string,
  nonceHex: string,
  expiresAtMs: number,
  nowMs: number,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  // Bug 1 FIX: Cross-isolate atomic nonce consumption via Durable Object / PortalRpc!
  if (typeof env.PORTAL_RPC?.consumeRoomHandoffNonce === "function") {
    const res = await env.PORTAL_RPC.consumeRoomHandoffNonce(accountId, nonceB64u, expiresAtMs);
    if (!res.ok) {
      return { ok: false, status: 401, error: res.error || "handoff_already_used" };
    }
    return { ok: true };
  }

  // Fail closed on any non-loopback host when cross-isolate nonce consumer is missing!
  if (!isDevFallbackHostAllowed(allowedHost) && env.ALLOW_TEST_LOCAL_NONCE_STORE !== "1") {
    return { ok: false, status: 503, error: "handoff_nonce_store_unconfigured" };
  }

  // Unit-test fallback: non-evicting reject-at-cap Map (never evicts unexpired nonces!).
  pruneExpiredNonces(nowMs);
  if (consumedHandoffNonces.has(nonceHex)) {
    return { ok: false, status: 401, error: "handoff_already_used" };
  }
  if (consumedHandoffNonces.size >= MAX_CONSUMED_NONCES) {
    return { ok: false, status: 503, error: "handoff_replay_capacity_exceeded" };
  }
  consumedHandoffNonces.set(nonceHex, expiresAtMs + 60_000);
  return { ok: true };
}

async function requireAuthenticatedRoomSession(
  request: Request,
  env: RoomEnv,
  allowedHost: string,
  path: string,
  nowMs: number,
): Promise<
  | {
      ok: true;
      accountId: number;
      partyId: number;
      devicePubkeyB64u: string;
      assertionHeader: string;
    }
  | { ok: false; response: Response }
> {
  const secret = resolveHandoffSecret(env, allowedHost);
  if (!secret) {
    return {
      ok: false,
      response: jsonResponse(503, { ok: false, error: "handoff_secret_unconfigured" }),
    };
  }
  const parsedCookie = parseRoomSessionCookie(request.headers.get("cookie"));
  if (parsedCookie.tooLarge) {
    return {
      ok: false,
      response: jsonResponse(431, { ok: false, error: "cookie_too_large" }),
    };
  }
  if (parsedCookie.duplicate) {
    return {
      ok: false,
      response: jsonResponse(401, { ok: false, error: "duplicate_session_cookie" }, [
        clearRoomSessionCookie(),
      ]),
    };
  }
  if (!parsedCookie.value) {
    return {
      ok: false,
      response: jsonResponse(401, { ok: false, error: "room_session_required" }),
    };
  }
  const check = await verifyRoomSessionCookieValue(parsedCookie.value, secret, nowMs);
  if (!check.ok) {
    return {
      ok: false,
      response: jsonResponse(401, { ok: false, error: "room_session_invalid" }, [
        clearRoomSessionCookie(),
      ]),
    };
  }

  // Bug 5 FIX: Enforce exact session partyId === path partyId!
  const { hasPartySegment, partyId: pathPartyId } = extractPathPartyId(path);
  if (hasPartySegment) {
    if (pathPartyId === null) {
      return {
        ok: false,
        response: jsonResponse(400, { ok: false, error: "invalid_party_id" }),
      };
    }
    if (check.partyId !== pathPartyId) {
      return {
        ok: false,
        response: jsonResponse(403, { ok: false, error: "room_session_party_mismatch" }),
      };
    }
  }

  // Bug 5 FIX: Forward HMAC-SHA256 signed `x-mp-room-assertion` header!
  const assertionHeader = await mintRoomAssertionHeader({
    accountId: check.accountId,
    devicePubkeyB64u: check.devicePubkeyB64u,
    partyId: check.partyId,
    tsMs: nowMs,
    secret,
  });

  return {
    ok: true,
    accountId: check.accountId,
    partyId: check.partyId,
    devicePubkeyB64u: check.devicePubkeyB64u,
    assertionHeader,
  };
}

async function routeRoomRequest(request: Request, env: RoomEnv): Promise<Response> {
  const nowMs = Date.now();
  if (hasPathHygieneViolation(request.url)) {
    return htmlResponse(400, renderNotFoundHtml(), request.method === "HEAD");
  }
  const url = new URL(request.url);
  const allowedHost = env.ALLOWED_ROOM_HOST || "room.multiplayer.tech";
  if (url.protocol !== "https:" || url.host !== allowedHost) {
    return htmlResponse(404, renderNotFoundHtml(), request.method === "HEAD");
  }

  const path = url.pathname;
  const method = request.method;
  const isHead = method === "HEAD";
  const isGetOrHead = method === "GET" || isHead;

  // 1. Immutable hashed static assets (`/assets/*`)
  if (path.startsWith("/assets/")) {
    if (!isGetOrHead) {
      return new Response(null, {
        status: 405,
        headers: { ...BASE_SECURITY_HEADERS, allow: "GET, HEAD" },
      });
    }
    const immutableHeaders = {
      ...BASE_SECURITY_HEADERS,
      "cache-control": "public, max-age=31536000, immutable",
    };
    if (path === ROOM_ASSET_URLS.wasm) {
      const wasmBytes = getRoomWasmBytes();
      return new Response(isHead ? null : wasmBytes, {
        status: 200,
        headers: {
          ...immutableHeaders,
          "content-type": "application/wasm",
          "x-mp-wasm-sri": ROOM_WASM_SRI,
        },
      });
    }
    if (path === ROOM_ASSET_URLS.worker) {
      return new Response(isHead ? null : ROOM_WORKER_JS, {
        status: 200,
        headers: {
          ...immutableHeaders,
          "content-type": "application/javascript; charset=utf-8",
        },
      });
    }
    if (path === ROOM_ASSET_URLS.app) {
      return new Response(isHead ? null : ROOM_APP_JS, {
        status: 200,
        headers: {
          ...immutableHeaders,
          "content-type": "application/javascript; charset=utf-8",
        },
      });
    }
    if (path === ROOM_ASSET_URLS.css) {
      return new Response(isHead ? null : ROOM_CSS, {
        status: 200,
        headers: {
          ...immutableHeaders,
          "content-type": "text/css; charset=utf-8",
        },
      });
    }
    // B612 and B612 Mono, embedded so the stylesheet's `font-src 'self'` needs no other origin.
    const fontBytes = getRoomFontBytes(path);
    if (fontBytes !== null) {
      return new Response(isHead ? null : fontBytes, {
        status: 200,
        headers: {
          ...immutableHeaders,
          "content-type": "font/woff2",
        },
      });
    }
    return htmlResponse(404, renderNotFoundHtml(), isHead);
  }

  // 2. E2EE Invite Landing (`GET /i/:party_id`) — fragment stays 100% client-side!
  const inviteMatch = path.match(/^\/i\/([1-9][0-9]{0,15})$/);
  if (inviteMatch) {
    if (!isGetOrHead) {
      return new Response(null, {
        status: 405,
        headers: { ...BASE_SECURITY_HEADERS, allow: "GET, HEAD" },
      });
    }
    const partyId = parseDecimalSafeId(inviteMatch[1]!);
    if (partyId === null) {
      return htmlResponse(404, renderNotFoundHtml(), isHead);
    }
    return htmlResponse(200, renderInviteLandingHtml(partyId), isHead);
  }

  // 3. E2EE Room UI (`GET /r/:party_id` and `GET /p/:party_id`)
  const roomMatch = path.match(/^\/[rp]\/([1-9][0-9]{0,15})$/);
  if (roomMatch) {
    if (!isGetOrHead) {
      return new Response(null, {
        status: 405,
        headers: { ...BASE_SECURITY_HEADERS, allow: "GET, HEAD" },
      });
    }
    const partyId = parseDecimalSafeId(roomMatch[1]!);
    if (partyId === null) {
      return htmlResponse(404, renderNotFoundHtml(), isHead);
    }
    return htmlResponse(200, renderRoomUiHtml(partyId), isHead);
  }

  // 4. 60-Second Single-Use Device-PoP Login Handoff Exchange (`POST /auth/handoff/exchange` or `POST /handoff`)
  if (path === "/auth/handoff/exchange" || path === "/handoff") {
    if (method !== "POST") {
      return new Response(null, {
        status: 405,
        headers: { ...BASE_SECURITY_HEADERS, allow: "POST" },
      });
    }
    if (!verifySameOrigin(request, allowedHost, true)) {
      return jsonResponse(403, { ok: false, error: "cross_origin_forbidden" });
    }
    const parsed = await readBoundedJson(request, MAX_HANDOFF_BODY_BYTES);
    if (!parsed.ok) {
      return jsonResponse(parsed.status, { ok: false, error: "invalid_request" });
    }
    const token = typeof parsed.obj.handoff_token === "string" ? parsed.obj.handoff_token.trim() : "";
    const devicePubkeyB64u =
      typeof parsed.obj.device_pubkey_b64u === "string" ? parsed.obj.device_pubkey_b64u.trim() : "";
    const popSigB64u =
      typeof parsed.obj.pop_sig_b64u === "string" ? parsed.obj.pop_sig_b64u.trim() : "";
    if (!token || !devicePubkeyB64u || !popSigB64u) {
      return jsonResponse(400, { ok: false, error: "missing_handoff_fields" });
    }

    const secret = resolveHandoffSecret(env, allowedHost);
    const expectedOrigin = `https://${allowedHost}`;
    const verified = await verifyRoomHandoffAndPop({
      tokenB64u: token,
      devicePubkeyB64u,
      popSigB64u,
      expectedOrigin,
      secret,
      nowMs,
    });
    if (!verified.ok) {
      return jsonResponse(verified.status, { ok: false, error: verified.error });
    }

    const consumed = await consumeHandoffNonce(
      env,
      allowedHost,
      verified.accountId,
      verified.nonceB64u,
      verified.nonceHex,
      verified.expiresAtMs,
      nowMs,
    );
    if (!consumed.ok) {
      return jsonResponse(consumed.status, { ok: false, error: consumed.error });
    }

    const sess = await mintRoomSessionCookieValue({
      accountId: verified.accountId,
      partyId: verified.partyId,
      devicePubkeyB64u,
      sessionTag: verified.sessionTag,
      secret,
      ttlSec: 3600,
      nowMs,
    });
    return jsonResponse(
      200,
      {
        ok: true,
        account_id: verified.accountId,
        party_id: verified.partyId,
        expires_at_ms: sess.expiresAtMs,
      },
      [makeRoomSessionSetCookie(sess.value, sess.maxAgeSec)],
    );
  }

  // 5. Same-Origin HTTPS Control Proxy (`/api/v1/*` -> `API_SVC`)
  if (path.startsWith("/api/v1/")) {
    const isMutating = method !== "GET" && method !== "HEAD";
    if (!verifySameOrigin(request, allowedHost, isMutating)) {
      return jsonResponse(403, { ok: false, error: "cross_origin_forbidden" });
    }

    const auth = await requireAuthenticatedRoomSession(request, env, allowedHost, path, nowMs);
    if (!auth.ok) return auth.response;

    const upstreamPath = path.slice(4); // `/api/v1/...` -> `/v1/...`
    const partyMlsPrefix = `/v1/parties/${auth.partyId}/mls/`;
    const isAllowedRoomProxyRoute =
      (upstreamPath.startsWith(partyMlsPrefix) && upstreamPath.length > partyMlsPrefix.length) ||
      upstreamPath === "/v1/accounts/me/mls/cloud-bind" ||
      upstreamPath === "/v1/accounts/me/mls/device-list" ||
      /^\/v1\/accounts\/[1-9][0-9]{0,15}\/mls\/device-list$/.test(upstreamPath);
    if (!isAllowedRoomProxyRoute) {
      return jsonResponse(403, { ok: false, error: "room_proxy_route_forbidden" });
    }
    const upstreamUrl = `https://api.multiplayer.tech${upstreamPath}${url.search}`;
    const fwdHeaders = new Headers();
    const copyList = [
      "accept",
      "content-type",
      "authorization",
      "signature",
      "signature-input",
      "content-digest",
      "x-mp-device-id",
      "cf-connecting-ip",
    ];
    for (const h of copyList) {
      const v = request.headers.get(h);
      if (v !== null) fwdHeaders.set(h, v);
    }
    fwdHeaders.set("x-mp-room-assertion", auth.assertionHeader);
    fwdHeaders.set("x-mp-room-origin", `https://${allowedHost}`);

    let bodyBytes: Uint8Array | undefined;
    if (!isGetOrHead) {
      const bodyRes = await readBoundedBytes(request, MAX_PROXY_BODY_BYTES);
      if (!bodyRes.ok) {
        return jsonResponse(bodyRes.status, { ok: false, error: "payload_too_large" });
      }
      bodyBytes = bodyRes.bytes;
    }

    const upstreamReq = new Request(upstreamUrl, {
      method,
      headers: fwdHeaders,
      redirect: "manual",
      ...(bodyBytes !== undefined ? { body: bodyBytes } : {}),
    });
    const upstreamResp = await env.API_SVC.fetch(upstreamReq);
    const outHeaders = new Headers(upstreamResp.headers);
    outHeaders.delete("set-cookie"); // Never allow upstream API to set cookies on room.multiplayer.tech
    for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
      outHeaders.set(k, v);
    }
    outHeaders.set("cache-control", "no-store");
    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: outHeaders,
    });
  }

  // 6. Same-Origin WebSocket Gateway Proxy (`/ws/v2/*` -> `API_SVC`)
  if (path.startsWith("/ws/v2/")) {
    if (method !== "GET") {
      return new Response(null, {
        status: 405,
        headers: { ...BASE_SECURITY_HEADERS, allow: "GET" },
      });
    }
    const upgrade = (request.headers.get("upgrade") ?? "").toLowerCase();
    if (upgrade !== "websocket") {
      return jsonResponse(426, { ok: false, error: "upgrade_required" });
    }
    if (!verifySameOrigin(request, allowedHost, true)) {
      return jsonResponse(403, { ok: false, error: "cross_origin_forbidden" });
    }

    const auth = await requireAuthenticatedRoomSession(request, env, allowedHost, path, nowMs);
    if (!auth.ok) return auth.response;

    const upstreamUrl = `https://api.multiplayer.tech${path}${url.search}`;
    const fwdHeaders = new Headers();
    fwdHeaders.set("upgrade", "websocket");
    fwdHeaders.set("connection", "Upgrade");
    const wsProto = request.headers.get("sec-websocket-protocol");
    if (wsProto) fwdHeaders.set("sec-websocket-protocol", wsProto);
    const wsKey = request.headers.get("sec-websocket-key");
    if (wsKey) fwdHeaders.set("sec-websocket-key", wsKey);
    const wsVer = request.headers.get("sec-websocket-version");
    if (wsVer) fwdHeaders.set("sec-websocket-version", wsVer);
    const cfIp = request.headers.get("cf-connecting-ip");
    if (cfIp) fwdHeaders.set("cf-connecting-ip", cfIp);
    const authHdr = request.headers.get("authorization");
    if (authHdr) fwdHeaders.set("authorization", authHdr);
    fwdHeaders.set("x-mp-room-assertion", auth.assertionHeader);
    fwdHeaders.set("x-mp-room-origin", `https://${allowedHost}`);

    return env.API_SVC.fetch(
      new Request(upstreamUrl, {
        method: "GET",
        headers: fwdHeaders,
        redirect: "manual",
      }),
    );
  }

  return htmlResponse(404, renderNotFoundHtml(), isHead);
}

export async function handleRoomFetch(request: Request, env: RoomEnv): Promise<Response> {
  const t0 = Date.now();
  let route = "/other";
  try {
    route = classifyRoomRouteForTelemetry(new URL(request.url).pathname);
  } catch {
    route = "/invalid";
  }
  try {
    const resp = await routeRoomRequest(request, env);
    emitTelemetry(env.TELEMETRY, {
      service: "portal",
      event: `room:${route}`,
      detail: request.method,
      status: resp.status,
      latencyMs: Date.now() - t0,
    });
    return resp;
  } catch {
    emitTelemetry(env.TELEMETRY, {
      service: "portal",
      event: `room:${route}`,
      detail: "exception",
      status: 503,
      latencyMs: Date.now() - t0,
    });
    return htmlResponse(503, renderNotFoundHtml(), request.method === "HEAD");
  }
}

export default {
  fetch: handleRoomFetch,
};

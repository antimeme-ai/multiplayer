/**
 * Wave 4 Social OAuth 2.0 + PKCE (S256) helpers for GitHub, Google (OIDC), and X.
 *
 * Security invariants:
 * - Keyed strictly on immutable provider subject IDs (`SHA-256("mpoauthsub1:" || provider_id || ":" || subject)`).
 * - ZERO email auto-linking: OAuth NEVER merges into an existing account by matching email.
 * - ZERO provider token persistence: access_token / id_token are discarded immediately after identity extraction.
 * - Minimal least-privilege scopes:
 *     - GitHub: `read:user`
 *     - Google: `openid profile`
 *     - X:      `users.read tweet.read` (required by `/2/users/me`)
 */

import { base64UrlToBytes, bytesToBase64Url, sha256 } from "./binary";
import { deriveHkdfAesGcmKey, sanitizePrintableText } from "./cloud_crypto";
import type { Env } from "./types";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type OAuthProviderSlug = "github" | "google" | "x";
export type OAuthProviderId = 1 | 2 | 3;

export const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
export const OAUTH_CLAIM_TTL_MS = 10 * 60 * 1000;

export const OAUTH_PROVIDER_IDS: Record<OAuthProviderSlug, OAuthProviderId> = {
  github: 1,
  google: 2,
  x: 3,
};

export const OAUTH_PROVIDER_LABELS: Record<OAuthProviderSlug, string> = {
  github: "GitHub",
  google: "Google",
  x: "X",
};

export function parseOAuthProviderSlug(raw: string): OAuthProviderSlug | null {
  switch (raw.trim().toLowerCase()) {
    case "github":
      return "github";
    case "google":
      return "google";
    case "x":
      return "x";
    default:
      return null;
  }
}

export function providerSlugFromId(id: number): OAuthProviderSlug | null {
  if (id === 1) return "github";
  if (id === 2) return "google";
  if (id === 3) return "x";
  return null;
}

export function getOAuthProviderCredentials(
  env: Env,
  provider: OAuthProviderSlug,
): { clientId: string; clientSecret: string } | null {
  let clientId = "";
  let clientSecret = "";
  if (provider === "github") {
    clientId = (env.GITHUB_OAUTH_CLIENT_ID ?? "").trim();
    clientSecret = (env.GITHUB_OAUTH_CLIENT_SECRET ?? "").trim();
  } else if (provider === "google") {
    clientId = (env.GOOGLE_OAUTH_CLIENT_ID ?? "").trim();
    clientSecret = (env.GOOGLE_OAUTH_CLIENT_SECRET ?? "").trim();
  } else {
    clientId = (env.X_OAUTH_CLIENT_ID ?? "").trim();
    clientSecret = (env.X_OAUTH_CLIENT_SECRET ?? "").trim();
  }
  if (!clientId || !clientSecret) return null;
  return { clientId, clientSecret };
}

export function listConfiguredOAuthProviders(env: Env): OAuthProviderSlug[] {
  const out: OAuthProviderSlug[] = [];
  for (const p of ["github", "google", "x"] as const) {
    if (getOAuthProviderCredentials(env, p) !== null) out.push(p);
  }
  return out;
}

export async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const verifier = bytesToBase64Url(raw);
  const digest = await sha256(enc.encode(verifier));
  const challenge = bytesToBase64Url(digest);
  return { verifier, challenge };
}

export async function hashOAuthState(rawState: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpoauthstate1:${rawState}`));
}

export async function hashOAuthBinding(rawBinding: string): Promise<Uint8Array> {
  return sha256(enc.encode(`mpoauthbind1:${rawBinding}`));
}

export async function hashOAuthSubject(
  providerId: OAuthProviderId,
  rawSubject: string,
): Promise<Uint8Array> {
  return sha256(enc.encode(`mpoauthsub1:${providerId}:${rawSubject}`));
}

export function oauthCallbackUrl(env: Env, provider: OAuthProviderSlug): string {
  const base = (env.PUBLIC_SITE_URL || "https://multiplayer.tech").replace(/\/+$/, "");
  return `${base}/login/oauth/${provider}/callback`;
}

export function buildOAuthAuthorizeUrl(params: {
  provider: OAuthProviderSlug;
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  oidcNonce: string;
}): string {
  if (params.provider === "github") {
    const u = new URL("https://github.com/login/oauth/authorize");
    u.searchParams.set("client_id", params.clientId);
    u.searchParams.set("redirect_uri", params.redirectUri);
    u.searchParams.set("scope", "read:user");
    u.searchParams.set("state", params.state);
    u.searchParams.set("code_challenge", params.codeChallenge);
    u.searchParams.set("code_challenge_method", "S256");
    return u.toString();
  }
  if (params.provider === "google") {
    const u = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    u.searchParams.set("client_id", params.clientId);
    u.searchParams.set("redirect_uri", params.redirectUri);
    u.searchParams.set("response_type", "code");
    u.searchParams.set("scope", "openid profile");
    u.searchParams.set("state", params.state);
    u.searchParams.set("nonce", params.oidcNonce);
    u.searchParams.set("code_challenge", params.codeChallenge);
    u.searchParams.set("code_challenge_method", "S256");
    u.searchParams.set("prompt", "select_account");
    return u.toString();
  }
  const u = new URL("https://x.com/i/oauth2/authorize");
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", params.clientId);
  u.searchParams.set("redirect_uri", params.redirectUri);
  u.searchParams.set("scope", "users.read tweet.read");
  u.searchParams.set("state", params.state);
  u.searchParams.set("code_challenge", params.codeChallenge);
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

function sanitizeSuggestedHandle(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/_+/g, "_")
    .slice(0, 28);
  return cleaned.length >= 3 ? cleaned : "";
}

export interface VerifiedOAuthIdentity {
  provider: OAuthProviderSlug;
  providerId: OAuthProviderId;
  rawSubject: string;
  subjectHash: Uint8Array;
  providerLabel: string;
  suggestedHandle: string;
}

export async function exchangeOAuthCodeForIdentity(params: {
  env: Env;
  provider: OAuthProviderSlug;
  code: string;
  codeVerifier: string;
  redirectUri: string;
  expectedNonce: string;
  nowMs: number;
}): Promise<{ ok: true; identity: VerifiedOAuthIdentity } | { ok: false; status: number; error: string }> {
  const creds = getOAuthProviderCredentials(params.env, params.provider);
  if (!creds) {
    return { ok: false, status: 503, error: "oauth_provider_unconfigured" };
  }
  const providerId = OAUTH_PROVIDER_IDS[params.provider];

  if (params.provider === "github") {
    let tokResp: Response;
    try {
      tokResp = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          "user-agent": "multiplayer.tech",
        },
        body: new URLSearchParams({
          client_id: creds.clientId,
          client_secret: creds.clientSecret,
          code: params.code,
          redirect_uri: params.redirectUri,
          code_verifier: params.codeVerifier,
        }).toString(),
        signal: AbortSignal.timeout(8_000),
      });
    } catch {
      return { ok: false, status: 502, error: "oauth_exchange_failed" };
    }
    if (!tokResp.ok) return { ok: false, status: 502, error: "oauth_exchange_failed" };
    let tokJson: Record<string, unknown>;
    try {
      tokJson = (await tokResp.json()) as Record<string, unknown>;
    } catch {
      return { ok: false, status: 502, error: "oauth_exchange_failed" };
    }
    const accessToken = typeof tokJson.access_token === "string" ? tokJson.access_token : "";
    if (!accessToken) return { ok: false, status: 401, error: "oauth_exchange_failed" };

    let userResp: Response;
    try {
      userResp = await fetch("https://api.github.com/user", {
        headers: {
          authorization: `Bearer ${accessToken}`,
          accept: "application/vnd.github+json",
          "user-agent": "multiplayer.tech",
        },
        signal: AbortSignal.timeout(8_000),
      });
    } catch {
      return { ok: false, status: 502, error: "oauth_userinfo_failed" };
    }
    if (!userResp.ok) return { ok: false, status: 502, error: "oauth_userinfo_failed" };
    let userJson: Record<string, unknown>;
    try {
      userJson = (await userResp.json()) as Record<string, unknown>;
    } catch {
      return { ok: false, status: 502, error: "oauth_userinfo_failed" };
    }
    const rawId = userJson.id;
    if (typeof rawId !== "number" || !Number.isSafeInteger(rawId) || rawId <= 0) {
      return { ok: false, status: 502, error: "oauth_invalid_subject" };
    }
    const rawSubject = String(rawId);
    const login = typeof userJson.login === "string" ? sanitizePrintableText(userJson.login, 39) : "";
    const subjectHash = await hashOAuthSubject(providerId, rawSubject);
    return {
      ok: true,
      identity: {
        provider: "github",
        providerId,
        rawSubject,
        subjectHash,
        providerLabel: login ? `@${login}` : `GitHub #${rawSubject}`,
        suggestedHandle: sanitizeSuggestedHandle(login),
      },
    };
  }

  if (params.provider === "google") {
    let tokResp: Response;
    try {
      tokResp = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          "user-agent": "multiplayer.tech",
        },
        body: new URLSearchParams({
          client_id: creds.clientId,
          client_secret: creds.clientSecret,
          code: params.code,
          redirect_uri: params.redirectUri,
          code_verifier: params.codeVerifier,
          grant_type: "authorization_code",
        }).toString(),
        signal: AbortSignal.timeout(8_000),
      });
    } catch {
      return { ok: false, status: 502, error: "oauth_exchange_failed" };
    }
    if (!tokResp.ok) return { ok: false, status: 502, error: "oauth_exchange_failed" };
    let tokJson: Record<string, unknown>;
    try {
      tokJson = (await tokResp.json()) as Record<string, unknown>;
    } catch {
      return { ok: false, status: 502, error: "oauth_exchange_failed" };
    }
    const idToken = typeof tokJson.id_token === "string" ? tokJson.id_token : "";
    const jwtParts = idToken.split(".");
    if (jwtParts.length !== 3) {
      return { ok: false, status: 401, error: "oauth_invalid_id_token" };
    }
    const payloadBytes = base64UrlToBytes(jwtParts[1]!);
    if (!payloadBytes || payloadBytes.byteLength > 8192) {
      return { ok: false, status: 401, error: "oauth_invalid_id_token" };
    }
    let claims: Record<string, unknown>;
    try {
      claims = JSON.parse(dec.decode(payloadBytes)) as Record<string, unknown>;
    } catch {
      return { ok: false, status: 401, error: "oauth_invalid_id_token" };
    }
    const iss = typeof claims.iss === "string" ? claims.iss : "";
    const aud = typeof claims.aud === "string" ? claims.aud : "";
    const exp = typeof claims.exp === "number" ? claims.exp : 0;
    const nonce = typeof claims.nonce === "string" ? claims.nonce : "";
    const sub = typeof claims.sub === "string" ? claims.sub.trim() : "";
    if (
      (iss !== "https://accounts.google.com" && iss !== "accounts.google.com") ||
      aud !== creds.clientId ||
      exp * 1000 <= params.nowMs ||
      !params.expectedNonce ||
      nonce !== params.expectedNonce ||
      !/^[A-Za-z0-9._-]{1,255}$/.test(sub)
    ) {
      return { ok: false, status: 401, error: "oauth_invalid_id_token" };
    }
    const nameStr = typeof claims.name === "string" ? sanitizePrintableText(claims.name, 48) : "";
    const givenStr =
      typeof claims.given_name === "string" ? sanitizePrintableText(claims.given_name, 32) : "";
    const subjectHash = await hashOAuthSubject(providerId, sub);
    return {
      ok: true,
      identity: {
        provider: "google",
        providerId,
        rawSubject: sub,
        subjectHash,
        providerLabel: nameStr || "Google account",
        suggestedHandle: sanitizeSuggestedHandle(givenStr || nameStr),
      },
    };
  }

  // X (Twitter) OAuth 2.0 + PKCE (Confidential Client Basic Auth)
  const basicAuth = btoa(`${creds.clientId}:${creds.clientSecret}`);
  let tokResp: Response;
  try {
    tokResp = await fetch("https://api.x.com/2/oauth2/token", {
      method: "POST",
      headers: {
        authorization: `Basic ${basicAuth}`,
        accept: "application/json",
        "content-type": "application/x-www-form-urlencoded",
        "user-agent": "multiplayer.tech",
      },
      body: new URLSearchParams({
        code: params.code,
        grant_type: "authorization_code",
        redirect_uri: params.redirectUri,
        code_verifier: params.codeVerifier,
      }).toString(),
      signal: AbortSignal.timeout(8_000),
    });
  } catch {
    return { ok: false, status: 502, error: "oauth_exchange_failed" };
  }
  if (!tokResp.ok) return { ok: false, status: 502, error: "oauth_exchange_failed" };
  let tokJson: Record<string, unknown>;
  try {
    tokJson = (await tokResp.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, status: 502, error: "oauth_exchange_failed" };
  }
  const accessToken = typeof tokJson.access_token === "string" ? tokJson.access_token : "";
  if (!accessToken) return { ok: false, status: 401, error: "oauth_exchange_failed" };

  let userResp: Response;
  try {
    userResp = await fetch("https://api.x.com/2/users/me", {
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
        "user-agent": "multiplayer.tech",
      },
      signal: AbortSignal.timeout(8_000),
    });
  } catch {
    return { ok: false, status: 502, error: "oauth_userinfo_failed" };
  }
  if (!userResp.ok) return { ok: false, status: 502, error: "oauth_userinfo_failed" };
  let userJson: Record<string, unknown>;
  try {
    userJson = (await userResp.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, status: 502, error: "oauth_userinfo_failed" };
  }
  const dataObj =
    typeof userJson.data === "object" && userJson.data !== null && !Array.isArray(userJson.data)
      ? (userJson.data as Record<string, unknown>)
      : null;
  const rawSubject = typeof dataObj?.id === "string" ? dataObj.id.trim() : "";
  if (!/^[0-9]{1,32}$/.test(rawSubject)) {
    return { ok: false, status: 502, error: "oauth_invalid_subject" };
  }
  const username =
    typeof dataObj?.username === "string" ? sanitizePrintableText(dataObj.username, 32) : "";
  const subjectHash = await hashOAuthSubject(providerId, rawSubject);
  return {
    ok: true,
    identity: {
      provider: "x",
      providerId,
      rawSubject,
      subjectHash,
      providerLabel: username ? `@${username}` : `X #${rawSubject}`,
      suggestedHandle: sanitizeSuggestedHandle(username),
    },
  };
}

// ---------------------------------------------------------------------------
// HKDF-AES-256-GCM Sealed Pending OAuth Handle-Claim Cookie (`__Host-mp_oauth_claim`)
// ---------------------------------------------------------------------------

const OAUTH_CLAIM_INFO = "mp-oauth-claim-cookie-v1";
const OAUTH_CLAIM_AAD = enc.encode(OAUTH_CLAIM_INFO);

export interface OAuthClaimCookiePayload {
  providerId: OAuthProviderId;
  subjectHashHex: string;
  providerLabel: string;
  suggestedHandle: string;
  nextPath: string;
  cliUserCode: string;
  expiresAtMs: number;
}

export async function sealOAuthClaimCookie(
  payload: OAuthClaimCookiePayload,
  kekSecret: string | undefined,
  allowDevFallback = false,
): Promise<string> {
  const key = await deriveHkdfAesGcmKey(kekSecret, OAUTH_CLAIM_INFO, allowDevFallback);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const pt = enc.encode(
    JSON.stringify({
      p: payload.providerId,
      s: payload.subjectHashHex,
      l: payload.providerLabel.slice(0, 64),
      h: payload.suggestedHandle.slice(0, 32),
      n: payload.nextPath.slice(0, 128),
      u: payload.cliUserCode.slice(0, 16),
      e: payload.expiresAtMs,
    }),
  );
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: OAUTH_CLAIM_AAD }, key, pt),
  );
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(ct, 12);
  return bytesToBase64Url(out);
}

export async function unsealOAuthClaimCookie(
  cookieValue: string,
  kekSecret: string | undefined,
  nowMs: number,
  allowDevFallback = false,
): Promise<{ ok: true; payload: OAuthClaimCookiePayload } | { ok: false }> {
  if (!cookieValue || cookieValue.length > 768) return { ok: false };
  const blob = base64UrlToBytes(cookieValue);
  if (!blob || blob.byteLength < 12 + 16 + 2) return { ok: false };
  const iv = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  try {
    const key = await deriveHkdfAesGcmKey(kekSecret, OAUTH_CLAIM_INFO, allowDevFallback);
    const pt = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: OAUTH_CLAIM_AAD }, key, ct),
    );
    const obj = JSON.parse(dec.decode(pt)) as Record<string, unknown>;
    const providerId = obj.p === 1 || obj.p === 2 || obj.p === 3 ? obj.p : null;
    const subjectHashHex = typeof obj.s === "string" ? obj.s : "";
    const providerLabel = typeof obj.l === "string" ? obj.l : "";
    const suggestedHandle = typeof obj.h === "string" ? obj.h : "";
    const nextPath = typeof obj.n === "string" ? obj.n : "/account/";
    const cliUserCode = typeof obj.u === "string" ? obj.u : "";
    const expiresAtMs = typeof obj.e === "number" ? obj.e : 0;
    if (
      providerId === null ||
      !/^[0-9a-f]{64}$/.test(subjectHashHex) ||
      !Number.isSafeInteger(expiresAtMs) ||
      expiresAtMs <= nowMs
    ) {
      return { ok: false };
    }
    return {
      ok: true,
      payload: {
        providerId,
        subjectHashHex,
        providerLabel,
        suggestedHandle,
        nextPath,
        cliUserCode,
        expiresAtMs,
      },
    };
  } catch {
    return { ok: false };
  }
}

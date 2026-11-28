import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToBase64Url } from "../src/binary";
import { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import type { Env } from "../src/types";

const AUTHORITY = "api.multiplayer.tech";

let ipSeq = 20;
function nextIp(): string {
  return `198.51.100.${(ipSeq++ % 220) + 10}`;
}

function makeOAuthPortalEnv(): PortalEnv {
  const oauthEnv: Env = {
    ...env,
    GITHUB_OAUTH_CLIENT_ID: "gh-test-client-id",
    GITHUB_OAUTH_CLIENT_SECRET: "gh-test-client-secret",
    GOOGLE_OAUTH_CLIENT_ID: "google-test-client-id",
    GOOGLE_OAUTH_CLIENT_SECRET: "google-test-client-secret",
    X_OAUTH_CLIENT_ID: "x-test-client-id",
    X_OAUTH_CLIENT_SECRET: "x-test-client-secret",
  };
  const rpc = new PortalRpc(
    { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext,
    oauthEnv,
  );
  return {
    PORTAL_RPC: rpc,
    ALLOWED_PORTAL_HOST: "multiplayer.tech",
    API_BASE_URL: `https://${AUTHORITY}`,
  };
}

function extractCookie(resp: Response, name: string): string | null {
  const h = resp.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof h.getSetCookie === "function"
      ? h.getSetCookie()
      : [resp.headers.get("set-cookie") ?? ""];
  for (const raw of list) {
    const m = raw.match(new RegExp(`^${name}=([^;]*)`));
    if (m) return m[1]!;
  }
  return null;
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const hdr = bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const body = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${hdr}.${body}.fakesig`;
}

beforeAll(async () => {
  await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invites (
        invite_id         INTEGER PRIMARY KEY CHECK (invite_id >= 1 AND invite_id <= 9007199254740991),
        issuer_account_id INTEGER,
        waitlist_id       INTEGER,
        secret_hash       BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
        max_uses          INTEGER NOT NULL DEFAULT 1,
        use_count         INTEGER NOT NULL DEFAULT 0,
        expires_at_ms     INTEGER NOT NULL,
        revoked_at_ms     INTEGER,
        created_at_ms     INTEGER NOT NULL,
        invite_kind       INTEGER NOT NULL DEFAULT 0,
        mint_nonce_hash   BLOB
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invite_quotas (
        account_id    INTEGER PRIMARY KEY,
        max_total     INTEGER NOT NULL DEFAULT 0,
        max_active    INTEGER NOT NULL DEFAULT 2,
        updated_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS accounts_index (
        account_id    INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991),
        handle        TEXT NOT NULL,
        handle_norm   TEXT NOT NULL UNIQUE,
        root_pubkey   BLOB NOT NULL UNIQUE CHECK (length(root_pubkey) = 32),
        status        INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invite_redemptions (
        redemption_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        invite_id         INTEGER NOT NULL,
        account_id        INTEGER NOT NULL UNIQUE,
        idempotency_hash  BLOB NOT NULL UNIQUE,
        root_pubkey       BLOB NOT NULL,
        device_id         INTEGER NOT NULL,
        device_pubkey     BLOB NOT NULL,
        device_cwt        BLOB NOT NULL,
        handle            TEXT NOT NULL,
        redeemed_at_ms    INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS handle_holds (
        hold_id           INTEGER PRIMARY KEY AUTOINCREMENT,
        handle_norm       TEXT NOT NULL UNIQUE,
        former_account_id INTEGER NOT NULL,
        expires_at_ms     INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_passkey_challenges (
        challenge_hash       BLOB PRIMARY KEY,
        browser_binding_hash BLOB NOT NULL,
        ip_prefix_hash       BLOB NOT NULL,
        purpose              INTEGER NOT NULL,
        account_id           INTEGER,
        created_at_ms        INTEGER NOT NULL,
        expires_at_ms        INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS cloud_account_emails (
        email_hash    BLOB PRIMARY KEY CHECK (length(email_hash) = 32),
        account_id    INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
        created_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS orgs (
        org_id               INTEGER PRIMARY KEY,
        slug                 TEXT NOT NULL UNIQUE,
        display_name         TEXT NOT NULL,
        status               INTEGER NOT NULL DEFAULT 0,
        external_policy      INTEGER NOT NULL DEFAULT 0,
        require_force_relays INTEGER NOT NULL DEFAULT 0,
        max_seats            INTEGER NOT NULL DEFAULT 25,
        policy_version       INTEGER NOT NULL DEFAULT 1,
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_members (
        org_id        INTEGER NOT NULL,
        account_id    INTEGER NOT NULL,
        role          INTEGER NOT NULL DEFAULT 0,
        status        INTEGER NOT NULL DEFAULT 0,
        joined_at_ms  INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (org_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_accounts (
        account_id    INTEGER PRIMARY KEY,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_rooms (
        party_id      INTEGER PRIMARY KEY,
        guest_count   INTEGER NOT NULL DEFAULT 0,
        member_count  INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS oauth_identities (
        oauth_link_id         INTEGER PRIMARY KEY CHECK (oauth_link_id >= 1 AND oauth_link_id <= 9007199254740991),
        account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
        provider_id           INTEGER NOT NULL CHECK (provider_id IN (1, 2, 3)),
        provider_subject_hash BLOB NOT NULL CHECK (length(provider_subject_hash) = 32),
        provider_label        TEXT NOT NULL DEFAULT '',
        created_at_ms         INTEGER NOT NULL,
        updated_at_ms         INTEGER NOT NULL,
        UNIQUE (provider_id, provider_subject_hash),
        UNIQUE (account_id, provider_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS oauth_auth_states (
        state_id             INTEGER PRIMARY KEY CHECK (state_id >= 1 AND state_id <= 9007199254740991),
        state_hash           BLOB NOT NULL UNIQUE CHECK (length(state_hash) = 32),
        browser_binding_hash BLOB NOT NULL CHECK (length(browser_binding_hash) = 32),
        provider_id          INTEGER NOT NULL CHECK (provider_id IN (1, 2, 3)),
        mode                 INTEGER NOT NULL CHECK (mode IN (0, 1)),
        link_account_id      INTEGER,
        pkce_verifier        TEXT NOT NULL,
        oidc_nonce           TEXT NOT NULL DEFAULT '',
        next_path            TEXT NOT NULL DEFAULT '/account/',
        cli_user_code        TEXT NOT NULL DEFAULT '',
        ip_prefix_hash       BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
        created_at_ms        INTEGER NOT NULL,
        expires_at_ms        INTEGER NOT NULL
      )`),
  ]);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Wave 4 Social OAuth 2.0 + PKCE (GitHub, Google, X)", () => {
  it("1. GitHub OAuth signup -> handle claim -> returning sign-in + state-binding CSRF + lockout check", async () => {
    const portalEnv = makeOAuthPortalEnv();
    const ip = nextIp();

    // /login displays all 3 configured providers
    const loginPage = await handlePortalFetch(
      new Request("https://multiplayer.tech/login", { headers: { "cf-connecting-ip": ip } }),
      portalEnv,
    );
    expect(loginPage.status).toBe(200);
    const loginHtml = await loginPage.text();
    expect(loginHtml).toContain("Continue with GitHub");
    expect(loginHtml).toContain("Continue with Google");
    expect(loginHtml).toContain("Continue with X");

    // Start GitHub OAuth
    const startResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/github/start", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: "next=%2Faccount%2F",
      }),
      portalEnv,
    );
    expect(startResp.status).toBe(303);
    const authUrl = new URL(startResp.headers.get("location")!);
    expect(authUrl.origin).toBe("https://github.com");
    expect(authUrl.searchParams.get("scope")).toBe("read:user");
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    const state = authUrl.searchParams.get("state")!;
    const stateCookie = extractCookie(startResp, "__Host-mp_oauth_state")!;
    expect(stateCookie).toBeTruthy();

    // Wrong browser cookie MUST fail state check (login-CSRF defense)
    const badCb = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/github/callback?code=ghcode1&state=${state}`, {
        headers: {
          cookie: "__Host-mp_oauth_state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "cf-connecting-ip": ip,
        },
      }),
      portalEnv,
    );
    expect(badCb.status).toBe(303);
    expect(badCb.headers.get("location")).toContain("oauth_err=failed");

    let ghLoginName = "octocat_dev";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://github.com/login/oauth/access_token") {
        expect(String(init?.body ?? "")).toContain("code_verifier=");
        return new Response(JSON.stringify({ access_token: "gho_test_token" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "https://api.github.com/user") {
        return new Response(JSON.stringify({ id: 987654321, login: ghLoginName }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    // Valid callback for new GitHub subject -> redirects to /login/oauth/claim with sealed claim cookie
    const cbResp = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/github/callback?code=ghcode1&state=${state}`, {
        headers: { cookie: `__Host-mp_oauth_state=${stateCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(cbResp.status).toBe(303);
    expect(cbResp.headers.get("location")).toBe("/login/oauth/claim");
    const claimCookie = extractCookie(cbResp, "__Host-mp_oauth_claim")!;
    expect(claimCookie).toBeTruthy();

    // GET /login/oauth/claim shows prefilled handle suggestion
    const claimPage = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/claim", {
        headers: { cookie: `__Host-mp_oauth_claim=${claimCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(claimPage.status).toBe(200);
    expect(await claimPage.text()).toContain("octocat_dev");

    // POST /login/oauth/claim creates new account + links immutable GitHub ID + signs in!
    const createResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/claim", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_oauth_claim=${claimCookie}`,
          "cf-connecting-ip": ip,
        },
        body: "handle=octocat_dev",
      }),
      portalEnv,
    );
    expect(createResp.status).toBe(303);
    expect(createResp.headers.get("location")).toBe("/account/");
    const sessCookie = extractCookie(createResp, "__Host-mp_session")!;
    expect(sessCookie).toBeTruthy();

    // Returning GitHub login (even after GitHub username rename!) signs straight into @octocat_dev!
    ghLoginName = "octocat_renamed";
    const start2 = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/github/start", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: "next=%2Faccount%2F",
      }),
      portalEnv,
    );
    const state2 = new URL(start2.headers.get("location")!).searchParams.get("state")!;
    const stateCookie2 = extractCookie(start2, "__Host-mp_oauth_state")!;
    const cb2 = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/github/callback?code=ghcode2&state=${state2}`, {
        headers: { cookie: `__Host-mp_oauth_state=${stateCookie2}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(cb2.status).toBe(303);
    expect(cb2.headers.get("location")).toBe("/account/");
    expect(extractCookie(cb2, "__Host-mp_session")).toBeTruthy();

    // Unlinking the ONLY login method is BLOCKED (last_login_method)!
    const acctPage = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${sessCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(acctPage.status).toBe(200);
    const acctHtml = await acctPage.text();
    expect(acctHtml).toContain("Connected accounts (OAuth)");
    expect(acctHtml).toContain("@octocat_renamed");
    const unlinkCsrf = acctHtml.match(
      /action="\/account\/oauth\/unlink"[^>]*>[\s\S]*?name="csrf" value="([0-9a-f]{64})"/,
    )![1]!;
    const unlinkFail = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/oauth/unlink", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessCookie}`,
          "cf-connecting-ip": ip,
        },
        body: `csrf=${unlinkCsrf}&provider=github`,
      }),
      portalEnv,
    );
    expect(unlinkFail.status).toBe(303);
    expect(unlinkFail.headers.get("location")).toBe("/account/?oauth_err=last_login_method");
  });

  it("2. Google OIDC (strict nonce verification) & X OAuth 2.0 + PKCE Basic Auth link/unlink on /account/", async () => {
    const portalEnv = makeOAuthPortalEnv();
    const ip = nextIp();

    // Start Google OIDC
    const gStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/google/start", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: "next=%2Faccount%2F",
      }),
      portalEnv,
    );
    expect(gStart.status).toBe(303);
    const gAuthUrl = new URL(gStart.headers.get("location")!);
    expect(gAuthUrl.origin).toBe("https://accounts.google.com");
    expect(gAuthUrl.searchParams.get("scope")).toBe("openid profile");
    const gState = gAuthUrl.searchParams.get("state")!;
    const gNonce = gAuthUrl.searchParams.get("nonce")!;
    const gStateCookie = extractCookie(gStart, "__Host-mp_oauth_state")!;

    let returnedNonce = gNonce;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://oauth2.googleapis.com/token") {
        const idToken = makeFakeJwt({
          iss: "https://accounts.google.com",
          aud: "google-test-client-id",
          sub: "109876543210987654321",
          nonce: returnedNonce,
          name: "Ada Lovelace",
          given_name: "ada",
          exp: Math.floor(Date.now() / 1000) + 3600,
        });
        return new Response(JSON.stringify({ id_token: idToken, access_token: "ya29.test" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "https://api.x.com/2/oauth2/token") {
        const hdrs = init?.headers as Record<string, string> | undefined;
        expect(hdrs?.authorization).toBe(`Basic ${btoa("x-test-client-id:x-test-client-secret")}`);
        return new Response(JSON.stringify({ access_token: "x_tok_123" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === "https://api.x.com/2/users/me") {
        return new Response(JSON.stringify({ data: { id: "44196397", username: "ada_on_x" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const gCb = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/google/callback?code=gcode1&state=${gState}`, {
        headers: { cookie: `__Host-mp_oauth_state=${gStateCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(gCb.status).toBe(303);
    expect(gCb.headers.get("location")).toBe("/login/oauth/claim");
    const gClaimCookie = extractCookie(gCb, "__Host-mp_oauth_claim")!;

    const gCreate = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/claim", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_oauth_claim=${gClaimCookie}`,
          "cf-connecting-ip": ip,
        },
        body: "handle=ada_dev",
      }),
      portalEnv,
    );
    expect(gCreate.status).toBe(303);
    const adaSession = extractCookie(gCreate, "__Host-mp_session")!;
    expect(adaSession).toBeTruthy();

    // Verify wrong Google OIDC nonce is rejected!
    const gStartBad = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/google/start", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: "next=%2Faccount%2F",
      }),
      portalEnv,
    );
    const gStateBad = new URL(gStartBad.headers.get("location")!).searchParams.get("state")!;
    const gCookieBad = extractCookie(gStartBad, "__Host-mp_oauth_state")!;
    returnedNonce = "wrong_nonce_value";
    const gCbBad = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/google/callback?code=gcode2&state=${gStateBad}`, {
        headers: { cookie: `__Host-mp_oauth_state=${gCookieBad}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(gCbBad.status).toBe(303);
    expect(gCbBad.headers.get("location")).toBe("/login?oauth_err=failed");

    // Link X (Twitter) from /account/!
    const acctPage = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${adaSession}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    const acctHtml = await acctPage.text();
    const xLinkCsrf = acctHtml.match(
      /action="\/login\/oauth\/x\/start"[^>]*>[\s\S]*?name="csrf" value="([0-9a-f]{64})"/,
    )![1]!;
    const unlinkCsrf = acctHtml.match(
      /action="\/account\/oauth\/unlink"[^>]*>[\s\S]*?name="csrf" value="([0-9a-f]{64})"/,
    )![1]!;

    const xStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/x/start", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${adaSession}`,
          "cf-connecting-ip": ip,
        },
        body: `csrf=${xLinkCsrf}&mode=link`,
      }),
      portalEnv,
    );
    expect(xStart.status).toBe(303);
    const xAuthUrl = new URL(xStart.headers.get("location")!);
    expect(xAuthUrl.origin).toBe("https://x.com");
    expect(xAuthUrl.searchParams.get("scope")).toBe("users.read tweet.read");
    const xState = xAuthUrl.searchParams.get("state")!;
    const xStateCookie = extractCookie(xStart, "__Host-mp_oauth_state")!;

    const xCb = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login/oauth/x/callback?code=xcode1&state=${xState}`, {
        headers: {
          cookie: `__Host-mp_session=${adaSession}; __Host-mp_oauth_state=${xStateCookie}`,
          "cf-connecting-ip": ip,
        },
      }),
      portalEnv,
    );
    expect(xCb.status).toBe(303);
    expect(xCb.headers.get("location")).toBe("/account/?oauth=linked");

    // With BOTH Google + X linked, unlinking Google now succeeds!
    const unlinkOk = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/oauth/unlink", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${adaSession}`,
          "cf-connecting-ip": ip,
        },
        body: `csrf=${unlinkCsrf}&provider=google`,
      }),
      portalEnv,
    );
    expect(unlinkOk.status).toBe(303);
    expect(unlinkOk.headers.get("location")).toBe("/account/?oauth=unlinked");
  });
});

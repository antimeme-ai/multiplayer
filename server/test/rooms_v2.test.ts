import { env, runDurableObjectAlarm, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  hashAccountInviteSecret,
  MP1_PING_TEXT,
  MP1_PONG_TEXT,
  randomGlobalId,
  sha256,
} from "../src/binary";
import {
  decryptCloudSigningSeed,
  encryptCloudSigningSeed,
  generateCloudEd25519Keypair,
  hashEmailMagicCode,
  hashEmailNormalized,
  makeDefaultMp2Endpoint,
  mintServerDeviceCwt,
  MissingCryptoSecretError,
  MP2_PING_TEXT,
  MP2_PONG_TEXT,
  ROOM_CODE_REGEX,
  signGuestRoomToken,
  verifyGuestRoomToken,
} from "../src/cloud_crypto";
import worker, { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import { buildHandoffPopMessage, mintRoomHandoffToken, ROOM_ORIGIN } from "../src/room_client/handoff";
import { handleRoomFetch, ROOM_SESSION_COOKIE, type RoomEnv } from "../src/room_worker";
import {
  getPublicRoomByCode,
  getPublicRoomByHandle,
  handleAuthEmailStart,
  issueRoomGuestToken,
} from "../src/rooms_and_cloud";
import { PARTY_LOG_JS, renderPublicPartyPage, renderSignedInPartyRoomPage } from "../src/web_party_ui";
import {
  wasmMlsVerifyDeviceBinding,
  wasmMlsVerifyDeviceList,
  wasmVerifyDeviceCwt,
} from "../src/wasm_bridge";

const AUTHORITY = "api.multiplayer.tech";
const enc = new TextEncoder();

interface KeyPair {
  privateKey: CryptoKey;
  publicKey: Uint8Array;
}

async function genEd25519(): Promise<KeyPair> {
  const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { privateKey: kp.privateKey, publicKey: raw };
}

async function signEd25519(sk: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  return new Uint8Array(await crypto.subtle.sign("Ed25519", sk, copy));
}

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function randomNonce(): string {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return bytesToBase64Url(b);
}

async function signedRequest(opts: {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  pathAndQuery: string;
  keyid: string;
  signingKey: CryptoKey;
  bodyObj?: unknown;
  extraHeaders?: Record<string, string>;
}): Promise<Request> {
  const url = new URL(`https://${AUTHORITY}${opts.pathAndQuery}`);
  const hasBodyMethod = opts.method !== "GET";
  const bodyBytes =
    hasBodyMethod && opts.bodyObj !== undefined
      ? enc.encode(JSON.stringify(opts.bodyObj))
      : new Uint8Array(0);
  const queryComp = url.search.length > 0 ? url.search : "?";

  const nowSec = Math.floor(Date.now() / 1000);
  const created = nowSec - 5;
  const expires = nowSec + 55;
  const nonce = randomNonce();

  const headers = new Headers(opts.extraHeaders ?? {});
  const comps = hasBodyMethod
    ? '("@method" "@authority" "@path" "@query" "content-type" "content-digest")'
    : '("@method" "@authority" "@path" "@query")';
  const params = `${comps};created=${created};expires=${expires};nonce="${nonce}";keyid="${opts.keyid}";alg="ed25519";tag="mp1"`;

  let base =
    `"@method": ${opts.method}\n` +
    `"@authority": ${AUTHORITY}\n` +
    `"@path": ${url.pathname}\n` +
    `"@query": ${queryComp}\n`;

  if (hasBodyMethod) {
    const ct = "application/json";
    const cd = `sha-256=:${bytesToBase64(await sha256(bodyBytes))}:`;
    headers.set("content-type", ct);
    headers.set("content-digest", cd);
    base += `"content-type": ${ct}\n"content-digest": ${cd}\n`;
  }
  base += `"@signature-params": ${params}`;

  const sig = await signEd25519(opts.signingKey, enc.encode(base));
  headers.set("signature-input", `mp1=${params}`);
  headers.set("signature", `mp1=:${bytesToBase64(sig)}:`);

  return new Request(url.toString(), {
    method: opts.method,
    headers,
    ...(hasBodyMethod ? { body: bodyBytes } : {}),
  });
}

function makeWsQueue(ws: WebSocket): {
  nextText(timeoutMs?: number): Promise<string>;
  nextJson<T = Record<string, unknown>>(timeoutMs?: number): Promise<T>;
  close(): void;
} {
  const queue: string[] = [];
  const waiters: Array<(s: string) => void> = [];
  ws.addEventListener("message", (ev) => {
    const data = typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer);
    const w = waiters.shift();
    if (w) w(data);
    else queue.push(data);
  });
  return {
    nextText(timeoutMs = 3000): Promise<string> {
      const queued = queue.shift();
      if (queued !== undefined) return Promise.resolve(queued);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws_message_timeout")), timeoutMs);
        waiters.push((val) => {
          clearTimeout(timer);
          resolve(val);
        });
      });
    },
    async nextJson<T = Record<string, unknown>>(timeoutMs = 3000): Promise<T> {
      const txt = await this.nextText(timeoutMs);
      return JSON.parse(txt) as T;
    },
    close() {
      try {
        ws.close(1000, "test_done");
      } catch {
        // ignore
      }
    },
  };
}

let testIpSeq = 10;
function nextTestIp(): string {
  return `203.0.113.${(testIpSeq++ % 240) + 1}`;
}

interface CloudUser {
  accountId: number;
  deviceId: number;
  handle: string;
  sessionToken: string;
  email: string;
  cliDevice?: KeyPair;
  cliDeviceId?: number;
  cliCwt?: Uint8Array;
  rootPubkey?: Uint8Array;
}

async function createCloudUserViaEmail(handle: string, email: string): Promise<CloudUser> {
  const ip = nextTestIp();
  const startResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ email }),
  });
  expect(startResp.status).toBe(200);

  // Set deterministic test code hash in D1 so test proves production zero-code-leakage behavior
  const testCode = "482910";
  const emailNorm = email.trim().toLowerCase();
  const [eHash, cHash] = await Promise.all([
    hashEmailNormalized(emailNorm),
    hashEmailMagicCode(emailNorm, testCode),
  ]);
  await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
    .bind(cHash, eHash)
    .run();

  const verResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ email, code: testCode, handle }),
  });
  expect(verResp.status).toBe(200);
  const verJson = (await verResp.json()) as {
    status: string;
    account_id: number;
    handle: string;
    device_id: number;
    session_token: string;
  };
  expect(verJson.status).toBe("signed_in");
  expect(verJson.handle).toBe(handle);
  expect(verJson.session_token.startsWith("mpcs1_")).toBe(true);

  return {
    accountId: verJson.account_id,
    deviceId: verJson.device_id,
    handle: verJson.handle,
    sessionToken: verJson.session_token,
    email,
  };
}

async function enrollCliDeviceViaFlow(
  user: CloudUser,
  client: "blackbird" | "outpost" = "blackbird",
  deviceLabel = "MacBook Pro",
): Promise<{
  device: KeyPair;
  deviceId: number;
  rootPubkey: Uint8Array;
  deviceCwt: Uint8Array;
  cwtExpiresMs: number;
  sessionToken: string;
  userCode: string;
  verifyUrl: string;
}> {
  const ip = nextTestIp();
  const device = await genEd25519();
  const startResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({
      device_pubkey_b64: bytesToBase64(device.publicKey),
      device_label: deviceLabel,
      client,
    }),
  });
  expect(startResp.status).toBe(200);
  const startJson = (await startResp.json()) as {
    flow_id: string;
    poll_token: string;
    user_code: string;
    verify_url: string;
    expires_at_ms: number;
  };
  expect(startJson.verify_url).toBe(`https://multiplayer.tech/login?code=${startJson.user_code}`);

  // Pending before browser approval
  const pollPending = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/poll`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ flow_id: startJson.flow_id, poll_token: startJson.poll_token }),
  });
  expect(pollPending.status).toBe(200);
  expect(((await pollPending.json()) as { status: string }).status).toBe("pending");

  // Approve using cloud session bearer token
  const approveResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/approve`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${user.sessionToken}`,
      "cf-connecting-ip": ip,
    },
    body: JSON.stringify({ user_code: startJson.user_code }),
  });
  expect(approveResp.status).toBe(200);

  // Poll after approval returns server-signed 7-day device_cwt + session_token
  const pollDone = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/poll`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ flow_id: startJson.flow_id, poll_token: startJson.poll_token }),
  });
  expect(pollDone.status).toBe(200);
  const doneJson = (await pollDone.json()) as {
    status: string;
    account_id: number;
    handle: string;
    device_id: number;
    root_pubkey_b64: string;
    device_cwt_b64: string;
    cwt_expires_ms: number;
    session_token: string;
  };
  expect(doneJson.status).toBe("approved");
  expect(doneJson.account_id).toBe(user.accountId);
  expect(doneJson.handle).toBe(user.handle);

  const rootPubkey = base64ToBytes(doneJson.root_pubkey_b64)!;
  const deviceCwt = base64ToBytes(doneJson.device_cwt_b64)!;
  return {
    device,
    deviceId: doneJson.device_id,
    rootPubkey,
    deviceCwt,
    cwtExpiresMs: doneJson.cwt_expires_ms,
    sessionToken: doneJson.session_token,
    userCode: startJson.user_code,
    verifyUrl: startJson.verify_url,
  };
}

function makePortalEnv(): PortalEnv {
  const rpc = new PortalRpc(
    { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext,
    env,
  );
  return {
    PORTAL_RPC: rpc,
    ALLOWED_PORTAL_HOST: "multiplayer.tech",
    API_BASE_URL: `https://${AUTHORITY}`,
  };
}

beforeAll(async () => {
  await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invites (
        invite_id         INTEGER PRIMARY KEY CHECK (invite_id >= 1 AND invite_id <= 9007199254740991),
        issuer_account_id INTEGER,
        waitlist_id       INTEGER,
        secret_hash       BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
        max_uses          INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND max_uses <= 100),
        use_count         INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
        expires_at_ms     INTEGER NOT NULL,
        revoked_at_ms     INTEGER,
        created_at_ms     INTEGER NOT NULL,
        invite_kind       INTEGER NOT NULL DEFAULT 0 CHECK (invite_kind IN (0, 1, 2)),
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
        invite_id         INTEGER NOT NULL REFERENCES account_invites(invite_id),
        account_id        INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
        idempotency_hash  BLOB NOT NULL UNIQUE CHECK (length(idempotency_hash) = 32),
        root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
        device_id         INTEGER NOT NULL,
        device_pubkey     BLOB NOT NULL CHECK (length(device_pubkey) = 32),
        device_cwt        BLOB NOT NULL CHECK (length(device_cwt) BETWEEN 1 AND 256),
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
      CREATE TABLE IF NOT EXISTS party_directory (
        party_id          INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991),
        leader_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
        state             INTEGER NOT NULL CHECK (state IN (0, 1)),
        created_at_ms     INTEGER NOT NULL,
        disbanded_at_ms   INTEGER,
        org_id            INTEGER,
        group_id          INTEGER,
        policy_version    INTEGER NOT NULL DEFAULT 0,
        e2ee_mode         INTEGER NOT NULL DEFAULT 0 CHECK (e2ee_mode IN (0, 1))
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_login_requests (
        user_code_hash          BLOB PRIMARY KEY,
        browser_binding_hash    BLOB NOT NULL UNIQUE,
        ip_prefix_hash          BLOB NOT NULL,
        status                  INTEGER NOT NULL DEFAULT 0,
        requester_country       TEXT NOT NULL DEFAULT '',
        requester_client        TEXT NOT NULL DEFAULT '',
        account_id              INTEGER,
        approved_device_id      INTEGER,
        approved_by_root        INTEGER NOT NULL DEFAULT 0,
        approved_session_epoch  INTEGER NOT NULL DEFAULT 0,
        approved_cwt_expires_ms INTEGER,
        created_at_ms           INTEGER NOT NULL,
        expires_at_ms           INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_passkey_routes (
        cred_id_hash  BLOB PRIMARY KEY,
        account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
        created_at_ms INTEGER NOT NULL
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
    // 0007_rooms_v2_and_cloud_auth.sql tables
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS room_directory (
        party_id           INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                           REFERENCES party_directory(party_id),
        room_code          TEXT NOT NULL CHECK (length(room_code) = 4),
        leader_account_id  INTEGER NOT NULL REFERENCES accounts_index(account_id),
        leader_handle_norm TEXT NOT NULL,
        party_name         TEXT NOT NULL DEFAULT '',
        visibility         INTEGER NOT NULL DEFAULT 1 CHECK (visibility IN (0, 1)),
        mp2_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (mp2_enabled IN (0, 1)),
        state              INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1)),
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_room_dir_active_code ON room_directory(room_code) WHERE state = 0`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_room_dir_active_handle ON room_directory(leader_handle_norm, state, updated_at_ms DESC)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_room_dir_active_leader ON room_directory(leader_account_id, state, updated_at_ms DESC)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS cloud_account_emails (
        email_hash    BLOB PRIMARY KEY CHECK (length(email_hash) = 32),
        account_id    INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
        created_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS auth_session_flows (
        flow_id         TEXT PRIMARY KEY,
        poll_token_hash BLOB NOT NULL UNIQUE CHECK (length(poll_token_hash) = 32),
        user_code_norm  TEXT NOT NULL UNIQUE,
        device_pubkey   BLOB NOT NULL CHECK (length(device_pubkey) = 32),
        device_label    TEXT NOT NULL DEFAULT '',
        client_kind     TEXT NOT NULL DEFAULT 'blackbird',
        status          INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1, 2)),
        account_id      INTEGER,
        handle          TEXT,
        device_id       INTEGER,
        root_pubkey     BLOB,
        device_cwt      BLOB,
        cwt_expires_ms  INTEGER,
        session_token   TEXT,
        ip_prefix_hash  BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
        created_at_ms   INTEGER NOT NULL,
        expires_at_ms   INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS email_magic_codes (
        email_hash    BLOB PRIMARY KEY CHECK (length(email_hash) = 32),
        code_hash     BLOB NOT NULL CHECK (length(code_hash) = 32),
        attempts      INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    // 0008_live_presence.sql tables
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_accounts (
        account_id    INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991)
                      REFERENCES accounts_index(account_id),
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_online_accounts_exp ON online_accounts(expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_rooms (
        party_id      INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                      REFERENCES party_directory(party_id),
        guest_count   INTEGER NOT NULL DEFAULT 0 CHECK (guest_count >= 0),
        member_count  INTEGER NOT NULL DEFAULT 0 CHECK (member_count >= 0),
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_online_rooms_exp ON online_rooms(expires_at_ms)`,
    ),
  ]);
});

describe("Room Protocol v2 (mp2), Cloud Auth & Browser Live Party Front Door", () => {
  it("1. Cloud account (custody_mode=0), CLI auth/session/start+poll, 7-day CWT mint & silent renew, and 32-device LRU eviction", async () => {
    const email = "antimeme@example.com";
    const ip = nextTestIp();

    // First-time email magic code without handle asks for handle
    const stResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": ip },
      body: JSON.stringify({ email }),
    });
    expect(stResp.status).toBe(200);
    const code = "123456";
    await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
      .bind(await hashEmailMagicCode(email, code), await hashEmailNormalized(email))
      .run();

    const needsHandle = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": ip },
      body: JSON.stringify({ email, code }),
    });
    expect(needsHandle.status).toBe(200);
    expect(((await needsHandle.json()) as { status: string }).status).toBe("needs_handle");

    // Claim @antimeme
    const createdResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": ip },
      body: JSON.stringify({ email, code, handle: "antimeme" }),
    });
    expect(createdResp.status).toBe(200);
    const created = (await createdResp.json()) as {
      account_id: number;
      handle: string;
      device_id: number;
      session_token: string;
    };
    expect(created.handle).toBe("antimeme");

    // Verify root_pubkey published to accounts_index identically to legacy accounts!
    const idxRow = await env.CONTROL_DB.prepare(
      "SELECT handle, length(root_pubkey) AS pk_len FROM accounts_index WHERE account_id = ?",
    )
      .bind(created.account_id)
      .first();
    expect(idxRow?.handle).toBe("antimeme");
    expect(Number(idxRow?.pk_len)).toBe(32);

    const cloudUser: CloudUser = {
      accountId: created.account_id,
      deviceId: created.device_id,
      handle: created.handle,
      sessionToken: created.session_token,
      email,
    };

    // CLI browser-first login flow: start -> pending -> approve -> poll -> server-signed 7-day CWT
    const cli = await enrollCliDeviceViaFlow(cloudUser, "blackbird", "Antimeme MacBook");
    const nowSec = Math.floor(Date.now() / 1000);
    const verifiedCwt = wasmVerifyDeviceCwt(cli.rootPubkey, cli.device.publicKey, nowSec, cli.deviceCwt);
    expect(verifiedCwt.ok).toBe(true);
    if (verifiedCwt.ok) {
      // ~7-day expiry
      expect(verifiedCwt.expSec - nowSec).toBeGreaterThan(6 * 86400);
      expect(verifiedCwt.expSec - nowSec).toBeLessThanOrEqual(7 * 86400 + 60);
    }

    // Silent 7-day renewal via RFC 9421 device-key auth on POST /v1/devices/me/renew
    const renewReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/devices/me/renew",
      keyid: `${cloudUser.accountId}.${cli.deviceId}`,
      signingKey: cli.device.privateKey,
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    const renewResp = await SELF.fetch(renewReq);
    expect(renewResp.status).toBe(200);
    const renewJson = (await renewResp.json()) as {
      device_id: number;
      device_cwt_b64: string;
      cwt_expires_ms: number;
    };
    expect(renewJson.device_id).toBe(cli.deviceId);
    const renewedCwt = base64ToBytes(renewJson.device_cwt_b64)!;
    expect(wasmVerifyDeviceCwt(cli.rootPubkey, cli.device.publicKey, nowSec, renewedCwt).ok).toBe(true);

    // 32-device cap with oldest-idle LRU eviction inside AccountDO
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(cloudUser.accountId)));
    let evictedAny: number | null = null;
    for (let i = 0; i < 32; i++) {
      const extraKp = await genEd25519();
      const res = await acctStub.enrollCloudDevice({
        devicePubkey: extraKp.publicKey,
        deviceLabel: `Box-${i}`,
        clientKind: "blackbird",
        nowMs: Date.now() + (i + 1) * 1000,
      });
      expect(res.ok).toBe(true);
      if (res.ok && res.evictedDeviceId !== null) {
        evictedAny = res.evictedDeviceId;
      }
    }
    expect(evictedAny).not.toBeNull();
    const me = await acctStub.getMe();
    expect(me.ok).toBe(true);
    if (me.ok) {
      const activeCount = me.devices.filter((d) => d.revoked_at_ms === null).length;
      expect(activeCount).toBe(32);
    }

    // Verify self-custody (custody_mode=1) account cannot use cloud /v1/devices/me/renew
    const legacyRoot = await genEd25519();
    const legacyDev = await genEd25519();
    const rawInv = new Uint8Array(32);
    crypto.getRandomValues(rawInv);
    const invId = randomGlobalId();
    await env.CONTROL_DB.prepare(
      `INSERT INTO account_invites (invite_id, secret_hash, max_uses, use_count, expires_at_ms, created_at_ms)
       VALUES (?, ?, 1, 0, ?, ?)`,
    )
      .bind(invId, await hashAccountInviteSecret(rawInv), Date.now() + 3_600_000, Date.now())
      .run();
    const selfAcctId = randomGlobalId();
    const selfDevId = randomGlobalId();
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, 'citadel', 'citadel', ?, 0, ?, ?)`,
    )
      .bind(selfAcctId, legacyRoot.publicKey, Date.now(), Date.now())
      .run();
    const selfStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(selfAcctId)));
    await selfStub.initAccount({
      accountId: selfAcctId,
      rootPubkey: legacyRoot.publicKey,
      handle: "citadel",
      deviceId: selfDevId,
      devicePubkey: legacyDev.publicKey,
      deviceLabel: "Citadel",
      deviceCwt: new Uint8Array([1, 2, 3]),
      cwtExpiresMs: Date.now() + 86_400_000,
      nowMs: Date.now(),
    });
    const selfRenewReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/devices/me/renew",
      keyid: `${selfAcctId}.${selfDevId}`,
      signingKey: legacyDev.privateKey,
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    const selfRenewResp = await SELF.fetch(selfRenewReq);
    expect(selfRenewResp.status).toBe(403);
    expect(((await selfRenewResp.json()) as { error: string }).error).toBe("self_custody_account");
  });

  it("2. Username-only REST (/v1/rooms/invite, /v1/rooms/enter, /v1/rooms/leave, /v1/friends/live) & mp2 WSS chat, ack, dedup, agent_card, status, resume & persistence", async () => {
    const alice = await createCloudUserViaEmail("alice", "alice@example.com");
    const bob = await createCloudUserViaEmail("bob", "bob@example.com");
    const carol = await createCloudUserViaEmail("carol", "carol@example.com");

    // Enroll RFC 9421 CLI devices for Alice (Blackbird) and Bob (Outpost)
    const aliceCli = await enrollCliDeviceViaFlow(alice, "blackbird", "Alice MBP");
    const bobCli = await enrollCliDeviceViaFlow(bob, "outpost", "Bob Linux");

    // Make Alice & Bob + Alice & Carol mutual friends (Wave 0: invite rings require mutual friendship)
    const aliceStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(alice.accountId)));
    const bobStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(bob.accountId)));
    const carolStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(carol.accountId)));
    await aliceStub.sendOrAcceptFriendRequest(bob.accountId, Date.now());
    await bobStub.sendOrAcceptFriendRequest(alice.accountId, Date.now());
    await aliceStub.sendOrAcceptFriendRequest(carol.accountId, Date.now());
    await carolStub.sendOrAcceptFriendRequest(alice.accountId, Date.now());

    // 1. Alice calls POST /v1/rooms/invite (RFC 9421) -> auto-creates invite-only mp2 room & invites @bob!
    const inviteReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/rooms/invite",
      keyid: `${alice.accountId}.${aliceCli.deviceId}`,
      signingKey: aliceCli.device.privateKey,
      bodyObj: { handle: "bob", name: "Friday Build", e2ee_mode: 0 },
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    const inviteResp = await SELF.fetch(inviteReq);
    expect(inviteResp.status).toBe(200);
    const inv = (await inviteResp.json()) as {
      party_id: number;
      room_code: string;
      share_url: string;
      handle_url: string;
      ws_path: string;
      invited_handle: string;
    };
    expect(inv.room_code).toBe("");
    expect(inv.ws_path).toBe(`/v1/parties/${inv.party_id}/ws`);
    expect(inv.invited_handle).toBe("bob");

    // Also explicitly invite @carol so Carol can enter the invite-only party
    const inviteCarolReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/rooms/invite",
      keyid: `${alice.accountId}.${aliceCli.deviceId}`,
      signingKey: aliceCli.device.privateKey,
      bodyObj: { party_id: inv.party_id, handle: "carol" },
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    expect((await SELF.fetch(inviteCarolReq)).status).toBe(200);

    // 2. Bob calls GET /v1/friends/live (Bearer cloud session) -> sees pending invite from @alice
    const bobLiveResp = await SELF.fetch(`https://${AUTHORITY}/v1/friends/live`, {
      headers: { authorization: `Bearer ${bobCli.sessionToken}`, "cf-connecting-ip": nextTestIp() },
    });
    expect(bobLiveResp.status).toBe(200);
    const bobLive = (await bobLiveResp.json()) as {
      friends: Array<Record<string, unknown>>;
      pending_invites: Array<{ party_id: number; room_code: string; from_handle: string }>;
    };
    expect(bobLive.pending_invites.length).toBe(1);
    expect(bobLive.pending_invites[0]!.party_id).toBe(inv.party_id);
    expect(bobLive.pending_invites[0]!.room_code).toBe("");
    expect(bobLive.pending_invites[0]!.from_handle).toBe("alice");

    // 3. Carol calls GET /v1/friends/live -> personal room is NOT leaked as public joinable / 4-char code
    const carolLiveResp = await SELF.fetch(`https://${AUTHORITY}/v1/friends/live`, {
      headers: { authorization: `Bearer ${carol.sessionToken}`, "cf-connecting-ip": nextTestIp() },
    });
    expect(carolLiveResp.status).toBe(200);
    const carolLive = (await carolLiveResp.json()) as {
      friends: Array<{ handle: string; presence: string; party_room_code: string | null; joinable: boolean }>;
      pending_invites: Array<{ party_id: number; from_handle: string }>;
    };
    const aliceFriend = carolLive.friends.find((f) => f.handle === "alice");
    expect(aliceFriend?.party_room_code).toBeNull();
    expect(aliceFriend?.joinable).toBe(false);
    expect(carolLive.pending_invites.some((p) => p.party_id === inv.party_id && p.from_handle === "alice")).toBe(true);

    // 4. Bob enters with empty target "" (accepts latest pending invite!) via Bearer auth
    const bobEnterResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${bobCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: "", client: "outpost", agent_name: "Claude Code" }),
    });
    expect(bobEnterResp.status).toBe(200);
    const bobEntered = (await bobEnterResp.json()) as {
      party_id: number;
      room_code: string;
      name: string;
      ws_path: string;
      members: Array<{ handle: string; client: string; agent_name: string }>;
    };
    expect(bobEntered.party_id).toBe(inv.party_id);
    expect(bobEntered.room_code).toBe("");
    expect(bobEntered.name).toBe("Friday Build");
    expect(bobEntered.members.some((m) => m.handle === "bob" && m.client === "outpost")).toBe(true);

    // 5. Carol enters via pending invite from `@alice`
    const carolEnterResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${carol.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: "https://clank.party/@alice", client: "web" }),
    });
    expect(carolEnterResp.status).toBe(200);
    expect(((await carolEnterResp.json()) as { party_id: number }).party_id).toBe(inv.party_id);

    // 6. Connect Alice (RFC 9421 + mp2, clean path with no query!) and Bob (Bearer + mp2) over WebSocket!
    const aliceWsReq = await signedRequest({
      method: "GET",
      pathAndQuery: inv.ws_path,
      keyid: `${alice.accountId}.${aliceCli.deviceId}`,
      signingKey: aliceCli.device.privateKey,
      extraHeaders: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        "cf-connecting-ip": nextTestIp(),
      },
    });
    const aliceWsResp = await SELF.fetch(aliceWsReq);
    expect(aliceWsResp.status).toBe(101);
    expect(aliceWsResp.headers.get("sec-websocket-protocol")).toBe("mp2");
    const aliceWs = aliceWsResp.webSocket!;
    aliceWs.accept();
    const aliceQ = makeWsQueue(aliceWs);

    const aliceHello = await aliceQ.nextJson<{
      v: number;
      t: string;
      party_id: string;
      room_code: string;
      name: string;
      self: { handle: string; client: string };
      latest_seq: number;
      members: Array<{ handle: string; status: string }>;
      history: unknown[];
    }>();
    expect(aliceHello.v).toBe(2);
    expect(aliceHello.t).toBe("hello");
    expect(aliceHello.self.handle).toBe("alice");

    // Connect Bob via Bearer cloud session token!
    const bobWsResp = await SELF.fetch(
      `https://${AUTHORITY}${inv.ws_path}?client=outpost&agent_name=Claude%20Code`,
      {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          authorization: `Bearer ${bobCli.sessionToken}`,
          "cf-connecting-ip": nextTestIp(),
        },
      },
    );
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);

    const bobHello = await bobQ.nextJson<{ t: string; self: { handle: string } }>();
    expect(bobHello.t).toBe("hello");
    expect(bobHello.self.handle).toBe("bob");
    // Alice receives presence update when Bob connects
    const alicePres = await aliceQ.nextJson<{ t: string; members: Array<{ handle: string; status: string }> }>();
    expect(alicePres.t).toBe("presence");
    expect(alicePres.members.some((m) => m.handle === "bob" && m.status === "live")).toBe(true);

    // 7. Test MP2:PING -> MP2:PONG AND JSON ping -> pong
    aliceWs.send(MP2_PING_TEXT);
    expect(await aliceQ.nextText()).toBe(MP2_PONG_TEXT);
    aliceWs.send(JSON.stringify({ v: 2, t: "ping" }));
    expect((await aliceQ.nextJson<{ t: string }>()).t).toBe("pong");

    // 8. Chat send -> ack + fan-out event + idempotent dedup on retry!
    const msgId1 = "msg-alice-1";
    aliceWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: msgId1,
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: "yo can you see this?",
      }),
    );
    const aliceAck = await aliceQ.nextJson<{ t: string; client_msg_id: string; seq: number }>();
    expect(aliceAck.t).toBe("ack");
    expect(aliceAck.client_msg_id).toBe(msgId1);
    expect(aliceAck.seq).toBe(1);

    const aliceEv1 = await aliceQ.nextJson<{ t: string; seq: number; body: string }>();
    const bobEv1 = await bobQ.nextJson<{
      t: string;
      seq: number;
      body: string;
      sender: { handle: string; client: string };
    }>();
    expect(aliceEv1.seq).toBe(1);
    expect(bobEv1.t).toBe("event");
    expect(bobEv1.seq).toBe(1);
    expect(bobEv1.body).toBe("yo can you see this?");
    expect(bobEv1.sender.handle).toBe("alice");

    // Retry exact same client_msg_id -> idempotent ack with same seq=1, NO duplicate event!
    aliceWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: msgId1,
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: "yo can you see this?",
      }),
    );
    const aliceDupAck = await aliceQ.nextJson<{ t: string; seq: number; client_msg_id: string }>();
    expect(aliceDupAck.t).toBe("ack");
    expect(aliceDupAck.seq).toBe(1);

    // 9. agent_card & opaque_b64 body pass-through + strict 32768 B size cap!
    const cardPayload = JSON.stringify({
      title: "Fixed auth test",
      summary: "2 files changed",
      files: ["src/auth.ts", "test/auth.test.ts"],
    });
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "msg-bob-card",
        kind: "agent_card",
        target: "@all",
        body_encoding: "utf8",
        body: cardPayload,
      }),
    );
    const bobCardAck = await bobQ.nextJson<{ t: string; seq: number }>();
    expect(bobCardAck.t).toBe("ack");
    expect(bobCardAck.seq).toBe(2);
    const bobCardEv = await bobQ.nextJson<{ t: string; seq: number }>();
    expect(bobCardEv.seq).toBe(2);
    const aliceCardEv = await aliceQ.nextJson<{
      t: string;
      seq: number;
      kind: string;
      body: string;
      sender: { handle: string; agent_name: string };
    }>();
    expect(aliceCardEv.seq).toBe(2);
    expect(aliceCardEv.kind).toBe("agent_card");
    expect(aliceCardEv.body).toBe(cardPayload);
    expect(aliceCardEv.sender.handle).toBe("bob");

    // Opaque non-JSON payload (E2EE readiness: PartyDO never parses body!)
    const opaquePayload = "<<<NOT_JSON_CIPHERTEXT_B64===";
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "msg-bob-opaque",
        kind: "chat",
        target: "@all",
        body_encoding: "opaque_b64",
        body: opaquePayload,
      }),
    );
    expect((await bobQ.nextJson<{ seq: number }>()).seq).toBe(3);
    await bobQ.nextJson(); // echo event
    const aliceOpaque = await aliceQ.nextJson<{ seq: number; body_encoding: string; body: string }>();
    expect(aliceOpaque.seq).toBe(3);
    expect(aliceOpaque.body_encoding).toBe("opaque_b64");
    expect(aliceOpaque.body).toBe(opaquePayload);

    // Oversized body (> 32768 B) rejected cleanly without killing socket!
    aliceWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "msg-too-big",
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: "x".repeat(32769),
      }),
    );
    const bigErr = await aliceQ.nextJson<{ t: string; code: string }>();
    expect(bigErr.t).toBe("error");
    expect(bigErr.code).toBe("body_too_large");

    // 10. status -> presence fan-out
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "status",
        client: "outpost",
        agent_name: "Claude Code",
        agent_state: "working",
        agent_summary: "Running tests",
      }),
    );
    await bobQ.nextJson(); // presence echo
    const aliceStatusPres = await aliceQ.nextJson<{
      t: string;
      members: Array<{ handle: string; agent_state: string; agent_summary?: string }>;
    }>();
    expect(aliceStatusPres.t).toBe("presence");
    const bobEntry = aliceStatusPres.members.find((m) => m.handle === "bob");
    expect(bobEntry?.agent_state).toBe("working");
    expect(bobEntry?.agent_summary).toBe("Running tests");

    // 11. Laptop sleep / disconnect -> alarm does NOT disband or evict -> reconnect + resume(last_seq=3)!
    bobQ.close();
    await aliceQ.nextJson(); // presence update when bob disconnects

    // Send 2 messages while Bob is disconnected
    for (let i = 1; i <= 2; i++) {
      aliceWs.send(
        JSON.stringify({
          v: 2,
          t: "send",
          client_msg_id: `msg-while-bob-asleep-${i}`,
          kind: "chat",
          target: "@all",
          body_encoding: "utf8",
          body: `catchup-${i}`,
        }),
      );
      await aliceQ.nextJson(); // ack
      await aliceQ.nextJson(); // event
    }

    // Also close Alice so 0 sockets connected & trigger DO alarm (proves persistent mp2 room survives empty!)
    aliceQ.close();
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(inv.party_id)));
    await runDurableObjectAlarm(partyStub);

    // Bob wakes up, reconnects, and calls resume(last_seq: 3) -> catches up seq 4 and 5!
    const bobWsResp2 = await SELF.fetch(`https://${AUTHORITY}${inv.ws_path}?client=outpost`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${bobCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
    });
    expect(bobWsResp2.status).toBe(101);
    const bobWs2 = bobWsResp2.webSocket!;
    bobWs2.accept();
    const bobQ2 = makeWsQueue(bobWs2);
    const bobHello2 = await bobQ2.nextJson<{ t: string; latest_seq: number; history: Array<{ seq: number }> }>();
    expect(bobHello2.t).toBe("hello");
    expect(bobHello2.latest_seq).toBe(5);
    expect(bobHello2.history.length).toBe(5);

    bobWs2.send(JSON.stringify({ v: 2, t: "resume", last_seq: 3 }));
    const r4 = await bobQ2.nextJson<{ seq: number; body: string }>();
    const r5 = await bobQ2.nextJson<{ seq: number; body: string }>();
    expect(r4.seq).toBe(4);
    expect(r4.body).toBe("catchup-1");
    expect(r5.seq).toBe(5);
    expect(r5.body).toBe("catchup-2");
    bobQ2.close();

    // 12. POST /v1/rooms/leave -> leaves cleanly without auto-disbanding persistent mp2 room!
    for (const tok of [bobCli.sessionToken, carol.sessionToken, aliceCli.sessionToken]) {
      const leaveResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/leave`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${tok}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ party_id: inv.party_id }),
      });
      expect(leaveResp.status).toBe(200);
      expect(((await leaveResp.json()) as { left: boolean }).left).toBe(true);
    }

    // Room stays persistent for leader re-entry by numeric party_id, while departed non-host requires a fresh invite!
    const uninvitedRejoin = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${bobCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: String(inv.party_id), client: "outpost" }),
    });
    expect(uninvitedRejoin.status).toBe(404);

    const leaderRejoin = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${aliceCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: String(inv.party_id), client: "blackbird" }),
    });
    expect(leaderRejoin.status).toBe(200);
    expect(((await leaderRejoin.json()) as { party_id: number }).party_id).toBe(inv.party_id);
  });

  it("3. Browser Live Party Front Door (/@handle, /p/CODE, /login?code=...) & room-scoped 1-tap Guest Join", async () => {
    const host = await createCloudUserViaEmail("phall", "phall@example.com");
    const otherHost = await createCloudUserViaEmail("otherhost", "other@example.com");

    // Host creates an active mp2 room
    const invResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ name: "Phall Live Squad" }),
    });
    expect(invResp.status).toBe(200);
    const room = (await invResp.json()) as { party_id: number; room_code: string };

    // Second unrelated room to verify strict room-scoping of guest tokens!
    const otherResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${otherHost.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ name: "Other Private Room" }),
    });
    expect(otherResp.status).toBe(200);
    const otherRoom = (await otherResp.json()) as { party_id: number; room_code: string };

    const portalEnv = makePortalEnv();

    // 1. GET /@alice_test via Portal Worker -> zero-metadata invite-only holding page (no guest form, no room details)
    const handlePageResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/@alice_test", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(handlePageResp.status).toBe(200);
    const handleHtml = await handlePageResp.text();
    expect(handleHtml).toContain("Open the full invite link your host sent you.");
    expect(handleHtml).not.toContain("Phall Live Squad");
    expect(handleHtml).not.toContain("Guest Join");
    expect(handleHtml).toContain("https://multiplayer.tech/connect/");

    // 2. GET /p/K7XH via Portal Worker -> also zero-metadata invite-only holding page
    const codePageResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/K7XH", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(codePageResp.status).toBe(200);
    const codeHtml = await codePageResp.text();
    expect(codeHtml).toContain("Open the full invite link your host sent you.");
    expect(codeHtml).not.toContain("Phall Live Squad");

    // 3. GET /login?code=... via Portal Worker renders CLI approval page
    const cliDev = await genEd25519();
    const startCli = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({
        device_pubkey_b64: bytesToBase64(cliDev.publicKey),
        device_label: "Steam Deck",
        client: "blackbird",
      }),
    });
    const cliFlow = (await startCli.json()) as { user_code: string };
    const loginPage = await handlePortalFetch(
      new Request(`https://multiplayer.tech/login?code=${cliFlow.user_code}`, {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(loginPage.status).toBe(200);
    const loginHtml = await loginPage.text();
    expect(loginHtml).toContain(cliFlow.user_code);
    expect(loginHtml).toContain("Steam Deck");
    expect(loginHtml).toContain("Use an email code");
    expect(loginHtml).toContain("Sign in with a passkey");

    // 4. Guest Join via Portal Worker `POST /p/guest-join` is permanently removed (404)
    const guestJoinResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/guest-join", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ party_id: room.party_id, display_name: "alex" }),
      }),
      portalEnv,
    );
    expect(guestJoinResp.status).toBe(404);

    // 5. Authenticated host connects over native `mp2` WebSocket; forged guest tokens rejected everywhere
    const hostWsResp = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${room.party_id}/ws`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
    });
    expect(hostWsResp.status).toBe(101);
    const hostWs = hostWsResp.webSocket!;
    hostWs.accept();
    const hostQ = makeWsQueue(hostWs);
    await hostQ.nextJson(); // hello

    const forgedGuestTok = await signGuestRoomToken(
      { partyId: otherRoom.party_id, guestId: randomGlobalId(), displayName: "alex", expiresAtMs: Date.now() + 60_000 },
      env.GUEST_TOKEN_SECRET ?? env.CLOUD_ACCOUNT_KEK,
      true,
    );
    const wrongRoomWs = await SELF.fetch(
      `https://${AUTHORITY}/v1/parties/${otherRoom.party_id}/ws?token=${encodeURIComponent(forgedGuestTok)}`,
      {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "cf-connecting-ip": nextTestIp(),
        },
      },
    );
    expect(wrongRoomWs.status).toBe(401);

    const guestMeAttempt = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me`, {
      headers: {
        authorization: `Bearer ${forgedGuestTok}`,
        "cf-connecting-ip": nextTestIp(),
      },
    });
    expect(guestMeAttempt.status).toBe(401);

    hostQ.close();
  });

  it("4. Security & protocol regressions: fail-closed KEK/guest secrets, visibility=0 isolation, mp2 anti-spoof/rate-limit/authz, mixed mp1+mp2 sockets, and browser front-door hardening", async () => {
    // 1. Fail-closed KEK & Guest HMAC secret when ALLOW_DEV_FALLBACK_KEK is NOT set
    const seed32 = new Uint8Array(32).fill(7);
    await expect(encryptCloudSigningSeed(seed32, undefined, 123, false)).rejects.toThrow(
      MissingCryptoSecretError,
    );
    await expect(decryptCloudSigningSeed(new Uint8Array(60), "", 123, false)).rejects.toThrow(
      MissingCryptoSecretError,
    );
    await expect(
      signGuestRoomToken(
        { partyId: 1, guestId: 2, displayName: "alex", expiresAtMs: Date.now() + 60_000 },
        undefined,
        false,
      ),
    ).rejects.toThrow(MissingCryptoSecretError);
    await expect(
      verifyGuestRoomToken("mpguest1_e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1, undefined, Date.now(), false),
    ).rejects.toThrow(MissingCryptoSecretError);

    // 2. visibility=0 invite-only isolation (public lookup, guest join, and uninvited room_code all blocked!)
    const privHost = await createCloudUserViaEmail("privhost", "privhost@example.com");
    const privCli = await enrollCliDeviceViaFlow(privHost, "blackbird", "Priv MBP");
    const stranger = await createCloudUserViaEmail("stranger", "stranger@example.com");
    const guestPeer = await createCloudUserViaEmail("invitedpeer", "invitedpeer@example.com");

    const epB64 = bytesToBase64(makeDefaultMp2Endpoint("https://relay.multiplayer.tech"));
    const createPrivReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/parties",
      keyid: `${privHost.accountId}.${privCli.deviceId}`,
      signingKey: privCli.device.privateKey,
      bodyObj: { visibility: 0, join_mode: 0, relay_policy: 0, max_members: 6, endpoint_b64: epB64 },
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    const createPrivResp = await SELF.fetch(createPrivReq);
    expect(createPrivResp.status).toBe(201);
    const privParty = (await createPrivResp.json()) as { party_id: number };

    // Upgrade private party with room_code via /v1/rooms/invite for invitedpeer
    const privInvResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${privCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ party_id: privParty.party_id, handle: "invitedpeer", name: "Secret Vault" }),
    });
    expect(privInvResp.status).toBe(200);
    const privInv = (await privInvResp.json()) as { party_id: number; room_code: string };

    // Public lookup by handle & code MUST NOT expose visibility=0 room!
    expect((await getPublicRoomByHandle(env, "privhost")).found).toBe(false);
    expect((await getPublicRoomByCode(env, privInv.room_code)).found).toBe(false);
    // Guest token issuance MUST fail closed with 404!
    const privGuestRes = await issueRoomGuestToken(
      env,
      { partyId: privParty.party_id, displayName: "sneaky" },
      Date.now(),
    );
    expect(privGuestRes.ok).toBe(false);
    if (!privGuestRes.ok) expect(privGuestRes.status).toBe(404);

    // Stranger attempting to enter visibility=0 room via 4-char room_code MUST get 404!
    const strangerEnter = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${stranger.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: privInv.room_code, client: "web" }),
    });
    expect(strangerEnter.status).toBe(404);

    // Explicitly invited user CAN enter by numeric party_id (non-friend ring isn't pushed, but targeted invite admits!)
    const invitedEnter = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${guestPeer.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: String(privParty.party_id), client: "outpost" }),
    });
    expect(invitedEnter.status).toBe(200);

    // 3. Invite-only mp2 room: guest join permanently 404, kind="system" blocked,
    //    status rate-limit, and mixed mp1 + mp2 sockets!
    const pubHost = await createCloudUserViaEmail("mixhost", "mixhost@example.com");
    const pubHostCli = await enrollCliDeviceViaFlow(pubHost, "blackbird", "Mix Host");
    const mp1Peer = await createCloudUserViaEmail("mp1peer", "mp1peer@example.com");
    const mp1PeerCli = await enrollCliDeviceViaFlow(mp1Peer, "blackbird", "MP1 Peer");
    // Make mutual friends so invite rings mp1Peer
    await env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(pubHost.accountId))).sendOrAcceptFriendRequest(mp1Peer.accountId, Date.now());
    await env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(mp1Peer.accountId))).sendOrAcceptFriendRequest(pubHost.accountId, Date.now());

    const pubInvResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${pubHostCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ handle: "mp1peer", name: "Mixed Room", e2ee_mode: 0 }),
    });
    expect(pubInvResp.status).toBe(200);
    const pubRoom = (await pubInvResp.json()) as { party_id: number; room_code: string };

    // Guest token issuance is permanently 404
    const strippedEnv = { ...env, CLOUD_ACCOUNT_KEK: undefined, GUEST_TOKEN_SECRET: undefined, ALLOW_DEV_FALLBACK_KEK: undefined };
    const failClosedGuest = await issueRoomGuestToken(
      strippedEnv,
      { partyId: pubRoom.party_id, displayName: "alex" },
      Date.now(),
    );
    expect(failClosedGuest.ok).toBe(false);
    if (!failClosedGuest.ok) {
      expect(failClosedGuest.status).toBe(404);
    }

    // mp1Peer enters room
    const mp1Enter = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${mp1PeerCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
      body: JSON.stringify({ target: "", client: "blackbird" }),
    });
    expect(mp1Enter.status).toBe(200);

    // Connect pubHost via mp2 WS
    const hostMp2Resp = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${pubRoom.party_id}/ws`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${pubHostCli.sessionToken}`,
        "cf-connecting-ip": nextTestIp(),
      },
    });
    expect(hostMp2Resp.status).toBe(101);
    const hostMp2Ws = hostMp2Resp.webSocket!;
    hostMp2Ws.accept();
    let sawBinaryOnMp2 = false;
    hostMp2Ws.addEventListener("message", (ev) => {
      if (typeof ev.data !== "string") sawBinaryOnMp2 = true;
    });
    const hostMp2Q = makeWsQueue(hostMp2Ws);
    await hostMp2Q.nextJson(); // hello

    // Connect mp1Peer via legacy mp1 WS (RFC 9421) into the SAME mp2_enabled room!
    const mp1WsReq = await signedRequest({
      method: "GET",
      pathAndQuery: `/v1/parties/${pubRoom.party_id}/ws`,
      keyid: `${mp1Peer.accountId}.${mp1PeerCli.deviceId}`,
      signingKey: mp1PeerCli.device.privateKey,
      extraHeaders: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp1",
        "cf-connecting-ip": nextTestIp(),
      },
    });
    const mp1WsResp = await SELF.fetch(mp1WsReq);
    expect(mp1WsResp.status).toBe(101);
    expect(mp1WsResp.headers.get("sec-websocket-protocol")).toBe("mp1");
    const mp1Ws = mp1WsResp.webSocket!;
    mp1Ws.accept();
    const mp1PongPromise = new Promise<string>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("mp1_pong_timeout")), 3000);
      mp1Ws.addEventListener("message", (ev) => {
        if (typeof ev.data === "string") {
          clearTimeout(t);
          resolve(ev.data);
        }
      });
    });
    // Legacy MP1:PING MUST still return MP1:PONG (not 1002 text_forbidden!)
    mp1Ws.send(MP1_PING_TEXT);
    expect(await mp1PongPromise).toBe(MP1_PONG_TEXT);
    // And mp2 socket MUST NEVER have received any leaked binary MP1 frames!
    expect(sawBinaryOnMp2).toBe(false);

    // Reject spoofed kind="system" from client!
    hostMp2Ws.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "spoof-sys-1",
        kind: "system",
        body_encoding: "utf8",
        body: "Fake admin notice",
      }),
    );
    const sysErr = await hostMp2Q.nextJson<{ t: string; code: string }>();
    expect(sysErr.t).toBe("error");
    expect(sysErr.code).toBe("invalid_kind");

    // Status flood hits rate_limited cleanly!
    let hitRateLimit = false;
    for (let i = 0; i < 25; i++) {
      hostMp2Ws.send(JSON.stringify({ v: 2, t: "status", agent_state: "working" }));
    }
    for (let i = 0; i < 25; i++) {
      const f = await hostMp2Q.nextJson<{ t: string; code?: string }>();
      if (f.t === "error" && f.code === "rate_limited") {
        hitRateLimit = true;
        break;
      }
    }
    expect(hitRateLimit).toBe(true);

    mp1Ws.close(1000, "done");
    hostMp2Q.close();

    // 4. Browser front-door hardening: /login?next=/\evil.com + direct API public room routes 404
    const portalEnv = makePortalEnv();
    const portalLoginBadNext = await handlePortalFetch(
      new Request("https://multiplayer.tech/login?code=ABCD-EFGH&next=/\\evil.com", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(portalLoginBadNext.status).toBe(200);
    const portalLoginHtml = await portalLoginBadNext.text();
    expect(portalLoginHtml).not.toContain("evil.com");
    expect(portalLoginHtml).toContain('"nextUrl":"/account/"');
    expect(portalLoginHtml).toContain("<title>Approve terminal sign-in (ABCD-EFGH)</title>");

    const apiRoomResp = await SELF.fetch(`https://${AUTHORITY}/p/K7XH`, {
      headers: { "cf-connecting-ip": nextTestIp() },
    });
    expect(apiRoomResp.status).toBe(404);

    const apiLoginBadNext = await SELF.fetch(
      `https://${AUTHORITY}/login?code=ABCD-EFGH&next=/\\evil.com`,
      { headers: { "cf-connecting-ip": nextTestIp() }, redirect: "manual" },
    );
    // P2-5: `api.multiplayer.tech/login` MUST 302-redirect to portal `/login` with sanitized code/next (zero 'unsafe-inline' HTML!)
    expect(apiLoginBadNext.status).toBe(302);
    const loginLoc = apiLoginBadNext.headers.get("location") ?? "";
    expect(loginLoc).toBe("https://multiplayer.tech/login?code=ABCD-EFGH");
    expect(loginLoc).not.toContain("evil.com");
    expect(apiLoginBadNext.headers.get("content-security-policy")).toBeNull();

    // 5. Short invite domain (`clank.party`) & root `GET /:code` serve zero-metadata holding page;
    //    uninvited 4-char codes & @handle links are rejected (404), and /account/ stays 404 on clank.party!
    const shortJoiner = await createCloudUserViaEmail("shortjoiner", "shortjoiner@example.com");
    for (const shortUrl of ["https://clank.party/K7XH", "clank.party/p/K7XH", "clank.party/@mixhost"]) {
      const enterShort = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${shortJoiner.sessionToken}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ target: shortUrl, client: "web" }),
      });
      expect(enterShort.status).toBe(404);
    }

    const shortAcctBlocked = await handlePortalFetch(
      new Request("https://clank.party/account/", { headers: { "cf-connecting-ip": nextTestIp() } }),
      portalEnv,
    );
    expect(shortAcctBlocked.status).toBe(404);

    const apiRootCodeResp = await SELF.fetch(`https://${AUTHORITY}/K7XH`, {
      headers: { "cf-connecting-ip": nextTestIp() },
    });
    expect(apiRootCodeResp.status).toBe(404);
  });

  it("5. Open 1-Tap Passkey Signup (/login/signup/*), Returning Passkey CLI Approval, clank.party Launcher & SR-71 Front Door, and Email Provider Gate", async () => {
    const portalEnv = makePortalEnv();

    const extractCookieValue = (resp: Response, name: string): string | null => {
      const headers = (resp.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie
        ? (resp.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [resp.headers.get("set-cookie") ?? ""];
      for (const h of headers) {
        const m = h.match(new RegExp(`^${name}=([^;]*)`));
        if (m) return m[1]!;
      }
      return null;
    };

    const concatBytes = (parts: Uint8Array[]): Uint8Array => {
      const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.byteLength;
      }
      return out;
    };
    const cborUint = (major: number, n: number): Uint8Array => {
      const prefix = major << 5;
      if (n < 24) return new Uint8Array([prefix | n]);
      if (n < 256) return new Uint8Array([prefix | 24, n]);
      return new Uint8Array([prefix | 25, n >> 8, n & 0xff]);
    };
    const cborInt = (n: number): Uint8Array => (n >= 0 ? cborUint(0, n) : cborUint(1, -1 - n));
    const cborBytes = (b: Uint8Array): Uint8Array => concatBytes([cborUint(2, b.byteLength), b]);
    const cborText = (s: string): Uint8Array => {
      const tb = enc.encode(s);
      return concatBytes([cborUint(3, tb.byteLength), tb]);
    };
    const rawP256ToDer = (raw64: Uint8Array): Uint8Array => {
      const encodeInt = (part: Uint8Array): Uint8Array => {
        let i = 0;
        while (i < part.byteLength - 1 && part[i] === 0) i++;
        const trimmed = part.subarray(i);
        const needsZero = (trimmed[0]! & 0x80) !== 0;
        const out = new Uint8Array(2 + (needsZero ? 1 : 0) + trimmed.byteLength);
        out[0] = 0x02;
        out[1] = (needsZero ? 1 : 0) + trimmed.byteLength;
        if (needsZero) out[2] = 0x00;
        out.set(trimmed, needsZero ? 3 : 2);
        return out;
      };
      const rDer = encodeInt(raw64.subarray(0, 32));
      const sDer = encodeInt(raw64.subarray(32, 64));
      const seq = new Uint8Array(2 + rDer.byteLength + sDer.byteLength);
      seq[0] = 0x30;
      seq[1] = rDer.byteLength + sDer.byteLength;
      seq.set(rDer, 2);
      seq.set(sDer, 2 + rDer.byteLength);
      return seq;
    };
    const buildP256Attestation = async (challenge: string, signCount = 1) => {
      const kp = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
      const coseKey = concatBytes([
        new Uint8Array([0xa5]),
        cborInt(1),
        cborInt(2),
        cborInt(3),
        cborInt(-7),
        cborInt(-1),
        cborInt(1),
        cborInt(-2),
        cborBytes(rawPub.subarray(1, 33)),
        cborInt(-3),
        cborBytes(rawPub.subarray(33, 65)),
      ]);
      const credId = new Uint8Array(32);
      crypto.getRandomValues(credId);
      const rpHash = await sha256(enc.encode("multiplayer.tech"));
      const hdr = new Uint8Array(37);
      hdr.set(rpHash, 0);
      hdr[32] = 0x55; // UP | UV | BS | AT
      new DataView(hdr.buffer).setUint32(33, signCount, false);
      const aaguid = new Uint8Array(16);
      const lenBytes = new Uint8Array(2);
      new DataView(lenBytes.buffer).setUint16(0, credId.byteLength, false);
      const authData = concatBytes([hdr, aaguid, lenBytes, credId, coseKey]);
      const attObj = concatBytes([
        new Uint8Array([0xa3]),
        cborText("fmt"),
        cborText("none"),
        cborText("attStmt"),
        new Uint8Array([0xa0]),
        cborText("authData"),
        cborBytes(authData),
      ]);
      const clientData = enc.encode(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin: "https://multiplayer.tech",
          crossOrigin: false,
        }),
      );
      return { kp, credId, attObj, clientData };
    };

    // 1. Start a CLI auth session flow so open Passkey signup approves it in 1 step!
    const cliDev1 = await genEd25519();
    const startCliResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({
        device_pubkey_b64: bytesToBase64(cliDev1.publicKey),
        device_label: "SR-71 Cockpit",
        client: "blackbird",
      }),
    });
    expect(startCliResp.status).toBe(200);
    const cliFlow1 = (await startCliResp.json()) as {
      flow_id: string;
      poll_token: string;
      user_code: string;
    };

    const signupIp = nextTestIp();
    // 2. POST /login/signup/options -> issues signed __Host-mp_signup_chal cookie + WebAuthn creation options
    const optResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": signupIp,
        },
        body: JSON.stringify({
          handle: "@neon_pilot",
          label: "MacBook Touch ID",
          user_code: cliFlow1.user_code,
        }),
      }),
      portalEnv,
    );
    expect(optResp.status).toBe(200);
    const signupCookie = extractCookieValue(optResp, "__Host-mp_signup_chal")!;
    expect(signupCookie).toMatch(/^mpsu1_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    const optJson = (await optResp.json()) as {
      ok: boolean;
      rpId: string;
      rpName: string;
      challenge: string;
      userIdB64u: string;
      userName: string;
      userDisplayName: string;
      algs: number[];
    };
    expect(optJson.ok).toBe(true);
    expect(optJson.rpId).toBe("multiplayer.tech");
    expect(optJson.rpName).toBe("multiplayer.tech");
    expect(optJson.userName).toBe("@neon_pilot");
    expect(optJson.algs).toEqual([-7, -8]);

    // 3. Tampered __Host-mp_signup_chal cookie MUST be rejected (401)!
    const sigDot = signupCookie.lastIndexOf(".");
    const flipIdx = sigDot + 5;
    const tamperedCookie =
      signupCookie.slice(0, flipIdx) +
      (signupCookie[flipIdx] === "A" ? "B" : "A") +
      signupCookie.slice(flipIdx + 1);
    const att = await buildP256Attestation(optJson.challenge, 1);
    const tamperResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_signup_chal=${tamperedCookie}`,
          "cf-connecting-ip": signupIp,
        },
        body: JSON.stringify({
          attestation_object_b64u: bytesToBase64Url(att.attObj),
          client_data_json_b64u: bytesToBase64Url(att.clientData),
        }),
      }),
      portalEnv,
    );
    expect(tamperResp.status).toBe(401);

    // 4. Valid attestation creates cloud account + passkey + __Host-mp_session + approves CLI in 1 step!
    const verResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_signup_chal=${signupCookie}`,
          "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) Safari/605.1",
          "cf-connecting-ip": signupIp,
        },
        body: JSON.stringify({
          attestation_object_b64u: bytesToBase64Url(att.attObj),
          client_data_json_b64u: bytesToBase64Url(att.clientData),
        }),
      }),
      portalEnv,
    );
    expect(verResp.status).toBe(200);
    const verJson = (await verResp.json()) as {
      ok: boolean;
      handle: string;
      cli_approved: boolean;
      redirect: string;
    };
    expect(verJson.ok).toBe(true);
    expect(verJson.handle).toBe("neon_pilot");
    expect(verJson.cli_approved).toBe(true);
    expect(verJson.redirect).toBe("/account/");
    const sessionCookie = extractCookieValue(verResp, "__Host-mp_session")!;
    expect(sessionCookie).toMatch(/^[1-9][0-9]*\.[A-Za-z0-9_-]{43}$/);

    // Replay of same signup cookie MUST fail (400 challenge_expired)!
    const replaySignup = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_signup_chal=${signupCookie}`,
          "cf-connecting-ip": signupIp,
        },
        body: JSON.stringify({
          attestation_object_b64u: bytesToBase64Url(att.attObj),
          client_data_json_b64u: bytesToBase64Url(att.clientData),
        }),
      }),
      portalEnv,
    );
    expect(replaySignup.status).toBe(400);

    // Poll CLI flow -> immediately approved with @neon_pilot + valid 7-day CWT + mpcs1_ session token!
    const cliPoll1 = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/poll`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ flow_id: cliFlow1.flow_id, poll_token: cliFlow1.poll_token }),
    });
    expect(cliPoll1.status).toBe(200);
    const cliDone1 = (await cliPoll1.json()) as {
      status: string;
      handle: string;
      session_token: string;
    };
    expect(cliDone1.status).toBe("approved");
    expect(cliDone1.handle).toBe("neon_pilot");
    expect(cliDone1.session_token.startsWith("mpcs1_")).toBe(true);

    // 5. Newly signed-up session opens refreshed /account/ dashboard with invite-only party guidance (no dead clank.party/@handle!) & <details>!
    const dashResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${sessionCookie}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(dashResp.status).toBe(200);
    const dashHtml = await dashResp.text();
    expect(dashHtml).toContain("@neon_pilot");
    expect(dashHtml).not.toContain("https://clank.party/@neon_pilot");
    expect(dashHtml).toContain("Party invite links");
    expect(dashHtml).toContain("clank.party/i/");
    expect(dashHtml).toContain("Advanced settings and verification");
    expect(dashHtml).toContain("MacBook Touch ID");

    // 6. Returning user Passkey Sign-In with ?code= approves a 2nd CLI flow in 1 tap!
    const cliDev2 = await genEd25519();
    const startCli2 = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({
        device_pubkey_b64: bytesToBase64(cliDev2.publicKey),
        device_label: "Linux Workstation",
        client: "outpost",
      }),
    });
    const cliFlow2 = (await startCli2.json()) as {
      flow_id: string;
      poll_token: string;
      user_code: string;
    };
    const pkLoginIp = nextTestIp();
    const pkLogOpt = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/login/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": pkLoginIp,
        },
        body: "{}",
      }),
      portalEnv,
    );
    expect(pkLogOpt.status).toBe(200);
    const pkChalCookie = extractCookieValue(pkLogOpt, "__Host-mp_pk_chal")!;
    const pkLogOpts = (await pkLogOpt.json()) as { challenge: string };
    const rpHash = await sha256(enc.encode("multiplayer.tech"));
    const assertAuth = new Uint8Array(37);
    assertAuth.set(rpHash, 0);
    assertAuth[32] = 0x05; // UP | UV
    new DataView(assertAuth.buffer).setUint32(33, 2, false);
    const assertCd = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: pkLogOpts.challenge,
        origin: "https://multiplayer.tech",
        crossOrigin: false,
      }),
    );
    const assertSigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        att.kp.privateKey,
        concatBytes([assertAuth, await sha256(assertCd)]),
      ),
    );
    const pkLogVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/login/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_pk_chal=${pkChalCookie}`,
          "cf-connecting-ip": pkLoginIp,
        },
        body: JSON.stringify({
          credential_id_b64u: bytesToBase64Url(att.credId),
          authenticator_data_b64u: bytesToBase64Url(assertAuth),
          client_data_json_b64u: bytesToBase64Url(assertCd),
          signature_b64u: bytesToBase64Url(rawP256ToDer(assertSigRaw)),
          user_code: cliFlow2.user_code,
        }),
      }),
      portalEnv,
    );
    expect(pkLogVer.status).toBe(200);
    const pkLogVerJson = (await pkLogVer.json()) as {
      ok: boolean;
      cli_approved: boolean;
      handle: string;
    };
    expect(pkLogVerJson.ok).toBe(true);
    expect(pkLogVerJson.cli_approved).toBe(true);
    expect(pkLogVerJson.handle).toBe("neon_pilot");

    // 7. Validation & security guards: duplicate handle (409), reserved handle (400), invalid handle (400),
    //    wrong-challenge attestation (400), and clank.party fail-closed 404 on /login/signup/*!
    const dupHandleResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ handle: "neon_pilot" }),
      }),
      portalEnv,
    );
    expect(dupHandleResp.status).toBe(409);
    expect(((await dupHandleResp.json()) as { error: string }).error).toBe("handle_taken");

    const reservedResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ handle: "admin" }),
      }),
      portalEnv,
    );
    expect(reservedResp.status).toBe(400);
    expect(((await reservedResp.json()) as { error: string }).error).toBe("handle_reserved");

    const invalidResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ handle: "x" }),
      }),
      portalEnv,
    );
    expect(invalidResp.status).toBe(400);
    expect(((await invalidResp.json()) as { error: string }).error).toBe("invalid_handle");

    // Wrong-challenge attestation fails with 400 challenge_mismatch
    const wrongChalIp = nextTestIp();
    const opt2 = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": wrongChalIp,
        },
        body: JSON.stringify({ handle: "wrong_chal_pilot" }),
      }),
      portalEnv,
    );
    expect(opt2.status).toBe(200);
    const cookie2 = extractCookieValue(opt2, "__Host-mp_signup_chal")!;
    const badAtt = await buildP256Attestation("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1);
    const wrongChalResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_signup_chal=${cookie2}`,
          "cf-connecting-ip": wrongChalIp,
        },
        body: JSON.stringify({
          attestation_object_b64u: bytesToBase64Url(badAtt.attObj),
          client_data_json_b64u: bytesToBase64Url(badAtt.clientData),
        }),
      }),
      portalEnv,
    );
    expect(wrongChalResp.status).toBe(400);
    expect(((await wrongChalResp.json()) as { error: string }).error).toBe("challenge_mismatch");

    // clank.party MUST reject /login/signup/options and /login/signup/verify with 404!
    for (const p of ["/login/signup/options", "/login/signup/verify", "/login"]) {
      const r = await handlePortalFetch(
        new Request(`https://clank.party${p}`, {
          method: p === "/login" ? "GET" : "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://clank.party",
            "sec-fetch-site": "same-origin",
            "cf-connecting-ip": nextTestIp(),
          },
          ...(p === "/login" ? {} : { body: JSON.stringify({ handle: "clank_blocked" }) }),
        }),
        portalEnv,
      );
      expect(r.status).toBe(404);
    }

    // 8. `GET https://clank.party/` renders zero-metadata invite-only holding page; `multiplayer.tech/` stays 404 in portal worker!
    const clankRoot = await handlePortalFetch(
      new Request("https://clank.party/", { headers: { "cf-connecting-ip": nextTestIp() } }),
      portalEnv,
    );
    expect(clankRoot.status).toBe(200);
    const clankRootHtml = await clankRoot.text();
    expect(clankRootHtml).toContain("clank.party");
    expect(clankRootHtml).toContain("Open the full invite link your host sent you.");
    expect(clankRootHtml).toContain("https://multiplayer.tech/connect/");
    expect(clankRootHtml).toContain("https://multiplayer.tech/login");
    expect(clankRootHtml).not.toContain("Download Blackbird");
    expect(clankRootHtml).not.toContain("multiplayer.rsvp");

    // 8b. No-JS GET /login?party=... no longer redirects to public room URLs (stays on login page)
    const noJsCodeLogin = await handlePortalFetch(
      new Request("https://multiplayer.tech/login?party=k7xh", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(noJsCodeLogin.status).toBe(200);

    const mpRoot = await handlePortalFetch(
      new Request("https://multiplayer.tech/", { headers: { "cf-connecting-ip": nextTestIp() } }),
      portalEnv,
    );
    expect(mpRoot.status).toBe(404);

    // 9. POST /p/join stays 404 on clank.party and 503 upgrading on multiplayer.tech in Wave 0
    const clankJoinBlocked = await handlePortalFetch(
      new Request("https://clank.party/p/join", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://clank.party",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ party_id: 12345 }),
      }),
      portalEnv,
    );
    expect(clankJoinBlocked.status).toBe(404);

    // Without action-scoped X-MP-CSRF, POST /p/join is rejected 403 invalid_csrf!
    const wave1JoinNoCsrf = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/join", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ party_id: 12345 }),
      }),
      portalEnv,
    );
    expect(wave1JoinNoCsrf.status).toBe(403);

    // 10. Expired/unknown CLI `?code=` surfaces `cli_error` cleanly on Passkey signup & Passkey login!
    const expCliIp = nextTestIp();
    const expOptResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": expCliIp,
        },
        body: JSON.stringify({ handle: "exp_cli_pilot", user_code: "AAAA-BBBB" }),
      }),
      portalEnv,
    );
    expect(expOptResp.status).toBe(200);
    const expCookie = extractCookieValue(expOptResp, "__Host-mp_signup_chal")!;
    const expOptJson = (await expOptResp.json()) as { challenge: string };
    const expAtt = await buildP256Attestation(expOptJson.challenge, 1);
    const expVerResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_signup_chal=${expCookie}`,
          "cf-connecting-ip": expCliIp,
        },
        body: JSON.stringify({
          attestation_object_b64u: bytesToBase64Url(expAtt.attObj),
          client_data_json_b64u: bytesToBase64Url(expAtt.clientData),
        }),
      }),
      portalEnv,
    );
    expect(expVerResp.status).toBe(200);
    const expVerJson = (await expVerResp.json()) as {
      ok: boolean;
      handle: string;
      cli_approved: boolean;
      cli_error?: string;
    };
    expect(expVerJson.ok).toBe(true);
    expect(expVerJson.cli_approved).toBe(false);
    expect(expVerJson.cli_error).toBe("invalid_or_expired_code");

    // Returning Passkey login with expired/unknown user_code ALSO surfaces cli_error!
    const expLogOpt = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/login/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": expCliIp,
        },
        body: "{}",
      }),
      portalEnv,
    );
    const expLogCookie = extractCookieValue(expLogOpt, "__Host-mp_pk_chal")!;
    const expLogOpts = (await expLogOpt.json()) as { challenge: string };
    const assertAuthExp = new Uint8Array(37);
    assertAuthExp.set(rpHash, 0);
    assertAuthExp[32] = 0x05;
    new DataView(assertAuthExp.buffer).setUint32(33, 2, false);
    const assertCdExp = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: expLogOpts.challenge,
        origin: "https://multiplayer.tech",
        crossOrigin: false,
      }),
    );
    const assertSigExp = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        expAtt.kp.privateKey,
        concatBytes([assertAuthExp, await sha256(assertCdExp)]),
      ),
    );
    const expLogVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/login/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_pk_chal=${expLogCookie}`,
          "cf-connecting-ip": expCliIp,
        },
        body: JSON.stringify({
          credential_id_b64u: bytesToBase64Url(expAtt.credId),
          authenticator_data_b64u: bytesToBase64Url(assertAuthExp),
          client_data_json_b64u: bytesToBase64Url(assertCdExp),
          signature_b64u: bytesToBase64Url(rawP256ToDer(assertSigExp)),
          user_code: "AAAA-BBBB",
        }),
      }),
      portalEnv,
    );
    expect(expLogVer.status).toBe(200);
    const expLogVerJson = (await expLogVer.json()) as {
      ok: boolean;
      cli_approved: boolean;
      cli_error?: string;
    };
    expect(expLogVerJson.ok).toBe(true);
    expect(expLogVerJson.cli_approved).toBe(false);
    expect(expLogVerJson.cli_error).toBe("invalid_or_expired_code");

    // 11. Durable D1 per-IP 24h signup cap (5 max/24h per IP prefix; prevents handle squatting)!
    const squatIp = "198.51.100.77";
    for (let i = 0; i < 5; i++) {
      const o = await handlePortalFetch(
        new Request("https://multiplayer.tech/login/signup/options", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            "cf-connecting-ip": squatIp,
          },
          body: JSON.stringify({ handle: `squat_test_${i}` }),
        }),
        portalEnv,
      );
      expect(o.status).toBe(200);
      const c = extractCookieValue(o, "__Host-mp_signup_chal")!;
      const oj = (await o.json()) as { challenge: string };
      const a = await buildP256Attestation(oj.challenge, 1);
      const v = await handlePortalFetch(
        new Request("https://multiplayer.tech/login/signup/verify", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_signup_chal=${c}`,
            "cf-connecting-ip": squatIp,
          },
          body: JSON.stringify({
            attestation_object_b64u: bytesToBase64Url(a.attObj),
            client_data_json_b64u: bytesToBase64Url(a.clientData),
          }),
        }),
        portalEnv,
      );
      expect(v.status).toBe(200);
    }
    const sixthSquat = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/signup/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": squatIp,
        },
        body: JSON.stringify({ handle: "squat_test_6" }),
      }),
      portalEnv,
    );
    expect(sixthSquat.status).toBe(429);
    expect(((await sixthSquat.json()) as { error: string }).error).toBe("signup_rate_limited");

    // 12. Email magic code: control-char rejection (400), durable 30s per-email cooldown (429),
    //     and fail-closed 503 when neither RESEND_API_KEY nor test opt-in is configured!
    const ctrlEmailResp = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: "bad\x07pilot@example.com" }),
    });
    expect(ctrlEmailResp.status).toBe(400);
    expect(((await ctrlEmailResp.json()) as { error: string }).error).toBe("invalid_email");

    const cooldownEmail = "cooldown_pilot@example.com";
    const em1 = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: cooldownEmail }),
    });
    expect(em1.status).toBe(200);
    const em2 = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: cooldownEmail }),
    });
    expect(em2.status).toBe(429);
    expect(((await em2.json()) as { error: string }).error).toBe("email_cooldown_active");

    const strippedEmailEnv = {
      ...env,
      RESEND_API_KEY: undefined,
      ALLOW_TEST_EMAIL_CODE: undefined,
      ALLOW_DEV_FALLBACK_KEK: undefined,
    };
    const noEmailResp = await handleAuthEmailStart(
      strippedEmailEnv,
      enc.encode(JSON.stringify({ email: "pilot@example.com" })),
      Date.now(),
    );
    expect(noEmailResp.status).toBe(503);
    expect(((await noEmailResp.json()) as { error: string }).error).toBe("email_provider_unconfigured");
  });

  it("Phase 2 Web Room UI: upgraded agent_card pills/chips, @reply button, mention highlight, and strict XSS/CSP safety", async () => {
    const html = renderPublicPartyPage({
      found: true,
      mode: "code",
      requestedLabel: "KAIH",
      hostHandle: "alice",
      partyId: 8801,
      roomCode: "KAIH",
      partyName: `Neon <script>alert("xss")</script> Squad`,
      memberCount: 2,
      liveCount: 2,
      members: [
        {
          handle: "alice",
          client: "blackbird",
          agent_name: "Claude <img src=x onerror=alert(1)>",
          agent_state: "working",
          status: "live",
        },
        {
          handle: "bob_guest",
          client: "web",
          agent_name: "",
          agent_state: "idle",
          status: "live",
          is_guest: true,
        },
      ],
      brandHost: "clank.party",
      apiBaseUrl: "https://api.multiplayer.tech",
      publicSiteUrl: "https://multiplayer.tech",
      guestJoinEndpoint: "https://api.multiplayer.tech/v1/rooms/guest",
      canonicalUrl: "https://clank.party/KAIH",
      signedInHandle: null,
    });

    // 1. Upgraded agent_card status pills (done green, working/testing orange, blocked/error red),
    //    diff_stat mono chip, agent tag, and 16-file cap
    expect(html).toContain(".card-status.status-done");
    expect(html).toContain(".card-status.status-working, .card-status.status-testing");
    expect(html).toContain(".card-status.status-blocked, .card-status.status-error");
    expect(html).toContain(".diff-chip");
    expect(html).toContain(".agent-tag");
    expect(html).toContain("VALID_CARD_STATUSES");
    expect(html).toContain("parsedCard.files.slice(0, 16)");

    // 2. Crisp @reply button wired via addEventListener (inserts @handle or guest name + focuses input)
    expect(html).toContain(".reply-btn");
    expect(html).toContain('replyBtn.textContent = "@reply"');
    expect(html).toContain("insertReplyTarget(sender.handle, senderIsGuest)");
    expect(html).toContain("chatInput.focus()");

    // 3. Visual mention highlight & strict ASCII word-boundary detection
    expect(html).toContain(".msg.mention");
    expect(html).toContain(".mention-badge");
    expect(html).toContain("function mentionsSelf(text)");
    expect(html).toContain('mBadge.textContent = "MENTION"');

    // 4. Strict XSS hygiene: ZERO innerHTML / outerHTML / document.write / eval / inline onclick,
    //    and server-side escaping neutralizes hostile party names & agent names!
    expect(html).not.toContain("innerHTML");
    expect(html).not.toContain("outerHTML");
    expect(html).not.toContain("document.write");
    expect(html).not.toContain("eval(");
    expect(html).not.toContain("onclick=");
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>alert(");
    expect(html).toContain("Neon &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; Squad");
    expect(html).toContain("Claude &lt;img src=x onerror=alert(1)&gt;");

    // 5. Verify Portal party route serves strict CSP header and zero-metadata holding page in Wave 0
    const portalEnv = makePortalEnv();
    const pageResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/K7XH", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(pageResp.status).toBe(200);
    const csp = pageResp.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'none'");
    // Fonts load from the public site only (B612 is served by Pages at /fonts/), nothing wider.
    expect(csp).toContain("font-src https://multiplayer.tech;");
    const liveHtml = await pageResp.text();
    expect(liveHtml).toContain('@font-face{font-family:"B612";font-weight:400;font-display:swap;src:url("https://multiplayer.tech/fonts/b612-400.woff2") format("woff2")}');
    expect(liveHtml).toContain('url("https://multiplayer.tech/fonts/b612-mono-700.woff2")');
    expect(liveHtml).toContain("Open the full invite link your host sent you.");
    expect(liveHtml).not.toContain("innerHTML");
  });

  it("Session-Aware Nav (/account/me + /login banner) & First-Class Email Sign-In / Passkey Recovery Lifecycle", async () => {
    const portalEnv = makePortalEnv();

    const getSetCookies = (resp: Response): string[] => {
      const h = resp.headers as Headers & { getSetCookie?: () => string[] };
      if (typeof h.getSetCookie === "function") return h.getSetCookie();
      const single = resp.headers.get("set-cookie");
      return single ? [single] : [];
    };
    const extractCookieValue = (resp: Response, name: string): string | null => {
      for (const h of getSetCookies(resp)) {
        const m = h.match(new RegExp(`^${name}=([^;]*)`));
        if (m) return m[1]!;
      }
      return null;
    };
    const concatBytes = (parts: Uint8Array[]): Uint8Array => {
      const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.byteLength;
      }
      return out;
    };
    const cborUint = (major: number, n: number): Uint8Array => {
      const prefix = major << 5;
      if (n < 24) return new Uint8Array([prefix | n]);
      if (n < 256) return new Uint8Array([prefix | 24, n]);
      return new Uint8Array([prefix | 25, n >> 8, n & 0xff]);
    };
    const cborInt = (n: number): Uint8Array => (n >= 0 ? cborUint(0, n) : cborUint(1, -1 - n));
    const cborBytes = (b: Uint8Array): Uint8Array => concatBytes([cborUint(2, b.byteLength), b]);
    const cborText = (s: string): Uint8Array => {
      const tb = enc.encode(s);
      return concatBytes([cborUint(3, tb.byteLength), tb]);
    };
    const buildP256Attestation = async (challenge: string, signCount = 1) => {
      const kp = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
      const coseKey = concatBytes([
        new Uint8Array([0xa5]),
        cborInt(1),
        cborInt(2),
        cborInt(3),
        cborInt(-7),
        cborInt(-1),
        cborInt(1),
        cborInt(-2),
        cborBytes(rawPub.subarray(1, 33)),
        cborInt(-3),
        cborBytes(rawPub.subarray(33, 65)),
      ]);
      const credId = new Uint8Array(32);
      crypto.getRandomValues(credId);
      const rpHash = await sha256(enc.encode("multiplayer.tech"));
      const hdr = new Uint8Array(37);
      hdr.set(rpHash, 0);
      hdr[32] = 0x55;
      new DataView(hdr.buffer).setUint32(33, signCount, false);
      const aaguid = new Uint8Array(16);
      const lenBytes = new Uint8Array(2);
      new DataView(lenBytes.buffer).setUint16(0, credId.byteLength, false);
      const authData = concatBytes([hdr, aaguid, lenBytes, credId, coseKey]);
      const attObj = concatBytes([
        new Uint8Array([0xa3]),
        cborText("fmt"),
        cborText("none"),
        cborText("attStmt"),
        new Uint8Array([0xa0]),
        cborText("authData"),
        cborBytes(authData),
      ]);
      const clientData = enc.encode(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin: "https://multiplayer.tech",
          crossOrigin: false,
        }),
      );
      return { kp, credId, attObj, clientData };
    };
    const signupViaPasskey = async (handle: string): Promise<string> => {
      const ip = nextTestIp();
      const opt = await handlePortalFetch(
        new Request("https://multiplayer.tech/login/signup/options", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            "cf-connecting-ip": ip,
          },
          body: JSON.stringify({ handle, label: "Primary Passkey" }),
        }),
        portalEnv,
      );
      expect(opt.status).toBe(200);
      const chalCookie = extractCookieValue(opt, "__Host-mp_signup_chal")!;
      const optJson = (await opt.json()) as { challenge: string };
      const att = await buildP256Attestation(optJson.challenge, 1);
      const ver = await handlePortalFetch(
        new Request("https://multiplayer.tech/login/signup/verify", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_signup_chal=${chalCookie}`,
            "cf-connecting-ip": ip,
          },
          body: JSON.stringify({
            attestation_object_b64u: bytesToBase64Url(att.attObj),
            client_data_json_b64u: bytesToBase64Url(att.clientData),
          }),
        }),
        portalEnv,
      );
      expect(ver.status).toBe(200);
      return extractCookieValue(ver, "__Host-mp_session")!;
    };
    const seedDeterministicEmailCode = async (email: string, code: string) => {
      const emailNorm = email.trim().toLowerCase();
      const [eHash, cHash] = await Promise.all([
        hashEmailNormalized(emailNorm),
        hashEmailMagicCode(emailNorm, code),
      ]);
      await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
        .bind(cHash, eHash)
        .run();
    };
    const extractInputValue = (html: string, formIdOrAction: string, inputName: string): string => {
      const idx = html.indexOf(formIdOrAction);
      expect(idx).toBeGreaterThan(-1);
      const slice = html.slice(idx, idx + 800);
      const m = slice.match(new RegExp(`name="${inputName}"\\s+value="([^"]+)"`));
      expect(m).not.toBeNull();
      return m![1]!;
    };

    // 1. Signed-out GET /account/me returns 200 { signed_in: false } with ZERO Set-Cookie!
    const meAnon = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/me", {
        headers: { "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(meAnon.status).toBe(200);
    expect(getSetCookies(meAnon).length).toBe(0);
    expect(meAnon.headers.get("cache-control")).toBe("no-store");
    expect(meAnon.headers.get("vary")).toBe("Cookie");
    expect(await meAnon.json()).toEqual({ signed_in: false });

    // 2. clank.party MUST fail closed (404) on /account/me & all email login/account routes!
    for (const [m, p] of [
      ["GET", "/account/me"],
      ["POST", "/login/email/start"],
      ["POST", "/login/email/verify"],
      ["POST", "/account/email/start"],
      ["POST", "/account/email/verify"],
      ["POST", "/account/email/remove"],
    ] as const) {
      const blocked = await handlePortalFetch(
        new Request(`https://clank.party${p}`, {
          method: m,
          headers: { "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      );
      expect(blocked.status).toBe(404);
    }

    // 3. Passkey signup -> signed-in GET /account/me & GET /login banner
    const session1 = await signupViaPasskey("recovery_pilot");

    const meSigned = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/me", {
        headers: { cookie: `__Host-mp_session=${session1}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(meSigned.status).toBe(200);
    expect(getSetCookies(meSigned).length).toBe(0);
    expect(meSigned.headers.get("cache-control")).toBe("no-store");
    expect(meSigned.headers.get("vary")).toBe("Cookie");
    const meJson = (await meSigned.json()) as {
      signed_in: boolean;
      handle: string;
      logout_csrf: string;
    };
    expect(meJson.signed_in).toBe(true);
    expect(meJson.handle).toBe("recovery_pilot");
    expect(meJson.logout_csrf).toMatch(/^[0-9a-f]{64}$/);

    // GET /login while signed in (NO ?code=) shows prominent Signed-In banner + My Account + Sign Out form!
    const loginSignedResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login", {
        headers: { cookie: `__Host-mp_session=${session1}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(loginSignedResp.status).toBe(200);
    const loginSignedHtml = await loginSignedResp.text();
    expect(loginSignedHtml).toContain('id="mp-signed-in-banner"');
    expect(loginSignedHtml).toContain("Signed in as ");
    expect(loginSignedHtml).toContain("@recovery_pilot");
    expect(loginSignedHtml).toContain("My account");
    expect(loginSignedHtml).toContain('action="/account/logout"');
    expect(loginSignedHtml).toContain(`value="${meJson.logout_csrf}"`);
    expect(loginSignedHtml).toContain('fetch("/login/email/start"');
    expect(loginSignedHtml).toContain('fetch("/login/email/verify"');

    // 4. Link Recovery Email inside /account/ -> verify masked hint shown, NEVER raw email!
    const acct1Resp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${session1}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(acct1Resp.status).toBe(200);
    const acct1Html = await acct1Resp.text();
    expect(acct1Html).toContain("Recovery email");
    expect(acct1Html).toContain("No recovery email linked yet");
    expect(acct1Html).toContain('class="nav-signout"');
    const csrfEmailStart = extractInputValue(acct1Html, 'id="mp-account-email-start-form"', "csrf_email_start");
    const csrfEmailVerify = extractInputValue(acct1Html, 'id="mp-account-email-verify-form"', "csrf_email_verify");
    // Before linking recovery email, removing the only passkey is blocked to prevent lockout!
    expect(acct1Html).toContain("Add a recovery email or another passkey before removing this one.");
    expect(acct1Html).not.toContain('action="/account/passkey/delete"');

    const recEmail = "pilot.recovery@example.com";
    const linkStartResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${session1}`,
          "x-mp-csrf": csrfEmailStart,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail }),
      }),
      portalEnv,
    );
    expect(linkStartResp.status).toBe(200);
    await seedDeterministicEmailCode(recEmail, "654321");

    const linkVerResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${session1}`,
          "x-mp-csrf": csrfEmailVerify,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail, code: "654321" }),
      }),
      portalEnv,
    );
    expect(linkVerResp.status).toBe(200);
    const linkVerJson = (await linkVerResp.json()) as {
      ok: boolean;
      masked_email: string;
      redirect: string;
    };
    expect(linkVerJson).toEqual({
      ok: true,
      masked_email: "p***@example.com",
      redirect: "/account/?email=linked",
    });

    const acctLinkedResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/?email=linked", {
        headers: { cookie: `__Host-mp_session=${session1}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(acctLinkedResp.status).toBe(200);
    const acctLinkedHtml = await acctLinkedResp.text();
    expect(acctLinkedHtml).toContain("p***@example.com");
    expect(acctLinkedHtml).not.toContain(recEmail);
    expect(acctLinkedHtml).toContain("Recovery email verified and linked");
    // Once recovery email is linked, Remove Passkey is now permitted!
    const csrfPasskeyDelete = extractInputValue(acctLinkedHtml, 'action="/account/passkey/delete"', "csrf");
    const passkeyId1 = extractInputValue(acctLinkedHtml, 'action="/account/passkey/delete"', "passkey_id");

    // 5. Duplicate email conflict (409 email_already_in_use) when a 2nd account tries to link it!
    const sessionOther = await signupViaPasskey("other_pilot");
    const otherAcctHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/", {
          headers: { cookie: `__Host-mp_session=${sessionOther}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).text();
    const otherCsrfStart = extractInputValue(otherAcctHtml, 'id="mp-account-email-start-form"', "csrf_email_start");
    const otherCsrfVer = extractInputValue(otherAcctHtml, 'id="mp-account-email-verify-form"', "csrf_email_verify");
    const dupStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionOther}`,
          "x-mp-csrf": otherCsrfStart,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail }),
      }),
      portalEnv,
    );
    expect(dupStart.status).toBe(200);
    await seedDeterministicEmailCode(recEmail, "777888");
    const dupVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionOther}`,
          "x-mp-csrf": otherCsrfVer,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail, code: "777888" }),
      }),
      portalEnv,
    );
    expect(dupVer.status).toBe(409);
    expect(((await dupVer.json()) as { error: string }).error).toBe("email_already_in_use");

    // 6. Simulate lost Passkey: delete the only passkey AND sign out of session1!
    const delPkResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/delete", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${session1}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: new URLSearchParams({ csrf: csrfPasskeyDelete, passkey_id: passkeyId1 }).toString(),
      }),
      portalEnv,
    );
    expect(delPkResp.status).toBe(303);
    expect(delPkResp.headers.get("location")).toBe("/account/?passkey=deleted");

    const logout1Resp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/logout", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${session1}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: new URLSearchParams({ csrf: meJson.logout_csrf }).toString(),
      }),
      portalEnv,
    );
    expect(logout1Resp.status).toBe(303);
    expect(logout1Resp.headers.get("location")).toBe("/account/login?signed_out=1");

    // Old session1 is now invalid -> /account/me returns { signed_in: false }!
    const meAfterDel = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/me", {
        headers: { cookie: `__Host-mp_session=${session1}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(meAfterDel.status).toBe(200);
    expect(await meAfterDel.json()).toEqual({ signed_in: false });

    // 7. Recover via same-origin POST /login/email/start + /login/email/verify -> sets real __Host-mp_session!
    // Clear the unconsumed conflict row from step 5 first so cooldown doesn't block immediate recovery test
    await env.CONTROL_DB.prepare("DELETE FROM email_magic_codes WHERE email_hash = ?")
      .bind(await hashEmailNormalized(recEmail))
      .run();
    const recStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail }),
      }),
      portalEnv,
    );
    expect(recStart.status).toBe(200);
    await seedDeterministicEmailCode(recEmail, "135790");

    const recVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: recEmail, code: "135790" }),
      }),
      portalEnv,
    );
    expect(recVer.status).toBe(200);
    const recVerJson = (await recVer.json()) as {
      ok: boolean;
      status: string;
      handle: string;
      redirect: string;
    };
    expect(recVerJson.ok).toBe(true);
    expect(recVerJson.status).toBe("signed_in");
    expect(recVerJson.handle).toBe("recovery_pilot");
    expect(recVerJson.redirect).toBe("/account/");
    const recoveredSession = extractCookieValue(recVer, "__Host-mp_session")!;
    expect(recoveredSession).toMatch(/^[1-9][0-9]*\.[A-Za-z0-9_-]{43}$/);

    // 8. Lockout guard: with 0 passkeys, POST /account/email/remove MUST fail (400 passkey_required_to_remove_email)!
    const acctRecoveredResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${recoveredSession}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(acctRecoveredResp.status).toBe(200);
    const acctRecoveredHtml = await acctRecoveredResp.text();
    expect(acctRecoveredHtml).toContain("p***@example.com");
    expect(acctRecoveredHtml).toContain("Passkeys (0 of 8)");
    expect(acctRecoveredHtml).toContain("Add a passkey before removing your recovery email");

    // Derive/extract remove CSRF via helper or test via Passkey register first? Let's test direct JSON remove with valid CSRF!
    const acctRecMe = (await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/me", {
          headers: { cookie: `__Host-mp_session=${recoveredSession}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).json()) as { signed_in: boolean; handle: string; logout_csrf: string };
    expect(acctRecMe.signed_in).toBe(true);
    expect(acctRecMe.handle).toBe("recovery_pilot");

    const hmacKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(recoveredSession),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const csrfRemoveHex = bytesToHex(
      new Uint8Array(
        await crypto.subtle.sign("HMAC", hmacKey, enc.encode("mpwebcsrf1:/account/email/remove")),
      ),
    );
    const blockedRemoveJson = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/remove", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}`,
          "x-mp-csrf": csrfRemoveHex,
          "cf-connecting-ip": nextTestIp(),
        },
        body: "{}",
      }),
      portalEnv,
    );
    expect(blockedRemoveJson.status).toBe(400);
    expect(((await blockedRemoveJson.json()) as { error: string }).error).toBe(
      "passkey_required_to_remove_email",
    );

    const blockedRemoveForm = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/remove", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: new URLSearchParams({ csrf: csrfRemoveHex }).toString(),
      }),
      portalEnv,
    );
    expect(blockedRemoveForm.status).toBe(303);
    expect(blockedRemoveForm.headers.get("location")).toBe("/account/?email_err=passkey_required");

    // 9. Enroll replacement Passkey from email-recovered session -> now removing recovery email succeeds!
    const csrfPkRegOpt = extractInputValue(acctRecoveredHtml, 'id="mp-passkey-register-form"', "csrf_options");
    const csrfPkRegVer = extractInputValue(acctRecoveredHtml, 'id="mp-passkey-register-form"', "csrf_verify");
    const regOptResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/register/options", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}`,
          "x-mp-csrf": csrfPkRegOpt,
          "cf-connecting-ip": nextTestIp(),
        },
        body: "{}",
      }),
      portalEnv,
    );
    expect(regOptResp.status).toBe(200);
    const pkChalCookie = extractCookieValue(regOptResp, "__Host-mp_pk_chal")!;
    const regOptJson = (await regOptResp.json()) as { challenge: string };
    const replacementAtt = await buildP256Attestation(regOptJson.challenge, 1);
    const regVerResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/passkey/register/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}; __Host-mp_pk_chal=${pkChalCookie}`,
          "x-mp-csrf": csrfPkRegVer,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({
          label: "Replacement YubiKey",
          attestation_object_b64u: bytesToBase64Url(replacementAtt.attObj),
          client_data_json_b64u: bytesToBase64Url(replacementAtt.clientData),
        }),
      }),
      portalEnv,
    );
    expect(regVerResp.status).toBe(200);

    // Now /account/email/remove succeeds via HTML form!
    const removeOkResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/remove", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: new URLSearchParams({ csrf: csrfRemoveHex }).toString(),
      }),
      portalEnv,
    );
    expect(removeOkResp.status).toBe(303);
    expect(removeOkResp.headers.get("location")).toBe("/account/?email=removed");

    const acctUnlinkedHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/?email=removed", {
          headers: { cookie: `__Host-mp_session=${recoveredSession}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).text();
    expect(acctUnlinkedHtml).not.toContain("p***@example.com");
    expect(acctUnlinkedHtml).toContain("No recovery email linked yet");

    // 10. Sign out using logout_csrf returned by /account/me -> revokes session cleanly!
    const logoutFromNav = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/logout", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${recoveredSession}`,
          "cf-connecting-ip": nextTestIp(),
        },
        body: new URLSearchParams({ csrf: acctRecMe.logout_csrf }).toString(),
      }),
      portalEnv,
    );
    expect(logoutFromNav.status).toBe(303);
    expect(logoutFromNav.headers.get("location")).toBe("/account/login?signed_out=1");
    const meSignedOut = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/me", {
        headers: { cookie: `__Host-mp_session=${recoveredSession}`, "cf-connecting-ip": nextTestIp() },
      }),
      portalEnv,
    );
    expect(await meSignedOut.json()).toEqual({ signed_in: false });

    // 11. Brand-new email signup via /login/email/{start,verify} + CLI ?code= approval in 1 step!
    const cliDev = await genEd25519();
    const cliStart = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({
        device_pubkey_b64: bytesToBase64(cliDev.publicKey),
        device_label: "Email CLI Laptop",
        client: "outpost",
      }),
    });
    expect(cliStart.status).toBe(200);
    const cliFlow = (await cliStart.json()) as { user_code: string; flow_id: string; poll_token: string };

    const freshEmail = "brandnew_email_pilot@example.com";
    const freshStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: freshEmail }),
      }),
      portalEnv,
    );
    expect(freshStart.status).toBe(200);
    await seedDeterministicEmailCode(freshEmail, "246810");

    // Step 1 without handle -> returns needs_handle (does not burn code)
    const needsHandleResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: freshEmail, code: "246810", user_code: cliFlow.user_code }),
      }),
      portalEnv,
    );
    expect(needsHandleResp.status).toBe(200);
    expect(await needsHandleResp.json()).toEqual({ ok: true, status: "needs_handle" });

    // Step 2 with handle -> creates account + __Host-mp_session + approves CLI flow!
    const freshVerResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({
          email: freshEmail,
          code: "246810",
          handle: "fresh_email_pilot",
          user_code: cliFlow.user_code,
        }),
      }),
      portalEnv,
    );
    expect(freshVerResp.status).toBe(200);
    const freshVerJson = (await freshVerResp.json()) as {
      ok: boolean;
      status: string;
      handle: string;
      cli_approved: boolean;
    };
    expect(freshVerJson.ok).toBe(true);
    expect(freshVerJson.status).toBe("signed_in");
    expect(freshVerJson.handle).toBe("fresh_email_pilot");
    expect(freshVerJson.cli_approved).toBe(true);
    const freshSession = extractCookieValue(freshVerResp, "__Host-mp_session")!;
    expect(freshSession).toMatch(/^[1-9][0-9]*\.[A-Za-z0-9_-]{43}$/);

    // Verify CLI flow poll now returns approved for fresh_email_pilot!
    const pollCli = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/poll`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ flow_id: cliFlow.flow_id, poll_token: cliFlow.poll_token }),
    });
    expect(pollCli.status).toBe(200);
    const pollCliJson = (await pollCli.json()) as { status: string; handle: string };
    expect(pollCliJson.status).toBe("approved");
    expect(pollCliJson.handle).toBe("fresh_email_pilot");

    // 12. Audit regressions (#461):
    //   (a) Email change A -> B invalidates A, and 409 conflict preserves B intact!
    const swapSession = await signupViaPasskey("swap_pilot");
    const rivalSession = await signupViaPasskey("rival_pilot");
    const swapHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/", {
          headers: { cookie: `__Host-mp_session=${swapSession}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).text();
    const swapCsrfStart = extractInputValue(swapHtml, 'id="mp-account-email-start-form"', "csrf_email_start");
    const swapCsrfVer = extractInputValue(swapHtml, 'id="mp-account-email-verify-form"', "csrf_email_verify");

    const rivalHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/", {
          headers: { cookie: `__Host-mp_session=${rivalSession}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).text();
    const rivalCsrfStart = extractInputValue(rivalHtml, 'id="mp-account-email-start-form"', "csrf_email_start");
    const rivalCsrfVer = extractInputValue(rivalHtml, 'id="mp-account-email-verify-form"', "csrf_email_verify");

    const linkEmail = async (
      sess: string,
      csrfS: string,
      csrfV: string,
      email: string,
      code: string,
    ): Promise<Response> => {
      const s = await handlePortalFetch(
        new Request("https://multiplayer.tech/account/email/start", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_session=${sess}`,
            "x-mp-csrf": csrfS,
            "cf-connecting-ip": nextTestIp(),
          },
          body: JSON.stringify({ email }),
        }),
        portalEnv,
      );
      expect(s.status).toBe(200);
      await seedDeterministicEmailCode(email, code);
      return handlePortalFetch(
        new Request("https://multiplayer.tech/account/email/verify", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_session=${sess}`,
            "x-mp-csrf": csrfV,
            "cf-connecting-ip": nextTestIp(),
          },
          body: JSON.stringify({ email, code }),
        }),
        portalEnv,
      );
    };

    const emailA = "swap_alpha@example.com";
    const emailB = "swap_beta@example.com";
    const emailRival = "rival_owned@example.com";
    expect((await linkEmail(swapSession, swapCsrfStart, swapCsrfVer, emailA, "111222")).status).toBe(200);
    expect((await linkEmail(swapSession, swapCsrfStart, swapCsrfVer, emailB, "222333")).status).toBe(200);
    expect((await linkEmail(rivalSession, rivalCsrfStart, rivalCsrfVer, emailRival, "333444")).status).toBe(200);

    // Email A is invalidated (no longer linked to swap_pilot -> returns needs_handle!)
    const aStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: emailA }),
      }),
      portalEnv,
    );
    expect(aStart.status).toBe(200);
    await seedDeterministicEmailCode(emailA, "444555");
    const aVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: emailA, code: "444555" }),
      }),
      portalEnv,
    );
    expect(aVer.status).toBe(200);
    expect(await aVer.json()).toEqual({ ok: true, status: "needs_handle" });

    // Attempting 409 conflict (swap_pilot -> rival's email) MUST NOT delete swap_pilot's email B!
    const conflictResp = await linkEmail(swapSession, swapCsrfStart, swapCsrfVer, emailRival, "555666");
    expect(conflictResp.status).toBe(409);
    expect(((await conflictResp.json()) as { error: string }).error).toBe("email_already_in_use");

    // Verify email B STILL signs into swap_pilot!
    const bStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: emailB }),
      }),
      portalEnv,
    );
    expect(bStart.status).toBe(200);
    await seedDeterministicEmailCode(emailB, "666777");
    const bVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: emailB, code: "666777" }),
      }),
      portalEnv,
    );
    expect(bVer.status).toBe(200);
    const bVerJson = (await bVer.json()) as { ok: boolean; status: string; handle: string };
    expect(bVerJson.ok).toBe(true);
    expect(bVerJson.status).toBe("signed_in");
    expect(bVerJson.handle).toBe("swap_pilot");

    //   (b) Direct API POST /v1/auth/email/verify enforces printable-ASCII, suspension (status=0),
    //       and durable 24h per-IP 5-signup cap!
    const badAsciiVer = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: "bad\x07ver@example.com", code: "123456" }),
    });
    expect(badAsciiVer.status).toBe(400);
    expect(((await badAsciiVer.json()) as { error: string }).error).toBe("invalid_credentials");

    // Suspend swap_pilot in accounts_index -> /v1/auth/email/verify returns 403 account_suspended
    const swapAcctId = Number(swapSession.split(".")[0]!);
    await env.CONTROL_DB.prepare("UPDATE accounts_index SET status = 1 WHERE account_id = ?")
      .bind(swapAcctId)
      .run();
    const suspStart = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: emailB }),
    });
    expect(suspStart.status).toBe(200);
    await seedDeterministicEmailCode(emailB, "888999");
    const suspVer = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
      body: JSON.stringify({ email: emailB, code: "888999" }),
    });
    expect(suspVer.status).toBe(403);
    expect(((await suspVer.json()) as { error: string }).error).toBe("account_suspended");

    // Durable 5/24h per-IP signup cap on POST /v1/auth/email/verify
    const emailSquatIp = "198.51.100.88";
    for (let i = 0; i < 6; i++) {
      const em = `api_squat_${i}@example.com`;
      const st = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": nextTestIp() },
        body: JSON.stringify({ email: em }),
      });
      expect(st.status).toBe(200);
      await seedDeterministicEmailCode(em, `90000${i}`);
      const vr = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": emailSquatIp },
        body: JSON.stringify({ email: em, code: `90000${i}`, handle: `api_squat_${i}` }),
      });
      if (i < 5) {
        expect(vr.status).toBe(200);
      } else {
        expect(vr.status).toBe(429);
        expect(((await vr.json()) as { error: string }).error).toBe("signup_rate_limited");
      }
    }

    //   (c) Self-custody (custody_mode=1) accounts reject recovery-email linking cleanly,
    //       render self-custody guidance on /account/, and portalEmailVerify does NOT burn
    //       email_magic_codes when enrollCloudDevice returns 403 self_custody_account!
    const scRoot = await genEd25519();
    const scDev = await genEd25519();
    const scAcctId = randomGlobalId();
    const scDevId = randomGlobalId();
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, 'selfcustody_pilot', 'selfcustody_pilot', ?, 0, ?, ?)`,
    )
      .bind(scAcctId, scRoot.publicKey, Date.now(), Date.now())
      .run();
    const scStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(scAcctId)));
    await scStub.initAccount({
      accountId: scAcctId,
      rootPubkey: scRoot.publicKey,
      handle: "selfcustody_pilot",
      deviceId: scDevId,
      devicePubkey: scDev.publicKey,
      deviceLabel: "Hardware Laptop",
      deviceCwt: new Uint8Array([1, 2, 3]),
      cwtExpiresMs: Date.now() + 86_400_000,
      nowMs: Date.now(),
    });
    const scRegJson = { account_id: scAcctId, device_id: scDevId };

    // Open a web portal session for the self-custody account via device approval
    const scLoginStart = await portalEnv.PORTAL_RPC.startLogin({
      clientIp: nextTestIp(),
      country: "US",
      clientSummary: "Safari / macOS",
    });
    expect(scLoginStart.ok).toBe(true);
    if (!scLoginStart.ok) throw new Error("expected login start");
    const scApproveReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/web-sessions/approve",
      keyid: `${scRegJson.account_id}.root`,
      signingKey: scRoot.privateKey,
      bodyObj: { user_code: scLoginStart.userCode },
      extraHeaders: { "cf-connecting-ip": nextTestIp() },
    });
    expect((await SELF.fetch(scApproveReq)).status).toBe(200);
    const scComplete = await portalEnv.PORTAL_RPC.completeLogin(
      scLoginStart.browserBinding,
      nextTestIp(),
    );
    expect(scComplete.ok).toBe(true);
    if (!scComplete.ok) throw new Error("expected completeLogin");
    const scSession = scComplete.sessionCookieValue;

    const scDashHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/", {
          headers: { cookie: `__Host-mp_session=${scSession}`, "cf-connecting-ip": nextTestIp() },
        }),
        portalEnv,
      )
    ).text();
    expect(scDashHtml).toContain("Self-custody");
    expect(scDashHtml).toContain(".mpkey");
    expect(scDashHtml).not.toContain('id="mp-account-email-start-form"');

    const scHmacKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(scSession),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const scCsrfStart = bytesToHex(
      new Uint8Array(
        await crypto.subtle.sign("HMAC", scHmacKey, enc.encode("mpwebcsrf1:/account/email/start")),
      ),
    );
    const scCsrfVer = bytesToHex(
      new Uint8Array(
        await crypto.subtle.sign("HMAC", scHmacKey, enc.encode("mpwebcsrf1:/account/email/verify")),
      ),
    );

    const scStartBlocked = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${scSession}`,
          "x-mp-csrf": scCsrfStart,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: "sc_try@example.com" }),
      }),
      portalEnv,
    );
    expect(scStartBlocked.status).toBe(403);
    expect(((await scStartBlocked.json()) as { error: string }).error).toBe("self_custody_account");

    const scVerBlocked = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${scSession}`,
          "x-mp-csrf": scCsrfVer,
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: "sc_try@example.com", code: "123456" }),
      }),
      portalEnv,
    );
    expect(scVerBlocked.status).toBe(403);
    expect(((await scVerBlocked.json()) as { error: string }).error).toBe("self_custody_account");

    // Verify portalEmailVerify does NOT burn email_magic_codes when enrollCloudDevice returns 403 self_custody_account
    const scSeedEmail = "sc_unburned@example.com";
    const scSeedHash = await hashEmailNormalized(scSeedEmail);
    await env.CONTROL_DB.prepare(
      "INSERT INTO cloud_account_emails (email_hash, account_id, created_at_ms) VALUES (?, ?, ?)",
    )
      .bind(scSeedHash, scRegJson.account_id, Date.now())
      .run();
    const scMagicStart = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: scSeedEmail }),
      }),
      portalEnv,
    );
    expect(scMagicStart.status).toBe(200);
    await seedDeterministicEmailCode(scSeedEmail, "314159");
    const scLoginVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextTestIp(),
        },
        body: JSON.stringify({ email: scSeedEmail, code: "314159" }),
      }),
      portalEnv,
    );
    expect(scLoginVer.status).toBe(403);
    expect(((await scLoginVer.json()) as { error: string }).error).toBe("self_custody_account");
    const stillUnburned = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM email_magic_codes WHERE email_hash = ?",
    )
      .bind(scSeedHash)
      .first();
    expect(stillUnburned).not.toBeNull();

    // Friendly error message present on /login page
    expect(loginSignedHtml).toContain('case "self_custody_account"');
  });

  it("Browser Start Party Room (/account/ -> /@handle -> POST /p/create) works same-origin and stays 404 on clank.party", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextTestIp();
    const extractCookieValue = (resp: Response, name: string): string | null => {
      const headers = (resp.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie
        ? (resp.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
        : [resp.headers.get("set-cookie") ?? ""];
      for (const h of headers) {
        const m = h.match(new RegExp(`^${name}=([^;]*)`));
        if (m) return m[1]!;
      }
      return null;
    };
    const seedDeterministicEmailCode = async (email: string, code: string) => {
      const emailNorm = email.trim().toLowerCase();
      const [eHash, cHash] = await Promise.all([
        hashEmailNormalized(emailNorm),
        hashEmailMagicCode(emailNorm, code),
      ]);
      await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
        .bind(cHash, eHash)
        .run();
    };

    // Sign up a fresh cloud account via email magic code
    const hostEmail = "browser_host@example.com";
    const startResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ email: hostEmail }),
      }),
      portalEnv,
    );
    expect(startResp.status).toBe(200);
    await seedDeterministicEmailCode(hostEmail, "654321");
    const verResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ email: hostEmail, code: "654321", handle: "browserhost" }),
      }),
      portalEnv,
    );
    expect(verResp.status).toBe(200);
    const sessionCookie = extractCookieValue(verResp, "__Host-mp_session")!;
    expect(sessionCookie).toBeTruthy();

    // 1. /account/ provides the CSRF-protected "Start a New Party" button
    const acctResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        method: "GET",
        headers: { cookie: `__Host-mp_session=${sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(acctResp.status).toBe(200);
    const acctHtml = await acctResp.text();
    expect(acctHtml).toContain('id="mp-start-party-btn"');
    expect(acctHtml).toContain("Start a party");
    expect(acctHtml).toContain("multiplayer.tech");
    expect(acctHtml).toContain("data-online-counter");
    expect(acctHtml).not.toContain("<span>Blackbird</span>");

    // 2. Visiting own /@browserhost renders invite-only holding page showing signed-in @browserhost link
    const ownResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/@browserhost", {
        method: "GET",
        headers: { cookie: `__Host-mp_session=${sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(ownResp.status).toBe(200);
    const ownHtml = await ownResp.text();
    expect(ownHtml).toContain("Open the full invite link your host sent you.");
    expect(ownHtml).toContain("@browserhost");

    // 3. POST /p/create MUST be 404 on clank.party and 403 without CSRF on multiplayer.tech
    const clankBlocked = await handlePortalFetch(
      new Request("https://clank.party/p/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://clank.party",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: "{}",
      }),
      portalEnv,
    );
    expect(clankBlocked.status).toBe(404);

    const createNoCsrf = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ name: "Cockpit Hangar" }),
      }),
      portalEnv,
    );
    expect(createNoCsrf.status).toBe(403);

    // 4. Verify inline <script> on /login parses cleanly (catches template-literal regex escaping bugs!)
    const loginCheckResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/login", {
        method: "GET",
        headers: { "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    const loginHtmlCheck = await loginCheckResp.text();
    const loginScripts = [...loginHtmlCheck.matchAll(/<script(?![^>]*application\/json)[^>]*>([\s\S]*?)<\/script>/g)];
    expect(loginScripts.length).toBeGreaterThan(0);
    for (const m of loginScripts) {
      expect(() => new Function(m[1]!)).not.toThrow();
    }

    // 7. Device revocation on /account/ works for cloud accounts and marks device Revoked immediately!
    const acctWithDevicesResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        method: "GET",
        headers: { cookie: `__Host-mp_session=${sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(acctWithDevicesResp.status).toBe(200);
    const acctWithDevicesHtml = await acctWithDevicesResp.text();
    const devRevMatch = acctWithDevicesHtml.match(
      /action="\/account\/devices\/revoke"[^>]*>[\s\S]*?name="csrf" value="([0-9a-f]{64})"[\s\S]*?name="device_id" value="([0-9]+)"/,
    );
    expect(devRevMatch).not.toBeNull();
    const devRevResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/devices/revoke", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "cf-connecting-ip": ip,
        },
        body: new URLSearchParams({
          csrf: devRevMatch![1]!,
          device_id: devRevMatch![2]!,
        }).toString(),
      }),
      portalEnv,
    );
    expect(devRevResp.status).toBe(303);
    expect(devRevResp.headers.get("location")).toBe("/account/?device=revoked");
  });

  it("9. Public # online counter (/v1/stats and /account/online) tracks live accounts + browser guests with zero double-counting and cleans up on disconnect", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextTestIp();

    // Clear any residual presence from earlier tests in this isolate so counts start cleanly at 0.
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare("DELETE FROM online_accounts"),
      env.CONTROL_DB.prepare("DELETE FROM online_rooms"),
    ]);

    const readStats = async (): Promise<{ online: number; active_rooms: number }> => {
      const apiResp = await SELF.fetch(`https://${AUTHORITY}/v1/stats`, {
        method: "GET",
        headers: { "cf-connecting-ip": ip },
      });
      expect(apiResp.status).toBe(200);
      expect(apiResp.headers.get("access-control-allow-origin")).toBe("*");
      const apiBody = (await apiResp.json()) as { ok: boolean; online: number; active_rooms: number };
      expect(apiBody.ok).toBe(true);

      const portalResp = await handlePortalFetch(
        new Request("https://multiplayer.tech/account/online", {
          method: "GET",
          headers: { "cf-connecting-ip": ip },
        }),
        portalEnv,
      );
      expect(portalResp.status).toBe(200);
      expect(portalResp.headers.get("set-cookie")).toBeNull();
      expect(portalResp.headers.get("cache-control")).toBe("public, max-age=5");
      const portalBody = (await portalResp.json()) as {
        ok: boolean;
        online: number;
        active_rooms: number;
      };
      expect(portalBody.ok).toBe(true);
      expect(portalBody.online).toBe(apiBody.online);
      expect(portalBody.active_rooms).toBe(apiBody.active_rooms);
      return { online: apiBody.online, active_rooms: apiBody.active_rooms };
    };

    expect(await readStats()).toEqual({ online: 0, active_rooms: 0 });

    // Create a cloud account and launch a persistent mp2 room
    const host = await createCloudUserViaEmail("statshost", "statshost@example.com");
    const invResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ name: "Live Stats Room" }),
    });
    expect(invResp.status).toBe(200);
    const inv = (await invResp.json()) as { party_id: number; room_code: string; ws_path: string };

    // 1. Authenticated host opens first mp2 WS -> online=1, active_rooms=1
    const ws1Resp = await SELF.fetch(`https://${AUTHORITY}${inv.ws_path}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": ip,
      },
    });
    expect(ws1Resp.status).toBe(101);
    const ws1 = ws1Resp.webSocket!;
    ws1.accept();
    const q1 = makeWsQueue(ws1);
    await q1.nextJson(); // hello
    expect(await readStats()).toEqual({ online: 1, active_rooms: 1 });

    // 2. Same host opens a second concurrent mp2 WS -> still online=1, active_rooms=1 (no double-count)
    const ws2Resp = await SELF.fetch(`https://${AUTHORITY}${inv.ws_path}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": ip,
      },
    });
    expect(ws2Resp.status).toBe(101);
    const ws2 = ws2Resp.webSocket!;
    ws2.accept();
    const q2 = makeWsQueue(ws2);
    await q2.nextJson(); // hello
    expect(await readStats()).toEqual({ online: 1, active_rooms: 1 });

    // 3. Second invited authenticated peer joins the room -> online=2 (2 accounts), active_rooms=1
    const peer = await createCloudUserViaEmail("statspeer", "statspeer@example.com");
    await env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(host.accountId))).sendOrAcceptFriendRequest(peer.accountId, Date.now());
    await env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(peer.accountId))).sendOrAcceptFriendRequest(host.accountId, Date.now());
    const invPeer = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ party_id: inv.party_id, handle: peer.handle }),
    });
    expect(invPeer.status).toBe(200);
    const enterPeer = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${peer.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ target: "", client: "outpost" }),
    });
    expect(enterPeer.status).toBe(200);

    const wsPeerResp = await SELF.fetch(`https://${AUTHORITY}${inv.ws_path}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${peer.sessionToken}`,
        "cf-connecting-ip": ip,
      },
    });
    expect(wsPeerResp.status).toBe(101);
    const wsPeer = wsPeerResp.webSocket!;
    wsPeer.accept();
    const qp = makeWsQueue(wsPeer);
    await qp.nextJson(); // hello
    expect(await readStats()).toEqual({ online: 2, active_rooms: 1 });

    // 4. Peer disconnects -> back to online=1, active_rooms=1
    wsPeer.close(1000, "bye");
    await new Promise((r) => setTimeout(r, 80));
    expect(await readStats()).toEqual({ online: 1, active_rooms: 1 });

    // 5. Both host sockets disconnect -> online=0, active_rooms=0
    ws1.close(1000, "bye");
    ws2.close(1000, "bye");
    await new Promise((r) => setTimeout(r, 120));
    expect(await readStats()).toEqual({ online: 0, active_rooms: 0 });
  });

  it("10. Default e2ee_mode=1 on create/invite/enter, 1-user multi-server fleet roster (device_id) + own-party enter, IRC nick/topic/UI, and live portal->room->API handoff round-trip", async () => {
    const ip = nextTestIp();
    const op = await createCloudUserViaEmail("fleet_op", "fleet_op@example.com");
    const srvA = await enrollCliDeviceViaFlow(op, "outpost", "gpu-01");
    const srvB = await enrollCliDeviceViaFlow(op, "outpost", "gpu-02");

    // 1. Default POST /v1/rooms/create defaults to e2ee_mode=1 and returns party_ds_pubkey_b64!
    const createE2eeResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${srvA.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ name: "Fleet E2EE Room", client: "outpost" }),
    });
    expect(createE2eeResp.status).toBe(200);
    const e2eeRoom = (await createE2eeResp.json()) as {
      party_id: number;
      e2ee_mode: number;
      party_ds_pubkey_b64?: string;
      ws_path: string;
    };
    expect(e2eeRoom.e2ee_mode).toBe(1);
    expect(typeof e2eeRoom.party_ds_pubkey_b64).toBe("string");
    expect(base64ToBytes(e2eeRoom.party_ds_pubkey_b64!)?.byteLength).toBe(32);

    // 2. Server B on the SAME @fleet_op account joins with bare target "" (no pending invite!)
    const enterBareResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${srvB.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ target: "", client: "outpost" }),
    });
    expect(enterBareResp.status).toBe(200);
    const enteredBare = (await enterBareResp.json()) as {
      party_id: number;
      e2ee_mode: number;
      party_ds_pubkey_b64?: string;
      members: Array<{ account_id: number; device_id?: string; handle: string; client: string }>;
    };
    expect(enteredBare.party_id).toBe(e2eeRoom.party_id);
    expect(enteredBare.e2ee_mode).toBe(1);
    expect(enteredBare.party_ds_pubkey_b64).toBe(e2eeRoom.party_ds_pubkey_b64);
    // Both Outpost servers on @fleet_op MUST appear distinctly by device_id!
    const deviceIds = enteredBare.members.map((m) => m.device_id).filter(Boolean);
    expect(deviceIds).toContain(String(srvA.deviceId));
    expect(deviceIds).toContain(String(srvB.deviceId));

    // Also allow target "@<own_handle>" to resolve to own active party!
    const enterSelfHandleResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${srvB.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ target: "@fleet_op", client: "outpost" }),
    });
    expect(enterSelfHandleResp.status).toBe(200);
    expect(((await enterSelfHandleResp.json()) as { party_id: number }).party_id).toBe(e2eeRoom.party_id);

    // 3. E2EE room rejects clear nick/topic frames (400 e2ee_clear_metadata_forbidden)
    const e2eeWsA = (
      await SELF.fetch(`https://${AUTHORITY}${e2eeRoom.ws_path}`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          authorization: `Bearer ${srvA.sessionToken}`,
          "cf-connecting-ip": ip,
        },
      })
    ).webSocket!;
    e2eeWsA.accept();
    const qeA = makeWsQueue(e2eeWsA);
    const e2eeHello = await qeA.nextJson<{ e2ee_mode: number; self: { device_id: string } }>();
    expect(e2eeHello.e2ee_mode).toBe(1);
    expect(e2eeHello.self.device_id).toBe(String(srvA.deviceId));
    e2eeWsA.send(JSON.stringify({ v: 2, t: "nick", nick: "gpu-01" }));
    const nickErr = await qeA.nextJson<{ t: string; code: string }>();
    expect(nickErr.t).toBe("error");
    expect(nickErr.code).toBe("e2ee_clear_metadata_forbidden");
    e2eeWsA.send(JSON.stringify({ v: 2, t: "topic", topic: "secret" }));
    const topicErr = await qeA.nextJson<{ t: string; code: string }>();
    expect(topicErr.t).toBe("error");
    expect(topicErr.code).toBe("e2ee_clear_metadata_forbidden");
    e2eeWsA.close(1000, "done");

    // 4. Explicit e2ee_mode=0 room: 2 servers under same @handle see both devices in roster,
    //    distinct sender.device_id on messages, plus classic IRC nick & topic frames!
    const createStdResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${srvA.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ name: "Fleet Std Room", client: "outpost", e2ee_mode: 0 }),
    });
    expect(createStdResp.status).toBe(200);
    const stdRoom = (await createStdResp.json()) as {
      party_id: number;
      e2ee_mode: number;
      ws_path: string;
    };
    expect(stdRoom.e2ee_mode).toBe(0);

    const enterStdB = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${srvB.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({ target: String(stdRoom.party_id), client: "outpost" }),
    });
    expect(enterStdB.status).toBe(200);

    const wsA = (
      await SELF.fetch(`https://${AUTHORITY}${stdRoom.ws_path}`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          authorization: `Bearer ${srvA.sessionToken}`,
          "cf-connecting-ip": ip,
        },
      })
    ).webSocket!;
    wsA.accept();
    const qA = makeWsQueue(wsA);
    await qA.nextJson(); // hello A

    const wsB = (
      await SELF.fetch(`https://${AUTHORITY}${stdRoom.ws_path}`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          authorization: `Bearer ${srvB.sessionToken}`,
          "cf-connecting-ip": ip,
        },
      })
    ).webSocket!;
    wsB.accept();
    const qB = makeWsQueue(wsB);
    const helloB = await qB.nextJson<{
      members: Array<{ device_id?: string; status: string }>;
      topic: string;
    }>();
    const liveIds = helloB.members.filter((m) => m.status === "live").map((m) => m.device_id);
    expect(liveIds).toContain(String(srvA.deviceId));
    expect(liveIds).toContain(String(srvB.deviceId));
    expect(helloB.topic).toBe("");
    await qA.nextJson(); // presence broadcast to A

    // Set nick on Server A -> presence + system event announced
    wsA.send(JSON.stringify({ v: 2, t: "nick", nick: "gpu-01" }));
    const presAfterNick = await qB.nextJson<{
      t: string;
      members: Array<{ device_id?: string; nick?: string }>;
    }>();
    expect(presAfterNick.t).toBe("presence");
    expect(presAfterNick.members.find((m) => m.device_id === String(srvA.deviceId))?.nick).toBe("gpu-01");
    const nickSys = await qB.nextJson<{ t: string; kind: string; body: string }>();
    expect(nickSys.kind).toBe("system");
    expect(nickSys.body).toBe("* @fleet_op is now known as gpu-01");
    await qA.nextJson(); // presence
    await qA.nextJson(); // system

    // Set topic -> topic frame + system event
    wsA.send(JSON.stringify({ v: 2, t: "topic", topic: "shipping MLS + IRC" }));
    const topicFrame = await qB.nextJson<{ t: string; topic: string }>();
    expect(topicFrame.t).toBe("topic");
    expect(topicFrame.topic).toBe("shipping MLS + IRC");
    const topicSys = await qB.nextJson<{ t: string; kind: string; body: string }>();
    expect(topicSys.kind).toBe("system");
    expect(topicSys.body).toContain("changed topic to: shipping MLS + IRC");

    // Server A sends chat -> Server B sees sender.device_id === srvA.deviceId AND sender.nick === "gpu-01"
    wsA.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "fleet-msg-1",
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: "build green on gpu-01",
      }),
    );
    const chatEvB = await qB.nextJson<{
      t: string;
      sender: { device_id?: string; nick?: string; handle: string };
      body: string;
    }>();
    expect(chatEvB.t).toBe("event");
    expect(chatEvB.sender.device_id).toBe(String(srvA.deviceId));
    expect(chatEvB.sender.nick).toBe("gpu-01");
    expect(chatEvB.body).toBe("build green on gpu-01");
    wsA.close(1000, "done");
    wsB.close(1000, "done");

    // 5. GET /v1/accounts/me/mls/device-list works via Bearer auth
    const dlResp = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me/mls/device-list`, {
      headers: { authorization: `Bearer ${srvA.sessionToken}`, "cf-connecting-ip": ip },
    });
    expect(dlResp.status).toBe(200);
    const dlJson = (await dlResp.json()) as { account_id: number; custody_mode: number; device_list: unknown };
    expect(dlJson.account_id).toBe(op.accountId);
    expect(dlJson.custody_mode).toBe(0);

    // 6. Standard browser room UI inline <script> parses cleanly (IRC commands + join/part/nick/topic)
    const roomPageHtml = renderSignedInPartyRoomPage({
      partyId: stdRoom.party_id,
      partyName: "Fleet Std Room",
      hostHandle: "fleet_op",
      signedInHandle: "fleet_op",
      accountId: op.accountId,
      isLeader: true,
      publicSiteUrl: "https://multiplayer.tech",
      csrfTicket: "a".repeat(64),
      csrfMintInvite: "b".repeat(64),
      csrfKick: "c".repeat(64),
      csrfLeave: "d".repeat(64),
      csrfDisband: "e".repeat(64),
    });
    expect(roomPageHtml).toContain('id="mp-topic-value"');
    // The server-hosted room is the party window too, and says what it is.
    expect(roomPageHtml).toContain('<main class="pw">');
    expect(roomPageHtml).toContain('id="mp-feed" class="pw-log"');
    expect(roomPageHtml).toContain('id="mp-roster" class="pw-roster"');
    expect(roomPageHtml).toContain(".pw-log {");
    expect(roomPageHtml).toContain("<strong>Not end-to-end encrypted.</strong>");
    expect(roomPageHtml).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
    // A nick or agent name leads a log line only if it cannot pass for a handle or for one of
    // the log's own markers; otherwise the handle leads. Card fields are text or nothing.
    const logHelpers = new Function(
      `${PARTY_LOG_JS}; return { mpPlainName: mpPlainName, mpText: mpText };`,
    )() as { mpPlainName: (n: unknown) => boolean; mpText: (v: unknown) => string };
    for (const ok of ["claude", "bosun", "codex 2", "a.b-c_d", "7of9"]) {
      expect(logHelpers.mpPlainName(ok)).toBe(true);
    }
    for (const bad of ["@alice", "-->", "<--", "-!-", "*", " lead", "", undefined, null, 7, "x".repeat(65)]) {
      expect(logHelpers.mpPlainName(bad)).toBe(false);
    }
    expect(logHelpers.mpText("done")).toBe("done");
    expect(logHelpers.mpText(7)).toBe("7");
    expect(logHelpers.mpText({ toString: 1 })).toBe("");
    expect(logHelpers.mpText(["x"])).toBe("");
    expect(roomPageHtml).toContain("mpPlainName(");
    // The party kind, the colour swatches and the palette: twelve names every client shares.
    expect(roomPageHtml).toContain('<span id="mp-kind-badge">Party</span>');
    expect(
      renderSignedInPartyRoomPage({
        partyId: stdRoom.party_id,
        partyName: "Fleet Std Room",
        partyKind: 1,
        hostHandle: "fleet_op",
        signedInHandle: "fleet_op",
        accountId: op.accountId,
        isLeader: true,
        publicSiteUrl: "https://multiplayer.tech",
        csrfTicket: "a".repeat(64),
        csrfMintInvite: "b".repeat(64),
        csrfKick: "c".repeat(64),
        csrfLeave: "d".repeat(64),
        csrfDisband: "e".repeat(64),
      }),
    ).toContain('<span id="mp-kind-badge">Solo</span>');
    expect(roomPageHtml).toContain('id="mp-color-swatches" class="pw-swatches"');
    expect(roomPageHtml).toContain(".pc-11 {");
    expect(roomPageHtml).toContain("/color");
    const colourHelpers = new Function(
      `${PARTY_LOG_JS}; return { MP_PALETTE: MP_PALETTE, mpNormColor: mpNormColor, mpPaint: mpPaint, mpBotNick: mpBotNick };`,
    )() as {
      MP_PALETTE: string[];
      mpNormColor: (raw: unknown) => string | null;
      mpPaint: (node: unknown, c: string) => void;
      mpBotNick: (body: unknown, nick: string) => { nick: string; body: string };
    };
    expect(colourHelpers.MP_PALETTE).toEqual([
      "amber", "mint", "cyan", "violet", "gold", "rose", "teal", "lime", "coral", "sky", "indigo", "peach",
    ]);
    expect(colourHelpers.mpNormColor("Cyan")).toBe("cyan");
    expect(colourHelpers.mpNormColor("#A1b2C3")).toBe("#a1b2c3");
    expect(colourHelpers.mpNormColor("auto")).toBe("");
    for (const bad of ["red", "#fff", "#a1b2c3;x", "url(x)", "var(--bg)"]) {
      expect(colourHelpers.mpNormColor(bad)).toBeNull();
    }
    const painted = (value: string) => {
      const classes: string[] = [];
      const props: string[][] = [];
      colourHelpers.mpPaint(
        {
          classList: { add: (c: string) => classes.push(c) },
          style: { setProperty: (k: string, v: string) => props.push([k, v]) },
        },
        value,
      );
      return { classes, props };
    };
    expect(painted("peach")).toEqual({ classes: ["pc-11"], props: [] });
    expect(painted("#a1b2c3")).toEqual({ classes: [], props: [["--pc", "#a1b2c3"]] });
    expect(painted("url(x)")).toEqual({ classes: [], props: [] });
    // A bot that signs "[name] text" is shown under that name unless the device has a nick.
    expect(colourHelpers.mpBotNick("[scout] built it", "")).toEqual({ nick: "scout", body: "built it" });
    expect(colourHelpers.mpBotNick("[Bosun] built it", "bosun")).toEqual({ nick: "bosun", body: "built it" });
    expect(colourHelpers.mpBotNick("[scout] built it", "bosun")).toEqual({
      nick: "bosun",
      body: "[scout] built it",
    });
    expect(colourHelpers.mpBotNick("[*] note", "")).toEqual({ nick: "", body: "[*] note" });
    expect(colourHelpers.mpBotNick("plain text", "")).toEqual({ nick: "", body: "plain text" });
    // In running text (joins, parts, actions, /names) the same rule holds: a nick that could
    // pass for a handle or a marker never comes first.
    const mpWho = new Function(`${PARTY_LOG_JS}; return mpWho;`)() as (h: unknown, n: unknown) => string;
    expect(mpWho("bo", "bosun")).toBe("bosun (@bo)");
    expect(mpWho("bo", "@admin")).toBe("@bo (aka @admin)");
    expect(mpWho("bo", "-->")).toBe("@bo (aka -->)");
    expect(mpWho("bo", "")).toBe("@bo");
    expect(mpWho("", "")).toBe("@member");
    // A signed name that could pass for a handle is extracted, then refused the lead by mpPlainName.
    expect(logHelpers.mpPlainName(colourHelpers.mpBotNick("[@alice] hi", "").nick)).toBe(false);

    const roomScripts = [
      ...roomPageHtml.matchAll(/<script(?![^>]*application\/json)[^>]*>([\s\S]*?)<\/script>/g),
    ];
    expect(roomScripts.length).toBeGreaterThan(0);
    for (const m of roomScripts) {
      expect(() => new Function(m[1]!)).not.toThrow();
    }

    // 7. Full live workerd portal_worker -> room_worker -> SELF handoff round-trip for E2EE party!
    const handoffSecret = "live-workerd-handoff-secret-32-bytes-minimum";
    const portalEnv: PortalEnv = {
      ...makePortalEnv(),
      ROOM_HANDOFF_SECRET: handoffSecret,
    };
    // Sign in web session for @fleet_op via email magic code
    await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/start", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ email: "fleet_op@example.com" }),
      }),
      portalEnv,
    );
    const eHash = await hashEmailNormalized("fleet_op@example.com");
    const cHash = await hashEmailMagicCode("fleet_op@example.com", "112233");
    await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
      .bind(cHash, eHash)
      .run();
    const loginVer = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/email/verify", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ email: "fleet_op@example.com", code: "112233" }),
      }),
      portalEnv,
    );
    expect(loginVer.status).toBe(200);
    const setCookies = (loginVer.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie
      ? (loginVer.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
      : [loginVer.headers.get("set-cookie") ?? ""];
    const portalSessCookie = setCookies
      .map((h) => h.match(/^__Host-mp_session=([^;]+)/)?.[1] ?? "")
      .find(Boolean)!;
    expect(portalSessCookie).toBeTruthy();

    // Open E2EE party /p/<id> -> 302 redirect to https://room.multiplayer.tech/p/<id>#handoff=<token>
    const openE2ee = await handlePortalFetch(
      new Request(`https://multiplayer.tech/p/${e2eeRoom.party_id}`, {
        headers: { cookie: `__Host-mp_session=${portalSessCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(openE2ee.status).toBe(302);
    const redirLoc = openE2ee.headers.get("location") ?? "";
    expect(redirLoc.startsWith(`${ROOM_ORIGIN}/p/${e2eeRoom.party_id}#handoff=`)).toBe(true);
    const tok = redirLoc.split("#handoff=")[1]!;

    // Exchange on room_worker using real DO-backed PortalRpc.consumeRoomHandoffNonce!
    const roomEnv: RoomEnv = {
      API_SVC: {
        fetch: (input: RequestInfo | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          return worker.fetch(
            req,
            { ...env, ROOM_HANDOFF_SECRET: handoffSecret },
          );
        },
      } as unknown as Fetcher,
      PORTAL_RPC: portalEnv.PORTAL_RPC,
      ALLOWED_ROOM_HOST: "room.multiplayer.tech",
      PORTAL_ORIGIN: "https://multiplayer.tech",
      ROOM_HANDOFF_SECRET: handoffSecret,
    };
    const browserKp = await genEd25519();
    const browserPubB64u = bytesToBase64Url(browserKp.publicKey);
    const popMsg = buildHandoffPopMessage(tok, ROOM_ORIGIN, browserPubB64u);
    const popSigB64u = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, browserKp.privateKey, popMsg)),
    );
    const exResp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/handoff`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: tok,
          device_pubkey_b64u: browserPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(exResp.status).toBe(200);
    const roomCookie = (exResp.headers.get("set-cookie") ?? "")
      .split(";")[0]!
      .slice(`${ROOM_SESSION_COOKIE}=`.length);
    expect(roomCookie.length).toBeGreaterThan(64);

    // Replay of same handoff token MUST fail 401 via real AccountDO consumeRoomHandoffNonce!
    const replayResp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/handoff`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: tok,
          device_pubkey_b64u: browserPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(replayResp.status).toBe(401);
  });

  it("POST /v1/accounts/me/mls/cloud-bind issues mp_wasm-verified 236B binding + AccountDeviceListV1 for custody_mode=0 and rejects custody_mode=1", async () => {
    const ip = nextTestIp();
    const cloudUser = await createCloudUserViaEmail("mls_cloud_op", "mls_cloud_op@example.com");
    const outpostCli = await enrollCliDeviceViaFlow(cloudUser, "outpost", "Outpost CLI");
    const mlsKp1 = await genEd25519();

    // Step 1 (Bearer mpcs1_ — Outpost/CLI device): request challenge + deterministic root_sig
    const step1Resp = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me/mls/cloud-bind`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${outpostCli.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({
        mls_sig_pubkey_b64: bytesToBase64(mlsKp1.publicKey),
        client_class: 2,
        agent_capable: true,
      }),
    });
    expect(step1Resp.status).toBe(200);
    const step1 = (await step1Resp.json()) as {
      ok: boolean;
      step: string;
      account_id: string;
      device_id: string;
      device_gen: number;
      root_gen: number;
      root_pubkey_b64: string;
      custody_mode: number;
      iat_s: number;
      exp_s: number;
      body_b64: string;
      root_sig_b64: string;
      pop_message_b64: string;
    };
    expect(step1.ok).toBe(true);
    expect(step1.step).toBe("sign_pop");
    expect(step1.account_id).toBe(String(cloudUser.accountId));
    expect(step1.device_id).toBe(String(outpostCli.deviceId));
    expect(step1.custody_mode).toBe(0);

    const bodyBytes = base64ToBytes(step1.body_b64)!;
    const rootSigBytes = base64ToBytes(step1.root_sig_b64)!;
    const popMsgBytes = base64ToBytes(step1.pop_message_b64)!;
    expect(bodyBytes.byteLength).toBe(108);
    expect(rootSigBytes.byteLength).toBe(64);
    expect(popMsgBytes.byteLength).toBe(50);

    // Independently verify pop_message = b"mp-mls-dev-pop-v1:" || SHA-256(body || root_sig)
    const hashInput = new Uint8Array(108 + 64);
    hashInput.set(bodyBytes, 0);
    hashInput.set(rootSigBytes, 108);
    const expectedPopDigest = await sha256(hashInput);
    const expectedPopMsg = new Uint8Array(18 + 32);
    expectedPopMsg.set(enc.encode("mp-mls-dev-pop-v1:"), 0);
    expectedPopMsg.set(expectedPopDigest, 18);
    expect(Array.from(popMsgBytes)).toEqual(Array.from(expectedPopMsg));

    // Tampered device_sig_b64 MUST fail 400 via mp_wasm verification
    const badSig = new Uint8Array(64);
    badSig.fill(0x5a);
    const badResp = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me/mls/cloud-bind`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${outpostCli.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({
        mls_sig_pubkey_b64: bytesToBase64(mlsKp1.publicKey),
        client_class: 2,
        agent_capable: true,
        iat_s: step1.iat_s,
        exp_s: step1.exp_s,
        device_sig_b64: bytesToBase64(badSig),
      }),
    });
    expect(badResp.status).toBe(400);

    // Step 2: Sign pop_message with MLS signing key and finalize 236B binding + AccountDeviceListV1
    const devicePopSig1 = await signEd25519(mlsKp1.privateKey, popMsgBytes);
    const step2Resp = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me/mls/cloud-bind`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${outpostCli.sessionToken}`,
        "cf-connecting-ip": ip,
      },
      body: JSON.stringify({
        mls_sig_pubkey_b64: bytesToBase64(mlsKp1.publicKey),
        client_class: 2,
        agent_capable: true,
        iat_s: step1.iat_s,
        exp_s: step1.exp_s,
        device_sig_b64: bytesToBase64(devicePopSig1),
      }),
    });
    expect(step2Resp.status).toBe(200);
    const bound1 = (await step2Resp.json()) as {
      ok: boolean;
      account_id: string;
      device_id: string;
      device_gen: number;
      root_gen: number;
      root_pubkey_b64: string;
      custody_mode: number;
      binding_b64: string;
      leaf_cred_b64: string;
      leaf_cred_b64u: string;
      device_list_b64: string;
      device_list_b64u: string;
      list_version: number;
      list_hash_b64: string;
    };
    expect(bound1.ok).toBe(true);
    expect(bound1.custody_mode).toBe(0);
    expect(bound1.list_version).toBe(1);

    const bindingBytes1 = base64ToBytes(bound1.binding_b64)!;
    const leafCredBytes1 = base64UrlToBytes(bound1.leaf_cred_b64u)!;
    const deviceListBytes1 = base64UrlToBytes(bound1.device_list_b64u)!;
    const rootPubkey = base64ToBytes(bound1.root_pubkey_b64)!;
    expect(bindingBytes1.byteLength).toBe(236);
    expect(leafCredBytes1.byteLength).toBe(276);
    expect(Array.from(leafCredBytes1.subarray(0, 236))).toEqual(Array.from(bindingBytes1));

    const nowSec = Math.floor(Date.now() / 1000);
    const vBind1 = wasmMlsVerifyDeviceBinding({ bindingBytes: bindingBytes1, nowSec });
    expect(vBind1.ok).toBe(true);
    if (vBind1.ok) {
      expect(vBind1.binding.accountId).toBe(cloudUser.accountId);
      expect(vBind1.binding.deviceId).toBe(outpostCli.deviceId);
      expect(vBind1.binding.clientClass).toBe(2);
      expect(vBind1.binding.agentCapable).toBe(true);
      expect(vBind1.binding.custodyMode).toBe(0);
    }

    const vList1 = wasmMlsVerifyDeviceList({
      expectedRootPubkey: rootPubkey,
      listBytes: deviceListBytes1,
      nowSec,
    });
    expect(vList1.ok).toBe(true);
    if (vList1.ok) {
      expect(vList1.list.listVersion).toBe(1);
      expect(vList1.list.entries.length).toBe(1);
      expect(vList1.list.entries[0]!.deviceId).toBe(outpostCli.deviceId);
      expect(bytesToBase64(vList1.list.listHash)).toBe(bound1.list_hash_b64);
    }

    // Confirm GET /v1/accounts/me/mls/device-list serves the newly persisted AccountDeviceListV1
    const dlResp = await SELF.fetch(`https://${AUTHORITY}/v1/accounts/me/mls/device-list`, {
      headers: {
        authorization: `Bearer ${outpostCli.sessionToken}`,
        "cf-connecting-ip": ip,
      },
    });
    expect(dlResp.status).toBe(200);
    const dlJson = (await dlResp.json()) as {
      device_list: { list_version: number; list_hash_b64: string; list_b64: string } | null;
    };
    expect(dlJson.device_list?.list_version).toBe(1);
    expect(dlJson.device_list?.list_hash_b64).toBe(bound1.list_hash_b64);

    // Part B: Isolated room.multiplayer.tech x-mp-room-assertion proxy -> /api/v1/accounts/me/mls/cloud-bind!
    const roomSecret = (env.ROOM_HANDOFF_SECRET as string | undefined) || "test-room-handoff-secret-32-bytes-minimum-len";
    const portalEnv = makePortalEnv();
    const roomEnv: RoomEnv = {
      API_SVC: {
        fetch: (input: RequestInfo | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          return worker.fetch(
            req,
            { ...env, ROOM_HANDOFF_SECRET: roomSecret },
          );
        },
      } as unknown as Fetcher,
      PORTAL_RPC: portalEnv.PORTAL_RPC,
      ALLOWED_ROOM_HOST: "room.multiplayer.tech",
      PORTAL_ORIGIN: "https://multiplayer.tech",
      ROOM_HANDOFF_SECRET: roomSecret,
    };
    const handoffTokRes = await mintRoomHandoffToken({
      accountId: cloudUser.accountId,
      partyId: 123456,
      targetOrigin: ROOM_ORIGIN,
      sessionCookieValue: "test-session-cookie-cloud-bind",
      allowDeferredDeviceKey: true,
      secret: roomSecret,
      nowMs: Date.now(),
    });
    expect(handoffTokRes.ok).toBe(true);
    if (!handoffTokRes.ok) throw new Error(handoffTokRes.error);
    const handoffTok = handoffTokRes.token;
    const browserAuthKp = await genEd25519();
    const browserAuthPubB64u = bytesToBase64Url(browserAuthKp.publicKey);
    const hPop = buildHandoffPopMessage(handoffTok, ROOM_ORIGIN, browserAuthPubB64u);
    const hSigB64u = bytesToBase64Url(await signEd25519(browserAuthKp.privateKey, hPop));
    const handoffResp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/handoff`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: handoffTok,
          device_pubkey_b64u: browserAuthPubB64u,
          pop_sig_b64u: hSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(handoffResp.status).toBe(200);
    const roomSessCookie = (handoffResp.headers.get("set-cookie") ?? "")
      .split(";")[0]!
      .slice(`${ROOM_SESSION_COOKIE}=`.length);

    const browserMlsKp = await genEd25519();
    const bStep1Resp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/api/v1/accounts/me/mls/cloud-bind`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessCookie}`,
        },
        body: JSON.stringify({
          mls_sig_pubkey_b64: bytesToBase64(browserMlsKp.publicKey),
          // P1-1 regression: spoofed native client_class=1 & agent_capable=true MUST be ignored and forced to (3, false)!
          client_class: 1,
          agent_capable: true,
        }),
      }),
      roomEnv,
    );
    expect(bStep1Resp.status).toBe(200);
    const bStep1 = (await bStep1Resp.json()) as {
      step: string;
      iat_s: number;
      exp_s: number;
      pop_message_b64: string;
    };
    expect(bStep1.step).toBe("sign_pop");

    const bPopSig = await signEd25519(
      browserMlsKp.privateKey,
      base64ToBytes(bStep1.pop_message_b64)!,
    );
    const bStep2Resp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/api/v1/accounts/me/mls/cloud-bind`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessCookie}`,
        },
        body: JSON.stringify({
          mls_sig_pubkey_b64: bytesToBase64(browserMlsKp.publicKey),
          client_class: 1,
          agent_capable: true,
          iat_s: bStep1.iat_s,
          exp_s: bStep1.exp_s,
          device_sig_b64: bytesToBase64(bPopSig),
        }),
      }),
      roomEnv,
    );
    expect(bStep2Resp.status).toBe(200);
    const bound2 = (await bStep2Resp.json()) as {
      ok: boolean;
      binding_b64: string;
      device_list_b64: string;
      list_version: number;
    };
    expect(bound2.ok).toBe(true);
    expect(bound2.list_version).toBe(2);
    const vBind2 = wasmMlsVerifyDeviceBinding({
      bindingBytes: base64ToBytes(bound2.binding_b64)!,
      nowSec: Math.floor(Date.now() / 1000),
    });
    expect(vBind2.ok).toBe(true);
    if (vBind2.ok) {
      expect(vBind2.binding.clientClass).toBe(3);
      expect(vBind2.binding.agentCapable).toBe(false);
    }
    const vList2 = wasmMlsVerifyDeviceList({
      expectedRootPubkey: rootPubkey,
      listBytes: base64ToBytes(bound2.device_list_b64)!,
      nowSec: Math.floor(Date.now() / 1000),
    });
    expect(vList2.ok).toBe(true);
    if (vList2.ok) {
      expect(vList2.list.listVersion).toBe(2);
      expect(vList2.list.entries.length).toBe(2);
    }

    // Part C: Self-custody account (custody_mode = 1) MUST fail closed with 403 self_custody_required!
    await env.CONTROL_DB.prepare(
      `CREATE TABLE IF NOT EXISTS org_invite_bindings (
         invite_id INTEGER PRIMARY KEY,
         org_id INTEGER NOT NULL,
         initial_org_role INTEGER NOT NULL DEFAULT 0,
         created_at_ms INTEGER NOT NULL
       )`,
    ).run();
    const rawInv = new Uint8Array(32);
    crypto.getRandomValues(rawInv);
    const invSecretHash = await hashAccountInviteSecret(rawInv);
    const invId = randomGlobalId();
    const nowRegMs = Date.now();
    await env.CONTROL_DB.prepare(
      `INSERT INTO account_invites
         (invite_id, issuer_account_id, waitlist_id, secret_hash, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
       VALUES (?, NULL, NULL, ?, 1, 0, ?, NULL, ?)`,
    )
      .bind(invId, invSecretHash, nowRegMs + 3_600_000, nowRegMs)
      .run();
    const scInviteSecret = `mpinv1_${bytesToBase64Url(rawInv)}`;

    const scRoot = await generateCloudEd25519Keypair();
    const scDev = await genEd25519();
    const { cwtBytes: scCwt } = await mintServerDeviceCwt({
      rootSeed32: scRoot.seed32,
      rootPubkey: scRoot.publicKey,
      devicePubkey: scDev.publicKey,
      nowMs: nowRegMs,
      ttlSec: 7 * 86_400,
    });
    const scRootSha = await sha256(scRoot.publicKey);
    const regReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/register",
      keyid: `reg.${bytesToHex(scRootSha.subarray(0, 16))}`,
      signingKey: scRoot.privateKey,
      bodyObj: {
        invite_secret: scInviteSecret,
        handle: "mls_selfcust_op",
        root_pubkey_b64: bytesToBase64(scRoot.publicKey),
        device_pubkey_b64: bytesToBase64(scDev.publicKey),
        device_label: "self-custody-laptop",
        device_cwt_b64: bytesToBase64(scCwt),
      },
      extraHeaders: {
        "idempotency-key": `idem_${randomNonce()}`,
        "cf-connecting-ip": ip,
      },
    });
    const regResp = await SELF.fetch(regReq);
    expect(regResp.status).toBe(201);
    const regJson = (await regResp.json()) as { account_id: number; device_id: number };

    const scBindReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/me/mls/cloud-bind",
      keyid: `${regJson.account_id}.${regJson.device_id}`,
      signingKey: scDev.privateKey,
      bodyObj: {
        mls_sig_pubkey_b64: bytesToBase64(scDev.publicKey),
        client_class: 1,
        agent_capable: false,
      },
      extraHeaders: { "cf-connecting-ip": ip },
    });
    const scBindResp = await SELF.fetch(scBindReq);
    expect(scBindResp.status).toBe(403);
    const scBindJson = (await scBindResp.json()) as { error: string };
    expect(scBindJson.error).toBe("self_custody_required");
  });
});

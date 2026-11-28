import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import {
  bytesToBase64,
  bytesToBase64Url,
  randomGlobalId,
} from "../src/binary";
import {
  hashEmailMagicCode,
  hashEmailNormalized,
  makeDefaultMp2Endpoint,
} from "../src/cloud_crypto";
import { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";

const AUTHORITY = "api.multiplayer.tech";

let ipCounter = 10;
function nextIp(): string {
  return `192.0.2.${(ipCounter++ % 220) + 10}`;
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

function makeWsQueue(ws: WebSocket): {
  nextJson<T = Record<string, unknown>>(timeoutMs?: number): Promise<T>;
  waitClose(timeoutMs?: number): Promise<{ code: number; reason: string }>;
  close(): void;
} {
  const queue: string[] = [];
  const waiters: Array<(s: string) => void> = [];
  let closed: { code: number; reason: string } | null = null;
  const closeWaiters: Array<(c: { code: number; reason: string }) => void> = [];
  ws.addEventListener("message", (ev) => {
    const data = typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer);
    const w = waiters.shift();
    if (w) w(data);
    else queue.push(data);
  });
  ws.addEventListener("close", (ev) => {
    closed = { code: ev.code, reason: ev.reason };
    while (closeWaiters.length > 0) closeWaiters.shift()!(closed);
  });
  return {
    async nextJson<T = Record<string, unknown>>(timeoutMs = 3000): Promise<T> {
      const queued = queue.shift();
      if (queued !== undefined) return JSON.parse(queued) as T;
      const txt = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws_message_timeout")), timeoutMs);
        waiters.push((val) => {
          clearTimeout(timer);
          resolve(val);
        });
      });
      return JSON.parse(txt) as T;
    },
    waitClose(timeoutMs = 3000): Promise<{ code: number; reason: string }> {
      if (closed) return Promise.resolve(closed);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws_close_timeout")), timeoutMs);
        closeWaiters.push((val) => {
          clearTimeout(timer);
          resolve(val);
        });
      });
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

async function hashWebSessionTok(rawTok: Uint8Array): Promise<Uint8Array> {
  const prefix = new TextEncoder().encode("mpwebsess1:");
  const buf = new Uint8Array(prefix.byteLength + rawTok.byteLength);
  buf.set(prefix, 0);
  buf.set(rawTok, prefix.byteLength);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

async function createUser(handle: string, email: string): Promise<{
  accountId: number;
  deviceId: number;
  handle: string;
  sessionToken: string;
  portalSessionCookie: string;
}> {
  const ip = nextIp();
  const start = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ email }),
  });
  expect(start.status).toBe(200);
  const code = "246810";
  const emailNorm = email.trim().toLowerCase();
  const [eHash, cHash] = await Promise.all([
    hashEmailNormalized(emailNorm),
    hashEmailMagicCode(emailNorm, code),
  ]);
  await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
    .bind(cHash, eHash)
    .run();
  const ver = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/verify`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ email, code, handle }),
  });
  expect(ver.status).toBe(200);
  const j = (await ver.json()) as {
    account_id: number;
    device_id: number;
    handle: string;
    session_token: string;
  };

  // Create a real portal session cookie via AccountDO for testing Portal endpoints
  const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(j.account_id)));
  const rawTok = new Uint8Array(32);
  crypto.getRandomValues(rawTok);
  const hashBuf = await hashWebSessionTok(rawTok);
  const wsRes = await acctStub.createWebSession({
    approvedDeviceId: j.device_id,
    approvedByRoot: false,
    expectedSessionEpoch: 1,
    approvedCwtExpiresMs: Date.now() + 7 * 86_400_000,
    requesterCountry: "US",
    requesterClient: "TestBrowser",
    tokenHash: hashBuf,
  });
  expect(wsRes.ok).toBe(true);
  const portalSessionCookie = `${j.account_id}.${bytesToBase64Url(rawTok)}`;

  return {
    accountId: j.account_id,
    deviceId: j.device_id,
    handle: j.handle,
    sessionToken: j.session_token,
    portalSessionCookie,
  };
}

function extractCookie(resp: Response, name: string): string | null {
  const h = resp.headers as Headers & { getSetCookie?: () => string[] };
  const list = typeof h.getSetCookie === "function" ? h.getSetCookie() : [resp.headers.get("set-cookie") ?? ""];
  for (const raw of list) {
    const m = raw.match(new RegExp(`^${name}=([^;]*)`));
    if (m) return m[1]!;
  }
  return null;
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
      CREATE TABLE IF NOT EXISTS room_directory (
        party_id           INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                           REFERENCES party_directory(party_id),
        room_code          TEXT DEFAULT NULL,
        leader_account_id  INTEGER NOT NULL REFERENCES accounts_index(account_id),
        leader_handle_norm TEXT NOT NULL,
        party_name         TEXT NOT NULL DEFAULT '',
        visibility         INTEGER NOT NULL DEFAULT 0 CHECK (visibility IN (0, 1)),
        access_mode        INTEGER NOT NULL DEFAULT 0 CHECK (access_mode IN (0, 1, 2)),
        mp2_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (mp2_enabled IN (0, 1)),
        state              INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1)),
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS party_create_idempotency (
        op_hash       BLOB PRIMARY KEY CHECK (length(op_hash) = 32),
        account_id    INTEGER NOT NULL,
        party_id      INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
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
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS email_login_challenges (
        challenge_id      INTEGER PRIMARY KEY CHECK (challenge_id >= 1 AND challenge_id <= 9007199254740991),
        purpose           INTEGER NOT NULL CHECK (purpose IN (0, 1)),
        target_account_id INTEGER,
        email_hash        BLOB NOT NULL CHECK (length(email_hash) = 32),
        code_hash         BLOB NOT NULL CHECK (length(code_hash) = 32),
        attempts          INTEGER NOT NULL DEFAULT 0,
        consumed_at_ms    INTEGER,
        created_at_ms     INTEGER NOT NULL,
        expires_at_ms     INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS email_send_budgets (
        bucket_key_hash BLOB PRIMARY KEY CHECK (length(bucket_key_hash) = 32),
        window_start_ms INTEGER NOT NULL,
        send_count      INTEGER NOT NULL DEFAULT 0,
        expires_at_ms   INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_accounts (
        account_id    INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991)
                      REFERENCES accounts_index(account_id),
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_rooms (
        party_id      INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                      REFERENCES party_directory(party_id),
        guest_count   INTEGER NOT NULL DEFAULT 0 CHECK (guest_count >= 0),
        member_count  INTEGER NOT NULL DEFAULT 0 CHECK (member_count >= 0),
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
  ]);
});

describe("Wave 1 Hardening Oracles (Astra + Fable Verified)", () => {
  it("1. Fresh idempotent /v1/rooms/create, 2-account final-use invite race + winner retry, and member-only /summary", async () => {
    const host = await createUser("w1host1", "w1host1@example.com");
    const peerA = await createUser("w1peera1", "w1peera1@example.com");
    const peerB = await createUser("w1peerb1", "w1peerb1@example.com");
    const opId = "op-create-fresh-001";

    // Idempotent fresh create: two calls with same operation_id return exact same party_id
    const c1 = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "War Room Alpha", operation_id: opId, client: "blackbird" }),
    });
    expect(c1.status).toBe(200);
    const j1 = (await c1.json()) as { party_id: number; room_code: string; ws_path: string };
    expect(j1.room_code).toBe("");
    expect(j1.ws_path).toBe(`/v1/parties/${j1.party_id}/ws`);

    const c2 = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "War Room Alpha", operation_id: opId, client: "blackbird" }),
    });
    expect(c2.status).toBe(200);
    const j2 = (await c2.json()) as { party_id: number };
    expect(j2.party_id).toBe(j1.party_id);

    // Different operation_id creates a distinct fresh party (never silently reuses!)
    const c3 = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "War Room Beta", operation_id: "op-create-fresh-002", client: "blackbird" }),
    });
    expect(c3.status).toBe(200);
    const j3 = (await c3.json()) as { party_id: number };
    expect(j3.party_id).not.toBe(j1.party_id);

    // Member-only summary: host gets 200 with title & host_handle; non-member peerA gets 404
    const hostSum = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${j1.party_id}/summary`, {
      headers: { authorization: `Bearer ${host.sessionToken}`, "cf-connecting-ip": nextIp() },
    });
    expect(hostSum.status).toBe(200);
    const hostSumJson = (await hostSum.json()) as {
      party_id: number;
      name: string;
      host_handle: string;
      participant_count: number;
    };
    expect(hostSumJson.name).toBe("War Room Alpha");
    expect(hostSumJson.host_handle).toBe("w1host1");

    const strangerSum = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${j1.party_id}/summary`, {
      headers: { authorization: `Bearer ${peerA.sessionToken}`, "cf-connecting-ip": nextIp() },
    });
    expect(strangerSum.status).toBe(404);

    // Host mints a 1-use 256-bit #fragment invite link
    const mintResp = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${j1.party_id}/invites/mint`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ max_uses: 1, ttl_sec: 3600 }),
    });
    expect(mintResp.status).toBe(200);
    const minted = (await mintResp.json()) as {
      party_invite_id: number;
      invite_url: string;
      short_invite_url: string;
    };
    expect(minted.invite_url).toMatch(new RegExp(`^https://multiplayer\\.tech/p/i/${j1.party_id}#[A-Za-z0-9_-]{43}$`));
    expect(minted.short_invite_url).toMatch(new RegExp(`^https://clank\\.party/i/${j1.party_id}#[A-Za-z0-9_-]{43}$`));

    // Race final 1-use invite between two DIFFERENT accounts: exactly 1 wins, 1 loses (410/404)!
    const [rA, rB] = await Promise.all([
      SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${peerA.sessionToken}`,
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ target: minted.invite_url, client: "outpost" }),
      }),
      SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${peerB.sessionToken}`,
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ target: minted.invite_url, client: "outpost" }),
      }),
    ]);
    const statuses = [rA.status, rB.status].sort();
    expect(statuses[0]).toBe(200);
    expect([404, 410]).toContain(statuses[1]);

    // Winner retrying enter with same URL succeeds idempotently (already a member!)
    const winner = rA.status === 200 ? peerA : peerB;
    const retryWinner = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${winner.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ target: minted.invite_url, client: "outpost" }),
    });
    expect(retryWinner.status).toBe(200);
  });

  it("2. History floor (joined_event_seq) on join & kick/rejoin + <48 KiB hello byte budget", async () => {
    const host = await createUser("w1hist_h", "w1hist_h@example.com");
    const latePeer = await createUser("w1hist_p", "w1hist_p@example.com");

    const cr = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "History Floor Room", client: "blackbird", e2ee_mode: 0 }),
    });
    expect(cr.status).toBe(200);
    const { party_id: partyId, ws_path: wsPath } = (await cr.json()) as { party_id: number; ws_path: string };

    // Host connects and sends 3 big messages BEFORE latePeer is admitted (each ~16 KiB -> >48 KiB total!)
    const hWsResp = await SELF.fetch(`https://${AUTHORITY}${wsPath}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(hWsResp.status).toBe(101);
    const hWs = hWsResp.webSocket!;
    hWs.accept();
    const hQ = makeWsQueue(hWs);
    await hQ.nextJson(); // hello

    const bigPayload = "X".repeat(16 * 1024);
    for (let i = 1; i <= 3; i++) {
      hWs.send(
        JSON.stringify({
          v: 2,
          t: "send",
          client_msg_id: `pre-join-${i}`,
          kind: "chat",
          body_encoding: "utf8",
          body: `SECRET_PREJOIN_${i}:${bigPayload}`,
        }),
      );
      await hQ.nextJson(); // ack
      await hQ.nextJson(); // event echo
    }

    // Host reconnect verifies hello frame stays strictly < 48 KiB even with 48+ KiB of history!
    const hWs2Resp = await SELF.fetch(`https://${AUTHORITY}${wsPath}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(hWs2Resp.status).toBe(101);
    const hWs2 = hWs2Resp.webSocket!;
    hWs2.accept();
    const hQ2 = makeWsQueue(hWs2);
    const hHello2 = await hQ2.nextJson<{ latest_seq: number; history: Array<{ seq: number }> }>();
    const helloBytes = new TextEncoder().encode(JSON.stringify(hHello2)).byteLength;
    expect(helloBytes).toBeLessThan(48 * 1024);
    expect(hHello2.latest_seq).toBe(3);
    hQ2.close();

    // Now mint invite & admit latePeer -> joined_event_seq MUST clamp out seq 1..3!
    const mintResp = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${partyId}/invites/mint`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ max_uses: 2, ttl_sec: 3600 }),
    });
    const { invite_url: inviteUrl } = (await mintResp.json()) as { invite_url: string };
    const enterLate = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${latePeer.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ target: inviteUrl, client: "outpost" }),
    });
    expect(enterLate.status).toBe(200);

    // Send 1 post-join message (seq 4)
    hWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "post-join-4",
        kind: "chat",
        body_encoding: "utf8",
        body: "VISIBLE_AFTER_JOIN",
      }),
    );
    await hQ.nextJson(); // ack
    await hQ.nextJson(); // event

    const pWsResp = await SELF.fetch(`https://${AUTHORITY}${wsPath}`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${latePeer.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(pWsResp.status).toBe(101);
    const pWs = pWsResp.webSocket!;
    pWs.accept();
    const pQ = makeWsQueue(pWs);
    const pHello = await pQ.nextJson<{
      latest_seq: number;
      history: Array<{ seq: number; body: string }>;
    }>();
    expect(pHello.latest_seq).toBe(4);
    expect(pHello.history.map((e) => e.seq)).toEqual([4]);
    expect(pHello.history[0]!.body).toBe("VISIBLE_AFTER_JOIN");

    // Trying resume(last_seq: 0) MUST NOT leak seq 1..3!
    pWs.send(JSON.stringify({ v: 2, t: "resume", last_seq: 0 }));
    const rEv = await pQ.nextJson<{ t: string; seq?: number; body?: string }>();
    expect(rEv.seq).toBe(4);
    expect(rEv.body).toBe("VISIBLE_AFTER_JOIN");

    pQ.close();
    hQ.close();
  });

  it("3. Fragment invite staging cookie, single-use mpws1_ browser WS tickets, browser provenance, logout eviction, and 5-tab terminal close", async () => {
    const portalEnv = makePortalEnv();
    const host = await createUser("w1web_h", "w1web_h@example.com");
    const joiner = await createUser("w1web_j", "w1web_j@example.com");

    // Host creates a room via API and mints a #fragment invite link
    const cr = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "Browser Ticket Party", client: "blackbird", e2ee_mode: 0 }),
    });
    const { party_id: partyId } = (await cr.json()) as { party_id: number };

    const mintResp = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${partyId}/invites/mint`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ max_uses: 2, ttl_sec: 3600 }),
    });
    const { invite_url: inviteUrl } = (await mintResp.json()) as { invite_url: string };
    const secret = inviteUrl.split("#")[1]!;

    // 1. clank.party/i/<id> returns fragment-less 302 to multiplayer.tech/p/i/<id>
    const shortRedir = await handlePortalFetch(
      new Request(`https://clank.party/i/${partyId}`, { headers: { "cf-connecting-ip": nextIp() } }),
      portalEnv,
    );
    expect(shortRedir.status).toBe(302);
    expect(shortRedir.headers.get("location")).toBe(`https://multiplayer.tech/p/i/${partyId}`);

    // 2. First-paint stage endpoint seals secret into __Host-mp_pending_invite cookie
    const stageResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/invite/stage", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ party_id: partyId, secret }),
      }),
      portalEnv,
    );
    expect(stageResp.status).toBe(200);
    const pendingCookie = extractCookie(stageResp, "__Host-mp_pending_invite");
    expect(pendingCookie).toBeTruthy();

    // 3. GET /p/i/<id> as signed-in joiner renders explicit Join confirmation (shows @w1web_j, no auto-join!)
    const invPage = await handlePortalFetch(
      new Request(`https://multiplayer.tech/p/i/${partyId}`, {
        headers: {
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}; __Host-mp_pending_invite=${pendingCookie}`,
          "cf-connecting-ip": nextIp(),
        },
      }),
      portalEnv,
    );
    expect(invPage.status).toBe(200);
    const invHtml = await invPage.text();
    expect(invHtml).toContain("Join party as @w1web_j");
    expect(invHtml).toContain("Server-hosted parties store messages on our servers without end-to-end encryption.");
    expect(invHtml).toContain("An encrypted invite opens on <code>room.multiplayer.tech</code>.");
    expect(invHtml).not.toContain(secret); // secret NEVER echoed in HTML/boot JSON!
    const csrfMatch = invHtml.match(/"csrfJoin":"([0-9a-f]{64})"/);
    expect(csrfMatch).not.toBeNull();
    const csrfJoin = csrfMatch![1]!;

    // 4. POST /p/join consumes staged cookie, admits joiner as first-class browser member (outside mp1 roster!),
    //    and returns single-use mpws1_ ticket (NOT mpcs1_!)
    const joinResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/join", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}; __Host-mp_pending_invite=${pendingCookie}`,
          "x-mp-csrf": csrfJoin,
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ party_id: partyId }),
      }),
      portalEnv,
    );
    expect(joinResp.status).toBe(200);
    const joinJson = (await joinResp.json()) as {
      ok: boolean;
      ws_ticket: string;
      ws_url: string;
      handle: string;
    };
    expect(joinJson.ok).toBe(true);
    expect(joinJson.ws_ticket.startsWith("mpws1_")).toBe(true);
    expect(joinJson.ws_url).not.toContain("mpcs1_");

    // 5. Connect with ticket (requires exact apex Origin!) — wrong Origin rejected 403!
    const joinHttpWsUrl = joinJson.ws_url.replace(/^wss:/, "https:");
    const badOriginWs = await SELF.fetch(joinHttpWsUrl, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        origin: "https://evil.example",
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(badOriginWs.status).toBe(403);

    const okWsResp = await SELF.fetch(joinHttpWsUrl, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        origin: "https://multiplayer.tech",
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(okWsResp.status).toBe(101);
    const ws1 = okWsResp.webSocket!;
    ws1.accept();
    const q1 = makeWsQueue(ws1);
    const hello1 = await q1.nextJson<{ self: { is_browser: boolean; client: string } }>();
    expect(hello1.self.is_browser).toBe(true);
    expect(hello1.self.client).toBe("web");

    // Browser party participant MUST count as online in global /v1/stats (no 0-people-online bug!)
    const statsLive = (await (
      await SELF.fetch(`https://${AUTHORITY}/v1/stats`, { headers: { "cf-connecting-ip": nextIp() } })
    ).json()) as { ok: boolean; online: number; active_rooms: number };
    expect(statsLive.ok).toBe(true);
    expect(statsLive.online).toBeGreaterThanOrEqual(1);
    expect(statsLive.active_rooms).toBeGreaterThanOrEqual(1);

    // Reusing the SAME single-use ticket fails 401!
    const replayWs = await SELF.fetch(joinHttpWsUrl, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        origin: "https://multiplayer.tech",
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(replayWs.status).toBe(401);

    // 6. Browser message carries is_browser=true provenance so local agents treat it as untrusted!
    ws1.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "browser-msg-1",
        kind: "chat",
        body_encoding: "utf8",
        body: "hello from signed-in browser",
      }),
    );
    await q1.nextJson(); // ack
    const ev1 = await q1.nextJson<{ sender: { is_browser?: boolean; client: string } }>();
    expect(ev1.sender.is_browser).toBe(true);
    expect(ev1.sender.client).toBe("web");

    // 7. 5-tab socket cap closes oldest socket with terminal code 4008 (prevents ping-pong!)
    const pPage = await handlePortalFetch(
      new Request(`https://multiplayer.tech/p/${partyId}`, {
        headers: {
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}`,
          "cf-connecting-ip": nextIp(),
        },
      }),
      portalEnv,
    );
    expect(pPage.status).toBe(200);
    const pHtml = await pPage.text();
    for (const html of [invHtml, pHtml]) {
      expect(html).toContain(`>mp-outpost party join ${partyId}</code>`);
      expect(html).toContain(`"outpostCmd":"mp-outpost party join ${partyId}"`);
      expect(html).toContain(`>blackbird online party join ${partyId}</code>`);
      expect(html).toContain(`"blackbirdCmd":"blackbird online party join ${partyId}"`);
    }
    expect(pHtml).toContain("Not end-to-end encrypted");
    const csrfTicket = pHtml.match(/"csrfTicket":"([0-9a-f]{64})"/)![1]!;

    const extraSockets: Array<{ ws: WebSocket; q: ReturnType<typeof makeWsQueue> }> = [];
    for (let i = 0; i < 4; i++) {
      const tResp = await handlePortalFetch(
        new Request("https://multiplayer.tech/p/ticket", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_session=${joiner.portalSessionCookie}`,
            "x-mp-csrf": csrfTicket,
            "cf-connecting-ip": nextIp(),
          },
          body: JSON.stringify({ party_id: partyId }),
        }),
        portalEnv,
      );
      expect(tResp.status).toBe(200);
      const { ws_url } = (await tResp.json()) as { ws_url: string };
      const r = await SELF.fetch(ws_url.replace(/^wss:/, "https:"), {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          origin: "https://multiplayer.tech",
          "cf-connecting-ip": nextIp(),
        },
      });
      expect(r.status).toBe(101);
      const w = r.webSocket!;
      w.accept();
      const q = makeWsQueue(w);
      await q.nextJson(); // hello
      extraSockets.push({ ws: w, q });
    }
    const evictedClose = await q1.waitClose();
    expect(evictedClose.code).toBe(4008);

    // 8. Logout synchronously revokes outstanding tickets AND closes live browser sockets (4401)!
    const acctPage = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: {
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}`,
          "cf-connecting-ip": nextIp(),
        },
      }),
      portalEnv,
    );
    const acctHtml = await acctPage.text();
    const logoutCsrf = acctHtml.match(/action="\/account\/logout"[^>]*><input type="hidden" name="csrf" value="([0-9a-f]{64})"/)![1]!;

    // Mint one more ticket before logout -> must fail on upgrade AFTER logout!
    const preLogoutTicketResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/ticket", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}`,
          "x-mp-csrf": csrfTicket,
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ party_id: partyId }),
      }),
      portalEnv,
    );
    const { ws_url: preLogoutWsUrl } = (await preLogoutTicketResp.json()) as { ws_url: string };

    const logoutResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/logout", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${joiner.portalSessionCookie}`,
          "cf-connecting-ip": nextIp(),
        },
        body: `csrf=${logoutCsrf}`,
      }),
      portalEnv,
    );
    expect(logoutResp.status).toBe(303);

    // Live browser socket is synchronously closed with 4401!
    const logoutClose = await extraSockets[extraSockets.length - 1]!.q.waitClose();
    expect(logoutClose.code).toBe(4401);

    // Ticket minted right before logout is invalidated and fails upgrade!
    const postLogoutUpgrade = await SELF.fetch(preLogoutWsUrl.replace(/^wss:/, "https:"), {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        origin: "https://multiplayer.tech",
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(postLogoutUpgrade.status).toBe(401);

    for (const s of extraSockets) s.q.close();
  });

  it("4. Passkey-only recovery email nudge banner on /account/ and self-custody (custody_mode=1) browser party exclusion", async () => {
    const portalEnv = makePortalEnv();
    // Create a cloud account with NO recovery email (simulating Passkey-only signup)
    const acctId = randomGlobalId();
    const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
    const devKp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const devPub = new Uint8Array((await crypto.subtle.exportKey("raw", devKp.publicKey)) as ArrayBuffer);
    const nowMs = Date.now();
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, 'pkonly_user', 'pkonly_user', ?, 0, ?, ?)`,
    )
      .bind(acctId, rawPub, nowMs, nowMs)
      .run();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(acctId)));
    const initRes = await acctStub.initCloudAccount({
      accountId: acctId,
      handle: "pkonly_user",
      rootPubkey: rawPub,
      rootSeed32: new Uint8Array(32).fill(5),
      devicePubkey: devPub,
      deviceLabel: "Passkey Signup",
      clientKind: "web",
      nowMs,
    });
    expect(initRes.ok).toBe(true);
    if (!initRes.ok) throw new Error("init failed");

    const rawTok = new Uint8Array(32);
    crypto.getRandomValues(rawTok);
    const hashBuf = await hashWebSessionTok(rawTok);
    const ws1Res = await acctStub.createWebSession({
      approvedDeviceId: initRes.deviceId,
      approvedByRoot: false,
      expectedSessionEpoch: 1,
      approvedCwtExpiresMs: nowMs + 7 * 86_400_000,
      requesterCountry: "US",
      requesterClient: "TestBrowser",
      tokenHash: hashBuf,
    });
    expect(ws1Res.ok).toBe(true);
    const cookie = `${acctId}.${bytesToBase64Url(rawTok)}`;

    // /account/ MUST prominently nudge Passkey-only user to add a recovery email!
    const acctResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${cookie}`, "cf-connecting-ip": nextIp() },
      }),
      portalEnv,
    );
    expect(acctResp.status).toBe(200);
    const acctHtml = await acctResp.text();
    expect(acctHtml).toContain("Add a recovery email");

    // Self-custody account (custody_mode = 1) is explicitly gated out of browser party creation (403)
    const selfId = randomGlobalId();
    const selfKp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const selfPub = new Uint8Array((await crypto.subtle.exportKey("raw", selfKp.publicKey)) as ArrayBuffer);
    const selfDevKp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const selfDevPub = new Uint8Array((await crypto.subtle.exportKey("raw", selfDevKp.publicKey)) as ArrayBuffer);
    const selfDevId = randomGlobalId();
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, 'selfcust_u', 'selfcust_u', ?, 0, ?, ?)`,
    )
      .bind(selfId, selfPub, nowMs, nowMs)
      .run();
    const selfStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(selfId)));
    await selfStub.initAccount({
      accountId: selfId,
      rootPubkey: selfPub,
      handle: "selfcust_u",
      deviceId: selfDevId,
      devicePubkey: selfDevPub,
      deviceLabel: "Hardware Key",
      deviceCwt: new Uint8Array([1, 2, 3]),
      cwtExpiresMs: nowMs + 86_400_000,
      nowMs,
    });
    const selfTok = new Uint8Array(32);
    crypto.getRandomValues(selfTok);
    const selfHash = await hashWebSessionTok(selfTok);
    const ws2Res = await selfStub.createWebSession({
      approvedDeviceId: null,
      approvedByRoot: true,
      expectedSessionEpoch: 1,
      approvedCwtExpiresMs: null,
      requesterCountry: "US",
      requesterClient: "TestBrowser",
      tokenHash: selfHash,
    });
    expect(ws2Res.ok).toBe(true);
    const selfCookie = `${selfId}.${bytesToBase64Url(selfTok)}`;
    const selfCreate = await portalEnv.PORTAL_RPC.authCreateRoom({
      sessionCookieValue: selfCookie,
      partyName: "Self Custody Test",
      clientIp: nextIp(),
    });
    expect(selfCreate.ok).toBe(false);
    if (!selfCreate.ok) {
      expect(selfCreate.status).toBe(403);
      expect(selfCreate.error).toBe("self_custody_browser_party_unsupported");
    }
  });

  it("4. Wave 1 Security Fixes (P0-11, P1-1, P1-2, P1-11, P2-3): sealed auth_session_flows tokens, atomic email code consumption, decoupled ALLOW_TEST_EMAIL_CODE, browser LRU protection, and revokeAll Browser E2EE revocation", async () => {
    const {
      generateCloudEd25519Keypair,
      sealAuthFlowSessionToken,
      unsealAuthFlowSessionToken,
    } = await import("../src/cloud_crypto");
    const {
      approveAuthSessionFlowForAccount,
      handleAuthEmailStart,
      handleAuthEmailVerify,
      handleAuthSessionPoll,
      handleAuthSessionStart,
      isEmailLoginConfigured,
    } = await import("../src/rooms_and_cloud");

    const nowMs = Date.now();
    const enc = new TextEncoder();

    // A. P1-11: ALLOW_DEV_FALLBACK_KEK MUST NOT enable email login without RESEND_API_KEY or ALLOW_TEST_EMAIL_CODE!
    const decoupledEnv = {
      ...env,
      RESEND_API_KEY: undefined,
      ALLOW_TEST_EMAIL_CODE: undefined,
      ALLOW_DEV_FALLBACK_KEK: "1",
    };
    expect(isEmailLoginConfigured(decoupledEnv)).toBe(false);
    const blockedStart = await handleAuthEmailStart(
      decoupledEnv,
      enc.encode(JSON.stringify({ email: "decoupled@example.com" })),
      nowMs,
    );
    expect(blockedStart.status).toBe(503);

    // B. P0-11: auth_session_flows.session_token is stored AEAD-sealed (`enc1:...`), never plaintext `mpcs1_...`,
    //    while still supporting legacy plaintext read during rollout!
    const user = await createUser("w1_seal_user", "w1_seal_user@example.com");
    const cliKp = await generateCloudEd25519Keypair();
    const startFlowResp = await handleAuthSessionStart(
      env,
      enc.encode(
        JSON.stringify({
          device_pubkey_b64: bytesToBase64(cliKp.publicKey),
          device_label: "Sealed CLI",
          client: "outpost",
        }),
      ),
      nextIp(),
      nowMs,
    );
    expect(startFlowResp.status).toBe(200);
    const flowJson = (await startFlowResp.json()) as {
      flow_id: string;
      poll_token: string;
      user_code: string;
    };
    const appRes = await approveAuthSessionFlowForAccount(
      env,
      user.accountId,
      flowJson.user_code,
      nowMs + 10,
    );
    expect(appRes.ok).toBe(true);

    const dbFlowRow = await env.CONTROL_DB.prepare(
      "SELECT session_token FROM auth_session_flows WHERE flow_id = ?",
    )
      .bind(flowJson.flow_id)
      .first();
    const storedTok = String(dbFlowRow?.session_token ?? "");
    expect(storedTok.startsWith("enc1:")).toBe(true);
    expect(storedTok).not.toContain("mpcs1_");

    const pollResp = await handleAuthSessionPoll(
      env,
      enc.encode(JSON.stringify({ flow_id: flowJson.flow_id, poll_token: flowJson.poll_token })),
      nowMs + 20,
    );
    expect(pollResp.status).toBe(200);
    const pollJson = (await pollResp.json()) as { status: string; session_token: string };
    expect(pollJson.status).toBe("approved");
    expect(pollJson.session_token.startsWith(`mpcs1_${user.accountId}.`)).toBe(true);

    // Seal/unseal AAD flowId binding + legacy plaintext read compatibility
    const sealed = await sealAuthFlowSessionToken(
      pollJson.session_token,
      "mpaf_flowA",
      "test-kek-secret-0123456789abcdef",
      false,
    );
    expect(
      await unsealAuthFlowSessionToken(sealed, "mpaf_flowB", "test-kek-secret-0123456789abcdef", false),
    ).toBeNull();
    expect(
      await unsealAuthFlowSessionToken(
        pollJson.session_token,
        "mpaf_legacy",
        "test-kek-secret-0123456789abcdef",
        false,
      ),
    ).toBe(pollJson.session_token);

    // C. P1-2: Atomic email magic-code attempt cap (5 attempts) & single-use atomic consumption!
    const bruteEmail = "w1_atomic_code@example.com";
    const bruteStart = await handleAuthEmailStart(
      env,
      enc.encode(JSON.stringify({ email: bruteEmail })),
      nowMs + 100,
    );
    expect(bruteStart.status).toBe(200);
    const realCode = "135790";
    const [bEHash, bCHash] = await Promise.all([
      hashEmailNormalized(bruteEmail),
      hashEmailMagicCode(bruteEmail, realCode),
    ]);
    await env.CONTROL_DB.prepare("UPDATE email_magic_codes SET code_hash = ? WHERE email_hash = ?")
      .bind(bCHash, bEHash)
      .run();
    for (let i = 0; i < 5; i++) {
      const badTry = await handleAuthEmailVerify(
        env,
        enc.encode(JSON.stringify({ email: bruteEmail, code: "000000" })),
        nowMs + 110 + i,
        nextIp(),
      );
      expect(badTry.status).toBe(401);
    }
    const lockedOut = await handleAuthEmailVerify(
      env,
      enc.encode(JSON.stringify({ email: bruteEmail, code: realCode })),
      nowMs + 120,
      nextIp(),
    );
    expect(lockedOut.status).toBe(429);

    // Single-use atomic redemption: second redemption of the exact same code fails 401!
    await env.CONTROL_DB.prepare(
      "UPDATE email_magic_codes SET attempts = 0, code_hash = ? WHERE email_hash = ?",
    )
      .bind(bCHash, bEHash)
      .run();
    const okSignup = await handleAuthEmailVerify(
      env,
      enc.encode(JSON.stringify({ email: bruteEmail, code: realCode, handle: "w1_atomic_u" })),
      nowMs + 130,
      nextIp(),
    );
    expect(okSignup.status).toBe(200);
    const replaySignup = await handleAuthEmailVerify(
      env,
      enc.encode(JSON.stringify({ email: bruteEmail, code: realCode, handle: "w1_atomic_u2" })),
      nowMs + 135,
      nextIp(),
    );
    expect(replaySignup.status).toBe(401);

    // D. P1-1: Browser E2EE enrollments MUST NOT LRU-evict native CLI/outpost devices;
    //    revokeWebSession(revokeAll: true) MUST revoke all active Browser E2EE devices!
    const lruAcctId = randomGlobalId();
    const lruRootKp = await generateCloudEd25519Keypair();
    const lruDev0Kp = await generateCloudEd25519Keypair();
    const lruStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(lruAcctId)));
    const lruInit = await lruStub.initCloudAccount({
      accountId: lruAcctId,
      handle: `lru_${lruAcctId}`,
      rootPubkey: lruRootKp.publicKey,
      rootSeed32: lruRootKp.seed32,
      devicePubkey: lruDev0Kp.publicKey,
      deviceLabel: "Native CLI 0",
      clientKind: "blackbird",
      nowMs,
    });
    expect(lruInit.ok).toBe(true);
    for (let i = 1; i < 32; i++) {
      const dk = await generateCloudEd25519Keypair();
      const enr = await lruStub.enrollCloudDevice({
        devicePubkey: dk.publicKey,
        deviceLabel: `Native CLI ${i}`,
        clientKind: "outpost",
        nowMs: nowMs + i,
      });
      expect(enr.ok).toBe(true);
    }
    // All 32 slots are native CLI/outpost -> Browser E2EE enrollment MUST be refused (409 device_limit_reached)!
    const browserBlockedKp = await generateCloudEd25519Keypair();
    const browserBlocked = await lruStub.enrollCloudDevice({
      devicePubkey: browserBlockedKp.publicKey,
      deviceLabel: "Browser E2EE",
      clientKind: "web",
      nowMs: nowMs + 100,
    });
    expect(browserBlocked).toEqual({ ok: false, status: 409, error: "device_limit_reached" });

    // On a fresh cloud account, revokeWebSession(revokeAll: true) revokes active Browser E2EE devices!
    const revAcctId = randomGlobalId();
    const revRootKp = await generateCloudEd25519Keypair();
    const revCliKp = await generateCloudEd25519Keypair();
    const revStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(revAcctId)));
    const revInit = await revStub.initCloudAccount({
      accountId: revAcctId,
      handle: `rev_${revAcctId}`,
      rootPubkey: revRootKp.publicKey,
      rootSeed32: revRootKp.seed32,
      devicePubkey: revCliKp.publicKey,
      deviceLabel: "Native CLI",
      clientKind: "blackbird",
      nowMs,
    });
    expect(revInit.ok).toBe(true);
    if (!revInit.ok) throw new Error("revInit failed");
    const browserE2eeKp = await generateCloudEd25519Keypair();
    const browserEnr = await revStub.enrollCloudDevice({
      devicePubkey: browserE2eeKp.publicKey,
      deviceLabel: "Browser E2EE",
      clientKind: "web",
      nowMs: nowMs + 10,
    });
    expect(browserEnr.ok).toBe(true);
    const webRaw = crypto.getRandomValues(new Uint8Array(32));
    const webHash = await hashWebSessionTok(webRaw);
    await revStub.createCloudWebSession({
      approvedDeviceId: revInit.deviceId,
      approvedCwtExpiresMs: revInit.cwtExpiresMs,
      requesterCountry: "US",
      requesterClient: "Browser",
      tokenHash: webHash,
    });
    const revAll = await revStub.revokeWebSession({
      tokenHash: webHash,
      targetSessionId: null,
      revokeAll: true,
    });
    expect(revAll.ok).toBe(true);
    // Browser E2EE device is now revoked (unknown/revoked on resolveDeviceByPubkey), while Native CLI stays active!
    const resolvedBrowserAfter = await revStub.resolveDeviceByPubkey(browserE2eeKp.publicKey, nowMs + 20);
    expect(resolvedBrowserAfter.ok).toBe(false);
    const resolvedNativeAfter = await revStub.resolveDeviceByPubkey(revCliKp.publicKey, nowMs + 20);
    expect(resolvedNativeAfter.ok).toBe(true);
  });
});

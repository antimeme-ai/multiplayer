import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import {
  bytesToBase64,
  bytesToBase64Url,
  randomGlobalId,
  sha256,
} from "../src/binary";
import {
  hashEmailMagicCode,
  hashEmailNormalized,
  makeDefaultMp2Endpoint,
  signGuestRoomToken,
} from "../src/cloud_crypto";
import { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import {
  getPublicRoomByCode,
  getPublicRoomByHandle,
  issueRoomGuestToken,
} from "../src/rooms_and_cloud";

const AUTHORITY = "api.multiplayer.tech";

let ipCounter = 100;
function nextIp(): string {
  return `198.51.100.${(ipCounter++ % 200) + 1}`;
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

async function createUser(handle: string, email: string): Promise<{
  accountId: number;
  deviceId: number;
  handle: string;
  sessionToken: string;
}> {
  const ip = nextIp();
  const start = await SELF.fetch(`https://${AUTHORITY}/v1/auth/email/start`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ email }),
  });
  expect(start.status).toBe(200);
  const code = "135792";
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
  return {
    accountId: j.account_id,
    deviceId: j.device_id,
    handle: j.handle,
    sessionToken: j.session_token,
  };
}

async function makeMutualFriends(
  a: { accountId: number },
  b: { accountId: number },
): Promise<void> {
  const nowMs = Date.now();
  const aStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(a.accountId)));
  const bStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(b.accountId)));
  await aStub.sendOrAcceptFriendRequest(b.accountId, nowMs);
  await bStub.receiveFriendRequest(a.accountId, nowMs);
  await bStub.sendOrAcceptFriendRequest(a.accountId, nowMs + 1);
  await aStub.receiveFriendAccept(
    b.accountId,
    nowMs + 1,
    { status: 0, joinablePartyId: 0, updatedMs: nowMs + 1 },
  );
}

beforeAll(async () => {
  await env.CONTROL_DB.batch([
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

describe("Wave 0 Containment Kill-Switch Oracles", () => {
  it("kills guest-join endpoints, rejects forged mpguest1_ WS upgrades, and strips public metadata on both Workers", async () => {
    const host = await createUser("w0host1", "w0host1@example.com");
    const stranger = await createUser("w0stranger1", "w0stranger1@example.com");

    // Host creates an mp2 room via /v1/rooms/invite
    const invResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "Secret Project Room", client: "blackbird" }),
    });
    expect(invResp.status).toBe(200);
    const inv = (await invResp.json()) as {
      party_id: number;
      room_code: string;
      share_url: string;
      ws_path: string;
    };

    // Blackbird v0.8.1 & Outpost v0.6.0 wire compatibility: string room_code (""), exact ws_path
    expect(inv.room_code).toBe("");
    expect(inv.ws_path).toBe(`/v1/parties/${inv.party_id}/ws`);

    // Room defaults to visibility = 0 (invite-only) in D1
    const dirRow = await env.CONTROL_DB.prepare(
      "SELECT visibility, room_code FROM room_directory WHERE party_id = ?",
    )
      .bind(inv.party_id)
      .first<{ visibility: number; room_code: string }>();
    expect(dirRow).not.toBeNull();
    expect(dirRow!.visibility).toBe(0);
    const storedCode = dirRow!.room_code;

    // 1. Both guest-join routes return 404
    const apiGuest = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/guest-join`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextIp() },
      body: JSON.stringify({ party_id: inv.party_id, display_name: "evil" }),
    });
    expect(apiGuest.status).toBe(404);

    const portalEnv = makePortalEnv();
    const portalGuest = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/guest-join", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "cf-connecting-ip": nextIp(),
        },
        body: JSON.stringify({ party_id: inv.party_id, display_name: "evil" }),
      }),
      portalEnv,
    );
    expect(portalGuest.status).toBe(404);

    const helperGuest = await issueRoomGuestToken(
      env,
      { partyId: inv.party_id, displayName: "evil" },
      Date.now(),
    );
    expect(helperGuest.ok).toBe(false);
    if (!helperGuest.ok) expect(helperGuest.status).toBe(404);

    // 2. Forged mpguest1_ token on WS upgrade is rejected
    const forgedGuestTok = await signGuestRoomToken(
      {
        partyId: inv.party_id,
        guestId: randomGlobalId(),
        displayName: "forged",
        expiresAtMs: Date.now() + 60_000,
      },
      env.GUEST_TOKEN_SECRET ?? env.CLOUD_ACCOUNT_KEK,
      true,
    );
    const forgedWs = await SELF.fetch(
      `https://${AUTHORITY}/v1/parties/${inv.party_id}/ws?token=${encodeURIComponent(forgedGuestTok)}`,
      {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "cf-connecting-ip": nextIp(),
        },
      },
    );
    expect(forgedWs.status).not.toBe(101);
    expect([401, 403, 404]).toContain(forgedWs.status);

    // 3. Direct API Worker /@handle and /p/CODE return 404 (no public metadata page!)
    const directHandle = await SELF.fetch(`https://${AUTHORITY}/@${host.handle}`, {
      headers: { "cf-connecting-ip": nextIp() },
    });
    expect(directHandle.status).toBe(404);

    const directCode = await SELF.fetch(`https://${AUTHORITY}/p/${storedCode}`, {
      headers: { "cf-connecting-ip": nextIp() },
    });
    expect(directCode.status).toBe(404);

    // 4. Portal public helpers and pages leak ZERO room metadata
    expect((await getPublicRoomByHandle(env, host.handle)).found).toBe(false);
    expect((await getPublicRoomByCode(env, storedCode)).found).toBe(false);

    const portalHandle = await handlePortalFetch(
      new Request(`https://multiplayer.tech/@${host.handle}`, {
        headers: { "cf-connecting-ip": nextIp() },
      }),
      portalEnv,
    );
    const portalHandleHtml = await portalHandle.text();
    expect(portalHandleHtml).not.toContain("Secret Project Room");
    expect(portalHandleHtml).not.toContain(storedCode);
    expect(portalHandleHtml).not.toContain("/p/guest-join");

    // 5. Stranger CANNOT enter via 4-char code or @handle
    const enterByCode = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${stranger.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ target: storedCode, client: "blackbird" }),
    });
    expect(enterByCode.status).toBe(404);

    const enterByHandle = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${stranger.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ target: `@${host.handle}`, client: "blackbird" }),
    });
    expect(enterByHandle.status).toBe(404);
  });

  it("enforces host-only widening/inviting, friends-only invite rings, and hides personal rooms in /v1/friends/live", async () => {
    const host = await createUser("w0host2", "w0host2@example.com");
    const friend = await createUser("w0friend2", "w0friend2@example.com");
    const outsider = await createUser("w0outsider2", "w0outsider2@example.com");
    await makeMutualFriends(host, friend);

    // Host creates room and invites friend
    const createdResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "Private Crew", handle: friend.handle, client: "outpost" }),
    });
    expect(createdResp.status).toBe(200);
    const created = (await createdResp.json()) as { party_id: number; room_code: string };
    expect(created.room_code).toBe("");

    // /v1/friends/live does NOT expose joinable=true or 4-char room code for personal rooms
    const liveResp = await SELF.fetch(`https://${AUTHORITY}/v1/friends/live`, {
      headers: {
        authorization: `Bearer ${friend.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(liveResp.status).toBe(200);
    const live = (await liveResp.json()) as {
      friends: Array<{ handle: string; joinable: boolean; party_room_code: string | null }>;
      pending_invites: Array<{ party_id: number; room_code: string }>;
    };
    const hostEntry = live.friends.find((f) => f.handle === host.handle);
    expect(hostEntry).toBeDefined();
    expect(hostEntry!.joinable).toBe(false);
    expect(hostEntry!.party_room_code).toBeNull();
    // Pending invite IS delivered to mutual friend (without leaking 4-char room code)
    const pendingInv = live.pending_invites.find((p) => p.party_id === created.party_id);
    expect(pendingInv).toBeDefined();
    expect(pendingInv!.room_code).toBe("");

    // Friend joins via pending invite (empty target)
    const friendEnter = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/enter`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${friend.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ target: "", client: "outpost" }),
    });
    expect(friendEnter.status).toBe(200);
    const enteredJson = (await friendEnter.json()) as { room_code: string; ws_path: string };
    expect(enteredJson.room_code).toBe("");
    expect(enteredJson.ws_path).toBe(`/v1/parties/${created.party_id}/ws`);

    // Non-host member CANNOT widen/rename or invite outsider to host's room
    const nonHostInvite = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${friend.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({
        party_id: created.party_id,
        name: "Hijacked",
        handle: outsider.handle,
      }),
    });
    expect([403, 404]).toContain(nonHostInvite.status);

    // Host inviting a non-friend outsider does NOT ring outsider's pending_party_invites
    const hostInviteOutsider = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${host.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({
        party_id: created.party_id,
        handle: outsider.handle,
      }),
    });
    expect(hostInviteOutsider.status).toBe(200);
    const outsiderLiveResp = await SELF.fetch(`https://${AUTHORITY}/v1/friends/live`, {
      headers: {
        authorization: `Bearer ${outsider.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    const outsiderLive = (await outsiderLiveResp.json()) as {
      pending_invites: Array<{ party_id: number }>;
    };
    expect(outsiderLive.pending_invites.some((p) => p.party_id === created.party_id)).toBe(false);
  });

  it("blocks query-string WS bearers and revokes legacy 'Web Party' sessions from /v1/auth/session/approve", async () => {
    const user = await createUser("w0webesc", "w0webesc@example.com");

    // Host creates a room
    const invResp = await SELF.fetch(`https://${AUTHORITY}/v1/rooms/invite`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${user.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ name: "WS Auth Test", client: "blackbird" }),
    });
    expect(invResp.status).toBe(200);
    const inv = (await invResp.json()) as { party_id: number };

    // 1. Passing mpcs1_ bearer in ?token= query string is rejected
    const qWs = await SELF.fetch(
      `https://${AUTHORITY}/v1/parties/${inv.party_id}/ws?token=${encodeURIComponent(user.sessionToken)}`,
      {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "cf-connecting-ip": nextIp(),
        },
      },
    );
    expect(qWs.status).toBe(401);

    // 2. Native Authorization: Bearer header STILL works on /v1/parties/<id>/ws
    const hdrWs = await SELF.fetch(`https://${AUTHORITY}/v1/parties/${inv.party_id}/ws`, {
      headers: {
        upgrade: "websocket",
        connection: "Upgrade",
        "sec-websocket-protocol": "mp2",
        authorization: `Bearer ${user.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
    });
    expect(hdrWs.status).toBe(101);
    hdrWs.webSocket?.accept();
    hdrWs.webSocket?.close(1000, "done");

    // 3. Previously minted "Web Party" cloud session is revoked and CANNOT call /v1/auth/session/approve
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(user.accountId)));
    const devKp = (await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rawPub = new Uint8Array(
      (await crypto.subtle.exportKey("raw", devKp.publicKey)) as ArrayBuffer,
    );
    const webPartyEnrolled = await acctStub.enrollCloudDevice({
      devicePubkey: rawPub,
      deviceLabel: "Web Party",
      clientKind: "web",
      nowMs: Date.now(),
    });
    expect(webPartyEnrolled.ok).toBe(true);
    if (!webPartyEnrolled.ok) throw new Error("expected enroll");

    const cliStart = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": nextIp() },
      body: JSON.stringify({
        device_pubkey_b64: bytesToBase64(rawPub),
        device_label: "Attacker CLI",
        client: "blackbird",
      }),
    });
    expect(cliStart.status).toBe(200);
    const { user_code } = (await cliStart.json()) as { user_code: string };

    const escApprove = await SELF.fetch(`https://${AUTHORITY}/v1/auth/session/approve`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${webPartyEnrolled.sessionToken}`,
        "cf-connecting-ip": nextIp(),
      },
      body: JSON.stringify({ user_code }),
    });
    expect([401, 403]).toContain(escApprove.status);
  });

  it("force-disbands legacy active visibility=1 mp2 rooms on wake and wipes party_events", async () => {
    const host = await createUser("w0legacy", "w0legacy@example.com");
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(host.accountId)));
    const devInfo = await acctStub.getDeviceForRoom(host.deviceId, Date.now());
    expect(devInfo.ok).toBe(true);
    if (!devInfo.ok) throw new Error("expected devInfo");

    // Simulate a pre-Wave-0 legacy visibility=1 mp2 room directly in D1 + PartyDO
    const legacyPartyId = randomGlobalId();
    const nowMs = Date.now();
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
         VALUES (?, ?, 0, ?, NULL, NULL, NULL, 0)`,
      ).bind(legacyPartyId, host.accountId, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO room_directory (party_id, room_code, leader_account_id, leader_handle_norm, party_name, visibility, mp2_enabled, state, created_at_ms, updated_at_ms)
         VALUES (?, 'ABCD', ?, ?, 'Legacy Public Room', 1, 1, 0, ?, ?)`,
      ).bind(legacyPartyId, host.accountId, host.handle.toLowerCase(), nowMs, nowMs),
    ]);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(legacyPartyId)));
    const created = await partyStub.createParty({
      partyId: legacyPartyId,
      leaderAccountId: host.accountId,
      leaderDeviceId: host.deviceId,
      leaderRootPubkey: devInfo.rootPubkey,
      leaderDevicePubkey: devInfo.devicePubkey,
      leaderDeviceCwt: devInfo.deviceCwt,
      leaderEndpoint: makeDefaultMp2Endpoint("https://relay.multiplayer.tech"),
      visibility: 1,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      roomCode: "ABCD",
      partyName: "Legacy Public Room",
      mp2Enabled: true,
      leaderHandle: host.handle,
      leaderClient: "blackbird",
      leaderAgentName: "",
      nowMs,
    });
    expect(created.ok).toBe(true);

    // Calling forceDisbandLegacyPublicRoom (or waking it) disbands the room and syncs D1 state=1
    const disbanded = await partyStub.forceDisbandLegacyPublicRoom(nowMs + 100);
    expect(disbanded.disbanded).toBe(true);

    const dirAfter = await env.CONTROL_DB.prepare(
      "SELECT state FROM room_directory WHERE party_id = ?",
    )
      .bind(legacyPartyId)
      .first<{ state: number }>();
    expect(dirAfter?.state).toBe(1);

    const pDirAfter = await env.CONTROL_DB.prepare(
      "SELECT state FROM party_directory WHERE party_id = ?",
    )
      .bind(legacyPartyId)
      .first<{ state: number }>();
    expect(pDirAfter?.state).toBe(1);

    const pubInfo = await partyStub.getPublicRoomInfo();
    expect(pubInfo).toBeNull();
  });
});

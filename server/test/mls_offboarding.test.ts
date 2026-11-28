import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { randomGlobalId } from "../src/binary";
import { hashWsTicketToken, makeDefaultMp2Endpoint } from "../src/cloud_crypto";
import apiWorker from "../src/index";
import {
  offboardOrgMember,
  retryPendingOrgEnforcements,
  revokeOrgGuest,
} from "../src/org_service";
import type { Env } from "../src/types";

const AUTHORITY = "api.multiplayer.tech";

function makeWsQueue(ws: WebSocket): {
  nextJson<T = Record<string, unknown>>(timeoutMs?: number): Promise<T>;
  waitClose(timeoutMs?: number): Promise<{ code: number; reason: string }>;
  isClosed(): boolean;
  close(): void;
} {
  const queue: string[] = [];
  const waiters: Array<(s: string) => void> = [];
  let closed: { code: number; reason: string } | null = null;
  const closeWaiters: Array<(c: { code: number; reason: string }) => void> = [];
  ws.addEventListener("message", (ev) => {
    const data =
      typeof ev.data === "string"
        ? ev.data
        : new TextDecoder().decode(ev.data as ArrayBuffer);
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
    isClosed(): boolean {
      return closed !== null;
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

function fakePubkey(seed: number): Uint8Array {
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) b[i] = (seed + i * 17) & 0xff;
  // Set high bit patterns that don't matter for PartyDO storage tests
  b[0] = (seed & 0x7f) | 1;
  return b;
}

function fakeCwt(seed: number): Uint8Array {
  const b = new Uint8Array(64);
  b[0] = seed & 0xff;
  b[1] = 0x42;
  return b;
}

async function seedAccountRow(accountId: number, handle: string, nowMs: number): Promise<void> {
  const pk = new Uint8Array(32);
  crypto.getRandomValues(pk);
  await env.CONTROL_DB.prepare(
    `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
     VALUES (?, ?, ?, ?, 0, ?, ?)`,
  )
    .bind(accountId, handle, handle.toLowerCase(), pk, nowMs, nowMs)
    .run();
}

async function seedOrg(
  orgId: number,
  slug: string,
  ownerAccountId: number,
  nowMs: number,
  externalPolicy = 1,
): Promise<void> {
  await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      `INSERT INTO orgs (org_id, slug, display_name, status, external_policy, require_force_relays, max_seats, policy_version, created_at_ms, updated_at_ms)
       VALUES (?, ?, ?, 0, ?, 0, 50, 1, ?, ?)`,
    ).bind(orgId, slug, `Org ${slug}`, externalPolicy, nowMs, nowMs),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
       VALUES (?, ?, 2, 0, ?, ?)`,
    ).bind(orgId, ownerAccountId, nowMs, nowMs),
  ]);
}

async function addOrgMember(
  orgId: number,
  accountId: number,
  role: number,
  nowMs: number,
): Promise<void> {
  await env.CONTROL_DB.prepare(
    `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
     VALUES (?, ?, ?, 0, ?, ?)`,
  )
    .bind(orgId, accountId, role, nowMs, nowMs)
    .run();
}

async function registerPartyInD1(params: {
  partyId: number;
  leaderAccountId: number;
  orgId: number | null;
  policyVersion: number;
  nowMs: number;
}): Promise<void> {
  await env.CONTROL_DB.prepare(
    `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
     VALUES (?, ?, 0, ?, NULL, ?, NULL, ?)`,
  )
    .bind(
      params.partyId,
      params.leaderAccountId,
      params.nowMs,
      params.orgId,
      params.policyVersion,
    )
    .run();
}

async function openNativeMp2Ws(params: {
  partyId: number;
  accountId: number;
  deviceId: number;
  deviceGen?: number;
  handle: string;
}): Promise<Response> {
  const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(params.partyId)));
  const headers = new Headers({
    upgrade: "websocket",
    connection: "Upgrade",
    "sec-websocket-protocol": "mp2",
    "x-mp-account-id": String(params.accountId),
    "x-mp-device-id": String(params.deviceId),
    "x-mp-handle": params.handle,
    "x-mp-client": "blackbird",
  });
  if (params.deviceGen !== undefined) {
    headers.set("x-mp-device-gen", String(params.deviceGen));
  }
  return stub.fetch(
    new Request(`https://${AUTHORITY}/v1/parties/${params.partyId}/ws`, { headers }),
  );
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

async function openBrowserMp2Ws(params: {
  partyId: number;
  rawTicket: string;
}): Promise<Response> {
  const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(params.partyId)));
  const hashBytes = await hashWsTicketToken(params.rawTicket);
  expect(hashBytes).not.toBeNull();
  const headers = new Headers({
    upgrade: "websocket",
    connection: "Upgrade",
    "sec-websocket-protocol": "mp2",
    "x-mp-browser": "1",
    "x-mp-ws-ticket-hash": toHex(hashBytes!),
  });
  return stub.fetch(
    new Request(`https://${AUTHORITY}/v1/parties/${params.partyId}/ws`, { headers }),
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
      CREATE TABLE IF NOT EXISTS party_directory (
        party_id          INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991),
        leader_account_id INTEGER NOT NULL,
        state             INTEGER NOT NULL CHECK (state IN (0, 1)),
        created_at_ms     INTEGER NOT NULL,
        disbanded_at_ms   INTEGER,
        org_id            INTEGER,
        group_id          INTEGER,
        policy_version    INTEGER NOT NULL DEFAULT 0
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
      CREATE TABLE IF NOT EXISTS org_allowed_relays (
        relay_entry_id INTEGER PRIMARY KEY,
        org_id         INTEGER NOT NULL REFERENCES orgs(org_id),
        relay_url      TEXT NOT NULL,
        created_at_ms  INTEGER NOT NULL,
        UNIQUE(org_id, relay_url)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_groups (
        group_id             INTEGER PRIMARY KEY,
        org_id               INTEGER NOT NULL REFERENCES orgs(org_id),
        parent_group_id      INTEGER,
        depth                INTEGER NOT NULL DEFAULT 0,
        slug                 TEXT NOT NULL,
        display_name         TEXT NOT NULL,
        external_policy      INTEGER,
        require_force_relays INTEGER,
        status               INTEGER NOT NULL DEFAULT 0,
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL,
        UNIQUE(org_id, slug),
        UNIQUE(org_id, group_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_members (
        org_id        INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role          INTEGER NOT NULL DEFAULT 0,
        status        INTEGER NOT NULL DEFAULT 0,
        joined_at_ms  INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (org_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_group_members (
        group_id     INTEGER NOT NULL REFERENCES org_groups(group_id),
        org_id       INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id   INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role         INTEGER NOT NULL DEFAULT 0,
        joined_at_ms INTEGER NOT NULL,
        PRIMARY KEY (group_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_external_guests (
        guest_grant_id        INTEGER PRIMARY KEY,
        org_id                INTEGER NOT NULL REFERENCES orgs(org_id),
        group_id              INTEGER,
        account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
        granted_by_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
        expires_at_ms         INTEGER NOT NULL,
        revoked_at_ms         INTEGER,
        created_at_ms         INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_audit_log (
        audit_id          INTEGER PRIMARY KEY,
        org_id            INTEGER NOT NULL REFERENCES orgs(org_id),
        actor_account_id  INTEGER NOT NULL,
        action_kind       INTEGER NOT NULL,
        target_account_id INTEGER,
        target_group_id   INTEGER,
        prev_value        INTEGER,
        new_value         INTEGER,
        created_at_ms     INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_policy_enforcements (
        enforcement_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id              INTEGER NOT NULL REFERENCES orgs(org_id),
        target_policy_gen   INTEGER NOT NULL CHECK (target_policy_gen >= 1),
        pending_party_count INTEGER NOT NULL DEFAULT 0 CHECK (pending_party_count >= 0),
        scan_complete       INTEGER NOT NULL DEFAULT 0 CHECK (scan_complete IN (0, 1)),
        status              INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms       INTEGER NOT NULL,
        completed_at_ms     INTEGER,
        CHECK (status = 0 OR (scan_complete = 1 AND pending_party_count = 0))
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_enforcement_targets (
        target_row_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        enforcement_id INTEGER NOT NULL REFERENCES org_policy_enforcements(enforcement_id),
        party_id       INTEGER NOT NULL,
        acked_at_ms    INTEGER,
        attempts       INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        next_retry_ms  INTEGER NOT NULL,
        UNIQUE(enforcement_id, party_id)
      )`),
  ]);
});

describe("Phase 0 Section 6: Cross-DO Offboarding & Device Revocation Fence", () => {
  it("1. Revoking a device BEFORE it joins persists party_revoked_device_gens and blocks late join / enterRoomMp2 / WS upgrade", async () => {
    const nowMs = Date.now();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDevRevoked = randomGlobalId();
    const bobDevSibling = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(1),
      leaderDevicePubkey: fakePubkey(2),
      leaderDeviceCwt: fakeCwt(1),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Fence Room",
      mp2Enabled: true,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);

    // Directly mint a direct invite for Bob so joinParty/enterRoomMp2 would otherwise authorize Bob
    const directInv = await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });
    expect(directInv.ok).toBe(true);

    // Pre-join revocation: bobDevRevoked is NOT in party_members yet!
    await partyStub.evictRevokedDevice(bobDevRevoked, 2, nowMs);

    // Verify fence row persisted in PartyDO SQLite even though bobDevRevoked was absent
    const fenceRow = await runInDurableObject(partyStub, async (_inst, state) => {
      return state.storage.sql
        .exec(
          "SELECT device_id, max_revoked_gen FROM party_revoked_device_gens WHERE device_id = ?",
          bobDevRevoked,
        )
        .toArray()[0] as { device_id: number; max_revoked_gen: number } | undefined;
    });
    expect(fenceRow).toBeDefined();
    expect(Number(fenceRow!.max_revoked_gen)).toBe(2);

    // Late join via joinParty with gen <= 2 MUST be rejected
    const lateJoin1 = await partyStub.joinParty({
      accountId: bobAcct,
      deviceId: bobDevRevoked,
      deviceGen: 1,
      rootPubkey: fakePubkey(10),
      devicePubkey: fakePubkey(11),
      deviceCwt: fakeCwt(10),
      endpoint: ep,
      inviteSecretHash: null,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 100,
    });
    expect(lateJoin1.ok).toBe(false);
    if (!lateJoin1.ok) {
      expect(lateJoin1.status).toBe(403);
      expect(lateJoin1.error).toBe("device_revoked");
    }

    const lateJoin2 = await partyStub.joinParty({
      accountId: bobAcct,
      deviceId: bobDevRevoked,
      deviceGen: 2,
      rootPubkey: fakePubkey(10),
      devicePubkey: fakePubkey(11),
      deviceCwt: fakeCwt(10),
      endpoint: ep,
      inviteSecretHash: null,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 100,
    });
    expect(lateJoin2.ok).toBe(false);
    if (!lateJoin2.ok) {
      expect(lateJoin2.status).toBe(403);
      expect(lateJoin2.error).toBe("device_revoked");
    }

    // Late join via enterRoomMp2 with gen <= 2 MUST be rejected
    const lateEnter = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDevRevoked,
      deviceGen: 2,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(10),
      devicePubkey: fakePubkey(11),
      deviceCwt: fakeCwt(10),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 200,
    });
    expect(lateEnter.ok).toBe(false);
    if (!lateEnter.ok) {
      expect(lateEnter.status).toBe(403);
      expect(lateEnter.error).toBe("device_revoked");
    }

    // Authorized sibling device of Bob CAN still join cleanly
    const siblingEnter = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDevSibling,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(10),
      devicePubkey: fakePubkey(12),
      deviceCwt: fakeCwt(11),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 250,
    });
    expect(siblingEnter.ok).toBe(true);

    // Even with bobDevSibling admitted in party_members, bobDevRevoked MUST be rejected on WS upgrade!
    const revokedWsResp = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDevRevoked,
      deviceGen: 2,
      handle: "bob",
    });
    expect(revokedWsResp.status).toBe(403);
  });

  it("2. Single-device revocation evicts only the revoked device and preserves authorized sibling device of the same account", async () => {
    const nowMs = Date.now();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev1 = randomGlobalId();
    const bobDev2 = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(20),
      leaderDevicePubkey: fakePubkey(21),
      leaderDeviceCwt: fakeCwt(20),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Sibling Preservation Room",
      mp2Enabled: true,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);

    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });

    // Both bobDev1 and bobDev2 join the room
    const j1 = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev1,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(22),
      devicePubkey: fakePubkey(23),
      deviceCwt: fakeCwt(22),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 10,
    });
    expect(j1.ok).toBe(true);

    const j2 = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev2,
      deviceGen: 1,
      handle: "bob",
      client: "outpost",
      agentName: "bot",
      rootPubkey: fakePubkey(22),
      devicePubkey: fakePubkey(24),
      deviceCwt: fakeCwt(23),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 20,
    });
    expect(j2.ok).toBe(true);

    // Connect both devices over mp2 WS
    const resp1 = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev1,
      deviceGen: 1,
      handle: "bob",
    });
    expect(resp1.status).toBe(101);
    const ws1 = resp1.webSocket!;
    ws1.accept();
    const q1 = makeWsQueue(ws1);
    expect((await q1.nextJson()).t).toBe("hello");

    const resp2 = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev2,
      deviceGen: 1,
      handle: "bob",
    });
    expect(resp2.status).toBe(101);
    const ws2 = resp2.webSocket!;
    ws2.accept();
    const q2 = makeWsQueue(ws2);
    expect((await q2.nextJson()).t).toBe("hello");

    // Revoke ONLY bobDev1
    await partyStub.evictRevokedDevice(bobDev1, 2, nowMs + 100);

    // bobDev1 socket MUST close with 4401 device_revoked
    const close1 = await q1.waitClose();
    expect(close1.code).toBe(4401);
    expect(close1.reason).toBe("device_revoked");

    // bobDev1 removed, bobDev2 preserved in party_members AND party_account_members preserved!
    expect(await partyStub.isDeviceMember(bobDev1)).toBe(false);
    expect(await partyStub.isDeviceMember(bobDev2)).toBe(true);
    expect(await partyStub.isAccountMember(bobAcct)).toBe(true);
    expect(q2.isClosed()).toBe(false);

    // Authorized sibling bobDev2 can still send and receive ack!
    ws2.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "sibling-ok-1",
        kind: "chat",
        body_encoding: "utf8",
        body: "still authorized on sibling device",
      }),
    );
    let sawAck = false;
    for (let i = 0; i < 4; i++) {
      const msg = await q2.nextJson();
      if (msg.t === "ack" && msg.client_msg_id === "sibling-ok-1") {
        sawAck = true;
        break;
      }
    }
    expect(sawAck).toBe(true);

    // Revoked bobDev1 MUST NOT be able to re-upgrade via sibling fallback!
    const retryResp1 = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev1,
      deviceGen: 1,
      handle: "bob",
    });
    expect(retryResp1.status).toBe(403);

    q2.close();
  });

  it("3. enforceOrgPolicy evicts BOTH party_members and party_account_members, purges party_ws_tickets, and closes browser sockets", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev = randomGlobalId();
    const carolAcct = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "org_alice", nowMs);
    await seedAccountRow(bobAcct, "org_bob", nowMs);
    await seedAccountRow(carolAcct, "org_carol", nowMs);
    await seedOrg(orgId, `acme-${orgId % 100000}`, aliceAcct, nowMs, 0);
    await addOrgMember(orgId, bobAcct, 0, nowMs);
    await addOrgMember(orgId, carolAcct, 0, nowMs);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(30),
      leaderDevicePubkey: fakePubkey(31),
      leaderDeviceCwt: fakeCwt(30),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 1,
      partyName: "Org Room",
      mp2Enabled: true,
      leaderHandle: "org_alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await registerPartyInD1({
      partyId,
      leaderAccountId: aliceAcct,
      orgId,
      policyVersion: 1,
      nowMs,
    });

    // Bob joins as a native device (party_members + party_account_members)
    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });
    const bobJoin = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "org_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(32),
      devicePubkey: fakePubkey(33),
      deviceCwt: fakeCwt(32),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 1,
      orgAccessAllowed: true,
      orgIsMember: true,
      nowMs: nowMs + 10,
    });
    expect(bobJoin.ok).toBe(true);

    const bobWsResp = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "org_bob",
    });
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    expect((await bobQ.nextJson()).t).toBe("hello");

    // Carol is a BROWSER-ONLY member in party_account_members (ZERO rows in party_members!)
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
         VALUES (?, 'org_carol', 0, 1, 0, ?, 1)`,
        carolAcct,
        nowMs,
      );
    });

    const portalHash = "a".repeat(64);
    const carolTicket1 = await partyStub.mintBrowserWsTicket({
      accountId: carolAcct,
      portalSessionHashHex: portalHash,
      nowMs: nowMs + 20,
    });
    const carolTicket2 = await partyStub.mintBrowserWsTicket({
      accountId: carolAcct,
      portalSessionHashHex: portalHash,
      nowMs: nowMs + 21,
    });
    expect(carolTicket1.ok).toBe(true);
    expect(carolTicket2.ok).toBe(true);
    if (!carolTicket1.ok || !carolTicket2.ok) throw new Error("ticket mint failed");

    // Carol connects using ticket 1; ticket 2 stays pending in party_ws_tickets!
    const carolWsResp = await openBrowserMp2Ws({
      partyId,
      rawTicket: carolTicket1.ticket,
    });
    expect(carolWsResp.status).toBe(101);
    const carolWs = carolWsResp.webSocket!;
    carolWs.accept();
    const carolQ = makeWsQueue(carolWs);
    expect((await carolQ.nextJson()).t).toBe("hello");

    // Offboard Carol (browser-only member!) via offboardOrgMember
    const offCarol = await offboardOrgMember(env, {
      orgId,
      actorAccountId: aliceAcct,
      isRootOrOwnerTrusted: true,
      targetAccountId: carolAcct,
      nowMs: nowMs + 50,
    });
    expect(offCarol.ok).toBe(true);
    if (offCarol.ok) {
      expect(offCarol.evictedCount).toBeGreaterThanOrEqual(1);
    }

    // Carol's browser socket MUST close with 4403 org_policy_evicted!
    const carolClose = await carolQ.waitClose();
    expect(carolClose.code).toBe(4403);
    expect(carolClose.reason).toBe("org_policy_evicted");

    // Carol MUST be evicted from party_account_members AND her pending ticket 2 MUST be purged!
    expect(await partyStub.isAccountMember(carolAcct)).toBe(false);
    const carolTicket2Resp = await openBrowserMp2Ws({
      partyId,
      rawTicket: carolTicket2.ticket,
    });
    expect(carolTicket2Resp.status).toBe(401);

    // Offboard Bob (native member) as well
    const offBob = await offboardOrgMember(env, {
      orgId,
      actorAccountId: aliceAcct,
      isRootOrOwnerTrusted: true,
      targetAccountId: bobAcct,
      nowMs: nowMs + 80,
    });
    expect(offBob.ok).toBe(true);

    const bobClose = await bobQ.waitClose();
    expect(bobClose.code).toBe(4403);
    expect(bobClose.reason).toBe("org_policy_evicted");
    expect(await partyStub.isDeviceMember(bobDev)).toBe(false);
    expect(await partyStub.isAccountMember(bobAcct)).toBe(false);

    // Alice (owner) stays intact
    expect(await partyStub.isDeviceMember(aliceDev)).toBe(true);
    expect(await partyStub.isAccountMember(aliceAcct)).toBe(true);

    // Verify enforceOrgPolicy return shape (ok, partyId, appliedPolicyGen)
    const directRes = await partyStub.enforceOrgPolicy(nowMs + 100, 3);
    expect(directRes.ok).toBe(true);
    expect(directRes.partyId).toBe(partyId);
    expect(directRes.appliedPolicyGen).toBeGreaterThanOrEqual(3);
    expect(directRes.disbanded).toBe(false);

    // Uninitialized PartyDO MUST NOT return ok: true!
    const uninitStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(randomGlobalId())));
    const uninitRes = await uninitStub.enforceOrgPolicy(nowMs + 100, 3);
    expect(uninitRes.ok).toBe(false);
    expect(uninitRes.partyId).toBe(0);
    expect(uninitRes.appliedPolicyGen).toBe(0);
  });

  it("4. Failed PartyDO RPC during org offboarding leaves org_policy_enforcements.status = 0 until retryPendingOrgEnforcements succeeds", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const partyIdOk = randomGlobalId();
    const partyIdFail = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev = randomGlobalId();
    const guestAcct = randomGlobalId();
    const guestDev = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "retry_alice", nowMs);
    await seedAccountRow(bobAcct, "retry_bob", nowMs);
    await seedAccountRow(guestAcct, "retry_guest", nowMs);
    await seedOrg(orgId, `retryorg-${orgId % 100000}`, aliceAcct, nowMs, 1);
    await addOrgMember(orgId, bobAcct, 0, nowMs);

    // Last-owner guard inside atomic batch: offboarding sole owner MUST fail 409 WITHOUT bumping policy_version or creating enforcement row!
    const lastOwnerRes = await offboardOrgMember(env, {
      orgId,
      actorAccountId: aliceAcct,
      isRootOrOwnerTrusted: true,
      targetAccountId: aliceAcct,
      nowMs,
    });
    expect(lastOwnerRes.ok).toBe(false);
    if (!lastOwnerRes.ok) {
      expect(lastOwnerRes.status).toBe(409);
      expect(lastOwnerRes.error).toBe("cannot_remove_last_owner");
    }
    const orgAfterLastOwner = await env.CONTROL_DB.prepare(
      "SELECT policy_version FROM orgs WHERE org_id = ?",
    )
      .bind(orgId)
      .first();
    expect(Number(orgAfterLastOwner!.policy_version)).toBe(1);
    const enfAfterLastOwner = await env.CONTROL_DB.prepare(
      "SELECT COUNT(*) AS c FROM org_policy_enforcements WHERE org_id = ?",
    )
      .bind(orgId)
      .first();
    expect(Number(enfAfterLastOwner!.c)).toBe(0);

    // Create TWO active org parties, both with Bob joined
    for (const pid of [partyIdOk, partyIdFail]) {
      const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(pid)));
      const cr = await stub.createParty({
        partyId: pid,
        leaderAccountId: aliceAcct,
        leaderDeviceId: aliceDev,
        leaderRootPubkey: fakePubkey(40),
        leaderDevicePubkey: fakePubkey(41),
        leaderDeviceCwt: fakeCwt(40),
        leaderEndpoint: ep,
        visibility: 0,
        joinMode: 0,
        relayPolicy: 0,
        pinnedRelayUrl: "",
        maxMembers: 12,
        orgId,
        policyVersion: 1,
        partyName: `Org Party ${pid}`,
        mp2Enabled: true,
        leaderHandle: "retry_alice",
        leaderClient: "blackbird",
        nowMs,
      });
      expect(cr.ok).toBe(true);
      await registerPartyInD1({
        partyId: pid,
        leaderAccountId: aliceAcct,
        orgId,
        policyVersion: 1,
        nowMs,
      });
      await stub.createRoomInvite({
        callerAccountId: aliceAcct,
        targetAccountId: bobAcct,
        ttlSec: 3600,
        nowMs,
      });
      const bj = await stub.enterRoomMp2({
        accountId: bobAcct,
        deviceId: bobDev,
        deviceGen: 1,
        handle: "retry_bob",
        client: "blackbird",
        agentName: "",
        rootPubkey: fakePubkey(42),
        devicePubkey: fakePubkey(43),
        deviceCwt: fakeCwt(42),
        endpoint: ep,
        inviteSecretHash: null,
        byRoomCode: false,
        isFriendOfLeader: true,
        blockedByLeader: false,
        orgPolicyVersion: 1,
        orgAccessAllowed: true,
        orgIsMember: true,
        nowMs: nowMs + 10,
      });
      expect(bj.ok).toBe(true);
    }

    // Inject transient RPC failure for partyIdFail ONLY during initial offboardOrgMember
    const failDoIdStr = env.PARTY_DO.idFromName(String(partyIdFail)).toString();
    const failingEnv: Env = {
      ...env,
      PARTY_DO: {
        ...env.PARTY_DO,
        idFromName: (name: string) => env.PARTY_DO.idFromName(name),
        get: (id: DurableObjectId) => {
          const realStub = env.PARTY_DO.get(id);
          if (id.toString() === failDoIdStr) {
            return new Proxy(realStub, {
              get(target, prop, receiver) {
                if (prop === "enforceOrgPolicy") {
                  return async () => {
                    throw new Error("simulated_party_do_rpc_failure");
                  };
                }
                const val = Reflect.get(target, prop, receiver);
                return typeof val === "function" ? val.bind(target) : val;
              },
            });
          }
          return realStub;
        },
      } as unknown as Env["PARTY_DO"],
    };

    const offRes = await offboardOrgMember(failingEnv, {
      orgId,
      actorAccountId: aliceAcct,
      isRootOrOwnerTrusted: true,
      targetAccountId: bobAcct,
      nowMs: nowMs + 50,
    });
    expect(offRes.ok).toBe(true);

    // Verify atomic D1 commit: org_policy_enforcements row MUST be pending (status = 0, pending_party_count = 1, scan_complete = 1)!
    const enfRow = await env.CONTROL_DB.prepare(
      `SELECT enforcement_id, target_policy_gen, pending_party_count, scan_complete, status, completed_at_ms
       FROM org_policy_enforcements WHERE org_id = ? ORDER BY enforcement_id DESC LIMIT 1`,
    )
      .bind(orgId)
      .first();
    expect(enfRow).not.toBeNull();
    expect(Number(enfRow!.target_policy_gen)).toBe(2);
    expect(Number(enfRow!.scan_complete)).toBe(1);
    expect(Number(enfRow!.status)).toBe(0);
    expect(Number(enfRow!.pending_party_count)).toBe(1);
    expect(enfRow!.completed_at_ms).toBeNull();

    // Spec v3 / Astra #7 CHECK constraint: status = 1 is FORBIDDEN while scan_complete = 0!
    await expect(
      env.CONTROL_DB.prepare(
        `INSERT INTO org_policy_enforcements (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
         VALUES (?, 99, 0, 0, 1, ?, ?)`,
      )
        .bind(orgId, nowMs, nowMs)
        .run(),
    ).rejects.toThrow();

    const enforcementId = Number(enfRow!.enforcement_id);
    const targets = await env.CONTROL_DB.prepare(
      `SELECT party_id, acked_at_ms, attempts, next_retry_ms
       FROM org_enforcement_targets WHERE enforcement_id = ? ORDER BY party_id ASC`,
    )
      .bind(enforcementId)
      .all();
    expect(targets.results.length).toBe(2);
    const okTarget = targets.results.find((r) => Number(r.party_id) === partyIdOk)!;
    const failTarget = targets.results.find((r) => Number(r.party_id) === partyIdFail)!;
    expect(okTarget.acked_at_ms).not.toBeNull();
    expect(failTarget.acked_at_ms).toBeNull();
    expect(Number(failTarget.attempts)).toBeGreaterThanOrEqual(1);
    expect(Number(failTarget.next_retry_ms)).toBeGreaterThan(nowMs + 50);

    // Bob is already evicted from partyIdOk, still present in partyIdFail until retry
    const okStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyIdOk)));
    const failStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyIdFail)));
    expect(await okStub.isDeviceMember(bobDev)).toBe(false);
    expect(await failStub.isDeviceMember(bobDev)).toBe(true);

    // Retry with healthy env after backoff -> converges and flips status = 1!
    const retryRes = await retryPendingOrgEnforcements(env, Number(failTarget.next_retry_ms) + 1000);
    expect(retryRes.convergedEnforcements).toBeGreaterThanOrEqual(1);
    expect(retryRes.ackedTargets).toBeGreaterThanOrEqual(1);
    expect(retryRes.evictedCount).toBeGreaterThanOrEqual(1);

    const enfAfterRetry = await env.CONTROL_DB.prepare(
      `SELECT pending_party_count, scan_complete, status, completed_at_ms
       FROM org_policy_enforcements WHERE enforcement_id = ?`,
    )
      .bind(enforcementId)
      .first();
    expect(Number(enfAfterRetry!.scan_complete)).toBe(1);
    expect(Number(enfAfterRetry!.status)).toBe(1);
    expect(Number(enfAfterRetry!.pending_party_count)).toBe(0);
    expect(enfAfterRetry!.completed_at_ms).not.toBeNull();
    expect(await failStub.isDeviceMember(bobDev)).toBe(false);

    // Also verify revokeOrgGuest commits atomically with org_policy_enforcements & evicts guest!
    const grantId = randomGlobalId();
    await env.CONTROL_DB.prepare(
      `INSERT INTO org_external_guests (guest_grant_id, org_id, group_id, account_id, granted_by_account_id, expires_at_ms, revoked_at_ms, created_at_ms)
       VALUES (?, ?, NULL, ?, ?, ?, NULL, ?)`,
    )
      .bind(grantId, orgId, guestAcct, aliceAcct, nowMs + 3600_000, nowMs)
      .run();
    await okStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: guestAcct,
      ttlSec: 3600,
      nowMs,
    });
    const gj = await okStub.enterRoomMp2({
      accountId: guestAcct,
      deviceId: guestDev,
      deviceGen: 1,
      handle: "retry_guest",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(44),
      devicePubkey: fakePubkey(45),
      deviceCwt: fakeCwt(44),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 2,
      orgAccessAllowed: true,
      orgIsMember: false,
      orgGuestExpiresAtMs: nowMs + 3600_000,
      nowMs: nowMs + 200,
    });
    expect(gj.ok).toBe(true);

    const revGuest = await revokeOrgGuest(env, {
      orgId,
      guestGrantId: grantId,
      actorAccountId: aliceAcct,
      nowMs: nowMs + 500,
    });
    expect(revGuest.ok).toBe(true);
    expect(await okStub.isDeviceMember(guestDev)).toBe(false);
    const guestEnf = await env.CONTROL_DB.prepare(
      `SELECT target_policy_gen, status, pending_party_count
       FROM org_policy_enforcements WHERE org_id = ? ORDER BY enforcement_id DESC LIMIT 1`,
    )
      .bind(orgId)
      .first();
    expect(Number(guestEnf!.target_policy_gen)).toBe(3);
    expect(Number(guestEnf!.status)).toBe(1);
    expect(Number(guestEnf!.pending_party_count)).toBe(0);

    // Crash-recovery test (Spec v3 / Astra #7): simulate a Worker crash immediately after
    // atomic D1 commit (scan_complete = 0, zero org_enforcement_targets rows yet) ->
    // retryPendingOrgEnforcements MUST scan active parties, push enforceOrgPolicy, and set scan_complete = 1, status = 1!
    const crashedEnfIns = await env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       VALUES (?, 3, 2, 0, 0, ?, NULL)
       RETURNING enforcement_id`,
    )
      .bind(orgId, nowMs + 600)
      .first();
    const crashedEnfId = Number(crashedEnfIns!.enforcement_id);
    const recoverRes = await retryPendingOrgEnforcements(env, nowMs + 700);
    expect(recoverRes.convergedEnforcements).toBeGreaterThanOrEqual(1);
    const crashedAfter = await env.CONTROL_DB.prepare(
      `SELECT pending_party_count, scan_complete, status, completed_at_ms
       FROM org_policy_enforcements WHERE enforcement_id = ?`,
    )
      .bind(crashedEnfId)
      .first();
    expect(Number(crashedAfter!.scan_complete)).toBe(1);
    expect(Number(crashedAfter!.pending_party_count)).toBe(0);
    expect(Number(crashedAfter!.status)).toBe(1);
    expect(crashedAfter!.completed_at_ms).not.toBeNull();
  });

  it("5. Pull-check backstop bars an offboarded member on WS send and WS upgrade when orgs.policy_version advances with dropped push RPC", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev = randomGlobalId();
    const daveAcct = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "pull_alice", nowMs);
    await seedAccountRow(bobAcct, "pull_bob", nowMs);
    await seedAccountRow(daveAcct, "pull_dave", nowMs);
    await seedOrg(orgId, `pullorg-${orgId % 100000}`, aliceAcct, nowMs, 0);
    await addOrgMember(orgId, bobAcct, 0, nowMs);
    await addOrgMember(orgId, daveAcct, 0, nowMs);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(50),
      leaderDevicePubkey: fakePubkey(51),
      leaderDeviceCwt: fakeCwt(50),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 1,
      partyName: "Pull Backstop Room",
      mp2Enabled: true,
      leaderHandle: "pull_alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await registerPartyInD1({
      partyId,
      leaderAccountId: aliceAcct,
      orgId,
      policyVersion: 1,
      nowMs,
    });

    // Bob joins and opens a live mp2 WS
    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });
    const bobJoin = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "pull_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(52),
      devicePubkey: fakePubkey(53),
      deviceCwt: fakeCwt(52),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 1,
      orgAccessAllowed: true,
      orgIsMember: true,
      nowMs: nowMs + 10,
    });
    expect(bobJoin.ok).toBe(true);

    const bobWsResp = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "pull_bob",
    });
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    expect((await bobQ.nextJson()).t).toBe("hello");

    // Dave is a browser-only member with a valid minted ticket
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
         VALUES (?, 'pull_dave', 0, 1, 0, ?, 1)`,
        daveAcct,
        nowMs,
      );
    });
    const daveTicket = await partyStub.mintBrowserWsTicket({
      accountId: daveAcct,
      portalSessionHashHex: "b".repeat(64),
      nowMs: nowMs + 20,
    });
    expect(daveTicket.ok).toBe(true);
    if (!daveTicket.ok) throw new Error("dave ticket mint failed");

    // Simulate COMPLETELY DROPPED push RPC: mutate D1 directly without calling PartyDO.enforceOrgPolicy!
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        "UPDATE org_members SET status = 1, updated_at_ms = ? WHERE org_id = ? AND account_id IN (?, ?)",
      ).bind(nowMs + 100, orgId, bobAcct, daveAcct),
      env.CONTROL_DB.prepare(
        "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ?",
      ).bind(nowMs + 100, orgId),
    ]);

    // Backdate last_org_check_ms > 15s ago to trigger the 15s pull-check backstop on WS send!
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1",
        Date.now() - 20_000,
      );
    });

    // Bob attempts to send a chat frame over his ALREADY-OPEN WS -> pull-check backstop MUST catch policy_version bump & evict!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "offboarded-send-must-fail",
        kind: "chat",
        body_encoding: "utf8",
        body: "secret exfil after offboarding",
      }),
    );

    const bobClose = await bobQ.waitClose();
    expect(bobClose.code).toBe(4403);
    expect(bobClose.reason).toBe("org_policy_evicted");

    // Verify message was NEVER persisted in party_events and policy_version caught up!
    const roomState = await runInDurableObject(partyStub, async (_inst, state) => {
      const evCnt = Number(
        state.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_events WHERE client_msg_id = 'offboarded-send-must-fail'")
          .toArray()[0]!.c,
      );
      const meta = state.storage.sql
        .exec("SELECT policy_version, last_org_check_ms FROM party_meta WHERE id = 1")
        .toArray()[0]!;
      return {
        evCnt,
        policyVersion: Number(meta.policy_version),
        lastOrgCheckMs: Number(meta.last_org_check_ms),
      };
    });
    expect(roomState.evCnt).toBe(0);
    expect(roomState.policyVersion).toBe(2);
    expect(roomState.lastOrgCheckMs).toBeGreaterThan(Date.now() - 10_000);

    // Dave's browser WS upgrade using his pre-offboarding ticket MUST also fail!
    const daveUpgrade = await openBrowserMp2Ws({
      partyId,
      rawTicket: daveTicket.ticket,
    });
    expect(daveUpgrade.status).not.toBe(101);
    expect([401, 403, 404]).toContain(daveUpgrade.status);

    // Now also verify WS upgrade pull-check independently: add Eve as browser member, mint ticket, drop push RPC,
    // backdate last_org_check_ms > 15s, and attempt browser WS upgrade directly (without any prior send)!
    const eveAcct = randomGlobalId();
    await seedAccountRow(eveAcct, "pull_eve", nowMs);
    await addOrgMember(orgId, eveAcct, 0, nowMs);
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
         VALUES (?, 'pull_eve', 0, 1, 0, ?, 1)`,
        eveAcct,
        nowMs,
      );
    });
    const eveTicket = await partyStub.mintBrowserWsTicket({
      accountId: eveAcct,
      portalSessionHashHex: "c".repeat(64),
      nowMs: nowMs + 300,
    });
    expect(eveTicket.ok).toBe(true);
    if (!eveTicket.ok) throw new Error("eve ticket mint failed");

    // Offboard Eve directly in D1 (dropped push RPC!) and backdate last_org_check_ms
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        "UPDATE org_members SET status = 1, updated_at_ms = ? WHERE org_id = ? AND account_id = ?",
      ).bind(nowMs + 400, orgId, eveAcct),
      env.CONTROL_DB.prepare(
        "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ?",
      ).bind(nowMs + 400, orgId),
    ]);
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1",
        Date.now() - 20_000,
      );
    });

    const eveUpgrade = await openBrowserMp2Ws({
      partyId,
      rawTicket: eveTicket.ticket,
    });
    expect(eveUpgrade.status).not.toBe(101);
    expect([401, 403, 404]).toContain(eveUpgrade.status);
    expect(await partyStub.isAccountMember(eveAcct)).toBe(false);
  });

  it("6. Exhaustive pagination (>64 rooms) and production scheduled() retry recover exact target IDs across page boundaries", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "page_alice", nowMs);
    await seedOrg(orgId, `pageorg-${orgId % 100000}`, aliceAcct, nowMs, 0);

    // Create 70 active org parties (strictly > 64-room D1 page size!) sorted deterministically
    const basePartyId = (randomGlobalId() % 1_000_000_000) * 1000 + 100;
    const partyIds: number[] = [];
    for (let i = 0; i < 70; i++) {
      partyIds.push(basePartyId + i);
    }

    // Batch-register all 70 rooms in party_directory and initialize their PartyDOs
    await env.CONTROL_DB.batch(
      partyIds.map((pid) =>
        env.CONTROL_DB.prepare(
          `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version)
           VALUES (?, ?, 0, ?, NULL, ?, NULL, 1)`,
        ).bind(pid, aliceAcct, nowMs, orgId),
      ),
    );
    await Promise.all(
      partyIds.map(async (pid) => {
        const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(pid)));
        const cr = await stub.createParty({
          partyId: pid,
          leaderAccountId: aliceAcct,
          leaderDeviceId: aliceDev,
          leaderRootPubkey: fakePubkey(60),
          leaderDevicePubkey: fakePubkey(61),
          leaderDeviceCwt: fakeCwt(60),
          leaderEndpoint: ep,
          visibility: 0,
          joinMode: 0,
          relayPolicy: 0,
          pinnedRelayUrl: "",
          maxMembers: 12,
          orgId,
          policyVersion: 1,
          partyName: `Page Room ${pid}`,
          mp2Enabled: true,
          leaderHandle: "page_alice",
          leaderClient: "blackbird",
          nowMs,
        });
        expect(cr.ok).toBe(true);
      }),
    );

    // Advance org policy_version to 2 and insert an un-scanned enforcement (simulating post-commit crash!)
    await env.CONTROL_DB.prepare(
      "UPDATE orgs SET policy_version = 2, updated_at_ms = ? WHERE org_id = ?",
    )
      .bind(nowMs + 50, orgId)
      .run();
    const crashedRow = await env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       VALUES (?, 2, 70, 0, 0, ?, NULL)
       RETURNING enforcement_id`,
    )
      .bind(orgId, nowMs + 50)
      .first();
    const enforcementId = Number(crashedRow!.enforcement_id);

    // Inject transient RPC failure on room #68 (strictly on page 2, index 67!)
    const page2FailPartyId = partyIds[67]!;
    const failDoIdStr = env.PARTY_DO.idFromName(String(page2FailPartyId)).toString();
    const failingEnv: Env = {
      ...env,
      PARTY_DO: {
        ...env.PARTY_DO,
        idFromName: (name: string) => env.PARTY_DO.idFromName(name),
        get: (id: DurableObjectId) => {
          const realStub = env.PARTY_DO.get(id);
          if (id.toString() === failDoIdStr) {
            return new Proxy(realStub, {
              get(target, prop, receiver) {
                if (prop === "enforceOrgPolicy") {
                  return async () => {
                    throw new Error("page2_transient_rpc_error");
                  };
                }
                const val = Reflect.get(target, prop, receiver);
                return typeof val === "function" ? val.bind(target) : val;
              },
            });
          }
          return realStub;
        },
      } as unknown as Env["PARTY_DO"],
    };

    const firstRetry = await retryPendingOrgEnforcements(failingEnv, nowMs + 100);
    expect(firstRetry.ackedTargets).toBe(69);
    expect(firstRetry.failedTargets).toBe(1);

    // Assert ALL 70 EXACT party IDs were discovered across the 64-room page boundary!
    const targetRows = await env.CONTROL_DB.prepare(
      `SELECT party_id, acked_at_ms, next_retry_ms
       FROM org_enforcement_targets WHERE enforcement_id = ? ORDER BY party_id ASC`,
    )
      .bind(enforcementId)
      .all();
    expect(targetRows.results.map((r) => Number(r.party_id))).toEqual(partyIds);
    const unacked = targetRows.results.filter((r) => r.acked_at_ms === null);
    expect(unacked.length).toBe(1);
    expect(Number(unacked[0]!.party_id)).toBe(page2FailPartyId);

    // Parent MUST remain status = 0, pending_party_count = 1, scan_complete = 1
    const midEnf = await env.CONTROL_DB.prepare(
      "SELECT pending_party_count, scan_complete, status FROM org_policy_enforcements WHERE enforcement_id = ?",
    )
      .bind(enforcementId)
      .first();
    expect(Number(midEnf!.scan_complete)).toBe(1);
    expect(Number(midEnf!.pending_party_count)).toBe(1);
    expect(Number(midEnf!.status)).toBe(0);

    // Backdate next_retry_ms so production Worker `scheduled()` retries immediately!
    await env.CONTROL_DB.prepare(
      "UPDATE org_enforcement_targets SET next_retry_ms = ? WHERE enforcement_id = ? AND acked_at_ms IS NULL",
    )
      .bind(Date.now() - 1000, enforcementId)
      .run();
    await apiWorker.scheduled(
      { scheduledTime: Date.now(), cron: "*/1 * * * *", noRetry() {} } as unknown as ScheduledController,
      env,
      { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext,
    );

    const finalTargets = await env.CONTROL_DB.prepare(
      "SELECT COUNT(*) AS c FROM org_enforcement_targets WHERE enforcement_id = ? AND acked_at_ms IS NOT NULL",
    )
      .bind(enforcementId)
      .first();
    expect(Number(finalTargets!.c)).toBe(70);

    const finalEnf = await env.CONTROL_DB.prepare(
      "SELECT pending_party_count, scan_complete, status, completed_at_ms FROM org_policy_enforcements WHERE enforcement_id = ?",
    )
      .bind(enforcementId)
      .first();
    expect(Number(finalEnf!.scan_complete)).toBe(1);
    expect(Number(finalEnf!.pending_party_count)).toBe(0);
    expect(Number(finalEnf!.status)).toBe(1);
    expect(finalEnf!.completed_at_ms).not.toBeNull();
  });

  it("7. Delayed D1 outage crossing 30s fails closed AND browser-only guest expiry evicts on unchanged policy_version", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const guestAcct = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "d1out_alice", nowMs);
    await seedAccountRow(guestAcct, "d1out_guest", nowMs);
    await seedOrg(orgId, `d1out-${orgId % 100000}`, aliceAcct, nowMs, 1);

    // Grant guest access that is ALREADY expired in D1
    await env.CONTROL_DB.prepare(
      `INSERT INTO org_external_guests (guest_grant_id, org_id, group_id, account_id, granted_by_account_id, expires_at_ms, revoked_at_ms, created_at_ms)
       VALUES (?, ?, NULL, ?, ?, ?, NULL, ?)`,
    )
      .bind(randomGlobalId(), orgId, guestAcct, aliceAcct, nowMs - 5000, nowMs - 60_000)
      .run();

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(70),
      leaderDevicePubkey: fakePubkey(71),
      leaderDeviceCwt: fakeCwt(70),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 1,
      partyName: "Outage & Guest Expiry Room",
      mp2Enabled: true,
      leaderHandle: "d1out_alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);

    // Connect Alice on native mp2 WS
    const aliceWsResp = await openNativeMp2Ws({
      partyId,
      accountId: aliceAcct,
      deviceId: aliceDev,
      deviceGen: 1,
      handle: "d1out_alice",
    });
    expect(aliceWsResp.status).toBe(101);
    const aliceWs = aliceWsResp.webSocket!;
    aliceWs.accept();
    const aliceQ = makeWsQueue(aliceWs);
    expect((await aliceQ.nextJson()).t).toBe("hello");

    // Part A: Delayed D1 failure that starts INSIDE 30s grace window (29,960 ms) and fails AFTER crossing 30s (+60 ms)!
    await runInDurableObject(partyStub, async (inst, state) => {
      state.storage.sql.exec(
        "UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1",
        Date.now() - 29_960,
      );
      const anyInst = inst as unknown as { env: Env };
      const origPrepare = anyInst.env.CONTROL_DB.prepare.bind(anyInst.env.CONTROL_DB);
      (anyInst as unknown as { __origPrepare?: typeof origPrepare }).__origPrepare = origPrepare;
      anyInst.env.CONTROL_DB.prepare = ((sql: string) => {
        if (sql.includes("SELECT status, policy_version FROM orgs")) {
          return {
            bind() {
              return {
                async first() {
                  await new Promise((r) => setTimeout(r, 60));
                  throw new Error("simulated_delayed_d1_outage");
                },
              };
            },
          } as unknown as D1PreparedStatement;
        }
        return origPrepare(sql);
      }) as typeof origPrepare;
    });

    aliceWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "outage-must-fail-closed",
        kind: "chat",
        body_encoding: "utf8",
        body: "must not send during >30s D1 outage",
      }),
    );
    const errFrame = await aliceQ.nextJson();
    expect(errFrame.t).toBe("error");
    expect(errFrame.code).toBe("org_policy_unavailable");

    // Restore CONTROL_DB.prepare and verify message was NOT persisted
    const persisted = await runInDurableObject(partyStub, async (inst, state) => {
      const anyInst = inst as unknown as {
        env: Env;
        __origPrepare?: D1Database["prepare"];
      };
      if (anyInst.__origPrepare) {
        anyInst.env.CONTROL_DB.prepare = anyInst.__origPrepare;
        delete anyInst.__origPrepare;
      }
      return Number(
        state.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_events WHERE client_msg_id = 'outage-must-fail-closed'")
          .toArray()[0]!.c,
      );
    });
    expect(persisted).toBe(0);
    aliceQ.close();

    // Part B: Browser-only guest in party_account_members with expired guest_expires_at_ms
    // MUST be evicted on send even when orgs.policy_version is UNCHANGED and last_org_check_ms is fresh!
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec("UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1", Date.now());
      state.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted, guest_expires_at_ms)
         VALUES (?, 'd1out_guest', 0, 1, 0, ?, 1, ?)`,
        guestAcct,
        nowMs - 60_000,
        Date.now() + 60_000, // temporarily unexpired so ticket upgrade succeeds
      );
    });
    const gTicket = await partyStub.mintBrowserWsTicket({
      accountId: guestAcct,
      portalSessionHashHex: "d".repeat(64),
      nowMs: Date.now(),
    });
    expect(gTicket.ok).toBe(true);
    if (!gTicket.ok) throw new Error("guest ticket mint failed");
    const gWsResp = await openBrowserMp2Ws({ partyId, rawTicket: gTicket.ticket });
    expect(gWsResp.status).toBe(101);
    const gWs = gWsResp.webSocket!;
    gWs.accept();
    const gQ = makeWsQueue(gWs);
    expect((await gQ.nextJson()).t).toBe("hello");

    // Now expire the browser guest's guest_expires_at_ms WITHOUT bumping orgs.policy_version, keeping last_org_check_ms fresh!
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec("UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1", Date.now());
      state.storage.sql.exec(
        "UPDATE party_account_members SET guest_expires_at_ms = ? WHERE account_id = ?",
        Date.now() - 1000,
        guestAcct,
      );
    });

    gWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "expired-browser-guest-send",
        kind: "chat",
        body_encoding: "utf8",
        body: "expired guest message",
      }),
    );
    const gClose = await gQ.waitClose();
    expect(gClose.code).toBe(4403);
    expect(gClose.reason).toBe("org_policy_evicted");
    expect(await partyStub.isAccountMember(guestAcct)).toBe(false);
  });

  it("8. Temporary CWT expiry evicts without permanent generation ban so renewal succeeds, while true revocation permanently fences", async () => {
    const nowMs = Date.now();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    // Initialize a real AccountDO for Bob with valid Ed25519 keys & an EXPIRED CWT!
    const kpRoot = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const kpDev = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const rootPk = new Uint8Array(
      (await crypto.subtle.exportKey("raw", kpRoot.publicKey)) as ArrayBuffer,
    );
    const devPk = new Uint8Array(
      (await crypto.subtle.exportKey("raw", kpDev.publicKey)) as ArrayBuffer,
    );

    const bobAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(bobAcct)));
    const initRes = await bobAcctStub.initAccount({
      accountId: bobAcct,
      rootPubkey: rootPk,
      handle: "cwt_bob",
      deviceId: bobDev,
      devicePubkey: devPk,
      deviceLabel: "laptop",
      deviceCwt: fakeCwt(80),
      cwtExpiresMs: nowMs - 5000, // EXPIRED CWT!
      nowMs: nowMs - 60_000,
    });
    expect(initRes.ok).toBe(true);

    // AccountDO.isDeviceActive MUST distinguish cwt_expired from revoked!
    const expCheck = await bobAcctStub.isDeviceActive(bobDev, nowMs);
    expect(expCheck.active).toBe(false);
    expect(expCheck.reason).toBe("cwt_expired");
    expect(expCheck.generation).toBe(1);

    // Create PartyDO, admit Bob (deviceGen = 1), connect WS, and register membership in AccountDO
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(81),
      leaderDevicePubkey: fakePubkey(82),
      leaderDeviceCwt: fakeCwt(81),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "CWT Expiry Room",
      mp2Enabled: true,
      leaderHandle: "cwt_alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });
    const join1 = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "cwt_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: rootPk,
      devicePubkey: devPk,
      deviceCwt: fakeCwt(80),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(join1.ok).toBe(true);

    const wsResp1 = await openNativeMp2Ws({
      partyId,
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "cwt_bob",
    });
    expect(wsResp1.status).toBe(101);
    const ws1 = wsResp1.webSocket!;
    ws1.accept();
    const q1 = makeWsQueue(ws1);
    expect((await q1.nextJson()).t).toBe("hello");

    // Schedule due REVALIDATE timer and run real PartyDO alarm()!
    await runInDurableObject(partyStub, async (_inst, state) => {
      state.storage.sql.exec(
        "INSERT INTO timers (due_ms, kind, target_id) VALUES (?, 7, 0)",
        Date.now() - 1000,
      );
      await state.storage.setAlarm(Date.now() - 1000);
    });
    await runDurableObjectAlarm(partyStub);

    // Socket MUST close with 4401 cwt_expired, device removed from party_members,
    // AND party_revoked_device_gens MUST NOT have a permanent fence row for bobDev!
    const close1 = await q1.waitClose();
    expect(close1.code).toBe(4401);
    expect(close1.reason).toBe("cwt_expired");
    expect(await partyStub.isDeviceMember(bobDev)).toBe(false);

    const fenceCountAfterExpiry = await runInDurableObject(partyStub, async (_inst, state) => {
      return Number(
        state.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_revoked_device_gens WHERE device_id = ?", bobDev)
          .toArray()[0]!.c,
      );
    });
    expect(fenceCountAfterExpiry).toBe(0);

    // Renew CWT in AccountDO (preserving generation = 1, just like AccountDO.renewDeviceCwt!)
    await runInDurableObject(bobAcctStub, async (_inst, state) => {
      state.storage.sql.exec(
        "UPDATE devices SET cwt_bytes = ?, cwt_expires_ms = ? WHERE device_id = ?",
        fakeCwt(85),
        nowMs + 86_400_000,
        bobDev,
      );
    });
    const renewedCheck = await bobAcctStub.isDeviceActive(bobDev, nowMs + 1000);
    expect(renewedCheck.active).toBe(true);
    expect(renewedCheck.generation).toBe(1);
    expect(renewedCheck.reason).toBe("ok");

    // After CWT renewal (preserving device_gen = 1!), Bob MUST cleanly rejoin & upgrade WS!
    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs: nowMs + 1000,
    });
    const rejoinAfterRenew = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "cwt_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: rootPk,
      devicePubkey: devPk,
      deviceCwt: fakeCwt(85),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 1000,
    });
    expect(rejoinAfterRenew.ok).toBe(true);

    // Register active party membership in AccountDO, then trigger REAL AccountDO.revokeDevice!
    const regMem = await bobAcctStub.registerPartyMembership({
      deviceId: bobDev,
      partyId,
      partyEpoch: 2,
      visibility: 0,
      nowMs: nowMs + 1000,
    });
    expect(regMem.ok).toBe(true);

    const revRes = await bobAcctStub.revokeDevice(bobDev, nowMs + 2000);
    expect(revRes.ok).toBe(true);
    if (revRes.ok) {
      expect(revRes.evictedParties).toContain(partyId);
    }

    const revCheck = await bobAcctStub.isDeviceActive(bobDev, nowMs + 2000);
    expect(revCheck.active).toBe(false);
    expect(revCheck.reason).toBe("revoked");
    expect(revCheck.generation).toBe(2);

    // True revocation MUST persist permanent fence and block gen <= 2!
    const blockedAfterRevoke = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 2,
      handle: "cwt_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: rootPk,
      devicePubkey: devPk,
      deviceCwt: fakeCwt(86),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs: nowMs + 2500,
    });
    expect(blockedAfterRevoke.ok).toBe(false);
    if (!blockedAfterRevoke.ok) {
      expect(blockedAfterRevoke.status).toBe(403);
      expect(blockedAfterRevoke.error).toBe("device_revoked");
    }
  });

  it("9. Stale admission generation, single-caller joinParty isolation, concurrent roster retry/exhaustion, and duplicate removal idempotency", async () => {
    const nowMs = Date.now();
    const orgId = randomGlobalId();
    const partyId = randomGlobalId();
    const aliceAcct = randomGlobalId();
    const aliceDev = randomGlobalId();
    const bobAcct = randomGlobalId();
    const bobDev = randomGlobalId();
    const carolAcct = randomGlobalId();
    const carolDev = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    await seedAccountRow(aliceAcct, "conc_alice", nowMs);
    await seedAccountRow(bobAcct, "conc_bob", nowMs);
    await seedAccountRow(carolAcct, "conc_carol", nowMs);
    await seedOrg(orgId, `concorg-${orgId % 100000}`, aliceAcct, nowMs, 0);
    await addOrgMember(orgId, bobAcct, 0, nowMs);
    await addOrgMember(orgId, carolAcct, 0, nowMs);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: aliceAcct,
      leaderDeviceId: aliceDev,
      leaderRootPubkey: fakePubkey(90),
      leaderDevicePubkey: fakePubkey(91),
      leaderDeviceCwt: fakeCwt(90),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 2,
      partyName: "Concurrency Room",
      mp2Enabled: true,
      leaderHandle: "conc_alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await registerPartyInD1({
      partyId,
      leaderAccountId: aliceAcct,
      orgId,
      policyVersion: 2,
      nowMs,
    });
    await env.CONTROL_DB.prepare("UPDATE orgs SET policy_version = 2 WHERE org_id = ?")
      .bind(orgId)
      .run();

    // Part A: Stale orgPolicyVersion (1 < room's 2) MUST be rejected 409 org_policy_stale!
    await partyStub.createRoomInvite({
      callerAccountId: aliceAcct,
      targetAccountId: bobAcct,
      ttlSec: 3600,
      nowMs,
    });
    const staleEnter = await partyStub.enterRoomMp2({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      handle: "conc_bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(92),
      devicePubkey: fakePubkey(93),
      deviceCwt: fakeCwt(92),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 1,
      orgAccessAllowed: true,
      orgIsMember: true,
      nowMs,
    });
    expect(staleEnter.ok).toBe(false);
    if (!staleEnter.ok) {
      expect(staleEnter.status).toBe(409);
      expect(staleEnter.error).toBe("org_policy_stale");
    }

    // Part B: Single-caller joinParty with a higher orgPolicyVersion (3 > room's 2) MUST NOT advance party_meta.policy_version!
    const bobValidJoin = await partyStub.joinParty({
      accountId: bobAcct,
      deviceId: bobDev,
      deviceGen: 1,
      rootPubkey: fakePubkey(92),
      devicePubkey: fakePubkey(93),
      deviceCwt: fakeCwt(92),
      endpoint: ep,
      inviteSecretHash: null,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 3,
      orgAccessAllowed: true,
      orgIsMember: true,
      nowMs: nowMs + 10,
    });
    expect(bobValidJoin.ok).toBe(true);
    const scopeAfterJoin = await partyStub.getOrgScope();
    expect(scopeAfterJoin!.policyVersion).toBe(2); // MUST stay 2 until full-roster enforceOrgPolicy!

    // Part C: Concurrent roster mutation during enforceOrgPolicy async D1 reads:
    // Offboard Carol in D1 & bump org policy_version to 3
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare("UPDATE org_members SET status = 1 WHERE org_id = ? AND account_id = ?").bind(
        orgId,
        carolAcct,
      ),
      env.CONTROL_DB.prepare("UPDATE orgs SET policy_version = 3 WHERE org_id = ?").bind(orgId),
    ]);

    // Case C1: 1-time concurrent insert of offboarded Carol into party_join_requests during D1 read ->
    // enforceOrgPolicy MUST retry, evaluate Carol, purge her join request, and return ok: true!
    await runInDurableObject(partyStub, async (inst, state) => {
      const anyInst = inst as unknown as { env: Env; __origPrepare?: D1Database["prepare"] };
      const origPrepare = anyInst.env.CONTROL_DB.prepare.bind(anyInst.env.CONTROL_DB);
      anyInst.__origPrepare = origPrepare;
      let injected = false;
      anyInst.env.CONTROL_DB.prepare = ((sql: string) => {
        const stmt = origPrepare(sql);
        if (!injected && sql.includes("SELECT role, status FROM org_members")) {
          injected = true;
          state.storage.sql.exec(
            `INSERT INTO party_join_requests (account_id, device_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob, requested_at_ms, reserved_until_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
            carolAcct,
            carolDev,
            fakePubkey(94),
            fakePubkey(95),
            fakeCwt(94),
            ep,
            nowMs,
          );
          state.storage.sql.exec("UPDATE party_meta SET roster_rev = roster_rev + 1 WHERE id = 1");
        }
        return stmt;
      }) as typeof origPrepare;
    });

    const retryOk = await partyStub.enforceOrgPolicy(nowMs + 50, 3);
    expect(retryOk.ok).toBe(true);
    expect(retryOk.appliedPolicyGen).toBe(3);

    const carolReqAfterRetry = await runInDurableObject(partyStub, async (inst, state) => {
      const anyInst = inst as unknown as { env: Env; __origPrepare?: D1Database["prepare"] };
      if (anyInst.__origPrepare) {
        anyInst.env.CONTROL_DB.prepare = anyInst.__origPrepare;
        delete anyInst.__origPrepare;
      }
      return Number(
        state.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_join_requests WHERE account_id = ?", carolAcct)
          .toArray()[0]!.c,
      );
    });
    expect(carolReqAfterRetry).toBe(0);

    // Case C2: Persistent concurrent inserts on ALL 3 attempts -> retry exhaustion MUST return ok: false
    // WITHOUT advancing party_meta.policy_version!
    await env.CONTROL_DB.prepare("UPDATE orgs SET policy_version = 4 WHERE org_id = ?")
      .bind(orgId)
      .run();
    await runInDurableObject(partyStub, async (inst, state) => {
      const anyInst = inst as unknown as { env: Env; __origPrepare?: D1Database["prepare"] };
      const origPrepare = anyInst.env.CONTROL_DB.prepare.bind(anyInst.env.CONTROL_DB);
      anyInst.__origPrepare = origPrepare;
      let seq = 0;
      anyInst.env.CONTROL_DB.prepare = ((sql: string) => {
        const stmt = origPrepare(sql);
        if (sql.includes("SELECT status, external_policy, require_force_relays, policy_version FROM orgs")) {
          seq++;
          const freshAcct = randomGlobalId();
          const freshDev = randomGlobalId();
          state.storage.sql.exec(
            `INSERT INTO party_join_requests (account_id, device_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob, requested_at_ms, reserved_until_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
            freshAcct,
            freshDev,
            fakePubkey(100 + seq),
            fakePubkey(110 + seq),
            fakeCwt(100 + seq),
            ep,
            nowMs + seq,
          );
          state.storage.sql.exec("UPDATE party_meta SET roster_rev = roster_rev + 1 WHERE id = 1");
        }
        return stmt;
      }) as typeof origPrepare;
    });

    const exhaustedRes = await partyStub.enforceOrgPolicy(nowMs + 100, 4);
    expect(exhaustedRes.ok).toBe(false);
    expect(exhaustedRes.appliedPolicyGen).toBe(3); // MUST NOT advance to 4 when unevaluated accounts remain!

    // Restore D1 prepare & clean injected synthetic requests
    await runInDurableObject(partyStub, async (inst, state) => {
      const anyInst = inst as unknown as { env: Env; __origPrepare?: D1Database["prepare"] };
      if (anyInst.__origPrepare) {
        anyInst.env.CONTROL_DB.prepare = anyInst.__origPrepare;
        delete anyInst.__origPrepare;
      }
      state.storage.sql.exec("DELETE FROM party_join_requests");
    });

    // Part D: Concurrent duplicate offboardOrgMember produces ZERO duplicate side effects!
    const pvBefore = Number(
      (await env.CONTROL_DB.prepare("SELECT policy_version FROM orgs WHERE org_id = ?").bind(orgId).first())!
        .policy_version,
    );
    const auditBefore = Number(
      (await env.CONTROL_DB.prepare("SELECT COUNT(*) AS c FROM org_audit_log WHERE org_id = ?").bind(orgId).first())!.c,
    );
    const enfBefore = Number(
      (
        await env.CONTROL_DB.prepare("SELECT COUNT(*) AS c FROM org_policy_enforcements WHERE org_id = ?")
          .bind(orgId)
          .first()
      )!.c,
    );

    const [dup1, dup2] = await Promise.all([
      offboardOrgMember(env, {
        orgId,
        actorAccountId: aliceAcct,
        isRootOrOwnerTrusted: true,
        targetAccountId: bobAcct,
        nowMs: nowMs + 200,
      }),
      offboardOrgMember(env, {
        orgId,
        actorAccountId: aliceAcct,
        isRootOrOwnerTrusted: true,
        targetAccountId: bobAcct,
        nowMs: nowMs + 200,
      }),
    ]);
    expect([dup1.ok, dup2.ok].filter(Boolean).length).toBe(1);

    const pvAfter = Number(
      (await env.CONTROL_DB.prepare("SELECT policy_version FROM orgs WHERE org_id = ?").bind(orgId).first())!
        .policy_version,
    );
    const auditAfter = Number(
      (await env.CONTROL_DB.prepare("SELECT COUNT(*) AS c FROM org_audit_log WHERE org_id = ?").bind(orgId).first())!.c,
    );
    const enfAfter = Number(
      (
        await env.CONTROL_DB.prepare("SELECT COUNT(*) AS c FROM org_policy_enforcements WHERE org_id = ?")
          .bind(orgId)
          .first()
      )!.c,
    );
    expect(pvAfter).toBe(pvBefore + 1);
    expect(auditAfter).toBe(auditBefore + 1);
    expect(enfAfter).toBe(enfBefore + 1);
  });
});

import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { bytesToBase64, bytesToBase64Url } from "../src/binary";
import { generateCloudEd25519Keypair } from "../src/cloud_crypto";
import { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import type { Env } from "../src/types";

const AUTHORITY = "api.multiplayer.tech";

let ipSeq = 10;
function nextIp(): string {
  return `203.0.113.${(ipSeq++ % 200) + 10}`;
}

function makePortalEnv(): PortalEnv {
  const fullEnv: Env = {
    ...env,
    ROOM_HANDOFF_SECRET: "test-room-handoff-secret-0123456789abcdef0123456789abcdef",
  };
  const rpc = new PortalRpc(
    { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext,
    fullEnv,
  );
  return {
    PORTAL_RPC: rpc,
    ALLOWED_PORTAL_HOST: "multiplayer.tech",
    API_BASE_URL: `https://${AUTHORITY}`,
    ROOM_HANDOFF_SECRET: "test-room-handoff-secret-0123456789abcdef0123456789abcdef",
  };
}

async function createSignedInCloudAccount(
  portalEnv: PortalEnv,
  handle: string,
  ip: string,
): Promise<{
  accountId: number;
  sessionCookie: string;
  csrfToken: string;
}> {
  const nowMs = Date.now();
  const accountId = Math.floor(1_000_000 + Math.random() * 8_000_000);
  const rootKp = await generateCloudEd25519Keypair();
  const devKp = await generateCloudEd25519Keypair();
  const rootPub = rootKp.publicKey;
  const rootSeed = rootKp.seed32;
  const devPub = devKp.publicKey;

  await env.CONTROL_DB.prepare(
    `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
     VALUES (?, ?, ?, ?, 0, ?, ?)`,
  )
    .bind(accountId, handle, handle.toLowerCase(), rootPub, nowMs, nowMs)
    .run();

  const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
  const created = await acctStub.initCloudAccount({
    accountId,
    handle,
    rootPubkey: rootPub,
    rootSeed32: rootSeed,
    devicePubkey: devPub,
    deviceLabel: "Web Session",
    clientKind: "web",
    nowMs,
  });
  if (!created.ok) throw new Error(`initCloudAccount failed: ${created.error}`);

  const rawTokenBytes = new Uint8Array(32);
  crypto.getRandomValues(rawTokenBytes);
  const rawToken = bytesToBase64Url(rawTokenBytes);
  const hashPrefix = new TextEncoder().encode("mpwebsess1:");
  const hashInput = new Uint8Array(hashPrefix.byteLength + rawTokenBytes.byteLength);
  hashInput.set(hashPrefix, 0);
  hashInput.set(rawTokenBytes, hashPrefix.byteLength);
  const tokenHash = new Uint8Array(await crypto.subtle.digest("SHA-256", hashInput));
  const sessRes = await acctStub.createCloudWebSession({
    approvedDeviceId: created.deviceId,
    approvedCwtExpiresMs: nowMs + 7 * 24 * 60 * 60 * 1000,
    tokenHash,
    requesterCountry: "US",
    requesterClient: "vitest",
  });
  if (!sessRes.ok) throw new Error(`createCloudWebSession failed: ${sessRes.error}`);

  const sessionCookie = `${accountId}.${rawToken}`;
  const getRes = await handlePortalFetch(
    new Request("https://multiplayer.tech/account/api/parties", {
      headers: { cookie: `__Host-mp_session=${sessionCookie}`, "cf-connecting-ip": ip },
    }),
    portalEnv,
  );
  if (getRes.status !== 200) {
    throw new Error(`GET /account/api/parties failed: ${getRes.status} ${await getRes.text()}`);
  }
  const getJson = (await getRes.json()) as { csrf_token: string };
  return { accountId, sessionCookie, csrfToken: getJson.csrf_token };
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
        party_id          INTEGER PRIMARY KEY,
        leader_account_id INTEGER NOT NULL,
        state             INTEGER NOT NULL DEFAULT 0,
        created_at_ms     INTEGER NOT NULL,
        disbanded_at_ms   INTEGER,
        org_id            INTEGER,
        group_id          INTEGER,
        policy_version    INTEGER NOT NULL DEFAULT 0,
        e2ee_mode         INTEGER NOT NULL DEFAULT 0
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS room_directory (
        party_id           INTEGER PRIMARY KEY,
        room_code          TEXT UNIQUE,
        leader_account_id  INTEGER NOT NULL,
        leader_handle_norm TEXT NOT NULL,
        party_name         TEXT NOT NULL,
        visibility         INTEGER NOT NULL DEFAULT 0,
        mp2_enabled        INTEGER NOT NULL DEFAULT 1,
        state              INTEGER NOT NULL DEFAULT 0,
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS party_create_idempotency (
        op_hash       BLOB PRIMARY KEY,
        account_id    INTEGER NOT NULL,
        party_id      INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invite_quotas (
        account_id    INTEGER PRIMARY KEY,
        max_total     INTEGER NOT NULL DEFAULT 0,
        max_active    INTEGER NOT NULL DEFAULT 2,
        updated_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invites (
        invite_id         INTEGER PRIMARY KEY,
        issuer_account_id INTEGER,
        waitlist_id       INTEGER,
        secret_hash       BLOB NOT NULL UNIQUE,
        max_uses          INTEGER NOT NULL DEFAULT 1,
        use_count         INTEGER NOT NULL DEFAULT 0,
        expires_at_ms     INTEGER NOT NULL,
        revoked_at_ms     INTEGER,
        created_at_ms     INTEGER NOT NULL,
        invite_kind       INTEGER NOT NULL DEFAULT 0,
        mint_nonce_hash   BLOB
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
      CREATE TABLE IF NOT EXISTS orgs (
        org_id               INTEGER PRIMARY KEY,
        slug                 TEXT NOT NULL UNIQUE,
        display_name         TEXT NOT NULL,
        external_policy      INTEGER NOT NULL DEFAULT 0,
        require_force_relays INTEGER NOT NULL DEFAULT 0,
        max_seats            INTEGER NOT NULL DEFAULT 10,
        policy_version       INTEGER NOT NULL DEFAULT 1,
        status               INTEGER NOT NULL DEFAULT 0,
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
        PRIMARY KEY (org_id, account_id)
      )`),
  ]);
});

describe("Party Management JSON API & Solo (2) + Multi (4) Quotas", () => {
  it("enforces max 2 solo + max 4 multi parties, solo isolation, rename/convert, invites, and open handoff", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextIp();
    const alice = await createSignedInCloudAccount(portalEnv, "pm_alice", ip);
    const bob = await createSignedInCloudAccount(portalEnv, "pm_bob", ip);

    const postApi = (
      user: { sessionCookie: string; csrfToken: string },
      path: string,
      body: Record<string, unknown>,
      overrideCsrf?: string,
    ) =>
      handlePortalFetch(
        new Request(`https://multiplayer.tech${path}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: "https://multiplayer.tech",
            "sec-fetch-site": "same-origin",
            cookie: `__Host-mp_session=${user.sessionCookie}`,
            "x-mp-csrf": overrideCsrf ?? user.csrfToken,
            "cf-connecting-ip": ip,
          },
          body: JSON.stringify(body),
        }),
        portalEnv,
      );

    // 1. CSRF check fails closed
    const badCsrf = await postApi(alice, "/account/api/parties/create", { kind: "solo" }, "0".repeat(64));
    expect(badCsrf.status).toBe(403);
    expect((await badCsrf.json() as { error: string }).error).toBe("invalid_csrf");

    // 2. GET /account/api/parties returns quotas 0/2 solo, 0/4 multi, 0/6 total + valid CSRF token
    const list0 = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties", {
        headers: { cookie: `__Host-mp_session=${alice.sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(list0.status).toBe(200);
    const list0Json = (await list0.json()) as {
      ok: boolean;
      csrf_token: string;
      quotas: { solo: { used: number; max: number }; multi: { used: number; max: number }; total: { used: number; max: number } };
      parties: unknown[];
    };
    expect(list0Json.ok).toBe(true);
    expect(list0Json.csrf_token).toBe(alice.csrfToken);
    expect(list0Json.quotas.solo).toMatchObject({ used: 0, max: 2 });
    expect(list0Json.quotas.multi).toMatchObject({ used: 0, max: 4 });
    expect(list0Json.quotas.total).toMatchObject({ used: 0, max: 6 });

    // 3. Create 2 solo parties -> both succeed; 3rd fails with 409 solo_party_limit_reached!
    const solo1Resp = await postApi(alice, "/account/api/parties/create", {
      kind: "solo",
      name: "Fleet Alpha",
      e2ee_mode: 1,
    });
    expect(solo1Resp.status).toBe(200);
    const solo1 = (await solo1Resp.json()) as {
      party_id: number;
      kind: string;
      name: string;
      e2ee_mode: number;
      room_url: string;
      quotas: { solo: { used: number; max: number } };
    };
    expect(solo1.kind).toBe("solo");
    expect(solo1.name).toBe("Fleet Alpha");
    expect(solo1.e2ee_mode).toBe(1);
    expect(solo1.room_url).toMatch(/^https:\/\/room\.multiplayer\.tech\/p\/\d+#handoff=/);
    expect(solo1.quotas.solo.used).toBe(1);

    const solo2Resp = await postApi(alice, "/account/api/parties/create", {
      kind: "solo",
      name: "Fleet Beta",
      e2ee_mode: 0,
    });
    expect(solo2Resp.status).toBe(200);
    const solo2 = (await solo2Resp.json()) as { party_id: number; kind: string; room_url: string };
    expect(solo2.kind).toBe("solo");
    expect(solo2.room_url).toBe(`/p/${solo2.party_id}`);

    const solo3Resp = await postApi(alice, "/account/api/parties/create", { kind: "solo" });
    expect(solo3Resp.status).toBe(409);
    expect((await solo3Resp.json() as { error: string }).error).toBe("solo_party_limit_reached");

    // 4. While 2/2 solo slots are full, Alice can STILL create 4 multi parties! 5th fails with 409 multi_party_limit_reached!
    const multiIds: number[] = [];
    for (let i = 1; i <= 4; i++) {
      const mResp = await postApi(alice, "/account/api/parties/create", {
        kind: "multi",
        name: `Crew ${i}`,
        e2ee_mode: i === 1 ? 0 : 1,
      });
      expect(mResp.status).toBe(200);
      const mJson = (await mResp.json()) as { party_id: number; kind: string };
      expect(mJson.kind).toBe("multi");
      multiIds.push(mJson.party_id);
    }
    const multi5Resp = await postApi(alice, "/account/api/parties/create", { kind: "multi" });
    expect(multi5Resp.status).toBe(409);
    expect((await multi5Resp.json() as { error: string }).error).toBe("multi_party_limit_reached");

    // 5. Inviting into a solo party while 4/4 multi slots are already full fails cleanly with 409 multi_party_limit_reached!
    const soloInvQuotaBlocked = await postApi(alice, "/account/api/parties/invite", { party_id: solo1.party_id });
    expect(soloInvQuotaBlocked.status).toBe(409);
    expect((await soloInvQuotaBlocked.json() as { error: string }).error).toBe("multi_party_limit_reached");

    // 6. GET /account/api/parties shows all 6 active parties (2 solo + 4 multi)
    const list6 = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties", {
        headers: { cookie: `__Host-mp_session=${alice.sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(list6.status).toBe(200);
    const list6Json = (await list6.json()) as {
      quotas: {
        solo: { used: number; max: number; remaining: number };
        multi: { used: number; max: number; remaining: number };
        led: { used: number; max: number; remaining: number };
        total: { used: number; max: number; remaining: number };
      };
      parties: Array<{ party_id: number; name: string; kind: string }>;
    };
    expect(list6Json.parties.length).toBe(6);
    expect(list6Json.quotas.solo).toEqual({ used: 2, max: 2, remaining: 0 });
    expect(list6Json.quotas.multi).toEqual({ used: 4, max: 4, remaining: 0 });
    expect(list6Json.quotas.led).toEqual({ used: 6, max: 6, remaining: 0 });
    expect(list6Json.quotas.total).toEqual({ used: 6, max: 6, remaining: 0 });

    // 6b. /account/ draws the same state as a parties card: quotas, a block per party, and the
    // host's controls, which stay hidden until /account/passkey.js shows them.
    const accountPage = async () =>
      (
        await handlePortalFetch(
          new Request("https://multiplayer.tech/account/", {
            headers: { cookie: `__Host-mp_session=${alice.sessionCookie}`, "cf-connecting-ip": ip },
          }),
          portalEnv,
        )
      ).text();
    const dash6 = await accountPage();
    expect(dash6).toContain(`id="mp-parties" aria-labelledby="parties-heading" data-csrf="${alice.csrfToken}"`);
    expect(dash6).toContain('<h2 id="parties-heading">Parties (6)</h2>');
    expect(dash6).toContain('<strong data-party-quota="solo">2 of 2</strong>');
    expect(dash6).toContain('<strong data-party-quota="multi">4 of 4</strong>');
    expect(dash6).toContain('<h3 class="party-name">Fleet Alpha</h3>');
    expect(dash6).toContain('<span class="pill" data-party-kind>solo</span>');
    expect(dash6).toContain('<span class="pill pill-burner" data-party-kind>multiplayer</span>');
    expect(dash6).toContain('<span class="pill pill-live">end-to-end encrypted</span>');
    expect(dash6).toContain(`<li class="party-item" data-party-id="${solo1.party_id}">`);
    expect(dash6).toContain("Private, joined by invite, relay allowed.");
    expect(dash6).toContain(`<a class="primary small" href="/p/${solo1.party_id}">Open</a>`);
    expect(dash6).toContain('data-party-action="create" data-party-js hidden');
    expect(dash6).toContain('data-party-action="kind" data-kind="multi"');
    expect(dash6).toContain('data-party-action="kind" data-kind="solo"');
    // A browser cannot redeem a portal-minted link for an end-to-end encrypted party (the
    // server answers e2ee_device_id_required), so the link button is offered only on the two
    // server-hosted parties here; inviting by handle is offered on all six.
    const partyBlock = (html: string, id: number) => {
      const from = html.indexOf(`<li class="party-item" data-party-id="${id}">`);
      const next = html.indexOf('<li class="party-item"', from + 1);
      return html.slice(from, next === -1 ? html.indexOf("</section>", from) : next);
    };
    expect(partyBlock(dash6, solo1.party_id)).toContain("end-to-end encrypted</span>");
    expect(partyBlock(dash6, solo1.party_id)).not.toContain('data-party-action="invite-link"');
    expect(partyBlock(dash6, solo2.party_id)).toContain("not end-to-end encrypted</span>");
    expect(partyBlock(dash6, solo2.party_id)).toContain('data-party-action="invite-link"');
    expect(dash6.match(/data-party-action="invite-link"/g)?.length).toBe(2);
    expect(dash6.match(/data-party-action="invite"/g)?.length).toBe(6);
    expect(dash6).toContain('data-party-action="invite"');
    // Nothing the script must reveal is visible without it.
    for (const m of dash6.matchAll(/<[^>]*data-party-js[^>]*>/g)) expect(m[0]).toContain(" hidden");
    const portalJs = await (
      await handlePortalFetch(new Request("https://multiplayer.tech/account/passkey.js"), portalEnv)
    ).text();
    expect(portalJs).toContain('"/account/api/parties/" + path');
    expect(portalJs).toContain("solo_party_limit_reached");
    expect(portalJs).toContain("multi_has_other_members");
    expect(portalJs).toContain("target_banned");
    expect(portalJs).toContain("invalid_handle");
    expect(() => new Function(portalJs)).not.toThrow();
    expect(portalJs).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML|document\.write/);

    // 7. Converting solo2 -> multi fails while 4/4 multi slots are full; after disbanding 1 multi, inviting on solo2 AUTO-PROMOTES solo2 -> multi!
    const convBlocked = await postApi(alice, "/account/api/parties/update", {
      party_id: solo2.party_id,
      kind: "multi",
    });
    expect(convBlocked.status).toBe(409);
    expect((await convBlocked.json() as { error: string }).error).toBe("multi_party_limit_reached");

    const disbandResp = await postApi(alice, "/account/api/parties/disband", { party_id: multiIds[3]! });
    expect(disbandResp.status).toBe(200);
    const disbandJson = (await disbandResp.json()) as { ok: boolean; action: string; quotas: { multi: { used: number } } };
    expect(disbandJson.ok).toBe(true);
    expect(disbandJson.action).toBe("disbanded");
    expect(disbandJson.quotas.multi.used).toBe(3);

    const soloAutoPromoteInv = await postApi(alice, "/account/api/parties/invite", {
      party_id: solo2.party_id,
      handle: "@pm_bob",
    });
    expect(soloAutoPromoteInv.status).toBe(200);
    const soloAutoJson = (await soloAutoPromoteInv.json()) as {
      ok: boolean;
      mode: string;
      promoted_to_multi: boolean;
      kind: string;
      invited_handle: string;
      quotas: { solo: { used: number }; multi: { used: number } };
    };
    expect(soloAutoJson.ok).toBe(true);
    expect(soloAutoJson.mode).toBe("direct");
    expect(soloAutoJson.promoted_to_multi).toBe(true);
    expect(soloAutoJson.kind).toBe("multi");
    expect(soloAutoJson.invited_handle).toBe("pm_bob");
    expect(soloAutoJson.quotas.solo.used).toBe(1);
    expect(soloAutoJson.quotas.multi.used).toBe(4);

    // Rename solo2 after promotion works cleanly
    const renameOk = await postApi(alice, "/account/api/parties/update", {
      party_id: solo2.party_id,
      name: "Fleet Beta (Opened)",
    });
    expect(renameOk.status).toBe(200);
    const renameOkJson = (await renameOk.json()) as { ok: boolean; name: string; kind: string };
    expect(renameOkJson.name).toBe("Fleet Beta (Opened)");
    expect(renameOkJson.kind).toBe("multi");

    // 8. Invite link mint & revoke + direct @handle invite on a multi party
    const invLinkResp = await postApi(alice, "/account/api/parties/invite", {
      party_id: multiIds[0]!,
      max_uses: 2,
    });
    expect(invLinkResp.status).toBe(200);
    const invLink = (await invLinkResp.json()) as { mode: string; party_invite_id: number; short_invite_url: string };
    expect(invLink.mode).toBe("link");
    expect(invLink.short_invite_url).toContain(`clank.party/i/${multiIds[0]}#`);

    const revokeResp = await postApi(alice, "/account/api/parties/invites/revoke", {
      party_id: multiIds[0]!,
      invite_id: invLink.party_invite_id,
    });
    expect(revokeResp.status).toBe(200);

    const directInvResp = await postApi(alice, "/account/api/parties/invite", {
      party_id: multiIds[0]!,
      handle: "@pm_bob",
    });
    expect(directInvResp.status).toBe(200);
    const directInv = (await directInvResp.json()) as { mode: string; invited_handle: string };
    expect(directInv.mode).toBe("direct");
    expect(directInv.invited_handle).toBe("pm_bob");

    // 8b. The host sees the open invite on /account/, with a control to revoke it.
    const dash8 = await accountPage();
    expect(dash8).toMatch(
      /Invite <code>#\d+<\/code> for <strong>@pm_bob<\/strong>, used 0 of 1, expires <code>[^<]+<\/code><\/span> <button class="secondary small" type="button" data-party-action="revoke" data-invite-id="\d+" data-party-js hidden>Revoke<\/button>/,
    );
    expect(dash8).toContain('<h3 class="party-name">Fleet Beta (Opened)</h3>');

    // 9. POST /account/api/parties/open mints E2EE handoff URL for solo1
    const openResp = await postApi(alice, "/account/api/parties/open", { party_id: solo1.party_id });
    expect(openResp.status).toBe(200);
    const openJson = (await openResp.json()) as { ok: boolean; e2ee_mode: number; room_url: string };
    expect(openJson.e2ee_mode).toBe(1);
    expect(openJson.room_url).toMatch(/^https:\/\/room\.multiplayer\.tech\/p\/\d+#handoff=/);

    // 10. Bob cannot join Alice's solo1 party (403 solo_party_self_only)
    const pStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(solo1.party_id)));
    const bobAdmit = await pStub.admitAccountViaInvite({
      accountId: bob.accountId,
      handle: "pm_bob",
      inviteSecretHash: null,
      isBrowser: true,
      nowMs: Date.now(),
    });
    expect(bobAdmit.ok).toBe(false);
    if (!bobAdmit.ok) {
      expect(bobAdmit.status).toBe(403);
      expect(bobAdmit.error).toBe("solo_party_self_only");
    }

    // Keep bytesToBase64 imported cleanly if needed later
    expect(bytesToBase64(new Uint8Array([1]))).toBeTruthy();
  });

  it("defaults browser-created parties (/account/api/parties/create and /p/create) to e2ee_mode=0 with live /p/<id> + browser WS ticket", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextIp();
    const host = await createSignedInCloudAccount(portalEnv, "pm_browser_tls", ip);

    // 1. POST /account/api/parties/create without e2ee_mode defaults to e2ee_mode=0 and open_url === room_url
    const createResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${host.sessionCookie}`,
          "x-mp-csrf": host.csrfToken,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ kind: "multi", name: "Launch Party" }),
      }),
      portalEnv,
    );
    expect(createResp.status).toBe(200);
    const created = (await createResp.json()) as {
      ok: boolean;
      party_id: number;
      e2ee_mode: number;
      open_url: string;
      room_url: string;
    };
    expect(created.ok).toBe(true);
    expect(created.e2ee_mode).toBe(0);
    expect(created.open_url).toBe(`/p/${created.party_id}`);
    expect(created.room_url).toBe(`/p/${created.party_id}`);

    // 2. GET /p/<id> serves the signed-in server-hosted room page (200, not a 302 to room.multiplayer.tech)
    const roomPageResp = await handlePortalFetch(
      new Request(`https://multiplayer.tech/p/${created.party_id}`, {
        headers: { cookie: `__Host-mp_session=${host.sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(roomPageResp.status).toBe(200);
    const roomHtml = await roomPageResp.text();
    expect(roomHtml).toContain("Launch Party");

    // 3. Minting a browser WS ticket via POST /p/ticket succeeds for the newly created room!
    const csrfMatch =
      roomHtml.match(/csrfTicket\s*=\s*"([^"]+)"/) ??
      roomHtml.match(/"csrfTicket"\s*:\s*"([^"]+)"/) ??
      roomHtml.match(/data-ticket-csrf="([^"]+)"/) ??
      roomHtml.match(/ticketCsrf\s*[:=]\s*"([^"]+)"/);
    expect(csrfMatch).not.toBeNull();
    const ticketResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/ticket", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${host.sessionCookie}`,
          "x-mp-csrf": csrfMatch![1]!,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ party_id: created.party_id }),
      }),
      portalEnv,
    );
    expect(ticketResp.status).toBe(200);
    const ticketJson = (await ticketResp.json()) as { ok: boolean; ws_ticket: string };
    expect(ticketJson.ok).toBe(true);
    expect(ticketJson.ws_ticket.length).toBeGreaterThan(16);

    // 4. POST /p/create without e2ee_mode also defaults to e2ee_mode=0 and returns a live ws_ticket
    const dashResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        headers: { cookie: `__Host-mp_session=${host.sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    const dashHtml = await dashResp.text();
    const pCreateCsrf = dashHtml.match(/id="mp-start-party-btn"[^>]*data-csrf="([^"]+)"/)?.[1];
    expect(pCreateCsrf).toBeTruthy();

    const pCreateResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${host.sessionCookie}`,
          "x-mp-csrf": pCreateCsrf!,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ name: "Quick Start Party" }),
      }),
      portalEnv,
    );
    expect(pCreateResp.status).toBe(200);
    const pCreated = (await pCreateResp.json()) as {
      ok: boolean;
      party_id: number;
      e2ee_mode: number;
      room_url: string;
      ws_ticket?: string;
    };
    expect(pCreated.ok).toBe(true);
    expect(pCreated.e2ee_mode).toBe(0);
    expect(pCreated.room_url).toBe(`/p/${pCreated.party_id}`);
    expect(typeof pCreated.ws_ticket).toBe("string");
  });

  it("self-heals stale ghost memberships in getSessionSnapshot so quotas, parties, and active_party_ids never disagree", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextIp();
    const ghostUser = await createSignedInCloudAccount(portalEnv, "pm_ghost_heal", ip);
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(ghostUser.accountId)));

    // Create and disband a real party, then simulate a pre-existing ghost row in AccountDO.active_party_memberships
    const createResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${ghostUser.sessionCookie}`,
          "x-mp-csrf": ghostUser.csrfToken,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ kind: "multi", name: "Soon Disbanded", e2ee_mode: 0 }),
      }),
      portalEnv,
    );
    const { party_id: deadPartyId } = (await createResp.json()) as { party_id: number };
    const disbandResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties/disband", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${ghostUser.sessionCookie}`,
          "x-mp-csrf": ghostUser.csrfToken,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ party_id: deadPartyId }),
      }),
      portalEnv,
    );
    expect(disbandResp.status).toBe(200);

    // Inject a ghost row for the already-disbanded party (simulating legacy stranded row)
    await acctStub.commitBrowserPartyMembership({
      opId: `ghost:${deadPartyId}`,
      partyId: deadPartyId,
      partyEpoch: 1,
      partyKind: 0,
      nowMs: Date.now() - 60_000,
    });
    expect((await acctStub.getPartyQuotas()).multi.used).toBe(1);

    // Loading GET /account/api/parties MUST reconcile and prune the ghost row!
    const apiResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties", {
        headers: { cookie: `__Host-mp_session=${ghostUser.sessionCookie}`, "cf-connecting-ip": ip },
      }),
      portalEnv,
    );
    expect(apiResp.status).toBe(200);
    const apiJson = (await apiResp.json()) as {
      parties: unknown[];
      quotas: { multi: { used: number }; total: { used: number } };
    };
    expect(apiJson.parties).toHaveLength(0);
    expect(apiJson.quotas.multi.used).toBe(0);
    expect(apiJson.quotas.total.used).toBe(0);

    // Verify AccountDO storage itself was healed AND /account/ does not leak "Open your party"
    expect((await acctStub.getPartyQuotas()).total.used).toBe(0);
    const dashHtml = await (
      await handlePortalFetch(
        new Request("https://multiplayer.tech/account/", {
          headers: { cookie: `__Host-mp_session=${ghostUser.sessionCookie}`, "cf-connecting-ip": ip },
        }),
        portalEnv,
      )
    ).text();
    expect(dashHtml).toContain('<strong data-party-quota="multi">0 of 4</strong>');
    expect(dashHtml).not.toContain(`href="/p/${deadPartyId}"`);
  });

  it("enqueues AccountDO membership removal when enterRoomMp2 prunes stale web devices and when kickMember evicts browser members", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextIp();
    const alice = await createSignedInCloudAccount(portalEnv, "pm_prune_alice", ip);
    const bob = await createSignedInCloudAccount(portalEnv, "pm_prune_bob", ip);
    const aliceAcct = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(alice.accountId)));
    const bobAcct = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(bob.accountId)));
    const nowMs = Date.now();

    const mkDev = async (stub: typeof aliceAcct, label: string, clientKind: "outpost" | "web") => {
      const kp = await generateCloudEd25519Keypair();
      const res = await stub.enrollCloudDevice({
        devicePubkey: kp.publicKey,
        deviceLabel: label,
        clientKind,
        nowMs,
      });
      if (!res.ok) throw new Error(`enroll failed: ${res.error}`);
      const info = await stub.getDeviceForRoom(res.deviceId, nowMs);
      if (!info.ok) throw new Error(`getDeviceForRoom failed: ${info.error}`);
      return { deviceId: res.deviceId, info };
    };
    const dLeader = await mkDev(aliceAcct, "laptop", "outpost");
    const dWeb1 = await mkDev(aliceAcct, "web1", "web");
    const dWeb2 = await mkDev(aliceAcct, "web2", "web");
    const dBob = await mkDev(bobAcct, "bob-laptop", "outpost");

    const partyId = Math.floor(10_000_000 + Math.random() * 80_000_000);
    await env.CONTROL_DB.prepare(
      `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
       VALUES (?, ?, 0, ?, NULL, NULL, NULL, 0, 0)`,
    )
      .bind(partyId, alice.accountId, nowMs)
      .run();
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const created = await partyStub.createParty({
      partyId,
      leaderAccountId: alice.accountId,
      leaderDeviceId: dLeader.deviceId,
      leaderDeviceGen: dLeader.info.deviceGen,
      leaderRootPubkey: dLeader.info.rootPubkey,
      leaderDevicePubkey: dLeader.info.devicePubkey,
      leaderDeviceCwt: dLeader.info.deviceCwt,
      leaderEndpoint: new Uint8Array([1, 0, 0, 0]),
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      roomCode: "",
      partyName: "Prune & Kick Test",
      partyKind: 0,
      mp2Enabled: true,
      e2eeMode: 0,
      leaderHandle: "pm_prune_alice",
      leaderClient: "outpost",
      leaderAgentName: "",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await aliceAcct.registerPartyMembership({
      deviceId: dLeader.deviceId,
      partyId,
      partyEpoch: 1,
      visibility: 0,
      partyKind: 0,
      nowMs,
    });

    // Alice enters with web device 1, registers membership, then enters with web device 2 (which prunes disconnected web1!)
    const enter1 = await partyStub.enterRoomMp2({
      accountId: alice.accountId,
      deviceId: dWeb1.deviceId,
      deviceGen: dWeb1.info.deviceGen,
      handle: "pm_prune_alice",
      client: "web",
      agentName: "",
      rootPubkey: dWeb1.info.rootPubkey,
      devicePubkey: dWeb1.info.devicePubkey,
      deviceCwt: dWeb1.info.deviceCwt,
      endpoint: new Uint8Array([1, 0, 0, 0]),
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: false,
      blockedByLeader: false,
      nowMs,
    });
    expect(enter1.ok).toBe(true);
    await aliceAcct.registerPartyMembership({
      deviceId: dWeb1.deviceId,
      partyId,
      partyEpoch: 2,
      visibility: 0,
      partyKind: 0,
      nowMs,
    });

    const enter2 = await partyStub.enterRoomMp2({
      accountId: alice.accountId,
      deviceId: dWeb2.deviceId,
      deviceGen: dWeb2.info.deviceGen,
      handle: "pm_prune_alice",
      client: "web",
      agentName: "",
      rootPubkey: dWeb2.info.rootPubkey,
      devicePubkey: dWeb2.info.devicePubkey,
      deviceCwt: dWeb2.info.deviceCwt,
      endpoint: new Uint8Array([1, 0, 0, 0]),
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: false,
      blockedByLeader: false,
      nowMs: nowMs + 1000,
    });
    expect(enter2.ok).toBe(true);
    await aliceAcct.registerPartyMembership({
      deviceId: dWeb2.deviceId,
      partyId,
      partyEpoch: 3,
      visibility: 0,
      partyKind: 0,
      nowMs: nowMs + 1000,
    });

    // Bob joins via browser (device_id = 0) AND via native device, then Alice kicks Bob via kickMember!
    const bobInv = await partyStub.createInvite({
      callerAccountId: alice.accountId,
      callerDeviceId: dLeader.deviceId,
      targetAccountId: bob.accountId,
      maxUses: 1,
      ttlSec: 3600,
      nowMs: nowMs + 1100,
    });
    expect(bobInv.ok).toBe(true);
    const bobBrowserAdmit = await partyStub.admitAccountViaInvite({
      accountId: bob.accountId,
      handle: "pm_prune_bob",
      inviteSecretHash: null,
      isBrowser: true,
      nowMs: nowMs + 1200,
    });
    expect(bobBrowserAdmit.ok).toBe(true);
    await bobAcct.commitBrowserPartyMembership({
      opId: `bjoin:${partyId}`,
      partyId,
      partyEpoch: bobBrowserAdmit.ok ? bobBrowserAdmit.partyEpoch : 3,
      partyKind: 0,
      nowMs: nowMs + 1200,
    });
    const bobDevEnter = await partyStub.enterRoomMp2({
      accountId: bob.accountId,
      deviceId: dBob.deviceId,
      deviceGen: dBob.info.deviceGen,
      handle: "pm_prune_bob",
      client: "outpost",
      agentName: "",
      rootPubkey: dBob.info.rootPubkey,
      devicePubkey: dBob.info.devicePubkey,
      deviceCwt: dBob.info.deviceCwt,
      endpoint: new Uint8Array([1, 0, 0, 0]),
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: false,
      blockedByLeader: false,
      nowMs: nowMs + 1300,
    });
    expect(bobDevEnter.ok).toBe(true);
    await bobAcct.registerPartyMembership({
      deviceId: dBob.deviceId,
      partyId,
      partyEpoch: bobDevEnter.ok ? bobDevEnter.partyEpoch : 4,
      visibility: 0,
      partyKind: 0,
      nowMs: nowMs + 1300,
    });

    const curEpoch = bobDevEnter.ok ? bobDevEnter.partyEpoch : 4;
    const kickRes = await partyStub.kickMember({
      callerAccountId: alice.accountId,
      callerDeviceId: dLeader.deviceId,
      targetAccountId: bob.accountId,
      expectedPartyEpoch: curEpoch,
      nowMs: nowMs + 1400,
    });
    expect(kickRes.ok).toBe(true);
    // Bob's browser (device_id = 0) AND native device memberships MUST BOTH be gone from AccountDO!
    expect((await bobAcct.getPartyQuotas()).total.used).toBe(0);
    expect(await bobAcct.listActivePartyIds()).toEqual([]);

    // Disbanding the party MUST leave Alice with 0 active parties (pruned dWeb1 must NOT be stranded!)
    const disbandRes = await partyStub.disbandPartyForLeaderAccount(alice.accountId, nowMs + 1500);
    expect(disbandRes.ok).toBe(true);
    expect((await aliceAcct.getPartyQuotas()).total.used).toBe(0);
    expect(await aliceAcct.listActivePartyIds()).toEqual([]);
  });

  it("claims leader_device_id when the leader's first real device enters a browser-created e2ee_mode=1 party", async () => {
    const portalEnv = makePortalEnv();
    const ip = nextIp();
    const alice = await createSignedInCloudAccount(portalEnv, "pm_e2ee_claim", ip);
    const aliceAcct = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(alice.accountId)));
    const nowMs = Date.now();

    const createResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/api/parties/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${alice.sessionCookie}`,
          "x-mp-csrf": alice.csrfToken,
          "cf-connecting-ip": ip,
        },
        body: JSON.stringify({ kind: "solo", name: "Explicit E2EE", e2ee_mode: 1 }),
      }),
      portalEnv,
    );
    expect(createResp.status).toBe(200);
    const { party_id: partyId } = (await createResp.json()) as { party_id: number };

    const kp = await generateCloudEd25519Keypair();
    const enrolled = await aliceAcct.enrollCloudDevice({
      devicePubkey: kp.publicKey,
      deviceLabel: "outpost-mac",
      clientKind: "outpost",
      nowMs,
    });
    if (!enrolled.ok) throw new Error(enrolled.error);
    const devInfo = await aliceAcct.getDeviceForRoom(enrolled.deviceId, nowMs);
    if (!devInfo.ok) throw new Error(devInfo.error);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const entered = await partyStub.enterRoomMp2({
      accountId: alice.accountId,
      deviceId: enrolled.deviceId,
      deviceGen: devInfo.deviceGen,
      handle: "pm_e2ee_claim",
      client: "outpost",
      agentName: "",
      rootPubkey: devInfo.rootPubkey,
      devicePubkey: devInfo.devicePubkey,
      deviceCwt: devInfo.deviceCwt,
      endpoint: new Uint8Array([1, 0, 0, 0]),
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: false,
      blockedByLeader: false,
      nowMs,
    });
    expect(entered.ok).toBe(true);

    // Calling initMlsGroup with dummy GroupInfo MUST pass the leader_device_id gate (failing on MLS payload validation 400, NOT 403 leader_required!)
    const initAttempt = await partyStub.initMlsGroup({
      callerAccountId: alice.accountId,
      callerDeviceId: enrolled.deviceId,
      groupId: new Uint8Array(24).fill(7),
      groupInfoBytes: new Uint8Array([1, 2, 3, 4]),
      nowMs: nowMs + 100,
    });
    expect(initAttempt.ok).toBe(false);
    if (!initAttempt.ok) {
      expect(initAttempt.status).toBe(400);
      expect(initAttempt.error).not.toBe("leader_required");
    }
  });
});

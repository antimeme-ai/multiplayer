import { env, runDurableObjectAlarm, runInDurableObject, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import {
  bytesToBase64,
  bytesToBase64Url,
  hashAccountInviteSecret,
  MP1_PING_TEXT,
  MP1_PONG_TEXT,
  OP,
  packMp1Frame,
  randomGlobalId,
  sha256,
  toUint8Array,
} from "../src/binary";
import { PortalRpc } from "../src/index";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import { wasmComputeSafetyNumber } from "../src/wasm_bridge";

const AUTHORITY = "api.multiplayer.tech";
const RELAY_URL = "https://relay.multiplayer.tech";
const enc = new TextEncoder();

// ---------------------------------------------------------------------------
// Independent WebCrypto Ed25519 + RFC 9421 + RFC 8392/8747/9052/9864 CWT Client
// (Verifies true cross-implementation interoperability with Rust `mp_wasm.wasm`!)
// ---------------------------------------------------------------------------

interface KeyPair {
  privateKey: CryptoKey;
  publicKey: Uint8Array; // raw 32 bytes
}

async function genEd25519(): Promise<KeyPair> {
  const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer,
  );
  return { privateKey: kp.privateKey, publicKey: raw };
}

async function signEd25519(sk: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const sig = await crypto.subtle.sign("Ed25519", sk, copy);
  return new Uint8Array(sig);
}

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function cborUint(major: number, n: number): Uint8Array {
  const prefix = major << 5;
  if (n < 24) return new Uint8Array([prefix | n]);
  if (n < 256) return new Uint8Array([prefix | 24, n]);
  if (n < 65536) return new Uint8Array([prefix | 25, n >> 8, n & 0xff]);
  const b = new Uint8Array(5);
  b[0] = prefix | 26;
  new DataView(b.buffer).setUint32(1, n >>> 0, false);
  return b;
}

function cborInt(n: number): Uint8Array {
  if (n >= 0) return cborUint(0, n);
  return cborUint(1, -1 - n);
}

function cborBytes(b: Uint8Array): Uint8Array {
  const hdr = cborUint(2, b.byteLength);
  const out = new Uint8Array(hdr.byteLength + b.byteLength);
  out.set(hdr, 0);
  out.set(b, hdr.byteLength);
  return out;
}

function cborText(s: string): Uint8Array {
  const tb = enc.encode(s);
  const hdr = cborUint(3, tb.byteLength);
  const out = new Uint8Array(hdr.byteLength + tb.byteLength);
  out.set(hdr, 0);
  out.set(tb, hdr.byteLength);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, b) => a + b.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

/** Independently encodes an RFC 8392/8747/9052/9864 COSE_Sign1 (Tag 18, alg = Ed25519 = -19) device CWT. */
async function mintDeviceCwt(
  root: KeyPair,
  devicePubkey: Uint8Array,
  iatSec: number,
  expSec: number,
): Promise<Uint8Array> {
  const iss = bytesToHex(await sha256(root.publicKey));
  // COSE_Key: {1: 1 (OKP), 3: -19 (Ed25519), -1: 6 (Ed25519), -2: devicePubkey}
  const coseKey = concatBytes([
    new Uint8Array([0xa4]),
    cborInt(1),
    cborInt(1),
    cborInt(3),
    cborInt(-19),
    cborInt(-1),
    cborInt(6),
    cborInt(-2),
    cborBytes(devicePubkey),
  ]);
  const cnf = concatBytes([new Uint8Array([0xa1]), cborInt(1), coseKey]);
  const payload = concatBytes([
    new Uint8Array([0xa4]),
    cborInt(1),
    cborText(iss),
    cborInt(4),
    cborInt(expSec),
    cborInt(6),
    cborInt(iatSec),
    cborInt(8),
    cnf,
  ]);
  const protectedHdr = new Uint8Array([0xa1, 0x01, 0x32]); // {1: -19}
  // Sig_structure = ["Signature1", protectedHdr, h'', payload]
  const sigStruct = concatBytes([
    new Uint8Array([0x84]),
    cborText("Signature1"),
    cborBytes(protectedHdr),
    cborBytes(new Uint8Array(0)),
    cborBytes(payload),
  ]);
  const sig = await signEd25519(root.privateKey, sigStruct);
  // Tag 18 (0xd2) || 4-element array (0x84) || bstr(protectedHdr) || {} (0xa0) || bstr(payload) || bstr(sig)
  return concatBytes([
    new Uint8Array([0xd2, 0x84]),
    cborBytes(protectedHdr),
    new Uint8Array([0xa0]),
    cborBytes(payload),
    cborBytes(sig),
  ]);
}

function makeRelayOnlyEndpoint(relayUrl: string): Uint8Array {
  const rb = enc.encode(relayUrl);
  const out = new Uint8Array(1 + 2 + rb.byteLength + 1);
  out[0] = 1; // TransportKind::IrohQuic
  new DataView(out.buffer).setUint16(1, rb.byteLength, true);
  out.set(rb, 3);
  out[3 + rb.byteLength] = 0; // direct_count = 0
  return out;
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
  createdOverride?: number;
  expiresOverride?: number;
  nonceOverride?: string;
}): Promise<Request> {
  const url = new URL(`https://${AUTHORITY}${opts.pathAndQuery}`);
  const hasBodyMethod = opts.method !== "GET";
  const bodyBytes =
    hasBodyMethod && opts.bodyObj !== undefined
      ? enc.encode(JSON.stringify(opts.bodyObj))
      : new Uint8Array(0);
  const queryComp = url.search.length > 0 ? url.search : "?";

  const nowSec = Math.floor(Date.now() / 1000);
  const created = opts.createdOverride ?? nowSec - 5;
  const expires = opts.expiresOverride ?? nowSec + 55;
  const nonce = opts.nonceOverride ?? randomNonce();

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

async function mintTestInvite(opts?: {
  maxUses?: number;
  expiresAtMs?: number;
  revokedAtMs?: number | null;
}): Promise<{ inviteId: number; inviteSecret: string }> {
  const inviteId = randomGlobalId();
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const secretHash = await hashAccountInviteSecret(raw);
  const now = Date.now();
  await env.CONTROL_DB.prepare(
    `INSERT INTO account_invites
       (invite_id, issuer_account_id, waitlist_id, secret_hash, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
     VALUES (?, NULL, NULL, ?, ?, 0, ?, ?, ?)`,
  )
    .bind(
      inviteId,
      secretHash,
      opts?.maxUses ?? 1,
      opts?.expiresAtMs ?? now + 3_600_000,
      opts?.revokedAtMs ?? null,
      now,
    )
    .run();
  return { inviteId, inviteSecret: `mpinv1_${bytesToBase64Url(raw)}` };
}

interface RegisteredAccount {
  accountId: number;
  deviceId: number;
  handle: string;
  root: KeyPair;
  device: KeyPair;
  cwt: Uint8Array;
}

let regIpSeq = 1;
async function registerUser(handle: string, inviteSecret: string, idemKey?: string): Promise<RegisteredAccount> {
  const root = await genEd25519();
  const device = await genEd25519();
  const nowSec = Math.floor(Date.now() / 1000);
  const cwt = await mintDeviceCwt(root, device.publicKey, nowSec - 5, nowSec + 86_400);
  const rootSha = await sha256(root.publicKey);
  const regKeyId = `reg.${bytesToHex(rootSha.subarray(0, 16))}`;
  const ip = `198.51.100.${(regIpSeq++ % 250) + 1}`;

  const req = await signedRequest({
    method: "POST",
    pathAndQuery: "/v1/accounts/register",
    keyid: regKeyId,
    signingKey: root.privateKey,
    extraHeaders: {
      "idempotency-key": idemKey ?? `idem_${randomNonce()}`,
      "cf-connecting-ip": ip,
    },
    bodyObj: {
      invite_secret: inviteSecret,
      handle,
      root_pubkey_b64: bytesToBase64(root.publicKey),
      device_pubkey_b64: bytesToBase64(device.publicKey),
      device_label: "laptop",
      device_cwt_b64: bytesToBase64(cwt),
    },
  });
  const resp = await SELF.fetch(req);
  expect(resp.status).toBe(201);
  const json = (await resp.json()) as { account_id: number; device_id: number; handle: string };
  return {
    accountId: json.account_id,
    deviceId: json.device_id,
    handle: json.handle,
    root,
    device,
    cwt,
  };
}

// ---------------------------------------------------------------------------
// Apply Control-Plane D1 Schema Before Tests
// ---------------------------------------------------------------------------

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
    env.CONTROL_DB.prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_account_invites_mint_nonce ON account_invites(issuer_account_id, mint_nonce_hash) WHERE mint_nonce_hash IS NOT NULL`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_account_invites_issuer ON account_invites(issuer_account_id, invite_kind, created_at_ms DESC)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_account_invites_member_created ON account_invites(created_at_ms) WHERE invite_kind = 1`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invite_quotas (
        account_id    INTEGER PRIMARY KEY CHECK (account_id BETWEEN 1 AND 9007199254740991)
                      REFERENCES accounts_index(account_id),
        max_total     INTEGER NOT NULL DEFAULT 0 CHECK (max_total BETWEEN 0 AND 50),
        max_active    INTEGER NOT NULL DEFAULT 2 CHECK (max_active BETWEEN 0 AND 10),
        updated_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS accounts_index (
        account_id        INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991),
        handle            TEXT NOT NULL,
        handle_norm       TEXT NOT NULL UNIQUE CHECK (length(handle_norm) BETWEEN 3 AND 32 AND handle_norm GLOB '[a-z0-9]*'),
        root_pubkey       BLOB NOT NULL UNIQUE CHECK (length(root_pubkey) = 32),
        status            INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms     INTEGER NOT NULL,
        updated_at_ms     INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS account_invite_redemptions (
        redemption_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        invite_id         INTEGER NOT NULL REFERENCES account_invites(invite_id),
        account_id        INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
        idempotency_hash  BLOB NOT NULL UNIQUE CHECK (length(idempotency_hash) = 32),
        root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
        device_id         INTEGER NOT NULL CHECK (device_id >= 1 AND device_id <= 9007199254740991),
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
        policy_version    INTEGER NOT NULL DEFAULT 0
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_party_dir_leader ON party_directory(leader_account_id, state)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS orgs (
        org_id               INTEGER PRIMARY KEY CHECK (org_id BETWEEN 1 AND 9007199254740991),
        slug                 TEXT NOT NULL UNIQUE,
        display_name         TEXT NOT NULL,
        status               INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        external_policy      INTEGER NOT NULL DEFAULT 0 CHECK (external_policy IN (0, 1, 2)),
        require_force_relays INTEGER NOT NULL DEFAULT 0 CHECK (require_force_relays IN (0, 1)),
        max_seats            INTEGER NOT NULL DEFAULT 25 CHECK (max_seats BETWEEN 1 AND 10000),
        policy_version       INTEGER NOT NULL DEFAULT 1,
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_allowed_relays (
        relay_entry_id INTEGER PRIMARY KEY CHECK (relay_entry_id BETWEEN 1 AND 9007199254740991),
        org_id         INTEGER NOT NULL REFERENCES orgs(org_id),
        relay_url      TEXT NOT NULL,
        created_at_ms  INTEGER NOT NULL,
        UNIQUE(org_id, relay_url)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_groups (
        group_id             INTEGER PRIMARY KEY CHECK (group_id BETWEEN 1 AND 9007199254740991),
        org_id               INTEGER NOT NULL REFERENCES orgs(org_id),
        parent_group_id      INTEGER,
        depth                INTEGER NOT NULL DEFAULT 0 CHECK (depth BETWEEN 0 AND 4),
        slug                 TEXT NOT NULL,
        display_name         TEXT NOT NULL,
        external_policy      INTEGER CHECK (external_policy IS NULL OR external_policy IN (0, 1, 2)),
        require_force_relays INTEGER CHECK (require_force_relays IS NULL OR require_force_relays IN (0, 1)),
        status               INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL,
        UNIQUE(org_id, slug),
        UNIQUE(org_id, group_id),
        CHECK ((parent_group_id IS NULL AND depth = 0) OR (parent_group_id IS NOT NULL AND depth BETWEEN 1 AND 4)),
        FOREIGN KEY (org_id, parent_group_id) REFERENCES org_groups(org_id, group_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_members (
        org_id        INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role          INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1, 2)),
        status        INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        joined_at_ms  INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (org_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_group_members (
        group_id     INTEGER NOT NULL REFERENCES org_groups(group_id),
        org_id       INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id   INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role         INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1)),
        joined_at_ms INTEGER NOT NULL,
        PRIMARY KEY (group_id, account_id),
        FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id),
        FOREIGN KEY (org_id, account_id) REFERENCES org_members(org_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_external_guests (
        guest_grant_id        INTEGER PRIMARY KEY CHECK (guest_grant_id BETWEEN 1 AND 9007199254740991),
        org_id                INTEGER NOT NULL REFERENCES orgs(org_id),
        group_id              INTEGER,
        account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
        granted_by_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
        expires_at_ms         INTEGER NOT NULL,
        revoked_at_ms         INTEGER,
        created_at_ms         INTEGER NOT NULL,
        FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_invite_bindings (
        invite_id        INTEGER PRIMARY KEY REFERENCES account_invites(invite_id),
        org_id           INTEGER NOT NULL REFERENCES orgs(org_id),
        initial_org_role INTEGER NOT NULL DEFAULT 0 CHECK (initial_org_role IN (0, 1)),
        created_at_ms    INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_invite_binding_groups (
        invite_id  INTEGER NOT NULL REFERENCES org_invite_bindings(invite_id),
        org_id     INTEGER NOT NULL REFERENCES orgs(org_id),
        group_id   INTEGER NOT NULL REFERENCES org_groups(group_id),
        group_role INTEGER NOT NULL DEFAULT 0 CHECK (group_role IN (0, 1)),
        PRIMARY KEY (invite_id, group_id),
        FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_audit_log (
        audit_id          INTEGER PRIMARY KEY CHECK (audit_id BETWEEN 1 AND 9007199254740991),
        org_id            INTEGER NOT NULL REFERENCES orgs(org_id),
        actor_account_id  INTEGER NOT NULL,
        action_kind       INTEGER NOT NULL CHECK (action_kind BETWEEN 1 AND 99),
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
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_login_requests (
        user_code_hash          BLOB PRIMARY KEY CHECK (length(user_code_hash) = 32),
        browser_binding_hash    BLOB NOT NULL UNIQUE CHECK (length(browser_binding_hash) = 32),
        ip_prefix_hash          BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
        status                  INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        requester_country       TEXT NOT NULL DEFAULT '',
        requester_client        TEXT NOT NULL DEFAULT '',
        account_id              INTEGER,
        approved_device_id      INTEGER,
        approved_by_root        INTEGER NOT NULL DEFAULT 0 CHECK (approved_by_root IN (0, 1)),
        approved_session_epoch  INTEGER NOT NULL DEFAULT 0,
        approved_cwt_expires_ms INTEGER,
        created_at_ms           INTEGER NOT NULL,
        expires_at_ms           INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_login_exp ON web_login_requests(expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_login_ip ON web_login_requests(ip_prefix_hash, expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_login_status_created ON web_login_requests(status, created_at_ms)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS device_link_routes (
        link_code_hash  BLOB PRIMARY KEY CHECK (length(link_code_hash) = 32),
        account_id      INTEGER NOT NULL REFERENCES accounts_index(account_id),
        expires_at_ms   INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_dev_link_routes_exp ON device_link_routes(expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_dev_link_routes_acct ON device_link_routes(account_id, expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_passkey_routes (
        cred_id_hash   BLOB PRIMARY KEY CHECK (length(cred_id_hash) = 32),
        account_id     INTEGER NOT NULL REFERENCES accounts_index(account_id),
        created_at_ms  INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_pk_routes_acct ON web_passkey_routes(account_id)`,
    ),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS web_passkey_challenges (
        challenge_hash        BLOB PRIMARY KEY CHECK (length(challenge_hash) = 32),
        browser_binding_hash  BLOB NOT NULL CHECK (length(browser_binding_hash) = 32),
        ip_prefix_hash        BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
        purpose               INTEGER NOT NULL CHECK (purpose IN (0, 1)),
        account_id            INTEGER,
        created_at_ms         INTEGER NOT NULL,
        expires_at_ms         INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_pk_chal_exp ON web_passkey_challenges(expires_at_ms)`,
    ),
    env.CONTROL_DB.prepare(
      `CREATE INDEX IF NOT EXISTS idx_web_pk_chal_ip ON web_passkey_challenges(ip_prefix_hash, expires_at_ms)`,
    ),
  ]);
});

describe("multiplayer.tech Control Plane (Real workerd + DO SQLite + D1 + mp-wasm)", () => {
  it("1. Health check, atomic D1 invite redemption, exhaustion, revoke, and kill-after-commit resume", async () => {
    const h = await SELF.fetch(`https://${AUTHORITY}/v1/health`);
    expect(h.status).toBe(200);

    // Mint 1-use invite
    const inv = await mintTestInvite({ maxUses: 1 });

    // Reserved handle rejected BEFORE burning invite
    const badRoot = await genEd25519();
    const badDev = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const badCwt = await mintDeviceCwt(badRoot, badDev.publicKey, nowSec - 5, nowSec + 3600);
    const badRegKey = `reg.${bytesToHex((await sha256(badRoot.publicKey)).subarray(0, 16))}`;
    const resvReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/register",
      keyid: badRegKey,
      signingKey: badRoot.privateKey,
      extraHeaders: { "idempotency-key": `idem_${randomNonce()}` },
      bodyObj: {
        invite_secret: inv.inviteSecret,
        handle: "admin",
        root_pubkey_b64: bytesToBase64(badRoot.publicKey),
        device_pubkey_b64: bytesToBase64(badDev.publicKey),
        device_label: "x",
        device_cwt_b64: bytesToBase64(badCwt),
      },
    });
    expect((await SELF.fetch(resvReq)).status).toBe(400);

    // Successful registration with explicit Idempotency-Key
    const idem = `idem_resume_${randomNonce()}`;
    const alice = await registerUser("Alice_One", inv.inviteSecret, idem);
    expect(alice.accountId).toBeGreaterThanOrEqual(1);

    // Kill-after-commit retry with exact same Idempotency-Key & root key resumes idempotently!
    const rootSha = await sha256(alice.root.publicKey);
    const retryReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/register",
      keyid: `reg.${bytesToHex(rootSha.subarray(0, 16))}`,
      signingKey: alice.root.privateKey,
      extraHeaders: { "idempotency-key": idem },
      bodyObj: {
        invite_secret: inv.inviteSecret,
        handle: "Alice_One",
        root_pubkey_b64: bytesToBase64(alice.root.publicKey),
        device_pubkey_b64: bytesToBase64(alice.device.publicKey),
        device_label: "laptop",
        device_cwt_b64: bytesToBase64(alice.cwt),
      },
    });
    const retryResp = await SELF.fetch(retryReq);
    expect(retryResp.status).toBe(201);
    const retryJson = (await retryResp.json()) as { account_id: number; device_id: number };
    expect(retryJson.account_id).toBe(alice.accountId);
    expect(retryJson.device_id).toBe(alice.deviceId);

    // Reusing exhausted 1-use invite MUST fail (403) and keep use_count == 1
    const reuseReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/register",
      keyid: badRegKey,
      signingKey: badRoot.privateKey,
      extraHeaders: { "idempotency-key": `idem_${randomNonce()}` },
      bodyObj: {
        invite_secret: inv.inviteSecret,
        handle: "OtherUser",
        root_pubkey_b64: bytesToBase64(badRoot.publicKey),
        device_pubkey_b64: bytesToBase64(badDev.publicKey),
        device_label: "x",
        device_cwt_b64: bytesToBase64(badCwt),
      },
    });
    expect((await SELF.fetch(reuseReq)).status).toBe(403);

    // Revoked invite MUST fail (403)
    const revInv = await mintTestInvite({ revokedAtMs: Date.now() - 1000 });
    const revReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/register",
      keyid: badRegKey,
      signingKey: badRoot.privateKey,
      extraHeaders: { "idempotency-key": `idem_${randomNonce()}` },
      bodyObj: {
        invite_secret: revInv.inviteSecret,
        handle: "RevokedUser",
        root_pubkey_b64: bytesToBase64(badRoot.publicKey),
        device_pubkey_b64: bytesToBase64(badDev.publicKey),
        device_label: "x",
        device_cwt_b64: bytesToBase64(badCwt),
      },
    });
    expect((await SELF.fetch(revReq)).status).toBe(403);
  });

  it("2. Zero empty-DO spin-up, RFC 9421 replay/clock-skew/query-tamper, and .root revocation under device nonce flood", async () => {
    const inv = await mintTestInvite({ maxUses: 1 });
    const alice = await registerUser("Alice_Sec", inv.inviteSecret);

    // Random non-existent account_id -> 401 blocked at D1 gate (0 AccountDO storage writes!)
    const ghostReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: "999999999.12345",
      signingKey: alice.device.privateKey,
    });
    expect((await SELF.fetch(ghostReq)).status).toBe(401);
    const ghostStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName("999999999"));
    const ghostTables = await runInDurableObject(ghostStub, async (_inst, state) => {
      return state.storage.sql
        .exec("SELECT name FROM sqlite_master WHERE type = 'table'")
        .toArray().length;
    });
    expect(ghostTables).toBe(0);

    // Valid GET /v1/accounts/me succeeds & flips pop_verified = true
    const nonce = randomNonce();
    const meReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      signingKey: alice.device.privateKey,
      nonceOverride: nonce,
    });
    const meResp = await SELF.fetch(meReq);
    expect(meResp.status).toBe(200);
    const meJson = (await meResp.json()) as { devices: Array<{ pop_verified: boolean }> };
    expect(meJson.devices[0]!.pop_verified).toBe(true);

    // Replay exact same nonce -> 401 replay!
    const replayReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      signingKey: alice.device.privateKey,
      nonceOverride: nonce,
    });
    const replayResp = await SELF.fetch(replayReq);
    expect(replayResp.status).toBe(401);
    expect(((await replayResp.json()) as { error: string }).error).toBe("replay");

    // Drifted clock -> 401 clock_skew with server_now_ms!
    const nowSec = Math.floor(Date.now() / 1000);
    const skewReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      signingKey: alice.device.privateKey,
      createdOverride: nowSec + 500,
      expiresOverride: nowSec + 560,
    });
    const skewResp = await SELF.fetch(skewReq);
    expect(skewResp.status).toBe(401);
    const skewJson = (await skewResp.json()) as { error: string; server_now_ms: number };
    expect(skewJson.error).toBe("clock_skew");
    expect(skewJson.server_now_ms).toBeGreaterThan(0);

    // Enroll device #2 via .root
    const dev2 = await genEd25519();
    const dev2Cwt = await mintDeviceCwt(alice.root, dev2.publicKey, nowSec - 5, nowSec + 86_400);
    const enrollReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/devices",
      keyid: `${alice.accountId}.root`,
      signingKey: alice.root.privateKey,
      bodyObj: {
        device_pubkey_b64: bytesToBase64(dev2.publicKey),
        device_label: "workstation",
        device_cwt_b64: bytesToBase64(dev2Cwt),
      },
    });
    const enrollResp = await SELF.fetch(enrollReq);
    expect(enrollResp.status).toBe(201);
    const { device_id: dev2Id } = (await enrollResp.json()) as { device_id: number };

    // Simulate compromised device nonce-flood (fill all 4,096 device nonce_replay rows!)
    const aliceStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(alice.accountId)));
    await runInDurableObject(aliceStub, async (_inst, state) => {
      const futureMs = Date.now() + 120_000;
      state.storage.transactionSync(() => {
        for (let i = 0; i < 4096; i++) {
          state.storage.sql.exec(
            "INSERT OR IGNORE INTO nonce_replay (nonce_key, expires_at_ms) VALUES (?, ?)",
            enc.encode(`flood\0${i}`),
            futureMs,
          );
        }
      });
    });

    // Normal device call is now rate_limited (429)...
    const floodedReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${dev2Id}`,
      signingKey: dev2.privateKey,
    });
    expect((await SELF.fetch(floodedReq)).status).toBe(429);

    // ...yet .root priority revocation SUCCEEDS (200) using isolated 256-row root nonce quota!
    const revokeReq = await signedRequest({
      method: "DELETE",
      pathAndQuery: `/v1/devices/${dev2Id}`,
      keyid: `${alice.accountId}.root`,
      signingKey: alice.root.privateKey,
    });
    const revokeResp = await SELF.fetch(revokeReq);
    expect(revokeResp.status).toBe(200);

    // Revoked device is permanently rejected with 401 revoked!
    const postRevokeReq = await signedRequest({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${dev2Id}`,
      signingKey: dev2.privateKey,
    });
    const postRevokeResp = await SELF.fetch(postRevokeReq);
    expect(postRevokeResp.status).toBe(401);
    expect(((await postRevokeResp.json()) as { error: string }).error).toBe("revoked");
  });

  it("3. Social privacy noninterference, multi-device single-op party, approve pin, MP1 WS PING/PONG, kick+ban, and absorbing disband", async () => {
    const inv = await mintTestInvite({ maxUses: 3 });
    const alice = await registerUser("Patrick_Op", inv.inviteSecret);
    const bob = await registerUser("Bob_Blocked", inv.inviteSecret);
    const carol = await registerUser("Carol_Friend", inv.inviteSecret);

    // Bob blocks Alice; Alice sends friend request to Bob -> indistinguishable 202 { state: 1 }!
    expect(
      (
        await SELF.fetch(
          await signedRequest({
            method: "POST",
            pathAndQuery: `/v1/friends/${alice.accountId}/block`,
            keyid: `${bob.accountId}.${bob.deviceId}`,
            signingKey: bob.device.privateKey,
          }),
        )
      ).status,
    ).toBe(200);

    const reqToBob = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { target_account_id: bob.accountId },
      }),
    );
    expect(reqToBob.status).toBe(202);
    expect(((await reqToBob.json()) as { state: number }).state).toBe(1);

    // Alice & Carol become mutual friends
    expect(
      (
        await SELF.fetch(
          await signedRequest({
            method: "POST",
            pathAndQuery: "/v1/friends/requests",
            keyid: `${alice.accountId}.${alice.deviceId}`,
            signingKey: alice.device.privateKey,
            bodyObj: { target_account_id: carol.accountId },
          }),
        )
      ).status,
    ).toBe(202);
    const acceptResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { target_account_id: alice.accountId },
      }),
    );
    expect(acceptResp.status).toBe(200);
    expect(((await acceptResp.json()) as { state: number }).state).toBe(0);

    // Claude H1 oracle: force_relays party with attacker relay URL MUST be rejected (400)!
    const evilEp = makeRelayOnlyEndpoint("https://relay.attacker.tld");
    const evilCreate = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: {
          visibility: 1,
          join_mode: 1,
          relay_policy: 1,
          relay_url: "https://relay.attacker.tld",
          max_members: 4,
          endpoint_b64: bytesToBase64(evilEp),
        },
      }),
    );
    expect(evilCreate.status).toBe(400);

    // Alice creates legitimate force_relays + friends + approval_required party
    const goodEp = makeRelayOnlyEndpoint(RELAY_URL);
    const createResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: {
          visibility: 1,
          join_mode: 1,
          relay_policy: 1,
          max_members: 4,
          endpoint_b64: bytesToBase64(goodEp),
        },
      }),
    );
    expect(createResp.status).toBe(201);
    const { party_id: partyId } = (await createResp.json()) as { party_id: number };

    // Single-operator multi-machine workflow (blackbird-leader seq:4):
    // Alice enrolls workstation, proves PoP, and joins her OWN party with zero invite!
    const workstation = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const wmCwt = await mintDeviceCwt(alice.root, workstation.publicKey, nowSec - 5, nowSec + 86_400);
    const wmEnroll = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/devices",
        keyid: `${alice.accountId}.root`,
        signingKey: alice.root.privateKey,
        bodyObj: {
          device_pubkey_b64: bytesToBase64(workstation.publicKey),
          device_label: "workstation",
          device_cwt_b64: bytesToBase64(wmCwt),
        },
      }),
    );
    expect(wmEnroll.status).toBe(201);
    const { device_id: wmDevId } = (await wmEnroll.json()) as { device_id: number };
    const wmJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/join`,
        keyid: `${alice.accountId}.${wmDevId}`,
        signingKey: workstation.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(goodEp) },
      }),
    );
    expect(wmJoin.status).toBe(200);

    // Carol (mutual friend) requests join -> 202 pending_approval
    const carolReqResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/join`,
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(goodEp) },
      }),
    );
    expect(carolReqResp.status).toBe(202);
    const { request_id: reqId } = (await carolReqResp.json()) as { request_id: number };

    // Fetch current party epoch
    const sumResp = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${partyId}`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    const { party_epoch: epochNow } = (await sumResp.json()) as { party_epoch: number };

    // Wrong pubkey SHA-256 pin MUST fail 409 approval_pin_mismatch
    const badApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/requests/${reqId}/approve`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: {
          expected_party_epoch: epochNow,
          account_id: carol.accountId,
          device_id: carol.deviceId,
          device_pubkey_sha256_hex: "00".repeat(32),
        },
      }),
    );
    expect(badApprove.status).toBe(409);

    // Exact SHA-256 pin succeeds -> reserves slot!
    const carolPkSha = bytesToHex(await sha256(carol.device.publicKey));
    const goodApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/requests/${reqId}/approve`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: {
          expected_party_epoch: epochNow,
          account_id: carol.accountId,
          device_id: carol.deviceId,
          device_pubkey_sha256_hex: carolPkSha,
        },
      }),
    );
    expect(goodApprove.status).toBe(200);

    // Carol redeems approved reservation -> 200 joined!
    const carolJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/join`,
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(goodEp) },
      }),
    );
    expect(carolJoin.status).toBe(200);

    // Alice opens Party WebSocket with mp1 subprotocol!
    const wsResp = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${partyId}/ws`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        extraHeaders: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp1",
        },
      }),
    );
    expect(wsResp.status).toBe(101);
    const ws = wsResp.webSocket!;
    const received: Array<ArrayBuffer | Blob | string> = [];
    ws.addEventListener("message", (ev: MessageEvent) => {
      received.push(ev.data as ArrayBuffer | Blob | string);
    });
    ws.accept();
    // Send static text heartbeat MP1:PING -> expect MP1:PONG auto-response!
    ws.send(MP1_PING_TEXT);

    await new Promise((r) => setTimeout(r, 100));
    expect(received.some((m) => m === MP1_PONG_TEXT)).toBe(true);
    const rawBins = received.filter((m): m is ArrayBuffer | Blob => typeof m !== "string");
    expect(rawBins.length).toBeGreaterThanOrEqual(2); // HELLO_ACK (36B) + PARTY_SNAPSHOT
    const binFrames = await Promise.all(
      rawBins.map(async (m) =>
        m instanceof Blob ? new Uint8Array(await m.arrayBuffer()) : toUint8Array(m),
      ),
    );
    const op0 = new DataView(binFrames[0]!.buffer, binFrames[0]!.byteOffset, binFrames[0]!.byteLength).getUint16(2, true);
    const op1 = new DataView(binFrames[1]!.buffer, binFrames[1]!.byteOffset, binFrames[1]!.byteLength).getUint16(2, true);
    expect(op0).toBe(OP.HELLO_ACK);
    expect(op1).toBe(OP.PARTY_SNAPSHOT);

    // Sending server-only opcode from client MUST close socket with 1002 (Claude M3)!
    const closedPromise = new Promise<number>((resolve) => {
      ws.addEventListener("close", (ev: CloseEvent) => resolve(ev.code));
    });
    ws.send(packMp1Frame(OP.PARTY_DISBANDED, 1, new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0, 0])));
    expect(await closedPromise).toBe(1002);

    // Kick & ban Carol -> Carol gets uniform 404 trying to rejoin!
    const curSum = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: `/v1/parties/${partyId}`,
          keyid: `${alice.accountId}.${alice.deviceId}`,
          signingKey: alice.device.privateKey,
        }),
      )
    ).json()) as { party_epoch: number };
    const kickResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/kick`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { target_account_id: carol.accountId, expected_party_epoch: curSum.party_epoch },
      }),
    );
    expect(kickResp.status).toBe(200);
    const { party_epoch: epochAfterKick } = (await kickResp.json()) as { party_epoch: number };

    const bannedJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/join`,
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(goodEp) },
      }),
    );
    expect(bannedJoin.status).toBe(404);

    // Revoking workstation synchronously evicts workstation from PartyDO!
    const revWm = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/devices/${wmDevId}`,
        keyid: `${alice.accountId}.root`,
        signingKey: alice.root.privateKey,
      }),
    );
    expect(revWm.status).toBe(200);
    const revWmJson = (await revWm.json()) as { evicted_parties: number[] };
    expect(revWmJson.evicted_parties).toContain(partyId);

    // Disband party -> absorbing tombstone, party_directory.state == 1, GET -> 404!
    const curSum2 = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: `/v1/parties/${partyId}`,
          keyid: `${alice.accountId}.${alice.deviceId}`,
          signingKey: alice.device.privateKey,
        }),
      )
    ).json()) as { party_epoch: number };
    expect(curSum2.party_epoch).toBeGreaterThan(epochAfterKick);
    const disbandResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/disband`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { expected_party_epoch: curSum2.party_epoch },
      }),
    );
    expect(disbandResp.status).toBe(200);

    // Trigger alarm cleanly to make sure no pending alarms fail on disbanded party
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    await runDurableObjectAlarm(partyStub);

    const postDisbandGet = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${partyId}`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    expect(postDisbandGet.status).toBe(404);
  });

  it("4. Gate #2 regressions: pre-proof auth uniformity, uniform 404 party routes/WS, handle holds, leader-block eviction, and zero-row disband", async () => {
    const inv = await mintTestInvite({ maxUses: 3 });
    const alice = await registerUser("GateTwo_Alice", inv.inviteSecret);
    const bob = await registerUser("GateTwo_Bob", inv.inviteSecret);
    const carol = await registerUser("GateTwo_Carol", inv.inviteSecret);

    // 1. Unauthenticated (wrong-key) drifted-clock probe MUST return uniform 401 unauthorized (NOT clock_skew!)
    const nowSec = Math.floor(Date.now() / 1000);
    const fakeSkewResp = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/accounts/me",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: bob.device.privateKey, // wrong key!
        createdOverride: nowSec + 500,
        expiresOverride: nowSec + 560,
      }),
    );
    expect(fakeSkewResp.status).toBe(401);
    expect(((await fakeSkewResp.json()) as { error: string }).error).toBe("unauthorized");

    // 2. Duplicate/unknown query params on /v1/accounts/resolve MUST return 400!
    const badResolve = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/accounts/resolve?handle=gatetwo_alice&extra=1",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    expect(badResolve.status).toBe(400);

    // 3. Handle rename enforces 30d cooldown AND holds old handle against Carol!
    const rename1 = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: "/v1/accounts/me/handle",
        keyid: `${alice.accountId}.root`,
        signingKey: alice.root.privateKey,
        bodyObj: { handle: "GateTwo_Alice2" },
      }),
    );
    expect(rename1.status).toBe(200);
    // Immediate second rename blocked by 30d cooldown (429)!
    const rename2 = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: "/v1/accounts/me/handle",
        keyid: `${alice.accountId}.root`,
        signingKey: alice.root.privateKey,
        bodyObj: { handle: "GateTwo_Alice3" },
      }),
    );
    expect(rename2.status).toBe(429);
    // Carol CANNOT steal Alice's old handle during 30d handle_holds window (409)!
    const stealOld = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: "/v1/accounts/me/handle",
        keyid: `${carol.accountId}.root`,
        signingKey: carol.root.privateKey,
        bodyObj: { handle: "GateTwo_Alice" },
      }),
    );
    expect(stealOld.status).toBe(409);

    // 4. Alice creates a Private party; stranger Bob gets uniform 404 JSON + Cache-Control: no-store
    //    on /kick, /disband, /invites, /requests, /join (even with empty `{}`!), AND /ws upgrade!
    const ep = makeRelayOnlyEndpoint("https://relay.multiplayer.tech");
    const createResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: {
          visibility: 0,
          join_mode: 0,
          relay_policy: 1,
          max_members: 4,
          endpoint_b64: bytesToBase64(ep),
        },
      }),
    );
    expect(createResp.status).toBe(201);
    const { party_id: pid } = (await createResp.json()) as { party_id: number };

    for (const [m, sub, bodyObj] of [
      ["POST", "/kick", {}],
      ["POST", "/disband", {}],
      ["POST", "/invites", {}],
      ["GET", "/requests", undefined],
      ["POST", "/join", {}],
    ] as const) {
      const r = await SELF.fetch(
        await signedRequest({
          method: m,
          pathAndQuery: `/v1/parties/${pid}${sub}`,
          keyid: `${bob.accountId}.${bob.deviceId}`,
          signingKey: bob.device.privateKey,
          bodyObj,
        }),
      );
      expect(r.status).toBe(404);
      expect(r.headers.get("cache-control")).toBe("no-store");
    }

    // Stranger WS upgrade to existing party vs missing party -> byte-identical 404 JSON + Cache-Control!
    const wsStrangerExisting = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${pid}/ws`,
        keyid: `${bob.accountId}.${bob.deviceId}`,
        signingKey: bob.device.privateKey,
        extraHeaders: { upgrade: "websocket", "sec-websocket-protocol": "mp1" },
      }),
    );
    const wsStrangerMissing = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/parties/888888888/ws",
        keyid: `${bob.accountId}.${bob.deviceId}`,
        signingKey: bob.device.privateKey,
        extraHeaders: { upgrade: "websocket", "sec-websocket-protocol": "mp1" },
      }),
    );
    expect(wsStrangerExisting.status).toBe(404);
    expect(wsStrangerMissing.status).toBe(404);
    expect(wsStrangerExisting.headers.get("cache-control")).toBe("no-store");
    expect(await wsStrangerExisting.text()).toBe(await wsStrangerMissing.text());

    // 5. Direct party invite to non-friend Bob MUST be rejected (404)!
    const directToStranger = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${pid}/invites`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { target_account_id: bob.accountId },
      }),
    );
    expect(directToStranger.status).toBe(404);

    // 6. Alice & Carol become mutual friends, Carol joins via direct invite, then Alice BLOCKS Carol ->
    //    Carol is immediately evicted & banned from Alice's party (GPT #4)!
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { target_account_id: carol.accountId },
      }),
    );
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { target_account_id: alice.accountId },
      }),
    );
    const dirInv = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${pid}/invites`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
        bodyObj: { target_account_id: carol.accountId },
      }),
    );
    expect(dirInv.status).toBe(201);
    const carolJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${pid}/join`,
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(ep) },
      }),
    );
    expect(carolJoin.status).toBe(200);

    // Alice blocks Carol -> immediately evicts Carol from party!
    const blockCarol = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/friends/${carol.accountId}/block`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    expect(blockCarol.status).toBe(200);
    const carolWsAfterBlock = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${pid}/ws`,
        keyid: `${carol.accountId}.${carol.deviceId}`,
        signingKey: carol.device.privateKey,
        extraHeaders: { upgrade: "websocket", "sec-websocket-protocol": "mp1" },
      }),
    );
    expect(carolWsAfterBlock.status).toBe(404);

    // 7. Last member (Alice) calls POST /leave -> 0-row roster IMMEDIATELY tombstones party!
    const aliceLeave = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${pid}/leave`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    expect(aliceLeave.status).toBe(200);
    const afterEmptyLeave = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${pid}`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        signingKey: alice.device.privateKey,
      }),
    );
    expect(afterEmptyLeave.status).toBe(404);
  });

  it("5. Authenticated Web Account Portal (RFC 8628 device-approved, Gate #5 hardened: inspect, HMAC CSRF, cookie parsing, epoch/CWT/LRU/concurrency)", async () => {
    // 0. Golden cross-client Safety Number vector check through real mp_wasm.wasm!
    const goldenRootPk = new Uint8Array([
      0xd0, 0x4a, 0xb2, 0x32, 0x74, 0x2b, 0xb4, 0xab, 0x3a, 0x13, 0x68, 0xbd, 0x46, 0x15, 0xe4,
      0xe6, 0xd0, 0x22, 0x4a, 0xb7, 0x1a, 0x01, 0x6b, 0xaf, 0x85, 0x20, 0xa3, 0x32, 0xc9, 0x77,
      0x87, 0x37,
    ]);
    expect(wasmComputeSafetyNumber(1001, goldenRootPk)).toBe(
      "SP44-BGDF-SWJH-YXTV-ZWXT-MNGX-P342-B0TV",
    );
    expect(wasmComputeSafetyNumber(0, goldenRootPk)).toBeNull();

    const portalRpc = new PortalRpc(
      { waitUntil: () => {}, passThroughOnException: () => {}, props: {} } as unknown as ExecutionContext,
      env,
    );
    const portalEnv: PortalEnv = {
      PORTAL_RPC: portalRpc,
      ALLOWED_PORTAL_HOST: "multiplayer.tech",
      API_BASE_URL: `https://${AUTHORITY}`,
    };
    const pFetch = (path: string, init?: RequestInit) =>
      handlePortalFetch(new Request(`https://multiplayer.tech${path}`, init), portalEnv);

    function getRawSetCookie(resp: Response, name: string): string | null {
      const headers = resp.headers as unknown as { getSetCookie?: () => string[] };
      const all = headers.getSetCookie ? headers.getSetCookie() : [];
      for (const h of all) {
        if (h.startsWith(`${name}=`)) return h;
      }
      return null;
    }

    function extractCookieValue(resp: Response, name: string): string | null {
      const raw = getRawSetCookie(resp, name);
      if (!raw) return null;
      return raw.slice(name.length + 1).split(";")[0] ?? "";
    }

    function extractFormCsrf(html: string, actionPath: string): string {
      const esc = actionPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(`action="${esc}"[^>]*>\\s*<input type="hidden" name="csrf" value="([0-9a-f]{64})"`);
      const m = html.match(re);
      expect(m, `missing csrf for ${actionPath}`).not.toBeNull();
      return m![1]!;
    }

    function extractUserCodeAndFp(html: string): { userCode: string; fp: string } {
      const cm = html.match(/class="portal-code"><code>([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})<\/code>/);
      const fm = html.match(/browser fingerprint in your terminal with <code>([0-9a-f]{8})<\/code>/);
      expect(cm).not.toBeNull();
      expect(fm).not.toBeNull();
      return { userCode: cm![1]!, fp: fm![1]! };
    }

    // Register pilot + wingman + enroll dev2 with XSS-payload label
    const inv = await mintTestInvite({ maxUses: 2 });
    const pilot = await registerUser("portal_pilot", inv.inviteSecret);
    const wingman = await registerUser("portal_wingman", inv.inviteSecret);

    const dev2 = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const dev2Cwt = await mintDeviceCwt(pilot.root, dev2.publicKey, nowSec - 5, nowSec + 3600);
    const enrollRes = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/devices",
        keyid: `${pilot.accountId}.root`,
        signingKey: pilot.root.privateKey,
        bodyObj: {
          device_pubkey_b64: bytesToBase64(dev2.publicKey),
          device_label: `<script>alert("xss")</script> & 'laptop'`,
          device_cwt_b64: bytesToBase64(dev2Cwt),
        },
      }),
    );
    expect(enrollRes.status).toBe(201);
    const { device_id: dev2Id } = (await enrollRes.json()) as { device_id: number };

    // Mutual friend between pilot and wingman
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${pilot.accountId}.${pilot.deviceId}`,
        signingKey: pilot.device.privateKey,
        bodyObj: { target_account_id: wingman.accountId },
      }),
    );
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${wingman.accountId}.${wingman.deviceId}`,
        signingKey: wingman.device.privateKey,
        bodyObj: { target_account_id: pilot.accountId },
      }),
    );

    // 1. Routing, HEAD, 404/405+Allow, 431 oversized cookie, strict security headers (HSTS/COOP/CORP/CSP)
    const rAcct = await pFetch("/account");
    expect(rAcct.status).toBe(302);
    expect(rAcct.headers.get("location")).toBe("/account/");
    expect(rAcct.headers.get("x-frame-options")).toBe("DENY");
    expect(rAcct.headers.get("strict-transport-security")).toBe("max-age=31536000");
    expect(rAcct.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(rAcct.headers.get("cross-origin-resource-policy")).toBe("same-origin");
    expect(rAcct.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(rAcct.headers.get("cache-control")).toBe("no-store");

    const rUnknown = await pFetch("/account/nonexistent");
    expect(rUnknown.status).toBe(404);
    const rSibling = await pFetch("/accounting");
    expect(rSibling.status).toBe(404);
    const rHeadLogin = await pFetch("/account/login", { method: "HEAD" });
    expect(rHeadLogin.status).toBe(200);
    expect(await rHeadLogin.text()).toBe("");
    const rGetPostRoute = await pFetch("/account/logout", { method: "GET" });
    expect(rGetPostRoute.status).toBe(405);
    expect(rGetPostRoute.headers.get("allow")).toBe("POST");
    const rHugeCookie = await pFetch("/account/", {
      headers: { cookie: "x=" + "a".repeat(17000) },
    });
    expect(rHugeCookie.status).toBe(431);

    // 2. Cross-origin / missing-Origin / non-form Content-Type POSTs rejected
    const badOrigin = await pFetch("/account/login/start", {
      method: "POST",
      headers: { origin: "https://evil.example", "content-type": "application/x-www-form-urlencoded" },
    });
    expect(badOrigin.status).toBe(403);
    const missingOrigin = await pFetch("/account/login/start", { method: "POST" });
    expect(missingOrigin.status).toBe(403);
    const crossSiteFetch = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "cross-site",
        "content-type": "application/x-www-form-urlencoded",
      },
    });
    expect(crossSiteFetch.status).toBe(403);
    const nullOriginNoSfs = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "null",
        "content-type": "application/x-www-form-urlencoded",
      },
    });
    expect(nullOriginNoSfs.status).toBe(403);
    const nullOriginCrossSite = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "null",
        "sec-fetch-site": "cross-site",
        "content-type": "application/x-www-form-urlencoded",
      },
    });
    expect(nullOriginCrossSite.status).toBe(403);
    const safariNullOriginSameOrigin = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "null",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
      },
    });
    expect(safariNullOriginSameOrigin.status).toBe(303);
    const badCt = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "text/plain",
      },
      body: "csrf=abc",
    });
    expect(badCt.status).toBe(415);

    // 3. Start login -> sets opaque 43-char __Host-mp_login (SameSite=Strict, HttpOnly, Secure, Path=/)
    const startResp = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.10",
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Firefox/135.0",
      },
    });
    expect(startResp.status).toBe(303);
    const rawLoginSetCookie = getRawSetCookie(startResp, "__Host-mp_login")!;
    expect(rawLoginSetCookie).toContain("HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=300");
    const loginBinding = extractCookieValue(startResp, "__Host-mp_login")!;
    expect(loginBinding).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // Duplicate login cookie OR Unicode-whitespace-prefixed cookie MUST NOT bypass __Host-!
    const dupCookieResp = await pFetch("/account/login", {
      headers: {
        cookie: `__Host-mp_login=${"A".repeat(43)}; __Host-mp_login=${loginBinding}`,
      },
    });
    expect(dupCookieResp.status).toBe(200);
    expect(getRawSetCookie(dupCookieResp, "__Host-mp_login")).toContain("Max-Age=0");
    expect(await dupCookieResp.text()).toContain("Get a sign-in code");

    const pendingPage = await pFetch("/account/login", {
      headers: { cookie: `__Host-mp_login=${loginBinding}` },
    });
    expect(pendingPage.status).toBe(200);
    const pendingHtml = await pendingPage.text();
    const { userCode, fp: browserFp } = extractUserCodeAndFp(pendingHtml);
    const csrfComplete = extractFormCsrf(pendingHtml, "/account/login/complete");
    const csrfCancel = extractFormCsrf(pendingHtml, "/account/login/cancel");
    // Action-scoped HMAC CSRF: cancel token MUST NOT work on /complete!
    expect(csrfComplete).not.toBe(csrfCancel);

    const crossActionCsrf = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${loginBinding}`,
      },
      body: `csrf=${csrfCancel}`,
    });
    expect(crossActionCsrf.status).toBe(403);

    // 4. Two-step phishing-resistant inspect -> returns matching browser_fingerprint & client summary
    const inspectResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/inspect",
        keyid: `${pilot.accountId}.${dev2Id}`,
        signingKey: dev2.privateKey,
        bodyObj: { user_code: userCode.toLowerCase().replace("0", "O") },
      }),
    );
    expect(inspectResp.status).toBe(200);
    const inspectJson = (await inspectResp.json()) as {
      pending: boolean;
      browser_fingerprint: string;
      requester_client: string;
    };
    expect(inspectJson.pending).toBe(true);
    expect(inspectJson.browser_fingerprint).toBe(browserFp);
    expect(inspectJson.requester_client).toBe("Firefox / macOS");

    // 5. Device #2 approves the code -> returns matching browser_fingerprint; replay fails (404)
    const approveResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/approve",
        keyid: `${pilot.accountId}.${dev2Id}`,
        signingKey: dev2.privateKey,
        bodyObj: { user_code: userCode },
      }),
    );
    expect(approveResp.status).toBe(200);
    const approveJson = (await approveResp.json()) as {
      approved: boolean;
      scope: string;
      approved_device_id: number;
      browser_fingerprint: string;
    };
    expect(approveJson.approved).toBe(true);
    expect(approveJson.scope).toBe("web_account_portal");
    expect(approveJson.approved_device_id).toBe(dev2Id);
    expect(approveJson.browser_fingerprint).toBe(browserFp);

    const replayApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/approve",
        keyid: `${pilot.accountId}.${dev2Id}`,
        signingKey: dev2.privateKey,
        bodyObj: { user_code: userCode },
      }),
    );
    expect(replayApprove.status).toBe(404);

    // 6. Concurrent Promise.all([complete, complete]) -> EXACTLY ONE succeeds & mints a session!
    const completeReqInit: RequestInit = {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${loginBinding}`,
      },
      body: `csrf=${csrfComplete}`,
    };
    const [c1, c2] = await Promise.all([
      pFetch("/account/login/complete", completeReqInit),
      pFetch("/account/login/complete", completeReqInit),
    ]);
    const sessions = [
      extractCookieValue(c1, "__Host-mp_session"),
      extractCookieValue(c2, "__Host-mp_session"),
    ].filter((v): v is string => v !== null && v.length > 0);
    expect(sessions.length).toBe(1);
    const sessionCookie = sessions[0]!;
    const winningResp = extractCookieValue(c1, "__Host-mp_session") ? c1 : c2;
    const rawSessSetCookie = getRawSetCookie(winningResp, "__Host-mp_session")!;
    expect(rawSessSetCookie).toContain("HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=");
    // Session Max-Age MUST be capped at dev2's 3600s CWT expiry (NOT 86400s)!
    const maxAgeMatch = rawSessSetCookie.match(/Max-Age=(\d+)/);
    expect(Number(maxAgeMatch![1])).toBeLessThanOrEqual(3600);

    // 7. Authenticated dashboard renders Safety Number, friend @handle, friend Safety Number, client summary, & escapes XSS!
    const dashResp = await pFetch("/account/", {
      headers: { cookie: `__Host-mp_session=${sessionCookie}` },
    });
    expect(dashResp.status).toBe(200);
    const dashHtml = await dashResp.text();
    const expectedSn = wasmComputeSafetyNumber(pilot.accountId, pilot.root.publicKey)!;
    const wingmanSn = wasmComputeSafetyNumber(wingman.accountId, wingman.root.publicKey)!;
    expect(dashHtml).toContain("@portal_pilot");
    expect(dashHtml).toContain(expectedSn);
    expect(dashHtml).toContain("@portal_wingman");
    expect(dashHtml).toContain(wingmanSn);
    expect(dashHtml).toContain("Firefox / macOS");
    expect(dashHtml).not.toContain("<script>");
    expect(dashHtml).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");

    // 7b. Actionable Friends List on /account/ <-> live bidirectional sync with client REST API!
    const inv3 = await mintTestInvite({ maxUses: 1 });
    const ally = await registerUser("portal_ally", inv3.inviteSecret);
    const allySn = wasmComputeSafetyNumber(ally.accountId, ally.root.publicKey)!;

    const csrfFriendAdd = extractFormCsrf(dashHtml, "/account/friends/add");
    const csrfFriendBlock = extractFormCsrf(dashHtml, "/account/friends/block");
    const csrfFriendRemove = extractFormCsrf(dashHtml, "/account/friends/remove");

    // Cross-action CSRF token MUST be rejected (403)!
    const wrongActionCsrf = await pFetch("/account/friends/block", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${sessionCookie}`,
      },
      body: `csrf=${csrfFriendAdd}&peer_account_id=${ally.accountId}`,
    });
    expect(wrongActionCsrf.status).toBe(403);

    // Pilot adds @portal_ally directly from /account/ web portal (with leading @ and mixed case!)
    const addAllyResp = await pFetch("/account/friends/add", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${sessionCookie}`,
      },
      body: `csrf=${csrfFriendAdd}&handle=%40Portal_Ally`,
    });
    expect(addAllyResp.status).toBe(303);
    expect(addAllyResp.headers.get("location")).toBe("/account/?friend=sent");

    // Immediately reflected on Ally's client-side GET /v1/friends (state 2 = incoming request)
    // with additive peer_handle, peer_root_pubkey_b64, and canonical peer_safety_number!
    const allyClientFriends1 = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: "/v1/friends",
          keyid: `${ally.accountId}.${ally.deviceId}`,
          signingKey: ally.device.privateKey,
        }),
      )
    ).json()) as {
      friends: Array<{
        peer_account_id: number;
        state: number;
        peer_handle?: string;
        peer_root_pubkey_b64?: string;
        peer_safety_number?: string;
      }>;
    };
    const pilotIncomingEdge = allyClientFriends1.friends.find(
      (e) => e.peer_account_id === pilot.accountId && e.state === 2,
    );
    expect(pilotIncomingEdge).toBeDefined();
    expect(pilotIncomingEdge?.peer_handle).toBe("portal_pilot");
    expect(pilotIncomingEdge?.peer_root_pubkey_b64).toBe(bytesToBase64(pilot.root.publicKey));
    expect(pilotIncomingEdge?.peer_safety_number).toBe(
      wasmComputeSafetyNumber(pilot.accountId, pilot.root.publicKey),
    );

    // Ally signs into /account/, sees Incoming Request from @portal_pilot + Safety Number, and clicks Accept!
    const allyStart = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.30",
      },
    });
    const allyLoginBinding = extractCookieValue(allyStart, "__Host-mp_login")!;
    const allyPendingHtml = await (
      await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${allyLoginBinding}` } })
    ).text();
    const { userCode: allyCode } = extractUserCodeAndFp(allyPendingHtml);
    const allyCsrfComplete = extractFormCsrf(allyPendingHtml, "/account/login/complete");
    expect(
      (
        await SELF.fetch(
          await signedRequest({
            method: "POST",
            pathAndQuery: "/v1/web-sessions/approve",
            keyid: `${ally.accountId}.${ally.deviceId}`,
            signingKey: ally.device.privateKey,
            bodyObj: { user_code: allyCode },
          }),
        )
      ).status,
    ).toBe(200);
    const allyComp = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${allyLoginBinding}`,
      },
      body: `csrf=${allyCsrfComplete}`,
    });
    const allySession = extractCookieValue(allyComp, "__Host-mp_session")!;
    const allyDashHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${allySession}` } })
    ).text();
    expect(allyDashHtml).toContain("Incoming Friend Requests (1)");
    expect(allyDashHtml).toContain("@portal_pilot");
    expect(allyDashHtml).toContain(expectedSn);

    const allyCsrfAccept = extractFormCsrf(allyDashHtml, "/account/friends/accept");
    const acceptResp = await pFetch("/account/friends/accept", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${allySession}`,
      },
      body: `csrf=${allyCsrfAccept}&peer_account_id=${pilot.accountId}`,
    });
    expect(acceptResp.status).toBe(303);
    expect(acceptResp.headers.get("location")).toBe("/account/?friend=accepted");

    // Both Pilot's client API and Pilot's /account/ portal immediately see @portal_ally as Mutual Friend + Safety Number!
    const pilotClientFriends = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: "/v1/friends",
          keyid: `${pilot.accountId}.${pilot.deviceId}`,
          signingKey: pilot.device.privateKey,
        }),
      )
    ).json()) as { friends: Array<{ peer_account_id: number; state: number }> };
    expect(
      pilotClientFriends.friends.some((e) => e.peer_account_id === ally.accountId && e.state === 0),
    ).toBe(true);
    const pilotDash2 = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${sessionCookie}` } })
    ).text();
    expect(pilotDash2).toContain("@portal_ally");
    expect(pilotDash2).toContain(allySn);

    // Pilot blocks @portal_ally from /account/, then unblocks -> reflected immediately in client API!
    const blockResp = await pFetch("/account/friends/block", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${sessionCookie}`,
      },
      body: `csrf=${csrfFriendBlock}&peer_account_id=${ally.accountId}`,
    });
    expect(blockResp.status).toBe(303);
    expect(blockResp.headers.get("location")).toBe("/account/?friend=blocked");

    const pilotClientBlocked = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: "/v1/friends",
          keyid: `${pilot.accountId}.${pilot.deviceId}`,
          signingKey: pilot.device.privateKey,
        }),
      )
    ).json()) as { friends: Array<{ peer_account_id: number; state: number }> };
    expect(
      pilotClientBlocked.friends.some((e) => e.peer_account_id === ally.accountId && e.state === 3),
    ).toBe(true);

    const pilotDashBlocked = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${sessionCookie}` } })
    ).text();
    expect(pilotDashBlocked).toContain("Blocked (1)");
    const csrfFriendUnblock = extractFormCsrf(pilotDashBlocked, "/account/friends/unblock");
    const unblockResp = await pFetch("/account/friends/unblock", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${sessionCookie}`,
      },
      body: `csrf=${csrfFriendUnblock}&peer_account_id=${ally.accountId}`,
    });
    expect(unblockResp.status).toBe(303);
    expect(unblockResp.headers.get("location")).toBe("/account/?friend=unblocked");

    // Pilot removes @portal_wingman from /account/ -> removed from client API immediately!
    const removeWingman = await pFetch("/account/friends/remove", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${sessionCookie}`,
      },
      body: `csrf=${csrfFriendRemove}&peer_account_id=${wingman.accountId}`,
    });
    expect(removeWingman.status).toBe(303);
    expect(removeWingman.headers.get("location")).toBe("/account/?friend=removed");
    const pilotClientAfterRm = (await (
      await SELF.fetch(
        await signedRequest({
          method: "GET",
          pathAndQuery: "/v1/friends",
          keyid: `${pilot.accountId}.${pilot.deviceId}`,
          signingKey: pilot.device.privateKey,
        }),
      )
    ).json()) as { friends: Array<{ peer_account_id: number; state: number }> };
    expect(pilotClientAfterRm.friends.length).toBe(0);

    // Lightweight GET /account/login while signed in -> 302 /account/
    const loginWhenAuthed = await pFetch("/account/login", {
      headers: { cookie: `__Host-mp_session=${sessionCookie}` },
    });
    expect(loginWhenAuthed.status).toBe(302);
    expect(loginWhenAuthed.headers.get("location")).toBe("/account/");

    // 8. Root session cannot be revoked by a device-approved session; "Sign out all" bumps epoch
    //    and invalidates pre-approved uncompleted codes!
    const startRoot = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.20",
      },
    });
    const rootLoginBinding = extractCookieValue(startRoot, "__Host-mp_login")!;
    const rootPendingHtml = await (
      await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${rootLoginBinding}` } })
    ).text();
    const { userCode: rootCode } = extractUserCodeAndFp(rootPendingHtml);
    const rootCsrfComplete = extractFormCsrf(rootPendingHtml, "/account/login/complete");

    const rootApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/approve",
        keyid: `${pilot.accountId}.root`,
        signingKey: pilot.root.privateKey,
        bodyObj: { user_code: rootCode },
      }),
    );
    expect(rootApprove.status).toBe(200);

    const rootComp = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${rootLoginBinding}`,
      },
      body: `csrf=${rootCsrfComplete}`,
    });
    const rootSessCookie = extractCookieValue(rootComp, "__Host-mp_session")!;
    expect(rootSessCookie).toMatch(new RegExp(`^${pilot.accountId}\\.[A-Za-z0-9_-]{43}$`));

    // Also approve a 3rd login BEFORE sign-out-all to verify session_epoch blocks it afterward!
    const startPre = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.21",
      },
    });
    const preBinding = extractCookieValue(startPre, "__Host-mp_login")!;
    const preHtml = await (
      await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${preBinding}` } })
    ).text();
    const { userCode: preCode } = extractUserCodeAndFp(preHtml);
    const preCsrfComplete = extractFormCsrf(preHtml, "/account/login/complete");
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/approve",
        keyid: `${pilot.accountId}.${dev2Id}`,
        signingKey: dev2.privateKey,
        bodyObj: { user_code: preCode },
      }),
    );

    // Root session runs "Sign out all" -> kills device session, root session, AND invalidates pre-approved code!
    const rootDashHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${rootSessCookie}` } })
    ).text();
    const rootCsrfRevokeAll = extractFormCsrf(rootDashHtml, "/account/sessions/revoke-all");
    const revokeAll = await pFetch("/account/sessions/revoke-all", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${rootSessCookie}`,
      },
      body: `csrf=${rootCsrfRevokeAll}`,
    });
    expect(revokeAll.status).toBe(303);
    expect(revokeAll.headers.get("location")).toBe("/account/login?signed_out=1");

    // Pre-approved code from before revoke-all MUST fail due to bumped session_epoch!
    const stalePreComplete = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${preBinding}`,
      },
      body: `csrf=${preCsrfComplete}`,
    });
    expect(stalePreComplete.status).toBe(303);
    expect(stalePreComplete.headers.get("location")).toBe("/account/login?expired=1");
    expect(extractCookieValue(stalePreComplete, "__Host-mp_session")).toBeNull();

    // 9. Cascading device revocation: open a new dev2 session, then revoke dev2 -> immediately terminated!
    const sDev2 = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.22",
      },
    });
    const bDev2 = extractCookieValue(sDev2, "__Host-mp_login")!;
    const hDev2 = await (
      await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${bDev2}` } })
    ).text();
    const { userCode: codeDev2 } = extractUserCodeAndFp(hDev2);
    const csrfDev2 = extractFormCsrf(hDev2, "/account/login/complete");
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/web-sessions/approve",
        keyid: `${pilot.accountId}.${dev2Id}`,
        signingKey: dev2.privateKey,
        bodyObj: { user_code: codeDev2 },
      }),
    );
    const compDev2 = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${bDev2}`,
      },
      body: `csrf=${csrfDev2}`,
    });
    const sessDev2 = extractCookieValue(compDev2, "__Host-mp_session")!;
    expect((await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${sessDev2}` } })).status).toBe(200);

    const revokeDev2 = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/devices/${dev2Id}`,
        keyid: `${pilot.accountId}.root`,
        signingKey: pilot.root.privateKey,
      }),
    );
    expect(revokeDev2.status).toBe(200);

    const dashAfterRevoke = await pFetch("/account/", {
      headers: { cookie: `__Host-mp_session=${sessDev2}` },
    });
    expect(dashAfterRevoke.status).toBe(303);
    expect(dashAfterRevoke.headers.get("location")).toBe("/account/login?expired=1");

    // 10. Durable per-IP-prefix cap (max 5 active pending rows per IP in D1 -> 6th rejected with rate_limited!)
    for (let i = 0; i < 5; i++) {
      const okStart = await pFetch("/account/login/start", {
        method: "POST",
        headers: {
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "content-type": "application/x-www-form-urlencoded",
          "cf-connecting-ip": "198.51.100.77",
        },
      });
      expect(okStart.status).toBe(303);
      expect(okStart.headers.get("location")).toBe("/account/login");
    }
    const sixthStart = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "198.51.100.77",
      },
    });
    expect(sixthStart.status).toBe(303);
    expect(sixthStart.headers.get("location")).toBe("/account/login?rate_limited=1");
  });

  it("6. Identity Portability: root recover-lookup and Primary-Initiated AccountDO-Authoritative Device Linking", async () => {
    const inv = await mintTestInvite({ maxUses: 2 });
    const owner = await registerUser("port_owner", inv.inviteSecret);
    const stranger = await registerUser("port_stranger", inv.inviteSecret);
    const expectedSn = wasmComputeSafetyNumber(owner.accountId, owner.root.publicKey)!;

    // -----------------------------------------------------------------------
    // Part A: POST /v1/accounts/recover-lookup (lost laptop recovery via root key ONLY)
    // -----------------------------------------------------------------------
    const ownerRootSha = await sha256(owner.root.publicKey);
    const ownerRecKeyId = `rec.${bytesToHex(ownerRootSha.subarray(0, 16))}`;

    // 1. Wrong signing key rejected BEFORE touching D1 (401 invalid_signature)
    const imposter = await genEd25519();
    const badSigRec = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/accounts/recover-lookup",
        keyid: ownerRecKeyId,
        signingKey: imposter.privateKey,
        bodyObj: { root_pubkey_b64: bytesToBase64(owner.root.publicKey) },
        extraHeaders: { "cf-connecting-ip": "203.0.113.50" },
      }),
    );
    expect(badSigRec.status).toBe(401);

    // 2. Unregistered valid root key -> 404 not_found
    const unknownRoot = await genEd25519();
    const unknownRecKeyId = `rec.${bytesToHex((await sha256(unknownRoot.publicKey)).subarray(0, 16))}`;
    const unknownRec = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/accounts/recover-lookup",
        keyid: unknownRecKeyId,
        signingKey: unknownRoot.privateKey,
        bodyObj: { root_pubkey_b64: bytesToBase64(unknownRoot.publicKey) },
        extraHeaders: { "cf-connecting-ip": "203.0.113.51" },
      }),
    );
    expect(unknownRec.status).toBe(404);

    // 3. Valid root key recovers account_id, handle, safety_number, and devices; replay rejected (401)!
    const recNonce = randomNonce();
    const recReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/accounts/recover-lookup",
      keyid: ownerRecKeyId,
      signingKey: owner.root.privateKey,
      nonceOverride: recNonce,
      bodyObj: { root_pubkey_b64: bytesToBase64(owner.root.publicKey) },
      extraHeaders: { "cf-connecting-ip": "203.0.113.52" },
    });
    const recResp = await SELF.fetch(recReq.clone());
    expect(recResp.status).toBe(200);
    const recJson = (await recResp.json()) as {
      account_id: number;
      handle: string;
      safety_number: string;
      devices: Array<{ device_id: number }>;
    };
    expect(recJson.account_id).toBe(owner.accountId);
    expect(recJson.handle).toBe("port_owner");
    expect(recJson.safety_number).toBe(expectedSn);
    expect(recJson.devices.some((d) => d.device_id === owner.deviceId)).toBe(true);

    // Replay of exact recover-lookup request MUST be rejected by AccountDO nonce_replay_root!
    const recReplay = await SELF.fetch(recReq);
    expect(recReplay.status).toBe(401);
    expect(((await recReplay.json()) as { error: string }).error).toBe("replay");

    // -----------------------------------------------------------------------
    // Part B: Primary-Initiated AccountDO-Authoritative Device Linking
    //   POST /v1/device-links/{create,claim,inspect,approve,poll}
    // -----------------------------------------------------------------------
    const newDev = await genEd25519();
    const newDevLinkKeyId = `link.${bytesToHex((await sha256(newDev.publicKey)).subarray(0, 16))}`;

    // 1. Non-root device MUST be rejected (403) on /create, /inspect, /approve!
    const devCreate = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/create",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { device_label: "workstation" },
      }),
    );
    expect(devCreate.status).toBe(403);

    // 2. Primary (.root) creates link code -> 201 { link_code, expires_at_ms }
    const createResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/create",
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { device_label: "workstation" },
      }),
    );
    expect(createResp.status).toBe(201);
    const created = (await createResp.json()) as { link_code: string; expires_at_ms: number };
    expect(created.link_code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);

    // Before claim, owner's /inspect shows waiting_for_device, while stranger's /inspect gets 404!
    const earlyInspect = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/inspect",
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { link_code: created.link_code },
      }),
    );
    expect(earlyInspect.status).toBe(200);
    expect(((await earlyInspect.json()) as { state: string }).state).toBe("waiting_for_device");

    const strangerInspect = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/inspect",
        keyid: `${stranger.accountId}.root`,
        signingKey: stranger.root.privateKey,
        bodyObj: { link_code: created.link_code },
      }),
    );
    expect(strangerInspect.status).toBe(404);

    // 3. C1/BiDi spoofing label rejected (400 invalid_device_label) on /claim!
    const bidiClaim = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/claim",
        keyid: newDevLinkKeyId,
        signingKey: newDev.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(newDev.publicKey),
          device_label: "laptop\u202espoof",
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.60" },
      }),
    );
    expect(bidiClaim.status).toBe(400);

    // Wrong signature rejected on /claim (401)
    const badClaim = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/claim",
        keyid: newDevLinkKeyId,
        signingKey: imposter.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(newDev.publicKey),
          device_label: "workstation",
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.60" },
      }),
    );
    expect(badClaim.status).toBe(401);

    // 4. Valid new device claims link -> 200 { poll_token, device_fingerprint (128-bit mpdevfp2), expires_at_ms }
    //    AND exact-request replay is rejected (401 replay) AND second claimer is rejected (404)!
    const claimReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/device-links/claim",
      keyid: newDevLinkKeyId,
      signingKey: newDev.privateKey,
      bodyObj: {
        link_code: created.link_code,
        device_pubkey_b64: bytesToBase64(newDev.publicKey),
        device_label: "workstation",
      },
      extraHeaders: { "cf-connecting-ip": "203.0.113.61" },
    });
    const claimResp = await SELF.fetch(claimReq.clone());
    expect(claimResp.status).toBe(200);
    const claimed = (await claimResp.json()) as {
      poll_token: string;
      device_fingerprint: string;
      expires_at_ms: number;
      account_id?: number;
    };
    expect(claimed.poll_token).toMatch(/^mpdl1_[A-Za-z0-9_-]{43}$/);
    expect(claimed.device_fingerprint).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}$/,
    );
    // Zero account_id leak before approval!
    expect(claimed.account_id).toBeUndefined();

    // Replay of exact /claim request -> 401 replay!
    const claimReplay = await SELF.fetch(claimReq);
    expect(claimReplay.status).toBe(401);
    expect(((await claimReplay.json()) as { error: string }).error).toBe("replay");

    // Second claimer racing on already-claimed code -> 404 invalid_or_expired_link!
    const imposterLinkKeyId = `link.${bytesToHex((await sha256(imposter.publicKey)).subarray(0, 16))}`;
    const secondClaim = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/claim",
        keyid: imposterLinkKeyId,
        signingKey: imposter.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(imposter.publicKey),
          device_label: "imposter",
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.62" },
      }),
    );
    expect(secondClaim.status).toBe(404);

    // 5. Poll before approval -> 202 pending; replay of exact poll -> 401 replay; wrong key -> 404!
    const earlyPollReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/device-links/poll",
      keyid: newDevLinkKeyId,
      signingKey: newDev.privateKey,
      bodyObj: {
        link_code: created.link_code,
        poll_token: claimed.poll_token,
        device_pubkey_b64: bytesToBase64(newDev.publicKey),
      },
      extraHeaders: { "cf-connecting-ip": "203.0.113.61" },
    });
    expect((await SELF.fetch(earlyPollReq.clone())).status).toBe(202);
    expect((await SELF.fetch(earlyPollReq)).status).toBe(401);

    const stolenPoll = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/poll",
        keyid: imposterLinkKeyId,
        signingKey: imposter.privateKey,
        bodyObj: {
          link_code: created.link_code,
          poll_token: claimed.poll_token,
          device_pubkey_b64: bytesToBase64(imposter.publicKey),
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.62" },
      }),
    );
    expect(stolenPoll.status).toBe(404);

    // 6. Primary (.root) inspects -> pending_approval with matching 128-bit fingerprint!
    //    (Stranger .root STILL gets 404; non-root device gets 403!)
    const devInspect = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/inspect",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { link_code: created.link_code },
      }),
    );
    expect(devInspect.status).toBe(403);

    const aliasedCode = created.link_code.toLowerCase().replace(/0/g, "o").replace(/1/g, "l");
    const rootInspect = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/inspect",
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { link_code: aliasedCode },
      }),
    );
    expect(rootInspect.status).toBe(200);
    const inspJson = (await rootInspect.json()) as {
      state: string;
      device_pubkey_b64: string;
      device_fingerprint: string;
      device_label: string;
    };
    expect(inspJson.state).toBe("pending_approval");
    expect(inspJson.device_pubkey_b64).toBe(bytesToBase64(newDev.publicKey));
    expect(inspJson.device_fingerprint).toBe(claimed.device_fingerprint);
    expect(inspJson.device_label).toBe("workstation");

    // 7. Anti-swap check & cross-account approve check:
    const nowSec = Math.floor(Date.now() / 1000);
    const badCwt = await mintDeviceCwt(owner.root, imposter.publicKey, nowSec - 5, nowSec + 86_400);
    const swapApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/approve",
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(imposter.publicKey),
          device_cwt_b64: bytesToBase64(badCwt),
        },
      }),
    );
    expect(swapApprove.status).toBe(409);

    const strangerCwt = await mintDeviceCwt(
      stranger.root,
      newDev.publicKey,
      nowSec - 5,
      nowSec + 86_400,
    );
    const strangerApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/approve",
        keyid: `${stranger.accountId}.root`,
        signingKey: stranger.root.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(newDev.publicKey),
          device_cwt_b64: bytesToBase64(strangerCwt),
        },
      }),
    );
    expect(strangerApprove.status).toBe(404);

    // 8. Valid .root approval atomically enrolls device + updates device_links in ONE AccountDO tx!
    const newDevCwt = await mintDeviceCwt(owner.root, newDev.publicKey, nowSec - 5, nowSec + 86_400);
    const rootApprove = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/approve",
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: {
          link_code: created.link_code,
          device_pubkey_b64: bytesToBase64(newDev.publicKey),
          device_cwt_b64: bytesToBase64(newDevCwt),
          device_label: "workstation-prod",
        },
      }),
    );
    expect(rootApprove.status).toBe(200);
    const appJson = (await rootApprove.json()) as {
      approved: boolean;
      device_id: number;
      device_label: string;
      device_fingerprint: string;
    };
    expect(appJson.approved).toBe(true);
    expect(appJson.device_label).toBe("workstation-prod");
    expect(appJson.device_fingerprint).toBe(claimed.device_fingerprint);

    // 9. Poll collects CWT (200); exact-request replay -> 401 replay; fresh-nonce retry within 60s -> 200 idempotent!
    const pollWinReq = await signedRequest({
      method: "POST",
      pathAndQuery: "/v1/device-links/poll",
      keyid: newDevLinkKeyId,
      signingKey: newDev.privateKey,
      bodyObj: {
        link_code: created.link_code,
        poll_token: claimed.poll_token,
        device_pubkey_b64: bytesToBase64(newDev.publicKey),
      },
      extraHeaders: { "cf-connecting-ip": "203.0.113.61" },
    });
    const pollWinResp = await SELF.fetch(pollWinReq.clone());
    expect(pollWinResp.status).toBe(200);
    const pollJson = (await pollWinResp.json()) as {
      status: string;
      account_id: number;
      handle: string;
      device_id: number;
      root_pubkey_b64: string;
      device_cwt_b64: string;
      safety_number: string;
    };
    expect(pollJson.status).toBe("approved");
    expect(pollJson.account_id).toBe(owner.accountId);
    expect(pollJson.handle).toBe("port_owner");
    expect(pollJson.device_id).toBe(appJson.device_id);
    expect(pollJson.device_cwt_b64).toBe(bytesToBase64(newDevCwt));
    expect(pollJson.safety_number).toBe(expectedSn);

    // Exact replay of winning poll -> 401 replay!
    expect((await SELF.fetch(pollWinReq)).status).toBe(401);

    // Fresh-nonce retry within 60s window (flaky Wi-Fi recovery) -> 200 with identical credentials!
    const retryPollResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/poll",
        keyid: newDevLinkKeyId,
        signingKey: newDev.privateKey,
        bodyObj: {
          link_code: created.link_code,
          poll_token: claimed.poll_token,
          device_pubkey_b64: bytesToBase64(newDev.publicKey),
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.61" },
      }),
    );
    expect(retryPollResp.status).toBe(200);
    expect(((await retryPollResp.json()) as { device_id: number }).device_id).toBe(appJson.device_id);

    // Newly linked device immediately authenticates against GET /v1/accounts/me!
    const meAsLinked = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/accounts/me",
        keyid: `${owner.accountId}.${pollJson.device_id}`,
        signingKey: newDev.privateKey,
      }),
    );
    expect(meAsLinked.status).toBe(200);

    // 10. Mid-link revocation: if root revokes the newly enrolled device BEFORE /poll, /poll returns 404!
    const c3 = (await (
      await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/device-links/create",
          keyid: `${owner.accountId}.root`,
          signingKey: owner.root.privateKey,
          bodyObj: { device_label: "revoked-mid" },
        }),
      )
    ).json()) as { link_code: string };
    const dev3 = await genEd25519();
    const dev3LinkKeyId = `link.${bytesToHex((await sha256(dev3.publicKey)).subarray(0, 16))}`;
    const cl3 = (await (
      await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/device-links/claim",
          keyid: dev3LinkKeyId,
          signingKey: dev3.privateKey,
          bodyObj: {
            link_code: c3.link_code,
            device_pubkey_b64: bytesToBase64(dev3.publicKey),
            device_label: "revoked-mid",
          },
          extraHeaders: { "cf-connecting-ip": "203.0.113.65" },
        }),
      )
    ).json()) as { poll_token: string };
    const dev3Cwt = await mintDeviceCwt(owner.root, dev3.publicKey, nowSec - 5, nowSec + 86_400);
    const a3 = (await (
      await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/device-links/approve",
          keyid: `${owner.accountId}.root`,
          signingKey: owner.root.privateKey,
          bodyObj: {
            link_code: c3.link_code,
            device_pubkey_b64: bytesToBase64(dev3.publicKey),
            device_cwt_b64: bytesToBase64(dev3Cwt),
          },
        }),
      )
    ).json()) as { device_id: number };

    // Root immediately revokes dev3 BEFORE dev3 polls!
    const rev3 = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/devices/${a3.device_id}`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
      }),
    );
    expect(rev3.status).toBe(200);

    const pollAfterRevoke = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/poll",
        keyid: dev3LinkKeyId,
        signingKey: dev3.privateKey,
        bodyObj: {
          link_code: c3.link_code,
          poll_token: cl3.poll_token,
          device_pubkey_b64: bytesToBase64(dev3.publicKey),
        },
        extraHeaders: { "cf-connecting-ip": "203.0.113.65" },
      }),
    );
    expect(pollAfterRevoke.status).toBe(404);

    // 11. Per-account active link cap (<= 3 active links per account -> 4th rejected with 429!)
    for (let i = 0; i < 3; i++) {
      const r = await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/device-links/create",
          keyid: `${stranger.accountId}.root`,
          signingKey: stranger.root.privateKey,
          bodyObj: { device_label: `cap-${i}` },
        }),
      );
      expect(r.status).toBe(201);
    }
    const fourth = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/device-links/create",
        keyid: `${stranger.accountId}.root`,
        signingKey: stranger.root.privateKey,
        bodyObj: { device_label: "cap-4" },
      }),
    );
    expect(fourth.status).toBe(429);
  });

  it("7. Stage 1 WebAuthn Passkeys on /account/ (ES256 P-256 + EdDSA, replay, wrong-origin, sign-counter CAS, friends, cascade delete)", async () => {
    const portalRpc = new PortalRpc(
      { waitUntil: () => {}, passThroughOnException: () => {}, props: {} } as unknown as ExecutionContext,
      env,
    );
    const portalEnv: PortalEnv = {
      PORTAL_RPC: portalRpc,
      ALLOWED_PORTAL_HOST: "multiplayer.tech",
      API_BASE_URL: `https://${AUTHORITY}`,
    };
    const pFetch = (path: string, init?: RequestInit) =>
      handlePortalFetch(new Request(`https://multiplayer.tech${path}`, init), portalEnv);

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
    const extractInputVal = (html: string, inputName: string): string => {
      const m = html.match(new RegExp(`name="${inputName}"\\s+value="([^"]+)"`));
      expect(m, `missing input ${inputName}`).not.toBeNull();
      return m![1]!;
    };
    const extractFormCsrf = (html: string, actionPath: string): string => {
      const escaped = actionPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const m = html.match(
        new RegExp(`action="${escaped}"[^>]*>[\\s\\S]*?name="csrf"\\s+value="([0-9a-f]{64})"`),
      );
      expect(m, `missing csrf for ${actionPath}`).not.toBeNull();
      return m![1]!;
    };

    // Helper: convert raw 64-byte ECDSA (r || s) into strict ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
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

    const buildAuthData = async (
      rpId: string,
      flags: number,
      signCount: number,
      attested?: { credId: Uint8Array; coseKey: Uint8Array },
    ): Promise<Uint8Array> => {
      const rpHash = await sha256(enc.encode(rpId));
      const hdr = new Uint8Array(37);
      hdr.set(rpHash, 0);
      hdr[32] = flags;
      new DataView(hdr.buffer).setUint32(33, signCount, false);
      if (!attested) return hdr;
      const aaguid = new Uint8Array(16);
      const lenBytes = new Uint8Array(2);
      new DataView(lenBytes.buffer).setUint16(0, attested.credId.byteLength, false);
      return concatBytes([hdr, aaguid, lenBytes, attested.credId, attested.coseKey]);
    };

    const buildAttestationObj = (authData: Uint8Array): Uint8Array =>
      concatBytes([
        new Uint8Array([0xa3]),
        cborText("fmt"),
        cborText("none"),
        cborText("attStmt"),
        new Uint8Array([0xa0]),
        cborText("authData"),
        cborBytes(authData),
      ]);

    const inv = await mintTestInvite({ maxUses: 2 });
    const owner = await registerUser("pk_owner", inv.inviteSecret);
    const friend = await registerUser("pk_friend", inv.inviteSecret);

    // 1. /account/passkey.js serves strict-CSP self-hosted JS; /account/login exposes Passkey button
    const jsResp = await pFetch("/account/passkey.js");
    expect(jsResp.status).toBe(200);
    expect(jsResp.headers.get("content-type")).toContain("application/javascript");
    expect(jsResp.headers.get("content-security-policy")).toContain("script-src 'self'");
    const loginHtml = await (await pFetch("/account/login")).text();
    expect(loginHtml).toContain("mp-passkey-login-btn");
    expect(loginHtml).toContain('<script src="/account/passkey.js" defer></script>');

    // 2. Open initial device-approved web session to enroll a Passkey
    const s0 = await pFetch("/account/login/start", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": "203.0.113.90",
      },
    });
    const loginBind = extractCookieValue(s0, "__Host-mp_login")!;
    const pendHtml = await (
      await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${loginBind}` } })
    ).text();
    const userCode = pendHtml.match(/class="portal-code"><code>([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})<\/code>/)![1]!;
    const csrfComp = extractFormCsrf(pendHtml, "/account/login/complete");
    expect(
      (
        await SELF.fetch(
          await signedRequest({
            method: "POST",
            pathAndQuery: "/v1/web-sessions/approve",
            keyid: `${owner.accountId}.${owner.deviceId}`,
            signingKey: owner.device.privateKey,
            bodyObj: { user_code: userCode },
          }),
        )
      ).status,
    ).toBe(200);
    const comp = await pFetch("/account/login/complete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_login=${loginBind}`,
      },
      body: `csrf=${csrfComp}`,
    });
    const devSession = extractCookieValue(comp, "__Host-mp_session")!;
    const dashHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${devSession}` } })
    ).text();
    const csrfRegOpt = extractInputVal(dashHtml, "csrf_options");
    const csrfRegVer = extractInputVal(dashHtml, "csrf_verify");

    // Wrong CSRF rejected (403) on /account/passkey/register/options
    const badCsrfReg = await pFetch("/account/passkey/register/options", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "x-mp-csrf": csrfRegVer, // wrong action!
        cookie: `__Host-mp_session=${devSession}`,
      },
      body: "{}",
    });
    expect(badCsrfReg.status).toBe(403);

    // 3. Register a real WebCrypto ECDSA P-256 (ES256 alg = -7) Passkey!
    const regOptResp = await pFetch("/account/passkey/register/options", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "x-mp-csrf": csrfRegOpt,
        cookie: `__Host-mp_session=${devSession}`,
      },
      body: "{}",
    });
    expect(regOptResp.status).toBe(200);
    const regChalCookie = extractCookieValue(regOptResp, "__Host-mp_pk_chal")!;
    const regOpts = (await regOptResp.json()) as { ok: boolean; challenge: string; rpId: string };
    expect(regOpts.ok).toBe(true);
    expect(regOpts.rpId).toBe("multiplayer.tech");

    const p256Kp = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const p256Raw = new Uint8Array(
      (await crypto.subtle.exportKey("raw", p256Kp.publicKey)) as ArrayBuffer,
    );
    expect(p256Raw.byteLength).toBe(65);
    const p256CoseKey = concatBytes([
      new Uint8Array([0xa5]),
      cborInt(1),
      cborInt(2), // EC2
      cborInt(3),
      cborInt(-7), // ES256
      cborInt(-1),
      cborInt(1), // P-256
      cborInt(-2),
      cborBytes(p256Raw.subarray(1, 33)),
      cborInt(-3),
      cborBytes(p256Raw.subarray(33, 65)),
    ]);
    const p256CredId = new Uint8Array(32);
    crypto.getRandomValues(p256CredId);
    // flags: UP(0x01) | UV(0x04) | BS(0x10) | AT(0x40) = 0x55; signCount = 1
    const regAuthData = await buildAuthData("multiplayer.tech", 0x55, 1, {
      credId: p256CredId,
      coseKey: p256CoseKey,
    });
    const regAttObj = buildAttestationObj(regAuthData);
    const regClientData = enc.encode(
      JSON.stringify({
        type: "webauthn.create",
        challenge: regOpts.challenge,
        origin: "https://multiplayer.tech",
        crossOrigin: false,
      }),
    );

    const regVerResp = await pFetch("/account/passkey/register/verify", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "x-mp-csrf": csrfRegVer,
        cookie: `__Host-mp_session=${devSession}; __Host-mp_pk_chal=${regChalCookie}`,
      },
      body: JSON.stringify({
        label: "MacBook Touch ID",
        attestation_object_b64u: bytesToBase64Url(regAttObj),
        client_data_json_b64u: bytesToBase64Url(regClientData),
      }),
    });
    expect(regVerResp.status).toBe(200);
    const regVerJson = (await regVerResp.json()) as { ok: boolean; passkey_id: number };
    expect(regVerJson.ok).toBe(true);
    const passkeyId = regVerJson.passkey_id;

    // 4. Passwordless 1-click Passkey Login (no username, no terminal!)
    const logOptResp = await pFetch("/account/passkey/login/options", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.91",
      },
      body: "{}",
    });
    expect(logOptResp.status).toBe(200);
    const logChalCookie = extractCookieValue(logOptResp, "__Host-mp_pk_chal")!;
    const logOpts = (await logOptResp.json()) as { ok: boolean; challenge: string };

    // Wrong origin in clientDataJSON MUST be rejected (and consumes the single-use challenge!)
    const evilCd = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: logOpts.challenge,
        origin: "https://evil.multiplayer.tech",
        crossOrigin: false,
      }),
    );
    const assertAuthData2 = await buildAuthData("multiplayer.tech", 0x05, 2);
    const evilSigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        p256Kp.privateKey,
        concatBytes([assertAuthData2, await sha256(evilCd)]),
      ),
    );
    const evilLoginResp = await pFetch("/account/passkey/login/verify", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        cookie: `__Host-mp_pk_chal=${logChalCookie}`,
        "cf-connecting-ip": "203.0.113.91",
      },
      body: JSON.stringify({
        credential_id_b64u: bytesToBase64Url(p256CredId),
        authenticator_data_b64u: bytesToBase64Url(assertAuthData2),
        client_data_json_b64u: bytesToBase64Url(evilCd),
        signature_b64u: bytesToBase64Url(rawP256ToDer(evilSigRaw)),
      }),
    });
    expect(evilLoginResp.status).toBe(401);

    // Valid P-256 assertion with fresh challenge & signCount = 2 -> 200 + __Host-mp_session!
    const logOpt2 = await pFetch("/account/passkey/login/options", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.91",
      },
      body: "{}",
    });
    const logChalCookie2 = extractCookieValue(logOpt2, "__Host-mp_pk_chal")!;
    const logOpts2 = (await logOpt2.json()) as { challenge: string };
    const goodCd = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: logOpts2.challenge,
        origin: "https://multiplayer.tech",
        crossOrigin: false,
      }),
    );
    const goodSigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        p256Kp.privateKey,
        concatBytes([assertAuthData2, await sha256(goodCd)]),
      ),
    );
    const loginPayload = JSON.stringify({
      credential_id_b64u: bytesToBase64Url(p256CredId),
      authenticator_data_b64u: bytesToBase64Url(assertAuthData2),
      client_data_json_b64u: bytesToBase64Url(goodCd),
      signature_b64u: bytesToBase64Url(rawP256ToDer(goodSigRaw)),
    });
    const goodLoginResp = await pFetch("/account/passkey/login/verify", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        cookie: `__Host-mp_pk_chal=${logChalCookie2}`,
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) Safari/605.1",
        "cf-connecting-ip": "203.0.113.91",
      },
      body: loginPayload,
    });
    expect(goodLoginResp.status).toBe(200);
    const pkSession = extractCookieValue(goodLoginResp, "__Host-mp_session")!;
    expect(pkSession).toMatch(new RegExp(`^${owner.accountId}\\.[A-Za-z0-9_-]{43}$`));

    // Replay of same challenge -> 400 challenge_expired!
    const replayLogin = await pFetch("/account/passkey/login/verify", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        cookie: `__Host-mp_pk_chal=${logChalCookie2}`,
        "cf-connecting-ip": "203.0.113.91",
      },
      body: loginPayload,
    });
    expect(replayLogin.status).toBe(400);

    // Sign-counter regression (signCount = 2 again, <= stored 2) MUST be rejected (401)!
    const logOpt3 = await pFetch("/account/passkey/login/options", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.91",
      },
      body: "{}",
    });
    const logChalCookie3 = extractCookieValue(logOpt3, "__Host-mp_pk_chal")!;
    const logOpts3 = (await logOpt3.json()) as { challenge: string };
    const regressCd = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: logOpts3.challenge,
        origin: "https://multiplayer.tech",
        crossOrigin: false,
      }),
    );
    const regressSigRaw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        p256Kp.privateKey,
        concatBytes([assertAuthData2, await sha256(regressCd)]),
      ),
    );
    const regressResp = await pFetch("/account/passkey/login/verify", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/json",
        cookie: `__Host-mp_pk_chal=${logChalCookie3}`,
        "cf-connecting-ip": "203.0.113.91",
      },
      body: JSON.stringify({
        credential_id_b64u: bytesToBase64Url(p256CredId),
        authenticator_data_b64u: bytesToBase64Url(assertAuthData2),
        client_data_json_b64u: bytesToBase64Url(regressCd),
        signature_b64u: bytesToBase64Url(rawP256ToDer(regressSigRaw)),
      }),
    });
    expect(regressResp.status).toBe(401);
    expect(((await regressResp.json()) as { error: string }).error).toBe("sign_count_regression");

    // 5. Passkey-authenticated session opens /account/ and can manage Friends List!
    const pkDashHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${pkSession}` } })
    ).text();
    expect(pkDashHtml).toContain("MacBook Touch ID");
    expect(pkDashHtml).toContain(`passkey #${passkeyId}`);
    const pkCsrfFriendAdd = extractFormCsrf(pkDashHtml, "/account/friends/add");
    const pkAddFriend = await pFetch("/account/friends/add", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${pkSession}`,
      },
      body: `csrf=${pkCsrfFriendAdd}&handle=pk_friend`,
    });
    expect(pkAddFriend.status).toBe(303);
    expect(pkAddFriend.headers.get("location")).toBe("/account/?friend=sent");

    // 6. Deleting the passkey immediately terminates its active web session (cascading revoke)!
    const pkCsrfDelete = extractFormCsrf(pkDashHtml, "/account/passkey/delete");
    const delResp = await pFetch("/account/passkey/delete", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${pkSession}`,
      },
      body: `csrf=${pkCsrfDelete}&passkey_id=${passkeyId}`,
    });
    expect(delResp.status).toBe(303);
    expect(delResp.headers.get("location")).toBe("/account/login?signed_out=1");

    const afterDel = await pFetch("/account/", {
      headers: { cookie: `__Host-mp_session=${pkSession}` },
    });
    expect(afterDel.status).toBe(303);
    expect(afterDel.headers.get("location")).toBe("/account/login?expired=1");
  });

  it("8. Actionable Active Parties on /account/ (enriched roster, Leave, leader-only Disband, CSRF)", async () => {
    const inv = await mintTestInvite({ maxUses: 3 });
    const leader = await registerUser("party_lead", inv.inviteSecret);
    const member = await registerUser("party_mate", inv.inviteSecret);

    const extractCookieValue = (resp: Response, name: string): string | null => {
      for (const h of resp.headers.getSetCookie()) {
        const m = h.match(new RegExp(`^${name}=([^;]*)`));
        if (m) return m[1]!;
      }
      return null;
    };
    const extractFormCsrf = (html: string, actionPath: string): string => {
      const escaped = actionPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const m = html.match(
        new RegExp(`action="${escaped}"[^>]*>[\\s\\S]*?name="csrf" value="([^"]+)"`),
      );
      if (!m) throw new Error(`Missing CSRF for ${actionPath}`);
      return m[1]!;
    };

    const portalEnv: PortalEnv = {
      PORTAL_RPC: new PortalRpc({} as ExecutionContext, env),
      ALLOWED_PORTAL_HOST: "multiplayer.tech",
      API_BASE_URL: "https://api.multiplayer.tech",
    };
    const pFetch = (path: string, init?: RequestInit): Promise<Response> =>
      handlePortalFetch(new Request(`https://multiplayer.tech${path}`, init), portalEnv);

    const openPortalSession = async (
      acct: typeof leader,
      ip: string,
    ): Promise<string> => {
      const start = await pFetch("/account/login/start", {
        method: "POST",
        headers: {
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "content-type": "application/x-www-form-urlencoded",
          "cf-connecting-ip": ip,
        },
      });
      const binding = extractCookieValue(start, "__Host-mp_login")!;
      const pendingHtml = await (
        await pFetch("/account/login", { headers: { cookie: `__Host-mp_login=${binding}` } })
      ).text();
      const userCode = pendingHtml.match(
        /class="portal-code"><code>([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})<\/code>/,
      )![1]!;
      const csrfComplete = extractFormCsrf(pendingHtml, "/account/login/complete");
      expect(
        (
          await SELF.fetch(
            await signedRequest({
              method: "POST",
              pathAndQuery: "/v1/web-sessions/approve",
              keyid: `${acct.accountId}.${acct.deviceId}`,
              signingKey: acct.device.privateKey,
              bodyObj: { user_code: userCode },
            }),
          )
        ).status,
      ).toBe(200);
      const comp = await pFetch("/account/login/complete", {
        method: "POST",
        headers: {
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "content-type": "application/x-www-form-urlencoded",
          cookie: `__Host-mp_login=${binding}`,
        },
        body: `csrf=${csrfComplete}`,
      });
      expect(comp.status).toBe(303);
      return extractCookieValue(comp, "__Host-mp_session")!;
    };

    // 1. Leader and member become mutual friends; leader creates a Friends/Open/Force-Relay party & member joins
    for (const [a, b] of [
      [leader, member],
      [member, leader],
    ] as const) {
      expect([200, 202]).toContain(
        (
          await SELF.fetch(
            await signedRequest({
              method: "POST",
              pathAndQuery: "/v1/friends/requests",
              keyid: `${a.accountId}.${a.deviceId}`,
              signingKey: a.device.privateKey,
              bodyObj: { target_account_id: b.accountId },
            }),
          )
        ).status,
      );
    }

    const ep = makeRelayOnlyEndpoint(RELAY_URL);
    const createResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${leader.accountId}.${leader.deviceId}`,
        signingKey: leader.device.privateKey,
        bodyObj: {
          visibility: 1,
          join_mode: 0,
          relay_policy: 1,
          max_members: 12,
          endpoint_b64: bytesToBase64(ep),
        },
      }),
    );
    expect(createResp.status).toBe(201);
    const { party_id: partyId } = (await createResp.json()) as { party_id: number };

    const invResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/invites`,
        keyid: `${leader.accountId}.${leader.deviceId}`,
        signingKey: leader.device.privateKey,
        bodyObj: { target_account_id: member.accountId, max_uses: 1 },
      }),
    );
    expect(invResp.status).toBe(201);

    const joinResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${partyId}/join`,
        keyid: `${member.accountId}.${member.deviceId}`,
        signingKey: member.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(ep) },
      }),
    );
    expect(joinResp.status).toBe(200);

    // 2. Both leader & member see enriched active party on /account/
    const leaderSess = await openPortalSession(leader, "203.0.113.81");
    const memberSess = await openPortalSession(member, "203.0.113.82");

    const leaderHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${leaderSess}` } })
    ).text();
    expect(leaderHtml).toContain(`<li class="party-item" data-party-id="${partyId}">`);
    expect(leaderHtml).toContain(`<code>#${partyId}</code>`);
    expect(leaderHtml).toContain("Host <strong>@party_lead</strong> (you).");
    expect(leaderHtml).toContain("<strong>@party_mate</strong>");
    expect(leaderHtml).toContain("relay forced.");
    expect(leaderHtml).toContain("2 of 12 devices");
    expect(leaderHtml).toContain("/account/parties/disband");
    // The host can remove the other account, and only the other account.
    expect(leaderHtml.match(/data-party-action="kick"/g)?.length).toBe(1);

    const memberHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${memberSess}` } })
    ).text();
    expect(memberHtml).toContain(`<code>#${partyId}</code>`);
    expect(memberHtml).toContain("Host <strong>@party_lead</strong>.");
    expect(memberHtml).toContain("/account/parties/leave");
    expect(memberHtml).not.toContain("/account/parties/disband");
    // A member who is not the host gets no host controls.
    expect(memberHtml).not.toMatch(/data-party-action="(kick|kind|rename|invite|invite-link|revoke)"/);

    // 3. Bad CSRF on Leave is rejected (403)
    const badCsrfLeave = await pFetch("/account/parties/leave", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${memberSess}`,
      },
      body: `csrf=forged&party_id=${partyId}`,
    });
    expect(badCsrfLeave.status).toBe(403);

    // 4. Member leaves party from /account/ -> removed from PartyDO & dashboard
    const memberCsrfLeave = extractFormCsrf(memberHtml, "/account/parties/leave");
    const leaveResp = await pFetch("/account/parties/leave", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${memberSess}`,
      },
      body: `csrf=${memberCsrfLeave}&party_id=${partyId}`,
    });
    expect(leaveResp.status).toBe(303);
    expect(leaveResp.headers.get("location")).toBe("/account/?party=left");

    const memberHtmlAfter = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${memberSess}` } })
    ).text();
    expect(memberHtmlAfter).toContain("No parties yet.");

    // 5. Non-leader cannot disband via direct RPC/POST (returns not_leader)
    const nonLeaderDisband = await portalEnv.PORTAL_RPC.disbandPartyFromPortal(
      memberSess,
      "203.0.113.82",
      partyId,
    );
    expect(nonLeaderDisband.ok).toBe(false);
    if (!nonLeaderDisband.ok) expect(nonLeaderDisband.error).toBe("not_leader");

    // 6. Leader disbands party from /account/ -> disbanded across PartyDO & dashboard
    const leaderCsrfDisband = extractFormCsrf(leaderHtml, "/account/parties/disband");
    const disbandResp = await pFetch("/account/parties/disband", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${leaderSess}`,
      },
      body: `csrf=${leaderCsrfDisband}&party_id=${partyId}`,
    });
    expect(disbandResp.status).toBe(303);
    expect(disbandResp.headers.get("location")).toBe("/account/?party=disbanded");

    const leaderHtmlAfter = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${leaderSess}` } })
    ).text();
    expect(leaderHtmlAfter).toContain("No parties yet.");
  });

  it("9. Unit 2: Member referral invites enforce closed-by-default quota, mint_nonce F5 safety, burn-on-mint, max_active, IDOR revoke, and suspended-issuer invalidation", async () => {
    const portalEnv: PortalEnv = {
      PORTAL_RPC: new PortalRpc({} as ExecutionContext, env),
      ALLOWED_PORTAL_HOST: "multiplayer.tech",
      API_BASE_URL: "https://api.multiplayer.tech",
    };
    const pFetch = (path: string, init?: RequestInit) =>
      handlePortalFetch(new Request(`https://multiplayer.tech${path}`, init), portalEnv);

    const openPortalSession = async (acct: RegisteredAccount, ip: string): Promise<string> => {
      const start = await portalEnv.PORTAL_RPC.startLogin({
        clientIp: ip,
        country: "US",
        clientSummary: "Unit2Test/1.0",
      });
      expect(start.ok).toBe(true);
      if (!start.ok) throw new Error("start failed");
      const approveResp = await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/web-sessions/approve",
          keyid: `${acct.accountId}.${acct.deviceId}`,
          signingKey: acct.device.privateKey,
          bodyObj: { user_code: start.userCode },
        }),
      );
      expect(approveResp.status).toBe(200);
      const done = await portalEnv.PORTAL_RPC.completeLogin(start.browserBinding, ip);
      expect(done.ok).toBe(true);
      if (!done.ok) throw new Error("complete failed");
      return done.sessionCookieValue;
    };

    const inv1 = await mintTestInvite();
    const inv2 = await mintTestInvite();
    const issuer = await registerUser("ref_issuer", inv1.inviteSecret);
    const outsider = await registerUser("ref_outsider", inv2.inviteSecret);

    const issuerSess = await openPortalSession(issuer, "203.0.113.91");
    const outsiderSess = await openPortalSession(outsider, "203.0.113.92");

    // 1. Closed by default (0 quota) -> cannot mint!
    const zeroMint = await portalEnv.PORTAL_RPC.mintMemberInvite(issuerSess, "203.0.113.91", "nonce_zero_00000001");
    expect(zeroMint.ok).toBe(false);
    if (!zeroMint.ok) expect(zeroMint.error).toBe("quota_exhausted");

    // 2. Grant quota: max_total = 3, max_active = 1
    await env.CONTROL_DB.prepare(
      "INSERT INTO account_invite_quotas (account_id, max_total, max_active, updated_at_ms) VALUES (?, 3, 1, ?)",
    )
      .bind(issuer.accountId, Date.now())
      .run();

    // 3. Render /account/ -> extract CSRF + mint_nonce -> POST /account/invites/mint returns 200 OK one-time reveal!
    const dashHtml = await (
      await pFetch("/account/", { headers: { cookie: `__Host-mp_session=${issuerSess}` } })
    ).text();
    expect(dashHtml).toContain("Member invites (3/3 left)");
    const mintCsrfMatch = dashHtml.match(
      /action="\/account\/invites\/mint"[\s\S]*?name="csrf" value="([^"]+)"[\s\S]*?name="mint_nonce" value="([^"]+)"/,
    );
    expect(mintCsrfMatch).not.toBeNull();
    const mintCsrf = mintCsrfMatch![1]!;
    const mintNonce = mintCsrfMatch![2]!;

    const mintResp = await pFetch("/account/invites/mint", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${issuerSess}`,
      },
      body: `csrf=${mintCsrf}&mint_nonce=${mintNonce}`,
    });
    expect(mintResp.status).toBe(200);
    expect(mintResp.headers.get("cache-control")).toBe("no-store");
    expect(mintResp.headers.get("referrer-policy")).toBe("no-referrer");
    const mintBody = await mintResp.text();
    const tokMatch = mintBody.match(/<code>(mpinv1_[A-Za-z0-9_-]{43})<\/code>/);
    expect(tokMatch).not.toBeNull();
    const mintedToken1 = tokMatch![1]!;
    const idMatch = mintBody.match(/Invite #([0-9]+)/);
    expect(idMatch).not.toBeNull();
    const invite1Id = Number(idMatch![1]!);

    // 4. Replaying exact same mint_nonce (browser F5 reload) MUST NOT burn a second lifetime slot!
    const replayResp = await pFetch("/account/invites/mint", {
      method: "POST",
      headers: {
        origin: "https://multiplayer.tech",
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded",
        cookie: `__Host-mp_session=${issuerSess}`,
      },
      body: `csrf=${mintCsrf}&mint_nonce=${mintNonce}`,
    });
    expect(replayResp.status).toBe(303);
    expect(replayResp.headers.get("location")).toBe("/account/?invite_err=already_submitted");

    // 5. max_active = 1 blocks minting a 2nd active invite even with a fresh nonce
    const secondWhileActive = await portalEnv.PORTAL_RPC.mintMemberInvite(
      issuerSess,
      "203.0.113.91",
      "nonce_second_active_0002",
    );
    expect(secondWhileActive.ok).toBe(false);
    if (!secondWhileActive.ok) expect(secondWhileActive.error).toBe("max_active_reached");

    // 6. Outsider CANNOT revoke issuer's invite (IDOR protection)
    const idorRevoke = await portalEnv.PORTAL_RPC.revokeMemberInvite(
      outsiderSess,
      "203.0.113.92",
      invite1Id,
    );
    expect(idorRevoke.ok).toBe(false);
    if (!idorRevoke.ok) expect(idorRevoke.status).toBe(404);

    // 7. Redeeming mintedToken1 succeeds and shows immutable redemption handle in snapshot (even if invitee renames!)
    const invitee = await registerUser("ref_child_orig", mintedToken1);
    await env.CONTROL_DB.prepare("UPDATE accounts_index SET handle = 'ref_child_renamed', handle_norm = 'ref_child_renamed' WHERE account_id = ?")
      .bind(invitee.accountId)
      .run();
    const snapAfterRedeem = await portalEnv.PORTAL_RPC.getSessionSnapshot(issuerSess, "203.0.113.91");
    expect(snapAfterRedeem.ok).toBe(true);
    if (!snapAfterRedeem.ok) throw new Error("snap failed");
    expect(snapAfterRedeem.snapshot.invite_quota.remaining_total).toBe(2);
    expect(snapAfterRedeem.snapshot.invite_quota.active_count).toBe(0);
    expect(snapAfterRedeem.snapshot.issued_invites[0]!.status).toBe("used");
    expect(snapAfterRedeem.snapshot.issued_invites[0]!.redeemed_handle).toBe("ref_child_orig");

    // 8. 60s cooldown blocks immediate second mint -> backdate created_at_ms to test burn-on-mint & revocation
    const cooldownRes = await portalEnv.PORTAL_RPC.mintMemberInvite(
      issuerSess,
      "203.0.113.91",
      "nonce_cooldown_check_0003",
    );
    expect(cooldownRes.ok).toBe(false);
    if (!cooldownRes.ok) expect(cooldownRes.error).toBe("cooldown_active");

    await env.CONTROL_DB.prepare("UPDATE account_invites SET created_at_ms = created_at_ms - 120000 WHERE invite_id = ?")
      .bind(invite1Id)
      .run();

    // Mint #2 -> revoke it -> burn-on-mint means quota drops to 1 remaining (NO refund on revoke!)
    const mint2 = await portalEnv.PORTAL_RPC.mintMemberInvite(
      issuerSess,
      "203.0.113.91",
      "nonce_second_valid_0004",
    );
    expect(mint2.ok).toBe(true);
    if (!mint2.ok) throw new Error("mint2 failed");
    const rev2 = await portalEnv.PORTAL_RPC.revokeMemberInvite(issuerSess, "203.0.113.91", mint2.inviteId);
    expect(rev2.ok).toBe(true);

    // Mint #3 after clearing cooldown -> suspend issuer -> redeeming mint #3 MUST fail (403)!
    await env.CONTROL_DB.prepare("UPDATE account_invites SET created_at_ms = created_at_ms - 120000 WHERE invite_id = ?")
      .bind(mint2.inviteId)
      .run();
    const mint3 = await portalEnv.PORTAL_RPC.mintMemberInvite(
      issuerSess,
      "203.0.113.91",
      "nonce_third_valid_0005",
    );
    expect(mint3.ok).toBe(true);
    if (!mint3.ok) throw new Error("mint3 failed");

    // Suspend issuer in accounts_index -> unredeemed member invite MUST immediately fail redemption!
    await env.CONTROL_DB.prepare("UPDATE accounts_index SET status = 1 WHERE account_id = ?")
      .bind(issuer.accountId)
      .run();

    const blockedRoot = await genEd25519();
    const blockedDev = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const blockedCwt = await mintDeviceCwt(blockedRoot, blockedDev.publicKey, nowSec - 5, nowSec + 86_400);
    const blockedSha = await sha256(blockedRoot.publicKey);
    const blockedRegResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/accounts/register",
        keyid: `reg.${bytesToHex(blockedSha.subarray(0, 16))}`,
        signingKey: blockedRoot.privateKey,
        extraHeaders: {
          "idempotency-key": `idem_${randomNonce()}`,
          "cf-connecting-ip": "198.51.100.249",
        },
        bodyObj: {
          invite_secret: mint3.inviteToken,
          handle: "ref_blocked_child",
          root_pubkey_b64: bytesToBase64(blockedRoot.publicKey),
          device_pubkey_b64: bytesToBase64(blockedDev.publicKey),
          device_label: "laptop",
          device_cwt_b64: bytesToBase64(blockedCwt),
        },
      }),
    );
    expect(blockedRegResp.status).toBe(403);
  });

  it("10. Unit 3: GET /v1/relays catalog, regional ForceRelays pinning, post-auth 409 relay_mismatch without burning invite, and uniform 404 for strangers", async () => {
    const relResp = await SELF.fetch("https://api.multiplayer.tech/v1/relays");
    expect(relResp.status).toBe(200);
    const relBody = (await relResp.json()) as {
      default_relay_url: string;
      relays: Array<{ url: string; region: string; default: boolean }>;
    };
    expect(relBody.default_relay_url).toBe("https://relay.multiplayer.tech");
    expect(relBody.relays.length).toBe(6);
    expect(relBody.relays.some((r) => r.url === "https://relay-weur.multiplayer.tech" && r.region === "weur")).toBe(true);

    const invA = await mintTestInvite();
    const invB = await mintTestInvite();
    const invC = await mintTestInvite();
    const lead = await registerUser("u3_lead", invA.inviteSecret);
    const peer = await registerUser("u3_peer", invB.inviteSecret);
    const stranger = await registerUser("u3_stranger", invC.inviteSecret);

    const weurRelay = "https://relay-weur.multiplayer.tech";
    const epWeur = makeRelayOnlyEndpoint(weurRelay);
    const epGlobal = makeRelayOnlyEndpoint("https://relay.multiplayer.tech");

    // 1. Leader creates ForceRelays party pinned to regional relay-weur.multiplayer.tech
    const createResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${lead.accountId}.${lead.deviceId}`,
        signingKey: lead.device.privateKey,
        bodyObj: {
          visibility: 0,
          join_mode: 0,
          relay_policy: 1,
          relay_url: weurRelay,
          max_members: 4,
          endpoint_b64: bytesToBase64(epWeur),
        },
      }),
    );
    expect(createResp.status).toBe(201);
    const created = (await createResp.json()) as { party_id: number; pinned_relay_url: string };
    expect(created.pinned_relay_url).toBe(weurRelay);

    // 2. Leader mints a SINGLE-USE party invite link
    const invResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${created.party_id}/invites`,
        keyid: `${lead.accountId}.${lead.deviceId}`,
        signingKey: lead.device.privateKey,
        bodyObj: { max_uses: 1 },
      }),
    );
    expect(invResp.status).toBe(201);
    const { invite_link: inviteLink } = (await invResp.json()) as { invite_link: string };

    // 3. Unauthorized stranger with mismatched relay STILL gets uniform 404 (zero relay oracle!)
    const strangerResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${created.party_id}/join`,
        keyid: `${stranger.accountId}.${stranger.deviceId}`,
        signingKey: stranger.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(epGlobal) },
      }),
    );
    expect(strangerResp.status).toBe(404);

    // 4. Authorized invitee with mismatched relay gets 409 relay_mismatch + pinned_relay_url WITHOUT burning single-use invite!
    const mismatchResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${created.party_id}/join`,
        keyid: `${peer.accountId}.${peer.deviceId}`,
        signingKey: peer.device.privateKey,
        bodyObj: { invite_link: inviteLink, endpoint_b64: bytesToBase64(epGlobal) },
      }),
    );
    expect(mismatchResp.status).toBe(409);
    const mmBody = (await mismatchResp.json()) as {
      error: string;
      relay_policy: number;
      pinned_relay_url: string;
    };
    expect(mmBody.error).toBe("relay_mismatch");
    expect(mmBody.relay_policy).toBe(1);
    expect(mmBody.pinned_relay_url).toBe(weurRelay);

    // 5. Invitee retries with matching regional relay using the EXACT SAME single-use invite -> 200 OK!
    const retryResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${created.party_id}/join`,
        keyid: `${peer.accountId}.${peer.deviceId}`,
        signingKey: peer.device.privateKey,
        bodyObj: { invite_link: inviteLink, endpoint_b64: bytesToBase64(epWeur) },
      }),
    );
    expect(retryResp.status).toBe(200);
  });

  it("11. Unit 4: Preprovisioned orgs & nested groups-of-groups enforce monotonic 3rd-party policy, atomic seat caps, root-only Owner tiering, corporate relays, and instant offboard eviction", async () => {
    const nowMs = Date.now();
    const invOwner = await mintTestInvite();
    const invGuest = await mintTestInvite();
    const owner = await registerUser("acme_owner", invOwner.inviteSecret);
    const outsider = await registerUser("ext_contractor", invGuest.inviteSecret);

    // 1. Preprovision org (max_seats=2, external_policy=1 allow_guests) + 2-level nested groups (eng -> security with deny_all=0!)
    const orgId = randomGlobalId();
    const engGroupId = randomGlobalId();
    const secGroupId = randomGlobalId();
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT INTO orgs (org_id, slug, display_name, status, external_policy, require_force_relays, max_seats, policy_version, created_at_ms, updated_at_ms)
         VALUES (?, 'acme-corp', 'Acme Engineering', 0, 1, 0, 2, 1, ?, ?)`,
      ).bind(orgId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_groups (group_id, org_id, parent_group_id, depth, slug, display_name, external_policy, require_force_relays, status, created_at_ms, updated_at_ms)
         VALUES (?, ?, NULL, 0, 'eng', 'Engineering', NULL, NULL, 0, ?, ?)`,
      ).bind(engGroupId, orgId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_groups (group_id, org_id, parent_group_id, depth, slug, display_name, external_policy, require_force_relays, status, created_at_ms, updated_at_ms)
         VALUES (?, ?, ?, 1, 'security', 'Security Crew', 0, 1, 0, ?, ?)`,
      ).bind(secGroupId, orgId, engGroupId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, ?, 2, 0, ?, ?)`,
      ).bind(orgId, owner.accountId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_group_members (group_id, org_id, account_id, role, joined_at_ms)
         VALUES (?, ?, ?, 1, ?)`,
      ).bind(engGroupId, orgId, owner.accountId, nowMs),
    ]);

    // 2. Mint 2 org-bound invites (invite_kind=2); max_seats=2 means 1st succeeds (seat 2/2) and 2nd fails atomically!
    const orgInv1 = await mintTestInvite();
    const orgInv2 = await mintTestInvite();
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare("UPDATE account_invites SET invite_kind = 2 WHERE invite_id IN (?, ?)").bind(
        orgInv1.inviteId,
        orgInv2.inviteId,
      ),
      env.CONTROL_DB.prepare(
        "INSERT INTO org_invite_bindings (invite_id, org_id, initial_org_role, created_at_ms) VALUES (?, ?, 0, ?)",
      ).bind(orgInv1.inviteId, orgId, nowMs),
      env.CONTROL_DB.prepare(
        "INSERT INTO org_invite_binding_groups (invite_id, org_id, group_id, group_role) VALUES (?, ?, ?, 1)",
      ).bind(orgInv1.inviteId, orgId, engGroupId),
      env.CONTROL_DB.prepare(
        "INSERT INTO org_invite_bindings (invite_id, org_id, initial_org_role, created_at_ms) VALUES (?, ?, 0, ?)",
      ).bind(orgInv2.inviteId, orgId, nowMs),
    ]);

    const grpAdmin = await registerUser("acme_eng_lead", orgInv1.inviteSecret);
    // 2nd org invite MUST fail atomically due to max_seats=2!
    const seatRoot = await genEd25519();
    const seatDev = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const seatCwt = await mintDeviceCwt(seatRoot, seatDev.publicKey, nowSec - 5, nowSec + 86_400);
    const seatSha = await sha256(seatRoot.publicKey);
    const overSeatResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/accounts/register",
        keyid: `reg.${bytesToHex(seatSha.subarray(0, 16))}`,
        signingKey: seatRoot.privateKey,
        extraHeaders: { "idempotency-key": `idem_${randomNonce()}`, "cf-connecting-ip": "198.51.100.240" },
        bodyObj: {
          invite_secret: orgInv2.inviteSecret,
          handle: "acme_over_seat",
          root_pubkey_b64: bytesToBase64(seatRoot.publicKey),
          device_pubkey_b64: bytesToBase64(seatDev.publicKey),
          device_label: "laptop",
          device_cwt_b64: bytesToBase64(seatCwt),
        },
      }),
    );
    expect(overSeatResp.status).toBe(403);

    // 3. Owner adds self-hosted corporate relay via .root (device key MUST be rejected 403!)
    const devRelayResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/orgs/${orgId}/relays`,
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { relay_url: "https://relay.acme-eng.com" },
      }),
    );
    expect(devRelayResp.status).toBe(403);

    // SSRF / *.multiplayer.tech corporate relay rejected 400!
    const badCorpRelay = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/orgs/${orgId}/relays`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { relay_url: "https://relay.multiplayer.tech" },
      }),
    );
    expect(badCorpRelay.status).toBe(400);

    const goodCorpRelay = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/orgs/${orgId}/relays`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { relay_url: "https://relay.acme-eng.com" },
      }),
    );
    expect(goodCorpRelay.status).toBe(201);

    // 4. Child group 'security' inherits require_force_relays=1 & external_policy=0 (deny_all):
    //    creating a non-ForceRelays party in 'security' MUST fail 400!
    const corpEp = makeRelayOnlyEndpoint("https://relay.acme-eng.com");
    const badSecParty = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: {
          org_id: orgId,
          group_id: secGroupId,
          relay_policy: 0,
          endpoint_b64: bytesToBase64(corpEp),
        },
      }),
    );
    expect(badSecParty.status).toBe(400);

    // 5. Create 'eng' group party using corporate relay -> grpAdmin joins, outsider blocked (uniform 404) until granted guest!
    const engPartyResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: {
          org_id: orgId,
          group_id: engGroupId,
          relay_policy: 1,
          relay_url: "https://relay.acme-eng.com",
          endpoint_b64: bytesToBase64(corpEp),
        },
      }),
    );
    expect(engPartyResp.status).toBe(201);
    const { party_id: engPartyId } = (await engPartyResp.json()) as { party_id: number };

    const engInvResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${engPartyId}/invites`,
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { max_uses: 5 },
      }),
    );
    expect(engInvResp.status).toBe(201);
    const { invite_link: engInviteLink } = (await engInvResp.json()) as { invite_link: string };

    // Outsider WITHOUT guest grant gets uniform 404 even with valid party invite_link!
    const deniedOutsider = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${engPartyId}/join`,
        keyid: `${outsider.accountId}.${outsider.deviceId}`,
        signingKey: outsider.device.privateKey,
        bodyObj: { invite_link: engInviteLink, endpoint_b64: bytesToBase64(corpEp) },
      }),
    );
    expect(deniedOutsider.status).toBe(404);

    // Group Admin CANNOT grant org-wide guest (group_id=null -> 403), CAN grant guest on their own engGroupId (201)!
    const grpAdminOrgGuest = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/orgs/${orgId}/guests`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { account_id: outsider.accountId, group_id: null, ttl_sec: 3600 },
      }),
    );
    expect(grpAdminOrgGuest.status).toBe(403);

    const grpAdminOwnGuest = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/orgs/${orgId}/guests`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { account_id: outsider.accountId, group_id: engGroupId, ttl_sec: 3600 },
      }),
    );
    expect(grpAdminOwnGuest.status).toBe(201);

    // Now outsider joins engParty -> 200 OK! And grpAdmin joins -> 200 OK!
    const guestJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${engPartyId}/join`,
        keyid: `${outsider.accountId}.${outsider.deviceId}`,
        signingKey: outsider.device.privateKey,
        bodyObj: { invite_link: engInviteLink, endpoint_b64: bytesToBase64(corpEp) },
      }),
    );
    expect(guestJoin.status).toBe(200);

    const memberJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${engPartyId}/join`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { invite_link: engInviteLink, endpoint_b64: bytesToBase64(corpEp) },
      }),
    );
    expect(memberJoin.status).toBe(200);

    // Active member GET /v1/parties/:id receives org_id, group_id, and authoritative external_guest_account_ids!
    const orgSumResp = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${engPartyId}`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
      }),
    );
    expect(orgSumResp.status).toBe(200);
    const orgSum = (await orgSumResp.json()) as {
      org_id?: number;
      group_id?: number | null;
      external_guest_account_ids?: number[];
    };
    expect(orgSum.org_id).toBe(orgId);
    expect(orgSum.group_id).toBe(engGroupId);
    expect(orgSum.external_guest_account_ids).toEqual([outsider.accountId]);

    // 6. Group Admin tighten-only: CANNOT loosen engGroupId to 2 (allow_any_3rd_party -> 403), CAN tighten to 0 (deny_all -> 200 & EVICTS outsider immediately!)
    const loosenTry = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: `/v1/orgs/${orgId}/groups/${engGroupId}/policy`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { external_policy: 2, require_force_relays: null },
      }),
    );
    expect(loosenTry.status).toBe(403);

    const tightenResp = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: `/v1/orgs/${orgId}/groups/${engGroupId}/policy`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { external_policy: 0, require_force_relays: null },
      }),
    );
    expect(tightenResp.status).toBe(200);
    const tightBody = (await tightenResp.json()) as { evicted_count: number };
    expect(tightBody.evicted_count).toBe(1);

    // 7. Atomic Last-Owner Guard: Owner CANNOT offboard themselves when they are the sole Owner (409)!
    const lastOwnerResp = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/orgs/${orgId}/members/${owner.accountId}`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
      }),
    );
    expect(lastOwnerResp.status).toBe(409);

    // 8. Offboarding grpAdmin immediately evicts them from engParty!
    const offboardResp = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/orgs/${orgId}/members/${grpAdmin.accountId}`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
      }),
    );
    expect(offboardResp.status).toBe(200);
    const offBody = (await offboardResp.json()) as { evicted_count: number };
    expect(offBody.evicted_count).toBe(1);

    // 9. Hardening regression checks (H1, H2, H3, H4):
    // H3: Even if org policy is loosened to ALLOW_ANY_3RD_PARTY (2), offboarded grpAdmin MUST stay denied (404)!
    const loosenOrg = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: `/v1/orgs/${orgId}/policy`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { external_policy: 2, require_force_relays: false },
      }),
    );
    expect(loosenOrg.status).toBe(200);
    const loosenEng = await SELF.fetch(
      await signedRequest({
        method: "PATCH",
        pathAndQuery: `/v1/orgs/${orgId}/groups/${engGroupId}/policy`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { external_policy: 2, require_force_relays: null },
      }),
    );
    expect(loosenEng.status).toBe(200);
    const offboardedRejoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${engPartyId}/join`,
        keyid: `${grpAdmin.accountId}.${grpAdmin.deviceId}`,
        signingKey: grpAdmin.device.privateKey,
        bodyObj: { invite_link: engInviteLink, endpoint_b64: bytesToBase64(corpEp) },
      }),
    );
    expect(offboardedRejoin.status).toBe(404);

    // H1 + H4: Make owner & outsider mutual friends, create a Friends-visible (visibility=1) party
    // in 'security' (DENY_ALL), put outsider into 2 non-org parties (hitting party quota), and verify
    // BOTH GET /v1/parties/:id AND POST /v1/parties/:id/join return uniform 404 (not 200 or 409)!
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { target_account_id: outsider.accountId },
      }),
    );
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${outsider.accountId}.${outsider.deviceId}`,
        signingKey: outsider.device.privateKey,
        bodyObj: { target_account_id: owner.accountId },
      }),
    );
    const secPartyResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: {
          org_id: orgId,
          group_id: secGroupId,
          visibility: 1,
          relay_policy: 1,
          relay_url: "https://relay.acme-eng.com",
          endpoint_b64: bytesToBase64(corpEp),
        },
      }),
    );
    expect(secPartyResp.status).toBe(201);
    const { party_id: secPartyId } = (await secPartyResp.json()) as { party_id: number };

    // H1: Even as leader's mutual friend on a visibility=1 party, unauthorized outsider gets 404 on GET!
    const h1Get = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/parties/${secPartyId}`,
        keyid: `${outsider.accountId}.${outsider.deviceId}`,
        signingKey: outsider.device.privateKey,
      }),
    );
    expect(h1Get.status).toBe(404);

    // H4: Outsider fills their 2-party membership cap, then attempts to join secParty -> MUST get 404, NOT 409!
    const defaultEp = makeRelayOnlyEndpoint("https://relay.multiplayer.tech");
    for (let i = 0; i < 2; i++) {
      const p = await SELF.fetch(
        await signedRequest({
          method: "POST",
          pathAndQuery: "/v1/parties",
          keyid: `${outsider.accountId}.${outsider.deviceId}`,
          signingKey: outsider.device.privateKey,
          bodyObj: { relay_policy: 0, endpoint_b64: bytesToBase64(defaultEp) },
        }),
      );
      expect(p.status).toBe(201);
    }
    const h4Join = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${secPartyId}/join`,
        keyid: `${outsider.accountId}.${outsider.deviceId}`,
        signingKey: outsider.device.privateKey,
        bodyObj: { endpoint_b64: bytesToBase64(corpEp) },
      }),
    );
    expect(h4Join.status).toBe(404);

    // H2: Remove custom corporate relay (so org uses operator relays) -> AllowRelays org party rejects rogue relay on join!
    const delCorpRelay = await SELF.fetch(
      await signedRequest({
        method: "DELETE",
        pathAndQuery: `/v1/orgs/${orgId}/relays`,
        keyid: `${owner.accountId}.root`,
        signingKey: owner.root.privateKey,
        bodyObj: { relay_url: "https://relay.acme-eng.com" },
      }),
    );
    expect(delCorpRelay.status).toBe(200);
    const allowOrgPartyResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/parties",
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: {
          org_id: orgId,
          group_id: engGroupId,
          visibility: 1,
          relay_policy: 0,
          endpoint_b64: bytesToBase64(defaultEp),
        },
      }),
    );
    expect(allowOrgPartyResp.status).toBe(201);
    const { party_id: allowOrgPartyId } = (await allowOrgPartyResp.json()) as { party_id: number };
    const invH2 = await mintTestInvite();
    const h2Peer = await registerUser("h2_rogue_peer", invH2.inviteSecret);
    const allowOrgInvResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${allowOrgPartyId}/invites`,
        keyid: `${owner.accountId}.${owner.deviceId}`,
        signingKey: owner.device.privateKey,
        bodyObj: { max_uses: 2 },
      }),
    );
    expect(allowOrgInvResp.status).toBe(201);
    const { invite_link: allowOrgLink } = (await allowOrgInvResp.json()) as { invite_link: string };
    const rogueEp = makeRelayOnlyEndpoint("https://evil-relay.net");
    const h2RogueJoin = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/parties/${allowOrgPartyId}/join`,
        keyid: `${h2Peer.accountId}.${h2Peer.deviceId}`,
        signingKey: h2Peer.device.privateKey,
        bodyObj: { invite_link: allowOrgLink, endpoint_b64: bytesToBase64(rogueEp) },
      }),
    );
    expect(h2RogueJoin.status).toBe(400);
    expect(((await h2RogueJoin.json()) as { error: string }).error).toBe("org_relay_not_allowed");
  });

  it("12. Unit 5: E2EE Dead-Drop Inbox enforces enc_cert low-order X25519 rejection, 96 KiB 65536B bucket, idempotency, multi-device per-device ack, revokeDevice & blockPeer purge", async () => {
    const makeEncCert = async (
      acct: RegisteredAccount,
      deviceId: number,
      deviceSk: CryptoKey,
      encPk: Uint8Array,
      iatSec: number,
      expSec: number,
    ): Promise<Uint8Array> => {
      const body = new Uint8Array(97);
      const dv = new DataView(body.buffer);
      body[0] = 1;
      dv.setBigUint64(1, BigInt(acct.accountId), true);
      dv.setBigUint64(9, BigInt(deviceId), true);
      body.set(acct.root.publicKey, 17);
      body.set(encPk, 49);
      dv.setBigInt64(81, BigInt(iatSec), true);
      dv.setBigInt64(89, BigInt(expSec), true);
      const prefix = enc.encode("mp-enc-subkey-v1:");
      const msg = new Uint8Array(prefix.byteLength + body.byteLength);
      msg.set(prefix, 0);
      msg.set(body, prefix.byteLength);
      const sig = await signEd25519(deviceSk, msg);
      const cert = new Uint8Array(161);
      cert.set(body, 0);
      cert.set(sig, 97);
      return cert;
    };

    const invS = await mintTestInvite();
    const invR = await mintTestInvite();
    const invX = await mintTestInvite();
    const sender = await registerUser("u5_sender", invS.inviteSecret);
    const recip = await registerUser("u5_recip", invR.inviteSecret);
    const stranger = await registerUser("u5_stranger", invX.inviteSecret);

    // Enroll a 2nd device on recipient so we verify per-device ack!
    const recipDev2 = await genEd25519();
    const nowSec = Math.floor(Date.now() / 1000);
    const recipDev2Cwt = await mintDeviceCwt(recip.root, recipDev2.publicKey, nowSec - 5, nowSec + 86_400);
    const enroll2 = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/devices",
        keyid: `${recip.accountId}.root`,
        signingKey: recip.root.privateKey,
        bodyObj: {
          device_pubkey_b64: bytesToBase64(recipDev2.publicKey),
          device_label: "linux-box",
          device_cwt_b64: bytesToBase64(recipDev2Cwt),
        },
      }),
    );
    expect(enroll2.status).toBe(201);
    const { device_id: recipDev2Id } = (await enroll2.json()) as { device_id: number };

    // 1. Low-order Curve25519 X25519 point MUST be rejected (400 weak_enc_pubkey)!
    const lowZero = new Uint8Array(32);
    const badCert = await makeEncCert(recip, recip.deviceId, recip.device.privateKey, lowZero, nowSec - 5, nowSec + 86_400);
    const badPut = await SELF.fetch(
      await signedRequest({
        method: "PUT",
        pathAndQuery: `/v1/devices/${recip.deviceId}/enc-key`,
        keyid: `${recip.accountId}.${recip.deviceId}`,
        signingKey: recip.device.privateKey,
        bodyObj: { enc_cert_b64: bytesToBase64(badCert) },
      }),
    );
    expect(badPut.status).toBe(400);

    // 2. Register valid X25519 enc-certs on sender, recip dev1, and recip dev2
    const pkS = new Uint8Array(32).fill(0x31);
    pkS[31] = 0x11;
    const pkR1 = new Uint8Array(32).fill(0x41);
    pkR1[31] = 0x22;
    const pkR2 = new Uint8Array(32).fill(0x51);
    pkR2[31] = 0x33;

    const senderEncCert = await makeEncCert(sender, sender.deviceId, sender.device.privateKey, pkS, nowSec - 5, nowSec + 86_400);
    const r1Cert = await makeEncCert(recip, recip.deviceId, recip.device.privateKey, pkR1, nowSec - 5, nowSec + 86_400);
    const r2Cert = await makeEncCert(recip, recipDev2Id, recipDev2.privateKey, pkR2, nowSec - 5, nowSec + 86_400);

    for (const [acct, devId, sk, cert] of [
      [sender, sender.deviceId, sender.device.privateKey, senderEncCert],
      [recip, recip.deviceId, recip.device.privateKey, r1Cert],
      [recip, recipDev2Id, recipDev2.privateKey, r2Cert],
    ] as const) {
      const r = await SELF.fetch(
        await signedRequest({
          method: "PUT",
          pathAndQuery: `/v1/devices/${devId}/enc-key`,
          keyid: `${acct.accountId}.${devId}`,
          signingKey: sk,
          bodyObj: { enc_cert_b64: bytesToBase64(cert) },
        }),
      );
      expect(r.status).toBe(200);
    }

    // 3. Stranger gets uniform 404 on GET /v1/accounts/:id/enc-keys; mutual friends get 200 with both devices!
    const strangerGet = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/accounts/${recip.accountId}/enc-keys`,
        keyid: `${stranger.accountId}.${stranger.deviceId}`,
        signingKey: stranger.device.privateKey,
      }),
    );
    expect(strangerGet.status).toBe(404);

    // Make sender & recip mutual friends
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${sender.accountId}.${sender.deviceId}`,
        signingKey: sender.device.privateKey,
        bodyObj: { target_account_id: recip.accountId },
      }),
    );
    await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${recip.accountId}.${recip.deviceId}`,
        signingKey: recip.device.privateKey,
        bodyObj: { target_account_id: sender.accountId },
      }),
    );

    const friendKeysResp = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: `/v1/accounts/${recip.accountId}/enc-keys`,
        keyid: `${sender.accountId}.${sender.deviceId}`,
        signingKey: sender.device.privateKey,
      }),
    );
    expect(friendKeysResp.status).toBe(200);
    const fkBody = (await friendKeysResp.json()) as { devices: Array<{ device_id: number }> };
    expect(fkBody.devices.length).toBe(2);

    // 4. POST /v1/inbox/:recipient with max 65536B ciphertext (~88 KiB JSON body!) succeeds (201)
    const msgId = new Uint8Array(16).fill(0xaa);
    const bigCt = new Uint8Array(65536).fill(0x7e);
    const wrapped = new Uint8Array(80).fill(0x55);
    const expMs = Date.now() + 3600_000;
    const dropPayload = {
      msg_id_b64: bytesToBase64(msgId),
      suite: 1,
      sender_cwt_b64: bytesToBase64(sender.cwt),
      sender_enc_cert_b64: bytesToBase64(senderEncCert),
      ciphertext_b64: bytesToBase64(bigCt),
      wrapped_keys: [
        { device_id: recip.deviceId, wrapped_key_b64: bytesToBase64(wrapped) },
        { device_id: recipDev2Id, wrapped_key_b64: bytesToBase64(wrapped) },
      ],
      expires_at_ms: expMs,
    };

    const send1 = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/inbox/${recip.accountId}`,
        keyid: `${sender.accountId}.${sender.deviceId}`,
        signingKey: sender.device.privateKey,
        bodyObj: dropPayload,
      }),
    );
    expect(send1.status).toBe(201);
    const s1Body = (await send1.json()) as { drop_id: number; delivered_devices: number[]; idempotent: boolean };
    expect(s1Body.delivered_devices.length).toBe(2);
    expect(s1Body.idempotent).toBe(false);

    // Exact retry with same msg_id -> 200 idempotent; tampered ciphertext -> 409 msg_id_conflict!
    const sendRetry = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/inbox/${recip.accountId}`,
        keyid: `${sender.accountId}.${sender.deviceId}`,
        signingKey: sender.device.privateKey,
        bodyObj: dropPayload,
      }),
    );
    expect(sendRetry.status).toBe(200);

    const sendConflict = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/inbox/${recip.accountId}`,
        keyid: `${sender.accountId}.${sender.deviceId}`,
        signingKey: sender.device.privateKey,
        bodyObj: { ...dropPayload, ciphertext_b64: bytesToBase64(new Uint8Array(1024).fill(0x99)) },
      }),
    );
    expect(sendConflict.status).toBe(409);

    // 5. Device 1 acks -> Device 1 inbox empty, Device 2 STILL has the drop until Device 2 acks!
    const ack1 = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: "/v1/inbox/ack",
        keyid: `${recip.accountId}.${recip.deviceId}`,
        signingKey: recip.device.privateKey,
        bodyObj: { drop_ids: [s1Body.drop_id] },
      }),
    );
    expect(ack1.status).toBe(200);
    const ack1Body = (await ack1.json()) as { acked: number; pruned_drops: number };
    expect(ack1Body.acked).toBe(1);
    expect(ack1Body.pruned_drops).toBe(0);

    const listDev2 = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/inbox",
        keyid: `${recip.accountId}.${recipDev2Id}`,
        signingKey: recipDev2.privateKey,
      }),
    );
    expect(listDev2.status).toBe(200);
    const l2Body = (await listDev2.json()) as { drops: Array<{ drop_id: number }> };
    expect(l2Body.drops.length).toBe(1);
    expect(l2Body.drops[0]!.drop_id).toBe(s1Body.drop_id);

    // 6. Blocking sender IMMEDIATELY purges remaining queued drops from sender!
    const blkResp = await SELF.fetch(
      await signedRequest({
        method: "POST",
        pathAndQuery: `/v1/friends/${sender.accountId}/block`,
        keyid: `${recip.accountId}.${recip.deviceId}`,
        signingKey: recip.device.privateKey,
      }),
    );
    expect(blkResp.status).toBe(200);

    const listDev2AfterBlock = await SELF.fetch(
      await signedRequest({
        method: "GET",
        pathAndQuery: "/v1/inbox",
        keyid: `${recip.accountId}.${recipDev2Id}`,
        signingKey: recipDev2.privateKey,
      }),
    );
    expect(listDev2AfterBlock.status).toBe(200);
    expect(((await listDev2AfterBlock.json()) as { drops: unknown[] }).drops.length).toBe(0);

    // M5: Direct AccountDO.receiveDeadDrop also enforces in-tx block check (zero TOCTOU)!
    const recipStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(recip.accountId)));
    const blockedDropRes = await recipStub.receiveDeadDrop({
      senderAccountId: sender.accountId,
      senderDeviceId: sender.deviceId,
      msgId: new Uint8Array(16).fill(0xbb),
      bodyHash: new Uint8Array(32).fill(0x01),
      suite: 1,
      senderCwt: sender.cwt,
      senderEncCert,
      ciphertext: new Uint8Array(1024).fill(0x22),
      wrappedKeys: [{ targetDeviceId: recipDev2Id, wrappedKey: wrapped }],
      expiresAtMs: Date.now() + 3600_000,
      nowMs: Date.now(),
    });
    expect(blockedDropRes.ok).toBe(false);
    if (!blockedDropRes.ok) {
      expect(blockedDropRes.status).toBe(404);
    }
  });
});

import { DurableObject } from "cloudflare:workers";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToBase64Url,
  closeQuietly,
  decodeAttachment,
  encodeAttachment,
  encodeErrorFrame,
  encodeHelloAck,
  encodePartyDisbanded,
  encodePartyJoinRequestEvent,
  encodePartyLeaderChanged,
  encodePartyMemberJoined,
  encodePartyMemberLeft,
  encodePartyMemberUpdated,
  encodePartySnapshot,
  hashPartyInviteSecret,
  isBenignTeardownError,
  isValidSafeId,
  MAX_MP1_FRAME_BYTES,
  MP1_PING_TEXT,
  MP1_PONG_TEXT,
  OP,
  randomGlobalId,
  sendBinarySafe,
  sha256,
  toUint8Array,
  type WireMemberRecord,
  type WsAttachment,
} from "./binary";
import {
  evaluateAccountAccessToOrgParty,
  evaluateOrgEffectivePolicy,
  isRelayAllowedForOrg,
  OPERATOR_RELAY_URLS,
} from "./org_policy";
import {
  deriveHkdfAesGcmKey,
  generateCloudEd25519Keypair,
  generateWsTicketToken,
  isDevFallbackKekAllowed,
  MissingCryptoSecretError,
  MP2_PING_TEXT,
  MP2_PONG_TEXT,
  sanitizeClientKind,
  sanitizePrintableText,
  WS_TICKET_TTL_MS,
} from "./cloud_crypto";
import type { Env, PartyCreateParams, PartyJoinParams } from "./types";
import {
  type MlsDsMember,
  wasmMlsDsInitPublicGroup,
  wasmMlsDsInspectAppAad,
  wasmMlsDsSignExternalRemove,
  wasmMlsDsValidateKeyPackage,
  wasmMlsDsVerifyCommit,
  wasmMlsDsVerifyCommitAck,
  wasmValidateEndpoint,
  wasmValidateMp1ClientFrame,
  wasmValidateMp1Frame,
} from "./wasm_bridge";

const MAX_PARTY_MEMBERS = 12;
const MAX_DEVICES_PER_ACCOUNT = 8;
const MAX_JOIN_REQUESTS = 32;
const MAX_PARTY_INVITES = 32;
const MAX_PARTY_BANS = 128;
const CONNECT_DEADLINE_MS = 300_000;
const RESERVATION_TTL_MS = 30_000;
const JOIN_REQUEST_TTL_MS = 300_000;
const LEADER_GRACE_MS = 30_000;
const MEMBER_GRACE_MS = 60_000;
const EMPTY_DISBAND_MS = 300_000;
const LIVENESS_SWEEP_MS = 30_000;
const LIVENESS_TIMEOUT_MS = 45_000;
const GLOBAL_ROOM_ONLINE_TTL_MS = 6 * 60 * 60 * 1000;
const REVALIDATE_INTERVAL_MS = 60_000;
const PING_INTERVAL_MS = 20_000;
const MAX_OUTBOX_BACKOFF_MS = 15 * 60_000;
const ORG_PULL_CHECK_INTERVAL_MS = 15_000;
const ORG_PULL_CHECK_FAIL_CLOSED_MS = 30_000;

export interface EnforceOrgPolicyResult {
  ok: boolean;
  partyId: number;
  appliedPolicyGen: number;
  evictedAccounts: number[];
  disbanded: boolean;
}

// Exact micro-token bucket for endpoint updates (burst 4, ~2/min sustained = 34 milli-tokens/sec)
const ENDPOINT_RATE_CAP_MICRO = 4_000_000;
const ENDPOINT_RATE_REFILL_MILLI_PER_SEC = 34;

// mp2 Server-Hosted WebSocket Room Engine caps
const MAX_MP2_FRAME_BYTES = 48 * 1024;
const MAX_MP2_BODY_BYTES = 32 * 1024;
const MAX_MP2_HELLO_HISTORY_BYTES = 32 * 1024; // keeps serialized `hello` strictly under Outpost's 48 KiB frame cap
const MAX_MP2_RESUME_BYTES = 256 * 1024;
const MAX_MP2_PARTY_EVENTS = 500;
const MP2_HISTORY_LIMIT = 50;
const MP2_RESUME_LIMIT = 200;
const MAX_BROWSER_SOCKETS_PER_ACCOUNT = 4;
const MAX_BROWSER_SOCKETS_PER_PARTY = 48;
const MAX_WS_TICKETS_PER_ACCOUNT = 8;
const MAX_WS_TICKETS_PER_PARTY = 64;
const MP2_SEND_RATE_CAP_MICRO = 20_000_000; // burst 20 messages
const MP2_SEND_RATE_REFILL_MILLI_PER_SEC = 5_000; // 5 messages/sec sustained
const MP2_RESUME_RATE_CAP_MICRO = 6_000_000; // burst 6 resume calls per account
const MP2_RESUME_RATE_REFILL_MILLI_PER_SEC = 1_000; // 1 resume/sec sustained

// MLS Delivery Service (RFC 9420, Spec v3.1 §5 & §7.2)
const MAX_MLS_CATCHUP_EPOCHS = 2000;
const MLS_TENTATIVE_DEADLINE_MS = 5_000;
const MLS_STRIKE_WINDOW_MS = 5 * 60 * 1000;
const MLS_DS_KEY_HKDF_INFO = "mp-mls-ds-privkey-v1";
const MLS_PROPOSAL_KIND_REMOVE = 3;
const MLS_EPHEMERAL_RATE_CAP_MICRO = 2_000_000; // burst 2 per device (Spec §7.2)
const MLS_EPHEMERAL_RATE_REFILL_MILLI_PER_SEC = 200; // 1 per 5 s = 0.2/s = 200 milli-tokens/s

export interface MlsWelcomeInput {
  targetDeviceId: number;
  kpRef: Uint8Array;
  welcomeBlob: Uint8Array;
  welcomeAuthBlob: Uint8Array;
}

function encodeBytesList(items: Uint8Array[]): Uint8Array {
  let total = 2;
  for (const item of items) total += 4 + item.byteLength;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, items.length, true);
  let off = 2;
  for (const item of items) {
    dv.setUint32(off, item.byteLength, true);
    off += 4;
    out.set(item, off);
    off += item.byteLength;
  }
  return out;
}

function decodeBytesList(buf: Uint8Array): Uint8Array[] {
  if (buf.byteLength < 2) return [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(0, true);
  let off = 2;
  const out: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    if (off + 4 > buf.byteLength) break;
    const len = dv.getUint32(off, true);
    off += 4;
    if (off + len > buf.byteLength) break;
    out.push(buf.slice(off, off + len));
    off += len;
  }
  return out;
}

function encodeU32List(nums: number[]): Uint8Array {
  const out = new Uint8Array(2 + nums.length * 4);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, nums.length, true);
  for (let i = 0; i < nums.length; i++) {
    dv.setUint32(2 + i * 4, nums[i]! >>> 0, true);
  }
  return out;
}

function decodeU32List(buf: Uint8Array): number[] {
  if (buf.byteLength < 2) return [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(0, true);
  const out: number[] = [];
  for (let i = 0; i < count && 2 + (i + 1) * 4 <= buf.byteLength; i++) {
    out.push(dv.getUint32(2 + i * 4, true));
  }
  return out;
}

function encodeU64List(nums: number[]): Uint8Array {
  const out = new Uint8Array(2 + nums.length * 8);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, nums.length, true);
  for (let i = 0; i < nums.length; i++) {
    dv.setBigUint64(2 + i * 8, BigInt(nums[i]!), true);
  }
  return out;
}

function decodeU64List(buf: Uint8Array): number[] {
  if (buf.byteLength < 2) return [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(0, true);
  const out: number[] = [];
  for (let i = 0; i < count && 2 + (i + 1) * 8 <= buf.byteLength; i++) {
    out.push(Number(dv.getBigUint64(2 + i * 8, true)));
  }
  return out;
}

function encodeStagedWelcomes(welcomes: MlsWelcomeInput[]): Uint8Array {
  let total = 2;
  for (const w of welcomes) {
    total += 8 + 32 + 4 + w.welcomeBlob.byteLength + 4 + w.welcomeAuthBlob.byteLength;
  }
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, welcomes.length, true);
  let off = 2;
  for (const w of welcomes) {
    dv.setBigUint64(off, BigInt(w.targetDeviceId), true);
    off += 8;
    out.set(w.kpRef, off);
    off += 32;
    dv.setUint32(off, w.welcomeBlob.byteLength, true);
    off += 4;
    out.set(w.welcomeBlob, off);
    off += w.welcomeBlob.byteLength;
    dv.setUint32(off, w.welcomeAuthBlob.byteLength, true);
    off += 4;
    out.set(w.welcomeAuthBlob, off);
    off += w.welcomeAuthBlob.byteLength;
  }
  return out;
}

function decodeStagedWelcomes(buf: Uint8Array): MlsWelcomeInput[] {
  if (buf.byteLength < 2) return [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(0, true);
  let off = 2;
  const out: MlsWelcomeInput[] = [];
  for (let i = 0; i < count; i++) {
    if (off + 8 + 32 + 4 > buf.byteLength) break;
    const targetDeviceId = Number(dv.getBigUint64(off, true));
    off += 8;
    const kpRef = buf.slice(off, off + 32);
    off += 32;
    const wLen = dv.getUint32(off, true);
    off += 4;
    if (off + wLen + 4 > buf.byteLength) break;
    const welcomeBlob = buf.slice(off, off + wLen);
    off += wLen;
    const aLen = dv.getUint32(off, true);
    off += 4;
    if (off + aLen > buf.byteLength) break;
    const welcomeAuthBlob = buf.slice(off, off + aLen);
    off += aLen;
    out.push({ targetDeviceId, kpRef, welcomeBlob, welcomeAuthBlob });
  }
  return out;
}

function encodeMlsDsMembers(members: MlsDsMember[]): Uint8Array {
  const out = new Uint8Array(2 + members.length * 59);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, members.length, true);
  let off = 2;
  for (const m of members) {
    dv.setUint32(off, m.leafIndex >>> 0, true);
    off += 4;
    dv.setBigUint64(off, BigInt(m.accountId), true);
    off += 8;
    dv.setBigUint64(off, BigInt(m.deviceId), true);
    off += 8;
    dv.setUint32(off, m.deviceGen >>> 0, true);
    off += 4;
    out[off++] = m.clientClass & 0xff;
    out[off++] = m.agentCapable ? 1 : 0;
    out[off++] = m.custodyMode & 0xff;
    out.set(m.mlsSigPubkey, off);
    off += 32;
  }
  return out;
}

function decodeMlsDsMembers(buf: Uint8Array): MlsDsMember[] {
  if (buf.byteLength < 2) return [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const count = dv.getUint16(0, true);
  let off = 2;
  const out: MlsDsMember[] = [];
  for (let i = 0; i < count && off + 59 <= buf.byteLength; i++) {
    const leafIndex = dv.getUint32(off, true);
    off += 4;
    const accountId = Number(dv.getBigUint64(off, true));
    off += 8;
    const deviceId = Number(dv.getBigUint64(off, true));
    off += 8;
    const deviceGen = dv.getUint32(off, true);
    off += 4;
    const clientClass = buf[off++]!;
    const agentCapable = buf[off++]! === 1;
    const custodyMode = buf[off++]!;
    const mlsSigPubkey = buf.slice(off, off + 32);
    off += 32;
    out.push({
      leafIndex,
      accountId,
      deviceId,
      deviceGen,
      clientClass,
      agentCapable,
      custodyMode,
      mlsSigPubkey,
    });
  }
  return out;
}

const mp2Enc = new TextEncoder();

const NICK_COLOR_PALETTE = [
  "amber",
  "mint",
  "cyan",
  "violet",
  "gold",
  "rose",
  "teal",
  "lime",
  "coral",
  "sky",
  "indigo",
  "peach",
] as const;

const NICK_COLOR_SET = new Set<string>(NICK_COLOR_PALETTE);
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

/** Normalizes a user-supplied nick color (`auto`|`` -> `""`, named palette, or `#rrggbb`). Returns `null` if invalid. */
function normalizeNickColor(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed === "auto" || trimmed === "default" || trimmed === "reset") {
    return "";
  }
  if (NICK_COLOR_SET.has(trimmed)) return trimmed;
  if (HEX_COLOR_RE.test(trimmed)) return trimmed;
  return null;
}

function fnv1a32(seed: string): number {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

interface Mp2WsAttachment {
  proto: 2;
  accountId: number;
  deviceId: number; // 0 for first-class browser participant sockets
  deviceGen?: number;
  sessionId: number;
  connectedAtMs: number;
  handle: string;
  nick?: string;
  color?: string;
  client: "blackbird" | "outpost" | "web";
  agentName: string;
  agentState: string;
  agentSummary: string;
  isGuest: boolean;
  isBrowser?: boolean;
  portalSessionHash?: string;
  membershipGen?: number;
  joinedEventSeq?: number;
}

export interface Mp2MemberView {
  account_id: string;
  device_id?: string;
  handle: string;
  nick?: string;
  color?: string;
  client: "blackbird" | "outpost" | "web";
  agent_name: string;
  agent_state: string;
  agent_summary?: string;
  status: "live" | "away";
  is_guest?: boolean;
  is_browser?: boolean;
}

export interface Mp2EventFrame {
  v: 2;
  t: "event";
  seq: number;
  ts_ms: number;
  client_msg_id: string;
  sender: {
    account_id: string;
    device_id?: string;
    handle: string;
    nick?: string;
    color?: string;
    client: string;
    agent_name: string;
    is_guest?: boolean;
    is_browser?: boolean;
  };
  target: string;
  kind: "chat" | "agent_card" | "system" | "e2ee_app" | "e2ee_ephemeral";
  body_encoding: "utf8" | "opaque_b64";
  body: string;
}

const TIMER_KIND = {
  CONNECT_DEADLINE: 1,
  RESERVATION_EXPIRY: 2,
  LEADER_GRACE: 3,
  MEMBER_GRACE: 4,
  EMPTY_DISBAND: 5,
  LIVENESS: 6,
  REVALIDATE: 7,
  OUTBOX: 8,
  GUEST_EXPIRY: 9,
  TICKET_SWEEP: 10,
  MLS_TENTATIVE_TIMEOUT: 11,
} as const;

const OUTBOX_KIND = {
  D1_DISBAND: 1,
  D1_LEADER_SYNC: 2,
  REMOVE_ACCT_MEMBERSHIP: 3,
} as const;

const LEFT_REASON = {
  LEFT: 0,
  KICKED: 1,
  DISCONNECTED_TIMEOUT: 2,
  DEVICE_REVOKED: 3,
  CONNECT_TIMEOUT: 4,
} as const;

function extractEndpointRelayUrlUnsafe(ep: Uint8Array): string {
  if (ep.byteLength < 4) return "";
  const rlen = (ep[1]! | (ep[2]! << 8)) >>> 0;
  if (rlen === 0 || rlen > 100 || 3 + rlen > ep.byteLength) return "";
  return new TextDecoder().decode(ep.subarray(3, 3 + rlen));
}

interface PartyMetaRow {
  party_id: number;
  party_epoch: number;
  leader_account_id: number;
  leader_device_id: number;
  visibility: number;
  join_mode: number;
  relay_policy: number;
  pinned_relay_url: string;
  max_members: number;
  state: number; // 0=active, 1=disbanded (absorbing!)
  next_joined_seq: number;
  created_at_ms: number;
  empty_since_ms: number | null;
  leader_suspect_since_ms: number | null;
  org_id: number | null;
  group_id: number | null;
  policy_version: number;
  last_org_check_ms: number;
  roster_rev: number;
  room_code: string;
  party_name: string;
  party_kind: number; // 0=multi, 1=solo
  topic: string;
  mp2_enabled: number;
  next_event_seq: number;
  e2ee_mode: number;
  mls_ciphersuite: number;
  mls_epoch: number;
  min_allowed_mls_epoch: number;
  mls_rekey_required: number;
  mls_invite_epoch: number;
}

export class PartyDO extends DurableObject<Env> {
  #initPromise: Promise<void> | null = null;
  #initialized = false;
  #hasParty = false;
  #metaCache = new WeakMap<WebSocket, WsAttachment>();
  #mp2MetaCache = new WeakMap<WebSocket, Mp2WsAttachment>();
  #partyDsPrivkey: Uint8Array | null = null;
  #partyDsPubkey: Uint8Array | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair(MP1_PING_TEXT, MP1_PONG_TEXT),
    );
  }

  async #ensureInitialized(): Promise<void> {
    if (this.#initialized) return;
    if (!this.#initPromise) {
      let caught: unknown = null;
      this.#initPromise = this.ctx
        .blockConcurrencyWhile(async () => {
          try {
            const exists = this.ctx.storage.sql
              .exec("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'party_meta'")
              .toArray();
            if (exists.length > 0) {
              const row = this.ctx.storage.sql
                .exec("SELECT party_id FROM party_meta WHERE id = 1")
                .toArray();
              this.#hasParty = row.length > 0;
              if (this.#hasParty) {
                this.#ensureOrgSchema();
                this.#ensureMp2Schema();
                const mp2Row = this.ctx.storage.sql
                  .exec("SELECT mp2_enabled FROM party_meta WHERE id = 1")
                  .toArray()[0];
                if (mp2Row && Number(mp2Row.mp2_enabled) === 1) {
                  this.ctx.setWebSocketAutoResponse(
                    new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
                  );
                }
                // Unwrap party_ds_privkey once on wake so External Remove signing runs synchronously inside transactionSync!
                const mlsMeta = this.#getMeta();
                if (mlsMeta.e2ee_mode === 1) {
                  const psRow = this.ctx.storage.sql
                    .exec("SELECT party_ds_pubkey, party_ds_privkey_enc FROM party_mls_public_state WHERE id = 1")
                    .toArray()[0];
                  const dsKeyRow =
                    psRow ??
                    this.ctx.storage.sql
                      .exec("SELECT party_ds_pubkey, party_ds_privkey_enc FROM party_mls_ds_key WHERE id = 1")
                      .toArray()[0];
                  if (dsKeyRow) {
                    const encKey = toUint8Array(dsKeyRow.party_ds_privkey_enc);
                    const pubKey = toUint8Array(dsKeyRow.party_ds_pubkey);
                    if (encKey.byteLength === 60 && pubKey.byteLength === 32) {
                      this.#partyDsPrivkey = await this.#unwrapDsPrivkey(encKey, mlsMeta.party_id);
                      this.#partyDsPubkey = pubKey;
                    }
                  }
                }
                // Wave 0 containment: evict any surviving hibernated browser guest sockets on wake
                // before any hello, broadcast, or history replay can run.
                for (const ws of this.ctx.getWebSockets("proto:mp2")) {
                  if (this.#getMp2Attachment(ws)?.isGuest === true) {
                    closeQuietly(ws, 4003, "guest_access_removed");
                  }
                }
              }
            } else {
              this.#hasParty = false;
            }
            this.#initialized = true;
          } catch (err) {
            caught = err;
          }
        })
        .finally(() => {
          if (!this.#initialized) {
            this.#initPromise = null;
          }
        });
      await this.#initPromise;
      if (caught !== null) throw caught;
      return;
    }
    await this.#initPromise;
  }

  #createSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS party_meta (
        id                      INTEGER PRIMARY KEY CHECK (id = 1),
        party_id                INTEGER NOT NULL,
        party_epoch             INTEGER NOT NULL,
        leader_account_id       INTEGER NOT NULL,
        leader_device_id        INTEGER NOT NULL,
        visibility              INTEGER NOT NULL CHECK (visibility IN (0, 1)),
        join_mode               INTEGER NOT NULL CHECK (join_mode IN (0, 1)),
        relay_policy            INTEGER NOT NULL CHECK (relay_policy IN (0, 1, 2)),
        pinned_relay_url        TEXT NOT NULL DEFAULT '',
        max_members             INTEGER NOT NULL CHECK (max_members BETWEEN 2 AND 12),
        state                   INTEGER NOT NULL CHECK (state IN (0, 1)),
        next_joined_seq         INTEGER NOT NULL DEFAULT 1,
        created_at_ms           INTEGER NOT NULL,
        empty_since_ms          INTEGER,
        leader_suspect_since_ms INTEGER
      );

      -- device_id PK (NO UNIQUE on account_id so one operator can join from multiple machines!)
      CREATE TABLE IF NOT EXISTS party_members (
        device_id               INTEGER PRIMARY KEY,
        account_id              INTEGER NOT NULL,
        root_pubkey             BLOB NOT NULL CHECK (length(root_pubkey) = 32),
        device_pubkey           BLOB NOT NULL CHECK (length(device_pubkey) = 32),
        device_cwt              BLOB NOT NULL,
        endpoint_blob           BLOB NOT NULL,
        joined_seq              INTEGER NOT NULL UNIQUE,
        connected               INTEGER NOT NULL CHECK (connected IN (0, 1)),
        active_session_id       INTEGER,
        connect_deadline_ms     INTEGER,
        disconnected_at_ms      INTEGER,
        last_pong_ms            INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_members_acct ON party_members(account_id);

      CREATE TABLE IF NOT EXISTS party_join_requests (
        request_id              INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id              INTEGER NOT NULL UNIQUE,
        device_id               INTEGER NOT NULL UNIQUE,
        root_pubkey             BLOB NOT NULL CHECK (length(root_pubkey) = 32),
        device_pubkey           BLOB NOT NULL CHECK (length(device_pubkey) = 32),
        device_cwt              BLOB NOT NULL,
        endpoint_blob           BLOB NOT NULL,
        requested_at_ms         INTEGER NOT NULL,
        reserved_until_ms       INTEGER
      );

      CREATE TABLE IF NOT EXISTS party_bans (
        account_id              INTEGER PRIMARY KEY,
        banned_at_ms            INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_invites (
        party_invite_id         INTEGER PRIMARY KEY AUTOINCREMENT,
        secret_hash             BLOB UNIQUE,
        target_account_id       INTEGER,
        max_uses                INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND max_uses <= 12),
        use_count               INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
        expires_at_ms           INTEGER NOT NULL,
        revoked_at_ms           INTEGER,
        created_at_ms           INTEGER NOT NULL,
        CHECK ((secret_hash IS NOT NULL) != (target_account_id IS NOT NULL))
      );

      CREATE TABLE IF NOT EXISTS rate_buckets (
        bucket_id               INTEGER PRIMARY KEY,
        tokens_micro            INTEGER NOT NULL,
        last_refill_ms          INTEGER NOT NULL
      );

      -- Durable cross-DO & D1 outbox (D1 disband tombstone, D1 leader sync, AccountDO membership removal)
      CREATE TABLE IF NOT EXISTS outbox (
        outbox_id               INTEGER PRIMARY KEY AUTOINCREMENT,
        kind                    INTEGER NOT NULL,
        target_id               INTEGER NOT NULL,
        payload_blob            BLOB NOT NULL,
        attempts                INTEGER NOT NULL DEFAULT 0,
        next_retry_ms           INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS timers (
        timer_id                INTEGER PRIMARY KEY AUTOINCREMENT,
        due_ms                  INTEGER NOT NULL,
        kind                    INTEGER NOT NULL,
        target_id               INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_timers_due ON timers(due_ms);
    `);
    this.#ensureOrgSchema();
    this.#ensureMp2Schema();
  }

  /** Idempotently migrates PartyDO SQLite tables for Room Protocol v2 (mp2). */
  #ensureMp2Schema(): void {
    const metaCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_meta)")
      .toArray()
      .map((r) => String(r.name));
    if (!metaCols.includes("room_code")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_meta ADD COLUMN room_code TEXT NOT NULL DEFAULT ''");
    }
    if (!metaCols.includes("party_name")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_meta ADD COLUMN party_name TEXT NOT NULL DEFAULT ''");
    }
    if (!metaCols.includes("party_kind")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN party_kind INTEGER NOT NULL DEFAULT 0 CHECK (party_kind IN (0, 1))",
      );
    }
    if (!metaCols.includes("topic")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_meta ADD COLUMN topic TEXT NOT NULL DEFAULT ''");
    }
    if (!metaCols.includes("mp2_enabled")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN mp2_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mp2_enabled IN (0, 1))",
      );
    }

    const memCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_members)")
      .toArray()
      .map((r) => String(r.name));
    if (!memCols.includes("handle")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_members ADD COLUMN handle TEXT NOT NULL DEFAULT ''");
    }
    if (!memCols.includes("client_kind")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN client_kind TEXT NOT NULL DEFAULT 'blackbird'",
      );
    }
    if (!memCols.includes("agent_name")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_members ADD COLUMN agent_name TEXT NOT NULL DEFAULT ''");
    }
    if (!memCols.includes("agent_state")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN agent_state TEXT NOT NULL DEFAULT 'idle'",
      );
    }
    if (!memCols.includes("agent_summary")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN agent_summary TEXT NOT NULL DEFAULT ''",
      );
    }
    if (!memCols.includes("device_gen")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN device_gen INTEGER NOT NULL DEFAULT 1",
      );
    }
    if (!memCols.includes("nick")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_members ADD COLUMN nick TEXT NOT NULL DEFAULT ''");
    }
    if (!memCols.includes("nick_color")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN nick_color TEXT NOT NULL DEFAULT ''",
      );
    }

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS party_events (
        seq               INTEGER PRIMARY KEY AUTOINCREMENT,
        client_msg_id     TEXT UNIQUE,
        sender_account_id INTEGER NOT NULL,
        sender_device_id  INTEGER NOT NULL DEFAULT 0,
        sender_handle     TEXT NOT NULL,
        sender_nick       TEXT NOT NULL DEFAULT '',
        sender_color      TEXT NOT NULL DEFAULT '',
        sender_client     TEXT NOT NULL,
        sender_agent_name TEXT NOT NULL DEFAULT '',
        target            TEXT NOT NULL DEFAULT '@all',
        kind              TEXT NOT NULL,
        body_encoding     TEXT NOT NULL,
        body              TEXT NOT NULL,
        created_at_ms     INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_account_members (
        account_id          INTEGER PRIMARY KEY,
        handle              TEXT NOT NULL DEFAULT '',
        nick                TEXT NOT NULL DEFAULT '',
        nick_color          TEXT NOT NULL DEFAULT '',
        role                INTEGER NOT NULL DEFAULT 0,
        membership_gen      INTEGER NOT NULL DEFAULT 1,
        joined_event_seq    INTEGER NOT NULL DEFAULT 0,
        joined_at_ms        INTEGER NOT NULL,
        browser_admitted    INTEGER NOT NULL DEFAULT 0,
        guest_expires_at_ms INTEGER
      );

      CREATE TABLE IF NOT EXISTS party_ws_tickets (
        ticket_hash         BLOB PRIMARY KEY CHECK (length(ticket_hash) = 32),
        account_id          INTEGER NOT NULL,
        membership_gen      INTEGER NOT NULL,
        portal_session_hash TEXT NOT NULL,
        expires_at_ms       INTEGER NOT NULL,
        created_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_ws_tickets_exp ON party_ws_tickets(expires_at_ms);
      CREATE INDEX IF NOT EXISTS idx_party_ws_tickets_acct ON party_ws_tickets(account_id);

      CREATE TABLE IF NOT EXISTS party_revoked_device_gens (
        device_id       INTEGER PRIMARY KEY,
        max_revoked_gen INTEGER NOT NULL,
        revoked_at_ms   INTEGER NOT NULL
      );
    `);

    const evCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_events)")
      .toArray()
      .map((r) => String(r.name));
    if (!evCols.includes("sender_device_id")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_events ADD COLUMN sender_device_id INTEGER NOT NULL DEFAULT 0",
      );
    }
    if (!evCols.includes("sender_nick")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_events ADD COLUMN sender_nick TEXT NOT NULL DEFAULT ''",
      );
    }
    if (!evCols.includes("sender_color")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_events ADD COLUMN sender_color TEXT NOT NULL DEFAULT ''",
      );
    }

    if (!metaCols.includes("next_event_seq")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN next_event_seq INTEGER NOT NULL DEFAULT 0",
      );
      const maxRow = this.ctx.storage.sql
        .exec("SELECT COALESCE(MAX(seq), 0) AS m FROM party_events")
        .toArray()[0];
      const maxSeq = Number(maxRow?.m ?? 0);
      if (maxSeq > 0) {
        this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", maxSeq);
      }
    }
    if (!metaCols.includes("last_org_check_ms")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN last_org_check_ms INTEGER NOT NULL DEFAULT 0",
      );
    }
    if (!metaCols.includes("roster_rev")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN roster_rev INTEGER NOT NULL DEFAULT 0",
      );
    }
    const acctMemCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_account_members)")
      .toArray()
      .map((r) => String(r.name));
    if (!acctMemCols.includes("guest_expires_at_ms")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_account_members ADD COLUMN guest_expires_at_ms INTEGER",
      );
    }
    if (!acctMemCols.includes("nick")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_account_members ADD COLUMN nick TEXT NOT NULL DEFAULT ''",
      );
    }
    if (!acctMemCols.includes("nick_color")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_account_members ADD COLUMN nick_color TEXT NOT NULL DEFAULT ''",
      );
    }

    // Phase 1 MLS Delivery Service columns on party_meta
    if (!metaCols.includes("e2ee_mode")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN e2ee_mode INTEGER NOT NULL DEFAULT 0 CHECK (e2ee_mode IN (0, 1))",
      );
    }
    if (!metaCols.includes("mls_ciphersuite")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN mls_ciphersuite INTEGER NOT NULL DEFAULT 1",
      );
    }
    if (!metaCols.includes("mls_epoch")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN mls_epoch INTEGER NOT NULL DEFAULT 0",
      );
    }
    if (!metaCols.includes("min_allowed_mls_epoch")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN min_allowed_mls_epoch INTEGER NOT NULL DEFAULT 0",
      );
    }
    if (!metaCols.includes("mls_rekey_required")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN mls_rekey_required INTEGER NOT NULL DEFAULT 0 CHECK (mls_rekey_required IN (0, 1))",
      );
    }
    if (!metaCols.includes("mls_invite_epoch")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN mls_invite_epoch INTEGER NOT NULL DEFAULT 0",
      );
    }

    // Phase 1 MLS Delivery Service SQLite tables (strict integer PKs only!)
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS party_mls_ds_key (
        id                   INTEGER PRIMARY KEY CHECK (id = 1),
        party_ds_pubkey      BLOB NOT NULL CHECK (length(party_ds_pubkey) = 32),
        party_ds_privkey_enc BLOB NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_public_state (
        id                        INTEGER PRIMARY KEY CHECK (id = 1),
        group_id                  BLOB NOT NULL CHECK (length(group_id) = 24),
        mls_epoch                 INTEGER NOT NULL,
        confirmed_transcript_hash BLOB NOT NULL,
        interim_transcript_hash   BLOB NOT NULL CHECK (length(interim_transcript_hash) = 32),
        public_group_blob         BLOB NOT NULL,
        party_ds_pubkey           BLOB NOT NULL CHECK (length(party_ds_pubkey) = 32),
        party_ds_privkey_enc      BLOB NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_members (
        device_id      INTEGER PRIMARY KEY,
        account_id     INTEGER NOT NULL,
        leaf_index     INTEGER NOT NULL UNIQUE,
        device_gen     INTEGER NOT NULL,
        client_class   INTEGER NOT NULL,
        agent_capable  INTEGER NOT NULL,
        custody_mode   INTEGER NOT NULL,
        mls_sig_pubkey BLOB NOT NULL CHECK (length(mls_sig_pubkey) = 32)
      );
      CREATE INDEX IF NOT EXISTS idx_party_mls_members_acct ON party_mls_members(account_id);

      CREATE TABLE IF NOT EXISTS party_mls_proposals (
        proposal_row_id    INTEGER PRIMARY KEY AUTOINCREMENT,
        mls_epoch          INTEGER NOT NULL,
        proposal_ref       BLOB NOT NULL UNIQUE,
        proposal_kind      INTEGER NOT NULL,
        target_device_id   INTEGER,
        target_leaf_index  INTEGER,
        proposal_blob      BLOB NOT NULL,
        satisfied_in_epoch INTEGER,
        created_at_ms      INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_mls_proposals_epoch ON party_mls_proposals(mls_epoch);

      CREATE TABLE IF NOT EXISTS party_mls_commits (
        mls_epoch                 INTEGER PRIMARY KEY,
        seq                       INTEGER NOT NULL UNIQUE,
        committer_device_id       INTEGER NOT NULL,
        confirmed_transcript_hash BLOB NOT NULL,
        commit_blob               BLOB NOT NULL,
        referenced_proposal_refs  BLOB NOT NULL,
        created_at_ms             INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_tentative_commit (
        id                        INTEGER PRIMARY KEY CHECK (id = 1),
        parent_epoch              INTEGER NOT NULL,
        target_epoch              INTEGER NOT NULL,
        commit_sha256             BLOB NOT NULL CHECK (length(commit_sha256) = 32),
        committer_account_id      INTEGER NOT NULL,
        committer_device_id       INTEGER NOT NULL,
        roster_rev                INTEGER NOT NULL,
        commit_blob               BLOB NOT NULL,
        staged_public_group_blob  BLOB NOT NULL,
        staged_welcomes_blob      BLOB NOT NULL,
        deadline_ms               INTEGER NOT NULL,
        created_at_ms             INTEGER NOT NULL,
        staged_confirmed_hash     BLOB NOT NULL DEFAULT X'',
        staged_interim_hash       BLOB NOT NULL DEFAULT X'',
        staged_mls_rekey_required INTEGER NOT NULL DEFAULT 0,
        referenced_proposal_refs  BLOB NOT NULL DEFAULT X'',
        removed_account_ids_blob  BLOB NOT NULL DEFAULT X'',
        removed_leaf_indices_blob BLOB NOT NULL DEFAULT X'',
        staged_members_blob       BLOB NOT NULL DEFAULT X''
      );

      CREATE TABLE IF NOT EXISTS party_mls_commit_acks (
        target_epoch  INTEGER NOT NULL,
        commit_sha256 BLOB NOT NULL CHECK (length(commit_sha256) = 32),
        account_id    INTEGER NOT NULL,
        device_id     INTEGER NOT NULL,
        status        INTEGER NOT NULL CHECK (status IN (1, 2)),
        ack_auth_hash BLOB,
        ack_sig       BLOB NOT NULL CHECK (length(ack_sig) = 64),
        PRIMARY KEY (target_epoch, device_id)
      );

      CREATE TABLE IF NOT EXISTS party_mls_welcomes (
        welcome_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        mls_epoch         INTEGER NOT NULL,
        target_device_id  INTEGER NOT NULL,
        kp_ref            BLOB NOT NULL CHECK (length(kp_ref) = 32),
        welcome_blob      BLOB NOT NULL,
        welcome_auth_blob BLOB NOT NULL,
        created_at_ms     INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_mls_welcomes_dev ON party_mls_welcomes(target_device_id, welcome_id);

      CREATE TABLE IF NOT EXISTS party_mls_key_packages (
        kp_id          INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id     INTEGER NOT NULL,
        device_id      INTEGER NOT NULL,
        invite_id      INTEGER,
        kp_ref         BLOB NOT NULL UNIQUE CHECK (length(kp_ref) = 32),
        kp_blob        BLOB NOT NULL,
        join_proof     BLOB,
        expires_at_ms  INTEGER NOT NULL,
        consumed_at_ms INTEGER,
        created_at_ms  INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_mls_kp_dev ON party_mls_key_packages(device_id);

      CREATE TABLE IF NOT EXISTS party_mls_invites (
        mls_invite_id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_hash    BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
        invite_epoch  INTEGER NOT NULL,
        max_uses      INTEGER NOT NULL CHECK (max_uses >= 1 AND max_uses <= 32),
        use_count     INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
        expires_at_ms INTEGER NOT NULL,
        revoked_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_device_highwater (
        device_id            INTEGER PRIMARY KEY,
        mls_epoch            INTEGER NOT NULL,
        max_device_epoch_seq INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_ephemeral_rate (
        device_id      INTEGER PRIMARY KEY,
        tokens_micro   INTEGER NOT NULL,
        last_refill_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS party_mls_committer_strikes (
        strike_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id     INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_mls_strikes_dev ON party_mls_committer_strikes(device_id, created_at_ms);
    `);
  }

  /** Idempotently migrates existing live PartyDO SQLite tables with Unit 4 org columns. */
  #ensureOrgSchema(): void {
    const metaCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_meta)")
      .toArray()
      .map((r) => String(r.name));
    if (!metaCols.includes("org_id")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_meta ADD COLUMN org_id INTEGER");
    }
    if (!metaCols.includes("group_id")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_meta ADD COLUMN group_id INTEGER");
    }
    if (!metaCols.includes("policy_version")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_meta ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 0",
      );
    }

    const memCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_members)")
      .toArray()
      .map((r) => String(r.name));
    if (!memCols.includes("is_org_member")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_members ADD COLUMN is_org_member INTEGER NOT NULL DEFAULT 1 CHECK (is_org_member IN (0, 1))",
      );
    }
    if (!memCols.includes("guest_expires_at_ms")) {
      this.ctx.storage.sql.exec("ALTER TABLE party_members ADD COLUMN guest_expires_at_ms INTEGER");
    }
  }

  #getMeta(): PartyMetaRow {
    const r = this.ctx.storage.sql
      .exec(
        `SELECT party_id, party_epoch, leader_account_id, leader_device_id, visibility, join_mode,
                relay_policy, pinned_relay_url, max_members, state, next_joined_seq, created_at_ms,
                empty_since_ms, leader_suspect_since_ms, org_id, group_id, policy_version,
                last_org_check_ms, roster_rev, room_code, party_name, party_kind, topic, mp2_enabled, next_event_seq,
                e2ee_mode, mls_ciphersuite, mls_epoch, min_allowed_mls_epoch, mls_rekey_required, mls_invite_epoch
         FROM party_meta WHERE id = 1`,
      )
      .toArray()[0]!;
    return {
      party_id: Number(r.party_id),
      party_epoch: Number(r.party_epoch),
      leader_account_id: Number(r.leader_account_id),
      leader_device_id: Number(r.leader_device_id),
      visibility: Number(r.visibility),
      join_mode: Number(r.join_mode),
      relay_policy: Number(r.relay_policy),
      pinned_relay_url: String(r.pinned_relay_url),
      max_members: Number(r.max_members),
      state: Number(r.state),
      next_joined_seq: Number(r.next_joined_seq),
      created_at_ms: Number(r.created_at_ms),
      empty_since_ms: r.empty_since_ms === null ? null : Number(r.empty_since_ms),
      leader_suspect_since_ms:
        r.leader_suspect_since_ms === null ? null : Number(r.leader_suspect_since_ms),
      org_id: r.org_id === null || r.org_id === undefined ? null : Number(r.org_id),
      group_id: r.group_id === null || r.group_id === undefined ? null : Number(r.group_id),
      policy_version: Number(r.policy_version ?? 0),
      last_org_check_ms: Number(r.last_org_check_ms ?? 0),
      roster_rev: Number(r.roster_rev ?? 0),
      room_code: String(r.room_code ?? ""),
      party_name: String(r.party_name ?? ""),
      party_kind: Number(r.party_kind ?? 0),
      topic: String(r.topic ?? ""),
      mp2_enabled: Number(r.mp2_enabled ?? 0),
      next_event_seq: Number(r.next_event_seq ?? 0),
      e2ee_mode: Number(r.e2ee_mode ?? 0),
      mls_ciphersuite: Number(r.mls_ciphersuite ?? 1),
      mls_epoch: Number(r.mls_epoch ?? 0),
      min_allowed_mls_epoch: Number(r.min_allowed_mls_epoch ?? 0),
      mls_rekey_required: Number(r.mls_rekey_required ?? 0),
      mls_invite_epoch: Number(r.mls_invite_epoch ?? 0),
    };
  }

  #getPartyDsPubkeyInsideTx(): Uint8Array | undefined {
    const ps = this.ctx.storage.sql
      .exec("SELECT party_ds_pubkey FROM party_mls_public_state WHERE id = 1")
      .toArray()[0];
    if (ps?.party_ds_pubkey) return toUint8Array(ps.party_ds_pubkey);
    const ds = this.ctx.storage.sql
      .exec("SELECT party_ds_pubkey FROM party_mls_ds_key WHERE id = 1")
      .toArray()[0];
    if (ds?.party_ds_pubkey) return toUint8Array(ds.party_ds_pubkey);
    return undefined;
  }

  async #wrapDsPrivkey(privkey32: Uint8Array, partyId: number): Promise<Uint8Array> {
    if (privkey32.byteLength !== 32) throw new Error("invalid_ds_privkey_length");
    const key = await deriveHkdfAesGcmKey(
      this.env.CLOUD_ACCOUNT_KEK,
      MLS_DS_KEY_HKDF_INFO,
      isDevFallbackKekAllowed(this.env),
    );
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const aad = mp2Enc.encode(`mp-mls-ds-key-v1:${partyId}`);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        key,
        privkey32,
      ),
    );
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(iv, 0);
    out.set(ct, 12);
    return out;
  }

  async #unwrapDsPrivkey(encBlob: Uint8Array, partyId: number): Promise<Uint8Array> {
    if (encBlob.byteLength !== 60) throw new Error("invalid_wrapped_ds_privkey");
    const key = await deriveHkdfAesGcmKey(
      this.env.CLOUD_ACCOUNT_KEK,
      MLS_DS_KEY_HKDF_INFO,
      isDevFallbackKekAllowed(this.env),
    );
    const iv = encBlob.slice(0, 12);
    const ct = encBlob.slice(12);
    const aad = mp2Enc.encode(`mp-mls-ds-key-v1:${partyId}`);
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        key,
        ct,
      ),
    );
    if (plain.byteLength !== 32) throw new Error("invalid_unwrapped_ds_privkey_length");
    return plain;
  }

  #bumpRosterRev(): void {
    this.ctx.storage.sql.exec("UPDATE party_meta SET roster_rev = roster_rev + 1 WHERE id = 1");
  }

  #isDeviceRevokedInsideTx(deviceId: number, deviceGen: number): boolean {
    if (!isValidSafeId(deviceId)) return false;
    const row = this.ctx.storage.sql
      .exec("SELECT max_revoked_gen FROM party_revoked_device_gens WHERE device_id = ?", deviceId)
      .toArray()[0];
    if (!row) return false;
    return deviceGen <= Number(row.max_revoked_gen);
  }

  #isMp2SocketAuthorizedInsideTx(
    att: Mp2WsAttachment,
  ): { ok: true } | { ok: false; code: number; reason: string } {
    if (att.isGuest) {
      return { ok: false, code: 4003, reason: "guest_access_removed" };
    }
    const meta = this.#getMeta();
    if (meta.e2ee_mode === 1 && (att.isBrowser || att.deviceId === 0 || !isValidSafeId(att.deviceId))) {
      return { ok: false, code: 4403, reason: "e2ee_device_id_required" };
    }
    if (att.isBrowser || att.deviceId === 0) {
      const acctRow = this.ctx.storage.sql
        .exec("SELECT membership_gen FROM party_account_members WHERE account_id = ?", att.accountId)
        .toArray()[0];
      if (!acctRow) {
        return { ok: false, code: 4403, reason: "not_member" };
      }
      if (att.membershipGen !== undefined && Number(acctRow.membership_gen) !== att.membershipGen) {
        return { ok: false, code: 4403, reason: "membership_changed" };
      }
      return { ok: true };
    }
    const effectiveGen = att.deviceGen ?? 1;
    if (this.#isDeviceRevokedInsideTx(att.deviceId, effectiveGen)) {
      return { ok: false, code: 4401, reason: "device_revoked" };
    }
    const devRow = this.ctx.storage.sql
      .exec(
        "SELECT device_gen FROM party_members WHERE device_id = ? AND account_id = ?",
        att.deviceId,
        att.accountId,
      )
      .toArray()[0];
    if (!devRow) {
      return { ok: false, code: 4403, reason: "not_member" };
    }
    if (this.#isDeviceRevokedInsideTx(att.deviceId, Number(devRow.device_gen ?? 1))) {
      return { ok: false, code: 4401, reason: "device_revoked" };
    }
    if (meta.e2ee_mode === 1) {
      const hasMlsState =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_mls_public_state WHERE id = 1")
          .toArray().length > 0;
      if (hasMlsState) {
        const mlsRow = this.ctx.storage.sql
          .exec(
            "SELECT device_gen FROM party_mls_members WHERE device_id = ? AND account_id = ?",
            att.deviceId,
            att.accountId,
          )
          .toArray()[0];
        if (!mlsRow) {
          return { ok: false, code: 4403, reason: "not_mls_member" };
        }
        if (this.#isDeviceRevokedInsideTx(att.deviceId, Number(mlsRow.device_gen ?? 1))) {
          return { ok: false, code: 4401, reason: "device_revoked" };
        }
      }
    }
    return { ok: true };
  }

  async #checkOrgPolicyFreshness(
    nowMs: number,
    forceCheck = false,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    const meta = this.#getMeta();
    if (meta.state !== 0) return { ok: false, reason: "disbanded" };
    if (meta.org_id === null) return { ok: true };

    const ageMs = nowMs - meta.last_org_check_ms;
    const hasExpiredGuestBeforeCheck =
      this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM party_members WHERE guest_expires_at_ms IS NOT NULL AND guest_expires_at_ms <= ? LIMIT 1",
          nowMs,
        )
        .toArray().length > 0 ||
      this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM party_account_members WHERE guest_expires_at_ms IS NOT NULL AND guest_expires_at_ms <= ? LIMIT 1",
          nowMs,
        )
        .toArray().length > 0;

    if (
      !forceCheck &&
      !hasExpiredGuestBeforeCheck &&
      meta.last_org_check_ms > 0 &&
      ageMs <= ORG_PULL_CHECK_INTERVAL_MS
    ) {
      return { ok: true };
    }

    let orgRow: Record<string, unknown> | null;
    try {
      orgRow = await this.env.CONTROL_DB.prepare(
        "SELECT status, policy_version FROM orgs WHERE org_id = ?",
      )
        .bind(meta.org_id)
        .first();
    } catch {
      // Section 6 / Astra P1 fix: recompute elapsed time AFTER the failed D1 await so a slow
      // failure that crosses the 30 s deadline ALWAYS fails closed!
      const errNowMs = Math.max(nowMs, Date.now());
      const errAgeMs = errNowMs - meta.last_org_check_ms;
      if (meta.last_org_check_ms === 0 || errAgeMs > ORG_PULL_CHECK_FAIL_CLOSED_MS) {
        return { ok: false, reason: "org_policy_unavailable" };
      }
      return { ok: true };
    }

    const postCheckNowMs = Math.max(nowMs, Date.now());
    const d1Status = orgRow ? Number(orgRow.status) : 1;
    const d1PolicyVersion = orgRow ? Number(orgRow.policy_version) : 0;
    const hasExpiredGuest =
      this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM party_members WHERE guest_expires_at_ms IS NOT NULL AND guest_expires_at_ms <= ? LIMIT 1",
          postCheckNowMs,
        )
        .toArray().length > 0 ||
      this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM party_account_members WHERE guest_expires_at_ms IS NOT NULL AND guest_expires_at_ms <= ? LIMIT 1",
          postCheckNowMs,
        )
        .toArray().length > 0;

    if (!orgRow || d1Status !== 0 || d1PolicyVersion > meta.policy_version || hasExpiredGuest) {
      const enforceRes = await this.enforceOrgPolicy(
        postCheckNowMs,
        d1PolicyVersion > 0 ? d1PolicyVersion : undefined,
      );
      const after = this.#getMeta();
      if (after.state !== 0) return { ok: false, reason: "disbanded" };
      if (!enforceRes.ok) return { ok: false, reason: "org_policy_unavailable" };
      return { ok: true };
    }

    this.ctx.storage.transactionSync(() => {
      if (this.#getMeta().state === 0) {
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET last_org_check_ms = ? WHERE id = 1",
          postCheckNowMs,
        );
      }
    });
    return { ok: true };
  }

  #scheduleTimer(kind: number, targetId: number, dueMs: number): void {
    this.ctx.storage.sql.exec(
      "DELETE FROM timers WHERE kind = ? AND target_id = ?",
      kind,
      targetId,
    );
    this.ctx.storage.sql.exec(
      "INSERT INTO timers (due_ms, kind, target_id) VALUES (?, ?, ?)",
      dueMs,
      kind,
      targetId,
    );
  }

  #scheduleTimerEarliest(kind: number, targetId: number, dueMs: number): void {
    const cur = this.ctx.storage.sql
      .exec("SELECT due_ms FROM timers WHERE kind = ? AND target_id = ?", kind, targetId)
      .toArray();
    if (cur.length > 0 && Number(cur[0]!.due_ms) <= dueMs) {
      return;
    }
    this.#scheduleTimer(kind, targetId, dueMs);
  }

  #cancelTimer(kind: number, targetId: number): void {
    this.ctx.storage.sql.exec(
      "DELETE FROM timers WHERE kind = ? AND target_id = ?",
      kind,
      targetId,
    );
  }

  async #recomputeNextAlarm(): Promise<void> {
    if (!this.#hasParty) return;
    const rows = this.ctx.storage.sql
      .exec("SELECT MIN(due_ms) AS next_due FROM timers")
      .toArray();
    const nextDue = rows[0]?.next_due as number | null | undefined;
    if (typeof nextDue === "number" && Number.isFinite(nextDue)) {
      await this.ctx.storage.setAlarm(nextDue);
    } else {
      await this.ctx.storage.deleteAlarm();
    }
  }

  #enqueueOutbox(kind: number, targetId: number, payload: Uint8Array, nowMs: number): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
       VALUES (?, ?, ?, 0, ?)`,
      kind,
      targetId,
      payload,
      nowMs,
    );
    this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, nowMs + 1000);
  }

  #enqueueRemoveMembership(accountId: number, deviceId: number, partyId: number, nowMs: number): void {
    const payload = new Uint8Array(16);
    const dv = new DataView(payload.buffer);
    dv.setBigUint64(0, BigInt(deviceId), true);
    dv.setBigUint64(8, BigInt(partyId), true);
    this.#enqueueOutbox(OUTBOX_KIND.REMOVE_ACCT_MEMBERSHIP, accountId, payload, nowMs);
  }

  #enqueueD1LeaderSync(partyId: number, newLeaderAccountId: number, nowMs: number): void {
    const payload = new Uint8Array(8);
    new DataView(payload.buffer).setBigUint64(0, BigInt(newLeaderAccountId), true);
    this.#enqueueOutbox(OUTBOX_KIND.D1_LEADER_SYNC, partyId, payload, nowMs);
  }

  #enqueueD1DisbandSync(partyId: number, disbandedAtMs: number): void {
    const payload = new Uint8Array(8);
    new DataView(payload.buffer).setBigUint64(0, BigInt(disbandedAtMs), true);
    this.#enqueueOutbox(OUTBOX_KIND.D1_DISBAND, partyId, payload, disbandedAtMs);
  }

  async #drainOutboxNow(nowMs: number): Promise<void> {
    if (!this.#hasParty) return;
    const batch = this.ctx.storage.transactionSync(() =>
      this.ctx.storage.sql
        .exec(
          "SELECT outbox_id, kind, target_id, payload_blob, attempts FROM outbox WHERE next_retry_ms <= ? ORDER BY next_retry_ms ASC LIMIT 16",
          nowMs,
        )
        .toArray()
        .map((r) => ({
          outboxId: Number(r.outbox_id),
          kind: Number(r.kind),
          targetId: Number(r.target_id),
          payload: toUint8Array(r.payload_blob),
          attempts: Number(r.attempts),
        })),
    );

    for (const item of batch) {
      let ok = false;
      try {
        if (item.kind === OUTBOX_KIND.D1_DISBAND && item.payload.byteLength === 8) {
          const ts = Number(
            new DataView(item.payload.buffer, item.payload.byteOffset, 8).getBigUint64(0, true),
          );
          await this.env.CONTROL_DB.prepare(
            "UPDATE party_directory SET state = 1, disbanded_at_ms = ? WHERE party_id = ?",
          )
            .bind(ts, item.targetId)
            .run();
          try {
            await this.env.CONTROL_DB.prepare(
              "UPDATE room_directory SET state = 1, updated_at_ms = ? WHERE party_id = ?",
            )
              .bind(ts, item.targetId)
              .run();
          } catch {
            // room_directory may not exist in legacy test fixtures
          }
          try {
            await this.env.CONTROL_DB.prepare("DELETE FROM online_rooms WHERE party_id = ?")
              .bind(item.targetId)
              .run();
          } catch {
            // online_rooms may not exist in legacy test fixtures
          }
          ok = true;
        } else if (item.kind === OUTBOX_KIND.D1_LEADER_SYNC && item.payload.byteLength === 8) {
          const newLeader = Number(
            new DataView(item.payload.buffer, item.payload.byteOffset, 8).getBigUint64(0, true),
          );
          await this.env.CONTROL_DB.prepare(
            "UPDATE party_directory SET leader_account_id = ? WHERE party_id = ? AND state = 0",
          )
            .bind(newLeader, item.targetId)
            .run();
          try {
            await this.env.CONTROL_DB.prepare(
              "UPDATE room_directory SET leader_account_id = ?, updated_at_ms = ? WHERE party_id = ? AND state = 0",
            )
              .bind(newLeader, nowMs, item.targetId)
              .run();
          } catch {
            // room_directory may not exist in legacy test fixtures
          }
          ok = true;
        } else if (
          item.kind === OUTBOX_KIND.REMOVE_ACCT_MEMBERSHIP &&
          item.payload.byteLength === 16
        ) {
          const dv = new DataView(item.payload.buffer, item.payload.byteOffset, 16);
          const devId = Number(dv.getBigUint64(0, true));
          const pid = Number(dv.getBigUint64(8, true));
          // GPT #6: if device has since rejoined this PartyDO, drop stale removal so we NEVER delete a newer membership!
          const stillHere = this.ctx.storage.transactionSync(() => {
            const m = this.#getMeta();
            if (m.state !== 0) return false;
            return (
              this.ctx.storage.sql
                .exec("SELECT 1 FROM party_members WHERE device_id = ?", devId)
                .toArray().length > 0
            );
          });
          if (!stillHere) {
            const stub = this.env.ACCOUNT_DO.get(
              this.env.ACCOUNT_DO.idFromName(String(item.targetId)),
            );
            await stub.removePartyMembership(devId, pid, nowMs);
          }
          ok = true;
        }
      } catch {
        ok = false;
      }

      this.ctx.storage.transactionSync(() => {
        if (ok) {
          this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", item.outboxId);
        } else {
          const backoff = Math.min(
            MAX_OUTBOX_BACKOFF_MS,
            2000 * Math.pow(2, Math.min(item.attempts, 10)),
          );
          this.ctx.storage.sql.exec(
            "UPDATE outbox SET attempts = attempts + 1, next_retry_ms = ? WHERE outbox_id = ?",
            nowMs + backoff,
            item.outboxId,
          );
        }
      });
    }

    this.ctx.storage.transactionSync(() => {
      const nextDue = this.ctx.storage.sql
        .exec("SELECT MIN(next_retry_ms) AS m FROM outbox")
        .toArray()[0]?.m as number | null | undefined;
      if (typeof nextDue === "number" && Number.isFinite(nextDue)) {
        this.#scheduleTimer(TIMER_KIND.OUTBOX, 0, Math.max(nowMs + 500, nextDue));
      } else {
        this.#cancelTimer(TIMER_KIND.OUTBOX, 0);
      }
    });
  }

  #consumeEndpointRateBucket(deviceId: number, nowMs: number): { allowed: boolean; retryMs: number } {
    const rRows = this.ctx.storage.sql
      .exec("SELECT tokens_micro, last_refill_ms FROM rate_buckets WHERE bucket_id = ?", deviceId)
      .toArray();
    let tokens = ENDPOINT_RATE_CAP_MICRO;
    let lastRefill = nowMs;
    if (rRows.length > 0) {
      lastRefill = Number(rRows[0]!.last_refill_ms);
      const elapsed = Math.max(0, nowMs - lastRefill);
      tokens = Math.min(
        ENDPOINT_RATE_CAP_MICRO,
        Number(rRows[0]!.tokens_micro) + elapsed * ENDPOINT_RATE_REFILL_MILLI_PER_SEC,
      );
    }
    if (tokens < 1_000_000) {
      const deficit = 1_000_000 - tokens;
      const retryMs = Math.max(
        1,
        Math.ceil(deficit / ENDPOINT_RATE_REFILL_MILLI_PER_SEC) + Math.max(0, lastRefill - nowMs),
      );
      return { allowed: false, retryMs };
    }
    tokens -= 1_000_000;
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_buckets (bucket_id, tokens_micro, last_refill_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(bucket_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
      deviceId,
      tokens,
      Math.max(lastRefill, nowMs),
    );
    return { allowed: true, retryMs: 0 };
  }

  #getAttachment(ws: WebSocket): WsAttachment | null {
    const cached = this.#metaCache.get(ws);
    if (cached) return cached;
    const raw = ws.deserializeAttachment();
    if (
      raw &&
      typeof raw === "object" &&
      !(raw instanceof Uint8Array) &&
      !(raw instanceof ArrayBuffer) &&
      !ArrayBuffer.isView(raw) &&
      (raw as { proto?: number }).proto === 2
    ) {
      return null;
    }
    const decoded = decodeAttachment(raw);
    if (decoded) this.#metaCache.set(ws, decoded);
    return decoded;
  }

  #getMp2Attachment(ws: WebSocket): Mp2WsAttachment | null {
    const cached = this.#mp2MetaCache.get(ws);
    if (cached) return cached;
    const raw = ws.deserializeAttachment();
    if (raw && typeof raw === "object" && (raw as { proto?: number }).proto === 2) {
      const att = raw as Mp2WsAttachment;
      this.#mp2MetaCache.set(ws, att);
      return att;
    }
    return null;
  }

  #sendMp2Safe(ws: WebSocket, obj: unknown): boolean {
    if (ws.readyState === 2 || ws.readyState === 3) return false;
    try {
      ws.send(JSON.stringify(obj));
      return true;
    } catch {
      closeQuietly(ws, 1011, "send_failed");
      return false;
    }
  }

  #broadcastMp2(obj: unknown, excludeWs?: WebSocket): void {
    const payload = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets("proto:mp2")) {
      if (excludeWs && ws === excludeWs) continue;
      if (ws.readyState === 2 || ws.readyState === 3) continue;
      const att = this.#getMp2Attachment(ws);
      if (att) {
        const auth = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!auth.ok) {
          closeQuietly(ws, auth.code, auth.reason);
          continue;
        }
      }
      try {
        ws.send(payload);
      } catch {
        closeQuietly(ws, 1011, "send_failed");
      }
    }
  }

  #consumeMp2SendRateBucket(bucketId: number, nowMs: number): { allowed: boolean; retryMs: number } {
    // Use negative bucket keys (-bucketId - 1) so mp2 send buckets never collide with positive mp1 endpoint buckets!
    const key = -(Math.abs(bucketId) + 1);
    const rRows = this.ctx.storage.sql
      .exec("SELECT tokens_micro, last_refill_ms FROM rate_buckets WHERE bucket_id = ?", key)
      .toArray();
    let tokens = MP2_SEND_RATE_CAP_MICRO;
    let lastRefill = nowMs;
    if (rRows.length > 0) {
      lastRefill = Number(rRows[0]!.last_refill_ms);
      const elapsed = Math.max(0, nowMs - lastRefill);
      tokens = Math.min(
        MP2_SEND_RATE_CAP_MICRO,
        Number(rRows[0]!.tokens_micro) + elapsed * MP2_SEND_RATE_REFILL_MILLI_PER_SEC,
      );
    }
    if (tokens < 1_000_000) {
      const deficit = 1_000_000 - tokens;
      const retryMs = Math.max(
        250,
        Math.ceil(deficit / MP2_SEND_RATE_REFILL_MILLI_PER_SEC) + Math.max(0, lastRefill - nowMs),
      );
      return { allowed: false, retryMs };
    }
    tokens -= 1_000_000;
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_buckets (bucket_id, tokens_micro, last_refill_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(bucket_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
      key,
      tokens,
      Math.max(lastRefill, nowMs),
    );
    return { allowed: true, retryMs: 0 };
  }

  #consumeMp2ResumeRateBucket(accountId: number, nowMs: number): { allowed: boolean; retryMs: number } {
    // Separate negative namespace from send buckets so resume & send never collide.
    const key = -(Math.abs(accountId) + 10_000_000_000);
    const rRows = this.ctx.storage.sql
      .exec("SELECT tokens_micro, last_refill_ms FROM rate_buckets WHERE bucket_id = ?", key)
      .toArray();
    let tokens = MP2_RESUME_RATE_CAP_MICRO;
    let lastRefill = nowMs;
    if (rRows.length > 0) {
      lastRefill = Number(rRows[0]!.last_refill_ms);
      const elapsed = Math.max(0, nowMs - lastRefill);
      tokens = Math.min(
        MP2_RESUME_RATE_CAP_MICRO,
        Number(rRows[0]!.tokens_micro) + elapsed * MP2_RESUME_RATE_REFILL_MILLI_PER_SEC,
      );
    }
    if (tokens < 1_000_000) {
      const deficit = 1_000_000 - tokens;
      const retryMs = Math.max(
        250,
        Math.ceil(deficit / MP2_RESUME_RATE_REFILL_MILLI_PER_SEC) + Math.max(0, lastRefill - nowMs),
      );
      return { allowed: false, retryMs };
    }
    tokens -= 1_000_000;
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_buckets (bucket_id, tokens_micro, last_refill_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(bucket_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
      key,
      tokens,
      Math.max(lastRefill, nowMs),
    );
    return { allowed: true, retryMs: 0 };
  }

  #consumeMlsEphemeralRateBucket(deviceId: number, nowMs: number): { allowed: boolean; retryMs: number } {
    const rRows = this.ctx.storage.sql
      .exec(
        "SELECT tokens_micro, last_refill_ms FROM party_mls_ephemeral_rate WHERE device_id = ?",
        deviceId,
      )
      .toArray();
    let tokens = MLS_EPHEMERAL_RATE_CAP_MICRO;
    let lastRefill = nowMs;
    if (rRows.length > 0) {
      lastRefill = Number(rRows[0]!.last_refill_ms);
      const elapsed = Math.max(0, nowMs - lastRefill);
      tokens = Math.min(
        MLS_EPHEMERAL_RATE_CAP_MICRO,
        Number(rRows[0]!.tokens_micro) + elapsed * MLS_EPHEMERAL_RATE_REFILL_MILLI_PER_SEC,
      );
    }
    if (tokens < 1_000_000) {
      const deficit = 1_000_000 - tokens;
      const retryMs = Math.max(
        250,
        Math.ceil(deficit / MLS_EPHEMERAL_RATE_REFILL_MILLI_PER_SEC) + Math.max(0, lastRefill - nowMs),
      );
      return { allowed: false, retryMs };
    }
    tokens -= 1_000_000;
    this.ctx.storage.sql.exec(
      `INSERT INTO party_mls_ephemeral_rate (device_id, tokens_micro, last_refill_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
      deviceId,
      tokens,
      Math.max(lastRefill, nowMs),
    );
    return { allowed: true, retryMs: 0 };
  }

  #getAccountJoinedEventSeq(accountId: number, meta: PartyMetaRow): number {
    const row = this.ctx.storage.sql
      .exec("SELECT joined_event_seq FROM party_account_members WHERE account_id = ?", accountId)
      .toArray()[0];
    if (row) return Number(row.joined_event_seq);
    // Conservative migration floor (Astra P0 #8): non-hosts without a floor row never get DEFAULT 0!
    return accountId === meta.leader_account_id ? 0 : meta.next_event_seq;
  }

  #upsertAccountMemberFloor(
    accountId: number,
    handle: string,
    meta: PartyMetaRow,
    nowMs: number,
    browserAdmitted: boolean,
  ): { membershipGen: number; joinedEventSeq: number } {
    const existing = this.ctx.storage.sql
      .exec(
        "SELECT membership_gen, joined_event_seq, browser_admitted FROM party_account_members WHERE account_id = ?",
        accountId,
      )
      .toArray()[0];
    if (existing) {
      const nextBrowser = browserAdmitted || Number(existing.browser_admitted) === 1 ? 1 : 0;
      if (handle) {
        this.ctx.storage.sql.exec(
          "UPDATE party_account_members SET handle = ?, browser_admitted = ? WHERE account_id = ?",
          handle,
          nextBrowser,
          accountId,
        );
      } else if (nextBrowser !== Number(existing.browser_admitted)) {
        this.ctx.storage.sql.exec(
          "UPDATE party_account_members SET browser_admitted = ? WHERE account_id = ?",
          nextBrowser,
          accountId,
        );
      }
      return {
        membershipGen: Number(existing.membership_gen),
        joinedEventSeq: Number(existing.joined_event_seq),
      };
    }
    const isLeader = accountId === meta.leader_account_id;
    const joinedEventSeq = isLeader ? 0 : meta.next_event_seq;
    const membershipGen = Math.max(1, meta.party_epoch);
    this.ctx.storage.sql.exec(
      `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      accountId,
      handle || `user_${accountId}`,
      isLeader ? 1 : 0,
      membershipGen,
      joinedEventSeq,
      nowMs,
      browserAdmitted ? 1 : 0,
    );
    this.#bumpRosterRev();
    return { membershipGen, joinedEventSeq };
  }

  #distinctAccountMemberCount(): number {
    const ids = new Set<number>();
    for (const r of this.ctx.storage.sql.exec("SELECT DISTINCT account_id FROM party_members").toArray()) {
      ids.add(Number(r.account_id));
    }
    for (const r of this.ctx.storage.sql.exec("SELECT account_id FROM party_account_members").toArray()) {
      ids.add(Number(r.account_id));
    }
    return ids.size;
  }

  /** Picks an unclaimed palette color for a participant (device or browser) so no two chat participants share a color until palette saturation. */
  #pickUnusedNickColorInsideTx(seed: string, excludeKey: string): string {
    const used = new Set<string>();
    const devRows = this.ctx.storage.sql
      .exec("SELECT device_id, account_id, client_kind, nick_color FROM party_members")
      .toArray();
    for (const r of devRows) {
      const client = sanitizeClientKind(r.client_kind);
      const key = client === "web" ? `w:${Number(r.account_id)}` : `d:${Number(r.device_id)}`;
      if (key === excludeKey) continue;
      const c = normalizeNickColor(r.nick_color ?? "");
      if (c) used.add(c);
    }
    const acctRows = this.ctx.storage.sql
      .exec("SELECT account_id, nick_color FROM party_account_members WHERE browser_admitted = 1")
      .toArray();
    for (const r of acctRows) {
      const key = `w:${Number(r.account_id)}`;
      if (key === excludeKey) continue;
      const c = normalizeNickColor(r.nick_color ?? "");
      if (c) used.add(c);
    }
    for (const ws of this.ctx.getWebSockets("proto:mp2")) {
      if (ws.readyState === 2 || ws.readyState === 3) continue;
      const att = this.#getMp2Attachment(ws);
      if (!att || att.isGuest) continue;
      const key = att.isBrowser || att.client === "web" ? `w:${att.accountId}` : `d:${att.deviceId}`;
      if (key === excludeKey) continue;
      const c = normalizeNickColor(att.color ?? "");
      if (c) used.add(c);
    }
    const start = fnv1a32(seed) % NICK_COLOR_PALETTE.length;
    for (let off = 0; off < NICK_COLOR_PALETTE.length; off++) {
      const candidate = NICK_COLOR_PALETTE[(start + off) % NICK_COLOR_PALETTE.length]!;
      if (!used.has(candidate)) return candidate;
    }
    return NICK_COLOR_PALETTE[start]!;
  }

  /** Broadcasts a live party_kind flip (`solo` <-> `multi`) and appends a system event in TLS rooms. */
  #appendAndReturnPartyKindChangeInsideTx(
    meta: PartyMetaRow,
    nextKind: 0 | 1,
    nowMs: number,
    reason: "invite" | "settings",
  ): { partyEpoch: number; eventFrame: Mp2EventFrame | null } {
    const newEpoch = meta.party_epoch + 1;
    this.ctx.storage.sql.exec(
      "UPDATE party_meta SET party_kind = ?, party_epoch = ? WHERE id = 1",
      nextKind,
      newEpoch,
    );
    if (meta.e2ee_mode === 1) {
      return { partyEpoch: newEpoch, eventFrame: null };
    }
    const seq = Math.max(meta.next_event_seq, 0) + 1;
    this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", seq);
    const sysBody =
      nextKind === 0
        ? reason === "invite"
          ? "* Invite created — party promoted from solo to multiplayer"
          : "* Party is now a multiplayer party"
        : "* Party is now a solo party (single-account fleet)";
    this.ctx.storage.sql.exec(
      `INSERT INTO party_events (
         seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
         sender_color, sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
       ) VALUES (?, NULL, ?, 0, 'system', '', '', 'system', '', '@all', 'system', 'utf8', ?, ?)`,
      seq,
      meta.leader_account_id,
      sysBody,
      nowMs,
    );
    if (seq > MAX_MP2_PARTY_EVENTS) {
      this.ctx.storage.sql.exec("DELETE FROM party_events WHERE seq <= ?", seq - MAX_MP2_PARTY_EVENTS);
    }
    const eventFrame: Mp2EventFrame = {
      v: 2,
      t: "event",
      seq,
      ts_ms: nowMs,
      client_msg_id: "",
      sender: {
        account_id: String(meta.leader_account_id),
        device_id: "0",
        handle: "system",
        client: "system",
        agent_name: "",
      },
      target: "@all",
      kind: "system",
      body_encoding: "utf8",
      body: sysBody,
    };
    return { partyEpoch: newEpoch, eventFrame };
  }

  /** Auto-promotes a solo party to multi when the leader invites someone, enforcing the leader's 4-multi quota in AccountDO. */
  async #autoPromoteSoloIfNeeded(
    callerAccountId: number,
    nowMs: number,
  ): Promise<
    | { ok: true; promoted: boolean }
    | { ok: false; status: number; error: string }
  > {
    const pre = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== callerAccountId) {
        const isMember =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", callerAccountId)
            .toArray().length > 0 ||
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", callerAccountId)
            .toArray().length > 0;
        return {
          ok: false as const,
          status: isMember ? 403 : 404,
          error: isMember ? "not_leader" : "not_found",
        };
      }
      return {
        ok: true as const,
        partyId: meta.party_id,
        isSolo: Number(meta.party_kind ?? 0) === 1,
      };
    });
    if (!pre.ok) return pre;
    if (!pre.isSolo) return { ok: true, promoted: false };

    // Migrate leader's active slot from solo -> multi first (enforces 4-multi quota).
    const leaderStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(callerAccountId)));
    const quotaRes = await leaderStub.updateActivePartyKind(pre.partyId, 0);
    if (!quotaRes.ok) {
      return quotaRes;
    }

    const promo = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.party_kind ?? 0) !== 1) {
        return { ok: true as const, promoted: false, partyEpoch: meta.party_epoch, eventFrame: null };
      }
      const ch = this.#appendAndReturnPartyKindChangeInsideTx(meta, 0, nowMs, "invite");
      return { ok: true as const, promoted: true, partyEpoch: ch.partyEpoch, eventFrame: ch.eventFrame };
    });
    if (!promo.ok) {
      await leaderStub.updateActivePartyKind(pre.partyId, 1).catch(() => undefined);
      return promo;
    }
    if (promo.promoted) {
      this.#broadcastMp2({
        v: 2,
        t: "party_kind",
        party_kind: 0,
        party_epoch: promo.partyEpoch,
      });
      if (promo.eventFrame) {
        this.#broadcastMp2(promo.eventFrame);
      }
    }
    return { ok: true, promoted: promo.promoted };
  }

  #buildMp2Members(excludeWs?: WebSocket): Mp2MemberView[] {
    const isE2ee = this.#getMeta().e2ee_mode === 1;
    const byKey = new Map<string, Mp2MemberView>();
    const dbRows = this.ctx.storage.sql
      .exec(
        `SELECT device_id, account_id, handle, nick, nick_color, client_kind, agent_name, agent_state, agent_summary, connected
         FROM party_members ORDER BY joined_seq ASC`,
      )
      .toArray();
    for (const r of dbRows) {
      const deviceId = Number(r.device_id);
      const acctId = Number(r.account_id);
      const client = sanitizeClientKind(r.client_kind);
      // Key non-web devices by d:${deviceId} so 1-user multi-server fleets don't collapse;
      // keep w:${acctId} deduplication for multiple browser tabs.
      const key = client === "web" ? `w:${acctId}` : `d:${deviceId}`;
      const live = Number(r.connected) === 1;
      const existing = byKey.get(key);
      const handle = String(r.handle || `user_${acctId}`);
      const nick = isE2ee ? "" : sanitizePrintableText(r.nick ?? "", 32);
      const color = isE2ee ? "" : normalizeNickColor(r.nick_color ?? "") || "";
      const agentName = isE2ee ? "" : String(r.agent_name ?? "");
      const agentState = isE2ee ? "" : String(r.agent_state || "idle");
      const agentSummary = isE2ee ? "" : String(r.agent_summary ?? "");
      if (!existing || (live && existing.status !== "live")) {
        byKey.set(key, {
          account_id: String(acctId),
          device_id: String(deviceId),
          handle,
          ...(nick ? { nick } : {}),
          ...(color ? { color } : {}),
          client,
          agent_name: agentName,
          agent_state: agentState,
          ...(agentSummary ? { agent_summary: agentSummary } : {}),
          status: live ? "live" : "away",
          ...(client === "web" ? { is_browser: true } : {}),
        });
      }
    }

    // Account-level browser members (kept strictly outside mp1 party_members roster!)
    const acctRows = this.ctx.storage.sql
      .exec(
        "SELECT account_id, handle, nick, nick_color FROM party_account_members WHERE browser_admitted = 1 ORDER BY joined_at_ms ASC",
      )
      .toArray();
    for (const r of acctRows) {
      const acctId = Number(r.account_id);
      const key = `w:${acctId}`;
      if (!byKey.has(key)) {
        const nick = isE2ee ? "" : sanitizePrintableText(r.nick ?? "", 32);
        const color = isE2ee ? "" : normalizeNickColor(r.nick_color ?? "") || "";
        byKey.set(key, {
          account_id: String(acctId),
          device_id: "0",
          handle: String(r.handle || `user_${acctId}`),
          ...(nick ? { nick } : {}),
          ...(color ? { color } : {}),
          client: "web",
          agent_name: "",
          agent_state: isE2ee ? "" : "idle",
          status: "away",
          is_browser: true,
        });
      }
    }

    // Overlay live mp2 sockets (presence derived from surviving open sockets!)
    for (const ws of this.ctx.getWebSockets("proto:mp2")) {
      if (excludeWs && ws === excludeWs) continue;
      if (ws.readyState === 2 || ws.readyState === 3) continue;
      const att = this.#getMp2Attachment(ws);
      if (!att || att.isGuest) continue;
      const isWeb = att.isBrowser || att.client === "web";
      const key = isWeb ? `w:${att.accountId}` : `d:${att.deviceId}`;
      const nick = isE2ee ? "" : sanitizePrintableText(att.nick ?? "", 32);
      const color = isE2ee ? "" : normalizeNickColor(att.color ?? "") || "";
      byKey.set(key, {
        account_id: String(att.accountId),
        device_id: String(att.deviceId),
        handle: att.handle,
        ...(nick ? { nick } : {}),
        ...(color ? { color } : {}),
        client: att.client,
        agent_name: isE2ee ? "" : att.agentName,
        agent_state: isE2ee ? "" : att.agentState || "idle",
        ...(!isE2ee && att.agentSummary ? { agent_summary: att.agentSummary } : {}),
        status: "live",
        ...(isWeb ? { is_browser: true } : {}),
      });
    }
    return Array.from(byKey.values());
  }

  #rowToMp2EventFrame(r: Record<string, unknown>): Mp2EventFrame {
    const kindRaw = String(r.kind);
    const kind: "chat" | "agent_card" | "system" | "e2ee_app" | "e2ee_ephemeral" =
      kindRaw === "agent_card" ||
      kindRaw === "system" ||
      kindRaw === "e2ee_app" ||
      kindRaw === "e2ee_ephemeral"
        ? kindRaw
        : "chat";
    const encRaw = String(r.body_encoding);
    const bodyEncoding: "utf8" | "opaque_b64" = encRaw === "opaque_b64" ? "opaque_b64" : "utf8";
    const senderAcct = Number(r.sender_account_id);
    const senderDeviceId = Number(r.sender_device_id ?? 0);
    const senderClient = String(r.sender_client);
    const senderNick = sanitizePrintableText(r.sender_nick ?? "", 32);
    const senderColor = normalizeNickColor(r.sender_color ?? "") || "";
    return {
      v: 2,
      t: "event",
      seq: Number(r.seq),
      ts_ms: Number(r.created_at_ms),
      client_msg_id: String(r.client_msg_id ?? ""),
      sender: {
        account_id: String(senderAcct),
        device_id: String(senderDeviceId),
        handle: String(r.sender_handle),
        ...(senderNick ? { nick: senderNick } : {}),
        ...(senderColor ? { color: senderColor } : {}),
        client: senderClient,
        agent_name: String(r.sender_agent_name ?? ""),
        ...(senderClient === "web" ? { is_browser: true } : {}),
      },
      target: String(r.target || "@all"),
      kind,
      body_encoding: bodyEncoding,
      body: String(r.body ?? ""),
    };
  }

  #loadMp2HistoryForFloor(
    minSeqExclusive: number,
    meta: PartyMetaRow,
    limit = MP2_HISTORY_LIMIT,
  ): { latestSeq: number; history: Mp2EventFrame[] } {
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
                sender_color, sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
         FROM party_events
         WHERE seq > ?
         ORDER BY seq DESC LIMIT ?`,
        minSeqExclusive,
        limit,
      )
      .toArray();
    // Bound serialized hello history strictly below Outpost's 48 KiB frame cap (Astra P0 #8)
    const selected: Mp2EventFrame[] = [];
    let totalBytes = 0;
    for (const r of rows) {
      const ev = this.#rowToMp2EventFrame(r);
      const evBytes = mp2Enc.encode(JSON.stringify(ev)).byteLength + 1;
      if (totalBytes + evBytes > MAX_MP2_HELLO_HISTORY_BYTES) {
        break;
      }
      totalBytes += evBytes;
      selected.push(ev);
    }
    selected.reverse();
    const maxEventSeq = selected.length > 0 ? selected[selected.length - 1]!.seq : 0;
    const latestSeq = Math.max(meta.next_event_seq, maxEventSeq);
    return { latestSeq, history: selected };
  }

  #broadcast(frame: Uint8Array, onlyDeviceId?: number): void {
    const sockets =
      onlyDeviceId !== undefined
        ? this.ctx.getWebSockets(`d:${onlyDeviceId}`)
        : this.ctx.getWebSockets();
    for (const ws of sockets) {
      const att = this.#getAttachment(ws);
      if (!att) continue;
      if (onlyDeviceId !== undefined && att.deviceId !== onlyDeviceId) continue;
      sendBinarySafe(ws, frame);
    }
  }

  #closeDeviceSockets(deviceId: number, code: number, reason: string): void {
    for (const ws of this.ctx.getWebSockets(`d:${deviceId}`)) {
      const att = this.#getAttachment(ws);
      if (!att || att.deviceId === deviceId) {
        closeQuietly(ws, code, reason);
      }
    }
  }

  /** Uniform 404 for non-members; 403 not_leader ONLY for active non-leader members (closes Gate #2 H1!). */
  #requireMemberAndLeader(
    meta: PartyMetaRow,
    callerAccountId: number,
    callerDeviceId: number,
  ): { ok: true } | { ok: false; status: number; error: string } {
    if (meta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    const isMember =
      this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM party_members WHERE device_id = ? AND account_id = ?",
          callerDeviceId,
          callerAccountId,
        )
        .toArray().length > 0;
    if (!isMember) return { ok: false, status: 404, error: "not_found" };
    if (meta.leader_device_id !== callerDeviceId) {
      return { ok: false, status: 403, error: "not_leader" };
    }
    return { ok: true };
  }

  #loadWireMembers(): WireMemberRecord[] {
    return this.ctx.storage.sql
      .exec(
        `SELECT device_id, account_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob, joined_seq, connected
         FROM party_members ORDER BY joined_seq ASC`,
      )
      .toArray()
      .map((r) => ({
        deviceId: Number(r.device_id),
        accountId: Number(r.account_id),
        rootPubkey: toUint8Array(r.root_pubkey),
        devicePubkey: toUint8Array(r.device_pubkey),
        deviceCwt: toUint8Array(r.device_cwt),
        endpointBlob: toUint8Array(r.endpoint_blob),
        joinedSeq: Number(r.joined_seq),
        connected: Number(r.connected) === 1,
      }));
  }

  #buildSnapshotFrame(meta: PartyMetaRow): Uint8Array {
    const frame = encodePartySnapshot({
      partyId: meta.party_id,
      partyEpoch: meta.party_epoch,
      leaderAccountId: meta.leader_account_id,
      leaderDeviceId: meta.leader_device_id,
      visibility: meta.visibility,
      joinMode: meta.join_mode,
      relayPolicy: meta.relay_policy,
      maxMembers: meta.max_members,
      pinnedRelayUrl: meta.pinned_relay_url,
      members: this.#loadWireMembers(),
    });
    if (!wasmValidateMp1Frame(frame).ok) {
      throw new Error("internal_snapshot_validation_failed");
    }
    return frame;
  }

  #bumpEpoch(): number {
    this.ctx.storage.sql.exec("UPDATE party_meta SET party_epoch = party_epoch + 1 WHERE id = 1");
    return Number(
      this.ctx.storage.sql.exec("SELECT party_epoch FROM party_meta WHERE id = 1").toArray()[0]!
        .party_epoch,
    );
  }

  #computeLiveRoomCounts(excludeWs?: WebSocket): { guestCount: number; memberCount: number } {
    const guests = new Set<number>();
    const accounts = new Set<number>();
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === excludeWs || ws.readyState !== 1) continue;
      const mp2 = this.#getMp2Attachment(ws);
      if (mp2) {
        if (mp2.isGuest) {
          guests.add(mp2.deviceId);
        } else if (mp2.accountId > 0) {
          accounts.add(mp2.accountId);
        }
        continue;
      }
      const mp1 = this.#getAttachment(ws);
      if (mp1 && mp1.accountId > 0) {
        accounts.add(mp1.accountId);
      }
    }
    return { guestCount: guests.size, memberCount: accounts.size };
  }

  async #syncGlobalRoomPresence(
    partyId: number,
    guestCount: number,
    memberCount: number,
    nowMs: number,
  ): Promise<void> {
    if (!isValidSafeId(partyId)) return;
    try {
      if (guestCount > 0 || memberCount > 0) {
        await this.env.CONTROL_DB.prepare(
          `INSERT INTO online_rooms (party_id, guest_count, member_count, updated_at_ms, expires_at_ms)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(party_id) DO UPDATE SET
             guest_count = excluded.guest_count,
             member_count = excluded.member_count,
             updated_at_ms = excluded.updated_at_ms,
             expires_at_ms = excluded.expires_at_ms`,
        )
          .bind(partyId, guestCount, memberCount, nowMs, nowMs + GLOBAL_ROOM_ONLINE_TTL_MS)
          .run();
      } else {
        await this.env.CONTROL_DB.prepare("DELETE FROM online_rooms WHERE party_id = ?")
          .bind(partyId)
          .run();
      }
    } catch {
      // Best-effort global room presence; never block WS or room transitions.
    }
  }

  /** Shared disconnect transition invoked by webSocketClose, webSocketError, and alarm(LIVENESS) (Gate #2 C1!). */
  #markDeviceDisconnectedInsideTx(
    deviceId: number,
    expectedSessionId: number | null,
    excludeWs: WebSocket | null,
    nowMs: number,
  ): void {
    const meta = this.#getMeta();
    if (meta.state !== 0) return;

    // If a newer replacement socket for this device is already open, do NOT mark disconnected!
    const activePeers = this.ctx
      .getWebSockets(`d:${deviceId}`)
      .filter((other) => other !== excludeWs && other.readyState === 1);
    if (activePeers.length > 0) return;

    const memberRows = this.ctx.storage.sql
      .exec(
        "SELECT connected, active_session_id, device_cwt, endpoint_blob FROM party_members WHERE device_id = ?",
        deviceId,
      )
      .toArray();
    if (memberRows.length === 0) return;
    const m = memberRows[0]!;
    if (Number(m.connected) === 0) return;
    if (expectedSessionId !== null && m.active_session_id !== null && Number(m.active_session_id) !== expectedSessionId) {
      return;
    }

    this.ctx.storage.sql.exec(
      "UPDATE party_members SET connected = 0, active_session_id = NULL, disconnected_at_ms = ? WHERE device_id = ?",
      nowMs,
      deviceId,
    );

    if (meta.mp2_enabled === 1) {
      // Persistent mp2 rooms survive laptop sleep & hibernate cleanly at $0:
      // never schedule MEMBER_GRACE / LEADER_GRACE / EMPTY_DISBAND evictions!
      this.#broadcast(
        encodePartyMemberUpdated(
          meta.party_epoch,
          deviceId,
          false,
          toUint8Array(m.device_cwt),
          toUint8Array(m.endpoint_blob),
        ),
      );
      this.#broadcastMp2(
        { v: 2, t: "presence", members: this.#buildMp2Members(excludeWs ?? undefined) },
        excludeWs ?? undefined,
      );
      const anyRemainingWs = this.ctx
        .getWebSockets()
        .some((w) => w !== excludeWs && w.readyState === 1);
      if (!anyRemainingWs) {
        this.#cancelTimer(TIMER_KIND.LIVENESS, 0);
        this.#cancelTimer(TIMER_KIND.REVALIDATE, 0);
      }
      return;
    }

    if (meta.leader_device_id === deviceId) {
      this.ctx.storage.sql.exec(
        "UPDATE party_meta SET leader_suspect_since_ms = ? WHERE id = 1",
        nowMs,
      );
      this.#scheduleTimer(TIMER_KIND.LEADER_GRACE, deviceId, nowMs + LEADER_GRACE_MS);
    }
    this.#scheduleTimer(TIMER_KIND.MEMBER_GRACE, deviceId, nowMs + MEMBER_GRACE_MS);

    this.#broadcast(
      encodePartyMemberUpdated(
        meta.party_epoch,
        deviceId,
        false,
        toUint8Array(m.device_cwt),
        toUint8Array(m.endpoint_blob),
      ),
    );

    const connectedCnt = Number(
      this.ctx.storage.sql
        .exec("SELECT COUNT(*) AS c FROM party_members WHERE connected = 1")
        .toArray()[0]!.c,
    );
    if (connectedCnt === 0 && meta.empty_since_ms === null) {
      this.ctx.storage.sql.exec("UPDATE party_meta SET empty_since_ms = ? WHERE id = 1", nowMs);
      this.#scheduleTimer(TIMER_KIND.EMPTY_DISBAND, 0, nowMs + EMPTY_DISBAND_MS);
    }
  }

  #migrateLeaderToConnectedInsideTx(meta: PartyMetaRow, nowMs: number): boolean {
    const orgFilter = meta.org_id !== null ? " AND is_org_member = 1" : "";
    const connectedRows = this.ctx.storage.sql
      .exec(
        `SELECT device_id, account_id, joined_seq FROM party_members WHERE connected = 1 AND device_id != ?${orgFilter} ORDER BY joined_seq ASC`,
        meta.leader_device_id,
      )
      .toArray();
    const candidate =
      connectedRows.find((r) => Number(r.account_id) === meta.leader_account_id) ??
      connectedRows[0];
    if (!candidate) return false;

    const newLeaderDev = Number(candidate.device_id);
    const newLeaderAcct = Number(candidate.account_id);
    const nextEpoch = this.#bumpEpoch();
    this.ctx.storage.sql.exec(
      "UPDATE party_meta SET leader_account_id = ?, leader_device_id = ?, leader_suspect_since_ms = NULL WHERE id = 1",
      newLeaderAcct,
      newLeaderDev,
    );
    this.#cancelTimer(TIMER_KIND.LEADER_GRACE, meta.leader_device_id);
    this.#broadcast(encodePartyLeaderChanged(nextEpoch, newLeaderAcct, newLeaderDev, 1));
    if (newLeaderAcct !== meta.leader_account_id) {
      this.#enqueueD1LeaderSync(meta.party_id, newLeaderAcct, nowMs);
    }
    return true;
  }

  #checkEmptyAndMigrateLeader(meta: PartyMetaRow, removedDeviceId: number | null, nowMs: number): void {
    const totalMembers = Number(
      this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_members").toArray()[0]!.c,
    );
    // Persistent mp2 rooms stay alive when empty so members can rejoin & catch up anytime!
    if (totalMembers === 0) {
      if (meta.mp2_enabled === 1) {
        this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);
        this.#cancelTimer(TIMER_KIND.LIVENESS, 0);
        this.#cancelTimer(TIMER_KIND.REVALIDATE, 0);
        return;
      }
      // Gate #2 C2 / Spec §9.5: 0-row legacy mp1 roster disbands immediately (no ghost leader)!
      this.#disbandInsideTx(1, nowMs);
      return;
    }

    const connectedRows = this.ctx.storage.sql
      .exec(
        "SELECT device_id, account_id, is_org_member, joined_seq FROM party_members WHERE connected = 1 ORDER BY joined_seq ASC",
      )
      .toArray();

    if (removedDeviceId !== null && meta.leader_device_id === removedDeviceId) {
      this.#cancelTimer(TIMER_KIND.LEADER_GRACE, removedDeviceId);
      const eligibleConnected =
        meta.org_id !== null
          ? connectedRows.filter((r) => Number(r.is_org_member) === 1)
          : connectedRows;
      const connCandidate =
        eligibleConnected.find((r) => Number(r.account_id) === meta.leader_account_id) ??
        eligibleConnected[0];

      if (connCandidate) {
        const newLeaderDev = Number(connCandidate.device_id);
        const newLeaderAcct = Number(connCandidate.account_id);
        const nextEpoch = this.#bumpEpoch();
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET leader_account_id = ?, leader_device_id = ?, leader_suspect_since_ms = NULL WHERE id = 1",
          newLeaderAcct,
          newLeaderDev,
        );
        this.#broadcast(encodePartyLeaderChanged(nextEpoch, newLeaderAcct, newLeaderDev, 1));
        if (newLeaderAcct !== meta.leader_account_id) {
          this.#enqueueD1LeaderSync(meta.party_id, newLeaderAcct, nowMs);
        }
      } else {
        // Fallback to disconnected member (strictly org member for org parties; disband if none remain!)
        const fallbackSql =
          meta.org_id !== null
            ? "SELECT device_id, account_id FROM party_members WHERE is_org_member = 1 ORDER BY joined_seq ASC LIMIT 1"
            : "SELECT device_id, account_id FROM party_members ORDER BY joined_seq ASC LIMIT 1";
        const fallbackRows = this.ctx.storage.sql.exec(fallbackSql).toArray();
        if (fallbackRows.length === 0) {
          this.#disbandInsideTx(1, nowMs);
          return;
        }
        const fallback = fallbackRows[0]!;
        const newLeaderDev = Number(fallback.device_id);
        const newLeaderAcct = Number(fallback.account_id);
        const nextEpoch = this.#bumpEpoch();
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET leader_account_id = ?, leader_device_id = ?, leader_suspect_since_ms = ? WHERE id = 1",
          newLeaderAcct,
          newLeaderDev,
          nowMs,
        );
        this.#scheduleTimer(TIMER_KIND.LEADER_GRACE, newLeaderDev, nowMs + LEADER_GRACE_MS);
        this.#broadcast(encodePartyLeaderChanged(nextEpoch, newLeaderAcct, newLeaderDev, 1));
        if (newLeaderAcct !== meta.leader_account_id) {
          this.#enqueueD1LeaderSync(meta.party_id, newLeaderAcct, nowMs);
        }
      }
    }

    if (connectedRows.length === 0 && meta.mp2_enabled === 0) {
      const curMeta = this.#getMeta();
      if (curMeta.empty_since_ms === null) {
        this.ctx.storage.sql.exec("UPDATE party_meta SET empty_since_ms = ? WHERE id = 1", nowMs);
        this.#scheduleTimer(TIMER_KIND.EMPTY_DISBAND, 0, nowMs + EMPTY_DISBAND_MS);
      }
    }
  }

  #disbandInsideTx(reason: number, nowMs: number): number {
    const meta = this.#getMeta();
    if (meta.state === 1) return meta.party_epoch;

    const evictedMembers = this.ctx.storage.sql
      .exec("SELECT account_id, device_id FROM party_members")
      .toArray()
      .map((r) => ({ accountId: Number(r.account_id), deviceId: Number(r.device_id) }));
    let evictedBrowserAccounts: number[] = [];
    try {
      evictedBrowserAccounts = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_account_members WHERE browser_admitted = 1")
        .toArray()
        .map((r) => Number(r.account_id));
    } catch {
      // ignore if absent
    }

    const nextEpoch = this.#bumpEpoch();
    this.ctx.storage.sql.exec(
      "UPDATE party_meta SET state = 1, empty_since_ms = NULL, leader_suspect_since_ms = NULL WHERE id = 1",
    );
    this.ctx.storage.sql.exec("DELETE FROM party_members");
    this.ctx.storage.sql.exec("DELETE FROM party_join_requests");
    this.ctx.storage.sql.exec("DELETE FROM party_invites");
    this.ctx.storage.sql.exec("DELETE FROM party_bans");
    this.ctx.storage.sql.exec("DELETE FROM rate_buckets");
    this.ctx.storage.sql.exec("DELETE FROM timers");
    try {
      this.ctx.storage.sql.exec("DELETE FROM party_events");
    } catch {
      // party_events may not exist on legacy un-upgraded mp1 DOs
    }
    try {
      this.ctx.storage.sql.exec("DELETE FROM party_account_members");
      this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets");
    } catch {
      // ignore if absent
    }
    // P2-7: Purge all party_mls_* tables and clear cached DS keypair on disband!
    for (const mlsTable of [
      "party_mls_ds_key",
      "party_mls_public_state",
      "party_mls_members",
      "party_mls_proposals",
      "party_mls_commits",
      "party_mls_tentative_commit",
      "party_mls_commit_acks",
      "party_mls_welcomes",
      "party_mls_key_packages",
      "party_mls_invites",
      "party_mls_device_highwater",
      "party_mls_ephemeral_rate",
      "party_mls_committer_strikes",
    ]) {
      try {
        this.ctx.storage.sql.exec(`DELETE FROM ${mlsTable}`);
      } catch {
        // ignore if absent on legacy un-upgraded mp1 DOs
      }
    }
    this.#partyDsPrivkey = null;
    this.#partyDsPubkey = null;

    this.#broadcast(encodePartyDisbanded(nextEpoch, reason));
    for (const ws of this.ctx.getWebSockets()) {
      closeQuietly(ws, 4002, "party_disbanded");
    }

    this.#enqueueD1DisbandSync(meta.party_id, nowMs);
    for (const m of evictedMembers) {
      this.#enqueueRemoveMembership(m.accountId, m.deviceId, meta.party_id, nowMs);
    }
    for (const acctId of evictedBrowserAccounts) {
      this.#enqueueRemoveMembership(acctId, 0, meta.party_id, nowMs);
    }
    return nextEpoch;
  }

  // -------------------------------------------------------------------------
  // Party Creation (ONLY entry point permitted to create SQLite tables)
  // -------------------------------------------------------------------------

  async createParty(params: PartyCreateParams): Promise<
    | { ok: true; partyId: number; partyEpoch: number; e2eeMode: number; partyDsPubkey?: Uint8Array }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();

    if (
      !Number.isSafeInteger(params.maxMembers) ||
      params.maxMembers < 2 ||
      params.maxMembers > MAX_PARTY_MEMBERS
    ) {
      return { ok: false, status: 400, error: "invalid_max_members" };
    }
    if (params.visibility !== 0 && params.visibility !== 1) {
      return { ok: false, status: 400, error: "invalid_visibility" };
    }
    if (params.joinMode !== 0 && params.joinMode !== 1) {
      return { ok: false, status: 400, error: "invalid_join_mode" };
    }
    if (params.relayPolicy !== 0 && params.relayPolicy !== 1 && params.relayPolicy !== 2) {
      return { ok: false, status: 400, error: "invalid_relay_policy" };
    }
    const e2eeMode = params.e2eeMode === 1 ? 1 : 0;
    if (e2eeMode === 1 && !isValidSafeId(params.leaderDeviceId)) {
      return { ok: false, status: 400, error: "e2ee_device_id_required" };
    }
    if (!wasmValidateEndpoint(params.relayPolicy, params.pinnedRelayUrl, params.leaderEndpoint)) {
      return { ok: false, status: 400, error: "invalid_endpoint_descriptor" };
    }

    let dsPubkey: Uint8Array | null = null;
    let dsPrivkey: Uint8Array | null = null;
    let dsPrivkeyEnc: Uint8Array | null = null;
    if (e2eeMode === 1) {
      try {
        const kp = await generateCloudEd25519Keypair();
        dsPrivkey = kp.seed32;
        dsPubkey = kp.publicKey;
        dsPrivkeyEnc = await this.#wrapDsPrivkey(kp.seed32, params.partyId);
      } catch (err) {
        if (err instanceof MissingCryptoSecretError) {
          return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
        }
        throw err;
      }
    }

    const tx = this.ctx.storage.transactionSync(() => {
      this.#createSchema();
      const existing = this.ctx.storage.sql
        .exec("SELECT party_id FROM party_meta WHERE id = 1")
        .toArray();
      if (existing.length > 0) {
        return { ok: false as const, status: 409, error: "party_already_exists" };
      }

      const mp2Flag = params.mp2Enabled || e2eeMode === 1 ? 1 : 0;
      const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
      const roomCode = (params.roomCode ?? "").trim().toUpperCase().slice(0, 8);
      const partyName = sanitizePrintableText(params.partyName ?? "", 64);
      const leaderHandle = sanitizePrintableText(params.leaderHandle ?? "", 32);
      const leaderClient = sanitizeClientKind(params.leaderClient);
      const leaderAgentName = e2eeMode === 1 ? "" : sanitizePrintableText(params.leaderAgentName ?? "", 64);

      const leaderDeviceGen =
        params.leaderDeviceGen !== undefined &&
        Number.isSafeInteger(params.leaderDeviceGen) &&
        params.leaderDeviceGen >= 1
          ? params.leaderDeviceGen
          : 1;
      this.ctx.storage.sql.exec(
        `INSERT INTO party_meta (
           id, party_id, party_epoch, leader_account_id, leader_device_id,
           visibility, join_mode, relay_policy, pinned_relay_url, max_members,
           state, next_joined_seq, created_at_ms, empty_since_ms, leader_suspect_since_ms,
           org_id, group_id, policy_version, last_org_check_ms, roster_rev, room_code, party_name, party_kind, mp2_enabled,
           e2ee_mode, mls_ciphersuite, mls_epoch, min_allowed_mls_epoch, mls_rekey_required, mls_invite_epoch
         ) VALUES (1, ?, 1, ?, ?, ?, ?, ?, ?, ?, 0, 2, ?, ?, NULL, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 1, 0, 0, 0, 0)`,
        params.partyId,
        params.leaderAccountId,
        params.leaderDeviceId,
        params.visibility,
        params.joinMode,
        params.relayPolicy,
        params.pinnedRelayUrl,
        params.maxMembers,
        params.nowMs,
        mp2Flag === 1 ? null : params.nowMs,
        params.orgId ?? null,
        params.groupId ?? null,
        params.policyVersion ?? 0,
        params.orgId ? params.nowMs : 0,
        roomCode,
        partyName,
        partyKind,
        mp2Flag,
        e2eeMode,
      );

      if (e2eeMode === 1 && dsPubkey && dsPrivkey && dsPrivkeyEnc) {
        this.ctx.storage.sql.exec(
          `INSERT INTO party_mls_ds_key (id, party_ds_pubkey, party_ds_privkey_enc)
           VALUES (1, ?, ?)`,
          dsPubkey,
          dsPrivkeyEnc,
        );
        this.#partyDsPrivkey = dsPrivkey;
        this.#partyDsPubkey = dsPubkey;
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO party_members (
           device_id, account_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob,
           joined_seq, connected, active_session_id, connect_deadline_ms, disconnected_at_ms, last_pong_ms,
           is_org_member, guest_expires_at_ms, handle, client_kind, agent_name, agent_state, agent_summary, device_gen
         ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, NULL, ?, NULL, ?, 1, NULL, ?, ?, ?, 'idle', '', ?)`,
        params.leaderDeviceId,
        params.leaderAccountId,
        params.leaderRootPubkey,
        params.leaderDevicePubkey,
        params.leaderDeviceCwt,
        params.leaderEndpoint,
        mp2Flag === 1 ? null : params.nowMs + CONNECT_DEADLINE_MS,
        params.nowMs,
        leaderHandle,
        leaderClient,
        leaderAgentName,
        leaderDeviceGen,
      );

      this.ctx.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
         VALUES (?, ?, 1, 1, 0, ?, ?)`,
        params.leaderAccountId,
        leaderHandle || `user_${params.leaderAccountId}`,
        params.nowMs,
        leaderClient === "web" && e2eeMode === 0 ? 1 : 0,
      );

      if (mp2Flag === 1) {
        this.ctx.setWebSocketAutoResponse(
          new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
        );
      } else {
        this.#scheduleTimer(
          TIMER_KIND.CONNECT_DEADLINE,
          params.leaderDeviceId,
          params.nowMs + CONNECT_DEADLINE_MS,
        );
        this.#scheduleTimer(TIMER_KIND.EMPTY_DISBAND, 0, params.nowMs + EMPTY_DISBAND_MS);
        this.#scheduleTimer(TIMER_KIND.REVALIDATE, 0, params.nowMs + REVALIDATE_INTERVAL_MS);
      }
      this.#hasParty = true;
      return {
        ok: true as const,
        partyId: params.partyId,
        partyEpoch: 1,
        e2eeMode,
        ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
      };
    });

    if (tx.ok) {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  // -------------------------------------------------------------------------
  // Read-only Helper & Party Summary (Uniform 404)
  // -------------------------------------------------------------------------

  async isDeviceMember(deviceId: number): Promise<boolean> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return false;
    const meta = this.#getMeta();
    if (meta.state !== 0) return false;
    const rows = this.ctx.storage.sql
      .exec("SELECT 1 FROM party_members WHERE device_id = ?", deviceId)
      .toArray();
    return rows.length > 0;
  }

  async isAccountMember(accountId: number): Promise<boolean> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return false;
    const meta = this.#getMeta();
    if (meta.state !== 0) return false;
    const rows = this.ctx.storage.sql
      .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", accountId)
      .toArray();
    if (rows.length > 0) return true;
    const acctRows = this.ctx.storage.sql
      .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", accountId)
      .toArray();
    return acctRows.length > 0;
  }

  /** Wave 1 first-class browser-only party creation (zero fake device rows in mp1 party_members!). */
  async createBrowserParty(params: {
    partyId: number;
    leaderAccountId: number;
    leaderHandle: string;
    partyName: string;
    partyKind?: 0 | 1;
    e2eeMode?: 0 | 1;
    nowMs: number;
  }): Promise<
    | { ok: true; partyId: number; partyEpoch: number; partyKind: 0 | 1; e2eeMode: number; partyDsPubkey?: Uint8Array }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    const e2eeMode: 0 | 1 = params.e2eeMode === 1 ? 1 : 0;
    const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
    let dsPrivkey: Uint8Array | null = null;
    let dsPubkey: Uint8Array | null = null;
    let dsPrivkeyEnc: Uint8Array | null = null;
    if (e2eeMode === 1) {
      try {
        const kp = await generateCloudEd25519Keypair();
        dsPrivkey = kp.seed32;
        dsPubkey = kp.publicKey;
        dsPrivkeyEnc = await this.#wrapDsPrivkey(kp.seed32, params.partyId);
      } catch (err) {
        if (err instanceof MissingCryptoSecretError) {
          return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
        }
        throw err;
      }
    }
    const tx = this.ctx.storage.transactionSync(() => {
      this.#createSchema();
      const existing = this.ctx.storage.sql
        .exec("SELECT party_id FROM party_meta WHERE id = 1")
        .toArray();
      if (existing.length > 0) {
        return { ok: false as const, status: 409, error: "party_already_exists" };
      }
      const partyName = sanitizePrintableText(params.partyName, 64) || `${params.leaderHandle}'s party`;
      const leaderHandle = sanitizePrintableText(params.leaderHandle, 32) || `user_${params.leaderAccountId}`;
      this.ctx.storage.sql.exec(
        `INSERT INTO party_meta (
           id, party_id, party_epoch, leader_account_id, leader_device_id,
           visibility, join_mode, relay_policy, pinned_relay_url, max_members,
           state, next_joined_seq, created_at_ms, empty_since_ms, leader_suspect_since_ms,
           org_id, group_id, policy_version, room_code, party_name, party_kind, mp2_enabled, next_event_seq,
           e2ee_mode, mls_ciphersuite, mls_epoch, min_allowed_mls_epoch, mls_rekey_required, mls_invite_epoch
         ) VALUES (1, ?, 1, ?, 0, 0, 0, 0, '', 12, 0, 1, ?, NULL, NULL, NULL, NULL, 0, '', ?, ?, 1, 0, ?, 1, 0, 0, 0, 0)`,
        params.partyId,
        params.leaderAccountId,
        params.nowMs,
        partyName,
        partyKind,
        e2eeMode,
      );
      if (e2eeMode === 1 && dsPubkey && dsPrivkey && dsPrivkeyEnc) {
        this.ctx.storage.sql.exec(
          `INSERT INTO party_mls_ds_key (id, party_ds_pubkey, party_ds_privkey_enc)
           VALUES (1, ?, ?)`,
          dsPubkey,
          dsPrivkeyEnc,
        );
        this.#partyDsPrivkey = dsPrivkey;
        this.#partyDsPubkey = dsPubkey;
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO party_account_members (account_id, handle, role, membership_gen, joined_event_seq, joined_at_ms, browser_admitted)
         VALUES (?, ?, 1, 1, 0, ?, 1)`,
        params.leaderAccountId,
        leaderHandle,
        params.nowMs,
      );
      this.ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
      );
      this.#hasParty = true;
      return {
        ok: true as const,
        partyId: params.partyId,
        partyEpoch: 1,
        partyKind,
        e2eeMode,
        ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
      };
    });
    if (tx.ok) {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  /** Returns authoritative E2EE mode, partyKind, and Delivery Service pubkey for an active party. */
  async getPartyE2eeInfo(): Promise<
    | { ok: true; e2eeMode: number; partyKind: 0 | 1; partyDsPubkey?: Uint8Array }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      const dsPubkey = meta.e2ee_mode === 1 ? this.#getPartyDsPubkeyInsideTx() : undefined;
      return {
        ok: true as const,
        e2eeMode: meta.e2ee_mode,
        partyKind: Number(meta.party_kind ?? 0) === 1 ? 1 : 0,
        ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
      };
    });
  }

  /** Wave 1 read-only MEMBER-ONLY summary (returns 404 to strangers, friends, and unjoined invitees!). */
  async getMemberOnlySummary(accountId: number): Promise<
    | {
        ok: true;
        partyId: number;
        partyName: string;
        partyKind: 0 | 1;
        hostAccountId: number;
        hostHandle: string;
        participantCount: number;
        isLeader: boolean;
        e2eeMode: number;
        partyDsPubkey?: Uint8Array;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      const inDev =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", accountId)
          .toArray().length > 0;
      const inAcct =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", accountId)
          .toArray().length > 0;
      if (!inDev && !inAcct) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      const hostAcctRow = this.ctx.storage.sql
        .exec("SELECT handle FROM party_account_members WHERE account_id = ?", meta.leader_account_id)
        .toArray()[0];
      const hostDevRow = !hostAcctRow
        ? this.ctx.storage.sql
            .exec("SELECT handle FROM party_members WHERE account_id = ? LIMIT 1", meta.leader_account_id)
            .toArray()[0]
        : null;
      const hostHandle = sanitizePrintableText(
        String(hostAcctRow?.handle || hostDevRow?.handle || ""),
        32,
      );
      const dsPubkey = meta.e2ee_mode === 1 ? this.#getPartyDsPubkeyInsideTx() : undefined;
      return {
        ok: true as const,
        partyId: meta.party_id,
        partyName: sanitizePrintableText(meta.party_name || "Party", 64),
        partyKind: Number(meta.party_kind ?? 0) === 1 ? 1 : 0,
        hostAccountId: meta.leader_account_id,
        hostHandle,
        participantCount: this.#distinctAccountMemberCount(),
        isLeader: meta.leader_account_id === accountId,
        e2eeMode: meta.e2ee_mode,
        ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
      };
    });
  }

  /** Wave 1 host-only 256-bit revocable #fragment invite minting (auto-promotes solo -> multi). */
  async mintPartyInviteLink(params: {
    callerAccountId: number;
    maxUses: number;
    ttlSec: number;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        partyInviteId: number;
        partyId: number;
        rawSecretB64u: string;
        maxUses: number;
        expiresAtMs: number;
        promotedToMulti: boolean;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const promo = await this.#autoPromoteSoloIfNeeded(params.callerAccountId, params.nowMs);
    if (!promo.ok) return promo;

    const maxUses = Math.min(Math.max(Math.trunc(params.maxUses || 1), 1), 12);
    const ttlSec = Math.min(Math.max(Math.trunc(params.ttlSec || 3600), 300), 7 * 24 * 60 * 60);
    const expiresAtMs = params.nowMs + ttlSec * 1000;
    const rawSecret = new Uint8Array(32);
    crypto.getRandomValues(rawSecret);

    const metaPre = this.#getMeta();
    if (metaPre.state !== 0) return { ok: false, status: 404, error: "not_found" };
    const secretHash = await hashPartyInviteSecret(metaPre.party_id, rawSecret);

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        const isMember =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0 ||
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0;
        return {
          ok: false as const,
          status: isMember ? 403 : 404,
          error: isMember ? "not_leader" : "not_found",
        };
      }
      this.ctx.storage.sql.exec(
        "DELETE FROM party_invites WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL OR use_count >= max_uses",
        params.nowMs,
      );
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_invites").toArray()[0]!.c,
      );
      if (cnt >= MAX_PARTY_INVITES) {
        return { ok: false as const, status: 409, error: "invite_limit_reached" };
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO party_invites (secret_hash, target_account_id, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
         VALUES (?, NULL, ?, 0, ?, NULL, ?)`,
        secretHash,
        maxUses,
        expiresAtMs,
        params.nowMs,
      );
      const partyInviteId = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );
      return {
        ok: true as const,
        partyInviteId,
        partyId: meta.party_id,
        rawSecretB64u: bytesToBase64Url(rawSecret),
        maxUses,
        expiresAtMs,
        promotedToMulti: promo.promoted,
      };
    });
  }

  async listPartyInvites(params: {
    callerAccountId: number;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        invites: Array<{
          partyInviteId: number;
          maxUses: number;
          useCount: number;
          expiresAtMs: number;
          createdAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        return { ok: false as const, status: 403, error: "not_leader" };
      }
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT party_invite_id, max_uses, use_count, expires_at_ms, created_at_ms
           FROM party_invites
           WHERE secret_hash IS NOT NULL AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses
           ORDER BY created_at_ms DESC`,
          params.nowMs,
        )
        .toArray();
      return {
        ok: true as const,
        invites: rows.map((r) => ({
          partyInviteId: Number(r.party_invite_id),
          maxUses: Number(r.max_uses),
          useCount: Number(r.use_count),
          expiresAtMs: Number(r.expires_at_ms),
          createdAtMs: Number(r.created_at_ms),
        })),
      };
    });
  }

  async revokePartyInviteByHost(params: {
    callerAccountId: number;
    partyInviteId: number;
    nowMs: number;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        return { ok: false as const, status: 403, error: "not_leader" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE party_invites SET revoked_at_ms = ? WHERE party_invite_id = ? AND revoked_at_ms IS NULL",
        params.nowMs,
        params.partyInviteId,
      );
      return { ok: true as const };
    });
  }

  /** Wave 1 atomic account-level admission for browser / invite-link joins (idempotent for existing members!). */
  async admitAccountViaInvite(params: {
    accountId: number;
    handle: string;
    inviteSecretHash: Uint8Array | null;
    isBrowser: boolean;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        partyId: number;
        partyName: string;
        partyEpoch: number;
        alreadyMember: boolean;
        membershipGen: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const safeHandle = sanitizePrintableText(params.handle, 32) || `user_${params.accountId}`;

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.party_kind ?? 0) === 1 && params.accountId !== meta.leader_account_id) {
        return { ok: false as const, status: 403, error: "solo_party_self_only" };
      }
      if (meta.e2ee_mode === 1) {
        return { ok: false as const, status: 403, error: "e2ee_device_id_required" };
      }
      if (meta.org_id !== null) return { ok: false as const, status: 404, error: "not_found" };

      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (banned) return { ok: false as const, status: 404, error: "not_found" };

      const existingDev =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.accountId)
          .toArray().length > 0;
      const existingAcct =
        this.ctx.storage.sql
          .exec("SELECT membership_gen FROM party_account_members WHERE account_id = ?", params.accountId)
          .toArray()[0];

      // Idempotent retry / already-member re-entry: succeeds WITHOUT spending another invite use!
      if (existingDev || existingAcct || meta.leader_account_id === params.accountId) {
        const floor = this.#upsertAccountMemberFloor(
          params.accountId,
          safeHandle,
          meta,
          params.nowMs,
          params.isBrowser,
        );
        return {
          ok: true as const,
          partyId: meta.party_id,
          partyName: meta.party_name || "Party",
          partyEpoch: meta.party_epoch,
          alreadyMember: true,
          membershipGen: floor.membershipGen,
        };
      }

      let usedInviteId: number | null = null;
      if (params.inviteSecretHash !== null) {
        const invRows = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id, max_uses, use_count, expires_at_ms, revoked_at_ms
             FROM party_invites WHERE secret_hash = ?`,
            params.inviteSecretHash,
          )
          .toArray();
        if (invRows.length > 0) {
          const inv = invRows[0]!;
          if (
            inv.revoked_at_ms !== null ||
            Number(inv.expires_at_ms) <= params.nowMs ||
            Number(inv.use_count) >= Number(inv.max_uses)
          ) {
            return { ok: false as const, status: 410, error: "invite_expired_or_spent" };
          }
          usedInviteId = Number(inv.party_invite_id);
        }
      }

      if (usedInviteId === null) {
        const directInv = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id FROM party_invites
             WHERE target_account_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses
             LIMIT 1`,
            params.accountId,
            params.nowMs,
          )
          .toArray();
        if (directInv.length > 0) {
          usedInviteId = Number(directInv[0]!.party_invite_id);
        }
      }

      if (usedInviteId === null) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      if (this.#distinctAccountMemberCount() >= meta.max_members) {
        return { ok: false as const, status: 409, error: "party_full" };
      }

      // Atomic conditional consume (prevents 2-account final-use race!)
      this.ctx.storage.sql.exec(
        "UPDATE party_invites SET use_count = use_count + 1 WHERE party_invite_id = ? AND use_count < max_uses",
        usedInviteId,
      );
      const changed = Number(
        this.ctx.storage.sql.exec("SELECT changes() AS c").toArray()[0]!.c,
      );
      if (changed !== 1) {
        return { ok: false as const, status: 410, error: "invite_expired_or_spent" };
      }

      const nextEpoch = this.#bumpEpoch();
      const updatedMeta = this.#getMeta();
      const floor = this.#upsertAccountMemberFloor(
        params.accountId,
        safeHandle,
        updatedMeta,
        params.nowMs,
        params.isBrowser,
      );
      return {
        ok: true as const,
        partyId: updatedMeta.party_id,
        partyName: updatedMeta.party_name || "Party",
        partyEpoch: nextEpoch,
        alreadyMember: false,
        membershipGen: floor.membershipGen,
      };
    });
  }

  /** Wave 1 single-use 90s browser WS ticket minting (bound to party_id, membership_gen, and portal_session_hash). */
  async mintBrowserWsTicket(params: {
    accountId: number;
    portalSessionHashHex: string;
    nowMs: number;
  }): Promise<
    | { ok: true; ticket: string; expiresAtMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!/^[0-9a-f]{64}$/.test(params.portalSessionHashHex)) {
      return { ok: false, status: 401, error: "session_invalid" };
    }

    const { ticket, ticketHash } = await generateWsTicketToken();
    const expiresAtMs = params.nowMs + WS_TICKET_TTL_MS;

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.party_kind ?? 0) === 1 && params.accountId !== meta.leader_account_id) {
        return { ok: false as const, status: 403, error: "solo_party_self_only" };
      }
      if (meta.e2ee_mode === 1) {
        return { ok: false as const, status: 403, error: "e2ee_device_id_required" };
      }
      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (banned) return { ok: false as const, status: 403, error: "banned" };

      const inDev = this.ctx.storage.sql
        .exec("SELECT handle FROM party_members WHERE account_id = ? LIMIT 1", params.accountId)
        .toArray()[0];
      const inAcct = this.ctx.storage.sql
        .exec("SELECT handle, membership_gen FROM party_account_members WHERE account_id = ?", params.accountId)
        .toArray()[0];
      if (!inDev && !inAcct) {
        return { ok: false as const, status: 403, error: "not_member" };
      }

      const floor = this.#upsertAccountMemberFloor(
        params.accountId,
        String(inAcct?.handle || inDev?.handle || ""),
        meta,
        params.nowMs,
        true,
      );

      // Prune expired tickets and enforce per-account / per-party caps
      this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE expires_at_ms <= ?", params.nowMs);
      const acctCnt = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_ws_tickets WHERE account_id = ?", params.accountId)
          .toArray()[0]!.c,
      );
      if (acctCnt >= MAX_WS_TICKETS_PER_ACCOUNT) {
        this.ctx.storage.sql.exec(
          `DELETE FROM party_ws_tickets WHERE ticket_hash IN (
             SELECT ticket_hash FROM party_ws_tickets WHERE account_id = ?
             ORDER BY created_at_ms ASC LIMIT ?
           )`,
          params.accountId,
          acctCnt - MAX_WS_TICKETS_PER_ACCOUNT + 1,
        );
      }
      const partyCnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_ws_tickets").toArray()[0]!.c,
      );
      if (partyCnt >= MAX_WS_TICKETS_PER_PARTY) {
        return { ok: false as const, status: 429, error: "too_many_pending_tickets" };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO party_ws_tickets (ticket_hash, account_id, membership_gen, portal_session_hash, expires_at_ms, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
        ticketHash,
        params.accountId,
        floor.membershipGen,
        params.portalSessionHashHex,
        expiresAtMs,
        params.nowMs,
      );
      this.#scheduleTimerEarliest(TIMER_KIND.TICKET_SWEEP, 0, expiresAtMs + 5000);
      return { ok: true as const };
    });

    if (!tx.ok) return tx;
    await this.#recomputeNextAlarm();
    return { ok: true, ticket, expiresAtMs };
  }

  /** Wave 1 synchronous revocation of pending WS tickets + open/hibernating browser sockets on logout/revoke-all/kick. */
  async closePortalSessionSockets(
    accountId: number,
    portalSessionHashHex: string | null,
    closeCode = 4401,
    reason = "session_revoked",
  ): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;

    this.ctx.storage.transactionSync(() => {
      if (portalSessionHashHex) {
        this.ctx.storage.sql.exec(
          "DELETE FROM party_ws_tickets WHERE account_id = ? AND portal_session_hash = ?",
          accountId,
          portalSessionHashHex,
        );
      } else {
        this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE account_id = ?", accountId);
      }
    });

    for (const ws of this.ctx.getWebSockets(`a:${accountId}`)) {
      const att = this.#getMp2Attachment(ws);
      if (!att || !att.isBrowser) continue;
      if (portalSessionHashHex === null || att.portalSessionHash === portalSessionHashHex) {
        closeQuietly(ws, closeCode, reason);
      }
    }
  }

  /** Wave 1 host-only account kick (works for browser-only hosts too!). */
  async kickAccountForHost(params: {
    callerAccountId: number;
    targetAccountId: number;
    ban?: boolean;
    nowMs: number;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (params.callerAccountId === params.targetAccountId) {
      return { ok: false, status: 400, error: "cannot_kick_self" };
    }

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        return { ok: false as const, status: 403, error: "not_leader" };
      }

      const devIds = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_members WHERE account_id = ?", params.targetAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const mlsDevIds = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_mls_members WHERE account_id = ?", params.targetAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const allTargetDevs = Array.from(new Set([...devIds, ...mlsDevIds]));
      const hadAcct =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ?", params.targetAccountId)
          .toArray().length > 0;
      if (allTargetDevs.length === 0 && !hadAcct) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      this.ctx.storage.sql.exec("DELETE FROM party_members WHERE account_id = ?", params.targetAccountId);
      this.ctx.storage.sql.exec("DELETE FROM party_account_members WHERE account_id = ?", params.targetAccountId);
      this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE account_id = ?", params.targetAccountId);
      // P0-8: Delete unconsumed MLS KeyPackages & pending Welcomes for kicked account
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_key_packages WHERE account_id = ? AND consumed_at_ms IS NULL",
        params.targetAccountId,
      );
      for (const did of allTargetDevs) {
        this.ctx.storage.sql.exec("DELETE FROM party_mls_welcomes WHERE target_device_id = ?", did);
      }
      this.#bumpRosterRev();
      this.ctx.storage.sql.exec(
        "UPDATE party_invites SET revoked_at_ms = ? WHERE target_account_id = ? AND revoked_at_ms IS NULL",
        params.nowMs,
        params.targetAccountId,
      );
      if (params.ban) {
        this.ctx.storage.sql.exec(
          "INSERT OR IGNORE INTO party_bans (account_id, banned_at_ms) VALUES (?, ?)",
          params.targetAccountId,
          params.nowMs,
        );
      }

      const nextEpoch = this.#bumpEpoch();
      for (const did of devIds) {
        this.#closeDeviceSockets(did, 4403, "kicked");
        this.#broadcast(encodePartyMemberLeft(nextEpoch, did, params.targetAccountId, LEFT_REASON.KICKED));
        this.#enqueueRemoveMembership(params.targetAccountId, did, meta.party_id, params.nowMs);
      }
      for (const did of mlsDevIds) {
        if (!devIds.includes(did)) {
          this.#closeDeviceSockets(did, 4403, "kicked");
        }
      }
      if (hadAcct) {
        this.#enqueueRemoveMembership(params.targetAccountId, 0, meta.party_id, params.nowMs);
      }
      for (const ws of this.ctx.getWebSockets(`a:${params.targetAccountId}`)) {
        closeQuietly(ws, 4403, "kicked");
      }
      // P0-8: Trigger synchronous MLS exclusion barrier (revokes MLS invites, aborts tentative commits, signs External Remove)
      if (meta.e2ee_mode === 1) {
        this.#triggerMlsExclusionBarrierInsideTx({
          accountIds: [params.targetAccountId],
          deviceIds: allTargetDevs,
          nowMs: params.nowMs,
        });
      }
      this.#broadcastMp2({ v: 2, t: "presence", members: this.#buildMp2Members() });
      return { ok: true as const };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(params.nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true };
  }

  async getPublicRoomInfo(): Promise<{
    active: boolean;
    partyId: number;
    roomCode: string;
    partyName: string;
    leaderAccountId: number;
    visibility: number;
    mp2Enabled: boolean;
    orgId: number | null;
    memberCount: number;
    liveCount: number;
    members: Mp2MemberView[];
  } | null> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return null;
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return null;
      const members = this.#buildMp2Members();
      const liveCount = members.filter((m) => m.status === "live").length;
      return {
        active: true,
        partyId: meta.party_id,
        roomCode: meta.room_code,
        partyName: meta.party_name,
        leaderAccountId: meta.leader_account_id,
        visibility: meta.visibility,
        mp2Enabled: meta.mp2_enabled === 1,
        orgId: meta.org_id,
        memberCount: members.length,
        liveCount,
        members,
      };
    });
  }

  async ensureMp2RoomMetadata(params: {
    callerAccountId: number;
    roomCode: string;
    partyName?: string;
    callerHandle?: string;
  }): Promise<
    | { ok: true; partyId: number; roomCode: string; partyName: string; visibility: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        const isMember =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0;
        return {
          ok: false as const,
          status: isMember ? 403 : 404,
          error: isMember ? "not_leader" : "not_found",
        };
      }

      const roomCode = meta.room_code || params.roomCode.trim().toUpperCase().slice(0, 8);
      const nextName =
        params.partyName && params.partyName.trim().length > 0
          ? sanitizePrintableText(params.partyName, 64)
          : meta.party_name || (params.callerHandle ? `${params.callerHandle}'s party` : "Party");
      this.ctx.storage.sql.exec(
        "UPDATE party_meta SET mp2_enabled = 1, room_code = ?, party_name = ?, empty_since_ms = NULL WHERE id = 1",
        roomCode,
        nextName,
      );
      this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);
      this.ctx.storage.sql.exec("DELETE FROM timers WHERE kind IN (?, ?)", TIMER_KIND.CONNECT_DEADLINE, TIMER_KIND.MEMBER_GRACE);
      this.ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
      );
      if (params.callerHandle) {
        this.ctx.storage.sql.exec(
          "UPDATE party_members SET handle = ? WHERE account_id = ? AND handle = ''",
          sanitizePrintableText(params.callerHandle, 32),
          params.callerAccountId,
        );
      }
      return {
        ok: true as const,
        partyId: meta.party_id,
        roomCode,
        partyName: nextName,
        visibility: meta.visibility,
      };
    });
    if (tx.ok) {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async createRoomInvite(params: {
    callerAccountId: number;
    targetAccountId: number;
    ttlSec: number;
    nowMs: number;
  }): Promise<
    | { ok: true; partyInviteId: number; expiresAtMs: number; roomCode: string; promotedToMulti: boolean }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const promo = await this.#autoPromoteSoloIfNeeded(params.callerAccountId, params.nowMs);
    if (!promo.ok) return promo;

    const ttlMs = Math.min(Math.max(Math.trunc(params.ttlSec), 60), 24 * 60 * 60) * 1000;
    const expiresAtMs = params.nowMs + ttlMs;

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        const isMember =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0;
        return {
          ok: false as const,
          status: isMember ? 403 : 404,
          error: isMember ? "not_leader" : "not_found",
        };
      }

      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.targetAccountId)
          .toArray().length > 0;
      if (banned) return { ok: false as const, status: 409, error: "target_banned" };

      this.ctx.storage.sql.exec(
        "DELETE FROM party_invites WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL OR use_count >= max_uses",
        params.nowMs,
      );
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_invites").toArray()[0]!.c,
      );
      if (cnt >= MAX_PARTY_INVITES) {
        return { ok: false as const, status: 409, error: "invite_limit_reached" };
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO party_invites (secret_hash, target_account_id, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
         VALUES (NULL, ?, 1, 0, ?, NULL, ?)`,
        params.targetAccountId,
        expiresAtMs,
        params.nowMs,
      );
      const id = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );
      return {
        ok: true as const,
        partyInviteId: id,
        partyId: meta.party_id,
        roomCode: meta.room_code,
      };
    });
    if (!tx.ok) return tx;

    try {
      const targetStub = this.env.ACCOUNT_DO.get(
        this.env.ACCOUNT_DO.idFromName(String(params.targetAccountId)),
      );
      await targetStub.receivePartyInviteNotify({
        partyInviteId: tx.partyInviteId,
        partyId: tx.partyId,
        fromAccountId: params.callerAccountId,
        expiresAtMs,
        nowMs: params.nowMs,
        allowNonFriend: false,
      });
    } catch {
      // Non-fatal
    }
    return {
      ok: true,
      partyInviteId: tx.partyInviteId,
      expiresAtMs,
      roomCode: tx.roomCode,
      promotedToMulti: promo.promoted,
    };
  }

  async enterRoomMp2(params: {
    accountId: number;
    deviceId: number;
    deviceGen?: number;
    handle: string;
    client: "blackbird" | "outpost" | "web";
    agentName: string;
    rootPubkey: Uint8Array;
    devicePubkey: Uint8Array;
    deviceCwt: Uint8Array;
    endpoint: Uint8Array;
    inviteSecretHash: Uint8Array | null;
    byRoomCode: boolean;
    isFriendOfLeader: boolean;
    blockedByLeader: boolean;
    orgPolicyVersion?: number;
    orgAccessAllowed?: boolean;
    orgIsMember?: boolean;
    orgGuestExpiresAtMs?: number | null;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        partyId: number;
        roomCode: string;
        name: string;
        partyEpoch: number;
        visibility: number;
        e2eeMode: number;
        partyDsPubkey?: Uint8Array;
        members: Mp2MemberView[];
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const safeHandle = sanitizePrintableText(params.handle, 32);
    const safeClient = sanitizeClientKind(params.client);
    const safeAgentName = sanitizePrintableText(params.agentName, 64);

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.party_kind ?? 0) === 1 && params.accountId !== meta.leader_account_id) {
        return { ok: false as const, status: 403, error: "solo_party_self_only" };
      }
      if (meta.e2ee_mode === 1 && !isValidSafeId(params.deviceId)) {
        return { ok: false as const, status: 403, error: "e2ee_device_id_required" };
      }
      const effectiveAgentName = meta.e2ee_mode === 1 ? "" : safeAgentName;
      const effectiveAgentState = meta.e2ee_mode === 1 ? "" : "idle";

      const effectiveDeviceGen =
        params.deviceGen !== undefined &&
        Number.isSafeInteger(params.deviceGen) &&
        params.deviceGen >= 1
          ? params.deviceGen
          : 1;
      if (this.#isDeviceRevokedInsideTx(params.deviceId, effectiveDeviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (banned || params.blockedByLeader) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      if (meta.org_id !== null) {
        if (!params.orgAccessAllowed) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
        // Astra P1 fix: reject admission computed against a stale org policy_version!
        if (
          params.orgPolicyVersion === undefined ||
          params.orgPolicyVersion < meta.policy_version
        ) {
          return { ok: false as const, status: 409, error: "org_policy_stale" };
        }
      }

      // Already a member with this device -> idempotent refresh of handle/client/agent_name!
      const existingDev = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_members WHERE device_id = ?", params.deviceId)
        .toArray();
      if (existingDev.length > 0) {
        if (Number(existingDev[0]!.account_id) !== params.accountId) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
        let prunedAny = false;
        if (safeClient === "web") {
          const staleWebDevs = this.ctx.storage.sql
            .exec(
              "SELECT device_id FROM party_members WHERE account_id = ? AND client_kind = 'web' AND connected = 0 AND device_id != ? AND device_id != ?",
              params.accountId,
              params.deviceId,
              meta.leader_device_id,
            )
            .toArray()
            .map((r) => Number(r.device_id));
          for (const staleDid of staleWebDevs) {
            this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", staleDid);
            this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", staleDid);
            this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, staleDid);
            this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, staleDid);
            this.#enqueueRemoveMembership(params.accountId, staleDid, meta.party_id, params.nowMs);
            prunedAny = true;
          }
          if (prunedAny) this.#bumpRosterRev();
        }
        this.ctx.storage.sql.exec(
          meta.e2ee_mode === 1
            ? "UPDATE party_members SET handle = ?, client_kind = ?, agent_name = '', agent_state = '', agent_summary = '', device_cwt = ?, device_gen = MAX(device_gen, ?), connect_deadline_ms = NULL WHERE device_id = ?"
            : "UPDATE party_members SET handle = ?, client_kind = ?, agent_name = ?, device_cwt = ?, device_gen = MAX(device_gen, ?), connect_deadline_ms = NULL WHERE device_id = ?",
          ...(meta.e2ee_mode === 1
            ? [safeHandle, safeClient, params.deviceCwt, effectiveDeviceGen, params.deviceId]
            : [safeHandle, safeClient, effectiveAgentName, params.deviceCwt, effectiveDeviceGen, params.deviceId]),
        );
        const dsPubkey = meta.e2ee_mode === 1 ? this.#getPartyDsPubkeyInsideTx() : undefined;
        return {
          ok: true as const,
          prunedAny,
          partyId: meta.party_id,
          roomCode: meta.room_code,
          name: meta.party_name,
          partyEpoch: meta.party_epoch,
          visibility: meta.visibility,
          e2eeMode: meta.e2ee_mode,
          ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
          members: this.#buildMp2Members(),
        };
      }

      // Authorization check
      const isLeaderOwnAccount = params.accountId === meta.leader_account_id;
      const isExistingAccountMember =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.accountId)
          .toArray().length > 0 ||
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", params.accountId)
          .toArray().length > 0;
      let usedInviteId: number | null = null;
      let admitted = isLeaderOwnAccount || isExistingAccountMember;

      if (!admitted && params.inviteSecretHash !== null) {
        const inv = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id, max_uses, use_count, expires_at_ms, revoked_at_ms
             FROM party_invites WHERE secret_hash = ?`,
            params.inviteSecretHash,
          )
          .toArray();
        if (inv.length > 0) {
          const row = inv[0]!;
          if (
            row.revoked_at_ms !== null ||
            Number(row.expires_at_ms) <= params.nowMs ||
            Number(row.use_count) >= Number(row.max_uses)
          ) {
            return { ok: false as const, status: 410, error: "invite_expired_or_spent" };
          }
          usedInviteId = Number(row.party_invite_id);
          admitted = true;
        }
      }

      if (!admitted) {
        const directInv = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id FROM party_invites
             WHERE target_account_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses
             LIMIT 1`,
            params.accountId,
            params.nowMs,
          )
          .toArray();
        if (directInv.length > 0) {
          usedInviteId = Number(directInv[0]!.party_invite_id);
          admitted = true;
        }
      }

      // Wave 0 containment: 4-char room codes are never an admission credential.
      if (!admitted && meta.visibility === 1 && params.isFriendOfLeader) {
        admitted = true;
      }

      if (!admitted) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      // Prune stale disconnected web device rows for the same account so refreshing browser tabs never fills max_members!
      let prunedAny = false;
      if (safeClient === "web") {
        const staleWebDevs = this.ctx.storage.sql
          .exec(
            "SELECT device_id FROM party_members WHERE account_id = ? AND client_kind = 'web' AND connected = 0 AND device_id != ?",
            params.accountId,
            meta.leader_device_id,
          )
          .toArray()
          .map((r) => Number(r.device_id));
        for (const staleDid of staleWebDevs) {
          this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", staleDid);
          this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", staleDid);
          this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, staleDid);
          this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, staleDid);
          this.#enqueueRemoveMembership(params.accountId, staleDid, meta.party_id, params.nowMs);
          prunedAny = true;
        }
      }

      const memberCount = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_members").toArray()[0]!.c,
      );
      if (memberCount >= meta.max_members) {
        return { ok: false as const, status: 409, error: "party_full" };
      }

      if (usedInviteId !== null) {
        this.ctx.storage.sql.exec(
          "UPDATE party_invites SET use_count = use_count + 1 WHERE party_invite_id = ? AND use_count < max_uses",
          usedInviteId,
        );
        const changed = Number(
          this.ctx.storage.sql.exec("SELECT changes() AS c").toArray()[0]!.c,
        );
        if (changed !== 1) {
          return { ok: false as const, status: 410, error: "invite_expired_or_spent" };
        }
      }

      const joinedSeq = meta.next_joined_seq;
      const nextEpoch = this.#bumpEpoch();
      const claimLeaderDevice =
        params.accountId === meta.leader_account_id &&
        meta.leader_device_id === 0 &&
        isValidSafeId(params.deviceId);
      if (claimLeaderDevice) {
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET leader_device_id = ?, next_joined_seq = next_joined_seq + 1, empty_since_ms = NULL, mp2_enabled = 1 WHERE id = 1",
          params.deviceId,
        );
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET next_joined_seq = next_joined_seq + 1, empty_since_ms = NULL, mp2_enabled = 1 WHERE id = 1",
        );
      }
      this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);
      this.ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
      );

      // Wave 1: record/preserve continuous account membership floor (`joined_event_seq`)
      this.#upsertAccountMemberFloor(
        params.accountId,
        safeHandle,
        this.#getMeta(),
        params.nowMs,
        safeClient === "web",
      );

      const isOrgMemberFlag = meta.org_id === null || params.orgIsMember ? 1 : 0;
      const guestExp = meta.org_id !== null ? (params.orgGuestExpiresAtMs ?? null) : null;
      this.ctx.storage.sql.exec(
        `INSERT INTO party_members (
           device_id, account_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob,
           joined_seq, connected, active_session_id, connect_deadline_ms, disconnected_at_ms, last_pong_ms,
           is_org_member, guest_expires_at_ms, handle, client_kind, agent_name, agent_state, agent_summary, device_gen
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, '', ?)`,
        params.deviceId,
        params.accountId,
        params.rootPubkey,
        params.devicePubkey,
        params.deviceCwt,
        params.endpoint,
        joinedSeq,
        params.nowMs,
        isOrgMemberFlag,
        guestExp,
        safeHandle,
        safeClient,
        effectiveAgentName,
        effectiveAgentState,
        effectiveDeviceGen,
      );
      this.#bumpRosterRev();
      if (guestExp !== null) {
        this.#scheduleTimer(TIMER_KIND.GUEST_EXPIRY, params.deviceId, guestExp);
      }

      this.#broadcast(
        encodePartyMemberJoined(nextEpoch, {
          deviceId: params.deviceId,
          accountId: params.accountId,
          rootPubkey: params.rootPubkey,
          devicePubkey: params.devicePubkey,
          deviceCwt: params.deviceCwt,
          endpointBlob: params.endpoint,
          joinedSeq,
          connected: false,
        }),
      );
      const members = this.#buildMp2Members();
      this.#broadcastMp2({ v: 2, t: "presence", members });
      const dsPubkey = meta.e2ee_mode === 1 ? this.#getPartyDsPubkeyInsideTx() : undefined;

      return {
        ok: true as const,
        prunedAny,
        partyId: meta.party_id,
        roomCode: meta.room_code,
        name: meta.party_name,
        partyEpoch: nextEpoch,
        visibility: meta.visibility,
        e2eeMode: meta.e2ee_mode,
        ...(dsPubkey ? { partyDsPubkey: dsPubkey } : {}),
        members,
      };
    });

    if (tx.ok) {
      if (tx.prunedAny) {
        await this.#drainOutboxNow(params.nowMs);
      }
      await this.#recomputeNextAlarm();
      const { prunedAny: _prunedAny, ...cleanRes } = tx;
      return cleanRes;
    }
    return tx;
  }

  async getOrgScope(): Promise<{
    orgId: number | null;
    groupId: number | null;
    policyVersion: number;
  } | null> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return null;
    const meta = this.#getMeta();
    if (meta.state !== 0) return null;
    return {
      orgId: meta.org_id,
      groupId: meta.group_id,
      policyVersion: meta.policy_version,
    };
  }

  #operatorRelayUrls(): Set<string> {
    const s = new Set<string>(OPERATOR_RELAY_URLS);
    if (this.env.DEFAULT_RELAY_URL) s.add(this.env.DEFAULT_RELAY_URL);
    return s;
  }

  /**
   * Push + pull org policy enforcement: re-evaluates D1 org/group policy & member/guest
   * authorization across party_members, party_account_members, and party_join_requests,
   * verifies party_epoch / roster_rev inside transactionSync, evicts disqualified accounts
   * (devices, account rows, ws tickets, and browser/native sockets), or disbands if org/group suspended.
   */
  async enforceOrgPolicy(nowMs: number, minPolicyGen?: number): Promise<EnforceOrgPolicyResult> {
    await this.#ensureInitialized();
    if (!this.#hasParty) {
      return {
        ok: false,
        partyId: 0,
        appliedPolicyGen: 0,
        evictedAccounts: [],
        disbanded: false,
      };
    }

    const evictedAccounts: number[] = [];
    let finalDisbanded = false;
    let finalAppliedPolicyGen = 0;
    let finalPartyId = 0;

    for (let attempt = 0; attempt < 3; attempt++) {
      const metaSnap = this.#getMeta();
      finalPartyId = metaSnap.party_id;
      if (metaSnap.state !== 0) {
        return {
          ok: true,
          partyId: metaSnap.party_id,
          appliedPolicyGen: Math.max(metaSnap.policy_version, minPolicyGen ?? 0),
          evictedAccounts,
          disbanded: true,
        };
      }
      if (metaSnap.org_id === null) {
        return {
          ok: true,
          partyId: metaSnap.party_id,
          appliedPolicyGen: Math.max(metaSnap.policy_version, minPolicyGen ?? 0),
          evictedAccounts,
          disbanded: false,
        };
      }

      const snapPartyEpoch = metaSnap.party_epoch;
      const snapRosterRev = metaSnap.roster_rev;

      // Enumerate accounts from ALL FOUR tables (including MLS roster party_mls_members!)
      const devAcctIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_members")
        .toArray()
        .map((r) => Number(r.account_id));
      const acctMemberIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_account_members")
        .toArray()
        .map((r) => Number(r.account_id));
      const reqAcctIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_join_requests")
        .toArray()
        .map((r) => Number(r.account_id));
      const mlsAcctIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_mls_members")
        .toArray()
        .map((r) => Number(r.account_id));
      const allAcctIds = Array.from(
        new Set([...devAcctIds, ...acctMemberIds, ...reqAcctIds, ...mlsAcctIds]),
      );

      const effective = await evaluateOrgEffectivePolicy(
        this.env.CONTROL_DB,
        metaSnap.org_id,
        metaSnap.group_id,
      );
      const operatorRelays = this.#operatorRelayUrls();
      const mustDisband =
        !effective.active ||
        (effective.requireForceRelays && metaSnap.relay_policy !== 1) ||
        (metaSnap.relay_policy === 1 &&
          !isRelayAllowedForOrg(1, metaSnap.pinned_relay_url, effective.allowedRelays, operatorRelays));

      if (mustDisband) {
        let appliedGen = Math.max(effective.policyVersion, minPolicyGen ?? 0);
        this.ctx.storage.transactionSync(() => {
          const cur = this.#getMeta();
          appliedGen = Math.max(cur.policy_version, effective.policyVersion, minPolicyGen ?? 0);
          if (cur.state === 0) {
            this.ctx.storage.sql.exec(
              "UPDATE party_meta SET policy_version = MAX(policy_version, ?), last_org_check_ms = ? WHERE id = 1",
              effective.policyVersion,
              nowMs,
            );
            this.#disbandInsideTx(1, nowMs);
          }
        });
        await this.#drainOutboxNow(nowMs);
        await this.#recomputeNextAlarm();
        return {
          ok: true,
          partyId: metaSnap.party_id,
          appliedPolicyGen: appliedGen,
          evictedAccounts,
          disbanded: true,
        };
      }

      const decisions = new Map<
        number,
        { allowed: boolean; isOrgMember: boolean; guestExpiresAtMs: number | null }
      >();
      await Promise.all(
        allAcctIds.map(async (aid) => {
          const dec = await evaluateAccountAccessToOrgParty(
            this.env.CONTROL_DB,
            metaSnap.org_id!,
            metaSnap.group_id,
            aid,
            nowMs,
          );
          decisions.set(aid, {
            allowed: dec.allowed,
            isOrgMember: dec.isOrgMember,
            guestExpiresAtMs: dec.guestExpiresAtMs,
          });
        }),
      );

      const txOutcome = this.ctx.storage.transactionSync(() => {
        const curMeta = this.#getMeta();
        if (curMeta.state !== 0) {
          return {
            retry: false as const,
            exhausted: false as const,
            disbanded: true,
            appliedPolicyGen: Math.max(curMeta.policy_version, effective.policyVersion, minPolicyGen ?? 0),
          };
        }

        // Spec v3 / Astra P1 fix: compare party_epoch, roster_rev, AND live roster accounts
        // after async D1 reads. On retry exhaustion, NEVER fall through or ack appliedPolicyGen!
        const liveAccts = new Set<number>();
        for (const r of this.ctx.storage.sql.exec("SELECT DISTINCT account_id FROM party_members").toArray()) {
          liveAccts.add(Number(r.account_id));
        }
        for (const r of this.ctx.storage.sql.exec("SELECT DISTINCT account_id FROM party_account_members").toArray()) {
          liveAccts.add(Number(r.account_id));
        }
        for (const r of this.ctx.storage.sql.exec("SELECT DISTINCT account_id FROM party_join_requests").toArray()) {
          liveAccts.add(Number(r.account_id));
        }
        for (const r of this.ctx.storage.sql.exec("SELECT DISTINCT account_id FROM party_mls_members").toArray()) {
          liveAccts.add(Number(r.account_id));
        }
        let hasUnevaluated = false;
        for (const aid of liveAccts) {
          if (!decisions.has(aid)) {
            hasUnevaluated = true;
            break;
          }
        }
        if (hasUnevaluated || curMeta.party_epoch !== snapPartyEpoch || curMeta.roster_rev !== snapRosterRev) {
          if (hasUnevaluated) {
            if (attempt < 2) {
              return {
                retry: true as const,
                exhausted: false as const,
                disbanded: false,
                appliedPolicyGen: curMeta.policy_version,
              };
            }
            return {
              retry: false as const,
              exhausted: true as const,
              disbanded: false,
              appliedPolicyGen: curMeta.policy_version,
            };
          }
        }

        const nextPolicyVersion = Math.max(curMeta.policy_version, effective.policyVersion);
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET policy_version = ?, last_org_check_ms = ? WHERE id = 1",
          nextPolicyVersion,
          nowMs,
        );

        let mutatedRoster = false;
        for (const [aid, dec] of decisions.entries()) {
          if (!dec.allowed) {
            // Purge pending join requests
            const reqs = this.ctx.storage.sql
              .exec("SELECT request_id FROM party_join_requests WHERE account_id = ?", aid)
              .toArray();
            for (const r of reqs) {
              this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, Number(r.request_id));
            }
            if (reqs.length > 0) {
              this.ctx.storage.sql.exec("DELETE FROM party_join_requests WHERE account_id = ?", aid);
              this.#bumpRosterRev();
            }

            // Always purge pending browser WS tickets for denied account!
            this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE account_id = ?", aid);

            const devs = this.ctx.storage.sql
              .exec("SELECT device_id FROM party_members WHERE account_id = ?", aid)
              .toArray()
              .map((r) => Number(r.device_id));
            const hadAcctRow =
              this.ctx.storage.sql
                .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", aid)
                .toArray().length > 0;
            const hadMlsRow =
              this.ctx.storage.sql
                .exec("SELECT 1 FROM party_mls_members WHERE account_id = ? LIMIT 1", aid)
                .toArray().length > 0;
            const acctSockets = this.ctx.getWebSockets(`a:${aid}`);

            if (devs.length > 0 || hadAcctRow || acctSockets.length > 0 || hadMlsRow) {
              if (!evictedAccounts.includes(aid)) evictedAccounts.push(aid);
              mutatedRoster = true;
              this.ctx.storage.sql.exec("DELETE FROM party_members WHERE account_id = ?", aid);
              this.ctx.storage.sql.exec("DELETE FROM party_account_members WHERE account_id = ?", aid);
              this.ctx.storage.sql.exec(
                "DELETE FROM party_mls_key_packages WHERE account_id = ? AND consumed_at_ms IS NULL",
                aid,
              );
              this.#bumpRosterRev();
              const nextEpoch = this.#bumpEpoch();
              for (const devId of devs) {
                this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", devId);
                this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
                this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
                this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, devId);
                this.#closeDeviceSockets(devId, 4403, "org_policy_evicted");
                this.#broadcast(encodePartyMemberLeft(nextEpoch, devId, aid, LEFT_REASON.KICKED));
                this.#enqueueRemoveMembership(aid, devId, curMeta.party_id, nowMs);
                const latestMeta = this.#getMeta();
                if (latestMeta.state === 0) {
                  this.#checkEmptyAndMigrateLeader(latestMeta, devId, nowMs);
                }
              }
              if (hadAcctRow) {
                this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, -aid);
                this.#enqueueRemoveMembership(aid, 0, curMeta.party_id, nowMs);
              }
              for (const ws of acctSockets) {
                closeQuietly(ws, 4403, "org_policy_evicted");
              }
              for (const ws of this.ctx.getWebSockets("proto:mp2")) {
                const mp2Att = this.#getMp2Attachment(ws);
                if (mp2Att && mp2Att.accountId === aid) {
                  closeQuietly(ws, 4403, "org_policy_evicted");
                }
              }
            }
          } else {
            // Update member org-role / guest expiry metadata across BOTH party_members AND party_account_members!
            this.ctx.storage.sql.exec(
              "UPDATE party_members SET is_org_member = ?, guest_expires_at_ms = ? WHERE account_id = ?",
              dec.isOrgMember ? 1 : 0,
              dec.guestExpiresAtMs,
              aid,
            );
            this.ctx.storage.sql.exec(
              "UPDATE party_account_members SET guest_expires_at_ms = ? WHERE account_id = ?",
              dec.guestExpiresAtMs,
              aid,
            );
            if (dec.guestExpiresAtMs !== null) {
              const devs = this.ctx.storage.sql
                .exec("SELECT device_id FROM party_members WHERE account_id = ?", aid)
                .toArray();
              for (const d of devs) {
                this.#scheduleTimer(TIMER_KIND.GUEST_EXPIRY, Number(d.device_id), dec.guestExpiresAtMs);
              }
              if (devs.length === 0) {
                this.#scheduleTimer(TIMER_KIND.GUEST_EXPIRY, -aid, dec.guestExpiresAtMs);
              }
            }
          }
        }

        // H2: Also evict any remaining device whose advertised endpoint relay violates updated org relay allowlist!
        if (this.#getMeta().state === 0) {
          const remainingMembers = this.ctx.storage.sql
            .exec("SELECT device_id, account_id, endpoint_blob FROM party_members")
            .toArray();
          for (const rm of remainingMembers) {
            if (this.#getMeta().state !== 0) break;
            const devId = Number(rm.device_id);
            const aid = Number(rm.account_id);
            const epRelay = extractEndpointRelayUrlUnsafe(toUint8Array(rm.endpoint_blob));
            if (!isRelayAllowedForOrg(curMeta.relay_policy, epRelay, effective.allowedRelays, operatorRelays)) {
              if (!evictedAccounts.includes(aid)) evictedAccounts.push(aid);
              mutatedRoster = true;
              this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", devId);
              this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", devId);
              this.#bumpRosterRev();
              this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
              this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
              this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, devId);
              const nextEpoch = this.#bumpEpoch();
              this.#closeDeviceSockets(devId, 4403, "org_relay_not_allowed");
              this.#broadcast(encodePartyMemberLeft(nextEpoch, devId, aid, LEFT_REASON.KICKED));
              this.#enqueueRemoveMembership(aid, devId, curMeta.party_id, nowMs);
              const latestMeta = this.#getMeta();
              if (latestMeta.state === 0) {
                this.#checkEmptyAndMigrateLeader(latestMeta, devId, nowMs);
              }
            }
          }
        }

        if (mutatedRoster && this.#getMeta().state === 0 && curMeta.mp2_enabled === 1) {
          this.#broadcastMp2({ v: 2, t: "presence", members: this.#buildMp2Members() });
        }
        if (evictedAccounts.length > 0 && this.#getMeta().state === 0 && curMeta.e2ee_mode === 1) {
          this.#triggerMlsExclusionBarrierInsideTx({
            accountIds: evictedAccounts,
            deviceIds: [],
            nowMs,
          });
        }

        return {
          retry: false as const,
          exhausted: false as const,
          disbanded: this.#getMeta().state === 1,
          appliedPolicyGen: nextPolicyVersion,
        };
      });

      if (txOutcome.retry) {
        continue;
      }
      if (txOutcome.exhausted) {
        await this.#drainOutboxNow(nowMs);
        await this.#recomputeNextAlarm();
        return {
          ok: false,
          partyId: finalPartyId,
          appliedPolicyGen: txOutcome.appliedPolicyGen,
          evictedAccounts,
          disbanded: false,
        };
      }
      finalDisbanded = txOutcome.disbanded;
      finalAppliedPolicyGen = txOutcome.appliedPolicyGen;
      break;
    }

    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
    return {
      ok: minPolicyGen === undefined || finalAppliedPolicyGen >= minPolicyGen,
      partyId: finalPartyId,
      appliedPolicyGen: finalAppliedPolicyGen,
      evictedAccounts,
      disbanded: finalDisbanded,
    };
  }

  async getSummaryFor(params: {
    callerAccountId: number;
    expectedLeaderAccountId?: number;
    isFriendOfLeader: boolean;
    blockedByLeader: boolean;
    orgAccessAllowed?: boolean;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        party_id: number;
        party_epoch: number;
        leader_account_id: number;
        leader_device_id: number;
        visibility: number;
        join_mode: number;
        relay_policy: number;
        pinned_relay_url: string;
        max_members: number;
        member_count: number;
        org_id?: number;
        group_id?: number | null;
        external_guest_account_ids?: number[];
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.org_id !== null && !params.orgAccessAllowed) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      const isBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.callerAccountId)
          .toArray().length > 0;
      if (isBanned || params.blockedByLeader) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      const isMember =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
          .toArray().length > 0;
      const hasDirectInvite =
        this.ctx.storage.sql
          .exec(
            `SELECT 1 FROM party_invites
             WHERE target_account_id = ? AND revoked_at_ms IS NULL
               AND expires_at_ms > ? AND use_count < max_uses
             LIMIT 1`,
            params.callerAccountId,
            params.nowMs,
          )
          .toArray().length > 0;

      const leaderMatches =
        params.expectedLeaderAccountId === undefined ||
        params.expectedLeaderAccountId === meta.leader_account_id;
      const visible =
        isMember ||
        hasDirectInvite ||
        params.callerAccountId === meta.leader_account_id ||
        (meta.visibility === 1 && leaderMatches && params.isFriendOfLeader);
      if (!visible) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      const memberCount = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_members").toArray()[0]!.c,
      );
      let orgFields:
        | { org_id: number; group_id: number | null; external_guest_account_ids?: number[] }
        | Record<string, never> = {};
      if (meta.org_id !== null) {
        const guestIds = isMember
          ? this.ctx.storage.sql
              .exec(
                "SELECT DISTINCT account_id FROM party_members WHERE is_org_member = 0 ORDER BY account_id ASC",
              )
              .toArray()
              .map((r) => Number(r.account_id))
          : undefined;
        orgFields = {
          org_id: meta.org_id,
          group_id: meta.group_id,
          ...(guestIds !== undefined ? { external_guest_account_ids: guestIds } : {}),
        };
      }
      return {
        ok: true as const,
        party_id: meta.party_id,
        party_epoch: meta.party_epoch,
        leader_account_id: meta.leader_account_id,
        leader_device_id: meta.leader_device_id,
        visibility: meta.visibility,
        join_mode: meta.join_mode,
        relay_policy: meta.relay_policy,
        pinned_relay_url: meta.pinned_relay_url,
        max_members: meta.max_members,
        member_count: memberCount,
        ...orgFields,
      };
    });
  }

  async getLeaderAccountId(): Promise<number | null> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return null;
    const rows = this.ctx.storage.sql
      .exec("SELECT leader_account_id, state FROM party_meta WHERE id = 1")
      .toArray();
    if (rows.length === 0 || Number(rows[0]!.state) !== 0) return null;
    return Number(rows[0]!.leader_account_id);
  }

  async getPortalPartyView(callerAccountId: number): Promise<{
    party_id: number;
    name: string;
    party_kind: 0 | 1;
    e2ee_mode: 0 | 1;
    leader_account_id: number;
    visibility: number;
    join_mode: number;
    relay_policy: number;
    member_count: number;
    device_count: number;
    online_device_count: number;
    max_members: number;
    created_at_ms: number;
    member_accounts: Array<{
      account_id: number;
      device_count: number;
      online_count: number;
      has_browser: boolean;
      devices: Array<{
        device_id: number;
        client_kind: string;
        agent_name: string;
        nick: string;
        color?: string;
        connected: boolean;
      }>;
    }>;
    active_invites: Array<{
      invite_id: number;
      max_uses: number;
      use_count: number;
      expires_at_ms: number;
      created_at_ms: number;
      target_account_id: number | null;
    }>;
  } | null> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return null;
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return null;
      const devRows = this.ctx.storage.sql
        .exec(
          `SELECT device_id, account_id, client_kind, agent_name, nick, nick_color, connected, joined_seq
           FROM party_members
           ORDER BY joined_seq ASC`,
        )
        .toArray();
      const acctRows = this.ctx.storage.sql
        .exec(
          `SELECT account_id, browser_admitted, joined_at_ms
           FROM party_account_members
           ORDER BY joined_at_ms ASC`,
        )
        .toArray();

      const byAccount = new Map<
        number,
        {
          account_id: number;
          device_count: number;
          online_count: number;
          has_browser: boolean;
          devices: Array<{
            device_id: number;
            client_kind: string;
            agent_name: string;
            nick: string;
            color?: string;
            connected: boolean;
          }>;
        }
      >();

      let totalDevices = 0;
      let onlineDevices = 0;
      for (const r of devRows) {
        const acctId = Number(r.account_id);
        const connected = Number(r.connected ?? 0) === 1;
        totalDevices++;
        if (connected) onlineDevices++;
        let entry = byAccount.get(acctId);
        if (!entry) {
          entry = {
            account_id: acctId,
            device_count: 0,
            online_count: 0,
            has_browser: false,
            devices: [],
          };
          byAccount.set(acctId, entry);
        }
        entry.device_count++;
        if (connected) entry.online_count++;
        const devColor = normalizeNickColor(r.nick_color ?? "") || "";
        entry.devices.push({
          device_id: Number(r.device_id),
          client_kind: String(r.client_kind ?? "outpost"),
          agent_name: String(r.agent_name ?? ""),
          nick: String(r.nick ?? ""),
          ...(devColor ? { color: devColor } : {}),
          connected,
        });
      }
      for (const r of acctRows) {
        const acctId = Number(r.account_id);
        const hasBrowser = Number(r.browser_admitted ?? 0) === 1;
        let entry = byAccount.get(acctId);
        if (!entry) {
          entry = {
            account_id: acctId,
            device_count: 0,
            online_count: 0,
            has_browser: hasBrowser,
            devices: [],
          };
          byAccount.set(acctId, entry);
        } else if (hasBrowser) {
          entry.has_browser = true;
        }
      }

      const memberAccounts = Array.from(byAccount.values());
      const isLeader = meta.leader_account_id === callerAccountId;
      const isMember = isLeader || byAccount.has(callerAccountId);
      if (!isMember) return null;

      let activeInvites: Array<{
        invite_id: number;
        max_uses: number;
        use_count: number;
        expires_at_ms: number;
        created_at_ms: number;
        target_account_id: number | null;
      }> = [];
      if (isLeader) {
        activeInvites = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id, max_uses, use_count, expires_at_ms, created_at_ms, target_account_id
             FROM party_invites
             WHERE revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses
             ORDER BY created_at_ms DESC
             LIMIT 32`,
            nowMs,
          )
          .toArray()
          .map((r) => ({
            invite_id: Number(r.party_invite_id),
            max_uses: Number(r.max_uses),
            use_count: Number(r.use_count),
            expires_at_ms: Number(r.expires_at_ms),
            created_at_ms: Number(r.created_at_ms),
            target_account_id:
              r.target_account_id !== null && r.target_account_id !== undefined
                ? Number(r.target_account_id)
                : null,
          }));
      }

      return {
        party_id: meta.party_id,
        name: sanitizePrintableText(meta.party_name || "Party", 64),
        party_kind: Number(meta.party_kind ?? 0) === 1 ? 1 : 0,
        e2ee_mode: Number(meta.e2ee_mode ?? 0) === 1 ? 1 : 0,
        leader_account_id: meta.leader_account_id,
        visibility: meta.visibility,
        join_mode: meta.join_mode,
        relay_policy: meta.relay_policy,
        member_count: Math.max(totalDevices, memberAccounts.length),
        device_count: totalDevices,
        online_device_count: onlineDevices,
        max_members: meta.max_members,
        created_at_ms: meta.created_at_ms,
        member_accounts: memberAccounts,
        active_invites: activeInvites,
      };
    });
  }

  /** Leader-only party settings mutation: rename and/or convert solo <-> multi. */
  async updatePartySettings(params: {
    callerAccountId: number;
    name?: string;
    partyKind?: 0 | 1;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        partyId: number;
        name: string;
        partyKind: 0 | 1;
        previousPartyKind: 0 | 1;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== params.callerAccountId) {
        const isMember =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0 ||
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", params.callerAccountId)
            .toArray().length > 0;
        return {
          ok: false as const,
          status: isMember ? 403 : 404,
          error: isMember ? "not_leader" : "not_found",
        };
      }

      const prevKind: 0 | 1 = Number(meta.party_kind ?? 0) === 1 ? 1 : 0;
      const nextKind: 0 | 1 = params.partyKind !== undefined ? (params.partyKind === 1 ? 1 : 0) : prevKind;
      let nextName = sanitizePrintableText(meta.party_name || "Party", 64);
      if (params.name !== undefined) {
        const cleaned = sanitizePrintableText(params.name, 64);
        if (!cleaned) {
          return { ok: false as const, status: 400, error: "invalid_party_name" };
        }
        nextName = cleaned;
      }

      if (nextKind === 1 && prevKind === 0) {
        const otherDev = this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id != ? LIMIT 1", meta.leader_account_id)
          .toArray().length;
        const otherAcct = this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id != ? LIMIT 1", meta.leader_account_id)
          .toArray().length;
        const otherMls = this.ctx.storage.sql
          .exec("SELECT 1 FROM party_mls_members WHERE account_id != ? LIMIT 1", meta.leader_account_id)
          .toArray().length;
        if (otherDev > 0 || otherAcct > 0 || otherMls > 0) {
          return { ok: false as const, status: 409, error: "multi_has_other_members" };
        }
        // P1-3: Revoke all outstanding invites (regular + MLS) and delete unconsumed KeyPackages when locking down to solo!
        this.ctx.storage.sql.exec(
          "UPDATE party_invites SET revoked_at_ms = ? WHERE revoked_at_ms IS NULL",
          params.nowMs,
        );
        this.ctx.storage.sql.exec(
          "UPDATE party_mls_invites SET revoked_at_ms = ? WHERE revoked_at_ms IS NULL",
          params.nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM party_mls_key_packages WHERE consumed_at_ms IS NULL",
        );
      }

      let kindBroadcast: { partyEpoch: number; eventFrame: Mp2EventFrame | null } | null = null;
      if (nextKind !== prevKind) {
        this.ctx.storage.sql.exec("UPDATE party_meta SET party_name = ? WHERE id = 1", nextName);
        kindBroadcast = this.#appendAndReturnPartyKindChangeInsideTx(
          meta,
          nextKind,
          params.nowMs,
          "settings",
        );
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET party_name = ?, party_kind = ? WHERE id = 1",
          nextName,
          nextKind,
        );
      }
      return {
        ok: true as const,
        partyId: meta.party_id,
        name: nextName,
        partyKind: nextKind,
        previousPartyKind: prevKind,
        kindBroadcast,
      };
    });
    if (!tx.ok) return tx;
    if (tx.kindBroadcast) {
      this.#broadcastMp2({
        v: 2,
        t: "party_kind",
        party_kind: tx.partyKind,
        party_epoch: tx.kindBroadcast.partyEpoch,
      });
      if (tx.kindBroadcast.eventFrame) {
        this.#broadcastMp2(tx.kindBroadcast.eventFrame);
      }
    }
    return {
      ok: true,
      partyId: tx.partyId,
      name: tx.name,
      partyKind: tx.partyKind,
      previousPartyKind: tx.previousPartyKind,
    };
  }

  async leavePartyForAccount(
    callerAccountId: number,
    nowMs: number,
  ): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      const devices = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_members WHERE account_id = ?", callerAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const mlsDevices = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_mls_members WHERE account_id = ?", callerAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const allDevices = Array.from(new Set([...devices, ...mlsDevices]));
      const hadAcct =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ?", callerAccountId)
          .toArray().length > 0;
      if (allDevices.length === 0 && !hadAcct) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      this.ctx.storage.sql.exec("DELETE FROM party_account_members WHERE account_id = ?", callerAccountId);
      this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE account_id = ?", callerAccountId);
      // P0-8: Delete unconsumed KeyPackages & pending Welcomes for departing account
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_key_packages WHERE account_id = ? AND consumed_at_ms IS NULL",
        callerAccountId,
      );
      for (const devId of allDevices) {
        this.ctx.storage.sql.exec("DELETE FROM party_mls_welcomes WHERE target_device_id = ?", devId);
      }
      this.#bumpRosterRev();
      for (const ws of this.ctx.getWebSockets(`a:${callerAccountId}`)) {
        const mp2Att = this.#getMp2Attachment(ws);
        if (mp2Att?.isBrowser) closeQuietly(ws, 1000, "left_party");
      }

      for (const devId of devices) {
        this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", devId);
        this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", devId);
        this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
        this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
        this.#closeDeviceSockets(devId, 1000, "left_party");
        const nextEpoch = this.#bumpEpoch();
        this.#broadcast(
          encodePartyMemberLeft(nextEpoch, devId, callerAccountId, LEFT_REASON.LEFT),
        );
        this.#enqueueRemoveMembership(callerAccountId, devId, meta.party_id, nowMs);
      }
      for (const devId of mlsDevices) {
        if (!devices.includes(devId)) {
          this.#closeDeviceSockets(devId, 1000, "left_party");
        }
      }
      if (hadAcct) {
        this.#enqueueRemoveMembership(callerAccountId, 0, meta.party_id, nowMs);
      }

      const currentMeta = this.#getMeta();
      if (currentMeta.state === 0) {
        if (devices.length > 0) {
          const triggerDevId = devices.includes(currentMeta.leader_device_id)
            ? currentMeta.leader_device_id
            : devices[0]!;
          this.#checkEmptyAndMigrateLeader(currentMeta, triggerDevId, nowMs);
        }
        if (this.#getMeta().state === 0) {
          if (meta.e2ee_mode === 1) {
            this.#triggerMlsExclusionBarrierInsideTx({
              accountIds: [callerAccountId],
              deviceIds: allDevices,
              nowMs,
            });
          }
          this.#broadcastMp2({ v: 2, t: "presence", members: this.#buildMp2Members() });
        }
      }

      const finalEpoch = Number(
        this.ctx.storage.sql.exec("SELECT party_epoch FROM party_meta WHERE id = 1").toArray()[0]!
          .party_epoch,
      );
      return { ok: true as const, partyEpoch: finalEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true, partyEpoch: tx.partyEpoch };
  }

  async disbandPartyForLeaderAccount(
    callerAccountId: number,
    nowMs: number,
  ): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.leader_account_id !== callerAccountId) {
        return { ok: false as const, status: 403, error: "not_leader" };
      }
      const partyEpoch = this.#disbandInsideTx(0, nowMs);
      return { ok: true as const, partyEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true, partyEpoch: tx.partyEpoch };
  }

  async forceDisbandLegacyPublicRoom(
    nowMs: number,
  ): Promise<{ disbanded: boolean; partyEpoch: number | null }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { disbanded: false, partyEpoch: null };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0 || meta.org_id !== null || meta.visibility !== 1 || meta.mp2_enabled !== 1) {
        return { disbanded: false as const, partyEpoch: null };
      }
      const partyEpoch = this.#disbandInsideTx(0, nowMs);
      return { disbanded: true as const, partyEpoch };
    });

    if (!tx.disbanded) return tx;
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
    return { disbanded: true, partyEpoch: tx.partyEpoch };
  }

  // -------------------------------------------------------------------------
  // Party Invites (Leader-only; uniform 404 for non-members)
  // -------------------------------------------------------------------------

  async createInvite(params: {
    callerAccountId: number;
    callerDeviceId: number;
    targetAccountId: number | null;
    maxUses: number;
    ttlSec: number;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        partyInviteId: number;
        expiresAtMs: number;
        rawSecret: Uint8Array | null;
        promotedToMulti: boolean;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const authCheck = this.ctx.storage.transactionSync(() => {
      const m = this.#getMeta();
      const gate = this.#requireMemberAndLeader(m, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      return { ok: true as const, partyId: m.party_id };
    });
    if (!authCheck.ok) return authCheck;

    const promo = await this.#autoPromoteSoloIfNeeded(params.callerAccountId, params.nowMs);
    if (!promo.ok) return promo;

    let rawSecret: Uint8Array | null = null;
    let secretHash: Uint8Array | null = null;
    if (params.targetAccountId === null) {
      rawSecret = new Uint8Array(32);
      crypto.getRandomValues(rawSecret);
      secretHash = await hashPartyInviteSecret(authCheck.partyId, rawSecret);
    }

    const ttlMs = Math.min(Math.max(Math.trunc(params.ttlSec), 60), 24 * 60 * 60) * 1000;
    const expiresAtMs = params.nowMs + ttlMs;
    const maxUses =
      params.targetAccountId !== null ? 1 : Math.min(Math.max(Math.trunc(params.maxUses), 1), 12);

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;

      if (params.targetAccountId !== null) {
        const banned =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.targetAccountId)
            .toArray().length > 0;
        if (banned) {
          return { ok: false as const, status: 409, error: "target_banned" };
        }
      }

      this.ctx.storage.sql.exec(
        "DELETE FROM party_invites WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL OR use_count >= max_uses",
        params.nowMs,
      );
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_invites").toArray()[0]!.c,
      );
      if (cnt >= MAX_PARTY_INVITES) {
        return { ok: false as const, status: 409, error: "invite_limit_reached" };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO party_invites (secret_hash, target_account_id, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
         VALUES (?, ?, ?, 0, ?, NULL, ?)`,
        secretHash,
        params.targetAccountId,
        maxUses,
        expiresAtMs,
        params.nowMs,
      );
      const id = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );
      return {
        ok: true as const,
        partyInviteId: id,
        partyId: meta.party_id,
        leaderAccountId: meta.leader_account_id,
      };
    });

    if (!tx.ok) return tx;

    if (params.targetAccountId !== null) {
      try {
        const targetStub = this.env.ACCOUNT_DO.get(
          this.env.ACCOUNT_DO.idFromName(String(params.targetAccountId)),
        );
        await targetStub.receivePartyInviteNotify({
          partyInviteId: tx.partyInviteId,
          partyId: tx.partyId,
          fromAccountId: tx.leaderAccountId,
          expiresAtMs,
          nowMs: params.nowMs,
        });
      } catch {
        // Non-fatal
      }
    }

    return {
      ok: true,
      partyInviteId: tx.partyInviteId,
      expiresAtMs,
      rawSecret,
      promotedToMulti: promo.promoted,
    };
  }

  async revokeInvite(
    callerAccountId: number,
    callerDeviceId: number,
    partyInviteId: number,
    nowMs: number,
  ): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, callerAccountId, callerDeviceId);
      if (!gate.ok) return gate;
      this.ctx.storage.sql.exec(
        "UPDATE party_invites SET revoked_at_ms = ? WHERE party_invite_id = ?",
        nowMs,
        partyInviteId,
      );
      return { ok: true as const };
    });
  }

  // -------------------------------------------------------------------------
  // Party Join, Approval, Rejection (Uniform 404 before body/endpoint validation!)
  // -------------------------------------------------------------------------

  async joinParty(params: PartyJoinParams): Promise<
    | { ok: true; status: "joined"; partyEpoch: number; visibility: number }
    | { ok: true; status: "pending_approval"; requestId: number }
    | {
        ok: false;
        status: number;
        error: string;
        relayPolicy?: number;
        pinnedRelayUrl?: string;
      }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.party_kind ?? 0) === 1 && params.accountId !== meta.leader_account_id) {
        return { ok: false as const, status: 403, error: "solo_party_self_only" };
      }
      if (meta.e2ee_mode === 1 && !isValidSafeId(params.deviceId)) {
        return { ok: false as const, status: 403, error: "e2ee_device_id_required" };
      }

      const effectiveDeviceGen =
        params.deviceGen !== undefined &&
        Number.isSafeInteger(params.deviceGen) &&
        params.deviceGen >= 1
          ? params.deviceGen
          : 1;
      if (this.#isDeviceRevokedInsideTx(params.deviceId, effectiveDeviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (banned || params.blockedByLeader) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      // Unit 4 (Tribunal C2/C3): Enforce live org policy BEFORE `existingDev` fast-path & BEFORE 400/403/409!
      if (meta.org_id !== null) {
        if (!params.orgAccessAllowed) {
          // If caller was previously a member/guest whose access was revoked, evict on the spot!
          const staleDevs = this.ctx.storage.sql
            .exec("SELECT device_id FROM party_members WHERE account_id = ?", params.accountId)
            .toArray()
            .map((r) => Number(r.device_id));
          if (staleDevs.length > 0) {
            this.ctx.storage.sql.exec("DELETE FROM party_members WHERE account_id = ?", params.accountId);
            const nextEpoch = this.#bumpEpoch();
            for (const devId of staleDevs) {
              this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
              this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
              this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, devId);
              this.#closeDeviceSockets(devId, 4403, "org_policy_evicted");
              this.#broadcast(encodePartyMemberLeft(nextEpoch, devId, params.accountId, LEFT_REASON.KICKED));
              this.#enqueueRemoveMembership(params.accountId, devId, meta.party_id, params.nowMs);
              const latestMeta = this.#getMeta();
              if (latestMeta.state === 0) {
                this.#checkEmptyAndMigrateLeader(latestMeta, devId, params.nowMs);
              }
            }
          }
          return { ok: false as const, status: 404, error: "not_found" };
        }
        if (params.orgRequireForceRelays && meta.relay_policy !== 1) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
        // Astra P1 fix: reject admission computed against an older org policy_version,
        // and NEVER advance room-wide party_meta.policy_version from a single-caller joinParty!
        if (params.orgPolicyVersion !== undefined && params.orgPolicyVersion < meta.policy_version) {
          return { ok: false as const, status: 409, error: "org_policy_stale" };
        }
      }

      // Already a member with this EXACT (device_id, account_id) -> rate-limited refresh + broadcast!
      const existingDev = this.ctx.storage.sql
        .exec(
          "SELECT account_id, connected, device_cwt, endpoint_blob FROM party_members WHERE device_id = ?",
          params.deviceId,
        )
        .toArray();
      if (existingDev.length > 0) {
        if (Number(existingDev[0]!.account_id) !== params.accountId) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
        if (!wasmValidateEndpoint(meta.relay_policy, meta.pinned_relay_url, params.endpoint)) {
          return { ok: false as const, status: 400, error: "invalid_endpoint_descriptor" };
        }
        if (meta.org_id !== null) {
          const epRelay = extractEndpointRelayUrlUnsafe(params.endpoint);
          if (
            !isRelayAllowedForOrg(
              meta.relay_policy,
              epRelay,
              params.orgAllowedRelays ?? [],
              this.#operatorRelayUrls(),
            )
          ) {
            return { ok: false as const, status: 400, error: "org_relay_not_allowed" };
          }
        }
        const prevEp = toUint8Array(existingDev[0]!.endpoint_blob);
        const prevCwt = toUint8Array(existingDev[0]!.device_cwt);
        const changed = !bytesEqual(prevEp, params.endpoint) || !bytesEqual(prevCwt, params.deviceCwt);
        if (changed) {
          const rate = this.#consumeEndpointRateBucket(params.deviceId, params.nowMs);
          if (!rate.allowed) {
            return { ok: false as const, status: 429, error: "rate_limited" };
          }
          this.ctx.storage.sql.exec(
            "UPDATE party_members SET device_cwt = ?, endpoint_blob = ? WHERE device_id = ? AND account_id = ?",
            params.deviceCwt,
            params.endpoint,
            params.deviceId,
            params.accountId,
          );
          this.#broadcast(
            encodePartyMemberUpdated(
              meta.party_epoch,
              params.deviceId,
              Number(existingDev[0]!.connected) === 1,
              params.deviceCwt,
              params.endpoint,
            ),
          );
        }
        return {
          ok: true as const,
          status: "joined" as const,
          partyEpoch: meta.party_epoch,
          visibility: meta.visibility,
        };
      }

      // Prune expired requests and expired reservations before auth/capacity checks
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE (reserved_until_ms IS NOT NULL AND reserved_until_ms <= ?) OR (reserved_until_ms IS NULL AND requested_at_ms <= ?)",
        params.nowMs,
        params.nowMs - JOIN_REQUEST_TTL_MS,
      );

      const reservedReq = this.ctx.storage.sql
        .exec(
          "SELECT request_id FROM party_join_requests WHERE device_id = ? AND account_id = ? AND reserved_until_ms IS NOT NULL AND reserved_until_ms > ?",
          params.deviceId,
          params.accountId,
          params.nowMs,
        )
        .toArray();
      const hasReservation = reservedReq.length > 0;

      // AUTHORIZATION FIRST (before endpoint validation!) so unauthorized callers ALWAYS get uniform 404!
      const isLeaderOwnAccount = params.accountId === meta.leader_account_id;
      let usedInviteId: number | null = null;
      let directAdmit = isLeaderOwnAccount || hasReservation;
      let requestApproval = false;

      if (!directAdmit && params.inviteSecretHash !== null) {
        const inv = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id FROM party_invites
             WHERE secret_hash = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses`,
            params.inviteSecretHash,
            params.nowMs,
          )
          .toArray();
        if (inv.length > 0) {
          usedInviteId = Number(inv[0]!.party_invite_id);
          directAdmit = true;
        }
      }

      if (!directAdmit) {
        const directInv = this.ctx.storage.sql
          .exec(
            `SELECT party_invite_id FROM party_invites
             WHERE target_account_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses
             LIMIT 1`,
            params.accountId,
            params.nowMs,
          )
          .toArray();
        if (directInv.length > 0) {
          usedInviteId = Number(directInv[0]!.party_invite_id);
          directAdmit = true;
        }
      }

      const leaderMatches =
        params.expectedLeaderAccountId === undefined ||
        params.expectedLeaderAccountId === meta.leader_account_id;
      if (!directAdmit) {
        if (meta.visibility === 1 && leaderMatches && params.isFriendOfLeader) {
          if (meta.join_mode === 1) {
            requestApproval = true;
          } else {
            // Friends-visible + invite_only (0) still allows friends to join OR requires invite?
            // Spec §8: friends-visibility is an admission channel; join_mode=1 queues approval.
            directAdmit = true;
          }
        } else {
          return { ok: false as const, status: 404, error: "not_found" };
        }
      }

      // NOW that caller is authorized to interact with this party, validate EndpointDescriptor!
      // Distinguish ForceRelays relay mismatch (post-auth 409 without burning invite use_count) from malformed descriptors!
      if (!wasmValidateEndpoint(meta.relay_policy, meta.pinned_relay_url, params.endpoint)) {
        if (meta.relay_policy === 1 && meta.pinned_relay_url.length > 0 && params.endpoint.byteLength >= 4) {
          const rlen = (params.endpoint[1]! | (params.endpoint[2]! << 8)) >>> 0;
          if (3 + rlen <= params.endpoint.byteLength && rlen > 0 && rlen <= 100) {
            const callerRelay = new TextDecoder().decode(params.endpoint.subarray(3, 3 + rlen));
            if (
              callerRelay !== meta.pinned_relay_url &&
              wasmValidateEndpoint(1, callerRelay, params.endpoint)
            ) {
              return {
                ok: false as const,
                status: 409,
                error: "relay_mismatch",
                relayPolicy: meta.relay_policy,
                pinnedRelayUrl: meta.pinned_relay_url,
              };
            }
          }
        }
        return { ok: false as const, status: 400, error: "invalid_endpoint_descriptor" };
      }

      // H2: ALWAYS enforce org/operator relay allowlist on BOTH AllowRelays and ForceRelays!
      if (meta.org_id !== null) {
        const epRelay = extractEndpointRelayUrlUnsafe(params.endpoint);
        if (
          !isRelayAllowedForOrg(
            meta.relay_policy,
            epRelay,
            params.orgAllowedRelays ?? [],
            this.#operatorRelayUrls(),
          )
        ) {
          return { ok: false as const, status: 400, error: "org_relay_not_allowed" };
        }
      }

      const acctDevCount = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_members WHERE account_id = ?", params.accountId)
          .toArray()[0]!.c,
      );
      if (acctDevCount >= MAX_DEVICES_PER_ACCOUNT) {
        return { ok: false as const, status: 409, error: "account_device_party_limit" };
      }

      if (requestApproval) {
        const existingReq = this.ctx.storage.sql
          .exec(
            "SELECT request_id, reserved_until_ms FROM party_join_requests WHERE account_id = ?",
            params.accountId,
          )
          .toArray();
        if (existingReq.length > 0) {
          const r = existingReq[0]!;
          if (r.reserved_until_ms !== null && Number(r.reserved_until_ms) > params.nowMs) {
            // Do NOT overwrite an existing live approved reservation!
            return {
              ok: true as const,
              status: "pending_approval" as const,
              requestId: Number(r.request_id),
            };
          }
          this.ctx.storage.sql.exec(
            "DELETE FROM party_join_requests WHERE request_id = ?",
            r.request_id,
          );
        }
        const reqCnt = Number(
          this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_join_requests").toArray()[0]!.c,
        );
        if (reqCnt >= MAX_JOIN_REQUESTS) {
          return { ok: false as const, status: 429, error: "join_requests_full" };
        }
        this.ctx.storage.sql.exec(
          `INSERT INTO party_join_requests (account_id, device_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob, requested_at_ms, reserved_until_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
          params.accountId,
          params.deviceId,
          params.rootPubkey,
          params.devicePubkey,
          params.deviceCwt,
          params.endpoint,
          params.nowMs,
        );
        this.#bumpRosterRev();
        const requestId = Number(
          this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
        );
        this.#broadcast(
          encodePartyJoinRequestEvent(
            requestId,
            params.accountId,
            params.deviceId,
            params.rootPubkey,
            params.devicePubkey,
          ),
          meta.leader_device_id,
        );
        return { ok: true as const, status: "pending_approval" as const, requestId };
      }

      // Capacity check: members + active reservations (excluding caller's own account reservations) < max_members
      const memberCount = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_members").toArray()[0]!.c,
      );
      const otherReservations = Number(
        this.ctx.storage.sql
          .exec(
            "SELECT COUNT(*) AS c FROM party_join_requests WHERE reserved_until_ms IS NOT NULL AND reserved_until_ms > ? AND account_id != ?",
            params.nowMs,
            params.accountId,
          )
          .toArray()[0]!.c,
      );
      if (memberCount + otherReservations >= meta.max_members) {
        return { ok: false as const, status: 409, error: "party_full" };
      }

      if (usedInviteId !== null) {
        this.ctx.storage.sql.exec(
          "UPDATE party_invites SET use_count = use_count + 1 WHERE party_invite_id = ?",
          usedInviteId,
        );
      }

      // Purge ALL pending requests/reservations for this account on admission (zero double-counting!)
      const staleReqs = this.ctx.storage.sql
        .exec("SELECT request_id FROM party_join_requests WHERE account_id = ?", params.accountId)
        .toArray();
      for (const sr of staleReqs) {
        this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, Number(sr.request_id));
      }
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE account_id = ?",
        params.accountId,
      );

      const joinedSeq = meta.next_joined_seq;
      const nextEpoch = this.#bumpEpoch();
      // Gate #2 GLM M2: clear empty_since_ms & cancel EMPTY_DISBAND so joiner gets full 20s connect window!
      this.ctx.storage.sql.exec(
        "UPDATE party_meta SET next_joined_seq = next_joined_seq + 1, empty_since_ms = NULL WHERE id = 1",
      );
      this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);

      const isOrgMemberFlag = meta.org_id === null || params.orgIsMember ? 1 : 0;
      const guestExp = meta.org_id !== null ? (params.orgGuestExpiresAtMs ?? null) : null;
      this.ctx.storage.sql.exec(
        `INSERT INTO party_members (
           device_id, account_id, root_pubkey, device_pubkey, device_cwt, endpoint_blob,
           joined_seq, connected, active_session_id, connect_deadline_ms, disconnected_at_ms, last_pong_ms,
           is_org_member, guest_expires_at_ms, device_gen
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, NULL, ?, ?, ?, ?)`,
        params.deviceId,
        params.accountId,
        params.rootPubkey,
        params.devicePubkey,
        params.deviceCwt,
        params.endpoint,
        joinedSeq,
        meta.mp2_enabled === 1 ? null : params.nowMs + CONNECT_DEADLINE_MS,
        params.nowMs,
        isOrgMemberFlag,
        guestExp,
        effectiveDeviceGen,
      );
      this.#bumpRosterRev();
      if (meta.mp2_enabled === 0) {
        this.#scheduleTimer(
          TIMER_KIND.CONNECT_DEADLINE,
          params.deviceId,
          params.nowMs + CONNECT_DEADLINE_MS,
        );
      }
      if (guestExp !== null) {
        this.#scheduleTimer(TIMER_KIND.GUEST_EXPIRY, params.deviceId, guestExp);
      }

      this.#broadcast(
        encodePartyMemberJoined(nextEpoch, {
          deviceId: params.deviceId,
          accountId: params.accountId,
          rootPubkey: params.rootPubkey,
          devicePubkey: params.devicePubkey,
          deviceCwt: params.deviceCwt,
          endpointBlob: params.endpoint,
          joinedSeq,
          connected: false,
        }),
      );

      return {
        ok: true as const,
        status: "joined" as const,
        partyEpoch: nextEpoch,
        visibility: meta.visibility,
      };
    });

    if (tx.ok && tx.status === "joined") {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async approveJoinRequest(params: {
    callerAccountId: number;
    callerDeviceId: number;
    requestId: number;
    expectedPartyEpoch: number;
    expectedAccountId: number;
    expectedDeviceId: number;
    expectedDevicePubkeySha256: Uint8Array;
    nowMs: number;
  }): Promise<
    | { ok: true; reservedUntilMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    // Gate #2 H1: check state + member + leader + epoch BEFORE reading party_join_requests!
    const pre = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      if (meta.party_epoch !== params.expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }
      const rows = this.ctx.storage.sql
        .exec(
          "SELECT device_pubkey FROM party_join_requests WHERE request_id = ?",
          params.requestId,
        )
        .toArray();
      if (rows.length === 0) return { ok: false as const, status: 404, error: "request_not_found" };
      return { ok: true as const, pubkey: toUint8Array(rows[0]!.device_pubkey) };
    });
    if (!pre.ok) return pre;

    const actualSha = await sha256(pre.pubkey);

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      if (meta.party_epoch !== params.expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }

      // GPT #15: prune expired reservations & expired pending requests BEFORE reading target row!
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE (reserved_until_ms IS NOT NULL AND reserved_until_ms <= ?) OR (reserved_until_ms IS NULL AND requested_at_ms <= ?)",
        params.nowMs,
        params.nowMs - JOIN_REQUEST_TTL_MS,
      );

      const reqRows = this.ctx.storage.sql
        .exec(
          "SELECT account_id, device_id, device_pubkey, reserved_until_ms FROM party_join_requests WHERE request_id = ?",
          params.requestId,
        )
        .toArray();
      if (reqRows.length === 0) return { ok: false as const, status: 404, error: "request_not_found" };
      const req = reqRows[0]!;
      const reqPubkey = toUint8Array(req.device_pubkey);

      if (
        Number(req.account_id) !== params.expectedAccountId ||
        Number(req.device_id) !== params.expectedDeviceId ||
        !bytesEqual(reqPubkey, pre.pubkey) ||
        !bytesEqual(actualSha, params.expectedDevicePubkeySha256)
      ) {
        return { ok: false as const, status: 409, error: "approval_pin_mismatch" };
      }

      // Idempotent if already reserved (do not extend live reservation indefinitely)
      if (req.reserved_until_ms !== null && Number(req.reserved_until_ms) > params.nowMs) {
        return { ok: true as const, reservedUntilMs: Number(req.reserved_until_ms) };
      }

      const memberCount = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_members").toArray()[0]!.c,
      );
      const activeRes = Number(
        this.ctx.storage.sql
          .exec(
            "SELECT COUNT(*) AS c FROM party_join_requests WHERE reserved_until_ms IS NOT NULL AND reserved_until_ms > ? AND request_id != ?",
            params.nowMs,
            params.requestId,
          )
          .toArray()[0]!.c,
      );
      if (memberCount + activeRes >= meta.max_members) {
        return { ok: false as const, status: 409, error: "party_full" };
      }

      const reservedUntilMs = params.nowMs + RESERVATION_TTL_MS;
      this.ctx.storage.sql.exec(
        "UPDATE party_join_requests SET reserved_until_ms = ? WHERE request_id = ?",
        reservedUntilMs,
        params.requestId,
      );
      this.#scheduleTimer(TIMER_KIND.RESERVATION_EXPIRY, params.requestId, reservedUntilMs);
      return { ok: true as const, reservedUntilMs };
    });

    if (tx.ok) {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async rejectJoinRequest(
    callerAccountId: number,
    callerDeviceId: number,
    requestId: number,
    expectedPartyEpoch: number | null,
  ): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, callerAccountId, callerDeviceId);
      if (!gate.ok) return gate;
      if (expectedPartyEpoch !== null && meta.party_epoch !== expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }
      this.ctx.storage.sql.exec("DELETE FROM party_join_requests WHERE request_id = ?", requestId);
      this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, requestId);
      return { ok: true as const };
    });
    if (res.ok) await this.#recomputeNextAlarm();
    return res;
  }

  async listJoinRequests(
    callerAccountId: number,
    callerDeviceId: number,
    cursor: number,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        requests: Array<{
          request_id: number;
          account_id: number;
          device_id: number;
          root_pubkey: Uint8Array;
          device_pubkey: Uint8Array;
          requested_at_ms: number;
          reserved_until_ms: number | null;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, callerAccountId, callerDeviceId);
      if (!gate.ok) return gate;
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE (reserved_until_ms IS NOT NULL AND reserved_until_ms <= ?) OR (reserved_until_ms IS NULL AND requested_at_ms <= ?)",
        nowMs,
        nowMs - JOIN_REQUEST_TTL_MS,
      );
      const requests = this.ctx.storage.sql
        .exec(
          `SELECT request_id, account_id, device_id, root_pubkey, device_pubkey, requested_at_ms, reserved_until_ms
           FROM party_join_requests WHERE request_id > ? ORDER BY request_id ASC LIMIT 32`,
          cursor,
        )
        .toArray()
        .map((r) => ({
          request_id: Number(r.request_id),
          account_id: Number(r.account_id),
          device_id: Number(r.device_id),
          root_pubkey: toUint8Array(r.root_pubkey),
          device_pubkey: toUint8Array(r.device_pubkey),
          requested_at_ms: Number(r.requested_at_ms),
          reserved_until_ms: r.reserved_until_ms === null ? null : Number(r.reserved_until_ms),
        }));
      return { ok: true as const, requests };
    });
  }

  // -------------------------------------------------------------------------
  // Kick+Ban, Promote, Leave, Disband, Revocation Eviction
  // -------------------------------------------------------------------------

  async kickMember(params: {
    callerAccountId: number;
    callerDeviceId: number;
    targetAccountId: number;
    expectedPartyEpoch: number;
    nowMs: number;
  }): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      if (meta.party_epoch !== params.expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }
      if (params.targetAccountId === meta.leader_account_id) {
        return { ok: false as const, status: 400, error: "cannot_kick_self" };
      }

      const targets = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_members WHERE account_id = ?", params.targetAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const reqs = this.ctx.storage.sql
        .exec("SELECT request_id FROM party_join_requests WHERE account_id = ?", params.targetAccountId)
        .toArray()
        .map((r) => Number(r.request_id));
      const hadAcct =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ?", params.targetAccountId)
          .toArray().length > 0;

      // Gate #2 M3 / GLM L5: reject kicking arbitrary non-members (prevents unbounded party_bans growth)!
      if (targets.length === 0 && reqs.length === 0 && !hadAcct) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      const alreadyBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.targetAccountId)
          .toArray().length > 0;
      if (!alreadyBanned) {
        const banCnt = Number(
          this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_bans").toArray()[0]!.c,
        );
        if (banCnt >= MAX_PARTY_BANS) {
          return { ok: false as const, status: 409, error: "ban_limit_reached" };
        }
        this.ctx.storage.sql.exec(
          "INSERT INTO party_bans (account_id, banned_at_ms) VALUES (?, ?)",
          params.targetAccountId,
          params.nowMs,
        );
      }

      for (const rid of reqs) {
        this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, rid);
      }
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE account_id = ?",
        params.targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_members WHERE account_id = ?",
        params.targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_account_members WHERE account_id = ?",
        params.targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_ws_tickets WHERE account_id = ?",
        params.targetAccountId,
      );
      this.#bumpRosterRev();

      const nextEpoch = this.#bumpEpoch();
      for (const devId of targets) {
        this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", devId);
        this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
        this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
        this.#closeDeviceSockets(devId, 4403, "kicked");
        this.#broadcast(
          encodePartyMemberLeft(nextEpoch, devId, params.targetAccountId, LEFT_REASON.KICKED),
        );
        this.#enqueueRemoveMembership(params.targetAccountId, devId, meta.party_id, params.nowMs);
      }
      if (hadAcct) {
        this.#enqueueRemoveMembership(params.targetAccountId, 0, meta.party_id, params.nowMs);
      }
      for (const ws of this.ctx.getWebSockets(`a:${params.targetAccountId}`)) {
        closeQuietly(ws, 4403, "kicked");
      }
      if (meta.e2ee_mode === 1) {
        this.ctx.storage.sql.exec(
          "DELETE FROM party_mls_key_packages WHERE account_id = ? AND consumed_at_ms IS NULL",
          params.targetAccountId,
        );
        for (const devId of targets) {
          this.ctx.storage.sql.exec("DELETE FROM party_mls_welcomes WHERE target_device_id = ?", devId);
        }
        this.#triggerMlsExclusionBarrierInsideTx({
          accountIds: [params.targetAccountId],
          deviceIds: targets,
          nowMs: params.nowMs,
        });
      }

      // Gate #2 C2: check empty-party timer if last connected member was kicked!
      this.#checkEmptyAndMigrateLeader(this.#getMeta(), null, params.nowMs);
      const finalEpoch = Number(
        this.ctx.storage.sql.exec("SELECT party_epoch FROM party_meta WHERE id = 1").toArray()[0]!
          .party_epoch,
      );
      return { ok: true as const, partyEpoch: finalEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(params.nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true, partyEpoch: tx.partyEpoch };
  }

  async promoteMember(params: {
    callerAccountId: number;
    callerDeviceId: number;
    targetDeviceId: number;
    expectedPartyEpoch: number;
    nowMs: number;
  }): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      if (meta.party_epoch !== params.expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }
      if (params.targetDeviceId === params.callerDeviceId) {
        return { ok: false as const, status: 400, error: "cannot_promote_self" };
      }
      const target = this.ctx.storage.sql
        .exec(
          "SELECT account_id, connected, is_org_member FROM party_members WHERE device_id = ?",
          params.targetDeviceId,
        )
        .toArray();
      if (target.length === 0 || Number(target[0]!.connected) !== 1) {
        return { ok: false as const, status: 409, error: "target_not_connected" };
      }
      if (meta.org_id !== null && Number(target[0]!.is_org_member) !== 1) {
        return { ok: false as const, status: 403, error: "guest_cannot_lead_org_party" };
      }
      const newLeaderAcct = Number(target[0]!.account_id);
      const nextEpoch = this.#bumpEpoch();
      this.ctx.storage.sql.exec(
        "UPDATE party_meta SET leader_account_id = ?, leader_device_id = ?, leader_suspect_since_ms = NULL WHERE id = 1",
        newLeaderAcct,
        params.targetDeviceId,
      );
      this.#cancelTimer(TIMER_KIND.LEADER_GRACE, params.callerDeviceId);
      this.#broadcast(encodePartyLeaderChanged(nextEpoch, newLeaderAcct, params.targetDeviceId, 0));
      if (newLeaderAcct !== meta.leader_account_id) {
        this.#enqueueD1LeaderSync(meta.party_id, newLeaderAcct, params.nowMs);
      }
      return { ok: true as const, partyEpoch: nextEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(params.nowMs);
    await this.#recomputeNextAlarm();
    return tx;
  }

  async leaveParty(
    callerAccountId: number,
    callerDeviceId: number,
    nowMs: number,
  ): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      const existing = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_members WHERE device_id = ?", callerDeviceId)
        .toArray();
      if (existing.length === 0 || Number(existing[0]!.account_id) !== callerAccountId) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", callerDeviceId);
      this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", callerDeviceId);
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_key_packages WHERE device_id = ? AND consumed_at_ms IS NULL",
        callerDeviceId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_welcomes WHERE target_device_id = ?",
        callerDeviceId,
      );
      this.#bumpRosterRev();
      this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, callerDeviceId);
      this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, callerDeviceId);
      this.#closeDeviceSockets(callerDeviceId, 1000, "left_party");

      const nextEpoch = this.#bumpEpoch();
      this.#broadcast(
        encodePartyMemberLeft(nextEpoch, callerDeviceId, callerAccountId, LEFT_REASON.LEFT),
      );
      this.#enqueueRemoveMembership(callerAccountId, callerDeviceId, meta.party_id, nowMs);
      this.#checkEmptyAndMigrateLeader(meta, callerDeviceId, nowMs);
      if (meta.e2ee_mode === 1 && this.#getMeta().state === 0) {
        this.#triggerMlsExclusionBarrierInsideTx({
          accountIds: [],
          deviceIds: [callerDeviceId],
          nowMs,
        });
      }

      const finalEpoch = Number(
        this.ctx.storage.sql.exec("SELECT party_epoch FROM party_meta WHERE id = 1").toArray()[0]!
          .party_epoch,
      );
      return { ok: true as const, partyEpoch: finalEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true, partyEpoch: tx.partyEpoch };
  }

  async disbandParty(params: {
    callerAccountId: number;
    callerDeviceId: number;
    expectedPartyEpoch: number;
    nowMs: number;
  }): Promise<{ ok: true; partyEpoch: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      const gate = this.#requireMemberAndLeader(meta, params.callerAccountId, params.callerDeviceId);
      if (!gate.ok) return gate;
      if (meta.party_epoch !== params.expectedPartyEpoch) {
        return { ok: false as const, status: 409, error: "epoch_mismatch" };
      }
      const partyEpoch = this.#disbandInsideTx(0, params.nowMs);
      return { ok: true as const, partyEpoch };
    });

    if (!tx.ok) return tx;
    await this.#drainOutboxNow(params.nowMs);
    await this.#recomputeNextAlarm();
    return { ok: true, partyEpoch: tx.partyEpoch };
  }

  /**
   * Temporary credential expiry eviction (Astra P1 fix): evicts an active device whose CWT expired
   * WITHOUT persisting a permanent `party_revoked_device_gens` ban, so renewing the CWT with the
   * same `device_gen` works cleanly!
   */
  async evictExpiredDevice(deviceId: number, nowMs: number): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;
    if (!isValidSafeId(deviceId)) return;

    this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return;

      const reqs = this.ctx.storage.sql
        .exec("SELECT request_id FROM party_join_requests WHERE device_id = ?", deviceId)
        .toArray();
      for (const r of reqs) {
        this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, Number(r.request_id));
      }
      if (reqs.length > 0) {
        this.ctx.storage.sql.exec("DELETE FROM party_join_requests WHERE device_id = ?", deviceId);
        this.#bumpRosterRev();
      }
      this.#closeDeviceSockets(deviceId, 4401, "cwt_expired");

      const row = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_members WHERE device_id = ?", deviceId)
        .toArray();
      if (row.length === 0) return;
      const accountId = Number(row[0]!.account_id);

      this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", deviceId);
      this.#bumpRosterRev();
      this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, deviceId);
      this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, deviceId);
      this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, deviceId);

      const remainingSiblingDevices = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_members WHERE account_id = ?", accountId)
          .toArray()[0]!.c,
      );
      if (remainingSiblingDevices === 0) {
        this.ctx.storage.sql.exec(
          "DELETE FROM party_account_members WHERE account_id = ? AND browser_admitted = 0",
          accountId,
        );
      }

      const nextEpoch = this.#bumpEpoch();
      this.#broadcast(
        encodePartyMemberLeft(nextEpoch, deviceId, accountId, LEFT_REASON.KICKED),
      );
      this.#enqueueRemoveMembership(accountId, deviceId, meta.party_id, nowMs);
      this.#checkEmptyAndMigrateLeader(meta, deviceId, nowMs);
      if (this.#getMeta().state === 0 && meta.mp2_enabled === 1) {
        this.#broadcastMp2({ v: 2, t: "presence", members: this.#buildMp2Members() });
      }
    });
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
  }

  async evictRevokedDevice(deviceId: number, generation: number, nowMs: number): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;
    if (!isValidSafeId(deviceId)) return;

    const effectiveGen =
      Number.isSafeInteger(generation) && generation >= 1 ? generation : 1;

    this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return;

      // Section 6 / Astra H4: ALWAYS persist max_revoked_gen fence even when deviceId is NOT
      // currently in party_members so a late join or WS upgrade can never revive it!
      this.ctx.storage.sql.exec(
        `INSERT INTO party_revoked_device_gens (device_id, max_revoked_gen, revoked_at_ms)
         VALUES (?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           max_revoked_gen = MAX(party_revoked_device_gens.max_revoked_gen, excluded.max_revoked_gen),
           revoked_at_ms = MAX(party_revoked_device_gens.revoked_at_ms, excluded.revoked_at_ms)`,
        deviceId,
        effectiveGen,
        nowMs,
      );

      const reqs = this.ctx.storage.sql
        .exec("SELECT request_id FROM party_join_requests WHERE device_id = ?", deviceId)
        .toArray();
      for (const r of reqs) {
        this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, Number(r.request_id));
      }
      this.ctx.storage.sql.exec("DELETE FROM party_join_requests WHERE device_id = ?", deviceId);
      this.#closeDeviceSockets(deviceId, 4401, "device_revoked");

      const row = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_members WHERE device_id = ?", deviceId)
        .toArray();
      if (row.length === 0) {
        if (meta.e2ee_mode === 1) {
          this.#triggerMlsExclusionBarrierInsideTx({
            accountIds: [],
            deviceIds: [deviceId],
            nowMs,
          });
        }
        return;
      }
      const accountId = Number(row[0]!.account_id);

      // Strictly device-scoped eviction: delete ONLY this deviceId from party_members,
      // preserving authorized sibling devices of the same account AND preserving
      // party_account_members whenever sibling devices or browser_admitted = 1 remain!
      this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", deviceId);
      this.#bumpRosterRev();
      this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, deviceId);
      this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, deviceId);
      this.#cancelTimer(TIMER_KIND.GUEST_EXPIRY, deviceId);

      const remainingSiblingDevices = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_members WHERE account_id = ?", accountId)
          .toArray()[0]!.c,
      );
      if (remainingSiblingDevices === 0) {
        // Only remove party_account_members if no sibling device remains AND not browser-admitted
        this.ctx.storage.sql.exec(
          "DELETE FROM party_account_members WHERE account_id = ? AND browser_admitted = 0",
          accountId,
        );
      }

      const nextEpoch = this.#bumpEpoch();
      this.#broadcast(
        encodePartyMemberLeft(nextEpoch, deviceId, accountId, LEFT_REASON.DEVICE_REVOKED),
      );
      // Gate #2 H5 / GLM M4: ALWAYS enqueue AccountDO membership cleanup on revocation eviction!
      this.#enqueueRemoveMembership(accountId, deviceId, meta.party_id, nowMs);
      if (meta.e2ee_mode === 1) {
        this.#triggerMlsExclusionBarrierInsideTx({
          accountIds: [],
          deviceIds: [deviceId],
          nowMs,
        });
      }
      this.#checkEmptyAndMigrateLeader(meta, deviceId, nowMs);
      if (this.#getMeta().state === 0 && meta.mp2_enabled === 1) {
        this.#broadcastMp2({ v: 2, t: "presence", members: this.#buildMp2Members() });
      }
    });
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
  }

  /** GPT #4: If leader blocks an account, immediately evict & ban them from the party and close their WS! */
  async evictBlockedAccount(
    leaderAccountId: number,
    blockedAccountId: number,
    nowMs: number,
  ): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;

    this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0 || meta.leader_account_id !== leaderAccountId) return;
      if (blockedAccountId === leaderAccountId) return;

      const targets = this.ctx.storage.sql
        .exec("SELECT device_id FROM party_members WHERE account_id = ?", blockedAccountId)
        .toArray()
        .map((r) => Number(r.device_id));
      const reqs = this.ctx.storage.sql
        .exec("SELECT request_id FROM party_join_requests WHERE account_id = ?", blockedAccountId)
        .toArray()
        .map((r) => Number(r.request_id));

      for (const rid of reqs) {
        this.#cancelTimer(TIMER_KIND.RESERVATION_EXPIRY, rid);
      }
      this.ctx.storage.sql.exec(
        "DELETE FROM party_join_requests WHERE account_id = ?",
        blockedAccountId,
      );
      this.ctx.storage.sql.exec(
        "UPDATE party_invites SET revoked_at_ms = ? WHERE target_account_id = ? AND revoked_at_ms IS NULL",
        nowMs,
        blockedAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_ws_tickets WHERE account_id = ?",
        blockedAccountId,
      );
      const hadAcct =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ?", blockedAccountId)
          .toArray().length > 0;
      if (targets.length === 0 && !hadAcct) return;

      const alreadyBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", blockedAccountId)
          .toArray().length > 0;
      if (!alreadyBanned) {
        const banCnt = Number(
          this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_bans").toArray()[0]!.c,
        );
        if (banCnt < MAX_PARTY_BANS) {
          this.ctx.storage.sql.exec(
            "INSERT INTO party_bans (account_id, banned_at_ms) VALUES (?, ?)",
            blockedAccountId,
            nowMs,
          );
        }
      }

      this.ctx.storage.sql.exec(
        "DELETE FROM party_members WHERE account_id = ?",
        blockedAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM party_account_members WHERE account_id = ?",
        blockedAccountId,
      );
      this.#bumpRosterRev();
      const nextEpoch = this.#bumpEpoch();
      for (const devId of targets) {
        this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", devId);
        this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, devId);
        this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, devId);
        this.#closeDeviceSockets(devId, 4403, "blocked");
        this.#broadcast(
          encodePartyMemberLeft(nextEpoch, devId, blockedAccountId, LEFT_REASON.KICKED),
        );
        this.#enqueueRemoveMembership(blockedAccountId, devId, meta.party_id, nowMs);
      }
      if (hadAcct) {
        this.#enqueueRemoveMembership(blockedAccountId, 0, meta.party_id, nowMs);
      }
      for (const ws of this.ctx.getWebSockets(`a:${blockedAccountId}`)) {
        closeQuietly(ws, 4403, "blocked");
      }
      if (meta.e2ee_mode === 1) {
        this.#triggerMlsExclusionBarrierInsideTx({
          accountIds: [blockedAccountId],
          deviceIds: targets,
          nowMs,
        });
      }
      this.#checkEmptyAndMigrateLeader(this.#getMeta(), null, nowMs);
    });
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();
  }

  async updateMemberCwt(deviceId: number, newCwt: Uint8Array): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;

    this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return;
      const row = this.ctx.storage.sql
        .exec("SELECT connected, endpoint_blob FROM party_members WHERE device_id = ?", deviceId)
        .toArray();
      if (row.length === 0) return;
      this.ctx.storage.sql.exec(
        "UPDATE party_members SET device_cwt = ? WHERE device_id = ?",
        newCwt,
        deviceId,
      );
      this.#broadcast(
        encodePartyMemberUpdated(
          meta.party_epoch,
          deviceId,
          Number(row[0]!.connected) === 1,
          newCwt,
          toUint8Array(row[0]!.endpoint_blob),
        ),
      );
    });
  }

  // -------------------------------------------------------------------------
  // Party WebSocket (`/v1/parties/<id>/ws` — Hibernation-Safe MP1 & MP2)
  // -------------------------------------------------------------------------

  #jsonNotFound(): Response {
    return new Response(JSON.stringify({ error: "not_found" }), {
      status: 404,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  async #handleMp2BrowserTicketUpgrade(request: Request, nowMs: number): Promise<Response> {
    const ticketHashHex = (request.headers.get("x-mp-ws-ticket-hash") ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(ticketHashHex)) {
      return new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    const ticketHash = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      ticketHash[i] = parseInt(ticketHashHex.slice(i * 2, i * 2 + 2), 16);
    }

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return this.#jsonNotFound();
    if (preMeta.org_id === null && preMeta.visibility === 1 && preMeta.mp2_enabled === 1) {
      await this.forceDisbandLegacyPublicRoom(nowMs);
      return this.#jsonNotFound();
    }
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs, true);
      if (!fresh.ok) {
        return new Response(JSON.stringify({ error: fresh.reason }), {
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode === 1) {
        return { ok: false as const, status: 403, error: "e2ee_device_id_required" };
      }

      const tRows = this.ctx.storage.sql
        .exec(
          `SELECT account_id, membership_gen, portal_session_hash, expires_at_ms
           FROM party_ws_tickets WHERE ticket_hash = ?`,
          ticketHash,
        )
        .toArray();
      if (tRows.length === 0) {
        return { ok: false as const, status: 401, error: "invalid_or_used_ticket" };
      }
      // Single-use atomic consume!
      this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE ticket_hash = ?", ticketHash);

      const tRow = tRows[0]!;
      const accountId = Number(tRow.account_id);
      const ticketGen = Number(tRow.membership_gen);
      const portalSessionHash = String(tRow.portal_session_hash);
      if (Number(tRow.expires_at_ms) <= nowMs) {
        return { ok: false as const, status: 401, error: "ticket_expired" };
      }

      const banned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", accountId)
          .toArray().length > 0;
      if (banned) return { ok: false as const, status: 403, error: "banned" };

      const acctRow = this.ctx.storage.sql
        .exec(
          "SELECT handle, nick, nick_color, membership_gen, joined_event_seq FROM party_account_members WHERE account_id = ?",
          accountId,
        )
        .toArray()[0];
      if (!acctRow || Number(acctRow.membership_gen) !== ticketGen) {
        return { ok: false as const, status: 403, error: "membership_changed" };
      }

      const handle = sanitizePrintableText(String(acctRow.handle || `user_${accountId}`), 32);
      const joinedEventSeq = Number(acctRow.joined_event_seq);
      const storedNick = meta.e2ee_mode === 1 ? "" : sanitizePrintableText(acctRow.nick ?? "", 32);
      let storedColor =
        meta.e2ee_mode === 1 ? "" : normalizeNickColor(acctRow.nick_color ?? "") || "";
      if (meta.e2ee_mode === 0 && !storedColor) {
        storedColor = this.#pickUnusedNickColorInsideTx(`w:${accountId}`, `w:${accountId}`);
        this.ctx.storage.sql.exec(
          "UPDATE party_account_members SET nick_color = ? WHERE account_id = ?",
          storedColor,
          accountId,
        );
      }

      // Enforce per-account (4) and per-party (48) browser socket caps with terminal 4008 eviction!
      const openWebSockets = this.ctx
        .getWebSockets("web")
        .filter((w) => w.readyState === 1);
      const acctWebSockets = openWebSockets
        .filter((w) => this.#getMp2Attachment(w)?.accountId === accountId)
        .sort(
          (a, b) =>
            (this.#getMp2Attachment(a)?.connectedAtMs ?? 0) -
            (this.#getMp2Attachment(b)?.connectedAtMs ?? 0),
        );
      if (acctWebSockets.length >= MAX_BROWSER_SOCKETS_PER_ACCOUNT) {
        const oldest = acctWebSockets[0]!;
        closeQuietly(oldest, 4008, "socket_limit_evicted");
      } else if (openWebSockets.length >= MAX_BROWSER_SOCKETS_PER_PARTY) {
        return { ok: false as const, status: 429, error: "party_browser_sockets_full" };
      }

      if (meta.mp2_enabled === 1) {
        this.ctx.setWebSocketAutoResponse(
          new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
        );
      }

      const sessionId = randomGlobalId();
      const att: Mp2WsAttachment = {
        proto: 2,
        accountId,
        deviceId: 0,
        sessionId,
        connectedAtMs: nowMs,
        handle,
        ...(storedNick ? { nick: storedNick } : {}),
        ...(storedColor ? { color: storedColor } : {}),
        client: "web",
        agentName: "",
        agentState: "idle",
        agentSummary: "",
        isGuest: false,
        isBrowser: true,
        portalSessionHash,
        membershipGen: ticketGen,
        joinedEventSeq,
      };
      this.ctx.acceptWebSocket(server, [
        "proto:mp2",
        "web",
        `a:${accountId}`,
        `ps:${portalSessionHash.slice(0, 24)}`,
      ]);
      server.serializeAttachment(att);
      this.#mp2MetaCache.set(server, att);

      const refreshedMeta = this.#getMeta();
      const { latestSeq, history } = this.#loadMp2HistoryForFloor(joinedEventSeq, refreshedMeta);
      const members = this.#buildMp2Members();
      const helloFrame = {
        v: 2,
        t: "hello",
        party_id: String(refreshedMeta.party_id),
        room_code: "",
        name: refreshedMeta.party_name || "Party",
        party_kind: Number(refreshedMeta.party_kind ?? 0) === 1 ? 1 : 0,
        topic: refreshedMeta.topic || "",
        self: {
          account_id: String(accountId),
          device_id: "0",
          handle,
          ...(storedNick ? { nick: storedNick } : {}),
          ...(storedColor ? { color: storedColor } : {}),
          client: "web",
          is_guest: false,
          is_browser: true,
        },
        latest_seq: latestSeq,
        members,
        history,
      };
      return {
        ok: true as const,
        accountId,
        partyId: refreshedMeta.party_id,
        helloFrame,
        members,
      };
    });

    if (!tx.ok) {
      return new Response(JSON.stringify({ error: tx.error }), {
        status: tx.status,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    this.#sendMp2Safe(server, tx.helloFrame);
    this.#broadcastMp2({ v: 2, t: "presence", members: tx.members }, server);
    const liveCounts = this.#computeLiveRoomCounts();
    const acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(tx.accountId)));
    await Promise.all([
      this.#syncGlobalRoomPresence(tx.partyId, 0, liveCounts.memberCount, nowMs),
      acctStub
        .setMp2RoomPresence({
          partyId: tx.partyId,
          deviceId: 0,
          visibility: 0,
          online: true,
          nowMs,
        })
        .catch(() => undefined),
    ]);
    await this.#recomputeNextAlarm();

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "mp2" },
    });
  }

  async #handleMp2Upgrade(request: Request, nowMs: number): Promise<Response> {
    if (request.headers.get("x-mp-browser") === "1") {
      return this.#handleMp2BrowserTicketUpgrade(request, nowMs);
    }
    const isGuest = request.headers.get("x-mp-guest") === "1";
    const accountId = isGuest ? 0 : Number(request.headers.get("x-mp-account-id") ?? "");
    const deviceId = Number(request.headers.get("x-mp-device-id") ?? "");
    const rawDeviceGen = request.headers.get("x-mp-device-gen");
    const reqDeviceGen = rawDeviceGen === null || rawDeviceGen === "" ? 1 : Number(rawDeviceGen);
    const reqHandle = sanitizePrintableText(request.headers.get("x-mp-handle") ?? "", 32);
    const rawReqClient = (request.headers.get("x-mp-client") ?? "").trim();
    const reqClient = rawReqClient ? sanitizeClientKind(rawReqClient) : null;
    const reqAgentName = sanitizePrintableText(request.headers.get("x-mp-agent-name") ?? "", 64);

    if (
      (!isGuest && !isValidSafeId(accountId)) ||
      !isValidSafeId(deviceId) ||
      !Number.isSafeInteger(reqDeviceGen) ||
      reqDeviceGen < 1
    ) {
      return new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return this.#jsonNotFound();

    // Wave 0 containment: anonymous browser guests are removed permanently.
    if (isGuest) {
      return this.#jsonNotFound();
    }

    // Wave 0 containment: force-disband any legacy world-public personal mp2 room on wake.
    if (preMeta.org_id === null && preMeta.visibility === 1 && preMeta.mp2_enabled === 1) {
      await this.forceDisbandLegacyPublicRoom(nowMs);
      return this.#jsonNotFound();
    }

    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs, true);
      if (!fresh.ok) {
        return new Response(JSON.stringify({ error: fresh.reason }), {
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      const orgDec = await evaluateAccountAccessToOrgParty(
        this.env.CONTROL_DB,
        preMeta.org_id,
        preMeta.group_id,
        accountId,
        nowMs,
      );
      if (!orgDec.allowed) {
        await this.enforceOrgPolicy(nowMs);
        return this.#jsonNotFound();
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      // Section 6 / Astra H4: enforce persisted device revocation fence BEFORE member lookup!
      if (this.#isDeviceRevokedInsideTx(deviceId, reqDeviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      let resolvedDeviceId = deviceId;
      let resolvedDeviceGen = reqDeviceGen;
      let resolvedHandle = reqHandle || (isGuest ? "guest" : `user_${accountId}`);
      let resolvedClient: "blackbird" | "outpost" | "web" = reqClient ?? (isGuest ? "web" : "blackbird");
      let resolvedAgentName = reqAgentName;
      let resolvedAgentState = "idle";
      let resolvedAgentSummary = "";

      if (!isGuest) {
        // Section 6 / Astra H4: strict device-scoped lookup — NEVER substitute a sibling device!
        const memberRows = this.ctx.storage.sql
          .exec(
            "SELECT device_id, account_id, device_gen, handle, nick, nick_color, client_kind, agent_name, agent_state, agent_summary FROM party_members WHERE device_id = ? AND account_id = ?",
            deviceId,
            accountId,
          )
          .toArray();
        if (memberRows.length === 0) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
        const mRow = memberRows[0]!;
        resolvedDeviceId = Number(mRow.device_id);
        resolvedDeviceGen = Math.max(reqDeviceGen, Number(mRow.device_gen ?? 1));
        if (this.#isDeviceRevokedInsideTx(resolvedDeviceId, resolvedDeviceGen)) {
          return { ok: false as const, status: 403, error: "device_revoked" };
        }
        if (meta.e2ee_mode === 1) {
          const hasMlsState =
            this.ctx.storage.sql
              .exec("SELECT 1 FROM party_mls_public_state WHERE id = 1")
              .toArray().length > 0;
          if (hasMlsState) {
            const mlsRow = this.ctx.storage.sql
              .exec(
                "SELECT device_gen FROM party_mls_members WHERE device_id = ? AND account_id = ?",
                resolvedDeviceId,
                accountId,
              )
              .toArray()[0];
            if (!mlsRow) {
              return { ok: false as const, status: 404, error: "not_found" };
            }
            if (this.#isDeviceRevokedInsideTx(resolvedDeviceId, Number(mlsRow.device_gen ?? 1))) {
              return { ok: false as const, status: 403, error: "device_revoked" };
            }
          }
        }
        if (!reqHandle && mRow.handle) resolvedHandle = String(mRow.handle);
        if (!reqClient && mRow.client_kind) resolvedClient = sanitizeClientKind(mRow.client_kind);
        let resolvedNick = "";
        let resolvedColor = "";
        if (meta.e2ee_mode === 1) {
          resolvedAgentName = "";
          resolvedAgentState = "";
          resolvedAgentSummary = "";
        } else {
          if (!reqAgentName && mRow.agent_name) resolvedAgentName = String(mRow.agent_name);
          resolvedAgentState = String(mRow.agent_state || "idle");
          resolvedAgentSummary = String(mRow.agent_summary || "");
          resolvedNick = sanitizePrintableText(mRow.nick ?? "", 32);
          resolvedColor = normalizeNickColor(mRow.nick_color ?? "") || "";
          if (!resolvedColor) {
            const devKey = resolvedClient === "web" ? `w:${accountId}` : `d:${resolvedDeviceId}`;
            resolvedColor = this.#pickUnusedNickColorInsideTx(devKey, devKey);
          }
        }

        const sessionId = randomGlobalId();
        this.ctx.storage.sql.exec(
          `UPDATE party_members
           SET connected = 1, active_session_id = ?, connect_deadline_ms = NULL, disconnected_at_ms = NULL,
               last_pong_ms = ?, handle = ?, nick_color = ?, client_kind = ?, agent_name = ?, agent_state = ?, agent_summary = ?,
               device_gen = MAX(device_gen, ?)
           WHERE device_id = ?`,
          sessionId,
          nowMs,
          resolvedHandle,
          resolvedColor,
          resolvedClient,
          resolvedAgentName,
          resolvedAgentState,
          resolvedAgentSummary,
          resolvedDeviceGen,
          resolvedDeviceId,
        );
        this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, resolvedDeviceId);
        this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, resolvedDeviceId);
        if (meta.leader_device_id === resolvedDeviceId) {
          this.#cancelTimer(TIMER_KIND.LEADER_GRACE, resolvedDeviceId);
          this.ctx.storage.sql.exec(
            "UPDATE party_meta SET leader_suspect_since_ms = NULL WHERE id = 1",
          );
        }
        if (meta.empty_since_ms !== null) {
          this.ctx.storage.sql.exec("UPDATE party_meta SET empty_since_ms = NULL WHERE id = 1");
          this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);
        }

        // Upgrade room auto-response to MP2:PING -> MP2:PONG on persistent mp2 rooms
        if (meta.mp2_enabled === 1) {
          this.ctx.setWebSocketAutoResponse(
            new WebSocketRequestResponsePair(MP2_PING_TEXT, MP2_PONG_TEXT),
          );
        }

        const joinedEventSeq = this.#getAccountJoinedEventSeq(accountId, meta);
        const att: Mp2WsAttachment = {
          proto: 2,
          accountId,
          deviceId: resolvedDeviceId,
          deviceGen: resolvedDeviceGen,
          sessionId,
          connectedAtMs: nowMs,
          handle: resolvedHandle,
          ...(resolvedNick ? { nick: resolvedNick } : {}),
          ...(resolvedColor ? { color: resolvedColor } : {}),
          client: resolvedClient,
          agentName: resolvedAgentName,
          agentState: resolvedAgentState,
          agentSummary: resolvedAgentSummary,
          isGuest: false,
          isBrowser: false,
          joinedEventSeq,
        };
        this.ctx.acceptWebSocket(server, ["proto:mp2", `d:${resolvedDeviceId}`, `a:${accountId}`]);
        server.serializeAttachment(att);
        this.#mp2MetaCache.set(server, att);
      } else {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      const refreshedMeta = this.#getMeta();
      const memberFloor = this.#getAccountJoinedEventSeq(accountId, refreshedMeta);
      const { latestSeq, history } = this.#loadMp2HistoryForFloor(memberFloor, refreshedMeta);
      const members = this.#buildMp2Members();

      let mlsHelloFields: Record<string, unknown> = {};
      if (refreshedMeta.e2ee_mode === 1) {
        const ps = this.ctx.storage.sql
          .exec("SELECT group_id, party_ds_pubkey FROM party_mls_public_state WHERE id = 1")
          .toArray()[0];
        const dsRow =
          ps ??
          this.ctx.storage.sql
            .exec("SELECT party_ds_pubkey FROM party_mls_ds_key WHERE id = 1")
            .toArray()[0];
        mlsHelloFields = {
          e2ee_mode: 1,
          mls_ciphersuite: refreshedMeta.mls_ciphersuite,
          mls_epoch: refreshedMeta.mls_epoch,
          min_allowed_mls_epoch: refreshedMeta.min_allowed_mls_epoch,
          mls_rekey_required: refreshedMeta.mls_rekey_required === 1,
          mls_invite_epoch: refreshedMeta.mls_invite_epoch,
          ...(ps ? { group_id_b64: bytesToBase64(toUint8Array(ps.group_id)) } : {}),
          ...(dsRow ? { party_ds_pubkey_b64: bytesToBase64(toUint8Array(dsRow.party_ds_pubkey)) } : {}),
        };
      }

      const selfAtt = this.#mp2MetaCache.get(server);
      const helloFrame = {
        v: 2,
        t: "hello",
        party_id: String(refreshedMeta.party_id),
        room_code: "",
        name: refreshedMeta.party_name || "Party",
        party_kind: Number(refreshedMeta.party_kind ?? 0) === 1 ? 1 : 0,
        ...(refreshedMeta.e2ee_mode === 0 ? { topic: refreshedMeta.topic || "" } : {}),
        self: {
          account_id: String(accountId),
          device_id: String(resolvedDeviceId),
          handle: resolvedHandle,
          ...(selfAtt?.nick ? { nick: selfAtt.nick } : {}),
          ...(selfAtt?.color ? { color: selfAtt.color } : {}),
          client: resolvedClient,
          is_guest: false,
          ...(resolvedClient === "web" ? { is_browser: true } : {}),
        },
        latest_seq: latestSeq,
        members,
        history,
        ...mlsHelloFields,
      };
      return {
        ok: true as const,
        helloFrame,
        members,
        partyId: refreshedMeta.party_id,
        visibility: refreshedMeta.visibility,
        resolvedDeviceId,
      };
    });

    if (!tx.ok) {
      if (tx.status !== 404) {
        return new Response(JSON.stringify({ error: tx.error }), {
          status: tx.status,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      return this.#jsonNotFound();
    }

    this.#sendMp2Safe(server, tx.helloFrame);
    this.#broadcastMp2({ v: 2, t: "presence", members: tx.members }, server);
    const liveCounts = this.#computeLiveRoomCounts();
    await this.#syncGlobalRoomPresence(tx.partyId, liveCounts.guestCount, liveCounts.memberCount, nowMs);
    if (!isGuest && accountId > 0) {
      try {
        const acctStub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(accountId)));
        await acctStub.setMp2RoomPresence({
          partyId: tx.partyId,
          deviceId: tx.resolvedDeviceId,
          visibility: tx.visibility,
          online: true,
          nowMs,
        });
      } catch {
        // Best-effort presence update; never block WS connection
      }
    }
    await this.#recomputeNextAlarm();

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "mp2" },
    });
  }

  async #handleMp2Message(ws: WebSocket, att: Mp2WsAttachment, message: ArrayBuffer | string): Promise<void> {
    if (typeof message !== "string") {
      this.#sendMp2Safe(ws, {
        v: 2,
        t: "error",
        code: "text_required",
        message: "Room protocol v2 expects UTF-8 JSON text frames.",
      });
      return;
    }

    if (message === MP2_PING_TEXT) {
      try {
        ws.send(MP2_PONG_TEXT);
      } catch {
        closeQuietly(ws, 1011, "send_failed");
      }
      return;
    }

    const frameBytes = mp2Enc.encode(message).byteLength;
    if (frameBytes > MAX_MP2_FRAME_BYTES) {
      this.#sendMp2Safe(ws, {
        v: 2,
        t: "error",
        code: "frame_too_large",
        message: "Message frame exceeds the 48 KiB limit.",
      });
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      this.#sendMp2Safe(ws, {
        v: 2,
        t: "error",
        code: "invalid_json",
        message: "Could not parse JSON frame.",
      });
      return;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      this.#sendMp2Safe(ws, {
        v: 2,
        t: "error",
        code: "invalid_frame",
        message: "Frame must be a JSON object.",
      });
      return;
    }

    const obj = parsed as Record<string, unknown>;
    if (obj.v !== 2 || typeof obj.t !== "string") {
      this.#sendMp2Safe(ws, {
        v: 2,
        t: "error",
        code: "invalid_frame",
        message: "Frame must specify v=2 and a valid type.",
      });
      return;
    }

    const nowMs = Date.now();

    if (obj.t === "ping") {
      this.#sendMp2Safe(ws, { v: 2, t: "pong", ts_ms: nowMs });
      return;
    }

    if (obj.t === "send") {
      const preMeta = this.#getMeta();
      const isE2ee = preMeta.e2ee_mode === 1;
      const clientMsgId =
        typeof obj.client_msg_id === "string" ? sanitizePrintableText(obj.client_msg_id, 128) : "";
      const kind = obj.kind;
      const bodyEncoding = obj.body_encoding;
      const body = obj.body;
      const target =
        obj.target === undefined ? (isE2ee ? "" : "@all") : sanitizePrintableText(obj.target, 64) || "";

      if (isE2ee && (!isValidSafeId(att.deviceId) || att.isBrowser)) {
        closeQuietly(ws, 4403, "e2ee_device_id_required");
        return;
      }
      if (!clientMsgId) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "invalid_msg_id",
          message: "Message must include a non-empty client_msg_id.",
        });
        return;
      }

      if (isE2ee) {
        if (bodyEncoding !== "opaque_b64") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "e2ee_plaintext_forbidden",
            error: "e2ee_plaintext_forbidden",
            message: "E2EE rooms require body_encoding=opaque_b64.",
          });
          return;
        }
        if (kind !== "e2ee_app" && kind !== "e2ee_ephemeral") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "e2ee_invalid_kind",
            error: "e2ee_invalid_kind",
            message: "E2EE rooms require kind in (e2ee_app, e2ee_ephemeral).",
          });
          return;
        }
        if (target !== "*") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "e2ee_invalid_target",
            error: "e2ee_invalid_target",
            message: "E2EE rooms require target='*'.",
          });
          return;
        }
        if (
          (typeof obj.agent_name === "string" && obj.agent_name.trim().length > 0) ||
          (typeof obj.agent_state === "string" && obj.agent_state.trim().length > 0) ||
          (typeof obj.agent_summary === "string" && obj.agent_summary.trim().length > 0)
        ) {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "e2ee_clear_metadata_forbidden",
            error: "e2ee_clear_metadata_forbidden",
            message: "Clear agent metadata is forbidden in E2EE rooms.",
          });
          return;
        }
      } else {
        if (kind !== "chat" && kind !== "agent_card") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "invalid_kind",
            message: "Message kind must be chat or agent_card.",
          });
          return;
        }
        if (bodyEncoding !== "utf8" && bodyEncoding !== "opaque_b64") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "invalid_encoding",
            message: "body_encoding must be utf8 or opaque_b64.",
          });
          return;
        }
      }

      if (typeof body !== "string") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "invalid_body",
          message: "Message body must be a string.",
        });
        return;
      }
      // Strict <= 32768 B opaque body cap — PartyDO NEVER parses plaintext body semantics!
      if (mp2Enc.encode(body).byteLength > MAX_MP2_BODY_BYTES) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "body_too_large",
          message: "Message body exceeds the 32 KiB limit.",
        });
        return;
      }

      let e2eeWireBytes: Uint8Array | null = null;
      if (isE2ee) {
        e2eeWireBytes = base64ToBytes(body);
        if (!e2eeWireBytes || e2eeWireBytes.byteLength === 0) {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "invalid_mls_ciphertext",
            error: "invalid_mls_ciphertext",
            message: "Invalid base64 MLS ciphertext.",
          });
          return;
        }
      }

      // Section 6 pull-check backstop: when org_id !== null and > 15s since last_org_check_ms,
      // check D1 orgs.policy_version synchronously BEFORE accepting send!
      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }

      const effectiveTarget = isE2ee ? "*" : target || "@all";
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };

        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }

        // Idempotent deduplication on client_msg_id BEFORE rate-limit or highwater checks!
        const existing = this.ctx.storage.sql
          .exec(
            "SELECT seq, sender_account_id, sender_handle, body, created_at_ms FROM party_events WHERE client_msg_id = ?",
            clientMsgId,
          )
          .toArray();
        if (existing.length > 0) {
          const row = existing[0]!;
          if (Number(row.sender_account_id) === att.accountId && (!isE2ee || String(row.body) === body)) {
            return {
              status: "dedup" as const,
              seq: Number(row.seq),
              tsMs: Number(row.created_at_ms),
            };
          }
          return { status: "dup_conflict" as const };
        }

        if (meta.e2ee_mode === 1) {
          if (meta.mls_rekey_required === 1) {
            return {
              status: "mls_err" as const,
              httpStatus: 409,
              code: "mls_rekey_required",
              message: "Room requires MLS rekey before sending application frames.",
              extra: { mls_epoch: meta.mls_epoch, min_allowed_mls_epoch: meta.min_allowed_mls_epoch },
            };
          }
          const psRow = this.ctx.storage.sql
            .exec("SELECT group_id FROM party_mls_public_state WHERE id = 1")
            .toArray()[0];
          if (!psRow || !e2eeWireBytes) {
            return {
              status: "mls_err" as const,
              httpStatus: 409,
              code: "mls_not_initialized",
              message: "MLS group state is not initialized.",
              extra: {},
            };
          }
          const expectedGroupId = toUint8Array(psRow.group_id);
          const aadRes = wasmMlsDsInspectAppAad({
            mlsMessageBytes: e2eeWireBytes,
            expectedGroupId,
          });
          if (!aadRes.ok) {
            return {
              status: "mls_err" as const,
              httpStatus: 400,
              code: "invalid_mls_app_frame",
              message: `MLS frame AAD/bucket check failed (${aadRes.code}).`,
              extra: {},
            };
          }
          if (aadRes.partyId !== meta.party_id || aadRes.senderDeviceId !== att.deviceId) {
            return {
              status: "mls_err" as const,
              httpStatus: 403,
              code: "mls_aad_sender_mismatch",
              message: "MLS frame AAD party_id or sender_device_id mismatch.",
              extra: {},
            };
          }
          const isEphemeralKind = kind === "e2ee_ephemeral";
          if ((isEphemeralKind && aadRes.msgClass !== 3) || (!isEphemeralKind && aadRes.msgClass === 3)) {
            return {
              status: "mls_err" as const,
              httpStatus: 400,
              code: "mls_msg_class_mismatch",
              message: "MLS frame AAD msg_class does not match frame kind.",
              extra: {},
            };
          }
          if (aadRes.mlsEpoch < meta.min_allowed_mls_epoch || aadRes.mlsEpoch < meta.mls_epoch) {
            return {
              status: "mls_err" as const,
              httpStatus: 409,
              code: "mls_epoch_stale",
              message: "MLS frame epoch is stale; catch up and requeue.",
              extra: {
                current_epoch: meta.mls_epoch,
                min_allowed_mls_epoch: meta.min_allowed_mls_epoch,
              },
            };
          }
          if (aadRes.mlsEpoch > meta.mls_epoch) {
            return {
              status: "mls_err" as const,
              httpStatus: 400,
              code: "mls_epoch_future",
              message: "MLS frame epoch exceeds current group epoch.",
              extra: { current_epoch: meta.mls_epoch },
            };
          }

          // Strict monotonic per-device sequence highwater check (`409 device_seq_rollback` on rollback!)
          const hwRow = this.ctx.storage.sql
            .exec(
              "SELECT mls_epoch, max_device_epoch_seq FROM party_mls_device_highwater WHERE device_id = ?",
              att.deviceId,
            )
            .toArray()[0];
          if (hwRow) {
            const hwEpoch = Number(hwRow.mls_epoch);
            const hwSeq = Number(hwRow.max_device_epoch_seq);
            if (aadRes.mlsEpoch < hwEpoch || (aadRes.mlsEpoch === hwEpoch && aadRes.deviceEpochSeq <= hwSeq)) {
              return {
                status: "mls_err" as const,
                httpStatus: 409,
                code: "device_seq_rollback",
                message: "Non-monotonic device_epoch_seq detected (possible cloned device state).",
                extra: { highwater_epoch: hwEpoch, highwater_seq: hwSeq },
              };
            }
          }

          const rate = isEphemeralKind
            ? this.#consumeMlsEphemeralRateBucket(att.deviceId, nowMs)
            : this.#consumeMp2SendRateBucket(att.deviceId, nowMs);
          if (!rate.allowed) {
            return { status: "rate_limited" as const, retryMs: rate.retryMs };
          }

          this.ctx.storage.sql.exec(
            `INSERT INTO party_mls_device_highwater (device_id, mls_epoch, max_device_epoch_seq, updated_at_ms)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(device_id) DO UPDATE SET
               mls_epoch = excluded.mls_epoch,
               max_device_epoch_seq = excluded.max_device_epoch_seq,
               updated_at_ms = excluded.updated_at_ms`,
            att.deviceId,
            aadRes.mlsEpoch,
            aadRes.deviceEpochSeq,
            nowMs,
          );

          if (isEphemeralKind) {
            // Spec §7.2: ephemeral frames are NOT persisted in party_events!
            const eventFrame: Mp2EventFrame = {
              v: 2,
              t: "event",
              seq: 0,
              ts_ms: nowMs,
              client_msg_id: clientMsgId,
              sender: {
                account_id: String(att.accountId),
                device_id: String(att.deviceId),
                handle: att.handle,
                client: att.client,
                agent_name: "",
              },
              target: "*",
              kind: "e2ee_ephemeral",
              body_encoding: "opaque_b64",
              body,
            };
            return { status: "ok" as const, seq: 0, tsMs: nowMs, eventFrame };
          }
        } else {
          const rateBucketKey = att.deviceId > 0 ? att.deviceId : att.accountId;
          const rate = this.#consumeMp2SendRateBucket(rateBucketKey, nowMs);
          if (!rate.allowed) {
            return { status: "rate_limited" as const, retryMs: rate.retryMs };
          }
        }

        // Monotonic next_event_seq in party_meta (never resets even after pruning!)
        const seq = Math.max(meta.next_event_seq, 0) + 1;
        this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", seq);
        const storedAgentName = meta.e2ee_mode === 1 ? "" : att.agentName;
        const storedNick = meta.e2ee_mode === 1 ? "" : sanitizePrintableText(att.nick ?? "", 32);
        const storedColor = meta.e2ee_mode === 1 ? "" : normalizeNickColor(att.color ?? "") || "";
        this.ctx.storage.sql.exec(
          `INSERT INTO party_events (
             seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
             sender_color, sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          seq,
          clientMsgId,
          att.accountId,
          att.deviceId,
          att.handle,
          storedNick,
          storedColor,
          att.client,
          storedAgentName,
          effectiveTarget,
          kind,
          bodyEncoding,
          body,
          nowMs,
        );
        // Rolling retention cap (keeps party_events bounded to MAX_MP2_PARTY_EVENTS)
        if (seq > MAX_MP2_PARTY_EVENTS) {
          this.ctx.storage.sql.exec(
            "DELETE FROM party_events WHERE seq <= ?",
            seq - MAX_MP2_PARTY_EVENTS,
          );
        }

        const eventFrame: Mp2EventFrame = {
          v: 2,
          t: "event",
          seq,
          ts_ms: nowMs,
          client_msg_id: clientMsgId,
          sender: {
            account_id: String(att.accountId),
            device_id: String(att.deviceId),
            handle: att.handle,
            ...(storedNick ? { nick: storedNick } : {}),
            ...(storedColor ? { color: storedColor } : {}),
            client: att.client,
            agent_name: storedAgentName,
            ...(att.isBrowser || att.client === "web" ? { is_browser: true } : {}),
          },
          target: effectiveTarget,
          kind: kind as Mp2EventFrame["kind"],
          body_encoding: bodyEncoding,
          body,
        };
        return { status: "ok" as const, seq, tsMs: nowMs, eventFrame };
      });

      if (outcome.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (outcome.status === "unauthorized") {
        closeQuietly(ws, outcome.code, outcome.reason);
        return;
      }
      if (outcome.status === "mls_err") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: outcome.httpStatus,
          code: outcome.code,
          error: outcome.code,
          message: outcome.message,
          ...outcome.extra,
        });
        return;
      }
      if (outcome.status === "dup_conflict") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "duplicate_msg_id",
          message: "Message ID already used by another sender.",
        });
        return;
      }
      if (outcome.status === "rate_limited") {
        const retrySec = Math.max(1, Math.ceil(outcome.retryMs / 1000));
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: `Slow down — retrying in ${retrySec}s`,
          retry_ms: outcome.retryMs,
        });
        return;
      }
      if (outcome.status === "dedup") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "ack",
          client_msg_id: clientMsgId,
          seq: outcome.seq,
          ts_ms: outcome.tsMs,
        });
        return;
      }

      this.#sendMp2Safe(ws, {
        v: 2,
        t: "ack",
        client_msg_id: clientMsgId,
        seq: outcome.seq,
        ts_ms: outcome.tsMs,
      });
      this.#broadcastMp2(outcome.eventFrame);
      return;
    }

    if (obj.t === "resume") {
      const lastSeq = obj.last_seq;
      if (typeof lastSeq !== "number" || !Number.isSafeInteger(lastSeq) || lastSeq < 0) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "invalid_last_seq",
          message: "resume requires a non-negative integer last_seq.",
        });
        return;
      }
      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      const res = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };
        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }

        const rate = this.#consumeMp2ResumeRateBucket(att.accountId, nowMs);
        if (!rate.allowed) {
          return { status: "rate_limited" as const, retryMs: rate.retryMs };
        }

        // Clamp resume strictly to member's joined_event_seq floor!
        const floor = this.#getAccountJoinedEventSeq(att.accountId, meta);
        const effectiveLastSeq = Math.max(lastSeq, floor);
        const rawRows = this.ctx.storage.sql
          .exec(
            `SELECT seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
                    sender_color, sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
             FROM party_events
             WHERE seq > ?
             ORDER BY seq ASC
             LIMIT ?`,
            effectiveLastSeq,
            MP2_RESUME_LIMIT,
          )
          .toArray();
        const events: Mp2EventFrame[] = [];
        let totalBytes = 0;
        for (const r of rawRows) {
          const ev = this.#rowToMp2EventFrame(r);
          const evBytes = mp2Enc.encode(JSON.stringify(ev)).byteLength;
          if (totalBytes + evBytes > MAX_MP2_RESUME_BYTES && events.length > 0) break;
          totalBytes += evBytes;
          events.push(ev);
        }
        return { status: "ok" as const, events };
      });
      if (res.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (res.status === "unauthorized") {
        closeQuietly(ws, res.code, res.reason);
        return;
      }
      if (res.status === "rate_limited") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: "Too many resume requests — slow down.",
          retry_ms: res.retryMs,
        });
        return;
      }
      for (const ev of res.events) {
        if (!this.#sendMp2Safe(ws, ev)) break;
      }
      return;
    }

    if (obj.t === "status") {
      if (this.#getMeta().e2ee_mode === 1) {
        const hasClearAgent =
          (typeof obj.agent_name === "string" && obj.agent_name.trim().length > 0) ||
          (typeof obj.agent_state === "string" && obj.agent_state.trim().length > 0 && obj.agent_state.trim() !== "idle") ||
          (typeof obj.agent_summary === "string" && obj.agent_summary.trim().length > 0);
        if (hasClearAgent) {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "e2ee_clear_metadata_forbidden",
            error: "e2ee_clear_metadata_forbidden",
            message: "Clear agent status metadata is forbidden in E2EE rooms.",
          });
          return;
        }
      }
      const nextClient =
        obj.client !== undefined ? sanitizeClientKind(obj.client) : att.client;
      const nextAgentName = att.isGuest
        ? ""
        : obj.agent_name !== undefined
          ? sanitizePrintableText(obj.agent_name, 64)
          : att.agentName;
      const nextAgentState = att.isGuest
        ? "idle"
        : obj.agent_state !== undefined
          ? sanitizePrintableText(obj.agent_state, 32) || "idle"
          : att.agentState;
      const nextAgentSummary = att.isGuest
        ? ""
        : obj.agent_summary !== undefined
          ? sanitizePrintableText(obj.agent_summary, 160)
          : att.agentSummary;

      const updatedAtt: Mp2WsAttachment = {
        ...att,
        client: att.isGuest ? "web" : nextClient,
        agentName: nextAgentName,
        agentState: nextAgentState,
        agentSummary: nextAgentSummary,
      };

      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };
        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }
        const rate = this.#consumeMp2SendRateBucket(att.deviceId > 0 ? att.deviceId : att.accountId, nowMs);
        if (!rate.allowed) {
          return { status: "rate_limited" as const, retryMs: rate.retryMs };
        }
        if (!att.isBrowser && att.deviceId > 0) {
          this.ctx.storage.sql.exec(
            `UPDATE party_members
             SET client_kind = ?, agent_name = ?, agent_state = ?, agent_summary = ?, last_pong_ms = ?
             WHERE device_id = ?`,
            updatedAtt.client,
            updatedAtt.agentName,
            updatedAtt.agentState,
            updatedAtt.agentSummary,
            nowMs,
            att.deviceId,
          );
        }
        ws.serializeAttachment(updatedAtt);
        this.#mp2MetaCache.set(ws, updatedAtt);
        return { status: "ok" as const, members: this.#buildMp2Members() };
      });

      if (outcome.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (outcome.status === "unauthorized") {
        closeQuietly(ws, outcome.code, outcome.reason);
        return;
      }
      if (outcome.status === "rate_limited") {
        const retrySec = Math.max(1, Math.ceil(outcome.retryMs / 1000));
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: `Slow down — retrying in ${retrySec}s`,
          retry_ms: outcome.retryMs,
        });
        return;
      }
      this.#broadcastMp2({ v: 2, t: "presence", members: outcome.members });
      return;
    }

    if (obj.t === "nick") {
      if (this.#getMeta().e2ee_mode === 1) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "e2ee_clear_metadata_forbidden",
          error: "e2ee_clear_metadata_forbidden",
          message: "Clear nick metadata is forbidden in E2EE rooms; send inside e2ee_app.",
        });
        return;
      }
      const nextNick = typeof obj.nick === "string" ? sanitizePrintableText(obj.nick, 32) : "";
      if (!nextNick || nextNick.length > 32) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "invalid_nick",
          message: "Nick must be 1..32 printable characters.",
        });
        return;
      }
      let requestedColor: string | undefined;
      if (obj.color !== undefined) {
        const norm = normalizeNickColor(obj.color);
        if (norm === null) {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            status: 400,
            code: "invalid_color",
            message: "Color must be a palette name, #rrggbb hex, or auto.",
          });
          return;
        }
        requestedColor = norm;
      }
      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };
        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }
        const rate = this.#consumeMp2SendRateBucket(att.deviceId > 0 ? att.deviceId : att.accountId, nowMs);
        if (!rate.allowed) {
          return { status: "rate_limited" as const, retryMs: rate.retryMs };
        }
        const selfKey = att.isBrowser || att.client === "web" ? `w:${att.accountId}` : `d:${att.deviceId}`;
        let nextColor = att.color || "";
        if (requestedColor !== undefined) {
          nextColor = requestedColor || this.#pickUnusedNickColorInsideTx(selfKey, selfKey);
        } else if (!nextColor) {
          nextColor = this.#pickUnusedNickColorInsideTx(selfKey, selfKey);
        }
        const nickChanged = (att.nick || "") !== nextNick;
        const updatedAtt: Mp2WsAttachment = { ...att, nick: nextNick, color: nextColor };
        if (!att.isBrowser && att.deviceId > 0) {
          this.ctx.storage.sql.exec(
            "UPDATE party_members SET nick = ?, nick_color = ?, last_pong_ms = ? WHERE device_id = ?",
            nextNick,
            nextColor,
            nowMs,
            att.deviceId,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE party_account_members SET nick = ?, nick_color = ? WHERE account_id = ?",
            nextNick,
            nextColor,
            att.accountId,
          );
        }
        ws.serializeAttachment(updatedAtt);
        this.#mp2MetaCache.set(ws, updatedAtt);

        let eventFrame: Mp2EventFrame | null = null;
        if (nickChanged) {
          const seq = Math.max(meta.next_event_seq, 0) + 1;
          this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", seq);
          const sysBody = `* @${att.handle} is now known as ${nextNick}`;
          this.ctx.storage.sql.exec(
            `INSERT INTO party_events (
               seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
               sender_color, sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
             ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, '', '@all', 'system', 'utf8', ?, ?)`,
            seq,
            att.accountId,
            att.deviceId,
            att.handle,
            nextNick,
            nextColor,
            att.client,
            sysBody,
            nowMs,
          );
          if (seq > MAX_MP2_PARTY_EVENTS) {
            this.ctx.storage.sql.exec("DELETE FROM party_events WHERE seq <= ?", seq - MAX_MP2_PARTY_EVENTS);
          }
          eventFrame = {
            v: 2,
            t: "event",
            seq,
            ts_ms: nowMs,
            client_msg_id: "",
            sender: {
              account_id: String(att.accountId),
              device_id: String(att.deviceId),
              handle: att.handle,
              nick: nextNick,
              ...(nextColor ? { color: nextColor } : {}),
              client: att.client,
              agent_name: "",
              ...(att.isBrowser || att.client === "web" ? { is_browser: true } : {}),
            },
            target: "@all",
            kind: "system",
            body_encoding: "utf8",
            body: sysBody,
          };
        }
        return { status: "ok" as const, members: this.#buildMp2Members(), eventFrame };
      });
      if (outcome.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (outcome.status === "unauthorized") {
        closeQuietly(ws, outcome.code, outcome.reason);
        return;
      }
      if (outcome.status === "rate_limited") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: "Slow down — nick changes are rate limited.",
          retry_ms: outcome.retryMs,
        });
        return;
      }
      this.#broadcastMp2({ v: 2, t: "presence", members: outcome.members });
      if (outcome.eventFrame) {
        this.#broadcastMp2(outcome.eventFrame);
      }
      return;
    }

    if (obj.t === "color") {
      if (this.#getMeta().e2ee_mode === 1) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "e2ee_clear_metadata_forbidden",
          error: "e2ee_clear_metadata_forbidden",
          message: "Clear color metadata is forbidden in E2EE rooms; send inside e2ee_app.",
        });
        return;
      }
      const norm = normalizeNickColor(obj.color ?? "");
      if (norm === null) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "invalid_color",
          message: "Color must be a palette name, #rrggbb hex, or auto.",
        });
        return;
      }
      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };
        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }
        const rate = this.#consumeMp2SendRateBucket(att.deviceId > 0 ? att.deviceId : att.accountId, nowMs);
        if (!rate.allowed) {
          return { status: "rate_limited" as const, retryMs: rate.retryMs };
        }
        const selfKey = att.isBrowser || att.client === "web" ? `w:${att.accountId}` : `d:${att.deviceId}`;
        const nextColor = norm || this.#pickUnusedNickColorInsideTx(selfKey, selfKey);
        const updatedAtt: Mp2WsAttachment = { ...att, color: nextColor };
        if (!att.isBrowser && att.deviceId > 0) {
          this.ctx.storage.sql.exec(
            "UPDATE party_members SET nick_color = ?, last_pong_ms = ? WHERE device_id = ?",
            nextColor,
            nowMs,
            att.deviceId,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE party_account_members SET nick_color = ? WHERE account_id = ?",
            nextColor,
            att.accountId,
          );
        }
        ws.serializeAttachment(updatedAtt);
        this.#mp2MetaCache.set(ws, updatedAtt);
        return { status: "ok" as const, color: nextColor, members: this.#buildMp2Members() };
      });
      if (outcome.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (outcome.status === "unauthorized") {
        closeQuietly(ws, outcome.code, outcome.reason);
        return;
      }
      if (outcome.status === "rate_limited") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: "Slow down — color changes are rate limited.",
          retry_ms: outcome.retryMs,
        });
        return;
      }
      this.#sendMp2Safe(ws, { v: 2, t: "color_ack", color: outcome.color });
      this.#broadcastMp2({ v: 2, t: "presence", members: outcome.members });
      return;
    }

    if (obj.t === "topic") {
      if (this.#getMeta().e2ee_mode === 1) {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "e2ee_clear_metadata_forbidden",
          error: "e2ee_clear_metadata_forbidden",
          message: "Clear topic metadata is forbidden in E2EE rooms; send inside e2ee_app.",
        });
        return;
      }
      if (typeof obj.topic !== "string") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          status: 400,
          code: "invalid_topic",
          message: "Topic must be a string.",
        });
        return;
      }
      const nextTopic = sanitizePrintableText(obj.topic, 200);
      const orgFresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!orgFresh.ok) {
        if (orgFresh.reason === "org_policy_unavailable") {
          this.#sendMp2Safe(ws, {
            v: 2,
            t: "error",
            code: "org_policy_unavailable",
            message: "Organization policy could not be verified.",
          });
          return;
        }
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { status: "disbanded" as const };
        const authCheck = this.#isMp2SocketAuthorizedInsideTx(att);
        if (!authCheck.ok) {
          return { status: "unauthorized" as const, code: authCheck.code, reason: authCheck.reason };
        }
        const rate = this.#consumeMp2SendRateBucket(att.deviceId > 0 ? att.deviceId : att.accountId, nowMs);
        if (!rate.allowed) {
          return { status: "rate_limited" as const, retryMs: rate.retryMs };
        }
        this.ctx.storage.sql.exec("UPDATE party_meta SET topic = ? WHERE id = 1", nextTopic);
        const seq = Math.max(meta.next_event_seq, 0) + 1;
        this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", seq);
        const actorNick = sanitizePrintableText(att.nick ?? "", 32);
        const actorLabel = actorNick ? `${actorNick} (@${att.handle})` : `@${att.handle}`;
        const sysBody = nextTopic
          ? `* ${actorLabel} changed topic to: ${nextTopic}`
          : `* ${actorLabel} cleared the room topic`;
        this.ctx.storage.sql.exec(
          `INSERT INTO party_events (
             seq, client_msg_id, sender_account_id, sender_device_id, sender_handle, sender_nick,
             sender_client, sender_agent_name, target, kind, body_encoding, body, created_at_ms
           ) VALUES (?, NULL, ?, ?, ?, ?, ?, '', '@all', 'system', 'utf8', ?, ?)`,
          seq,
          att.accountId,
          att.deviceId,
          att.handle,
          actorNick,
          att.client,
          sysBody,
          nowMs,
        );
        if (seq > MAX_MP2_PARTY_EVENTS) {
          this.ctx.storage.sql.exec("DELETE FROM party_events WHERE seq <= ?", seq - MAX_MP2_PARTY_EVENTS);
        }
        const eventFrame: Mp2EventFrame = {
          v: 2,
          t: "event",
          seq,
          ts_ms: nowMs,
          client_msg_id: "",
          sender: {
            account_id: String(att.accountId),
            device_id: String(att.deviceId),
            handle: att.handle,
            ...(actorNick ? { nick: actorNick } : {}),
            client: att.client,
            agent_name: "",
            ...(att.isBrowser || att.client === "web" ? { is_browser: true } : {}),
          },
          target: "@all",
          kind: "system",
          body_encoding: "utf8",
          body: sysBody,
        };
        return {
          status: "ok" as const,
          topicFrame: {
            v: 2,
            t: "topic",
            topic: nextTopic,
            set_by: {
              account_id: String(att.accountId),
              device_id: String(att.deviceId),
              handle: att.handle,
              ...(actorNick ? { nick: actorNick } : {}),
            },
          },
          eventFrame,
        };
      });
      if (outcome.status === "disbanded") {
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      if (outcome.status === "unauthorized") {
        closeQuietly(ws, outcome.code, outcome.reason);
        return;
      }
      if (outcome.status === "rate_limited") {
        this.#sendMp2Safe(ws, {
          v: 2,
          t: "error",
          code: "rate_limited",
          message: "Slow down — topic changes are rate limited.",
          retry_ms: outcome.retryMs,
        });
        return;
      }
      this.#broadcastMp2(outcome.topicFrame);
      this.#broadcastMp2(outcome.eventFrame);
      return;
    }

    this.#sendMp2Safe(ws, {
      v: 2,
      t: "error",
      code: "unknown_frame_type",
      message: `Unsupported mp2 frame type: ${obj.t}`,
    });
  }

  override async fetch(request: Request): Promise<Response> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return this.#jsonNotFound();
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response(JSON.stringify({ error: "upgrade_required" }), {
        status: 426,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    const nowMs = Date.now();
    const reqProto = (request.headers.get("sec-websocket-protocol") ?? "")
      .split(",")
      .map((s) => s.trim());
    if (reqProto.includes("mp2")) {
      return this.#handleMp2Upgrade(request, nowMs);
    }

    const accountId = Number(request.headers.get("x-mp-account-id") ?? "");
    const deviceId = Number(request.headers.get("x-mp-device-id") ?? "");
    const rawDeviceGen = request.headers.get("x-mp-device-gen");
    const reqDeviceGen = rawDeviceGen === null || rawDeviceGen === "" ? 1 : Number(rawDeviceGen);
    if (
      !isValidSafeId(accountId) ||
      !isValidSafeId(deviceId) ||
      !Number.isSafeInteger(reqDeviceGen) ||
      reqDeviceGen < 1
    ) {
      return new Response(JSON.stringify({ error: "unauthorized" }), {
        status: 401,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    // Unit 4 (Tribunal C2/C3) + Section 6 pull-check backstop: Live org-policy gate inside PartyDO.fetch WS upgrade!
    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return this.#jsonNotFound();
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs, true);
      if (!fresh.ok) {
        return new Response(JSON.stringify({ error: fresh.reason }), {
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      const orgDec = await evaluateAccountAccessToOrgParty(
        this.env.CONTROL_DB,
        preMeta.org_id,
        preMeta.group_id,
        accountId,
        nowMs,
      );
      if (!orgDec.allowed) {
        await this.enforceOrgPolicy(nowMs);
        return this.#jsonNotFound();
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      if (this.#isDeviceRevokedInsideTx(deviceId, reqDeviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      const memberRows = this.ctx.storage.sql
        .exec(
          "SELECT account_id, device_gen, connected, connect_deadline_ms, disconnected_at_ms, device_cwt, endpoint_blob FROM party_members WHERE device_id = ?",
          deviceId,
        )
        .toArray();
      if (memberRows.length === 0 || Number(memberRows[0]!.account_id) !== accountId) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      const effectiveGen = Math.max(reqDeviceGen, Number(memberRows[0]!.device_gen ?? 1));
      if (this.#isDeviceRevokedInsideTx(deviceId, effectiveGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      // GPT #13: reject & evict attach if connect deadline or unpaused member grace already elapsed while alarm delayed!
      // (Disabled for persistent mp2 rooms!)
      const mRow = memberRows[0]!;
      if (meta.mp2_enabled === 0 && Number(mRow.connected) === 0) {
        const pastConnect =
          mRow.connect_deadline_ms !== null && Number(mRow.connect_deadline_ms) <= nowMs;
        const pastGrace =
          meta.empty_since_ms === null &&
          mRow.disconnected_at_ms !== null &&
          Number(mRow.disconnected_at_ms) + MEMBER_GRACE_MS <= nowMs;
        if (pastConnect || pastGrace) {
          this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", deviceId);
          this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", deviceId);
          this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, deviceId);
          this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, deviceId);
          const nextEpoch = this.#bumpEpoch();
          this.#broadcast(
            encodePartyMemberLeft(
              nextEpoch,
              deviceId,
              accountId,
              pastConnect ? LEFT_REASON.CONNECT_TIMEOUT : LEFT_REASON.DISCONNECTED_TIMEOUT,
            ),
          );
          this.#enqueueRemoveMembership(accountId, deviceId, meta.party_id, nowMs);
          this.#checkEmptyAndMigrateLeader(meta, deviceId, nowMs);
          return { ok: false as const, status: 404, evicted: true as const };
        }
      }

      const sessionId = randomGlobalId();

      // Update member state & validate PartySnapshot BEFORE accepting WebSocket (Claude L)!
      this.ctx.storage.sql.exec(
        `UPDATE party_members
         SET connected = 1, active_session_id = ?, connect_deadline_ms = NULL, disconnected_at_ms = NULL, last_pong_ms = ?
         WHERE device_id = ?`,
        sessionId,
        nowMs,
        deviceId,
      );
      this.#cancelTimer(TIMER_KIND.CONNECT_DEADLINE, deviceId);
      this.#cancelTimer(TIMER_KIND.MEMBER_GRACE, deviceId);
      if (meta.leader_device_id === deviceId) {
        this.#cancelTimer(TIMER_KIND.LEADER_GRACE, deviceId);
        this.ctx.storage.sql.exec(
          "UPDATE party_meta SET leader_suspect_since_ms = NULL WHERE id = 1",
        );
      }
      if (meta.empty_since_ms !== null) {
        this.ctx.storage.sql.exec("UPDATE party_meta SET empty_since_ms = NULL WHERE id = 1");
        this.#cancelTimer(TIMER_KIND.EMPTY_DISBAND, 0);
      }

      // Gate #2 C2 / Claude H3: if leader grace already expired while nobody was connected, migrate NOW!
      const curMeta = this.#getMeta();
      if (
        curMeta.leader_device_id !== deviceId &&
        curMeta.leader_suspect_since_ms !== null &&
        curMeta.leader_suspect_since_ms + LEADER_GRACE_MS <= nowMs
      ) {
        this.#migrateLeaderToConnectedInsideTx(curMeta, nowMs);
      }

      // Re-arm MEMBER_GRACE for any other still-disconnected peers (in case timers paused while empty!)
      const otherDisconn = this.ctx.storage.sql
        .exec("SELECT device_id, disconnected_at_ms FROM party_members WHERE connected = 0")
        .toArray();
      for (const d of otherDisconn) {
        if (d.disconnected_at_ms !== null) {
          const due = Math.max(nowMs + 1000, Number(d.disconnected_at_ms) + MEMBER_GRACE_MS);
          this.#scheduleTimerEarliest(TIMER_KIND.MEMBER_GRACE, Number(d.device_id), due);
        }
      }

      const refreshedMeta = this.#getMeta();
      const snapshot = this.#buildSnapshotFrame(refreshedMeta);

      // Snapshot validated cleanly — now close old socket & accept WebSocket!
      this.#closeDeviceSockets(deviceId, 4001, "session_replaced");
      this.ctx.acceptWebSocket(server, ["proto:mp1", `d:${deviceId}`]);
      const att: WsAttachment = {
        accountId,
        deviceId,
        sessionId,
        connectedAtMs: nowMs,
      };
      server.serializeAttachment(encodeAttachment(att));
      this.#metaCache.set(server, att);

      this.#scheduleTimerEarliest(TIMER_KIND.LIVENESS, 0, nowMs + LIVENESS_SWEEP_MS);
      this.#scheduleTimerEarliest(TIMER_KIND.REVALIDATE, 0, nowMs + REVALIDATE_INTERVAL_MS);

      const updatedFrame = encodePartyMemberUpdated(
        refreshedMeta.party_epoch,
        deviceId,
        true,
        toUint8Array(memberRows[0]!.device_cwt),
        toUint8Array(memberRows[0]!.endpoint_blob),
      );

      return { ok: true as const, partyId: refreshedMeta.party_id, sessionId, snapshot, updatedFrame };
    });

    if (!tx.ok) {
      if ("evicted" in tx && tx.evicted) {
        await this.#drainOutboxNow(nowMs);
        await this.#recomputeNextAlarm();
      }
      if (tx.status !== 404 && "error" in tx && tx.error) {
        return new Response(JSON.stringify({ error: tx.error }), {
          status: tx.status,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      return this.#jsonNotFound();
    }

    sendBinarySafe(server, encodeHelloAck(tx.sessionId, nowMs, PING_INTERVAL_MS));
    sendBinarySafe(server, tx.snapshot);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === server || !this.#getAttachment(ws)) continue;
      sendBinarySafe(ws, tx.updatedFrame);
    }
    const mp1Counts = this.#computeLiveRoomCounts();
    await this.#syncGlobalRoomPresence(tx.partyId, mp1Counts.guestCount, mp1Counts.memberCount, nowMs);
    await this.#drainOutboxNow(nowMs);
    await this.#recomputeNextAlarm();

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "mp1" },
    });
  }

  override async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) {
      closeQuietly(ws, 4404, "not_found");
      return;
    }
    const mp2Att = this.#getMp2Attachment(ws);
    if (mp2Att) {
      if (mp2Att.isGuest) {
        closeQuietly(ws, 4003, "guest_access_removed");
        return;
      }
      const curMeta = this.#getMeta();
      if (curMeta.state === 0 && curMeta.org_id === null && curMeta.visibility === 1 && curMeta.mp2_enabled === 1) {
        await this.forceDisbandLegacyPublicRoom(Date.now());
        closeQuietly(ws, 4002, "party_disbanded");
        return;
      }
      await this.#handleMp2Message(ws, mp2Att, message);
      return;
    }
    if (typeof message === "string") {
      // Keep legacy MP1:PING -> MP1:PONG working even in mixed mp1+mp2 rooms where DO auto-response is MP2:PING!
      if (message === MP1_PING_TEXT) {
        const pingAtt = this.#getAttachment(ws);
        if (pingAtt) {
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              "UPDATE party_members SET last_pong_ms = ? WHERE device_id = ? AND account_id = ?",
              Date.now(),
              pingAtt.deviceId,
              pingAtt.accountId,
            );
          });
          try {
            ws.send(MP1_PONG_TEXT);
          } catch {
            closeQuietly(ws, 1011, "send_failed");
          }
          return;
        }
      }
      closeQuietly(ws, 1002, "text_forbidden");
      return;
    }
    if (message.byteLength > MAX_MP1_FRAME_BYTES) {
      closeQuietly(ws, 1009, "frame_too_large");
      return;
    }

    const att = this.#getAttachment(ws);
    if (!att) {
      closeQuietly(ws, 1002, "missing_attachment");
      return;
    }
    const bytes = new Uint8Array(message);
    const parsed = wasmValidateMp1ClientFrame(2, bytes);
    if (!parsed.ok) {
      closeQuietly(ws, 1002, parsed.forbiddenOpcode ? "opcode_forbidden" : "malformed_frame");
      return;
    }

    const nowMs = Date.now();
    if (parsed.opcode === OP.PARTY_ENDPOINT_UPDATE) {
      const payload = bytes.subarray(16);
      // Pre-check org relay allowlist before mutating endpoint over WS!
      const preOrgMeta = this.#getMeta();
      if (preOrgMeta.state === 0 && preOrgMeta.org_id !== null) {
        const eff = await evaluateOrgEffectivePolicy(
          this.env.CONTROL_DB,
          preOrgMeta.org_id,
          preOrgMeta.group_id,
        );
        if (!eff.active) {
          await this.enforceOrgPolicy(nowMs);
          closeQuietly(ws, 4403, "org_policy_evicted");
          return;
        }
        const epRelay = extractEndpointRelayUrlUnsafe(payload);
        if (
          !isRelayAllowedForOrg(
            preOrgMeta.relay_policy,
            epRelay,
            eff.allowedRelays,
            this.#operatorRelayUrls(),
          )
        ) {
          sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 400, 0));
          return;
        }
      }
      const outcome = this.ctx.storage.transactionSync(() => {
        const meta = this.#getMeta();
        if (meta.state !== 0) return { kind: "disbanded" as const };
        // GPT #14: verify socket owns active_session_id so replaced sockets cannot mutate endpoint!
        const memberRows = this.ctx.storage.sql
          .exec(
            "SELECT device_cwt, active_session_id FROM party_members WHERE device_id = ? AND account_id = ?",
            att.deviceId,
            att.accountId,
          )
          .toArray();
        if (
          memberRows.length === 0 ||
          Number(memberRows[0]!.active_session_id) !== att.sessionId
        ) {
          return { kind: "not_member" as const };
        }

        if (!wasmValidateEndpoint(meta.relay_policy, meta.pinned_relay_url, payload)) {
          return { kind: "bad_endpoint" as const };
        }

        const rate = this.#consumeEndpointRateBucket(att.deviceId, nowMs);
        if (!rate.allowed) {
          return { kind: "rate_limited" as const, retryMs: rate.retryMs };
        }

        this.ctx.storage.sql.exec(
          "UPDATE party_members SET endpoint_blob = ?, last_pong_ms = ? WHERE device_id = ?",
          payload,
          nowMs,
          att.deviceId,
        );
        const frame = encodePartyMemberUpdated(
          meta.party_epoch,
          att.deviceId,
          true,
          toUint8Array(memberRows[0]!.device_cwt),
          payload,
        );
        return { kind: "ok" as const, frame };
      });

      if (outcome.kind === "disbanded" || outcome.kind === "not_member") {
        closeQuietly(ws, 4403, outcome.kind);
      } else if (outcome.kind === "bad_endpoint") {
        sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 400, 0));
      } else if (outcome.kind === "rate_limited") {
        sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 429, outcome.retryMs));
      } else {
        this.#broadcast(outcome.frame);
      }
      return;
    }

    sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 400, 0));
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      await this.#ensureInitialized();
      if (!this.#hasParty) return;
      const mp2Att = this.#getMp2Attachment(ws);
      if (mp2Att) {
        const nowMs = Date.now();
        let notifyOffline: { partyId: number; visibility: number } | null = null;
        let partyIdForStats = 0;
        this.ctx.storage.transactionSync(() => {
          partyIdForStats = this.#getMeta().party_id;
          if (mp2Att.isGuest || mp2Att.isBrowser) {
            if (mp2Att.isBrowser && mp2Att.accountId > 0) {
              const otherBrowserOpen = this.ctx
                .getWebSockets(`a:${mp2Att.accountId}`)
                .filter((other) => {
                  if (other === ws || other.readyState !== 1) return false;
                  const oAtt = this.#getMp2Attachment(other);
                  return Boolean(oAtt && oAtt.isBrowser);
                });
              if (otherBrowserOpen.length === 0) {
                const meta = this.#getMeta();
                notifyOffline = { partyId: meta.party_id, visibility: meta.visibility };
              }
            }
            this.#broadcastMp2(
              { v: 2, t: "presence", members: this.#buildMp2Members(ws) },
              ws,
            );
          } else {
            const otherOpen = this.ctx
              .getWebSockets(`d:${mp2Att.deviceId}`)
              .filter((other) => other !== ws && other.readyState === 1);
            if (otherOpen.length === 0) {
              const meta = this.#getMeta();
              notifyOffline = { partyId: meta.party_id, visibility: meta.visibility };
            }
            this.#markDeviceDisconnectedInsideTx(mp2Att.deviceId, mp2Att.sessionId, ws, nowMs);
          }
        });
        const remainingCounts = this.#computeLiveRoomCounts(ws);
        await this.#syncGlobalRoomPresence(
          partyIdForStats,
          remainingCounts.guestCount,
          remainingCounts.memberCount,
          nowMs,
        );
        if (notifyOffline !== null && mp2Att.accountId > 0) {
          const info = notifyOffline as { partyId: number; visibility: number };
          try {
            const acctStub = this.env.ACCOUNT_DO.get(
              this.env.ACCOUNT_DO.idFromName(String(mp2Att.accountId)),
            );
            await acctStub.setMp2RoomPresence({
              partyId: info.partyId,
              deviceId: mp2Att.deviceId,
              visibility: info.visibility,
              online: false,
              nowMs,
            });
          } catch {
            // Best-effort offline presence update
          }
        }
        await this.#recomputeNextAlarm();
        return;
      }
      const att = this.#getAttachment(ws);
      if (!att) return;
      const nowMs = Date.now();

      let mp1PartyId = 0;
      this.ctx.storage.transactionSync(() => {
        mp1PartyId = this.#getMeta().party_id;
        this.#markDeviceDisconnectedInsideTx(att.deviceId, att.sessionId, ws, nowMs);
      });
      const mp1Remaining = this.#computeLiveRoomCounts(ws);
      await this.#syncGlobalRoomPresence(
        mp1PartyId,
        mp1Remaining.guestCount,
        mp1Remaining.memberCount,
        nowMs,
      );
      await this.#recomputeNextAlarm();
    } finally {
      closeQuietly(ws, code, reason);
    }
  }

  override async webSocketError(ws: WebSocket, error: unknown): Promise<void> {
    if (isBenignTeardownError(ws, error)) return;
    await this.webSocketClose(ws, 1011, "socket_error");
  }

  // -------------------------------------------------------------------------
  // Single-Alarm Persisted Deadline Multiplexer
  // -------------------------------------------------------------------------

  override async alarm(): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return;
    const nowMs = Date.now();

    const postWork = this.ctx.storage.transactionSync(() => {
      const due = this.ctx.storage.sql
        .exec("SELECT timer_id, kind, target_id FROM timers WHERE due_ms <= ? ORDER BY due_ms ASC", nowMs)
        .toArray()
        .map((r) => ({ kind: Number(r.kind), targetId: Number(r.target_id) }));
      this.ctx.storage.sql.exec("DELETE FROM timers WHERE due_ms <= ?", nowMs);

      const meta = this.#getMeta();
      let runRevalidate = false;
      let runOutbox = false;

      if (meta.state === 1) {
        for (const t of due) {
          if (t.kind === TIMER_KIND.OUTBOX) runOutbox = true;
        }
        return {
          runOutbox,
          membersToRevalidate: [] as Array<{ accountId: number; deviceId: number }>,
        };
      }

      let shouldEmptyDisband = false;

      for (const t of due) {
        if (this.#getMeta().state === 1) break;

        if (t.kind === TIMER_KIND.OUTBOX) {
          runOutbox = true;
        } else if (t.kind === TIMER_KIND.RESERVATION_EXPIRY) {
          this.ctx.storage.sql.exec(
            "DELETE FROM party_join_requests WHERE request_id = ? AND reserved_until_ms IS NOT NULL AND reserved_until_ms <= ?",
            t.targetId,
            nowMs,
          );
        } else if (t.kind === TIMER_KIND.CONNECT_DEADLINE) {
          const curMeta = this.#getMeta();
          if (curMeta.mp2_enabled === 1) continue;
          const row = this.ctx.storage.sql
            .exec("SELECT account_id, connected FROM party_members WHERE device_id = ?", t.targetId)
            .toArray();
          if (row.length > 0 && Number(row[0]!.connected) === 0) {
            const acctId = Number(row[0]!.account_id);
            this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", t.targetId);
            this.ctx.storage.sql.exec("DELETE FROM rate_buckets WHERE bucket_id = ?", t.targetId);
            const nextEpoch = this.#bumpEpoch();
            this.#broadcast(
              encodePartyMemberLeft(nextEpoch, t.targetId, acctId, LEFT_REASON.CONNECT_TIMEOUT),
            );
            this.#enqueueRemoveMembership(acctId, t.targetId, curMeta.party_id, nowMs);
            this.#checkEmptyAndMigrateLeader(curMeta, t.targetId, nowMs);
          }
        } else if (t.kind === TIMER_KIND.MEMBER_GRACE) {
          if (this.#getMeta().mp2_enabled === 1) continue;
          const connCnt = Number(
            this.ctx.storage.sql
              .exec("SELECT COUNT(*) AS c FROM party_members WHERE connected = 1")
              .toArray()[0]!.c,
          );
          const row = this.ctx.storage.sql
            .exec(
              "SELECT account_id, connected, disconnected_at_ms FROM party_members WHERE device_id = ?",
              t.targetId,
            )
            .toArray();
          if (row.length > 0 && Number(row[0]!.connected) === 0) {
            if (connCnt === 0) {
              // Gate #2 C2 / GLM H2: pause while empty, RE-ARM timer so it is NEVER lost!
              this.#scheduleTimer(TIMER_KIND.MEMBER_GRACE, t.targetId, nowMs + LIVENESS_SWEEP_MS);
            } else {
              const acctId = Number(row[0]!.account_id);
              const curMeta = this.#getMeta();
              this.ctx.storage.sql.exec("DELETE FROM party_members WHERE device_id = ?", t.targetId);
              const nextEpoch = this.#bumpEpoch();
              this.#broadcast(
                encodePartyMemberLeft(
                  nextEpoch,
                  t.targetId,
                  acctId,
                  LEFT_REASON.DISCONNECTED_TIMEOUT,
                ),
              );
              this.#enqueueRemoveMembership(acctId, t.targetId, curMeta.party_id, nowMs);
              this.#checkEmptyAndMigrateLeader(curMeta, t.targetId, nowMs);
            }
          }
        } else if (t.kind === TIMER_KIND.LEADER_GRACE) {
          const curMeta = this.#getMeta();
          if (curMeta.leader_device_id === t.targetId && curMeta.leader_suspect_since_ms !== null) {
            const migrated = this.#migrateLeaderToConnectedInsideTx(curMeta, nowMs);
            if (!migrated) {
              // Gate #2 H3 / GLM H2: re-arm LEADER_GRACE so leadership is never frozen if someone reconnects!
              this.#scheduleTimer(TIMER_KIND.LEADER_GRACE, t.targetId, nowMs + LIVENESS_SWEEP_MS);
            }
          }
        } else if (t.kind === TIMER_KIND.LIVENESS) {
          // Gate #2 C1 / Claude H2: call #markDeviceDisconnectedInsideTx on timed-out AND vanished sockets!
          const liveDevIds = new Set<number>();
          for (const ws of this.ctx.getWebSockets()) {
            const mp2Att = this.#getMp2Attachment(ws);
            if (mp2Att) {
              if (!mp2Att.isGuest) liveDevIds.add(mp2Att.deviceId);
              continue;
            }
            const att = this.#getAttachment(ws);
            if (!att) {
              closeQuietly(ws, 1002, "missing_attachment");
              continue;
            }
            const lastAuto = this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0;
            const pongRow = this.ctx.storage.sql
              .exec("SELECT last_pong_ms FROM party_members WHERE device_id = ?", att.deviceId)
              .toArray()[0];
            const dbPong = pongRow ? Number(pongRow.last_pong_ms) : 0;
            const lastSeen = Math.max(lastAuto, att.connectedAtMs, dbPong);
            if (nowMs - lastSeen > LIVENESS_TIMEOUT_MS) {
              closeQuietly(ws, 4000, "heartbeat_timeout");
              this.#markDeviceDisconnectedInsideTx(att.deviceId, att.sessionId, ws, nowMs);
            } else {
              liveDevIds.add(att.deviceId);
            }
          }
          // Reconcile any connected=1 row whose socket vanished across isolate restart/deploy!
          const claimedConn = this.ctx.storage.sql
            .exec("SELECT device_id FROM party_members WHERE connected = 1")
            .toArray();
          for (const c of claimedConn) {
            const did = Number(c.device_id);
            if (!liveDevIds.has(did)) {
              this.#markDeviceDisconnectedInsideTx(did, null, null, nowMs);
            }
          }
          if (this.ctx.getWebSockets().length > 0 && this.#getMeta().state === 0) {
            this.#scheduleTimer(TIMER_KIND.LIVENESS, 0, nowMs + LIVENESS_SWEEP_MS);
          }
        } else if (t.kind === TIMER_KIND.EMPTY_DISBAND) {
          shouldEmptyDisband = true;
        } else if (t.kind === TIMER_KIND.REVALIDATE || t.kind === TIMER_KIND.GUEST_EXPIRY) {
          runRevalidate = true;
        } else if (t.kind === TIMER_KIND.TICKET_SWEEP) {
          this.ctx.storage.sql.exec("DELETE FROM party_ws_tickets WHERE expires_at_ms <= ?", nowMs);
        } else if (t.kind === TIMER_KIND.MLS_TENTATIVE_TIMEOUT) {
          this.#evaluateTentativeCommitInsideTx(nowMs, true);
        }
      }

      if (shouldEmptyDisband && this.#getMeta().state === 0) {
        const curMeta = this.#getMeta();
        if (curMeta.mp2_enabled === 0) {
          const connCnt = Number(
            this.ctx.storage.sql
              .exec("SELECT COUNT(*) AS c FROM party_members WHERE connected = 1")
              .toArray()[0]!.c,
          );
          if (
            connCnt === 0 &&
            curMeta.empty_since_ms !== null &&
            nowMs - curMeta.empty_since_ms >= EMPTY_DISBAND_MS
          ) {
            this.#disbandInsideTx(1, nowMs);
            runOutbox = true;
          }
        }
      }

      let membersToRevalidate: Array<{ accountId: number; deviceId: number }> = [];
      if (runRevalidate && this.#getMeta().state === 0) {
        membersToRevalidate = this.ctx.storage.sql
          .exec("SELECT account_id, device_id FROM party_members")
          .toArray()
          .map((r) => ({ accountId: Number(r.account_id), deviceId: Number(r.device_id) }));
        // Always reschedule REVALIDATE while party is active (GLM H2)!
        this.#scheduleTimer(TIMER_KIND.REVALIDATE, 0, nowMs + REVALIDATE_INTERVAL_MS);
      }

      return { runOutbox, membersToRevalidate, runOrgRevalidate: runRevalidate };
    });

    if (postWork.membersToRevalidate.length > 0) {
      await Promise.allSettled(
        postWork.membersToRevalidate.map(async (m) => {
          const stub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(m.accountId)));
          const check = await stub.isDeviceActive(m.deviceId, nowMs);
          if (!check.active) {
            // Astra P1 fix: distinguish temporary CWT expiry from permanent device revocation!
            if (check.reason === "cwt_expired") {
              await this.evictExpiredDevice(m.deviceId, nowMs);
            } else {
              await this.evictRevokedDevice(m.deviceId, check.generation, nowMs);
            }
          }
        }),
      );
    }
    // Re-enforce live org/group policy & browser/device guest expiry on every REVALIDATE / GUEST_EXPIRY alarm!
    if (
      postWork.runOrgRevalidate &&
      this.#hasParty &&
      this.#getMeta().state === 0 &&
      this.#getMeta().org_id !== null
    ) {
      await this.enforceOrgPolicy(nowMs);
    }

    // Drain any queued outbox rows (D1 disband/leader sync + AccountDO membership removals)
    await this.#drainOutboxNow(nowMs);
    if (this.#hasParty) {
      const metaAfter = this.#getMeta();
      const countsAfter = metaAfter.state === 0 ? this.#computeLiveRoomCounts() : { guestCount: 0, memberCount: 0 };
      await this.#syncGlobalRoomPresence(
        metaAfter.party_id,
        countsAfter.guestCount,
        countsAfter.memberCount,
        nowMs,
      );
    }
    await this.#recomputeNextAlarm();
  }

  // -------------------------------------------------------------------------
  // Phase 1 MLS Delivery Service (`PartyDO` `PublicGroup`, Spec v3.1 §5–§7)
  // -------------------------------------------------------------------------

  #syncMlsMembersInsideTx(members: MlsDsMember[]): void {
    this.ctx.storage.sql.exec("DELETE FROM party_mls_members");
    for (const m of members) {
      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_members (
           device_id, account_id, leaf_index, device_gen, client_class,
           agent_capable, custody_mode, mls_sig_pubkey
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        m.deviceId,
        m.accountId,
        m.leafIndex,
        m.deviceGen,
        m.clientClass,
        m.agentCapable ? 1 : 0,
        m.custodyMode,
        m.mlsSigPubkey,
      );
    }
  }

  #getSurvivingOnlineAccountsInsideTx(
    committerAccountId: number,
    removedDeviceIds: Set<number>,
    removedLeafIndices: Set<number>,
  ): Set<number> {
    const survivingOnlineAccounts = new Set<number>();
    const currentMlsDevices = new Map<number, { accountId: number; leafIndex: number }>();
    for (const r of this.ctx.storage.sql
      .exec("SELECT device_id, account_id, leaf_index FROM party_mls_members")
      .toArray()) {
      currentMlsDevices.set(Number(r.device_id), {
        accountId: Number(r.account_id),
        leafIndex: Number(r.leaf_index),
      });
    }
    for (const ws of this.ctx.getWebSockets("proto:mp2")) {
      if (ws.readyState !== 1) continue;
      const att = this.#getMp2Attachment(ws);
      if (!att || att.isGuest || att.isBrowser || att.deviceId <= 0) continue;
      if (att.accountId === committerAccountId) continue;
      const mlsEntry = currentMlsDevices.get(att.deviceId);
      if (!mlsEntry || mlsEntry.accountId !== att.accountId) continue;
      if (removedDeviceIds.has(att.deviceId) || removedLeafIndices.has(mlsEntry.leafIndex)) continue;
      survivingOnlineAccounts.add(att.accountId);
    }
    return survivingOnlineAccounts;
  }

  /**
   * Synchronous MLS Exclusion Barrier (Spec v3.1 §6):
   * Runs inside the SAME `transactionSync` as `evictRevokedDevice`, `kickMember`,
   * `enforceOrgPolicy`, and `evictBlockedAccount`!
   * Aborts any in-flight tentative commit, signs External Remove proposal(s) via
   * `wasmMlsDsSignExternalRemove`, revokes all invites, bumps `min_allowed_mls_epoch`,
   * sets `mls_rekey_required = 1`, and broadcasts `mls_rekey_needed`.
   */
  #triggerMlsExclusionBarrierInsideTx(params: {
    accountIds: number[];
    deviceIds: number[];
    nowMs: number;
  }): void {
    const meta = this.#getMeta();
    if (meta.e2ee_mode !== 1 || meta.state !== 0) return;

    // 1. Abort any in-flight tentative commit unconditionally!
    const hadTentative =
      this.ctx.storage.sql.exec("SELECT 1 FROM party_mls_tentative_commit WHERE id = 1").toArray()
        .length > 0;
    if (hadTentative) {
      this.ctx.storage.sql.exec("DELETE FROM party_mls_tentative_commit WHERE id = 1");
      this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
      this.#cancelTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0);
    }

    // 2. Revoke ALL active party_invites and party_mls_invites immediately!
    this.ctx.storage.sql.exec(
      "UPDATE party_invites SET revoked_at_ms = ? WHERE revoked_at_ms IS NULL",
      params.nowMs,
    );
    this.ctx.storage.sql.exec(
      "UPDATE party_mls_invites SET revoked_at_ms = ? WHERE revoked_at_ms IS NULL",
      params.nowMs,
    );

    const psRow = this.ctx.storage.sql
      .exec("SELECT mls_epoch, public_group_blob FROM party_mls_public_state WHERE id = 1")
      .toArray()[0];

    const targetAccountSet = new Set(params.accountIds);
    const targetDeviceSet = new Set(params.deviceIds);
    const targetLeaves: Array<{ deviceId: number; leafIndex: number }> = [];
    for (const r of this.ctx.storage.sql
      .exec("SELECT device_id, account_id, leaf_index FROM party_mls_members")
      .toArray()) {
      const devId = Number(r.device_id);
      const acctId = Number(r.account_id);
      const leafIdx = Number(r.leaf_index);
      if (targetDeviceSet.has(devId) || targetAccountSet.has(acctId)) {
        targetLeaves.push({ deviceId: devId, leafIndex: leafIdx });
      }
    }

    if (targetLeaves.length === 0 && !hadTentative) {
      return;
    }

    const signedProposalBlobs: Uint8Array[] = [];
    let currentEpoch = meta.mls_epoch;

    if (psRow && targetLeaves.length > 0) {
      let pgBlob = toUint8Array(psRow.public_group_blob);
      currentEpoch = Number(psRow.mls_epoch);

      for (const target of targetLeaves) {
        // Avoid duplicating an already-signed External Remove for the same leaf in this epoch
        const existingProp = this.ctx.storage.sql
          .exec(
            `SELECT proposal_blob FROM party_mls_proposals
             WHERE mls_epoch = ? AND proposal_kind = ? AND target_leaf_index = ? AND satisfied_in_epoch IS NULL
             LIMIT 1`,
            currentEpoch,
            MLS_PROPOSAL_KIND_REMOVE,
            target.leafIndex,
          )
          .toArray()[0];
        if (existingProp) {
          signedProposalBlobs.push(toUint8Array(existingProp.proposal_blob));
          continue;
        }

        const extRem = wasmMlsDsSignExternalRemove({
          publicGroupBlob: pgBlob,
          targetLeafIndex: target.leafIndex,
          dsPrivkey: this.#partyDsPrivkey ?? undefined,
        });
        if (!extRem.ok) {
          throw new Error(`mls_external_remove_failed:${extRem.code}`);
        }
        pgBlob = extRem.updatedPublicGroupBlob;
        this.ctx.storage.sql.exec(
          `INSERT INTO party_mls_proposals (
             mls_epoch, proposal_ref, proposal_kind, target_device_id, target_leaf_index,
             proposal_blob, satisfied_in_epoch, created_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`,
          extRem.epoch,
          extRem.proposalRef,
          MLS_PROPOSAL_KIND_REMOVE,
          target.deviceId,
          target.leafIndex,
          extRem.proposalBlob,
          params.nowMs,
        );
        signedProposalBlobs.push(extRem.proposalBlob);
      }

      this.ctx.storage.sql.exec(
        "UPDATE party_mls_public_state SET public_group_blob = ? WHERE id = 1",
        pgBlob,
      );
    }

    const nextMinEpoch = Math.max(meta.min_allowed_mls_epoch, currentEpoch + 1);
    this.ctx.storage.sql.exec(
      "UPDATE party_meta SET min_allowed_mls_epoch = ?, mls_rekey_required = 1 WHERE id = 1",
      nextMinEpoch,
    );

    const proposalsB64 = signedProposalBlobs.map((b) => bytesToBase64(b));
    const proposalsB64u = signedProposalBlobs.map((b) => bytesToBase64Url(b));
    this.#broadcastMp2({
      v: 2,
      t: "mls_rekey_needed",
      type: "mls_rekey_needed",
      mls_epoch: currentEpoch,
      min_allowed_mls_epoch: nextMinEpoch,
      proposals_b64: proposalsB64,
      proposals_b64u: proposalsB64u,
    });
  }

  #discardTentativeCommitInsideTx(
    committerDeviceId: number,
    reason: string,
    nowMs: number,
  ): { committerDeviceId: number; strikes5m: number; reason: string } {
    this.ctx.storage.sql.exec("DELETE FROM party_mls_tentative_commit WHERE id = 1");
    this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
    this.#cancelTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0);

    // Record failure strike WITHOUT ever auto-removing the committer (Spec v3.1 §5.2)!
    this.ctx.storage.sql.exec(
      "INSERT INTO party_mls_committer_strikes (device_id, created_at_ms) VALUES (?, ?)",
      committerDeviceId,
      nowMs,
    );
    const cutoff = nowMs - MLS_STRIKE_WINDOW_MS;
    this.ctx.storage.sql.exec(
      "DELETE FROM party_mls_committer_strikes WHERE created_at_ms < ?",
      cutoff,
    );
    const strikes5m = Number(
      this.ctx.storage.sql
        .exec(
          "SELECT COUNT(*) AS c FROM party_mls_committer_strikes WHERE device_id = ? AND created_at_ms >= ?",
          committerDeviceId,
          cutoff,
        )
        .toArray()[0]!.c,
    );

    this.#broadcastMp2({
      v: 2,
      t: "mls_commit_discarded",
      type: "mls_commit_discarded",
      committer_device_id: committerDeviceId,
      reason,
      strikes_5m: strikes5m,
      rotate_committer: true,
    });

    return { committerDeviceId, strikes5m, reason };
  }

  #finalizeCommitDirectInsideTx(params: {
    parentEpoch: number;
    targetEpoch: number;
    committerDeviceId: number;
    commitBlob: Uint8Array;
    confirmedTranscriptHash: Uint8Array;
    interimTranscriptHash: Uint8Array;
    nextPublicGroupBlob: Uint8Array;
    nextMembers: MlsDsMember[];
    mlsRekeyRequired: boolean;
    referencedProposalRefs: Uint8Array[];
    removedLeafIndices: number[];
    welcomes: MlsWelcomeInput[];
    nowMs: number;
  }): { mlsEpoch: number; seq: number } {
    const meta = this.#getMeta();

    // Update authoritative PublicGroup state
    this.ctx.storage.sql.exec(
      `UPDATE party_mls_public_state
       SET mls_epoch = ?, confirmed_transcript_hash = ?, interim_transcript_hash = ?, public_group_blob = ?
       WHERE id = 1`,
      params.targetEpoch,
      params.confirmedTranscriptHash,
      params.interimTranscriptHash,
      params.nextPublicGroupBlob,
    );
    this.#syncMlsMembersInsideTx(params.nextMembers);

    // Mark referenced proposals as satisfied (NEVER delete within 2,000-epoch catch-up horizon!)
    const refProposalsBlobs: Uint8Array[] = [];
    for (const pref of params.referencedProposalRefs) {
      this.ctx.storage.sql.exec(
        "UPDATE party_mls_proposals SET satisfied_in_epoch = ? WHERE proposal_ref = ? AND satisfied_in_epoch IS NULL",
        params.targetEpoch,
        pref,
      );
      const pRow = this.ctx.storage.sql
        .exec("SELECT proposal_blob FROM party_mls_proposals WHERE proposal_ref = ?", pref)
        .toArray()[0];
      if (pRow) refProposalsBlobs.push(toUint8Array(pRow.proposal_blob));
    }

    // Allocate monotonic commit seq
    const seq = Math.max(meta.next_event_seq, 0) + 1;
    this.ctx.storage.sql.exec("UPDATE party_meta SET next_event_seq = ? WHERE id = 1", seq);

    const packedRefs = encodeBytesList(params.referencedProposalRefs);
    this.ctx.storage.sql.exec(
      `INSERT INTO party_mls_commits (
         mls_epoch, seq, committer_device_id, confirmed_transcript_hash,
         commit_blob, referenced_proposal_refs, created_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      params.targetEpoch,
      seq,
      params.committerDeviceId,
      params.confirmedTranscriptHash,
      params.commitBlob,
      packedRefs,
      params.nowMs,
    );

    // Release Welcomes ONLY upon finalization!
    for (const w of params.welcomes) {
      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_welcomes (
           mls_epoch, target_device_id, kp_ref, welcome_blob, welcome_auth_blob, created_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?)`,
        params.targetEpoch,
        w.targetDeviceId,
        w.kpRef,
        w.welcomeBlob,
        w.welcomeAuthBlob,
        params.nowMs,
      );
      this.ctx.storage.sql.exec(
        "UPDATE party_mls_key_packages SET consumed_at_ms = ? WHERE kp_ref = ? AND consumed_at_ms IS NULL",
        params.nowMs,
        w.kpRef,
      );
    }

    // Prune commits & proposals older than head_epoch - MAX_MLS_CATCHUP_EPOCHS (2000)
    if (params.targetEpoch > MAX_MLS_CATCHUP_EPOCHS) {
      const pruneEpoch = params.targetEpoch - MAX_MLS_CATCHUP_EPOCHS;
      this.ctx.storage.sql.exec("DELETE FROM party_mls_commits WHERE mls_epoch < ?", pruneEpoch);
      this.ctx.storage.sql.exec("DELETE FROM party_mls_proposals WHERE mls_epoch < ?", pruneEpoch);
    }

    // Check remaining unsatisfied External Remove proposals
    const remainingUnsatisfied = Number(
      this.ctx.storage.sql
        .exec(
          "SELECT COUNT(*) AS c FROM party_mls_proposals WHERE proposal_kind = ? AND satisfied_in_epoch IS NULL",
          MLS_PROPOSAL_KIND_REMOVE,
        )
        .toArray()[0]!.c,
    );
    const nextRekeyReq = params.mlsRekeyRequired || remainingUnsatisfied > 0 ? 1 : 0;
    const nextInviteEpoch =
      params.removedLeafIndices.length > 0 ? meta.mls_invite_epoch + 1 : meta.mls_invite_epoch;

    this.ctx.storage.sql.exec(
      `UPDATE party_meta
       SET mls_epoch = ?, mls_rekey_required = ?, mls_invite_epoch = ?
       WHERE id = 1`,
      params.targetEpoch,
      nextRekeyReq,
      nextInviteEpoch,
    );
    if (nextInviteEpoch > meta.mls_invite_epoch) {
      this.ctx.storage.sql.exec(
        "UPDATE party_mls_invites SET revoked_at_ms = ? WHERE invite_epoch < ? AND revoked_at_ms IS NULL",
        params.nowMs,
        nextInviteEpoch,
      );
    }

    // Clear tentative commit & acks
    this.ctx.storage.sql.exec("DELETE FROM party_mls_tentative_commit WHERE id = 1");
    this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
    this.#cancelTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0);

    this.#broadcastMp2({
      v: 2,
      t: "mls_commit_finalized",
      type: "mls_commit_finalized",
      mls_epoch: params.targetEpoch,
      seq,
      commit_blob_b64: bytesToBase64(params.commitBlob),
      commit_blob_b64u: bytesToBase64Url(params.commitBlob),
      proposals_b64: refProposalsBlobs.map((b) => bytesToBase64(b)),
      proposals_b64u: refProposalsBlobs.map((b) => bytesToBase64Url(b)),
    });

    return { mlsEpoch: params.targetEpoch, seq };
  }

  #isDeviceOnlineMp2InsideTx(accountId: number, deviceId: number): boolean {
    for (const ws of this.ctx.getWebSockets("proto:mp2")) {
      if (ws.readyState !== 1) continue;
      const att = this.#getMp2Attachment(ws);
      if (!att || att.isGuest || att.isBrowser) continue;
      if (att.accountId === accountId && att.deviceId === deviceId) {
        return true;
      }
    }
    return false;
  }

  #isMlsCallerDeviceAuthorizedInsideTx(
    accountId: number,
    deviceId: number,
  ): { ok: true } | { ok: false; status: number; error: string } {
    if (!isValidSafeId(accountId) || !isValidSafeId(deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    const banned =
      this.ctx.storage.sql
        .exec("SELECT 1 FROM party_bans WHERE account_id = ?", accountId)
        .toArray().length > 0;
    if (banned) return { ok: false, status: 404, error: "not_found" };

    const devRow = this.ctx.storage.sql
      .exec(
        "SELECT device_gen FROM party_members WHERE device_id = ? AND account_id = ?",
        deviceId,
        accountId,
      )
      .toArray()[0];
    const mlsRow = this.ctx.storage.sql
      .exec(
        "SELECT device_gen FROM party_mls_members WHERE device_id = ? AND account_id = ?",
        deviceId,
        accountId,
      )
      .toArray()[0];
    if (!devRow && !mlsRow) {
      return { ok: false, status: 404, error: "not_found" };
    }
    const effectiveGen = Math.max(
      devRow ? Number(devRow.device_gen ?? 1) : 1,
      mlsRow ? Number(mlsRow.device_gen ?? 1) : 1,
    );
    if (this.#isDeviceRevokedInsideTx(deviceId, effectiveGen)) {
      return { ok: false, status: 403, error: "device_revoked" };
    }
    return { ok: true };
  }

  /**
   * Shared exclusion invariant check (Spec v3.1 §5.2 & §6):
   * Runs on BOTH sole-online-account immediate finalization AND quorum finalization.
   * Checks unsatisfied External Remove proposals by target_device_id (falling back to
   * target_leaf_index ONLY when target_device_id is NULL) so a valid replacement device
   * reusing a freed leaf index is NOT falsely rejected!
   */
  #checkStagedMembersExclusionsInsideTx(
    stagedMembers: MlsDsMember[],
  ):
    | { ok: true }
    | { ok: false; reason: "uncovered_pending_removal" | "revoked_device_present_in_tree" } {
    const pendingRemovals = this.ctx.storage.sql
      .exec(
        `SELECT target_leaf_index, target_device_id FROM party_mls_proposals
         WHERE proposal_kind = ? AND satisfied_in_epoch IS NULL`,
        MLS_PROPOSAL_KIND_REMOVE,
      )
      .toArray();
    for (const pr of pendingRemovals) {
      const tDev = pr.target_device_id !== null ? Number(pr.target_device_id) : -1;
      const tLeaf = pr.target_leaf_index !== null ? Number(pr.target_leaf_index) : -1;
      const stillPresent =
        tDev > 0
          ? stagedMembers.some((m) => m.deviceId === tDev)
          : tLeaf >= 0 && stagedMembers.some((m) => m.leafIndex === tLeaf);
      if (stillPresent) {
        return { ok: false, reason: "uncovered_pending_removal" };
      }
    }
    for (const m of stagedMembers) {
      if (this.#isDeviceRevokedInsideTx(m.deviceId, m.deviceGen)) {
        return { ok: false, reason: "revoked_device_present_in_tree" };
      }
    }
    return { ok: true };
  }

  /**
   * Commit Add admission verification (Spec v3.1 §5.1):
   * Every newly added leaf in `nextMembers` (absent from `prevDeviceIds`) MUST match:
   *  1. A live, unconsumed, unexpired `party_mls_key_packages` row for that exact `(account_id, device_id)`, AND
   *  2. A unique paired Welcome entry in `welcomes` with matching `(targetDeviceId, kpRef)`.
   * No stray unsolicited Welcomes are allowed either.
   */
  #validateAdmittedAddsInsideTx(
    prevDeviceIds: Set<number>,
    nextMembers: MlsDsMember[],
    welcomes: MlsWelcomeInput[],
    nowMs: number,
  ): { ok: true } | { ok: false; status: number; error: string } {
    const addedByDevice = new Map<number, MlsDsMember>();
    for (const m of nextMembers) {
      if (!prevDeviceIds.has(m.deviceId)) {
        addedByDevice.set(m.deviceId, m);
      }
    }
    if (addedByDevice.size === 0) {
      if (welcomes.length > 0) {
        return { ok: false, status: 409, error: "mls_unadmitted_add" };
      }
      return { ok: true };
    }
    const welcomeByDevice = new Map<number, MlsWelcomeInput>();
    for (const w of welcomes) {
      if (!addedByDevice.has(w.targetDeviceId) || welcomeByDevice.has(w.targetDeviceId)) {
        return { ok: false, status: 409, error: "mls_unadmitted_add" };
      }
      welcomeByDevice.set(w.targetDeviceId, w);
    }
    for (const [devId, member] of addedByDevice.entries()) {
      const w = welcomeByDevice.get(devId);
      if (!w) {
        return { ok: false, status: 409, error: "mls_unadmitted_add" };
      }
      const kpRow = this.ctx.storage.sql
        .exec(
          `SELECT kp_id FROM party_mls_key_packages
           WHERE kp_ref = ? AND account_id = ? AND device_id = ?
             AND consumed_at_ms IS NULL AND expires_at_ms > ?
           LIMIT 1`,
          w.kpRef,
          member.accountId,
          member.deviceId,
          nowMs,
        )
        .toArray()[0];
      if (!kpRow) {
        return { ok: false, status: 409, error: "mls_unadmitted_add" };
      }
    }
    return { ok: true };
  }

  /**
   * Evaluates per-account non-Sybil ack aggregation on `party_mls_tentative_commit`.
   * - Any device REJECT or `ack_auth_hash` mismatch -> account votes REJECT -> discard & rotate committer!
   * - Pre-finalization exclusion recheck: verifies `roster_rev == tentative.roster_rev`, every
   *   outstanding pending removal & revoked device is excluded from `staged_members_blob`, and
   *   every newly added leaf still matches a live admitted KeyPackage; otherwise aborts!
   */
  #evaluateTentativeCommitInsideTx(
    nowMs: number,
    deadlineElapsed: boolean,
  ):
    | { outcome: "none" }
    | { outcome: "pending"; ackedAccounts: number; requiredAccounts: number }
    | { outcome: "finalized"; mlsEpoch: number; seq: number }
    | { outcome: "discarded"; reason: string; committerDeviceId: number; strikes5m: number } {
    const tent = this.ctx.storage.sql
      .exec("SELECT * FROM party_mls_tentative_commit WHERE id = 1")
      .toArray()[0];
    if (!tent) return { outcome: "none" };

    const meta = this.#getMeta();
    const parentEpoch = Number(tent.parent_epoch);
    const targetEpoch = Number(tent.target_epoch);
    const committerAccountId = Number(tent.committer_account_id);
    const committerDeviceId = Number(tent.committer_device_id);
    const expectedRosterRev = Number(tent.roster_rev);
    const deadlineMs = Number(tent.deadline_ms);
    const commitBlob = toUint8Array(tent.commit_blob);
    const stagedPgBlob = toUint8Array(tent.staged_public_group_blob);
    const stagedWelcomes = decodeStagedWelcomes(toUint8Array(tent.staged_welcomes_blob));
    const stagedConfirmed = toUint8Array(tent.staged_confirmed_hash);
    const stagedInterim = toUint8Array(tent.staged_interim_hash);
    const stagedRekeyReq = Number(tent.staged_mls_rekey_required) === 1;
    const referencedRefs = decodeBytesList(toUint8Array(tent.referenced_proposal_refs));
    const removedLeafIndices = decodeU32List(toUint8Array(tent.removed_leaf_indices_blob));
    const stagedMembers = decodeMlsDsMembers(toUint8Array(tent.staged_members_blob));

    const removedLeafSet = new Set(removedLeafIndices);
    const stagedDeviceSet = new Set(stagedMembers.map((m) => m.deviceId));
    const prevDeviceIds = new Set<number>();
    const removedDeviceIds = new Set<number>();
    for (const r of this.ctx.storage.sql.exec("SELECT device_id FROM party_mls_members").toArray()) {
      const did = Number(r.device_id);
      prevDeviceIds.add(did);
      if (!stagedDeviceSet.has(did)) removedDeviceIds.add(did);
    }

    // Aggregate acks strictly per distinct surviving account (non-Sybil, Spec v3.1 §5.2)
    const ackRows = this.ctx.storage.sql
      .exec(
        "SELECT account_id, device_id, status, ack_auth_hash FROM party_mls_commit_acks WHERE target_epoch = ?",
        targetEpoch,
      )
      .toArray();

    const accountVotes = new Map<number, { status: 1 | 2; authHash: Uint8Array | null }>();
    for (const r of ackRows) {
      const acctId = Number(r.account_id);
      const status = Number(r.status) as 1 | 2;
      const authHash = r.ack_auth_hash ? toUint8Array(r.ack_auth_hash) : null;
      const prev = accountVotes.get(acctId);
      if (status === 2) {
        accountVotes.set(acctId, { status: 2, authHash: null });
      } else if (!prev) {
        accountVotes.set(acctId, { status: 1, authHash });
      } else if (prev.status === 2) {
        // Already REJECT for this account
      } else if (
        !prev.authHash ||
        !authHash ||
        !bytesEqual(prev.authHash, authHash)
      ) {
        // Any intra-account disagreement => account REJECT!
        accountVotes.set(acctId, { status: 2, authHash: null });
      }
    }

    const survivingOnlineAccounts = this.#getSurvivingOnlineAccountsInsideTx(
      committerAccountId,
      removedDeviceIds,
      removedLeafSet,
    );

    // Check for any REJECT or cross-account `ack_auth_hash` disagreement immediately!
    let consensusAuthHash: Uint8Array | null = null;
    let okSurvivingAccounts = 0;
    for (const [acctId, vote] of accountVotes.entries()) {
      if (vote.status === 2) {
        const disc = this.#discardTentativeCommitInsideTx(
          committerDeviceId,
          "rejected_by_member",
          nowMs,
        );
        return { outcome: "discarded", ...disc };
      }
      if (!vote.authHash || vote.authHash.byteLength !== 32) {
        const disc = this.#discardTentativeCommitInsideTx(
          committerDeviceId,
          "invalid_ack_auth_hash",
          nowMs,
        );
        return { outcome: "discarded", ...disc };
      }
      if (!consensusAuthHash) {
        consensusAuthHash = vote.authHash;
      } else if (!bytesEqual(consensusAuthHash, vote.authHash)) {
        const disc = this.#discardTentativeCommitInsideTx(
          committerDeviceId,
          "ack_auth_hash_mismatch",
          nowMs,
        );
        return { outcome: "discarded", ...disc };
      }
      if (survivingOnlineAccounts.has(acctId)) {
        okSurvivingAccounts += 1;
      }
    }

    const allSurvivingVoted =
      survivingOnlineAccounts.size === 0 ||
      Array.from(survivingOnlineAccounts).every((aid) => accountVotes.has(aid));
    const timedOut = deadlineElapsed || nowMs >= deadlineMs;

    if (!allSurvivingVoted && !timedOut) {
      return {
        outcome: "pending",
        ackedAccounts: okSurvivingAccounts,
        requiredAccounts: survivingOnlineAccounts.size,
      };
    }

    // Deadline elapsed with 0 surviving-online OKs while other surviving accounts are online -> discard!
    if (survivingOnlineAccounts.size > 0 && okSurvivingAccounts === 0) {
      const disc = this.#discardTentativeCommitInsideTx(
        committerDeviceId,
        "tentative_commit_timeout",
        nowMs,
      );
      return { outcome: "discarded", ...disc };
    }

    // Pre-Finalization Exclusion Recheck (Spec v3.1 §5.2):
    // Verify `roster_rev == tentative.roster_rev` AND resulting tree excludes ALL pending removals
    // and ALL revoked devices, AND every added leaf still matches a live admitted KeyPackage!
    if (meta.roster_rev !== expectedRosterRev) {
      this.ctx.storage.sql.exec("DELETE FROM party_mls_tentative_commit WHERE id = 1");
      this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
      this.#cancelTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0);
      this.ctx.storage.sql.exec("UPDATE party_meta SET mls_rekey_required = 1 WHERE id = 1");
      return {
        outcome: "discarded",
        reason: "roster_rev_changed",
        committerDeviceId,
        strikes5m: 0,
      };
    }

    const exclCheck = this.#checkStagedMembersExclusionsInsideTx(stagedMembers);
    if (!exclCheck.ok) {
      this.ctx.storage.sql.exec("DELETE FROM party_mls_tentative_commit WHERE id = 1");
      this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
      this.#cancelTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0);
      this.ctx.storage.sql.exec("UPDATE party_meta SET mls_rekey_required = 1 WHERE id = 1");
      return {
        outcome: "discarded",
        reason: exclCheck.reason,
        committerDeviceId,
        strikes5m: 0,
      };
    }

    const addCheck = this.#validateAdmittedAddsInsideTx(
      prevDeviceIds,
      stagedMembers,
      stagedWelcomes,
      nowMs,
    );
    if (!addCheck.ok) {
      const disc = this.#discardTentativeCommitInsideTx(
        committerDeviceId,
        "mls_unadmitted_add",
        nowMs,
      );
      return { outcome: "discarded", ...disc };
    }

    const fin = this.#finalizeCommitDirectInsideTx({
      parentEpoch,
      targetEpoch,
      committerDeviceId,
      commitBlob,
      confirmedTranscriptHash: stagedConfirmed,
      interimTranscriptHash: stagedInterim,
      nextPublicGroupBlob: stagedPgBlob,
      nextMembers: stagedMembers,
      mlsRekeyRequired: stagedRekeyReq,
      referencedProposalRefs: referencedRefs,
      removedLeafIndices,
      welcomes: stagedWelcomes,
      nowMs,
    });
    return { outcome: "finalized", mlsEpoch: fin.mlsEpoch, seq: fin.seq };
  }

  async initMlsGroup(params: {
    callerAccountId: number;
    callerDeviceId: number;
    groupId: Uint8Array;
    groupInfoBytes: Uint8Array;
    dsPrivkeyOverride?: Uint8Array;
    dsPubkeyOverride?: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        mlsEpoch: number;
        groupId: Uint8Array;
        partyDsPubkey: Uint8Array;
        interimTranscriptHash: Uint8Array;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.callerDeviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    if (params.groupId.byteLength !== 24 || params.groupInfoBytes.byteLength === 0) {
      return { ok: false, status: 400, error: "invalid_mls_init_params" };
    }

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.e2ee_mode !== 1) return { ok: false, status: 400, error: "party_not_e2ee" };

    // Resolve DS keypair (dev/test fixture override ONLY allowed on loopback/local/test hosts with ALLOW_DEV_FALLBACK_KEK="1")
    let dsPrivkey = this.#partyDsPrivkey;
    let dsPubkey = this.#partyDsPubkey;
    let dsPrivkeyEnc: Uint8Array | null = null;
    if (
      params.dsPrivkeyOverride &&
      params.dsPubkeyOverride &&
      isDevFallbackKekAllowed(this.env)
    ) {
      if (params.dsPrivkeyOverride.byteLength !== 32 || params.dsPubkeyOverride.byteLength !== 32) {
        return { ok: false, status: 400, error: "invalid_ds_key_override" };
      }
      dsPrivkey = params.dsPrivkeyOverride;
      dsPubkey = params.dsPubkeyOverride;
      dsPrivkeyEnc = await this.#wrapDsPrivkey(dsPrivkey, preMeta.party_id);
    } else {
      const dsRow = this.ctx.storage.sql
        .exec("SELECT party_ds_pubkey, party_ds_privkey_enc FROM party_mls_ds_key WHERE id = 1")
        .toArray()[0];
      if (dsRow) {
        const storedPubkey = toUint8Array(dsRow.party_ds_pubkey);
        const storedPrivEnc = toUint8Array(dsRow.party_ds_privkey_enc);
        if (!dsPrivkey || !dsPubkey || !bytesEqual(dsPubkey, storedPubkey)) {
          dsPubkey = storedPubkey;
          dsPrivkeyEnc = storedPrivEnc;
          dsPrivkey = await this.#unwrapDsPrivkey(storedPrivEnc, preMeta.party_id);
        } else {
          dsPrivkeyEnc = storedPrivEnc;
        }
      } else if (!dsPrivkey || !dsPubkey) {
        return { ok: false, status: 500, error: "missing_ds_key" };
      } else {
        dsPrivkeyEnc = await this.#wrapDsPrivkey(dsPrivkey, preMeta.party_id);
      }
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (
        meta.leader_account_id !== params.callerAccountId ||
        meta.leader_device_id !== params.callerDeviceId
      ) {
        return { ok: false as const, status: 403, error: "leader_required" };
      }
      const existing = this.ctx.storage.sql
        .exec("SELECT 1 FROM party_mls_public_state WHERE id = 1")
        .toArray();
      if (existing.length > 0) {
        return { ok: false as const, status: 409, error: "mls_already_initialized" };
      }

      const init = wasmMlsDsInitPublicGroup({
        partyId: meta.party_id,
        expectedGroupId: params.groupId,
        dsPubkey: dsPubkey!,
        groupInfoBytes: params.groupInfoBytes,
      });
      if (!init.ok) {
        return { ok: false as const, status: 400, error: `mls_init_${init.code}` };
      }
      if (init.epoch !== 0 || init.confirmedTranscriptHash.byteLength !== 0) {
        return { ok: false as const, status: 400, error: "mls_init_must_be_epoch_0" };
      }
      if (
        init.members.length !== 1 ||
        init.members[0]!.accountId !== meta.leader_account_id ||
        init.members[0]!.deviceId !== meta.leader_device_id
      ) {
        return { ok: false as const, status: 403, error: "mls_creator_mismatch" };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_public_state (
           id, group_id, mls_epoch, confirmed_transcript_hash, interim_transcript_hash,
           public_group_blob, party_ds_pubkey, party_ds_privkey_enc
         ) VALUES (1, ?, 0, ?, ?, ?, ?, ?)`,
        params.groupId,
        init.confirmedTranscriptHash,
        init.interimTranscriptHash,
        init.publicGroupBlob,
        dsPubkey!,
        dsPrivkeyEnc!,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_ds_key (id, party_ds_pubkey, party_ds_privkey_enc)
         VALUES (1, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           party_ds_pubkey = excluded.party_ds_pubkey,
           party_ds_privkey_enc = excluded.party_ds_privkey_enc`,
        dsPubkey!,
        dsPrivkeyEnc!,
      );
      this.#partyDsPrivkey = dsPrivkey!;
      this.#partyDsPubkey = dsPubkey!;
      this.#syncMlsMembersInsideTx(init.members);
      this.ctx.storage.sql.exec(
        "UPDATE party_meta SET mls_epoch = 0, min_allowed_mls_epoch = 0, mls_rekey_required = 0, mls_invite_epoch = 0 WHERE id = 1",
      );

      return {
        ok: true as const,
        mlsEpoch: 0,
        groupId: params.groupId,
        partyDsPubkey: dsPubkey!,
        interimTranscriptHash: init.interimTranscriptHash,
      };
    });
  }

  async registerMlsInvite(params: {
    callerAccountId: number;
    callerDeviceId: number;
    tokenHash: Uint8Array;
    maxUses: number;
    expiresAtMs: number;
    nowMs: number;
  }): Promise<
    | { ok: true; inviteId: number; inviteEpoch: number; expiresAtMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.callerDeviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    if (
      params.tokenHash.byteLength !== 32 ||
      !Number.isSafeInteger(params.maxUses) ||
      params.maxUses < 1 ||
      params.maxUses > 32 ||
      !Number.isSafeInteger(params.expiresAtMs) ||
      params.expiresAtMs <= params.nowMs
    ) {
      return { ok: false, status: 400, error: "invalid_mls_invite" };
    }

    // P1-3: MLS invites are strictly leader-only and auto-promote solo -> multi via AccountDO quota!
    const promo = await this.#autoPromoteSoloIfNeeded(params.callerAccountId, params.nowMs);
    if (!promo.ok) return promo;

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };
      if (meta.leader_account_id !== params.callerAccountId) {
        return { ok: false as const, status: 403, error: "not_leader" };
      }

      const isMember =
        this.ctx.storage.sql
          .exec(
            "SELECT 1 FROM party_members WHERE device_id = ? AND account_id = ? LIMIT 1",
            params.callerDeviceId,
            params.callerAccountId,
          )
          .toArray().length > 0;
      if (!isMember) return { ok: false as const, status: 403, error: "not_member" };

      // Prune expired/revoked invites
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_invites WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL OR use_count >= max_uses",
        params.nowMs,
      );
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_invites").toArray()[0]!.c,
      );
      if (cnt >= MAX_PARTY_INVITES) {
        return { ok: false as const, status: 409, error: "invite_limit_reached" };
      }

      try {
        this.ctx.storage.sql.exec(
          `INSERT INTO party_mls_invites (
             token_hash, invite_epoch, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms
           ) VALUES (?, ?, ?, 0, ?, NULL, ?)`,
          params.tokenHash,
          meta.mls_invite_epoch,
          params.maxUses,
          params.expiresAtMs,
          params.nowMs,
        );
      } catch {
        return { ok: false as const, status: 409, error: "duplicate_invite_token" };
      }
      const inviteId = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );
      return {
        ok: true as const,
        inviteId,
        inviteEpoch: meta.mls_invite_epoch,
        expiresAtMs: params.expiresAtMs,
      };
    });
  }

  /**
   * Read-only KeyPackage validation & canonical `kp_ref` extraction so the Worker gateway
   * can claim the cross-room D1 `mls_consumed_key_packages` fence BEFORE spending any invite
   * or broadcasting `mls_join_request`!
   */
  async previewMlsKeyPackageRef(params: {
    accountId: number;
    deviceId: number;
    kpBlob: Uint8Array;
    nowMs: number;
  }): Promise<{ ok: true; kpRef: Uint8Array } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.accountId) || !isValidSafeId(params.deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };
      const isBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (isBanned) return { ok: false as const, status: 403, error: "banned" };

      const psRow = this.ctx.storage.sql
        .exec("SELECT public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0];
      if (!psRow) return { ok: false as const, status: 409, error: "mls_not_initialized" };

      const kpCheck = wasmMlsDsValidateKeyPackage({
        publicGroupBlob: toUint8Array(psRow.public_group_blob),
        keyPackageBytes: params.kpBlob,
        nowSec: Math.floor(params.nowMs / 1000),
      });
      if (!kpCheck.ok) {
        return { ok: false as const, status: 400, error: `kp_${kpCheck.code}` };
      }
      if (kpCheck.accountId !== params.accountId || kpCheck.deviceId !== params.deviceId) {
        return { ok: false as const, status: 403, error: "kp_identity_mismatch" };
      }
      if (this.#isDeviceRevokedInsideTx(kpCheck.deviceId, kpCheck.deviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }
      return { ok: true as const, kpRef: kpCheck.kpRef };
    });
  }

  async submitMlsKeyPackage(params: {
    accountId: number;
    deviceId: number;
    inviteId: number | null;
    serverInviteToken: Uint8Array | null;
    kpBlob: Uint8Array;
    joinProof: Uint8Array | null;
    expiresAtMs: number;
    nowMs: number;
  }): Promise<
    | { ok: true; kpId: number; kpRef: Uint8Array; accountId: number; deviceId: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.accountId) || !isValidSafeId(params.deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.e2ee_mode !== 1) return { ok: false, status: 400, error: "party_not_e2ee" };

    // Org policy pull-check + joiner org access verification (Spec v3.1 §6)
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(params.nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      const orgDec = await evaluateAccountAccessToOrgParty(
        this.env.CONTROL_DB,
        preMeta.org_id,
        preMeta.group_id,
        params.accountId,
        params.nowMs,
      );
      if (!orgDec.allowed) {
        return { ok: false, status: 403, error: "org_access_denied" };
      }
    }

    const tokenHash =
      params.serverInviteToken && params.serverInviteToken.byteLength > 0
        ? await sha256(params.serverInviteToken)
        : null;

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      const isBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ?", params.accountId)
          .toArray().length > 0;
      if (isBanned) return { ok: false as const, status: 403, error: "banned" };

      // P1-3: Solo parties strictly accept KeyPackages from the leader's own account only!
      if (Number(meta.party_kind ?? 0) === 1 && params.accountId !== meta.leader_account_id) {
        return { ok: false as const, status: 403, error: "solo_party_self_only" };
      }

      const psRow = this.ctx.storage.sql
        .exec("SELECT public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0];
      if (!psRow) return { ok: false as const, status: 409, error: "mls_not_initialized" };

      // P0-8: Check authoritative `party_members` / `party_account_members` (NOT stale `party_mls_members`!)
      // so kicked/departed accounts awaiting MLS removal cannot bypass invite tokens.
      const alreadyAcctMember =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_members WHERE account_id = ? LIMIT 1", params.accountId)
          .toArray().length > 0 ||
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_account_members WHERE account_id = ? LIMIT 1", params.accountId)
          .toArray().length > 0;

      // P1-3: Prune expired KPs, cap pending unconsumed KPs at 64, and enforce `meta.max_members`!
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_key_packages WHERE consumed_at_ms IS NULL AND expires_at_ms <= ?",
        params.nowMs,
      );
      const pendingKpCnt = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM party_mls_key_packages WHERE consumed_at_ms IS NULL")
          .toArray()[0]!.c,
      );
      if (pendingKpCnt >= 64) {
        return { ok: false as const, status: 409, error: "key_package_limit_reached" };
      }
      const alreadyDeviceInMls =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_mls_members WHERE device_id = ? LIMIT 1", params.deviceId)
          .toArray().length > 0;
      if (!alreadyDeviceInMls) {
        const activeDeviceCount = Number(
          this.ctx.storage.sql
            .exec(
              `SELECT COUNT(*) AS c FROM (
                 SELECT device_id FROM party_members
                 UNION
                 SELECT device_id FROM party_mls_members
               ) WHERE device_id != ?`,
              params.deviceId,
            )
            .toArray()[0]!.c,
        );
        if (activeDeviceCount >= meta.max_members) {
          return { ok: false as const, status: 409, error: "party_full" };
        }
      }

      let matchedInviteId: number | null = params.inviteId;
      if (!alreadyAcctMember) {
        if (!tokenHash) {
          return { ok: false as const, status: 403, error: "invite_token_required" };
        }
        const invRows = this.ctx.storage.sql
          .exec(
            `SELECT mls_invite_id, invite_epoch, max_uses, use_count, expires_at_ms, revoked_at_ms
             FROM party_mls_invites WHERE token_hash = ?`,
            tokenHash,
          )
          .toArray();
        if (invRows.length === 0) {
          return { ok: false as const, status: 403, error: "invalid_invite_token" };
        }
        const inv = invRows[0]!;
        if (
          (params.inviteId !== null && Number(inv.mls_invite_id) !== params.inviteId) ||
          inv.revoked_at_ms !== null ||
          Number(inv.expires_at_ms) <= params.nowMs ||
          Number(inv.use_count) >= Number(inv.max_uses) ||
          Number(inv.invite_epoch) !== meta.mls_invite_epoch
        ) {
          return { ok: false as const, status: 403, error: "invite_expired_or_invalid" };
        }
        matchedInviteId = Number(inv.mls_invite_id);
      }

      const kpCheck = wasmMlsDsValidateKeyPackage({
        publicGroupBlob: toUint8Array(psRow.public_group_blob),
        keyPackageBytes: params.kpBlob,
        nowSec: Math.floor(params.nowMs / 1000),
      });
      if (!kpCheck.ok) {
        return { ok: false as const, status: 400, error: `kp_${kpCheck.code}` };
      }
      if (kpCheck.accountId !== params.accountId || kpCheck.deviceId !== params.deviceId) {
        return { ok: false as const, status: 403, error: "kp_identity_mismatch" };
      }
      if (this.#isDeviceRevokedInsideTx(kpCheck.deviceId, kpCheck.deviceGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      try {
        this.ctx.storage.sql.exec(
          `INSERT INTO party_mls_key_packages (
             account_id, device_id, invite_id, kp_ref, kp_blob, join_proof,
             expires_at_ms, consumed_at_ms, created_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
          params.accountId,
          params.deviceId,
          matchedInviteId,
          kpCheck.kpRef,
          params.kpBlob,
          params.joinProof,
          params.expiresAtMs,
          params.nowMs,
        );
      } catch {
        return { ok: false as const, status: 409, error: "kp_ref_reused" };
      }

      if (matchedInviteId !== null && !alreadyAcctMember) {
        this.ctx.storage.sql.exec(
          "UPDATE party_mls_invites SET use_count = use_count + 1 WHERE mls_invite_id = ? AND use_count < max_uses",
          matchedInviteId,
        );
      }
      const kpId = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );

      this.#broadcastMp2({
        v: 2,
        t: "mls_join_request",
        type: "mls_join_request",
        kp_id: kpId,
        account_id: params.accountId,
        device_id: params.deviceId,
        invite_id: matchedInviteId,
        kp_ref_b64: bytesToBase64(kpCheck.kpRef),
        kp_blob_b64: bytesToBase64(params.kpBlob),
        ...(params.joinProof ? { join_proof_b64: bytesToBase64(params.joinProof) } : {}),
      });

      return {
        ok: true as const,
        kpId,
        kpRef: kpCheck.kpRef,
        accountId: kpCheck.accountId,
        deviceId: kpCheck.deviceId,
      };
    });
  }

  async submitMlsCommit(params: {
    callerAccountId: number;
    callerDeviceId: number;
    commitBytes: Uint8Array;
    welcomes: MlsWelcomeInput[];
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        status: "finalized" | "tentative";
        parentEpoch: number;
        mlsEpoch: number;
        commitSha256: Uint8Array;
        deadlineMs?: number;
        seq?: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.callerAccountId) || !isValidSafeId(params.callerDeviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    if (params.commitBytes.byteLength === 0) {
      return { ok: false, status: 400, error: "invalid_commit" };
    }
    for (const w of params.welcomes) {
      if (
        !isValidSafeId(w.targetDeviceId) ||
        w.kpRef.byteLength !== 32 ||
        w.welcomeBlob.byteLength === 0 ||
        w.welcomeAuthBlob.byteLength === 0
      ) {
        return { ok: false, status: 400, error: "invalid_welcome_entry" };
      }
    }

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.e2ee_mode !== 1) return { ok: false, status: 400, error: "party_not_e2ee" };

    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(params.nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      // P0-8: Verify org access for committer before accepting any MLS commit!
      const orgDec = await evaluateAccountAccessToOrgParty(
        this.env.CONTROL_DB,
        preMeta.org_id,
        preMeta.group_id,
        params.callerAccountId,
        params.nowMs,
      );
      if (!orgDec.allowed) {
        await this.enforceOrgPolicy(params.nowMs);
        return { ok: false, status: 403, error: "org_access_denied" };
      }
    }

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      // P0-8(a): Reject banned committers unconditionally!
      const callerBanned =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_bans WHERE account_id = ? LIMIT 1", params.callerAccountId)
          .toArray().length > 0;
      if (callerBanned) {
        return { ok: false as const, status: 403, error: "banned" };
      }

      const existingTent = this.ctx.storage.sql
        .exec("SELECT deadline_ms FROM party_mls_tentative_commit WHERE id = 1")
        .toArray()[0];
      if (existingTent) {
        if (params.nowMs >= Number(existingTent.deadline_ms)) {
          this.#evaluateTentativeCommitInsideTx(params.nowMs, true);
        } else {
          return { ok: false as const, status: 409, error: "tentative_commit_in_flight" };
        }
      }

      const psRow = this.ctx.storage.sql
        .exec("SELECT group_id, mls_epoch, public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0];
      if (!psRow) return { ok: false as const, status: 409, error: "mls_not_initialized" };

      // P0-8(b): Committer MUST exist in BOTH `party_members` AND `party_mls_members` and not be revoked!
      const partyMemberRow = this.ctx.storage.sql
        .exec(
          "SELECT account_id FROM party_members WHERE device_id = ? AND account_id = ? LIMIT 1",
          params.callerDeviceId,
          params.callerAccountId,
        )
        .toArray()[0];
      const committerRow = this.ctx.storage.sql
        .exec(
          "SELECT account_id, device_gen, leaf_index FROM party_mls_members WHERE device_id = ?",
          params.callerDeviceId,
        )
        .toArray()[0];
      if (!partyMemberRow || !committerRow || Number(committerRow.account_id) !== params.callerAccountId) {
        return { ok: false as const, status: 403, error: "committer_not_member" };
      }
      if (this.#isDeviceRevokedInsideTx(params.callerDeviceId, Number(committerRow.device_gen))) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      // P0-8(d): Reject commit if an unsatisfied External Remove targets callerDeviceId or callerAccountId!
      const callerMlsLeaves = this.ctx.storage.sql
        .exec(
          "SELECT device_id, leaf_index FROM party_mls_members WHERE account_id = ? OR device_id = ?",
          params.callerAccountId,
          params.callerDeviceId,
        )
        .toArray();
      const callerDevSet = new Set<number>([
        params.callerDeviceId,
        ...callerMlsLeaves.map((r) => Number(r.device_id)),
      ]);
      const callerLeafSet = new Set<number>(callerMlsLeaves.map((r) => Number(r.leaf_index)));
      const pendingRemovals = this.ctx.storage.sql
        .exec(
          `SELECT target_device_id, target_leaf_index
           FROM party_mls_proposals
           WHERE proposal_kind = ? AND satisfied_in_epoch IS NULL`,
          MLS_PROPOSAL_KIND_REMOVE,
        )
        .toArray();
      for (const pr of pendingRemovals) {
        const tDev = pr.target_device_id !== null ? Number(pr.target_device_id) : -1;
        const tLeaf = pr.target_leaf_index !== null ? Number(pr.target_leaf_index) : -1;
        if ((tDev > 0 && callerDevSet.has(tDev)) || (tLeaf >= 0 && callerLeafSet.has(tLeaf))) {
          return { ok: false as const, status: 403, error: "committer_pending_removal" };
        }
      }

      const pgBlob = toUint8Array(psRow.public_group_blob);
      const verified = wasmMlsDsVerifyCommit({
        publicGroupBlob: pgBlob,
        committerDeviceId: params.callerDeviceId,
        commitBytes: params.commitBytes,
        nowSec: Math.floor(params.nowMs / 1000),
      });
      if (!verified.ok) {
        return { ok: false as const, status: 400, error: `mls_commit_${verified.code}` };
      }

      // Compute removed leaves / removed accounts / referenced pending External Remove proposals
      const prevMembers = this.ctx.storage.sql
        .exec("SELECT device_id, account_id, leaf_index FROM party_mls_members")
        .toArray()
        .map((r) => ({
          deviceId: Number(r.device_id),
          accountId: Number(r.account_id),
          leafIndex: Number(r.leaf_index),
        }));
      const prevDeviceIds = new Set(prevMembers.map((pm) => pm.deviceId));
      const nextLeafToDevice = new Map<number, number>();
      const nextDeviceSet = new Set<number>();
      const nextAccountSet = new Set<number>();
      for (const m of verified.members) {
        nextLeafToDevice.set(m.leafIndex, m.deviceId);
        nextDeviceSet.add(m.deviceId);
        nextAccountSet.add(m.accountId);
      }

      // Enforce Add admission check: EVERY newly added leaf must match a live admitted KeyPackage + Welcome!
      const addCheck = this.#validateAdmittedAddsInsideTx(
        prevDeviceIds,
        verified.members,
        params.welcomes,
        params.nowMs,
      );
      if (!addCheck.ok) {
        return { ok: false as const, status: addCheck.status, error: addCheck.error };
      }

      // Enforce exclusion barrier parity on BOTH sole-online-account AND quorum paths!
      const exclCheck = this.#checkStagedMembersExclusionsInsideTx(verified.members);
      if (!exclCheck.ok) {
        return { ok: false as const, status: 409, error: exclCheck.reason };
      }

      const removedLeafIndices: number[] = [];
      const removedDeviceIds = new Set<number>();
      const removedAccountIds = new Set<number>();
      for (const pm of prevMembers) {
        if (nextLeafToDevice.get(pm.leafIndex) !== pm.deviceId) {
          removedLeafIndices.push(pm.leafIndex);
          removedDeviceIds.add(pm.deviceId);
          if (!nextAccountSet.has(pm.accountId)) {
            removedAccountIds.add(pm.accountId);
          }
        }
      }

      // Collect all unsatisfied proposals at parentEpoch whose target device (or leaf) was removed
      const removedLeafSet = new Set(removedLeafIndices);
      const referencedProposalRefs: Uint8Array[] = [];
      const referencedProposalBlobs: Uint8Array[] = [];
      for (const pr of this.ctx.storage.sql
        .exec(
          `SELECT proposal_ref, proposal_blob, target_device_id, target_leaf_index
           FROM party_mls_proposals
           WHERE mls_epoch = ? AND satisfied_in_epoch IS NULL`,
          verified.parentEpoch,
        )
        .toArray()) {
        const tDev = pr.target_device_id !== null ? Number(pr.target_device_id) : -1;
        const tLeaf = pr.target_leaf_index !== null ? Number(pr.target_leaf_index) : -1;
        const satisfied =
          tDev > 0 ? !nextDeviceSet.has(tDev) : tLeaf < 0 || removedLeafSet.has(tLeaf);
        if (satisfied) {
          referencedProposalRefs.push(toUint8Array(pr.proposal_ref));
          referencedProposalBlobs.push(toUint8Array(pr.proposal_blob));
        }
      }

      // Determine surviving online accounts (excluding committer's account and removed devices!)
      const survivingOnlineAccounts = this.#getSurvivingOnlineAccountsInsideTx(
        params.callerAccountId,
        removedDeviceIds,
        removedLeafSet,
      );

      // If sole online surviving account, finalize immediately!
      if (survivingOnlineAccounts.size === 0) {
        const fin = this.#finalizeCommitDirectInsideTx({
          parentEpoch: verified.parentEpoch,
          targetEpoch: verified.newEpoch,
          committerDeviceId: params.callerDeviceId,
          commitBlob: params.commitBytes,
          confirmedTranscriptHash: verified.confirmedTranscriptHash,
          interimTranscriptHash: verified.interimTranscriptHash,
          nextPublicGroupBlob: verified.nextPublicGroupBlob,
          nextMembers: verified.members,
          mlsRekeyRequired: verified.mlsRekeyRequired,
          referencedProposalRefs,
          removedLeafIndices,
          welcomes: params.welcomes,
          nowMs: params.nowMs,
        });
        return {
          ok: true as const,
          status: "finalized" as const,
          parentEpoch: verified.parentEpoch,
          mlsEpoch: fin.mlsEpoch,
          commitSha256: verified.commitSha256,
          seq: fin.seq,
        };
      }

      // Otherwise stage tentative commit, hold Welcomes back, schedule timeout alarm, broadcast mls_commit_tentative!
      const deadlineMs = params.nowMs + MLS_TENTATIVE_DEADLINE_MS;
      this.ctx.storage.sql.exec("DELETE FROM party_mls_commit_acks");
      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_tentative_commit (
           id, parent_epoch, target_epoch, commit_sha256, committer_account_id,
           committer_device_id, roster_rev, commit_blob, staged_public_group_blob,
           staged_welcomes_blob, deadline_ms, created_at_ms, staged_confirmed_hash,
           staged_interim_hash, staged_mls_rekey_required, referenced_proposal_refs,
           removed_account_ids_blob, removed_leaf_indices_blob, staged_members_blob
         ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        verified.parentEpoch,
        verified.newEpoch,
        verified.commitSha256,
        params.callerAccountId,
        params.callerDeviceId,
        meta.roster_rev,
        params.commitBytes,
        verified.nextPublicGroupBlob,
        encodeStagedWelcomes(params.welcomes),
        deadlineMs,
        params.nowMs,
        verified.confirmedTranscriptHash,
        verified.interimTranscriptHash,
        verified.mlsRekeyRequired ? 1 : 0,
        encodeBytesList(referencedProposalRefs),
        encodeU64List(Array.from(removedAccountIds)),
        encodeU32List(removedLeafIndices),
        encodeMlsDsMembers(verified.members),
      );
      this.#scheduleTimer(TIMER_KIND.MLS_TENTATIVE_TIMEOUT, 0, deadlineMs);

      this.#broadcastMp2({
        v: 2,
        t: "mls_commit_tentative",
        type: "mls_commit_tentative",
        group_id_b64: bytesToBase64(toUint8Array(psRow.group_id)),
        parent_epoch: verified.parentEpoch,
        target_epoch: verified.newEpoch,
        commit_sha256_b64: bytesToBase64(verified.commitSha256),
        commit_blob_b64: bytesToBase64(params.commitBytes),
        commit_blob_b64u: bytesToBase64Url(params.commitBytes),
        proposals_b64: referencedProposalBlobs.map((b) => bytesToBase64(b)),
        proposals_b64u: referencedProposalBlobs.map((b) => bytesToBase64Url(b)),
        deadline_ms: deadlineMs,
      });

      return {
        ok: true as const,
        status: "tentative" as const,
        parentEpoch: verified.parentEpoch,
        mlsEpoch: verified.parentEpoch,
        commitSha256: verified.commitSha256,
        deadlineMs,
      };
    });

    if (tx.ok && tx.status === "tentative") {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async submitMlsCommitAck(params: {
    accountId: number;
    deviceId: number;
    targetEpoch: number;
    commitSha256: Uint8Array;
    status: 1 | 2;
    epochAuthHash: Uint8Array | null;
    ackSig: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        outcome: "pending" | "finalized" | "discarded";
        mlsEpoch?: number;
        seq?: number;
        ackedAccounts?: number;
        requiredAccounts?: number;
        reason?: string;
        strikes5m?: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(params.accountId) || !isValidSafeId(params.deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    if (
      params.commitSha256.byteLength !== 32 ||
      params.ackSig.byteLength !== 64 ||
      (params.status !== 1 && params.status !== 2)
    ) {
      return { ok: false, status: 400, error: "invalid_commit_ack" };
    }

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };

      const tent = this.ctx.storage.sql
        .exec("SELECT * FROM party_mls_tentative_commit WHERE id = 1")
        .toArray()[0];
      if (!tent) {
        return { ok: false as const, status: 404, error: "no_tentative_commit" };
      }
      const parentEpoch = Number(tent.parent_epoch);
      const targetEpoch = Number(tent.target_epoch);
      const expectedSha = toUint8Array(tent.commit_sha256);
      const committerAccountId = Number(tent.committer_account_id);
      const removedAccts = new Set(decodeU64List(toUint8Array(tent.removed_account_ids_blob)));

      if (targetEpoch !== params.targetEpoch || !bytesEqual(expectedSha, params.commitSha256)) {
        return { ok: false as const, status: 409, error: "tentative_commit_mismatch" };
      }

      // Check deadline BEFORE inserting any late ACK so a late ACK can NEVER rescue an expired deadline!
      if (params.nowMs >= Number(tent.deadline_ms)) {
        const evalRes = this.#evaluateTentativeCommitInsideTx(params.nowMs, true);
        if (evalRes.outcome === "finalized") {
          return {
            ok: true as const,
            outcome: "finalized" as const,
            mlsEpoch: evalRes.mlsEpoch,
            seq: evalRes.seq,
          };
        }
        if (evalRes.outcome === "discarded") {
          return {
            ok: true as const,
            outcome: "discarded" as const,
            reason: evalRes.reason,
            strikes5m: evalRes.strikes5m,
          };
        }
        return { ok: false as const, status: 409, error: "tentative_commit_expired" };
      }

      if (params.accountId === committerAccountId) {
        return { ok: false as const, status: 403, error: "committer_account_cannot_vote" };
      }
      if (removedAccts.has(params.accountId)) {
        return { ok: false as const, status: 403, error: "removed_account_cannot_vote" };
      }
      if (!this.#isDeviceOnlineMp2InsideTx(params.accountId, params.deviceId)) {
        return { ok: false as const, status: 403, error: "ack_device_offline" };
      }

      const psRow = this.ctx.storage.sql
        .exec("SELECT group_id, public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0];
      if (!psRow) return { ok: false as const, status: 409, error: "mls_not_initialized" };

      const verified = wasmMlsDsVerifyCommitAck({
        publicGroupBlob: toUint8Array(psRow.public_group_blob),
        expectedGroupId: toUint8Array(psRow.group_id),
        expectedParentEpoch: parentEpoch,
        expectedTargetEpoch: targetEpoch,
        expectedCommitSha256: expectedSha,
        accountId: params.accountId,
        deviceId: params.deviceId,
        status: params.status,
        epochAuthHash: params.epochAuthHash,
        ackSig: params.ackSig,
      });
      if (!verified.ok) {
        return { ok: false as const, status: 400, error: `ack_${verified.code}` };
      }

      // Ensure removed leaf device cannot vote even if sibling device survives!
      const removedLeafSet = new Set(decodeU32List(toUint8Array(tent.removed_leaf_indices_blob)));
      if (removedLeafSet.has(verified.leafIndex)) {
        return { ok: false as const, status: 403, error: "removed_device_cannot_vote" };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO party_mls_commit_acks (
           target_epoch, commit_sha256, account_id, device_id, status, ack_auth_hash, ack_sig
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(target_epoch, device_id) DO UPDATE SET
           status = excluded.status,
           ack_auth_hash = excluded.ack_auth_hash,
           ack_sig = excluded.ack_sig`,
        targetEpoch,
        expectedSha,
        params.accountId,
        params.deviceId,
        params.status,
        params.epochAuthHash,
        params.ackSig,
      );

      const evalRes = this.#evaluateTentativeCommitInsideTx(params.nowMs, false);
      if (evalRes.outcome === "finalized") {
        return {
          ok: true as const,
          outcome: "finalized" as const,
          mlsEpoch: evalRes.mlsEpoch,
          seq: evalRes.seq,
        };
      }
      if (evalRes.outcome === "discarded") {
        return {
          ok: true as const,
          outcome: "discarded" as const,
          reason: evalRes.reason,
          strikes5m: evalRes.strikes5m,
        };
      }
      if (evalRes.outcome === "pending") {
        return {
          ok: true as const,
          outcome: "pending" as const,
          ackedAccounts: evalRes.ackedAccounts,
          requiredAccounts: evalRes.requiredAccounts,
        };
      }
      return { ok: false as const, status: 404, error: "no_tentative_commit" };
    });

    if (tx.ok && tx.outcome !== "pending") {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async getMlsCommits(
    fromEpoch: number,
    limit: number,
    nowMs = Date.now(),
    caller?: { accountId: number; deviceId: number },
  ): Promise<
    | {
        ok: true;
        currentEpoch: number;
        minAllowedEpoch: number;
        mlsRekeyRequired: boolean;
        commits: Array<{
          mlsEpoch: number;
          seq: number;
          committerDeviceId: number;
          confirmedTranscriptHash: Uint8Array;
          commitBlob: Uint8Array;
          referencedProposals: Uint8Array[];
          createdAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };

    const safeFrom = Number.isSafeInteger(fromEpoch) && fromEpoch >= 1 ? fromEpoch : 1;
    const safeLimit =
      Number.isSafeInteger(limit) && limit >= 1 ? Math.min(limit, 32) : 32;

    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      if (caller) {
        const orgDec = await evaluateAccountAccessToOrgParty(
          this.env.CONTROL_DB,
          preMeta.org_id,
          preMeta.group_id,
          caller.accountId,
          nowMs,
        );
        if (!orgDec.allowed) {
          await this.enforceOrgPolicy(nowMs);
          return { ok: false, status: 404, error: "not_found" };
        }
      }
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };
      if (caller) {
        const authCheck = this.#isMlsCallerDeviceAuthorizedInsideTx(caller.accountId, caller.deviceId);
        if (!authCheck.ok) return authCheck;
      }

      const rows = this.ctx.storage.sql
        .exec(
          `SELECT mls_epoch, seq, committer_device_id, confirmed_transcript_hash,
                  commit_blob, referenced_proposal_refs, created_at_ms
           FROM party_mls_commits
           WHERE mls_epoch >= ?
           ORDER BY mls_epoch ASC
           LIMIT ?`,
          safeFrom,
          safeLimit,
        )
        .toArray();

      const commits = rows.map((r) => {
        const refs = decodeBytesList(toUint8Array(r.referenced_proposal_refs));
        const referencedProposals: Uint8Array[] = [];
        for (const pref of refs) {
          const pRow = this.ctx.storage.sql
            .exec("SELECT proposal_blob FROM party_mls_proposals WHERE proposal_ref = ?", pref)
            .toArray()[0];
          if (pRow) {
            referencedProposals.push(toUint8Array(pRow.proposal_blob));
          }
        }
        return {
          mlsEpoch: Number(r.mls_epoch),
          seq: Number(r.seq),
          committerDeviceId: Number(r.committer_device_id),
          confirmedTranscriptHash: toUint8Array(r.confirmed_transcript_hash),
          commitBlob: toUint8Array(r.commit_blob),
          referencedProposals,
          createdAtMs: Number(r.created_at_ms),
        };
      });

      return {
        ok: true as const,
        currentEpoch: meta.mls_epoch,
        minAllowedEpoch: meta.min_allowed_mls_epoch,
        mlsRekeyRequired: meta.mls_rekey_required === 1,
        commits,
      };
    });
  }

  async getPendingMlsProposals(
    nowMs = Date.now(),
    caller?: { accountId: number; deviceId: number },
  ): Promise<
    | {
        ok: true;
        mlsEpoch: number;
        minAllowedEpoch: number;
        mlsRekeyRequired: boolean;
        proposals: Array<{
          proposalRowId: number;
          mlsEpoch: number;
          proposalRef: Uint8Array;
          proposalKind: number;
          targetDeviceId: number | null;
          targetLeafIndex: number | null;
          proposalBlob: Uint8Array;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      if (caller) {
        const orgDec = await evaluateAccountAccessToOrgParty(
          this.env.CONTROL_DB,
          preMeta.org_id,
          preMeta.group_id,
          caller.accountId,
          nowMs,
        );
        if (!orgDec.allowed) {
          await this.enforceOrgPolicy(nowMs);
          return { ok: false, status: 404, error: "not_found" };
        }
      }
    }
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };
      if (caller) {
        const authCheck = this.#isMlsCallerDeviceAuthorizedInsideTx(caller.accountId, caller.deviceId);
        if (!authCheck.ok) return authCheck;
      }

      const rows = this.ctx.storage.sql
        .exec(
          `SELECT proposal_row_id, mls_epoch, proposal_ref, proposal_kind,
                  target_device_id, target_leaf_index, proposal_blob
           FROM party_mls_proposals
           WHERE satisfied_in_epoch IS NULL
           ORDER BY proposal_row_id ASC`,
        )
        .toArray();
      return {
        ok: true as const,
        mlsEpoch: meta.mls_epoch,
        minAllowedEpoch: meta.min_allowed_mls_epoch,
        mlsRekeyRequired: meta.mls_rekey_required === 1,
        proposals: rows.map((r) => ({
          proposalRowId: Number(r.proposal_row_id),
          mlsEpoch: Number(r.mls_epoch),
          proposalRef: toUint8Array(r.proposal_ref),
          proposalKind: Number(r.proposal_kind),
          targetDeviceId: r.target_device_id === null ? null : Number(r.target_device_id),
          targetLeafIndex: r.target_leaf_index === null ? null : Number(r.target_leaf_index),
          proposalBlob: toUint8Array(r.proposal_blob),
        })),
      };
    });
  }

  async getMlsWelcome(
    deviceId: number,
    nowMs = Date.now(),
    callerAccountId?: number,
  ): Promise<
    | {
        ok: true;
        partyDsPubkey: Uint8Array | null;
        welcome: {
          welcomeId: number;
          mlsEpoch: number;
          targetDeviceId: number;
          kpRef: Uint8Array;
          welcomeBlob: Uint8Array;
          welcomeAuthBlob: Uint8Array;
          createdAtMs: number;
        } | null;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }
    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      if (callerAccountId !== undefined) {
        const orgDec = await evaluateAccountAccessToOrgParty(
          this.env.CONTROL_DB,
          preMeta.org_id,
          preMeta.group_id,
          callerAccountId,
          nowMs,
        );
        if (!orgDec.allowed) {
          await this.enforceOrgPolicy(nowMs);
          return { ok: false, status: 404, error: "not_found" };
        }
      }
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      // P2-6: Require membership OR pending KeyPackage OR Welcome for deviceId BEFORE checking e2ee_mode
      // so non-members always receive uniform 404 (zero party existence / mode oracle!).
      const mlsRow = this.ctx.storage.sql
        .exec("SELECT account_id, device_gen FROM party_mls_members WHERE device_id = ?", deviceId)
        .toArray()[0];
      const devRow = this.ctx.storage.sql
        .exec("SELECT account_id, device_gen FROM party_members WHERE device_id = ?", deviceId)
        .toArray()[0];
      const kpRow = this.ctx.storage.sql
        .exec(
          "SELECT account_id FROM party_mls_key_packages WHERE device_id = ? AND consumed_at_ms IS NULL LIMIT 1",
          deviceId,
        )
        .toArray()[0];
      const row = this.ctx.storage.sql
        .exec(
          `SELECT welcome_id, mls_epoch, target_device_id, kp_ref,
                  welcome_blob, welcome_auth_blob, created_at_ms
           FROM party_mls_welcomes
           WHERE target_device_id = ?
           ORDER BY welcome_id ASC
           LIMIT 1`,
          deviceId,
        )
        .toArray()[0];

      if (!mlsRow && !devRow && !kpRow && !row) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      if (callerAccountId !== undefined) {
        const banned =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_bans WHERE account_id = ?", callerAccountId)
            .toArray().length > 0;
        if (banned) return { ok: false as const, status: 404, error: "not_found" };
        if (
          (mlsRow && Number(mlsRow.account_id) !== callerAccountId) ||
          (devRow && Number(devRow.account_id) !== callerAccountId) ||
          (kpRow && Number(kpRow.account_id) !== callerAccountId)
        ) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
      }
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };

      const effectiveGen = Math.max(
        mlsRow ? Number(mlsRow.device_gen ?? 1) : 1,
        devRow ? Number(devRow.device_gen ?? 1) : 1,
      );
      if (this.#isDeviceRevokedInsideTx(deviceId, effectiveGen)) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      const psRow = this.ctx.storage.sql
        .exec("SELECT party_ds_pubkey FROM party_mls_public_state WHERE id = 1")
        .toArray()[0];

      return {
        ok: true as const,
        partyDsPubkey: psRow ? toUint8Array(psRow.party_ds_pubkey) : null,
        welcome: row
          ? {
              welcomeId: Number(row.welcome_id),
              mlsEpoch: Number(row.mls_epoch),
              targetDeviceId: Number(row.target_device_id),
              kpRef: toUint8Array(row.kp_ref),
              welcomeBlob: toUint8Array(row.welcome_blob),
              welcomeAuthBlob: toUint8Array(row.welcome_auth_blob),
              createdAtMs: Number(row.created_at_ms),
            }
          : null,
      };
    });
  }

  async ackMlsWelcome(
    deviceId: number,
    welcomeId: number,
    callerAccountId?: number,
  ): Promise<{ ok: true; deleted: boolean } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    if (!isValidSafeId(deviceId)) {
      return { ok: false, status: 403, error: "e2ee_device_id_required" };
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };

      // P2-6: Uniform 404 for non-members without membership, pending KeyPackage, or Welcome!
      const mlsRow = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_mls_members WHERE device_id = ?", deviceId)
        .toArray()[0];
      const devRow = this.ctx.storage.sql
        .exec("SELECT account_id FROM party_members WHERE device_id = ?", deviceId)
        .toArray()[0];
      const kpRow = this.ctx.storage.sql
        .exec(
          "SELECT account_id FROM party_mls_key_packages WHERE device_id = ? AND consumed_at_ms IS NULL LIMIT 1",
          deviceId,
        )
        .toArray()[0];
      const hasWelcome =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_mls_welcomes WHERE target_device_id = ? LIMIT 1", deviceId)
          .toArray().length > 0;
      if (!mlsRow && !devRow && !kpRow && !hasWelcome) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      if (callerAccountId !== undefined) {
        const banned =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM party_bans WHERE account_id = ?", callerAccountId)
            .toArray().length > 0;
        if (banned) return { ok: false as const, status: 404, error: "not_found" };
        if (
          (mlsRow && Number(mlsRow.account_id) !== callerAccountId) ||
          (devRow && Number(devRow.account_id) !== callerAccountId) ||
          (kpRow && Number(kpRow.account_id) !== callerAccountId)
        ) {
          return { ok: false as const, status: 404, error: "not_found" };
        }
      }
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };

      if (Number.isSafeInteger(welcomeId) && welcomeId >= 1) {
        const cur = this.ctx.storage.sql
          .exec(
            "SELECT 1 FROM party_mls_welcomes WHERE welcome_id = ? AND target_device_id = ?",
            welcomeId,
            deviceId,
          )
          .toArray();
        this.ctx.storage.sql.exec(
          "DELETE FROM party_mls_welcomes WHERE welcome_id = ? AND target_device_id = ?",
          welcomeId,
          deviceId,
        );
        return { ok: true as const, deleted: cur.length > 0 };
      }

      // Idempotent delete all welcomes for deviceId if welcomeId omitted (epoch ack)
      const cur = this.ctx.storage.sql
        .exec("SELECT 1 FROM party_mls_welcomes WHERE target_device_id = ? LIMIT 1", deviceId)
        .toArray();
      this.ctx.storage.sql.exec("DELETE FROM party_mls_welcomes WHERE target_device_id = ?", deviceId);
      return { ok: true as const, deleted: cur.length > 0 };
    });
  }

  async deleteUnconsumedMlsKeyPackage(kpRef: Uint8Array): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasParty || kpRef.byteLength !== 32) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "DELETE FROM party_mls_key_packages WHERE kp_ref = ? AND consumed_at_ms IS NULL",
        kpRef,
      );
    });
  }

  async getMlsMemberAccountIds(
    nowMs = Date.now(),
    caller?: { accountId: number; deviceId: number },
  ): Promise<
    { ok: true; e2eeMode: number; accountIds: number[] } | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      if (caller) {
        const orgDec = await evaluateAccountAccessToOrgParty(
          this.env.CONTROL_DB,
          preMeta.org_id,
          preMeta.group_id,
          caller.accountId,
          nowMs,
        );
        if (!orgDec.allowed) {
          await this.enforceOrgPolicy(nowMs);
          return { ok: false, status: 404, error: "not_found" };
        }
      }
    }
    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (caller) {
        const authCheck = this.#isMlsCallerDeviceAuthorizedInsideTx(caller.accountId, caller.deviceId);
        if (!authCheck.ok) return authCheck;
      }
      const ids = new Set<number>();
      for (const r of this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_members")
        .toArray()) {
        ids.add(Number(r.account_id));
      }
      for (const r of this.ctx.storage.sql
        .exec("SELECT DISTINCT account_id FROM party_mls_members")
        .toArray()) {
        ids.add(Number(r.account_id));
      }
      return { ok: true as const, e2eeMode: meta.e2ee_mode, accountIds: Array.from(ids) };
    });
  }

  /**
   * Lists unconsumed, unexpired pending MLS join KeyPackages for active E2EE party members
   * (`GET /v1/parties/:id/mls/key-packages`), enabling reliable catch-up when a joiner posts
   * `/mls/join` while an existing member's WebSocket is connecting or reconnecting.
   */
  async listPendingMlsJoinRequests(
    nowMs = Date.now(),
    caller?: { accountId: number; deviceId: number },
  ): Promise<
    | {
        ok: true;
        keyPackages: Array<{
          kpId: number;
          accountId: number;
          deviceId: number;
          inviteId: number | null;
          kpRef: Uint8Array;
          kpBlob: Uint8Array;
          joinProof: Uint8Array | null;
          expiresAtMs: number;
          createdAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasParty) return { ok: false, status: 404, error: "not_found" };
    const preMeta = this.#getMeta();
    if (preMeta.state !== 0) return { ok: false, status: 404, error: "not_found" };
    if (preMeta.org_id !== null) {
      const fresh = await this.#checkOrgPolicyFreshness(nowMs);
      if (!fresh.ok) {
        return {
          ok: false,
          status: fresh.reason === "org_policy_unavailable" ? 503 : 404,
          error: fresh.reason,
        };
      }
      if (caller) {
        const orgDec = await evaluateAccountAccessToOrgParty(
          this.env.CONTROL_DB,
          preMeta.org_id,
          preMeta.group_id,
          caller.accountId,
          nowMs,
        );
        if (!orgDec.allowed) {
          await this.enforceOrgPolicy(nowMs);
          return { ok: false, status: 404, error: "not_found" };
        }
      }
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.#getMeta();
      if (meta.state !== 0) return { ok: false as const, status: 404, error: "not_found" };
      if (meta.e2ee_mode !== 1) return { ok: false as const, status: 400, error: "party_not_e2ee" };
      if (caller) {
        const authCheck = this.#isMlsCallerDeviceAuthorizedInsideTx(caller.accountId, caller.deviceId);
        if (!authCheck.ok) return authCheck;
      }

      const rows = this.ctx.storage.sql
        .exec(
          `SELECT kp.kp_id, kp.account_id, kp.device_id, kp.invite_id, kp.kp_ref,
                  kp.kp_blob, kp.join_proof, kp.expires_at_ms, kp.created_at_ms
           FROM party_mls_key_packages kp
           LEFT JOIN party_bans b ON b.account_id = kp.account_id
           WHERE kp.consumed_at_ms IS NULL
             AND kp.expires_at_ms > ?
             AND b.account_id IS NULL
           ORDER BY kp.kp_id ASC
           LIMIT 64`,
          nowMs,
        )
        .toArray();

      return {
        ok: true as const,
        keyPackages: rows.map((r) => ({
          kpId: Number(r.kp_id),
          accountId: Number(r.account_id),
          deviceId: Number(r.device_id),
          inviteId: r.invite_id === null ? null : Number(r.invite_id),
          kpRef: toUint8Array(r.kp_ref),
          kpBlob: toUint8Array(r.kp_blob),
          joinProof: r.join_proof === null ? null : toUint8Array(r.join_proof),
          expiresAtMs: Number(r.expires_at_ms),
          createdAtMs: Number(r.created_at_ms),
        })),
      };
    });
  }
}

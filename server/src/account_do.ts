import { DurableObject } from "cloudflare:workers";
import {
  bytesEqual,
  bytesToBase64Url,
  closeQuietly,
  decodeAttachment,
  encodeAttachment,
  encodeErrorFrame,
  encodeHelloAck,
  encodeInboxAcked,
  encodeInboxNotify,
  encodePartyInviteNotify,
  encodePresenceDelta,
  encodePresenceSnapshot,
  encodeSocialEvent,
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
  type WirePresenceEntry,
  type WsAttachment,
} from "./binary";
import {
  CLOUD_CWT_TTL_SEC,
  CLOUD_SESSION_TTL_MS,
  decryptCloudSigningSeed,
  encryptCloudSigningSeed,
  generateCloudSessionToken,
  hashCloudSessionSecret,
  importEd25519Seed,
  isDevFallbackKekAllowed,
  mintServerDeviceCwt,
  MissingCryptoSecretError,
  sanitizeClientKind,
} from "./cloud_crypto";
import type { AccountBootstrap, AuthOutcome, Env } from "./types";
import {
  wasmComputeSafetyNumber,
  wasmMlsVerifyDeviceBinding,
  wasmMlsVerifyDeviceList,
  wasmMlsVerifyRootRotation,
  wasmValidateMp1ClientFrame,
  wasmValidatePubkeyStrict,
  wasmVerifyDeviceCwt,
  wasmVerifyEncSubkeyCert,
  wasmVerifyRfc9421,
} from "./wasm_bridge";

const MAX_INBOX_DROPS_GLOBAL = 64;
const MAX_INBOX_BYTES_GLOBAL = 2 * 1024 * 1024;
const MAX_INBOX_DROPS_PER_SENDER = 16;
const MAX_INBOX_BYTES_PER_SENDER = 512 * 1024;
const INBOX_SEND_BURST_MICRO = 10_000_000; // 10 drops burst
const INBOX_SEND_REFILL_MILLI_PER_SEC = 100; // 1 drop per 10s sustained
const VALID_CIPHERTEXT_BUCKETS = new Set([1024, 4096, 16384, 65536]);

const MAX_ACTIVE_DEVICES = 8;
const MAX_CLOUD_ACTIVE_DEVICES = 32;
const MAX_CLOUD_SESSIONS = 32;
const MAX_FRIENDS = 256;
const MAX_EDGES_PER_NONFRIEND_STATE = 256;
const MAX_SOLO_PARTIES = 2;
const MAX_MULTI_PARTIES = 4;
const MAX_TOTAL_ACTIVE_PARTIES = MAX_SOLO_PARTIES + MAX_MULTI_PARTIES;
const MAX_DEVICE_NONCES = 4096;
const MAX_ROOT_NONCES = 256;
const MAX_PENDING_PARTY_INVITES = 64;
const MAX_WEB_SESSIONS = 16;
const MAX_PASSKEYS = 8;
const WEB_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_DEVICE_LINKS = 3;
const DEVICE_LINK_TTL_MS = 5 * 60 * 1000;
const DEVICE_LINK_COLLECTED_RETRY_MS = 60 * 1000;
const MAX_LINK_NONCES = 256;
const LIVENESS_SWEEP_MS = 30_000;
const LIVENESS_TIMEOUT_MS = 45_000;
const PING_INTERVAL_MS = 20_000;
const GLOBAL_ONLINE_TTL_MS = 6 * 60 * 60 * 1000;
const HANDLE_CHANGE_COOLDOWN_MS = 7 * 24 * 60 * 60 * 1000;
const HANDLE_LOCK_TTL_MS = 30_000;
const MAX_OUTBOX_BACKOFF_MS = 15 * 60_000;

const TIMER_KIND = {
  LIVENESS: 1,
  PRUNE: 2,
  OUTBOX: 3,
} as const;

const OUTBOX_KIND = {
  EVICT_PARTY_DEVICE: 1,
  BLOCK_PURGE_PEER: 2,
  UNFRIEND_PEER: 3,
  EVICT_BLOCKED_FROM_PARTY: 4,
} as const;

// Exact micro-token buckets (1 token = 1_000_000 micro-tokens; 1 ms * 1 milli/s = 1 micro-token)
const HTTP_RATE_CAP_MICRO = 30_000_000; // burst 30
const HTTP_RATE_REFILL_MILLI_PER_SEC = 1000; // 1 req/s = 60/min

const WS_PRESENCE_CAP_MICRO = 10_000_000; // burst 10
const WS_PRESENCE_REFILL_MILLI_PER_SEC = 5000; // 5/s

export interface DeviceRecord {
  device_id: number;
  pubkey: Uint8Array;
  label: string;
  cwt_bytes: Uint8Array;
  cwt_expires_ms: number;
  generation: number;
  pop_verified: boolean;
  created_at_ms: number;
  revoked_at_ms: number | null;
}

export interface AuthenticateParams {
  keyid: string;
  method: string;
  authority: string;
  path: string;
  query: string;
  contentType: string | null;
  contentDigest: string | null;
  hasContentEncoding: boolean;
  signatureInput: string;
  signatureHeader: string;
  body: Uint8Array;
  nowMs: number;
  isPriorityRevoke: boolean;
}

export class AccountDO extends DurableObject<Env> {
  #initPromise: Promise<void> | null = null;
  #initialized = false;
  #hasAccount = false;
  #metaCache = new WeakMap<WebSocket, WsAttachment>();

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
              .exec(
                "SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'account_meta'",
              )
              .toArray();
            if (exists.length > 0) {
              const row = this.ctx.storage.sql
                .exec("SELECT account_id FROM account_meta WHERE id = 1")
                .toArray();
              this.#hasAccount = row.length > 0;
              if (this.#hasAccount) {
                this.#ensureWebSessionsSchema();
                this.#ensureDeviceLinksSchema();
                this.#ensureInboxSchema();
                this.#ensureCloudAccountSchema();
                this.#ensureMlsSchema();
              }
            } else {
              this.#hasAccount = false;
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
      CREATE TABLE IF NOT EXISTS account_meta (
        id                   INTEGER PRIMARY KEY CHECK (id = 1),
        account_id           INTEGER NOT NULL,
        root_pubkey          BLOB NOT NULL CHECK (length(root_pubkey) = 32),
        handle               TEXT NOT NULL,
        status               INTEGER NOT NULL DEFAULT 0,
        social_epoch         INTEGER NOT NULL DEFAULT 1,
        handle_changed_ms    INTEGER NOT NULL DEFAULT 0,
        handle_lock_until_ms INTEGER NOT NULL DEFAULT 0,
        created_at_ms        INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS devices (
        device_id           INTEGER PRIMARY KEY,
        pubkey              BLOB NOT NULL CHECK (length(pubkey) = 32),
        label               TEXT NOT NULL DEFAULT '',
        cwt_bytes           BLOB NOT NULL,
        cwt_expires_ms      INTEGER NOT NULL,
        generation          INTEGER NOT NULL DEFAULT 1,
        pop_verified        INTEGER NOT NULL DEFAULT 0 CHECK (pop_verified IN (0, 1)),
        created_at_ms       INTEGER NOT NULL,
        revoked_at_ms       INTEGER
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_active_pubkey
        ON devices(pubkey) WHERE revoked_at_ms IS NULL;

      CREATE TABLE IF NOT EXISTS nonce_replay (
        nonce_id            INTEGER PRIMARY KEY AUTOINCREMENT,
        nonce_key           BLOB NOT NULL UNIQUE,
        expires_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_nonce_exp ON nonce_replay(expires_at_ms);

      CREATE TABLE IF NOT EXISTS nonce_replay_root (
        nonce_id            INTEGER PRIMARY KEY AUTOINCREMENT,
        nonce_key           BLOB NOT NULL UNIQUE,
        expires_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_nonce_root_exp ON nonce_replay_root(expires_at_ms);

      CREATE TABLE IF NOT EXISTS active_party_memberships (
        membership_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id           INTEGER NOT NULL,
        party_id            INTEGER NOT NULL,
        party_epoch         INTEGER NOT NULL,
        visibility          INTEGER NOT NULL,
        joined_at_ms        INTEGER NOT NULL,
        UNIQUE (device_id, party_id)
      );

      CREATE TABLE IF NOT EXISTS social_edges (
        peer_account_id     INTEGER PRIMARY KEY,
        state               INTEGER NOT NULL CHECK (state IN (0, 1, 2, 3)),
        updated_at_ms       INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS presence_subscribers (
        subscriber_account_id INTEGER PRIMARY KEY,
        social_epoch        INTEGER NOT NULL,
        granted_at_ms       INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS friend_presence_cache (
        peer_account_id     INTEGER PRIMARY KEY,
        status              INTEGER NOT NULL,
        joinable_party_id   INTEGER NOT NULL,
        updated_ms          INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS device_sessions (
        device_id           INTEGER PRIMARY KEY,
        session_id          INTEGER NOT NULL,
        visibility          INTEGER NOT NULL CHECK (visibility IN (0, 1, 2, 3)),
        share_party         INTEGER NOT NULL DEFAULT 1 CHECK (share_party IN (0, 1)),
        connected_at_ms     INTEGER NOT NULL,
        last_pong_ms        INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS mp2_live_sessions (
        party_id            INTEGER NOT NULL,
        device_id           INTEGER NOT NULL,
        visibility          INTEGER NOT NULL,
        updated_at_ms       INTEGER NOT NULL,
        PRIMARY KEY (party_id, device_id)
      );

      -- Composite PK prevents per-party autoincrement party_invite_id collisions across parties!
      CREATE TABLE IF NOT EXISTS pending_party_invites (
        party_id            INTEGER NOT NULL,
        party_invite_id     INTEGER NOT NULL,
        from_account_id     INTEGER NOT NULL,
        expires_at_ms       INTEGER NOT NULL,
        created_at_ms       INTEGER NOT NULL,
        PRIMARY KEY (party_id, party_invite_id)
      );

      -- bucket_id > 0: HTTP device bucket; bucket_id = 0: HTTP root bucket; bucket_id < 0: WS presence bucket (-device_id)
      CREATE TABLE IF NOT EXISTS rate_buckets (
        bucket_id           INTEGER PRIMARY KEY,
        tokens_micro        INTEGER NOT NULL,
        last_refill_ms      INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS outbox (
        outbox_id           INTEGER PRIMARY KEY AUTOINCREMENT,
        kind                INTEGER NOT NULL,
        target_id           INTEGER NOT NULL,
        payload_blob        BLOB NOT NULL,
        attempts            INTEGER NOT NULL DEFAULT 0,
        next_retry_ms       INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS timers (
        timer_id            INTEGER PRIMARY KEY AUTOINCREMENT,
        due_ms              INTEGER NOT NULL,
        kind                INTEGER NOT NULL,
        target_id           INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_timers_due ON timers(due_ms);
    `);
    this.#ensureWebSessionsSchema();
    this.#ensureDeviceLinksSchema();
    this.#ensureInboxSchema();
    this.#ensureCloudAccountSchema();
    this.#ensureMlsSchema();
  }

  #ensureMlsSchema(): void {
    const metaCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(account_meta)")
      .toArray()
      .map((r) => String(r.name));
    if (!metaCols.includes("root_gen")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE account_meta ADD COLUMN root_gen INTEGER NOT NULL DEFAULT 1 CHECK (root_gen >= 1)",
      );
    }

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS mls_reserved_devices (
        device_id      INTEGER PRIMARY KEY,
        reserved_at_ms INTEGER NOT NULL,
        expires_at_ms  INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_mls_reserved_devices_exp ON mls_reserved_devices(expires_at_ms);

      CREATE TABLE IF NOT EXISTS mls_device_bindings (
        device_id      INTEGER PRIMARY KEY,
        root_gen       INTEGER NOT NULL,
        device_gen     INTEGER NOT NULL,
        client_class   INTEGER NOT NULL,
        agent_capable  INTEGER NOT NULL,
        custody_mode   INTEGER NOT NULL,
        exp_s          INTEGER NOT NULL,
        mls_sig_pubkey BLOB NOT NULL CHECK (length(mls_sig_pubkey) = 32),
        binding_blob   BLOB NOT NULL CHECK (length(binding_blob) = 236),
        updated_at_ms  INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS mls_device_lists (
        list_row_id   INTEGER PRIMARY KEY AUTOINCREMENT,
        root_gen      INTEGER NOT NULL,
        list_version  INTEGER NOT NULL UNIQUE,
        list_hash     BLOB NOT NULL CHECK (length(list_hash) = 32),
        exp_s         INTEGER NOT NULL,
        list_blob     BLOB NOT NULL,
        created_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_mls_device_lists_ver ON mls_device_lists(list_version DESC);

      CREATE TABLE IF NOT EXISTS mls_root_rotations (
        rotation_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        old_root_gen     INTEGER NOT NULL,
        new_root_gen     INTEGER NOT NULL UNIQUE,
        old_root_pubkey  BLOB NOT NULL CHECK (length(old_root_pubkey) = 32),
        new_root_pubkey  BLOB NOT NULL CHECK (length(new_root_pubkey) = 32),
        new_custody_mode INTEGER NOT NULL CHECK (new_custody_mode IN (0, 1)),
        stmt_blob        BLOB NOT NULL,
        created_at_ms    INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS room_handoff_nonces (
        nonce_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        nonce_hash     BLOB NOT NULL UNIQUE CHECK (length(nonce_hash) = 32),
        expires_at_ms  INTEGER NOT NULL,
        consumed_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_room_handoff_nonces_exp ON room_handoff_nonces(expires_at_ms);
    `);
  }

  #ensureCloudAccountSchema(): void {
    const metaCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(account_meta)")
      .toArray()
      .map((r) => String(r.name));
    if (!metaCols.includes("custody_mode")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE account_meta ADD COLUMN custody_mode INTEGER NOT NULL DEFAULT 1 CHECK (custody_mode IN (0, 1))",
      );
    }
    if (!metaCols.includes("account_signing_seed_enc")) {
      this.ctx.storage.sql.exec("ALTER TABLE account_meta ADD COLUMN account_signing_seed_enc BLOB");
    }
    if (!metaCols.includes("recovery_email_masked")) {
      this.ctx.storage.sql.exec("ALTER TABLE account_meta ADD COLUMN recovery_email_masked TEXT");
    }

    const devCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(devices)")
      .toArray()
      .map((r) => String(r.name));
    if (!devCols.includes("last_used_at_ms")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE devices ADD COLUMN last_used_at_ms INTEGER NOT NULL DEFAULT 0",
      );
    }

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS cloud_sessions (
        session_id      INTEGER PRIMARY KEY,
        token_hash      BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
        device_id       INTEGER NOT NULL,
        client_kind     TEXT NOT NULL DEFAULT 'web',
        created_at_ms   INTEGER NOT NULL,
        last_used_at_ms INTEGER NOT NULL,
        expires_at_ms   INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_cloud_sessions_exp ON cloud_sessions(expires_at_ms);
      CREATE INDEX IF NOT EXISTS idx_cloud_sessions_dev ON cloud_sessions(device_id);

      CREATE TABLE IF NOT EXISTS mp2_live_sessions (
        party_id            INTEGER NOT NULL,
        device_id           INTEGER NOT NULL,
        visibility          INTEGER NOT NULL,
        updated_at_ms       INTEGER NOT NULL,
        PRIMARY KEY (party_id, device_id)
      );
    `);
  }

  #ensureInboxSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS device_enc_keys (
        device_id     INTEGER PRIMARY KEY REFERENCES devices(device_id),
        enc_pk        BLOB NOT NULL CHECK (length(enc_pk) = 32),
        enc_cert      BLOB NOT NULL CHECK (length(enc_cert) = 161),
        iat_ms        INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dead_drop_inbox (
        drop_id           INTEGER PRIMARY KEY CHECK (drop_id BETWEEN 1 AND 9007199254740991),
        sender_account_id INTEGER NOT NULL,
        sender_device_id  INTEGER NOT NULL,
        msg_id            BLOB NOT NULL CHECK (length(msg_id) = 16),
        body_hash         BLOB NOT NULL CHECK (length(body_hash) = 32),
        suite             INTEGER NOT NULL CHECK (suite = 1),
        sender_cwt        BLOB NOT NULL CHECK (length(sender_cwt) BETWEEN 1 AND 256),
        sender_enc_cert   BLOB NOT NULL CHECK (length(sender_enc_cert) = 161),
        ciphertext        BLOB NOT NULL CHECK (length(ciphertext) IN (1024, 4096, 16384, 65536)),
        total_bytes       INTEGER NOT NULL,
        created_at_ms     INTEGER NOT NULL,
        expires_at_ms     INTEGER NOT NULL,
        UNIQUE(sender_account_id, msg_id)
      );
      CREATE INDEX IF NOT EXISTS idx_dead_drop_exp ON dead_drop_inbox(expires_at_ms);
      CREATE INDEX IF NOT EXISTS idx_dead_drop_sender ON dead_drop_inbox(sender_account_id);

      CREATE TABLE IF NOT EXISTS dead_drop_device_keys (
        drop_id          INTEGER NOT NULL REFERENCES dead_drop_inbox(drop_id) ON DELETE CASCADE,
        target_device_id INTEGER NOT NULL,
        wrapped_key      BLOB NOT NULL CHECK (length(wrapped_key) BETWEEN 32 AND 256),
        PRIMARY KEY (drop_id, target_device_id)
      );
      CREATE INDEX IF NOT EXISTS idx_dead_drop_dev ON dead_drop_device_keys(target_device_id, drop_id);

      CREATE TABLE IF NOT EXISTS inbox_send_rate (
        id             INTEGER PRIMARY KEY CHECK (id = 1),
        tokens_micro   INTEGER NOT NULL,
        last_refill_ms INTEGER NOT NULL
      );
    `);
  }

  #ensureDeviceLinksSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS device_links (
        link_id             INTEGER PRIMARY KEY,
        link_code_hash      BLOB NOT NULL UNIQUE CHECK (length(link_code_hash) = 32),
        status              INTEGER NOT NULL CHECK (status IN (0, 1, 2, 3)),
        suggested_label     TEXT NOT NULL DEFAULT '',
        device_pubkey       BLOB CHECK (device_pubkey IS NULL OR length(device_pubkey) = 32),
        device_label        TEXT NOT NULL DEFAULT '',
        requester_country   TEXT NOT NULL DEFAULT '',
        poll_token_hash     BLOB UNIQUE CHECK (poll_token_hash IS NULL OR length(poll_token_hash) = 32),
        enrolled_device_id  INTEGER,
        enrolled_cwt        BLOB CHECK (enrolled_cwt IS NULL OR length(enrolled_cwt) BETWEEN 1 AND 256),
        cwt_expires_ms      INTEGER,
        created_at_ms       INTEGER NOT NULL,
        expires_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_device_links_exp ON device_links(expires_at_ms);

      CREATE TABLE IF NOT EXISTS device_link_nonces (
        nonce_hash          BLOB PRIMARY KEY CHECK (length(nonce_hash) = 32),
        expires_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_device_link_nonces_exp ON device_link_nonces(expires_at_ms);
    `);
  }

  #ensureWebSessionsSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS web_session_meta (
        id                  INTEGER PRIMARY KEY CHECK (id = 1),
        session_epoch       INTEGER NOT NULL DEFAULT 1
      );
      INSERT OR IGNORE INTO web_session_meta (id, session_epoch) VALUES (1, 1);

      CREATE TABLE IF NOT EXISTS web_sessions (
        session_id          INTEGER PRIMARY KEY,
        token_hash          BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
        approved_device_id  INTEGER,
        approved_by_root    INTEGER NOT NULL DEFAULT 0 CHECK (approved_by_root IN (0, 1)),
        requester_country   TEXT NOT NULL DEFAULT '',
        requester_client    TEXT NOT NULL DEFAULT '',
        created_at_ms       INTEGER NOT NULL,
        last_used_at_ms     INTEGER NOT NULL,
        expires_at_ms       INTEGER NOT NULL,
        CHECK (
          (approved_by_root = 1 AND approved_device_id IS NULL)
          OR (approved_by_root = 0 AND approved_device_id IS NOT NULL)
        )
      );
      CREATE INDEX IF NOT EXISTS idx_web_sessions_exp ON web_sessions(expires_at_ms);

      CREATE TABLE IF NOT EXISTS web_passkeys (
        passkey_id          INTEGER PRIMARY KEY,
        cred_id             BLOB NOT NULL UNIQUE CHECK (length(cred_id) BETWEEN 16 AND 1023),
        cred_id_hash        BLOB NOT NULL UNIQUE CHECK (length(cred_id_hash) = 32),
        alg                 INTEGER NOT NULL CHECK (alg IN (-7, -8)),
        public_key          BLOB NOT NULL CHECK (length(public_key) IN (32, 65)),
        sign_count          INTEGER NOT NULL DEFAULT 0,
        backed_up           INTEGER NOT NULL DEFAULT 0 CHECK (backed_up IN (0, 1)),
        enrolled_by_root    INTEGER NOT NULL DEFAULT 0 CHECK (enrolled_by_root IN (0, 1)),
        label               TEXT NOT NULL DEFAULT '',
        created_at_ms       INTEGER NOT NULL,
        last_used_at_ms     INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS web_passkey_sessions (
        session_id          INTEGER PRIMARY KEY,
        token_hash          BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
        passkey_id          INTEGER NOT NULL,
        requester_country   TEXT NOT NULL DEFAULT '',
        requester_client    TEXT NOT NULL DEFAULT '',
        created_at_ms       INTEGER NOT NULL,
        last_used_at_ms     INTEGER NOT NULL,
        expires_at_ms       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_web_pk_sessions_exp ON web_passkey_sessions(expires_at_ms);
      CREATE INDEX IF NOT EXISTS idx_web_pk_sessions_pk ON web_passkey_sessions(passkey_id);

      CREATE TABLE IF NOT EXISTS party_slot_reservations (
        op_id         TEXT PRIMARY KEY,
        party_id      INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_party_slot_res_exp ON party_slot_reservations(expires_at_ms);
    `);
    // Idempotently migrate existing live AccountDO instances to track root-enrolled passkeys (Unit 4)
    const pkCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(web_passkeys)")
      .toArray()
      .map((r) => String(r.name));
    if (!pkCols.includes("enrolled_by_root")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE web_passkeys ADD COLUMN enrolled_by_root INTEGER NOT NULL DEFAULT 0 CHECK (enrolled_by_root IN (0, 1))",
      );
    }
    const apmCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(active_party_memberships)")
      .toArray()
      .map((r) => String(r.name));
    if (!apmCols.includes("party_kind")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE active_party_memberships ADD COLUMN party_kind INTEGER NOT NULL DEFAULT 0 CHECK (party_kind IN (0, 1))",
      );
    }
    const resCols = this.ctx.storage.sql
      .exec("PRAGMA table_info(party_slot_reservations)")
      .toArray()
      .map((r) => String(r.name));
    if (!resCols.includes("party_kind")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE party_slot_reservations ADD COLUMN party_kind INTEGER NOT NULL DEFAULT 0 CHECK (party_kind IN (0, 1))",
      );
    }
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

  /** Schedules a timer only if none exists or if `dueMs` is earlier than the existing deadline (prevents starvation!). */
  #scheduleTimerEarliest(kind: number, targetId: number, dueMs: number): void {
    const cur = this.ctx.storage.sql
      .exec("SELECT due_ms FROM timers WHERE kind = ? AND target_id = ?", kind, targetId)
      .toArray();
    if (cur.length > 0 && Number(cur[0]!.due_ms) <= dueMs) {
      return;
    }
    this.#scheduleTimer(kind, targetId, dueMs);
  }

  async #recomputeNextAlarm(): Promise<void> {
    if (!this.#hasAccount) return;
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

  #consumeRateBucket(
    bucketId: number,
    capMicro: number,
    refillMilliPerSec: number,
    costMicro: number,
    nowMs: number,
  ): { allowed: boolean; retryAfterMs: number } {
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT tokens_micro, last_refill_ms FROM rate_buckets WHERE bucket_id = ?",
        bucketId,
      )
      .toArray();
    let tokens = capMicro;
    let lastRefill = nowMs;
    if (rows.length > 0) {
      tokens = Number(rows[0]!.tokens_micro);
      lastRefill = Number(rows[0]!.last_refill_ms);
      const elapsed = Math.max(0, nowMs - lastRefill);
      tokens = Math.min(capMicro, tokens + elapsed * refillMilliPerSec);
    }
    if (tokens < costMicro) {
      this.ctx.storage.sql.exec(
        `INSERT INTO rate_buckets (bucket_id, tokens_micro, last_refill_ms)
         VALUES (?, ?, ?)
         ON CONFLICT(bucket_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
        bucketId,
        tokens,
        Math.max(lastRefill, nowMs),
      );
      const deficit = costMicro - tokens;
      const clockDebt = Math.max(0, lastRefill - nowMs);
      return {
        allowed: false,
        retryAfterMs: Math.max(1, Math.ceil(deficit / refillMilliPerSec) + clockDebt),
      };
    }
    tokens -= costMicro;
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_buckets (bucket_id, tokens_micro, last_refill_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(bucket_id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
      bucketId,
      tokens,
      Math.max(lastRefill, nowMs),
    );
    return { allowed: true, retryAfterMs: 0 };
  }

  #hasAnyLiveConnection(nowMs: number): boolean {
    const sCount = Number(
      this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM device_sessions").toArray()[0]?.c ?? 0,
    );
    if (sCount > 0) return true;
    const mCount = Number(
      this.ctx.storage.sql
        .exec(
          "SELECT COUNT(*) AS c FROM mp2_live_sessions WHERE updated_at_ms > ?",
          nowMs - 86_400_000,
        )
        .toArray()[0]?.c ?? 0,
    );
    return mCount > 0;
  }

  async #syncGlobalOnlinePresence(accountId: number, isOnline: boolean, nowMs: number): Promise<void> {
    if (!isValidSafeId(accountId)) return;
    try {
      if (isOnline) {
        await this.env.CONTROL_DB.prepare(
          `INSERT INTO online_accounts (account_id, updated_at_ms, expires_at_ms)
           VALUES (?, ?, ?)
           ON CONFLICT(account_id) DO UPDATE SET
             updated_at_ms = excluded.updated_at_ms,
             expires_at_ms = excluded.expires_at_ms`,
        )
          .bind(accountId, nowMs, nowMs + GLOBAL_ONLINE_TTL_MS)
          .run();
      } else {
        await this.env.CONTROL_DB.prepare("DELETE FROM online_accounts WHERE account_id = ?")
          .bind(accountId)
          .run();
      }
    } catch {
      // Best-effort global online counter; never disrupt auth, rooms, or social presence.
    }
  }

  #computeEffectivePresence(nowMs: number): { status: number; joinablePartyId: number; updatedMs: number } {
    const sessions = this.ctx.storage.sql
      .exec("SELECT visibility, share_party FROM device_sessions")
      .toArray();
    const mp2Live = this.ctx.storage.sql
      .exec(
        "SELECT party_id, visibility FROM mp2_live_sessions WHERE updated_at_ms > ? ORDER BY updated_at_ms DESC",
        nowMs - 86_400_000,
      )
      .toArray();
    if (sessions.length === 0 && mp2Live.length === 0) {
      return { status: 0, joinablePartyId: 0, updatedMs: nowMs };
    }
    let bestStatus = 0;
    let anyShareParty = false;
    const rank = (v: number): number => (v === 1 ? 3 : v === 3 ? 2 : v === 2 ? 1 : 0);
    for (const s of sessions) {
      const v = Number(s.visibility);
      if (rank(v) > rank(bestStatus)) bestStatus = v;
      if (v !== 0 && Number(s.share_party) === 1) anyShareParty = true;
    }
    if (sessions.length === 0 && mp2Live.length > 0) {
      // Live browser / mp2-only room connection without an mp1 inbox socket -> Online!
      bestStatus = 1;
      anyShareParty = true;
    }
    if (bestStatus === 0) {
      return { status: 0, joinablePartyId: 0, updatedMs: nowMs };
    }
    let joinablePartyId = 0;
    if (anyShareParty) {
      // Prefer a currently live friends-visible mp2 room (visibility == 1); private parties (0) NEVER leak!
      for (const r of mp2Live) {
        if (Number(r.visibility) === 1) {
          joinablePartyId = Number(r.party_id);
          break;
        }
      }
      if (joinablePartyId === 0) {
        const pRows = this.ctx.storage.sql
          .exec(
            "SELECT party_id FROM active_party_memberships WHERE visibility = 1 ORDER BY joined_at_ms DESC LIMIT 1",
          )
          .toArray();
        if (pRows.length > 0) {
          joinablePartyId = Number(pRows[0]!.party_id);
        }
      }
    }
    return { status: bestStatus, joinablePartyId, updatedMs: nowMs };
  }

  #getRevalidatedSubscribers(): number[] {
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT ps.subscriber_account_id AS sub_id
         FROM presence_subscribers ps
         INNER JOIN social_edges se ON se.peer_account_id = ps.subscriber_account_id
         WHERE se.state = 0`,
      )
      .toArray();
    return rows.map((r) => Number(r.sub_id));
  }

  #broadcastAccountFrame(frame: Uint8Array, onlyDeviceId?: number, nowMs: number = Date.now()): void {
    const sockets =
      onlyDeviceId !== undefined
        ? this.ctx.getWebSockets(`d:${onlyDeviceId}`)
        : this.ctx.getWebSockets();
    for (const ws of sockets) {
      const att = this.#getAttachment(ws);
      if (!att) continue;
      if (onlyDeviceId !== undefined && att.deviceId !== onlyDeviceId) continue;
      // GPT #3: never deliver private account updates over a socket whose device is revoked or CWT-expired!
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          att.deviceId,
        )
        .toArray();
      if (
        devRows.length === 0 ||
        devRows[0]!.revoked_at_ms !== null ||
        Number(devRows[0]!.cwt_expires_ms) <= nowMs
      ) {
        closeQuietly(ws, 4401, "cwt_expired");
        this.ctx.storage.sql.exec(
          "DELETE FROM device_sessions WHERE device_id = ? AND session_id = ?",
          att.deviceId,
          att.sessionId,
        );
        continue;
      }
      sendBinarySafe(ws, frame);
    }
  }

  #getAttachment(ws: WebSocket): WsAttachment | null {
    const cached = this.#metaCache.get(ws);
    if (cached) return cached;
    const decoded = decodeAttachment(ws.deserializeAttachment());
    if (decoded) this.#metaCache.set(ws, decoded);
    return decoded;
  }

  // -------------------------------------------------------------------------
  // Account Bootstrap (ONLY entry point permitted to create SQLite tables)
  // -------------------------------------------------------------------------

  async initAccount(bootstrap: AccountBootstrap): Promise<{ ok: true; alreadyInitialized: boolean } | { ok: false; error: string }> {
    await this.#ensureInitialized();
    return this.ctx.storage.transactionSync(() => {
      this.#createSchema();
      const existing = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey FROM account_meta WHERE id = 1")
        .toArray();
      if (existing.length > 0) {
        const pk = toUint8Array(existing[0]!.root_pubkey);
        if (!bytesEqual(pk, bootstrap.rootPubkey)) {
          return { ok: false as const, error: "root_pubkey_mismatch" };
        }
        this.#hasAccount = true;
        return { ok: true as const, alreadyInitialized: true };
      }

      if (!wasmValidatePubkeyStrict(bootstrap.rootPubkey) || !wasmValidatePubkeyStrict(bootstrap.devicePubkey)) {
        return { ok: false as const, error: "invalid_pubkey" };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO account_meta (id, account_id, root_pubkey, handle, status, social_epoch, handle_changed_ms, handle_lock_until_ms, created_at_ms)
         VALUES (1, ?, ?, ?, 0, 1, 0, 0, ?)`,
        bootstrap.accountId,
        bootstrap.rootPubkey,
        bootstrap.handle,
        bootstrap.nowMs,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO devices (device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms)
         VALUES (?, ?, ?, ?, ?, 1, 0, ?, NULL)`,
        bootstrap.deviceId,
        bootstrap.devicePubkey,
        bootstrap.deviceLabel,
        bootstrap.deviceCwt,
        bootstrap.cwtExpiresMs,
        bootstrap.nowMs,
      );
      this.#hasAccount = true;
      return { ok: true as const, alreadyInitialized: false };
    });
  }

  // -------------------------------------------------------------------------
  // Linearizable RFC 9421 Auth + Replay Guard (signature FIRST, zero oracles!)
  // -------------------------------------------------------------------------

  async authenticateRequest(params: AuthenticateParams): Promise<AuthOutcome> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) {
      return { ok: false, status: 404, error: "not_found" };
    }

    const enc = new TextEncoder();
    const outcome = this.ctx.storage.transactionSync((): AuthOutcome => {
      const metaRows = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray();
      if (metaRows.length === 0) {
        return { ok: false, status: 404, error: "not_found" };
      }
      const accountId = Number(metaRows[0]!.account_id);
      const acctStatus = Number(metaRows[0]!.status);

      const dotIdx = params.keyid.indexOf(".");
      if (dotIdx <= 0) {
        return { ok: false, status: 401, error: "unauthorized" };
      }
      const keyAcctStr = params.keyid.slice(0, dotIdx);
      const keySuffix = params.keyid.slice(dotIdx + 1);
      if (keyAcctStr !== String(accountId)) {
        return { ok: false, status: 401, error: "unauthorized" };
      }

      const isRoot = keySuffix === "root";
      let deviceId: number | null = null;
      let deviceGen: number | undefined;
      let verifyPubkey: Uint8Array;
      let devRevoked = false;
      let devCwtExpired = false;

      if (isRoot) {
        verifyPubkey = toUint8Array(metaRows[0]!.root_pubkey);
      } else {
        const parsed = Number(keySuffix);
        if (!/^[1-9][0-9]{0,15}$/.test(keySuffix) || !isValidSafeId(parsed)) {
          return { ok: false, status: 401, error: "unauthorized" };
        }
        const devRows = this.ctx.storage.sql
          .exec(
            "SELECT pubkey, cwt_expires_ms, revoked_at_ms, generation FROM devices WHERE device_id = ?",
            parsed,
          )
          .toArray();
        if (devRows.length === 0) {
          return { ok: false, status: 401, error: "unauthorized" };
        }
        deviceId = parsed;
        deviceGen = Number(devRows[0]!.generation);
        verifyPubkey = toUint8Array(devRows[0]!.pubkey);
        devRevoked = devRows[0]!.revoked_at_ms !== null;
        devCwtExpired = Number(devRows[0]!.cwt_expires_ms) <= params.nowMs;
      }

      // 1. ALWAYS verify Ed25519 signature FIRST (before status/revoked/expired/clock_skew)
      //    so unauthenticated callers CANNOT probe revocation/expiry/clock-skew!
      const verified = wasmVerifyRfc9421({
        pubkey: verifyPubkey,
        nowSec: Math.floor(params.nowMs / 1000),
        method: params.method,
        expectedAuthority: this.env.EXPECTED_AUTHORITY,
        authority: params.authority,
        path: params.path,
        query: params.query,
        contentType: params.contentType,
        contentDigest: params.contentDigest,
        hasContentEncoding: params.hasContentEncoding,
        signatureInput: params.signatureInput,
        signatureHeader: params.signatureHeader,
        body: params.body,
      });

      if (!verified.ok) {
        // Note: mp-protocol only returns clock_skew/expired AFTER verifying Ed25519 signature!
        if (verified.code === "clock_skew") {
          return { ok: false, status: 401, error: "clock_skew", serverNowMs: params.nowMs };
        }
        if (verified.code === "expired") {
          return { ok: false, status: 401, error: "expired", serverNowMs: params.nowMs };
        }
        return { ok: false, status: 401, error: "unauthorized" };
      }

      // Defense-in-depth: cross-check WASM-parsed keyid against routed keyid!
      if (verified.keyid !== params.keyid) {
        return { ok: false, status: 401, error: "unauthorized" };
      }

      // 2. Now that caller proved cryptographic possession of key, check status/revoked/CWT expiry!
      if (acctStatus !== 0) {
        return { ok: false, status: 403, error: "revoked" };
      }
      if (!isRoot) {
        if (devRevoked) {
          return { ok: false, status: 401, error: "revoked" };
        }
        if (devCwtExpired) {
          return { ok: false, status: 401, error: "expired", serverNowMs: params.nowMs };
        }
      }

      // 3. Check replay BEFORE consuming rate bucket so captured-request replays cannot drain victim's bucket!
      if (!isRoot) {
        this.ctx.storage.sql.exec(
          "DELETE FROM nonce_replay WHERE expires_at_ms <= ?",
          params.nowMs,
        );
        const nonceKey = enc.encode(`${deviceId}\0${verified.nonce}`);
        const dup = this.ctx.storage.sql
          .exec("SELECT 1 FROM nonce_replay WHERE nonce_key = ?", nonceKey)
          .toArray();
        if (dup.length > 0) {
          return { ok: false, status: 401, error: "replay" };
        }
        const rate = this.#consumeRateBucket(
          deviceId!,
          HTTP_RATE_CAP_MICRO,
          HTTP_RATE_REFILL_MILLI_PER_SEC,
          1_000_000,
          params.nowMs,
        );
        if (!rate.allowed) {
          return {
            ok: false,
            status: 429,
            error: "rate_limited",
            retryAfterMs: rate.retryAfterMs,
          };
        }
        const cntRows = this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM nonce_replay")
          .toArray();
        if (Number(cntRows[0]!.c) >= MAX_DEVICE_NONCES) {
          return { ok: false, status: 429, error: "rate_limited", retryAfterMs: 5000 };
        }
        this.ctx.storage.sql.exec(
          "INSERT INTO nonce_replay (nonce_key, expires_at_ms) VALUES (?, ?)",
          nonceKey,
          verified.retainUntilMs,
        );
        this.ctx.storage.sql.exec(
          "UPDATE devices SET pop_verified = 1, last_used_at_ms = ? WHERE device_id = ?",
          params.nowMs,
          deviceId!,
        );
      } else {
        this.ctx.storage.sql.exec(
          "DELETE FROM nonce_replay_root WHERE expires_at_ms <= ?",
          params.nowMs,
        );
        const nonceKey = enc.encode(`root\0${verified.nonce}`);
        const dup = this.ctx.storage.sql
          .exec("SELECT 1 FROM nonce_replay_root WHERE nonce_key = ?", nonceKey)
          .toArray();
        if (dup.length > 0) {
          return { ok: false, status: 401, error: "replay" };
        }
        if (!params.isPriorityRevoke) {
          const rate = this.#consumeRateBucket(
            0,
            HTTP_RATE_CAP_MICRO,
            HTTP_RATE_REFILL_MILLI_PER_SEC,
            1_000_000,
            params.nowMs,
          );
          if (!rate.allowed) {
            return {
              ok: false,
              status: 429,
              error: "rate_limited",
              retryAfterMs: rate.retryAfterMs,
            };
          }
        }
        const cntRows = this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM nonce_replay_root")
          .toArray();
        if (Number(cntRows[0]!.c) >= MAX_ROOT_NONCES) {
          return { ok: false, status: 429, error: "rate_limited", retryAfterMs: 5000 };
        }
        this.ctx.storage.sql.exec(
          "INSERT INTO nonce_replay_root (nonce_key, expires_at_ms) VALUES (?, ?)",
          nonceKey,
          verified.retainUntilMs,
        );
      }

      // Schedule earliest prune so active traffic never starves expired-nonce cleanup!
      this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, verified.retainUntilMs);
      return {
        ok: true,
        accountId,
        deviceId,
        ...(deviceGen !== undefined ? { deviceGen } : {}),
        isRoot,
        nonce: verified.nonce,
        retainUntilMs: verified.retainUntilMs,
      };
    });

    if (outcome.ok) {
      await this.#recomputeNextAlarm();
    }
    return outcome;
  }

  /**
   * Linearizable root nonce replay guard + account summary for `POST /v1/accounts/recover-lookup`
   * (called ONLY after the gateway verified the RFC 9421 signature under `root_pubkey`!).
   */
  async consumeRootRecoveryLookup(params: {
    expectedRootPubkey: Uint8Array;
    nonce: string;
    retainUntilMs: number;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        rootPubkey: Uint8Array;
        safetyNumber: string;
        devices: DeviceRecord[];
      }
    | { ok: false; status: number; error: string; retryAfterMs?: number }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const enc = new TextEncoder();
    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta) return { ok: false as const, status: 404, error: "not_found" };
      const rootPubkey = toUint8Array(meta.root_pubkey);
      if (!bytesEqual(rootPubkey, params.expectedRootPubkey)) {
        return { ok: false as const, status: 401, error: "unauthorized" };
      }
      if (Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "revoked" };
      }
      if (params.retainUntilMs <= doNowMs) {
        return { ok: false as const, status: 401, error: "expired" };
      }

      this.ctx.storage.sql.exec(
        "DELETE FROM nonce_replay_root WHERE expires_at_ms <= ?",
        doNowMs,
      );
      const nonceKey = enc.encode(`root\0${params.nonce}`);
      const dup = this.ctx.storage.sql
        .exec("SELECT 1 FROM nonce_replay_root WHERE nonce_key = ?", nonceKey)
        .toArray();
      if (dup.length > 0) {
        return { ok: false as const, status: 401, error: "replay" };
      }

      const rate = this.#consumeRateBucket(
        0,
        HTTP_RATE_CAP_MICRO,
        HTTP_RATE_REFILL_MILLI_PER_SEC,
        1_000_000,
        doNowMs,
      );
      if (!rate.allowed) {
        return {
          ok: false as const,
          status: 429,
          error: "rate_limited",
          retryAfterMs: rate.retryAfterMs,
        };
      }

      const cntRows = this.ctx.storage.sql
        .exec("SELECT COUNT(*) AS c FROM nonce_replay_root")
        .toArray();
      if (Number(cntRows[0]!.c) >= MAX_ROOT_NONCES) {
        return { ok: false as const, status: 429, error: "rate_limited", retryAfterMs: 5000 };
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO nonce_replay_root (nonce_key, expires_at_ms) VALUES (?, ?)",
        nonceKey,
        params.retainUntilMs,
      );
      this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, params.retainUntilMs);

      const accountId = Number(meta.account_id);
      const safetyNumber = wasmComputeSafetyNumber(accountId, rootPubkey);
      if (!safetyNumber) {
        return { ok: false as const, status: 500, error: "safety_number_failed" };
      }

      const devices = this.ctx.storage.sql
        .exec(
          `SELECT device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms
           FROM devices ORDER BY revoked_at_ms IS NOT NULL ASC, created_at_ms DESC LIMIT 64`,
        )
        .toArray()
        .map((r) => ({
          device_id: Number(r.device_id),
          pubkey: toUint8Array(r.pubkey),
          label: String(r.label),
          cwt_bytes: toUint8Array(r.cwt_bytes),
          cwt_expires_ms: Number(r.cwt_expires_ms),
          generation: Number(r.generation),
          pop_verified: Number(r.pop_verified) === 1,
          created_at_ms: Number(r.created_at_ms),
          revoked_at_ms: r.revoked_at_ms === null ? null : Number(r.revoked_at_ms),
        }));

      return {
        ok: true as const,
        accountId,
        handle: String(meta.handle),
        rootPubkey,
        safetyNumber,
        devices,
      };
    });

    if (res.ok) {
      await this.#recomputeNextAlarm();
    }
    return res;
  }

  // -------------------------------------------------------------------------
  // Account & Device Management
  // -------------------------------------------------------------------------

  async getMe(): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        rootPubkey: Uint8Array;
        devices: DeviceRecord[];
        activePartyIds: number[];
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, root_pubkey FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const devs = this.ctx.storage.sql
        .exec(
          `SELECT device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms
           FROM devices ORDER BY revoked_at_ms IS NOT NULL ASC, created_at_ms DESC LIMIT 64`,
        )
        .toArray()
        .map((r) => ({
          device_id: Number(r.device_id),
          pubkey: toUint8Array(r.pubkey),
          label: String(r.label),
          cwt_bytes: toUint8Array(r.cwt_bytes),
          cwt_expires_ms: Number(r.cwt_expires_ms),
          generation: Number(r.generation),
          pop_verified: Number(r.pop_verified) === 1,
          created_at_ms: Number(r.created_at_ms),
          revoked_at_ms: r.revoked_at_ms === null ? null : Number(r.revoked_at_ms),
        }));
      const parties = this.ctx.storage.sql
        .exec("SELECT DISTINCT party_id FROM active_party_memberships ORDER BY party_id ASC")
        .toArray()
        .map((r) => Number(r.party_id));
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        handle: String(meta.handle),
        rootPubkey: toUint8Array(meta.root_pubkey),
        devices: devs,
        activePartyIds: parties,
      };
    });
  }

  async getPublicProfileFor(
    callerAccountId: number,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        rootPubkey: Uint8Array;
        devices?: Array<{ device_id: number; pubkey: Uint8Array; cwt_bytes: Uint8Array }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, root_pubkey FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const selfId = Number(meta.account_id);
      const isSelf = callerAccountId === selfId;
      let includeDevices = isSelf;
      if (!includeDevices) {
        const edge = this.ctx.storage.sql
          .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", callerAccountId)
          .toArray();
        if (edge.length > 0 && Number(edge[0]!.state) === 0) {
          includeDevices = true;
        }
      }
      const base = {
        ok: true as const,
        accountId: selfId,
        handle: String(meta.handle),
        rootPubkey: toUint8Array(meta.root_pubkey),
      };
      if (!includeDevices) return base;
      const devs = this.ctx.storage.sql
        .exec(
          `SELECT device_id, pubkey, cwt_bytes FROM devices
           WHERE revoked_at_ms IS NULL AND pop_verified = 1 AND cwt_expires_ms > ?`,
          nowMs,
        )
        .toArray()
        .map((r) => ({
          device_id: Number(r.device_id),
          pubkey: toUint8Array(r.pubkey),
          cwt_bytes: toUint8Array(r.cwt_bytes),
        }));
      return { ...base, devices: devs };
    });
  }

  async enrollDevice(params: {
    devicePubkey: Uint8Array;
    deviceLabel: string;
    deviceCwt: Uint8Array;
    nowMs: number;
  }): Promise<{ ok: true; deviceId: number; cwtExpiresMs: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      if (Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "revoked" };
      }
      const rootPk = toUint8Array(meta.root_pubkey);

      const activeCnt = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM devices WHERE revoked_at_ms IS NULL")
          .toArray()[0]!.c,
      );
      if (activeCnt >= MAX_ACTIVE_DEVICES) {
        return { ok: false as const, status: 409, error: "device_limit_reached" };
      }
      if (!wasmValidatePubkeyStrict(params.devicePubkey)) {
        return { ok: false as const, status: 400, error: "invalid_pubkey" };
      }
      const cwtRes = wasmVerifyDeviceCwt(
        rootPk,
        params.devicePubkey,
        Math.floor(params.nowMs / 1000),
        params.deviceCwt,
      );
      if (!cwtRes.ok) {
        return { ok: false as const, status: 400, error: "invalid_cwt" };
      }

      // Check active duplicate pubkey cleanly
      const existingActive = this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM devices WHERE pubkey = ? AND revoked_at_ms IS NULL",
          params.devicePubkey,
        )
        .toArray();
      if (existingActive.length > 0) {
        return { ok: false as const, status: 409, error: "device_pubkey_exists" };
      }

      // Keep total historical revoked devices bounded (keep newest 32 revoked rows)
      this.ctx.storage.sql.exec(
        `DELETE FROM devices WHERE revoked_at_ms IS NOT NULL
         AND device_id NOT IN (
           SELECT device_id FROM devices WHERE revoked_at_ms IS NOT NULL
           ORDER BY revoked_at_ms DESC LIMIT 32
         )`,
      );

      const label = params.deviceLabel.slice(0, 64);
      const cwtExpiresMs = cwtRes.expSec * 1000;
      for (let attempt = 0; attempt < 8; attempt++) {
        const deviceId = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO devices (device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms)
             VALUES (?, ?, ?, ?, ?, 1, 0, ?, NULL)`,
            deviceId,
            params.devicePubkey,
            label,
            params.deviceCwt,
            cwtExpiresMs,
            params.nowMs,
          );
          return { ok: true as const, deviceId, cwtExpiresMs };
        } catch {
          // retry random 52-bit ID
        }
      }
      return { ok: false as const, status: 500, error: "id_allocation_failed" };
    });
  }

  async renewDeviceCwt(params: {
    deviceId: number;
    deviceCwt: Uint8Array;
    nowMs: number;
  }): Promise<{ ok: true; cwtExpiresMs: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT root_pubkey FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT pubkey, revoked_at_ms FROM devices WHERE device_id = ?",
          params.deviceId,
        )
        .toArray();
      if (devRows.length === 0) return { ok: false as const, status: 404, error: "not_found" };
      if (devRows[0]!.revoked_at_ms !== null) {
        return { ok: false as const, status: 409, error: "device_revoked" };
      }
      const rootPk = toUint8Array(meta.root_pubkey);
      const devPk = toUint8Array(devRows[0]!.pubkey);
      const cwtRes = wasmVerifyDeviceCwt(
        rootPk,
        devPk,
        Math.floor(params.nowMs / 1000),
        params.deviceCwt,
      );
      if (!cwtRes.ok) {
        return { ok: false as const, status: 400, error: "invalid_cwt" };
      }
      const cwtExpiresMs = cwtRes.expSec * 1000;
      this.ctx.storage.sql.exec(
        "UPDATE devices SET cwt_bytes = ?, cwt_expires_ms = ? WHERE device_id = ?",
        params.deviceCwt,
        cwtExpiresMs,
        params.deviceId,
      );
      const partyIds = this.ctx.storage.sql
        .exec("SELECT party_id FROM active_party_memberships WHERE device_id = ?", params.deviceId)
        .toArray()
        .map((r) => Number(r.party_id));
      return { ok: true as const, cwtExpiresMs, partyIds };
    });

    if (!res.ok) return res;

    for (const partyId of res.partyIds) {
      try {
        const stub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(partyId)));
        await stub.updateMemberCwt(params.deviceId, params.deviceCwt);
      } catch {
        // Non-fatal
      }
    }
    return { ok: true, cwtExpiresMs: res.cwtExpiresMs };
  }

  async revokeDevice(
    deviceId: number,
    nowMs: number,
  ): Promise<
    | { ok: true; revoked: true; evictedParties: number[]; pendingRetries: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const devRows = this.ctx.storage.sql
        .exec("SELECT generation, revoked_at_ms FROM devices WHERE device_id = ?", deviceId)
        .toArray();
      if (devRows.length === 0) return { ok: false as const, status: 404, error: "not_found" };

      const prevGen = Number(devRows[0]!.generation);
      const effectiveGen = devRows[0]!.revoked_at_ms === null ? prevGen + 1 : prevGen;
      if (devRows[0]!.revoked_at_ms === null) {
        this.ctx.storage.sql.exec(
          "UPDATE devices SET revoked_at_ms = ?, generation = ? WHERE device_id = ?",
          nowMs,
          effectiveGen,
          deviceId,
        );
      }
      this.ctx.storage.sql.exec("DELETE FROM device_sessions WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec(
        "DELETE FROM web_sessions WHERE approved_device_id = ?",
        deviceId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM device_links WHERE enrolled_device_id = ?",
        deviceId,
      );
      // Unit 5: purge revoked device's X25519 enc-key and wrapped inbox keys, pruning 0-key drops!
      this.ctx.storage.sql.exec("DELETE FROM device_enc_keys WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec("DELETE FROM mls_device_bindings WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec("DELETE FROM mls_reserved_devices WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec(
        "DELETE FROM dead_drop_device_keys WHERE target_device_id = ?",
        deviceId,
      );
      this.ctx.storage.sql.exec(
        `DELETE FROM dead_drop_inbox
         WHERE NOT EXISTS (
           SELECT 1 FROM dead_drop_device_keys k WHERE k.drop_id = dead_drop_inbox.drop_id
         )`,
      );

      for (const ws of this.ctx.getWebSockets(`d:${deviceId}`)) {
        const att = this.#getAttachment(ws);
        if (!att || att.deviceId === deviceId) {
          closeQuietly(ws, 4401, "device_revoked");
        }
      }

      this.ctx.storage.sql.exec("DELETE FROM mp2_live_sessions WHERE device_id = ?", deviceId);
      this.ctx.storage.sql.exec("DELETE FROM cloud_sessions WHERE device_id = ?", deviceId);
      const memberships = this.ctx.storage.sql
        .exec("SELECT party_id FROM active_party_memberships WHERE device_id = ?", deviceId)
        .toArray()
        .map((r) => Number(r.party_id));

      const outboxIds: Array<{ outboxId: number; partyId: number }> = [];
      const payload = new Uint8Array(16);
      const dv = new DataView(payload.buffer);
      dv.setBigUint64(0, BigInt(deviceId), true);
      dv.setBigUint64(8, BigInt(effectiveGen), true);

      for (const partyId of memberships) {
        this.ctx.storage.sql.exec(
          `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
           VALUES (?, ?, ?, 0, ?)`,
          OUTBOX_KIND.EVICT_PARTY_DEVICE,
          partyId,
          payload,
          nowMs,
        );
        const idRow = this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!;
        outboxIds.push({ outboxId: Number(idRow.id), partyId });
      }
      if (outboxIds.length > 0) {
        this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, nowMs + 2000);
      }
      return { ok: true as const, effectiveGen, outboxIds };
    });

    if (!tx.ok) return tx;
    // GPT #7: arm platform alarm BEFORE external RPCs so crash mid-RPC never strands outbox!
    if (tx.outboxIds.length > 0) {
      await this.#recomputeNextAlarm();
    }

    const evictedParties: number[] = [];
    let pendingRetries = 0;
    for (const item of tx.outboxIds) {
      try {
        const stub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(item.partyId)));
        await stub.evictRevokedDevice(deviceId, tx.effectiveGen, nowMs);
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", item.outboxId);
          this.ctx.storage.sql.exec(
            "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
            deviceId,
            item.partyId,
          );
        });
        evictedParties.push(item.partyId);
      } catch {
        pendingRetries++;
      }
    }

    // Recompute presence + revalidated subscribers FRESH after all awaits (Gate #2 C3)!
    const fresh = this.ctx.storage.transactionSync(() => {
      const accountId = Number(
        this.ctx.storage.sql.exec("SELECT account_id FROM account_meta WHERE id = 1").toArray()[0]!
          .account_id,
      );
      return {
        accountId,
        presence: this.#computeEffectivePresence(nowMs),
        subs: this.#getRevalidatedSubscribers(),
      };
    });

    await this.#fanOutPresence(fresh.accountId, fresh.presence, fresh.subs);
    await this.#recomputeNextAlarm();
    return { ok: true, revoked: true, evictedParties, pendingRetries };
  }

  /** Acquires an exclusive 30s lock inside AccountDO before mutating D1 handle (closes Gate #2 C4 TOCTOU!). */
  async beginHandleChange(nowMs: number): Promise<
    | { ok: true; currentHandle: string }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql
        .exec("SELECT handle, handle_changed_ms, handle_lock_until_ms FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const lastChanged = Number(row.handle_changed_ms);
      const lockUntil = Number(row.handle_lock_until_ms);
      if (lockUntil > nowMs) {
        return { ok: false as const, status: 409, error: "handle_change_in_progress" };
      }
      if (lastChanged > 0 && nowMs - lastChanged < HANDLE_CHANGE_COOLDOWN_MS) {
        return { ok: false as const, status: 429, error: "handle_cooldown" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE account_meta SET handle_lock_until_ms = ? WHERE id = 1",
        nowMs + HANDLE_LOCK_TTL_MS,
      );
      return { ok: true as const, currentHandle: String(row.handle) };
    });
  }

  async commitHandleChange(newHandle: string, nowMs: number): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "UPDATE account_meta SET handle = ?, handle_changed_ms = ?, handle_lock_until_ms = 0 WHERE id = 1",
        newHandle,
        nowMs,
      );
    });
  }

  async abortHandleChange(): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("UPDATE account_meta SET handle_lock_until_ms = 0 WHERE id = 1");
    });
  }

  // -------------------------------------------------------------------------
  // Ephemeral Read-Only Web Portal Sessions (zero browser root keys!)
  // -------------------------------------------------------------------------

  #pruneDeadWebSessionsInTx(nowMs: number): void {
    this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE expires_at_ms <= ?", nowMs);
    this.ctx.storage.sql.exec("DELETE FROM web_passkey_sessions WHERE expires_at_ms <= ?", nowMs);
    this.ctx.storage.sql.exec(
      `DELETE FROM web_passkey_sessions
       WHERE NOT EXISTS (
         SELECT 1 FROM web_passkeys p WHERE p.passkey_id = web_passkey_sessions.passkey_id
       )`,
    );
    // Hard-delete device-approved sessions whose approving device was revoked or CWT-expired
    this.ctx.storage.sql.exec(
      `DELETE FROM web_sessions
       WHERE approved_by_root = 0
         AND NOT EXISTS (
           SELECT 1 FROM devices d
           WHERE d.device_id = web_sessions.approved_device_id
             AND d.revoked_at_ms IS NULL
             AND d.cwt_expires_ms > ?
         )`,
      nowMs,
    );
  }

  async getWebApprovalContext(params: {
    deviceId: number | null;
    isRoot: boolean;
  }): Promise<
    | { ok: true; sessionEpoch: number; deviceCwtExpiresMs: number | null }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const epRow = this.ctx.storage.sql
        .exec("SELECT session_epoch FROM web_session_meta WHERE id = 1")
        .toArray()[0];
      const sessionEpoch = Number(epRow?.session_epoch ?? 1);

      if (params.isRoot) {
        return { ok: true as const, sessionEpoch, deviceCwtExpiresMs: null };
      }
      if (params.deviceId === null || !isValidSafeId(params.deviceId)) {
        return { ok: false as const, status: 401, error: "device_invalid" };
      }
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          params.deviceId,
        )
        .toArray();
      if (
        devRows.length === 0 ||
        devRows[0]!.revoked_at_ms !== null ||
        Number(devRows[0]!.cwt_expires_ms) <= nowMs
      ) {
        return { ok: false as const, status: 401, error: "device_revoked_or_expired" };
      }
      return {
        ok: true as const,
        sessionEpoch,
        deviceCwtExpiresMs: Number(devRows[0]!.cwt_expires_ms),
      };
    });
  }

  async createWebSession(params: {
    approvedDeviceId: number | null;
    approvedByRoot: boolean;
    expectedSessionEpoch: number;
    approvedCwtExpiresMs: number | null;
    requesterCountry: string;
    requesterClient: string;
    tokenHash: Uint8Array;
  }): Promise<
    | { ok: true; sessionId: number; expiresAtMs: number; maxAgeSec: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 400, error: "invalid_token" };
    }

    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const epRow = this.ctx.storage.sql
        .exec("SELECT session_epoch FROM web_session_meta WHERE id = 1")
        .toArray()[0];
      const currentEpoch = Number(epRow?.session_epoch ?? 1);
      if (params.expectedSessionEpoch !== currentEpoch) {
        return { ok: false as const, status: 401, error: "session_epoch_revoked" };
      }

      let expiresAtMs = doNowMs + WEB_SESSION_TTL_MS;
      if (!params.approvedByRoot) {
        if (params.approvedDeviceId === null || !isValidSafeId(params.approvedDeviceId)) {
          return { ok: false as const, status: 401, error: "device_invalid" };
        }
        const devRows = this.ctx.storage.sql
          .exec(
            "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
            params.approvedDeviceId,
          )
          .toArray();
        if (
          devRows.length === 0 ||
          devRows[0]!.revoked_at_ms !== null ||
          Number(devRows[0]!.cwt_expires_ms) <= doNowMs
        ) {
          return { ok: false as const, status: 401, error: "device_revoked_or_expired" };
        }
        const currentCwtExp = Number(devRows[0]!.cwt_expires_ms);
        const capCwtExp =
          params.approvedCwtExpiresMs !== null
            ? Math.min(currentCwtExp, params.approvedCwtExpiresMs)
            : currentCwtExp;
        if (capCwtExp <= doNowMs) {
          return { ok: false as const, status: 401, error: "device_revoked_or_expired" };
        }
        // Cap session lifetime at approving CWT expiry so CWT renewal cannot revive a lapsed session!
        expiresAtMs = Math.min(expiresAtMs, capCwtExp);
      }

      this.#pruneDeadWebSessionsInTx(doNowMs);

      const active = this.ctx.storage.sql
        .exec(
          "SELECT session_id, approved_by_root FROM web_sessions ORDER BY last_used_at_ms ASC, session_id ASC",
        )
        .toArray();
      if (active.length >= MAX_WEB_SESSIONS) {
        const overflow = active.length - MAX_WEB_SESSIONS + 1;
        // Device-approved sessions may NEVER evict root-approved sessions!
        const evictable = params.approvedByRoot
          ? active
          : active.filter((r) => Number(r.approved_by_root) === 0);
        if (evictable.length < overflow) {
          return { ok: false as const, status: 409, error: "web_session_limit_reached" };
        }
        for (let i = 0; i < overflow; i++) {
          this.ctx.storage.sql.exec(
            "DELETE FROM web_sessions WHERE session_id = ?",
            Number(evictable[i]!.session_id),
          );
        }
      }

      const country = params.requesterCountry.slice(0, 8);
      const client = params.requesterClient.slice(0, 48);
      const maxAgeSec = Math.max(1, Math.floor((expiresAtMs - doNowMs) / 1000));
      for (let attempt = 0; attempt < 8; attempt++) {
        const sessionId = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO web_sessions
               (session_id, token_hash, approved_device_id, approved_by_root, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            sessionId,
            params.tokenHash,
            params.approvedByRoot ? null : params.approvedDeviceId,
            params.approvedByRoot ? 1 : 0,
            country,
            client,
            doNowMs,
            doNowMs,
            expiresAtMs,
          );
          this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, expiresAtMs);
          return { ok: true as const, sessionId, expiresAtMs, maxAgeSec };
        } catch {
          // retry random 52-bit session_id
        }
      }
      return { ok: false as const, status: 500, error: "id_allocation_failed" };
    });

    if (res.ok) {
      await this.#recomputeNextAlarm();
    }
    return res;
  }

  #validateWebSessionInTx(
    tokenHash: Uint8Array,
    nowMs: number,
  ):
    | {
        ok: true;
        sessionId: number;
        approvedDeviceId: number | null;
        approvedPasskeyId: number | null;
        approvedByRoot: boolean;
        isOwnerTrusted: boolean;
        requesterCountry: string;
        requesterClient: string;
        createdAtMs: number;
        lastUsedAtMs: number;
        expiresAtMs: number;
      }
    | { ok: false; status: number; error: string } {
    const meta = this.ctx.storage.sql
      .exec("SELECT status FROM account_meta WHERE id = 1")
      .toArray()[0];
    if (!meta || Number(meta.status) !== 0) {
      return { ok: false, status: 403, error: "account_suspended" };
    }
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT session_id, approved_device_id, approved_by_root, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms
         FROM web_sessions WHERE token_hash = ?`,
        tokenHash,
      )
      .toArray();
    if (rows.length > 0) {
      const row = rows[0]!;
      const sessionId = Number(row.session_id);
      if (Number(row.expires_at_ms) <= nowMs) {
        this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE session_id = ?", sessionId);
        return { ok: false, status: 401, error: "session_invalid" };
      }
      const approvedByRoot = Number(row.approved_by_root) === 1;
      const approvedDeviceId =
        row.approved_device_id === null ? null : Number(row.approved_device_id);
      if (!approvedByRoot) {
        if (approvedDeviceId === null) {
          this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE session_id = ?", sessionId);
          return { ok: false, status: 401, error: "session_invalid" };
        }
        const devRows = this.ctx.storage.sql
          .exec(
            "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
            approvedDeviceId,
          )
          .toArray();
        if (
          devRows.length === 0 ||
          devRows[0]!.revoked_at_ms !== null ||
          Number(devRows[0]!.cwt_expires_ms) <= nowMs
        ) {
          this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE session_id = ?", sessionId);
          return { ok: false, status: 401, error: "session_invalid" };
        }
      }
      this.ctx.storage.sql.exec(
        "UPDATE web_sessions SET last_used_at_ms = ? WHERE session_id = ?",
        nowMs,
        sessionId,
      );
      return {
        ok: true,
        sessionId,
        approvedDeviceId,
        approvedPasskeyId: null,
        approvedByRoot,
        isOwnerTrusted: approvedByRoot,
        requesterCountry: String(row.requester_country),
        requesterClient: String(row.requester_client),
        createdAtMs: Number(row.created_at_ms),
        lastUsedAtMs: nowMs,
        expiresAtMs: Number(row.expires_at_ms),
      };
    }

    const pkRows = this.ctx.storage.sql
      .exec(
        `SELECT session_id, passkey_id, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms
         FROM web_passkey_sessions WHERE token_hash = ?`,
        tokenHash,
      )
      .toArray();
    if (pkRows.length === 0) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const pkRow = pkRows[0]!;
    const sessionId = Number(pkRow.session_id);
    const passkeyId = Number(pkRow.passkey_id);
    if (Number(pkRow.expires_at_ms) <= nowMs) {
      this.ctx.storage.sql.exec("DELETE FROM web_passkey_sessions WHERE session_id = ?", sessionId);
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const pkExists = this.ctx.storage.sql
      .exec("SELECT enrolled_by_root FROM web_passkeys WHERE passkey_id = ?", passkeyId)
      .toArray();
    if (pkExists.length === 0) {
      this.ctx.storage.sql.exec("DELETE FROM web_passkey_sessions WHERE session_id = ?", sessionId);
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const enrolledByRoot = Number(pkExists[0]!.enrolled_by_root) === 1;
    this.ctx.storage.sql.exec(
      "UPDATE web_passkey_sessions SET last_used_at_ms = ? WHERE session_id = ?",
      nowMs,
      sessionId,
    );
    return {
      ok: true,
      sessionId,
      approvedDeviceId: null,
      approvedPasskeyId: passkeyId,
      approvedByRoot: false,
      isOwnerTrusted: enrolledByRoot,
      requesterCountry: String(pkRow.requester_country),
      requesterClient: String(pkRow.requester_client),
      createdAtMs: Number(pkRow.created_at_ms),
      lastUsedAtMs: nowMs,
      expiresAtMs: Number(pkRow.expires_at_ms),
    };
  }

  async validateWebSession(params: {
    tokenHash: Uint8Array;
  }): Promise<
    | { ok: true; valid: true; isOwnerTrusted: boolean; handle: string; custodyMode: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 401, error: "session_invalid" };
    if (params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;
      const meta = this.ctx.storage.sql
        .exec("SELECT handle, custody_mode FROM account_meta WHERE id = 1")
        .toArray()[0];
      return {
        ok: true as const,
        valid: true as const,
        isOwnerTrusted: sess.isOwnerTrusted,
        handle: meta ? String(meta.handle) : "",
        custodyMode: meta ? Number(meta.custody_mode ?? 1) : 1,
      };
    });
  }

  async createCloudWebSession(params: {
    approvedDeviceId: number;
    approvedCwtExpiresMs: number;
    requesterCountry: string;
    requesterClient: string;
    tokenHash: Uint8Array;
  }): Promise<
    | { ok: true; sessionId: number; expiresAtMs: number; maxAgeSec: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    const epRow = this.ctx.storage.sql
      .exec("SELECT session_epoch FROM web_session_meta WHERE id = 1")
      .toArray()[0];
    const currentEpoch = Number(epRow?.session_epoch ?? 1);
    return this.createWebSession({
      approvedDeviceId: params.approvedDeviceId,
      approvedByRoot: false,
      expectedSessionEpoch: currentEpoch,
      approvedCwtExpiresMs: params.approvedCwtExpiresMs,
      requesterCountry: params.requesterCountry,
      requesterClient: params.requesterClient,
      tokenHash: params.tokenHash,
    });
  }

  async setRecoveryEmailMasked(masked: string | null): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    const clean = masked ? masked.trim().slice(0, 128) : null;
    this.ctx.storage.sql.exec("UPDATE account_meta SET recovery_email_masked = ? WHERE id = 1", clean);
  }

  async removeRecoveryEmailIfSafe(params: {
    tokenHash: Uint8Array;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;
      const pkRow = this.ctx.storage.sql
        .exec("SELECT COUNT(*) AS cnt FROM web_passkeys")
        .toArray()[0];
      const passkeyCount = Number(pkRow?.cnt ?? 0);
      if (passkeyCount < 1) {
        return { ok: false as const, status: 400, error: "passkey_required_to_remove_email" };
      }
      this.ctx.storage.sql.exec("UPDATE account_meta SET recovery_email_masked = NULL WHERE id = 1");
      return { ok: true as const };
    });
  }

  async getWebPortalSnapshot(params: { tokenHash: Uint8Array }): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        custodyMode: number;
        recoveryEmailMasked: string | null;
        rootPubkey: Uint8Array;
        safetyNumber: string;
        createdAtMs: number;
        currentSession: {
          session_id: number;
          approved_device_id: number | null;
          approved_passkey_id: number | null;
          approved_by_root: boolean;
          requester_country: string;
          requester_client: string;
          created_at_ms: number;
          last_used_at_ms: number;
          expires_at_ms: number;
          is_current: boolean;
        };
        devices: Array<{
          device_id: number;
          label: string;
          pop_verified: boolean;
          cwt_expires_ms: number;
          created_at_ms: number;
          revoked_at_ms: number | null;
        }>;
        socialEdges: Array<{
          peer_account_id: number;
          state: number;
          updated_at_ms: number;
          presence_status: number | null;
          joinable_party_id: number | null;
        }>;
        activePartyIds: number[];
        webSessions: Array<{
          session_id: number;
          approved_device_id: number | null;
          approved_passkey_id: number | null;
          approved_by_root: boolean;
          requester_country: string;
          requester_client: string;
          created_at_ms: number;
          last_used_at_ms: number;
          expires_at_ms: number;
          is_current: boolean;
        }>;
        passkeys: Array<{
          passkey_id: number;
          label: string;
          alg: number;
          backed_up: boolean;
          created_at_ms: number;
          last_used_at_ms: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 401, error: "session_invalid" };
    if (params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }

    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;

      this.#pruneDeadWebSessionsInTx(nowMs);

      const meta = this.ctx.storage.sql
        .exec(
          "SELECT account_id, handle, custody_mode, recovery_email_masked, root_pubkey, created_at_ms FROM account_meta WHERE id = 1",
        )
        .toArray()[0]!;
      const accountId = Number(meta.account_id);
      const rootPubkey = toUint8Array(meta.root_pubkey);
      const safetyNumber = wasmComputeSafetyNumber(accountId, rootPubkey);
      if (!safetyNumber) {
        return { ok: false as const, status: 500, error: "safety_number_failed" };
      }

      const devices = this.ctx.storage.sql
        .exec(
          `SELECT device_id, label, pop_verified, cwt_expires_ms, created_at_ms, revoked_at_ms
           FROM devices ORDER BY revoked_at_ms IS NOT NULL ASC, created_at_ms DESC LIMIT 64`,
        )
        .toArray()
        .map((r) => ({
          device_id: Number(r.device_id),
          label: String(r.label),
          pop_verified: Number(r.pop_verified) === 1,
          cwt_expires_ms: Number(r.cwt_expires_ms),
          created_at_ms: Number(r.created_at_ms),
          revoked_at_ms: r.revoked_at_ms === null ? null : Number(r.revoked_at_ms),
        }));

      const presenceByPeer = new Map<number, { status: number; joinablePartyId: number }>();
      for (const pr of this.ctx.storage.sql
        .exec("SELECT peer_account_id, status, joinable_party_id FROM friend_presence_cache")
        .toArray()) {
        presenceByPeer.set(Number(pr.peer_account_id), {
          status: Number(pr.status),
          joinablePartyId: Number(pr.joinable_party_id),
        });
      }

      const socialEdges = this.ctx.storage.sql
        .exec(
          `SELECT peer_account_id, state, updated_at_ms FROM social_edges
           ORDER BY state ASC, updated_at_ms DESC LIMIT 1024`,
        )
        .toArray()
        .map((r) => {
          const peerId = Number(r.peer_account_id);
          const state = Number(r.state);
          const pres = state === 0 ? presenceByPeer.get(peerId) : undefined;
          return {
            peer_account_id: peerId,
            state,
            updated_at_ms: Number(r.updated_at_ms),
            presence_status: state === 0 ? (pres?.status ?? 0) : null,
            joinable_party_id:
              state === 0 && pres && pres.joinablePartyId > 0 ? pres.joinablePartyId : null,
          };
        });

      const activePartyIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT party_id FROM active_party_memberships ORDER BY party_id ASC")
        .toArray()
        .map((r) => Number(r.party_id));

      const devSessions = this.ctx.storage.sql
        .exec(
          `SELECT session_id, approved_device_id, approved_by_root, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms
           FROM web_sessions
           WHERE expires_at_ms > ?
           ORDER BY created_at_ms DESC LIMIT 32`,
          nowMs,
        )
        .toArray()
        .map((r) => ({
          session_id: Number(r.session_id),
          approved_device_id: r.approved_device_id === null ? null : Number(r.approved_device_id),
          approved_passkey_id: null as number | null,
          approved_by_root: Number(r.approved_by_root) === 1,
          requester_country: String(r.requester_country),
          requester_client: String(r.requester_client),
          created_at_ms: Number(r.created_at_ms),
          last_used_at_ms: Number(r.last_used_at_ms),
          expires_at_ms: Number(r.expires_at_ms),
          is_current: Number(r.session_id) === sess.sessionId && sess.approvedPasskeyId === null,
        }));

      const pkSessions = this.ctx.storage.sql
        .exec(
          `SELECT session_id, passkey_id, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms
           FROM web_passkey_sessions
           WHERE expires_at_ms > ?
           ORDER BY created_at_ms DESC LIMIT 32`,
          nowMs,
        )
        .toArray()
        .map((r) => ({
          session_id: Number(r.session_id),
          approved_device_id: null as number | null,
          approved_passkey_id: Number(r.passkey_id),
          approved_by_root: false,
          requester_country: String(r.requester_country),
          requester_client: String(r.requester_client),
          created_at_ms: Number(r.created_at_ms),
          last_used_at_ms: Number(r.last_used_at_ms),
          expires_at_ms: Number(r.expires_at_ms),
          is_current: Number(r.session_id) === sess.sessionId && sess.approvedPasskeyId !== null,
        }));

      const webSessions = [...devSessions, ...pkSessions]
        .sort((a, b) => b.created_at_ms - a.created_at_ms)
        .slice(0, 32);

      const passkeys = this.ctx.storage.sql
        .exec(
          `SELECT passkey_id, label, alg, backed_up, created_at_ms, last_used_at_ms
           FROM web_passkeys ORDER BY created_at_ms DESC LIMIT 16`,
        )
        .toArray()
        .map((r) => ({
          passkey_id: Number(r.passkey_id),
          label: String(r.label),
          alg: Number(r.alg),
          backed_up: Number(r.backed_up) === 1,
          created_at_ms: Number(r.created_at_ms),
          last_used_at_ms: Number(r.last_used_at_ms),
        }));

      return {
        ok: true as const,
        accountId,
        handle: String(meta.handle),
        custodyMode: Number(meta.custody_mode ?? 1),
        recoveryEmailMasked:
          meta.recovery_email_masked !== null && meta.recovery_email_masked !== undefined
            ? String(meta.recovery_email_masked)
            : null,
        rootPubkey,
        safetyNumber,
        createdAtMs: Number(meta.created_at_ms),
        currentSession: {
          session_id: sess.sessionId,
          approved_device_id: sess.approvedDeviceId,
          approved_passkey_id: sess.approvedPasskeyId,
          approved_by_root: sess.approvedByRoot,
          requester_country: sess.requesterCountry,
          requester_client: sess.requesterClient,
          created_at_ms: sess.createdAtMs,
          last_used_at_ms: sess.lastUsedAtMs,
          expires_at_ms: sess.expiresAtMs,
          is_current: true,
        },
        devices,
        socialEdges,
        activePartyIds,
        webSessions,
        passkeys,
      };
    });
  }

  async revokeWebSession(params: {
    tokenHash: Uint8Array;
    targetSessionId: number | null;
    revokeAll: boolean;
  }): Promise<
    | {
        ok: true;
        revokedCurrent: boolean;
        revokedCount: number;
        revokedSessionHashesHex: string[];
        revokeAllSessions: boolean;
        activePartyIds: number[];
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 401, error: "session_invalid" };
    if (params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }

    const toHex = (b: Uint8Array): string =>
      Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

    const nowMs = Date.now();
    const tx = this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;

      this.#pruneDeadWebSessionsInTx(nowMs);
      const activePartyIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT party_id FROM active_party_memberships")
        .toArray()
        .map((r) => Number(r.party_id));

      if (params.revokeAll) {
        const pkHashes = this.ctx.storage.sql
          .exec("SELECT token_hash FROM web_passkey_sessions")
          .toArray()
          .map((r) => toHex(toUint8Array(r.token_hash)));
        this.ctx.storage.sql.exec("DELETE FROM web_passkey_sessions");

        // P1-1: Also revoke all active `Browser E2EE` devices when revoking all web sessions!
        const revokedBrowserDevices: Array<{
          deviceId: number;
          deviceGen: number;
          outboxItems: Array<{ outboxId: number; partyId: number }>;
        }> = [];
        const browserDevs = this.ctx.storage.sql
          .exec(
            "SELECT device_id, generation FROM devices WHERE label = 'Browser E2EE' AND revoked_at_ms IS NULL",
          )
          .toArray();
        for (const bd of browserDevs) {
          const bdId = Number(bd.device_id);
          const bdGen = Number(bd.generation) + 1;
          this.ctx.storage.sql.exec(
            "UPDATE devices SET revoked_at_ms = ?, generation = ? WHERE device_id = ?",
            nowMs,
            bdGen,
            bdId,
          );
          this.ctx.storage.sql.exec("DELETE FROM cloud_sessions WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec("DELETE FROM device_sessions WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec("DELETE FROM mp2_live_sessions WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec("DELETE FROM mls_device_bindings WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec("DELETE FROM mls_reserved_devices WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec("DELETE FROM device_enc_keys WHERE device_id = ?", bdId);
          this.ctx.storage.sql.exec(
            "DELETE FROM dead_drop_device_keys WHERE target_device_id = ?",
            bdId,
          );
          for (const ws of this.ctx.getWebSockets(`d:${bdId}`)) {
            closeQuietly(ws, 4401, "web_session_revoked");
          }
          const devPartyIds = this.ctx.storage.sql
            .exec(
              "SELECT DISTINCT party_id FROM active_party_memberships WHERE device_id = ?",
              bdId,
            )
            .toArray()
            .map((r) => Number(r.party_id));
          const evictPayload = new Uint8Array(16);
          const evictDv = new DataView(evictPayload.buffer);
          evictDv.setBigUint64(0, BigInt(bdId), true);
          evictDv.setBigUint64(8, BigInt(bdGen), true);
          const outboxItems: Array<{ outboxId: number; partyId: number }> = [];
          for (const pid of devPartyIds) {
            this.ctx.storage.sql.exec(
              `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
               VALUES (?, ?, ?, 0, ?)`,
              OUTBOX_KIND.EVICT_PARTY_DEVICE,
              pid,
              evictPayload,
              nowMs,
            );
            const idRow = this.ctx.storage.sql
              .exec("SELECT last_insert_rowid() AS id")
              .toArray()[0]!;
            outboxItems.push({ outboxId: Number(idRow.id), partyId: pid });
          }
          if (outboxItems.length > 0) {
            this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, nowMs + 2000);
          }
          revokedBrowserDevices.push({ deviceId: bdId, deviceGen: bdGen, outboxItems });
        }

        if (sess.approvedByRoot) {
          const wsHashes = this.ctx.storage.sql
            .exec("SELECT token_hash FROM web_sessions")
            .toArray()
            .map((r) => toHex(toUint8Array(r.token_hash)));
          this.ctx.storage.sql.exec("DELETE FROM web_sessions");
          this.ctx.storage.sql.exec(
            "UPDATE web_session_meta SET session_epoch = session_epoch + 1 WHERE id = 1",
          );
          return {
            ok: true as const,
            revokedCurrent: true,
            revokedCount: wsHashes.length + pkHashes.length,
            revokedSessionHashesHex: [...wsHashes, ...pkHashes],
            revokeAllSessions: true,
            activePartyIds,
            revokedBrowserDevices,
          };
        }
        const wsHashes = this.ctx.storage.sql
          .exec("SELECT token_hash FROM web_sessions WHERE approved_by_root = 0")
          .toArray()
          .map((r) => toHex(toUint8Array(r.token_hash)));
        this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE approved_by_root = 0");
        this.ctx.storage.sql.exec(
          "UPDATE web_session_meta SET session_epoch = session_epoch + 1 WHERE id = 1",
        );
        return {
          ok: true as const,
          revokedCurrent: true,
          revokedCount: wsHashes.length + pkHashes.length,
          revokedSessionHashesHex: [...wsHashes, ...pkHashes],
          revokeAllSessions: true,
          activePartyIds,
          revokedBrowserDevices,
        };
      }

      const targetId = params.targetSessionId ?? sess.sessionId;
      if (!isValidSafeId(targetId)) {
        return { ok: false as const, status: 400, error: "invalid_session_id" };
      }
      const existing = this.ctx.storage.sql
        .exec("SELECT approved_by_root, token_hash FROM web_sessions WHERE session_id = ?", targetId)
        .toArray();
      if (existing.length > 0) {
        if (
          Number(existing[0]!.approved_by_root) === 1 &&
          !sess.approvedByRoot &&
          !(targetId === sess.sessionId && sess.approvedPasskeyId === null)
        ) {
          return { ok: false as const, status: 403, error: "root_session_protected" };
        }
        const revokedHex = toHex(toUint8Array(existing[0]!.token_hash));
        this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE session_id = ?", targetId);
        return {
          ok: true as const,
          revokedCurrent: targetId === sess.sessionId && sess.approvedPasskeyId === null,
          revokedCount: 1,
          revokedSessionHashesHex: [revokedHex],
          revokeAllSessions: false,
          activePartyIds,
          revokedBrowserDevices: [] as Array<{
            deviceId: number;
            deviceGen: number;
            outboxItems: Array<{ outboxId: number; partyId: number }>;
          }>,
        };
      }
      const pkExisting = this.ctx.storage.sql
        .exec("SELECT token_hash FROM web_passkey_sessions WHERE session_id = ?", targetId)
        .toArray();
      if (pkExisting.length > 0) {
        const revokedHex = toHex(toUint8Array(pkExisting[0]!.token_hash));
        this.ctx.storage.sql.exec("DELETE FROM web_passkey_sessions WHERE session_id = ?", targetId);
        return {
          ok: true as const,
          revokedCurrent: targetId === sess.sessionId && sess.approvedPasskeyId !== null,
          revokedCount: 1,
          revokedSessionHashesHex: [revokedHex],
          revokeAllSessions: false,
          activePartyIds,
          revokedBrowserDevices: [] as Array<{
            deviceId: number;
            deviceGen: number;
            outboxItems: Array<{ outboxId: number; partyId: number }>;
          }>,
        };
      }
      return {
        ok: true as const,
        revokedCurrent: targetId === sess.sessionId,
        revokedCount: 0,
        revokedSessionHashesHex: [],
        revokeAllSessions: false,
        activePartyIds,
        revokedBrowserDevices: [] as Array<{
          deviceId: number;
          deviceGen: number;
          outboxItems: Array<{ outboxId: number; partyId: number }>;
        }>,
      };
    });

    if (!tx.ok) return tx;
    if (tx.revokedBrowserDevices.length > 0) {
      let anyOutbox = false;
      for (const bd of tx.revokedBrowserDevices) {
        if (bd.outboxItems.length > 0) anyOutbox = true;
        for (const item of bd.outboxItems) {
          try {
            const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(item.partyId)));
            await pStub.evictRevokedDevice(bd.deviceId, bd.deviceGen, nowMs);
            this.ctx.storage.transactionSync(() => {
              this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", item.outboxId);
              this.ctx.storage.sql.exec(
                "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
                bd.deviceId,
                item.partyId,
              );
            });
          } catch {
            // Remains in durable outbox for alarm retry
          }
        }
      }
      if (anyOutbox) {
        await this.#recomputeNextAlarm();
      }
    }

    return {
      ok: true,
      revokedCurrent: tx.revokedCurrent,
      revokedCount: tx.revokedCount,
      revokedSessionHashesHex: tx.revokedSessionHashesHex,
      revokeAllSessions: tx.revokeAllSessions,
      activePartyIds: tx.activePartyIds,
    };
  }

  // -------------------------------------------------------------------------
  // Stage 1 WebAuthn Passkeys (web_account_portal scope ONLY, zero root keys!)
  // -------------------------------------------------------------------------

  async getPasskeyRegisterContext(params: { tokenHash: Uint8Array }): Promise<
    | { ok: true; accountId: number; handle: string; excludeCredentialIdsB64u: string[] }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 401, error: "session_invalid" };
    if (params.tokenHash.byteLength !== 32) return { ok: false, status: 401, error: "session_invalid" };

    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const rows = this.ctx.storage.sql
        .exec("SELECT cred_id FROM web_passkeys")
        .toArray();
      if (rows.length >= MAX_PASSKEYS) {
        return { ok: false as const, status: 409, error: "passkey_limit_reached" };
      }
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        handle: String(meta.handle),
        excludeCredentialIdsB64u: rows.map((r) => bytesToBase64Url(toUint8Array(r.cred_id))),
      };
    });
  }

  async registerPasskey(params: {
    tokenHash: Uint8Array;
    credId: Uint8Array;
    credIdHash: Uint8Array;
    alg: number;
    publicKey: Uint8Array;
    signCount: number;
    backedUp: boolean;
    label: string;
  }): Promise<
    | { ok: true; passkeyId: number; accountId: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 401, error: "session_invalid" };
    if (
      params.tokenHash.byteLength !== 32 ||
      params.credIdHash.byteLength !== 32 ||
      params.credId.byteLength < 16 ||
      params.credId.byteLength > 1023
    ) {
      return { ok: false, status: 400, error: "invalid_passkey" };
    }

    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM web_passkeys").toArray()[0]!.c,
      );
      if (cnt >= MAX_PASSKEYS) {
        return { ok: false as const, status: 409, error: "passkey_limit_reached" };
      }
      const dup = this.ctx.storage.sql
        .exec("SELECT 1 FROM web_passkeys WHERE cred_id_hash = ?", params.credIdHash)
        .toArray();
      if (dup.length > 0) {
        return { ok: false as const, status: 409, error: "passkey_already_registered" };
      }
      const safeLabel = params.label.slice(0, 64);
      for (let attempt = 0; attempt < 8; attempt++) {
        const passkeyId = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO web_passkeys
               (passkey_id, cred_id, cred_id_hash, alg, public_key, sign_count, backed_up, enrolled_by_root, label, created_at_ms, last_used_at_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            passkeyId,
            params.credId,
            params.credIdHash,
            params.alg,
            params.publicKey,
            params.signCount,
            params.backedUp ? 1 : 0,
            sess.approvedByRoot ? 1 : 0,
            safeLabel,
            nowMs,
            nowMs,
          );
          return { ok: true as const, passkeyId, accountId: Number(meta.account_id) };
        } catch {
          // retry random 52-bit ID
        }
      }
      return { ok: false as const, status: 500, error: "passkey_create_failed" };
    });
  }

  async getPasskeyForAuth(params: { credIdHash: Uint8Array }): Promise<
    | {
        ok: true;
        passkeyId: number;
        credId: Uint8Array;
        alg: number;
        publicKey: Uint8Array;
        signCount: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.credIdHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "passkey_invalid" };
    }
    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const row = this.ctx.storage.sql
        .exec(
          "SELECT passkey_id, cred_id, alg, public_key, sign_count FROM web_passkeys WHERE cred_id_hash = ?",
          params.credIdHash,
        )
        .toArray()[0];
      if (!row) return { ok: false as const, status: 401, error: "passkey_invalid" };
      return {
        ok: true as const,
        passkeyId: Number(row.passkey_id),
        credId: toUint8Array(row.cred_id),
        alg: Number(row.alg),
        publicKey: toUint8Array(row.public_key),
        signCount: Number(row.sign_count),
      };
    });
  }

  async completePasskeyAuth(params: {
    passkeyId: number;
    expectedSignCount: number;
    newSignCount: number;
    requesterCountry: string;
    requesterClient: string;
    tokenHash: Uint8Array;
  }): Promise<
    | { ok: true; sessionId: number; expiresAtMs: number; maxAgeSec: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "passkey_invalid" };
    }
    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const pk = this.ctx.storage.sql
        .exec("SELECT sign_count FROM web_passkeys WHERE passkey_id = ?", params.passkeyId)
        .toArray()[0];
      if (!pk) return { ok: false as const, status: 401, error: "passkey_invalid" };
      const curCount = Number(pk.sign_count);
      // Atomic CAS guard against concurrent cloned-authenticator race!
      if (curCount !== params.expectedSignCount) {
        return { ok: false as const, status: 401, error: "sign_count_regression" };
      }
      if ((curCount > 0 || params.newSignCount > 0) && params.newSignCount <= curCount) {
        return { ok: false as const, status: 401, error: "sign_count_regression" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE web_passkeys SET sign_count = ?, last_used_at_ms = ? WHERE passkey_id = ?",
        params.newSignCount,
        doNowMs,
        params.passkeyId,
      );

      this.#pruneDeadWebSessionsInTx(doNowMs);
      const activeCnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM web_passkey_sessions").toArray()[0]!.c,
      );
      if (activeCnt >= MAX_WEB_SESSIONS) {
        this.ctx.storage.sql.exec(
          `DELETE FROM web_passkey_sessions
           WHERE session_id IN (
             SELECT session_id FROM web_passkey_sessions ORDER BY last_used_at_ms ASC LIMIT ?
           )`,
          activeCnt - MAX_WEB_SESSIONS + 1,
        );
      }

      const expiresAtMs = doNowMs + WEB_SESSION_TTL_MS;
      const maxAgeSec = Math.max(1, Math.floor(WEB_SESSION_TTL_MS / 1000));
      for (let attempt = 0; attempt < 8; attempt++) {
        const sessionId = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO web_passkey_sessions
               (session_id, token_hash, passkey_id, requester_country, requester_client, created_at_ms, last_used_at_ms, expires_at_ms)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            sessionId,
            params.tokenHash,
            params.passkeyId,
            params.requesterCountry.slice(0, 8),
            params.requesterClient.slice(0, 48),
            doNowMs,
            doNowMs,
            expiresAtMs,
          );
          this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, expiresAtMs);
          return { ok: true as const, sessionId, expiresAtMs, maxAgeSec };
        } catch {
          // retry
        }
      }
      return { ok: false as const, status: 500, error: "session_create_failed" };
    });

    if (res.ok) {
      await this.#recomputeNextAlarm();
    }
    return res;
  }

  async deletePasskey(params: {
    tokenHash: Uint8Array;
    passkeyId: number;
    hasRecoveryEmail?: boolean;
  }): Promise<
    | { ok: true; credIdHash: Uint8Array | null; revokedCurrent: boolean }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    const nowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, nowMs);
      if (!sess.ok) return sess;
      const row = this.ctx.storage.sql
        .exec("SELECT cred_id_hash, enrolled_by_root FROM web_passkeys WHERE passkey_id = ?", params.passkeyId)
        .toArray()[0];
      if (!row) {
        return { ok: true as const, credIdHash: null, revokedCurrent: false };
      }
      // L4: Device-approved web sessions cannot delete a root-enrolled passkey!
      if (
        Number(row.enrolled_by_root) === 1 &&
        !sess.approvedByRoot &&
        sess.approvedPasskeyId !== params.passkeyId
      ) {
        return { ok: false as const, status: 403, error: "root_passkey_protected" };
      }
      // Lockout guard for cloud accounts: never allow deleting the only passkey when no recovery email is linked!
      const metaRow = this.ctx.storage.sql
        .exec("SELECT custody_mode, recovery_email_masked FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (metaRow && Number(metaRow.custody_mode) === 0) {
        const pkCount = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM web_passkeys")
            .toArray()[0]!.c,
        );
        const hasEmail = Boolean(params.hasRecoveryEmail || metaRow.recovery_email_masked);
        if (pkCount <= 1 && !hasEmail) {
          return { ok: false as const, status: 409, error: "cannot_delete_last_login_method" };
        }
      }
      const credIdHash = toUint8Array(row.cred_id_hash);
      this.ctx.storage.sql.exec("DELETE FROM web_passkeys WHERE passkey_id = ?", params.passkeyId);
      this.ctx.storage.sql.exec(
        "DELETE FROM web_passkey_sessions WHERE passkey_id = ?",
        params.passkeyId,
      );
      return {
        ok: true as const,
        credIdHash,
        revokedCurrent: sess.approvedPasskeyId === params.passkeyId,
      };
    });
  }

  async checkCanRevokeDeviceFromPortal(params: {
    tokenHash: Uint8Array;
    nowMs: number;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "session_invalid" };
    }
    return this.ctx.storage.transactionSync(() => {
      const sess = this.#validateWebSessionInTx(params.tokenHash, params.nowMs);
      if (!sess.ok) return sess;
      const metaRow = this.ctx.storage.sql
        .exec("SELECT custody_mode FROM account_meta WHERE id = 1")
        .toArray()[0];
      const isCloud = metaRow !== undefined && Number(metaRow.custody_mode) === 0;
      if (!isCloud && !sess.approvedByRoot) {
        return { ok: false as const, status: 403, error: "root_key_required" };
      }
      return { ok: true as const };
    });
  }

  async cancelPasskeyRegistration(credIdHash: Uint8Array): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount || credIdHash.byteLength !== 32) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM web_passkeys WHERE cred_id_hash = ?", credIdHash);
    });
  }

  async getCustodyMode(): Promise<{ ok: true; custodyMode: number; status: number } | { ok: false }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false as const };
    const row = this.ctx.storage.sql
      .exec("SELECT custody_mode, status, account_signing_seed_enc FROM account_meta WHERE id = 1")
      .toArray()[0];
    if (!row) return { ok: false as const };
    const isCloud = Number(row.custody_mode ?? 1) === 0 && row.account_signing_seed_enc !== null;
    return {
      ok: true as const,
      custodyMode: isCloud ? 0 : 1,
      status: Number(row.status ?? 0),
    };
  }

  // -------------------------------------------------------------------------
  // Primary-Initiated, AccountDO-Authoritative Device Linking
  // (Zero phishing, zero cross-account inspect, zero D1/DO split-brain,
  //  durable PoP nonces, 60s idempotent retry window with fresh nonce!)
  // -------------------------------------------------------------------------

  async createDeviceLink(params: {
    linkCodeHash: Uint8Array;
    suggestedLabel: string;
  }): Promise<
    | { ok: true; linkId: number; expiresAtMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.linkCodeHash.byteLength !== 32) {
      return { ok: false, status: 400, error: "invalid_link_code" };
    }

    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "revoked" };
      }
      this.ctx.storage.sql.exec("DELETE FROM device_links WHERE expires_at_ms <= ?", doNowMs);

      const activeDevices = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM devices WHERE revoked_at_ms IS NULL")
          .toArray()[0]!.c,
      );
      if (activeDevices >= MAX_ACTIVE_DEVICES) {
        return { ok: false as const, status: 409, error: "device_limit_reached" };
      }

      const activeLinks = Number(
        this.ctx.storage.sql
          .exec(
            "SELECT COUNT(*) AS c FROM device_links WHERE status IN (0, 1, 2) AND expires_at_ms > ?",
            doNowMs,
          )
          .toArray()[0]!.c,
      );
      if (activeLinks >= MAX_ACTIVE_DEVICE_LINKS) {
        return { ok: false as const, status: 429, error: "max_active_links" };
      }

      const expiresAtMs = doNowMs + DEVICE_LINK_TTL_MS;
      const suggested = params.suggestedLabel.slice(0, 64);
      for (let attempt = 0; attempt < 8; attempt++) {
        const linkId = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO device_links
               (link_id, link_code_hash, status, suggested_label, device_pubkey, device_label,
                requester_country, poll_token_hash, enrolled_device_id, enrolled_cwt, cwt_expires_ms,
                created_at_ms, expires_at_ms)
             VALUES (?, ?, 0, ?, NULL, '', '', NULL, NULL, NULL, NULL, ?, ?)`,
            linkId,
            params.linkCodeHash,
            suggested,
            doNowMs,
            expiresAtMs,
          );
          this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, expiresAtMs);
          return { ok: true as const, linkId, expiresAtMs };
        } catch {
          // retry collision
        }
      }
      return { ok: false as const, status: 500, error: "link_create_failed" };
    });

    if (res.ok) {
      await this.#recomputeNextAlarm();
    }
    return res;
  }

  async cancelDeviceLink(linkCodeHash: Uint8Array): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount || linkCodeHash.byteLength !== 32) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "DELETE FROM device_links WHERE link_code_hash = ? AND status = 0",
        linkCodeHash,
      );
    });
  }

  async claimDeviceLink(params: {
    linkCodeHash: Uint8Array;
    devicePubkey: Uint8Array;
    deviceLabel: string;
    requesterCountry: string;
    pollTokenHash: Uint8Array;
    nonceHash: Uint8Array;
    nonceRetainUntilMs: number;
  }): Promise<
    | { ok: true; expiresAtMs: number }
    | { ok: false; status: number; error: string; retryAfterMs?: number }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "invalid_or_expired_link" };
    if (
      params.linkCodeHash.byteLength !== 32 ||
      params.pollTokenHash.byteLength !== 32 ||
      params.nonceHash.byteLength !== 32 ||
      !wasmValidatePubkeyStrict(params.devicePubkey)
    ) {
      return { ok: false, status: 400, error: "invalid_request" };
    }

    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }
      if (params.nonceRetainUntilMs <= doNowMs) {
        return { ok: false as const, status: 401, error: "expired" };
      }

      this.ctx.storage.sql.exec("DELETE FROM device_link_nonces WHERE expires_at_ms <= ?", doNowMs);
      this.ctx.storage.sql.exec("DELETE FROM device_links WHERE expires_at_ms <= ?", doNowMs);

      const dupNonce = this.ctx.storage.sql
        .exec("SELECT 1 FROM device_link_nonces WHERE nonce_hash = ?", params.nonceHash)
        .toArray();
      if (dupNonce.length > 0) {
        return { ok: false as const, status: 401, error: "replay" };
      }
      const nonceCnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM device_link_nonces").toArray()[0]!.c,
      );
      if (nonceCnt >= MAX_LINK_NONCES) {
        return { ok: false as const, status: 429, error: "rate_limited", retryAfterMs: 5000 };
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO device_link_nonces (nonce_hash, expires_at_ms) VALUES (?, ?)",
        params.nonceHash,
        params.nonceRetainUntilMs,
      );
      this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, params.nonceRetainUntilMs);

      const row = this.ctx.storage.sql
        .exec(
          `SELECT link_id, status, suggested_label, expires_at_ms
           FROM device_links
           WHERE link_code_hash = ? AND expires_at_ms > ?`,
          params.linkCodeHash,
          doNowMs,
        )
        .toArray()[0];
      if (!row || Number(row.status) !== 0) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }

      const effectiveLabel =
        params.deviceLabel.length > 0
          ? params.deviceLabel.slice(0, 64)
          : String(row.suggested_label).slice(0, 64);

      this.ctx.storage.sql.exec(
        `UPDATE device_links
         SET status = 1,
             device_pubkey = ?,
             device_label = ?,
             requester_country = ?,
             poll_token_hash = ?
         WHERE link_id = ? AND status = 0`,
        params.devicePubkey,
        effectiveLabel,
        params.requesterCountry.slice(0, 2),
        params.pollTokenHash,
        Number(row.link_id),
      );
      return { ok: true as const, expiresAtMs: Number(row.expires_at_ms) };
    });

    await this.#recomputeNextAlarm();
    return res;
  }

  async inspectDeviceLink(params: {
    linkCodeHash: Uint8Array;
  }): Promise<
    | {
        ok: true;
        state: "waiting_for_device";
        suggestedLabel: string;
        createdAtMs: number;
        expiresAtMs: number;
      }
    | {
        ok: true;
        state: "pending_approval";
        devicePubkey: Uint8Array;
        deviceLabel: string;
        requesterCountry: string;
        createdAtMs: number;
        expiresAtMs: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "invalid_or_expired_code" };
    if (params.linkCodeHash.byteLength !== 32) {
      return { ok: false, status: 400, error: "invalid_link_code" };
    }

    const doNowMs = Date.now();
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM device_links WHERE expires_at_ms <= ?", doNowMs);
      const row = this.ctx.storage.sql
        .exec(
          `SELECT status, suggested_label, device_pubkey, device_label, requester_country, created_at_ms, expires_at_ms
           FROM device_links
           WHERE link_code_hash = ? AND status IN (0, 1) AND expires_at_ms > ?`,
          params.linkCodeHash,
          doNowMs,
        )
        .toArray()[0];
      if (!row) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_code" };
      }
      if (Number(row.status) === 0) {
        return {
          ok: true as const,
          state: "waiting_for_device" as const,
          suggestedLabel: String(row.suggested_label),
          createdAtMs: Number(row.created_at_ms),
          expiresAtMs: Number(row.expires_at_ms),
        };
      }
      return {
        ok: true as const,
        state: "pending_approval" as const,
        devicePubkey: toUint8Array(row.device_pubkey),
        deviceLabel: String(row.device_label),
        requesterCountry: String(row.requester_country),
        createdAtMs: Number(row.created_at_ms),
        expiresAtMs: Number(row.expires_at_ms),
      };
    });
  }

  async approveDeviceLink(params: {
    linkCodeHash: Uint8Array;
    expectedDevicePubkey: Uint8Array;
    deviceCwt: Uint8Array;
    overrideLabel: string | null;
  }): Promise<
    | {
        ok: true;
        accountId: number;
        deviceId: number;
        deviceLabel: string;
        devicePubkey: Uint8Array;
        cwtExpiresMs: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "invalid_or_expired_code" };
    if (
      params.linkCodeHash.byteLength !== 32 ||
      !wasmValidatePubkeyStrict(params.expectedDevicePubkey)
    ) {
      return { ok: false, status: 400, error: "invalid_key_material" };
    }

    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "revoked" };
      }
      const accountId = Number(meta.account_id);
      const rootPk = toUint8Array(meta.root_pubkey);

      this.ctx.storage.sql.exec("DELETE FROM device_links WHERE expires_at_ms <= ?", doNowMs);
      const row = this.ctx.storage.sql
        .exec(
          `SELECT link_id, status, device_pubkey, device_label
           FROM device_links
           WHERE link_code_hash = ? AND expires_at_ms > ?`,
          params.linkCodeHash,
          doNowMs,
        )
        .toArray()[0];
      if (!row || Number(row.status) !== 1 || row.device_pubkey === null) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_code" };
      }

      const rowDevPk = toUint8Array(row.device_pubkey);
      if (!bytesEqual(rowDevPk, params.expectedDevicePubkey)) {
        return { ok: false as const, status: 409, error: "device_pubkey_mismatch" };
      }

      const activeCnt = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM devices WHERE revoked_at_ms IS NULL")
          .toArray()[0]!.c,
      );
      if (activeCnt >= MAX_ACTIVE_DEVICES) {
        return { ok: false as const, status: 409, error: "device_limit_reached" };
      }
      const existingActive = this.ctx.storage.sql
        .exec("SELECT 1 FROM devices WHERE pubkey = ? AND revoked_at_ms IS NULL", rowDevPk)
        .toArray();
      if (existingActive.length > 0) {
        return { ok: false as const, status: 409, error: "device_pubkey_exists" };
      }

      const cwtRes = wasmVerifyDeviceCwt(
        rootPk,
        rowDevPk,
        Math.floor(doNowMs / 1000),
        params.deviceCwt,
      );
      if (!cwtRes.ok) {
        return { ok: false as const, status: 400, error: "invalid_cwt" };
      }
      const cwtExpiresMs = cwtRes.expSec * 1000;
      const finalLabel = (
        params.overrideLabel !== null ? params.overrideLabel : String(row.device_label)
      ).slice(0, 64);

      this.ctx.storage.sql.exec(
        `DELETE FROM devices WHERE revoked_at_ms IS NOT NULL
         AND device_id NOT IN (
           SELECT device_id FROM devices WHERE revoked_at_ms IS NOT NULL
           ORDER BY revoked_at_ms DESC LIMIT 32
         )`,
      );

      let deviceId: number | null = null;
      for (let attempt = 0; attempt < 8; attempt++) {
        const candidate = randomGlobalId();
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO devices (device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms)
             VALUES (?, ?, ?, ?, ?, 1, 0, ?, NULL)`,
            candidate,
            rowDevPk,
            finalLabel,
            params.deviceCwt,
            cwtExpiresMs,
            doNowMs,
          );
          deviceId = candidate;
          break;
        } catch {
          // retry random 52-bit ID
        }
      }
      if (deviceId === null) {
        return { ok: false as const, status: 500, error: "id_allocation_failed" };
      }

      this.ctx.storage.sql.exec(
        `UPDATE device_links
         SET status = 2,
             device_label = ?,
             enrolled_device_id = ?,
             enrolled_cwt = ?,
             cwt_expires_ms = ?
         WHERE link_id = ? AND status = 1`,
        finalLabel,
        deviceId,
        params.deviceCwt,
        cwtExpiresMs,
        Number(row.link_id),
      );

      return {
        ok: true as const,
        accountId,
        deviceId,
        deviceLabel: finalLabel,
        devicePubkey: rowDevPk,
        cwtExpiresMs,
      };
    });

    if (res.ok) {
      await this.#recomputeNextAlarm();
    }
    return res;
  }

  async pollDeviceLink(params: {
    linkCodeHash: Uint8Array;
    pollTokenHash: Uint8Array;
    devicePubkey: Uint8Array;
    nonceHash: Uint8Array;
    nonceRetainUntilMs: number;
  }): Promise<
    | { ok: true; state: "pending"; expiresAtMs: number }
    | {
        ok: true;
        state: "approved";
        accountId: number;
        handle: string;
        deviceId: number;
        rootPubkey: Uint8Array;
        deviceCwt: Uint8Array;
        cwtExpiresMs: number;
        safetyNumber: string;
      }
    | { ok: false; status: number; error: string; retryAfterMs?: number }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "invalid_or_expired_link" };
    if (
      params.linkCodeHash.byteLength !== 32 ||
      params.pollTokenHash.byteLength !== 32 ||
      params.nonceHash.byteLength !== 32 ||
      !wasmValidatePubkeyStrict(params.devicePubkey)
    ) {
      return { ok: false, status: 400, error: "invalid_request" };
    }

    const doNowMs = Date.now();
    const res = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }
      if (params.nonceRetainUntilMs <= doNowMs) {
        return { ok: false as const, status: 401, error: "expired" };
      }

      this.ctx.storage.sql.exec("DELETE FROM device_link_nonces WHERE expires_at_ms <= ?", doNowMs);
      this.ctx.storage.sql.exec("DELETE FROM device_links WHERE expires_at_ms <= ?", doNowMs);

      const dupNonce = this.ctx.storage.sql
        .exec("SELECT 1 FROM device_link_nonces WHERE nonce_hash = ?", params.nonceHash)
        .toArray();
      if (dupNonce.length > 0) {
        return { ok: false as const, status: 401, error: "replay" };
      }
      const nonceCnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM device_link_nonces").toArray()[0]!.c,
      );
      if (nonceCnt >= MAX_LINK_NONCES) {
        return { ok: false as const, status: 429, error: "rate_limited", retryAfterMs: 5000 };
      }
      this.ctx.storage.sql.exec(
        "INSERT INTO device_link_nonces (nonce_hash, expires_at_ms) VALUES (?, ?)",
        params.nonceHash,
        params.nonceRetainUntilMs,
      );
      this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, params.nonceRetainUntilMs);

      const row = this.ctx.storage.sql
        .exec(
          `SELECT link_id, status, device_pubkey, enrolled_device_id, expires_at_ms
           FROM device_links
           WHERE link_code_hash = ? AND poll_token_hash = ? AND expires_at_ms > ?`,
          params.linkCodeHash,
          params.pollTokenHash,
          doNowMs,
        )
        .toArray()[0];
      if (!row || row.device_pubkey === null) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }
      const rowDevPk = toUint8Array(row.device_pubkey);
      if (!bytesEqual(rowDevPk, params.devicePubkey)) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }

      const status = Number(row.status);
      if (status === 1) {
        return {
          ok: true as const,
          state: "pending" as const,
          expiresAtMs: Number(row.expires_at_ms),
        };
      }
      if ((status !== 2 && status !== 3) || row.enrolled_device_id === null) {
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }

      const deviceId = Number(row.enrolled_device_id);
      const dev = this.ctx.storage.sql
        .exec(
          "SELECT pubkey, cwt_bytes, cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray()[0];
      if (
        !dev ||
        dev.revoked_at_ms !== null ||
        Number(dev.cwt_expires_ms) <= doNowMs ||
        !bytesEqual(toUint8Array(dev.pubkey), params.devicePubkey)
      ) {
        this.ctx.storage.sql.exec("DELETE FROM device_links WHERE link_id = ?", Number(row.link_id));
        return { ok: false as const, status: 404, error: "invalid_or_expired_link" };
      }

      const accountId = Number(meta.account_id);
      const rootPubkey = toUint8Array(meta.root_pubkey);
      const safetyNumber = wasmComputeSafetyNumber(accountId, rootPubkey);
      if (!safetyNumber) {
        return { ok: false as const, status: 500, error: "safety_number_failed" };
      }

      // First successful delivery flips status 2 -> 3 with a 60s idempotent retry window for fresh-nonce retries!
      if (status === 2) {
        const retryExp = Math.min(Number(row.expires_at_ms), doNowMs + DEVICE_LINK_COLLECTED_RETRY_MS);
        this.ctx.storage.sql.exec(
          "UPDATE device_links SET status = 3, expires_at_ms = ? WHERE link_id = ? AND status = 2",
          retryExp,
          Number(row.link_id),
        );
        this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, retryExp);
      }

      return {
        ok: true as const,
        state: "approved" as const,
        accountId,
        handle: String(meta.handle),
        deviceId,
        rootPubkey,
        deviceCwt: toUint8Array(dev.cwt_bytes),
        cwtExpiresMs: Number(dev.cwt_expires_ms),
        safetyNumber,
      };
    });

    await this.#recomputeNextAlarm();
    return res;
  }

  // -------------------------------------------------------------------------
  // Authoritative Device & Party Membership RPCs
  // -------------------------------------------------------------------------

  async getDeviceForParty(deviceId: number, nowMs: number): Promise<
    | {
        ok: true;
        accountId: number;
        deviceGen: number;
        rootPubkey: Uint8Array;
        devicePubkey: Uint8Array;
        deviceCwt: Uint8Array;
      }
    | { ok: false; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      if (Number(meta.status) !== 0) return { ok: false as const, error: "account_suspended" };
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT pubkey, cwt_bytes, cwt_expires_ms, generation, pop_verified, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray();
      if (devRows.length === 0) return { ok: false as const, error: "device_not_found" };
      const d = devRows[0]!;
      if (d.revoked_at_ms !== null) return { ok: false as const, error: "device_revoked" };
      if (Number(d.pop_verified) !== 1) return { ok: false as const, error: "device_unverified" };
      if (Number(d.cwt_expires_ms) <= nowMs) return { ok: false as const, error: "cwt_expired" };
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        deviceGen: Number(d.generation),
        rootPubkey: toUint8Array(meta.root_pubkey),
        devicePubkey: toUint8Array(d.pubkey),
        deviceCwt: toUint8Array(d.cwt_bytes),
      };
    });
  }

  async isDeviceActive(
    deviceId: number,
    nowMs: number,
  ): Promise<{
    active: boolean;
    generation: number;
    reason: "ok" | "not_found" | "account_suspended" | "revoked" | "cwt_expired";
  }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { active: false, generation: 0, reason: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { active: false, generation: 0, reason: "account_suspended" as const };
      }
      const rows = this.ctx.storage.sql
        .exec(
          "SELECT generation, cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray();
      if (rows.length === 0) return { active: false, generation: 0, reason: "not_found" as const };
      const r = rows[0]!;
      const generation = Number(r.generation);
      if (r.revoked_at_ms !== null) {
        return { active: false, generation, reason: "revoked" as const };
      }
      if (Number(r.cwt_expires_ms) <= nowMs) {
        return { active: false, generation, reason: "cwt_expired" as const };
      }
      return { active: true, generation, reason: "ok" as const };
    });
  }

  #distinctPartiesByKind(includeReservations: boolean): {
    soloIds: Set<number>;
    multiIds: Set<number>;
    allIds: Set<number>;
  } {
    const soloIds = new Set<number>();
    const multiIds = new Set<number>();
    const allIds = new Set<number>();
    for (const r of this.ctx.storage.sql
      .exec("SELECT party_id, MAX(party_kind) AS party_kind FROM active_party_memberships GROUP BY party_id")
      .toArray()) {
      const pid = Number(r.party_id);
      const kind = Number(r.party_kind ?? 0) === 1 ? 1 : 0;
      allIds.add(pid);
      if (kind === 1) soloIds.add(pid);
      else multiIds.add(pid);
    }
    if (includeReservations) {
      for (const r of this.ctx.storage.sql
        .exec("SELECT party_id, MAX(party_kind) AS party_kind FROM party_slot_reservations GROUP BY party_id")
        .toArray()) {
        const pid = Number(r.party_id);
        if (allIds.has(pid)) continue;
        const kind = Number(r.party_kind ?? 0) === 1 ? 1 : 0;
        allIds.add(pid);
        if (kind === 1) soloIds.add(pid);
        else multiIds.add(pid);
      }
    }
    return { soloIds, multiIds, allIds };
  }

  async getPartyQuotas(): Promise<{
    solo: { used: number; max: number; remaining: number };
    multi: { used: number; max: number; remaining: number };
    total: { used: number; max: number; remaining: number };
  }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) {
      return {
        solo: { used: 0, max: MAX_SOLO_PARTIES, remaining: MAX_SOLO_PARTIES },
        multi: { used: 0, max: MAX_MULTI_PARTIES, remaining: MAX_MULTI_PARTIES },
        total: { used: 0, max: MAX_TOTAL_ACTIVE_PARTIES, remaining: MAX_TOTAL_ACTIVE_PARTIES },
      };
    }
    const { soloIds, multiIds, allIds } = this.#distinctPartiesByKind(false);
    return {
      solo: {
        used: soloIds.size,
        max: MAX_SOLO_PARTIES,
        remaining: Math.max(0, MAX_SOLO_PARTIES - soloIds.size),
      },
      multi: {
        used: multiIds.size,
        max: MAX_MULTI_PARTIES,
        remaining: Math.max(0, MAX_MULTI_PARTIES - multiIds.size),
      },
      total: {
        used: allIds.size,
        max: MAX_TOTAL_ACTIVE_PARTIES,
        remaining: Math.max(0, MAX_TOTAL_ACTIVE_PARTIES - allIds.size),
      },
    };
  }

  async canJoinParty(partyId: number, partyKind: 0 | 1 = 0): Promise<boolean> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return false;
    const kind: 0 | 1 = partyKind === 1 ? 1 : 0;
    const cap = kind === 1 ? MAX_SOLO_PARTIES : MAX_MULTI_PARTIES;
    const rows = this.ctx.storage.sql
      .exec("SELECT DISTINCT party_id, device_id, party_kind FROM active_party_memberships")
      .toArray();
    const partySet = new Set(rows.map((r) => Number(r.party_id)));
    if (partySet.has(partyId)) return true;
    const bucketSet = new Set(
      rows.filter((r) => (Number(r.party_kind ?? 0) === 1 ? 1 : 0) === kind).map((r) => Number(r.party_id)),
    );
    if (bucketSet.size < cap) return true;

    // Self-heal any stale ghost memberships by checking PartyDO! (Gate #2 Claude H4)
    for (const r of rows) {
      const pid = Number(r.party_id);
      const did = Number(r.device_id);
      try {
        const stub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(pid)));
        const still = did === 0 ? (await stub.getMemberOnlySummary(this.#accountId())).ok : await stub.isDeviceMember(did);
        if (!still) {
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
              did,
              pid,
            );
          });
        }
      } catch {
        // Keep conservative if PartyDO unreachable
      }
    }
    const after = this.#distinctPartiesByKind(false);
    const afterCnt = kind === 1 ? after.soloIds.size : after.multiIds.size;
    return afterCnt < cap;
  }

  #accountId(): number {
    const row = this.ctx.storage.sql
      .exec("SELECT account_id FROM account_meta WHERE id = 1")
      .toArray()[0];
    return row ? Number(row.account_id) : 0;
  }

  /**
   * Wave 1 atomic party quota reservation (Astra P0 #3), now bucketed by solo (max 2) vs multi (max 4):
   * Reserves a distinct-party slot BEFORE PartyDO consumes an invite or creates a room.
   */
  async reservePartySlot(params: {
    opId: string;
    partyId: number;
    partyKind?: 0 | 1;
    nowMs: number;
  }): Promise<
    | { ok: true; accountId: number; handle: string; custodyMode: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
    const cap = partyKind === 1 ? MAX_SOLO_PARTIES : MAX_MULTI_PARTIES;
    const limitErr = partyKind === 1 ? "solo_party_limit_reached" : "multi_party_limit_reached";

    // First reconcile any ghost memberships before checking cap
    await this.canJoinParty(params.partyId, partyKind);

    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "DELETE FROM party_slot_reservations WHERE expires_at_ms <= ?",
        params.nowMs,
      );
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, status, custody_mode FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const accountId = Number(meta.account_id);
      const handle = String(meta.handle);
      const custodyMode = Number(meta.custody_mode ?? 1);

      const alreadyMember =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM active_party_memberships WHERE party_id = ? LIMIT 1", params.partyId)
          .toArray().length > 0;
      const alreadyReserved =
        this.ctx.storage.sql
          .exec("SELECT 1 FROM party_slot_reservations WHERE op_id = ? LIMIT 1", params.opId)
          .toArray().length > 0;
      if (!alreadyMember && !alreadyReserved) {
        const counts = this.#distinctPartiesByKind(true);
        const bucket = partyKind === 1 ? counts.soloIds : counts.multiIds;
        if (!counts.allIds.has(params.partyId) && bucket.size >= cap) {
          return { ok: false as const, status: 409, error: limitErr };
        }
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO party_slot_reservations (op_id, party_id, party_kind, expires_at_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(op_id) DO UPDATE SET
           party_id = excluded.party_id,
           party_kind = excluded.party_kind,
           expires_at_ms = excluded.expires_at_ms`,
        params.opId,
        params.partyId,
        partyKind,
        params.nowMs + 30_000,
      );
      return { ok: true as const, accountId, handle, custodyMode };
    });
  }

  /** Commits account-level browser membership (device_id = 0 sentinel — no fake native device!) and clears reservation. */
  async commitBrowserPartyMembership(params: {
    opId: string;
    partyId: number;
    partyEpoch: number;
    partyKind?: 0 | 1;
    nowMs: number;
  }): Promise<{ ok: true } | { ok: false; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, error: "not_found" };
    const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        this.ctx.storage.sql.exec("DELETE FROM party_slot_reservations WHERE op_id = ?", params.opId);
        return { ok: false as const, error: "account_suspended" };
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO active_party_memberships (device_id, party_id, party_epoch, visibility, party_kind, joined_at_ms)
         VALUES (0, ?, ?, 0, ?, ?)
         ON CONFLICT(device_id, party_id) DO UPDATE SET
           party_epoch = MAX(active_party_memberships.party_epoch, excluded.party_epoch),
           visibility = 0,
           party_kind = excluded.party_kind,
           joined_at_ms = MAX(active_party_memberships.joined_at_ms, excluded.joined_at_ms)`,
        params.partyId,
        params.partyEpoch,
        partyKind,
        params.nowMs,
      );
      this.ctx.storage.sql.exec("DELETE FROM party_slot_reservations WHERE op_id = ?", params.opId);
      return { ok: true as const };
    });
  }

  /** Updates party_kind (solo <-> multi) for an existing active party membership, enforcing target bucket cap. */
  async updateActivePartyKind(
    partyId: number,
    newPartyKind: 0 | 1,
  ): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    const kind: 0 | 1 = newPartyKind === 1 ? 1 : 0;
    const cap = kind === 1 ? MAX_SOLO_PARTIES : MAX_MULTI_PARTIES;
    const limitErr = kind === 1 ? "solo_party_limit_reached" : "multi_party_limit_reached";

    return this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql
        .exec("SELECT party_kind FROM active_party_memberships WHERE party_id = ? LIMIT 1", partyId)
        .toArray();
      if (existing.length === 0) {
        return { ok: true as const };
      }
      const curKind = Number(existing[0]!.party_kind ?? 0) === 1 ? 1 : 0;
      if (curKind === kind) {
        return { ok: true as const };
      }
      const counts = this.#distinctPartiesByKind(false);
      const targetBucket = kind === 1 ? counts.soloIds : counts.multiIds;
      if (!targetBucket.has(partyId) && targetBucket.size >= cap) {
        return { ok: false as const, status: 409, error: limitErr };
      }
      this.ctx.storage.sql.exec(
        "UPDATE active_party_memberships SET party_kind = ? WHERE party_id = ?",
        kind,
        partyId,
      );
      return { ok: true as const };
    });
  }

  async releasePartySlot(opId: string): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM party_slot_reservations WHERE op_id = ?", opId);
    });
  }

  async listActivePartyIds(): Promise<number[]> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return [];
    return this.ctx.storage.sql
      .exec("SELECT DISTINCT party_id FROM active_party_memberships")
      .toArray()
      .map((r) => Number(r.party_id));
  }

  async registerPartyMembership(params: {
    deviceId: number;
    partyId: number;
    partyEpoch: number;
    visibility: number;
    partyKind?: 0 | 1;
    nowMs: number;
  }): Promise<{ ok: true } | { ok: false; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, error: "not_found" };
    const partyKind: 0 | 1 = params.partyKind === 1 ? 1 : 0;
    const cap = partyKind === 1 ? MAX_SOLO_PARTIES : MAX_MULTI_PARTIES;
    const limitErr = partyKind === 1 ? "solo_party_limit_reached" : "multi_party_limit_reached";

    // First reconcile ghost memberships if currently at cap
    const allowed = await this.canJoinParty(params.partyId, partyKind);
    if (!allowed) {
      return { ok: false, error: limitErr };
    }

    const res = this.ctx.storage.transactionSync(() => {
      // GPT #3: verify account active AND device non-revoked + CWT live inside the transaction!
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      if (Number(meta.status) !== 0) {
        return { ok: false as const, error: "account_suspended" };
      }
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          params.deviceId,
        )
        .toArray();
      if (
        devRows.length === 0 ||
        devRows[0]!.revoked_at_ms !== null ||
        Number(devRows[0]!.cwt_expires_ms) <= params.nowMs
      ) {
        return { ok: false as const, error: "device_revoked" };
      }

      const existingParty = this.ctx.storage.sql
        .exec("SELECT 1 FROM active_party_memberships WHERE party_id = ? LIMIT 1", params.partyId)
        .toArray();
      if (existingParty.length === 0) {
        const counts = this.#distinctPartiesByKind(false);
        const bucket = partyKind === 1 ? counts.soloIds : counts.multiIds;
        if (bucket.size >= cap) {
          return { ok: false as const, error: limitErr };
        }
      }

      const beforePres = this.#computeEffectivePresence(params.nowMs);
      this.ctx.storage.sql.exec(
        `INSERT INTO active_party_memberships (device_id, party_id, party_epoch, visibility, party_kind, joined_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_id, party_id) DO UPDATE SET
           party_epoch = MAX(active_party_memberships.party_epoch, excluded.party_epoch),
           visibility = excluded.visibility,
           party_kind = excluded.party_kind,
           joined_at_ms = MAX(active_party_memberships.joined_at_ms, excluded.joined_at_ms)`,
        params.deviceId,
        params.partyId,
        params.partyEpoch,
        params.visibility,
        partyKind,
        params.nowMs,
      );
      const afterPres = this.#computeEffectivePresence(params.nowMs);
      const changed =
        beforePres.status !== afterPres.status ||
        beforePres.joinablePartyId !== afterPres.joinablePartyId;
      const subs = changed ? this.#getRevalidatedSubscribers() : [];
      const accountId = Number(meta.account_id);
      return { ok: true as const, accountId, presence: afterPres, subs };
    });

    if (!res.ok) return res;
    if (res.subs.length > 0) {
      await this.#fanOutPresence(res.accountId, res.presence, res.subs);
    }
    return { ok: true };
  }

  async setMp2RoomPresence(params: {
    partyId: number;
    deviceId: number;
    visibility: number;
    online: boolean;
    nowMs: number;
  }): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const accountId = Number(meta.account_id);
      if (Number(meta.status) !== 0 && params.online) {
        return {
          accountId,
          changed: false,
          presence: this.#computeEffectivePresence(params.nowMs),
          subs: [] as number[],
          isOnline: this.#hasAnyLiveConnection(params.nowMs),
        };
      }
      const beforePres = this.#computeEffectivePresence(params.nowMs);
      if (params.online) {
        this.ctx.storage.sql.exec(
          `INSERT INTO mp2_live_sessions (party_id, device_id, visibility, updated_at_ms)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(party_id, device_id) DO UPDATE SET
             visibility = excluded.visibility,
             updated_at_ms = excluded.updated_at_ms`,
          params.partyId,
          params.deviceId,
          params.visibility,
          params.nowMs,
        );
      } else {
        this.ctx.storage.sql.exec(
          "DELETE FROM mp2_live_sessions WHERE party_id = ? AND device_id = ?",
          params.partyId,
          params.deviceId,
        );
      }
      const afterPres = this.#computeEffectivePresence(params.nowMs);
      const changed =
        beforePres.status !== afterPres.status ||
        beforePres.joinablePartyId !== afterPres.joinablePartyId;
      const subs = changed ? this.#getRevalidatedSubscribers() : [];
      const isOnline = this.#hasAnyLiveConnection(params.nowMs);
      return { accountId, changed, presence: afterPres, subs, isOnline };
    });

    await this.#syncGlobalOnlinePresence(tx.accountId, tx.isOnline, params.nowMs);
    if (tx.changed && tx.subs.length > 0) {
      await this.#fanOutPresence(tx.accountId, tx.presence, tx.subs);
    }
  }

  async removePartyMembership(deviceId: number, partyId: number, nowMs: number): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;

    const tx = this.ctx.storage.transactionSync(() => {
      const beforePres = this.#computeEffectivePresence(nowMs);
      this.ctx.storage.sql.exec(
        "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
        deviceId,
        partyId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM mp2_live_sessions WHERE device_id = ? AND party_id = ?",
        deviceId,
        partyId,
      );
      const afterPres = this.#computeEffectivePresence(nowMs);
      const changed =
        beforePres.status !== afterPres.status ||
        beforePres.joinablePartyId !== afterPres.joinablePartyId;
      const subs = changed ? this.#getRevalidatedSubscribers() : [];
      const accountId = Number(
        this.ctx.storage.sql.exec("SELECT account_id FROM account_meta WHERE id = 1").toArray()[0]!
          .account_id,
      );
      const isOnline = this.#hasAnyLiveConnection(nowMs);
      return { accountId, presence: afterPres, subs, isOnline };
    });
    await this.#syncGlobalOnlinePresence(tx.accountId, tx.isOnline, nowMs);
    if (tx.subs.length > 0) {
      await this.#fanOutPresence(tx.accountId, tx.presence, tx.subs);
    }
  }

  /**
   * Prunes stale/ghost memberships for parties confirmed disbanded or non-member in PartyDO,
   * guarding against concurrent rejoins via `joined_at_ms <= observedAtMs`, and returns fresh quotas.
   */
  async pruneStalePartyMemberships(
    partyIds: number[],
    observedAtMs: number,
    nowMs: number,
  ): Promise<{
    solo: { used: number; max: number; remaining: number };
    multi: { used: number; max: number; remaining: number };
    total: { used: number; max: number; remaining: number };
  }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) {
      return {
        solo: { used: 0, max: MAX_SOLO_PARTIES, remaining: MAX_SOLO_PARTIES },
        multi: { used: 0, max: MAX_MULTI_PARTIES, remaining: MAX_MULTI_PARTIES },
        total: { used: 0, max: MAX_TOTAL_ACTIVE_PARTIES, remaining: MAX_TOTAL_ACTIVE_PARTIES },
      };
    }

    const uniqueIds = Array.from(new Set(partyIds.filter((pid) => isValidSafeId(pid)))).slice(0, 16);
    const tx = this.ctx.storage.transactionSync(() => {
      const beforePres = this.#computeEffectivePresence(nowMs);
      for (const pid of uniqueIds) {
        this.ctx.storage.sql.exec(
          "DELETE FROM active_party_memberships WHERE party_id = ? AND joined_at_ms <= ?",
          pid,
          observedAtMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM mp2_live_sessions WHERE party_id = ? AND updated_at_ms <= ?",
          pid,
          observedAtMs,
        );
      }
      const afterPres = this.#computeEffectivePresence(nowMs);
      const changed =
        beforePres.status !== afterPres.status ||
        beforePres.joinablePartyId !== afterPres.joinablePartyId;
      const subs = changed ? this.#getRevalidatedSubscribers() : [];
      const accountId = Number(
        this.ctx.storage.sql.exec("SELECT account_id FROM account_meta WHERE id = 1").toArray()[0]!
          .account_id,
      );
      const isOnline = this.#hasAnyLiveConnection(nowMs);
      const { soloIds, multiIds, allIds } = this.#distinctPartiesByKind(false);
      return {
        accountId,
        presence: afterPres,
        subs,
        isOnline,
        quotas: {
          solo: {
            used: soloIds.size,
            max: MAX_SOLO_PARTIES,
            remaining: Math.max(0, MAX_SOLO_PARTIES - soloIds.size),
          },
          multi: {
            used: multiIds.size,
            max: MAX_MULTI_PARTIES,
            remaining: Math.max(0, MAX_MULTI_PARTIES - multiIds.size),
          },
          total: {
            used: allIds.size,
            max: MAX_TOTAL_ACTIVE_PARTIES,
            remaining: Math.max(0, MAX_TOTAL_ACTIVE_PARTIES - allIds.size),
          },
        },
      };
    });

    await this.#syncGlobalOnlinePresence(tx.accountId, tx.isOnline, nowMs);
    if (tx.subs.length > 0) {
      await this.#fanOutPresence(tx.accountId, tx.presence, tx.subs);
    }
    return tx.quotas;
  }

  // -------------------------------------------------------------------------
  // Social Graph (Friends & Blocks — Strict Privacy Noninterference)
  // -------------------------------------------------------------------------

  async getRelationshipTo(peerAccountId: number): Promise<{ isFriend: boolean; isBlocked: boolean }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { isFriend: false, isBlocked: false };
    return this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", peerAccountId)
        .toArray();
      if (rows.length === 0) return { isFriend: false, isBlocked: false };
      const st = Number(rows[0]!.state);
      return { isFriend: st === 0, isBlocked: st === 3 };
    });
  }

  async listFriends(): Promise<
    | { ok: true; edges: Array<{ peer_account_id: number; state: number; updated_at_ms: number }> }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      const edges = this.ctx.storage.sql
        .exec(
          "SELECT peer_account_id, state, updated_at_ms FROM social_edges ORDER BY updated_at_ms DESC LIMIT 512",
        )
        .toArray()
        .map((r) => ({
          peer_account_id: Number(r.peer_account_id),
          state: Number(r.state),
          updated_at_ms: Number(r.updated_at_ms),
        }));
      return { ok: true as const, edges };
    });
  }

  async sendOrAcceptFriendRequest(
    targetAccountId: number,
    nowMs: number,
  ): Promise<{ ok: true; status: number; state: number } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const local = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, social_epoch FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const selfId = Number(meta.account_id);
      if (selfId === targetAccountId) {
        return { kind: "err" as const, status: 400, error: "cannot_friend_self" };
      }

      const edgeRows = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", targetAccountId)
        .toArray();
      const curState = edgeRows.length > 0 ? Number(edgeRows[0]!.state) : null;

      if (curState === 3) {
        return { kind: "err" as const, status: 409, error: "target_blocked" };
      }
      if (curState === 0) {
        return { kind: "done" as const, status: 200, state: 0 };
      }

      const friendCnt = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 0")
          .toArray()[0]!.c,
      );
      if (friendCnt >= MAX_FRIENDS) {
        return { kind: "err" as const, status: 409, error: "friend_limit_reached" };
      }

      if (curState === 2) {
        const nextEpoch = Number(meta.social_epoch) + 1;
        this.ctx.storage.sql.exec(
          "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
          nextEpoch,
        );
        this.ctx.storage.sql.exec(
          "UPDATE social_edges SET state = 0, updated_at_ms = ? WHERE peer_account_id = ?",
          nowMs,
          targetAccountId,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO presence_subscribers (subscriber_account_id, social_epoch, granted_at_ms)
           VALUES (?, ?, ?)
           ON CONFLICT(subscriber_account_id) DO UPDATE SET social_epoch = excluded.social_epoch`,
          targetAccountId,
          nextEpoch,
          nowMs,
        );
        this.#broadcastAccountFrame(encodeSocialEvent(2, targetAccountId));
        return {
          kind: "accepted" as const,
          selfId,
          presence: this.#computeEffectivePresence(nowMs),
        };
      }

      // Cap pending outgoing requests to prevent unbounded social_edges growth
      if (curState === null) {
        const sentCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 1")
            .toArray()[0]!.c,
        );
        if (sentCnt >= MAX_EDGES_PER_NONFRIEND_STATE) {
          return { kind: "err" as const, status: 409, error: "pending_requests_limit_reached" };
        }
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO social_edges (peer_account_id, state, updated_at_ms)
         VALUES (?, 1, ?)
         ON CONFLICT(peer_account_id) DO UPDATE SET state = 1, updated_at_ms = excluded.updated_at_ms`,
        targetAccountId,
        nowMs,
      );
      return { kind: "sent" as const, selfId };
    });

    if (local.kind === "err") return { ok: false, status: local.status, error: local.error };
    if (local.kind === "done") return { ok: true, status: local.status, state: local.state };

    const targetStub = this.env.ACCOUNT_DO.get(
      this.env.ACCOUNT_DO.idFromName(String(targetAccountId)),
    );

    if (local.kind === "accepted") {
      try {
        const peerPres = await targetStub.receiveFriendAccept(local.selfId, nowMs, local.presence);
        if (peerPres) {
          this.#updateFriendPresenceCache(targetAccountId, peerPres);
        }
      } catch {
        // Non-fatal
      }
      return { ok: true, status: 200, state: 0 };
    }

    const reply = await targetStub.receiveFriendRequest(local.selfId, nowMs);
    if (reply.upgradedToFriend) {
      // Gate #2 C3 / GLM L7: Re-read social_edges inside fresh tx! If user blocked/cancelled mid-await, ABORT!
      const postTx = this.ctx.storage.transactionSync(() => {
        const curEdge = this.ctx.storage.sql
          .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", targetAccountId)
          .toArray();
        const curState = curEdge.length > 0 ? Number(curEdge[0]!.state) : null;
        if (curState !== 1) {
          return { upgraded: false as const, wasBlocked: curState === 3 };
        }
        const friendCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 0")
            .toArray()[0]!.c,
        );
        if (friendCnt >= MAX_FRIENDS) {
          return { upgraded: false as const, wasBlocked: false };
        }
        const curEpoch = Number(
          this.ctx.storage.sql.exec("SELECT social_epoch FROM account_meta WHERE id = 1").toArray()[0]!
            .social_epoch,
        );
        const nextEpoch = curEpoch + 1;
        this.ctx.storage.sql.exec(
          "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
          nextEpoch,
        );
        this.ctx.storage.sql.exec(
          "UPDATE social_edges SET state = 0, updated_at_ms = ? WHERE peer_account_id = ? AND state = 1",
          nowMs,
          targetAccountId,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO presence_subscribers (subscriber_account_id, social_epoch, granted_at_ms)
           VALUES (?, ?, ?)
           ON CONFLICT(subscriber_account_id) DO UPDATE SET social_epoch = excluded.social_epoch`,
          targetAccountId,
          nextEpoch,
          nowMs,
        );
        this.#broadcastAccountFrame(encodeSocialEvent(2, targetAccountId));
        return {
          upgraded: true as const,
          presence: this.#computeEffectivePresence(nowMs),
        };
      });

      if (!postTx.upgraded) {
        if (postTx.wasBlocked) {
          try {
            await targetStub.receiveUnfriendOrBlockPurge(local.selfId, true, nowMs);
          } catch {
            // Block outbox will also heal
          }
        }
        return { ok: true, status: 202, state: 1 };
      }

      if (reply.peerPresence) {
        this.#updateFriendPresenceCache(targetAccountId, reply.peerPresence);
      }
      try {
        await targetStub.receivePresenceDelta(local.selfId, postTx.presence);
      } catch {
        // Best effort
      }
      return { ok: true, status: 200, state: 0 };
    }
    return { ok: true, status: 202, state: 1 };
  }

  async receiveFriendRequest(
    fromAccountId: number,
    nowMs: number,
  ): Promise<{ upgradedToFriend: boolean; peerPresence?: { status: number; joinablePartyId: number; updatedMs: number } }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { upgradedToFriend: false };

    return this.ctx.storage.transactionSync(() => {
      const edgeRows = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", fromAccountId)
        .toArray();
      const curState = edgeRows.length > 0 ? Number(edgeRows[0]!.state) : null;

      if (curState === 3) {
        return { upgradedToFriend: false };
      }
      if (curState === 0) {
        return { upgradedToFriend: true, peerPresence: this.#computeEffectivePresence(nowMs) };
      }
      if (curState === 1) {
        const friendCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 0")
            .toArray()[0]!.c,
        );
        if (friendCnt >= MAX_FRIENDS) return { upgradedToFriend: false };
        const curEpoch = Number(
          this.ctx.storage.sql.exec("SELECT social_epoch FROM account_meta WHERE id = 1").toArray()[0]!
            .social_epoch,
        );
        const nextEpoch = curEpoch + 1;
        this.ctx.storage.sql.exec(
          "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
          nextEpoch,
        );
        this.ctx.storage.sql.exec(
          "UPDATE social_edges SET state = 0, updated_at_ms = ? WHERE peer_account_id = ?",
          nowMs,
          fromAccountId,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO presence_subscribers (subscriber_account_id, social_epoch, granted_at_ms)
           VALUES (?, ?, ?)
           ON CONFLICT(subscriber_account_id) DO UPDATE SET social_epoch = excluded.social_epoch`,
          fromAccountId,
          nextEpoch,
          nowMs,
        );
        this.#broadcastAccountFrame(encodeSocialEvent(2, fromAccountId));
        return { upgradedToFriend: true, peerPresence: this.#computeEffectivePresence(nowMs) };
      }

      // Cap inbound pending queue silently to preserve noninterference!
      if (curState === null) {
        const inCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 2")
            .toArray()[0]!.c,
        );
        if (inCnt >= MAX_EDGES_PER_NONFRIEND_STATE) {
          return { upgradedToFriend: false };
        }
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO social_edges (peer_account_id, state, updated_at_ms)
         VALUES (?, 2, ?)
         ON CONFLICT(peer_account_id) DO UPDATE SET state = 2, updated_at_ms = excluded.updated_at_ms`,
        fromAccountId,
        nowMs,
      );
      this.#broadcastAccountFrame(encodeSocialEvent(1, fromAccountId));
      return { upgradedToFriend: false };
    });
  }

  async receiveFriendAccept(
    peerAccountId: number,
    nowMs: number,
    peerPresence: { status: number; joinablePartyId: number; updatedMs: number },
  ): Promise<{ status: number; joinablePartyId: number; updatedMs: number } | null> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return null;

    return this.ctx.storage.transactionSync(() => {
      const edgeRows = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", peerAccountId)
        .toArray();
      if (edgeRows.length === 0) return null;
      const curState = Number(edgeRows[0]!.state);
      if (curState === 3) return null;
      if (curState !== 1 && curState !== 0) return null;
      if (curState === 1) {
        const friendCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 0")
            .toArray()[0]!.c,
        );
        if (friendCnt >= MAX_FRIENDS) return null;
      }

      const curEpoch = Number(
        this.ctx.storage.sql.exec("SELECT social_epoch FROM account_meta WHERE id = 1").toArray()[0]!
          .social_epoch,
      );
      const nextEpoch = curEpoch + 1;
      this.ctx.storage.sql.exec(
        "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
        nextEpoch,
      );
      this.ctx.storage.sql.exec(
        "UPDATE social_edges SET state = 0, updated_at_ms = ? WHERE peer_account_id = ?",
        nowMs,
        peerAccountId,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO presence_subscribers (subscriber_account_id, social_epoch, granted_at_ms)
         VALUES (?, ?, ?)
         ON CONFLICT(subscriber_account_id) DO UPDATE SET social_epoch = excluded.social_epoch`,
        peerAccountId,
        nextEpoch,
        nowMs,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO friend_presence_cache (peer_account_id, status, joinable_party_id, updated_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(peer_account_id) DO UPDATE SET
           status = excluded.status,
           joinable_party_id = excluded.joinable_party_id,
           updated_ms = excluded.updated_ms`,
        peerAccountId,
        peerPresence.status,
        peerPresence.joinablePartyId,
        peerPresence.updatedMs,
      );
      if (curState === 1) {
        this.#broadcastAccountFrame(encodeSocialEvent(2, peerAccountId));
      }
      this.#broadcastAccountFrame(
        encodePresenceDelta({
          accountId: peerAccountId,
          status: peerPresence.status,
          joinablePartyId: peerPresence.joinablePartyId,
          updatedMs: peerPresence.updatedMs,
        }),
      );
      return this.#computeEffectivePresence(nowMs);
    });
  }

  async blockPeer(
    targetAccountId: number,
    nowMs: number,
  ): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, social_epoch FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const selfId = Number(meta.account_id);
      if (selfId === targetAccountId) {
        return { ok: false as const, status: 400, error: "cannot_block_self" };
      }

      const existing = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", targetAccountId)
        .toArray();
      if (existing.length === 0 || Number(existing[0]!.state) !== 3) {
        const blkCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM social_edges WHERE state = 3")
            .toArray()[0]!.c,
        );
        if (blkCnt >= MAX_EDGES_PER_NONFRIEND_STATE) {
          return { ok: false as const, status: 409, error: "block_limit_reached" };
        }
      }

      const nextEpoch = Number(meta.social_epoch) + 1;
      this.ctx.storage.sql.exec(
        "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
        nextEpoch,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO social_edges (peer_account_id, state, updated_at_ms)
         VALUES (?, 3, ?)
         ON CONFLICT(peer_account_id) DO UPDATE SET state = 3, updated_at_ms = excluded.updated_at_ms`,
        targetAccountId,
        nowMs,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM presence_subscribers WHERE subscriber_account_id = ?",
        targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM friend_presence_cache WHERE peer_account_id = ?",
        targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM pending_party_invites WHERE from_account_id = ?",
        targetAccountId,
      );
      // Unit 5: immediately purge all queued dead-drop inbox items from the blocked sender!
      this.ctx.storage.sql.exec(
        "DELETE FROM dead_drop_inbox WHERE sender_account_id = ?",
        targetAccountId,
      );

      const payload = new Uint8Array(8);
      new DataView(payload.buffer).setBigUint64(0, BigInt(selfId), true);
      this.ctx.storage.sql.exec(
        `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
         VALUES (?, ?, ?, 0, ?)`,
        OUTBOX_KIND.BLOCK_PURGE_PEER,
        targetAccountId,
        payload,
        nowMs,
      );
      const outboxId = Number(
        this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
      );

      // GPT #4: also evict blocked peer from any party currently led by selfId!
      const activePartyIds = this.ctx.storage.sql
        .exec("SELECT DISTINCT party_id FROM active_party_memberships")
        .toArray()
        .map((r) => Number(r.party_id));
      const partyEvictions: Array<{ outboxId: number; partyId: number }> = [];
      const partyPayload = new Uint8Array(16);
      const pdv = new DataView(partyPayload.buffer);
      pdv.setBigUint64(0, BigInt(selfId), true);
      pdv.setBigUint64(8, BigInt(targetAccountId), true);
      for (const pid of activePartyIds) {
        this.ctx.storage.sql.exec(
          `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
           VALUES (?, ?, ?, 0, ?)`,
          OUTBOX_KIND.EVICT_BLOCKED_FROM_PARTY,
          pid,
          partyPayload,
          nowMs,
        );
        const evId = Number(
          this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
        );
        partyEvictions.push({ outboxId: evId, partyId: pid });
      }

      this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, nowMs + 2000);
      return { ok: true as const, selfId, outboxId, partyEvictions };
    });

    if (!tx.ok) return tx;
    // GPT #7: arm alarm before external RPCs!
    await this.#recomputeNextAlarm();

    try {
      const targetStub = this.env.ACCOUNT_DO.get(
        this.env.ACCOUNT_DO.idFromName(String(targetAccountId)),
      );
      await targetStub.receiveUnfriendOrBlockPurge(tx.selfId, true, nowMs);
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", tx.outboxId);
      });
    } catch {
      // Outbox alarm retries until delivered
    }
    for (const ev of tx.partyEvictions) {
      try {
        const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(ev.partyId)));
        await pStub.evictBlockedAccount(tx.selfId, targetAccountId, nowMs);
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", ev.outboxId);
        });
      } catch {
        // Outbox alarm retries until delivered
      }
    }
    await this.#recomputeNextAlarm();
    return { ok: true };
  }

  async removeFriendOrUnblock(
    targetAccountId: number,
    nowMs: number,
  ): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, social_epoch FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      const selfId = Number(meta.account_id);
      const prev = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", targetAccountId)
        .toArray();
      const prevState = prev.length > 0 ? Number(prev[0]!.state) : null;

      this.ctx.storage.sql.exec(
        "DELETE FROM social_edges WHERE peer_account_id = ?",
        targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM presence_subscribers WHERE subscriber_account_id = ?",
        targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM friend_presence_cache WHERE peer_account_id = ?",
        targetAccountId,
      );
      this.ctx.storage.sql.exec(
        "UPDATE account_meta SET social_epoch = ? WHERE id = 1",
        Number(meta.social_epoch) + 1,
      );

      let outboxId: number | null = null;
      if (prevState !== null && prevState !== 3) {
        const payload = new Uint8Array(8);
        new DataView(payload.buffer).setBigUint64(0, BigInt(selfId), true);
        this.ctx.storage.sql.exec(
          `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
           VALUES (?, ?, ?, 0, ?)`,
          OUTBOX_KIND.UNFRIEND_PEER,
          targetAccountId,
          payload,
          nowMs,
        );
        outboxId = Number(
          this.ctx.storage.sql.exec("SELECT last_insert_rowid() AS id").toArray()[0]!.id,
        );
        this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, nowMs + 2000);
      }
      return { selfId, outboxId };
    });

    if (tx.outboxId !== null) {
      try {
        const targetStub = this.env.ACCOUNT_DO.get(
          this.env.ACCOUNT_DO.idFromName(String(targetAccountId)),
        );
        await targetStub.receiveUnfriendOrBlockPurge(tx.selfId, false, nowMs);
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", tx.outboxId!);
        });
      } catch {
        // Outbox alarm retries
      }
      await this.#recomputeNextAlarm();
    }
    return { ok: true };
  }

  async receiveUnfriendOrBlockPurge(
    peerAccountId: number,
    isFromBlock: boolean,
    nowMs: number,
  ): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;

    this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", peerAccountId)
        .toArray();
      if (rows.length === 0) return;
      const st = Number(rows[0]!.state);
      if (st === 3) return;
      if (isFromBlock && st === 1) return;

      this.ctx.storage.sql.exec(
        "DELETE FROM social_edges WHERE peer_account_id = ?",
        peerAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM presence_subscribers WHERE subscriber_account_id = ?",
        peerAccountId,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM friend_presence_cache WHERE peer_account_id = ?",
        peerAccountId,
      );
      if (st === 0) {
        this.#broadcastAccountFrame(encodeSocialEvent(3, peerAccountId));
        this.#broadcastAccountFrame(
          encodePresenceDelta({
            accountId: peerAccountId,
            status: 0,
            joinablePartyId: 0,
            updatedMs: nowMs,
          }),
        );
      }
    });
  }

  // -------------------------------------------------------------------------
  // Presence Fan-Out & Direct Party Invite Notification
  // -------------------------------------------------------------------------

  #updateFriendPresenceCache(
    peerAccountId: number,
    p: { status: number; joinablePartyId: number; updatedMs: number },
  ): void {
    this.ctx.storage.transactionSync(() => {
      const edge = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", peerAccountId)
        .toArray();
      if (edge.length === 0 || Number(edge[0]!.state) !== 0) return;
      this.ctx.storage.sql.exec(
        `INSERT INTO friend_presence_cache (peer_account_id, status, joinable_party_id, updated_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(peer_account_id) DO UPDATE SET
           status = excluded.status,
           joinable_party_id = excluded.joinable_party_id,
           updated_ms = excluded.updated_ms`,
        peerAccountId,
        p.status,
        p.joinablePartyId,
        p.updatedMs,
      );
      this.#broadcastAccountFrame(
        encodePresenceDelta({
          accountId: peerAccountId,
          status: p.status,
          joinablePartyId: p.joinablePartyId,
          updatedMs: p.updatedMs,
        }),
      );
    });
  }

  async receivePresenceDelta(
    peerAccountId: number,
    p: { status: number; joinablePartyId: number; updatedMs: number },
  ): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    this.#updateFriendPresenceCache(peerAccountId, p);
  }

  async receivePartyInviteNotify(params: {
    partyInviteId: number;
    partyId: number;
    fromAccountId: number;
    expiresAtMs: number;
    nowMs: number;
    allowNonFriend?: boolean;
  }): Promise<{ delivered: boolean }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { delivered: false };

    return this.ctx.storage.transactionSync(() => {
      const edge = this.ctx.storage.sql
        .exec("SELECT state FROM social_edges WHERE peer_account_id = ?", params.fromAccountId)
        .toArray();
      if (params.allowNonFriend) {
        if (edge.length > 0 && Number(edge[0]!.state) === 3) {
          return { delivered: false };
        }
      } else if (edge.length === 0 || Number(edge[0]!.state) !== 0) {
        return { delivered: false };
      }
      this.ctx.storage.sql.exec(
        "DELETE FROM pending_party_invites WHERE expires_at_ms <= ?",
        params.nowMs,
      );
      const cnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM pending_party_invites").toArray()[0]!.c,
      );
      if (cnt >= MAX_PENDING_PARTY_INVITES) {
        return { delivered: false };
      }
      this.ctx.storage.sql.exec(
        `INSERT OR REPLACE INTO pending_party_invites (party_id, party_invite_id, from_account_id, expires_at_ms, created_at_ms)
         VALUES (?, ?, ?, ?, ?)`,
        params.partyId,
        params.partyInviteId,
        params.fromAccountId,
        params.expiresAtMs,
        params.nowMs,
      );
      this.#broadcastAccountFrame(
        encodePartyInviteNotify(
          params.partyInviteId,
          params.partyId,
          params.fromAccountId,
          params.expiresAtMs,
        ),
      );
      return { delivered: true };
    });
  }

  // -------------------------------------------------------------------------
  // Cloud-Managed Accounts (custody_mode = 0), Cloud Sessions & Rooms v2 Helpers
  // -------------------------------------------------------------------------

  async initCloudAccount(params: {
    accountId: number;
    handle: string;
    rootPubkey: Uint8Array;
    rootSeed32: Uint8Array;
    devicePubkey: Uint8Array;
    deviceLabel: string;
    clientKind: string;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        deviceId: number;
        rootPubkey: Uint8Array;
        deviceCwt: Uint8Array;
        cwtExpiresMs: number;
        sessionToken: string;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (
      !wasmValidatePubkeyStrict(params.rootPubkey) ||
      !wasmValidatePubkeyStrict(params.devicePubkey) ||
      params.rootSeed32.byteLength !== 32
    ) {
      return { ok: false, status: 400, error: "invalid_key_material" };
    }

    let encSeed: Uint8Array;
    try {
      encSeed = await encryptCloudSigningSeed(
        params.rootSeed32,
        this.env.CLOUD_ACCOUNT_KEK,
        params.accountId,
        isDevFallbackKekAllowed(this.env),
      );
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
      }
      throw err;
    }
    const { cwtBytes, cwtExpiresMs } = await mintServerDeviceCwt({
      rootSeed32: params.rootSeed32,
      rootPubkey: params.rootPubkey,
      devicePubkey: params.devicePubkey,
      nowMs: params.nowMs,
      ttlSec: CLOUD_CWT_TTL_SEC,
    });
    const { token: sessionToken, rawSecret } = generateCloudSessionToken(params.accountId);
    const sessionHash = await hashCloudSessionSecret(rawSecret);

    const res = this.ctx.storage.transactionSync(() => {
      this.#createSchema();
      const existing = this.ctx.storage.sql
        .exec("SELECT account_id FROM account_meta WHERE id = 1")
        .toArray();
      if (existing.length > 0) {
        return { ok: false as const, status: 409, error: "account_already_exists" };
      }
      const deviceId = randomGlobalId();
      const sessionId = randomGlobalId();
      const label = params.deviceLabel.slice(0, 64);
      const clientKind = sanitizeClientKind(params.clientKind);

      this.ctx.storage.sql.exec(
        `INSERT INTO account_meta (
           id, account_id, root_pubkey, handle, status, social_epoch,
           handle_changed_ms, handle_lock_until_ms, created_at_ms,
           custody_mode, account_signing_seed_enc
         ) VALUES (1, ?, ?, ?, 0, 1, 0, 0, ?, 0, ?)`,
        params.accountId,
        params.rootPubkey,
        params.handle,
        params.nowMs,
        encSeed,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO devices (
           device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation,
           pop_verified, created_at_ms, revoked_at_ms, last_used_at_ms
         ) VALUES (?, ?, ?, ?, ?, 1, 1, ?, NULL, ?)`,
        deviceId,
        params.devicePubkey,
        label,
        cwtBytes,
        cwtExpiresMs,
        params.nowMs,
        params.nowMs,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO cloud_sessions (
           session_id, token_hash, device_id, client_kind, created_at_ms, last_used_at_ms, expires_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        sessionId,
        sessionHash,
        deviceId,
        clientKind,
        params.nowMs,
        params.nowMs,
        params.nowMs + CLOUD_SESSION_TTL_MS,
      );
      this.#hasAccount = true;
      return { ok: true as const, deviceId };
    });

    if (!res.ok) return res;
    return {
      ok: true,
      accountId: params.accountId,
      handle: params.handle,
      deviceId: res.deviceId,
      rootPubkey: params.rootPubkey,
      deviceCwt: cwtBytes,
      cwtExpiresMs,
      sessionToken,
    };
  }

  async enrollCloudDevice(params: {
    devicePubkey: Uint8Array;
    deviceLabel: string;
    clientKind: string;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        deviceId: number;
        rootPubkey: Uint8Array;
        deviceCwt: Uint8Array;
        cwtExpiresMs: number;
        sessionToken: string;
        evictedDeviceId: number | null;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (!wasmValidatePubkeyStrict(params.devicePubkey)) {
      return { ok: false, status: 400, error: "invalid_pubkey" };
    }

    const metaSnap = this.ctx.storage.transactionSync(() => {
      const m = this.ctx.storage.sql
        .exec(
          "SELECT account_id, handle, root_pubkey, status, custody_mode, account_signing_seed_enc FROM account_meta WHERE id = 1",
        )
        .toArray()[0];
      if (!m) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(m.status) !== 0) return { ok: false as const, status: 403, error: "revoked" };
      if (Number(m.custody_mode) !== 0 || m.account_signing_seed_enc === null) {
        return { ok: false as const, status: 403, error: "self_custody_account" };
      }
      return {
        ok: true as const,
        accountId: Number(m.account_id),
        handle: String(m.handle),
        rootPubkey: toUint8Array(m.root_pubkey),
        encSeed: toUint8Array(m.account_signing_seed_enc),
      };
    });
    if (!metaSnap.ok) return metaSnap;

    let rootSeed32: Uint8Array;
    try {
      rootSeed32 = await decryptCloudSigningSeed(
        metaSnap.encSeed,
        this.env.CLOUD_ACCOUNT_KEK,
        metaSnap.accountId,
        isDevFallbackKekAllowed(this.env),
      );
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
      }
      throw err;
    }
    const { cwtBytes, cwtExpiresMs } = await mintServerDeviceCwt({
      rootSeed32,
      rootPubkey: metaSnap.rootPubkey,
      devicePubkey: params.devicePubkey,
      nowMs: params.nowMs,
      ttlSec: CLOUD_CWT_TTL_SEC,
    });
    const { token: sessionToken, rawSecret } = generateCloudSessionToken(metaSnap.accountId);
    const sessionHash = await hashCloudSessionSecret(rawSecret);
    const clientKind = sanitizeClientKind(params.clientKind);
    const label = params.deviceLabel.slice(0, 64);

    const tx = this.ctx.storage.transactionSync(() => {
      let evictedDeviceId: number | null = null;
      let evictedDeviceGen = 2;
      let evictedPartyIds: number[] = [];
      const evictedOutboxIds: Array<{ outboxId: number; partyId: number }> = [];

      // If this exact devicePubkey is already enrolled and active (or reuse singleton "Web Party" device for browser rooms), refresh its CWT idempotently!
      let existing = this.ctx.storage.sql
        .exec(
          "SELECT device_id FROM devices WHERE pubkey = ? AND revoked_at_ms IS NULL",
          params.devicePubkey,
        )
        .toArray();
      if (existing.length === 0 && clientKind === "web" && label === "Web Party") {
        existing = this.ctx.storage.sql
          .exec(
            "SELECT device_id FROM devices WHERE label = 'Web Party' AND revoked_at_ms IS NULL ORDER BY last_used_at_ms DESC LIMIT 1",
          )
          .toArray();
      }
      let deviceId: number;
      if (existing.length > 0) {
        deviceId = Number(existing[0]!.device_id);
        this.ctx.storage.sql.exec(
          "UPDATE devices SET pubkey = ?, label = ?, cwt_bytes = ?, cwt_expires_ms = ?, pop_verified = 1, last_used_at_ms = ? WHERE device_id = ?",
          params.devicePubkey,
          label,
          cwtBytes,
          cwtExpiresMs,
          params.nowMs,
          deviceId,
        );
      } else {
        const activeCnt = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM devices WHERE revoked_at_ms IS NULL")
            .toArray()[0]!.c,
        );
        if (activeCnt >= MAX_CLOUD_ACTIVE_DEVICES) {
          // P1-1: Browser-originated enrollments MUST NOT LRU-evict native CLI/outpost devices!
          const isBrowserEnrollment =
            clientKind === "web" ||
            label === "Browser E2EE" ||
            label === "Web Session" ||
            label === "Web Party";
          let lru = this.ctx.storage.sql
            .exec(
              `SELECT device_id, generation FROM devices
               WHERE revoked_at_ms IS NULL
                 AND label IN ('Browser E2EE', 'Web Session', 'Web Party')
               ORDER BY MAX(last_used_at_ms, created_at_ms) ASC, created_at_ms ASC
               LIMIT 1`,
            )
            .toArray();
          if (lru.length === 0) {
            if (isBrowserEnrollment) {
              return { ok: false as const, status: 409, error: "device_limit_reached" };
            }
            // Native CLI/outpost enrollment falls back to oldest-idle active device overall
            lru = this.ctx.storage.sql
              .exec(
                `SELECT device_id, generation FROM devices
                 WHERE revoked_at_ms IS NULL
                 ORDER BY MAX(last_used_at_ms, created_at_ms) ASC, created_at_ms ASC
                 LIMIT 1`,
              )
              .toArray();
          }
          if (lru.length > 0) {
            evictedDeviceId = Number(lru[0]!.device_id);
            evictedDeviceGen = Number(lru[0]!.generation) + 1;
            this.ctx.storage.sql.exec(
              "UPDATE devices SET revoked_at_ms = ?, generation = ? WHERE device_id = ?",
              params.nowMs,
              evictedDeviceGen,
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM cloud_sessions WHERE device_id = ?",
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM device_sessions WHERE device_id = ?",
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM mp2_live_sessions WHERE device_id = ?",
              evictedDeviceId,
            );
            // P2-3: Purge MLS bindings, reservations, and inbox keys for LRU-evicted devices!
            this.ctx.storage.sql.exec(
              "DELETE FROM mls_device_bindings WHERE device_id = ?",
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM mls_reserved_devices WHERE device_id = ?",
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM device_enc_keys WHERE device_id = ?",
              evictedDeviceId,
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM dead_drop_device_keys WHERE target_device_id = ?",
              evictedDeviceId,
            );
            for (const ws of this.ctx.getWebSockets(`d:${evictedDeviceId}`)) {
              closeQuietly(ws, 4401, "device_lru_evicted");
            }
            evictedPartyIds = this.ctx.storage.sql
              .exec(
                "SELECT DISTINCT party_id FROM active_party_memberships WHERE device_id = ?",
                evictedDeviceId,
              )
              .toArray()
              .map((r) => Number(r.party_id));
            const evictPayload = new Uint8Array(16);
            const evictDv = new DataView(evictPayload.buffer);
            evictDv.setBigUint64(0, BigInt(evictedDeviceId), true);
            evictDv.setBigUint64(8, BigInt(evictedDeviceGen), true);
            for (const pid of evictedPartyIds) {
              this.ctx.storage.sql.exec(
                `INSERT INTO outbox (kind, target_id, payload_blob, attempts, next_retry_ms)
                 VALUES (?, ?, ?, 0, ?)`,
                OUTBOX_KIND.EVICT_PARTY_DEVICE,
                pid,
                evictPayload,
                params.nowMs,
              );
              const idRow = this.ctx.storage.sql
                .exec("SELECT last_insert_rowid() AS id")
                .toArray()[0]!;
              evictedOutboxIds.push({ outboxId: Number(idRow.id), partyId: pid });
            }
            if (evictedOutboxIds.length > 0) {
              this.#scheduleTimerEarliest(TIMER_KIND.OUTBOX, 0, params.nowMs + 2000);
            }
          }
        }

        // Keep historical revoked rows bounded
        this.ctx.storage.sql.exec(
          `DELETE FROM devices WHERE revoked_at_ms IS NOT NULL
           AND device_id NOT IN (
             SELECT device_id FROM devices WHERE revoked_at_ms IS NOT NULL
             ORDER BY revoked_at_ms DESC LIMIT 32
           )`,
        );

        let allocated: number | null = null;
        for (let attempt = 0; attempt < 8; attempt++) {
          const candidate = randomGlobalId();
          try {
            this.ctx.storage.sql.exec(
              `INSERT INTO devices (
                 device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation,
                 pop_verified, created_at_ms, revoked_at_ms, last_used_at_ms
               ) VALUES (?, ?, ?, ?, ?, 1, 1, ?, NULL, ?)`,
              candidate,
              params.devicePubkey,
              label,
              cwtBytes,
              cwtExpiresMs,
              params.nowMs,
              params.nowMs,
            );
            allocated = candidate;
            break;
          } catch {
            // retry
          }
        }
        if (allocated === null) {
          return { ok: false as const, status: 500, error: "id_allocation_failed" };
        }
        deviceId = allocated;
      }

      // Prune expired / excess cloud sessions (LRU cap 32)
      this.ctx.storage.sql.exec(
        "DELETE FROM cloud_sessions WHERE expires_at_ms <= ?",
        params.nowMs,
      );
      const sessCnt = Number(
        this.ctx.storage.sql.exec("SELECT COUNT(*) AS c FROM cloud_sessions").toArray()[0]!.c,
      );
      if (sessCnt >= MAX_CLOUD_SESSIONS) {
        this.ctx.storage.sql.exec(
          `DELETE FROM cloud_sessions WHERE session_id IN (
             SELECT session_id FROM cloud_sessions ORDER BY last_used_at_ms ASC LIMIT ?
           )`,
          sessCnt - MAX_CLOUD_SESSIONS + 1,
        );
      }

      const sessionId = randomGlobalId();
      this.ctx.storage.sql.exec(
        `INSERT INTO cloud_sessions (
           session_id, token_hash, device_id, client_kind, created_at_ms, last_used_at_ms, expires_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        sessionId,
        sessionHash,
        deviceId,
        clientKind,
        params.nowMs,
        params.nowMs,
        params.nowMs + CLOUD_SESSION_TTL_MS,
      );

      return {
        ok: true as const,
        deviceId,
        evictedDeviceId,
        evictedDeviceGen,
        evictedPartyIds,
        evictedOutboxIds,
      };
    });

    if (!tx.ok) return tx;
    if (tx.evictedOutboxIds.length > 0) {
      await this.#recomputeNextAlarm();
    }
    if (tx.evictedDeviceId !== null && tx.evictedOutboxIds.length > 0) {
      for (const item of tx.evictedOutboxIds) {
        try {
          const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(item.partyId)));
          await pStub.evictRevokedDevice(tx.evictedDeviceId, tx.evictedDeviceGen, params.nowMs);
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", item.outboxId);
            this.ctx.storage.sql.exec(
              "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
              tx.evictedDeviceId!,
              item.partyId,
            );
          });
        } catch {
          // Remains in durable outbox for alarm retry
        }
      }
      await this.#recomputeNextAlarm();
    }

    return {
      ok: true,
      accountId: metaSnap.accountId,
      handle: metaSnap.handle,
      deviceId: tx.deviceId,
      rootPubkey: metaSnap.rootPubkey,
      deviceCwt: cwtBytes,
      cwtExpiresMs,
      sessionToken,
      evictedDeviceId: tx.evictedDeviceId,
    };
  }

  async authenticateCloudSession(params: {
    tokenHash: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        accountId: number;
        deviceId: number;
        deviceGen: number;
        handle: string;
        clientKind: string;
        deviceLabel: string;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount || params.tokenHash.byteLength !== 32) {
      return { ok: false, status: 401, error: "unauthorized" };
    }
    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, status, custody_mode FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "revoked" };
      }
      if (Number(meta.custody_mode ?? 1) !== 0) {
        return { ok: false as const, status: 403, error: "self_custody_account" };
      }
      const rows = this.ctx.storage.sql
        .exec(
          "SELECT session_id, device_id, client_kind, expires_at_ms FROM cloud_sessions WHERE token_hash = ?",
          params.tokenHash,
        )
        .toArray();
      if (rows.length === 0) {
        return { ok: false as const, status: 401, error: "unauthorized" };
      }
      const row = rows[0]!;
      const sessionId = Number(row.session_id);
      const deviceId = Number(row.device_id);
      if (Number(row.expires_at_ms) <= params.nowMs) {
        this.ctx.storage.sql.exec("DELETE FROM cloud_sessions WHERE session_id = ?", sessionId);
        return { ok: false as const, status: 401, error: "expired" };
      }
      const dev = this.ctx.storage.sql
        .exec("SELECT revoked_at_ms, label, generation FROM devices WHERE device_id = ?", deviceId)
        .toArray();
      if (dev.length === 0 || dev[0]!.revoked_at_ms !== null) {
        this.ctx.storage.sql.exec("DELETE FROM cloud_sessions WHERE session_id = ?", sessionId);
        return { ok: false as const, status: 401, error: "revoked" };
      }
      const deviceGen = Number(dev[0]!.generation);
      const deviceLabel = String(dev[0]!.label ?? "");
      // Wave 0 containment: revoke any legacy "Web Party" cloud session whose mpcs1_ bearer was exposed in WS URLs.
      if (deviceLabel === "Web Party") {
        this.ctx.storage.sql.exec("DELETE FROM cloud_sessions WHERE device_id = ?", deviceId);
        this.ctx.storage.sql.exec(
          "UPDATE devices SET revoked_at_ms = ?, generation = generation + 1 WHERE device_id = ?",
          params.nowMs,
          deviceId,
        );
        return { ok: false as const, status: 401, error: "web_party_session_revoked" };
      }
      this.ctx.storage.sql.exec(
        "UPDATE cloud_sessions SET last_used_at_ms = ? WHERE session_id = ?",
        params.nowMs,
        sessionId,
      );
      this.ctx.storage.sql.exec(
        "UPDATE devices SET last_used_at_ms = ? WHERE device_id = ?",
        params.nowMs,
        deviceId,
      );
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        deviceId,
        deviceGen,
        handle: String(meta.handle),
        clientKind: String(row.client_kind || "web"),
        deviceLabel,
      };
    });
  }

  async renewCloudDeviceCwt(params: {
    deviceId: number;
    nowMs: number;
  }): Promise<
    | { ok: true; deviceId: number; deviceCwt: Uint8Array; cwtExpiresMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const snap = this.ctx.storage.transactionSync(() => {
      const m = this.ctx.storage.sql
        .exec(
          "SELECT account_id, root_pubkey, status, custody_mode, account_signing_seed_enc FROM account_meta WHERE id = 1",
        )
        .toArray()[0];
      if (!m) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(m.status) !== 0) return { ok: false as const, status: 403, error: "revoked" };
      if (Number(m.custody_mode) !== 0 || m.account_signing_seed_enc === null) {
        return { ok: false as const, status: 403, error: "self_custody_account" };
      }
      const d = this.ctx.storage.sql
        .exec("SELECT pubkey, revoked_at_ms FROM devices WHERE device_id = ?", params.deviceId)
        .toArray()[0];
      if (!d) return { ok: false as const, status: 404, error: "not_found" };
      if (d.revoked_at_ms !== null) {
        return { ok: false as const, status: 409, error: "device_revoked" };
      }
      return {
        ok: true as const,
        accountId: Number(m.account_id),
        rootPubkey: toUint8Array(m.root_pubkey),
        encSeed: toUint8Array(m.account_signing_seed_enc),
        devicePubkey: toUint8Array(d.pubkey),
      };
    });
    if (!snap.ok) return snap;

    let rootSeed32: Uint8Array;
    try {
      rootSeed32 = await decryptCloudSigningSeed(
        snap.encSeed,
        this.env.CLOUD_ACCOUNT_KEK,
        snap.accountId,
        isDevFallbackKekAllowed(this.env),
      );
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
      }
      throw err;
    }
    const { cwtBytes, cwtExpiresMs } = await mintServerDeviceCwt({
      rootSeed32,
      rootPubkey: snap.rootPubkey,
      devicePubkey: snap.devicePubkey,
      nowMs: params.nowMs,
      ttlSec: CLOUD_CWT_TTL_SEC,
    });

    const partyIds = this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "UPDATE devices SET cwt_bytes = ?, cwt_expires_ms = ?, last_used_at_ms = ? WHERE device_id = ? AND revoked_at_ms IS NULL",
        cwtBytes,
        cwtExpiresMs,
        params.nowMs,
        params.deviceId,
      );
      return this.ctx.storage.sql
        .exec(
          "SELECT DISTINCT party_id FROM active_party_memberships WHERE device_id = ?",
          params.deviceId,
        )
        .toArray()
        .map((r) => Number(r.party_id));
    });

    if (partyIds.length > 0) {
      await Promise.allSettled(
        partyIds.map(async (pid) => {
          const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(pid)));
          await pStub.updateMemberCwt(params.deviceId, cwtBytes);
        }),
      );
    }

    return { ok: true, deviceId: params.deviceId, deviceCwt: cwtBytes, cwtExpiresMs };
  }

  async getDeviceForRoom(
    deviceId: number,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        accountId: number;
        handle: string;
        deviceId: number;
        deviceGen: number;
        rootPubkey: Uint8Array;
        devicePubkey: Uint8Array;
        deviceCwt: Uint8Array;
      }
    | { ok: false; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      if (Number(meta.status) !== 0) return { ok: false as const, error: "account_suspended" };
      const devRows = this.ctx.storage.sql
        .exec(
          "SELECT device_id, pubkey, cwt_bytes, cwt_expires_ms, generation, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray();
      if (devRows.length === 0) return { ok: false as const, error: "device_not_found" };
      const d = devRows[0]!;
      if (d.revoked_at_ms !== null) return { ok: false as const, error: "device_revoked" };
      if (Number(d.cwt_expires_ms) <= nowMs) return { ok: false as const, error: "cwt_expired" };
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        handle: String(meta.handle),
        deviceId: Number(d.device_id),
        deviceGen: Number(d.generation),
        rootPubkey: toUint8Array(meta.root_pubkey),
        devicePubkey: toUint8Array(d.pubkey),
        deviceCwt: toUint8Array(d.cwt_bytes),
      };
    });
  }

  async getLatestPendingInvite(
    nowMs: number,
    fromAccountId?: number,
  ): Promise<{ partyId: number; fromAccountId: number; createdAtMs: number } | null> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return null;
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM pending_party_invites WHERE expires_at_ms <= ?", nowMs);
      const rows =
        fromAccountId !== undefined
          ? this.ctx.storage.sql
              .exec(
                `SELECT party_id, from_account_id, created_at_ms
                 FROM pending_party_invites
                 WHERE from_account_id = ? AND expires_at_ms > ?
                 ORDER BY created_at_ms DESC LIMIT 1`,
                fromAccountId,
                nowMs,
              )
              .toArray()
          : this.ctx.storage.sql
              .exec(
                `SELECT party_id, from_account_id, created_at_ms
                 FROM pending_party_invites
                 WHERE expires_at_ms > ?
                 ORDER BY created_at_ms DESC LIMIT 1`,
                nowMs,
              )
              .toArray();
      if (rows.length === 0) return null;
      return {
        partyId: Number(rows[0]!.party_id),
        fromAccountId: Number(rows[0]!.from_account_id),
        createdAtMs: Number(rows[0]!.created_at_ms),
      };
    });
  }

  async consumePendingInvite(partyId: number): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return;
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM pending_party_invites WHERE party_id = ?", partyId);
    });
  }

  async getFriendsLive(nowMs: number): Promise<{
    ok: true;
    friends: Array<{
      accountId: number;
      state: number;
      presenceStatus: number;
      joinablePartyId: number;
    }>;
    pendingInvites: Array<{
      partyId: number;
      fromAccountId: number;
      createdAtMs: number;
    }>;
  } | { ok: false; status: number; error: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM pending_party_invites WHERE expires_at_ms <= ?", nowMs);
      const presMap = new Map<number, { status: number; joinablePartyId: number }>();
      for (const p of this.ctx.storage.sql
        .exec("SELECT peer_account_id, status, joinable_party_id FROM friend_presence_cache")
        .toArray()) {
        presMap.set(Number(p.peer_account_id), {
          status: Number(p.status),
          joinablePartyId: Number(p.joinable_party_id),
        });
      }
      const friends = this.ctx.storage.sql
        .exec(
          "SELECT peer_account_id, state FROM social_edges WHERE state IN (0, 1, 2) ORDER BY state ASC, updated_at_ms DESC",
        )
        .toArray()
        .map((r) => {
          const aid = Number(r.peer_account_id);
          const state = Number(r.state);
          const pr = state === 0 ? presMap.get(aid) : undefined;
          return {
            accountId: aid,
            state,
            presenceStatus: pr?.status ?? 0,
            joinablePartyId: pr?.joinablePartyId ?? 0,
          };
        });
      const pendingInvites = this.ctx.storage.sql
        .exec(
          `SELECT party_id, from_account_id, created_at_ms
           FROM pending_party_invites
           WHERE expires_at_ms > ?
           ORDER BY created_at_ms DESC LIMIT 32`,
          nowMs,
        )
        .toArray()
        .map((r) => ({
          partyId: Number(r.party_id),
          fromAccountId: Number(r.from_account_id),
          createdAtMs: Number(r.created_at_ms),
        }));
      return { ok: true as const, friends, pendingInvites };
    });
  }

  async #fanOutPresence(
    selfAccountId: number,
    presence: { status: number; joinablePartyId: number; updatedMs: number },
    subscribers: number[],
  ): Promise<void> {
    if (subscribers.length === 0) return;
    await Promise.allSettled(
      subscribers.map(async (subId) => {
        const stub = this.env.ACCOUNT_DO.get(this.env.ACCOUNT_DO.idFromName(String(subId)));
        await stub.receivePresenceDelta(selfAccountId, presence);
      }),
    );
  }

  // -------------------------------------------------------------------------
  // Account WebSocket (`/v1/ws` — Hibernation-Safe MP1 Control Socket)
  // -------------------------------------------------------------------------

  override async fetch(request: Request): Promise<Response> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) {
      return new Response("not_found", { status: 404 });
    }
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("upgrade_required", { status: 426 });
    }

    const deviceId = Number(request.headers.get("x-mp-device-id") ?? "");
    if (!isValidSafeId(deviceId)) {
      return new Response("unauthorized", { status: 401 });
    }
    const nowMs = Date.now();

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, status FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      if (Number(meta.status) !== 0) return { ok: false as const };

      const dev = this.ctx.storage.sql
        .exec(
          "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray();
      if (
        dev.length === 0 ||
        dev[0]!.revoked_at_ms !== null ||
        Number(dev[0]!.cwt_expires_ms) <= nowMs
      ) {
        return { ok: false as const };
      }

      const accountId = Number(meta.account_id);
      const sessionId = randomGlobalId();
      const beforePres = this.#computeEffectivePresence(nowMs);

      const existingForDevice = this.ctx
        .getWebSockets(`d:${deviceId}`)
        .filter((oldWs) => {
          const oldAtt = this.#getAttachment(oldWs);
          return !oldAtt || oldAtt.deviceId === deviceId;
        })
        .sort((a, b) => {
          const aa = this.#getAttachment(a)?.connectedAtMs ?? 0;
          const bb = this.#getAttachment(b)?.connectedAtMs ?? 0;
          return aa - bb;
        });
      // Allow up to 8 concurrent Blackbird/Outpost windows per device without ping-ponging 4001!
      const MAX_SOCIAL_WS_PER_DEVICE = 8;
      while (existingForDevice.length >= MAX_SOCIAL_WS_PER_DEVICE) {
        const oldest = existingForDevice.shift()!;
        closeQuietly(oldest, 4001, "session_replaced");
      }

      this.ctx.acceptWebSocket(server, [`d:${deviceId}`]);
      const att: WsAttachment = {
        accountId,
        deviceId,
        sessionId,
        connectedAtMs: nowMs,
      };
      server.serializeAttachment(encodeAttachment(att));
      this.#metaCache.set(server, att);

      this.ctx.storage.sql.exec(
        `INSERT INTO device_sessions (device_id, session_id, visibility, share_party, connected_at_ms, last_pong_ms)
         VALUES (?, ?, 1, 1, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           session_id = excluded.session_id,
           connected_at_ms = excluded.connected_at_ms,
           last_pong_ms = excluded.last_pong_ms`,
        deviceId,
        sessionId,
        nowMs,
        nowMs,
      );

      const snapRows = this.ctx.storage.sql
        .exec(
          `SELECT fp.peer_account_id AS account_id, fp.status, fp.joinable_party_id, fp.updated_ms
           FROM friend_presence_cache fp
           INNER JOIN social_edges se ON se.peer_account_id = fp.peer_account_id
           WHERE se.state = 0 AND fp.status != 0
           LIMIT 256`,
        )
        .toArray();
      const entries: WirePresenceEntry[] = snapRows.map((r) => ({
        accountId: Number(r.account_id),
        status: Number(r.status),
        joinablePartyId: Number(r.joinable_party_id),
        updatedMs: Number(r.updated_ms),
      }));

      this.#scheduleTimerEarliest(TIMER_KIND.LIVENESS, 0, nowMs + LIVENESS_SWEEP_MS);
      const afterPres = this.#computeEffectivePresence(nowMs);
      const changed =
        beforePres.status !== afterPres.status ||
        beforePres.joinablePartyId !== afterPres.joinablePartyId;
      const subs = changed ? this.#getRevalidatedSubscribers() : [];

      return {
        ok: true as const,
        accountId,
        sessionId,
        entries,
        presence: afterPres,
        subs,
      };
    });

    if (!tx.ok) {
      return new Response("unauthorized", { status: 401 });
    }

    sendBinarySafe(server, encodeHelloAck(tx.sessionId, nowMs, PING_INTERVAL_MS));
    sendBinarySafe(server, encodePresenceSnapshot(tx.entries));
    await this.#syncGlobalOnlinePresence(tx.accountId, true, nowMs);
    if (tx.subs.length > 0) {
      await this.#fanOutPresence(tx.accountId, tx.presence, tx.subs);
    }
    await this.#recomputeNextAlarm();

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "mp1" },
    });
  }

  override async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string): Promise<void> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) {
      closeQuietly(ws, 4404, "not_found");
      return;
    }
    if (typeof message === "string") {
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
    const parsed = wasmValidateMp1ClientFrame(1, bytes);
    if (!parsed.ok) {
      closeQuietly(ws, 1002, parsed.forbiddenOpcode ? "opcode_forbidden" : "malformed_frame");
      return;
    }

    const nowMs = Date.now();
    const tx = this.ctx.storage.transactionSync(() => {
      const dev = this.ctx.storage.sql
        .exec(
          "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          att.deviceId,
        )
        .toArray();
      if (
        dev.length === 0 ||
        dev[0]!.revoked_at_ms !== null ||
        Number(dev[0]!.cwt_expires_ms) <= nowMs
      ) {
        return { kind: "revoked" as const };
      }

      if (parsed.opcode === OP.PRESENCE_SET) {
        const payload = bytes.subarray(16);
        if (payload.byteLength !== 2) return { kind: "bad_frame" as const };
        const vis = payload[0]!;
        const share = payload[1]!;
        if (vis > 3 || share > 1) return { kind: "bad_frame" as const };

        const sess = this.ctx.storage.sql
          .exec(
            "SELECT 1 FROM device_sessions WHERE device_id = ?",
            att.deviceId,
          )
          .toArray();
        if (sess.length === 0) {
          return { kind: "revoked" as const };
        }

        // Gate #2 H7 / GLM H3 / Claude M6: rate limit PRESENCE_SET & suppress no-op fan-outs!
        const rate = this.#consumeRateBucket(
          -att.deviceId,
          WS_PRESENCE_CAP_MICRO,
          WS_PRESENCE_REFILL_MILLI_PER_SEC,
          1_000_000,
          nowMs,
        );
        if (!rate.allowed) {
          return { kind: "rate_limited" as const, retryAfterMs: rate.retryAfterMs };
        }

        const beforePres = this.#computeEffectivePresence(nowMs);
        this.ctx.storage.sql.exec(
          "UPDATE device_sessions SET visibility = ?, share_party = ?, last_pong_ms = ? WHERE device_id = ?",
          vis,
          share,
          nowMs,
          att.deviceId,
        );
        const afterPres = this.#computeEffectivePresence(nowMs);
        const changed =
          beforePres.status !== afterPres.status ||
          beforePres.joinablePartyId !== afterPres.joinablePartyId;
        return {
          kind: "presence" as const,
          changed,
          presence: afterPres,
          subs: changed ? this.#getRevalidatedSubscribers() : [],
        };
      }

      return { kind: "unsupported" as const };
    });

    if (tx.kind === "revoked") {
      closeQuietly(ws, 4401, "device_revoked");
      return;
    }
    if (tx.kind === "bad_frame") {
      closeQuietly(ws, 1002, "invalid_payload");
      return;
    }
    if (tx.kind === "rate_limited") {
      sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 429, tx.retryAfterMs));
      return;
    }
    if (tx.kind === "unsupported") {
      sendBinarySafe(ws, encodeErrorFrame(parsed.seq, 400, 0));
      return;
    }
    if (tx.changed && tx.subs.length > 0) {
      await this.#fanOutPresence(att.accountId, tx.presence, tx.subs);
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      await this.#ensureInitialized();
      if (!this.#hasAccount) return;
      const att = this.#getAttachment(ws);
      if (!att) return;
      const nowMs = Date.now();

      const tx = this.ctx.storage.transactionSync(() => {
        const remaining = this.ctx.getWebSockets(`d:${att.deviceId}`).filter((other) => {
          if (other === ws || other.readyState !== 1) return false;
          const otherAtt = this.#getAttachment(other);
          return otherAtt !== null && otherAtt.deviceId === att.deviceId;
        });
        if (remaining.length > 0) {
          const keepAtt = this.#getAttachment(remaining[0]!)!;
          this.ctx.storage.sql.exec(
            "UPDATE device_sessions SET session_id = ? WHERE device_id = ? AND session_id = ?",
            keepAtt.sessionId,
            att.deviceId,
            att.sessionId,
          );
          return { changed: false as const };
        }

        const cur = this.ctx.storage.sql
          .exec("SELECT 1 FROM device_sessions WHERE device_id = ?", att.deviceId)
          .toArray();
        if (cur.length === 0) return { changed: false as const };

        const beforePres = this.#computeEffectivePresence(nowMs);
        this.ctx.storage.sql.exec(
          "DELETE FROM device_sessions WHERE device_id = ?",
          att.deviceId,
        );
        const afterPres = this.#computeEffectivePresence(nowMs);
        const changed =
          beforePres.status !== afterPres.status ||
          beforePres.joinablePartyId !== afterPres.joinablePartyId;
        return {
          changed,
          removed: true as const,
          isOnline: this.#hasAnyLiveConnection(nowMs),
          presence: afterPres,
          subs: changed ? this.#getRevalidatedSubscribers() : [],
        };
      });
      if ("removed" in tx && tx.removed) {
        await this.#syncGlobalOnlinePresence(att.accountId, tx.isOnline, nowMs);
      }
      if (tx.changed && tx.subs && tx.subs.length > 0) {
        await this.#fanOutPresence(att.accountId, tx.presence!, tx.subs);
      }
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
    if (!this.#hasAccount) return;

    const nowMs = Date.now();
    const work = this.ctx.storage.transactionSync(() => {
      const dueTimers = this.ctx.storage.sql
        .exec("SELECT timer_id, kind, target_id FROM timers WHERE due_ms <= ?", nowMs)
        .toArray();
      this.ctx.storage.sql.exec("DELETE FROM timers WHERE due_ms <= ?", nowMs);

      let runLiveness = false;
      let runPrune = false;
      let runOutbox = false;
      for (const t of dueTimers) {
        const k = Number(t.kind);
        if (k === TIMER_KIND.LIVENESS) runLiveness = true;
        if (k === TIMER_KIND.PRUNE) runPrune = true;
        if (k === TIMER_KIND.OUTBOX) runOutbox = true;
      }

      let presenceChanged = false;
      if (runLiveness) {
        const beforePres = this.#computeEffectivePresence(nowMs);
        const liveSessionKeys = new Set<string>();
        const sockets = this.ctx.getWebSockets();
        for (const ws of sockets) {
          const att = this.#getAttachment(ws);
          if (!att) {
            closeQuietly(ws, 1002, "missing_attachment");
            continue;
          }
          const lastAuto = this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0;
          const lastSeen = Math.max(lastAuto, att.connectedAtMs);
          // GPT #3: also close account sockets whose device was revoked or whose CWT expired!
          const devRow = this.ctx.storage.sql
            .exec(
              "SELECT cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
              att.deviceId,
            )
            .toArray();
          const credInvalid =
            devRow.length === 0 ||
            devRow[0]!.revoked_at_ms !== null ||
            Number(devRow[0]!.cwt_expires_ms) <= nowMs;
          if (credInvalid || nowMs - lastSeen > LIVENESS_TIMEOUT_MS) {
            closeQuietly(ws, credInvalid ? 4401 : 4000, credInvalid ? "cwt_expired" : "heartbeat_timeout");
            this.ctx.storage.sql.exec(
              "DELETE FROM device_sessions WHERE device_id = ? AND session_id = ?",
              att.deviceId,
              att.sessionId,
            );
          } else {
            liveSessionKeys.add(`${att.deviceId}:${att.sessionId}`);
          }
        }
        // Reconcile ghost device_sessions left behind across deploys/crashes (Claude M7)!
        const stored = this.ctx.storage.sql
          .exec("SELECT device_id, session_id FROM device_sessions")
          .toArray();
        for (const row of stored) {
          if (!liveSessionKeys.has(`${row.device_id}:${row.session_id}`)) {
            this.ctx.storage.sql.exec(
              "DELETE FROM device_sessions WHERE device_id = ? AND session_id = ?",
              row.device_id,
              row.session_id,
            );
          }
        }
        const afterPres = this.#computeEffectivePresence(nowMs);
        if (
          beforePres.status !== afterPres.status ||
          beforePres.joinablePartyId !== afterPres.joinablePartyId
        ) {
          presenceChanged = true;
        }
        if (this.ctx.getWebSockets().length > 0) {
          this.#scheduleTimer(TIMER_KIND.LIVENESS, 0, nowMs + LIVENESS_SWEEP_MS);
        }
      }

      if (runPrune) {
        this.ctx.storage.sql.exec("DELETE FROM nonce_replay WHERE expires_at_ms <= ?", nowMs);
        this.ctx.storage.sql.exec("DELETE FROM nonce_replay_root WHERE expires_at_ms <= ?", nowMs);
        this.ctx.storage.sql.exec(
          "DELETE FROM pending_party_invites WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM web_sessions WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM web_passkey_sessions WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM device_links WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM device_link_nonces WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM cloud_sessions WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM mls_reserved_devices WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM room_handoff_nonces WHERE expires_at_ms <= ?",
          nowMs,
        );
        this.ctx.storage.sql.exec(
          "DELETE FROM dead_drop_inbox WHERE expires_at_ms <= ?",
          nowMs,
        );
        // Schedule next prune from earliest remaining expiry (prevents unpruned tail!).
        // Avoid compound UNION ALL queries: Cloudflare DO SQLite enforces a low SQLITE_MAX_COMPOUND_SELECT!
        const expiryTables = [
          "nonce_replay",
          "nonce_replay_root",
          "pending_party_invites",
          "web_sessions",
          "web_passkey_sessions",
          "device_links",
          "device_link_nonces",
          "dead_drop_inbox",
        ] as const;
        let nextExp: number | null = null;
        for (const tbl of expiryTables) {
          const val = this.ctx.storage.sql
            .exec(`SELECT MIN(expires_at_ms) AS m FROM ${tbl}`)
            .toArray()[0]?.m as number | null | undefined;
          if (typeof val === "number" && Number.isFinite(val)) {
            nextExp = nextExp === null ? val : Math.min(nextExp, val);
          }
        }
        if (nextExp !== null) {
          this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, Math.max(nowMs + 5000, nextExp));
        }
      }

      const outboxBatch = runOutbox
        ? this.ctx.storage.sql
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
            }))
        : [];

      const accountId = Number(
        this.ctx.storage.sql.exec("SELECT account_id FROM account_meta WHERE id = 1").toArray()[0]!
          .account_id,
      );
      return {
        accountId,
        presenceChanged,
        isOnline: this.#hasAnyLiveConnection(nowMs),
        presence: presenceChanged ? this.#computeEffectivePresence(nowMs) : null,
        subs: presenceChanged ? this.#getRevalidatedSubscribers() : [],
        outboxBatch,
      };
    });

    if (work.presenceChanged && work.presence) {
      await this.#syncGlobalOnlinePresence(work.accountId, work.isOnline, nowMs);
      await this.#fanOutPresence(work.accountId, work.presence, work.subs);
    }

    for (const item of work.outboxBatch) {
      let ok = false;
      try {
        if (item.kind === OUTBOX_KIND.EVICT_PARTY_DEVICE && item.payload.byteLength === 16) {
          const dv = new DataView(item.payload.buffer, item.payload.byteOffset, 16);
          const devId = Number(dv.getBigUint64(0, true));
          const gen = Number(dv.getBigUint64(8, true));
          const stub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(item.targetId)));
          await stub.evictRevokedDevice(devId, gen, nowMs);
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              "DELETE FROM active_party_memberships WHERE device_id = ? AND party_id = ?",
              devId,
              item.targetId,
            );
          });
          ok = true;
        } else if (
          (item.kind === OUTBOX_KIND.BLOCK_PURGE_PEER || item.kind === OUTBOX_KIND.UNFRIEND_PEER) &&
          item.payload.byteLength === 8
        ) {
          const dv = new DataView(item.payload.buffer, item.payload.byteOffset, 8);
          const selfId = Number(dv.getBigUint64(0, true));
          const stub = this.env.ACCOUNT_DO.get(
            this.env.ACCOUNT_DO.idFromName(String(item.targetId)),
          );
          await stub.receiveUnfriendOrBlockPurge(
            selfId,
            item.kind === OUTBOX_KIND.BLOCK_PURGE_PEER,
            nowMs,
          );
          ok = true;
        } else if (
          item.kind === OUTBOX_KIND.EVICT_BLOCKED_FROM_PARTY &&
          item.payload.byteLength === 16
        ) {
          const dv = new DataView(item.payload.buffer, item.payload.byteOffset, 16);
          const leaderAcctId = Number(dv.getBigUint64(0, true));
          const blockedAcctId = Number(dv.getBigUint64(8, true));
          const pStub = this.env.PARTY_DO.get(this.env.PARTY_DO.idFromName(String(item.targetId)));
          await pStub.evictBlockedAccount(leaderAcctId, blockedAcctId, nowMs);
          ok = true;
        }
      } catch {
        ok = false;
      }

      this.ctx.storage.transactionSync(() => {
        if (ok) {
          this.ctx.storage.sql.exec("DELETE FROM outbox WHERE outbox_id = ?", item.outboxId);
        } else {
          // Never drop unachieved outbox work: retry with capped exponential backoff up to 15 min!
          const backoffMs = Math.min(
            MAX_OUTBOX_BACKOFF_MS,
            2000 * Math.pow(2, Math.min(item.attempts, 10)),
          );
          const nextMs = nowMs + backoffMs;
          this.ctx.storage.sql.exec(
            "UPDATE outbox SET attempts = attempts + 1, next_retry_ms = ? WHERE outbox_id = ?",
            nextMs,
            item.outboxId,
          );
        }
      });
    }

    // Always re-schedule OUTBOX from MIN(next_retry_ms) across ALL remaining outbox rows (closes Gate #2 H6)!
    this.ctx.storage.transactionSync(() => {
      const nextOutbox = this.ctx.storage.sql
        .exec("SELECT MIN(next_retry_ms) AS m FROM outbox")
        .toArray()[0]?.m as number | null | undefined;
      if (typeof nextOutbox === "number" && Number.isFinite(nextOutbox)) {
        this.#scheduleTimer(TIMER_KIND.OUTBOX, 0, Math.max(nowMs + 500, nextOutbox));
      }
    });

    await this.#recomputeNextAlarm();
  }

  // -------------------------------------------------------------------------
  // E2EE Encrypted Async Dead-Drop Inbox (Unit 5)
  // -------------------------------------------------------------------------

  async setDeviceEncKey(params: {
    deviceId: number;
    encCert: Uint8Array;
    nowMs: number;
  }): Promise<
    | { ok: true; encPk: Uint8Array; expiresAtMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.encCert.byteLength !== 161) {
      return { ok: false, status: 400, error: "invalid_enc_cert" };
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const dev = this.ctx.storage.sql
        .exec(
          "SELECT pubkey, cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          params.deviceId,
        )
        .toArray()[0];
      if (!dev || dev.revoked_at_ms !== null || Number(dev.cwt_expires_ms) <= params.nowMs) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      const verified = wasmVerifyEncSubkeyCert({
        expectedAccountId: Number(meta.account_id),
        expectedDeviceId: params.deviceId,
        expectedRootPubkey: toUint8Array(meta.root_pubkey),
        expectedDevicePubkey: toUint8Array(dev.pubkey),
        nowSec: Math.floor(params.nowMs / 1000),
        cert: params.encCert,
      });
      if (!verified.ok) {
        return {
          ok: false as const,
          status: 400,
          error: verified.weakKey ? "weak_enc_pubkey" : "invalid_enc_cert",
        };
      }

      const iatMs = verified.iatSec * 1000;
      const expiresAtMs = verified.expSec * 1000;
      this.ctx.storage.sql.exec(
        `INSERT INTO device_enc_keys (device_id, enc_pk, enc_cert, iat_ms, expires_at_ms, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           enc_pk = excluded.enc_pk,
           enc_cert = excluded.enc_cert,
           iat_ms = excluded.iat_ms,
           expires_at_ms = excluded.expires_at_ms,
           updated_at_ms = excluded.updated_at_ms`,
        params.deviceId,
        verified.encPk,
        params.encCert,
        iatMs,
        expiresAtMs,
        params.nowMs,
      );
      return { ok: true as const, encPk: verified.encPk, expiresAtMs };
    });
  }

  async getActiveEncKeys(nowMs: number): Promise<
    | {
        ok: true;
        rootPubkey: Uint8Array;
        devices: Array<{
          deviceId: number;
          devicePubkey: Uint8Array;
          deviceCwt: Uint8Array;
          encPk: Uint8Array;
          encCert: Uint8Array;
          expiresAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT d.device_id, d.pubkey, d.cwt_bytes, k.enc_pk, k.enc_cert, k.expires_at_ms
           FROM devices d
           JOIN device_enc_keys k ON k.device_id = d.device_id
           WHERE d.revoked_at_ms IS NULL AND d.cwt_expires_ms > ? AND k.expires_at_ms > ?
           ORDER BY d.created_at_ms ASC`,
          nowMs,
          nowMs,
        )
        .toArray();
      return {
        ok: true as const,
        rootPubkey: toUint8Array(meta.root_pubkey),
        devices: rows.map((r) => ({
          deviceId: Number(r.device_id),
          devicePubkey: toUint8Array(r.pubkey),
          deviceCwt: toUint8Array(r.cwt_bytes),
          encPk: toUint8Array(r.enc_pk),
          encCert: toUint8Array(r.enc_cert),
          expiresAtMs: Number(r.expires_at_ms),
        })),
      };
    });
  }

  async getSenderInboxAuthMaterial(
    deviceId: number,
    nowMs: number,
  ): Promise<
    | { ok: true; rootPubkey: Uint8Array; devicePubkey: Uint8Array }
    | { ok: false; status: number; error: string; retryAfterMs?: number }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT root_pubkey, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const dev = this.ctx.storage.sql
        .exec(
          "SELECT pubkey, cwt_expires_ms, revoked_at_ms FROM devices WHERE device_id = ?",
          deviceId,
        )
        .toArray()[0];
      if (!dev || dev.revoked_at_ms !== null || Number(dev.cwt_expires_ms) <= nowMs) {
        return { ok: false as const, status: 403, error: "device_revoked" };
      }

      // Sender outbound rate limit: 10 drops burst / 1 per 10s sustained
      const bRow = this.ctx.storage.sql
        .exec("SELECT tokens_micro, last_refill_ms FROM inbox_send_rate WHERE id = 1")
        .toArray()[0];
      let tokensMicro = INBOX_SEND_BURST_MICRO;
      if (bRow) {
        const elapsedMs = Math.max(0, nowMs - Number(bRow.last_refill_ms));
        tokensMicro = Math.min(
          INBOX_SEND_BURST_MICRO,
          Number(bRow.tokens_micro) + Math.floor(elapsedMs * INBOX_SEND_REFILL_MILLI_PER_SEC),
        );
      }
      if (tokensMicro < 1_000_000) {
        const deficit = 1_000_000 - tokensMicro;
        const retryAfterMs = Math.ceil(deficit / INBOX_SEND_REFILL_MILLI_PER_SEC);
        return { ok: false as const, status: 429, error: "rate_limited", retryAfterMs };
      }
      tokensMicro -= 1_000_000;
      this.ctx.storage.sql.exec(
        `INSERT INTO inbox_send_rate (id, tokens_micro, last_refill_ms)
         VALUES (1, ?, ?)
         ON CONFLICT(id) DO UPDATE SET tokens_micro = excluded.tokens_micro, last_refill_ms = excluded.last_refill_ms`,
        tokensMicro,
        nowMs,
      );

      return {
        ok: true as const,
        rootPubkey: toUint8Array(meta.root_pubkey),
        devicePubkey: toUint8Array(dev.pubkey),
      };
    });
  }

  async receiveDeadDrop(params: {
    senderAccountId: number;
    senderDeviceId: number;
    msgId: Uint8Array;
    bodyHash: Uint8Array;
    suite: number;
    senderCwt: Uint8Array;
    senderEncCert: Uint8Array;
    ciphertext: Uint8Array;
    wrappedKeys: Array<{ targetDeviceId: number; wrappedKey: Uint8Array }>;
    expiresAtMs: number;
    nowMs: number;
  }): Promise<
    | { ok: true; dropId: number; deliveredDevices: number[]; idempotent: boolean }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (!VALID_CIPHERTEXT_BUCKETS.has(params.ciphertext.byteLength)) {
      return { ok: false, status: 400, error: "invalid_ciphertext_bucket" };
    }

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      // M5: In-transaction block check eliminates TOCTOU race with concurrent blockPeer!
      const blocked = this.ctx.storage.sql
        .exec(
          "SELECT 1 FROM social_edges WHERE peer_account_id = ? AND state = 3",
          params.senderAccountId,
        )
        .toArray();
      if (blocked.length > 0) {
        return { ok: false as const, status: 404, error: "not_found" };
      }

      // Prune expired drops first so stale items never occupy quota
      this.ctx.storage.sql.exec(
        "DELETE FROM dead_drop_inbox WHERE expires_at_ms <= ?",
        params.nowMs,
      );

      // Idempotency check on (sender_account_id, msg_id)
      const existing = this.ctx.storage.sql
        .exec(
          "SELECT drop_id, body_hash FROM dead_drop_inbox WHERE sender_account_id = ? AND msg_id = ?",
          params.senderAccountId,
          params.msgId,
        )
        .toArray()[0];
      if (existing) {
        if (!bytesEqual(toUint8Array(existing.body_hash), params.bodyHash)) {
          return { ok: false as const, status: 409, error: "msg_id_conflict" };
        }
        const devs = this.ctx.storage.sql
          .exec(
            "SELECT target_device_id FROM dead_drop_device_keys WHERE drop_id = ?",
            existing.drop_id,
          )
          .toArray()
          .map((r) => Number(r.target_device_id));
        return {
          ok: true as const,
          dropId: Number(existing.drop_id),
          deliveredDevices: devs,
          idempotent: true,
        };
      }

      // Filter wrapped_keys strictly to active non-revoked recipient devices with live enc_cert!
      const validDevSet = new Set(
        this.ctx.storage.sql
          .exec(
            `SELECT d.device_id
             FROM devices d
             JOIN device_enc_keys k ON k.device_id = d.device_id
             WHERE d.revoked_at_ms IS NULL AND d.cwt_expires_ms > ? AND k.expires_at_ms > ?`,
            params.nowMs,
            params.nowMs,
          )
          .toArray()
          .map((r) => Number(r.device_id)),
      );
      const validWrapped = params.wrappedKeys.filter((wk) => validDevSet.has(wk.targetDeviceId));
      if (validWrapped.length === 0) {
        return { ok: false as const, status: 409, error: "no_valid_recipient_devices" };
      }

      const wrappedTotal = validWrapped.reduce((acc, wk) => acc + wk.wrappedKey.byteLength, 0);
      const totalBytes =
        params.ciphertext.byteLength +
        params.senderCwt.byteLength +
        params.senderEncCert.byteLength +
        wrappedTotal;

      // Enforce global (64 drops / 2 MiB) & per-sender (16 drops / 512 KiB) caps INCLUDING overhead!
      const gStats = this.ctx.storage.sql
        .exec("SELECT COUNT(*) AS cnt, COALESCE(SUM(total_bytes), 0) AS bytes FROM dead_drop_inbox")
        .toArray()[0]!;
      if (
        Number(gStats.cnt) >= MAX_INBOX_DROPS_GLOBAL ||
        Number(gStats.bytes) + totalBytes > MAX_INBOX_BYTES_GLOBAL
      ) {
        return { ok: false as const, status: 429, error: "recipient_inbox_full" };
      }
      const sStats = this.ctx.storage.sql
        .exec(
          "SELECT COUNT(*) AS cnt, COALESCE(SUM(total_bytes), 0) AS bytes FROM dead_drop_inbox WHERE sender_account_id = ?",
          params.senderAccountId,
        )
        .toArray()[0]!;
      if (
        Number(sStats.cnt) >= MAX_INBOX_DROPS_PER_SENDER ||
        Number(sStats.bytes) + totalBytes > MAX_INBOX_BYTES_PER_SENDER
      ) {
        return { ok: false as const, status: 429, error: "sender_inbox_quota_exceeded" };
      }

      const dropId = randomGlobalId();
      this.ctx.storage.sql.exec(
        `INSERT INTO dead_drop_inbox
           (drop_id, sender_account_id, sender_device_id, msg_id, body_hash, suite,
            sender_cwt, sender_enc_cert, ciphertext, total_bytes, created_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        dropId,
        params.senderAccountId,
        params.senderDeviceId,
        params.msgId,
        params.bodyHash,
        params.suite,
        params.senderCwt,
        params.senderEncCert,
        params.ciphertext,
        totalBytes,
        params.nowMs,
        params.expiresAtMs,
      );
      for (const wk of validWrapped) {
        this.ctx.storage.sql.exec(
          `INSERT INTO dead_drop_device_keys (drop_id, target_device_id, wrapped_key)
           VALUES (?, ?, ?)`,
          dropId,
          wk.targetDeviceId,
          wk.wrappedKey,
        );
      }

      this.#scheduleTimerEarliest(TIMER_KIND.PRUNE, 0, params.expiresAtMs);

      // Emit OP.INBOX_NOTIFY over /v1/ws to each connected target device
      const notifyFrame = encodeInboxNotify(
        dropId,
        params.senderAccountId,
        params.nowMs,
        params.expiresAtMs,
        params.ciphertext.byteLength,
      );
      for (const wk of validWrapped) {
        this.#broadcastAccountFrame(notifyFrame, wk.targetDeviceId, params.nowMs);
      }

      return {
        ok: true as const,
        dropId,
        deliveredDevices: validWrapped.map((w) => w.targetDeviceId),
        idempotent: false,
      };
    });

    if (tx.ok && !tx.idempotent) {
      await this.#recomputeNextAlarm();
    }
    return tx;
  }

  async listInboxForDevice(
    deviceId: number,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        drops: Array<{
          dropId: number;
          senderAccountId: number;
          senderDeviceId: number;
          msgId: Uint8Array;
          suite: number;
          senderCwt: Uint8Array;
          senderEncCert: Uint8Array;
          ciphertext: Uint8Array;
          wrappedKey: Uint8Array;
          createdAtMs: number;
          expiresAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM dead_drop_inbox WHERE expires_at_ms <= ?", nowMs);
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT d.drop_id, d.sender_account_id, d.sender_device_id, d.msg_id, d.suite,
                  d.sender_cwt, d.sender_enc_cert, d.ciphertext, k.wrapped_key,
                  d.created_at_ms, d.expires_at_ms
           FROM dead_drop_device_keys k
           JOIN dead_drop_inbox d ON d.drop_id = k.drop_id
           WHERE k.target_device_id = ?
           ORDER BY d.created_at_ms ASC
           LIMIT 16`,
          deviceId,
        )
        .toArray();
      return {
        ok: true as const,
        drops: rows.map((r) => ({
          dropId: Number(r.drop_id),
          senderAccountId: Number(r.sender_account_id),
          senderDeviceId: Number(r.sender_device_id),
          msgId: toUint8Array(r.msg_id),
          suite: Number(r.suite),
          senderCwt: toUint8Array(r.sender_cwt),
          senderEncCert: toUint8Array(r.sender_enc_cert),
          ciphertext: toUint8Array(r.ciphertext),
          wrappedKey: toUint8Array(r.wrapped_key),
          createdAtMs: Number(r.created_at_ms),
          expiresAtMs: Number(r.expires_at_ms),
        })),
      };
    });
  }

  async ackInboxDrops(
    deviceId: number,
    dropIds: number[],
    nowMs: number,
  ): Promise<
    | { ok: true; ackedCount: number; prunedDrops: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM dead_drop_inbox WHERE expires_at_ms <= ?", nowMs);
      let ackedCount = 0;
      let prunedDrops = 0;
      for (const dropId of dropIds) {
        const had =
          this.ctx.storage.sql
            .exec(
              "SELECT 1 FROM dead_drop_device_keys WHERE drop_id = ? AND target_device_id = ?",
              dropId,
              deviceId,
            )
            .toArray().length > 0;
        if (!had) continue;
        ackedCount++;
        this.ctx.storage.sql.exec(
          "DELETE FROM dead_drop_device_keys WHERE drop_id = ? AND target_device_id = ?",
          dropId,
          deviceId,
        );
        const rem = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM dead_drop_device_keys WHERE drop_id = ?", dropId)
            .toArray()[0]!.c,
        );
        if (rem === 0) {
          this.ctx.storage.sql.exec("DELETE FROM dead_drop_inbox WHERE drop_id = ?", dropId);
          prunedDrops++;
        }
        const ackFrame = encodeInboxAcked(dropId, deviceId);
        this.#broadcastAccountFrame(ackFrame, undefined, nowMs);
      }
      return { ok: true as const, ackedCount, prunedDrops };
    });
  }

  // -------------------------------------------------------------------------
  // Phase 1 MLS Identity Support (`MpMlsDeviceBindingV1`, `AccountDeviceListV1`,
  // `RootRotationStmtV1`, Pre-Sign `device_id` Reservation)
  // -------------------------------------------------------------------------

  async reserveDeviceId(
    nowMs: number,
  ): Promise<
    | { ok: true; deviceId: number; expiresAtMs: number }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    const RESERVE_TTL_MS = 15 * 60 * 1000;
    const MAX_ACTIVE_RESERVATIONS = 16;

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }

      this.ctx.storage.sql.exec(
        "DELETE FROM mls_reserved_devices WHERE expires_at_ms <= ?",
        nowMs,
      );
      const pendingCount = Number(
        this.ctx.storage.sql
          .exec("SELECT COUNT(*) AS c FROM mls_reserved_devices")
          .toArray()[0]!.c,
      );
      if (pendingCount >= MAX_ACTIVE_RESERVATIONS) {
        return { ok: false as const, status: 429, error: "reservation_limit_reached" };
      }

      const expiresAtMs = nowMs + RESERVE_TTL_MS;
      for (let attempt = 0; attempt < 16; attempt++) {
        const deviceId = randomGlobalId();
        const usedInDevices =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM devices WHERE device_id = ? LIMIT 1", deviceId)
            .toArray().length > 0;
        const usedInBindings =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM mls_device_bindings WHERE device_id = ? LIMIT 1", deviceId)
            .toArray().length > 0;
        const usedInReserved =
          this.ctx.storage.sql
            .exec("SELECT 1 FROM mls_reserved_devices WHERE device_id = ? LIMIT 1", deviceId)
            .toArray().length > 0;
        if (usedInDevices || usedInBindings || usedInReserved) continue;

        this.ctx.storage.sql.exec(
          `INSERT INTO mls_reserved_devices (device_id, reserved_at_ms, expires_at_ms)
           VALUES (?, ?, ?)`,
          deviceId,
          nowMs,
          expiresAtMs,
        );
        return { ok: true as const, deviceId, expiresAtMs };
      }
      return { ok: false as const, status: 500, error: "id_allocation_failed" };
    });
  }

  async registerMlsDeviceBinding(params: {
    bindingBytes: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        deviceId: number;
        rootGen: number;
        deviceGen: number;
        clientClass: number;
        agentCapable: boolean;
        custodyMode: number;
        expSec: number;
        mlsSigPubkey: Uint8Array;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.bindingBytes.byteLength !== 236) {
      return { ok: false, status: 400, error: "invalid_device_binding" };
    }

    const nowSec = Math.floor(params.nowMs / 1000);
    const verified = wasmMlsVerifyDeviceBinding({
      bindingBytes: params.bindingBytes,
      nowSec,
    });
    if (!verified.ok) {
      const status = verified.code === "not_valid_now" ? 400 : 400;
      return { ok: false, status, error: `binding_${verified.code}` };
    }
    const b = verified.binding;

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status, custody_mode, root_gen FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const acctId = Number(meta.account_id);
      const rootPk = toUint8Array(meta.root_pubkey);
      const curRootGen = Number(meta.root_gen ?? 1);
      const curCustody = Number(meta.custody_mode ?? 1);

      if (b.accountId !== acctId) {
        return { ok: false as const, status: 403, error: "account_id_mismatch" };
      }
      if (!bytesEqual(b.rootPubkey, rootPk)) {
        return { ok: false as const, status: 403, error: "root_pubkey_mismatch" };
      }
      if (b.rootGen !== curRootGen) {
        return { ok: false as const, status: 409, error: "root_gen_mismatch" };
      }
      if (b.custodyMode !== curCustody) {
        return { ok: false as const, status: 409, error: "custody_mode_mismatch" };
      }

      // Check if device was explicitly revoked in devices table
      const devRow = this.ctx.storage.sql
        .exec("SELECT revoked_at_ms FROM devices WHERE device_id = ?", b.deviceId)
        .toArray()[0];
      if (devRow && devRow.revoked_at_ms !== null) {
        return { ok: false as const, status: 409, error: "device_revoked" };
      }

      const existingBind = this.ctx.storage.sql
        .exec("SELECT device_gen, root_gen FROM mls_device_bindings WHERE device_id = ?", b.deviceId)
        .toArray()[0];
      const reservedRow = this.ctx.storage.sql
        .exec(
          "SELECT expires_at_ms FROM mls_reserved_devices WHERE device_id = ?",
          b.deviceId,
        )
        .toArray()[0];

      if (existingBind) {
        // Active device renewal: device_gen must be >= previous
        const prevGen = Number(existingBind.device_gen);
        if (b.deviceGen < prevGen) {
          return { ok: false as const, status: 409, error: "device_gen_rollback" };
        }
      } else if (reservedRow) {
        if (Number(reservedRow.expires_at_ms) <= params.nowMs) {
          this.ctx.storage.sql.exec("DELETE FROM mls_reserved_devices WHERE device_id = ?", b.deviceId);
          return { ok: false as const, status: 403, error: "device_reservation_expired" };
        }
        // Check active MLS binding cap AND active devices cap (<= 8 per Spec §3.2)
        const bindCount = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM mls_device_bindings")
            .toArray()[0]!.c,
        );
        const activeDevCount = Number(
          this.ctx.storage.sql
            .exec("SELECT COUNT(*) AS c FROM devices WHERE revoked_at_ms IS NULL")
            .toArray()[0]!.c,
        );
        if (bindCount >= MAX_ACTIVE_DEVICES || activeDevCount >= MAX_ACTIVE_DEVICES) {
          return { ok: false as const, status: 409, error: "device_limit_reached" };
        }
      } else if (devRow && devRow.revoked_at_ms === null) {
        // Existing active enrolled device attaching its MLS binding
      } else {
        return { ok: false as const, status: 403, error: "device_not_reserved" };
      }

      if (reservedRow && !devRow) {
        // Activate the reserved device in `devices` atomically inside the same tx so it can
        // immediately complete RFC 9421 HTTP auth and PartyDO WS auth!
        try {
          this.ctx.storage.sql.exec(
            `INSERT INTO devices (
               device_id, pubkey, label, cwt_bytes, cwt_expires_ms, generation, pop_verified, created_at_ms, revoked_at_ms
             ) VALUES (?, ?, '', ?, ?, ?, 1, ?, NULL)`,
            b.deviceId,
            b.mlsSigPubkey,
            params.bindingBytes,
            b.expSec * 1000,
            b.deviceGen,
            params.nowMs,
          );
        } catch {
          return { ok: false as const, status: 409, error: "device_pubkey_in_use" };
        }
      } else if (devRow && devRow.revoked_at_ms === null) {
        this.ctx.storage.sql.exec(
          `UPDATE devices
           SET generation = MAX(generation, ?),
               cwt_expires_ms = MAX(cwt_expires_ms, ?)
           WHERE device_id = ? AND revoked_at_ms IS NULL`,
          b.deviceGen,
          b.expSec * 1000,
          b.deviceId,
        );
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO mls_device_bindings (
           device_id, root_gen, device_gen, client_class, agent_capable,
           custody_mode, exp_s, mls_sig_pubkey, binding_blob, updated_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           root_gen = excluded.root_gen,
           device_gen = excluded.device_gen,
           client_class = excluded.client_class,
           agent_capable = excluded.agent_capable,
           custody_mode = excluded.custody_mode,
           exp_s = excluded.exp_s,
           mls_sig_pubkey = excluded.mls_sig_pubkey,
           binding_blob = excluded.binding_blob,
           updated_at_ms = excluded.updated_at_ms`,
        b.deviceId,
        b.rootGen,
        b.deviceGen,
        b.clientClass,
        b.agentCapable ? 1 : 0,
        b.custodyMode,
        b.expSec,
        b.mlsSigPubkey,
        params.bindingBytes,
        params.nowMs,
      );
      if (reservedRow) {
        this.ctx.storage.sql.exec("DELETE FROM mls_reserved_devices WHERE device_id = ?", b.deviceId);
      }

      return {
        ok: true as const,
        deviceId: b.deviceId,
        rootGen: b.rootGen,
        deviceGen: b.deviceGen,
        clientClass: b.clientClass,
        agentCapable: b.agentCapable,
        custodyMode: b.custodyMode,
        expSec: b.expSec,
        mlsSigPubkey: b.mlsSigPubkey,
      };
    });
  }

  async publishMlsDeviceList(params: {
    listBytes: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        rootGen: number;
        listVersion: number;
        listHash: Uint8Array;
        expSec: number;
        entryCount: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.listBytes.byteLength === 0 || params.listBytes.byteLength > 1024) {
      return { ok: false, status: 400, error: "invalid_device_list" };
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status, root_gen FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const acctId = Number(meta.account_id);
      const rootPk = toUint8Array(meta.root_pubkey);
      const curRootGen = Number(meta.root_gen ?? 1);

      const verified = wasmMlsVerifyDeviceList({
        expectedRootPubkey: rootPk,
        listBytes: params.listBytes,
        nowSec: Math.floor(params.nowMs / 1000),
      });
      if (!verified.ok) {
        return { ok: false as const, status: 400, error: `device_list_${verified.code}` };
      }
      const l = verified.list;
      if (l.accountId !== acctId) {
        return { ok: false as const, status: 403, error: "account_id_mismatch" };
      }
      if (l.rootGen !== curRootGen) {
        return { ok: false as const, status: 409, error: "root_gen_mismatch" };
      }

      const latest = this.ctx.storage.sql
        .exec(
          "SELECT list_version, list_hash FROM mls_device_lists ORDER BY list_version DESC LIMIT 1",
        )
        .toArray()[0];
      if (latest) {
        const latestVer = Number(latest.list_version);
        if (l.listVersion < latestVer) {
          return { ok: false as const, status: 409, error: "list_version_stale" };
        }
        if (l.listVersion === latestVer) {
          if (bytesEqual(l.listHash, toUint8Array(latest.list_hash))) {
            return {
              ok: true as const,
              rootGen: l.rootGen,
              listVersion: l.listVersion,
              listHash: l.listHash,
              expSec: l.expSec,
              entryCount: l.entries.length,
            };
          }
          return { ok: false as const, status: 409, error: "list_version_equivocation" };
        }
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO mls_device_lists (root_gen, list_version, list_hash, exp_s, list_blob, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
        l.rootGen,
        l.listVersion,
        l.listHash,
        l.expSec,
        params.listBytes,
        params.nowMs,
      );
      // Retain newest 32 historical lists
      this.ctx.storage.sql.exec(
        `DELETE FROM mls_device_lists
         WHERE list_row_id NOT IN (
           SELECT list_row_id FROM mls_device_lists ORDER BY list_version DESC LIMIT 32
         )`,
      );

      return {
        ok: true as const,
        rootGen: l.rootGen,
        listVersion: l.listVersion,
        listHash: l.listHash,
        expSec: l.expSec,
        entryCount: l.entries.length,
      };
    });
  }

  async publishMlsRootRotation(params: {
    stmtBytes: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        oldRootGen: number;
        newRootGen: number;
        newCustodyMode: number;
        newRootPubkey: Uint8Array;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (params.stmtBytes.byteLength === 0 || params.stmtBytes.byteLength > 512) {
      return { ok: false, status: 400, error: "invalid_root_rotation" };
    }

    const verified = wasmMlsVerifyRootRotation(params.stmtBytes);
    if (!verified.ok) {
      return { ok: false, status: 400, error: `root_rotation_${verified.code}` };
    }
    const rot = verified.rotation;

    const tx = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status, custody_mode, root_gen FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const acctId = Number(meta.account_id);
      const curRootPk = toUint8Array(meta.root_pubkey);
      const curRootGen = Number(meta.root_gen ?? 1);
      const curCustody = Number(meta.custody_mode ?? 1);

      if (rot.accountId !== acctId) {
        return { ok: false as const, status: 403, error: "account_id_mismatch" };
      }
      if (rot.oldRootGen !== curRootGen || rot.newRootGen !== curRootGen + 1) {
        return { ok: false as const, status: 409, error: "root_gen_mismatch" };
      }
      if (!bytesEqual(rot.oldRootPubkey, curRootPk)) {
        return { ok: false as const, status: 409, error: "old_root_pubkey_mismatch" };
      }
      if (rot.oldCustodyMode !== curCustody) {
        return { ok: false as const, status: 409, error: "old_custody_mode_mismatch" };
      }
      if (curCustody === 1 && rot.newCustodyMode === 0) {
        return { ok: false as const, status: 400, error: "custody_downgrade_forbidden" };
      }
      if (curCustody === 0 && rot.newCustodyMode === 0) {
        // Cloud-to-cloud rotation via external RootRotationStmtV1 does not rotate account_signing_seed_enc.
        return { ok: false as const, status: 400, error: "cloud_root_rotation_unsupported" };
      }

      // Only 0 -> 1 (Take Custody) and 1 -> 1 (self-custody rotation) reach here; always purge cloud seed!
      const isTakeCustody = curCustody === 0 && rot.newCustodyMode === 1;
      this.ctx.storage.sql.exec(
        `UPDATE account_meta
         SET root_pubkey = ?, root_gen = ?, custody_mode = ?, account_signing_seed_enc = NULL${
           isTakeCustody ? ", recovery_email_masked = NULL" : ""
         }
         WHERE id = 1`,
        rot.newRootPubkey,
        rot.newRootGen,
        rot.newCustodyMode,
      );
      if (isTakeCustody) {
        // P1-4: Immediately revoke all cloud bearer sessions and non-root web sessions on Take Custody!
        this.ctx.storage.sql.exec("DELETE FROM cloud_sessions");
        this.ctx.storage.sql.exec("DELETE FROM web_sessions WHERE approved_by_root = 0");
        this.ctx.storage.sql.exec(
          "UPDATE web_session_meta SET session_epoch = session_epoch + 1 WHERE id = 1",
        );
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO mls_root_rotations (
           old_root_gen, new_root_gen, old_root_pubkey, new_root_pubkey,
           new_custody_mode, stmt_blob, created_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        rot.oldRootGen,
        rot.newRootGen,
        rot.oldRootPubkey,
        rot.newRootPubkey,
        rot.newCustodyMode,
        params.stmtBytes,
        params.nowMs,
      );

      return {
        ok: true as const,
        accountId: acctId,
        oldCustodyMode: curCustody,
        oldRootGen: rot.oldRootGen,
        newRootGen: rot.newRootGen,
        newCustodyMode: rot.newCustodyMode,
        newRootPubkey: rot.newRootPubkey,
      };
    });

    if (!tx.ok) return tx;

    // Best-effort sync of accounts_index.root_pubkey in D1 so lookups reflect rotated root
    try {
      await this.env.CONTROL_DB.prepare(
        "UPDATE accounts_index SET root_pubkey = ?, updated_at_ms = ? WHERE account_id = ?",
      )
        .bind(tx.newRootPubkey, params.nowMs, tx.accountId)
        .run();
    } catch {
      // Non-fatal in isolated DO tests without accounts_index row
    }

    if (tx.oldCustodyMode === 0 && tx.newCustodyMode === 1) {
      // Best-effort purge of cloud recovery email & OAuth identities in D1 on Take Custody (0 -> 1)
      try {
        await this.env.CONTROL_DB.prepare(
          "DELETE FROM cloud_account_emails WHERE account_id = ?",
        )
          .bind(tx.accountId)
          .run();
      } catch {
        // Non-fatal in isolated DO tests without cloud_account_emails table
      }
      try {
        await this.env.CONTROL_DB.prepare("DELETE FROM oauth_identities WHERE account_id = ?")
          .bind(tx.accountId)
          .run();
      } catch {
        // Non-fatal in isolated DO tests without oauth_identities table
      }
    }

    return {
      ok: true,
      oldRootGen: tx.oldRootGen,
      newRootGen: tx.newRootGen,
      newCustodyMode: tx.newCustodyMode,
      newRootPubkey: tx.newRootPubkey,
    };
  }

  async getLatestMlsDeviceList(): Promise<
    | {
        ok: true;
        accountId: number;
        rootGen: number;
        custodyMode: number;
        rootPubkey: Uint8Array;
        list: {
          rootGen: number;
          listVersion: number;
          listHash: Uint8Array;
          expSec: number;
          listBlob: Uint8Array;
          createdAtMs: number;
        } | null;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, root_pubkey, status, custody_mode, root_gen FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      const curRootGen = Number(meta.root_gen ?? 1);
      const row = this.ctx.storage.sql
        .exec(
          `SELECT root_gen, list_version, list_hash, exp_s, list_blob, created_at_ms
           FROM mls_device_lists
           WHERE root_gen = ?
           ORDER BY list_version DESC
           LIMIT 1`,
          curRootGen,
        )
        .toArray()[0];
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        rootGen: curRootGen,
        custodyMode: Number(meta.custody_mode ?? 1),
        rootPubkey: toUint8Array(meta.root_pubkey),
        list: row
          ? {
              rootGen: Number(row.root_gen),
              listVersion: Number(row.list_version),
              listHash: toUint8Array(row.list_hash),
              expSec: Number(row.exp_s),
              listBlob: toUint8Array(row.list_blob),
              createdAtMs: Number(row.created_at_ms),
            }
          : null,
      };
    });
  }

  async getMlsRootRotations(): Promise<
    | {
        ok: true;
        accountId: number;
        rotations: Array<{
          rotationId: number;
          oldRootGen: number;
          newRootGen: number;
          oldRootPubkey: Uint8Array;
          newRootPubkey: Uint8Array;
          newCustodyMode: number;
          stmtBlob: Uint8Array;
          createdAtMs: number;
        }>;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 404, error: "not_found" };
      }
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT rotation_id, old_root_gen, new_root_gen, old_root_pubkey, new_root_pubkey,
                  new_custody_mode, stmt_blob, created_at_ms
           FROM mls_root_rotations
           ORDER BY new_root_gen ASC`,
        )
        .toArray();
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        rotations: rows.map((r) => ({
          rotationId: Number(r.rotation_id),
          oldRootGen: Number(r.old_root_gen),
          newRootGen: Number(r.new_root_gen),
          oldRootPubkey: toUint8Array(r.old_root_pubkey),
          newRootPubkey: toUint8Array(r.new_root_pubkey),
          newCustodyMode: Number(r.new_custody_mode),
          stmtBlob: toUint8Array(r.stmt_blob),
          createdAtMs: Number(r.created_at_ms),
        })),
      };
    });
  }

  async consumeRoomHandoffNonce(
    nonceB64u: string,
    expiresAtMs: number,
    nowMs: number,
  ): Promise<{ ok: true } | { ok: false; error?: string }> {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, error: "not_found" };
    if (
      typeof nonceB64u !== "string" ||
      nonceB64u.length === 0 ||
      nonceB64u.length > 128 ||
      !Number.isSafeInteger(expiresAtMs) ||
      !Number.isSafeInteger(nowMs)
    ) {
      return { ok: false, error: "invalid_handoff_nonce" };
    }
    if (expiresAtMs <= nowMs) {
      return { ok: false, error: "handoff_expired" };
    }
    const nonceHash = await sha256(new TextEncoder().encode(`mp-room-handoff-nonce-v1:${nonceB64u}`));

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, error: "account_suspended" };
      }

      this.ctx.storage.sql.exec(
        "DELETE FROM room_handoff_nonces WHERE expires_at_ms <= ?",
        nowMs,
      );
      try {
        this.ctx.storage.sql.exec(
          `INSERT INTO room_handoff_nonces (nonce_hash, expires_at_ms, consumed_at_ms)
           VALUES (?, ?, ?)`,
          nonceHash,
          expiresAtMs,
          nowMs,
        );
        return { ok: true as const };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/UNIQUE/i.test(msg)) {
          return { ok: false as const, error: "handoff_replayed" };
        }
        throw err;
      }
    });
  }

  async resolveDeviceByPubkey(
    devicePubkey: Uint8Array,
    nowMs: number,
  ): Promise<
    | {
        ok: true;
        accountId: number;
        deviceId: number;
        deviceGen: number;
        handle: string;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };
    if (devicePubkey.byteLength !== 32) {
      return { ok: false, status: 401, error: "unauthorized" };
    }

    return this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT account_id, handle, status FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      const accountId = Number(meta.account_id);
      const handle = String(meta.handle);

      const devRow = this.ctx.storage.sql
        .exec(
          `SELECT device_id, generation, cwt_expires_ms
           FROM devices
           WHERE pubkey = ? AND revoked_at_ms IS NULL
           LIMIT 1`,
          devicePubkey,
        )
        .toArray()[0];
      if (devRow) {
        if (Number(devRow.cwt_expires_ms) <= nowMs) {
          return { ok: false as const, status: 401, error: "cwt_expired" };
        }
        return {
          ok: true as const,
          accountId,
          deviceId: Number(devRow.device_id),
          deviceGen: Number(devRow.generation),
          handle,
        };
      }

      const mlsRow = this.ctx.storage.sql
        .exec(
          `SELECT b.device_id, b.device_gen, b.exp_s, d.revoked_at_ms, d.cwt_expires_ms
           FROM mls_device_bindings b
           INNER JOIN devices d ON d.device_id = b.device_id
           WHERE b.mls_sig_pubkey = ?
           LIMIT 1`,
          devicePubkey,
        )
        .toArray()[0];
      if (mlsRow) {
        if (mlsRow.revoked_at_ms !== null) {
          return { ok: false as const, status: 401, error: "device_revoked" };
        }
        if (Number(mlsRow.exp_s) * 1000 <= nowMs) {
          return { ok: false as const, status: 401, error: "binding_expired" };
        }
        if (mlsRow.cwt_expires_ms !== null && Number(mlsRow.cwt_expires_ms) <= nowMs) {
          return { ok: false as const, status: 401, error: "cwt_expired" };
        }
        return {
          ok: true as const,
          accountId,
          deviceId: Number(mlsRow.device_id),
          deviceGen: Number(mlsRow.device_gen),
          handle,
        };
      }

      return { ok: false as const, status: 401, error: "unknown_device" };
    });
  }

  /**
   * Spec v3.1 cloud-managed MLS device binding + AccountDeviceListV1 publisher
   * (`POST /v1/accounts/me/mls/cloud-bind`).
   *
   * Fails closed with `403 self_custody_required` if the account is `custody_mode = 1`.
   *
   * Stateless 2-step flow (required because `device_pop_sig` hashes `body || root_sig`):
   * - Step 1 (`devicePopSig === undefined`): signs deterministic `root_sig` with the account's
   *   unwrapped cloud Ed25519 root key and returns `step: "sign_pop"` with `body`, `root_sig`,
   *   and `pop_message = b"mp-mls-dev-pop-v1:" || SHA-256(body || root_sig)`.
   * - Step 2 (`devicePopSig` present, 64 B): recomputes identical `body` + `root_sig`, assembles
   *   the exact 236-byte `MpMlsDeviceBindingV1`, verifies it via `wasmMlsVerifyDeviceBinding`,
   *   persists to `mls_device_bindings`, builds/signs/verifies `AccountDeviceListV1` (bumping
   *   `list_version`), persists to `mls_device_lists`, and returns the 236 B binding, 276 B
   *   `MpMlsLeafCredV1`, and `AccountDeviceListV1`.
   */
  async issueCloudMlsDeviceBinding(params: {
    deviceId: number;
    mlsSigPubkey: Uint8Array;
    clientClass: number;
    agentCapable: boolean;
    iatSec?: number;
    expSec?: number;
    devicePopSig?: Uint8Array;
    nowMs: number;
  }): Promise<
    | {
        ok: true;
        step: "sign_pop";
        accountId: number;
        deviceId: number;
        deviceGen: number;
        rootGen: number;
        rootPubkey: Uint8Array;
        custodyMode: 0;
        clientClass: number;
        agentCapable: boolean;
        iatSec: number;
        expSec: number;
        bodyBytes: Uint8Array;
        rootSigBytes: Uint8Array;
        popMessageBytes: Uint8Array;
      }
    | {
        ok: true;
        step: "bound";
        accountId: number;
        deviceId: number;
        deviceGen: number;
        rootGen: number;
        rootPubkey: Uint8Array;
        custodyMode: 0;
        bindingBytes: Uint8Array;
        leafCredBytes: Uint8Array;
        deviceListBytes: Uint8Array;
        listVersion: number;
        listHash: Uint8Array;
        expSec: number;
      }
    | { ok: false; status: number; error: string }
  > {
    await this.#ensureInitialized();
    if (!this.#hasAccount) return { ok: false, status: 404, error: "not_found" };

    if (!isValidSafeId(params.deviceId)) {
      return { ok: false, status: 400, error: "invalid_device_id" };
    }
    if (
      params.mlsSigPubkey.byteLength !== 32 ||
      !wasmValidatePubkeyStrict(params.mlsSigPubkey)
    ) {
      return { ok: false, status: 400, error: "invalid_mls_sig_pubkey" };
    }
    if (params.clientClass !== 1 && params.clientClass !== 2 && params.clientClass !== 3) {
      return { ok: false, status: 400, error: "invalid_client_class" };
    }
    if (params.devicePopSig !== undefined && params.devicePopSig.byteLength !== 64) {
      return { ok: false, status: 400, error: "invalid_device_sig" };
    }

    const nowSec = Math.floor(params.nowMs / 1000);
    const maxTtlSec = params.clientClass === 3 ? 7 * 86_400 : 30 * 86_400;
    const iatSec = params.iatSec !== undefined ? params.iatSec : Math.max(0, nowSec - 5);
    const expSec = params.expSec !== undefined ? params.expSec : iatSec + maxTtlSec - 60;

    if (
      !Number.isSafeInteger(iatSec) ||
      !Number.isSafeInteger(expSec) ||
      iatSec < 0 ||
      iatSec > nowSec ||
      nowSec - iatSec > 600 ||
      expSec <= nowSec ||
      expSec <= iatSec ||
      expSec - iatSec > maxTtlSec
    ) {
      return { ok: false, status: 400, error: "invalid_binding_window" };
    }

    const snap = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec(
          `SELECT account_id, root_pubkey, status, custody_mode, root_gen, account_signing_seed_enc
           FROM account_meta WHERE id = 1`,
        )
        .toArray()[0];
      if (!meta) return { ok: false as const, status: 404, error: "not_found" };
      if (Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      if (Number(meta.custody_mode) !== 0 || meta.account_signing_seed_enc === null) {
        return { ok: false as const, status: 403, error: "self_custody_required" };
      }
      const devRow = this.ctx.storage.sql
        .exec(
          "SELECT generation, revoked_at_ms FROM devices WHERE device_id = ?",
          params.deviceId,
        )
        .toArray()[0];
      if (!devRow) {
        return { ok: false as const, status: 404, error: "device_not_found" };
      }
      if (devRow.revoked_at_ms !== null) {
        return { ok: false as const, status: 409, error: "device_revoked" };
      }
      const existingBind = this.ctx.storage.sql
        .exec(
          "SELECT device_gen FROM mls_device_bindings WHERE device_id = ?",
          params.deviceId,
        )
        .toArray()[0];
      const deviceGen = Math.max(
        1,
        Number(devRow.generation ?? 1),
        existingBind ? Number(existingBind.device_gen) : 1,
      );
      return {
        ok: true as const,
        accountId: Number(meta.account_id),
        rootPubkey: toUint8Array(meta.root_pubkey),
        rootGen: Math.max(1, Number(meta.root_gen ?? 1)),
        encSeed: toUint8Array(meta.account_signing_seed_enc),
        deviceGen,
      };
    });
    if (!snap.ok) return snap;

    let rootSeed32: Uint8Array;
    try {
      rootSeed32 = await decryptCloudSigningSeed(
        snap.encSeed,
        this.env.CLOUD_ACCOUNT_KEK,
        snap.accountId,
        isDevFallbackKekAllowed(this.env),
      );
    } catch (err) {
      if (err instanceof MissingCryptoSecretError) {
        return { ok: false, status: 503, error: "cloud_crypto_unconfigured" };
      }
      throw err;
    }

    const rootKey = await importEd25519Seed(rootSeed32);
    const bodyBytes = encodeMlsDeviceBindingBodyV1({
      accountId: snap.accountId,
      rootGen: snap.rootGen,
      deviceId: params.deviceId,
      deviceGen: snap.deviceGen,
      clientClass: params.clientClass,
      agentCapable: params.agentCapable,
      custodyMode: 0,
      iatSec,
      expSec,
      rootPubkey: snap.rootPubkey,
      mlsSigPubkey: params.mlsSigPubkey,
    });

    const bindPreimage = concatBytes(MLS_DEV_BIND_DOMAIN_SEP, bodyBytes);
    const rootSigBytes = new Uint8Array(
      await crypto.subtle.sign("Ed25519", rootKey, bindPreimage),
    );
    const popDigest = await sha256(concatBytes(bodyBytes, rootSigBytes));
    const popMessageBytes = concatBytes(MLS_DEV_POP_DOMAIN_SEP, popDigest);

    if (params.devicePopSig === undefined) {
      return {
        ok: true,
        step: "sign_pop",
        accountId: snap.accountId,
        deviceId: params.deviceId,
        deviceGen: snap.deviceGen,
        rootGen: snap.rootGen,
        rootPubkey: snap.rootPubkey,
        custodyMode: 0,
        clientClass: params.clientClass,
        agentCapable: params.agentCapable,
        iatSec,
        expSec,
        bodyBytes,
        rootSigBytes,
        popMessageBytes,
      };
    }

    const bindingBytes = concatBytes(bodyBytes, rootSigBytes, params.devicePopSig);
    if (bindingBytes.byteLength !== 236) {
      return { ok: false, status: 400, error: "invalid_device_binding" };
    }
    const verifiedBinding = wasmMlsVerifyDeviceBinding({ bindingBytes, nowSec });
    if (!verifiedBinding.ok) {
      return { ok: false, status: 400, error: `binding_${verifiedBinding.code}` };
    }
    const vb = verifiedBinding.binding;
    if (
      vb.accountId !== snap.accountId ||
      vb.deviceId !== params.deviceId ||
      vb.rootGen !== snap.rootGen ||
      vb.deviceGen !== snap.deviceGen ||
      vb.custodyMode !== 0 ||
      !bytesEqual(vb.rootPubkey, snap.rootPubkey)
    ) {
      return { ok: false, status: 409, error: "binding_state_mismatch" };
    }

    const persistRes = this.ctx.storage.transactionSync(() => {
      const meta = this.ctx.storage.sql
        .exec("SELECT status, custody_mode, root_gen, root_pubkey FROM account_meta WHERE id = 1")
        .toArray()[0];
      if (!meta || Number(meta.status) !== 0) {
        return { ok: false as const, status: 403, error: "account_suspended" };
      }
      if (Number(meta.custody_mode) !== 0) {
        return { ok: false as const, status: 403, error: "self_custody_required" };
      }
      if (
        Number(meta.root_gen ?? 1) !== snap.rootGen ||
        !bytesEqual(toUint8Array(meta.root_pubkey), snap.rootPubkey)
      ) {
        return { ok: false as const, status: 409, error: "root_gen_mismatch" };
      }
      const devRow = this.ctx.storage.sql
        .exec("SELECT revoked_at_ms FROM devices WHERE device_id = ?", params.deviceId)
        .toArray()[0];
      if (!devRow) return { ok: false as const, status: 404, error: "device_not_found" };
      if (devRow.revoked_at_ms !== null) {
        return { ok: false as const, status: 409, error: "device_revoked" };
      }

      // Prune revoked, expired, or stale-root bindings before upserting so AccountDeviceListV1 stays fresh
      this.ctx.storage.sql.exec(
        `DELETE FROM mls_device_bindings
         WHERE root_gen != ?
            OR exp_s <= ?
            OR device_id IN (SELECT device_id FROM devices WHERE revoked_at_ms IS NOT NULL)`,
        snap.rootGen,
        nowSec,
      );

      this.ctx.storage.sql.exec(
        `INSERT INTO mls_device_bindings (
           device_id, root_gen, device_gen, client_class, agent_capable,
           custody_mode, exp_s, mls_sig_pubkey, binding_blob, updated_at_ms
         ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           root_gen = excluded.root_gen,
           device_gen = excluded.device_gen,
           client_class = excluded.client_class,
           agent_capable = excluded.agent_capable,
           custody_mode = 0,
           exp_s = excluded.exp_s,
           mls_sig_pubkey = excluded.mls_sig_pubkey,
           binding_blob = excluded.binding_blob,
           updated_at_ms = excluded.updated_at_ms`,
        params.deviceId,
        snap.rootGen,
        snap.deviceGen,
        params.clientClass,
        params.agentCapable ? 1 : 0,
        expSec,
        params.mlsSigPubkey,
        bindingBytes,
        params.nowMs,
      );

      this.ctx.storage.sql.exec(
        `UPDATE devices
         SET generation = MAX(generation, ?),
             cwt_expires_ms = MAX(cwt_expires_ms, ?)
         WHERE device_id = ? AND revoked_at_ms IS NULL`,
        snap.deviceGen,
        expSec * 1000,
        params.deviceId,
      );

      // AccountDeviceListV1 caps active entries at MAX_ACTIVE_DEVICES (8); evict LRU non-self bindings if over cap.
      const overflowRows = this.ctx.storage.sql
        .exec(
          `SELECT device_id FROM mls_device_bindings
           WHERE device_id != ?
           ORDER BY updated_at_ms DESC`,
          params.deviceId,
        )
        .toArray();
      if (overflowRows.length >= MAX_ACTIVE_DEVICES) {
        for (const r of overflowRows.slice(MAX_ACTIVE_DEVICES - 1)) {
          this.ctx.storage.sql.exec(
            "DELETE FROM mls_device_bindings WHERE device_id = ?",
            Number(r.device_id),
          );
        }
      }

      const activeRows = this.ctx.storage.sql
        .exec(
          `SELECT device_id, device_gen, mls_sig_pubkey
           FROM mls_device_bindings
           WHERE root_gen = ?
           ORDER BY device_id ASC`,
          snap.rootGen,
        )
        .toArray();
      const latestVerRow = this.ctx.storage.sql
        .exec("SELECT MAX(list_version) AS mv FROM mls_device_lists")
        .toArray()[0];
      const nextListVersion =
        latestVerRow && latestVerRow.mv !== null ? Number(latestVerRow.mv) + 1 : 1;

      return {
        ok: true as const,
        entries: activeRows.map((r) => ({
          deviceId: Number(r.device_id),
          deviceGen: Number(r.device_gen),
          mlsSigPubkey: toUint8Array(r.mls_sig_pubkey),
        })),
        nextListVersion,
      };
    });
    if (!persistRes.ok) return persistRes;

    const listIatSec = Math.max(0, nowSec - 5);
    const listExpSec = listIatSec + 30 * 86_400 - 60;
    let candidateVersion = persistRes.nextListVersion;

    for (let attempt = 0; attempt < 2; attempt++) {
      const listPrefix = encodeMlsDeviceListPrefixV1({
        accountId: snap.accountId,
        rootGen: snap.rootGen,
        listVersion: candidateVersion,
        iatSec: listIatSec,
        expSec: listExpSec,
        entries: persistRes.entries,
      });
      const listRootSig = new Uint8Array(
        await crypto.subtle.sign(
          "Ed25519",
          rootKey,
          concatBytes(MLS_DEV_LIST_DOMAIN_SEP, listPrefix),
        ),
      );
      const deviceListBytes = concatBytes(listPrefix, listRootSig);
      const verifiedList = wasmMlsVerifyDeviceList({
        expectedRootPubkey: snap.rootPubkey,
        listBytes: deviceListBytes,
        nowSec,
      });
      if (!verifiedList.ok) {
        return { ok: false, status: 500, error: `device_list_${verifiedList.code}` };
      }
      const vl = verifiedList.list;

      const storeListRes = this.ctx.storage.transactionSync(() => {
        const latest = this.ctx.storage.sql
          .exec("SELECT list_version FROM mls_device_lists ORDER BY list_version DESC LIMIT 1")
          .toArray()[0];
        if (latest && Number(latest.list_version) >= vl.listVersion) {
          return { retryVersion: Number(latest.list_version) + 1 };
        }
        this.ctx.storage.sql.exec(
          `INSERT INTO mls_device_lists (root_gen, list_version, list_hash, exp_s, list_blob, created_at_ms)
           VALUES (?, ?, ?, ?, ?, ?)`,
          vl.rootGen,
          vl.listVersion,
          vl.listHash,
          vl.expSec,
          deviceListBytes,
          params.nowMs,
        );
        this.ctx.storage.sql.exec(
          `DELETE FROM mls_device_lists
           WHERE list_row_id NOT IN (
             SELECT list_row_id FROM mls_device_lists ORDER BY list_version DESC LIMIT 32
           )`,
        );
        return { retryVersion: null };
      });

      if (storeListRes.retryVersion !== null) {
        candidateVersion = storeListRes.retryVersion;
        continue;
      }

      const leafCredBytes = encodeMlsLeafCredV1(bindingBytes, vl.listVersion, vl.listHash);
      return {
        ok: true,
        step: "bound",
        accountId: snap.accountId,
        deviceId: params.deviceId,
        deviceGen: snap.deviceGen,
        rootGen: snap.rootGen,
        rootPubkey: snap.rootPubkey,
        custodyMode: 0,
        bindingBytes,
        leafCredBytes,
        deviceListBytes,
        listVersion: vl.listVersion,
        listHash: vl.listHash,
        expSec,
      };
    }

    return { ok: false, status: 409, error: "device_list_conflict" };
  }
}

const MLS_DEV_BIND_DOMAIN_SEP = new TextEncoder().encode("mp-mls-dev-bind-v1:");
const MLS_DEV_POP_DOMAIN_SEP = new TextEncoder().encode("mp-mls-dev-pop-v1:");
const MLS_DEV_LIST_DOMAIN_SEP = new TextEncoder().encode("mp-mls-dev-list-v1:");

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function writeU64Be(view: DataView, offset: number, value: number): void {
  const hi = Math.floor(value / 0x100000000);
  const lo = value >>> 0;
  view.setUint32(offset, hi, false);
  view.setUint32(offset + 4, lo, false);
}

function encodeMlsDeviceBindingBodyV1(p: {
  accountId: number;
  rootGen: number;
  deviceId: number;
  deviceGen: number;
  clientClass: number;
  agentCapable: boolean;
  custodyMode: number;
  iatSec: number;
  expSec: number;
  rootPubkey: Uint8Array;
  mlsSigPubkey: Uint8Array;
}): Uint8Array {
  const out = new Uint8Array(108);
  const view = new DataView(out.buffer);
  out[0] = 1;
  writeU64Be(view, 1, p.accountId);
  view.setUint32(9, p.rootGen, false);
  writeU64Be(view, 13, p.deviceId);
  view.setUint32(21, p.deviceGen, false);
  out[25] = p.clientClass;
  out[26] = p.agentCapable ? 1 : 0;
  out[27] = p.custodyMode;
  writeU64Be(view, 28, p.iatSec);
  writeU64Be(view, 36, p.expSec);
  out.set(p.rootPubkey, 44);
  out.set(p.mlsSigPubkey, 76);
  return out;
}

function encodeMlsDeviceListPrefixV1(p: {
  accountId: number;
  rootGen: number;
  listVersion: number;
  iatSec: number;
  expSec: number;
  entries: Array<{ deviceId: number; deviceGen: number; mlsSigPubkey: Uint8Array }>;
}): Uint8Array {
  const out = new Uint8Array(39 + p.entries.length * 44);
  const view = new DataView(out.buffer);
  out[0] = 1;
  writeU64Be(view, 1, p.accountId);
  view.setUint32(9, p.rootGen, false);
  writeU64Be(view, 13, p.listVersion);
  writeU64Be(view, 21, p.iatSec);
  writeU64Be(view, 29, p.expSec);
  view.setUint16(37, p.entries.length, false);
  let off = 39;
  for (const e of p.entries) {
    writeU64Be(view, off, e.deviceId);
    view.setUint32(off + 8, e.deviceGen, false);
    out.set(e.mlsSigPubkey, off + 12);
    off += 44;
  }
  return out;
}

function encodeMlsLeafCredV1(
  binding236: Uint8Array,
  listVersion: number,
  listHash32: Uint8Array,
): Uint8Array {
  const out = new Uint8Array(276);
  const view = new DataView(out.buffer);
  out.set(binding236, 0);
  writeU64Be(view, 236, listVersion);
  out.set(listHash32, 244);
  return out;
}

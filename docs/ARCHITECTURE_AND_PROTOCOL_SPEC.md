# `multiplayer.tech` — Control Plane & P2P Party Signaling Specification (v2.1 — Build-Ready)

**Status:** v2.1 Build-Ready Specification (incorporating Spec v1 5-model tribunal + Spec v2/Plan 4-model delta tribunal — see [papers/2026-11-23-spec-v1-tribunal-dispositions.md](../papers/2026-11-23-spec-v1-tribunal-dispositions.md) and [papers/2026-11-23-spec-v2-plan-tribunal.md](../papers/2026-11-23-spec-v2-plan-tribunal.md))  
**Date:** 2026-11-23  
**Foundation:** [BLACKBIRD.md](../BLACKBIRD.md), [papers/2026-11-23-frumentarii-synthesis.md](../papers/2026-11-23-frumentarii-synthesis.md)

---

## 1. Purpose, Boundary & Residual Risk Model

`multiplayer.tech` is the **online control plane ("Xbox Live of agents")** for Blackbird and compatible coding-agent clients.

### 1.1 Hard System Boundary
- **`multiplayer.tech` Owns (Control Plane):**
  1. Waitlist-to-invite onboarding & operator accounts (`account_id` integer PK, mutable `@handle` prop, offline/root Ed25519 key + up to 8 enrolled devices).
  2. Mutual friends & blocks social graph (privacy-preserving, non-interfering).
  3. Live multi-device online/idle presence (strictly mutual-friend-gated).
  4. Authoritative party making & unmaking (create, visibility `private`/`friends`, direct friend invites & revocable invite links, closed-party join requests with atomic slot reservations, kick + per-party ban, promote, 30s leader-disconnect grace migration, disband with terminal tombstone).
  5. Bounded, strictly parsed **P2P Endpoint Bootstrap** (`EndpointDescriptor <= 256 B` per member) — ZERO opaque signaling blobs, ZERO party-content relay path.
- **Blackbird Client Owns (P2P Data Plane):**
  - All actual party bits (party chat, `BoardBridge` causal events, diffs, code handoffs, 6-stage cognitive receipts, `CapabilityGrant`s, FlightDeck telemetry) fly **peer-to-peer** over mutually authenticated QUIC (`iroh` v1.5.0).
  - `multiplayer.tech` never sees, relays, or stores party plaintext, party ciphertext, or provider API/OAuth credentials.
  - Every operator's local Blackbird remains the sole authority over filesystem access, tool execution, spend ceilings, and local kill-switches.

### 1.2 Explicit Residual Risks (Honest Threat Model)
1. **First-contact TOFU:** Until Phase-2 Key Transparency (`draft-ietf-keytrans-protocol`), a compromised `multiplayer.tech` server could attempt to substitute keys on *unpinned* first contact. Clients MUST pin `(account_id, root_pubkey)` on first trust, display an out-of-band Safety Number / fingerprint verification prompt before sending party content to an unpinned peer, and fail closed on any key change for a pinned `account_id`.
2. **Revocation cutoff on live P2P sessions:** Once `DELETE /v1/devices/<id>` commits, the revoked device loses all control-plane access immediately and `PartyDO` broadcasts `PARTY_MEMBER_LEFT(device_revoked)`. Live P2P QUIC sessions between honest peers close when `PARTY_MEMBER_LEFT` arrives or at the local membership lease TTL (`<= 60s`), whichever comes first. Previously delivered data and colluding endpoints are outside this boundary.
3. **UDP-blocked corporate networks (P2P fallback & relay metadata disclosure):** When direct UDP hole punching fails (symmetric NAT / blocked UDP), `iroh` falls back to an E2EE blind `iroh-relay` (HTTPS/WebSocket). Clients MUST disable `iroh`'s default N0 public pkarr/DNS address publication and use an explicit operator-configured relay map (self-hosted `relay.multiplayer.tech` for production; n0's public relays are dev-only and never used in production). The relay operator observes client IPs, `EndpointId`s, timing, and ciphertext volume, never plaintext; `multiplayer.tech` API Workers and DOs never carry party data packets.

---

## 2. Standards-Only Cryptography Policy (Zero Custom Primitives, Zero Custom Protocols)

| Boundary | Standard Protocol | Audited Open-Source Libraries |
| --- | --- | --- |
| Client ↔ Control Plane Transport | **TLS 1.3 (RFC 8446)** (minimum TLS 1.3 enforced on `api.multiplayer.tech`) | Cloudflare Edge TLS / client OpenSSL 3 or `rustls` |
| Client ↔ Control Plane HTTP & WS Auth | **HTTP Message Signatures (RFC 9421)** + **Digest Fields (RFC 9530)** (`alg="ed25519"`, `tag="mp1"`) | **Sole server verifier:** synchronous Rust/WASM `mp-wasm` (`ed25519-dalek::verify_strict`), runnable directly inside `transactionSync()`. Gateway uses `crypto.subtle` only for SHA-256 body digesting. Client: `ed25519-dalek` / `mp-protocol` staticlib. |
| Multi-Device Key Delegation | **CBOR Web Token (RFC 8392)** + **Proof-of-Possession `cnf` (RFC 8747)** in **COSE_Sign1 (RFC 9052)** with **RFC 9864 `alg = Ed25519 (-19)`** | Verified synchronously in `mp-wasm` (`ciborium` strict 4-element `COSE_Sign1` + exact protected header `{1: -19}` `h'A10132'` + `ed25519-dalek::verify_strict`). Claims: `iss = lowercase_hex(sha256(root_pubkey))` (RFC 8392 text string), `cnf = { 1: COSE_Key(OKP=1, crv=Ed25519(6), x=device_pubkey[32]) }` (RFC 8747), `iat <= now + 60`, `exp - iat <= 30d`, `now < exp`. |
| Invite Admission Secrets | **256-bit CSPRNG bearer tokens** stored **only** as domain-separated SHA-256 hashes | `crypto.getRandomValues` / `getentropy`. Admission only — never used for E2EE key derivation. |
| Peer ↔ Peer Transport & Mutual Auth | **QUIC (RFC 9000) + TLS 1.3 Mutual Raw Public Keys (RFC 9001 + RFC 7250, Ed25519) + Unreliable Datagrams (RFC 9221)** | **`iroh` v1.5.0** (single v1 client P2P stack; Rust staticlib C-ABI linked into Blackbird C++23). 0-RTT disabled in v1. |
| Strict Ed25519 Consistency | **RFC 8032 strict verification** (reject small-order/torsion keys & non-canonical `R`/`S` per Chalkias et al.) | Cross-verified with Wycheproof + "Taming the many EdDSAs" vectors across `crypto.subtle`, `ed25519-dalek`, and OpenSSL 3. |

*Future work (explicitly deferred out of v1):* **RFC 9420 MLS** (async offline rooms / >12-member groups), **IETF `draft-ietf-keytrans-protocol`** (Key Transparency), and **SourceTV Spectators**.

---

## 3. Identifier & Binary Data Format Doctrine

1. **Primary Keys Are NEVER Strings ([BLACKBIRD.md](../BLACKBIRD.md) Core Tenet #6):**
   - Every table and wire entity uses an integer primary key: `account_id`, `device_id`, `party_id`, `invite_id`, `party_invite_id`, `nonce_id`, `timer_id`, `outbox_id`, `session_id`, `redemption_id`.
   - **Global IDs** (`account_id`, `device_id`, `party_id`, `invite_id`): 52-bit non-sequential random positive integers in `[1, 2^52 - 1]` (`4.5 × 10^15` space), allocated at the single unique authority with `UNIQUE` retry — 100% lossless across Rust `u64`, C++23 `uint64_t`, SQLite `INTEGER`, Cloudflare D1, and JS `Number` (`Number.isSafeInteger`).
   - **Per-DO local IDs** (`nonce_id`, `timer_id`, `outbox_id`, `party_invite_id`, `session_id`, `joined_seq`, `party_epoch`): monotonic positive integers (`INTEGER PRIMARY KEY AUTOINCREMENT` or persisted `u64 <= 2^53 - 1`).
   - **Boundary invariant:** Every Rust codec and TS ingress validator rejects any ID `< 1` or `> 2^53 - 1` (`9_007_199_254_740_991`). Note: existing `waitlist.id` in the separate `multiplayer-waitlist` D1 remains its sequential SQLite `INTEGER PRIMARY KEY`.
   - **Handles (`@handle`), device labels, and room titles are mutable indexed properties** — nothing is keyed by them and no foreign key references them.
2. **Binary Internals, JSON Strictly at External HTTP REST Boundary:**
   - Rust core (`mp-protocol`, `mp-core`), WASM ↔ TS ABI (`Uint8Array` slices only; zero `serde_wasm_bindgen`, zero JSON), WebSocket frames (`MP1` binary protocol), DO SQLite blobs, and WS hibernation attachments (`<= 128 B` binary `Uint8Array`) are strictly binary.
   - JSON is permitted **only** on the external HTTP REST API boundary (strict `application/json`, reject `Content-Encoding`, reject unknown fields, bounded body `<= 16 KiB`).

---

## 4. Infrastructure, Authority Split & Cloudflare Runtime Rules

### 4.1 Database & Service Topology (Strict Isolation)
- **`multiplayer-site` (Cloudflare Pages, existing):** Static `public/` + `functions/waitlist.js` bound **exclusively** to `multiplayer-waitlist` D1. Zero access to accounts, invites, or DOs.
- **`multiplayer-api` (Cloudflare Worker on `api.multiplayer.tech`):**
  - Bound to dedicated **`multiplayer-control` D1** (primary-only — D1 read replication / Sessions **explicitly disabled** on all auth, invite, handle, and directory queries!) + **`AccountDO`** + **`PartyDO`**.
  - Offline admin script `./scripts/invites` bridges `waitlist.id` from `multiplayer-waitlist` to `account_invites` in `multiplayer-control` via Cloudflare API (never passing invite secrets on argv — prints once to stdout / reads from stdin).

### 4.2 Single Authority Per Invariant (Zero Dual-Authority Races)
| Fact / Invariant | Sole Authoritative Writer | Projections / Caches |
| --- | --- | --- |
| Account invite redemption & `handle_norm` uniqueness | `multiplayer-control` D1 (single atomic `batch()`) | None |
| `party_id` creation & existence gate | `multiplayer-control` D1 `party_directory` (written before `PartyDO.init`) | `PartyDO` tombstone |
| Account `root_pubkey`, active/revoked `devices`, device CWTs, `nonce_replay`, `active_party_memberships`, `friend_edges` (blocker's half), `presence_subscribers`, rate buckets | **`AccountDO(account_id)` SQLite** | D1 `accounts_index` (handle → `account_id`, `root_pubkey` only) |
| Party roster, `party_epoch`, join requests, slot reservations, `party_bans`, `party_invites`, `EndpointDescriptor`s, party rate buckets, terminal tombstone | **`PartyDO(party_id)` SQLite** | D1 `party_directory.state` (updated on disband via outbox) |

### 4.3 Hybrid Runtime: Pure Sans-IO Rust WASM Core + Thin TypeScript DO Shell
- **`crates/mp-protocol`:** Binary `MP1` codec, strict RFC 9421 signature-base builder/parser, CWT/COSE_Sign1 (`Ed25519 = -19`) verifier, typed `EndpointDescriptor` validator, strong integer ID newtypes. Zero `unsafe`, zero JSON internals, `#![deny(clippy::panic, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`.
- **`crates/mp-core`:** Pure Sans-IO deterministic state machines `(State, Event, NowMs) -> Vec<Effect>` for `PartyEngine`, `PresenceEngine`, `SocialEngine`, `TimerMux`, and `TokenBucket`. Drives native Tier 4–7 verification: Deterministic Simulation Testing (DST), `proptest`, `cargo-fuzz`, and fleet `cargo-mutants`.
- **`crates/mp-wasm`:** Stateless `wasm32-unknown-unknown` binary ABI (`panic=abort`, linear-memory `Uint8Array` in → packed binary effects out). Holds **zero** mutable state across calls.
- **`server/` (Thin TS Cloudflare Worker + `AccountDO` + `PartyDO`):**
  1. **Zero outgoing WebSockets from DOs:** All cross-DO calls use stateless `extends DurableObject` Workers RPC so idle DOs hibernate to **$0**.
  2. **Transactional atomicity & no cross-`await` races:** Every SQLite mutation runs inside `ctx.storage.transactionSync()`. Never hold state across an `await` (RPC/D1); after any `await`, re-read and CAS-check `party_epoch` / `device_generation` inside a fresh `transactionSync()`.
  3. **Safe initialization gate:** Every entry point (`fetch`, `webSocketMessage`, `webSocketClose`, `webSocketError`, `alarm`, every RPC method) awaits `#ensureInitialized()`. Exceptions inside `ctx.blockConcurrencyWhile()` are caught, init state reset, and re-thrown **outside** so the DO input gate never wedges.
  4. **WASM trap & size protection:** TS host validates `msg instanceof ArrayBuffer` and `msg.byteLength <= 8192` **before** copying into WASM. Any `WebAssembly.RuntimeError` aborts `transactionSync` (rolling back SQLite), discards the poisoned `WebAssembly.Instance`, and re-instantiates cleanly from the cached `WebAssembly.Module`.
  5. **WebSocket Hibernation safeguards (`partyserver` patterns):**
     - `webSocketClose` always reciprocates valid close codes inside `finally`, **skipping** reserved codes `1005`, `1006`, `1015`.
     - `webSocketError` suppresses benign teardown errors on `CLOSING`/`CLOSED` sockets (`error.retryable` or `Network connection lost` / `WebSocket peer disconnected`).
     - Broadcasts filter `ws.readyState === WebSocket.READY_STATE_OPEN` and wrap each `ws.send()` in `try/catch` (closing dead sockets with `1011`).
     - Static text heartbeat via `ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("MP1:PING", "MP1:PONG"))` — **0 DO wakeups**; all other text frames closed with `1002`.
     - Compact binary attachment (`<= 128 B` `Uint8Array`) cached in per-wake `WeakMap<WebSocket, ConnMeta>`; **authoritative membership/revocation checks ALWAYS read SQLite**, never trusting the WeakMap alone.
     - Socket tags: `d:<device_id>` (max 2 tags used out of 10), verifying attachment `device_id` on lookup.
  6. **Single-Alarm Persisted Deadline Multiplexer:** Both `AccountDO` and `PartyDO` store all deadlines in SQLite `timers(timer_id, due_ms, kind, target_id)` and call `recomputeNextAlarm()` at the end of every `transactionSync` to arm `ctx.storage.setAlarm(MIN(due_ms))`.
  7. **Safe retries:** Gateway retries transient DO RPC/fetch with jittered backoff **only** when `error.retryable === true && error.overloaded !== true`, and mutating REST endpoints require an `Idempotency-Key` header (stored with scoped result in owning DO/D1) so lost responses never double-execute.

---

## 5. Schemas (Integer PKs Only)

### 5.1 `multiplayer-control` D1 (`db/control/0001_init.sql`)
```sql
CREATE TABLE account_invites (
  invite_id         INTEGER PRIMARY KEY,         -- 52-bit random positive int
  issuer_account_id INTEGER,                     -- NULL = operator mint
  waitlist_id       INTEGER,                     -- integer ref into multiplayer-waitlist (separate DB)
  secret_hash       BLOB NOT NULL UNIQUE,        -- SHA-256("mpinv1:" || raw_32B_secret)
  max_uses          INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND max_uses <= 100),
  use_count         INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
  expires_at_ms     INTEGER NOT NULL,
  revoked_at_ms     INTEGER,
  created_at_ms     INTEGER NOT NULL
);

CREATE TABLE accounts_index (
  account_id        INTEGER PRIMARY KEY,         -- 52-bit random positive int
  handle            TEXT NOT NULL,
  handle_norm       TEXT NOT NULL UNIQUE CHECK (
                      length(handle_norm) BETWEEN 3 AND 32
                      AND handle_norm GLOB '[a-z0-9]*'
                    ),
  root_pubkey       BLOB NOT NULL UNIQUE CHECK (length(root_pubkey) = 32),
  status            INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)), -- 0=active, 1=suspended
  created_at_ms     INTEGER NOT NULL,
  updated_at_ms     INTEGER NOT NULL
);

-- Atomic redemption receipt: enforces 1-to-1 invite burn <-> account creation inside D1 batch().
CREATE TABLE account_invite_redemptions (
  redemption_id     INTEGER PRIMARY KEY AUTOINCREMENT,
  invite_id         INTEGER NOT NULL REFERENCES account_invites(invite_id),
  account_id        INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
  idempotency_hash  BLOB NOT NULL UNIQUE,        -- SHA-256(idempotency_key)
  redeemed_at_ms    INTEGER NOT NULL
);

-- 30-day cooldown on released handles + reserved handle denylist (account_id = 0).
CREATE TABLE handle_holds (
  hold_id           INTEGER PRIMARY KEY AUTOINCREMENT,
  handle_norm       TEXT NOT NULL UNIQUE,
  former_account_id INTEGER NOT NULL,            -- 0 = permanently reserved system handle
  expires_at_ms     INTEGER NOT NULL             -- 0 = permanent
);

-- Existence gate preventing random party_id probes from instantiating empty PartyDOs.
CREATE TABLE party_directory (
  party_id          INTEGER PRIMARY KEY,         -- 52-bit random positive int
  leader_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
  state             INTEGER NOT NULL CHECK (state IN (0, 1)), -- 0=active, 1=disbanded
  created_at_ms     INTEGER NOT NULL,
  disbanded_at_ms   INTEGER
);
CREATE INDEX idx_party_dir_leader ON party_directory(leader_account_id, state);
```

### 5.2 `AccountDO` Embedded SQLite (Authoritative Per `account_id`)
```sql
CREATE TABLE account_meta (
  id                INTEGER PRIMARY KEY CHECK (id = 1),
  account_id        INTEGER NOT NULL,
  root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
  handle            TEXT NOT NULL,
  status            INTEGER NOT NULL DEFAULT 0,
  social_epoch      INTEGER NOT NULL DEFAULT 1,  -- bumped on every friend/block change
  created_at_ms     INTEGER NOT NULL
);

-- Authoritative devices (max 8 active per account).
CREATE TABLE devices (
  device_id         INTEGER PRIMARY KEY,         -- 52-bit random positive int
  pubkey            BLOB NOT NULL UNIQUE CHECK (length(pubkey) = 32),
  label             TEXT NOT NULL DEFAULT '',
  cwt_bytes         BLOB NOT NULL,               -- RFC 8392/8747 COSE_Sign1 (Ed25519 = -19) signed by root_pubkey
  cwt_expires_ms    INTEGER NOT NULL,
  generation        INTEGER NOT NULL DEFAULT 1,
  created_at_ms     INTEGER NOT NULL,
  revoked_at_ms     INTEGER
);

-- Linearizable RFC 9421 replay protection (integer PK, capped at 4096 rows).
CREATE TABLE nonce_replay (
  nonce_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  nonce_hash        BLOB NOT NULL UNIQUE,        -- SHA-256(key_tag || nonce_bytes)
  expires_at_ms     INTEGER NOT NULL
);
CREATE INDEX idx_nonce_exp ON nonce_replay(expires_at_ms);

-- Server-authored active party memberships (written ONLY via PartyDO RPC, never client).
CREATE TABLE active_party_memberships (
  membership_id     INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id         INTEGER NOT NULL,
  party_id          INTEGER NOT NULL,
  party_epoch       INTEGER NOT NULL,
  visibility        INTEGER NOT NULL,
  joined_at_ms      INTEGER NOT NULL,
  UNIQUE (device_id, party_id)
);

-- Authoritative directed edges owned by this account.
-- state: 0=friend, 1=invite_sent, 2=invite_received, 3=blocked
CREATE TABLE social_edges (
  peer_account_id   INTEGER PRIMARY KEY,
  state             INTEGER NOT NULL CHECK (state IN (0, 1, 2, 3)),
  updated_at_ms     INTEGER NOT NULL
);

-- Active presence followers (revalidated against social_edges.state == 0 on EVERY emit!).
CREATE TABLE presence_subscribers (
  subscriber_account_id INTEGER PRIMARY KEY,
  social_epoch          INTEGER NOT NULL,
  granted_at_ms         INTEGER NOT NULL
);

-- Active device control WS sessions (for multi-device online aggregation).
CREATE TABLE device_sessions (
  device_id         INTEGER PRIMARY KEY,
  session_id        INTEGER NOT NULL,
  visibility        INTEGER NOT NULL CHECK (visibility IN (0, 1, 2, 3)), -- 0=invisible, 1=online, 2=idle, 3=busy
  share_party       INTEGER NOT NULL DEFAULT 1 CHECK (share_party IN (0, 1)),
  connected_at_ms   INTEGER NOT NULL,
  last_pong_ms      INTEGER NOT NULL
);

-- Bounded direct party-invite inbox (max 64 pending).
CREATE TABLE pending_party_invites (
  party_invite_id   INTEGER PRIMARY KEY,
  party_id          INTEGER NOT NULL,
  from_account_id   INTEGER NOT NULL,
  expires_at_ms     INTEGER NOT NULL,
  created_at_ms     INTEGER NOT NULL
);

-- Persisted per-device rate-limit token buckets (survive hibernation).
CREATE TABLE rate_buckets (
  bucket_id         INTEGER PRIMARY KEY,         -- device_id (0 = global account bucket)
  tokens_milli      INTEGER NOT NULL,
  last_refill_ms    INTEGER NOT NULL
);

-- Scoped idempotency cache for retried mutations (pruned via timers).
CREATE TABLE idempotency_cache (
  op_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  key_hash          BLOB NOT NULL UNIQUE,
  status_code       INTEGER NOT NULL,
  response_blob     BLOB NOT NULL,
  expires_at_ms     INTEGER NOT NULL
);

-- Durable cross-DO outbox (revocation evictions, block subscriber purges, friend edge sync).
CREATE TABLE outbox (
  outbox_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind              INTEGER NOT NULL,
  target_id         INTEGER NOT NULL,
  payload_blob      BLOB NOT NULL,
  attempts          INTEGER NOT NULL DEFAULT 0,
  next_retry_ms     INTEGER NOT NULL
);

-- Multiplexed single-alarm deadline table.
CREATE TABLE timers (
  timer_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  due_ms            INTEGER NOT NULL,
  kind              INTEGER NOT NULL,
  target_id         INTEGER NOT NULL
);
CREATE INDEX idx_timers_due ON timers(due_ms);
```

### 5.3 `PartyDO` Embedded SQLite (Authoritative Per `party_id`)
```sql
-- Terminal tombstone invariant: state=1 (DISBANDED) is absorbing and NEVER deleted.
CREATE TABLE party_meta (
  id                      INTEGER PRIMARY KEY CHECK (id = 1),
  party_id                INTEGER NOT NULL,
  party_epoch             INTEGER NOT NULL,      -- strictly monotonic; persisted floor
  leader_account_id       INTEGER NOT NULL,
  leader_device_id        INTEGER NOT NULL,
  visibility              INTEGER NOT NULL CHECK (visibility IN (0, 1)), -- 0=private, 1=friends
  join_mode               INTEGER NOT NULL CHECK (join_mode IN (0, 1)),  -- 0=invite_only, 1=approval_required
  relay_policy            INTEGER NOT NULL CHECK (relay_policy IN (0, 1, 2)), -- 0=allow_relays, 1=force_relays, 2=no_relays (IMMUTABLE)
  max_members             INTEGER NOT NULL CHECK (max_members BETWEEN 2 AND 12),
  state                   INTEGER NOT NULL CHECK (state IN (0, 1)), -- 0=active, 1=disbanded (absorbing)
  created_at_ms           INTEGER NOT NULL,
  empty_since_ms          INTEGER,
  leader_suspect_since_ms INTEGER
);

-- device_id PK (NO UNIQUE on account_id so one operator can join from multiple machines:
-- e.g. laptop + workstation + build-box under one @handle, bounded <= 8 devices/account, <= 12 total).
CREATE TABLE party_members (
  device_id         INTEGER PRIMARY KEY,
  account_id        INTEGER NOT NULL,
  root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
  device_pubkey     BLOB NOT NULL CHECK (length(device_pubkey) = 32),
  device_cwt        BLOB NOT NULL,               -- <= 256 B RFC 8392/8747 CWT for 0-RTT peer verification
  endpoint_blob     BLOB NOT NULL,               -- strictly parsed EndpointDescriptor (<= 256 B)
  joined_seq        INTEGER NOT NULL UNIQUE,
  connected         INTEGER NOT NULL CHECK (connected IN (0, 1)),
  connect_deadline_ms INTEGER,                   -- 20s window after POST /join before WS attach
  disconnected_at_ms  INTEGER,
  last_pong_ms        INTEGER NOT NULL
);
CREATE INDEX idx_party_members_acct ON party_members(account_id);

-- Bounded pending join requests (max 32).
CREATE TABLE party_join_requests (
  request_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id        INTEGER NOT NULL UNIQUE,
  device_id         INTEGER NOT NULL,
  root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
  device_pubkey     BLOB NOT NULL CHECK (length(device_pubkey) = 32),
  device_cwt        BLOB NOT NULL,
  requested_at_ms   INTEGER NOT NULL,
  reserved_until_ms INTEGER                      -- set on leader approve; 30s atomic slot reservation
);

-- Per-party ban list (blocks kicked accounts from rejoining).
CREATE TABLE party_bans (
  account_id        INTEGER PRIMARY KEY,
  banned_at_ms      INTEGER NOT NULL
);

-- Revocable party invites (max 32 active per party; direct friend OR hashed link).
CREATE TABLE party_invites (
  party_invite_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  secret_hash       BLOB UNIQUE,                 -- SHA-256("mppi1:" || party_id_le64 || raw_32B_secret)
  target_account_id INTEGER,
  max_uses          INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND max_uses <= 12),
  use_count         INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
  expires_at_ms     INTEGER NOT NULL,
  revoked_at_ms     INTEGER,
  created_at_ms     INTEGER NOT NULL,
  CHECK ((secret_hash IS NOT NULL) != (target_account_id IS NOT NULL))
);

CREATE TABLE rate_buckets (
  bucket_id         INTEGER PRIMARY KEY,
  tokens_milli      INTEGER NOT NULL,
  last_refill_ms    INTEGER NOT NULL
);

CREATE TABLE idempotency_cache (
  op_id             INTEGER PRIMARY KEY AUTOINCREMENT,
  key_hash          BLOB NOT NULL UNIQUE,
  status_code       INTEGER NOT NULL,
  response_blob     BLOB NOT NULL,
  expires_at_ms     INTEGER NOT NULL
);

CREATE TABLE outbox (
  outbox_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind              INTEGER NOT NULL,
  target_id         INTEGER NOT NULL,
  payload_blob      BLOB NOT NULL,
  attempts          INTEGER NOT NULL DEFAULT 0,
  next_retry_ms     INTEGER NOT NULL
);

CREATE TABLE timers (
  timer_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  due_ms            INTEGER NOT NULL,
  kind              INTEGER NOT NULL,
  target_id         INTEGER NOT NULL
);
CREATE INDEX idx_party_timers_due ON timers(due_ms);
```

---

## 6. Authentication, Registration & Revocation Semantics

### 6.1 Strict RFC 9421 + RFC 9530 Profile (`tag="mp1"`)
- Exactly ONE signature label `mp1`, `alg="ed25519"`, `tag="mp1"`.
- **Covered components:**
  - Body methods (`POST`, `PUT`, `PATCH`, `DELETE`): `("@method" "@authority" "@path" "@query" "content-type" "content-digest")` (even if body is empty; reject `Content-Encoding` header).
  - Bodyless `GET` (including WS upgrades): `("@method" "@authority" "@path" "@query")` (reject non-empty body on `GET`; forbid query strings on all endpoints except `/v1/accounts/resolve`).
- **Path & authority normalization:** Pin `@authority` strictly to `api.multiplayer.tech` (or configured staging host); reject duplicate `Host`, dot-segments (`.`/`..`), `//`, or percent-encoded slashes (`%2f`/`%5c`); construct `@path` and `@query` from the exact same parsed `URL` object that drives routing.
- **WebSocket Upgrades:** Native clients pin HTTP/1.1 ALPN for `/v1/ws` and `/v1/parties/<id>/ws`. Drop `sec-websocket-key` from covered components (RFC 9421 `nonce` guarantees uniqueness and avoids proxy translation mismatch). If `Sec-Fetch-Site` header is present (browser), reject unless `none`; native clients omit `Origin` and `Sec-Fetch-Site` and are permitted.
- **Strict time & replay rules:**
  - Require: `created < expires`, `(expires - created) <= 120`, `created <= now_s + 60`, AND **`now_s <= expires`**.
  - On time rejection, return `401 {"error":"clock_skew","server_now_ms":<u64>}` so drifted clients self-heal.
  - Nonce length: `22..64` base64url chars (`>= 128` bits entropy).
  - **Key routing (`keyid`):**
    - Normal device calls: `keyid = "<account_id>.<device_id>"`.
    - Root-only calls (`POST /v1/devices`, `DELETE /v1/devices/<id>`, `PATCH /v1/accounts/me/handle`): `keyid = "<account_id>.root"`.
    - Registration (`POST /v1/accounts/register`): `keyid = "reg.<hex(sha256(root_pubkey)[..16])>"`.
  - **Verification order (fail-closed, zero pre-burn, zero empty-DO spin-up):**
    1. Gateway checks ingress size (`<= 16 KiB`), Edge IP rate limit, URL hygiene, `Signature-Input` grammar, time bounds, `Content-Digest` against raw body bytes, AND primary-only `SELECT 1 FROM accounts_index WHERE account_id = ?` (positive-only cache) BEFORE touching any `AccountDO` stub.
    2. Gateway routes to `AccountDO(account_id).authenticateRequest(...)` RPC passing raw signature base, 64B signature, `keyid`, `nonce`, and `retain_until_ms = Math.max(expires, created + 60) * 1000 + 5000`. Uninitialized `AccountDO`s return `not_found` with zero storage writes.
    3. Inside `AccountDO` `transactionSync`: verify account active (`status == 0`), device active (`revoked_at_ms IS NULL`) & CWT unexpired (or `root_pubkey` for `.root` calls), verify Ed25519 signature synchronously via `mp-wasm` (`verify_strict`), **only then** check per-device rate bucket & `INSERT INTO nonce_replay` (rejecting duplicates with `401 replay`; `.root` uses an isolated 256-row nonce quota separate from the 4,096 device nonce cap!). First verified device-signed request flips `devices.pop_verified = 1`.
    4. `root` revocation lane (`DELETE /v1/devices/<id>`) bypasses per-device rate limits AND uses the isolated `.root` nonce quota so a compromised device can never starve its own revocation!

### 6.2 Atomic Waitlist-to-Account Registration (`POST /v1/accounts/register`)
1. Client sends `POST /v1/accounts/register` with `Idempotency-Key`, body `{ invite_secret, handle, root_pubkey_b64, device_pubkey_b64, device_label, device_cwt_b64 }`, RFC 9421 signed by `root_pubkey` (strictly 1 label `mp1`).
2. **Cheap-checks-first & kill-after-commit resume:**
   - Edge IP rate limit → validate JSON schema, handle regex, strict Ed25519 key validity (`mp-wasm`), RFC 9421 signature (`root_pubkey`), and RFC 8392/8747 `device_cwt` (`COSE_Sign1`, `alg = Ed25519 (-19)`, `iss == lowercase_hex(sha256(root_pubkey))`, `cnf == device_pubkey`, `iat <= now + 60`, `exp - iat <= 30d`, `now < exp`).
   - Check `SELECT * FROM account_invite_redemptions WHERE idempotency_hash = ?` (verifying `root_pubkey` match!): on hit, safely resume idempotent `AccountDO.initAccount(...)` and return the original `(account_id, device_id, handle)` without touching invites!
   - Otherwise run read-only `SELECT invite_id FROM account_invites WHERE secret_hash = ? AND revoked_at_ms IS NULL AND expires_at_ms > ? AND use_count < max_uses` + reserved/held handle check.
   - Execute **one atomic `multiplayer-control` D1 `batch()`** (with `PRAGMA foreign_keys = ON` verified in Phase A0):
     1. `UPDATE account_invites SET use_count = use_count + 1 WHERE invite_id = ?` (table `CHECK (use_count <= max_uses)` aborts the entire batch on exhaustion!).
     2. `INSERT INTO accounts_index (...) SELECT ... FROM account_invites WHERE invite_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?` (if revoked or expired between pre-check and batch, inserts 0 rows!).
     3. `INSERT INTO account_invite_redemptions (invite_id, account_id, idempotency_hash, device_id, device_pubkey, device_cwt, handle, redeemed_at_ms) VALUES (...)` (`FOREIGN KEY (account_id) REFERENCES accounts_index(account_id)` aborts the entire batch if step 2 inserted 0 rows — **zero burned invites and zero over-redemptions!**).
   - Call idempotent `AccountDO(account_id).initAccount(root_pubkey, handle, device_id, device_pubkey, device_cwt)` RPC.

### 6.3 Authoritative Device Enrollment, CWT Renewal & Revocation
- **Enroll (`POST /v1/devices`, `.root` keyid ONLY, max 8 active devices):**
  - Verifies RFC 9421 by `root_pubkey` + `device_cwt` (`<= 256 B`, RFC 8392/8747 `COSE_Sign1`, `Ed25519 = -19`, `exp - iat <= 30d`).
  - Allocates 52-bit `device_id` inside `AccountDO` `transactionSync`, inserts with `pop_verified = 0` (excluded from party joins & `GET /v1/accounts/<id>` until the device's first device-signed RFC 9421 request verifies!).
- **Renew CWT (`PUT /v1/devices/<device_id>/cwt`, `.root` keyid ONLY):**
  - Verifies new `device_cwt` has identical `cnf == devices.pubkey` and valid `exp - iat <= 30d`; updates `devices.cwt_bytes` & `cwt_expires_ms` and fans out `0x0204 PARTY_MEMBER_UPDATED` to active parties.
- **Revoke (`DELETE /v1/devices/<device_id>`, `.root` keyid ONLY, priority unthrottled lane):**
  - Inside `AccountDO` `transactionSync`: sets `devices.revoked_at_ms = now`, bumps `devices.generation`, closes any open `AccountDO` WS tagged `d:<device_id>` with code `4401`, removes from `device_sessions`, and enqueues an **Outbox** eviction entry for every `party_id` in `active_party_memberships` for that `device_id`.
  - Synchronously attempts all `PartyDO.evictRevokedDevice(device_id, generation)` RPCs before returning `200` (with durable Alarm-driven exponential backoff retries for any transient failure; `PartyDO` also revalidates active devices every `60s`!).
  - Response returns `{ revoked: true, evicted_parties: [...], pending_retries: N }`.

---

## 7. Control-Plane Binary WebSocket Protocol (`MP1`)

### 7.1 Subprotocol & 16-Byte Fixed Header (Little-Endian)
- Negotiate via `Sec-WebSocket-Protocol: mp1`.
- **Hard frame limit:** `MAX_MP1_FRAME_BYTES = 8192` — checked in TS **before** copying `ArrayBuffer` into WASM.
- **Heartbeat (0 DO wakeups):** `ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("MP1:PING", "MP1:PONG"))`. Client sends text `"MP1:PING"` every 20s; DO Alarm sweeps `getWebSocketAutoResponseTimestamp(ws)` every 30s and closes any socket silent `> 45s` (catching half-open laptop-lid sockets!). Any other text frame immediately closes with `1002`.
- **Binary Header (16 bytes):**
  - `version: u8` (`1`), `flags: u8` (MUST be `0`), `opcode: u16`, `reserved: u32` (MUST be `0`), `seq: u32` (client correlation ID echoed in `ERROR.ref_seq`), `payload_len: u32` (MUST equal exact remaining bytes; no trailing bytes!).
  - Any ID field `u64` outside `1 .. (2^53 - 1)` is rejected with `1002`.

### 7.2 `EndpointDescriptor` (Strictly Parsed, Zero Opaque Blobs, `<= 256 B` Exact Grammar Max)
Replaces v1's opaque 4 KiB signaling channel completely:
```text
EndpointDescriptor (binary, exact max = 1 + 2 + 100 + 1 + 8*19 = 256 bytes):
  transport_kind : u8       // 1 = iroh_quic (v1 launch), 2 = direct_quic (LAN/Tailscale)
  relay_url_len  : u16      // 0..100 bytes (must parse as https://<host>[:port], no query/userinfo/fragment)
  relay_url      : [u8; relay_url_len]
  direct_count   : u8       // 0..8 (MUST be 0 when party.relay_policy == force_relays!)
  direct_addrs   : [DirectAddr; direct_count]
    where DirectAddr = addr_family(u8: 4=IPv4, 6=IPv6) || ip_bytes(4 or 16) || port(u16 LE)
```
- **Server-enforced `force_relays` invariant:** When `party_meta.relay_policy == force_relays`, `party_meta.relay_url` is pinned immutably at party creation; `PartyDO` **rejects** any `EndpointDescriptor` with `direct_count > 0` OR a mismatched `relay_url`.
- **Zero covert data channel:** Only validated `https://` relay origin + typed binary IPv4/IPv6+port tuples cross `PartyDO`.

### 7.3 Opcodes (Tight v1 Set — Zero Dead Code)
- **Common (`AccountDO` & `PartyDO`):**
  - `0x0001` `HELLO_ACK` (server → client: `session_id: u64`, `server_now_ms: u64`, `ping_interval_ms: u32`)
  - `0x0002` `ERROR` (server → client: `ref_seq: u32`, `code: u16`, `retry_after_ms: u32`)
- **Account Control Socket (`GET /v1/ws` → `AccountDO`):**
  - `0x0101` `PRESENCE_SET` (client → server: `visibility: u8 [0=invisible, 1=online, 2=idle, 3=busy]`, `share_party: u8 [0|1]`) — **no `active_party_id`, no `activity_tag`!**
  - `0x0102` `PRESENCE_SNAPSHOT` (server → client: online mutual friends `[(account_id, status, joinable_party_id_or_0, updated_ms)]`; mutual friends capped at `256`, so snapshot is strictly `<= 6,500 B < 8,192 B`!)
  - `0x0103` `PRESENCE_DELTA` (server → client: single friend update, strictly revalidated against `social_edges.state == 0` at emit time!)
  - `0x0104` `SOCIAL_EVENT` (server → client: `event_kind: u8 [1=friend_request, 2=friend_accepted, 3=unfriended]`, `peer_account_id: u64`)
  - `0x0105` `PARTY_INVITE_NOTIFY` (server → client: `party_invite_id: u64`, `party_id: u64`, `from_account_id: u64`, `expires_at_ms: u64`)
- **Party Lifecycle & P2P Bootstrap Socket (`GET /v1/parties/<id>/ws` → `PartyDO`):**
  - `0x0201` `PARTY_SNAPSHOT` (server → client on attach/resync, **roster-only**: `party_id`, `party_epoch`, `leader_account_id`, `leader_device_id`, `visibility`, `join_mode`, `relay_policy`, `max_members`, `pinned_relay_url[<=100B]`, `members[<=12]` each `<= 605 B` carrying `(device_id, account_id, root_pubkey[32], device_pubkey[32], device_cwt[<=256B], endpoint_blob[<=256B], joined_seq, connected)`). Worst-case encoded frame size: `16 + 148 + 12 * 605 = 7,424 B < 8,192 B` guaranteed! Pending join requests are delivered separately via `0x0207` events and paginated REST `GET /v1/parties/<id>/requests?cursor=<id>`.
  - `0x0202` `PARTY_MEMBER_JOINED` (`party_epoch`, member record with `device_cwt` + `endpoint_blob`)
  - `0x0203` `PARTY_ENDPOINT_UPDATE` (client → server: new `EndpointDescriptor`, persisted & rate-limited to `2/min` + burst `4` on roaming; server → party: `0x0204 PARTY_MEMBER_UPDATED { party_epoch, device_id, connected, device_cwt[<=256B], endpoint_blob[<=256B] }`)
  - `0x0205` `PARTY_MEMBER_LEFT` (`party_epoch`, `device_id`, `account_id`, `reason: u8 [0=left, 1=kicked, 2=disconnected_timeout, 3=device_revoked, 4=connect_timeout]`)
  - `0x0206` `PARTY_LEADER_CHANGED` (`party_epoch`, `new_leader_account_id`, `new_leader_device_id`, `reason: u8 [0=promoted, 1=auto_migrated]`)
  - `0x0207` `PARTY_JOIN_REQUEST_EVENT` (leader only: `request_id`, `account_id`, `device_id`, `root_pubkey[32]`, `device_pubkey[32]`)
  - `0x0208` `PARTY_DISBANDED` (`party_epoch`, `reason: u8 [0=leader_disbanded, 1=empty_timeout]`)

---

## 8. REST API Surface (`https://api.multiplayer.tech/v1/...`)

All mutating endpoints accept `Idempotency-Key` (`16..64` chars) cached with scoped result for 10 minutes. All party mutations require `expected_party_epoch`.

- `GET /v1/health` — liveness + `server_now_ms`.
- **Accounts & Devices:**
  - `POST /v1/accounts/register` — atomic invite redemption + account/initial-device creation.
  - `GET /v1/accounts/me` — own account + devices + active party IDs.
  - `GET /v1/accounts/<account_id>` — returns `(account_id, handle, root_pubkey)` (plus active device CWTs **only** if caller is self, mutual friend, or active co-party member!).
  - `GET /v1/accounts/resolve?handle=<h>` — returns `(account_id, handle, root_pubkey)` ONLY (zero device lists, zero presence; strictly rate-limited; `@query` signed!).
  - `PATCH /v1/accounts/me/handle` (`.root` keyid) — rename handle (7-day cooldown, 30-day hold on old handle, reserved denylist).
  - `POST /v1/devices` (`.root` keyid) — enroll device (`<= 8` active) with root-signed RFC 8392/8747 CWT.
  - `DELETE /v1/devices/<device_id>` (`.root` keyid, unthrottled priority lane) — revoke device + synchronous/outbox party eviction.
- **Friends & Blocks (Strict Privacy Noninterference):**
  - `GET /v1/friends` — returns own `social_edges` (`state 0, 1, 2, 3`). Blocked sender continues seeing `invite_sent` (indistinguishable from ignored request).
  - `POST /v1/friends/requests` — send/accept friend request by `target_account_id` (silent indistinguishable `202` if blocked by target; mutual accept upgrades both to `0`).
  - `DELETE /v1/friends/<target_account_id>` — unfriend / cancel / reject / unblock (preserves target's `state=3` block if present; immediately evicts presence subscribers via outbox).
  - `POST /v1/friends/<target_account_id>/block` — commits `state=3` in blocker's `AccountDO` FIRST, purges `presence_subscribers` synchronously in the same transaction, then syncs reverse-edge removal via durable outbox.
- **Parties (Making & Unmaking — Uniform `404` for Missing/Private/Blocked/Unauthorized):**
  - `POST /v1/parties` — create party (`visibility`, `join_mode`, `relay_policy` immutable, `max_members 2..12`, initial `endpoint_blob`), max 3 active parties led per account; inserts `party_directory` row BEFORE initializing `PartyDO`.
  - `GET /v1/parties/<party_id>` — party summary (members, invite-holders, or mutual friends of leader if `visibility == friends` and not banned/blocked; else `404`).
  - `POST /v1/parties/<party_id>/invites` — leader mints direct friend invite (checked against blocks!) OR revocable shareable link `mppi1_<party_id>_<b64url_32B_secret>` (max 32 active invites per party).
  - `DELETE /v1/parties/<party_id>/invites/<party_invite_id>` — leader revokes by integer ID.
  - `POST /v1/parties/<party_id>/join` — join via invite secret, direct invite, or friends-visibility (`join_mode == approval_required` enqueues bounded join request `<= 32`; else admits with `20s` connect deadline and registers membership with `AccountDO`!). Rejects banned accounts and accounts already in `>= 2` parties.
  - `POST /v1/parties/<party_id>/requests/<request_id>/approve` — leader approves pinning `(expected_party_epoch, account_id, device_id, device_pubkey_sha256)` with atomic 30s slot reservation (`members + reservations <= max_members`).
  - `POST /v1/parties/<party_id>/requests/<request_id>/reject` — leader rejects join request.
  - `POST /v1/parties/<party_id>/kick` — leader kicks & bans `account_id` (`expected_party_epoch`; blocks self-kick; closes WS `4403`, notifies `AccountDO`, bumps `party_epoch`).
  - `POST /v1/parties/<party_id>/promote` — leader transfers leadership to connected `device_id` (`expected_party_epoch`).
  - `POST /v1/parties/<party_id>/leave` — committed immediate departure (auto-migrates leader to smallest `joined_seq` connected member or starts empty timer).
  - `POST /v1/parties/<party_id>/disband` — leader permanently disbands party (`expected_party_epoch`, writes absorbing `DISBANDED` tombstone, updates `party_directory.state = 1` via outbox).
- **WebSockets:**
  - `GET /v1/ws` → `AccountDO` (global presence/social/invites).
  - `GET /v1/parties/<party_id>/ws` → Gateway checks `party_directory.state == 0` BEFORE forwarding to `PartyDO` (which authoritatively checks membership in SQLite before `acceptWebSocket()`).

---

## 9. Party Lifecycle & Timer Invariants

All deadlines run through `PartyDO`'s persisted `timers` table (`setAlarm(MIN(due_ms))`):
1. **WS close != Leave:** Every WS close (including code `1000`) marks `connected = 0` and starts the grace window (`30s` leader / `60s` member). Only `POST .../leave` leaves immediately.
2. **Connect deadline:** `POST .../join` inserts `connected = 0` with `connect_deadline_ms = now + 20_000`. If WS does not attach within 20s, timer evicts slot (`reason = connect_timeout`) and notifies `AccountDO`.
3. **Reservation expiry:** `approve` reserves a slot for `30_000 ms`; expiry timer frees unredeemed reservations cleanly.
4. **Leader disconnect migration:** If leader does not reconnect within `30_000 ms`, alarm promotes connected member with `MIN(joined_seq)`, increments `party_epoch`, and broadcasts `PARTY_LEADER_CHANGED(auto_migrated)`.
5. **Empty-party disband:** When `connected_members == 0` continuously for `120_000 ms`, alarm transitions party to absorbing `DISBANDED` tombstone and updates `party_directory.state = 1` (`MemberDisconnectGrace` yields while `connected_members == 0` so a briefly disconnected roster gets the full 120s window; if explicit `Leave`/`ConnectTimeout` empties `party_members` completely to 0 rows, the party tombstones immediately). **Parties with `>= 1` connected member are NEVER reaped for idleness.**
6. **Periodic liveness & revocation recheck:** Every `30s`, sweep `Math.max(getWebSocketAutoResponseTimestamp(ws) ?? 0, attachment.connected_at_ms)` (`> 45s` silent → close dead socket). Every `60s`, revalidate active member devices and resync roster memberships against their `AccountDO`s. Client P2P membership lease = `60s` since last `MP1:PONG` on the open `PartyDO` WS (`PartyDO` always closes the WS on eviction).
7. **Epoch regression fatality:** Clients MUST treat any `party_epoch` decrease on the same `party_id` as fatal (disconnect + alert).

---

## 10. Client P2P Integration Contract (`../blackbird/` Crew)

1. **Single v1 P2P Stack — `iroh` v1.5.0 (Rust C-ABI staticlib linked into Blackbird C++23):**
   - Uses **QUIC (RFC 9000) + TLS 1.3 Mutual Raw Public Keys (RFC 9001 + RFC 7250, Ed25519)** with **0-RTT disabled** and **RFC 9221 Unreliable Datagrams**.
   - **Zero custom crypto:** Peer `EndpointId` IS the peer's 32-byte `device_pubkey` from `PARTY_SNAPSHOT`.
   - **Identity & Membership Pinning (Mandatory):** Before accepting ANY application bytes on an incoming QUIC connection, the client MUST verify:
     1. Peer's `device_cwt` (RFC 8392/8747 `COSE_Sign1`, `Ed25519 = -19`) is validly signed by `root_pubkey` and unexpired.
     2. `(account_id, root_pubkey)` is pinned in `KnownPeersStore` (or explicitly approved by the operator via Safety Number comparison on first contact — **never silent key swap!**).
     3. Peer's `device_id` is present in the current `PARTY_SNAPSHOT` for this `party_id` (checking `party_epoch` and closing immediately on `PARTY_MEMBER_LEFT` or `60s` control-plane lease expiry!).
   - **Deterministic Dial Role:** Peer with strictly smaller `device_id: u64` dials first (`ALPN = "blackbird-mp/1"`).
   - **Relay Policy Enforcement (Non-Downgradeable):**
     - `allow_relays`: default `iroh` (direct UDP hole punch + QAD/QNT + blind relay backup).
     - `force_relays`: configure `iroh` with `.clear_ip_transports()` + `AddrFilter::relay_only` — **zero direct UDP sockets, zero host/srflx IP leaks**. Local `force_relays` refuses `no_relays` parties.
     - `no_relays`: `RelayMode::Disabled` (LAN / Tailscale direct UDP only).
   - **3-Lane Party Data Framing Over QUIC:**
     - Initiator Bidirectional Stream 0 (`Control`, highest priority): `recall`, `CapabilityGrant`, revocations, lease epochs, `ActionGuard`.
     - Initiator Bidirectional Stream 4 (`Causal Work`): `BoardBridge` `CausalEvent`s, party chat, 6-stage `MessageReceipt`s, diffs/artifacts, `BridgeCheckpoint`.
     - RFC 9221 Unreliable Datagrams (`MRS`): `PresenceRecord` heartbeats, typing indicators, live FlightDeck telemetry.
2. **Control-Plane Client Requirements:**
   - HTTP/1.1 ALPN for `/v1/ws` and `/v1/parties/<id>/ws`, strict RFC 9421 (`tag="mp1"`) + RFC 9530 `Content-Digest` + `clock_skew` retry, static `"MP1:PING"` every 20s, read invite secrets from stdin/prompt (never CLI argv!).
   - Fix `src/party_chat.cpp:2020-2021` untrusted-remote provenance overwrite bug before wiring P2P traffic into `PartyChatPane`.

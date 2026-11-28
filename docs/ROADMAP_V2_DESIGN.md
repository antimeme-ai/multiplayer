# Roadmap v2 Hardened Design Spec & Implementation Plan (Post-Tribunal)

**Date:** 2026-11-23  
**Doctrine:** Follows [`BLACKBIRD.md`](../BLACKBIRD.md) (Tenet #6: **zero string primary keys**, owned/normalized internal persistence with **zero JSON internal columns**, one conceptual unit per lane, Red → Green specification/property oracles, adversarial tribunal before and after coding).  
**Tribunal Sign-Off:** All 9 CRITICAL, 11 HIGH, 9 MEDIUM, and 4 LOW findings from [`papers/2026-11-23-roadmap-v2-design-tribunal.md`](../papers/2026-11-23-roadmap-v2-design-tribunal.md) resolved below.

---

## Rollout Units (Strict Dependency Order)

1. **Unit 1 — Ops & Alerting Foundation:** `multiplayer-monitor` Cron Worker + `MonitorDO` SQLite + `NotifyRpc` Waitlist Email Alerts + Free-plan WAF `/waitlist` + `docs/OPERATIONS_RUNBOOK.md` (D1 Time Travel PITR).
2. **Unit 2 — Member Referral Invites on `/account/`:** `0005_member_invites.sql` (`invite_kind` + `account_invite_quotas` + single-use `mint_nonce`) + `PortalRpc` atomic burn-on-mint + `200 OK` one-time display + `scripts/invites` quota/revoke-by-issuer/lineage.
3. **Unit 3 — Relay Abuse/Billing Quotas + Multi-Region Single-Level Origins + Hardened `endpoint.rs`:** 2-slot cross-multiplied integer sliding windows + `RelayDO` SQLite cooldown persistence (integer PK) + `FRAME_PONG` reset + 5 single-level regional origins + `GET /v1/relays` + SSRF-safe `validate_corporate_relay_url` + WAF update.
4. **Unit 4 — Preprovisioned Orgs & Nested Groups-of-Groups:** `0006_org_groups.sql` (normalized, single-column `org_id` FKs + composite FKs, zero `lineage_path`, single `WITH RECURSIVE` query) + `PartyDO.#ensureOrgSchema()` + `policy_version`-fenced fail-closed `external_policy` + uniform-404 pre-auth + root/root-passkey Owner tiering + `scripts/orgs` + `/account/` Org Admin UI.
5. **Unit 5 — E2EE Encrypted Async Dead-Drop Inbox:** `AccountDO.#ensureInboxSchema()` SQLite + 160B canonical `enc_cert` (`mp-wasm` strict Ed25519 + 12 low-order Curve25519 rejection) + `96 KiB` body cap + exact `1024/4096/16384/65536` ciphertext buckets + HKDF key-committing Suite 1 HPKE `Mode Auth` + per-device `ack` + `blockPeer` purge.
6. **Unit 6 — Landing Page Zero-JS Split-Terminal P2P Showcase on `/`.**

---

## Hardened Unit Specifications (Post-Tribunal Invariants)

### Unit 1: `multiplayer-monitor` + `NotifyRpc` + Waitlist Alerts + D1 PITR Runbook
- **Worker (`server/wrangler.monitor.jsonc`, `server/src/monitor_worker.ts`):**
  - `compatibility_date: "2026-08-22"`, `compatibility_flags: ["global_fetch_strictly_public"]`, `workers_dev: false`, `preview_urls: false`, zero HTTP routes, `triggers: { crons: ["*/5 * * * *"] }`, DO migration `new_sqlite_classes: ["MonitorDO"]`.
  - Email delivery: uses Cloudflare Email Sending (via `send_email` binding locked to `hiya@antimeme.ai` if destination verified in Email Routing, or dedicated Email-Sending-only secret on `multiplayer-monitor` if Email Routing isn't enabled on `antimeme.ai` — verified live against account before writing config!). Always passes explicit `to: "hiya@antimeme.ai"`.
  - **`MonitorDO` SQLite schema (integer PKs only):**
    - `probe_state(check_id INTEGER PRIMARY KEY CHECK (check_id >= 1), consecutive_failures INTEGER NOT NULL DEFAULT 0, alerting INTEGER NOT NULL DEFAULT 0 CHECK (alerting IN (0, 1)), first_failed_at_ms INTEGER, last_error TEXT NOT NULL DEFAULT '', last_ok_at_ms INTEGER)`
    - `waitlist_alert_window(window_hour_id INTEGER PRIMARY KEY, sent_count INTEGER NOT NULL DEFAULT 0, burst_notified INTEGER NOT NULL DEFAULT 0 CHECK (burst_notified IN (0, 1)))` — pruned `< currentHour - 24` on write.
    - `waitlist_ip_window(ip_window_id INTEGER PRIMARY KEY, ip_hash BLOB NOT NULL CHECK (length(ip_hash) = 16), window_hour_id INTEGER NOT NULL, sent_count INTEGER NOT NULL DEFAULT 0, UNIQUE(ip_hash, window_hour_id))` — max `3` alerts/hour per IP prefix + `10/hr` global cap so one IP cannot blind global alerts.
  - **Alert state machine (lossless on transient email error):**
    - Down alert fires whenever `consecutive_failures >= 2 && alerting === 0`; flip `alerting = 1` **only after** `send` resolves!
    - Recovery alert fires whenever passing while `alerting === 1`; flip `alerting = 0` **only after** `send` resolves!
    - Strip all `[\r\n\x00-\x1f\x7f]` from `Subject` (max 128 ASCII chars); send plain-text UTF-8 body (RFC 2045 base64 or folded lines <= 900 octets so 1000-char notes never trip RFC 5322's 998-octet limit); never interpolate untrusted email into `From:`/`Reply-To:`.
- **`functions/waitlist.js`:**
  - Reject any request whose `new URL(request.url).hostname !== "multiplayer.tech"` (closes `www.` and `*.pages.dev` WAF bypass).
  - Destructure `{ request, env, waitUntil }`; trigger `waitUntil(env.NOTIFY_RPC.notifyWaitlistSignup({ id: result.meta?.last_row_id ?? null, email, note, createdAt, ipPrefixHashHex }).catch(() => {}))` **only** when `result.meta?.changes === 1 && env.NOTIFY_RPC`.
- **WAF & Terragrunt:**
  - Free-plan compliant expression (NO `http.request.method`!): match `http.host in {"multiplayer.tech" "www.multiplayer.tech"} and starts_with(lower(http.request.uri.path), "/waitlist")`.
  - Bind `NOTIFY_RPC` (`service = "multiplayer-monitor", entrypoint = "NotifyRpc", environment = "production"`) on `cloudflare_pages_project.site.deployment_configs.production.services` (preview unbound).
  - Strict rollout order: (1) deploy `multiplayer-monitor`, (2) `terragrunt apply`, (3) deploy Pages (`functions/waitlist.js`).
- **D1 Runbook (`docs/OPERATIONS_RUNBOOK.md`):** Exact `wrangler d1 export --remote` pre-backup, Time Travel restore, and post-restore `multiplayer-control` DO/invite reconciliation checklist.

### Unit 2: Member Referral Invites on `/account/` (`0005_member_invites.sql`)
- **D1 Migration (`db/control/0005_member_invites.sql`):**
  - `ALTER TABLE account_invites ADD COLUMN invite_kind INTEGER NOT NULL DEFAULT 0 CHECK (invite_kind IN (0, 1, 2));` (`0=operator, 1=member_referral, 2=org_bound`)
  - `ALTER TABLE account_invites ADD COLUMN mint_nonce_hash BLOB;`
  - `CREATE UNIQUE INDEX IF NOT EXISTS idx_account_invites_mint_nonce ON account_invites(issuer_account_id, mint_nonce_hash) WHERE mint_nonce_hash IS NOT NULL;`
  - `CREATE INDEX IF NOT EXISTS idx_account_invites_issuer ON account_invites(issuer_account_id, invite_kind, created_at_ms DESC);`
  - `CREATE INDEX IF NOT EXISTS idx_account_invites_member_created ON account_invites(created_at_ms) WHERE invite_kind = 1;`
  - `CREATE TABLE IF NOT EXISTS account_invite_quotas (account_id INTEGER PRIMARY KEY CHECK (account_id BETWEEN 1 AND 9007199254740991) REFERENCES accounts_index(account_id), max_total INTEGER NOT NULL DEFAULT 0 CHECK (max_total BETWEEN 0 AND 50), max_active INTEGER NOT NULL DEFAULT 2 CHECK (max_active BETWEEN 0 AND 10), updated_at_ms INTEGER NOT NULL);`
- **Atomic Invariants:**
  - All personal referral counts, `60s` cooldown, global `50/24h` breaker, portal snapshot, and `/account/invites/revoke` filter strictly on `invite_kind = 1` (zero collision with org-bound invites!).
  - Single-use random `mint_nonce` hidden field on `/account/` mint form -> hashed to `mint_nonce_hash` with unique index so browser reload/F5 even after 60s never double-burns a lifetime quota slot.
  - `POST /v1/accounts/register` Statement 2 enforces `AND (account_invites.issuer_account_id IS NULL OR EXISTS (SELECT 1 FROM accounts_index i WHERE i.account_id = account_invites.issuer_account_id AND i.status = 0))` (suspending a Sybil issuer immediately invalidates all unredeemed invites).
  - `PortalAccountSnapshot.issued_invites` joins `account_invite_redemptions.handle` (immutable redemption snapshot, preventing handle-change stalking).
  - `POST /account/invites/mint` returns `200 OK` (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`) rendering `mpinv1_...` once with a prominent "Do not refresh before copying" notice.
  - `scripts/invites` adds `grant-quota`, `revoke-by-issuer`, and `lineage`.

### Unit 3: Relay Quotas, 5 Single-Level Regions & Hardened `endpoint.rs`
- **`crates/mp-protocol/src/endpoint.rs` + `mp-wasm`:**
  - Tighten `validate_relay_url`: TLD `^[a-z]{2,63}$`, port omitted or `1024..=65535`, reject `xn--` on **all** labels, exact label-boundary denylist (`.localhost`, `.local`, `.internal`, `.arpa`, `.localdomain`, `.lan`, `.home`, `.corp`, `.intranet`, `.private`, `.invalid`, `.test`, `.example`, `.onion`, `.alt`, `.nip.io`, `.sslip.io`, `.xip.io`, `.localtest.me`, `.lvh.me`).
  - `validate_corporate_relay_url`: rejects empty string, runs hardened `validate_relay_url`, and rejects `multiplayer.tech` / `*.multiplayer.tech`. Exported as `mp_validate_corporate_relay_url`.
  - Add `"compatibility_flags": ["global_fetch_strictly_public"]` to `server/wrangler.jsonc`.
- **`server/src/relay_worker.ts` + `server/wrangler.relay.jsonc`:**
  - Remove `"routes"` from `server/wrangler.relay.jsonc` (Terragrunt owns all 6 routes cleanly).
  - Static 6-host `RELAY_REGIONS` map (`relay`, `relay-wnam`, `relay-enam`, `relay-weur`, `relay-eeur`, `relay-apac` on `*.multiplayer.tech` -> fresh DO names with `locationHint`; legacy `relay.multiplayer.tech` stays on `global-v1`).
  - Unwrap `::ffff:` IPv4-mapped addresses; aggregate IPv6 to `/48` for bandwidth/handshake/cooldown caps.
  - Exact integer cross-multiplied 2-slot sliding windows (`prev*(W-elapsed) + (curr+cost)*W > limit*W`): per-IP handshake (`30/min`, `10/10s`), per-endpoint (`4 MiB / 4096` 10s, `32 MiB / 60k` 5m, `128 MiB` 1h), per-IP aggregate (`64 MiB / 120k` 5m, `16384` 10s), per-DO global (`40 MiB / 40k` 10s with `O(1)` cached IP-aggregate fair-share shedding).
  - Charge ALL inbound frames before `> MAX_PACKET_SIZE` check (`> 4` strikes in 10s -> close `1009`); flood-ignore (`> 256` dropped frames/10s -> close `1008` + 15s pubkey / 30s IP cooldown persisted in `RelayDO` SQLite with integer PK `cooldown_id INTEGER PRIMARY KEY` + `UNIQUE(kind, key_hash BLOB)`).
  - Reset `unackedDstBytes.set(srcHex, 0)` on valid `FRAME_PONG`; re-arm `rateLimitedNotified` below 50%; probe slow consumer with server `FRAME_PING` when `unackedDstBytes > 2 MiB && idle > 15s`.
  - Add all 6 relay hosts to WAF `ratelimit_expression`, add `GET /v1/relays` on `api.multiplayer.tech`, and update `PartyDO.joinParty` to return post-auth `409 { error: "relay_mismatch", relay_policy: 1, pinned_relay_url }` without burning `use_count`.
  - Strict rollout: deploy `multiplayer-relay` -> `terragrunt apply` -> probe all 6 origins -> deploy `multiplayer-api` -> add probes `7..11` in `multiplayer-monitor`.

### Unit 4: Preprovisioned Orgs & Nested Groups-of-Groups (`0006_org_groups.sql`)
- **Normalized Schema (`db/control/0006_org_groups.sql`):**
  - 52-bit `CHECK (... BETWEEN 1 AND 9007199254740991)` on all entity PKs (`orgs`, `org_allowed_relays`, `org_groups`, `org_external_guests`, `org_audit_log`).
  - Explicit single-column `org_id INTEGER NOT NULL REFERENCES orgs(org_id)` alongside every composite FK (defeating SQLite `MATCH SIMPLE` bypass!).
  - NO `lineage_path` (Tenet #6); immutable `parent_group_id` in v1 with `CHECK ((parent_group_id IS NULL AND depth = 0) OR (parent_group_id IS NOT NULL AND depth BETWEEN 1 AND 4))`; single 5-hop `WITH RECURSIVE` `SELECT` evaluates monotonic `external_policy`, `require_force_relays`, and ancestor `status = 0`.
  - Normalized `org_allowed_relays` (max 4/org), `org_invite_binding_groups`, structured integer `org_audit_log`, full index coverage (`idx_org_members_acct`, `idx_org_group_members_org_acct`, `idx_org_guests_lookup`), and 3 separate `ALTER TABLE party_directory ADD COLUMN` statements.
- **Security & Fencing:**
  - `PartyDO.#ensureOrgSchema()` idempotently migrates existing live `PartyDO`s on wake (`PRAGMA table_info` + single-column `ALTER TABLE`).
  - Every org/group/member/guest/relay mutation bumps `orgs.policy_version = policy_version + 1` in the same D1 `batch()`.
  - `POST /v1/accounts/register` Statement 2 enforces org `status = 0`, active bound groups, and `< max_seats` atomically before inserting into `accounts_index`!
  - `PartyDO` evaluates live `evaluateOrgPolicy` with `policy_version` fencing BEFORE `existingDev` fast-path in `joinParty`, BEFORE returning `400`/`403`/`409` (uniform `404`), and inside `PartyDO.fetch` WS upgrade (with `REVALIDATE` armed on `createParty`/`joinParty` + `GUEST_EXPIRY` alarm).
  - Org `AllowRelays` AND `ForceRelays` enforce `effective.allowedRelays`; org-party leader migration/promotion restricted to active org/group members (`is_org_member = 1`); strict SQL role matrix (`role = 2` Owner-only mutations require `auth.isRoot` on API or root-enrolled Passkey / root-approved web session + `org_id`-scoped CSRF on `/account/`, atomic Last-Owner guard, Group Admin tighten-only & own-`group_id`-only guests).
  - Preprovisioning CLI `scripts/orgs` (`provision <manifest.json>`, `list`, `inspect`).

### Unit 5: E2EE Encrypted Async Dead-Drop Inbox (`AccountDO` SQLite + `mp-wasm`)
- **Per-Device Signed X25519 Subkey:** Canonical `160 B` `enc_cert` (`v=1 || account_id || device_id || root_pubkey[32] || enc_pk[32] || iat || exp || ed25519_sig[64]` signing `"mp-enc-subkey-v1:" || body[0..96]`), verified by `mp-wasm` (`mp_verify_enc_subkey_cert`: strict Ed25519 + rejects all-zero & 12 low-order Curve25519 points + `1 <= exp - iat <= 30d`). Stored in `AccountDO` `device_enc_keys(device_id INTEGER PRIMARY KEY, ...)` migrated via `#ensureInboxSchema()`.
- **Endpoints & Auth:**
  - `PUT /v1/devices/:device_id/enc-key` (`!auth.isRoot && auth.deviceId === device_id`, bound to authoritative `selfAcctStub` keys).
  - `GET /v1/accounts/:id/enc-keys` (active target, neither blocked, mutual friend OR active co-org member, else uniform `404`).
  - `POST /v1/inbox/:recipient_account_id` (`readBoundedBody(request, 96 * 1024)`, verifies bundled `sender_cwt` + `sender_enc_cert` against authoritative `selfAcctStub` keys, sender outbound bucket `10` burst / `1 per 10s` inside sender `AccountDO`, recipient caps `64` drops / `2 MiB` total and `16` drops / `512 KiB` per sender including overhead, sender-chosen `expires_at_ms` in `[now+5m, now+7d]`, idempotent `SELECT` on `(sender_account_id, msg_id)` returning `409` on hash mismatch, filters `wrapped_keys` strictly to active non-revoked recipient devices with live `enc_cert`, exact `CHECK(length(...))` constraints, emits `/v1/ws` `OP.INBOX_NOTIFY`).
  - `GET /v1/inbox` (returns up to 16 pending drops for caller's `device_id`) and `POST /v1/inbox/ack` (deletes ONLY `(drop_id, caller.device_id)` row, deletes parent `dead_drop_inbox` ONLY when 0 `dead_drop_device_keys` remain, emits `OP.INBOX_ACKED`).
  - `AccountDO.revokeDevice` deletes `device_enc_keys` + `dead_drop_device_keys` (pruning 0-key drops); `AccountDO.blockPeer` purges `dead_drop_inbox WHERE sender_account_id = ?`.
- **Suite 1 Crypto Envelope (for Blackbird & Outpost):** Exact ciphertext buckets `1024 / 4096 / 16384 / 65536` (`pt` padded `[u32_le len][pt][0x00...]`, length `bucket - 16`), HKDF-SHA256 key-committing `(aead_key, aead_nonce, key_commit)` from `(CEK, msg_id, "mp-inbox-aead-v1")`, `HPKE.AuthSeal` (`DHKEM-X25519`, `HKDF-SHA256`, `ChaCha20Poly1305`, `info="mp-inbox-hpke-v1"`, `wrap_aad` binding `key_commit` + `sha256(ciphertext)` + `target_device_id`), with golden vectors in `docs/TEST_VECTORS.json`.

### Unit 6: Zero-JS Split-Terminal P2P Showcase on `/`
- Hand-edited HTML/CSS split-pane terminal showcase on `public/index.html` demonstrating real **Blackbird `v0.2.0` (macOS)** ↔ **Claude Code + `mp-outpost v0.2.0` (Linux)** encrypted P2P party + Safety Number pin + handoff.

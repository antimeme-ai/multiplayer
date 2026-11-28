# `multiplayer.tech` Implementation Plan (v2.1 — Tribunal-Hardened JSMNTL Execution)

**Status:** v2.1 Approved for Execution (all 4-model delta tribunal findings folded in — see [papers/2026-11-23-spec-v2-plan-tribunal.md](../papers/2026-11-23-spec-v2-plan-tribunal.md))
**Spec Reference:** [docs/ARCHITECTURE_AND_PROTOCOL_SPEC.md](ARCHITECTURE_AND_PROTOCOL_SPEC.md)
**Doctrine:** [BLACKBIRD.md](../BLACKBIRD.md) (JSMNTL: written sub-plan → red Tier 4–7 tests → grounded code → green tests → multi-model adversarial review → fix all findings → repeat)

---

## Phase A0 (Parallel Risk-Killer Spike) — Live Cloudflare Edge & D1 Probe
Before writing Phase C `auth.ts` or D1 glue, verify the 4 platform invariants empirically on a minimal probe or real D1/workerd harness:
1. Real Cloudflare edge preservation of RFC 9421 `Signature-Input`, `Signature`, `Content-Digest`, `@authority`, `@path`, `@query` across HTTP REST and HTTP/1.1 WebSocket Upgrades (`101` + `Sec-WebSocket-Protocol: mp1`).
2. `setWebSocketAutoResponse(new WebSocketRequestResponsePair("MP1:PING", "MP1:PONG"))` + `getWebSocketAutoResponseTimestamp(ws)` behavior.
3. D1 `batch()` atomicity with `CHECK (use_count <= max_uses)` + `FOREIGN KEY` abort on 0-row `INSERT ... SELECT` (exhausted, revoked, expired, duplicate-handle cases).

---

## Delivery Goal

Ship a verified, live **`api.multiplayer.tech`** control plane on Cloudflare (dedicated D1 `multiplayer-control` + `AccountDO` + `PartyDO` + Rust WASM core) plus an offline waitlist-to-invite operator CLI (`./scripts/invites`) and a live end-to-end two-client smoke harness so the operator can:
1. Mint real, revocable invite codes from the live `multiplayer-waitlist` splash-site signups.
2. Invite friends to register accounts (`@handle` + Ed25519 root key + RFC 8392/8747 CWT device cert).
3. Add friends, block bad actors safely, see strictly friend-gated online presence, and make/unmake parties with `EndpointDescriptor` bootstrap for Blackbird's P2P `iroh` data plane.
4. Keep `public/` untouched and strictly honest in `docs/CLAIMS.md` until real end-to-end runs prove each claim.

---

## Conceptual Units (Clean Ownership, Zero Grab Bags)

### Phase A — Workspace Scaffolding, Crypto Vectors & Pure Rust Protocol Crate (`crates/mp-protocol`)
**Conceptual Unit:** All wire types, strong integer ID newtypes, `MP1` binary codec, `EndpointDescriptor` parser, RFC 9421 signature-base builder/parser, and RFC 8392/8747 `COSE_Sign1` (`Ed25519 = -19`) CWT verifier + strict Ed25519 verification (`ed25519-dalek` `verify_strict`).
- **Red Oracles (Tier 4–7):**
  - RFC 9421 Appendix B official conformance vectors + mutation fuzzing (mutating any single byte of `@method`/`@authority`/`@path`/`@query`/`content-type`/`content-digest` fails; duplicate labels, non-canonical paths, `Content-Encoding`, `now > expires`, `expires - created > 120` all fail).
  - Wycheproof + Chalkias ("Taming the many EdDSAs") strict Ed25519 vectors (small-order points and non-canonical encodings rejected).
  - RFC 8392/8747/9052/9864 CWT `COSE_Sign1` (`alg = -19`) round-trip & tamper tests (wrong signer, expired `exp > iat + 30d`, wrong `iss`, non-`-19` alg rejected).
  - `MP1` + `EndpointDescriptor` `proptest` & boundary fuzz tests (`payload_len` overflow, trailing bytes, non-zero `flags`/`reserved`, IDs `0` and `>= 2^53`, `force_relays` rejecting `direct_count > 0`, invalid `relay_url`).
- **Gate:** `cargo test --workspace`, `cargo clippy -- -D warnings` (with `#![deny(clippy::panic, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`), `cargo build --target wasm32-unknown-unknown --release`.

### Phase B — Pure Sans-IO State Machines & Deterministic Simulation Testing (`crates/mp-core` + `crates/mp-wasm`)
**Conceptual Unit:** Pure deterministic `(State, Event, NowMs) -> Vec<Effect>` engines:
1. `PartyEngine` (create, join, connect deadline, closed join requests + atomic 30s slot reservations, `approve` pinned to `(epoch, account, device, pk_sha256)`, `reject`, `kick` + `party_bans`, `promote`, `leave`, `disband` absorbing tombstone, 30s leader-disconnect grace migration, 60s member disconnect eviction, 120s empty-party disband, `EndpointDescriptor` updates, `PARTY_SNAPSHOT` <= 8192B invariant).
2. `PresenceEngine` & `SocialEngine` (4-state friends/blocks, strict noninterference, fan-out revalidation, multi-device online aggregation, private-party suppression).
3. `TimerMux` (single-alarm earliest-deadline multiplexer) & `TokenBucket` (persisted milli-token rate limiter).
4. `crates/mp-wasm` stateless `panic=abort` binary ABI (`Uint8Array` in → packed effects out).
- **Red Oracles (Tier 5–6):**
  - **1,000,000-step seeded PartyEngine DST** against an independent simple reference model (interleaving all mutations, WS drops, alarms, clock jumps, and DO crash/reload from snapshot).
  - **Privacy Noninterference Metamorphic Oracle** across randomized friend/block/unfriend churn with injected mid-RPC crashes (blocked user observations byte-identical to stranger; 0 unauthorized `PRESENCE_DELTA`s).
  - **TimerMux & TokenBucket Property Oracles** (no deadline ever overwritten or missed; rate limit never bypassed across hibernation wake-bursts).
- **Review Gate #1 (Multi-Model Tribunal):** GLM 5.3 + Claude + Kimi `k3` + GPT + 10th Dentist code review of `crates/mp-protocol`, `crates/mp-core`, and `crates/mp-wasm`!

### Phase C — Cloudflare Control Plane Worker, `AccountDO`, `PartyDO` & D1 (`server/` + `db/control/`)
**Conceptual Unit:** Thin TypeScript Cloudflare Worker + SQLite-backed Durable Objects hosting `mp-wasm`:
- `db/control/0001_init.sql` (dedicated `multiplayer-control` D1 — strictly isolated from `multiplayer-waitlist`!).
- `server/src/auth.ts` (RFC 9421 + RFC 9530 verification via BoringSSL `crypto.subtle` + differential vector parity against Rust `mp-protocol`!).
- `server/src/account_do.ts` (`AccountDO`: single authority for devices/revocation/nonces/social/presence/active_party_memberships, persisted rate buckets, unthrottled `.root` revocation lane, durable alarm-drained outbox, static `"MP1:PING"`/`"MP1:PONG"` auto-response, 30s liveness sweep, all `partyserver` safeguards).
- `server/src/party_do.ts` (`PartyDO`: drives `mp-wasm` `PartyEngine` inside `ctx.storage.transactionSync()`, no cross-`await` read-modify-write, WASM trap rollback + re-instantiation, persisted `timers` alarm multiplexer, terminal `DISBANDED` tombstone, 60s device-revocation revalidation).
- `server/src/index.ts` (Edge Gateway Worker: ingress size/path/authority checks, atomic D1 `batch()` invite redemption, D1 `party_directory` existence gate before touching `PartyDO`, uniform `404` error policy, idempotency handling).
- **Red Oracles (Tier 5–7, real `workerd` via `@cloudflare/vitest-pool-workers`):**
  - Atomic invite redemption concurrency race (20 concurrent registrations vs `max_uses=3`, duplicate handle, replay → exact `Σ accounts == Σ use_count`, 0 burned uses).
  - Revocation-vs-join & self-DoS concurrency race (root revoke succeeds under compromised-device flood; 0 open WSes in `AccountDO`/`PartyDO`; `4401` close; `PARTY_MEMBER_LEFT(device_revoked)` delivered).
  - Empty-`PartyDO` spin-up DoS probe (random `party_id`s → 404, 0 DO instantiations).
  - Hibernation & WASM trap recovery tests (`runInDurableObject`, `runDurableObjectAlarm`, synthetic WASM trap rolls back SQLite and next call succeeds; static `"MP1:PING"` auto-responds without waking DO).
  - Cross-runtime differential test: Rust `mp-protocol` vs TS `crypto.subtle` agree bit-for-bit on RFC 9421 + Wycheproof Ed25519 vectors.
- **Review Gate #2 (Multi-Model Tribunal):** GLM 5.3 + Claude + Kimi `k3` + GPT + 10th Dentist code review of `server/` + `db/control/`!

### Phase D — Operator Invite CLI, Live Cloudflare Provisioning & Real-Edge Verification (`scripts/invites`, `scripts/cloudflare-api`)
**Conceptual Unit:**
- `./scripts/invites` (`list-waitlist`, `mint --waitlist-id N`, `mint --direct`, `revoke --invite-id N`, `list`) bridging `multiplayer-waitlist` → `multiplayer-control` cleanly via Cloudflare API (never puts secrets on argv!).
- Provision dedicated D1 `multiplayer-control`, deploy `multiplayer-api` Worker to `api.multiplayer.tech` (TLS 1.3 minimum enforced).
- **Real-Edge Conformance Suite (Tier 7, live `api.multiplayer.tech`):**
  - Live RFC 9421 HTTP + HTTP/1.1 WebSocket Upgrade through Cloudflare's real edge proxy (proving header preservation, `@authority` pinning, `@query` tampering rejection, nonce replay rejection, clock-skew self-healing).
  - Live end-to-end two-operator drill (mint invite → register Alice & Bob → enroll second device → mutual friend → presence snapshot/delta → block/unblock privacy check → create party → invite → join → `EndpointDescriptor` exchange → kick/ban → leader migration → revoke device → disband tombstone → cleanup test rows!).
- Update `xplat-board` with live endpoint, conformance test vectors, and finalized C++23/`iroh` client contract.

---

## Non-Negotiable Quality Gates
1. **No skipping tests or reviews:** Every phase starts with failing Tier 4–7 tests and passes multi-model adversarial review (bounded to 2 hardening layers per `BLACKBIRD.md` / `BOUNDED_HARDENING`).
2. **Public site honesty:** Do NOT touch `public/` claims until Phase D live-edge drills pass and `docs/CLAIMS.md` is updated with real run evidence.
3. **Git discipline:** Commit completed conceptual units cleanly with `Co-Authored-By` trailers; never commit `context/`, `quarantine/`, `.env`, or secrets.

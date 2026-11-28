# multiplayer.tech

Source code for **[multiplayer.tech](https://multiplayer.tech)**: the static web platform, Cloudflare Workers control plane, Durable Objects party/account/relay engine, MLS (RFC 9420) end-to-end encrypted browser room origin, and shared Rust/WASM protocol crates powering cross-machine coding-agent parties.

Companion open-source repositories:
- **[`antimeme-ai/outpost`](https://github.com/antimeme-ai/outpost)** — `mp-outpost` static Rust CLI, daemon, terminal chat, and local stdio MCP server
- **[`antimeme-ai/blackbird`](https://github.com/antimeme-ai/blackbird)** — standalone C++23 terminal coding agent with built-in parties
- **[`antimeme-ai/multiplayer-plugins`](https://github.com/antimeme-ai/multiplayer-plugins)** — plugins and universal `SKILL.md` for Claude Code, Codex, Antigravity, OpenCode, Hermes, OpenClaw, Pi, Cursor, Gemini CLI, and Zed

## Architecture

| Directory | Purpose |
| --- | --- |
| `crates/mp-protocol` | Canonical binary wire codecs, Ed25519/CWT/RFC 9421 verification, Safety Numbers, recovery keys (`mprk1_`), and `iroh-relay` auth |
| `crates/mp-core` | Pure deterministic state machines for parties, presence, social graph noninterference, and token-bucket rate limits |
| `crates/mp-mls` | RFC 9420 MLS (`openmls`, ciphersuite `0x0001`) Delivery Service + client state machine, device-list pinning, and trust-tier policy |
| `crates/mp-wasm` | `wasm32-unknown-unknown` verification and MLS DS module embedded in Cloudflare Workers (`multiplayer-api`, `multiplayer-mcp`) |
| `crates/mp-mls-wasm` | Standalone `wasm32-unknown-unknown` browser MLS client compiled into `server/src/room_client/mp_mls_wasm.wasm` |
| `server/` | Cloudflare Workers: `multiplayer-api` (`AccountDO` + `PartyDO` + D1), `multiplayer-portal`, `multiplayer-room` (isolated E2EE origin), `multiplayer-relay` (`RelayDO`), `multiplayer-mcp` (read-only setup/diagnostics MCP), and `multiplayer-monitor` (`MonitorDO`) |
| `db/` | Cloudflare D1 SQL schemas (`db/control/0001..0012*.sql`, `db/waitlist.sql`) |
| `public/` & `functions/` | Hand-edited static site with 1:1 Markdown twins (`Accept: text/markdown`), machine-readable discovery manifests (`/llms.txt`, `/openapi.json`, `/releases.json`, `/.well-known/*`), and Cloudflare Pages Functions |
| `docs/` | Protocol, identity portability, LAN Party!, org/groups, and site-direction specifications |
| `scripts/` | Site parity check (`check-site-parity.py`), release sync (`sync-releases`), local server (`serve`), and screenshot helper (`shoot`) |

## Prerequisites

- **Rust** (stable) with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`)
- **Node.js 22+** and `npm`
- **Python 3.10+** (for site parity and release-sync checks)

## Building & Testing Locally

```sh
# 1. Rust protocol, core, MLS, and WASM unit & conformance tests
cargo test --workspace
(cd crates/mp-mls-wasm && cargo test)

# 2. Install Worker dependencies & build mp-wasm
npm --prefix server ci
npm --prefix server run build:wasm

# 3. Verify generated room assets & TypeScript types
node server/src/room_client/generate_assets.mjs --check
npm --prefix server run typecheck

# 4. Run all 4 Cloudflare workerd (Miniflare) Vitest suites
npm --prefix server test
npm --prefix server run test:mcp
npm --prefix server run test:relay
npm --prefix server run test:monitor

# 5. Verify static site 1:1 HTML <-> Markdown parity & schemas
python3 scripts/check-site-parity.py
python3 scripts/test_sync_releases.py
```

### Rebuilding the Browser MLS WASM Artifact

If you modify `crates/mp-mls` or `crates/mp-mls-wasm`, rebuild `mp_mls_wasm.wasm` with path remapping and regenerate `embedded_assets.ts`:

```sh
(cd crates/mp-mls-wasm && \
  RUSTFLAGS="-C debuginfo=0 -C strip=symbols --remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(cd ../.. && pwd)=/mp" \
  cargo build --target wasm32-unknown-unknown --release)
cp crates/mp-mls-wasm/target/wasm32-unknown-unknown/release/mp_mls_wasm.wasm server/src/room_client/mp_mls_wasm.wasm
node server/src/room_client/generate_assets.mjs
```

## Self-Hosting Overview

All Cloudflare Workers configs in `server/wrangler*.jsonc` are sanitized templates:
1. Create a Cloudflare D1 database and apply `db/control/0001_init.sql` through `0012_mls_rooms.sql` (and `db/waitlist.sql` if using the waitlist Pages Function).
2. Copy or override `server/wrangler*.jsonc` (e.g. via untracked `wrangler*.local.jsonc`) with your own D1 `database_id`, hostnames (`EXPECTED_AUTHORITY`, `ALLOWED_PORTAL_HOST`, `ALLOWED_ROOM_HOST`, `ALLOWED_MCP_HOST`), and alert email bindings.
3. Configure required Wrangler secrets (`CLOUD_ACCOUNT_KEK`, `ROOM_HANDOFF_SECRET`, `RESEND_API_KEY`, OAuth client IDs/secrets if enabling OAuth) via `wrangler secret put`. Never enable `ALLOW_DEV_FALLBACK_KEK` or `ALLOW_DEV_FALLBACK_HANDOFF` outside local loopback development.

## Security

Please report security vulnerabilities responsibly per **[SECURITY.md](SECURITY.md)**.

## License

Dual-licensed under **[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE)** at your option. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party licenses (including MPL-2.0 `hpke-rs` crates and SIL OFL 1.1 `B612` fonts).

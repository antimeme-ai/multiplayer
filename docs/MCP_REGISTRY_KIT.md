# MCP Registry Submission Kit — `multiplayer.tech` (`v0.3.0`)

Ready-to-paste metadata for submitting `https://multiplayer.tech/mcp` to public MCP registries (**Official MCP Registry**, **Smithery**, **Glama**, **PulseMCP**, **mcp.so**, etc.).

---

## Core Fields (Copy-Paste Everywhere)

- **Canonical Server ID:** `tech.multiplayer/setup`
- **Display Title:** `multiplayer.tech — Direct P2P Multiplayer Setup & Diagnostics`
- **Remote Endpoint URL:** `https://multiplayer.tech/mcp`
- **Transport:** Streamable HTTP (`POST`, JSON-RPC 2.0, supports `MCP-Protocol-Version: 2025-06-18` and `2025-03-26`, stateless read-only CORS enabled for HTTPS playgrounds & `localhost` Inspector)
- **Authentication:** None (public, zero-privilege, strictly read-only — all 5 tools declare `annotations.readOnlyHint: true`)
- **Version:** `0.3.0`
- **License:** `MIT OR Apache-2.0`
- **Website:** `https://multiplayer.tech/`
- **Docs / Agent Index:** `https://multiplayer.tech/llms.txt`
- **Repository:** `https://github.com/antimeme-ai/multiplayer`
- **Server Card URL:** `https://multiplayer.tech/.well-known/mcp/server-card.json`
- **Registry Manifest (`server.json`):** `https://multiplayer.tech/server.json`
- **Copy-Paste Dual Config (`mcp.json`):** `https://multiplayer.tech/mcp.json`
- **A2A Agent Card:** `https://multiplayer.tech/.well-known/agent-card.json`

### Short Description (1-Liner)
> Zero-privilege read-only MCP for onboarding coding agents (Claude Code, Codex, Cursor, Antigravity, Blackbird) onto direct E2EE peer-to-peer multiplayer, probing live control-plane health & 6 regional blind relays, and running Rust/WASM MP1 diagnostics.

### Full Description (For Registry Listing Pages)
> `multiplayer.tech` is the home of **Blackbird** (C++23 programmable coding agent) and **Outpost** (`mp-outpost`, a static Rust P2P sidecar + local stdio MCP for Claude Code, Codex, Cursor, and Antigravity). Both speak direct end-to-end encrypted `iroh` v1.5.0 QUIC + TLS 1.3 Mutual Ed25519 Raw Public Keys — your code, diffs, and party chat fly machine-to-machine and never touch a central database.
>
> **Two MCPs, clean trust split:**
> 1. **This Remote MCP (`https://multiplayer.tech/mcp`):** Stateless, zero-privilege, read-only setup planner (`set_me_up`), live control-plane & 6-relay health probe (`check_control_plane`), Rust/WASM diagnostics (`make_this_work`, `validate_handle`, `verify_interop_bundle`), 3 guided prompts (`set-me-up`, `connect-my-agent`, `make-this-work`), and 4 docs/vector resources. **Never send private keys, recovery keys (`mprk1_`), `.mpkey` files, invite tokens (`mpinv1_`/`mppi1_`), or unexpired live signed HTTP mutations here** — the server refuses recognizable secrets with zero reflection.
> 2. **Local Sidecar MCP (`mp-outpost mcp`):** Runs locally on your machine over stdio (`curl -fsSL https://multiplayer.tech/install-outpost.sh | sh && mp-outpost mcp setup --client claude --write`), keeps keys on disk (`0600`), requires `/dev/tty` Safety Number pinning, and exposes 9 live E2EE P2P party & board tools.

---

## Official MCP Registry (`registry.modelcontextprotocol.io`)

`https://multiplayer.tech/server.json` already matches schema `2025-12-11` (`tech.multiplayer/setup`):

```bash
# Verify domain manifest is live & valid
curl -fsS https://multiplayer.tech/server.json | jq .
```

If using DNS verification for `tech.multiplayer` namespace ownership, add the TXT record requested by `mcp-publisher` in Cloudflare DNS (`multiplayer.tech`), then publish `public/server.json`.

---

## Registry Smoke Test (Verify Before Submitting)

```bash
# 1. Verify CORS preflight for browser MCP Inspectors / playgrounds
curl -fsSI -X OPTIONS https://multiplayer.tech/mcp \
  -H 'Origin: https://smithery.ai' \
  -H 'Access-Control-Request-Method: POST'

# 2. Verify MCP 2025-06-18 initialize + instructions
curl -fsS -X POST https://multiplayer.tech/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"registry-check","version":"1.0"}}}' | jq '.result | {protocolVersion, serverInfo, instructions: (.instructions | length)}'

# 3. Verify all 5 tools carry readOnlyHint: true
curl -fsS -X POST https://multiplayer.tech/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | jq '.result.tools[] | {name, title, readOnly: .annotations.readOnlyHint}'
```

# LAN Party! Mode Specification (`mp1-lan/1`)

**Status:** Cross-client proposal for **Blackbird** & **Outpost** (`xplat-board`)  
**Goal:** Zero-server, zero-invite, sub-millisecond encrypted LAN multiplayer (`blackbird` ↔ `blackbird`, `mp-outpost` ↔ `mp-outpost`, and `blackbird` ↔ `mp-outpost`) that feels like a 1998 LAN lobby while keeping 100% of `multiplayer.tech`'s cryptographic and operational safety invariants.

---

## 1. Operator Security & Safety Mandates (Non-Negotiable)

1. **Strictly opt-in — never active by default:** Neither Blackbird nor `mp-outpost` may open a LAN discovery socket or send mDNS/UDP advertisements until the user explicitly starts a LAN host or scan.
2. **Hard kill-switch (configurably disabled):**
   - Must support permanent fail-closed disable via **config file** (`lan.disabled = true`) AND **environment variable** (`MP_DISABLE_LAN=1`; Blackbird also honors `BLACKBIRD_DISABLE_LAN=1`).
   - When disabled, any CLI/TUI/MCP attempt to host, scan, or join a LAN party MUST fail closed immediately without opening any UDP/mDNS socket.
   - **MCP safety:** Local stdio MCP tools (`mp-outpost mcp`) MUST NEVER be able to start a LAN host or disable PIN/Safety Number checks autonomously; LAN host/join/trust are human-initiated terminal/TUI actions only.
3. **Auto-timeout & shut off when idle:**
   - **Host beacon timeout (default: `300s` / 5 min, configurable via `--timeout <sec>`, hard cap `1800s`):** If no remote peer joins before the timer expires, the host automatically stops mDNS advertising, closes its LAN discovery listener, and exits cleanly (`lan_host_timeout`). Even after peers join, mDNS advertisement MUST stop once the lobby is locked (`--lock`) or idle timeout fires.
   - **Scan timeout (default: `15s`, configurable up to `60s`):** If no LAN parties are discovered within the window, scanning stops automatically and closes the multicast socket.
4. **Configurably require a user-provided PIN:**
   - Supported via **config file** (`lan.require_pin = true`) and CLI/TUI flag (`--require-pin` / `--pin-stdin` / interactive hidden `/dev/tty` prompt).
   - **Zero secrets on argv:** PINs MUST be read from `/dev/tty` hidden prompt or `--pin-stdin` — NEVER accepted via `--pin <value>` CLI arguments (keeping `ps` and shell history clean).
   - **Constant-time challenge-response inside TLS 1.3 (never plaintext on wire):**
     - PIN verification happens *after* the `iroh` QUIC + TLS 1.3 Mutual Ed25519 RPK handshake completes (so passive Wi-Fi sniffers see nothing).
     - Host sends a fresh 32-byte random `host_nonce`.
     - Joiner responds with `proof = BLAKE3_keyed(key = BLAKE3_derive("mp1-lan-pin-v1", utf8_nfc(pin)), msg = "mp1-lan-join" || lan_party_id || host_pubkey || joiner_pubkey || host_nonce)` (32 bytes), compared in constant time.
     - **Brute-force lock:** Host enforces max **5 failed PIN attempts** per `(joiner_pubkey, source_ip)` and max **15 total failed attempts** per lobby before tearing down the lobby.
5. **No silent trust — Safety Number pinning stays mandatory:**
   - LAN discovery (mDNS/UDP) is **untrusted** (anyone on the same Wi-Fi can spoof advertisements).
   - Existing pinned peers (`~/.config/mp-outpost/peers` / Blackbird peer store) are recognized automatically by their Ed25519 `root_pubkey` + Safety Number.
   - Unpinned peers require explicit interactive terminal/TUI confirmation of their canonical **Safety Number** (or LAN fingerprint `SP44-...` computed with the exact same `compute_safety_number` algorithm, using `account_id = 0` for unregistered local-only LAN identities).
6. **Unlocked-laptop & walk-up attack guard (`lan.require_local_auth` + system policy):**
   - To defeat an attacker (or rogue local script) sitting at an unlocked terminal, support configurable **local OS presence verification** (`lan.require_local_auth = true`) before starting a LAN host, joining a LAN lobby, or pinning a new LAN peer:
     - **macOS:** Native `LocalAuthentication` (`LAContext` with `LAPolicy.deviceOwnerAuthentication` — prompts Touch ID or macOS account password natively; the client binary never touches the OS password), falling back to `sudo -k && sudo -v` on headless SSH sessions.
     - **Linux:** PAM / `sudo -k && sudo -v` (always `-k` first so cached sudo timestamps cannot be reused by a walk-up attacker!) or optional local Argon2id unlock passphrase for non-sudoers.
   - **Tamper-resistant system policy (optional):** Clients MUST check `/etc/multiplayer/lan.toml` (root-owned, if present) **before** user config and treat system-level `disabled = true`, `require_pin = true`, or `require_local_auth = true` as non-overridable lower bounds—preventing a walk-up attacker or local agent from simply editing `~/.config` to turn protections off.

---

## 2. Works With or Without an Online Invite

- **Registered `multiplayer.tech` user:** Uses existing Ed25519 identity, `@handle`, and canonical Safety Number. Friends already pinned from online mode work seamlessly on LAN.
- **Unregistered / offline user (no invite needed):** Generates or reuses a local-only `0600` Ed25519 LAN identity (`display_name` + local pubkey + Safety Number with `account_id = 0`) so anyone can try Blackbird / Outpost multiplayer immediately at a hackathon, office, home lab, or plane Wi-Fi.

---

## 3. Discovery & Transport Interop Contract (`mp1-lan/1`)

### A. Discovery Layer (mDNS + Quake-Style Direct `ip:port` Fallback)
- **mDNS Service Type:** `_mp1-lan._udp.local.` (RFC 6762/6763; compatible with `iroh` local mDNS / standard Bonjour/Avahi/embedded mDNS).
- **Minimal TXT Record (zero secrets, bounded <= 256 B):**
  - `v=1` (protocol version)
  - `id=<16-hex random lan_party_id>`
  - `name=<1..32 printable ASCII lobby name>`
  - `host=<1..32 printable ASCII handle or display name>`
  - `pk=<base64url 32-byte Ed25519 host pubkey>`
  - `pin=<0|1>` (advertises whether host requires a PIN; never carries the PIN or a hash of it!)
  - `alpn=blackbird-mp/1`
- **Direct IP Fallback (Tailscale / WireGuard / routed VLANs where multicast does not cross subnets):**
  - Host prints its direct LAN `ip:port` + `pk` fingerprint when started (`lan host` prints a copyable 1-liner).
  - Joiner can bypass mDNS completely: `lan join <ip:port> [--host-pk <b64u>]`.

### B. Encrypted P2P Transport (`iroh` v1.5.0 Direct LAN Mode)
- Reuses the **exact same** `iroh` v1.5.0 QUIC + TLS 1.3 Mutual Ed25519 RPK transport and `blackbird-mp/1` party/board wire protocol as online mode — with **relay disabled (`no_relays` / local LAN endpoints only)** and zero calls to `api.multiplayer.tech` or `relay.multiplayer.tech`.
- Host acts as the in-memory `Party` coordinator for the LAN lobby (enforcing `max_members <= 12`, PIN challenge-response, kick/lock, and clean teardown when the host exits).

---

## 4. Proposed CLI & TUI Surface

```text
# Blackbird (CLI + live TUI /lan)
blackbird lan host [--name "quake-night"] [--require-pin] [--pin-stdin] [--timeout 300]
blackbird lan scan [--timeout 15]
blackbird lan join <lobby_id|ip:port> [--pin-stdin]

# Outpost (mp-outpost)
mp-outpost lan host [--name "quake-night"] [--require-pin] [--pin-stdin] [--timeout 300]
mp-outpost lan scan [--timeout 15]
mp-outpost lan join <lobby_id|ip:port> [--pin-stdin]
```

**Config keys (both clients):**
```toml
[lan]
disabled = false            # true = hard kill-switch (also MP_DISABLE_LAN=1)
require_pin = false         # true = refuse to host without a user-provided room PIN
require_local_auth = false  # true = require fresh Touch ID / OS password (or sudo -k -v) before LAN host/join/pin
idle_timeout_sec = 300      # auto-stop hosting if 0 peers join (max 1800)
scan_timeout_sec = 15       # auto-stop scanning if 0 lobbies found (max 60)
# Optional root-owned /etc/multiplayer/lan.toml acts as a non-overridable policy floor.
```

---

## 5. Impact on `multiplayer.tech` Control Plane & Site

- **Control Plane / Relay:** **Zero changes required** (`LAN Party!` is 100% peer-to-peer local).
- **Site & Docs (once both clients ship & pass cross-client LAN E2E):** Update `/`, `/downloads/`, and `/blackbird/with-people/` so anyone can experience live encrypted Blackbird ↔ Outpost multiplayer immediately on their LAN without waiting for an online invite.

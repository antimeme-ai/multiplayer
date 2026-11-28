# `multiplayer.tech` Identity Portability Specification (v1)

**Status:** Frozen server & wire contract (`db/control/0003_device_links.sql`, `crates/mp-protocol`, `api.multiplayer.tech`).  
**Scope:** Cross-client interoperability between **Blackbird** (C++23), **Outpost** (`mp-outpost`, Rust), and **`api.multiplayer.tech`** with **zero server-held plaintext root keys** and **zero silent Safety Number changes**.

---

## 1. Security Model & Three-Tier Recovery Guarantee

| Scenario | Mechanism | Server learns root key? | Safety Number preserved? |
|---|---|---|---|
| **Add a 2nd machine (laptop, workstation, `mp-outpost` sidecar)** | **Primary-Initiated 1-Command Device Linking** (`POST /v1/device-links/{create,claim,inspect,approve,poll}`). Primary `.root` machine initiates the link code, new machine claims it with its own Ed25519 device keypair, both machines independently compute the 128-bit `mpdevfp2:` fingerprint, and primary signs a 30-day `COSE_Sign1` CWT locally. | **No** | **Yes** |
| **Lost current machine BEFORE linking a 2nd device (normal backup path)** | **Tier 1 Recovery Kit:** Canonical `mprk1_...` Recovery Key (or passphrase-encrypted `.mpkey` file) saved at registration in a password manager / offline backup. Reconstructs the exact Ed25519 root key locally, calls `POST /v1/accounts/recover-lookup`, enrolls new laptop, and revokes lost laptop. | **No** | **Yes** |
| **Optional cloud backup (roadmap, post-email verification)** | **Tier 2 Zero-Knowledge Vault:** Client encrypts root seed with Argon2id + AES-256-GCM; retrieval gated by email OTP + hard 5-attempt lockout. | **No** | **Yes** |
| **Catastrophic total loss (lost machine AND lost Recovery Key)** | **Tier 3 Loud Account Reset / Re-Key (roadmap):** Explicit re-key to a brand-new root keypair after out-of-band/email verification. | **No** | **No (deliberately rotates loudly — peers must re-pin Safety Number)** |

---

## 2. Canonical Root Recovery Key (`mprk1_...`)

Standards-only encoding of a 32-byte Ed25519 root private seed (implemented in `crates/mp-protocol/src/crypto.rs`):

- **Payload (34 bytes):** `root_seed[32] || SHA-256("mp-recovery-v1:" || root_seed)[0..2]`
- **Bit encoding:** 272 payload bits + **3 trailing zero bits** = 275 bits = **55 uppercase Crockford Base32 symbols** (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, MSB-first RFC 4648 bit order).
- **Display format (71 ASCII chars):** Prefix `mprk1_` followed by 11 groups of 5 characters joined by `-`:
  ```text
  mprk1_XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
  ```
- **Parser rules:**
  - **MUST** enforce ASCII-only and `len <= 128` BEFORE trimming.
  - Accepts case-insensitive ASCII, ignores `-` and ASCII whitespace (`is_ascii_whitespace()`), and accepts Crockford typo aliases (`O->0`, `I/L->1`) in the body after `mprk1_`.
  - **MUST** reject non-zero trailing 3 padding bits (canonical encoding) and **MUST** verify the 2-byte SHA-256 checksum (`SHA-256("mp-recovery-v1:" || root_seed)[0..2]`). Note: the 16-bit checksum catches accidental transcription errors (random false-accept rate `1/65536`); it is an error-detection code, not an authentication tag.
  - **MUST** zeroize temporary key buffers (`payload`, `symbols`, intermediate seed copies) before returning.
- **Client UX rule (mandatory):**
  - `register` **MUST** display the user's `mprk1_...` Recovery Key (or prompt to export `.mpkey`) immediately after registration and warn the user to store it in a password manager or offline backup.
  - Recovery keys **MUST NEVER** be accepted on `argv` (stdin / interactive TTY / file only) and **MUST NEVER** be logged or sent to `https://multiplayer.tech/mcp` (the MCP server refuses `mprk1_...` including space/newline-folded and unprefixed 55-char forms, `mpdl1_...`, `BEGIN ... RECOVERY/PRIVATE KEY`, and unarmored `.mpkey` headers).

### Golden Cross-Client Test Vectors (Verified in Rust & Python)

- **`mprk1_` Recovery Key:**
  - `root_seed` (32 bytes): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
  - `checksum` (`SHA-256("mp-recovery-v1:" || root_seed)[0..2]`): `6680`
  - Canonical `mprk1_`:
    ```text
    mprk1_000G4-0R40M-30E20-9185G-R38E1-W8124-GK2GA-HC5RR-34D1P-70X3R-FPD00
    ```
- **Device-Link Fingerprint (`mpdevfp2:`, 128-bit):**
  - `device_pubkey` (32 bytes): `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737`
  - `SHA-256("mpdevfp2:" || device_pubkey)[0..16]` formatted as 4 groups of 8 lowercase hex chars joined by `-` (35 ASCII chars):
    ```text
    ad1a8375-03ecc659-ad64922d-16cf6eb6
    ```
- **Canonical Safety Number (`mp-safety-v1:`):**
  - `account_id`: `1001`, `root_pubkey`: `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737`
  - Safety Number: `SP44-BGDF-SWJH-YXTV-ZWXT-MNGX-P342-B0TV`

---

## 3. Portable Encrypted Recovery File (`.mpkey`, v1 — Client-Side Offline Spec)

For users who prefer a passphrase-protected file portable between Blackbird and `mp-outpost`:

- **Passphrase Encoding:** UTF-8 normalized with Unicode **NFC** prior to KDF input. Writers **SHOULD** warn on passphrases shorter than 12 characters.
- **Key Derivation:** RFC 9106 **Argon2id**, **version `0x13`** (v1.3), empty secret (`K = ""`), empty associated data (`X = ""`), 16-byte CSPRNG `salt`, 32-byte output key.
  - **Writers MUST emit exact v1 parameters:** `m = 65536` KiB (64 MiB), `t = 3`, `p = 1`.
  - **Readers MUST validate header bounds BEFORE allocating KDF memory:** reject any file where `magic != b"MPKEY1\0\0"`, or `m < 65536 || m > 524288`, or `t < 3 || t > 16`, or `p < 1 || p > 8`, or where the armored PEM exceeds `4096` bytes, or where decoded binary length is `< 64` bytes or `> 1024` bytes.
- **Encryption:** **AES-256-GCM** (12-byte CSPRNG `nonce`, 16-byte auth tag).
- **AAD:** `"mpkey-v1:" || salt[16] || m_le32 || t_le32 || p_le32`.
- **Container Binary Layout:**
  ```text
  b"MPKEY1\0\0" (8 bytes; reserved bytes 6..8 MUST be 0x00, 0x00)
  || salt[16]
  || m_le32[4]
  || t_le32[4]
  || p_le32[4]
  || nonce[12]
  || ciphertext[N]
  || tag[16]
  ```
  PEM-armored canonical Base64 wrapped in:
  ```text
  -----BEGIN MULTIPLAYER RECOVERY KEY-----
  ...
  -----END MULTIPLAYER RECOVERY KEY-----
  ```
- **Plaintext Parsing (strictly AFTER AEAD tag verification succeeds):**
  - Strict UTF-8 JSON object with exact keys (reject unknown keys and duplicate keys):
    `{"v":1,"account_id":<u64|null>,"handle":<string|null>,"root_seed_b64":"<44-char canonical base64>"}`
  - `v` MUST equal `1`; `root_seed_b64` MUST decode canonically to exactly 32 bytes.
- **File permissions:** Written strictly with `0600` permissions via atomic temp-file rename in the target directory.

---

## 4. Account Recovery Lookup (`POST /v1/accounts/recover-lookup`)

Allows a fresh machine holding ONLY a `mprk1_...` Recovery Key (without remembering `account_id` or `@handle`) to rediscover its account, enroll itself, and revoke a lost device:

- **Auth:** Standard RFC 9421 + RFC 9530 signed by the recovered **root Ed25519 private key** with:
  - `keyid = "rec." || hex_lower(SHA-256(root_pubkey)[0..16])` (36 chars total; enforced both inside `mp-protocol::verify_rfc9421_request` and the API gateway).
- **Request:** `POST https://api.multiplayer.tech/v1/accounts/recover-lookup`
  ```json
  { "root_pubkey_b64": "<32-byte base64>" }
  ```
- **Server invariants:**
  - Recomputes `nowMs` after bounded body read.
  - Verifies strict Ed25519 signature BEFORE querying D1 (zero account-existence oracle).
  - Verifies `expectedRootPubkey === account_meta.root_pubkey`, enforces DO clock freshness (`retainUntilMs > doNowMs`), and records linearizable root nonce replay inside `AccountDO.consumeRootRecoveryLookup` (`nonce_replay_root`).
- **Response (`200 OK`):**
  ```json
  {
    "account_id": 1234567890,
    "handle": "antimeme",
    "root_pubkey_b64": "...",
    "safety_number": "SP44-...",
    "devices": [ ... ]
  }
  ```
- **Client recovery sequence:**
  1. Decode `mprk1_...` -> derive `root_sk`, `root_pk`.
  2. Call `POST /v1/accounts/recover-lookup` -> obtain `account_id`, `handle`, `safety_number`, existing `devices`.
  3. Generate a fresh local device keypair + sign a 30-day `COSE_Sign1` CWT locally with `root_sk`.
  4. Call `.root`-signed `POST /v1/devices` to enroll the new machine.
  5. Prompt user interactively to revoke any lost/stolen devices via `.root`-signed `DELETE /v1/devices/<lost_device_id>`.

---

## 5. Primary-Initiated, `AccountDO`-Authoritative Device Linking (`POST /v1/device-links/*`)

Device Linking is **strictly Primary-Initiated** and **authoritatively owned by `AccountDO`** (D1 `device_link_routes` stores only a minimal `(link_code_hash -> account_id, expires_at_ms)` routing pointer inserted exclusively by `.root`-authenticated accounts). This design eliminates device-code phishing (nobody can push a code at a victim's primary), cross-account `/inspect` leakage, wrong-account hijacking, unauthenticated D1 write DoS, D1/DO split-brain orphan devices, and `/claim`/`/poll` replay.

All five endpoints are protected by Cloudflare WAF `http_ratelimit`, per-IP/per-account isolate buckets, and `AccountDO` quotas (`<= 3` active links per account, 5-minute TTL, `<= 256` durable `device_link_nonces`).

All `device_label` fields across `/register`, `/v1/devices`, and `/v1/device-links/*` are restricted to **printable ASCII `0x20..0x7e` (`<= 64` chars)** to prevent C1/BiDi terminal spoofing.

### Step A — Primary (`.root`) machine creates link code (`POST /v1/device-links/create`)
- **Auth:** Standard RFC 9421 **`.root` signature ONLY** (`keyid = "<account_id>.root"`). Device keys receive `403 root_key_required`.
- **Body:** `{"device_label": "workstation"}` (optional suggested printable-ASCII label, `<= 64` chars).
- **Server invariants:**
  - Enforces `<= 3` active links per account and active devices `< 8` inside `AccountDO.createDeviceLink`.
  - Generates a uniform CSPRNG 40-bit Crockford Base32 `link_code` (`XXXX-XXXX`), stores state in `AccountDO.device_links` (`status = 0`), and inserts the routing pointer in D1 `device_link_routes` (compensating with `cancelDeviceLink` on collision/error).
- **Response (`201 Created`):**
  ```json
  {
    "link_code": "W4K9-M2P7",
    "expires_at_ms": 1795454100000
  }
  ```

### Step B — New machine claims link code (`POST /v1/device-links/claim`)
- **Auth:** RFC 9421 PoP signed by the new machine's fresh `device_sk` with `keyid = "link." || hex_lower(SHA-256(device_pubkey)[0..16])` (bound inside `mp-protocol`).
- **Body:** `{"link_code": "W4K9-M2P7", "device_pubkey_b64": "<32B base64>", "device_label": "workstation"}` (`link_code` accepts Crockford typo aliases `O->0`, `I/L->1`).
- **Server invariants:**
  - Looks up `account_id` in D1 `device_link_routes` (read-only).
  - Inside `AccountDO.claimDeviceLink`: enforces durable PoP nonce replay (`device_link_nonces`), atomically transitions `status = 0 -> 1` (single claimer — second claimer gets `404`), binds `device_pubkey` and CSPRNG `poll_token_hash`, and leaks **zero** `account_id`, `handle`, or `root_pubkey`.
- **Response (`200 OK`):**
  ```json
  {
    "poll_token": "mpdl1_<43-char base64url>",
    "device_fingerprint": "ad1a8375-03ecc659-ad64922d-16cf6eb6",
    "expires_at_ms": 1795454100000
  }
  ```
- **Client requirement:** The new machine **MUST** compute its own 128-bit `mpdevfp2:` fingerprint locally from its own `device_pubkey` and display it to the user (the server's `device_fingerprint` field is informational only).

### Step C — Primary (`.root`) machine inspects claimed link (`POST /v1/device-links/inspect`)
- **Auth:** Standard RFC 9421 **`.root` signature ONLY** (`keyid = "<account_id>.root"`). Strictly scoped to the caller's own `AccountDO` (foreign accounts always receive `404`).
- **Body:** `{"link_code": "W4K9-M2P7"}`.
- **Responses (`200 OK`):**
  - Before new device claims: `{"state": "waiting_for_device", "suggested_label": "...", "created_at_ms": ..., "expires_at_ms": ...}`
  - After new device claims:
    ```json
    {
      "state": "pending_approval",
      "device_pubkey_b64": "<32B base64>",
      "device_fingerprint": "ad1a8375-03ecc659-ad64922d-16cf6eb6",
      "device_label": "workstation",
      "requester_country": "US",
      "created_at_ms": 1795453800000,
      "expires_at_ms": 1795454100000
    }
    ```
- **Client UX requirement:** The primary machine **MUST** compute the 128-bit `mpdevfp2:` fingerprint **locally** from `device_pubkey_b64` (ignoring the server's informational `device_fingerprint` field), display the escaped `device_label`, `requester_country`, and locally computed 128-bit fingerprint on `/dev/tty`, and require the user to verify it matches the new machine before signing the CWT.

### Step D — Primary (`.root`) machine approves (`POST /v1/device-links/approve`)
- **Auth:** Standard RFC 9421 **`.root` signature ONLY**.
- **Body:**
  ```json
  {
    "link_code": "W4K9-M2P7",
    "device_pubkey_b64": "<exact inspected pubkey>",
    "device_cwt_b64": "<COSE_Sign1 CWT signed by root_sk>",
    "device_label": "workstation"
  }
  ```
- **Server invariants (ONE atomic `AccountDO` SQLite transaction):**
  - Verifies `status = 1` and `device_pubkey_b64` matches the claimed pubkey byte-for-byte (`409 device_pubkey_mismatch` on swap attempt).
  - Verifies strict pubkey, `COSE_Sign1` CWT signature/expiry under `account_meta.root_pubkey`, active device cap (`< 8`), and active pubkey uniqueness.
  - Atomically inserts into `devices` AND updates `device_links` (`status = 1 -> 2`) in a **single `transactionSync`** — zero orphaned devices, zero split-brain!
- **Response (`200 OK`):** `{"approved": true, "account_id": ..., "device_id": ..., "device_label": ..., "device_fingerprint": "ad1a8375-...", "cwt_expires_ms": ...}`.

### Step E — New machine collects CWT (`POST /v1/device-links/poll`)
- **Auth:** RFC 9421 PoP signed by the new machine's `device_sk` (`keyid = "link.<32hex>"`) with a fresh nonce per poll.
- **Body:** `{"link_code": "W4K9-M2P7", "poll_token": "mpdl1_...", "device_pubkey_b64": "<32B base64>"}`.
- **Server invariants (ONE atomic `AccountDO` SQLite transaction):**
  - Enforces durable PoP nonce replay (`device_link_nonces` -> `401 replay`).
  - Matches all three of `link_code_hash`, `poll_token_hash`, and `device_pubkey`.
  - Reads **live** `account_meta.handle`, `account_meta.root_pubkey`, and **live** `devices` (`cwt_bytes`, `cwt_expires_ms`, `revoked_at_ms`). If the device was revoked or the account suspended before delivery, deletes the link row and returns `404`.
  - Transitions `status = 2 -> 3` (`collected`) and caps `expires_at_ms = min(expires_at_ms, doNowMs + 60_000)` so the same device can idempotently retry with a fresh nonce for up to 60s if the `200 OK` response drops over flaky Wi-Fi.
- **Responses:**
  - `202 Accepted`: `{"status": "pending", "expires_at_ms": ...}`
  - `200 OK`: `{"status": "approved", "account_id": ..., "handle": ..., "device_id": ..., "root_pubkey_b64": ..., "device_cwt_b64": ..., "cwt_expires_ms": ..., "safety_number": "SP44-..."}`
  - `404 Not Found`: `{"error": "invalid_or_expired_link"}`
- **Client verification requirement:** The new machine **MUST** verify the returned `device_cwt_b64` against `root_pubkey_b64` and its own `device_pubkey`, recompute `safety_number` locally, and display `@handle` + `safety_number` to the user before persisting credentials.

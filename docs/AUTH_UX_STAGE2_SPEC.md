# Auth UX Stage 2 Spec — Friendly CLI `login` / `add-device` & Emergency Kit

**Status:** Proposed cross-client UX contract for **Blackbird** & **Outpost** (`v0.3.0`)  
**Companion Research:** [`papers/2026-11-23-auth-ux-research.md`](../papers/2026-11-23-auth-ux-research.md)  
**Prerequisite (All Live Today):**
- Stage 1 WebAuthn Passkeys on `https://multiplayer.tech/account/` (live)
- Identity Portability v1 endpoints on `https://api.multiplayer.tech` (`POST /v1/accounts/recover-lookup`, `POST /v1/device-links/{create,claim,inspect,approve,poll}`) (live)
- Full `v0.2.0` bit-exact `.mpkey` & `mprk1_...` parity between Blackbird and Outpost (live)

---

## 1. Goal

Keep **100% of our cryptographic invariants** (zero server-held plaintext root keys, zero passwords, zero silent Safety Number swaps, short-lived revocable per-device CWTs) while collapsing multi-command crypto subcommands into **two human-normal verbs** that feel like `tailscale up` / `gh auth login` and 1Password's Emergency Kit.

---

## 2. Two Human-Normal Verbs (Thin Wrappers Over Live `v0.2.0` Primitives)

Existing granular commands (`blackbird online devices link ...`, `mp-outpost device link ...`, `account recover`, etc.) remain supported for scripting and automation. Stage 2 adds two top-level guided verbs:

### A. `blackbird login` / `mp-outpost login`
Checks local keystore state first:
- **Already logged in & CWT valid:** prints `@handle`, device label, CWT expiry, and Safety Number (and offers `--web` to open `/account/login` or approve a browser code directly).
- **No local identity yet:** presents a clean interactive 3-option menu (never requiring users to remember separate `register` vs `link join` vs `recover` commands):
  1. **I have an invite (`mpinv1_...`)** → prompts for invite (hidden/TTY, never argv) + `@handle` + machine label → runs registration → immediately offers **Emergency Kit** backup + optional `web approve` / Passkey link.
  2. **Link to another machine I already use** → prompts for the 8-char code (`XXXX-XXXX`) from `add-device` on the primary machine → runs `device link join` → displays the short 4-group visual check alongside full 128-bit `mpdevfp2:` → completes automatically when primary approves.
  3. **Recover a lost account** → accepts either an `.mpkey` file path or `mprk1_...` Recovery Key (hidden/TTY) → calls `POST /v1/accounts/recover-lookup` → enrolls this machine → lists existing devices and offers one-prompt revocation of the lost laptop!

### B. `blackbird add-device` / `mp-outpost add-device`
Thin interactive wrapper around `devices link create` / `device link create`:
- Requires local `.root` key (or prompts for `.mpkey`/`mprk1_` if invoked on a device-only machine).
- Mints a short-lived link code (`XXXX-XXXX`), displays:
  - Copy-paste 1-liner for the second machine (`blackbird login --code XXXX-XXXX` / `mp-outpost login --code XXXX-XXXX`),
  - Optional terminal ASCII QR code containing ONLY the opaque link code (never root keys or account IDs).
- Polls `/inspect` cleanly, prints the new machine's label + 128-bit `mpdevfp2:` fingerprint, confirms interactively, signs the 30-day CWT locally, and approves.

---

## 3. 1Password-Style Emergency Kit (`emergency-kit`)

Instead of dumping a scary 71-character `mprk1_...` string into scrollback where users lose it or leave it in terminal history:

- Offer `--save-emergency-kit <path.html>` (or `blackbird online emergency-kit` / `mp-outpost account emergency-kit`) writing an **atomic `0600` self-contained offline HTML card** (zero external URLs, zero JS, print-ready CSS):
  - Displays: `@handle`, immutable `account_id`, canonical Safety Number (`SP44-...`), canonical `mprk1_...` Recovery Key formatted in scannable blocks, offline recovery command (`blackbird login` / `mp-outpost login`), and date created.
  - Prints a clear reminder: *"Save this file into 1Password / Apple Passwords or print it, then securely delete the temporary file from disk (`rm <path>`)."*
  - **Hard rule:** NEVER auto-write an unencrypted Emergency Kit silently to `~/Downloads` without explicit user path/confirmation.

---

## 4. Non-Goals (Deferred to Stage 3)

- Zero-knowledge cloud-stored recovery blobs (Passkey `PRF` + Argon2id multi-wrapper vault in `AccountDO` with `127.0.0.1` loopback unwrap) and verified email binding remain **Stage 3** once Stage 2 CLI ergonomics and real external beta feedback are validated.

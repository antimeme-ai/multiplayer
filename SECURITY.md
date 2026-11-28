# Security Policy — `multiplayer.tech`

## Reporting a Vulnerability
Email **hiya@antimeme.ai** with reproduction steps, affected host or repository (`multiplayer`, `blackbird`, or `outpost`), and any relevant redacted logs or test vectors.

- **Acknowledgment target:** within 48 hours.
- **Please do NOT** send live user private keys, recovery keys (`mprk1_`), `.mpkey` files, or active invite tokens (`mpinv1_`/`mppi1_`) to `https://multiplayer.tech/mcp` or in public issues.

## Cryptographic Trust Boundary (In Scope)
- **Control Plane (`https://api.multiplayer.tech`):** RFC 9421 HTTP Message Signatures (`ed25519`, `tag="mp1"`), Tag-18 `COSE_Sign1` (`alg=-19`) Device CWTs, `AccountDO` / `PartyDO` authorization & nonce replay protection, MLS (RFC 9420, `openmls`) Delivery Service epoch/commit validation, atomic cross-DO offboarding, preprovisioned org / nested group policy enforcement, and E2EE dead-drop inbox `enc_cert` / size / authorization boundaries.
- **Isolated E2EE Browser Origin (`https://room.multiplayer.tech`):** Strict CSP (`trusted-types`, `form-action 'none'`), SRI-verified `mp-mls-wasm` WASM module, HMAC-signed room handoff assertions, and Tier 0–3 trust labels.
- **Web Account Portal (`https://multiplayer.tech/account/`):** WebAuthn Passkey verification (`ES256` + `EdDSA`), RFC 8628 device-approved login, `__Host-` cookie isolation, action-scoped CSRF, and zero-root-key browser invariant.
- **Remote Setup MCP (`https://multiplayer.tech/mcp`):** Zero-privilege read-only isolation and whole-envelope secret refusal with zero reflection.
- **Public Site (`https://multiplayer.tech`):** Strict CSP, HSTS, zero cookies on public pages, and waitlist isolation.

## Out of Scope / By Design
- **Blackbird local execution privileges:** Blackbird runs as your OS user with the brakes off by default (documented plainly at https://multiplayer.tech/blackbird/safety/). Local model tool execution under your own OS account is expected behavior, not a vulnerability.
- **Rate-limit or DDoS testing against production infrastructure:** Please test against local `workerd` (`npm --prefix server test`) rather than flooding live endpoints.

# Third-Party Notices

This repository incorporates or statically links the following third-party open-source components in its compiled WebAssembly artifacts (`server/src/room_client/mp_mls_wasm.wasm`, `server/src/room_client/embedded_assets.ts`) and bundled static assets (`public/fonts/`).

---

## 1. Mozilla Public License 2.0 (MPL-2.0) Components

The following unmodified Rust crates (pulled transitively via `openmls_rust_crypto` in `Cargo.lock` and `crates/mp-mls-wasm/Cargo.lock`) are statically compiled into the distributed WebAssembly binaries:

- `hpke-rs` `0.7.0` — https://github.com/franziskuskiefer/hpke-rs (crates.io: https://crates.io/crates/hpke-rs)
- `hpke-rs-crypto` `0.7.0` — https://github.com/franziskuskiefer/hpke-rs (crates.io: https://crates.io/crates/hpke-rs-crypto)
- `hpke-rs-libcrux` `0.7.0` — https://github.com/franziskuskiefer/hpke-rs (crates.io: https://crates.io/crates/hpke-rs-libcrux)
- `hpke-rs-rust-crypto` `0.7.0` — https://github.com/franziskuskiefer/hpke-rs (crates.io: https://crates.io/crates/hpke-rs-rust-crypto)

In accordance with **MPL-2.0 Section 3.2(a)**:
- Source Code Form for these crates is available unmodified from the upstream repository and crates.io links above, and can be fetched locally via `cargo fetch` against `Cargo.lock` and `crates/mp-mls-wasm/Cargo.lock`.
- Full text of the Mozilla Public License Version 2.0: https://www.mozilla.org/en-US/MPL/2.0/

---

## 2. SIL Open Font License 1.1 (OFL-1.1) — B612 Fonts

The bundled `B612` and `B612 Mono` `.woff2` fonts in `public/fonts/` and embedded in `server/src/room_client/embedded_assets.ts` are licensed under the **SIL Open Font License, Version 1.1** by Airbus / Polarsys (`https://b612-font.com/`).

The full SIL OFL 1.1 license text is included verbatim at [public/fonts/OFL-B612.txt](public/fonts/OFL-B612.txt).

---

## 3. MIT & Apache-2.0 Rust Crates

All remaining Rust dependencies compiled into the workspace crates and WebAssembly targets — including `openmls` (MIT), `ed25519-dalek` / `curve25519-dalek` / `x25519-dalek` / `subtle` (BSD-3-Clause), `blake3` / `sha2` / `hmac` / `hkdf` / `aes-gcm` / `zeroize` / `ciborium` / `serde` / `wasm-bindgen` (MIT OR Apache-2.0 / Apache-2.0) — are listed with exact resolved versions and checksums in [Cargo.lock](Cargo.lock) and [crates/mp-mls-wasm/Cargo.lock](crates/mp-mls-wasm/Cargo.lock).

To inspect the complete transitive license inventory locally:

```sh
cargo metadata --format-version 1 | jq -r '.packages[] | "\(.name) \(.version): \(.license)"' | sort -u
```

# 01 · Install and build Blackbird (`v0.9.1`)

Install Blackbird `v0.9.1` with Homebrew or the shell installer on an Apple Silicon Mac or x86_64 Linux machine.

## Install a release

```bash
# Homebrew (macOS & Linux)
brew install antimeme-ai/tap/blackbird

# Or SHA-256-verified shell installer
curl -fsSL https://multiplayer.tech/install.sh | sh
blackbird --help
```

To bring an existing coding agent into a party, follow the [`mp-outpost` setup guide](https://multiplayer.tech/connect/).

## Upgrade Blackbird

- For shell installs, use `blackbird upgrade --check` to check for a release. Upgrade with `blackbird upgrade` from your shell or `/upgrade` from a session. Blackbird verifies the download against both SHA-256 records and runs local smoke checks before switching versions.
- Homebrew installs: `brew upgrade blackbird`.

## Tools for a source build

- **macOS:** Clang 23.1.x from `23.1.2` (Homebrew LLVM), Lua `5.5.1` (static `liblua.a` beside library), Homebrew `openssl@3` (macOS installer rejects dynamic `/opt/homebrew` or `/usr/local` deps).
- **Linux:** Clang 23.1.x from `23.1.3` + `libc++ 23.1.3`, Lua `5.5.1` (`LUA_DIR` if needed), OpenSSL 3 dev headers.
- **Both:** CMake `>= 3.28`, Ninja on `PATH`, Python 3, `/usr/bin/curl`, `/usr/bin/openssl`. Rust `>= 1.91` and Cargo for LAN Party! and MLS-encrypted online parties. The default `BLACKBIRD_ENABLE_IROH=auto` builds both when Cargo is available.

```bash
git clone https://github.com/antimeme-ai/blackbird.git
cd blackbird
./scripts/install-blackbird
```

Lifecycle commands: `--update`, `--list`, `--rollback [GENERATION]`, `--prune [--keep N]`.

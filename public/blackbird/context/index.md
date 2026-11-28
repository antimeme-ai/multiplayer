# 05 · Managing context

> Canonical HTML: https://multiplayer.tech/blackbird/context/
> Manual Index: https://multiplayer.tech/blackbird/index.md

You or the model can shorten what Blackbird sends to your provider. The original blocks stay on your machine, so you can restore them later.

Blackbird sends the current view with each request. That view consists of numbered blocks of instructions, messages, tool calls and results.

## Operations on blocks

- **Summarize:** Swaps a run of blocks for one short note; originals move intact to the archive.
- **Drop:** Removes blocks from the live view into the archive.
- **Restore:** Brings archived blocks back into the live view byte-for-byte.
- **Pin / Unpin:** Protects a block from being dropped or summarized.

Drop and summarize always leave instructions, pinned blocks, and open tool calls untouched. Compactions wait while prompt caches are warm and apply when cache goes cold, on provider switch, on overflow, or at turn end (pass `"apply": "now"` to apply immediately).

## Model tools and Lua API

- **Model tools:** `context_list`, `context_compact`, `context_read` (up to 65,536 bytes per read).
- **Lua API:** `blackbird.blocks()`, `blackbird.compact(args)`, `blackbird.read_block(id)`, `blackbird.pin(ids)`.

## Manual commands and the context workbench

- `/context` — List live blocks (JSON in plain mode).
- `/originals` — List live and archived blocks.
- `/inspect {"id": 12}` — View original content of a live or archived block.
- `/compact JSON` — Run compaction directly, e.g. `/compact {"op": "drop", "ids": [12, 13]}`.
- `/restore ID` — Restore an archived block by ID.
- `/stats` — Block sizes in bytes. Token counts come from the provider.
- `/workbench` — Split pane inside TUI (`F6` pin/unpin, `F7` drop/restore, `F8` apply now, `F9` toggle archived, `Ctrl-Left`/`Ctrl-Right` page).

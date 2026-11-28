# 06 · Driving Blackbird from programs

> Canonical HTML: https://multiplayer.tech/blackbird/other-programs/
> Manual Index: https://multiplayer.tech/blackbird/index.md

Use `--once` to run one turn from a script. Use `--application` to drive a session from another process across several turns.

## One-shot commands (`--once`)

```bash
blackbird --once 'Inspect this project and explain its build.' --effort medium
```

- Runs one turn in plain mode and exits.
- The model’s reply and anything else the turn program displays go to `stdout`. The session path, status lines, tool outcomes and warnings go to `stderr`.
- Pass `--session DIRECTORY` to reuse a session (one process per session), and pass an `--effort` supported by your provider.
- `SIGTERM` stops cleanly with exit status `143`.
- By default, tools run with your permissions, without pausing for confirmation.

## The application interface (`--application`)

```bash
blackbird --application
```

- Exchanges 4-byte big-endian length-prefixed `BBM2` packets (magic bytes `42 42 4d 02`, sizes 5 to 4,194,304 bytes) over `stdin`/`stdout`; diagnostics go to `stderr`.
- Malformed, oversized, or truncated frames close the connection immediately.
- **Commands you send:** `open` (first, replies `ready`), `turn` (`id`, `objective`, optional `observations`), `steer` (cancel + replace), `cancel`, `close` (flushes, emits `closed`, exits).
- **Events you receive:** `text`, `status`, `final` (`completed`, `cancelled`, `failed`), `error` (`message`, `final_follows`).
- Keep reading `stdout` until Blackbird exits. If your process stops reading, cancellation can stall. Closing `stdin` cancels the active turn.
- Full spec: https://github.com/antimeme-ai/blackbird/blob/master/docs/APPLICATION_INTERFACE.md

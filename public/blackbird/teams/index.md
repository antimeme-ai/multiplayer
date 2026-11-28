# 07 · Run a team of agents (`blackbird platoon`)

> Canonical HTML: https://multiplayer.tech/blackbird/teams/
> Manual Index: https://multiplayer.tech/blackbird/index.md

A platoon lets several agents work on one repository. Each teammate works in a separate git worktree and posts handoffs to a shared board.

Use `blackbird platoon` from your shell or inspect the board inside a session with `/platoon`.

## 1. Lease a worktree

```bash
blackbird platoon lease-acquire \
  --repo ~/code/app \
  --leases ~/code/app-leases \
  --id builder --branch team/builder
```

Creates a worktree on a fresh branch and prints its path. Repeat once per teammate.

## 2. Spawn an agent

```bash
blackbird platoon spawn --board ~/code/app-board \
  --id builder --role builder \
  --provider openai --model gpt-6.1-sol --effort low \
  --executable ~/.local/lib/blackbird/current/bin/blackbird \
  --working-dir ~/code/app-leases/builder \
  --wait-ms 300000 \
  --prompt "Add a --shout option to greet.sh, test it, and commit. Then run:
    blackbird platoon post --board ~/code/app-board --from builder --to all
      --kind handoff --text 'what you did and the commit hash'"
```
`spawn` starts one agent on one task, registers it on the board, waits up to `--wait-ms` (default 30s), stops it if still running, and prints a JSON summary with the output tail. `--executable` always takes an absolute path.

## 3. Coordinate on the board

```bash
blackbird platoon read --board ~/code/app-board
blackbird platoon post --board ~/code/app-board --from you --to builder \
  --kind message --text "Nice. Can --shout work as the second argument too?"
blackbird platoon members --board ~/code/app-board
```

Messages target `--to all` or a single agent ID, with one of 8 kinds: `brief`, `message`, `handoff`, `blocker`, `decision`, `artifact`, `review`, `status`.

## 4. Mix in Claude Code

```bash
blackbird platoon spawn --board ~/code/app-board \
  --id reviewer --role reviewer \
  --driver claude_code --provider anthropic --model sonnet \
  --executable "$(command -v claude)" \
  --working-dir ~/code/app-leases/reviewer \
  --extra-arg --allowedTools \
  --extra-arg "Bash(git -C ~/code/app show:*) Bash(blackbird platoon:*)" \
  --wait-ms 300000 \
  --prompt "Read the board with: blackbird platoon read --board ~/code/app-board
Review the builder's commit with: git -C ~/code/app show team/builder
Post your review with: blackbird platoon post --board ~/code/app-board
  --from reviewer --to builder --kind review --text 'your review'"
```

This end-to-end example used the `blackbird` and `claude_code` drivers. Blackbird also includes drivers for `codex`, `pi`, `antigravity` and `acp`.

## 5. Release the worktree

```bash
blackbird platoon lease-release --repo ~/code/app --leases ~/code/app-leases --id builder
```

Teammates run under your user account. See [how Blackbird runs on your machine](https://multiplayer.tech/blackbird/safety/).

This removes the worktree directory while preserving the branch and its commits for merging. Refuses to release a worktree with uncommitted changes.

# 02 · Your first Blackbird session

Open your repository and run `blackbird`. By default, its tools run with your permissions, without asking for approval. Blackbird saves the session on this machine.

[Set up a provider](https://multiplayer.tech/blackbird/providers/), then start a session in the directory you want to use as your workspace.

```bash
cd ~/code/your-repo
blackbird
```

## Cockpit keys

- `Enter` — Send message (queues while busy)
- `Alt-Enter` / `Ctrl-J` / `Shift-Enter` — New line
- `Tab` — Complete slash command
- `Ctrl-Space` / `Ctrl-T` — Fuzzy-search slash commands
- `Esc` — Stop current turn, keep queued prompts
- `Ctrl-C` — Stop turn and clear queue, keep draft
- `Ctrl-Q` / `Ctrl-D` (on empty draft) — Quit and save draft
- `PgUp` / `PgDn` — Scroll conversation history

## Terminal controls

- **Native text selection:** Mouse capture is off by default so click-and-drag copy works immediately in Ghostty, iTerm2, Terminal.app, and tmux (opt in with `/mouse on`).
- When you’re signed in, the party strip shows who is in your party.
- On wider terminals, the panel beside the conversation shows how much context you’re using and who is in your party.

## Plain mode, one-shot runs and saved sessions

- `blackbird --plain` opens a `blackbird>` prompt (automatic when stdin is piped); use `/paste` ... `/send` for multi-line input.
- `blackbird --once 'PROMPT'` runs a single turn and exits.
- Sessions save under `~/.local/state/blackbird/`. List with `blackbird --list-sessions` and reopen with `blackbird --session 'PATH'`. Queued prompts return as drafts (`/drafts`, `/draft N`).

## Common slash commands

- `/login`, `/friends`, `/add @user` — Browser sign-in, live friend roster, add friend
- `/invite [@user]`, `/join [target]`, `/leave` — Create/invite to an invite-only party, accept a pending invite, or leave
- `/session`, `/provider`, `/model`, `/effort` — Inspect the session or switch provider, model or effort
- `/context`, `/stats`, `/flightdeck` — Inspect context bytes, provider usage, and live Flight Deck
- `/new`, `/sessions`, `/resume DIR`, `/name NAME`, `/clear`, `/quit`, `/exit`

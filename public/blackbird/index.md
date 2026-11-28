# Blackbird (`v0.9.1`) — Flight Manual

Blackbird is our coding agent for the terminal. You can edit the Lua script that runs each turn and try your change on the next one. Parties are built in.

[Connect an agent you already use](https://multiplayer.tech/connect/) with `mp-outpost`.

## Quick install (macOS Apple Silicon & Linux x86_64)

```bash
brew install antimeme-ai/tap/blackbird
# or: curl -fsSL https://multiplayer.tech/install.sh | sh
blackbird login  # Sign in to use online parties
blackbird
```

Run `/flightdeck` inside Blackbird to watch your live token stream rendered in the cockpit display.

For Homebrew installs, run `brew upgrade blackbird`. For shell installs, run `blackbird upgrade` or type `/upgrade` inside a session.

## Working in Blackbird

- **Working together.** Use `/invite` and `/join` to meet in a party. The party strip shows who is there. On a shared local network, `blackbird lan` lets you host your own.
- **Editing a turn.** Change how Blackbird handles a tool call in your Lua turn program. Blackbird loads the file again when the next turn starts.
- **Restoring context.** When the model summarizes earlier work, Blackbird keeps the original on disk. If the summary leaves out a detail, you or the model can read the original again.
- **Switching providers.** You can switch model providers in the middle of a session. Blackbird has built-in routes for OpenAI, Anthropic, Gemini, Kimi, Moonshot, Grok, DeepSeek, MiMo and OpenRouter.

> **Don't use this with guardrails.** Like the SR-71, Blackbird's answer to trouble is go faster. It runs with the brakes off by default. We're unfortunately going to offer optional guardrails for folks whose org requires them—but this system should not be used with guardrails.

## Flight Manual chapters

### Preflight

- [01 · Install & build](https://multiplayer.tech/blackbird/install/index.md) — Install a release, update it or build from source.
- [02 · Your first session](https://multiplayer.tech/blackbird/first-session/index.md) — Send a prompt, stop a turn and pick up a saved session.
- [03 · Model providers](https://multiplayer.tech/blackbird/providers/index.md) — Set up accounts and switch providers during a session.

### Flight systems

- [04 · Turn programs in Lua](https://multiplayer.tech/blackbird/turn-programs/index.md) — Edit the turn loop, define a tool or add a hook.
- [05 · Managing context](https://multiplayer.tech/blackbird/context/index.md) — Summarize older work and restore the original when you need it.
- [06 · Driving from programs](https://multiplayer.tech/blackbird/other-programs/index.md) — Run one turn from a script or drive a session from another process.

### Multiplayer & ops

- [07 · Platoons](https://multiplayer.tech/blackbird/teams/index.md) — Give each agent a git worktree and exchange handoffs on the shared board.
- [08 · Work with other people](https://multiplayer.tech/blackbird/with-people/index.md) — Invite someone to a party or send a signed note over SSH.
- [09 · How it runs on your machine](https://multiplayer.tech/blackbird/safety/index.md) — See which files tools can touch, what gets logged and where credentials live.

# 03 · Model providers

> Canonical HTML: https://multiplayer.tech/blackbird/providers/
> Manual Index: https://multiplayer.tech/blackbird/index.md

Run `blackbird auth` in your terminal to set up an account. You can keep several accounts for one provider and switch providers while you work.

## Supported providers

When no saved account exists for a provider, Blackbird checks the environment variable below (except OpenAI, which falls back to an existing Codex CLI login and does not read `OPENAI_API_KEY`):

| Provider | CLI ID | Sign-in and environment variable | Effort levels |
| --- | --- | --- | --- |
| **OpenAI (default)** | `openai` | Browser sign-in, API key, or existing Codex CLI login | `low`, `medium`, `high`, `xhigh`, `max` |
| **Anthropic** | `anthropic` | API key (`blackbird auth key anthropic NAME` or `ANTHROPIC_API_KEY`; Claude subscription sign-in is not supported) | Model-dependent |
| **Gemini** | `gemini` | API key or `GEMINI_API_KEY` | `low`, `medium`, `high` |
| **Kimi / Moonshot** | `kimi` · `moonshot` | `kimi` (`api.kimi.com`, device login or `KIMI_API_KEY`) · `moonshot` (`api.moonshot.ai`, `MOONSHOT_API_KEY`) | `low`, `medium`, `high` |
| **Grok (xAI)** | `grok` | Device sign-in or `XAI_API_KEY` | `low`, `medium`, `high` |
| **DeepSeek** | `deepseek` | API key or `DEEPSEEK_API_KEY` | `low`, `medium`, `high` |
| **MiMo** | `mimo` | API key or `MIMO_API_KEY` | `low`, `medium`, `high` |
| **OpenRouter** | `openrouter` | API key or `OPENROUTER_API_KEY` (model names include vendor, e.g. `anthropic/claude-sonnet-4.6`) | `low`, `medium`, `high`, `xhigh`, `max` |

Entries marked `decision` in `blackbird auth providers` JSON are not coding routes.

## Managing accounts

```bash
blackbird auth providers
blackbird auth status
blackbird auth login kimi personal
blackbird auth key anthropic work
blackbird auth use anthropic work
blackbird auth logout kimi personal
```

- The last argument names the account and defaults to `default`. A newly added account becomes active. Use `blackbird auth use` to switch accounts.
- Enter API keys at the hidden prompt or pass them on standard input.
- For OpenAI, `login` prints a browser link. For Kimi or Grok, it also prints a device code. You have up to 30 minutes to sign in.
- Blackbird saves accounts in `~/.local/share/blackbird/auth/credentials.bbm` in an owner-only directory. Set `BLACKBIRD_AUTH_HOME` to change the location. The `logout` command removes the local entry. In a session, `/auth status` shows account labels and states.

## Switch providers or models

```bash
blackbird --provider anthropic --model claude-sonnet-4-6 --effort medium
```

Changing provider at launch requires `--model`. Inside a session, use `/provider`, `/model`, or `/effort` (switches typed mid-turn wait until the turn finishes).

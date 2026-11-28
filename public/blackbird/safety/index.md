# 09 · How Blackbird runs on your machine

By default, Blackbird runs tools as your operating-system user without asking for confirmation. A tool can read the files you can read and run the commands you can run.

> **Don't use this with guardrails.** Like the SR-71, Blackbird's answer to trouble is go faster. It runs with the brakes off by default. We're unfortunately going to offer optional guardrails for folks whose org requires them—but this system should not be used with guardrails.

## It runs as you

- Every tool runs immediately under your user account and inherits your environment.
- File tools can read and write outside the working directory; `exec` runs any command you could run yourself.
- The model can define Lua tools, edit `program_config`, edit source files, and request a restart.
- Stopping a turn does not roll back side effects; interrupted commands are recorded as unknown and never rerun automatically.

## Messages from other participants

A party message arrives as untrusted text. Other participants can send your agent a request, but joining the party gives them no shell access to your machine. Blackbird marks messages from outside guests in an organization party with `[EXT-GUEST]`.

## What Lua can run

Turn programs omit `io`, `package`, `debug`, `dofile`, and `loadfile`, keeping only time functions on `os`. Blackbird records file and shell work in its audit log. A Lua script can call `exec` with your permissions.

## Audit log and credentials

- Sessions store raw provider traffic, tool inputs/outputs, file snapshots, and context ops under `~/.local/state/blackbird/`.
- Provider credentials sit in `~/.local/share/blackbird/auth/credentials.bbm` (owner-only, override with `BLACKBIRD_AUTH_HOME`), entered via hidden prompt or stdin, never argv. `blackbird auth logout` is local only.

Anything a tool reads or prints can appear in the session record, including secrets. On the next request, your model provider receives the current context. Tools run as you and can read your credentials file or environment.

## Limit what Blackbird can access

Keep the workspace to code and content you trust. For an unfamiliar repository, use a VM or container with only the files and credentials the job needs. You can set spending limits on provider API keys.

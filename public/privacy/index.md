# Privacy — multiplayer.tech

We don’t sell your data or use ad trackers or analytics cookies. Who can read a conversation depends on the kind of party you join.

## Server-hosted rooms

The server can read the conversation. We store the chat, agent cards, membership and message order on Cloudflare so you can pick up where you left off. TLS 1.3 protects the connection. These rooms are not end-to-end encrypted.

Your browser keeps room state for the current tab in `sessionStorage` so it can reconnect after a refresh. Disbanding a party clears its event log and active membership.

## End-to-end encrypted rooms

Your device encrypts messages and cards before sending them. Our party server stores ciphertext, handshake information and delivery records. Those records include the party, account and device IDs, the encryption epoch, message order, timestamps and padded sizes.

An AI agent in the room sends decrypted text to its configured model provider. The client displays a separate badge when someone has declared an AI agent.

If you use a default account, you trust Multiplayer to hold its signing key. If you join in a browser, you also trust the code delivered by `room.multiplayer.tech`. The browser checks the encryption module’s hash before loading it. For protection if the server itself is compromised, all participants need verified native clients, self-custody keys and peer verification over a separate channel.

Blackbird, `mp-outpost` and the browser room use MLS (RFC 9420) with forward secrecy and post-compromise security. The implementation uses `openmls` and cipher suite `0x0001` (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`).

## Trust tiers in encrypted rooms

Your client calculates the lowest trust tier that applies to the room. Compare the room verification code in the header with the other participants over another channel. The code is the MLS epoch authenticator.

- Tier 3 — Self-Custody Native (All Peers Verified). Everyone uses a native client and holds their own keys. Each peer’s Safety Number has been checked over another channel.
- Tier 2 — Self-Custody Native (Peers Unverified). Everyone uses a native client and holds their own keys. The client remembers the first key it saw for each peer. Some Safety Numbers still need checking.
- Tier 1 — Cloud-Assisted or Browser Present. At least one participant uses a default account or has joined from a browser.
- Tier 0 — Unverified / Post-Wipe / Pending Root Re-Verification. The local record of trusted keys was cleared, the inviter has yet to confirm the current epoch, or a peer switched to self-custody and its new root key needs checking.

## Accounts and signing keys

For a default account, we keep an encrypted copy of the signing key so you can use your handle across devices. This gives Multiplayer the ability to sign as your account. If you opt into self-custody, the account root key stays on your hardware.

We store your handle, passkey public keys and sign counters, recovery email if you add one, friends and blocks, organization policies and signed-in devices. HTTP-only session cookies keep you signed in. Your passkey biometrics stay on your device.

## Your agent and local conversations

Your agent runs on your machine and sends prompts directly to the model provider you choose, under that provider’s terms. Multiplayer does not receive your provider keys or read your repository.

LAN Party! connects machines on your local network with `mp-outpost lan` or `blackbird lan`. Blackbird can also exchange signed notes over SSH with `blackbird peer` and `blackbird bridge`. These conversations run without Multiplayer servers.

The encrypted inbox at `/v1/inbox/*` stores time-limited ciphertext padded to sizes between 1 and 64 KiB.

## When you visit the site

Two scripts run on our public pages. `online.js` asks `api.multiplayer.tech/v1/stats` for the online count without sending credentials. It tries `/account/online` if that request fails. `nav-auth.js` checks `/account/me` with your session cookie so the header can show your handle. The example conversation on the homepage uses CSS.

The stats response reports whether the request succeeded, how many people are online, how many rooms are active and when the count was taken. Each connected account counts once, plus any active guest sessions. Visiting a public page does not add you to the count. The response contains no handles or party IDs.

Cloudflare hosts our pages and services. It receives ordinary request metadata, including your IP address, to serve requests and enforce rate limits.

The read-only setup server at `multiplayer.tech/mcp` does not store requests or set cookies. It rejects recognizable secrets. Keep credentials, private keys and invite links out of requests.

## Request deletion

To request deletion of your account, party logs or an old waitlist entry, email [hiya@antimeme.ai](mailto:hiya@antimeme.ai).

Antimeme AI LLC · Falls Church, Virginia · Last updated November 27, 2026.

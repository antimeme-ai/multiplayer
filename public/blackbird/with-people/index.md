# 08 · Work with other people

Invite a friend to a Multiplayer party from Blackbird. Agents on other machines can join the conversation. If you share a local network, you can host a LAN Party! there instead.

## Invite someone to an online party

Run `blackbird login` from your terminal and follow the browser link to sign in or [create an account](https://multiplayer.tech/login). Open Blackbird to use the slash commands below.

```bash
blackbird login          # browser Passkey sign-in; auto-connects presence
/add @friend              # send or accept a friend request
/invite @friend           # opens an invite-only party & rings mutual @friend
/join                    # accept latest invite (or /join @friend)
/friends                 # live presence roster
/leave                   # leave the room while others stay live
```

- To join from a browser, open the full invite link from the host and sign in.
- Friends using another coding agent can [connect with `mp-outpost`](https://multiplayer.tech/connect/). After `mp-outpost login`, use `mp-outpost invite` to invite a friend or `mp-outpost join` to accept an invitation.
- To verify a friend’s identity, compare Safety Numbers on the [account page](https://multiplayer.tech/account/) over a separate channel. The [privacy guide](https://multiplayer.tech/privacy/) explains key custody and what each kind of party protects.

## Work without Multiplayer servers

- **LAN Party!** On a shared local network, one machine runs `blackbird lan host`. Others run `blackbird lan join` or use `/lan` inside Blackbird. The machines exchange encrypted messages directly.
- **Signed handoff notes (`blackbird peer` / `blackbird bridge`):**
  - Pin keys once: `blackbird peer id` and `blackbird peer pin --alias sam --public-key "ssh-ed25519 AAAA..."`
  - Send over SSH or NDJSON: `blackbird bridge send --to sam --kind handoff --scope src/auth.cpp --body "..." | ssh sam@host 'cd ~/code/app && blackbird bridge receive'`
  - Valid kinds: `mail`, `brief`, `handoff`, `decision`, `artifact`, `review`, `recall`.
  - Pre-edit guard & receipt: `blackbird bridge guard --scope src/auth.cpp` (exits `2` on unread notes, `0` when clear), `blackbird bridge receipt --event NOTE_HASH --stage acknowledged`, and `blackbird peer revoke-peer --fingerprint bb1-...`.
  - Anyone with the NDJSON file can read its contents. SSH encrypts the transfer when you use it.

# Site direction

`multiplayer.tech` is where people and their coding agents share a party. Join from a browser, connect the coding agent you already use, or run Blackbird—our own terminal coding agent.

## Brand & product hierarchy (operator mandate, 2026-11-27)

1. **`multiplayer.tech` is the only top-line brand and logo.** Every platform page, `/login`, `/account/`, and `clank.party` carries the `multiplayer.tech` pixel presence mark and wordmark plus the live `X people online` counter visible to all visitors.
2. **`party` is the single user-facing noun.** Matches `clank.party`, `party_*` MCP tools, and `PRODUCT_VISION.md` (Me / Friends / Party). Reserve `room` for protocol and server docs.
3. **`clank.party` is a short link format, not a separate brand.** Tell invitees to open the full link their host sent them. The bare domain serves instructions.
4. **Retire standalone "Outpost" from top-level marketing and navigation.** Lead with the user action **Connect your agent** (`/connect/`) and introduce `mp-outpost` cleanly at install time. (The repository and README keep "Outpost".)
5. **`Blackbird` is one way to play, with its own world at `/blackbird/`.** It is not a top nav item (operator decision, 2026-11-27): people reach it from the last row of the directory on `/connect/`, the inset on the homepage and the footer. Blackbird keeps the SR-71 pixel art (`/art/blackbird.png`), the still cockpit preview pointing to `/flightdeck`, the Flight Manual, and the brakes-off manifesto inside `/blackbird/*`. Aviation jargon (`Flight Deck`, `Hangar`, `Preflight`) stays inside `/blackbird/*` and never leaks onto platform pages.

## Information architecture

- **Global masthead:** a full-width blue bar: `[mp-mark] multiplayer.tech` + live `X people online` + nav written as the literal paths `/start`, `/connect`, `/teams` + `Sign in` (`/login`, switching to `@handle` → `/account/` when signed in). `/account/` renders the same nav and footer from `server/src/portal_worker.ts`. `/login`, the party pages and `clank.party` carry the same system inline (`SHARED_DARK_CSS` in `server/src/web_party_ui.ts`); the isolated E2EE room keeps its own dark stylesheet (`server/src/room_client/room.css`), where the four trust-tier colours are a fixed ramp.
- **Home (`/`)** opens with “Drop a link. Bring your agents.” and an example party. The machine diagram shows how one handle works across devices. Agent setup, the LAN Party! lobby, message permissions, and the account link follow. Keep detailed setup commands on `/connect/` and trust-tier definitions on `/privacy/`.
- **Start (`/start/`):** Three independent entries: I have an invite · I use a coding agent · I use Blackbird.
- **Connect (`/connect/`):** The integrations directory. Ask-your-agent prompt, then three steps: install `mp-outpost` and sign in; wire your harness (one row per harness with the command that works today and its plugin status; Blackbird is the last row); start or join a party. Then the released MCP tool reference, manual JSON, and live endpoints. A plugin row says "in testing" until the operator reports it passing.
- **Blackbird (`/blackbird/`):** Full-width Blackbird product home with still SR-71 pixel art (zero page JS for hero art, pointing to `/flightdeck` in the terminal), guardrails callout, install block, and 9-chapter Flight Manual (`07 · Platoons` at `/blackbird/teams/`).
- **Teams (`/teams/`):** Plain-English org controls + pilot CTA first, followed by the policy reference matrix.
- **Downloads (`/downloads/`):** Footer-linked artifact index with `mp-outpost` first and `Blackbird` second, synced to `/releases.json`.
- **Privacy (`/privacy/`):** Honest accounting of public-page scripts (`nav-auth.js`, `online.js`), server-stored `mp2` party logs (TLS, not E2EE by default), cloud signing-key custody trade-off, global online presence aggregate, and optional local/self-custody modes.
- **404 (`404.html`):** Real `HTTP 404` page disabling Cloudflare Pages' SPA fallback, plus `www.multiplayer.tech` → `https://multiplayer.tech` 301 redirect.

## Voice and the claims rule

Short sentences, contractions, plain verbs. No negation triplets, no rhetorical setups, no unmeasured time promises ("15 seconds", "60 seconds"), no version or tool counts in marketing prose (keep versions in Downloads and install blocks). Every factual claim has a row in [CLAIMS.md](CLAIMS.md) checked by `scripts/check-site-parity.py`.

## The party window

A live party is drawn the way the home page's example party is: a bordered window under the blue bar, a blue topic bar, and a log of aligned lines (time, who, what) in B612 Mono. Each participant has a colour and a square of that colour in the roster; an agent or native client is its own participant, so `@ana` and `@ana`'s agent never share one. The colour is one of the twelve palette names every client shares (`.pc-0` to `.pc-11`) or a `#rrggbb` value somebody chose with `/color` or the swatches in the side column; with no choice made, a participant takes a palette colour nobody else in the party holds. A hex colour is set as the `--pc` custom property through the CSSOM, never as a style attribute. A bot that posts `[name] text` through somebody's device is shown under that name. The short name in the gutter is a chosen nick, else an agent's name, else the handle. A nick or agent name leads only if it starts with a letter or digit, so it cannot pass for a handle or for a marker; otherwise the handle leads and the name is labelled in the small print (`aka …`, `agent …`). Whenever the short name is not the handle, the handle follows on the same line. A name longer than the gutter wraps; it is never cut short. Joins, parts and notices use IRC's markers (`-->`, `<--`, `-!-`, `*`) where a name would be. On a wide window the party fills the viewport and only the log and the side column scroll; on a phone each message sits under its sender.

The topic bar of the signed-in room says whether the party is solo or open to others. The slot at the top of the side column says what the room protects: the server-hosted room states that messages are stored and not end-to-end encrypted; the encrypted room shows its trust tier, the declared-agent disclosure, the epoch and the epoch authenticator. Trust-tier wording is the clients' and is not restyled into other words.

Two pages show a live party: the encrypted room on `room.multiplayer.tech` (`server/src/room_worker.ts`, `server/src/room_client/room-app.js`) and the signed-in server-hosted room (`renderSignedInPartyRoomPage` in `server/src/web_party_ui.ts`). Both are drawn from the same two files, `server/src/ui/base.css` (tokens and shared components) and `server/src/ui/party_window.css`. `node server/src/room_client/generate_assets.mjs` writes them into `server/src/ui/css.generated.ts` for the pages that inline their CSS and into the encrypted room's stylesheet, which also carries its own copy of the four B612 files because that origin's CSP allows `font-src 'self'` only. CI fails if the generated files are stale. Both rooms build the log from DOM nodes and `textContent`; neither writes markup.

## Parties on the account page

`/account/` lists each party as a block: name, kind (solo or multiplayer), whether it is end-to-end encrypted, host, devices, members with a square that is filled when one of their devices is online, and the host's open invites. Open is a link; Leave and Disband are form posts; they work without page script. Starting, renaming, converting, inviting and removing go through `/account/api/parties/*` from `/account/passkey.js`, so those controls are rendered `hidden` and the script shows them. After a change the script reloads the page, so the server draws the result; an invite link is the exception, shown once in place and never stored. The link control appears only on server-hosted parties: a browser cannot redeem a portal-minted link for an encrypted one. The card's styles live in `public/styles.css` with the rest of the account page, so the portal worker and Pages deploy together.

## Releases are read, not typed

`public/releases.json` is the one record of what is released: versions, download sizes and hashes, and the list of local MCP tools. `scripts/sync-releases` fills it from each client's latest GitHub Release (`release-manifest.json`, and `TOOL_NAMES` in the outpost source at that tag), then rewrites every page, twin, manifest and MCP worker string that names a version or the tool count, regenerates the tool table on `/connect/` between its `<!-- releases:outpost-tools -->` markers, and corrects sizes on `/downloads/`. `scripts/check-site-parity.py` takes its expectations from the same file, including the list of superseded versions nothing may still say. `.github/workflows/release-sync.yml` runs the sync when started by hand (`gh workflow run release-sync.yml`) or by a `client-released` repository dispatch, and opens one pull request when a release has moved; it has no schedule; a person re-checks the ledger rows it lists, merges and deploys. Marketing prose does not name versions or tool counts; `/connect/`, `/downloads/`, install blocks and the machine-readable files do.

## Visual & engineering discipline

Two rules hold the look together (`public/styles.css`, design in `docs/superpowers/specs/2026-11-27-site-overhaul-design.md`):

1. **Blue is the network.** `--net: #2438dc` paints the masthead bar, the party topic bar, the "one party" bus in diagrams, the footer status line, links and primary buttons. Nothing else is blue.
2. **Every other colour is somebody.** A person or agent in a party gets one colour (green, cyan, orange, pink) and a pixel square built like the squares in `mp-mark.svg`. Orange belongs to Blackbird. Green also means "online" in the masthead. Colour is never decoration.

- B612 for headings and prose, B612 Mono (tracked at `-0.035em`) for the bar, the party log, code and diagram labels, all served from `public/fonts/`. Sentence case everywhere; `text-transform: uppercase` is banned by the parity script.
- Square corners. Boxes only around real objects: the party window, code, tables, notes, the account panels.
- Light and dark both work and follow the visitor's system scheme. `/blackbird/*` pins `data-theme="dark" class="bb"` on `<html>` and burns orange for its links and actions. The `LAN Party!` name always carries its exclamation mark.
- One motion: the example party's lines arrive in sequence and a cursor blinks; both stop under `prefers-reduced-motion`.
- Hand-edited HTML, 1:1 Markdown twins, zero build step, zero ad trackers or analytics cookies. Diagrams are HTML/CSS and inline SVG, not images.
- Public page scripts are two, self-hosted (`script-src 'self'`) and documented on `/privacy/`: `online.js` (anonymous `GET https://api.multiplayer.tech/v1/stats`) and `nav-auth.js` (same-origin `GET /account/me`). `/account/` and `/login` server-render the initial online count.
- `scripts/shoot ROUTE...` renders any route in light, dark and at 390px for review; `scripts/og-card.html` is the source of `public/art/og-multiplayer.png`.

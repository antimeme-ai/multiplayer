/**
 * Browser Live Party Front Door (`GET /@:handle`, `GET /p/:code`, `GET /:code`,
 * `GET https://clank.party/`) and Open Passkey Signup / Cloud Login (`GET /login`)
 * HTML/JS renderer.
 *
 * Zero build step, the same visual system as the static site (see ui/base.css and
 * ui/party_window.css, inlined from ui/css.generated.ts), OpenGraph rich share cards,
 * instant 1-tap Guest Join + native `WebSocket(..., ["mp2"])` client, 1-tap Passkey
 * open signup & sign-in, and strict XSS hygiene (server-side HTML escaping +
 * client-side `textContent` / DOM nodes only, zero `innerHTML`).
 */

import { PARTY_WINDOW_CSS, SHARED_DARK_CSS } from "./ui/css.generated";
import { MP_MARK_INLINE_SVG } from "./ui/mark";

export interface PublicRoomCardData {
  found: boolean;
  mode: "handle" | "code";
  requestedLabel: string; // e.g. "@friend" or "K7XH"
  hostHandle: string | null;
  partyId: number | null;
  roomCode: string | null;
  partyName: string | null;
  memberCount: number;
  liveCount: number;
  members: Array<{
    handle: string;
    client: string;
    agent_name: string;
    agent_state: string;
    status: string;
    is_guest?: boolean;
  }>;
  brandHost: string; // e.g. "clank.party" or "multiplayer.tech"
  apiBaseUrl: string;
  publicSiteUrl: string;
  guestJoinEndpoint: string;
  authJoinEndpoint?: string | null;
  csrfAuthJoin?: string | null;
  authCreateEndpoint?: string | null;
  csrfAuthCreate?: string | null;
  canonicalUrl: string;
  signedInHandle?: string | null;
  alreadyMember?: boolean;
}

export interface PartyLauncherPageData {
  brandHost: string;
  publicSiteUrl: string;
  liveStats?: { ok: boolean; online: number } | null;
}

export interface BrowserLoginPageData {
  prefillCode: string;
  apiBaseUrl: string;
  publicSiteUrl: string;
  nextUrl: string;
  signedInHandle: string | null;
  emailEnabled: boolean;
  oauthProviders?: Array<"github" | "google" | "x">;
  oauthError?: string | null;
  flowInfo: {
    found: boolean;
    userCode: string;
    clientKind: string;
    deviceLabel: string;
    expiresAtMs: number;
  } | null;
  csrfApprove: string | null;
  csrfLogout?: string | null;
  liveStats?: { ok: boolean; online: number } | null;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeJsonScript(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/**
 * B612 and B612 Mono are served by the static site (Cloudflare Pages) at `/fonts/`. These pages
 * allow no external stylesheet, so the faces are declared inline and fetched from the public
 * site's origin. The response's CSP must carry `font-src <that origin>`; `fontSrcOrigin` is the
 * one place both the CSS and the header take it from. Anything but a bare https origin yields
 * no fonts, and the pages fall back to system faces.
 */
const FONT_FILES = [
  ["B612", 400, "b612-400"],
  ["B612", 700, "b612-700"],
  ["B612 Mono", 400, "b612-mono-400"],
  ["B612 Mono", 700, "b612-mono-700"],
] as const;

export function fontSrcOrigin(publicSiteUrl: string): string | null {
  const m = /^https:\/\/[a-z0-9.-]+(?::\d+)?$/i.exec(publicSiteUrl.replace(/\/+$/, ""));
  return m ? m[0] : null;
}

function fontFaceCss(publicSiteUrl: string): string {
  const origin = fontSrcOrigin(publicSiteUrl);
  if (!origin) return "";
  return FONT_FILES.map(
    ([family, weight, file]) =>
      `@font-face{font-family:"${family}";font-weight:${weight};font-display:swap;src:url("${origin}/fonts/${file}.woff2") format("woff2")}`,
  ).join("\n");
}

export function renderPublicPartyPage(data: PublicRoomCardData): string {
  const brandHost = data.brandHost || "multiplayer.tech";
  const isShortBrand = brandHost === "clank.party";
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const loginOrigin = isShortBrand ? siteBase : "";
  const hostDisplay = data.hostHandle ? `@${data.hostHandle}` : data.requestedLabel;
  const inviteUrl = data.roomCode
    ? `https://clank.party/${data.roomCode}`
    : data.hostHandle
      ? `https://clank.party/@${data.hostHandle}`
      : data.canonicalUrl;

  const ogTitle =
    data.found && data.partyId !== null
      ? `${hostDisplay} invited you to a party`
      : `${hostDisplay} on multiplayer.tech`;
  const ogDesc =
    data.found && data.partyId !== null
      ? `Join ${data.partyName || `${hostDisplay}'s party`}${data.roomCode ? ` (code ${data.roomCode})` : ""} in your browser — shared chat and coding agent cards, zero install.`
      : `Join a party on multiplayer.tech from your browser, coding agent, or Blackbird.`;

  const bootstrap = {
    found: data.found,
    partyId: data.partyId,
    roomCode: data.roomCode,
    partyName: data.partyName,
    hostHandle: data.hostHandle,
    brandHost,
    inviteUrl,
    apiBaseUrl: data.apiBaseUrl,
    guestJoinEndpoint: data.guestJoinEndpoint,
    authJoinEndpoint: data.authJoinEndpoint ?? null,
    csrfAuthJoin: data.csrfAuthJoin ?? null,
    authCreateEndpoint: data.authCreateEndpoint ?? null,
    csrfAuthCreate: data.csrfAuthCreate ?? null,
    signedInHandle: data.signedInHandle ?? null,
    alreadyMember: Boolean(data.alreadyMember),
    members: data.members,
  };

  const memberPreviewHtml =
    data.members.length > 0
      ? data.members
          .map(
            (m) =>
              `<div class="member-pill"><div class="member-top"><span>${escapeHtml(m.status === "live" ? "●" : "○")} ${m.is_guest ? `${escapeHtml(m.handle)} (guest)` : `@${escapeHtml(m.handle)}`}</span><span class="member-sub">${escapeHtml(m.client)}</span></div>${m.agent_name ? `<div class="member-sub">${escapeHtml(m.agent_name)} · ${escapeHtml(m.agent_state || "idle")}</div>` : ""}</div>`,
          )
          .join("")
      : `<div class="muted">Waiting for squad members to connect…</div>`;

  const loginNext = encodeURIComponent(
    data.roomCode ? `/p/${data.roomCode}` : data.hostHandle ? `/@${data.hostHandle}` : "/",
  );
  const brandHref = isShortBrand ? "/" : `${siteBase}/`;
  const accountNavHtml = data.signedInHandle
    ? `<a class="btn" href="/account/">@${escapeHtml(data.signedInHandle)}</a>`
    : `<a class="btn" href="${escapeHtml(loginOrigin)}/login?next=${loginNext}">Sign In</a>`;

  const hasAuthJoin = Boolean(data.signedInHandle && data.authJoinEndpoint && data.csrfAuthJoin);
  const authJoinBlockHtml = hasAuthJoin
    ? `<div class="field">
        <button id="mp-auth-join-btn" class="btn btn-primary" type="button">Join as @${escapeHtml(data.signedInHandle!)}</button>
      </div>
      <hr class="divider">`
    : "";

  const isOwnOfflineRoom =
    Boolean(data.signedInHandle) &&
    data.mode === "handle" &&
    data.requestedLabel.toLowerCase() === `@${data.signedInHandle!.toLowerCase()}`;
  const canCreateRoom = Boolean(
    data.signedInHandle && data.authCreateEndpoint && data.csrfAuthCreate,
  );

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(ogTitle)}</title>
<meta name="description" content="${escapeHtml(ogDesc)}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${escapeHtml(brandHost)}">
<meta property="og:title" content="${escapeHtml(ogTitle)}">
<meta property="og:description" content="${escapeHtml(ogDesc)}">
<meta property="og:url" content="${escapeHtml(data.canonicalUrl)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${escapeHtml(ogTitle)}">
<meta name="twitter:description" content="${escapeHtml(ogDesc)}">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${data.roomCode ? `<span class="badge badge-code" id="mp-room-code">${escapeHtml(data.roomCode)}</span>` : ""}
      <span class="badge" id="mp-conn-pill"><span class="dot" id="mp-conn-dot"></span><span id="mp-conn-text">${data.found ? "Ready to join" : "Offline"}</span></span>
    </div>
    <div class="actions">
      ${data.found && data.roomCode ? `<button class="btn btn-sm" id="mp-copy-invite-top" type="button">Copy Invite Link</button>` : ""}
      <a class="btn" href="${escapeHtml(siteBase)}/connect/" target="_blank" rel="noopener">Connect your agent</a>
      ${accountNavHtml}
    </div>
  </header>

  ${
    !data.found || data.partyId === null
      ? isOwnOfflineRoom && canCreateRoom
        ? `<section class="card hero">
            <p class="kicker">multiplayer.tech · Signed in as @${escapeHtml(data.signedInHandle!)}</p>
            <h1>Start your live party room</h1>
            <p class="muted">Start a persistent party now — share <code>https://clank.party/@${escapeHtml(data.signedInHandle!)}</code> or the 4-character code with friends in a browser, coding agents, or Blackbird.</p>
            <form id="mp-create-room-form" class="field">
              <label for="mp-create-room-name">Party name (optional)</label>
              <div class="row">
                <input id="mp-create-room-name" class="input" name="name" maxlength="64" placeholder="${escapeHtml(data.signedInHandle!)}'s party" autocomplete="off">
                <button id="mp-create-room-btn" class="btn btn-primary" type="submit">Start Party</button>
              </div>
            </form>
            <div id="mp-create-status" class="status-banner hidden"></div>
            <div class="actions" style="margin-top:16px">
              <a class="btn" href="/account/">Back to Account</a>
              <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
            </div>
          </section>`
        : `<section class="card hero">
            <p class="kicker">multiplayer.tech · Party standby</p>
            <h1>${escapeHtml(hostDisplay)} isn't in a party right now</h1>
            <p class="muted">${
              data.mode === "code"
                ? `That party isn't live right now. Double-check the 4-character code or start your own.`
                : `When ${escapeHtml(hostDisplay)} starts a party, this link turns into a live party automatically.`
            }${
              data.signedInHandle
                ? ` You're signed in as <strong>@${escapeHtml(data.signedInHandle)}</strong>.`
                : ` Claim your own <code>@handle</code> with a passkey to start your own party.`
            }</p>
            <div class="actions" style="margin-top:16px">
              ${
                data.signedInHandle
                  ? `<a class="btn btn-primary" href="/@${escapeHtml(data.signedInHandle)}">Start your own party</a>
                     <a class="btn" href="/account/">Account (@${escapeHtml(data.signedInHandle)})</a>`
                  : `<a class="btn btn-primary" href="${escapeHtml(loginOrigin)}/login?next=${loginNext}">Create account / Sign in</a>
                     <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>`
              }
              ${isShortBrand ? `<a class="btn" href="/">Enter another code</a>` : ""}
            </div>
          </section>`
      : `<section id="mp-join-gate" class="card hero">
          <p class="kicker">Party${data.roomCode ? ` · ${escapeHtml(data.roomCode)}` : ""}</p>
          <h1>${escapeHtml(data.partyName || `${hostDisplay}'s party`)}</h1>
          <p class="muted">${escapeHtml(hostDisplay)} invited you to a party. ${
            data.signedInHandle
              ? `Signed in as <strong>@${escapeHtml(data.signedInHandle)}</strong> — join below, or pick a guest display name.`
              : `Choose a display name to join as a browser guest — no install needed.`
          }</p>
          <div class="roster-list" style="margin:14px 0">${memberPreviewHtml}</div>
          ${authJoinBlockHtml}
          <form id="mp-guest-form" class="field">
            <label for="mp-guest-name">${hasAuthJoin ? "Or join as a browser guest" : "Pick a display name"}</label>
            <div class="row">
              <input id="mp-guest-name" class="input" name="display_name" maxlength="24" minlength="2" required placeholder="e.g. sam" autocomplete="nickname">
              <button id="mp-guest-btn" class="btn ${hasAuthJoin ? "" : "btn-primary"}" type="submit">Guest Join</button>
            </div>
            <p class="muted" style="font-size:12px;margin:8px 0 0">Messages are stored on our servers so the party can resume. Not end-to-end encrypted. <a href="${escapeHtml(siteBase)}/privacy/">Privacy</a></p>
          </form>
          <div id="mp-join-status" class="status-banner hidden"></div>
        </section>

        <section id="mp-live-room" class="grid hidden">
          <aside class="card">
            <div style="font-weight:700;font-size:15px" id="mp-room-title">${escapeHtml(data.partyName || `${hostDisplay}'s party`)}</div>
            <div class="muted" style="font-size:12px;margin-top:4px">Room code <strong style="font-family:var(--mono);color:var(--accent)">${escapeHtml(data.roomCode || "")}</strong></div>
            <div class="invite-box">
              <div class="invite-url" id="mp-invite-url">${escapeHtml(inviteUrl)}</div>
              <button id="mp-copy-invite" class="btn btn-sm" type="button">Copy Invite Link</button>
            </div>
            <div style="font-size:12px;font-family:var(--mono);color:var(--muted);margin-top:14px">Squad</div>
            <div id="mp-roster" class="roster-list"></div>
          </aside>
          <main class="card chat-panel">
            <div id="mp-feed" class="feed" aria-live="polite"></div>
            <form id="mp-chat-form" class="composer">
              <input id="mp-chat-input" class="input" placeholder="Message the party or @mention an agent…" maxlength="4000" autocomplete="off">
              <button class="btn btn-primary" type="submit">Send</button>
            </form>
          </main>
        </section>`
  }
</div>
<script id="mp-bootstrap" type="application/json">${escapeJsonScript(bootstrap)}</script>
<script>
"use strict";
(function(){
  var bootEl = document.getElementById("mp-bootstrap");
  if (!bootEl) return;
  var boot = JSON.parse(bootEl.textContent || "{}");

  function wireCopyBtn(btn) {
    if (!btn || !boot.inviteUrl) return;
    btn.addEventListener("click", async function() {
      var orig = "Copy Invite Link";
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(boot.inviteUrl);
        } else {
          var tmp = document.createElement("input");
          tmp.value = boot.inviteUrl;
          document.body.appendChild(tmp);
          tmp.select();
          document.execCommand("copy");
          document.body.removeChild(tmp);
        }
        btn.textContent = "Copied";
        setTimeout(function() { btn.textContent = orig; }, 1800);
      } catch (_) {
        btn.textContent = "Copy failed";
        setTimeout(function() { btn.textContent = orig; }, 1800);
      }
    });
  }
  wireCopyBtn(document.getElementById("mp-copy-invite"));
  wireCopyBtn(document.getElementById("mp-copy-invite-top"));

  var createForm = document.getElementById("mp-create-room-form");
  var createBtn = document.getElementById("mp-create-room-btn");
  var createName = document.getElementById("mp-create-room-name");
  var createStatus = document.getElementById("mp-create-status");
  if (createForm && boot.authCreateEndpoint && boot.csrfAuthCreate) {
    createForm.addEventListener("submit", async function(ev) {
      ev.preventDefault();
      if (createBtn) createBtn.disabled = true;
      if (createStatus) {
        createStatus.textContent = "Starting your live party room…";
        createStatus.className = "status-banner";
      }
      try {
        var name = (createName && createName.value || "").trim();
        var resp = await fetch(boot.authCreateEndpoint, {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-mp-csrf": boot.csrfAuthCreate
          },
          body: JSON.stringify(name ? { name: name } : {})
        });
        var res = await resp.json();
        if (!resp.ok || !res.room_code) {
          if (createStatus) {
            createStatus.textContent =
              res.error === "self_custody_account"
                ? "Self-custody accounts start parties from Blackbird or Outpost."
                : (res.message || res.error || "Could not start party room.");
            createStatus.className = "status-banner err";
          }
          if (createBtn) createBtn.disabled = false;
          return;
        }
        window.location.assign("/p/" + encodeURIComponent(res.room_code) + "?auto=1");
      } catch (_) {
        if (createStatus) {
          createStatus.textContent = "Network error starting party room.";
          createStatus.className = "status-banner err";
        }
        if (createBtn) createBtn.disabled = false;
      }
    });
  }

  if (!boot.found || !boot.partyId) return;

  var joinGate = document.getElementById("mp-join-gate");
  var liveRoom = document.getElementById("mp-live-room");
  var guestForm = document.getElementById("mp-guest-form");
  var guestInput = document.getElementById("mp-guest-name");
  var guestBtn = document.getElementById("mp-guest-btn");
  var authJoinBtn = document.getElementById("mp-auth-join-btn");
  var joinStatus = document.getElementById("mp-join-status");
  var connDot = document.getElementById("mp-conn-dot");
  var connText = document.getElementById("mp-conn-text");
  var rosterEl = document.getElementById("mp-roster");
  var feedEl = document.getElementById("mp-feed");
  var chatForm = document.getElementById("mp-chat-form");
  var chatInput = document.getElementById("mp-chat-input");

  var ws = null;
  var latestSeq = 0;
  var pingTimer = null;
  var reconnectTimer = null;
  var activeWsUrl = null;
  var selfHandle = "";
  var selfAccountId = "0";
  var selfIsGuest = true;
  var seenSeq = new Set();
  var pendingNodes = new Map();

  var VALID_CARD_STATUSES = { done: 1, working: 1, testing: 1, blocked: 1, error: 1 };

  function formatLabel(handle, isGuest) {
    return isGuest ? (handle || "guest") + " (guest)" : "@" + (handle || "member");
  }

  function mentionsSelf(text) {
    if (!text || !selfHandle) return false;
    var h = String(selfHandle).replace(/^@+/, "");
    if (!h) return false;
    var hay = String(text);
    var hayLower = hay.toLowerCase();
    var needle = "@" + h.toLowerCase();
    var idx = 0;
    while (idx <= hayLower.length - needle.length) {
      var pos = hayLower.indexOf(needle, idx);
      if (pos === -1) return false;
      var prev = pos > 0 ? hay.charAt(pos - 1) : "";
      var leftOk = pos === 0 || !/[A-Za-z0-9_.+@-]/.test(prev);
      var end = pos + needle.length;
      var next = end < hay.length ? hay.charAt(end) : "";
      var rightOk = false;
      if (end === hay.length) {
        rightOk = true;
      } else if (next === ".") {
        var afterDot = end + 1 < hay.length ? hay.charAt(end + 1) : "";
        rightOk = !/[A-Za-z0-9]/.test(afterDot);
      } else {
        rightOk = !/[A-Za-z0-9_-]/.test(next);
      }
      if (leftOk && rightOk) return true;
      idx = pos + 1;
    }
    return false;
  }

  function insertReplyTarget(handle, isGuest) {
    if (!chatInput || !handle) return;
    var clean = String(handle).replace(/^@+/, "");
    if (!clean) return;
    var prefix = isGuest ? (clean + " ") : ("@" + clean + " ");
    var cur = chatInput.value || "";
    if (!cur.startsWith(prefix)) {
      chatInput.value = cur ? (prefix + cur) : prefix;
    }
    chatInput.focus();
  }

  function setConn(state, text) {
    if (connText) connText.textContent = text;
    if (connDot) {
      connDot.className = "dot" + (state === "live" ? " live" : state === "warn" ? " warn" : "");
    }
  }

  function showJoinErr(msg) {
    if (!joinStatus) return;
    joinStatus.textContent = msg;
    joinStatus.className = "status-banner err";
  }

  function renderMembers(members) {
    if (!rosterEl) return;
    rosterEl.textContent = "";
    (members || []).forEach(function(m) {
      var pill = document.createElement("div");
      pill.className = "member-pill";
      var top = document.createElement("div");
      top.className = "member-top";
      var left = document.createElement("span");
      left.textContent = (m.status === "live" ? "● " : "○ ") + formatLabel(m.handle, Boolean(m.is_guest));
      var right = document.createElement("span");
      right.className = "member-sub";
      right.textContent = m.client || "web";
      top.appendChild(left);
      top.appendChild(right);
      pill.appendChild(top);
      if (m.agent_name) {
        var sub = document.createElement("div");
        sub.className = "member-sub";
        sub.textContent = m.agent_name + " · " + (m.agent_state || "idle");
        pill.appendChild(sub);
      }
      rosterEl.appendChild(pill);
    });
  }

  function renderEvent(ev, isOptimistic) {
    if (!feedEl) return;
    if (ev.seq && seenSeq.has(ev.seq)) return;
    if (ev.seq) {
      seenSeq.add(ev.seq);
      if (ev.seq > latestSeq) latestSeq = ev.seq;
    }
    if (!isOptimistic && ev.client_msg_id && pendingNodes.has(ev.client_msg_id)) {
      var existing = pendingNodes.get(ev.client_msg_id);
      var tick = existing.querySelector(".tick");
      if (tick) { tick.textContent = "✓"; tick.className = "tick"; }
      pendingNodes.delete(ev.client_msg_id);
      return;
    }

    var wrap = document.createElement("div");
    if (ev.kind === "system") {
      wrap.className = "msg system";
      wrap.textContent = ev.body || "";
      feedEl.appendChild(wrap);
      feedEl.scrollTop = feedEl.scrollHeight;
      return;
    }

    var sender = ev.sender || {};
    var senderIsGuest = Boolean(sender.is_guest || sender.account_id === "0");
    var isSelf =
      Boolean(sender.handle) &&
      sender.handle === selfHandle &&
      String(sender.account_id || "0") === selfAccountId &&
      senderIsGuest === selfIsGuest;

    var parsedCard = null;
    if (ev.kind === "agent_card" && ev.body_encoding === "utf8") {
      try {
        var rawObj = JSON.parse(ev.body || "");
        if (rawObj && typeof rawObj === "object" && !Array.isArray(rawObj)) {
          parsedCard = rawObj;
        }
      } catch (_) {}
    }

    var isMention = false;
    if (!isSelf) {
      if (parsedCard) {
        isMention = mentionsSelf(parsedCard.title) || mentionsSelf(parsedCard.summary);
      } else {
        isMention = mentionsSelf(ev.body || "");
      }
    }

    wrap.className =
      "msg" +
      (isSelf ? " self" : "") +
      (isMention ? " mention" : "") +
      (ev.kind === "agent_card" ? " agent-card" : "");

    var head = document.createElement("div");
    head.className = "msg-head";
    var headLeft = document.createElement("span");
    headLeft.className = "msg-head-left";
    var who = document.createElement("span");
    who.className = "msg-sender";
    who.textContent = formatLabel(sender.handle, senderIsGuest) + (sender.agent_name ? " (" + sender.agent_name + ")" : "");
    headLeft.appendChild(who);
    if (isMention) {
      var mBadge = document.createElement("span");
      mBadge.className = "mention-badge";
      mBadge.textContent = "MENTION";
      headLeft.appendChild(mBadge);
    }

    var meta = document.createElement("span");
    meta.className = "msg-meta";
    if (sender.handle) {
      var replyBtn = document.createElement("button");
      replyBtn.type = "button";
      replyBtn.className = "reply-btn";
      replyBtn.textContent = "@reply";
      replyBtn.addEventListener("click", function() {
        insertReplyTarget(sender.handle, senderIsGuest);
      });
      meta.appendChild(replyBtn);
    }
    var ts = ev.ts_ms ? new Date(ev.ts_ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    if (ts) {
      var tsEl = document.createElement("span");
      tsEl.textContent = ts;
      meta.appendChild(tsEl);
    }
    if (isSelf) {
      var tickEl = document.createElement("span");
      tickEl.className = isOptimistic ? "tick pending" : "tick";
      tickEl.textContent = isOptimistic ? "…" : "✓";
      meta.appendChild(tickEl);
    }
    head.appendChild(headLeft);
    head.appendChild(meta);
    wrap.appendChild(head);

    if (ev.kind === "agent_card" && ev.body_encoding === "utf8") {
      if (parsedCard) {
        var cardHead = document.createElement("div");
        cardHead.className = "agent-card-head";

        var rawStatus = typeof parsedCard.status === "string" ? parsedCard.status.trim().toLowerCase() : "";
        if (rawStatus && Object.prototype.hasOwnProperty.call(VALID_CARD_STATUSES, rawStatus)) {
          var statusPill = document.createElement("span");
          statusPill.className = "card-status status-" + rawStatus;
          statusPill.textContent = rawStatus;
          cardHead.appendChild(statusPill);
        }

        var title = document.createElement("span");
        title.className = "agent-card-title";
        title.textContent = String(parsedCard.title || "Agent update");
        cardHead.appendChild(title);

        if (typeof parsedCard.diff_stat === "string" && parsedCard.diff_stat.trim()) {
          var diffChip = document.createElement("span");
          diffChip.className = "diff-chip";
          diffChip.textContent = parsedCard.diff_stat.trim();
          cardHead.appendChild(diffChip);
        }

        var agentLabel =
          (typeof parsedCard.agent_name === "string" && parsedCard.agent_name.trim()) ||
          (typeof sender.agent_name === "string" && sender.agent_name.trim()) ||
          "";
        if (agentLabel) {
          var agentTag = document.createElement("span");
          agentTag.className = "agent-tag";
          agentTag.textContent = agentLabel;
          cardHead.appendChild(agentTag);
        }

        wrap.appendChild(cardHead);

        if (parsedCard.summary) {
          var sum = document.createElement("div");
          sum.className = "msg-body";
          sum.textContent = String(parsedCard.summary);
          wrap.appendChild(sum);
        }
        if (Array.isArray(parsedCard.files) && parsedCard.files.length > 0) {
          var files = document.createElement("div");
          files.className = "agent-files";
          parsedCard.files.slice(0, 16).forEach(function(f) {
            var chip = document.createElement("span");
            chip.className = "file-chip";
            chip.textContent = String(f);
            files.appendChild(chip);
          });
          wrap.appendChild(files);
        }
      } else {
        var fallback = document.createElement("div");
        fallback.className = "msg-body";
        fallback.textContent = ev.body || "";
        wrap.appendChild(fallback);
      }
    } else {
      var body = document.createElement("div");
      body.className = "msg-body";
      body.textContent = ev.body || "";
      wrap.appendChild(body);
    }

    if (isOptimistic && ev.client_msg_id) {
      pendingNodes.set(ev.client_msg_id, wrap);
    }
    feedEl.appendChild(wrap);
    feedEl.scrollTop = feedEl.scrollHeight;
  }

  function connectSocket(wsUrl) {
    activeWsUrl = wsUrl;
    setConn("warn", "Connecting…");
    ws = new WebSocket(wsUrl, ["mp2"]);
    ws.addEventListener("open", function() {
      setConn("live", "Live");
      if (latestSeq > 0) {
        ws.send(JSON.stringify({ v: 2, t: "resume", last_seq: latestSeq }));
      }
      if (pingTimer) clearInterval(pingTimer);
      pingTimer = setInterval(function() {
        if (ws && ws.readyState === 1) ws.send("MP2:PING");
      }, 20000);
    });
    ws.addEventListener("message", function(ev) {
      if (typeof ev.data !== "string" || ev.data === "MP2:PONG") return;
      var msg = null;
      try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (!msg || msg.v !== 2) return;
      if (msg.t === "hello") {
        if (msg.self) {
          if (msg.self.handle) selfHandle = msg.self.handle;
          selfAccountId = String(msg.self.account_id || "0");
          selfIsGuest = Boolean(msg.self.is_guest || selfAccountId === "0");
        }
        renderMembers(msg.members || []);
        (msg.history || []).forEach(function(h) { renderEvent(h, false); });
        if (typeof msg.latest_seq === "number" && msg.latest_seq > latestSeq) latestSeq = msg.latest_seq;
      } else if (msg.t === "presence") {
        renderMembers(msg.members || []);
      } else if (msg.t === "event") {
        renderEvent(msg, false);
      } else if (msg.t === "ack" && msg.client_msg_id && pendingNodes.has(msg.client_msg_id)) {
        var node = pendingNodes.get(msg.client_msg_id);
        var tick = node.querySelector(".tick");
        if (tick) { tick.textContent = "✓"; tick.className = "tick"; }
      }
    });
    ws.addEventListener("close", function() {
      if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
      setConn("warn", "Reconnecting…");
      if (reconnectTimer) clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(function() {
        if (activeWsUrl) connectSocket(activeWsUrl);
      }, 2000);
    });
  }

  var ROOM_STORE_KEY = "mp_room:" + String(boot.partyId);
  function saveRoomState(obj) {
    try { window.sessionStorage.setItem(ROOM_STORE_KEY, JSON.stringify(obj)); } catch (_) {}
  }
  function loadRoomState() {
    try {
      var raw = window.sessionStorage.getItem(ROOM_STORE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_) { return null; }
  }
  function clearRoomState() {
    try { window.sessionStorage.removeItem(ROOM_STORE_KEY); } catch (_) {}
  }

  async function doAuthJoin() {
    if (!boot.authJoinEndpoint || !boot.csrfAuthJoin) return;
    if (authJoinBtn) authJoinBtn.disabled = true;
    try {
      var resp = await fetch(boot.authJoinEndpoint, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          "x-mp-csrf": boot.csrfAuthJoin
        },
        body: JSON.stringify({ party_id: boot.partyId })
      });
      var res = await resp.json();
      if (!resp.ok || !res.ws_url) {
        clearRoomState();
        if (joinGate) joinGate.classList.remove("hidden");
        if (liveRoom) liveRoom.classList.add("hidden");
        if (res.error === "self_custody_account") {
          showJoinErr("Self-custody accounts join from Blackbird or Outpost, or use Guest Join below.");
        } else {
          showJoinErr(res.message || res.error || "Could not join party.");
        }
        if (authJoinBtn) authJoinBtn.disabled = false;
        return;
      }
      selfHandle = res.handle || boot.signedInHandle || "";
      selfAccountId = String(res.account_id || "0");
      selfIsGuest = false;
      saveRoomState({ mode: "auth" });
      if (joinGate) joinGate.classList.add("hidden");
      if (liveRoom) liveRoom.classList.remove("hidden");
      connectSocket(res.ws_url);
    } catch (_) {
      showJoinErr("Network error joining party.");
      if (authJoinBtn) authJoinBtn.disabled = false;
    }
  }

  async function doGuestJoin(name) {
    if (guestBtn) guestBtn.disabled = true;
    try {
      var resp = await fetch(boot.guestJoinEndpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ party_id: boot.partyId, display_name: name })
      });
      var res = await resp.json();
      if (!resp.ok || !res.guest_token) {
        clearRoomState();
        if (joinGate) joinGate.classList.remove("hidden");
        if (liveRoom) liveRoom.classList.add("hidden");
        showJoinErr(res.message || res.error || "Could not join party.");
        if (guestBtn) guestBtn.disabled = false;
        return;
      }
      selfHandle = res.display_name || name;
      selfIsGuest = true;
      saveRoomState({ mode: "guest", name: selfHandle, wsUrl: res.ws_url });
      if (joinGate) joinGate.classList.add("hidden");
      if (liveRoom) liveRoom.classList.remove("hidden");
      connectSocket(res.ws_url);
    } catch (_) {
      showJoinErr("Network error joining party.");
      if (guestBtn) guestBtn.disabled = false;
    }
  }

  if (authJoinBtn && boot.authJoinEndpoint && boot.csrfAuthJoin) {
    authJoinBtn.addEventListener("click", function() {
      doAuthJoin();
    });
  }

  if (guestForm) {
    guestForm.addEventListener("submit", function(ev) {
      ev.preventDefault();
      var name = (guestInput && guestInput.value || "").trim();
      if (name.length < 2) { showJoinErr("Enter at least 2 characters."); return; }
      doGuestJoin(name);
    });
  }

  // Seamless refresh & rejoin: if already a member, or returning after Cmd+R, reconnect automatically!
  var savedRoom = loadRoomState();
  var hasAutoParam = Boolean(window.location.search && window.location.search.indexOf("auto=1") !== -1);
  if (hasAutoParam) {
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch (_) {}
  }
  if (authJoinBtn && boot.authJoinEndpoint && boot.csrfAuthJoin && (hasAutoParam || boot.alreadyMember || (savedRoom && savedRoom.mode === "auth"))) {
    if (joinGate) joinGate.classList.add("hidden");
    if (liveRoom) liveRoom.classList.remove("hidden");
    doAuthJoin();
  } else if (savedRoom && savedRoom.mode === "guest" && typeof savedRoom.name === "string" && savedRoom.name.length >= 2) {
    if (guestInput) guestInput.value = savedRoom.name;
    if (joinGate) joinGate.classList.add("hidden");
    if (liveRoom) liveRoom.classList.remove("hidden");
    doGuestJoin(savedRoom.name);
  }

  if (chatForm) {
    chatForm.addEventListener("submit", function(ev) {
      ev.preventDefault();
      var text = (chatInput && chatInput.value || "").trim();
      if (!text || !ws || ws.readyState !== 1) return;
      var msgId = (crypto && crypto.randomUUID) ? crypto.randomUUID() : ("web-" + Date.now() + "-" + Math.random().toString(16).slice(2));
      var frame = {
        v: 2,
        t: "send",
        client_msg_id: msgId,
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: text
      };
      renderEvent({
        client_msg_id: msgId,
        ts_ms: Date.now(),
        sender: { account_id: selfAccountId, handle: selfHandle, client: "web", agent_name: "", is_guest: selfIsGuest },
        kind: "chat",
        body_encoding: "utf8",
        body: text
      }, true);
      ws.send(JSON.stringify(frame));
      if (chatInput) chatInput.value = "";
    });
  }
})();
</script>
</body>
</html>`;
}


function formatTopbarOnlineBadge(stats?: { ok: boolean; online: number } | null): string {
  if (!stats) return "";
  if (!stats.ok) {
    return `<span class="badge" data-online-counter><span class="dot"></span>Online count unavailable</span>`;
  }
  const n = Math.max(0, Math.floor(stats.online));
  const label = n === 1 ? "1 person online" : `${n.toLocaleString("en-US")} people online`;
  return n > 0
    ? `<span class="badge badge-live" data-online-counter><span class="dot live"></span>${escapeHtml(label)}</span>`
    : `<span class="badge" data-online-counter><span class="dot"></span>${escapeHtml(label)}</span>`;
}

export function renderPartyLauncherPage(data: PartyLauncherPageData): string {
  const brandHost = data.brandHost || "clank.party";
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const onlineBadge = formatTopbarOnlineBadge(data.liveStats);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Join a party — multiplayer.tech</title>
<meta name="description" content="Enter a 4-character party code or @handle to join a party on multiplayer.tech right in your browser.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="multiplayer.tech">
<meta property="og:title" content="Join a party — multiplayer.tech">
<meta property="og:description" content="Enter a 4-character party code or @handle to join a party in your browser.">
<meta property="og:url" content="https://${escapeHtml(brandHost)}/">
<meta property="og:image" content="${escapeHtml(siteBase)}/art/og-multiplayer.png">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${onlineBadge}
    </div>
    <div class="actions">
      <a class="btn" href="${escapeHtml(siteBase)}/connect/" target="_blank" rel="noopener">Connect your agent</a>
      <a class="btn btn-nav-accent" href="${escapeHtml(siteBase)}/login">Sign in</a>
    </div>
  </header>

  <section class="card hero">
    <p class="kicker">${escapeHtml(brandHost)}</p>
    <h1>Join a party</h1>
    <p class="muted">Enter a 4-character party code like <code>K7XH</code> or a host's <code>@handle</code> to join right in your browser.</p>

    <form id="mp-launcher-form" class="field">
      <label for="mp-launcher-input">Party code or @handle</label>
      <div class="row">
        <input id="mp-launcher-input" class="input input-mono" maxlength="36" required placeholder="K7XH or @friend" autocomplete="off" spellcheck="false" autofocus>
        <button class="btn btn-primary" type="submit">Join party</button>
      </div>
    </form>
    <p class="muted" style="margin-top:8px;font-size:13px">Messages are stored on our servers so the party can resume. Not end-to-end encrypted.</p>
    <div id="mp-launcher-err" class="status-banner err hidden"></div>

    <hr class="divider">

    <div class="actions">
      <a class="btn" href="${escapeHtml(siteBase)}/login">Start a party</a>
      <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
      <a class="btn" href="${escapeHtml(siteBase)}/blackbird/">Blackbird</a>
    </div>
  </section>
</div>
<script>
"use strict";
(function(){
  var form = document.getElementById("mp-launcher-form");
  var input = document.getElementById("mp-launcher-input");
  var errEl = document.getElementById("mp-launcher-err");
  if (!form || !input) return;

  function showErr(msg) {
    if (!errEl) return;
    errEl.textContent = msg;
    errEl.classList.remove("hidden");
  }

  form.addEventListener("submit", function(ev) {
    ev.preventDefault();
    if (errEl) errEl.classList.add("hidden");
    var raw = (input.value || "").trim();
    if (!raw) { showErr("Enter a 4-character party code (e.g. K7XH) or @handle."); return; }
    if (raw.startsWith("@")) {
      var h = raw.slice(1).trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,31}$/.test(h)) {
        showErr("Handles must be 3–32 letters, digits, hyphens, or underscores.");
        return;
      }
      window.location.assign("/@" + encodeURIComponent(h));
      return;
    }
    var upper = raw.toUpperCase();
    if (/^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}$/.test(upper)) {
      window.location.assign("/" + upper);
      return;
    }
    if (/^[A-Za-z0-9][A-Za-z0-9_-]{2,31}$/.test(raw)) {
      window.location.assign("/@" + encodeURIComponent(raw));
      return;
    }
    showErr("Enter a 4-character party code (e.g. K7XH) or @handle.");
  });
})();
</script>
</body>
</html>`;
}

export function renderBrowserLoginPage(data: BrowserLoginPageData): string {
  const code = escapeHtml(data.prefillCode);
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const title = data.prefillCode
    ? `Approve terminal sign-in (${data.prefillCode})`
    : "Sign in or create an account — multiplayer.tech";
  const bootstrap = {
    prefillCode: data.prefillCode,
    apiBaseUrl: data.apiBaseUrl,
    nextUrl: data.nextUrl,
    signedInHandle: data.signedInHandle,
    emailEnabled: data.emailEnabled,
  };

  const oauthProviders = data.oauthProviders ?? [];
  const oauthErrorText =
    data.oauthError === "state_expired"
      ? "Your sign-in session expired. Try again."
      : data.oauthError === "cancelled"
        ? "Sign-in was cancelled at the provider."
        : data.oauthError === "suspended"
          ? "This account is suspended."
          : data.oauthError
            ? "Could not sign in with that provider. Try again."
            : null;
  const oauthErrorBannerHtml = oauthErrorText
    ? `<div class="status-banner err" role="status">${escapeHtml(oauthErrorText)}</div>`
    : "";
  const oauthProviderName = (p: "github" | "google" | "x"): string =>
    p === "github" ? "GitHub" : p === "google" ? "Google" : "X";
  const oauthSectionHtml =
    oauthProviders.length > 0
      ? `<div class="sub-card">
      <h2>Sign in with another account</h2>
      <p class="muted" style="margin:0 0 10px">Choose a provider to sign in or create an account. We match accounts by the ID your provider gives us. Accounts that share an email address stay separate.</p>
      <div class="actions">
        ${oauthProviders
          .map(
            (p) => `<form method="POST" action="/login/oauth/${p}/start" style="margin:0">
          <input type="hidden" name="next" value="${escapeHtml(data.nextUrl)}">
          ${data.prefillCode ? `<input type="hidden" name="code" value="${code}">` : ""}
          <button class="btn" type="submit">Continue with ${oauthProviderName(p)}</button>
        </form>`,
          )
          .join("")}
      </div>
    </div>`
      : "";

  const emailSectionHtml = data.emailEnabled
    ? `<details class="disclosure" open>
        <summary>Use an email code</summary>
        <p class="muted" style="margin:0 0 8px">Enter the email address linked to your account, or use an email address to create a new account. We’ll send you a six-digit code.</p>
        <form id="mp-email-start-form" class="field">
          <label for="mp-email">Email address</label>
          <div class="row">
            <input id="mp-email" class="input" type="email" required placeholder="you@example.com" autocomplete="email">
            <button id="mp-email-start-btn" class="btn" type="submit">Send code</button>
          </div>
        </form>
        <form id="mp-email-verify-form" class="field hidden">
          <label for="mp-magic-code">6-digit code</label>
          <input id="mp-magic-code" class="input input-mono" maxlength="12" placeholder="123456" autocomplete="one-time-code">
          <label for="mp-claim-handle" style="margin-top:8px">Choose a handle (new accounts only)</label>
          <input id="mp-claim-handle" class="input input-mono" maxlength="32" placeholder="yourhandle">
          <button id="mp-email-verify-btn" class="btn btn-primary" type="submit" style="margin-top:8px">Verify and continue</button>
        </form>
      </details>`
    : `<p class="muted" style="margin-top:14px;font-size:13px">Email sign-in is unavailable right now. Use a passkey instead.</p>`;

  const signedInBannerHtml = data.signedInHandle
    ? `<div id="mp-signed-in-banner" class="sub-card" style="border-color:rgba(123,224,138,0.55);margin-top:12px;margin-bottom:14px">
        <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px">
          <div class="actions">
            <a class="btn btn-primary btn-sm" href="/account/">My account</a>
            ${
              data.csrfLogout
                ? `<form method="POST" action="/account/logout" style="margin:0">
                    <input type="hidden" name="csrf" value="${escapeHtml(data.csrfLogout)}">
                    <button class="btn btn-sm" type="submit">Sign out</button>
                  </form>`
                : ""
            }
          </div>
        </div>
      </div>`
    : "";

  const topbarAccountLink = data.signedInHandle
    ? `<a class="btn btn-primary" href="/account/">@${escapeHtml(data.signedInHandle)}</a>`
    : `<a class="btn" href="/account/">Account</a>`;

  const onlineBadgeLogin = formatTopbarOnlineBadge(data.liveStats);
  const clientKind = data.flowInfo?.clientKind;
  const clientName = clientKind === "outpost" ? "mp-outpost" : clientKind === "blackbird" ? "Blackbird" : clientKind;
  const clientApprovalHeading = data.prefillCode
    ? data.flowInfo?.found && clientName
      ? data.signedInHandle
        ? `Sign in ${escapeHtml(clientName)} as @${escapeHtml(data.signedInHandle)}`
        : `Sign in ${escapeHtml(clientName)} to multiplayer.tech`
      : data.flowInfo && !data.flowInfo.found
        ? "Sign-in code expired or not found"
        : "Approve a terminal sign-in"
    : data.signedInHandle
      ? `Signed in as @${escapeHtml(data.signedInHandle)}`
      : "Sign in or create an account";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${onlineBadgeLogin}
    </div>
    <div class="actions">
      <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
      ${topbarAccountLink}
    </div>
  </header>

  <section class="card hero">
    <h1>${clientApprovalHeading}</h1>
    ${signedInBannerHtml}
    ${
      data.prefillCode
        ? `<p class="muted">Check that your terminal shows this code before you approve sign-in. <strong style="font-family:var(--mono);color:var(--accent)">${code}</strong>${data.flowInfo?.deviceLabel ? ` · Device: <strong>${escapeHtml(data.flowInfo.deviceLabel)}</strong>` : ""}${data.flowInfo && !data.flowInfo.found ? " This code is no longer valid. Run the login command again for a new one." : ""}</p>`
        : data.signedInHandle
          ? `<p class="muted">Open your account to manage your parties, friends, devices and recovery email.</p>`
          : `<p class="muted">Use the same <code>@handle</code> to join your parties from any of your machines.</p>`
    }

    ${
      data.signedInHandle && data.prefillCode && data.csrfApprove
        ? `<form method="POST" action="/login/approve" class="field">
            <input type="hidden" name="csrf" value="${escapeHtml(data.csrfApprove)}">
            <input type="hidden" name="code" value="${code}">
            <button class="btn btn-primary" type="submit">Approve sign-in as @${escapeHtml(data.signedInHandle)}</button>
          </form>`
        : ""
    }

    ${
      data.signedInHandle
        ? ""
        : `${oauthErrorBannerHtml}
    <div class="sub-card">
      <h2>Sign in to your account</h2>
      <p class="muted" style="margin:0 0 10px">${data.prefillCode ? "Sign in to approve the request from your terminal." : "Use the passkey you added to your account."}</p>
      <div class="actions">
        <button id="mp-passkey-btn" class="btn" type="button">Sign in with a passkey</button>
        <a class="btn btn-sm" href="/account/login">Use a device code</a>
      </div>
    </div>

    ${oauthSectionHtml}
    <div class="sub-card">
      <h2>Create an account</h2>
      <p class="muted" style="margin:0 0 10px">Choose a handle and create a passkey. You can add a recovery email right after signup.</p>
      <form id="mp-signup-form" class="field" style="margin-top:8px">
        <label for="mp-signup-handle">Choose a handle</label>
        <div class="row">
          <div class="input-prefix">
            <span>@</span>
            <input id="mp-signup-handle" name="handle" maxlength="32" minlength="3" required placeholder="yourhandle" autocomplete="username" spellcheck="false">
          </div>
          <button id="mp-signup-btn" class="btn btn-primary" type="submit">Create account with passkey</button>
        </div>
      </form>
    </div>

    ${emailSectionHtml}`
    }

    <div id="mp-login-status" class="status-banner hidden" role="status"></div>
    <div id="mp-login-next-wrap" class="actions hidden" style="margin-top:12px">
      <a id="mp-login-next-link" class="btn btn-primary" href="/account/?welcome=passkey">Go to your account</a>
    </div>
  </section>
</div>
<script id="mp-login-boot" type="application/json">${escapeJsonScript(bootstrap)}</script>
<script>
"use strict";
(function(){
  var boot = JSON.parse(document.getElementById("mp-login-boot").textContent || "{}");
  var signupForm = document.getElementById("mp-signup-form");
  var signupHandleEl = document.getElementById("mp-signup-handle");
  var signupBtn = document.getElementById("mp-signup-btn");
  var pkBtn = document.getElementById("mp-passkey-btn");
  var startForm = document.getElementById("mp-email-start-form");
  var verifyForm = document.getElementById("mp-email-verify-form");
  var emailEl = document.getElementById("mp-email");
  var codeEl = document.getElementById("mp-magic-code");
  var handleEl = document.getElementById("mp-claim-handle");
  var statusEl = document.getElementById("mp-login-status");
  var nextWrap = document.getElementById("mp-login-next-wrap");
  var nextLink = document.getElementById("mp-login-next-link");

  function b64uToBuf(s) {
    var pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bufToB64u(buf) {
    var u8 = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }
  function setStatus(msg, cls) {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = "status-banner" + (cls ? " " + cls : "");
  }
  function friendlyError(code, fallback) {
    switch (code) {
      case "handle_taken": return "That @handle is already taken. Try another one.";
      case "handle_reserved": return "That @handle is reserved. Try another one.";
      case "invalid_handle": return "Use 3 to 32 ASCII letters, digits, hyphens or underscores. Start with a letter or digit.";
      case "challenge_expired": return "Signup prompt expired. Please try again.";
      case "signup_rate_limited": return "Too many accounts created from this network today. Please try again later.";
      case "passkey_invalid": return "No matching account found for that Passkey.";
      case "invalid_or_expired_code": return "That sign-in code expired or is invalid.";
      case "flow_already_approved": return "That sign-in code has already been used.";
      case "invalid_user_code": return "Check the sign-in code in your terminal and enter it again.";
      case "email_cooldown_active": return "Please wait 30 seconds before requesting another code.";
      case "email_provider_unconfigured": return "Email sign-in is unavailable right now. Use a passkey instead.";
      case "self_custody_account": return "This is a self-custody account. Sign in with a Passkey or device approval, or recover with your .mpkey / Ed25519 root key.";
      case "account_suspended": return "This account is suspended.";
      default: return fallback || code || "Something went wrong.";
    }
  }

  if (signupForm && signupBtn) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      signupBtn.disabled = true;
    } else {
      signupForm.addEventListener("submit", async function(ev) {
        ev.preventDefault();
        var rawHandle = (signupHandleEl && signupHandleEl.value || "").trim().replace(/^@+/, "");
        if (!rawHandle) { setStatus("Enter a handle to claim.", "err"); return; }
        signupBtn.disabled = true;
        setStatus("Checking @" + rawHandle + " and preparing Passkey prompt…");
        try {
          var optBody = { handle: rawHandle };
          if (boot.prefillCode) optBody.user_code = boot.prefillCode;
          var optResp = await fetch("/login/signup/options", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(optBody)
          });
          var opts = await optResp.json();
          if (!optResp.ok || !opts.ok) {
            setStatus(friendlyError(opts.error, "Could not start passkey signup."), "err");
            signupBtn.disabled = false;
            return;
          }
          setStatus("Confirm with your passkey to claim @" + rawHandle + "…");
          var algs = Array.isArray(opts.algs) && opts.algs.length ? opts.algs : [-7, -8];
          var cred = await navigator.credentials.create({
            publicKey: {
              challenge: b64uToBuf(opts.challenge),
              rp: { id: opts.rpId, name: opts.rpName || "multiplayer.tech" },
              user: {
                id: b64uToBuf(opts.userIdB64u),
                name: opts.userName,
                displayName: opts.userDisplayName
              },
              pubKeyCredParams: algs.map(function(a) { return { type: "public-key", alg: a }; }),
              authenticatorSelection: {
                residentKey: "required",
                requireResidentKey: true,
                userVerification: "required"
              },
              attestation: "none",
              timeout: opts.timeoutMs || 300000
            }
          });
          if (!cred || !cred.response) {
            setStatus("Passkey signup cancelled.", "err");
            signupBtn.disabled = false;
            return;
          }
          setStatus("Creating @" + rawHandle + "…");
          var vResp = await fetch("/login/signup/verify", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              attestation_object_b64u: bufToB64u(cred.response.attestationObject),
              client_data_json_b64u: bufToB64u(cred.response.clientDataJSON),
              next: boot.nextUrl || "/account/"
            })
          });
          var res = await vResp.json();
          if (!vResp.ok || !res.ok) {
            setStatus(friendlyError(res.error, "Could not complete passkey signup."), "err");
            signupBtn.disabled = false;
            return;
          }
          if (res.cli_approved) {
            setStatus("Welcome @" + res.handle + ". Your terminal is signed in. Add a recovery email if you’d like to sign in through that inbox too.", "ok");
            if (nextWrap && nextLink) {
              nextLink.href = "/account/?welcome=passkey";
              nextLink.textContent = "Add a recovery email";
              nextWrap.classList.remove("hidden");
            }
          } else if (res.cli_error) {
            setStatus(
              "Account @" + res.handle + " created, but terminal sign-in failed (" + friendlyError(res.cli_error) + "). Re-run blackbird login or mp-outpost login for a fresh code.",
              "err"
            );
            if (nextWrap && nextLink) {
              nextLink.href = "/account/?welcome=passkey";
              nextWrap.classList.remove("hidden");
            }
          } else {
            var targetDest = res.redirect || boot.nextUrl || "/account/";
            if (targetDest === "/account/" || targetDest === "/account") {
              targetDest = "/account/?welcome=passkey";
            }
            setStatus("Welcome @" + res.handle + ".", "ok");
            window.location.assign(targetDest);
          }
        } catch (err) {
          setStatus(err && err.name === "NotAllowedError" ? "Passkey prompt cancelled." : "Passkey signup failed.", "err");
          signupBtn.disabled = false;
        }
      });
    }
  }

  if (pkBtn) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      pkBtn.disabled = true;
    } else {
      pkBtn.addEventListener("click", async function() {
        pkBtn.disabled = true;
        setStatus("Waiting for your passkey…");
        try {
          var optResp = await fetch("/account/passkey/login/options", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: "{}"
          });
          var opts = await optResp.json();
          if (!optResp.ok || !opts.ok) {
            setStatus(friendlyError(opts.error, "Could not start Passkey sign-in."), "err");
            pkBtn.disabled = false;
            return;
          }
          var cred = await navigator.credentials.get({
            publicKey: {
              challenge: b64uToBuf(opts.challenge),
              rpId: opts.rpId,
              timeout: opts.timeoutMs || 300000,
              userVerification: "required"
            }
          });
          if (!cred || !cred.response) {
            setStatus("Sign-in cancelled.", "err");
            pkBtn.disabled = false;
            return;
          }
          var verifyBody = {
            credential_id_b64u: bufToB64u(cred.rawId),
            authenticator_data_b64u: bufToB64u(cred.response.authenticatorData),
            client_data_json_b64u: bufToB64u(cred.response.clientDataJSON),
            signature_b64u: bufToB64u(cred.response.signature),
            next: boot.nextUrl || "/account/"
          };
          if (boot.prefillCode) verifyBody.user_code = boot.prefillCode;
          var vResp = await fetch("/account/passkey/login/verify", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(verifyBody)
          });
          var res = await vResp.json();
          if (!vResp.ok || !res.ok) {
            setStatus(friendlyError(res.error, "Passkey sign-in failed."), "err");
            pkBtn.disabled = false;
            return;
          }
          if (res.cli_approved) {
            setStatus("Approved" + (res.handle ? " for @" + res.handle : "") + ". You can return to your terminal.", "ok");
            if (nextWrap && nextLink) {
              nextLink.href = res.redirect || "/account/";
              nextWrap.classList.remove("hidden");
            }
          } else if (res.cli_error) {
            setStatus(
              "Signed in, but CLI approval failed (" + friendlyError(res.cli_error) + "). Re-run blackbird login or mp-outpost login for a fresh code.",
              "err"
            );
            if (nextWrap && nextLink) {
              nextLink.href = res.redirect || "/account/";
              nextWrap.classList.remove("hidden");
            }
          } else {
            window.location.assign(res.redirect || boot.nextUrl || "/account/");
          }
        } catch (err) {
          setStatus(err && err.name === "NotAllowedError" ? "Passkey prompt cancelled." : "Passkey sign-in failed.", "err");
          pkBtn.disabled = false;
        }
      });
    }
  }

  if (startForm) {
    startForm.addEventListener("submit", async function(ev) {
      ev.preventDefault();
      var email = (emailEl && emailEl.value || "").trim();
      if (!email) return;
      setStatus("Sending your code…");
      try {
        var r = await fetch("/login/email/start", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: email })
        });
        var d = await r.json();
        if (!r.ok || !d.ok) { setStatus(friendlyError(d.error, d.message || "Could not send code."), "err"); return; }
        if (verifyForm) verifyForm.classList.remove("hidden");
        setStatus("Check your inbox for a 6-digit code.", "ok");
      } catch (_) {
        setStatus("Could not send the email code. Check your connection and try again.", "err");
      }
    });
  }

  if (verifyForm) {
    verifyForm.addEventListener("submit", async function(ev) {
      ev.preventDefault();
      var payload = {
        email: (emailEl && emailEl.value || "").trim(),
        code: (codeEl && codeEl.value || "").trim(),
        next: boot.nextUrl || "/account/"
      };
      var handle = (handleEl && handleEl.value || "").trim().replace(/^@+/, "");
      if (handle) payload.handle = handle;
      if (boot.prefillCode) payload.user_code = boot.prefillCode;
      setStatus("Verifying…");
      try {
        var r = await fetch("/login/email/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload)
        });
        var d = await r.json();
        if (!r.ok || !d.ok) { setStatus(friendlyError(d.error, d.message || "Verification failed."), "err"); return; }
        if (d.status === "needs_handle") {
          setStatus("Pick a handle above to finish creating your account.");
          return;
        }
        if (d.cli_approved) {
          setStatus("Signed in as @" + d.handle + ". You can return to your signed-in terminal.", "ok");
          if (nextWrap && nextLink) {
            nextLink.href = d.redirect || "/account/";
            nextWrap.classList.remove("hidden");
          }
        } else if (d.cli_error) {
          setStatus(
            "Signed in as @" + d.handle + ", but terminal sign-in failed (" + friendlyError(d.cli_error) + "). Re-run blackbird login or mp-outpost login for a fresh code.",
            "err"
          );
          if (nextWrap && nextLink) {
            nextLink.href = d.redirect || "/account/";
            nextWrap.classList.remove("hidden");
          }
        } else {
          setStatus("Signed in as @" + d.handle + ".", "ok");
          window.location.assign(d.redirect || boot.nextUrl || "/account/");
        }
      } catch (_) {
        setStatus("Could not verify the email code. Check your connection and try again.", "err");
      }
    });
  }
})();
</script>
</body>
</html>`;
}

export function renderPrivatePartyHoldingPage(data: {
  brandHost: string;
  publicSiteUrl: string;
  signedInHandle?: string | null;
}): string {
  const site = escapeHtml(data.publicSiteUrl);
  const brand = escapeHtml(data.brandHost);
  const signedIn = data.signedInHandle ? escapeHtml(data.signedInHandle) : null;
  const authCta = signedIn
    ? `<a class="btn btn-primary" href="${site}/account/">My account (@${signedIn})</a>`
    : `<a class="btn btn-primary" href="${site}/login">Sign in to multiplayer.tech</a>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Invite-only parties · ${brand}</title>
<meta name="robots" content="noindex, nofollow">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <div class="topbar">
    <div class="brand">
      <a class="brand-link" href="${site}/">
        <span>multiplayer.tech</span>
      </a>
      <span class="badge">Invite only</span>
    </div>
    <div class="actions">
      <a class="btn btn-sm" href="${site}/connect/">Connect your agent</a>
      <a class="btn btn-sm" href="${site}/blackbird/">Blackbird</a>
      ${authCta}
    </div>
  </div>
  <div class="card hero">
    <h1>Join a private party</h1>
    <p class="muted">Open the full invite link your host sent you. If you don’t have a link, ask the host for an invite.</p>
    <p class="muted">${signedIn ? "Open your account to see the parties you have already joined." : "Sign in to see the parties you have already joined."}</p>
    <div class="actions" style="margin-top: 18px;">
      ${authCta}
      <a class="btn" href="${site}/start/">Quickstart</a>
      <a class="btn" href="${site}/downloads/">Downloads</a>
    </div>
  </div>
</div>
</body>
</html>`;
}

export interface FragmentInviteGateData {
  partyId: number;
  publicSiteUrl: string;
  signedInHandle: string | null;
  hasStagedInvite: boolean;
  csrfJoin: string | null;
  csrfRoomHandoff?: string | null;
  roomOrigin?: string;
  liveStats?: { ok: boolean; online: number } | null;
}

export function renderFragmentInviteGatePage(data: FragmentInviteGateData): string {
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const pid = data.partyId;
  const loginNext = encodeURIComponent(`/p/i/${pid}`);
  const onlineBadge = formatTopbarOnlineBadge(data.liveStats);
  const accountNav = data.signedInHandle
    ? `<a class="btn" href="/account/">@${escapeHtml(data.signedInHandle)}</a>`
    : `<a class="btn btn-nav-accent" href="/login?next=${loginNext}">Sign in</a>`;

  const bootstrap = {
    partyId: pid,
    signedInHandle: data.signedInHandle,
    hasStagedInvite: data.hasStagedInvite,
    csrfJoin: data.csrfJoin,
    csrfRoomHandoff: data.csrfRoomHandoff ?? null,
    roomOrigin: data.roomOrigin || "https://room.multiplayer.tech",
    outpostCmd: `mp-outpost party join ${pid}`,
    blackbirdCmd: `blackbird online party join ${pid}`,
  };

  const primaryActionHtml = data.signedInHandle
    ? `<div class="actions" style="margin-top:16px">
        <button id="mp-invite-join-btn" class="btn btn-primary" type="button">Join party as @${escapeHtml(data.signedInHandle)}</button>
        <a class="btn" href="/account/">Account (@${escapeHtml(data.signedInHandle)})</a>
      </div>`
    : `<div class="actions" style="margin-top:16px">
        <a class="btn btn-primary" href="/login?next=${loginNext}">Sign in to join this party</a>
        <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
      </div>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Party invite · multiplayer.tech</title>
<meta name="robots" content="noindex, nofollow">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${onlineBadge}
      <span class="badge">Invite only</span>
    </div>
    <div class="actions">
      <a class="btn" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
      ${accountNav}
    </div>
  </header>

  <section class="card hero">
    <h1>Invite to party #${pid}</h1>
    <p class="muted">${
      data.signedInHandle
        ? `Signed in as <strong>@${escapeHtml(data.signedInHandle)}</strong>. Join to share your handle with the other members and read new messages.`
        : `Sign in to accept this invite. Use this browser to finish joining.`
    }</p>
    <div id="mp-webview-warn" class="status-banner err hidden">For passkey sign-in, use the app menu to open this link in your browser.</div>
    <div id="mp-invite-status" class="status-banner ${data.hasStagedInvite ? "ok" : "hidden"}" role="status">${
      data.hasStagedInvite ? "Your invite is ready." : ""
    }</div>
    ${primaryActionHtml}
    <p class="muted" style="font-size:12px;margin-top:12px">Server-hosted parties store messages on our servers without end-to-end encryption. An encrypted invite opens on <code>room.multiplayer.tech</code>. <a href="${escapeHtml(siteBase)}/privacy/">Privacy</a></p>

    <div class="sub-card">
      <h2>Join from a terminal</h2>
      <p class="muted" style="margin:0 0 10px">After joining, use the command for your client.</p>
      <div class="invite-box" style="margin-top:0">
        <div class="row" style="justify-content:space-between">
          <code class="invite-url">${escapeHtml(bootstrap.outpostCmd)}</code>
          <button class="btn btn-sm" id="mp-copy-outpost" type="button">Copy mp-outpost command</button>
        </div>
        <div class="row" style="justify-content:space-between">
          <code class="invite-url">${escapeHtml(bootstrap.blackbirdCmd)}</code>
          <button class="btn btn-sm" id="mp-copy-blackbird" type="button">Copy Blackbird command</button>
        </div>
      </div>
    </div>
  </section>
</div>
<script id="mp-invite-boot" type="application/json">${escapeJsonScript(bootstrap)}</script>
<script>
"use strict";
(function(){
  var boot = JSON.parse(document.getElementById("mp-invite-boot").textContent || "{}");
  var statusEl = document.getElementById("mp-invite-status");
  var joinBtn = document.getElementById("mp-invite-join-btn");
  var webviewWarn = document.getElementById("mp-webview-warn");

  if (webviewWarn && /FBAN|FBAV|Instagram|Line\\/|MicroMessenger|Slack|Discord|; wv\\)/i.test(navigator.userAgent || "")) {
    webviewWarn.classList.remove("hidden");
  }

  function setStatus(msg, cls) {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = "status-banner" + (cls ? " " + cls : "");
  }

  function wireCopy(id, text, label) {
    var el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("click", async function() {
      try {
        await navigator.clipboard.writeText(text);
        el.textContent = "Copied";
        setTimeout(function() { el.textContent = label; }, 1600);
      } catch (_) {}
    });
  }
  wireCopy("mp-copy-outpost", boot.outpostCmd, "Copy mp-outpost command");
  wireCopy("mp-copy-blackbird", boot.blackbirdCmd, "Copy Blackbird command");

  function isE2eeInviteFrag(raw) {
    try {
      if (!/^[A-Za-z0-9_-]{16,}$/.test(raw)) return false;
      var pad = (4 - (raw.length % 4)) % 4;
      var bin = atob(raw.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad));
      if (bin.length < 9 || bin.charCodeAt(0) !== 2) return false;
      return bin.slice(1, 9) === "MP2MLS2\\0";
    } catch (_) {
      return false;
    }
  }

  // Stage #fragment secret immediately into HttpOnly cookie and scrub URL hash!
  // E2EE InviteFragmentV2 NEVER touches multiplayer.tech — hand off directly to room.multiplayer.tech!
  var rawHash = (window.location.hash || "").replace(/^#/, "").trim();
  if (rawHash) {
    try { window.history.replaceState(null, "", window.location.pathname); } catch (_) {}
    if (isE2eeInviteFrag(rawHash)) {
      if (boot.csrfRoomHandoff) {
        setStatus("Opening the encrypted room…", "ok");
        fetch("/account/room-handoff", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json", "x-mp-csrf": boot.csrfRoomHandoff },
          body: JSON.stringify({ party_id: boot.partyId, deferred: true })
        }).then(function(r) { return r.json().then(function(d) { return { ok: r.ok, d: d }; }); })
          .then(function(res) {
            if (res.ok && res.d && res.d.handoff_token) {
              window.location.assign(
                boot.roomOrigin + "/i/" + boot.partyId +
                "#handoff=" + encodeURIComponent(res.d.handoff_token) +
                "&inv=" + encodeURIComponent(rawHash)
              );
            } else {
              setStatus("Could not open the encrypted room. Try again from your account.", "err");
            }
          }).catch(function() {
            setStatus("Could not reach the encrypted room. Check your connection and reopen the invite.", "err");
          });
      } else {
        window.location.assign(boot.roomOrigin + "/i/" + boot.partyId + "#" + encodeURIComponent(rawHash));
      }
    } else if (/^[A-Za-z0-9_-]{43}$/.test(rawHash)) {
      fetch("/p/invite/stage", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ party_id: boot.partyId, secret: rawHash })
      }).then(function(r) {
        if (r.ok) {
          boot.hasStagedInvite = true;
          setStatus("Your invite is ready.", "ok");
        } else {
          setStatus("Could not open this invite. Ask the host for a new one.", "err");
        }
      }).catch(function() {
        setStatus("Could not open this invite. Check your connection and reopen the full link.", "err");
      });
    } else {
      setStatus("This invite looks incomplete. Open the full link your host sent.", "err");
    }
  }

  if (joinBtn && boot.csrfJoin) {
    joinBtn.addEventListener("click", async function() {
      joinBtn.disabled = true;
      setStatus("Joining party as @" + boot.signedInHandle + "…");
      try {
        var resp = await fetch("/p/join", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-mp-csrf": boot.csrfJoin
          },
          body: JSON.stringify({ party_id: boot.partyId })
        });
        var res = await resp.json();
        if (!resp.ok || !res.ok) {
          var msg =
            res.error === "invite_expired_or_spent"
              ? "This invite link has expired or reached its use limit. Ask the host for a fresh one."
              : res.error === "self_custody_browser_party_unsupported"
                ? "Use Blackbird or mp-outpost to join with a self-custody account."
                : res.error === "party_limit_reached"
                  ? "You are already in the maximum number of active parties. Leave one in /account/ first."
                  : (res.message || res.error || "Could not join party.");
          setStatus(msg, "err");
          joinBtn.disabled = false;
          return;
        }
        window.location.assign(res.room_url || ("/p/" + boot.partyId));
      } catch (_) {
        setStatus("Could not reach the party. Check your connection and try again.", "err");
        joinBtn.disabled = false;
      }
    });
  }
})();
</script>
</body>
</html>`;
}

/**
 * DOM builders for the party window (ui/party_window.css), inlined into the room page's script.
 * A log line is time, who and what; `mpPaint` gives it one of the twelve shared palette colours
 * (or a hex colour somebody chose). Nodes and `textContent` only: nothing here writes markup.
 */
export const PARTY_LOG_JS = `
  // A nick or an agent's name may lead a log line only if it cannot be read as a handle or as
  // one of the log's own markers: it has to start with a letter or a digit.
  function mpPlainName(name) {
    return typeof name === "string" && /^[A-Za-z0-9][A-Za-z0-9 _.+-]{0,63}$/.test(name);
  }
  // Card fields come from another client: text or a number is shown, anything else is not.
  function mpText(v) {
    if (typeof v === "string") return v;
    return typeof v === "number" && isFinite(v) ? String(v) : "";
  }
  // A name in running text (a join, a part, an action, /names). A plain nick comes first with
  // the handle after it; any other nick follows the handle and is labelled.
  function mpWho(handle, nick) {
    var h = "@" + (handle || "member");
    if (!nick) return h;
    return mpPlainName(nick) ? (nick + " (" + h + ")") : (h + " (aka " + nick + ")");
  }
  function mpEl(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  // The palette every client shares. A participant's colour is one of these names or #rrggbb.
  var MP_PALETTE = ["amber", "mint", "cyan", "violet", "gold", "rose", "teal", "lime", "coral", "sky", "indigo", "peach"];
  var MP_HEX_RE = /^#[0-9a-fA-F]{6}$/;
  // "" for auto, a palette name or a hex colour as given, null for anything else.
  function mpNormColor(raw) {
    var s = String(raw || "").trim().toLowerCase();
    if (!s || s === "auto" || s === "default" || s === "reset") return "";
    if (MP_PALETTE.indexOf(s) !== -1) return s;
    if (MP_HEX_RE.test(s)) return s;
    return null;
  }
  function mpHash(seed) {
    var s = String(seed || "0");
    var h = 2166136261;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }
  // Gives a node its participant colour: a palette name selects .pc-0 to .pc-11 in the
  // stylesheet, a hex colour sets the same custom property.
  function mpPaint(node, colorVal) {
    if (!node || !colorVal) return;
    var idx = MP_PALETTE.indexOf(colorVal);
    if (idx !== -1) node.classList.add("pc-" + idx);
    else if (MP_HEX_RE.test(colorVal)) node.style.setProperty("--pc", colorVal);
  }
  // A bot that posts "[name] text" through somebody's device is shown under that name.
  function mpBotNick(bodyStr, existingNick) {
    if (typeof bodyStr !== "string") return { nick: existingNick || "", body: "" };
    var m = bodyStr.match(/^\\[([A-Za-z0-9._@-]{1,32})\\]\\s+([\\s\\S]*)$/);
    if (!m) return { nick: existingNick || "", body: bodyStr };
    var tag = m[1];
    var rest = m[2];
    if (tag === "*") return { nick: existingNick || "", body: bodyStr };
    if (existingNick) {
      if (tag.toLowerCase() === existingNick.toLowerCase()) return { nick: existingNick, body: rest };
      return { nick: existingNick, body: bodyStr };
    }
    return { nick: tag, body: rest };
  }
  function mpTime(tsMs) {
    var d = new Date(tsMs || Date.now());
    return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
  }
  function mpLine(o) {
    var row = mpEl("div", "ln" + (o.cls ? " " + o.cls : ""));
    mpPaint(row, o.color);
    row.appendChild(mpEl("span", "ln-t", mpTime(o.tsMs)));
    var who = mpEl("span", "ln-who", o.who);
    if (o.whoTitle) who.title = o.whoTitle;
    row.appendChild(who);
    var msg = mpEl("div", "ln-msg");
    var main = mpEl("div", "ln-main");
    var meta = mpEl("span", "ln-meta");
    msg.appendChild(main);
    msg.appendChild(meta);
    row.appendChild(msg);
    return { row: row, main: main, meta: meta };
  }
  function mpSysLine(cls, mark, text, tsMs) {
    var line = mpLine({ cls: "ln-sys" + (cls ? " " + cls : ""), tsMs: tsMs, who: mark });
    line.main.appendChild(mpEl("div", "ln-body", text));
    return line.row;
  }
  function mpAppend(feed, row, force) {
    var stick = force || feed.scrollHeight - feed.scrollTop - feed.clientHeight < 96;
    feed.appendChild(row);
    if (stick) feed.scrollTop = feed.scrollHeight;
  }
  function mpRosterItem(o) {
    var li = mpEl("li", o.live ? "" : "is-away");
    mpPaint(li, o.color);
    li.appendChild(mpEl("span", "sq" + (o.live ? "" : " sq-open")));
    li.appendChild(mpEl("span", "who-name", o.name));
    if (o.role) li.appendChild(mpEl("span", "who-role", o.role));
    if (o.act) li.appendChild(mpEl("span", "who-act", o.act));
    return li;
  }
  function mpCardPost(card, senderAgentName, validStatuses) {
    var post = mpEl("div", "card-post");
    var head = mpEl("div", "agent-card-head");
    var st = typeof card.status === "string" ? card.status.trim().toLowerCase() : "";
    if (st && Object.prototype.hasOwnProperty.call(validStatuses, st)) {
      head.appendChild(mpEl("span", "card-status status-" + st, st));
    }
    head.appendChild(mpEl("span", "agent-card-title", mpText(card.title) || "Agent update"));
    if (typeof card.diff_stat === "string" && card.diff_stat.trim()) {
      head.appendChild(mpEl("span", "diff-chip", card.diff_stat.trim()));
    }
    var cardAgent = typeof card.agent_name === "string" ? card.agent_name.trim() : "";
    var lineAgent = typeof senderAgentName === "string" ? senderAgentName.trim() : "";
    if (cardAgent && cardAgent !== lineAgent) head.appendChild(mpEl("span", "agent-tag", cardAgent));
    post.appendChild(head);
    if (mpText(card.summary)) post.appendChild(mpEl("div", "ln-body", mpText(card.summary)));
    var fileNames = (Array.isArray(card.files) ? card.files : []).map(mpText).filter(Boolean).slice(0, 16);
    if (fileNames.length > 0) {
      var files = mpEl("div", "agent-files");
      fileNames.forEach(function(f) {
        files.appendChild(mpEl("span", "file-chip", f));
      });
      post.appendChild(files);
    }
    return post;
  }
`;

export interface SignedInPartyRoomData {
  partyId: number;
  partyName: string;
  partyKind?: 0 | 1;
  hostHandle: string;
  signedInHandle: string;
  accountId: number;
  isLeader: boolean;
  publicSiteUrl: string;
  csrfTicket: string;
  csrfMintInvite: string | null;
  csrfKick: string | null;
  csrfLeave: string;
  csrfDisband: string | null;
  liveStats?: { ok: boolean; online: number } | null;
}

export function renderSignedInPartyRoomPage(data: SignedInPartyRoomData): string {
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const pid = data.partyId;
  const partyKind: 0 | 1 = data.partyKind === 1 ? 1 : 0;
  const onlineBadge = formatTopbarOnlineBadge(data.liveStats);
  const bootstrap = {
    partyId: pid,
    partyName: data.partyName,
    partyKind,
    hostHandle: data.hostHandle,
    signedInHandle: data.signedInHandle,
    accountId: data.accountId,
    isLeader: data.isLeader,
    csrfTicket: data.csrfTicket,
    csrfMintInvite: data.csrfMintInvite,
    csrfKick: data.csrfKick,
    outpostCmd: `mp-outpost party join ${pid}`,
    blackbirdCmd: `blackbird online party join ${pid}`,
  };

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(data.partyName || `Party #${pid}`)} · multiplayer.tech</title>
<meta name="robots" content="noindex, nofollow">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}${PARTY_WINDOW_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${onlineBadge}
      <span class="badge" id="mp-conn-pill"><span class="dot" id="mp-conn-dot"></span><span id="mp-conn-text">Connecting…</span></span>
    </div>
    <div class="actions">
      <a class="btn btn-sm" href="${escapeHtml(siteBase)}/connect/">Connect your agent</a>
      <a class="btn btn-sm" href="/account/">@${escapeHtml(data.signedInHandle)}</a>
    </div>
  </header>

  <main class="pw">
    <div id="mp-topic-bar" class="pw-topic">
      <strong id="mp-room-title">${escapeHtml(data.partyName || `Party #${pid}`)}</strong>
      <span>#${pid}</span>
      <span id="mp-kind-badge">${partyKind === 1 ? "Solo" : "Party"}</span>
      <span id="mp-topic-value" class="pw-topic-text is-empty">No topic. Set one with /topic &lt;text&gt;</span>
      <span class="pw-topic-end">host @${escapeHtml(data.hostHandle || data.signedInHandle)}</span>
    </div>

    <div class="pw-notices">
      <div id="mp-room-banner" class="status-banner err hidden" role="status"></div>
    </div>

    <p class="pw-trust">
      <strong>Server-hosted room.</strong> Messages are stored on our servers so your party can resume. <strong>Not end-to-end encrypted.</strong> <a href="${escapeHtml(siteBase)}/privacy/">Privacy</a>
    </p>

    <div id="mp-feed" class="pw-log" role="log" aria-live="polite" aria-label="Party messages"></div>

    <form id="mp-chat-form" class="pw-input">
      <label class="pw-prompt" for="mp-chat-input">@${escapeHtml(data.signedInHandle)} &gt;</label>
      <input id="mp-chat-input" class="pw-field" placeholder="Message the party, or /nick, /color, /me, /topic, /names" maxlength="4000" autocomplete="off">
      <button class="btn btn-primary btn-sm" type="submit">Send</button>
    </form>

    <aside class="pw-side" aria-label="Members and party controls">
      <section class="pw-sec">
        <h2 class="pw-h">In the party <b id="mp-roster-count"></b></h2>
        <ul id="mp-roster" class="pw-roster"></ul>
      </section>

      <section class="pw-sec">
        <h2 class="pw-h">Open in Outpost or Blackbird</h2>
        <p class="pw-cmd"><code>${escapeHtml(bootstrap.outpostCmd)}</code><button id="mp-copy-outpost" class="pw-link" type="button">Copy</button></p>
        <p class="pw-cmd"><code>${escapeHtml(bootstrap.blackbirdCmd)}</code><button id="mp-copy-blackbird" class="pw-link" type="button">Copy</button></p>
      </section>

      <section class="pw-sec" id="mp-color-box">
        <h2 class="pw-h">Your color <b id="mp-self-color-label">auto</b></h2>
        <div id="mp-color-swatches" class="pw-swatches"></div>
      </section>

      ${
        data.isLeader && data.csrfMintInvite
          ? `<section class="pw-sec">
              <h2 class="pw-h">Host invite links</h2>
              <button id="mp-mint-invite-btn" class="btn btn-sm" type="button">Create single-use invite link</button>
              <div id="mp-minted-wrap" class="hidden">
                <p class="pw-cmd pw-note"><code id="mp-minted-url"></code><button id="mp-copy-minted" class="pw-link" type="button">Copy</button></p>
              </div>
              <p id="mp-mint-status" class="pw-note"></p>
            </section>`
          : ""
      }

      <section class="pw-sec pw-sec-end">
        <form method="POST" action="/account/parties/leave">
          <input type="hidden" name="csrf" value="${escapeHtml(data.csrfLeave)}">
          <input type="hidden" name="party_id" value="${pid}">
          <button class="btn btn-sm" type="submit">Leave party</button>
        </form>
        ${
          data.isLeader && data.csrfDisband
            ? `<form method="POST" action="/account/parties/disband">
                <input type="hidden" name="csrf" value="${escapeHtml(data.csrfDisband)}">
                <input type="hidden" name="party_id" value="${pid}">
                <button class="btn btn-sm btn-danger" type="submit">Disband</button>
              </form>`
            : ""
        }
      </section>
    </aside>
  </main>
</div>
<script id="mp-room-boot" type="application/json">${escapeJsonScript(bootstrap)}</script>
<script>
"use strict";
(function(){
${PARTY_LOG_JS}
  var boot = JSON.parse(document.getElementById("mp-room-boot").textContent || "{}");
  var connDot = document.getElementById("mp-conn-dot");
  var connText = document.getElementById("mp-conn-text");
  var bannerEl = document.getElementById("mp-room-banner");
  var topicValueEl = document.getElementById("mp-topic-value");
  var rosterEl = document.getElementById("mp-roster");
  var rosterCountEl = document.getElementById("mp-roster-count");
  var feedEl = document.getElementById("mp-feed");
  var chatForm = document.getElementById("mp-chat-form");
  var chatInput = document.getElementById("mp-chat-input");
  var mintBtn = document.getElementById("mp-mint-invite-btn");
  var mintedWrap = document.getElementById("mp-minted-wrap");
  var mintedUrlEl = document.getElementById("mp-minted-url");
  var copyMintedBtn = document.getElementById("mp-copy-minted");
  var mintStatusEl = document.getElementById("mp-mint-status");
  var kindBadgeEl = document.getElementById("mp-kind-badge");
  var colorSwatchesEl = document.getElementById("mp-color-swatches");
  var selfColorLabelEl = document.getElementById("mp-self-color-label");

  var ws = null;
  var latestSeq = 0;
  var pingTimer = null;
  var reconnectTimer = null;
  var terminalClosed = false;
  var seenSeq = new Set();
  var pendingNodes = new Map();
  var lastMintedUrl = "";
  var currentTopic = "";
  var selfNick = "";
  var selfColor = "";
  var knownMembers = new Map();
  var assignedColorsByKey = new Map();
  var VALID_CARD_STATUSES = { done: 1, working: 1, testing: 1, blocked: 1, error: 1 };
  var TERMINAL_CODES = { 4002: 1, 4003: 1, 4008: 1, 4401: 1, 4403: 1 };

  function sanitizePrintable(raw, maxLen) {
    var s = String(raw || "");
    var out = "";
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 32 && c !== 127) out += s.charAt(i);
    }
    return out.trim().slice(0, maxLen);
  }
  function participantKey(obj) {
    if (obj && obj.device_id && String(obj.device_id) !== "0" && obj.client !== "web") {
      return "d:" + String(obj.device_id);
    }
    return "w:" + String((obj && (obj.account_id || obj.handle)) || "0");
  }
  // A colour somebody chose wins. Otherwise each participant takes the first palette colour,
  // starting from a hash of its key, that nobody in the party holds yet.
  function resolveParticipantColor(key, explicitColor) {
    var norm = explicitColor ? mpNormColor(explicitColor) : "";
    if (norm) {
      assignedColorsByKey.set(key, norm);
      return norm;
    }
    var known = knownMembers.get(key);
    if (known && known.color) {
      var kn = mpNormColor(known.color);
      if (kn) {
        assignedColorsByKey.set(key, kn);
        return kn;
      }
    }
    if (assignedColorsByKey.has(key)) {
      return assignedColorsByKey.get(key);
    }
    var used = new Set();
    assignedColorsByKey.forEach(function(v) { if (v) used.add(v); });
    knownMembers.forEach(function(m, mk) {
      if (mk !== key && m && m.color) {
        var mc = mpNormColor(m.color);
        if (mc) used.add(mc);
      }
    });
    var start = mpHash(key) % MP_PALETTE.length;
    var chosen = MP_PALETTE[start];
    for (var off = 0; off < MP_PALETTE.length; off++) {
      var cand = MP_PALETTE[(start + off) % MP_PALETTE.length];
      if (!used.has(cand)) { chosen = cand; break; }
    }
    assignedColorsByKey.set(key, chosen);
    return chosen;
  }
  function clientLabel(client) {
    var c = String(client || "web").toLowerCase();
    if (c === "outpost") return "Outpost";
    if (c === "blackbird") return "Blackbird";
    if (c === "web") return "Web";
    return c;
  }
  function updateKindBadge(kindNum) {
    if (kindBadgeEl) {
      kindBadgeEl.textContent = Number(kindNum) === 1 ? "Solo" : "Party";
    }
  }
  function sendColor(value) {
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ v: 2, t: "color", color: value }));
    }
  }
  // Twelve squares and "auto": the same choice /color makes.
  function renderColorSwatches() {
    if (!colorSwatchesEl) return;
    colorSwatchesEl.textContent = "";
    MP_PALETTE.forEach(function(name) {
      var b = mpEl("button", "pw-swatch" + (selfColor === name ? " is-on" : ""));
      b.type = "button";
      b.title = name;
      b.setAttribute("aria-label", "Set your color to " + name);
      b.setAttribute("aria-pressed", selfColor === name ? "true" : "false");
      mpPaint(b, name);
      b.addEventListener("click", function() { sendColor(name); });
      colorSwatchesEl.appendChild(b);
    });
    var autoBtn = mpEl("button", "pw-link" + (!selfColor ? " is-on" : ""), "auto");
    autoBtn.type = "button";
    autoBtn.title = "Take a color nobody else in the party has";
    autoBtn.setAttribute("aria-pressed", !selfColor ? "true" : "false");
    autoBtn.addEventListener("click", function() { sendColor("auto"); });
    colorSwatchesEl.appendChild(autoBtn);
    if (selfColorLabelEl) selfColorLabelEl.textContent = selfColor || "auto";
  }
  renderColorSwatches();
  function memberKey(m) {
    return participantKey(m);
  }
  function formatDisplayWho(handle, nick) {
    return mpWho(handle, nick);
  }
  // The short name shown first: a chosen nick, else the agent's name, else the handle. A nick
  // or agent name that could pass for a handle or a marker never leads; the handle does.
  function shortName(p) {
    if (mpPlainName(p.nick)) return p.nick;
    if (mpPlainName(p.agent_name)) return p.agent_name;
    return "@" + (p.handle || "member");
  }
  function updateTopicDisplay(topic) {
    currentTopic = String(topic || "");
    if (topicValueEl) {
      topicValueEl.textContent = currentTopic || "No topic. Set one with /topic <text>";
      topicValueEl.classList.toggle("is-empty", !currentTopic);
    }
  }
  function sysLine(cls, mark, text) {
    if (!feedEl) return;
    mpAppend(feedEl, mpSysLine(cls, mark, text, Date.now()));
  }

  function setConn(state, text) {
    if (connText) connText.textContent = text;
    if (connDot) connDot.className = "dot" + (state === "live" ? " live" : state === "warn" ? " warn" : "");
  }
  function showBanner(msg, isErr) {
    if (!bannerEl) return;
    bannerEl.textContent = msg;
    bannerEl.className = "status-banner" + (isErr ? " err" : "");
  }
  function hideBanner() {
    if (bannerEl) bannerEl.classList.add("hidden");
  }

  function wireCopy(id, getVal, label) {
    var btn = document.getElementById(id);
    if (!btn) return;
    btn.addEventListener("click", async function() {
      var val = typeof getVal === "function" ? getVal() : getVal;
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        btn.textContent = "Copied";
        setTimeout(function() { btn.textContent = label; }, 1600);
      } catch (_) {}
    });
  }
  wireCopy("mp-copy-outpost", boot.outpostCmd, "Copy");
  wireCopy("mp-copy-blackbird", boot.blackbirdCmd, "Copy");
  wireCopy("mp-copy-minted", function() { return lastMintedUrl; }, "Copy");

  if (mintBtn && boot.csrfMintInvite) {
    mintBtn.addEventListener("click", async function() {
      mintBtn.disabled = true;
      if (mintStatusEl) mintStatusEl.textContent = "Creating invite link…";
      try {
        var r = await fetch("/p/invites/mint", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json", "x-mp-csrf": boot.csrfMintInvite },
          body: JSON.stringify({ party_id: boot.partyId, max_uses: 1, ttl_sec: 3600 })
        });
        var d = await r.json();
        if (!r.ok || !d.ok || !d.invite_url) {
          if (mintStatusEl) mintStatusEl.textContent = d.error || "Could not create invite link.";
          mintBtn.disabled = false;
          return;
        }
        lastMintedUrl = d.short_invite_url || d.invite_url;
        if (mintedUrlEl) mintedUrlEl.textContent = lastMintedUrl;
        if (mintedWrap) mintedWrap.classList.remove("hidden");
        if (d.promoted_to_multi) updateKindBadge(0);
        if (mintStatusEl) {
          mintStatusEl.textContent = d.promoted_to_multi
            ? "This is now a multiplayer party. Single-use invite expires in 1 hour."
            : "Single-use invite expires in 1 hour.";
        }
      } catch (_) {
        if (mintStatusEl) mintStatusEl.textContent = "Network error creating invite link.";
      }
      mintBtn.disabled = false;
    });
  }

  function renderMembers(members, isInitial) {
    var nextMap = new Map();
    (members || []).forEach(function(m) {
      if (m) nextMap.set(memberKey(m), m);
    });
    if (!isInitial) {
      nextMap.forEach(function(m, k) {
        var prev = knownMembers.get(k);
        if ((!prev || prev.status !== "live") && m.status === "live") {
          sysLine("ln-join", "-->", formatDisplayWho(m.handle, m.nick) + " has joined from " + (m.client || "web"));
        }
      });
      knownMembers.forEach(function(prev, k) {
        var cur = nextMap.get(k);
        if (prev.status === "live" && (!cur || cur.status !== "live")) {
          sysLine("ln-part", "<--", formatDisplayWho(prev.handle, prev.nick) + " has left");
        }
      });
    }
    knownMembers = nextMap;

    if (!rosterEl) return;
    rosterEl.textContent = "";
    var liveCount = 0;
    (members || []).forEach(function(m) {
      if (!m) return;
      var isLive = m.status === "live";
      if (isLive) liveCount++;
      var mKey = memberKey(m);
      var mColor = resolveParticipantColor(mKey, m.color);
      if (mKey === "w:" + String(boot.accountId) && m.color) {
        selfColor = mpNormColor(m.color) || selfColor;
        renderColorSwatches();
      }
      var handleLabel = "@" + (m.handle || "member");
      var name = shortName(m);
      var li = mpRosterItem({
        color: mColor,
        live: isLive,
        name: name,
        role: (name !== handleLabel ? (handleLabel + ", ") : "") + (m.nick && m.nick !== name ? ("aka " + m.nick + ", ") : "") + clientLabel(m.client) + (isLive ? "" : ", away"),
        act: m.agent_name ? ((m.agent_name !== name ? ("agent " + m.agent_name + ", ") : "") + (m.agent_state || "idle")) : ""
      });
      if (boot.isLeader && boot.csrfKick && m.account_id && String(m.account_id) !== String(boot.accountId)) {
        var kickBtn = mpEl("button", "pw-link", "Remove");
        kickBtn.type = "button";
        kickBtn.addEventListener("click", async function() {
          kickBtn.disabled = true;
          try {
            await fetch("/p/kick", {
              method: "POST",
              credentials: "same-origin",
              headers: { "content-type": "application/json", "x-mp-csrf": boot.csrfKick },
              body: JSON.stringify({ party_id: boot.partyId, target_account_id: Number(m.account_id) })
            });
          } catch (_) {}
        });
        li.appendChild(kickBtn);
      }
      rosterEl.appendChild(li);
    });
    if (rosterCountEl) rosterCountEl.textContent = liveCount > 0 ? String(liveCount) : "";
  }

  function renderEvent(ev, isOptimistic) {
    if (!feedEl) return;
    if (ev.seq && seenSeq.has(ev.seq)) return;
    if (ev.seq) {
      seenSeq.add(ev.seq);
      if (ev.seq > latestSeq) latestSeq = ev.seq;
    }
    if (!isOptimistic && ev.client_msg_id && pendingNodes.has(ev.client_msg_id)) {
      var existing = pendingNodes.get(ev.client_msg_id);
      var tick = existing.querySelector(".tick");
      if (tick) { tick.textContent = "✓"; tick.className = "tick"; }
      pendingNodes.delete(ev.client_msg_id);
      return;
    }
    if (ev.kind === "system") {
      mpAppend(feedEl, mpSysLine("", "-!-", ev.body || "", ev.ts_ms));
      return;
    }
    var sender = ev.sender || {};
    var isSelf = String(sender.account_id || "") === String(boot.accountId);
    var bodyStr = String(ev.body || "");
    var isAction = ev.kind === "chat" && bodyStr.indexOf("/me ") === 0 && bodyStr.length > 4;
    var handleLabel = "@" + (sender.handle || "member");
    var fullWho = formatDisplayWho(sender.handle, sender.nick) + (sender.agent_name ? " (" + sender.agent_name + ")" : "");

    // A sender's nick is the one on the event, else the one the roster holds; a bot that posts
    // "[name] text" through a device is shown under that name. Its colour is the one it chose,
    // else the one this page gave it.
    var pKey = participantKey(sender);
    var rosterRec = knownMembers.get(pKey);
    var resolvedNick = sender.nick || (rosterRec && rosterRec.nick) || "";
    var extracted = ev.kind === "chat" && !isAction ? mpBotNick(bodyStr, resolvedNick) : { nick: resolvedNick, body: bodyStr };
    var displayNick = extracted.nick;
    var displayBody = extracted.body;
    var senderColor = resolveParticipantColor(pKey, sender.color || (rosterRec && rosterRec.color) || "");

    // The gutter carries the short name. When that is a chosen nick or an agent's name, the
    // account's handle always follows on the same line, so neither can stand in for an identity.
    var name = shortName({ nick: displayNick, agent_name: sender.agent_name, handle: sender.handle });
    var line = mpLine({
      cls: (isSelf ? "ln-self" : "") + (isAction ? " ln-act" : ""),
      tsMs: ev.ts_ms,
      who: isAction ? "*" : name,
      whoTitle: fullWho,
      color: senderColor
    });
    if (!isAction && name !== handleLabel) line.meta.appendChild(mpEl("span", "ln-id", handleLabel));
    if (!isAction && displayNick && displayNick !== name) line.meta.appendChild(mpEl("span", "", "aka " + displayNick));
    if (!isAction && sender.agent_name && sender.agent_name !== name) line.meta.appendChild(mpEl("span", "", "agent " + sender.agent_name));
    line.meta.appendChild(mpEl("span", "", clientLabel(sender.client)));
    if (isSelf) {
      line.meta.appendChild(mpEl("span", isOptimistic ? "tick pending" : "tick", isOptimistic ? "…" : "✓"));
    }

    var parsedCard = null;
    if (!isAction && ev.kind === "agent_card" && ev.body_encoding === "utf8") {
      try {
        var obj = JSON.parse(ev.body || "");
        if (obj && typeof obj === "object" && !Array.isArray(obj)) parsedCard = obj;
      } catch (_) {}
    }
    if (isAction) {
      line.main.appendChild(mpEl("div", "ln-body", formatDisplayWho(sender.handle, sender.nick) + " " + bodyStr.slice(4)));
    } else if (parsedCard) {
      line.main.appendChild(mpCardPost(parsedCard, sender.agent_name, VALID_CARD_STATUSES));
    } else {
      line.main.appendChild(mpEl("div", "ln-body", displayBody));
    }
    if (isOptimistic && ev.client_msg_id) pendingNodes.set(ev.client_msg_id, line.row);
    mpAppend(feedEl, line.row, isSelf);
  }

  async function mintTicketAndConnect() {
    if (terminalClosed) return;
    setConn("warn", "Connecting…");
    try {
      var resp = await fetch("/p/ticket", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json", "x-mp-csrf": boot.csrfTicket },
        body: JSON.stringify({ party_id: boot.partyId })
      });
      var data = await resp.json();
      if (!resp.ok || !data.ok || !data.ws_url) {
        if (resp.status === 401 || resp.status === 403 || resp.status === 404) {
          terminalClosed = true;
          setConn("", "Disconnected");
          showBanner(
            resp.status === 401
              ? "Your session expired. Sign in again to reconnect."
              : "You no longer have access to this party.",
            true
          );
          return;
        }
        setConn("warn", "Retrying…");
        reconnectTimer = setTimeout(mintTicketAndConnect, 2500);
        return;
      }
      hideBanner();
      ws = new WebSocket(data.ws_url, ["mp2"]);
      ws.addEventListener("open", function() {
        setConn("live", "Live");
        if (latestSeq > 0) {
          ws.send(JSON.stringify({ v: 2, t: "resume", last_seq: latestSeq }));
        }
        if (pingTimer) clearInterval(pingTimer);
        pingTimer = setInterval(function() {
          if (ws && ws.readyState === 1) ws.send("MP2:PING");
        }, 20000);
      });
      ws.addEventListener("message", function(ev) {
        if (typeof ev.data !== "string" || ev.data === "MP2:PONG") return;
        var msg = null;
        try { msg = JSON.parse(ev.data); } catch (_) { return; }
        if (!msg || msg.v !== 2) return;
        if (msg.t === "hello") {
          if (typeof msg.topic === "string") updateTopicDisplay(msg.topic);
          if (typeof msg.party_kind === "number") updateKindBadge(msg.party_kind);
          if (msg.self) {
            if (msg.self.nick) selfNick = String(msg.self.nick);
            if (msg.self.color) {
              selfColor = mpNormColor(msg.self.color) || "";
              renderColorSwatches();
            }
          }
          renderMembers(msg.members || [], true);
          (msg.history || []).forEach(function(h) { renderEvent(h, false); });
          if (typeof msg.latest_seq === "number" && msg.latest_seq > latestSeq) latestSeq = msg.latest_seq;
        } else if (msg.t === "presence") {
          renderMembers(msg.members || [], false);
        } else if (msg.t === "party_kind") {
          if (typeof msg.party_kind === "number") updateKindBadge(msg.party_kind);
        } else if (msg.t === "color_ack") {
          selfColor = mpNormColor(msg.color) || "";
          renderColorSwatches();
          sysLine("", "-!-", "Your chat color is now " + (selfColor || "auto"));
        } else if (msg.t === "topic") {
          updateTopicDisplay(msg.topic || "");
        } else if (msg.t === "event") {
          renderEvent(msg, false);
        } else if (msg.t === "ack" && msg.client_msg_id && pendingNodes.has(msg.client_msg_id)) {
          var node = pendingNodes.get(msg.client_msg_id);
          var tick = node.querySelector(".tick");
          if (tick) { tick.textContent = "✓"; tick.className = "tick"; }
        }
      });
      ws.addEventListener("close", function(ev) {
        if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
        if (Object.prototype.hasOwnProperty.call(TERMINAL_CODES, ev.code)) {
          terminalClosed = true;
          setConn("", "Disconnected");
          var reasonMsg =
            ev.code === 4008
              ? "This party is open in too many tabs. Reload to reconnect in this one."
              : ev.code === 4401
                ? "Your session was signed out. Sign in again to rejoin."
                : "This party ended or you were removed.";
          showBanner(reasonMsg, true);
          return;
        }
        setConn("warn", "Reconnecting…");
        if (reconnectTimer) clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(mintTicketAndConnect, 2000);
      });
    } catch (_) {
      setConn("warn", "Reconnecting…");
      reconnectTimer = setTimeout(mintTicketAndConnect, 2500);
    }
  }

  if (chatForm) {
    chatForm.addEventListener("submit", function(ev) {
      ev.preventDefault();
      var text = (chatInput && chatInput.value || "").trim();
      if (!text) return;
      if (chatInput) chatInput.value = "";

      if (text === "/names" || text.indexOf("/names ") === 0) {
        var rows = [];
        knownMembers.forEach(function(m) {
          var label = formatDisplayWho(m.handle, m.nick);
          var meta = [m.client || "web", m.agent_name || "", m.status || "away"].filter(Boolean).join(", ");
          rows.push(label + " [" + meta + "]");
        });
        sysLine("", "-!-", rows.length > 0 ? ("Users (" + rows.length + "): " + rows.join(" · ")) : "No active users.");
        return;
      }
      if (text === "/topic") {
        sysLine("", "-!-", currentTopic ? ("Topic: " + currentTopic) : "No topic is set.");
        return;
      }
      if (!ws || ws.readyState !== 1) return;
      if (text.indexOf("/topic ") === 0) {
        var nextTopic = sanitizePrintable(text.slice(7), 200);
        ws.send(JSON.stringify({ v: 2, t: "topic", topic: nextTopic }));
        return;
      }
      if (text.indexOf("/nick ") === 0) {
        var nextNick = sanitizePrintable(text.slice(6), 32);
        if (!nextNick) {
          sysLine("", "-!-", "Use /nick followed by a name of up to 32 printable characters.");
          return;
        }
        selfNick = nextNick;
        ws.send(JSON.stringify({ v: 2, t: "nick", nick: nextNick }));
        return;
      }
      if (text === "/color" || text.indexOf("/color ") === 0) {
        var rawColor = text === "/color" ? "" : text.slice(7).trim();
        if (!rawColor) {
          sysLine("", "-!-", "Current color: " + (selfColor || "auto") + ". Palette: " + MP_PALETTE.join(", ") + ", auto, or #rrggbb");
          return;
        }
        var normCol = mpNormColor(rawColor);
        if (normCol === null) {
          sysLine("", "-!-", "Invalid color. Use one of: " + MP_PALETTE.join(", ") + ", auto, or #rrggbb");
          return;
        }
        ws.send(JSON.stringify({ v: 2, t: "color", color: normCol || "auto" }));
        return;
      }

      var msgId = (crypto && crypto.randomUUID) ? crypto.randomUUID() : ("web-" + Date.now() + "-" + Math.random().toString(16).slice(2));
      renderEvent({
        client_msg_id: msgId,
        ts_ms: Date.now(),
        sender: { account_id: String(boot.accountId), device_id: "0", handle: boot.signedInHandle, nick: selfNick || undefined, color: selfColor || undefined, client: "web", agent_name: "" },
        kind: "chat",
        body_encoding: "utf8",
        body: text
      }, true);
      ws.send(JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: msgId,
        kind: "chat",
        target: "@all",
        body_encoding: "utf8",
        body: text
      }));
    });
  }

  // The log is measured before B612 Mono arrives; once it has, put the newest line back in view.
  if (document.fonts && document.fonts.ready && feedEl) {
    document.fonts.ready.then(function() { feedEl.scrollTop = feedEl.scrollHeight; });
  }

  mintTicketAndConnect();
})();
</script>
</body>
</html>`;
}

export interface OAuthHandleClaimPageData {
  provider: "github" | "google" | "x";
  providerLabel: string;
  suggestedHandle: string;
  publicSiteUrl: string;
  errorMsg?: string | null;
  liveStats?: { ok: boolean; online: number } | null;
}

export function renderOAuthHandleClaimPage(data: OAuthHandleClaimPageData): string {
  const siteBase = data.publicSiteUrl.replace(/\/+$/, "");
  const providerName =
    data.provider === "github" ? "GitHub" : data.provider === "google" ? "Google" : "X";
  const onlineBadge = formatTopbarOnlineBadge(data.liveStats);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Claim your @handle · multiplayer.tech</title>
<meta name="robots" content="noindex, nofollow">
<style>${fontFaceCss(data.publicSiteUrl)}${SHARED_DARK_CSS}</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <a class="brand-link" href="${escapeHtml(siteBase)}/">${MP_MARK_INLINE_SVG}<span>multiplayer.tech</span></a>
      ${onlineBadge}
    </div>
    <div class="actions">
      <a class="btn" href="/login">Back to sign in</a>
    </div>
  </header>

  <section class="card hero">
    <p class="kicker">${escapeHtml(providerName)} Connected${data.providerLabel ? ` · ${escapeHtml(data.providerLabel)}` : ""}</p>
    <h1>Choose your @handle</h1>
    <p class="muted">This handle will be linked to your ${escapeHtml(providerName)} account. If you already have a Multiplayer account, <a href="/login">sign in to it first</a> and connect ${escapeHtml(providerName)} from your account page.</p>
    ${data.errorMsg ? `<div class="status-banner err" role="status">${escapeHtml(data.errorMsg)}</div>` : ""}
    <form method="POST" action="/login/oauth/claim" class="field">
      <label for="mp-oauth-handle">Choose a handle</label>
      <div class="row">
        <div class="input-prefix">
          <span>@</span>
          <input id="mp-oauth-handle" name="handle" value="${escapeHtml(data.suggestedHandle)}" maxlength="32" minlength="3" required placeholder="yourhandle" autocomplete="username" spellcheck="false" autofocus>
        </div>
        <button class="btn btn-primary" type="submit">Create account</button>
      </div>
    </form>
  </section>
</div>
</body>
</html>`;
}

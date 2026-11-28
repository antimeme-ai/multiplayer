"use strict";
/**
 * Isolated E2EE Room UI Controller (`room.multiplayer.tech`).
 *
 * Security invariants (Spec v3.1 §8 + Fable JSMNTL review fixes):
 * - Zero inline scripts, zero inline import maps, strictly `textContent`-only DOM rendering.
 * - Named Trusted Types policy `mp-room-worker` returns ONLY the exact compile-time constant
 *   `EXPECTED_WORKER_URL` (`/assets/room-worker.<hash>.js`).
 * - Uses `SharedWorker` on desktop and dedicated `Worker` fallback on mobile (all IndexedDB
 *   serialization via `navigator.locks` lives inside the worker around full RMW cycles).
 * - Exchanges 60s single-use `#handoff=<token>` via Ed25519 device PoP at `POST /auth/handoff/exchange`
 *   so `room.multiplayer.tech` sets the HttpOnly `__Host-room_session` cookie BEFORE any `/api/v1/*`
 *   or `/ws/v2/*` calls, and immediately scrubs the URL hash via `history.replaceState`.
 * - Bootstraps device state idempotently (`init_device`) without overwriting persisted snapshots.
 * - Dedicated sticky `#mp-security-alert` element for hard security alerts (`CLONE_SUSPECTED`,
 *   `CUSTODY_SPOOF_ALERT`, `DEVICE_LIST_EQUIVOCATION_ALERT`) that cannot be cleared or overwritten
 *   by connection notices or server error messages.
 * - Maps all error codes to fixed static client strings (never injects raw server text into DOM)
 *   and filters all incoming worker events strictly by `partyId`.
 * - Classic IRC commands (`/me`, `/nick`, `/topic`, `/names`) travel strictly inside encrypted
 *   `e2ee_app` JSON envelopes (`mp_irc: 1`) so the server never sees clear nick/topic/action text.
 */

const EXPECTED_WORKER_URL = "__MP_WORKER_URL__";
const HANDOFF_POP_DOMAIN = "mp-room-handoff-pop-v1:";
const HANDOFF_KEY_DB = "mp2-e2ee-handoff-keys-v1";
const HANDOFF_KEY_STORE = "keys";

const TRUST_TIER_LABELS = {
  0: "Tier 0 — Unverified / Post-Wipe / Pending Root Re-Verification",
  1: "Tier 1 — Cloud-Assisted or Browser Present",
  2: "Tier 2 — Self-Custody Native (Peers Unverified)",
  3: "Tier 3 — Self-Custody Native (All Peers Verified)",
};

const CLIENT_CLASS_LABELS = {
  1: "Blackbird",
  2: "mp-outpost",
  3: "Browser",
};

const SECURITY_ALERT_MESSAGES = {
  CLONE_SUSPECTED: "Security Alert: A device key may have been copied. Sending is paused.",
  CUSTODY_SPOOF_ALERT: "Security Alert: The key custody claim conflicts with the saved root key. Sending is paused.",
  DEVICE_LIST_EQUIVOCATION_ALERT: "Security Alert: This account published conflicting device lists. Sending is paused.",
  EQUIVOCATION: "Security Alert: The room received conflicting security records. Sending is paused.",
};

const STATIC_STATUS_MESSAGES = {
  storage_durability_unsupported: "This browser cannot reliably save encryption state. Sending is disabled.",
  epoch_frame_hard_cap_reached_900: "This room reached its message limit for the current keys. Rotating keys before sending…",
  cloned_device_key_suspected: "A device key may have been copied. Sending is paused.",
  inviter_unconfirmed_tier0_send_blocked: "Tier 0. Sending is paused until your inviter sends a message or updates the room keys.",
  device_not_initialized: "Your device is getting ready. Try again in a moment.",
  room_not_joined: "Join this encrypted room before sending messages.",
  invalid_wasm_sri_constant: "The browser cannot check the encryption software’s integrity. It has stopped loading.",
  wasm_sri_digest_mismatch: "The encryption software failed its integrity check. It has stopped loading.",
  pcs_update_deferred: "Key rotation was delayed. Your device will retry.",
  rekey_deferred: "The room key update was delayed. Your device will retry.",
  decrypt_failed: "Could not decrypt an incoming message.",
  commit_apply_failed: "Your device could not apply the latest room keys. Reopen the room from your account.",
  catchup_failed: "Key updates were interrupted. Your device will retry when it reconnects.",
  ws_frame_error: "The room ignored a message it could not read.",
  room_ws_error: "Room relay reported an error.",
  worker_error: "Encrypted room worker reported an error.",
  send_failed: "Your device could not encrypt or save the message.",
  handoff_failed: "Could not open the room with this session. Reopen it from multiplayer.tech/account/.",
};

function mapStaticCode(code, fallback) {
  if (typeof code === "string" && Object.prototype.hasOwnProperty.call(STATIC_STATUS_MESSAGES, code)) {
    return STATIC_STATUS_MESSAGES[code];
  }
  return fallback;
}

function bytesToB64u(u8) {
  let bin = "";
  for (let i = 0; i < u8.byteLength; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function sanitizePrintable(raw, maxLen) {
  let out = "";
  const str = String(raw || "");
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0x20 && c !== 0x7f) out += str[i];
  }
  return out.trim().slice(0, maxLen);
}

function formatHHMM(tsMs) {
  const d = new Date(tsMs || Date.now());
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

// The palette every client shares. A participant's colour is one of these names or `#rrggbb`.
const NICK_PALETTE = [
  "amber",
  "mint",
  "cyan",
  "violet",
  "gold",
  "rose",
  "teal",
  "lime",
  "coral",
  "sky",
  "indigo",
  "peach",
];
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

function normalizeColor(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (!s || s === "auto" || s === "default" || s === "reset") return "";
  if (NICK_PALETTE.includes(s)) return s;
  if (HEX_COLOR_RE.test(s)) return s;
  return null;
}

function fnv1aHash(seed) {
  const s = String(seed || "0");
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

// Gives a node its participant colour. A palette name selects `.pc-0` … `.pc-11` in the
// stylesheet; a hex value sets the same custom property through the CSSOM (no style attribute
// is written, so the page's style-src policy is untouched).
function applyParticipantColor(node, colorVal) {
  if (!node || !colorVal) return;
  const idx = NICK_PALETTE.indexOf(colorVal);
  if (idx !== -1) node.classList.add(`pc-${idx}`);
  else if (HEX_COLOR_RE.test(colorVal)) node.style.setProperty("--pc", colorVal);
}

// A bot that posts "[name] text" through somebody's device is shown under that name.
function extractInlineBotNick(bodyStr, existingNick) {
  if (typeof bodyStr !== "string") return { nick: existingNick || "", body: "" };
  const m = bodyStr.match(/^\[([A-Za-z0-9._@-]{1,32})\]\s+([\s\S]*)$/);
  if (!m) return { nick: existingNick || "", body: bodyStr };
  const tag = m[1];
  const rest = m[2];
  if (tag === "*") return { nick: existingNick || "", body: bodyStr };
  if (existingNick) {
    if (tag.toLowerCase() === existingNick.toLowerCase()) {
      return { nick: existingNick, body: rest };
    }
    return { nick: existingNick, body: bodyStr };
  }
  return { nick: tag, body: rest };
}

// A nick may lead a log line only if it cannot be read as a handle or as one of the log's own
// markers: it has to start with a letter or a digit. Otherwise the handle leads.
function isPlainDisplayName(name) {
  return typeof name === "string" && /^[A-Za-z0-9][A-Za-z0-9 _.+-]{0,63}$/.test(name);
}

// A name in running text (a join, a part, an action, /names). A plain nick comes first with the
// handle after it; any other nick follows the handle and is labelled.
function displayWho(handleLabel, nick) {
  if (!nick) return handleLabel;
  return isPlainDisplayName(nick) ? `${nick} (${handleLabel})` : `${handleLabel} (aka ${nick})`;
}

// One colour key per participant, the same in the roster and in the log. This room's browsers
// are devices too (their roster rows carry a device id), so nothing here asks "is it web".
function colorKey(accountId, deviceId) {
  return `${accountId}:${deviceId}`;
}

// The party window's log is built from these: nodes and `textContent` only, never markup.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/** A log line: time, who (or an IRC marker), then the message with its small print at the right. */
function buildLine({ kind = "", tsMs, who, whoTitle = "", color = "" }) {
  const row = el("div", `ln${kind ? ` ${kind}` : ""}`);
  applyParticipantColor(row, color);
  row.appendChild(el("span", "ln-t", formatHHMM(tsMs)));
  const whoEl = el("span", "ln-who", who);
  if (whoTitle) whoEl.title = whoTitle;
  row.appendChild(whoEl);
  const msg = el("div", "ln-msg");
  const main = el("div", "ln-main");
  const meta = el("span", "ln-meta");
  msg.appendChild(main);
  msg.appendChild(meta);
  row.appendChild(msg);
  return { row, main, meta };
}

function appendToPane(pane, row, force) {
  const stick = force || pane.scrollHeight - pane.scrollTop - pane.clientHeight < 96;
  pane.appendChild(row);
  if (stick) pane.scrollTop = pane.scrollHeight;
}

const TOPIC_EMPTY_TEXT = "No topic. Set one with /topic <text>";

function showTopic(topicValueEl, topic) {
  if (!topicValueEl) return;
  topicValueEl.textContent = topic || TOPIC_EMPTY_TEXT;
  topicValueEl.classList.toggle("is-empty", !topic);
}

function parseRoomHash(rawHash) {
  const trimmed = String(rawHash || "").replace(/^#/, "").trim();
  if (!trimmed) return { handoffToken: "", inviteFragment: "" };
  if (trimmed.includes("handoff=")) {
    const params = new URLSearchParams(trimmed);
    return {
      handoffToken: (params.get("handoff") || "").trim(),
      inviteFragment: (params.get("inv") || "").trim(),
    };
  }
  return { handoffToken: "", inviteFragment: trimmed };
}

function openHandoffKeyDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(HANDOFF_KEY_DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(HANDOFF_KEY_STORE)) {
        db.createObjectStore(HANDOFF_KEY_STORE, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("handoff_idb_open_failed"));
  });
}

async function loadOrCreateHandoffDeviceKeypair() {
  try {
    const db = await openHandoffKeyDb();
    const existing = await new Promise((resolve, reject) => {
      const tx = db.transaction([HANDOFF_KEY_STORE], "readonly");
      const req = tx.objectStore(HANDOFF_KEY_STORE).get("primary");
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
    if (existing && existing.privateKey && typeof existing.rawPubB64u === "string" && existing.rawPubB64u.length > 0) {
      return { privateKey: existing.privateKey, rawPubB64u: existing.rawPubB64u };
    }
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const rawPubB64u = bytesToB64u(rawPub);
    await new Promise((resolve, reject) => {
      const tx = db.transaction([HANDOFF_KEY_STORE], "readwrite");
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.objectStore(HANDOFF_KEY_STORE).put({
        id: "primary",
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        rawPubB64u,
      });
    });
    return { privateKey: kp.privateKey, rawPubB64u };
  } catch {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    return { privateKey: kp.privateKey, rawPubB64u: bytesToB64u(rawPub) };
  }
}

async function exchangeRoomHandoffToken(handoffToken) {
  const { privateKey, rawPubB64u } = await loadOrCreateHandoffDeviceKeypair();
  const popMsg = new TextEncoder().encode(
    `${HANDOFF_POP_DOMAIN}${handoffToken}|${window.location.origin}|${rawPubB64u}`,
  );
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, popMsg);
  const popSigB64u = bytesToB64u(new Uint8Array(sigBuf));

  const resp = await fetch("/auth/handoff/exchange", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      handoff_token: handoffToken,
      device_pubkey_b64u: rawPubB64u,
      pop_sig_b64u: popSigB64u,
    }),
  });
  if (!resp.ok) {
    throw new Error("handoff_failed");
  }
  return resp.json().catch(() => ({ ok: true }));
}

function createRoomWorkerPolicy() {
  if (typeof window.trustedTypes !== "undefined" && typeof window.trustedTypes.createPolicy === "function") {
    return window.trustedTypes.createPolicy("mp-room-worker", {
      createScriptURL(url) {
        if (url !== EXPECTED_WORKER_URL) {
          throw new TypeError("Disallowed worker script URL");
        }
        return EXPECTED_WORKER_URL;
      },
    });
  }
  return {
    createScriptURL(url) {
      if (url !== EXPECTED_WORKER_URL) {
        throw new TypeError("Disallowed worker script URL");
      }
      return EXPECTED_WORKER_URL;
    },
  };
}

function openRoomWorkerChannel() {
  const policy = createRoomWorkerPolicy();
  const trustedUrl = policy.createScriptURL(EXPECTED_WORKER_URL);

  if (typeof window.SharedWorker === "function") {
    const sw = new SharedWorker(trustedUrl, { name: "mp-room-e2ee" });
    sw.port.start();
    return {
      mode: "shared_worker",
      post(msg) {
        sw.port.postMessage(msg);
      },
      onMessage(fn) {
        sw.port.onmessage = (ev) => fn(ev.data);
      },
    };
  }

  // Mobile fallback: dedicated Worker (Web Locks serialization happens inside room-worker.js!).
  const worker = new Worker(trustedUrl);
  return {
    mode: "dedicated_worker",
    post(msg) {
      worker.postMessage(msg);
    },
    onMessage(fn) {
      worker.onmessage = (ev) => fn(ev.data);
    },
  };
}

function setBanner(el, level, text) {
  if (!el) return;
  el.setAttribute("data-level", level);
  el.textContent = text;
  el.classList.remove("hidden");
}

function setStickySecurityAlert(alertCode) {
  const alertEl = document.getElementById("mp-security-alert");
  const sendBtn = document.getElementById("mp-send-btn");
  if (sendBtn) sendBtn.disabled = true;
  if (!alertEl) return;
  const text =
    (typeof alertCode === "string" &&
      Object.prototype.hasOwnProperty.call(SECURITY_ALERT_MESSAGES, alertCode) &&
      SECURITY_ALERT_MESSAGES[alertCode]) ||
    "Security Alert: The room failed an integrity check. Sending is paused.";
  alertEl.setAttribute("data-level", "danger");
  alertEl.setAttribute("data-sticky", "1");
  alertEl.textContent = text;
  alertEl.classList.remove("hidden");
}

function updateTrustUi(status) {
  const tierBadge = document.getElementById("mp-trust-tier");
  const agentBadge = document.getElementById("mp-agent-badge");
  const epochBadge = document.getElementById("mp-epoch-badge");
  const authCodeEl = document.getElementById("mp-epoch-auth-code");
  const sendBtn = document.getElementById("mp-send-btn");
  const banner = document.getElementById("mp-room-banner");
  const alertEl = document.getElementById("mp-security-alert");
  const hasStickyAlert = Boolean(alertEl && alertEl.getAttribute("data-sticky") === "1");

  const tier = Number.isInteger(status.trustTier) ? status.trustTier : 0;
  if (tierBadge) {
    tierBadge.className = `badge badge-tier-${tier}`;
    tierBadge.textContent = TRUST_TIER_LABELS[tier] || TRUST_TIER_LABELS[0];
  }
  if (agentBadge) {
    if (status.hasAgent) {
      agentBadge.textContent = "Declared AI Agent Present (Model Provider Sees Decrypted Text)";
      agentBadge.classList.remove("hidden");
    } else {
      agentBadge.textContent = "";
      agentBadge.classList.add("hidden");
    }
  }
  if (epochBadge) {
    epochBadge.textContent = `Epoch ${status.epoch} · ${status.occupiedLeafCount} devices`;
  }
  if (authCodeEl) {
    authCodeEl.textContent = status.epochAuthenticatorB32 || "----";
  }

  if (status.clonedSuspected) {
    setStickySecurityAlert("CLONE_SUSPECTED");
  } else if (hasStickyAlert) {
    if (sendBtn) sendBtn.disabled = true;
  } else if (status.inviterUnconfirmed) {
    if (sendBtn) sendBtn.disabled = true;
    setBanner(
      banner,
      "warn",
      "Tier 0. Sending is paused until your inviter sends a message or updates the room keys.",
    );
  } else if (status.hasPendingRemovals) {
    if (sendBtn) sendBtn.disabled = true;
    setBanner(banner, "warn", "Sending is paused while the room changes keys to remove an expired or revoked device.");
  } else {
    if (sendBtn) sendBtn.disabled = false;
  }
}

/** A join, a part or a notice. `mark` is the IRC marker shown where a sender's name would be. */
function appendSystemLine(kindClass, mark, text, tsMs) {
  const pane = document.getElementById("mp-messages-pane");
  if (!pane) return;
  // An action is somebody speaking, so it keeps the message colour; everything else is quiet.
  const kind = kindClass === "ln-act" ? "ln-act" : `ln-sys${kindClass ? ` ${kindClass}` : ""}`;
  const line = buildLine({ kind, tsMs, who: mark });
  line.main.appendChild(el("div", "ln-body", text));
  appendToPane(pane, line.row, false);
}

function boot() {
  const root = document.getElementById("mp-room-root");
  if (!root) return;

  const mode = root.getAttribute("data-mode") || "room";
  const partyId = Number(root.getAttribute("data-party-id") || "0");
  if (!Number.isSafeInteger(partyId) || partyId <= 0) return;

  const banner = document.getElementById("mp-room-banner");
  const joinBtn = document.getElementById("mp-accept-invite-btn");
  const topicValueEl = document.getElementById("mp-topic-value");
  const rosterListEl = document.getElementById("mp-roster-list");
  const rosterCountEl = document.getElementById("mp-roster-count");
  if (joinBtn) joinBtn.disabled = true;

  // Capture `#handoff=` and `#inv=` / invite fragment strictly client-side and IMMEDIATELY scrub URL hash!
  let handoffToken = "";
  let capturedFragment = "";
  if (window.location.hash && window.location.hash.length > 1) {
    const parsedHash = parseRoomHash(window.location.hash);
    handoffToken = parsedHash.handoffToken;
    capturedFragment = parsedHash.inviteFragment;
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch {
      // ignore
    }
  }

  let handoffDone = !handoffToken;
  let handoffFailed = false;
  let deviceReady = false;
  let workerAttached = false;
  let currentTopic = "";
  let selfNick = "";
  let selfColor = "";
  const nicksByDevice = new Map();
  const colorsByKey = new Map();
  const handleByAccount = new Map();
  let knownMembers = new Map();

  // A colour somebody chose wins. Otherwise each participant takes the first palette colour,
  // starting from a hash of its key, that nobody here holds yet.
  function resolveParticipantColor(key, explicitColor) {
    const norm = explicitColor ? normalizeColor(explicitColor) : "";
    if (norm) {
      colorsByKey.set(key, norm);
      return norm;
    }
    if (colorsByKey.has(key)) {
      return colorsByKey.get(key);
    }
    const used = new Set(colorsByKey.values());
    const start = fnv1aHash(key) % NICK_PALETTE.length;
    let chosen = NICK_PALETTE[start];
    for (let off = 0; off < NICK_PALETTE.length; off++) {
      const cand = NICK_PALETTE[(start + off) % NICK_PALETTE.length];
      if (!used.has(cand)) {
        chosen = cand;
        break;
      }
    }
    colorsByKey.set(key, chosen);
    return chosen;
  }

  // Records a colour carried by an encrypted `nick` or `color` payload. False if it is not one.
  function noteChosenColor(key, rawColor) {
    const norm = normalizeColor(rawColor);
    if (norm === null) return false;
    if (norm) colorsByKey.set(key, norm);
    else {
      colorsByKey.delete(key);
      resolveParticipantColor(key);
    }
    return true;
  }

  function memberKey(m) {
    if (m.device_id && m.device_id !== "0" && m.client !== "web") {
      return `d:${m.device_id}`;
    }
    return `w:${m.account_id || m.handle}`;
  }

  function formatMemberIdentity(accountId, deviceId) {
    const devKey = `${accountId}:${deviceId}`;
    const nick = nicksByDevice.get(devKey) || "";
    const handle = handleByAccount.get(String(accountId)) || "";
    const base = handle ? `@${handle}` : `acct#${accountId}`;
    const devSuffix = deviceId ? ` · dev#${deviceId}` : "";
    return displayWho(`${base}${devSuffix}`, nick);
  }

  function renderRoster() {
    if (!rosterListEl) return;
    rosterListEl.textContent = "";
    let liveCount = 0;
    for (const m of knownMembers.values()) {
      const isLive = m.status === "live";
      if (isLive) liveCount += 1;
      const li = el("li", isLive ? "" : "is-away");
      applyParticipantColor(
        li,
        resolveParticipantColor(colorKey(m.account_id || 0, m.device_id || 0)),
      );
      const devKey = `${m.account_id || 0}:${m.device_id || 0}`;
      const nick = nicksByDevice.get(devKey) || "";
      const label = displayWho(`@${m.handle || "member"}`, nick);
      li.appendChild(el("span", `sq${isLive ? "" : " sq-open"}`));
      li.appendChild(el("span", "who-name", label));
      li.appendChild(
        el(
          "span",
          "who-role",
          `${m.client || "web"}${m.device_id && m.device_id !== "0" ? ` · dev#${m.device_id}` : ""} · ${m.status || "away"}`,
        ),
      );
      rosterListEl.appendChild(li);
    }
    if (rosterCountEl) rosterCountEl.textContent = liveCount > 0 ? String(liveCount) : "";
  }

  function handlePresenceUpdate(members, isInitial) {
    const nextMap = new Map();
    for (const m of members || []) {
      if (!m) continue;
      if (m.account_id && m.handle) handleByAccount.set(String(m.account_id), String(m.handle));
      nextMap.set(memberKey(m), m);
    }
    if (!isInitial) {
      for (const [k, m] of nextMap.entries()) {
        const prev = knownMembers.get(k);
        if ((!prev || prev.status !== "live") && m.status === "live") {
          const devKey = `${m.account_id || 0}:${m.device_id || 0}`;
          const nick = nicksByDevice.get(devKey);
          const who = displayWho(`@${m.handle}`, nick);
          appendSystemLine("ln-join", "-->", `${who} has joined from ${m.client || "web"}`, Date.now());
        }
      }
      for (const [k, prev] of knownMembers.entries()) {
        const cur = nextMap.get(k);
        if (prev.status === "live" && (!cur || cur.status !== "live")) {
          const devKey = `${prev.account_id || 0}:${prev.device_id || 0}`;
          const nick = nicksByDevice.get(devKey);
          const who = displayWho(`@${prev.handle}`, nick);
          appendSystemLine("ln-part", "<--", `${who} has left`, Date.now());
        }
      }
    }
    knownMembers = nextMap;
    renderRoster();
  }

  function appendDecryptedMessage(msg) {
    const pane = document.getElementById("mp-messages-pane");
    if (!pane) return;

    const rawText = String(msg.text || "");
    const devKey = `${msg.authAccountId}:${msg.authDeviceId}`;
    const cKey = colorKey(msg.authAccountId, msg.authDeviceId);
    const senderLabel = formatMemberIdentity(msg.authAccountId, msg.authDeviceId);

    function appendAction(actionText) {
      const line = buildLine({
        kind: "ln-act",
        tsMs: Date.now(),
        who: "*",
        color: resolveParticipantColor(cKey),
      });
      line.main.appendChild(el("div", "ln-body", `${senderLabel} ${actionText}`));
      appendToPane(pane, line.row, false);
    }

    // Handle encrypted E2EE IRC control payloads (`{"mp_irc":1,...}`) — never seen by server!
    if (rawText.startsWith('{"mp_irc":1,')) {
      try {
        const irc = JSON.parse(rawText);
        if (irc && irc.mp_irc === 1) {
          if (irc.t === "nick" && typeof irc.nick === "string") {
            const cleanNick = sanitizePrintable(irc.nick, 32);
            if (cleanNick) {
              nicksByDevice.set(devKey, cleanNick);
              if (typeof irc.color === "string") noteChosenColor(cKey, irc.color);
              renderRoster();
              const handle = handleByAccount.get(String(msg.authAccountId));
              const who = handle ? `@${handle}` : `acct#${msg.authAccountId}`;
              appendSystemLine("", "-!-", `${who} is now known as ${cleanNick}`, Date.now());
              return;
            }
          }
          if (irc.t === "color" && typeof irc.color === "string") {
            if (noteChosenColor(cKey, irc.color)) {
              renderRoster();
              return;
            }
          }
          if (irc.t === "topic" && typeof irc.topic === "string") {
            const cleanTopic = sanitizePrintable(irc.topic, 200);
            currentTopic = cleanTopic;
            showTopic(topicValueEl, cleanTopic);
            appendSystemLine(
              "",
              "-!-",
              cleanTopic
                ? `${senderLabel} changed topic to: ${cleanTopic}`
                : `${senderLabel} cleared the room topic`,
              Date.now(),
            );
            return;
          }
          if (irc.t === "me" && typeof irc.text === "string") {
            const actionText = sanitizePrintable(irc.text, 4000);
            if (actionText) {
              appendAction(actionText);
              return;
            }
          }
        }
      } catch {
        // Fall through to plain rendering
      }
    }

    // Native client `/me <action>` interoperability
    if (rawText.startsWith("/me ") && rawText.length > 4) {
      appendAction(rawText.slice(4));
      return;
    }

    // The gutter carries the short name: a chosen nick (or the name a bot signs with) if it is
    // a plain one, else the handle. The authenticated identity (handle and device) leads the
    // small print under the message, so a nick can never stand in for it; hovering the name
    // shows the full label.
    const knownNick = nicksByDevice.get(devKey) || "";
    const extracted =
      msg.msgClass === 2 ? { nick: knownNick, body: rawText } : extractInlineBotNick(rawText, knownNick);
    const nick = extracted.nick;
    const displayBody = extracted.body;
    const handle = handleByAccount.get(String(msg.authAccountId)) || "";
    const account = handle ? `@${handle}` : `acct#${msg.authAccountId}`;
    const leadNick = isPlainDisplayName(nick) ? nick : "";
    const line = buildLine({
      kind: msg.msgClass === 2 ? "ln-card" : "",
      tsMs: Date.now(),
      who: leadNick || account,
      whoTitle: senderLabel,
      color: resolveParticipantColor(cKey),
    });

    const devLabel = msg.authDeviceId ? `dev#${msg.authDeviceId}` : "";
    const idLabel = [leadNick ? account : "", nick && !leadNick ? `aka ${nick}` : "", devLabel]
      .filter(Boolean)
      .join(" · ");
    if (idLabel) line.meta.appendChild(el("span", "ln-id", idLabel));
    if (msg.senderAgentCapable || msg.msgClass === 2) {
      line.meta.appendChild(
        el("span", "ln-tag-agent", msg.msgClass === 2 ? "Agent Card" : "Declared AI Agent"),
      );
    }
    const ccLabel = CLIENT_CLASS_LABELS[msg.senderClientClass] || "Client";
    const custodyLabel = msg.senderCustodyMode === 1 ? "self-custody" : "cloud-assisted";
    line.meta.appendChild(el("span", "", `${ccLabel} (${custodyLabel})`));
    line.meta.appendChild(el("span", "", `e${msg.epoch}#${msg.deviceEpochSeq}`));

    const body = el("div", "ln-body", displayBody);
    if (msg.msgClass === 2) {
      const post = el("div", "card-post");
      post.appendChild(body);
      line.main.appendChild(post);
    } else {
      line.main.appendChild(body);
    }
    appendToPane(pane, line.row, false);
  }

  // The log is measured before B612 Mono arrives; once it has, put the newest line back in view.
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => {
      const pane = document.getElementById("mp-messages-pane");
      if (pane) pane.scrollTop = pane.scrollHeight;
    });
  }

  const workerChannel = openRoomWorkerChannel();

  // Your own colour travels inside an encrypted payload, like a nick: the server never sees it.
  const colorSwatchesEl = document.getElementById("mp-color-swatches");
  const selfColorLabelEl = document.getElementById("mp-self-color-label");

  function chooseColor(normCol) {
    selfColor = normCol;
    workerChannel.post({
      type: "send_chat",
      partyId,
      text: JSON.stringify({ mp_irc: 1, t: "color", color: normCol || "auto" }),
    });
    renderColorSwatches();
    appendSystemLine("", "-!-", `Your chat color is now ${normCol || "auto"}`, Date.now());
  }

  // Twelve squares and "auto": the same choice /color makes. Like the composer, they do
  // nothing while sending is blocked.
  function renderColorSwatches() {
    if (!colorSwatchesEl) return;
    colorSwatchesEl.textContent = "";
    const pick = (value) => () => {
      const sendBtn = document.getElementById("mp-send-btn");
      if (sendBtn && sendBtn.disabled) return;
      chooseColor(value);
    };
    for (const name of NICK_PALETTE) {
      const b = el("button", `pw-swatch${selfColor === name ? " is-on" : ""}`);
      b.type = "button";
      b.title = name;
      b.setAttribute("aria-label", `Set your color to ${name}`);
      b.setAttribute("aria-pressed", selfColor === name ? "true" : "false");
      applyParticipantColor(b, name);
      b.addEventListener("click", pick(name));
      colorSwatchesEl.appendChild(b);
    }
    const autoBtn = el("button", `pw-link${selfColor ? "" : " is-on"}`, "auto");
    autoBtn.type = "button";
    autoBtn.title = "Take a color nobody else in the room has";
    autoBtn.setAttribute("aria-pressed", selfColor ? "false" : "true");
    autoBtn.addEventListener("click", pick(""));
    colorSwatchesEl.appendChild(autoBtn);
    if (selfColorLabelEl) selfColorLabelEl.textContent = selfColor || "auto";
  }
  renderColorSwatches();

  function maybeProceedAfterReady() {
    if (!deviceReady || !handoffDone || handoffFailed) return;
    if (mode === "invite") {
      const statusEl = document.getElementById("mp-invite-status");
      if (capturedFragment) {
        if (statusEl) {
          statusEl.textContent =
            "Your browser has read the invite. Choose Verify and join to check its keys.";
        }
        if (joinBtn) joinBtn.disabled = false;
      }
    } else {
      workerChannel.post({ type: "connect", partyId });
    }
  }

  if (handoffToken) {
    setBanner(banner, "ok", "Opening your encrypted room session…");
    exchangeRoomHandoffToken(handoffToken)
      .then(() => {
        handoffDone = true;
        handoffToken = "";
        setBanner(banner, "ok", "Your encrypted room session is ready.");
        if (workerAttached) {
          workerChannel.post({ type: "init_device", partyId });
        }
        maybeProceedAfterReady();
      })
      .catch(() => {
        handoffFailed = true;
        handoffToken = "";
        setBanner(banner, "danger", mapStaticCode("handoff_failed", "Session handoff failed."));
      });
  }

  workerChannel.onMessage((msg) => {
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "worker_attached") {
      workerAttached = true;
      workerChannel.post({ type: "ping", partyId });
      if (handoffDone && !handoffFailed) {
        // Bug 6: idempotent device bootstrap on startup (never overwrites existing snapshot).
        workerChannel.post({ type: "init_device", partyId });
      }
      return;
    }

    // Bug 8: Strictly filter all room-scoped worker messages by `partyId`!
    if (msg.partyId !== partyId) return;

    switch (msg.type) {
      case "pong":
        if (mode === "invite") {
          const statusEl = document.getElementById("mp-invite-status");
          if (statusEl) {
            statusEl.textContent = capturedFragment
              ? "Checking your device. Your browser has read the invite and still needs to verify it."
              : "This link is missing its invite secret. Open the full link your host sent.";
          }
        }
        break;
      case "device_ready":
        deviceReady = true;
        maybeProceedAfterReady();
        break;
      case "presence_update":
        handlePresenceUpdate(msg.members || [], Boolean(msg.isInitial));
        break;
      case "room_status":
        if (msg.status) {
          updateTrustUi(msg.status);
        }
        break;
      case "decrypted_message":
        appendDecryptedMessage(msg);
        break;
      case "ws_state":
        setBanner(
          banner,
          msg.state === "connected" ? "ok" : "warn",
          msg.state === "connected"
            ? "Connected to the encrypted room."
            : "Disconnected from the room. Reconnecting…",
        );
        break;
      case "security_alert":
        setStickySecurityAlert(msg.code);
        break;
      case "notice":
        setBanner(
          banner,
          msg.level === "danger" ? "danger" : "warn",
          mapStaticCode(msg.code, "Encrypted room status notice."),
        );
        break;
      case "send_error":
      case "error":
        setBanner(
          banner,
          "danger",
          mapStaticCode(msg.code, "Encrypted room operation failed."),
        );
        break;
      case "join_submitted":
        setBanner(banner, "ok", "Join request sent. Waiting for a room member to admit this device…");
        workerChannel.post({ type: "connect", partyId });
        break;
      default:
        break;
    }
  });

  if (mode === "invite") {
    if (joinBtn) {
      joinBtn.addEventListener("click", () => {
        if (!capturedFragment || !deviceReady || !handoffDone || handoffFailed) return;
        joinBtn.disabled = true;
        setBanner(banner, "ok", "Checking the invite keys on this device…");
        workerChannel.post({
          type: "prepare_join",
          partyId,
          fragmentB64u: capturedFragment,
        });
        capturedFragment = "";
      });
    }
  } else {
    const form = document.getElementById("mp-composer-form");
    const input = document.getElementById("mp-composer-input");
    if (form && input) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const text = input.value.trim();
        if (!text) return;
        input.value = "";

        if (text === "/names" || text.startsWith("/names ")) {
          const list = Array.from(knownMembers.values()).map((m) => {
            const devKey = `${m.account_id || 0}:${m.device_id || 0}`;
            const nick = nicksByDevice.get(devKey);
            const who = displayWho(`@${m.handle}`, nick);
            return `${who} [${m.client || "web"}, ${m.status || "away"}]`;
          });
          appendSystemLine(
            "",
            "-!-",
            list.length > 0 ? `Users (${list.length}): ${list.join(", ")}` : "No active users yet.",
            Date.now(),
          );
          return;
        }
        if (text === "/topic") {
          appendSystemLine("", "-!-", currentTopic ? `Topic: ${currentTopic}` : "No topic is set.", Date.now());
          return;
        }
        if (text.startsWith("/topic ")) {
          const nextTopic = sanitizePrintable(text.slice(7), 200);
          currentTopic = nextTopic;
          showTopic(topicValueEl, nextTopic);
          workerChannel.post({
            type: "send_chat",
            partyId,
            text: JSON.stringify({ mp_irc: 1, t: "topic", topic: nextTopic }),
          });
          appendSystemLine(
            "",
            "-!-",
            nextTopic ? `You changed topic to: ${nextTopic}` : "You cleared the room topic",
            Date.now(),
          );
          return;
        }
        if (text.startsWith("/nick ")) {
          const nextNick = sanitizePrintable(text.slice(6), 32);
          if (!nextNick) {
            appendSystemLine("", "-!-", "Use /nick followed by a name of up to 32 printable characters.", Date.now());
            return;
          }
          selfNick = nextNick;
          workerChannel.post({
            type: "send_chat",
            partyId,
            text: JSON.stringify({ mp_irc: 1, t: "nick", nick: nextNick, ...(selfColor ? { color: selfColor } : {}) }),
          });
          appendSystemLine("", "-!-", `You are now known as ${nextNick}`, Date.now());
          return;
        }
        if (text === "/color" || text.startsWith("/color ")) {
          const rawColor = text === "/color" ? "" : text.slice(7).trim();
          if (!rawColor) {
            appendSystemLine(
              "",
              "-!-",
              `Current color: ${selfColor || "auto"}. Palette: ${NICK_PALETTE.join(", ")}, auto, or #rrggbb`,
              Date.now(),
            );
            return;
          }
          const normCol = normalizeColor(rawColor);
          if (normCol === null) {
            appendSystemLine(
              "",
              "-!-",
              `Invalid color. Use: ${NICK_PALETTE.join(", ")}, auto, or #rrggbb`,
              Date.now(),
            );
            return;
          }
          chooseColor(normCol);
          return;
        }
        if (text.startsWith("/me ")) {
          const action = sanitizePrintable(text.slice(4), 4000);
          if (!action) return;
          workerChannel.post({
            type: "send_chat",
            partyId,
            text: JSON.stringify({ mp_irc: 1, t: "me", text: action }),
          });
          appendSystemLine("ln-act", "*", `${selfNick || "You"} ${action}`, Date.now());
          return;
        }

        workerChannel.post({ type: "send_chat", partyId, text });
      });
    }
    const pcsBtn = document.getElementById("mp-pcs-refresh-btn");
    if (pcsBtn) {
      pcsBtn.addEventListener("click", () => {
        workerChannel.post({ type: "request_pcs_update", partyId });
      });
    }
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot, { once: true });
} else {
  boot();
}

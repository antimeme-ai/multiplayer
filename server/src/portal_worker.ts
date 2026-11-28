/**
 * Isolated zero-privilege Web Account Portal Worker for `https://multiplayer.tech/account`
 * and `https://multiplayer.tech/account/*`.
 *
 * Security invariants (hardened through 5-model Gate #5 audit):
 * - ZERO D1 bindings, ZERO Durable Object bindings, ZERO secrets, ZERO page JavaScript.
 * - Talks to `multiplayer-api` exclusively over Cloudflare Service Binding (`PORTAL_RPC`
 *   named WorkerEntrypoint — never exposed on public HTTPS).
 * - RFC 8628-style device-approved ephemeral web account portal sessions: view
 *   identity/devices/parties, manage friends & blocks (synced live with connected
 *   clients via AccountDO), and sign out web sessions. The browser NEVER holds root
 *   Ed25519 keys, device keys, or passwords, and CANNOT perform root-key operations.
 * - Strict CSP (`default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self';
 *   form-action 'self'; frame-ancestors 'none'; base-uri 'none'`), HSTS, COOP, CORP,
 *   Permissions-Policy, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Vary: Cookie`.
 * - Strict RFC 6265 ASCII-only (`[ \t]`) cookie parser with duplicate-name rejection,
 *   `__Host-` cookies (`SameSite=Strict` on login binding, `SameSite=Lax` + exact remaining
 *   `Max-Age` on session), exact `Origin` + `Sec-Fetch-Site: same-origin` + action-scoped
 *   WebCrypto `HMAC-SHA256` CSRF tokens on every state-changing POST, and full HTML escaping.
 */

import { base64UrlToBytes, bytesEqual, bytesToBase64Url, parseDecimalSafeId } from "./binary";
import { normalizeRoomCode } from "./cloud_crypto";
import type { PortalAccountSnapshot, PortalPartyDeviceView, PortalRpcClient } from "./portal_types";
import { isDevFallbackHostAllowed, mintRoomHandoffToken, ROOM_ORIGIN } from "./room_client/handoff";
import { classifyRouteFamily, emitTelemetry } from "./telemetry";
import {
  fontSrcOrigin,
  renderBrowserLoginPage,
  renderFragmentInviteGatePage,
  renderOAuthHandleClaimPage,
  renderPrivatePartyHoldingPage,
  renderSignedInPartyRoomPage,
} from "./web_party_ui";

export interface PortalEnv {
  PORTAL_RPC: PortalRpcClient;
  TELEMETRY?: AnalyticsEngineDataset;
  ALLOWED_PORTAL_HOST: string;
  API_BASE_URL: string;
  ROOM_HANDOFF_SECRET?: string;
  ALLOW_DEV_FALLBACK_HANDOFF?: string;
}

const DEV_FALLBACK_HANDOFF_SECRET = "mp-dev-only-room-handoff-secret-do-not-use-in-prod";

function resolvePortalHandoffSecret(env: PortalEnv, allowedHost: string): string {
  if (env.ROOM_HANDOFF_SECRET && env.ROOM_HANDOFF_SECRET.length >= 16) {
    return env.ROOM_HANDOFF_SECRET;
  }
  if (env.ALLOW_DEV_FALLBACK_HANDOFF === "1" && isDevFallbackHostAllowed(allowedHost)) {
    return DEV_FALLBACK_HANDOFF_SECRET;
  }
  return "";
}

function isE2eeInviteFragment(secret: string): boolean {
  const bytes = base64UrlToBytes(secret);
  if (!bytes || bytes.byteLength < 9 || bytes[0] !== 2) return false;
  // Matches `MP2MLS2\0` structured group_id prefix inside InviteFragmentV2.
  return (
    bytes[1] === 0x4d &&
    bytes[2] === 0x50 &&
    bytes[3] === 0x32 &&
    bytes[4] === 0x4d &&
    bytes[5] === 0x4c &&
    bytes[6] === 0x53 &&
    bytes[7] === 0x32 &&
    bytes[8] === 0x00
  );
}

const LOGIN_COOKIE = "__Host-mp_login";
const SESSION_COOKIE = "__Host-mp_session";
const PASSKEY_CHAL_COOKIE = "__Host-mp_pk_chal";
const SIGNUP_CHAL_COOKIE = "__Host-mp_signup_chal";
const PENDING_INVITE_COOKIE = "__Host-mp_pending_invite";
const OAUTH_STATE_COOKIE = "__Host-mp_oauth_state";
const OAUTH_CLAIM_COOKIE = "__Host-mp_oauth_claim";
const MAX_POST_BODY_BYTES = 4096;
const MAX_JSON_POST_BODY_BYTES = 16 * 1024;
const MAX_COOKIE_HEADER_BYTES = 16 * 1024;
const LOGIN_COOKIE_MAX_AGE = 300;
const enc = new TextEncoder();

const OAUTH_FORM_ACTION_ORIGINS = "https://github.com https://accounts.google.com https://x.com";

const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy": `default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self' ${OAUTH_FORM_ACTION_ORIGINS}; frame-ancestors 'none'; base-uri 'none'`,
  "strict-transport-security": "max-age=31536000",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  vary: "Cookie",
};

// Self-hosted ~2.5 KB zero-dependency WebAuthn Passkey helper for `/account/login` and `/account/`.
// Uses strictly `textContent` (zero innerHTML), same-origin `fetch`, and action-scoped CSRF headers.
const PASSKEY_CLIENT_JS = `"use strict";
(function(){
  function b64uToBuf(s){
    var pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bufToB64u(buf){
    var u8 = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }
  function setStatus(el, msg){
    if (!el) return;
    el.textContent = msg;
    el.hidden = !msg;
  }

  var loginBtn = document.getElementById("mp-passkey-login-btn");
  var loginStatus = document.getElementById("mp-passkey-login-status");
  if (loginBtn) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      loginBtn.disabled = true;
      setStatus(loginStatus, "This browser does not support Passkeys. Use device-approved sign-in below.");
    } else {
      loginBtn.addEventListener("click", async function(){
        loginBtn.disabled = true;
        setStatus(loginStatus, "Waiting for your passkey…");
        try {
          var optResp = await fetch("/account/passkey/login/options", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: "{}"
          });
          var opts = await optResp.json();
          if (!optResp.ok || !opts.ok) {
            setStatus(loginStatus, opts.error || "Could not start passkey sign-in.");
            loginBtn.disabled = false;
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
            setStatus(loginStatus, "Sign-in cancelled.");
            loginBtn.disabled = false;
            return;
          }
          var vResp = await fetch("/account/passkey/login/verify", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              credential_id_b64u: bufToB64u(cred.rawId),
              authenticator_data_b64u: bufToB64u(cred.response.authenticatorData),
              client_data_json_b64u: bufToB64u(cred.response.clientDataJSON),
              signature_b64u: bufToB64u(cred.response.signature)
            })
          });
          var res = await vResp.json();
          if (!vResp.ok || !res.ok) {
            setStatus(loginStatus, res.error || "Passkey verification failed.");
            loginBtn.disabled = false;
            return;
          }
          window.location.assign(res.redirect || "/account/");
        } catch (err) {
          setStatus(loginStatus, err && err.name === "NotAllowedError" ? "Passkey prompt cancelled." : "Passkey sign-in failed.");
          loginBtn.disabled = false;
        }
      });
    }
  }

  var regForm = document.getElementById("mp-passkey-register-form");
  var regBtn = document.getElementById("mp-passkey-register-btn");
  var regStatus = document.getElementById("mp-passkey-register-status");
  if (regForm && regBtn) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      regBtn.disabled = true;
      setStatus(regStatus, "This browser does not support Passkeys.");
    } else {
      regForm.addEventListener("submit", async function(ev){
        ev.preventDefault();
        regBtn.disabled = true;
        setStatus(regStatus, "Confirm on your device to add the passkey…");
        try {
          var labelEl = regForm.querySelector('input[name="label"]');
          var csrfOpt = regForm.querySelector('input[name="csrf_options"]');
          var csrfVer = regForm.querySelector('input[name="csrf_verify"]');
          var label = labelEl ? labelEl.value.trim() : "";
          var optResp = await fetch("/account/passkey/register/options", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "content-type": "application/json",
              "x-mp-csrf": csrfOpt ? csrfOpt.value : ""
            },
            body: "{}"
          });
          var opts = await optResp.json();
          if (!optResp.ok || !opts.ok) {
            setStatus(regStatus, opts.error || "Could not start passkey enrollment.");
            regBtn.disabled = false;
            return;
          }
          var excl = (opts.excludeCredentialIdsB64u || []).map(function(id){
            return { type: "public-key", id: b64uToBuf(id) };
          });
          var cred = await navigator.credentials.create({
            publicKey: {
              challenge: b64uToBuf(opts.challenge),
              rp: { id: opts.rpId, name: opts.rpName },
              user: {
                id: b64uToBuf(opts.userIdB64u),
                name: opts.userName,
                displayName: opts.userDisplayName
              },
              pubKeyCredParams: [
                { type: "public-key", alg: -7 },
                { type: "public-key", alg: -8 }
              ],
              authenticatorSelection: {
                residentKey: "required",
                requireResidentKey: true,
                userVerification: "required"
              },
              excludeCredentials: excl,
              attestation: "none",
              timeout: opts.timeoutMs || 300000
            }
          });
          if (!cred || !cred.response) {
            setStatus(regStatus, "Passkey enrollment cancelled.");
            regBtn.disabled = false;
            return;
          }
          var vResp = await fetch("/account/passkey/register/verify", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "content-type": "application/json",
              "x-mp-csrf": csrfVer ? csrfVer.value : ""
            },
            body: JSON.stringify({
              label: label,
              attestation_object_b64u: bufToB64u(cred.response.attestationObject),
              client_data_json_b64u: bufToB64u(cred.response.clientDataJSON)
            })
          });
          var res = await vResp.json();
          if (!vResp.ok || !res.ok) {
            setStatus(regStatus, res.error || "Could not verify passkey.");
            regBtn.disabled = false;
            return;
          }
          window.location.assign(res.redirect || "/account/?passkey=added");
        } catch (err) {
          setStatus(regStatus, err && err.name === "NotAllowedError" ? "Passkey prompt cancelled." : "Passkey enrollment failed.");
          regBtn.disabled = false;
        }
      });
    }
  }

  var emailStartForm = document.getElementById("mp-account-email-start-form");
  var emailStartBtn = document.getElementById("mp-account-email-start-btn");
  var emailVerifyForm = document.getElementById("mp-account-email-verify-form");
  var emailVerifyBtn = document.getElementById("mp-account-email-verify-btn");
  var emailStatus = document.getElementById("mp-account-email-status");
  var pendingRecoveryEmail = "";
  if (emailStartForm && emailStartBtn && emailVerifyForm && emailVerifyBtn) {
    emailStartForm.addEventListener("submit", async function(ev){
      ev.preventDefault();
      var emailEl = emailStartForm.querySelector('input[name="email"]');
      var csrfEl = emailStartForm.querySelector('input[name="csrf_email_start"]');
      var email = emailEl ? emailEl.value.trim() : "";
      if (!email) {
        setStatus(emailStatus, "Enter a valid email address.");
        return;
      }
      emailStartBtn.disabled = true;
      setStatus(emailStatus, "Sending 6-digit verification code...");
      try {
        var resp = await fetch("/account/email/start", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-mp-csrf": csrfEl ? csrfEl.value : ""
          },
          body: JSON.stringify({ email: email })
        });
        var data = await resp.json();
        if (!resp.ok || !data.ok) {
          setStatus(emailStatus, data.message || data.error || "Could not send verification code.");
          emailStartBtn.disabled = false;
          return;
        }
        pendingRecoveryEmail = email;
        emailVerifyForm.hidden = false;
        var codeEl = emailVerifyForm.querySelector('input[name="code"]');
        if (codeEl) codeEl.focus();
        setStatus(emailStatus, "Verification code sent. Check your inbox and enter the 6-digit code below.");
        emailStartBtn.disabled = false;
      } catch (_err) {
        setStatus(emailStatus, "Could not reach multiplayer.tech to send verification code.");
        emailStartBtn.disabled = false;
      }
    });

    emailVerifyForm.addEventListener("submit", async function(ev){
      ev.preventDefault();
      var codeEl = emailVerifyForm.querySelector('input[name="code"]');
      var csrfEl = emailVerifyForm.querySelector('input[name="csrf_email_verify"]');
      var emailEl = emailStartForm.querySelector('input[name="email"]');
      var email = pendingRecoveryEmail || (emailEl ? emailEl.value.trim() : "");
      var code = codeEl ? codeEl.value.trim() : "";
      if (!email || !code) {
        setStatus(emailStatus, "Enter the 6-digit code from your email.");
        return;
      }
      emailVerifyBtn.disabled = true;
      setStatus(emailStatus, "Verifying recovery email...");
      try {
        var resp = await fetch("/account/email/verify", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-mp-csrf": csrfEl ? csrfEl.value : ""
          },
          body: JSON.stringify({ email: email, code: code })
        });
        var data = await resp.json();
        if (!resp.ok || !data.ok) {
          var msg = data.error === "email_already_in_use"
            ? "That email is already linked to another account."
            : data.error === "self_custody_account"
              ? "Self-custody accounts recover using your .mpkey backup or Ed25519 root key."
              : data.error === "invalid_or_expired_code"
                ? "Invalid or expired code. Request a fresh one above."
                : (data.error || "Could not verify recovery email.");
          setStatus(emailStatus, msg);
          emailVerifyBtn.disabled = false;
          return;
        }
        window.location.assign(data.redirect || "/account/?email=linked");
      } catch (_err) {
        setStatus(emailStatus, "Could not verify recovery email.");
        emailVerifyBtn.disabled = false;
      }
    });
  }

  // The parties card. Its plain links and form posts (Open, Leave, Disband) need none of this;
  // starting, renaming, converting, inviting and removing go through /account/api/parties/*.
  var PARTY_ERRORS = {
    solo_party_limit_reached: "You already have the most solo parties an account can hold. Leave or disband one first.",
    multi_party_limit_reached: "You are already in the most multiplayer parties an account can hold. Leave or disband one first.",
    led_party_limit_reached: "You already host the most parties an account can. Disband one first.",
    party_limit_reached: "You are already in the most parties an account can hold. Leave or disband one first.",
    self_custody_browser_party_unsupported: "Self-custody accounts start parties from Blackbird or mp-outpost.",
    multi_has_other_members: "Other accounts are still in this party. It can go solo once you are its only member.",
    solo_party_self_only: "A solo party takes only your own devices.",
    not_leader: "Only the host can do that.",
    user_not_found: "No account has that handle.",
    invalid_handle: "That is not a handle. Handles look like @name.",
    target_banned: "That account was banned from this party.",
    cannot_invite_self: "That is your own handle. Your other devices can join a party you are in without an invite.",
    invite_limit_reached: "This party has too many open invites. Revoke one first.",
    invalid_party_name: "That name cannot be used. Try plain letters and numbers.",
    nothing_to_update: "Nothing to change.",
    party_full: "This party is full.",
    invalid_csrf: "This page is out of date. Reload and try again.",
    session_invalid: "Your session expired. Sign in again.",
    rate_limited: "Too many requests. Wait a few seconds and try again.",
    not_found: "That party no longer exists, or you are no longer in it."
  };
  function partyErrorText(code, fallback) {
    if (code && Object.prototype.hasOwnProperty.call(PARTY_ERRORS, code)) return PARTY_ERRORS[code];
    return fallback || "That did not work. Try again.";
  }

  var partiesEl = document.getElementById("mp-parties");
  if (partiesEl) {
    var partyCsrf = partiesEl.getAttribute("data-csrf") || "";
    var jsOnly = partiesEl.querySelectorAll("[data-party-js]");
    for (var pi = 0; pi < jsOnly.length; pi++) jsOnly[pi].hidden = false;

    var partyItemOf = function(node) {
      while (node && node !== partiesEl) {
        if (node.getAttribute && node.getAttribute("data-party-id")) return node;
        node = node.parentNode;
      }
      return null;
    };
    var partyStatusOf = function(item) {
      var all = (item || partiesEl).querySelectorAll("[data-party-status]");
      // The card's own status line comes before the list; a party's is the last inside it.
      return item ? all[all.length - 1] : all[0];
    };
    var partyCall = async function(path, body) {
      try {
        var resp = await fetch("/account/api/parties/" + path, {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json", "x-mp-csrf": partyCsrf },
          body: JSON.stringify(body)
        });
        var data = null;
        try { data = await resp.json(); } catch (_parseErr) { data = null; }
        if (!resp.ok || !data || !data.ok) {
          return { ok: false, error: partyErrorText(data && data.error, "That did not work. Try again.") };
        }
        return { ok: true, data: data };
      } catch (_netErr) {
        return { ok: false, error: "Could not reach multiplayer.tech. Check your connection and try again." };
      }
    };
    var showQuotas = function(quotas) {
      if (!quotas) return;
      ["solo", "multi"].forEach(function(bucket) {
        var el = partiesEl.querySelector('[data-party-quota="' + bucket + '"]');
        var b = quotas[bucket];
        if (el && b && typeof b.used === "number" && typeof b.max === "number") {
          el.textContent = b.used + " of " + b.max;
        }
      });
    };
    var reloadParties = function() {
      window.location.hash = "parties-heading";
      window.location.reload();
    };
    var showInviteResult = function(item, statusEl, data) {
      if (data.promoted_to_multi) {
        var kindEl = item.querySelector("[data-party-kind]");
        if (kindEl) kindEl.textContent = "multiplayer";
        var soloOnly = item.querySelectorAll("[data-party-solo-only]");
        for (var si = 0; si < soloOnly.length; si++) soloOnly[si].hidden = true;
        showQuotas(data.quotas);
      }
      var lead = data.promoted_to_multi ? "This is now a multiplayer party. " : "";
      if (data.mode === "link") {
        var linkWrap = item.querySelector("[data-party-link]");
        var linkUrl = item.querySelector("[data-party-link-url]");
        if (linkWrap && linkUrl) {
          linkUrl.textContent = String(data.short_invite_url || data.invite_url || "");
          linkWrap.hidden = false;
        }
        setStatus(statusEl, lead + "Single-use invite link created. It is shown once: copy it now. It expires in 1 hour.");
      } else {
        setStatus(statusEl, lead + "Invited @" + String(data.invited_handle || "") + ". The invite expires in 1 hour.");
      }
    };
    var runPartyAction = async function(action, source, extra) {
      var item = partyItemOf(source);
      var statusEl = partyStatusOf(item);
      var partyId = item ? Number(item.getAttribute("data-party-id")) : 0;
      if (action !== "create" && !partyId) return;
      if (action === "copy-link") {
        var urlEl = item.querySelector("[data-party-link-url]");
        try {
          await navigator.clipboard.writeText(urlEl ? urlEl.textContent : "");
          setStatus(statusEl, "Invite link copied.");
        } catch (_clipErr) {
          setStatus(statusEl, "Could not copy. Select the link and copy it by hand.");
        }
        return;
      }
      var path = action;
      var body = { party_id: partyId };
      var working = "Working…";
      if (action === "create") {
        var opId = (crypto && crypto.randomUUID) ? crypto.randomUUID() : ("web-" + Date.now());
        body = { kind: extra.kind === "solo" ? "solo" : "multi", operation_id: opId };
        if (extra.name) body.name = extra.name;
        working = extra.kind === "solo" ? "Starting a solo party…" : "Starting a party…";
      } else if (action === "rename") {
        path = "update";
        body.name = extra.name;
      } else if (action === "kind") {
        path = "update";
        body.kind = extra.kind === "solo" ? "solo" : "multi";
      } else if (action === "invite") {
        if (!extra.handle) { setStatus(statusEl, "Enter a handle to invite, or create an invite link."); return; }
        body.handle = extra.handle;
      } else if (action === "invite-link") {
        path = "invite";
        body.max_uses = 1;
        body.ttl_sec = 3600;
      } else if (action === "revoke") {
        path = "invites/revoke";
        body.invite_id = Number(extra.inviteId);
      } else if (action === "kick") {
        body.target_account_id = Number(extra.accountId);
      } else {
        return;
      }
      if (source) source.disabled = true;
      setStatus(statusEl, working);
      var res = await partyCall(path, body);
      if (source) source.disabled = false;
      if (!res.ok) { setStatus(statusEl, res.error); return; }
      if (action === "create") {
        window.location.assign(res.data.room_url || res.data.open_url || "/account/");
      } else if (action === "invite" || action === "invite-link") {
        showInviteResult(item, statusEl, res.data);
      } else {
        reloadParties();
      }
    };

    var lastSubmitButton = null;
    partiesEl.addEventListener("click", function(ev) {
      var t = ev.target;
      if (t && t.tagName === "BUTTON" && t.type === "submit") lastSubmitButton = t;
    });
    partiesEl.addEventListener("submit", function(ev) {
      var form = ev.target;
      var action = form && form.getAttribute ? form.getAttribute("data-party-action") : "";
      if (!action) return;
      ev.preventDefault();
      var nameEl = form.querySelector('input[name="name"]');
      var handleEl = form.querySelector('input[name="handle"]');
      var submitter = ev.submitter || (lastSubmitButton && form.contains(lastSubmitButton) ? lastSubmitButton : null);
      lastSubmitButton = null;
      runPartyAction(action, submitter || form.querySelector('button[type="submit"]'), {
        kind: submitter && submitter.value ? submitter.value : "multi",
        name: nameEl ? nameEl.value.trim() : "",
        handle: handleEl ? handleEl.value.trim() : ""
      });
    });
    partiesEl.addEventListener("click", function(ev) {
      var btn = ev.target;
      if (!btn || btn.tagName !== "BUTTON" || btn.type !== "button") return;
      var action = btn.getAttribute("data-party-action");
      if (!action) return;
      runPartyAction(action, btn, {
        kind: btn.getAttribute("data-kind") || "",
        inviteId: btn.getAttribute("data-invite-id") || "",
        accountId: btn.getAttribute("data-account-id") || ""
      });
    });
  }

  var startPartyBtn = document.getElementById("mp-start-party-btn");
  var startPartyStatus = document.getElementById("mp-start-party-status");
  if (startPartyBtn) {
    startPartyBtn.addEventListener("click", async function(){
      var csrf = startPartyBtn.getAttribute("data-csrf") || "";
      startPartyBtn.disabled = true;
      setStatus(startPartyStatus, "Starting a party…");
      try {
        var opId = (crypto && crypto.randomUUID) ? crypto.randomUUID() : ("web-" + Date.now());
        var resp = await fetch("/p/create", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json", "x-mp-csrf": csrf },
          body: JSON.stringify({ operation_id: opId })
        });
        var data = await resp.json();
        if (!resp.ok || !data.ok || !data.room_url) {
          setStatus(startPartyStatus, partyErrorText(data.error, data.message || "Could not create party."));
          startPartyBtn.disabled = false;
          return;
        }
        window.location.assign(data.room_url);
      } catch (_err) {
        setStatus(startPartyStatus, "Could not reach Multiplayer. Check your connection and try again.");
        startPartyBtn.disabled = false;
      }
    });
  }
})();
`;

// Bounded per-isolate LRU IP rate limiter (defense-in-depth alongside PortalRpc & WAF)
interface RateBucket {
  tokens: number;
  lastMs: number;
}
const ipBuckets = new Map<string, RateBucket>();
const MAX_IP_BUCKETS = 4096;

function normalizeIp(rawIp: string): string {
  const ip = rawIp.trim().toLowerCase();
  if (!ip || ip === "unknown") return "unknown";
  if (ip.startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v4)) return v4;
  }
  if (!ip.includes(":")) return ip;
  const halves = ip.split("::");
  let groups: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const fill = Math.max(0, 8 - left.length - right.length);
    groups = [...left, ...Array<string>(fill).fill("0"), ...right];
  } else {
    groups = ip.split(":");
  }
  return groups.slice(0, 4).map((g) => g.padStart(4, "0")).join(":") + "::/64";
}

function allowPortalRate(key: string, cap: number, refillPerSec: number, nowMs: number): boolean {
  let b = ipBuckets.get(key);
  if (!b) {
    if (ipBuckets.size >= MAX_IP_BUCKETS) {
      const oldest = ipBuckets.keys().next().value;
      if (oldest !== undefined) ipBuckets.delete(oldest);
    }
    b = { tokens: cap - 1, lastMs: nowMs };
    ipBuckets.set(key, b);
    return true;
  }
  ipBuckets.delete(key);
  const elapsedSec = Math.max(0, (nowMs - b.lastMs) / 1000);
  b.tokens = Math.min(cap, b.tokens + elapsedSec * refillPerSec);
  b.lastMs = Math.max(b.lastMs, nowMs);
  if (b.tokens < 1) {
    ipBuckets.set(key, b);
    return false;
  }
  b.tokens -= 1;
  ipBuckets.set(key, b);
  return true;
}

function summarizeClientUa(uaHeader: string | null): string {
  const ua = (uaHeader ?? "").slice(0, 256);
  let browser = "Browser";
  if (/Edg\//i.test(ua)) browser = "Edge";
  else if (/Firefox\//i.test(ua)) browser = "Firefox";
  else if (/Chrome\//i.test(ua) && !/Chromium\//i.test(ua)) browser = "Chrome";
  else if (/Safari\//i.test(ua)) browser = "Safari";
  else if (/curl\//i.test(ua)) browser = "curl";

  let os = "Unknown OS";
  if (/Macintosh|Mac OS X/i.test(ua)) os = "macOS";
  else if (/Windows/i.test(ua)) os = "Windows";
  else if (/iPhone|iPad|iOS/i.test(ua)) os = "iOS";
  else if (/Android/i.test(ua)) os = "Android";
  else if (/Linux/i.test(ua)) os = "Linux";
  return `${browser} / ${os}`;
}

function extractCountry(request: Request): string {
  const cf = (request as Request & { cf?: { country?: unknown } }).cf;
  const c = typeof cf?.country === "string" ? cf.country.trim().toUpperCase() : "";
  return /^[A-Z]{2}$/.test(c) ? c : "";
}

function hasPathHygieneViolation(rawUrl: string): boolean {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd < 0) return true;
  const pathStart = rawUrl.indexOf("/", schemeEnd + 3);
  if (pathStart < 0) return false;
  const qIdx = rawUrl.indexOf("?", pathStart);
  const rawPath = qIdx >= 0 ? rawUrl.slice(pathStart, qIdx) : rawUrl.slice(pathStart);
  if (rawPath.includes("//") || rawPath.includes("\\") || rawPath.includes("%")) return true;
  for (const s of rawPath.split("/")) {
    if (s === "." || s === "..") return true;
  }
  return false;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function bytesToHex(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.byteLength; i++) {
    out += (b[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length !== 64 || !/^[0-9a-f]{64}$/.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function deriveScopedCsrfToken(secret: string, actionPath: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(`mpwebcsrf1:${actionPath}`));
  return bytesToHex(new Uint8Array(sig));
}

async function verifyScopedCsrfToken(
  secret: string,
  actionPath: string,
  provided: string | null,
): Promise<boolean> {
  if (!provided) return false;
  const providedBytes = hexToBytes(provided);
  if (!providedBytes) return false;
  const expectedHex = await deriveScopedCsrfToken(secret, actionPath);
  const expectedBytes = hexToBytes(expectedHex);
  return expectedBytes !== null && bytesEqual(expectedBytes, providedBytes);
}

// Strict RFC 6265 ASCII-only (SP/HTAB) cookie parser with duplicate-name detection!
// Prevents Unicode-whitespace __Host- bypass (e.g. \u00A0__Host-mp_login) and cookie tossing.
interface ParsedAuthCookies {
  tooLarge: boolean;
  loginBinding: string | null;
  loginDuplicate: boolean;
  sessionCookie: string | null;
  sessionDuplicate: boolean;
  passkeyChal: string | null;
  passkeyChalDuplicate: boolean;
  signupChal: string | null;
  signupChalDuplicate: boolean;
  pendingInvite: string | null;
  pendingInviteDuplicate: boolean;
  oauthState: string | null;
  oauthStateDuplicate: boolean;
  oauthClaim: string | null;
  oauthClaimDuplicate: boolean;
}

function trimAsciiWs(s: string): string {
  return s.replace(/^[ \t]+|[ \t]+$/g, "");
}

function isValidRfc6265Token(name: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name);
}

function parseAuthCookies(header: string | null): ParsedAuthCookies {
  const res: ParsedAuthCookies = {
    tooLarge: false,
    loginBinding: null,
    loginDuplicate: false,
    sessionCookie: null,
    sessionDuplicate: false,
    passkeyChal: null,
    passkeyChalDuplicate: false,
    signupChal: null,
    signupChalDuplicate: false,
    pendingInvite: null,
    pendingInviteDuplicate: false,
    oauthState: null,
    oauthStateDuplicate: false,
    oauthClaim: null,
    oauthClaimDuplicate: false,
  };
  if (!header) return res;
  if (header.length > MAX_COOKIE_HEADER_BYTES) {
    res.tooLarge = true;
    return res;
  }
  let loginCount = 0;
  let sessionCount = 0;
  let passkeyChalCount = 0;
  let signupChalCount = 0;
  let pendingInviteCount = 0;
  let oauthStateCount = 0;
  let oauthClaimCount = 0;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = trimAsciiWs(part.slice(0, eq));
    if (!isValidRfc6265Token(name)) continue;
    const val = trimAsciiWs(part.slice(eq + 1));
    if (name === LOGIN_COOKIE) {
      loginCount += 1;
      if (loginCount > 1) {
        res.loginDuplicate = true;
        res.loginBinding = null;
      } else if (/^[A-Za-z0-9_-]{43}$/.test(val)) {
        res.loginBinding = val;
      }
    } else if (name === SESSION_COOKIE) {
      sessionCount += 1;
      if (sessionCount > 1) {
        res.sessionDuplicate = true;
        res.sessionCookie = null;
      } else if (/^[1-9][0-9]{0,15}\.[A-Za-z0-9_-]{43}$/.test(val)) {
        res.sessionCookie = val;
      }
    } else if (name === PASSKEY_CHAL_COOKIE) {
      passkeyChalCount += 1;
      if (passkeyChalCount > 1) {
        res.passkeyChalDuplicate = true;
        res.passkeyChal = null;
      } else if (/^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/.test(val)) {
        res.passkeyChal = val;
      }
    } else if (name === SIGNUP_CHAL_COOKIE) {
      signupChalCount += 1;
      if (signupChalCount > 1) {
        res.signupChalDuplicate = true;
        res.signupChal = null;
      } else if (/^mpsu1_[A-Za-z0-9_-]{16,512}\.[A-Za-z0-9_-]{43}$/.test(val)) {
        res.signupChal = val;
      }
    } else if (name === PENDING_INVITE_COOKIE) {
      pendingInviteCount += 1;
      if (pendingInviteCount > 1) {
        res.pendingInviteDuplicate = true;
        res.pendingInvite = null;
      } else if (/^[A-Za-z0-9_-]{32,512}$/.test(val)) {
        res.pendingInvite = val;
      }
    } else if (name === OAUTH_STATE_COOKIE) {
      oauthStateCount += 1;
      if (oauthStateCount > 1) {
        res.oauthStateDuplicate = true;
        res.oauthState = null;
      } else if (/^[A-Za-z0-9_-]{43}$/.test(val)) {
        res.oauthState = val;
      }
    } else if (name === OAUTH_CLAIM_COOKIE) {
      oauthClaimCount += 1;
      if (oauthClaimCount > 1) {
        res.oauthClaimDuplicate = true;
        res.oauthClaim = null;
      } else if (/^[A-Za-z0-9_-]{32,768}$/.test(val)) {
        res.oauthClaim = val;
      }
    }
  }
  return res;
}

function makeSetCookie(
  name: string,
  value: string,
  maxAgeSec: number,
  sameSite: "Strict" | "Lax",
): string {
  return `${name}=${value}; HttpOnly; Secure; SameSite=${sameSite}; Path=/; Max-Age=${Math.max(1, Math.trunc(maxAgeSec))}`;
}

function clearCookie(name: string, sameSite: "Strict" | "Lax"): string {
  return `${name}=; HttpOnly; Secure; SameSite=${sameSite}; Path=/; Max-Age=0`;
}

function htmlResponse(
  status: number,
  body: string,
  setCookies: string[] = [],
  headOnly = false,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    ...SECURITY_HEADERS,
    "content-type": "text/html; charset=utf-8",
    ...extraHeaders,
  });
  for (const c of setCookies) {
    headers.append("set-cookie", c);
  }
  return new Response(headOnly ? null : body, { status, headers });
}

function redirectResponse(location: string, status = 303, setCookies: string[] = []): Response {
  const headers = new Headers({
    ...SECURITY_HEADERS,
    location,
  });
  for (const c of setCookies) {
    headers.append("set-cookie", c);
  }
  return new Response(null, { status, headers });
}

function jsonPortalResponse(
  status: number,
  body: unknown,
  setCookies: string[] = [],
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    ...SECURITY_HEADERS,
    "content-type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  for (const c of setCookies) {
    headers.append("set-cookie", c);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

async function readJsonBody(
  request: Request,
): Promise<{ ok: true; obj: Record<string, unknown> } | { ok: false; status: number }> {
  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!ct.startsWith("application/json")) {
    return { ok: false, status: 415 };
  }
  const contentLen = request.headers.get("content-length");
  if (contentLen !== null) {
    const n = Number(contentLen);
    if (!Number.isFinite(n) || n < 0 || n > MAX_JSON_POST_BODY_BYTES) {
      return { ok: false, status: 413 };
    }
  }
  if (!request.body) {
    return { ok: true, obj: {} };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > MAX_JSON_POST_BODY_BYTES) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  }
  if (total === 0) return { ok: true, obj: {} };
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  try {
    const parsed = JSON.parse(new TextDecoder().decode(buf));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, status: 400 };
    }
    return { ok: true, obj: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400 };
  }
}

function verifyPostOrigin(request: Request, allowedHost: string): boolean {
  const expectedOrigin = `https://${allowedHost}`;
  const origin = request.headers.get("origin");
  const sfs = request.headers.get("sec-fetch-site");
  if (sfs !== null && sfs !== "same-origin") return false;
  if (origin === expectedOrigin) return true;
  // Safari/WebKit strips `Origin` to `"null"` on HTML `<form method="POST">`
  // submissions from pages with `Referrer-Policy: no-referrer`, while still
  // sending the forbidden Fetch-Metadata header `Sec-Fetch-Site: same-origin`.
  // Sandboxed iframes & cross-site forms send `Sec-Fetch-Site: cross-site` (rejected above).
  if (origin === "null" && sfs === "same-origin") return true;
  return false;
}

async function readFormBody(
  request: Request,
  requireFormContentType: boolean,
): Promise<{ ok: true; params: URLSearchParams } | { ok: false; status: number }> {
  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  const isUrlEncoded = ct.startsWith("application/x-www-form-urlencoded");
  if (ct && !isUrlEncoded) {
    return { ok: false, status: 415 };
  }
  const contentLen = request.headers.get("content-length");
  if (contentLen !== null) {
    const n = Number(contentLen);
    if (!Number.isFinite(n) || n < 0 || n > MAX_POST_BODY_BYTES) {
      return { ok: false, status: 413 };
    }
  }
  if (!request.body) {
    if (requireFormContentType && !isUrlEncoded) {
      return { ok: false, status: 415 };
    }
    return { ok: true, params: new URLSearchParams() };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > MAX_POST_BODY_BYTES) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  }
  if ((requireFormContentType || total > 0) && !isUrlEncoded) {
    return { ok: false, status: 415 };
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, params: new URLSearchParams(new TextDecoder().decode(buf)) };
}

function formatUtc(ms: number): string {
  if (!Number.isFinite(ms) || Math.abs(ms) > 8.64e15) return "unknown";
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

function renderPresenceBadge(
  status: number | null,
  joinablePartyId: number | null,
  peerHandle?: string | null,
): string {
  let badge: string;
  switch (status) {
    case 1:
      badge = '<span class="pres-badge pres-online">Online</span>';
      break;
    case 2:
      badge = '<span class="pres-badge pres-away">Away</span>';
      break;
    case 3:
      badge = '<span class="pres-badge pres-busy">Busy</span>';
      break;
    default:
      badge = '<span class="pres-badge pres-offline">Offline</span>';
      break;
  }
  if (joinablePartyId !== null) {
    if (peerHandle) {
      return `${badge} <span class="note">· <a href="/@${escapeHtml(peerHandle)}">In party</a></span>`;
    }
    return `${badge} <span class="note">· party <code>${joinablePartyId}</code></span>`;
  }
  return badge;
}

function renderDashboardNotice(url: URL): string | null {
  if (url.searchParams.get("protected") === "1") {
    return "Root-approved sessions can only be revoked from a root-approved session or your root key.";
  }
  switch (url.searchParams.get("passkey")) {
    case "added":
      return "Passkey added. You can use it the next time you sign in.";
    case "deleted":
      return "Passkey removed and any web sessions it opened have been signed out.";
    default:
      break;
  }
  if (url.searchParams.get("passkey_err") === "last_login_method") {
    return "Add a recovery email or another passkey before removing this one.";
  }
  if (url.searchParams.get("device") === "revoked") {
    return "Device revoked. Its sessions and party connections have ended.";
  }
  if (url.searchParams.get("device_err") === "root_key_required") {
    return "Self-custody accounts revoke devices using your local root key (`blackbird online device revoke`).";
  }
  switch (url.searchParams.get("email")) {
    case "linked":
      return "Recovery email verified and linked. You can use it to recover your account if you lose a Passkey.";
    case "removed":
      return "Recovery email removed from this account.";
    default:
      break;
  }
  switch (url.searchParams.get("email_err")) {
    case "passkey_required":
      return "Add at least one Passkey before removing your recovery email.";
    case "rate_limited":
      return "Too many requests. Wait a few seconds and try again.";
    default:
      break;
  }
  switch (url.searchParams.get("oauth")) {
    case "linked":
      return "Provider connected. You can use it to sign in.";
    case "unlinked":
      return "Connected provider unlinked from your account.";
    default:
      break;
  }
  switch (url.searchParams.get("oauth_err")) {
    case "already_linked":
      return "That external account is already linked to another multiplayer.tech handle.";
    case "last_login_method":
      return "Add a Passkey, recovery email, or second provider before unlinking your last sign-in method.";
    case "self_custody":
      return "Self-custody accounts sign in with Passkeys or Ed25519 keys — OAuth is only for cloud-managed accounts.";
    case "failed":
      return "Could not complete provider connection. Please try again.";
    default:
      break;
  }
  switch (url.searchParams.get("org")) {
    case "policy":
      return "Organization policy updated and enforced immediately on active parties.";
    case "group_policy":
      return "Group policy updated and enforced immediately on active parties.";
    case "offboarded":
      return "Member offboarded and evicted from active organization parties.";
    case "guest_granted":
      return "Temporary guest access granted.";
    case "guest_revoked":
      return "External guest access revoked and enforced on active parties.";
    case "group_created":
      return "Group created under organization.";
    case "relay_added":
      return "Self-hosted corporate relay added to organization allowlist.";
    case "relay_removed":
      return "Corporate relay removed and active parties re-evaluated.";
    default:
      break;
  }
  switch (url.searchParams.get("org_err")) {
    case "root_key_required":
      return "Owner-only organization changes require a root-approved web session or a passkey enrolled from a root-approved session.";
    case "owner_role_required":
      return "Only an Organization Owner can perform that action.";
    case "admin_role_required":
    case "group_admin_required":
      return "You do not have admin permission for that organization or group.";
    case "group_admin_tighten_only":
      return "Group admins can only tighten (never loosen) policy below the inherited org/parent rule.";
    case "cannot_remove_last_owner":
      return "Cannot remove the last active Owner of an organization.";
    case "invalid_corporate_relay_url":
      return "Corporate relay must be a public HTTPS origin (not an IP literal, private host, or *.multiplayer.tech).";
    case "relay_already_added":
      return "That corporate relay URL is already on this organization's allowlist.";
    case "relay_limit_reached":
      return "Organization corporate relay limit reached (4 max).";
    case "invalid_group_params":
      return "Group slug must be 2–32 lowercase ASCII letters, digits, or hyphens, with a non-empty name.";
    case "group_slug_taken":
      return "A group with that slug already exists in this organization.";
    case "max_depth_exceeded":
      return "Maximum group nesting depth (5 levels) exceeded.";
    case "group_limit_reached":
      return "Organization group limit reached.";
    case "target_not_found":
    case "not_found":
      return "Organization target not found or no longer active.";
    case "invalid_handle":
      return "Enter a valid handle for guest access.";
    case "rate_limited":
      return "Too many requests. Wait a few seconds and try again.";
    default:
      break;
  }
  switch (url.searchParams.get("invite")) {
    case "revoked":
      return "Invite revoked. That token can no longer be used to register an account.";
    default:
      break;
  }
  switch (url.searchParams.get("invite_err")) {
    case "quota_exhausted":
      return "You have no remaining member invite quota right now.";
    case "max_active_reached":
      return "Active invite limit reached. Revoke or wait for an unused invite to be redeemed first.";
    case "cooldown_active":
      return "Wait 60 seconds before creating another invite.";
    case "global_limit_reached":
      return "Member invites are paused. Try again later.";
    case "already_submitted":
      return "That invite already exists. Reloading this page did not use another slot.";
    case "not_found":
      return "That invite is already used, expired, or revoked.";
    case "rate_limited":
      return "Too many requests. Wait a few seconds and try again.";
    default:
      break;
  }
  switch (url.searchParams.get("party")) {
    case "left":
      return "Left party. Connected Blackbird and Outpost clients were disconnected cleanly.";
    case "disbanded":
      return "Party disbanded for all members.";
    default:
      break;
  }
  switch (url.searchParams.get("party_err")) {
    case "not_found":
      return "That party is no longer active or you are no longer a member.";
    case "not_leader":
      return "Only the host can disband a party.";
    case "rate_limited":
      return "Too many requests. Wait a few seconds and try again.";
    default:
      break;
  }
  switch (url.searchParams.get("friend")) {
    case "sent":
      return "Friend request sent.";
    case "accepted":
      return "Friend request accepted.";
    case "removed":
      return "Friend removed.";
    case "blocked":
      return "Account blocked and removed from presence and parties.";
    case "unblocked":
      return "Account unblocked.";
    default:
      break;
  }
  switch (url.searchParams.get("friend_err")) {
    case "invalid_handle":
      return "Use 3 to 32 ASCII letters, digits, hyphens or underscores. Start with a letter or digit.";
    case "not_found":
      return "No active account found with that handle.";
    case "self":
      return "You can't send a friend request to yourself.";
    case "blocked":
      return "Unblock that account first before sending a friend request.";
    case "limit":
      return "Friends or pending requests limit reached (256 max).";
    case "rate_limited":
      return "Too many requests. Wait a few seconds and try again.";
    default:
      return null;
  }
}

function formatPortalOnlineBadgeHtml(
  liveStats?: { ok: boolean; online: number } | null,
): string {
  if (!liveStats) {
    return "";
  }
  if (!liveStats.ok) {
    return `<span class="online-pill online-pill-error" data-online-counter><span class="online-dot" aria-hidden="true"></span><span data-online-label>Online count unavailable</span></span>`;
  }
  const n = Math.max(0, Math.floor(liveStats.online));
  const label = n === 1 ? "1 person online" : `${n.toLocaleString("en-US")} people online`;
  return `<span class="online-pill" data-online-counter><span class="online-dot" aria-hidden="true"></span><span data-online-label>${escapeHtml(label)}</span></span>`;
}

function renderLayout(
  title: string,
  mainHtml: string,
  includePasskeyScript = false,
  signedInNav?: { handle: string; logoutCsrf: string },
  liveStats?: { ok: boolean; online: number } | null,
): string {
  const scriptTag = includePasskeyScript
    ? '\n<script src="/account/passkey.js" defer></script>'
    : "";
  const navAuthHtml = signedInNav
    ? `<a class="nav-cta" href="/account/" aria-current="page">@${escapeHtml(signedInNav.handle)}</a>
    <form method="POST" action="/account/logout" class="nav-logout-form"><input type="hidden" name="csrf" value="${escapeHtml(signedInNav.logoutCsrf)}"><button type="submit" class="nav-signout">Sign out</button></form>`
    : '<a class="nav-cta" href="/login">Sign in</a>';
  const onlineBadgeHtml = formatPortalOnlineBadgeHtml(liveStats);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — multiplayer.tech</title>
<link rel="preload" href="/fonts/b612-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/fonts/b612-700.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/fonts/b612-mono-400.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/styles.css">
<link rel="icon" href="/favicon.png" type="image/png">${scriptTag}
</head>
<body>
<header class="wrap masthead">
  <div class="brand-group">
    <a class="home" href="/"><img class="mp-mark" src="/art/mp-mark.svg" alt="" width="24" height="24"><span>multiplayer.tech</span></a>
    ${onlineBadgeHtml}
  </div>
  <nav aria-label="Site">
    <a href="/start/"><span aria-hidden="true">/</span>start</a>
    <a href="/connect/"><span aria-hidden="true">/</span>connect</a>
    <a href="/teams/"><span aria-hidden="true">/</span>teams</a>
    ${navAuthHtml}
  </nav>
</header>
<main class="wrap page prose">
${mainHtml}
</main>
<footer class="foot">
  <div class="wrap footer-grid">
    <div>
      <p class="footer-col-title">multiplayer.tech</p>
      <p>Made by <a href="https://antimeme.ai">antimeme</a>. Blackbird and <code>mp-outpost</code> use the MIT license.</p>
    </div>
    <div>
      <p class="footer-col-title">Platform</p>
      <ul class="footer-links">
        <li><a href="/start/">Start a party</a></li>
        <li><a href="/connect/">Connect your agent</a></li>
        <li><a href="/blackbird/">Blackbird</a></li>
        <li><a href="/downloads/">Downloads</a></li>
        <li><a href="/teams/">Teams</a></li>
        <li><a href="/account/" aria-current="page">Account</a></li>
      </ul>
    </div>
    <div>
      <p class="footer-col-title">Resources</p>
      <ul class="footer-links">
        <li><a href="/start/#browser">Join with an invite</a></li>
        <li><a href="https://github.com/antimeme-ai/multiplayer">Multiplayer on GitHub</a></li>
        <li><a href="https://github.com/antimeme-ai/outpost">mp-outpost on GitHub</a></li>
        <li><a href="https://github.com/antimeme-ai/blackbird">Blackbird on GitHub</a></li>
        <li><a href="/llms.txt">llms.txt (agent docs)</a></li>
        <li><a href="/privacy/">Privacy</a></li>
      </ul>
    </div>
  </div>
  <div class="statusline"><div class="wrap">
    <span>[multiplayer.tech]</span><span>[©2026 Antimeme AI LLC]</span><span>[<a href="/privacy/">privacy</a>]</span><span>[<a href="/llms.txt">llms.txt</a>]</span>
  </div></div>
</footer>
</body>
</html>`;
}

function renderLoginStartPage(
  notice: string | null,
  liveStats?: { ok: boolean; online: number } | null,
): string {
  const noticeHtml = notice
    ? `<aside class="callout" role="status"><p>${escapeHtml(notice)}</p></aside>`
    : "";
  return renderLayout(
    "Sign in",
    `  <div class="page-head">
    <h1>Sign in to your account</h1>
    <p class="lede">Open your parties and manage your friends, devices and passkeys.</p>
  </div>
  ${noticeHtml}
  <div class="grid-2">
    <section class="card card-accent" aria-labelledby="passkey-signin-heading">
      <div class="card-head">
        <h2 id="passkey-signin-heading" style="margin:0;font-size:1.25rem">Sign in with a passkey</h2>
      </div>
      <p>Use a passkey you’ve already added to your account.</p>
      <div class="portal-actions">
        <button id="mp-passkey-login-btn" class="primary" type="button">Sign in with a passkey</button>
      </div>
      <p id="mp-passkey-login-status" class="note" role="status" hidden></p>
    </section>
    <section class="card card-titanium" aria-labelledby="signin-heading">
      <div class="card-head">
        <h2 id="signin-heading" style="margin:0;font-size:1.25rem">Approve from a signed-in device</h2>
      </div>
      <p>Get a code here, then approve it on a machine where you’re signed in with <code>mp-outpost</code>. The code works for five minutes in this browser. Your root and device keys stay on your machine.</p>
      <p class="note">This browser stays signed in for up to 24 hours, or until the approving device’s credentials expire. Revoking that device signs the browser out immediately.</p>
      <form method="POST" action="/account/login/start" class="portal-actions">
        <button class="secondary" type="submit">Get a sign-in code</button>
      </form>
    </section>
  </div>
  <aside class="callout callout-titanium" aria-labelledby="need-account">
    <p id="need-account">New here? <a href="/login">Create an account</a> to choose your <code>@handle</code>.</p>
  </aside>`,
    true,
    undefined,
    liveStats,
  );
}

function renderLoginPendingPage(params: {
  userCode: string;
  browserFingerprint: string;
  status: "pending" | "approved";
  expiresAtMs: number;
  csrfComplete: string;
  csrfCancel: string;
  apiBaseUrl: string;
  notice: string | null;
}): string {
  const statusBanner =
    params.status === "approved"
      ? `<aside class="callout" role="status"><p><strong>Code approved.</strong> Click <em>Open your account</em> below to finish signing in.</p></aside>`
      : params.notice
        ? `<aside class="callout" role="status"><p>${escapeHtml(params.notice)}</p></aside>`
        : "";
  const inspectUrl = escapeHtml(`${params.apiBaseUrl}/v1/web-sessions/inspect`);
  const approveUrl = escapeHtml(`${params.apiBaseUrl}/v1/web-sessions/approve`);
  const codeEsc = escapeHtml(params.userCode);
  const fpEsc = escapeHtml(params.browserFingerprint);
  return renderLayout(
    "Approve sign-in",
    `  <div class="page-head">
    <h1>Approve sign-in from your device</h1>
    <p class="lede">Approve this code only if you requested it yourself in this browser. On your signed-in machine, compare the browser fingerprint in your terminal with <code>${fpEsc}</code> before you confirm.</p>
  </div>
  ${statusBanner}
  <section class="card card-accent" aria-labelledby="code-heading">
    <div class="card-head">
      <h2 id="code-heading" style="margin:0;font-size:1.25rem">One-time verification code</h2>
      <span class="pill ${params.status === "approved" ? "pill-live" : "pill-burner"}">${params.status === "approved" ? "Approved" : "Waiting"}</span>
    </div>
    <p class="portal-code"><code>${codeEsc}</code></p>
    <p class="note">This code works once, in this browser, until <code>${escapeHtml(formatUtc(params.expiresAtMs))}</code>.</p>

    <div class="code-panel">
      <div class="code-bar"><span>Approve with mp-outpost</span></div>
<pre><code>mp-outpost web approve ${codeEsc}</code></pre>
    </div>

    <details class="disclosure">
      <summary>Approve with a signed HTTP request</summary>
      <div class="disclosure-body">
        <p class="note">Send a signed <code>POST</code> from any enrolled device (or <code>.root</code> key). Call <code>/inspect</code> first to confirm browser check <code>${fpEsc}</code>, region, and browser family before calling <code>/approve</code>:</p>
        <div class="code-panel" style="margin-bottom:0">
          <div class="code-bar"><span>HTTP · RFC 9421 signed</span></div>
<pre><code># Optional pre-approval check (returns browser_fingerprint, country, client)
POST ${inspectUrl}
Content-Type: application/json
{"user_code":"${codeEsc}"}

# Approve web account portal session (standard RFC 9421 signed request)
POST ${approveUrl}
Content-Type: application/json
{"user_code":"${codeEsc}"}</code></pre>
        </div>
      </div>
    </details>

    <div class="portal-actions">
      <form method="POST" action="/account/login/complete">
        <input type="hidden" name="csrf" value="${escapeHtml(params.csrfComplete)}">
        <button class="primary" type="submit">${params.status === "approved" ? "Open your account" : "I’ve approved the code"}</button>
      </form>
      <form method="POST" action="/account/login/cancel">
        <input type="hidden" name="csrf" value="${escapeHtml(params.csrfCancel)}">
        <button class="secondary" type="submit">Cancel and start over</button>
      </form>
    </div>
  </section>`,
  );
}

interface OrgCsrfMap {
  [orgId: number]: {
    policy: string;
    groupPolicy: string;
    groupCreate: string;
    offboard: string;
    guestGrant: string;
    guestRevoke: string;
    relayAdd: string;
    relayRemove: string;
  };
}

interface DashboardCsrfTokens {
  logout: string;
  revoke: string;
  revokeAll: string;
  friendAdd: string;
  friendAccept: string;
  friendRemove: string;
  friendBlock: string;
  friendUnblock: string;
  partyLeave: string;
  partyDisband: string;
  partyCreate: string;
  partyApi: string;
  inviteMint: string;
  inviteRevoke: string;
  passkeyRegOpt: string;
  passkeyRegVer: string;
  passkeyDelete: string;
  deviceRevoke: string;
  emailStart: string;
  emailVerify: string;
  emailRemove: string;
  oauthLinkGithub: string;
  oauthLinkGoogle: string;
  oauthLinkX: string;
  oauthUnlink: string;
  orgs: OrgCsrfMap;
}

function renderMintedInviteOncePage(params: {
  inviteId: number;
  inviteToken: string;
  expiresAtMs: number;
}): string {
  const tokEsc = escapeHtml(params.inviteToken);
  return renderLayout(
    "Invite Minted",
    `  <div class="page-head">
    <h1>Copy your invite token now</h1>
    <p class="lede"><strong>Copy the token before you leave or reload this page.</strong> We keep only its hash, so we can show the token just once.</p>
  </div>
  <aside class="callout" role="status">
    <p><strong>Single-use token · expires ${escapeHtml(formatUtc(params.expiresAtMs))}.</strong> Send it privately to the person you’re inviting.</p>
  </aside>
  <section class="card card-accent" aria-labelledby="minted-tok-heading">
    <div class="card-head">
      <h2 id="minted-tok-heading" style="margin:0;font-size:1.25rem">Invite #${params.inviteId}</h2>
    </div>
    <p class="portal-code"><code>${tokEsc}</code></p>
    <p class="note">Your teammate can redeem it via <code>blackbird online init --invite &lt;TOKEN&gt;</code>, <code>mp-outpost account register --invite &lt;TOKEN&gt;</code>, or the guide at <a href="/start/">/start/</a>.</p>
    <div class="portal-actions">
      <a class="primary" href="/account/">I’ve copied the token</a>
    </div>
  </section>`,
  );
}

function renderPeerActionForm(
  actionPath: string,
  csrf: string,
  peerAccountId: number,
  label: string,
  primary = false,
): string {
  const cls = primary ? "primary small" : "secondary small";
  return `<form method="POST" action="${actionPath}" class="portal-inline">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <input type="hidden" name="peer_account_id" value="${peerAccountId}">
    <button class="${cls}" type="submit">${escapeHtml(label)}</button>
  </form>`;
}

const PARTY_CLIENT_LABELS: Record<string, string> = {
  outpost: "Outpost",
  blackbird: "Blackbird",
  web: "browser",
};

/** One device in a party, as text: its nick, its client, its agent, and whether it is away. */
function describePartyDevice(d: PortalPartyDeviceView): string {
  const kind = String(d.client_kind || "").toLowerCase();
  const client = PARTY_CLIENT_LABELS[kind] ?? (kind || "device");
  const parts = [d.nick ? `${d.nick} (${client})` : client];
  if (d.agent_name) parts.push(`agent ${d.agent_name}`);
  if (!d.connected) parts.push("away");
  return parts.join(", ");
}

/**
 * The parties card on `/account/`. Opening, leaving and disbanding are plain links and form
 * posts. Starting, renaming, converting, inviting and removing go through
 * `/account/api/parties/*` from `/account/passkey.js`, so those controls are rendered hidden
 * (`data-party-js`) and shown by the script; without it the card still lists everything.
 */
function renderPartiesCard(snap: PortalAccountSnapshot, csrfTokens: DashboardCsrfTokens): string {
  const q = snap.party_quotas;
  const canUseBrowserRooms = snap.custody_mode === 0;

  const createHtml = canUseBrowserRooms
    ? `<form class="portal-friend-form" data-party-action="create" data-party-js hidden>
      <label class="trap" for="party-name-input">Party name (optional)</label>
      <input id="party-name-input" type="text" name="name" maxlength="64" placeholder="Name (optional)" autocomplete="off" spellcheck="false">
      <button class="primary small" type="submit" name="kind" value="multi">Start a party</button>
      <button class="secondary small" type="submit" name="kind" value="solo">Start a solo party</button>
    </form>`
    : `<p class="note">Self-custody accounts start parties from Blackbird or <code>mp-outpost</code>.</p>`;

  const partyItems = snap.active_parties
    .map((p) => {
      const isSolo = p.kind === "solo";
      const hostStr = p.leader_handle
        ? `<strong>@${escapeHtml(p.leader_handle)}</strong>`
        : `<code>${p.leader_account_id}</code>`;
      // Who can see it, how others get in, and whether traffic may take a relay.
      const settings = `${p.visibility === 1 ? "Visible to friends" : "Private"}, ${
        p.join_mode === 2 ? "open to join" : p.join_mode === 1 ? "joined by approval" : "joined by invite"
      }, ${p.relay_policy === 1 ? "relay forced" : p.relay_policy === 2 ? "direct connections only" : "relay allowed"}.`;
      const memberRows = p.members
        .map((m) => {
          const name = m.handle ? `@${escapeHtml(m.handle)}` : `#${m.account_id}`;
          const devices = m.devices.map(describePartyDevice);
          if (m.has_browser && !m.devices.some((d) => String(d.client_kind).toLowerCase() === "web")) {
            devices.push("browser");
          }
          const isOnline = m.online_count > 0;
          const removeBtn =
            p.is_leader && !isSolo && m.account_id !== snap.account_id
              ? ` <button class="secondary small" type="button" data-party-action="kick" data-account-id="${m.account_id}" data-party-js hidden>Remove</button>`
              : "";
          return `<li><span class="sq ${isOnline ? "sq-live" : "sq-open"}" aria-hidden="true"></span><span><strong>${name}</strong>${m.is_leader ? " (host)" : ""}${devices.length > 0 ? ` <span class="note">${escapeHtml(devices.join("; "))}</span>` : ""}</span>${removeBtn}</li>`;
        })
        .join("");
      const inviteRows = p.active_invites
        .map((inv) => {
          const target = inv.target_handle
            ? `for <strong>@${escapeHtml(inv.target_handle)}</strong>`
            : inv.target_account_id !== null
              ? `for account <code>${inv.target_account_id}</code>`
              : "link";
          return `<li><span>Invite <code>#${inv.invite_id}</code> ${target}, used ${inv.use_count} of ${inv.max_uses}, expires <code>${escapeHtml(formatUtc(inv.expires_at_ms))}</code></span> <button class="secondary small" type="button" data-party-action="revoke" data-invite-id="${inv.invite_id}" data-party-js hidden>Revoke</button></li>`;
        })
        .join("");
      const actions: string[] = [];
      if (canUseBrowserRooms) {
        actions.push(`<a class="primary small" href="/p/${p.party_id}">Open</a>`);
      }
      actions.push(
        `<form method="POST" action="/account/parties/leave" class="portal-inline">
            <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.partyLeave)}">
            <input type="hidden" name="party_id" value="${p.party_id}">
            <button class="secondary small" type="submit">Leave</button>
          </form>`,
      );
      if (p.is_leader) {
        actions.push(
          `<form method="POST" action="/account/parties/disband" class="portal-inline">
            <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.partyDisband)}">
            <input type="hidden" name="party_id" value="${p.party_id}">
            <button class="secondary small" type="submit">Disband</button>
          </form>`,
        );
      }
      const manageHtml = p.is_leader
        ? `<details class="party-manage" data-party-js hidden>
          <summary>Manage</summary>
          <form class="portal-friend-form" data-party-action="rename">
            <label class="trap" for="party-rename-${p.party_id}">New name</label>
            <input id="party-rename-${p.party_id}" type="text" name="name" maxlength="64" value="${escapeHtml(p.name)}" required autocomplete="off" spellcheck="false">
            <button class="secondary small" type="submit">Rename</button>
          </form>
          <form class="portal-friend-form" data-party-action="invite">
            <label class="trap" for="party-invite-${p.party_id}">Handle to invite</label>
            <input id="party-invite-${p.party_id}" type="text" name="handle" placeholder="@handle" minlength="3" maxlength="33" autocomplete="off" spellcheck="false">
            <button class="secondary small" type="submit">Invite by handle</button>${
              p.e2ee_mode === 0
                ? `
            <button class="secondary small" type="button" data-party-action="invite-link">Create single-use invite link</button>`
                : ""
            }
          </form>
          <p class="party-link" data-party-link hidden><code class="portal-wrap" data-party-link-url></code> <button class="secondary small" type="button" data-party-action="copy-link">Copy</button></p>
          ${
            isSolo
              ? `<p class="note" data-party-solo-only>Inviting someone turns this solo party into a multiplayer party.</p>
          <button class="secondary small" type="button" data-party-action="kind" data-kind="multi" data-party-solo-only>Make it a multiplayer party</button>`
              : `<button class="secondary small" type="button" data-party-action="kind" data-kind="solo">Make it a solo party</button>
          <p class="note">A party can go solo once you are its only member. Its outstanding invites are revoked.</p>`
          }
        </details>`
        : "";
      return `<li class="party-item" data-party-id="${p.party_id}">
        <div class="party-head">
          <h3 class="party-name">${escapeHtml(p.name)}</h3>
          <span class="pill${isSolo ? "" : " pill-burner"}" data-party-kind>${isSolo ? "solo" : "multiplayer"}</span>
          ${p.e2ee_mode === 1 ? '<span class="pill pill-live">end-to-end encrypted</span>' : '<span class="pill">server-hosted, not end-to-end encrypted</span>'}
          <code>#${p.party_id}</code>
        </div>
        <p class="note">Host ${hostStr}${p.is_leader ? " (you)" : ""}. ${p.device_count} of ${p.max_members} devices, ${p.online_device_count} online. ${settings} Started <code>${escapeHtml(formatUtc(p.created_at_ms))}</code>.</p>
        ${memberRows ? `<ul class="party-members">${memberRows}</ul>` : ""}
        ${inviteRows ? `<ul class="party-invites">${inviteRows}</ul>` : ""}
        <div class="portal-row-actions">${actions.join("")}</div>
        ${manageHtml}
        <p class="note" data-party-status role="status" hidden></p>
      </li>`;
    })
    .join("");

  const listHtml =
    snap.active_parties.length === 0
      ? `<p class="note">No parties yet.${canUseBrowserRooms ? " Start one here, or" : " Start one"} from <code>blackbird online party create</code> or <code>mp-outpost party create</code>.</p>`
      : `<ul class="party-list">${partyItems}</ul>`;

  return `<section class="portal-card" id="mp-parties" aria-labelledby="parties-heading" data-csrf="${escapeHtml(csrfTokens.partyApi)}">
    <h2 id="parties-heading">Parties (${snap.active_parties.length})</h2>
    <p class="note">Solo parties: <strong data-party-quota="solo">${q.solo.used} of ${q.solo.max}</strong>. Multiplayer parties: <strong data-party-quota="multi">${q.multi.used} of ${q.multi.max}</strong>. A solo party is yours alone: your own machines, agents and browser tabs. Inviting someone turns it into a multiplayer party.</p>
    ${createHtml}
    <p class="note" data-party-status role="status" hidden></p>
    ${listHtml}
  </section>`;
}

function renderDashboard(
  snap: PortalAccountSnapshot,
  csrfTokens: DashboardCsrfTokens,
  mintNonce: string,
  notice: string | null,
  liveStats?: { ok: boolean; online: number } | null,
): string {
  const nowMs = Date.now();
  const noticeHtml = notice
    ? `<aside class="callout" role="status"><p>${escapeHtml(notice)}</p></aside>`
    : "";

  const approverLabel = snap.current_session.approved_by_root
    ? "root key (.root)"
    : snap.current_session.approved_passkey_id !== null
      ? `passkey #${snap.current_session.approved_passkey_id}`
      : `device #${snap.current_session.approved_device_id ?? "?"}`;

  const canRevokeDevices = snap.custody_mode === 0 || snap.current_session.approved_by_root;
  const deviceRows = snap.devices
    .map((d) => {
      const state =
        d.revoked_at_ms !== null
          ? "Revoked"
          : d.cwt_expires_ms <= nowMs
            ? "Sign-in expired"
            : "Active";
      const label = d.label ? escapeHtml(d.label) : '<span class="note">(unlabeled)</span>';
      const actionCell =
        d.revoked_at_ms !== null
          ? '<span class="note">Revoked</span>'
          : canRevokeDevices
            ? `<form method="POST" action="/account/devices/revoke" class="portal-inline">
                <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.deviceRevoke)}">
                <input type="hidden" name="device_id" value="${d.device_id}">
                <button class="secondary small" type="submit">Revoke</button>
              </form>`
            : '<span class="note">Use CLI root key</span>';
      return `<tr>
        <td><code>${d.device_id}</code></td>
        <td>${label}</td>
        <td>${escapeHtml(state)}</td>
        <td>${d.pop_verified ? "Verified" : "Pending"}</td>
        <td><code>${escapeHtml(formatUtc(d.cwt_expires_ms))}</code></td>
        <td>${actionCell}</td>
      </tr>`;
    })
    .join("");

  const incomingReqs = snap.social_edges.filter((e) => e.state === 2);
  const mutualFriends = snap.social_edges.filter((e) => e.state === 0);
  const outgoingReqs = snap.social_edges.filter((e) => e.state === 1);
  const blockedPeers = snap.social_edges.filter((e) => e.state === 3);

  const fmtHandle = (h: string | null): string =>
    h ? `<strong>@${escapeHtml(h)}</strong>` : '<span class="note">(unavailable)</span>';

  const incomingHtml =
    incomingReqs.length === 0
      ? ""
      : `<h3>Incoming Friend Requests (${incomingReqs.length})</h3>
      <div class="portal-table-wrap"><table class="portal-table">
        <thead><tr><th>Handle</th><th>Account ID</th><th>Safety Number</th><th>Actions</th></tr></thead>
        <tbody>${incomingReqs
          .map((e) => {
            const sn = e.peer_safety_number
              ? `<code class="portal-sn-inline">${escapeHtml(e.peer_safety_number)}</code>`
              : '<span class="note">—</span>';
            return `<tr>
              <td>${fmtHandle(e.peer_handle)}</td>
              <td><code>${e.peer_account_id}</code></td>
              <td>${sn}</td>
              <td><div class="portal-row-actions">
                ${renderPeerActionForm("/account/friends/accept", csrfTokens.friendAccept, e.peer_account_id, "Accept", true)}
                ${renderPeerActionForm("/account/friends/remove", csrfTokens.friendRemove, e.peer_account_id, "Decline")}
                ${renderPeerActionForm("/account/friends/block", csrfTokens.friendBlock, e.peer_account_id, "Block")}
              </div></td>
            </tr>`;
          })
          .join("")}</tbody>
      </table></div>`;

  const mutualHtml =
    mutualFriends.length === 0
      ? `<p class="note">No friends yet. Add someone by handle above.</p>`
      : `<h3>Mutual friends (${mutualFriends.length})</h3>
      <div class="portal-table-wrap"><table class="portal-table">
        <thead><tr><th>Handle</th><th>Status</th><th>Safety Number</th><th>Actions</th></tr></thead>
        <tbody>${mutualFriends
          .map((e) => {
            const sn = e.peer_safety_number
              ? `<code class="portal-sn-inline">${escapeHtml(e.peer_safety_number)}</code>`
              : '<span class="note">—</span>';
            const handleCell = e.peer_handle
              ? `<a href="/@${escapeHtml(e.peer_handle)}">${fmtHandle(e.peer_handle)}</a>`
              : fmtHandle(e.peer_handle);
            return `<tr>
              <td>${handleCell}<br><span class="note"><code>${e.peer_account_id}</code></span></td>
              <td>${renderPresenceBadge(e.presence_status, e.joinable_party_id, e.peer_handle)}</td>
              <td>${sn}</td>
              <td><div class="portal-row-actions">
                ${renderPeerActionForm("/account/friends/remove", csrfTokens.friendRemove, e.peer_account_id, "Remove")}
                ${renderPeerActionForm("/account/friends/block", csrfTokens.friendBlock, e.peer_account_id, "Block")}
              </div></td>
            </tr>`;
          })
          .join("")}</tbody>
      </table></div>`;

  const outgoingHtml =
    outgoingReqs.length === 0
      ? ""
      : `<h3>Sent requests (${outgoingReqs.length})</h3>
      <div class="portal-table-wrap"><table class="portal-table">
        <thead><tr><th>Handle</th><th>Account ID</th><th>Sent</th><th>Actions</th></tr></thead>
        <tbody>${outgoingReqs
          .map((e) => `<tr>
              <td>${fmtHandle(e.peer_handle)}</td>
              <td><code>${e.peer_account_id}</code></td>
              <td><code>${escapeHtml(formatUtc(e.updated_at_ms))}</code></td>
              <td><div class="portal-row-actions">
                ${renderPeerActionForm("/account/friends/remove", csrfTokens.friendRemove, e.peer_account_id, "Cancel")}
                ${renderPeerActionForm("/account/friends/block", csrfTokens.friendBlock, e.peer_account_id, "Block")}
              </div></td>
            </tr>`)
          .join("")}</tbody>
      </table></div>`;

  const blockedHtml =
    blockedPeers.length === 0
      ? ""
      : `<h3>Blocked (${blockedPeers.length})</h3>
      <div class="portal-table-wrap"><table class="portal-table">
        <thead><tr><th>Handle</th><th>Account ID</th><th>Updated</th><th>Action</th></tr></thead>
        <tbody>${blockedPeers
          .map((e) => `<tr>
              <td>${fmtHandle(e.peer_handle)}</td>
              <td><code>${e.peer_account_id}</code></td>
              <td><code>${escapeHtml(formatUtc(e.updated_at_ms))}</code></td>
              <td><div class="portal-row-actions">
                ${renderPeerActionForm("/account/friends/unblock", csrfTokens.friendUnblock, e.peer_account_id, "Unblock")}
              </div></td>
            </tr>`)
          .join("")}</tbody>
      </table></div>`;

  const partiesCardHtml = renderPartiesCard(snap, csrfTokens);

  const sessionRows = snap.web_sessions
    .map((s) => {
      const by = s.approved_by_root
        ? "root key"
        : s.approved_passkey_id !== null
          ? `passkey #${s.approved_passkey_id}`
          : `device #${s.approved_device_id ?? "?"}`;
      const originParts = [s.requester_client, s.requester_country].filter(Boolean);
      const originText = originParts.length > 0 ? originParts.join(" · ") : "Unknown client";
      const badge = s.is_current ? " <strong>(this browser)</strong>" : "";
      const canRevoke = snap.current_session.approved_by_root || !s.approved_by_root || s.is_current;
      const actionCell = canRevoke
        ? `<form method="POST" action="/account/sessions/revoke" class="portal-inline">
            <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.revoke)}">
            <input type="hidden" name="session_id" value="${s.session_id}">
            <button class="secondary small" type="submit">Revoke</button>
          </form>`
        : '<span class="note">Root-protected</span>';
      return `<tr>
        <td><code>${s.session_id}</code>${badge}</td>
        <td>${escapeHtml(by)}</td>
        <td>${escapeHtml(originText)}</td>
        <td><code>${escapeHtml(formatUtc(s.expires_at_ms))}</code></td>
        <td>${actionCell}</td>
      </tr>`;
    })
    .join("");

  const isOnlyCloudPasskey =
    snap.custody_mode === 0 && snap.passkeys.length <= 1 && !snap.recovery_email_masked;
  const passkeyRows =
    snap.passkeys.length === 0
      ? `<p class="note">No passkeys yet. Add one from your device, password manager or security key.</p>`
      : `<div class="portal-table-wrap"><table class="portal-table">
        <thead><tr><th>Label</th><th>Algorithm</th><th>Type</th><th>Last used</th><th>Action</th></tr></thead>
        <tbody>${snap.passkeys
          .map((pk) => {
            const algName = pk.alg === -7 ? "ES256 (P-256)" : pk.alg === -8 ? "EdDSA (Ed25519)" : String(pk.alg);
            const syncType = pk.backed_up ? "Synced passkey" : "Device-bound";
            const actionCell = isOnlyCloudPasskey
              ? '<span class="note">Add a recovery email or another passkey before removing this one.</span>'
              : `<form method="POST" action="/account/passkey/delete" class="portal-inline">
                  <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.passkeyDelete)}">
                  <input type="hidden" name="passkey_id" value="${pk.passkey_id}">
                  <button class="secondary small" type="submit">Remove</button>
                </form>`;
            return `<tr>
              <td><strong>${escapeHtml(pk.label || "Passkey")}</strong><br><span class="note"><code>#${pk.passkey_id}</code></span></td>
              <td><code>${escapeHtml(algName)}</code></td>
              <td>${escapeHtml(syncType)}</td>
              <td><code>${escapeHtml(formatUtc(pk.last_used_at_ms))}</code></td>
              <td>${actionCell}</td>
            </tr>`;
          })
          .join("")}</tbody>
      </table></div>`;

  const q = snap.invite_quota;
  const canMintInvite = q.remaining_total > 0 && q.active_count < q.max_active;
  const inviteFormHtml =
    q.max_total === 0
      ? `<p class="note">Your account has no referral invites. People can sign up directly at <a href="/login">multiplayer.tech/login</a>.</p>`
      : canMintInvite
        ? `<form method="POST" action="/account/invites/mint" class="portal-actions">
            <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.inviteMint)}">
            <input type="hidden" name="mint_nonce" value="${escapeHtml(mintNonce)}">
            <button class="primary small" type="submit">Create single-use invite (expires in 7 days)</button>
          </form>
          <p class="note">You can create <code>${q.remaining_total}</code> more invites out of <code>${q.max_total}</code> total. Revoking an unused invite still counts toward that total. Active invites: <code>${q.active_count}/${q.max_active}</code>.</p>`
        : `<p class="note">Lifetime quota: <code>${q.remaining_total}</code> of <code>${q.max_total}</code> remaining · Active invites: <code>${q.active_count}/${q.max_active}</code>. ${q.remaining_total === 0 ? "You’ve used all your referral invites." : "Wait for someone to use an invite or revoke an unused one before creating another."}</p>`;

  const issuedInvitesHtml =
    snap.issued_invites.length === 0
      ? ""
      : `<div class="portal-table-wrap"><table class="portal-table">
          <thead><tr><th>Invite ID</th><th>Status</th><th>Expires</th><th>Redeemed By</th><th>Action</th></tr></thead>
          <tbody>${snap.issued_invites
            .map((inv) => {
              const badgeCls =
                inv.status === "active"
                  ? "pill-live"
                  : inv.status === "used"
                    ? "pill-burner"
                    : "";
              const redeemedCell = inv.redeemed_handle
                ? `<strong>@${escapeHtml(inv.redeemed_handle)}</strong>`
                : '<span class="note">—</span>';
              const actionCell =
                inv.status === "active"
                  ? `<form method="POST" action="/account/invites/revoke" class="portal-inline">
                      <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.inviteRevoke)}">
                      <input type="hidden" name="invite_id" value="${inv.invite_id}">
                      <button class="secondary small" type="submit">Revoke</button>
                    </form>`
                  : '<span class="note">—</span>';
              return `<tr>
                <td><code>${inv.invite_id}</code></td>
                <td><span class="pill ${badgeCls}">${escapeHtml(inv.status)}</span></td>
                <td><code>${escapeHtml(formatUtc(inv.expires_at_ms))}</code></td>
                <td>${redeemedCell}</td>
                <td>${actionCell}</td>
              </tr>`;
            })
            .join("")}</tbody>
        </table></div>`;

  const fmtExtPol = (p: number): string =>
    p === 0 ? "No outside guests" : p === 1 ? "Approved guests only" : "Allow outside guests";
  const fmtOrgRole = (r: number): string => (r === 2 ? "Owner" : r === 1 ? "Admin" : "Member");

  const orgsSectionHtml =
    snap.orgs.length === 0
      ? ""
      : `<section class="portal-card card-titanium" aria-labelledby="orgs-heading">
          <h2 id="orgs-heading">Organizations and groups (${snap.orgs.length})</h2>
          <p class="note">Groups inherit their parent’s rules for guests and relays. They can make those rules stricter. Changing a policy or offboarding a member immediately removes anyone who no longer qualifies from active parties.</p>
          ${snap.orgs
            .map((org) => {
              const oCsrf = csrfTokens.orgs[org.org_id];
              const canOwnerMutate = org.my_role === 2 && snap.is_owner_trusted && oCsrf !== undefined;
              const ownerForm =
                org.my_role === 2
                  ? canOwnerMutate
                    ? `<form method="POST" action="/account/orgs/policy" class="portal-actions" style="flex-wrap:wrap;gap:0.5rem">
                        <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.policy)}">
                        <input type="hidden" name="org_id" value="${org.org_id}">
                        <select name="external_policy" aria-label="Third-party policy for ${escapeHtml(org.slug)}">
                          <option value="0"${org.external_policy === 0 ? " selected" : ""}>No outside guests</option>
                          <option value="1"${org.external_policy === 1 ? " selected" : ""}>Approved guests only</option>
                          <option value="2"${org.external_policy === 2 ? " selected" : ""}>Allow outside guests</option>
                        </select>
                        <label style="display:inline-flex;align-items:center;gap:0.35rem;font-size:0.88rem">
                          <input type="checkbox" name="require_force_relays" value="1"${org.require_force_relays ? " checked" : ""}> Force Relays
                        </label>
                        <button class="primary small" type="submit">Update Org Policy</button>
                      </form>`
                    : `<p class="note">Owner-level controls require signing in with your <code>.root</code> key or a root-enrolled Passkey.</p>`
                  : "";
              const groupRows = org.groups
                .map((g) => {
                  const indent = "&nbsp;&nbsp;".repeat(g.depth);
                  const canEditGrp = (org.my_role >= 1 || g.my_group_role === 1) && oCsrf !== undefined;
                  const grpForm = canEditGrp
                    ? `<form method="POST" action="/account/orgs/group-policy" class="portal-inline">
                        <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.groupPolicy)}">
                        <input type="hidden" name="org_id" value="${org.org_id}">
                        <input type="hidden" name="group_id" value="${g.group_id}">
                        <select name="external_policy" aria-label="Policy for ${escapeHtml(g.slug)}">
                          <option value="0"${g.effective_external_policy === 0 ? " selected" : ""}>No outside guests</option>
                          <option value="1"${g.effective_external_policy === 1 ? " selected" : ""}>Approved guests only</option>
                          ${org.my_role >= 1 ? `<option value="2"${g.effective_external_policy === 2 ? " selected" : ""}>Allow 3rd</option>` : ""}
                        </select>
                        <label style="display:inline-flex;align-items:center;gap:0.25rem;font-size:0.82rem">
                          <input type="checkbox" name="require_force_relays" value="1"${g.require_force_relays === 1 || org.require_force_relays ? " checked" : ""}> Force Relays
                        </label>
                        <button class="secondary small" type="submit">Apply</button>
                      </form>`
                    : '<span class="note">—</span>';
                  return `<tr>
                    <td>${indent}<strong>${escapeHtml(g.display_name)}</strong> <span class="note"><code>${escapeHtml(g.slug)}</code></span></td>
                    <td><span class="pill">${escapeHtml(fmtExtPol(g.effective_external_policy))}</span></td>
                    <td>${grpForm}</td>
                  </tr>`;
                })
                .join("");
              const memberRows =
                org.members.length === 0 || !oCsrf
                  ? ""
                  : `<div class="portal-table-wrap"><table class="portal-table">
                      <thead><tr><th>Member</th><th>Role</th><th>Action</th></tr></thead>
                      <tbody>${org.members
                        .map((m) => {
                          const canOffboard =
                            (org.my_role === 2 && snap.is_owner_trusted) ||
                            (org.my_role >= 1 && m.role === 0);
                          const act = canOffboard
                            ? `<form method="POST" action="/account/orgs/offboard" class="portal-inline">
                                <input type="hidden" name="csrf" value="${escapeHtml(oCsrf.offboard)}">
                                <input type="hidden" name="org_id" value="${org.org_id}">
                                <input type="hidden" name="target_account_id" value="${m.account_id}">
                                <button class="secondary small" type="submit">Offboard</button>
                              </form>`
                            : '<span class="note">—</span>';
                          return `<tr><td><strong>@${escapeHtml(m.handle ?? String(m.account_id))}</strong></td><td><span class="pill">${fmtOrgRole(m.role)}</span></td><td>${act}</td></tr>`;
                        })
                        .join("")}</tbody>
                    </table></div>`;
              const groupById = new Map(org.groups.map((g) => [g.group_id, g]));
              const createGroupHtml =
                org.my_role >= 1 && oCsrf !== undefined
                  ? `<form method="POST" action="/account/orgs/group-create" class="portal-actions" style="flex-wrap:wrap;gap:0.5rem;margin-top:0.75rem">
                      <input type="hidden" name="csrf" value="${escapeHtml(oCsrf.groupCreate)}">
                      <input type="hidden" name="org_id" value="${org.org_id}">
                      <input type="text" name="slug" placeholder="group-slug (e.g. sec)" required minlength="2" maxlength="32" autocomplete="off" style="max-width:11rem">
                      <input type="text" name="display_name" placeholder="Display name" required maxlength="80" autocomplete="off" style="max-width:13rem">
                      <select name="parent_group_id" aria-label="Parent group">
                        <option value="">Top-level group</option>
                        ${org.groups.map((g) => `<option value="${g.group_id}">Under ${escapeHtml(g.slug)}</option>`).join("")}
                      </select>
                      <select name="external_policy" aria-label="Initial 3rd-party policy">
                        <option value="">Inherit parent</option>
                        <option value="0">No outside guests</option>
                        <option value="1">Approved guests only</option>
                        <option value="2">Allow outside guests</option>
                      </select>
                      <button class="secondary small" type="submit">Create group</button>
                    </form>`
                  : "";
              const relaysHtml =
                org.allowed_relays.length === 0 && !canOwnerMutate
                  ? ""
                  : `<div style="margin-top:0.85rem">
                      <h4 style="margin:0 0 0.4rem;font-size:0.95rem">Organization relays (${org.allowed_relays.length}/4)</h4>
                      ${
                        org.allowed_relays.length === 0
                          ? `<p class="note">By default, parties use Multiplayer’s regional relays. Owners in a root-trusted session can add up to four HTTPS relays hosted by their organization.</p>`
                          : `<div class="portal-table-wrap"><table class="portal-table">
                              <thead><tr><th>Relay Origin</th>${canOwnerMutate ? "<th>Action</th>" : ""}</tr></thead>
                              <tbody>${org.allowed_relays
                                .map(
                                  (r) => `<tr>
                                    <td><code>${escapeHtml(r)}</code></td>
                                    ${
                                      canOwnerMutate
                                        ? `<td><form method="POST" action="/account/orgs/relay-remove" class="portal-inline">
                                            <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.relayRemove)}">
                                            <input type="hidden" name="org_id" value="${org.org_id}">
                                            <input type="hidden" name="relay_url" value="${escapeHtml(r)}">
                                            <button class="secondary small" type="submit">Remove</button>
                                          </form></td>`
                                        : ""
                                    }
                                  </tr>`,
                                )
                                .join("")}</tbody>
                            </table></div>`
                      }
                      ${
                        canOwnerMutate && org.allowed_relays.length < 4
                          ? `<form method="POST" action="/account/orgs/relay-add" class="portal-actions" style="flex-wrap:wrap;gap:0.5rem;margin-top:0.5rem">
                              <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.relayAdd)}">
                              <input type="hidden" name="org_id" value="${org.org_id}">
                              <input type="url" name="relay_url" placeholder="https://relay.yourcorp.com" required maxlength="100" autocomplete="off" style="min-width:16rem">
                              <button class="secondary small" type="submit">Add relay</button>
                            </form>`
                          : ""
                      }
                    </div>`;
              const adminGroups = org.groups.filter((g) => org.my_role >= 1 || g.my_group_role === 1);
              const canManageGuests = (org.my_role >= 1 || adminGroups.length > 0) && oCsrf !== undefined;
              const guestRowsHtml =
                org.guests.length === 0
                  ? `<p class="note">No outside guests have temporary access.</p>`
                  : `<div class="portal-table-wrap"><table class="portal-table">
                      <thead><tr><th>Guest</th><th>Scope</th><th>Expires</th>${canManageGuests ? "<th>Action</th>" : ""}</tr></thead>
                      <tbody>${org.guests
                        .map((gu) => {
                          const scopeLabel =
                            gu.group_id === null
                              ? "Org-wide"
                              : `Group ${escapeHtml(groupById.get(gu.group_id)?.slug ?? `#${gu.group_id}`)}`;
                          const canRevokeThis =
                            canManageGuests &&
                            (org.my_role >= 1 ||
                              (gu.group_id !== null &&
                                adminGroups.some((ag) => ag.group_id === gu.group_id)));
                          return `<tr>
                            <td><strong>@${escapeHtml(gu.handle ?? String(gu.account_id))}</strong></td>
                            <td><span class="pill">${scopeLabel}</span></td>
                            <td><code>${escapeHtml(formatUtc(gu.expires_at_ms))}</code></td>
                            ${
                              canManageGuests
                                ? `<td>${
                                    canRevokeThis
                                      ? `<form method="POST" action="/account/orgs/guest-revoke" class="portal-inline">
                                          <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.guestRevoke)}">
                                          <input type="hidden" name="org_id" value="${org.org_id}">
                                          <input type="hidden" name="guest_grant_id" value="${gu.guest_grant_id}">
                                          <button class="secondary small" type="submit">Revoke</button>
                                        </form>`
                                      : '<span class="note">—</span>'
                                  }</td>`
                                : ""
                            }
                          </tr>`;
                        })
                        .join("")}</tbody>
                    </table></div>`;
              const guestSectionHtml =
                !canManageGuests && org.guests.length === 0
                  ? ""
                  : `<div style="margin-top:0.85rem">
                      <h4 style="margin:0 0 0.4rem;font-size:0.95rem">Temporary External Guests (${org.guests.length})</h4>
                      ${guestRowsHtml}
                      ${
                        canManageGuests
                          ? `<form method="POST" action="/account/orgs/guest-grant" class="portal-actions" style="flex-wrap:wrap;gap:0.5rem;margin-top:0.5rem">
                              <input type="hidden" name="csrf" value="${escapeHtml(oCsrf!.guestGrant)}">
                              <input type="hidden" name="org_id" value="${org.org_id}">
                              <input type="text" name="handle" placeholder="@guest_handle" required minlength="3" maxlength="33" autocomplete="off" style="max-width:11rem">
                              <select name="group_id" aria-label="Guest scope">
                                ${org.my_role >= 1 ? '<option value="">Org-wide</option>' : ""}
                                ${adminGroups.map((g) => `<option value="${g.group_id}">Group: ${escapeHtml(g.slug)}</option>`).join("")}
                              </select>
                              <select name="ttl_hours" aria-label="Guest duration">
                                <option value="4">4 hours</option>
                                <option value="24" selected>24 hours</option>
                                <option value="72">3 days</option>
                                <option value="168">7 days</option>
                                <option value="720">30 days</option>
                              </select>
                              <button class="secondary small" type="submit">Grant Guest</button>
                            </form>`
                          : ""
                      }
                    </div>`;
              return `<div style="margin-top:1rem;padding-top:1rem;border-top:1px solid var(--border)">
                <div class="card-head">
                  <h3 style="margin:0">${escapeHtml(org.display_name)} <span class="note"><code>${escapeHtml(org.slug)}</code></span></h3>
                  <div>
                    <span class="pill pill-live">${fmtOrgRole(org.my_role)}</span>
                    <span class="pill">${escapeHtml(fmtExtPol(org.external_policy))}</span>
                    <span class="pill">${org.active_seats}/${org.max_seats} SEATS</span>
                  </div>
                </div>
                ${ownerForm}
                ${org.groups.length > 0 ? `<div class="portal-table-wrap"><table class="portal-table"><thead><tr><th>Group</th><th>Effective Policy</th><th>Update</th></tr></thead><tbody>${groupRows}</tbody></table></div>` : ""}
                ${createGroupHtml}
                ${relaysHtml}
                ${guestSectionHtml}
                ${memberRows}
              </div>`;
            })
            .join("")}
        </section>`;

  const recoveryEmailCardHtml =
    snap.custody_mode !== 0
      ? `<section class="portal-card card-titanium" aria-labelledby="recovery-email-heading">
    <div class="card-head">
      <h2 id="recovery-email-heading" style="margin:0">Account recovery</h2>
      <span class="pill pill-live">Self-custody</span>
    </div>
    <p class="note">Your root key stays on your machines. Email recovery is unavailable for self-custody accounts. To recover access, use a passkey, your offline recovery key, or the encrypted <code>.mpkey</code> backup described below.</p>
  </section>`
      : `<section class="portal-card card-titanium" aria-labelledby="recovery-email-heading">
    <div class="card-head">
      <h2 id="recovery-email-heading" style="margin:0">Recovery email</h2>
      ${snap.recovery_email_masked ? '<span class="pill pill-live">Linked</span>' : '<span class="pill">Recommended</span>'}
    </div>
    ${
      snap.recovery_email_masked
        ? `<p>Linked recovery email: <code>${escapeHtml(snap.recovery_email_masked)}</code>. If you lose a device, <a href="/login">sign in</a> using a code sent to that inbox and add a new passkey.</p>
    ${
      snap.passkeys.length > 0
        ? `<form method="POST" action="/account/email/remove" class="portal-actions" style="margin-bottom:0.75rem">
        <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.emailRemove)}">
        <button class="secondary small" type="submit">Remove recovery email</button>
      </form>`
        : `<p class="note">Add a passkey before removing your recovery email.</p>`
    }`
        : `<p class="note">No recovery email linked yet. Add one to sign in with a code sent to that inbox.</p>`
    }
    <form id="mp-account-email-start-form" class="portal-friend-form">
      <input type="hidden" name="csrf_email_start" value="${escapeHtml(csrfTokens.emailStart)}">
      <label class="trap" for="recovery-email-input">Recovery email</label>
      <input id="recovery-email-input" type="email" name="email" placeholder="you@example.com" required maxlength="254" autocomplete="email">
      <button id="mp-account-email-start-btn" class="primary small" type="submit">${snap.recovery_email_masked ? "Change recovery email" : "Link recovery email"}</button>
    </form>
    <form id="mp-account-email-verify-form" class="portal-friend-form" hidden>
      <input type="hidden" name="csrf_email_verify" value="${escapeHtml(csrfTokens.emailVerify)}">
      <label class="trap" for="recovery-email-code-input">6-digit code</label>
      <input id="recovery-email-code-input" type="text" name="code" placeholder="6-digit code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code">
      <button id="mp-account-email-verify-btn" class="primary small" type="submit">Verify and link</button>
    </form>
    <p id="mp-account-email-status" class="note" role="status" hidden></p>
  </section>`;

  const hasActiveParty = snap.active_party_ids.length > 0;
  const passkeyRecoveryNudgeHtml =
    snap.custody_mode === 0 && !snap.recovery_email_masked
      ? `<aside class="callout" role="status" style="border-color:rgba(242,140,58,0.65);background:rgba(242,140,58,0.08)">
    <p><strong>Recover your account by email.</strong> If you lose this device, you can sign in as <code>@${escapeHtml(snap.handle)}</code> with a code sent to your verified inbox. <a href="#recovery-email-heading">Add a recovery email</a>.</p>
  </aside>`
      : "";

  const startPartyActionHtml =
    snap.custody_mode === 0
      ? `<button id="mp-start-party-btn" class="primary small" type="button" data-csrf="${escapeHtml(csrfTokens.partyCreate)}">Start a party</button>${
          hasActiveParty
            ? ` <a class="secondary small" href="/p/${snap.active_party_ids[0]}">Open your party</a>`
            : ""
        }`
      : "";

  const oauthProviderName = (p: "github" | "google" | "x"): string =>
    p === "github" ? "GitHub" : p === "google" ? "Google" : "X";
  const linkedByProvider = new Map(snap.oauth_identities.map((o) => [o.provider, o]));
  const showOAuthCard =
    snap.custody_mode === 0 &&
    (snap.configured_oauth_providers.length > 0 || snap.oauth_identities.length > 0);
  const oauthCardHtml = !showOAuthCard
    ? ""
    : `<section class="portal-card" aria-labelledby="oauth-heading">
    <div class="card-head">
      <h2 id="oauth-heading" style="margin:0">Connected accounts (OAuth)</h2>
      <span class="pill">${snap.oauth_identities.length} linked</span>
    </div>
    <p class="note">Connect a provider to sign in with that account. We match on the provider’s account ID. Accounts with the same email address stay separate.</p>
    <div class="portal-table-wrap"><table class="portal-table">
      <thead><tr><th>Provider</th><th>Status</th><th>Action</th></tr></thead>
      <tbody>${(["github", "google", "x"] as const)
        .filter((p) => linkedByProvider.has(p) || snap.configured_oauth_providers.includes(p))
        .map((p) => {
          const linked = linkedByProvider.get(p);
          const linkCsrf =
            p === "github"
              ? csrfTokens.oauthLinkGithub
              : p === "google"
                ? csrfTokens.oauthLinkGoogle
                : csrfTokens.oauthLinkX;
          const statusCell = linked
            ? `<span class="pill pill-live">Connected</span> ${linked.provider_label ? `<code>${escapeHtml(linked.provider_label)}</code>` : ""}`
            : `<span class="note">Not connected</span>`;
          const actionCell = linked
            ? `<form method="POST" action="/account/oauth/unlink" class="portal-inline">
                <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.oauthUnlink)}">
                <input type="hidden" name="provider" value="${p}">
                <button class="secondary small" type="submit">Unlink</button>
              </form>`
            : `<form method="POST" action="/login/oauth/${p}/start" class="portal-inline">
                <input type="hidden" name="csrf" value="${escapeHtml(linkCsrf)}">
                <input type="hidden" name="mode" value="link">
                <button class="primary small" type="submit">Link ${oauthProviderName(p)}</button>
              </form>`;
          return `<tr><td><strong>${oauthProviderName(p)}</strong></td><td>${statusCell}</td><td>${actionCell}</td></tr>`;
        })
        .join("")}</tbody>
    </table></div>
  </section>`;

  return renderLayout(
    `@${snap.handle}`,
    `  <div class="page-head">
    <h1>@${escapeHtml(snap.handle)}</h1>
    <p class="lede">Start a party and invite someone to join, or manage your friends, devices and passkeys.</p>
    <div class="portal-actions">
      ${startPartyActionHtml}
      <a class="secondary small" href="/connect/">Connect your agent</a>
      <form method="POST" action="/account/logout">
        <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.logout)}">
        <button class="secondary small" type="submit">Sign out</button>
      </form>
      <form method="POST" action="/account/sessions/revoke-all">
        <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.revokeAll)}">
        <button class="secondary small" type="submit">${snap.current_session.approved_by_root ? "Sign out of all browsers" : "Sign out of browsers with non-root sessions"}</button>
      </form>
    </div>
    <p id="mp-start-party-status" class="note" role="status" hidden></p>
  </div>
  ${passkeyRecoveryNudgeHtml}
  ${noticeHtml}

  <section class="portal-card card-accent" aria-labelledby="friends-heading">
    <h2 id="friends-heading">Friends (${mutualFriends.length}${incomingReqs.length > 0 ? `, ${incomingReqs.length} incoming` : ""})</h2>
    <p class="note">You can also see these friends with <code>blackbird online friends</code> or <code>mp-outpost friend</code>.</p>
    <form method="POST" action="/account/friends/add" class="portal-friend-form">
      <input type="hidden" name="csrf" value="${escapeHtml(csrfTokens.friendAdd)}">
      <label class="trap" for="friend-handle-input">Friend handle</label>
      <input id="friend-handle-input" type="text" name="handle" placeholder="@handle" required minlength="3" maxlength="33" autocomplete="off" spellcheck="false">
      <button class="primary small" type="submit">Add friend</button>
    </form>
    ${incomingHtml}
    ${mutualHtml}
    ${outgoingHtml}
    ${blockedHtml}
  </section>

  ${partiesCardHtml}

  <section class="portal-card" aria-labelledby="devices-heading">
    <h2 id="devices-heading">Signed-in devices (${snap.devices.length})</h2>
    <p class="note">These devices have signed in to your account. Revoking a device ends its sessions immediately.</p>
    <div class="portal-table-wrap"><table class="portal-table">
      <thead><tr><th>Device ID</th><th>Label</th><th>Status</th><th>Proof of possession</th><th>Sign-in expires</th><th>Action</th></tr></thead>
      <tbody>${deviceRows}</tbody>
    </table></div>
  </section>

  ${recoveryEmailCardHtml}
  ${oauthCardHtml}

  <section class="portal-card" aria-labelledby="passkeys-heading">
    <h2 id="passkeys-heading">Passkeys (${snap.passkeys.length} of 8)</h2>
    <p class="note">Add Touch ID, Face ID, 1Password, or a security key so signing into <code>multiplayer.tech</code> takes one tap.</p>
    <form id="mp-passkey-register-form" class="portal-friend-form">
      <input type="hidden" name="csrf_options" value="${escapeHtml(csrfTokens.passkeyRegOpt)}">
      <input type="hidden" name="csrf_verify" value="${escapeHtml(csrfTokens.passkeyRegVer)}">
      <label class="trap" for="passkey-label-input">Passkey label</label>
      <input id="passkey-label-input" type="text" name="label" placeholder="Label (e.g. MacBook Touch ID)" maxlength="64" autocomplete="off">
      <button id="mp-passkey-register-btn" class="primary small" type="submit">Add passkey</button>
    </form>
    <p id="mp-passkey-register-status" class="note" role="status" hidden></p>
    ${passkeyRows}
  </section>

  <section aria-labelledby="sessions-heading">
    <h2 id="sessions-heading">Browser sessions (${snap.web_sessions.length})</h2>
    <div class="portal-table-wrap"><table class="portal-table">
      <thead><tr><th>Session ID</th><th>Approved by</th><th>Client</th><th>Expires</th><th>Action</th></tr></thead>
      <tbody>${sessionRows}</tbody>
    </table></div>
  </section>
  ${orgsSectionHtml}

  <details class="disclosure" style="margin-top:1.5rem">
    <summary>Advanced settings and verification</summary>
    <div class="disclosure-body">
      <section class="portal-card card-titanium" aria-labelledby="identity-heading">
        <h2 id="identity-heading">Identity &amp; Safety Number</h2>
        <dl class="portal-dl">
          <dt>Handle</dt>
          <dd><code>@${escapeHtml(snap.handle)}</code></dd>
          <dt>Party invite links</dt>
          <dd>Hosts of server-hosted parties can create a single-use <code>clank.party/i/…</code> link in <a href="#parties-heading">Parties</a>.</dd>
          <dt>Account ID</dt>
          <dd><code>${snap.account_id}</code></dd>
          <dt>Safety Number</dt>
          <dd><pre class="portal-sn"><code>${escapeHtml(snap.safety_number)}</code></pre>
          <span class="note">Share out-of-band so peers can pin your identity with <code>mp-outpost peer trust ${snap.account_id}</code> or Blackbird <code>/online</code>.</span></dd>
          <dt>Root Ed25519 Public Key (Base64)</dt>
          <dd><code class="portal-wrap">${escapeHtml(snap.root_pubkey_b64)}</code></dd>
          <dt>Account created</dt>
          <dd><code>${escapeHtml(formatUtc(snap.created_at_ms))}</code></dd>
        </dl>
      </section>

      <section class="portal-card" aria-labelledby="portability-heading">
        <div class="card-head">
          <h2 id="portability-heading" style="margin:0;font-size:1.25rem">Link another device &amp; back up your Recovery Key</h2>
          <span class="pill pill-live">Self-custody</span>
        </div>
        <p class="note">For self-custody accounts holding a local Ed25519 root key, link new laptops or export an offline backup:</p>
        <div class="grid-2" style="margin-top:0.75rem">
          <div class="code-panel" style="margin:0">
            <div class="code-bar"><span>Link a device</span></div>
<pre><code># Primary machine (holds root key)
blackbird online devices link create --label &lt;machine&gt;
# or: mp-outpost device link create --label &lt;machine&gt;

# New machine
blackbird online devices link join &lt;XXXX-XXXX&gt; --label &lt;machine&gt;
# or: mp-outpost device link join &lt;XXXX-XXXX&gt; --label &lt;machine&gt;</code></pre>
          </div>
          <div class="code-panel" style="margin:0">
            <div class="code-bar"><span>Recovery Key &amp; Encrypted .mpkey Backup</span></div>
<pre><code># Save recovery key or encrypted .mpkey backup
blackbird online recovery-key
blackbird online export-mpkey --out ~/backup.mpkey

# Recover on a fresh machine if primary is lost
blackbird online recover --mpkey ~/backup.mpkey
# or: mp-outpost account recover --mpkey ~/backup.mpkey</code></pre>
          </div>
        </div>
      </section>

      <section class="portal-card" aria-labelledby="invites-heading">
        <div class="card-head">
          <h2 id="invites-heading" style="margin:0;font-size:1.25rem">Member invites (${q.remaining_total}/${q.max_total} left)</h2>
          <span class="pill ${canMintInvite ? "pill-live" : ""}">${q.active_count}/${q.max_active} active</span>
        </div>
        ${inviteFormHtml}
        ${issuedInvitesHtml}
      </section>
    </div>
  </details>`,
    true,
    { handle: snap.handle, logoutCsrf: csrfTokens.logout },
    liveStats,
  );
}

const KNOWN_GET_ROUTES = new Set([
  "/account",
  "/account/",
  "/account/me",
  "/account/online",
  "/account/login",
  "/account/passkey.js",
  "/account/api/parties",
  "/login",
  "/login/oauth/claim",
  "/login/oauth/github/callback",
  "/login/oauth/google/callback",
  "/login/oauth/x/callback",
]);
const KNOWN_POST_ROUTES = new Set([
  "/login/approve",
  "/login/signup/options",
  "/login/signup/verify",
  "/login/email/start",
  "/login/email/verify",
  "/login/oauth/github/start",
  "/login/oauth/google/start",
  "/login/oauth/x/start",
  "/login/oauth/claim",
  "/p/invite/stage",
  "/p/join",
  "/p/create",
  "/p/ticket",
  "/p/invites/mint",
  "/p/invites/revoke",
  "/p/kick",
  "/account/login/start",
  "/account/login/complete",
  "/account/login/cancel",
  "/account/logout",
  "/account/sessions/revoke",
  "/account/sessions/revoke-all",
  "/account/friends/add",
  "/account/friends/accept",
  "/account/friends/remove",
  "/account/friends/block",
  "/account/friends/unblock",
  "/account/parties/leave",
  "/account/parties/disband",
  "/account/api/parties/create",
  "/account/api/parties/update",
  "/account/api/parties/leave",
  "/account/api/parties/disband",
  "/account/api/parties/invite",
  "/account/api/parties/invites/revoke",
  "/account/api/parties/kick",
  "/account/api/parties/open",
  "/account/invites/mint",
  "/account/invites/revoke",
  "/account/orgs/policy",
  "/account/orgs/group-policy",
  "/account/orgs/group-create",
  "/account/orgs/offboard",
  "/account/orgs/guest-grant",
  "/account/orgs/guest-revoke",
  "/account/orgs/relay-add",
  "/account/orgs/relay-remove",
  "/account/passkey/login/options",
  "/account/passkey/login/verify",
  "/account/passkey/register/options",
  "/account/passkey/register/verify",
  "/account/passkey/delete",
  "/account/devices/revoke",
  "/account/email/start",
  "/account/email/verify",
  "/account/email/remove",
  "/account/oauth/unlink",
  "/account/room-handoff",
]);

const SHORT_INVITE_HOSTS = new Set(["clank.party"]);

async function routePortalRequest(request: Request, env: PortalEnv): Promise<Response> {
  const nowMs = Date.now();
  if (hasPathHygieneViolation(request.url)) {
    return htmlResponse(400, renderLayout("Bad request", "<h1>Bad request</h1><p>Invalid URL path.</p>"));
  }
  const url = new URL(request.url);
  const allowedHost = env.ALLOWED_PORTAL_HOST || "multiplayer.tech";
  const isShortInviteHost = SHORT_INVITE_HOSTS.has(url.host);
  if (url.protocol !== "https:" || (url.host !== allowedHost && !isShortInviteHost)) {
    return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"));
  }

  const path = url.pathname;
  const method = request.method;
  const isHead = method === "HEAD";
  const isGetOrHead = method === "GET" || isHead;

  const publicHandleMatch = path.match(/^\/@([A-Za-z0-9][A-Za-z0-9_-]{2,31})$/);
  const publicCodeRaw = path.match(/^\/p\/([A-Za-z0-9]{4})$/);
  const publicCode = publicCodeRaw ? normalizeRoomCode(publicCodeRaw[1]!) : null;
  const rootCodeRaw = path.match(/^\/([A-Za-z0-9]{4})$/);
  const publicRootCode = rootCodeRaw ? normalizeRoomCode(rootCodeRaw[1]!) : null;
  const shortFragmentInviteMatch = isShortInviteHost
    ? path.match(/^\/i\/([1-9][0-9]{0,15})$/)
    : null;
  const portalDirectInviteMatch = !isShortInviteHost
    ? path.match(/^\/i\/([1-9][0-9]{0,15})$/)
    : null;
  const fragmentInviteMatch = !isShortInviteHost
    ? path.match(/^\/p\/i\/([1-9][0-9]{0,15})$/)
    : null;
  const numericPartyRoomMatch = !isShortInviteHost
    ? path.match(/^\/p\/([1-9][0-9]{0,15})$/)
    : null;
  const isPublicPartyRoute =
    publicHandleMatch !== null || publicCode !== null || publicRootCode !== null;
  const isShortInviteRoot = isShortInviteHost && path === "/";

  // Short invite domain (clank.party) serves fragment-preserving 302 `/i/<party_id>` and invite-only holding page;
  // /account/*, /login*, and /p/* remain strictly pinned to ALLOWED_PORTAL_HOST (multiplayer.tech)!
  if (isShortInviteHost && !isPublicPartyRoute && !isShortInviteRoot && !shortFragmentInviteMatch) {
    return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
  }

  const isKnownGet =
    KNOWN_GET_ROUTES.has(path) ||
    isPublicPartyRoute ||
    isShortInviteRoot ||
    shortFragmentInviteMatch !== null ||
    portalDirectInviteMatch !== null ||
    fragmentInviteMatch !== null ||
    numericPartyRoomMatch !== null;
  const isKnownPost = KNOWN_POST_ROUTES.has(path);
  if (!isKnownGet && !isKnownPost) {
    return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
  }
  if (isKnownGet && !isKnownPost && !isGetOrHead) {
    return htmlResponse(
      405,
      renderLayout("Method not allowed", "<h1>Method not allowed</h1>"),
      [],
      false,
      { allow: "GET, HEAD" },
    );
  }
  if (isKnownPost && !isKnownGet && method !== "POST") {
    return htmlResponse(
      405,
      renderLayout("Method not allowed", "<h1>Method not allowed</h1>"),
      [],
      isHead,
      { allow: "POST" },
    );
  }

  // -------------------------------------------------------------------------
  // Browser Party Routes (`clank.party/i/:id` 302, `/p/i/:id`, `/p/:id`, `/p/*` JSON APIs)
  // -------------------------------------------------------------------------
  const apiBase = env.API_BASE_URL || "https://api.multiplayer.tech";
  const publicSiteUrl = `https://${allowedHost}`;
  const partySpaHeaders: Record<string, string> = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ${apiBase} ${apiBase.replace(/^https:/, "wss:")}; img-src 'self' data:; font-src ${fontSrcOrigin(publicSiteUrl) ?? "'none'"}; form-action 'self' ${OAUTH_FORM_ACTION_ORIGINS}; frame-ancestors 'none'; base-uri 'none'`,
    "strict-transport-security": "max-age=31536000",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    vary: "Cookie",
  };

  // Single fixed fragment-less 302 so browsers preserve `#<secret>` across clank.party -> target origin!
  if (isGetOrHead && shortFragmentInviteMatch) {
    const pid = parseDecimalSafeId(shortFragmentInviteMatch[1]!);
    if (pid === null) {
      return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
    }
    const targetLocation =
      url.searchParams.get("e2ee") === "1"
        ? `${ROOM_ORIGIN}/i/${pid}`
        : `${publicSiteUrl}/p/i/${pid}`;
    return new Response(null, {
      status: 302,
      headers: {
        location: targetLocation,
        "cache-control": "no-store",
        "strict-transport-security": "max-age=31536000",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
      },
    });
  }

  // Direct `/i/<party_id>` on multiplayer.tech: fragment-less 302 to `/p/i/<party_id>` (or room.multiplayer.tech when ?e2ee=1)
  if (isGetOrHead && portalDirectInviteMatch) {
    const pid = parseDecimalSafeId(portalDirectInviteMatch[1]!);
    if (pid === null) {
      return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
    }
    const targetLocation =
      url.searchParams.get("e2ee") === "1"
        ? `${ROOM_ORIGIN}/i/${pid}`
        : `${publicSiteUrl}/p/i/${pid}`;
    return new Response(null, {
      status: 302,
      headers: {
        location: targetLocation,
        "cache-control": "no-store",
        "strict-transport-security": "max-age=31536000",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
      },
    });
  }

  // Fragment Invite Gate (`GET /p/i/<party_id>` on multiplayer.tech)
  if (isGetOrHead && fragmentInviteMatch) {
    const pid = parseDecimalSafeId(fragmentInviteMatch[1]!);
    if (pid === null) {
      return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
    }
    const clientIpInv = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`pinv:${clientIpInv}`, 60, 2, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), [], isHead, {
        "retry-after": "5",
      });
    }
    const cookiesInv = parseAuthCookies(request.headers.get("cookie"));
    let signedInHandle: string | null = null;
    let csrfJoin: string | null = null;
    let csrfRoomHandoff: string | null = null;
    if (cookiesInv.sessionCookie) {
      const me = await env.PORTAL_RPC.getSessionMe(cookiesInv.sessionCookie, clientIpInv);
      if (me.ok && me.signedIn) {
        signedInHandle = me.handle;
        [csrfJoin, csrfRoomHandoff] = await Promise.all([
          deriveScopedCsrfToken(cookiesInv.sessionCookie, "/p/join"),
          deriveScopedCsrfToken(cookiesInv.sessionCookie, "/account/room-handoff"),
        ]);
      }
    }
    const [stagedRes, liveStats] = await Promise.all([
      cookiesInv.pendingInvite
        ? env.PORTAL_RPC.hasStagedInviteForParty({
            partyId: pid,
            pendingInviteCookie: cookiesInv.pendingInvite,
          })
        : Promise.resolve({ ok: false }),
      env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs })),
    ]);
    const html = renderFragmentInviteGatePage({
      partyId: pid,
      publicSiteUrl,
      signedInHandle,
      hasStagedInvite: stagedRes.ok,
      csrfJoin,
      csrfRoomHandoff,
      roomOrigin: ROOM_ORIGIN,
      liveStats,
    });
    return new Response(isHead ? null : html, { status: 200, headers: partySpaHeaders });
  }

  // Signed-in Member-Only Party Room (`GET /p/<party_id>` strictly on multiplayer.tech)
  if (isGetOrHead && numericPartyRoomMatch) {
    const pid = parseDecimalSafeId(numericPartyRoomMatch[1]!);
    if (pid === null) {
      return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), [], isHead);
    }
    const clientIpRoom = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`proom:${clientIpRoom}`, 60, 2, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), [], isHead, {
        "retry-after": "5",
      });
    }
    const cookiesRoom = parseAuthCookies(request.headers.get("cookie"));
    if (!cookiesRoom.sessionCookie) {
      return redirectResponse(`/login?next=${encodeURIComponent(`/p/${pid}`)}`, 302);
    }
    const sum = await env.PORTAL_RPC.getMemberPartySummary({
      sessionCookieValue: cookiesRoom.sessionCookie,
      partyId: pid,
      clientIp: clientIpRoom,
    });
    if (!sum.ok) {
      if (sum.status === 401) {
        return redirectResponse(`/login?next=${encodeURIComponent(`/p/${pid}`)}`, 302, [
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      const me = await env.PORTAL_RPC.getSessionMe(cookiesRoom.sessionCookie, clientIpRoom);
      const handle = me.ok && me.signedIn ? me.handle : null;
      const html = renderPrivatePartyHoldingPage({
        brandHost: url.host,
        publicSiteUrl,
        signedInHandle: handle,
      });
      return new Response(isHead ? null : html, { status: 200, headers: partySpaHeaders });
    }
    // Astra P0 #1: E2EE (`e2ee_mode = 1`) rooms hand off cleanly via 60s single-use fragment token
    // to isolated origin `https://room.multiplayer.tech/p/<party_id>#handoff=<token>` (never hits logs/Referer).
    if ((sum as { e2eeMode?: number }).e2eeMode === 1) {
      const handoffSecret = resolvePortalHandoffSecret(env, allowedHost);
      const minted = await mintRoomHandoffToken({
        accountId: sum.accountId,
        partyId: sum.partyId,
        allowDeferredDeviceKey: true,
        targetOrigin: ROOM_ORIGIN,
        sessionCookieValue: cookiesRoom.sessionCookie,
        secret: handoffSecret,
        nowMs,
      });
      if (!minted.ok) {
        return htmlResponse(
          503,
          renderLayout(
            "Encrypted room handoff unavailable",
            "<h1>Could not open the encrypted room</h1><p>Try again shortly or join from Blackbird or mp-outpost.</p>",
          ),
          [],
          isHead,
        );
      }
      return new Response(null, {
        status: 302,
        headers: {
          location: `${ROOM_ORIGIN}/p/${sum.partyId}#handoff=${minted.token}`,
          "cache-control": "no-store",
          "strict-transport-security": "max-age=31536000",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
        },
      });
    }
    const [csrfTicket, csrfLeave, csrfMintInvite, csrfKick, csrfDisband, liveStats] = await Promise.all([
      deriveScopedCsrfToken(cookiesRoom.sessionCookie, "/p/ticket"),
      deriveScopedCsrfToken(cookiesRoom.sessionCookie, "/account/parties/leave"),
      sum.isLeader
        ? deriveScopedCsrfToken(cookiesRoom.sessionCookie, "/p/invites/mint")
        : Promise.resolve(null),
      sum.isLeader
        ? deriveScopedCsrfToken(cookiesRoom.sessionCookie, "/p/kick")
        : Promise.resolve(null),
      sum.isLeader
        ? deriveScopedCsrfToken(cookiesRoom.sessionCookie, "/account/parties/disband")
        : Promise.resolve(null),
      env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs })),
    ]);
    const html = renderSignedInPartyRoomPage({
      partyId: sum.partyId,
      partyName: sum.partyName,
      partyKind: sum.partyKind === 1 ? 1 : 0,
      hostHandle: sum.hostHandle,
      signedInHandle: sum.handle,
      accountId: sum.accountId,
      isLeader: sum.isLeader,
      publicSiteUrl,
      csrfTicket,
      csrfMintInvite,
      csrfKick,
      csrfLeave,
      csrfDisband,
      liveStats,
    });
    return new Response(isHead ? null : html, { status: 200, headers: partySpaHeaders });
  }

  if (isGetOrHead && (isShortInviteRoot || isPublicPartyRoute)) {
    const clientIpPub = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`pubroom:${clientIpPub}`, 60, 2, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), [], isHead, {
        "retry-after": "5",
      });
    }
    let signedInHandle: string | null = null;
    if (!isShortInviteHost) {
      const parsedPubCookies = parseAuthCookies(request.headers.get("cookie"));
      if (parsedPubCookies.sessionCookie) {
        const me = await env.PORTAL_RPC.getSessionMe(
          parsedPubCookies.sessionCookie,
          clientIpPub,
        );
        if (me.ok && me.signedIn) {
          signedInHandle = me.handle;
        }
      }
    }
    const html = renderPrivatePartyHoldingPage({
      brandHost: url.host,
      publicSiteUrl,
      signedInHandle,
    });
    return new Response(isHead ? null : html, {
      status: 200,
      headers: partySpaHeaders,
    });
  }

  if (
    method === "POST" &&
    (path === "/p/invite/stage" ||
      path === "/p/join" ||
      path === "/p/create" ||
      path === "/p/ticket" ||
      path === "/p/invites/mint" ||
      path === "/p/invites/revoke" ||
      path === "/p/kick")
  ) {
    if (!verifyPostOrigin(request, allowedHost)) {
      return jsonPortalResponse(403, { ok: false, error: "cross_origin_forbidden" });
    }
    const jsonRes = await readJsonBody(request);
    if (!jsonRes.ok) {
      return jsonPortalResponse(jsonRes.status, { ok: false, error: "invalid_request" });
    }
    const obj = jsonRes.obj;
    const clientIpP = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");

    if (path === "/p/invite/stage") {
      if (!allowPortalRate(`pstage:${clientIpP}`, 30, 1, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], { "retry-after": "5" });
      }
      const partyId = typeof obj.party_id === "number" ? obj.party_id : parseDecimalSafeId(String(obj.party_id ?? ""));
      const secret = typeof obj.secret === "string" ? obj.secret.trim() : "";
      if (partyId === null || !secret) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_invite" });
      }
      // Spec v3.1 §4.2 / §8: raw E2EE InviteFragmentV2 / invite_seed MUST NEVER be staged on multiplayer.tech!
      if (obj.e2ee === true || obj.e2ee_mode === 1 || isE2eeInviteFragment(secret)) {
        return jsonPortalResponse(400, { ok: false, error: "e2ee_invite_must_use_room_origin" });
      }
      const staged = await env.PORTAL_RPC.stagePendingInvite({ partyId, secret });
      if (!staged.ok) {
        return jsonPortalResponse(staged.status, { ok: false, error: staged.error });
      }
      return jsonPortalResponse(200, { ok: true }, [
        makeSetCookie(PENDING_INVITE_COOKIE, staged.cookieValue, staged.maxAgeSec, "Lax"),
      ]);
    }

    const pCookies = parseAuthCookies(request.headers.get("cookie"));
    if (pCookies.tooLarge) {
      return jsonPortalResponse(431, { ok: false, error: "cookie_too_large" });
    }
    if (!pCookies.sessionCookie) {
      return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(pCookies.sessionCookie, path, request.headers.get("x-mp-csrf")))) {
      return jsonPortalResponse(403, { ok: false, error: "invalid_csrf" });
    }

    if (path === "/p/create") {
      if (!allowPortalRate(`pcreate:${clientIpP}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], { "retry-after": "5" });
      }
      const partyName = typeof obj.name === "string" ? obj.name.slice(0, 64) : undefined;
      const operationId = typeof obj.operation_id === "string" ? obj.operation_id.slice(0, 128) : undefined;
      const rawE2ee = obj.e2ee_mode === undefined ? 0 : obj.e2ee_mode;
      if (rawE2ee !== 0 && rawE2ee !== 1) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_e2ee_mode" });
      }
      const partyKind: 0 | 1 =
        obj.solo === true || obj.kind === "solo" || obj.party_kind === 1 ? 1 : 0;
      const created = await env.PORTAL_RPC.authCreateRoom({
        sessionCookieValue: pCookies.sessionCookie,
        ...(partyName ? { partyName } : {}),
        ...(operationId ? { operationId } : {}),
        partyKind,
        e2eeMode: rawE2ee,
        clientIp: clientIpP,
      });
      if (!created.ok) {
        return jsonPortalResponse(created.status, { ok: false, error: created.error });
      }
      const createdExt = created as typeof created & {
        e2eeMode?: number;
        partyDsPubkeyB64?: string;
      };
      const isE2ee = createdExt.e2eeMode === 1;
      let roomUrl = `/p/${created.partyId}`;
      if (isE2ee) {
        const handoffSecret = resolvePortalHandoffSecret(env, allowedHost);
        if (handoffSecret) {
          const minted = await mintRoomHandoffToken({
            accountId: created.accountId,
            partyId: created.partyId,
            allowDeferredDeviceKey: true,
            targetOrigin: ROOM_ORIGIN,
            sessionCookieValue: pCookies.sessionCookie,
            secret: handoffSecret,
            nowMs,
          });
          if (minted.ok) {
            roomUrl = `${ROOM_ORIGIN}/p/${created.partyId}#handoff=${minted.token}`;
          }
        }
      }
      return jsonPortalResponse(200, {
        ok: true,
        party_id: created.partyId,
        room_code: "",
        name: created.name,
        kind: partyKind === 1 ? "solo" : "multi",
        party_kind: partyKind,
        e2ee_mode: isE2ee ? 1 : 0,
        ...(createdExt.partyDsPubkeyB64
          ? { party_ds_pubkey_b64: createdExt.partyDsPubkeyB64 }
          : {}),
        account_id: created.accountId,
        handle: created.handle,
        ws_ticket: created.wsTicket,
        ws_url: created.wsUrl,
        expires_at_ms: created.expiresAtMs,
        room_url: roomUrl,
      });
    }

    const partyId = typeof obj.party_id === "number" ? obj.party_id : parseDecimalSafeId(String(obj.party_id ?? ""));
    if (partyId === null) {
      return jsonPortalResponse(400, { ok: false, error: "invalid_party_id" });
    }

    if (path === "/p/join") {
      if (!allowPortalRate(`pjoin:${clientIpP}`, 20, 0.5, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], { "retry-after": "5" });
      }
      const joined = await env.PORTAL_RPC.authJoinRoom({
        sessionCookieValue: pCookies.sessionCookie,
        partyId,
        pendingInviteCookie: pCookies.pendingInvite,
        clientIp: clientIpP,
      });
      if (!joined.ok) {
        return jsonPortalResponse(joined.status, { ok: false, error: joined.error });
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          party_id: joined.partyId,
          room_code: "",
          name: joined.name,
          account_id: joined.accountId,
          handle: joined.handle,
          ws_ticket: joined.wsTicket,
          ws_url: joined.wsUrl,
          expires_at_ms: joined.expiresAtMs,
          room_url: `/p/${joined.partyId}`,
        },
        [clearCookie(PENDING_INVITE_COOKIE, "Lax")],
      );
    }

    if (path === "/p/ticket") {
      if (!allowPortalRate(`pticket:${clientIpP}`, 40, 1.5, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], { "retry-after": "5" });
      }
      const tick = await env.PORTAL_RPC.mintBrowserWsTicket({
        sessionCookieValue: pCookies.sessionCookie,
        partyId,
        clientIp: clientIpP,
      });
      if (!tick.ok) {
        return jsonPortalResponse(tick.status, { ok: false, error: tick.error });
      }
      return jsonPortalResponse(200, {
        ok: true,
        ws_ticket: tick.wsTicket,
        ws_url: tick.wsUrl,
        expires_at_ms: tick.expiresAtMs,
      });
    }

    if (path === "/p/invites/mint") {
      const maxUses = typeof obj.max_uses === "number" ? obj.max_uses : 1;
      const ttlSec = typeof obj.ttl_sec === "number" ? obj.ttl_sec : 3600;
      const minted = await env.PORTAL_RPC.mintPartyInviteFromPortal({
        sessionCookieValue: pCookies.sessionCookie,
        partyId,
        maxUses,
        ttlSec,
        clientIp: clientIpP,
      });
      if (!minted.ok) {
        return jsonPortalResponse(minted.status, { ok: false, error: minted.error });
      }
      return jsonPortalResponse(200, {
        ok: true,
        party_invite_id: minted.partyInviteId,
        party_id: minted.partyId,
        invite_url: minted.inviteUrl,
        short_invite_url: minted.shortInviteUrl,
        max_uses: minted.maxUses,
        expires_at_ms: minted.expiresAtMs,
        promoted_to_multi: minted.promotedToMulti,
      });
    }

    if (path === "/p/invites/revoke") {
      const partyInviteId =
        typeof obj.party_invite_id === "number"
          ? obj.party_invite_id
          : parseDecimalSafeId(String(obj.party_invite_id ?? ""));
      if (partyInviteId === null) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_invite_id" });
      }
      const rev = await env.PORTAL_RPC.revokePartyInviteFromPortal({
        sessionCookieValue: pCookies.sessionCookie,
        partyId,
        partyInviteId,
        clientIp: clientIpP,
      });
      if (!rev.ok) return jsonPortalResponse(rev.status, { ok: false, error: rev.error });
      return jsonPortalResponse(200, { ok: true });
    }

    // POST /p/kick
    const targetAccountId =
      typeof obj.target_account_id === "number"
        ? obj.target_account_id
        : parseDecimalSafeId(String(obj.target_account_id ?? ""));
    if (targetAccountId === null) {
      return jsonPortalResponse(400, { ok: false, error: "invalid_target_account_id" });
    }
    const kicked = await env.PORTAL_RPC.kickMemberFromPortal({
      sessionCookieValue: pCookies.sessionCookie,
      partyId,
      targetAccountId,
      ban: Boolean(obj.ban),
      clientIp: clientIpP,
    });
    if (!kicked.ok) return jsonPortalResponse(kicked.status, { ok: false, error: kicked.error });
    return jsonPortalResponse(200, { ok: true });
  }

  // -------------------------------------------------------------------------
  // Signed-In Party Management JSON API (`/account/api/parties/*`)
  // -------------------------------------------------------------------------
  if (isGetOrHead && path === "/account/api/parties") {
    const apiCookies = parseAuthCookies(request.headers.get("cookie"));
    if (apiCookies.tooLarge) {
      return jsonPortalResponse(431, { ok: false, error: "cookie_too_large" });
    }
    if (!apiCookies.sessionCookie) {
      return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    const clientIpApi = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    const snapRes = await env.PORTAL_RPC.getSessionSnapshot(apiCookies.sessionCookie, clientIpApi);
    if (!snapRes.ok) {
      return jsonPortalResponse(
        snapRes.status,
        { ok: false, error: snapRes.error },
        snapRes.status === 401 ? [clearCookie(SESSION_COOKIE, "Lax")] : [],
      );
    }
    const csrfToken = await deriveScopedCsrfToken(apiCookies.sessionCookie, "/account/api/parties");
    const snap = snapRes.snapshot;
    const friends = snap.social_edges
      .filter((e) => e.state === 0)
      .map((e) => ({
        account_id: e.peer_account_id,
        handle: e.peer_handle,
        presence_status: e.presence_status,
        joinable_party_id: e.joinable_party_id,
      }));
    return jsonPortalResponse(200, {
      ok: true,
      csrf_token: csrfToken,
      account_id: snap.account_id,
      handle: snap.handle,
      custody_mode: snap.custody_mode,
      quotas: snap.party_quotas,
      parties: snap.active_parties,
      friends,
    });
  }

  if (
    method === "POST" &&
    (path === "/account/api/parties/create" ||
      path === "/account/api/parties/update" ||
      path === "/account/api/parties/leave" ||
      path === "/account/api/parties/disband" ||
      path === "/account/api/parties/invite" ||
      path === "/account/api/parties/invites/revoke" ||
      path === "/account/api/parties/kick" ||
      path === "/account/api/parties/open")
  ) {
    if (!verifyPostOrigin(request, allowedHost)) {
      return jsonPortalResponse(403, { ok: false, error: "cross_origin_forbidden" });
    }
    const apiCookies = parseAuthCookies(request.headers.get("cookie"));
    if (apiCookies.tooLarge) {
      return jsonPortalResponse(431, { ok: false, error: "cookie_too_large" });
    }
    if (!apiCookies.sessionCookie) {
      return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (
      !(await verifyScopedCsrfToken(
        apiCookies.sessionCookie,
        "/account/api/parties",
        request.headers.get("x-mp-csrf"),
      ))
    ) {
      return jsonPortalResponse(403, { ok: false, error: "invalid_csrf" });
    }
    const jsonRes = await readJsonBody(request);
    if (!jsonRes.ok) {
      return jsonPortalResponse(jsonRes.status, { ok: false, error: "invalid_request" });
    }
    const obj = jsonRes.obj;
    const clientIpApi = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`papi:${clientIpApi}`, 30, 0.75, nowMs)) {
      return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], { "retry-after": "5" });
    }

    const fetchLatestQuotas = async () => {
      const s = await env.PORTAL_RPC.getSessionSnapshot(apiCookies.sessionCookie!, clientIpApi);
      return s.ok ? s.snapshot.party_quotas : undefined;
    };

    if (path === "/account/api/parties/create") {
      const partyName = typeof obj.name === "string" ? obj.name.slice(0, 64) : undefined;
      const operationId = typeof obj.operation_id === "string" ? obj.operation_id.slice(0, 128) : undefined;
      const rawE2ee = obj.e2ee_mode === undefined ? 0 : obj.e2ee_mode;
      if (rawE2ee !== 0 && rawE2ee !== 1) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_e2ee_mode" });
      }
      if (
        obj.kind !== undefined &&
        obj.kind !== "solo" &&
        obj.kind !== "multi"
      ) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_party_kind" });
      }
      const partyKind: 0 | 1 =
        obj.solo === true || obj.kind === "solo" || obj.party_kind === 1 ? 1 : 0;

      const created = await env.PORTAL_RPC.authCreateRoom({
        sessionCookieValue: apiCookies.sessionCookie,
        ...(partyName ? { partyName } : {}),
        ...(operationId ? { operationId } : {}),
        partyKind,
        e2eeMode: rawE2ee,
        clientIp: clientIpApi,
      });
      if (!created.ok) {
        return jsonPortalResponse(created.status, { ok: false, error: created.error });
      }
      const createdExt = created as typeof created & {
        e2eeMode?: number;
        partyDsPubkeyB64?: string;
      };
      const isE2ee = createdExt.e2eeMode === 1;
      let roomUrl = `/p/${created.partyId}`;
      if (isE2ee) {
        const handoffSecret = resolvePortalHandoffSecret(env, allowedHost);
        if (handoffSecret) {
          const minted = await mintRoomHandoffToken({
            accountId: created.accountId,
            partyId: created.partyId,
            allowDeferredDeviceKey: true,
            targetOrigin: ROOM_ORIGIN,
            sessionCookieValue: apiCookies.sessionCookie,
            secret: handoffSecret,
            nowMs,
          });
          if (minted.ok) {
            roomUrl = `${ROOM_ORIGIN}/p/${created.partyId}#handoff=${minted.token}`;
          }
        }
      }
      const quotas = await fetchLatestQuotas();
      return jsonPortalResponse(200, {
        ok: true,
        party_id: created.partyId,
        name: created.name,
        kind: partyKind === 1 ? "solo" : "multi",
        party_kind: partyKind,
        e2ee_mode: isE2ee ? 1 : 0,
        open_url: `/p/${created.partyId}`,
        room_url: roomUrl,
        ...(quotas ? { quotas } : {}),
      });
    }

    const partyId =
      typeof obj.party_id === "number"
        ? obj.party_id
        : parseDecimalSafeId(String(obj.party_id ?? ""));
    if (partyId === null) {
      return jsonPortalResponse(400, { ok: false, error: "invalid_party_id" });
    }

    if (path === "/account/api/parties/update") {
      let partyKind: 0 | 1 | undefined;
      if (obj.kind !== undefined) {
        if (obj.kind !== "solo" && obj.kind !== "multi") {
          return jsonPortalResponse(400, { ok: false, error: "invalid_party_kind" });
        }
        partyKind = obj.kind === "solo" ? 1 : 0;
      } else if (typeof obj.solo === "boolean") {
        partyKind = obj.solo ? 1 : 0;
      } else if (obj.party_kind === 0 || obj.party_kind === 1) {
        partyKind = obj.party_kind;
      }
      const name = typeof obj.name === "string" ? obj.name.slice(0, 64) : undefined;
      if (name === undefined && partyKind === undefined) {
        return jsonPortalResponse(400, { ok: false, error: "nothing_to_update" });
      }
      const updated = await env.PORTAL_RPC.updatePartyFromPortal({
        sessionCookieValue: apiCookies.sessionCookie,
        partyId,
        ...(name !== undefined ? { name } : {}),
        ...(partyKind !== undefined ? { partyKind } : {}),
        clientIp: clientIpApi,
      });
      if (!updated.ok) {
        return jsonPortalResponse(updated.status, { ok: false, error: updated.error });
      }
      return jsonPortalResponse(200, {
        ok: true,
        party_id: updated.partyId,
        name: updated.name,
        kind: updated.kind,
        party_kind: updated.partyKind,
        quotas: updated.quotas,
      });
    }

    if (path === "/account/api/parties/leave" || path === "/account/api/parties/disband") {
      const res =
        path === "/account/api/parties/disband"
          ? await env.PORTAL_RPC.disbandPartyFromPortal(
              apiCookies.sessionCookie,
              clientIpApi,
              partyId,
            )
          : await env.PORTAL_RPC.leavePartyFromPortal(
              apiCookies.sessionCookie,
              clientIpApi,
              partyId,
            );
      if (!res.ok) {
        return jsonPortalResponse(res.status, { ok: false, error: res.error });
      }
      const quotas = await fetchLatestQuotas();
      return jsonPortalResponse(200, {
        ok: true,
        party_id: partyId,
        action: res.action,
        ...(quotas ? { quotas } : {}),
      });
    }

    if (path === "/account/api/parties/invite") {
      const ttlSec = typeof obj.ttl_sec === "number" ? obj.ttl_sec : 3600;
      if (typeof obj.handle === "string" && obj.handle.trim().length > 0) {
        const inv = await env.PORTAL_RPC.inviteFriendToPartyFromPortal({
          sessionCookieValue: apiCookies.sessionCookie,
          partyId,
          handle: obj.handle.trim(),
          ttlSec,
          clientIp: clientIpApi,
        });
        if (!inv.ok) {
          return jsonPortalResponse(inv.status, { ok: false, error: inv.error });
        }
        const quotas = inv.promotedToMulti ? await fetchLatestQuotas() : null;
        return jsonPortalResponse(200, {
          ok: true,
          mode: "direct",
          party_id: inv.partyId,
          party_invite_id: inv.partyInviteId,
          invited_handle: inv.invitedHandle,
          expires_at_ms: inv.expiresAtMs,
          promoted_to_multi: inv.promotedToMulti,
          ...(inv.promotedToMulti ? { kind: "multi" as const } : {}),
          ...(quotas ? { quotas } : {}),
        });
      }
      const maxUses = typeof obj.max_uses === "number" ? obj.max_uses : 1;
      const minted = await env.PORTAL_RPC.mintPartyInviteFromPortal({
        sessionCookieValue: apiCookies.sessionCookie,
        partyId,
        maxUses,
        ttlSec,
        clientIp: clientIpApi,
      });
      if (!minted.ok) {
        return jsonPortalResponse(minted.status, { ok: false, error: minted.error });
      }
      const quotas = minted.promotedToMulti ? await fetchLatestQuotas() : null;
      return jsonPortalResponse(200, {
        ok: true,
        mode: "link",
        party_id: minted.partyId,
        party_invite_id: minted.partyInviteId,
        invite_url: minted.inviteUrl,
        short_invite_url: minted.shortInviteUrl,
        max_uses: minted.maxUses,
        expires_at_ms: minted.expiresAtMs,
        promoted_to_multi: minted.promotedToMulti,
        ...(minted.promotedToMulti ? { kind: "multi" as const } : {}),
        ...(quotas ? { quotas } : {}),
      });
    }

    if (path === "/account/api/parties/invites/revoke") {
      const inviteId =
        typeof obj.invite_id === "number"
          ? obj.invite_id
          : typeof obj.party_invite_id === "number"
            ? obj.party_invite_id
            : parseDecimalSafeId(String(obj.invite_id ?? obj.party_invite_id ?? ""));
      if (inviteId === null) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_invite_id" });
      }
      const rev = await env.PORTAL_RPC.revokePartyInviteFromPortal({
        sessionCookieValue: apiCookies.sessionCookie,
        partyId,
        partyInviteId: inviteId,
        clientIp: clientIpApi,
      });
      if (!rev.ok) {
        return jsonPortalResponse(rev.status, { ok: false, error: rev.error });
      }
      return jsonPortalResponse(200, { ok: true, party_id: partyId, invite_id: inviteId, revoked: true });
    }

    if (path === "/account/api/parties/kick") {
      const targetAccountId =
        typeof obj.target_account_id === "number"
          ? obj.target_account_id
          : parseDecimalSafeId(String(obj.target_account_id ?? ""));
      if (targetAccountId === null) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_target_account_id" });
      }
      const ban = Boolean(obj.ban);
      const kicked = await env.PORTAL_RPC.kickMemberFromPortal({
        sessionCookieValue: apiCookies.sessionCookie,
        partyId,
        targetAccountId,
        ban,
        clientIp: clientIpApi,
      });
      if (!kicked.ok) {
        return jsonPortalResponse(kicked.status, { ok: false, error: kicked.error });
      }
      return jsonPortalResponse(200, {
        ok: true,
        party_id: partyId,
        target_account_id: targetAccountId,
        banned: ban,
      });
    }

    // POST /account/api/parties/open
    const summary = await env.PORTAL_RPC.getMemberPartySummary({
      sessionCookieValue: apiCookies.sessionCookie,
      partyId,
      clientIp: clientIpApi,
    });
    if (!summary.ok) {
      return jsonPortalResponse(summary.status, { ok: false, error: summary.error });
    }
    const summaryExt = summary as typeof summary & { e2eeMode?: number };
    const isE2ee = summaryExt.e2eeMode === 1;
    let roomUrl = `/p/${partyId}`;
    if (isE2ee) {
      const handoffSecret = resolvePortalHandoffSecret(env, allowedHost);
      if (!handoffSecret) {
        return jsonPortalResponse(503, { ok: false, error: "room_handoff_unconfigured" });
      }
      const minted = await mintRoomHandoffToken({
        accountId: summary.accountId,
        partyId,
        allowDeferredDeviceKey: true,
        targetOrigin: ROOM_ORIGIN,
        sessionCookieValue: apiCookies.sessionCookie,
        secret: handoffSecret,
        nowMs,
      });
      if (!minted.ok) {
        return jsonPortalResponse(503, { ok: false, error: "room_handoff_failed" });
      }
      roomUrl = `${ROOM_ORIGIN}/p/${partyId}#handoff=${minted.token}`;
    }
    return jsonPortalResponse(200, {
      ok: true,
      party_id: partyId,
      e2ee_mode: isE2ee ? 1 : 0,
      room_url: roomUrl,
    });
  }

  if (isGetOrHead && path === "/login") {
    const parsedCookiesLogin = parseAuthCookies(request.headers.get("cookie"));
    const clientIpLogin = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    const prefillCode = (url.searchParams.get("code") ?? "").trim().toUpperCase().slice(0, 16);
    const rawNext = url.searchParams.get("next") ?? "";
    const hasUnsafeNextChars = /[\\\x00-\x1f\x7f]/.test(rawNext);
    const nextUrl =
      rawNext.startsWith("/") && !rawNext.startsWith("//") && !hasUnsafeNextChars
        ? rawNext
        : "/account/";
    const [flowInfo, emailEnabled, oauthProviders, liveStats] = await Promise.all([
      prefillCode ? env.PORTAL_RPC.inspectAuthSessionFlow(prefillCode) : Promise.resolve(null),
      env.PORTAL_RPC.isEmailLoginConfigured(),
      env.PORTAL_RPC.listConfiguredOAuthProviders(),
      env.PORTAL_RPC.getLiveStats().catch(() => ({
        ok: false,
        online: 0,
        activeRooms: 0,
        updatedAtMs: nowMs,
      })),
    ]);
    let signedInHandle: string | null = null;
    let csrfApprove: string | null = null;
    let csrfLogout: string | null = null;
    if (parsedCookiesLogin.sessionCookie) {
      const snap = await env.PORTAL_RPC.getSessionSnapshot(
        parsedCookiesLogin.sessionCookie,
        clientIpLogin,
      );
      if (snap.ok) {
        signedInHandle = snap.snapshot.handle;
        [csrfApprove, csrfLogout] = await Promise.all([
          deriveScopedCsrfToken(parsedCookiesLogin.sessionCookie, "/login/approve"),
          deriveScopedCsrfToken(parsedCookiesLogin.sessionCookie, "/account/logout"),
        ]);
      }
    }
    if (signedInHandle && !prefillCode && rawNext && nextUrl === rawNext) {
      return new Response(null, {
        status: 302,
        headers: {
          location: nextUrl,
          "cache-control": "no-store",
          "strict-transport-security": "max-age=31536000",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
        },
      });
    }
    const html = renderBrowserLoginPage({
      prefillCode,
      apiBaseUrl: apiBase,
      publicSiteUrl,
      nextUrl,
      signedInHandle,
      emailEnabled,
      oauthProviders,
      oauthError: url.searchParams.get("oauth_err"),
      flowInfo,
      csrfApprove,
      csrfLogout,
      liveStats,
    });
    return new Response(isHead ? null : html, {
      status: 200,
      headers: partySpaHeaders,
    });
  }

  // Wave 4 OAuth Callback (`GET /login/oauth/:provider/callback` ONLY — reject HEAD 405!) & Handle Claim (`GET /login/oauth/claim`)
  const oauthCbPathMatch = path.match(/^\/login\/oauth\/(github|google|x)\/callback$/);
  if (oauthCbPathMatch && method !== "GET") {
    return htmlResponse(
      405,
      renderLayout("Method not allowed", "<h1>Method not allowed</h1>"),
      [],
      isHead,
      { allow: "GET" },
    );
  }
  const oauthCbMatch = method === "GET" ? oauthCbPathMatch : null;
  if (oauthCbMatch) {
    const provider = oauthCbMatch[1]!;
    const clientIpCb = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    const cbCookies = parseAuthCookies(request.headers.get("cookie"));
    const providerErr = url.searchParams.get("error");
    if (providerErr) {
      return redirectResponse("/login?oauth_err=cancelled", 303, [
        clearCookie(OAUTH_STATE_COOKIE, "Lax"),
      ]);
    }
    const codeParam = (url.searchParams.get("code") ?? "").trim();
    const stateParam = (url.searchParams.get("state") ?? "").trim();
    if (!codeParam || !stateParam || !cbCookies.oauthState) {
      return redirectResponse("/login?oauth_err=state_expired", 303, [
        clearCookie(OAUTH_STATE_COOKIE, "Lax"),
      ]);
    }
    const res = await env.PORTAL_RPC.completeOAuthCallback({
      provider,
      code: codeParam,
      state: stateParam,
      stateBindingCookie: cbCookies.oauthState,
      ...(cbCookies.sessionCookie ? { sessionCookieValue: cbCookies.sessionCookie } : {}),
      clientIp: clientIpCb,
      country: extractCountry(request),
      clientSummary: summarizeClientUa(request.headers.get("user-agent")),
    });
    if (!res.ok) {
      if (res.error === "oauth_already_linked") {
        return redirectResponse("/account/?oauth_err=already_linked", 303, [
          clearCookie(OAUTH_STATE_COOKIE, "Lax"),
        ]);
      }
      if (res.error === "self_custody_account") {
        return redirectResponse("/account/?oauth_err=self_custody", 303, [
          clearCookie(OAUTH_STATE_COOKIE, "Lax"),
        ]);
      }
      if (res.error === "account_suspended") {
        return redirectResponse("/login?oauth_err=suspended", 303, [
          clearCookie(OAUTH_STATE_COOKIE, "Lax"),
        ]);
      }
      return redirectResponse("/login?oauth_err=failed", 303, [
        clearCookie(OAUTH_STATE_COOKIE, "Lax"),
      ]);
    }
    if (res.outcome === "linked") {
      return redirectResponse("/account/?oauth=linked", 303, [
        clearCookie(OAUTH_STATE_COOKIE, "Lax"),
      ]);
    }
    if (res.outcome === "needs_handle") {
      return redirectResponse("/login/oauth/claim", 303, [
        clearCookie(OAUTH_STATE_COOKIE, "Lax"),
        makeSetCookie(OAUTH_CLAIM_COOKIE, res.claimCookieValue, res.claimMaxAgeSec, "Lax"),
      ]);
    }
    if (res.cliApproved) {
      return htmlResponse(
        200,
        renderLayout(
          "Signed in",
          `<h1>Approved for @${escapeHtml(res.handle)}</h1><p>You can close this tab and return to your terminal, or open your <a href="/account/">Account Portal</a>.</p>`,
        ),
        [
          clearCookie(OAUTH_STATE_COOKIE, "Lax"),
          clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
          makeSetCookie(SESSION_COOKIE, res.sessionCookieValue, res.maxAgeSec, "Lax"),
        ],
        isHead,
      );
    }
    return redirectResponse(res.nextPath || "/account/", 303, [
      clearCookie(OAUTH_STATE_COOKIE, "Lax"),
      clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      makeSetCookie(SESSION_COOKIE, res.sessionCookieValue, res.maxAgeSec, "Lax"),
    ]);
  }

  if (isGetOrHead && path === "/login/oauth/claim") {
    const claimCookies = parseAuthCookies(request.headers.get("cookie"));
    if (!claimCookies.oauthClaim) {
      return redirectResponse("/login?oauth_err=state_expired", 303, [
        clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      ]);
    }
    const [insp, liveStats] = await Promise.all([
      env.PORTAL_RPC.inspectOAuthClaimCookie(claimCookies.oauthClaim),
      env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs })),
    ]);
    if (!insp.ok) {
      return redirectResponse("/login?oauth_err=state_expired", 303, [
        clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      ]);
    }
    const errCode = url.searchParams.get("err");
    const errMsg =
      errCode === "handle_taken"
        ? "That @handle is already taken. Try another one."
        : errCode === "handle_reserved"
          ? "That @handle is reserved. Try another one."
          : errCode === "invalid_handle"
            ? "Use 3 to 32 ASCII letters, digits, hyphens or underscores. Start with a letter or digit."
            : errCode === "rate_limited"
              ? "Too many signups from this network today. Please try again later."
              : null;
    const html = renderOAuthHandleClaimPage({
      provider: insp.provider,
      providerLabel: insp.providerLabel,
      suggestedHandle: insp.suggestedHandle,
      publicSiteUrl,
      errorMsg: errMsg,
      liveStats,
    });
    return new Response(isHead ? null : html, { status: 200, headers: partySpaHeaders });
  }

  if (isGetOrHead && path === "/account/online") {
    const clientIpStats = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`online:${clientIpStats}`, 120, 4, nowMs)) {
      const resp = jsonPortalResponse(429, { ok: false, error: "rate_limited" }, [], {
        "retry-after": "5",
      });
      return isHead ? new Response(null, { status: 429, headers: resp.headers }) : resp;
    }
    const stats = await env.PORTAL_RPC.getLiveStats();
    if (!stats.ok) {
      const resp = jsonPortalResponse(
        503,
        { ok: false, error: "stats_unavailable", updated_at_ms: stats.updatedAtMs },
        [],
        { "cache-control": "no-store" },
      );
      return isHead ? new Response(null, { status: 503, headers: resp.headers }) : resp;
    }
    const resp = jsonPortalResponse(
      200,
      {
        ok: true,
        online: stats.online,
        active_rooms: stats.activeRooms,
        updated_at_ms: stats.updatedAtMs,
      },
      [],
      { "cache-control": "public, max-age=5" },
    );
    return isHead ? new Response(null, { status: 200, headers: resp.headers }) : resp;
  }

  // Lightweight session probe for static marketing pages (`public/nav-auth.js`).
  // Strictly pinned to ALLOWED_PORTAL_HOST (404 on clank.party), sets ZERO cookies,
  // and always returns HTTP 200 (never 401 console spam) with Cache-Control: no-store + Vary: Cookie.
  if (isGetOrHead && path === "/account/me") {
    const clientIpMe = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");
    if (!allowPortalRate(`me:${clientIpMe}`, 120, 4, nowMs)) {
      const resp = jsonPortalResponse(429, { signed_in: false, error: "rate_limited" }, [], {
        "retry-after": "5",
      });
      return isHead ? new Response(null, { status: 429, headers: resp.headers }) : resp;
    }
    const parsedMe = parseAuthCookies(request.headers.get("cookie"));
    if (parsedMe.tooLarge || !parsedMe.sessionCookie) {
      const resp = jsonPortalResponse(200, { signed_in: false }, []);
      return isHead ? new Response(null, { status: 200, headers: resp.headers }) : resp;
    }
    const me = await env.PORTAL_RPC.getSessionMe(parsedMe.sessionCookie, clientIpMe);
    if (!me.ok || !me.signedIn) {
      const resp = jsonPortalResponse(200, { signed_in: false }, []);
      return isHead ? new Response(null, { status: 200, headers: resp.headers }) : resp;
    }
    const logoutCsrf = await deriveScopedCsrfToken(parsedMe.sessionCookie, "/account/logout");
    const resp = jsonPortalResponse(
      200,
      { signed_in: true, handle: me.handle, logout_csrf: logoutCsrf },
      [],
    );
    return isHead ? new Response(null, { status: 200, headers: resp.headers }) : resp;
  }

  if (isGetOrHead && path === "/account") {
    return redirectResponse("/account/", 302);
  }
  if (isGetOrHead && path === "/account/passkey.js") {
    return new Response(isHead ? null : PASSKEY_CLIENT_JS, {
      status: 200,
      headers: {
        ...SECURITY_HEADERS,
        "content-type": "application/javascript; charset=utf-8",
      },
    });
  }

  const parsedCookies = parseAuthCookies(request.headers.get("cookie"));
  if (parsedCookies.tooLarge) {
    return htmlResponse(
      431,
      renderLayout("Request headers too large", "<h1>Cookie header too large</h1>"),
      [],
      isHead,
    );
  }

  // Fail closed on duplicate auth cookie names: clear the ambiguous cookie!
  const duplicateClears: string[] = [];
  if (parsedCookies.loginDuplicate) duplicateClears.push(clearCookie(LOGIN_COOKIE, "Strict"));
  if (parsedCookies.sessionDuplicate) duplicateClears.push(clearCookie(SESSION_COOKIE, "Lax"));
  if (parsedCookies.passkeyChalDuplicate) duplicateClears.push(clearCookie(PASSKEY_CHAL_COOKIE, "Strict"));
  if (parsedCookies.signupChalDuplicate) duplicateClears.push(clearCookie(SIGNUP_CHAL_COOKIE, "Strict"));
  if (parsedCookies.pendingInviteDuplicate) duplicateClears.push(clearCookie(PENDING_INVITE_COOKIE, "Lax"));
  if (parsedCookies.oauthStateDuplicate) duplicateClears.push(clearCookie(OAUTH_STATE_COOKIE, "Lax"));
  if (parsedCookies.oauthClaimDuplicate) duplicateClears.push(clearCookie(OAUTH_CLAIM_COOKIE, "Lax"));

  const sessionCookie = parsedCookies.sessionCookie;
  const loginBinding = parsedCookies.loginBinding;
  const passkeyChal = parsedCookies.passkeyChal;
  const signupChal = parsedCookies.signupChal;
  const clientIp = normalizeIp(request.headers.get("cf-connecting-ip") ?? "local");

  // -------------------------------------------------------------------------
  // GET / HEAD /account/ (Authenticated Dashboard)
  // -------------------------------------------------------------------------
  if (isGetOrHead && path === "/account/") {
    if (!sessionCookie) {
      return redirectResponse("/account/login", 302, duplicateClears);
    }
    if (!allowPortalRate(`get:${clientIp}`, 60, 2, nowMs)) {
      return htmlResponse(
        429,
        renderLayout("Too many requests", "<h1>Too many requests</h1><p>Wait a few seconds and reload.</p>"),
        duplicateClears,
        isHead,
        { "retry-after": "5" },
      );
    }
    const snapRes = await env.PORTAL_RPC.getSessionSnapshot(sessionCookie, clientIp);
    if (!snapRes.ok) {
      if (snapRes.status === 401 || snapRes.status === 403) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (snapRes.status === 429) {
        return htmlResponse(
          429,
          renderLayout("Too many requests", "<h1>Too many requests</h1><p>Wait a few seconds and reload.</p>"),
          duplicateClears,
          isHead,
          { "retry-after": "5" },
        );
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Your account page is unavailable</h1><p>You’re still signed in. Try again shortly.</p>"),
        duplicateClears,
        isHead,
      );
    }
    const [
      logout,
      revoke,
      revokeAll,
      friendAdd,
      friendAccept,
      friendRemove,
      friendBlock,
      friendUnblock,
      partyLeave,
      partyDisband,
      partyCreate,
      partyApi,
      inviteMint,
      inviteRevoke,
      passkeyRegOpt,
      passkeyRegVer,
      passkeyDelete,
      deviceRevoke,
      emailStart,
      emailVerify,
      emailRemove,
      oauthLinkGithub,
      oauthLinkGoogle,
      oauthLinkX,
      oauthUnlink,
    ] = await Promise.all([
      deriveScopedCsrfToken(sessionCookie, "/account/logout"),
      deriveScopedCsrfToken(sessionCookie, "/account/sessions/revoke"),
      deriveScopedCsrfToken(sessionCookie, "/account/sessions/revoke-all"),
      deriveScopedCsrfToken(sessionCookie, "/account/friends/add"),
      deriveScopedCsrfToken(sessionCookie, "/account/friends/accept"),
      deriveScopedCsrfToken(sessionCookie, "/account/friends/remove"),
      deriveScopedCsrfToken(sessionCookie, "/account/friends/block"),
      deriveScopedCsrfToken(sessionCookie, "/account/friends/unblock"),
      deriveScopedCsrfToken(sessionCookie, "/account/parties/leave"),
      deriveScopedCsrfToken(sessionCookie, "/account/parties/disband"),
      deriveScopedCsrfToken(sessionCookie, "/p/create"),
      deriveScopedCsrfToken(sessionCookie, "/account/api/parties"),
      deriveScopedCsrfToken(sessionCookie, "/account/invites/mint"),
      deriveScopedCsrfToken(sessionCookie, "/account/invites/revoke"),
      deriveScopedCsrfToken(sessionCookie, "/account/passkey/register/options"),
      deriveScopedCsrfToken(sessionCookie, "/account/passkey/register/verify"),
      deriveScopedCsrfToken(sessionCookie, "/account/passkey/delete"),
      deriveScopedCsrfToken(sessionCookie, "/account/devices/revoke"),
      deriveScopedCsrfToken(sessionCookie, "/account/email/start"),
      deriveScopedCsrfToken(sessionCookie, "/account/email/verify"),
      deriveScopedCsrfToken(sessionCookie, "/account/email/remove"),
      deriveScopedCsrfToken(sessionCookie, "/login/oauth/github/start"),
      deriveScopedCsrfToken(sessionCookie, "/login/oauth/google/start"),
      deriveScopedCsrfToken(sessionCookie, "/login/oauth/x/start"),
      deriveScopedCsrfToken(sessionCookie, "/account/oauth/unlink"),
    ]);
    const orgCsrfMap: OrgCsrfMap = {};
    for (const org of snapRes.snapshot.orgs) {
      const [policy, groupPolicy, groupCreate, offboard, guestGrant, guestRevoke, relayAdd, relayRemove] =
        await Promise.all([
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/policy:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/group-policy:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/group-create:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/offboard:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/guest-grant:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/guest-revoke:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/relay-add:${org.org_id}`),
          deriveScopedCsrfToken(sessionCookie, `/account/orgs/relay-remove:${org.org_id}`),
        ]);
      orgCsrfMap[org.org_id] = {
        policy,
        groupPolicy,
        groupCreate,
        offboard,
        guestGrant,
        guestRevoke,
        relayAdd,
        relayRemove,
      };
    }
    const mintNonceBytes = new Uint8Array(24);
    crypto.getRandomValues(mintNonceBytes);
    const mintNonce = bytesToBase64Url(mintNonceBytes);
    const notice = renderDashboardNotice(url);
    const liveStats = await env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs }));
    return htmlResponse(
      200,
      renderDashboard(
        snapRes.snapshot,
        {
          logout,
          revoke,
          revokeAll,
          friendAdd,
          friendAccept,
          friendRemove,
          friendBlock,
          friendUnblock,
          partyLeave,
          partyDisband,
          partyCreate,
          partyApi,
          inviteMint,
          inviteRevoke,
          passkeyRegOpt,
          passkeyRegVer,
          passkeyDelete,
          deviceRevoke,
          emailStart,
          emailVerify,
          emailRemove,
          oauthLinkGithub,
          oauthLinkGoogle,
          oauthLinkX,
          oauthUnlink,
          orgs: orgCsrfMap,
        },
        mintNonce,
        notice,
        liveStats,
      ),
      duplicateClears,
      isHead,
    );
  }

  // -------------------------------------------------------------------------
  // GET / HEAD /account/login (Start or Pending Code View)
  // -------------------------------------------------------------------------
  if (isGetOrHead && path === "/account/login") {
    if (sessionCookie) {
      if (!allowPortalRate(`get:${clientIp}`, 60, 2, nowMs)) {
        return htmlResponse(
          429,
          renderLayout("Too many requests", "<h1>Too many requests</h1>"),
          duplicateClears,
          isHead,
          { "retry-after": "5" },
        );
      }
      const validRes = await env.PORTAL_RPC.hasValidSession(sessionCookie, clientIp);
      if (validRes.ok) {
        return redirectResponse("/account/", 302, duplicateClears);
      }
      if (validRes.status === 401 || validRes.status === 403) {
        return redirectResponse("/account/login", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Account portal temporarily unavailable</h1>"),
        duplicateClears,
        isHead,
      );
    }

    if (loginBinding) {
      if (!allowPortalRate(`get:${clientIp}`, 60, 2, nowMs)) {
        return htmlResponse(
          429,
          renderLayout("Too many requests", "<h1>Too many requests</h1>"),
          duplicateClears,
          isHead,
          { "retry-after": "5" },
        );
      }
      const st = await env.PORTAL_RPC.getLoginStatus(loginBinding, clientIp);
      if (st.ok && (st.status === "pending" || st.status === "approved") && st.userCode && st.browserFingerprint) {
        const [csrfComplete, csrfCancel] = await Promise.all([
          deriveScopedCsrfToken(loginBinding, "/account/login/complete"),
          deriveScopedCsrfToken(loginBinding, "/account/login/cancel"),
        ]);
        const notice =
          url.searchParams.get("pending") === "1"
            ? "Still waiting for approval from your device. Approve the code above, then click again."
            : null;
        return htmlResponse(
          200,
          renderLoginPendingPage({
            userCode: st.userCode,
            browserFingerprint: st.browserFingerprint,
            status: st.status,
            expiresAtMs: st.expiresAtMs ?? nowMs + 300_000,
            csrfComplete,
            csrfCancel,
            apiBaseUrl: env.API_BASE_URL || "https://api.multiplayer.tech",
            notice,
          }),
          duplicateClears,
          isHead,
        );
      }
      const liveStatsExp = await env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs }));
      return htmlResponse(
        200,
        renderLoginStartPage("Your previous sign-in code expired. Generate a fresh code below.", liveStatsExp),
        [...duplicateClears, clearCookie(LOGIN_COOKIE, "Strict")],
        isHead,
      );
    }

    let notice: string | null = null;
    if (url.searchParams.get("signed_out") === "1") notice = "Signed out.";
    else if (url.searchParams.get("device_inactive") === "1")
      notice = "The device that approved this sign-in is no longer active. Start a fresh sign-in.";
    else if (url.searchParams.get("expired") === "1")
      notice = "Session or sign-in code expired. Please sign in again.";
    else if (url.searchParams.get("rate_limited") === "1")
      notice = "Too many sign-in attempts. Wait a few seconds and try again.";
    const liveStatsLogin = await env.PORTAL_RPC.getLiveStats().catch(() => ({ ok: false, online: 0, activeRooms: 0, updatedAtMs: nowMs }));
    return htmlResponse(200, renderLoginStartPage(notice, liveStatsLogin), duplicateClears, isHead);
  }

  // -------------------------------------------------------------------------
  // State-Changing POSTs: strict Origin + Sec-Fetch-Site
  // -------------------------------------------------------------------------
  if (!verifyPostOrigin(request, allowedHost)) {
    return htmlResponse(
      403,
      renderLayout("Forbidden", "<h1>Cross-origin request rejected</h1><p>State-changing requests must originate from multiplayer.tech.</p>"),
      duplicateClears,
    );
  }

  // -------------------------------------------------------------------------
  // WebAuthn Passkey & Email Recovery JSON POST Routes (strict Origin + Sec-Fetch-Site + JSON)
  // -------------------------------------------------------------------------
  const isJsonContentType = (request.headers.get("content-type") ?? "")
    .toLowerCase()
    .startsWith("application/json");
  if (
    path === "/login/signup/options" ||
    path === "/login/signup/verify" ||
    path === "/login/email/start" ||
    path === "/login/email/verify" ||
    path === "/account/passkey/login/options" ||
    path === "/account/passkey/login/verify" ||
    path === "/account/passkey/register/options" ||
    path === "/account/passkey/register/verify" ||
    path === "/account/email/start" ||
    path === "/account/email/verify" ||
    path === "/account/room-handoff" ||
    (path === "/account/email/remove" && isJsonContentType)
  ) {
    const jsonRes = await readJsonBody(request);
    if (!jsonRes.ok) {
      return jsonPortalResponse(jsonRes.status, { ok: false, error: "invalid_request" }, duplicateClears);
    }
    const obj = jsonRes.obj;

    if (path === "/account/room-handoff") {
      if (!allowPortalRate(`rhand:${clientIp}`, 30, 1, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (!sessionCookie) {
        return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (!(await verifyScopedCsrfToken(sessionCookie, "/account/room-handoff", request.headers.get("x-mp-csrf")))) {
        return jsonPortalResponse(403, { ok: false, error: "invalid_csrf" }, duplicateClears);
      }
      const partyId =
        typeof obj.party_id === "number"
          ? obj.party_id
          : parseDecimalSafeId(String(obj.party_id ?? ""));
      const devicePubkeyB64u =
        typeof obj.device_pubkey_b64u === "string" ? obj.device_pubkey_b64u.trim() : "";
      const allowDeferredDeviceKey = obj.deferred === true && !devicePubkeyB64u;
      if (partyId === null || (!devicePubkeyB64u && !allowDeferredDeviceKey)) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_handoff_request" }, duplicateClears);
      }
      const me = await env.PORTAL_RPC.getSessionMe(sessionCookie, clientIp);
      if (!me.ok || !me.signedIn) {
        return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      // Bug 9 FIX: Refuse ALLOW_DEV_FALLBACK_HANDOFF on production multiplayer.tech hosts!
      const handoffSecret = resolvePortalHandoffSecret(env, allowedHost);
      const minted = await mintRoomHandoffToken({
        accountId: me.accountId,
        partyId,
        ...(devicePubkeyB64u ? { devicePubkeyB64u } : {}),
        allowDeferredDeviceKey,
        targetOrigin: ROOM_ORIGIN,
        sessionCookieValue: sessionCookie,
        secret: handoffSecret,
        nowMs,
      });
      if (!minted.ok) {
        const status = minted.error === "handoff_secret_unconfigured" ? 503 : 400;
        return jsonPortalResponse(status, { ok: false, error: minted.error }, duplicateClears);
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          handoff_token: minted.token,
          expires_at_ms: minted.expiresAtMs,
          target_origin: ROOM_ORIGIN,
          exchange_url: `${ROOM_ORIGIN}/auth/handoff/exchange`,
        },
        duplicateClears,
      );
    }

    if (path === "/login/email/start") {
      if (!allowPortalRate(`emstart:${clientIp}`, 10, 0.2, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (typeof obj.email !== "string" || obj.email.trim().length === 0) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_email" }, duplicateClears);
      }
      const started = await env.PORTAL_RPC.portalEmailStart({
        email: obj.email.slice(0, 320),
        clientIp,
      });
      if (!started.ok) {
        return jsonPortalResponse(
          started.status,
          {
            ok: false,
            error: started.error,
            ...(started.message ? { message: started.message } : {}),
            ...(started.retryAfterSec !== undefined
              ? { retry_after_sec: started.retryAfterSec }
              : {}),
          },
          duplicateClears,
          started.retryAfterSec !== undefined
            ? { "retry-after": String(started.retryAfterSec) }
            : undefined,
        );
      }
      return jsonPortalResponse(
        200,
        { ok: true, sent: true, expires_at_ms: started.expiresAtMs },
        duplicateClears,
      );
    }

    if (path === "/login/email/verify") {
      if (!allowPortalRate(`emver:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (typeof obj.email !== "string" || typeof obj.code !== "string") {
        return jsonPortalResponse(400, { ok: false, error: "invalid_request" }, duplicateClears);
      }
      const rawNext = typeof obj.next === "string" ? obj.next : "";
      const safeNext =
        rawNext.startsWith("/") && !rawNext.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(rawNext)
          ? rawNext
          : "/account/";
      const handle =
        typeof obj.handle === "string" && obj.handle.trim().length > 0
          ? obj.handle.slice(0, 64)
          : undefined;
      const userCode =
        typeof obj.user_code === "string" && obj.user_code.trim().length > 0
          ? obj.user_code.slice(0, 32)
          : undefined;
      const done = await env.PORTAL_RPC.portalEmailVerify({
        email: obj.email.slice(0, 320),
        code: obj.code.slice(0, 32),
        ...(handle !== undefined ? { handle } : {}),
        ...(userCode !== undefined ? { userCode } : {}),
        clientIp,
        country: extractCountry(request),
        clientSummary: summarizeClientUa(request.headers.get("user-agent")),
      });
      if (!done.ok) {
        return jsonPortalResponse(done.status, { ok: false, error: done.error }, duplicateClears);
      }
      if (done.status === "needs_handle") {
        return jsonPortalResponse(200, { ok: true, status: "needs_handle" }, duplicateClears);
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          status: "signed_in",
          handle: done.handle,
          cli_approved: done.cliApproved,
          ...(done.cliError ? { cli_error: done.cliError } : {}),
          redirect: safeNext,
        },
        [
          ...duplicateClears,
          clearCookie(SIGNUP_CHAL_COOKIE, "Strict"),
          clearCookie(PASSKEY_CHAL_COOKIE, "Strict"),
          clearCookie(LOGIN_COOKIE, "Strict"),
          makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
        ],
      );
    }

    if (path === "/login/signup/options") {
      if (!allowPortalRate(`pksign:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (typeof obj.handle !== "string" || obj.handle.trim().length === 0) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_handle" }, duplicateClears);
      }
      const label = typeof obj.label === "string" ? obj.label.slice(0, 64) : undefined;
      const userCode = typeof obj.user_code === "string" ? obj.user_code.slice(0, 32) : undefined;
      const began = await env.PORTAL_RPC.beginPasskeySignup({
        handle: obj.handle.slice(0, 64),
        ...(label !== undefined ? { label } : {}),
        ...(userCode !== undefined ? { userCode } : {}),
        clientIp,
      });
      if (!began.ok) {
        return jsonPortalResponse(began.status, { ok: false, error: began.error }, duplicateClears);
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          rpId: began.rpId,
          rpName: began.rpName,
          challenge: began.challenge,
          userIdB64u: began.userIdB64u,
          userName: began.userName,
          userDisplayName: began.userDisplayName,
          algs: began.algs,
          timeoutMs: began.timeoutMs,
        },
        [...duplicateClears, makeSetCookie(SIGNUP_CHAL_COOKIE, began.signupCookie, LOGIN_COOKIE_MAX_AGE, "Strict")],
      );
    }

    if (path === "/login/signup/verify") {
      if (!allowPortalRate(`pksignv:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (!signupChal) {
        return jsonPortalResponse(
          400,
          { ok: false, error: "challenge_expired" },
          [...duplicateClears, clearCookie(SIGNUP_CHAL_COOKIE, "Strict")],
        );
      }
      if (
        typeof obj.attestation_object_b64u !== "string" ||
        typeof obj.client_data_json_b64u !== "string"
      ) {
        return jsonPortalResponse(
          400,
          { ok: false, error: "invalid_request" },
          [...duplicateClears, clearCookie(SIGNUP_CHAL_COOKIE, "Strict")],
        );
      }
      const rawNext = typeof obj.next === "string" ? obj.next : "";
      const safeNext =
        rawNext.startsWith("/") && !rawNext.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(rawNext)
          ? rawNext
          : "/account/";
      const label = typeof obj.label === "string" ? obj.label.slice(0, 64) : undefined;
      const done = await env.PORTAL_RPC.finishPasskeySignup({
        signupCookie: signupChal,
        clientIp,
        country: extractCountry(request),
        clientSummary: summarizeClientUa(request.headers.get("user-agent")),
        ...(label !== undefined ? { label } : {}),
        attestationObjectB64u: obj.attestation_object_b64u,
        clientDataJsonB64u: obj.client_data_json_b64u,
      });
      if (!done.ok) {
        return jsonPortalResponse(
          done.status,
          { ok: false, error: done.error },
          [...duplicateClears, clearCookie(SIGNUP_CHAL_COOKIE, "Strict")],
        );
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          handle: done.handle,
          cli_approved: done.cliApproved,
          ...(done.cliError ? { cli_error: done.cliError } : {}),
          redirect: safeNext,
        },
        [
          ...duplicateClears,
          clearCookie(SIGNUP_CHAL_COOKIE, "Strict"),
          clearCookie(PASSKEY_CHAL_COOKIE, "Strict"),
          clearCookie(LOGIN_COOKIE, "Strict"),
          makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
        ],
      );
    }

    if (path === "/account/passkey/login/options") {
      if (!allowPortalRate(`pklog:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      const began = await env.PORTAL_RPC.beginPasskeyLogin(clientIp);
      if (!began.ok) {
        return jsonPortalResponse(began.status, { ok: false, error: began.error }, duplicateClears);
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          challenge: began.challenge,
          rpId: began.rpId,
          timeoutMs: began.timeoutMs,
        },
        [...duplicateClears, makeSetCookie(PASSKEY_CHAL_COOKIE, began.browserBinding, LOGIN_COOKIE_MAX_AGE, "Strict")],
      );
    }

    if (path === "/account/passkey/login/verify") {
      if (!allowPortalRate(`pklogv:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (!passkeyChal) {
        return jsonPortalResponse(
          400,
          { ok: false, error: "challenge_expired" },
          [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
        );
      }
      if (
        typeof obj.credential_id_b64u !== "string" ||
        typeof obj.authenticator_data_b64u !== "string" ||
        typeof obj.client_data_json_b64u !== "string" ||
        typeof obj.signature_b64u !== "string"
      ) {
        return jsonPortalResponse(
          400,
          { ok: false, error: "invalid_request" },
          [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
        );
      }
      const rawNext = typeof obj.next === "string" ? obj.next : "";
      const safeNext =
        rawNext.startsWith("/") && !rawNext.startsWith("//") && !/[\\\x00-\x1f\x7f]/.test(rawNext)
          ? rawNext
          : "/account/";
      const userCode =
        typeof obj.user_code === "string" && obj.user_code.trim().length > 0
          ? obj.user_code.slice(0, 32)
          : undefined;
      const done = await env.PORTAL_RPC.finishPasskeyLogin({
        browserBinding: passkeyChal,
        clientIp,
        country: extractCountry(request),
        clientSummary: summarizeClientUa(request.headers.get("user-agent")),
        credentialIdB64u: obj.credential_id_b64u,
        authenticatorDataB64u: obj.authenticator_data_b64u,
        clientDataJsonB64u: obj.client_data_json_b64u,
        signatureB64u: obj.signature_b64u,
        ...(userCode !== undefined ? { userCode } : {}),
      });
      if (!done.ok) {
        return jsonPortalResponse(
          done.status,
          { ok: false, error: done.error },
          [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
        );
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          cli_approved: Boolean(done.cliApproved),
          ...(done.cliError ? { cli_error: done.cliError } : {}),
          ...(done.handle ? { handle: done.handle } : {}),
          redirect: safeNext,
        },
        [
          ...duplicateClears,
          clearCookie(PASSKEY_CHAL_COOKIE, "Strict"),
          clearCookie(LOGIN_COOKIE, "Strict"),
          makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
        ],
      );
    }

    // Authenticated passkey & recovery email routes require valid session + action-scoped X-MP-CSRF!
    if (!sessionCookie) {
      return jsonPortalResponse(401, { ok: false, error: "session_invalid" }, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, path, request.headers.get("x-mp-csrf")))) {
      return jsonPortalResponse(403, { ok: false, error: "invalid_csrf" }, duplicateClears);
    }

    if (path === "/account/email/start") {
      if (!allowPortalRate(`acemstart:${clientIp}`, 10, 0.2, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (typeof obj.email !== "string" || obj.email.trim().length === 0) {
        return jsonPortalResponse(400, { ok: false, error: "invalid_email" }, duplicateClears);
      }
      const started = await env.PORTAL_RPC.startAccountRecoveryEmail({
        sessionCookieValue: sessionCookie,
        clientIp,
        email: obj.email.slice(0, 320),
      });
      if (!started.ok) {
        const clears =
          started.status === 401
            ? [...duplicateClears, clearCookie(SESSION_COOKIE, "Lax")]
            : duplicateClears;
        return jsonPortalResponse(
          started.status,
          {
            ok: false,
            error: started.error,
            ...(started.message ? { message: started.message } : {}),
            ...(started.retryAfterSec !== undefined
              ? { retry_after_sec: started.retryAfterSec }
              : {}),
          },
          clears,
          started.retryAfterSec !== undefined
            ? { "retry-after": String(started.retryAfterSec) }
            : undefined,
        );
      }
      return jsonPortalResponse(
        200,
        { ok: true, sent: true, expires_at_ms: started.expiresAtMs },
        duplicateClears,
      );
    }

    if (path === "/account/email/verify") {
      if (!allowPortalRate(`acemver:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      if (typeof obj.email !== "string" || typeof obj.code !== "string") {
        return jsonPortalResponse(400, { ok: false, error: "invalid_request" }, duplicateClears);
      }
      const verified = await env.PORTAL_RPC.verifyAccountRecoveryEmail({
        sessionCookieValue: sessionCookie,
        clientIp,
        email: obj.email.slice(0, 320),
        code: obj.code.slice(0, 32),
      });
      if (!verified.ok) {
        const clears =
          verified.status === 401
            ? [...duplicateClears, clearCookie(SESSION_COOKIE, "Lax")]
            : duplicateClears;
        return jsonPortalResponse(verified.status, { ok: false, error: verified.error }, clears);
      }
      return jsonPortalResponse(
        200,
        { ok: true, masked_email: verified.maskedEmail, redirect: "/account/?email=linked" },
        duplicateClears,
      );
    }

    if (path === "/account/email/remove") {
      if (!allowPortalRate(`acemrem:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      const removed = await env.PORTAL_RPC.removeAccountRecoveryEmail(sessionCookie, clientIp);
      if (!removed.ok) {
        const clears =
          removed.status === 401
            ? [...duplicateClears, clearCookie(SESSION_COOKIE, "Lax")]
            : duplicateClears;
        return jsonPortalResponse(removed.status, { ok: false, error: removed.error }, clears);
      }
      return jsonPortalResponse(200, { ok: true }, duplicateClears);
    }

    if (path === "/account/passkey/register/options") {
      if (!allowPortalRate(`pkreg:${clientIp}`, 15, 0.3, nowMs)) {
        return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
          "retry-after": "5",
        });
      }
      const began = await env.PORTAL_RPC.beginPasskeyRegister(sessionCookie, clientIp);
      if (!began.ok) {
        return jsonPortalResponse(began.status, { ok: false, error: began.error }, duplicateClears);
      }
      return jsonPortalResponse(
        200,
        {
          ok: true,
          challenge: began.challenge,
          rpId: began.rpId,
          rpName: began.rpName,
          userIdB64u: began.userIdB64u,
          userName: began.userName,
          userDisplayName: began.userDisplayName,
          excludeCredentialIdsB64u: began.excludeCredentialIdsB64u,
          timeoutMs: began.timeoutMs,
        },
        [...duplicateClears, makeSetCookie(PASSKEY_CHAL_COOKIE, began.browserBinding, LOGIN_COOKIE_MAX_AGE, "Strict")],
      );
    }

    // POST /account/passkey/register/verify
    if (!allowPortalRate(`pkregv:${clientIp}`, 15, 0.3, nowMs)) {
      return jsonPortalResponse(429, { ok: false, error: "rate_limited" }, duplicateClears, {
        "retry-after": "5",
      });
    }
    if (!passkeyChal) {
      return jsonPortalResponse(
        400,
        { ok: false, error: "challenge_expired" },
        [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
      );
    }
    if (
      typeof obj.attestation_object_b64u !== "string" ||
      typeof obj.client_data_json_b64u !== "string"
    ) {
      return jsonPortalResponse(
        400,
        { ok: false, error: "invalid_request" },
        [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
      );
    }
    const label = typeof obj.label === "string" ? obj.label.slice(0, 64) : "";
    const done = await env.PORTAL_RPC.finishPasskeyRegister({
      sessionCookieValue: sessionCookie,
      browserBinding: passkeyChal,
      clientIp,
      label,
      attestationObjectB64u: obj.attestation_object_b64u,
      clientDataJsonB64u: obj.client_data_json_b64u,
    });
    if (!done.ok) {
      return jsonPortalResponse(
        done.status,
        { ok: false, error: done.error },
        [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
      );
    }
    return jsonPortalResponse(
      200,
      { ok: true, passkey_id: done.passkeyId, redirect: "/account/?passkey=added" },
      [...duplicateClears, clearCookie(PASSKEY_CHAL_COOKIE, "Strict")],
    );
  }

  const requiresFormCt = path !== "/account/login/start";
  const formRes = await readFormBody(request, requiresFormCt);
  if (!formRes.ok) {
    return htmlResponse(
      formRes.status,
      renderLayout("Invalid request", "<h1>Invalid request body</h1>"),
      duplicateClears,
    );
  }
  const form = formRes.params;

  const oauthStartMatch = path.match(/^\/login\/oauth\/(github|google|x)\/start$/);
  if (oauthStartMatch) {
    const provider = oauthStartMatch[1]!;
    if (!allowPortalRate(`oauthstart:${clientIp}`, 15, 0.3, nowMs)) {
      return redirectResponse("/login?oauth_err=failed", 303, duplicateClears);
    }
    const mode = form.get("mode") === "link" ? "link" : "login";
    if (mode === "link") {
      if (!sessionCookie) {
        return redirectResponse("/account/login", 303, [...duplicateClears, clearCookie(SESSION_COOKIE, "Lax")]);
      }
      if (!(await verifyScopedCsrfToken(sessionCookie, path, form.get("csrf")))) {
        return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
      }
    }
    const started = await env.PORTAL_RPC.startOAuthFlow({
      provider,
      mode,
      ...(mode === "link" && sessionCookie ? { sessionCookieValue: sessionCookie } : {}),
      nextPath: form.get("next") ?? "/account/",
      userCode: form.get("code") ?? "",
      clientIp,
    });
    if (!started.ok) {
      if (mode === "link") {
        const errParam = started.error === "self_custody_account" ? "self_custody" : "failed";
        return redirectResponse(`/account/?oauth_err=${errParam}`, 303, duplicateClears);
      }
      return redirectResponse("/login?oauth_err=failed", 303, duplicateClears);
    }
    return redirectResponse(started.authorizeUrl, 303, [
      ...duplicateClears,
      makeSetCookie(OAUTH_STATE_COOKIE, started.stateBindingCookie, started.maxAgeSec, "Lax"),
    ]);
  }

  if (path === "/login/oauth/claim") {
    if (!allowPortalRate(`oauthclaim:${clientIp}`, 12, 0.25, nowMs)) {
      return redirectResponse("/login/oauth/claim?err=rate_limited", 303, duplicateClears);
    }
    if (!parsedCookies.oauthClaim) {
      return redirectResponse("/login?oauth_err=state_expired", 303, [
        ...duplicateClears,
        clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      ]);
    }
    const rawHandle = (form.get("handle") ?? "").trim();
    const done = await env.PORTAL_RPC.completeOAuthSignup({
      claimCookieValue: parsedCookies.oauthClaim,
      handle: rawHandle,
      clientIp,
      country: extractCountry(request),
      clientSummary: summarizeClientUa(request.headers.get("user-agent")),
    });
    if (!done.ok) {
      if (
        done.error === "handle_taken" ||
        done.error === "handle_reserved" ||
        done.error === "invalid_handle"
      ) {
        return redirectResponse(`/login/oauth/claim?err=${done.error}`, 303, duplicateClears);
      }
      if (done.error === "signup_rate_limited" || done.error === "rate_limited") {
        return redirectResponse("/login/oauth/claim?err=rate_limited", 303, duplicateClears);
      }
      return redirectResponse("/login?oauth_err=failed", 303, [
        ...duplicateClears,
        clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      ]);
    }
    if (done.cliApproved) {
      return htmlResponse(
        200,
        renderLayout(
          "Signed in",
          `<h1>Welcome @${escapeHtml(done.handle)}</h1><p>CLI sign-in approved — you can return to your terminal, or open your <a href="/account/">Account Portal</a>.</p>`,
        ),
        [
          ...duplicateClears,
          clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
          makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
        ],
      );
    }
    return redirectResponse(done.nextPath || "/account/", 303, [
      ...duplicateClears,
      clearCookie(OAUTH_CLAIM_COOKIE, "Lax"),
      makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
    ]);
  }

  if (path === "/account/oauth/unlink") {
    if (!allowPortalRate(`post:${clientIp}`, 20, 1, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [...duplicateClears, clearCookie(SESSION_COOKIE, "Lax")]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/oauth/unlink", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const provider = (form.get("provider") ?? "").trim();
    const res = await env.PORTAL_RPC.unlinkOAuthProvider({
      sessionCookieValue: sessionCookie,
      provider,
      clientIp,
    });
    if (!res.ok) {
      if (res.error === "last_login_method") {
        return redirectResponse("/account/?oauth_err=last_login_method", 303, duplicateClears);
      }
      return redirectResponse("/account/?oauth_err=failed", 303, duplicateClears);
    }
    return redirectResponse("/account/?oauth=unlinked", 303, duplicateClears);
  }

  if (path === "/login/approve") {
    if (!allowPortalRate(`cliapprove:${clientIp}`, 15, 0.3, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse(`/login?code=${encodeURIComponent(form.get("code") ?? "")}`, 303, duplicateClears);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/login/approve", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const code = (form.get("code") ?? "").trim();
    const res = await env.PORTAL_RPC.approveAuthSessionFlowFromPortal(sessionCookie, clientIp, code);
    if (!res.ok) {
      return htmlResponse(
        res.status,
        renderLayout("Approval failed", `<h1>Could not approve sign-in</h1><p>${escapeHtml(res.error)}</p>`),
        duplicateClears,
      );
    }
    return htmlResponse(
      200,
      renderLayout(
        "Signed in",
        `<h1>Approved for @${escapeHtml(res.handle)}</h1><p>You can close this tab and return to your terminal.</p>`,
      ),
      duplicateClears,
    );
  }

  if (path === "/account/login/start") {
    if (!allowPortalRate(`start:${clientIp}`, 10, 0.2, nowMs)) {
      return redirectResponse("/account/login?rate_limited=1", 303, duplicateClears);
    }
    const started = await env.PORTAL_RPC.startLogin({
      clientIp,
      country: extractCountry(request),
      clientSummary: summarizeClientUa(request.headers.get("user-agent")),
    });
    if (!started.ok) {
      if (started.status === 429) {
        return redirectResponse("/account/login?rate_limited=1", 303, duplicateClears);
      }
      return htmlResponse(
        started.status,
        renderLayout("Sign-in unavailable", "<h1>Sign-in temporarily unavailable</h1><p>Please try again in a moment.</p>"),
        duplicateClears,
      );
    }
    // Only cancel prior login challenge AFTER the replacement challenge is durably admitted!
    if (loginBinding) {
      await env.PORTAL_RPC.cancelLogin(loginBinding, clientIp);
    }
    return redirectResponse("/account/login", 303, [
      ...duplicateClears,
      makeSetCookie(LOGIN_COOKIE, started.browserBinding, LOGIN_COOKIE_MAX_AGE, "Strict"),
    ]);
  }

  if (path === "/account/login/complete") {
    if (!allowPortalRate(`complete:${clientIp}`, 20, 1, nowMs)) {
      return redirectResponse("/account/login?rate_limited=1", 303, duplicateClears);
    }
    if (!loginBinding) {
      return redirectResponse("/account/login?expired=1", 303, [
        ...duplicateClears,
        clearCookie(LOGIN_COOKIE, "Strict"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(loginBinding, "/account/login/complete", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const done = await env.PORTAL_RPC.completeLogin(loginBinding, clientIp);
    if (!done.ok) {
      if (done.status === 202 && done.error === "approval_pending") {
        return redirectResponse("/account/login?pending=1", 303, duplicateClears);
      }
      if (done.error === "device_revoked_or_expired") {
        return redirectResponse("/account/login?device_inactive=1", 303, [
          ...duplicateClears,
          clearCookie(LOGIN_COOKIE, "Strict"),
        ]);
      }
      return redirectResponse("/account/login?expired=1", 303, [
        ...duplicateClears,
        clearCookie(LOGIN_COOKIE, "Strict"),
      ]);
    }
    return redirectResponse("/account/", 303, [
      ...duplicateClears,
      clearCookie(LOGIN_COOKIE, "Strict"),
      makeSetCookie(SESSION_COOKIE, done.sessionCookieValue, done.maxAgeSec, "Lax"),
    ]);
  }

  if (path === "/account/login/cancel") {
    if (!allowPortalRate(`post:${clientIp}`, 20, 1, nowMs)) {
      return redirectResponse("/account/login?rate_limited=1", 303, duplicateClears);
    }
    if (loginBinding) {
      if (!(await verifyScopedCsrfToken(loginBinding, "/account/login/cancel", form.get("csrf")))) {
        return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
      }
      await env.PORTAL_RPC.cancelLogin(loginBinding, clientIp);
    }
    return redirectResponse("/account/login", 303, [
      ...duplicateClears,
      clearCookie(LOGIN_COOKIE, "Strict"),
    ]);
  }

  if (path === "/account/logout") {
    if (!allowPortalRate(`post:${clientIp}`, 20, 1, nowMs)) {
      return redirectResponse("/account/login?rate_limited=1", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/logout", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    await env.PORTAL_RPC.revokeSession(sessionCookie, clientIp, null, false);
    return redirectResponse("/account/login?signed_out=1", 303, [
      ...duplicateClears,
      clearCookie(SESSION_COOKIE, "Lax"),
    ]);
  }

  if (path === "/account/sessions/revoke") {
    if (!allowPortalRate(`post:${clientIp}`, 20, 1, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/sessions/revoke", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const targetId = parseDecimalSafeId(form.get("session_id") ?? "");
    if (targetId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid session ID</h1>"), duplicateClears);
    }
    const rev = await env.PORTAL_RPC.revokeSession(sessionCookie, clientIp, targetId, false);
    if (!rev.ok) {
      if (rev.error === "root_session_protected") {
        return redirectResponse("/account/?protected=1", 303, duplicateClears);
      }
      if (rev.status === 401 || rev.status === 403) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not revoke session right now</h1>"),
        duplicateClears,
      );
    }
    if (rev.revokedCurrent) {
      return redirectResponse("/account/login?signed_out=1", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    return redirectResponse("/account/", 303, duplicateClears);
  }

  if (path === "/account/sessions/revoke-all") {
    if (!allowPortalRate(`post:${clientIp}`, 20, 1, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/sessions/revoke-all", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const rev = await env.PORTAL_RPC.revokeSession(sessionCookie, clientIp, null, true);
    if (!rev.ok && rev.status >= 500) {
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not sign out all sessions right now</h1>"),
        duplicateClears,
      );
    }
    return redirectResponse("/account/login?signed_out=1", 303, [
      ...duplicateClears,
      clearCookie(SESSION_COOKIE, "Lax"),
    ]);
  }

  // -------------------------------------------------------------------------
  // Actionable Friends & Social Graph POSTs (synced live with AccountDO!)
  // -------------------------------------------------------------------------
  if (
    path === "/account/friends/add" ||
    path === "/account/friends/accept" ||
    path === "/account/friends/remove" ||
    path === "/account/friends/block" ||
    path === "/account/friends/unblock"
  ) {
    if (!allowPortalRate(`social:${clientIp}`, 20, 0.5, nowMs)) {
      return redirectResponse("/account/?friend_err=rate_limited", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, path, form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }

    let res;
    if (path === "/account/friends/add") {
      const rawHandle = (form.get("handle") ?? "").slice(0, 64);
      res = await env.PORTAL_RPC.addFriendByHandle(sessionCookie, clientIp, rawHandle);
    } else {
      const peerId = parseDecimalSafeId(form.get("peer_account_id") ?? "");
      if (peerId === null) {
        return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid peer account ID</h1>"), duplicateClears);
      }
      if (path === "/account/friends/accept") {
        res = await env.PORTAL_RPC.acceptFriendRequest(sessionCookie, clientIp, peerId);
      } else if (path === "/account/friends/block") {
        res = await env.PORTAL_RPC.blockPeer(sessionCookie, clientIp, peerId);
      } else {
        res = await env.PORTAL_RPC.removeFriendOrUnblock(sessionCookie, clientIp, peerId);
      }
    }

    if (!res.ok) {
      if (res.status === 401 || res.status === 403) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (res.status === 429) {
        return redirectResponse("/account/?friend_err=rate_limited", 303, duplicateClears);
      }
      if (res.error === "invalid_handle") {
        return redirectResponse("/account/?friend_err=invalid_handle", 303, duplicateClears);
      }
      if (res.error === "not_found") {
        return redirectResponse("/account/?friend_err=not_found", 303, duplicateClears);
      }
      if (res.error === "cannot_friend_self") {
        return redirectResponse("/account/?friend_err=self", 303, duplicateClears);
      }
      if (res.error === "target_blocked") {
        return redirectResponse("/account/?friend_err=blocked", 303, duplicateClears);
      }
      if (res.error === "friend_limit_reached" || res.error === "pending_requests_limit_reached") {
        return redirectResponse("/account/?friend_err=limit", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not update friends list right now</h1>"),
        duplicateClears,
      );
    }

    return redirectResponse(`/account/?friend=${res.action}`, 303, duplicateClears);
  }

  // -------------------------------------------------------------------------
  // Actionable Active Parties POSTs (leave / disband synced live with PartyDO)
  // -------------------------------------------------------------------------
  if (path === "/account/parties/leave" || path === "/account/parties/disband") {
    if (!allowPortalRate(`party:${clientIp}`, 20, 0.5, nowMs)) {
      return redirectResponse("/account/?party_err=rate_limited", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, path, form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const partyId = parseDecimalSafeId(form.get("party_id") ?? "");
    if (partyId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid party ID</h1>"), duplicateClears);
    }
    const res =
      path === "/account/parties/disband"
        ? await env.PORTAL_RPC.disbandPartyFromPortal(sessionCookie, clientIp, partyId)
        : await env.PORTAL_RPC.leavePartyFromPortal(sessionCookie, clientIp, partyId);
    if (!res.ok) {
      if (res.status === 401) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (res.status === 429) {
        return redirectResponse("/account/?party_err=rate_limited", 303, duplicateClears);
      }
      if (res.error === "not_leader") {
        return redirectResponse("/account/?party_err=not_leader", 303, duplicateClears);
      }
      if (res.status === 404 || res.error === "not_found") {
        return redirectResponse("/account/?party_err=not_found", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not update party right now</h1>"),
        duplicateClears,
      );
    }
    return redirectResponse(`/account/?party=${res.action}`, 303, duplicateClears);
  }

  // -------------------------------------------------------------------------
  // Member Referral Invite Mint & Revoke POSTs (Unit 2)
  // -------------------------------------------------------------------------
  if (path === "/account/invites/mint" || path === "/account/invites/revoke") {
    if (!allowPortalRate(`invite:${clientIp}`, 15, 0.25, nowMs)) {
      return redirectResponse("/account/?invite_err=rate_limited", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, path, form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }

    if (path === "/account/invites/mint") {
      const mintNonce = (form.get("mint_nonce") ?? "").trim();
      const res = await env.PORTAL_RPC.mintMemberInvite(sessionCookie, clientIp, mintNonce);
      if (!res.ok) {
        if (res.status === 401) {
          return redirectResponse("/account/login?expired=1", 303, [
            ...duplicateClears,
            clearCookie(SESSION_COOKIE, "Lax"),
          ]);
        }
        if (res.error === "duplicate_mint_nonce") {
          return redirectResponse("/account/?invite_err=already_submitted", 303, duplicateClears);
        }
        if (
          res.error === "quota_exhausted" ||
          res.error === "max_active_reached" ||
          res.error === "cooldown_active" ||
          res.error === "global_limit_reached" ||
          res.error === "rate_limited"
        ) {
          return redirectResponse(`/account/?invite_err=${res.error}`, 303, duplicateClears);
        }
        return htmlResponse(
          503,
          renderLayout("Temporarily unavailable", "<h1>Could not mint invite right now</h1>"),
          duplicateClears,
        );
      }
      // Return 200 OK (Cache-Control: no-store, Referrer-Policy: no-referrer) displaying token ONCE!
      return htmlResponse(
        200,
        renderMintedInviteOncePage({
          inviteId: res.inviteId,
          inviteToken: res.inviteToken,
          expiresAtMs: res.expiresAtMs,
        }),
        duplicateClears,
      );
    }

    const inviteId = parseDecimalSafeId(form.get("invite_id") ?? "");
    if (inviteId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid invite ID</h1>"), duplicateClears);
    }
    const rev = await env.PORTAL_RPC.revokeMemberInvite(sessionCookie, clientIp, inviteId);
    if (!rev.ok) {
      if (rev.status === 401) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (rev.status === 429) {
        return redirectResponse("/account/?invite_err=rate_limited", 303, duplicateClears);
      }
      if (rev.status === 404 || rev.error === "not_found") {
        return redirectResponse("/account/?invite_err=not_found", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not revoke invite right now</h1>"),
        duplicateClears,
      );
    }
    return redirectResponse("/account/?invite=revoked", 303, duplicateClears);
  }

  // -------------------------------------------------------------------------
  // Organization & Nested Group Admin POSTs (Unit 4; org_id-scoped CSRF!)
  // -------------------------------------------------------------------------
  if (
    path === "/account/orgs/policy" ||
    path === "/account/orgs/group-policy" ||
    path === "/account/orgs/group-create" ||
    path === "/account/orgs/offboard" ||
    path === "/account/orgs/guest-grant" ||
    path === "/account/orgs/guest-revoke" ||
    path === "/account/orgs/relay-add" ||
    path === "/account/orgs/relay-remove"
  ) {
    if (!allowPortalRate(`org:${clientIp}`, 20, 0.5, nowMs)) {
      return redirectResponse("/account/?org_err=rate_limited", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    const orgId = parseDecimalSafeId(form.get("org_id") ?? "");
    if (orgId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid org ID</h1>"), duplicateClears);
    }
    // Strictly enforce org_id-scoped CSRF token!
    if (!(await verifyScopedCsrfToken(sessionCookie, `${path}:${orgId}`, form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }

    let res;
    let okTag = "policy";
    if (path === "/account/orgs/policy") {
      const extPol = Number.parseInt(form.get("external_policy") ?? "", 10);
      const reqForce = form.get("require_force_relays") === "1";
      res = await env.PORTAL_RPC.updateOrgPolicyFromPortal(sessionCookie, clientIp, {
        orgId,
        externalPolicy: extPol,
        requireForceRelays: reqForce,
      });
      okTag = "policy";
    } else if (path === "/account/orgs/group-policy") {
      const groupId = parseDecimalSafeId(form.get("group_id") ?? "");
      if (groupId === null) {
        return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid group ID</h1>"), duplicateClears);
      }
      const extPol = Number.parseInt(form.get("external_policy") ?? "", 10);
      res = await env.PORTAL_RPC.updateGroupPolicyFromPortal(sessionCookie, clientIp, {
        orgId,
        groupId,
        externalPolicy: Number.isNaN(extPol) ? null : extPol,
        requireForceRelays: form.get("require_force_relays") === "1" ? true : null,
      });
      okTag = "group_policy";
    } else if (path === "/account/orgs/group-create") {
      const parentRaw = (form.get("parent_group_id") ?? "").trim();
      let parentGroupId: number | null = null;
      if (parentRaw.length > 0) {
        parentGroupId = parseDecimalSafeId(parentRaw);
        if (parentGroupId === null) {
          return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid parent group ID</h1>"), duplicateClears);
        }
      }
      const extRaw = (form.get("external_policy") ?? "").trim();
      const extPol = extRaw.length > 0 ? Number.parseInt(extRaw, 10) : null;
      res = await env.PORTAL_RPC.createOrgGroupFromPortal(sessionCookie, clientIp, {
        orgId,
        parentGroupId,
        slug: (form.get("slug") ?? "").slice(0, 64),
        displayName: (form.get("display_name") ?? "").slice(0, 120),
        externalPolicy: extPol !== null && Number.isNaN(extPol) ? null : extPol,
        requireForceRelays: form.get("require_force_relays") === "1" ? true : null,
      });
      okTag = "group_created";
    } else if (path === "/account/orgs/relay-add" || path === "/account/orgs/relay-remove") {
      const relayUrl = (form.get("relay_url") ?? "").trim().slice(0, 128);
      if (!relayUrl) {
        return htmlResponse(400, renderLayout("Bad request", "<h1>Missing relay URL</h1>"), duplicateClears);
      }
      res =
        path === "/account/orgs/relay-add"
          ? await env.PORTAL_RPC.addOrgRelayFromPortal(sessionCookie, clientIp, { orgId, relayUrl })
          : await env.PORTAL_RPC.removeOrgRelayFromPortal(sessionCookie, clientIp, { orgId, relayUrl });
      okTag = path === "/account/orgs/relay-add" ? "relay_added" : "relay_removed";
    } else if (path === "/account/orgs/offboard") {
      const targetId = parseDecimalSafeId(form.get("target_account_id") ?? "");
      if (targetId === null) {
        return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid target account ID</h1>"), duplicateClears);
      }
      res = await env.PORTAL_RPC.offboardOrgMemberFromPortal(sessionCookie, clientIp, {
        orgId,
        targetAccountId: targetId,
      });
      okTag = "offboarded";
    } else if (path === "/account/orgs/guest-grant") {
      const grpRaw = (form.get("group_id") ?? "").trim();
      let groupId: number | null = null;
      if (grpRaw.length > 0) {
        groupId = parseDecimalSafeId(grpRaw);
        if (groupId === null) {
          return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid group ID</h1>"), duplicateClears);
        }
      }
      const ttlHours = Number.parseInt(form.get("ttl_hours") ?? "24", 10) || 24;
      res = await env.PORTAL_RPC.grantOrgGuestFromPortal(sessionCookie, clientIp, {
        orgId,
        groupId,
        rawHandle: (form.get("handle") ?? "").slice(0, 64),
        ttlHours,
      });
      okTag = "guest_granted";
    } else {
      const grantId = parseDecimalSafeId(form.get("guest_grant_id") ?? "");
      if (grantId === null) {
        return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid guest grant ID</h1>"), duplicateClears);
      }
      res = await env.PORTAL_RPC.revokeOrgGuestFromPortal(sessionCookie, clientIp, {
        orgId,
        guestGrantId: grantId,
      });
      okTag = "guest_revoked";
    }

    if (!res.ok) {
      if (res.status === 401) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      return redirectResponse(`/account/?org_err=${encodeURIComponent(res.error)}`, 303, duplicateClears);
    }
    return redirectResponse(`/account/?org=${okTag}`, 303, duplicateClears);
  }

  if (path === "/account/passkey/delete") {
    if (!allowPortalRate(`pkdel:${clientIp}`, 20, 0.5, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/passkey/delete", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const passkeyId = parseDecimalSafeId(form.get("passkey_id") ?? "");
    if (passkeyId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid passkey ID</h1>"), duplicateClears);
    }
    const del = await env.PORTAL_RPC.deletePasskey(sessionCookie, clientIp, passkeyId);
    if (!del.ok) {
      if (del.status === 401 || del.status === 403) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (del.error === "cannot_delete_last_login_method") {
        return redirectResponse("/account/?passkey_err=last_login_method", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not remove passkey right now</h1>"),
        duplicateClears,
      );
    }
    if (del.revokedCurrent) {
      return redirectResponse("/account/login?signed_out=1", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    return redirectResponse("/account/?passkey=deleted", 303, duplicateClears);
  }

  if (path === "/account/devices/revoke") {
    if (!allowPortalRate(`devrev:${clientIp}`, 20, 0.5, nowMs)) {
      return htmlResponse(429, renderLayout("Too many requests", "<h1>Too many requests</h1>"), duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/devices/revoke", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const deviceId = parseDecimalSafeId(form.get("device_id") ?? "");
    if (deviceId === null) {
      return htmlResponse(400, renderLayout("Bad request", "<h1>Invalid device ID</h1>"), duplicateClears);
    }
    const rev = await env.PORTAL_RPC.revokeDeviceFromPortal(sessionCookie, clientIp, deviceId);
    if (!rev.ok) {
      if (rev.status === 401) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (rev.error === "root_key_required") {
        return redirectResponse("/account/?device_err=root_key_required", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not revoke device right now</h1>"),
        duplicateClears,
      );
    }
    return redirectResponse("/account/?device=revoked", 303, duplicateClears);
  }

  if (path === "/account/email/remove") {
    if (!allowPortalRate(`acemrem:${clientIp}`, 15, 0.3, nowMs)) {
      return redirectResponse("/account/?email_err=rate_limited", 303, duplicateClears);
    }
    if (!sessionCookie) {
      return redirectResponse("/account/login", 303, [
        ...duplicateClears,
        clearCookie(SESSION_COOKIE, "Lax"),
      ]);
    }
    if (!(await verifyScopedCsrfToken(sessionCookie, "/account/email/remove", form.get("csrf")))) {
      return htmlResponse(403, renderLayout("Forbidden", "<h1>This page is out of date</h1><p>Reload the page and try again.</p>"), duplicateClears);
    }
    const removed = await env.PORTAL_RPC.removeAccountRecoveryEmail(sessionCookie, clientIp);
    if (!removed.ok) {
      if (removed.status === 401 || removed.status === 403) {
        return redirectResponse("/account/login?expired=1", 303, [
          ...duplicateClears,
          clearCookie(SESSION_COOKIE, "Lax"),
        ]);
      }
      if (removed.error === "passkey_required_to_remove_email") {
        return redirectResponse("/account/?email_err=passkey_required", 303, duplicateClears);
      }
      if (removed.status === 429) {
        return redirectResponse("/account/?email_err=rate_limited", 303, duplicateClears);
      }
      return htmlResponse(
        503,
        renderLayout("Temporarily unavailable", "<h1>Could not remove recovery email right now</h1>"),
        duplicateClears,
      );
    }
    return redirectResponse("/account/?email=removed", 303, duplicateClears);
  }

  return htmlResponse(404, renderLayout("Not found", "<h1>Not found</h1>"), duplicateClears);
}

export async function handlePortalFetch(request: Request, env: PortalEnv): Promise<Response> {
  const t0 = Date.now();
  let route = "/account/*";
  try {
    route = classifyRouteFamily(new URL(request.url).pathname);
  } catch {
    route = "/invalid";
  }
  try {
    const resp = await routePortalRequest(request, env);
    emitTelemetry(env.TELEMETRY, {
      service: "portal",
      event: route,
      detail: request.method,
      status: resp.status,
      latencyMs: Date.now() - t0,
    });
    return resp;
  } catch {
    emitTelemetry(env.TELEMETRY, {
      service: "portal",
      event: route,
      detail: "exception",
      status: 503,
      latencyMs: Date.now() - t0,
    });
    return htmlResponse(
      503,
      renderLayout(
        "Temporarily unavailable",
        "<h1>Account portal temporarily unavailable</h1><p>Please try again in a moment.</p>",
      ),
      [],
      request.method === "HEAD",
    );
  }
}

export default {
  fetch: handlePortalFetch,
};

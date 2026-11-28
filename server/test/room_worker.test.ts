import { describe, expect, it, vi } from "vitest";
import { PARTY_LOG_JS } from "../src/web_party_ui";
import { bytesToBase64, bytesToBase64Url } from "../src/binary";
import { handlePortalFetch, type PortalEnv } from "../src/portal_worker";
import type { PortalRpcClient } from "../src/portal_types";
import {
  ROOM_APP_JS,
  ROOM_ASSET_URLS,
  ROOM_FONT_URLS,
  ROOM_WASM_BYTE_LENGTH,
  ROOM_WASM_SRI,
  ROOM_WORKER_JS,
} from "../src/room_client/embedded_assets";
import {
  buildHandoffPopMessage,
  deriveHandoffSessionTag,
  mintRoomHandoffToken,
  ROOM_ORIGIN,
  verifyRoomAssertionHeader,
  verifyRoomHandoffAndPop,
} from "../src/room_client/handoff";
import {
  handleRoomFetch,
  ROOM_CSP,
  ROOM_SESSION_COOKIE,
  type RoomEnv,
  type RoomPortalRpc,
} from "../src/room_worker";

const TEST_HANDOFF_SECRET = "test-room-handoff-secret-32-bytes-minimum-len";

const EXPECTED_SPEC_V31_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' wss://room.multiplayer.tech; style-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types mp-room-worker";

async function derivePortalCsrf(sessionCookie: string, actionPath: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(sessionCookie),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, enc.encode(`mpwebcsrf1:${actionPath}`)),
  );
  return Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");
}

function makeNonceConsumer(): {
  seen: Set<string>;
  rpc: RoomPortalRpc;
} {
  const seen = new Set<string>();
  const rpc: RoomPortalRpc = {
    consumeRoomHandoffNonce: vi.fn(async (accountId: number, nonceB64u: string, _exp: number) => {
      const k = `${accountId}:${nonceB64u}`;
      if (seen.has(k)) {
        return { ok: false as const, error: "handoff_already_used" };
      }
      seen.add(k);
      return { ok: true as const };
    }),
  };
  return { seen, rpc };
}

function makeRoomEnv(opts?: {
  apiHandler?: (req: Request) => Promise<Response> | Response;
  telemetryEvents?: unknown[];
  portalRpc?: RoomPortalRpc;
  secret?: string;
  allowDevFallback?: string;
  allowedHost?: string;
  allowTestLocalNonce?: string;
}): RoomEnv {
  const apiHandler =
    opts?.apiHandler ??
    (() =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }));
  const telemetryEvents = opts?.telemetryEvents ?? [];
  return {
    API_SVC: {
      fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        return apiHandler(req);
      },
    } as unknown as Fetcher,
    ...(opts?.portalRpc ? { PORTAL_RPC: opts.portalRpc } : {}),
    TELEMETRY: {
      writeDataPoint: (dp: unknown) => {
        telemetryEvents.push(dp);
      },
    } as unknown as AnalyticsEngineDataset,
    ALLOWED_ROOM_HOST: opts?.allowedHost ?? "room.multiplayer.tech",
    PORTAL_ORIGIN: "https://multiplayer.tech",
    ...(opts?.secret !== undefined ? { ROOM_HANDOFF_SECRET: opts.secret } : { ROOM_HANDOFF_SECRET: TEST_HANDOFF_SECRET }),
    ...(opts?.allowDevFallback !== undefined ? { ALLOW_DEV_FALLBACK_HANDOFF: opts.allowDevFallback } : {}),
    ...(opts?.allowTestLocalNonce !== undefined
      ? { ALLOW_TEST_LOCAL_NONCE_STORE: opts.allowTestLocalNonce }
      : {}),
  };
}

function makePortalEnv(overrides?: {
  rpc?: Partial<PortalRpcClient>;
  secret?: string;
  allowDevFallback?: string;
  allowedHost?: string;
}): PortalEnv {
  const stubRpc = {
    getSessionMe: vi.fn(async () => ({
      ok: true as const,
      signedIn: true as const,
      accountId: 1001,
      handle: "alice",
    })),
    stagePendingInvite: vi.fn(async () => ({
      ok: true as const,
      cookieValue: "A".repeat(48),
      maxAgeSec: 600,
    })),
    ...(overrides?.rpc ?? {}),
  } as unknown as PortalRpcClient;

  return {
    PORTAL_RPC: stubRpc,
    ALLOWED_PORTAL_HOST: overrides?.allowedHost ?? "multiplayer.tech",
    API_BASE_URL: "https://api.multiplayer.tech",
    ...(overrides?.secret !== undefined
      ? { ROOM_HANDOFF_SECRET: overrides.secret }
      : { ROOM_HANDOFF_SECRET: TEST_HANDOFF_SECRET }),
    ...(overrides?.allowDevFallback !== undefined
      ? { ALLOW_DEV_FALLBACK_HANDOFF: overrides.allowDevFallback }
      : {}),
  };
}

function assertStrictSecurityHeaders(resp: Response): void {
  expect(resp.headers.get("content-security-policy")).toBe(EXPECTED_SPEC_V31_CSP);
  expect(ROOM_CSP).toBe(EXPECTED_SPEC_V31_CSP);
  expect(ROOM_CSP).toContain("form-action 'none'");
  expect(resp.headers.get("cross-origin-opener-policy")).toBe("same-origin");
  expect(resp.headers.get("cross-origin-resource-policy")).toBe("same-origin");
  expect(resp.headers.get("referrer-policy")).toBe("no-referrer");
  expect(resp.headers.get("x-content-type-options")).toBe("nosniff");
  expect(resp.headers.get("x-frame-options")).toBe("DENY");
  expect(resp.headers.get("strict-transport-security")).toBe("max-age=31536000");
}

function assertZeroInlineScriptsOrStyles(html: string): void {
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  expect(scriptMatches.length).toBeGreaterThan(0);
  for (const m of scriptMatches) {
    const attrs = m[1] ?? "";
    const body = (m[2] ?? "").trim();
    expect(attrs).toMatch(/\bsrc="\/assets\/room-app\.[0-9a-f]{12}\.js"/);
    expect(attrs.toLowerCase()).not.toContain("importmap");
    expect(body).toBe("");
  }
  expect(html.toLowerCase()).not.toContain("<style");
  expect(html.toLowerCase()).not.toContain("importmap");
  expect(html).not.toMatch(/\son[a-z]+\s*=/i);
}

describe("Isolated E2EE Origin (room.multiplayer.tech) + Fable JSMNTL Hardening Regressions", () => {
  it("1. Serves /i/:id and /r/:id with hardened §8 CSP (incl. form-action 'none'), sticky security alert DOM, and zero inline scripts", async () => {
    const env = makeRoomEnv();

    const invResp = await handleRoomFetch(new Request("https://room.multiplayer.tech/i/42"), env);
    expect(invResp.status).toBe(200);
    expect(invResp.headers.get("content-type")).toBe("text/html; charset=utf-8");
    assertStrictSecurityHeaders(invResp);
    const invHtml = await invResp.text();
    assertZeroInlineScriptsOrStyles(invHtml);
    expect(invHtml).toContain(`href="${ROOM_ASSET_URLS.css}"`);
    expect(invHtml).toContain(`src="${ROOM_ASSET_URLS.app}"`);
    expect(invHtml).toContain('id="mp-security-alert"');

    const roomResp = await handleRoomFetch(new Request("https://room.multiplayer.tech/r/42"), env);
    expect(roomResp.status).toBe(200);
    expect(roomResp.headers.get("content-type")).toBe("text/html; charset=utf-8");
    assertStrictSecurityHeaders(roomResp);
    const roomHtml = await roomResp.text();
    assertZeroInlineScriptsOrStyles(roomHtml);
    expect(roomHtml).toContain('id="mp-security-alert"');
    expect(roomHtml).toContain('id="mp-trust-tier"');
    expect(roomHtml).toContain('id="mp-agent-badge"');
    expect(roomHtml).toContain('id="mp-epoch-auth-code"');

    // Wrong host and plaintext HTTP fail closed (404)
    expect((await handleRoomFetch(new Request("https://multiplayer.tech/r/42"), env)).status).toBe(404);
    expect((await handleRoomFetch(new Request("http://room.multiplayer.tech/r/42"), env)).status).toBe(404);
  });

  it("2. Serves mp_mls_wasm.wasm with exact SHA-384 SRI, strict WASM import allowlist, strict IDB durability, deadlock-free lock discipline, and dedicated Worker fallback", async () => {
    const env = makeRoomEnv();
    const resp = await handleRoomFetch(
      new Request(`https://room.multiplayer.tech${ROOM_ASSET_URLS.wasm}`),
      env,
    );
    expect(resp.status).toBe(200);
    expect(resp.headers.get("content-type")).toBe("application/wasm");
    expect(resp.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    assertStrictSecurityHeaders(resp);

    const wasmBuf = await resp.arrayBuffer();
    const wasmBytes = new Uint8Array(wasmBuf);
    expect(wasmBytes.byteLength).toBe(ROOM_WASM_BYTE_LENGTH);
    expect(Array.from(wasmBytes.subarray(0, 8))).toEqual([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    // Independent SHA-384 SRI check
    const digestBuf = await crypto.subtle.digest("SHA-384", wasmBuf);
    const computedSri = `sha384-${bytesToBase64(new Uint8Array(digestBuf))}`;
    expect(computedSri).toBe(ROOM_WASM_SRI);
    expect(computedSri).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);

    // Verify room-worker.js invariants (Bugs 2, 3, 4, 6, 7 + non-blocking)
    const workerResp = await handleRoomFetch(
      new Request(`https://room.multiplayer.tech${ROOM_ASSET_URLS.worker}`),
      env,
    );
    expect(workerResp.status).toBe(200);
    const workerBody = await workerResp.text();
    expect(workerBody).toBe(ROOM_WORKER_JS);
    // Bug 7: SRI regex validation + independent crypto.subtle.digest("SHA-384", ...)
    expect(workerBody).toContain(ROOM_ASSET_URLS.wasm);
    expect(workerBody).toContain(computedSri);
    expect(workerBody).toContain("SRI_SHA384_RE.test(WASM_SRI)");
    expect(workerBody).toContain('crypto.subtle.digest("SHA-384"');
    // Bug 3: Fail-closed RNG & import allowlist (zero `() => 0` default catch-all)
    expect(workerBody).toContain("wasm_getRandomValues_unrecognized_signature");
    expect(workerBody).toContain("wasm_disallowed_import");
    // Bug 4: Strict durability assertion (zero silent fallback)
    expect(workerBody).toContain('tx.durability !== "strict"');
    expect(workerBody).toContain("storage_durability_unsupported");
    // Bug 2: No re-entrant withPartyLock in triggerCommitUpdateOrAdd (catchupCommits runs after lock release)
    const triggerFn = workerBody.slice(
      workerBody.indexOf("async function triggerCommitUpdateOrAdd"),
      workerBody.indexOf("function sendOutboxEntryOnWs"),
    );
    const lockCloseIdx = triggerFn.indexOf("return { commitBytes, welcomeBytes, welcomeAuthBytes };");
    const catchupIdx = triggerFn.indexOf("await catchupCommits(partyId)");
    expect(lockCloseIdx).toBeGreaterThan(0);
    expect(catchupIdx).toBeGreaterThan(lockCloseIdx);
    // Bug 6: Dedicated Worker fallback posts worker_attached & init_device refuses overwrite
    expect(workerBody).toContain('self.postMessage({ type: "worker_attached", mode: "dedicated_worker" })');
    expect(workerBody).toContain("alreadyInitialized: true");
    // Non-blocking: persisted last_epoch, liveQueue drained in finally, WS reconnect + same-epoch outbox flush
    expect(workerBody).toContain("loadPersistedLastEpoch");
    expect(workerBody).toContain("drainLiveQueue(partyId)");
    expect(workerBody).toContain("scheduleReconnect(partyId)");
    expect(workerBody).toContain("flushAndRequeueOutbox");

    // Verify room-app.js invariants (Bugs 6 & 8)
    const appResp = await handleRoomFetch(
      new Request(`https://room.multiplayer.tech${ROOM_ASSET_URLS.app}`),
      env,
    );
    expect(appResp.status).toBe(200);
    const appBody = await appResp.text();
    expect(appBody).toBe(ROOM_APP_JS);
    expect(appBody).toContain('createPolicy("mp-room-worker"');
    expect(appBody).toContain(ROOM_ASSET_URLS.worker);
    // Bug 6: sends init_device on worker_attached; zero useless page-side navigator.locks around postMessage
    expect(appBody).toContain('type: "init_device", partyId');
    expect(appBody).not.toContain("navigator.locks.request");
    // Bug 8: sticky security alert, static error mapping, partyId filtering, honest invite copy
    expect(appBody).toContain("setStickySecurityAlert");
    expect(appBody).toContain("if (msg.partyId !== partyId) return;");
    expect(appBody).toContain("mapStaticCode");
    expect(appBody).not.toContain("Invite fragment verified locally");
    const appCodeOnly = appBody.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    expect(appCodeOnly).not.toMatch(
      /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new Function/,
    );
  });

  it("2b. Draws the room as the party window and serves B612 from its own origin, loading nothing from any other", async () => {
    const env = makeRoomEnv();

    const cssResp = await handleRoomFetch(new Request(`https://room.multiplayer.tech${ROOM_ASSET_URLS.css}`), env);
    expect(cssResp.status).toBe(200);
    const css = await cssResp.text();
    // One system: the shared tokens and the party window are in this origin's stylesheet too.
    expect(css).toContain("--net: #2438dc");
    expect(css).toContain(".pw-log");
    expect(css).toContain(".badge-tier-3");
    expect(css).not.toMatch(/url\(["']?(https?:)?\/\//);

    expect(ROOM_FONT_URLS).toHaveLength(4);
    for (const fontUrl of ROOM_FONT_URLS) {
      expect(fontUrl).toMatch(/^\/assets\/b612-(mono-)?(400|700)\.[0-9a-f]{12}\.woff2$/);
      expect(css).toContain(`url("${fontUrl}")`);
      const resp = await handleRoomFetch(new Request(`https://room.multiplayer.tech${fontUrl}`), env);
      expect(resp.status).toBe(200);
      expect(resp.headers.get("content-type")).toBe("font/woff2");
      expect(resp.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
      expect(resp.headers.get("content-security-policy")).toBe(ROOM_CSP);
      const bytes = new Uint8Array(await resp.arrayBuffer());
      expect(new TextDecoder().decode(bytes.slice(0, 4))).toBe("wOF2");
      const head = await handleRoomFetch(
        new Request(`https://room.multiplayer.tech${fontUrl}`, { method: "HEAD" }),
        env,
      );
      expect(head.status).toBe(200);
      expect((await head.arrayBuffer()).byteLength).toBe(0);
    }
    const unknownFont = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/assets/b612-400.000000000000.woff2"),
      env,
    );
    expect(unknownFont.status).toBe(404);
    const postFont = await handleRoomFetch(
      new Request(`https://room.multiplayer.tech${ROOM_FONT_URLS[0]}`, { method: "POST" }),
      env,
    );
    expect(postFont.status).toBe(405);

    const roomHtml = await (await handleRoomFetch(new Request("https://room.multiplayer.tech/r/42"), env)).text();
    expect(roomHtml).toContain('id="mp-messages-pane" class="pw-log meta-below"');
    expect(roomHtml).toContain('id="mp-roster-list" class="pw-roster"');
    expect(roomHtml).toContain('id="mp-topic-value" class="pw-topic-text is-empty"');
    // A nick leads a log line only if it cannot pass for a handle or for one of the log's markers.
    const plainSrc = /function isPlainDisplayName\(name\) \{[\s\S]*?\n\}/.exec(ROOM_APP_JS);
    expect(plainSrc).not.toBeNull();
    const isPlainDisplayName = new Function(`${plainSrc![0]}; return isPlainDisplayName;`)() as (
      n: unknown,
    ) => boolean;
    for (const ok of ["bosun", "codex 2", "a.b-c_d", "7of9"]) expect(isPlainDisplayName(ok)).toBe(true);
    for (const bad of ["@alice", "-->", "<--", "-!-", "*", " lead", "", undefined, "x".repeat(65)]) {
      expect(isPlainDisplayName(bad)).toBe(false);
    }
    // A participant has one colour in the roster and in the log. This room's browsers reach the
    // roster as devices (their socket is tagged web-e2ee, which the server stores as a native
    // kind), so both sides key by account and device and neither guesses "web".
    const keySrc = /function colorKey\(accountId, deviceId\) \{[\s\S]*?\n\}/.exec(ROOM_APP_JS);
    expect(keySrc).not.toBeNull();
    const colorKey = new Function(`${keySrc![0]}; return colorKey;`)() as (a: unknown, d: unknown) => string;
    expect(colorKey("12", "7")).toBe(colorKey(12, 7));
    expect(colorKey(12, 7)).not.toBe(colorKey(12, 8));
    expect(ROOM_APP_JS).toContain("colorKey(m.account_id || 0, m.device_id || 0)");
    expect(ROOM_APP_JS).toContain("colorKey(msg.authAccountId, msg.authDeviceId)");
    // In running text (joins, parts, actions, /names) a nick that could pass for a handle or a
    // marker never comes first; the handle does.
    const whoSrc = /function displayWho\(handleLabel, nick\) \{[\s\S]*?\n\}/.exec(ROOM_APP_JS);
    expect(whoSrc).not.toBeNull();
    const displayWho = new Function(
      `${plainSrc![0]}; ${whoSrc![0]}; return displayWho;`,
    )() as (h: string, n: string) => string;
    expect(displayWho("@bo", "bosun")).toBe("bosun (@bo)");
    expect(displayWho("@bo", "@admin")).toBe("@bo (aka @admin)");
    expect(displayWho("@bo", "-->")).toBe("@bo (aka -->)");
    expect(displayWho("@bo", "")).toBe("@bo");
    expect(ROOM_APP_JS).not.toMatch(/nick \? `\$\{nick\} \(/);
    // Colour: the twelve palette names every client shares, or a hex colour. A palette name
    // becomes a class, a hex colour a custom property; nothing else reaches the node.
    expect(roomHtml).toContain('id="mp-color-swatches" class="pw-swatches"');
    expect(roomHtml).toContain("/color");
    const colourSrc = /const NICK_PALETTE = \[[\s\S]*?\n\];\nconst HEX_COLOR_RE[^\n]*\n[\s\S]*?function applyParticipantColor\(node, colorVal\) \{[\s\S]*?\n\}/.exec(
      ROOM_APP_JS,
    );
    expect(colourSrc).not.toBeNull();
    const colour = new Function(
      `${colourSrc![0]}; return { NICK_PALETTE, normalizeColor, applyParticipantColor };`,
    )() as {
      NICK_PALETTE: string[];
      normalizeColor: (raw: unknown) => string | null;
      applyParticipantColor: (node: unknown, c: string) => void;
    };
    const sharedPalette = new Function(`${PARTY_LOG_JS}; return MP_PALETTE;`)() as string[];
    expect(colour.NICK_PALETTE).toEqual(sharedPalette);
    expect(colour.NICK_PALETTE).toHaveLength(12);
    expect(colour.normalizeColor("Cyan")).toBe("cyan");
    expect(colour.normalizeColor("#A1b2C3")).toBe("#a1b2c3");
    expect(colour.normalizeColor("auto")).toBe("");
    for (const bad of ["red", "#fff", "#a1b2c3;x", "url(x)", "var(--bg)"]) {
      expect(colour.normalizeColor(bad)).toBeNull();
    }
    const painted = (value: string) => {
      const classes: string[] = [];
      const props: string[][] = [];
      colour.applyParticipantColor(
        {
          classList: { add: (c: string) => classes.push(c) },
          style: { setProperty: (k: string, v: string) => props.push([k, v]) },
        },
        value,
      );
      return { classes, props };
    };
    expect(painted("coral")).toEqual({ classes: ["pc-8"], props: [] });
    expect(painted("#a1b2c3")).toEqual({ classes: [], props: [["--pc", "#a1b2c3"]] });
    expect(painted("url(x)")).toEqual({ classes: [], props: [] });
    expect(painted("")).toEqual({ classes: [], props: [] });
    // The log is built from nodes and textContent; the app never writes markup.
    expect(ROOM_APP_JS).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
  });

  it("3. /i/:id never logs or reflects secrets in HTML or telemetry", async () => {
    const telemetryEvents: unknown[] = [];
    const env = makeRoomEnv({ telemetryEvents });
    const canary = "SUPER_SECRET_INVITE_SEED_CANARY_987654321";

    const resp = await handleRoomFetch(
      new Request(`https://room.multiplayer.tech/i/77?secret=${canary}&seed=${canary}`, {
        headers: { referer: `https://evil.example/#${canary}` },
      }),
      env,
    );
    expect(resp.status).toBe(200);
    const body = await resp.text();
    expect(body).not.toContain(canary);
    expect(JSON.stringify(telemetryEvents)).not.toContain(canary);
  });

  it("4. /p/invite/stage rejects E2EE invites (400 e2ee_invite_must_use_room_origin) while preserving legacy invites", async () => {
    const portalEnv = makePortalEnv();

    const e2eeFragBytes = new Uint8Array(114);
    e2eeFragBytes[0] = 2;
    e2eeFragBytes.set(new TextEncoder().encode("MP2MLS2\0"), 1);
    crypto.getRandomValues(e2eeFragBytes.subarray(9));
    const e2eeSecret = bytesToBase64Url(e2eeFragBytes);

    const e2eeResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/invite/stage", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": "198.51.100.10",
        },
        body: JSON.stringify({ party_id: 42, secret: e2eeSecret }),
      }),
      portalEnv,
    );
    expect(e2eeResp.status).toBe(400);
    expect(await e2eeResp.json()).toEqual({
      ok: false,
      error: "e2ee_invite_must_use_room_origin",
    });
    expect(portalEnv.PORTAL_RPC.stagePendingInvite).not.toHaveBeenCalled();

    const legacySecret = bytesToBase64Url(new Uint8Array(32).fill(0x55));
    const legacyResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/invite/stage", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          "cf-connecting-ip": "198.51.100.12",
        },
        body: JSON.stringify({ party_id: 42, secret: legacySecret }),
      }),
      portalEnv,
    );
    expect(legacyResp.status).toBe(200);
    expect(portalEnv.PORTAL_RPC.stagePendingInvite).toHaveBeenCalledTimes(1);
  });

  it("5. Bug 1 & Bug 9: Cross-isolate consumeRoomHandoffNonce replay defense + production dev-fallback refusal + session_tag verification", async () => {
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rawPub = new Uint8Array(
      (await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer,
    );
    const devPubB64u = bytesToBase64Url(rawPub);
    const sessionCookie = `1001.${"b".repeat(43)}`;
    const csrf = await derivePortalCsrf(sessionCookie, "/account/room-handoff");

    // Bug 9: Portal Worker MUST refuse ALLOW_DEV_FALLBACK_HANDOFF=1 on multiplayer.tech when ROOM_HANDOFF_SECRET is unset!
    const badPortalEnv = makePortalEnv({ secret: "", allowDevFallback: "1" });
    const refusedMint = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/room-handoff", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "x-mp-csrf": csrf,
          "cf-connecting-ip": "198.51.100.30",
        },
        body: JSON.stringify({ party_id: 99, device_pubkey_b64u: devPubB64u }),
      }),
      badPortalEnv,
    );
    expect(refusedMint.status).toBe(503);
    expect(await refusedMint.json()).toEqual({ ok: false, error: "handoff_secret_unconfigured" });

    // Mint valid handoff token with real secret
    const portalEnv = makePortalEnv();
    const mintResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/room-handoff", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "x-mp-csrf": csrf,
          "cf-connecting-ip": "198.51.100.31",
        },
        body: JSON.stringify({ party_id: 99, device_pubkey_b64u: devPubB64u }),
      }),
      portalEnv,
    );
    expect(mintResp.status).toBe(200);
    const minted = (await mintResp.json()) as { ok: boolean; handoff_token: string };
    const popMsg = buildHandoffPopMessage(minted.handoff_token, ROOM_ORIGIN, devPubB64u);
    const popSigB64u = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, popMsg)),
    );

    // Non-blocking: session_tag verification rejects wrong expectedSessionTag!
    const wrongTag = await deriveHandoffSessionTag("1001." + "z".repeat(43));
    const tagCheck = await verifyRoomHandoffAndPop({
      tokenB64u: minted.handoff_token,
      devicePubkeyB64u: devPubB64u,
      popSigB64u,
      expectedOrigin: ROOM_ORIGIN,
      secret: TEST_HANDOFF_SECRET,
      expectedSessionTag: wrongTag,
    });
    expect(tagCheck.ok).toBe(false);
    if (!tagCheck.ok) expect(tagCheck.error).toBe("session_tag_mismatch");

    // Bug 9: Room Worker MUST refuse ALLOW_DEV_FALLBACK_HANDOFF=1 on room.multiplayer.tech when ROOM_HANDOFF_SECRET is unset!
    const devFallbackRoomEnv = makeRoomEnv({ secret: "", allowDevFallback: "1" });
    const refusedEx = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.handoff_token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      devFallbackRoomEnv,
    );
    expect(refusedEx.status).toBe(503);
    expect(await refusedEx.json()).toEqual({ ok: false, error: "handoff_secret_unconfigured" });

    // Bug 1: Production host WITHOUT consumeRoomHandoffNonce fails closed (503 handoff_nonce_store_unconfigured)!
    const noNonceStoreEnv = makeRoomEnv();
    const failClosedResp = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.handoff_token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      noNonceStoreEnv,
    );
    expect(failClosedResp.status).toBe(503);
    expect(await failClosedResp.json()).toEqual({
      ok: false,
      error: "handoff_nonce_store_unconfigured",
    });

    // Bug 1: With DO-backed consumeRoomHandoffNonce, first exchange succeeds across isolates and second fails 401!
    const sharedConsumer = makeNonceConsumer();
    const isolateA = makeRoomEnv({ portalRpc: sharedConsumer.rpc });
    const isolateB = makeRoomEnv({ portalRpc: sharedConsumer.rpc });

    const exA = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.handoff_token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      isolateA,
    );
    expect(exA.status).toBe(200);
    expect(sharedConsumer.rpc.consumeRoomHandoffNonce).toHaveBeenCalledTimes(1);

    // Cross-isolate replay on isolateB is rejected!
    const exB = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.handoff_token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      isolateB,
    );
    expect(exB.status).toBe(401);
    expect(await exB.json()).toEqual({ ok: false, error: "handoff_already_used" });
  });

  it("6. Bug 5 & Non-blocking: Proxy enforces valid __Host-room_session, exact partyId match, HMAC-signed x-mp-room-assertion, duplicate cookie rejection, redirect:manual, and 512 KiB stream cap", async () => {
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rawPub = new Uint8Array(
      (await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer,
    );
    const devPubB64u = bytesToBase64Url(rawPub);

    const minted = await mintRoomHandoffToken({
      accountId: 1001,
      partyId: 99,
      devicePubkeyB64u: devPubB64u,
      targetOrigin: ROOM_ORIGIN,
      sessionCookieValue: `1001.${"c".repeat(43)}`,
      secret: TEST_HANDOFF_SECRET,
    });
    expect(minted.ok).toBe(true);
    if (!minted.ok) return;

    const popMsg = buildHandoffPopMessage(minted.token, ROOM_ORIGIN, devPubB64u);
    const popSigB64u = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, popMsg)),
    );

    const capturedUpstreamReqs: Request[] = [];
    const consumer = makeNonceConsumer();
    const roomEnv = makeRoomEnv({
      portalRpc: consumer.rpc,
      apiHandler: async (req) => {
        capturedUpstreamReqs.push(req);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: {
            "content-type": "application/json",
            "set-cookie": "evil=1; Path=/",
          },
        });
      },
    });

    const exResp = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(exResp.status).toBe(200);
    const setCookie = exResp.headers.get("set-cookie") ?? "";
    const roomSessionVal = setCookie.split(";")[0]!.slice(`${ROOM_SESSION_COOKIE}=`.length);

    // Bug 5: Missing __Host-room_session on /api/v1/* and /ws/v2/* MUST fail closed (401)!
    const noCookieApi = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/api/v1/parties/99/mls/commits", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: "{}",
      }),
      roomEnv,
    );
    expect(noCookieApi.status).toBe(401);
    expect(await noCookieApi.json()).toEqual({ ok: false, error: "room_session_required" });

    const noCookieWs = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/ws/v2/99", {
        headers: {
          upgrade: "websocket",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
      }),
      roomEnv,
    );
    expect(noCookieWs.status).toBe(401);
    expect(await noCookieWs.json()).toEqual({ ok: false, error: "room_session_required" });

    // Non-blocking: Invalid first duplicate cookie + valid second cookie MUST be rejected (401 duplicate_session_cookie)!
    const dupCookieResp = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/api/v1/parties/99/mls/commits", {
        method: "GET",
        headers: {
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=invalid_short; ${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
      }),
      roomEnv,
    );
    expect(dupCookieResp.status).toBe(401);
    expect(await dupCookieResp.json()).toEqual({ ok: false, error: "duplicate_session_cookie" });

    // Bug 5: Session partyId (99) vs path partyId (123) mismatch MUST be rejected (403)!
    const mismatchApi = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/api/v1/parties/123/mls/commits", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
        body: "{}",
      }),
      roomEnv,
    );
    expect(mismatchApi.status).toBe(403);
    expect(await mismatchApi.json()).toEqual({ ok: false, error: "room_session_party_mismatch" });

    const mismatchWs = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/ws/v2/123", {
        headers: {
          upgrade: "websocket",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
      }),
      roomEnv,
    );
    expect(mismatchWs.status).toBe(403);
    expect(await mismatchWs.json()).toEqual({ ok: false, error: "room_session_party_mismatch" });

    // Non-blocking: >512 KiB request body rejected (413) before reaching API_SVC!
    const oversizeResp = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/api/v1/parties/99/mls/commits", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
        body: "x".repeat(513 * 1024),
      }),
      roomEnv,
    );
    expect(oversizeResp.status).toBe(413);
    expect(capturedUpstreamReqs.length).toBe(0);

    // Valid authenticated /api/v1/parties/99/* proxy forwards HMAC-signed x-mp-room-assertion ONLY (zero bare x-mp-room-account-id!)
    const okApi = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/api/v1/parties/99/mls/commits?from_epoch=1", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
        body: JSON.stringify({ commit_blob_b64u: "abc" }),
      }),
      roomEnv,
    );
    expect(okApi.status).toBe(200);
    assertStrictSecurityHeaders(okApi);
    expect(okApi.headers.get("set-cookie")).toBeNull();
    expect(capturedUpstreamReqs.length).toBe(1);
    const fwd = capturedUpstreamReqs[0]!;
    expect(fwd.url).toBe("https://api.multiplayer.tech/v1/parties/99/mls/commits?from_epoch=1");
    expect(fwd.redirect).toBe("manual");
    expect(fwd.headers.get("cookie")).toBeNull();
    // Zero bare unauthenticated identity headers!
    expect(fwd.headers.get("x-mp-room-account-id")).toBeNull();
    expect(fwd.headers.get("x-mp-room-party-id")).toBeNull();
    expect(fwd.headers.get("x-mp-room-device-pubkey")).toBeNull();
    const assertion = fwd.headers.get("x-mp-room-assertion") ?? "";
    const verifiedAssertion = await verifyRoomAssertionHeader(assertion, TEST_HANDOFF_SECRET);
    expect(verifiedAssertion).toEqual({
      ok: true,
      accountId: 1001,
      devicePubkeyB64u: devPubB64u,
      partyId: 99,
      tsMs: expect.any(Number),
    });
    // Tampered assertion fails verification!
    const badAssertion = await verifyRoomAssertionHeader(
      assertion.replace("v1.1001.", "v1.9999."),
      TEST_HANDOFF_SECRET,
    );
    expect(badAssertion.ok).toBe(false);

    // Valid authenticated /ws/v2/99 proxy forwards signed x-mp-room-assertion with redirect:manual
    const okWs = await handleRoomFetch(
      new Request("https://room.multiplayer.tech/ws/v2/99", {
        headers: {
          upgrade: "websocket",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
          "sec-websocket-protocol": "mp2",
          cookie: `${ROOM_SESSION_COOKIE}=${roomSessionVal}`,
        },
      }),
      roomEnv,
    );
    expect(okWs.status).toBe(200);
    const fwdWs = capturedUpstreamReqs[1]!;
    expect(fwdWs.redirect).toBe("manual");
    expect(fwdWs.headers.get("cookie")).toBeNull();
    expect(fwdWs.headers.get("x-mp-room-account-id")).toBeNull();
    const wsAssertion = await verifyRoomAssertionHeader(
      fwdWs.headers.get("x-mp-room-assertion") ?? "",
      TEST_HANDOFF_SECRET,
    );
    expect(wsAssertion.ok).toBe(true);
  });

  it("7. Full portal_worker E2EE redirect handoff (GET /p/:id + POST /p/create + POST /account/room-handoff deferred) -> room_worker GET /p/:id & POST /handoff -> __Host-room_session -> /api/v1/* proxy", async () => {
    const sessionCookie = `1001.${"d".repeat(43)}`;
    const csrfCreate = await derivePortalCsrf(sessionCookie, "/p/create");
    const csrfHandoff = await derivePortalCsrf(sessionCookie, "/account/room-handoff");
    const portalEnv = makePortalEnv({
      rpc: {
        getMemberPartySummary: vi.fn(async () =>
          Object.assign(
            {
              ok: true as const,
              partyId: 777,
              partyName: "E2EE Bridge",
              hostAccountId: 1001,
              hostHandle: "alice",
              participantCount: 1,
              isLeader: true,
              handle: "alice",
              accountId: 1001,
            },
            { e2eeMode: 1 },
          ),
        ),
        authCreateRoom: vi.fn(async (params: { e2eeMode?: 0 | 1; partyName?: string }) => {
          const isE2ee = params.e2eeMode === 1;
          return Object.assign(
            {
              ok: true as const,
              partyId: 778,
              roomCode: "",
              name: params.partyName || "Fresh E2EE Room",
              accountId: 1001,
              handle: "alice",
              wsPath: "/v1/parties/778/ws",
              wsUrl: isE2ee ? "" : "wss://api.multiplayer.tech/v1/parties/778/ws?ticket=test",
              ...(isE2ee ? {} : { wsTicket: "test-ticket", expiresAtMs: Date.now() + 60_000 }),
            },
            isE2ee
              ? { e2eeMode: 1, partyDsPubkeyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
              : { e2eeMode: 0 },
          );
        }),
      },
    });

    // A. GET /p/777 on portal_worker redirects 302 to https://room.multiplayer.tech/p/777#handoff=<token>
    const redirResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/777", {
        headers: {
          cookie: `__Host-mp_session=${sessionCookie}`,
          "cf-connecting-ip": "198.51.100.80",
        },
      }),
      portalEnv,
    );
    expect(redirResp.status).toBe(302);
    const loc = redirResp.headers.get("location") ?? "";
    expect(loc.startsWith(`${ROOM_ORIGIN}/p/777#handoff=`)).toBe(true);
    const handoffToken = loc.split("#handoff=")[1]!;
    expect(handoffToken.length).toBeGreaterThan(100);

    // B. POST /p/create defaults to server-hosted e2ee_mode=0 (live /p/<id> room) and supports explicit e2ee_mode=1 handoff
    const createDefaultResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "x-mp-csrf": csrfCreate,
          "cf-connecting-ip": "198.51.100.80",
        },
        body: JSON.stringify({ name: "Default Browser Room" }),
      }),
      portalEnv,
    );
    expect(createDefaultResp.status).toBe(200);
    const defaultCreatedJson = (await createDefaultResp.json()) as {
      ok: boolean;
      e2ee_mode: number;
      room_url: string;
    };
    expect(defaultCreatedJson.ok).toBe(true);
    expect(defaultCreatedJson.e2ee_mode).toBe(0);
    expect(defaultCreatedJson.room_url).toBe("/p/778");

    const createResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/p/create", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "x-mp-csrf": csrfCreate,
          "cf-connecting-ip": "198.51.100.81",
        },
        body: JSON.stringify({ name: "Fresh E2EE Room", e2ee_mode: 1 }),
      }),
      portalEnv,
    );
    expect(createResp.status).toBe(200);
    const createdJson = (await createResp.json()) as {
      ok: boolean;
      e2ee_mode: number;
      party_ds_pubkey_b64: string;
      room_url: string;
    };
    expect(createdJson.ok).toBe(true);
    expect(createdJson.e2ee_mode).toBe(1);
    expect(createdJson.party_ds_pubkey_b64).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    expect(createdJson.room_url.startsWith(`${ROOM_ORIGIN}/p/778#handoff=`)).toBe(true);

    // C. POST /account/room-handoff with { party_id, deferred: true } works for invite-page handoff
    const defHandoffResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/room-handoff", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://multiplayer.tech",
          "sec-fetch-site": "same-origin",
          cookie: `__Host-mp_session=${sessionCookie}`,
          "x-mp-csrf": csrfHandoff,
          "cf-connecting-ip": "198.51.100.82",
        },
        body: JSON.stringify({ party_id: 777, deferred: true }),
      }),
      portalEnv,
    );
    expect(defHandoffResp.status).toBe(200);
    const defJson = (await defHandoffResp.json()) as { ok: boolean; handoff_token: string };
    expect(defJson.ok).toBe(true);

    // D. room_worker serves GET /p/777 with hardened §8 CSP + IRC topic bar + squad roster
    const consumer = makeNonceConsumer();
    const capturedReqs: Request[] = [];
    const roomEnv = makeRoomEnv({
      portalRpc: consumer.rpc,
      apiHandler: async (req) => {
        capturedReqs.push(req);
        return new Response(JSON.stringify({ ok: true, commits: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    const pageResp = await handleRoomFetch(new Request(`${ROOM_ORIGIN}/p/777`), roomEnv);
    expect(pageResp.status).toBe(200);
    assertStrictSecurityHeaders(pageResp);
    const pageHtml = await pageResp.text();
    assertZeroInlineScriptsOrStyles(pageHtml);
    expect(pageHtml).toContain('id="mp-topic-value"');
    expect(pageHtml).toContain('id="mp-roster-list"');

    // E. Browser generates Ed25519 keypair, signs PoP, exchanges at POST /handoff -> __Host-room_session
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const devPubB64u = bytesToBase64Url(
      new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer),
    );
    const popMsg = buildHandoffPopMessage(handoffToken, ROOM_ORIGIN, devPubB64u);
    const popSigB64u = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, popMsg)),
    );
    const exResp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/handoff`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: handoffToken,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(exResp.status).toBe(200);
    const setCookie = exResp.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain(`${ROOM_SESSION_COOKIE}=`);
    const cookieVal = setCookie.split(";")[0]!.slice(`${ROOM_SESSION_COOKIE}=`.length);

    // F. Authenticated /api/v1/parties/777/mls/commits round-trip forwards signed x-mp-room-assertion!
    const apiResp = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/api/v1/parties/777/mls/commits`, {
        method: "GET",
        headers: {
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${cookieVal}`,
        },
      }),
      roomEnv,
    );
    expect(apiResp.status).toBe(200);
    expect(capturedReqs.length).toBe(1);
    const verified = await verifyRoomAssertionHeader(
      capturedReqs[0]!.headers.get("x-mp-room-assertion") ?? "",
      TEST_HANDOFF_SECRET,
    );
    expect(verified).toEqual({
      ok: true,
      accountId: 1001,
      devicePubkeyB64u: devPubB64u,
      partyId: 777,
      tsMs: expect.any(Number),
    });

    // G. Verify room-app.js has handoff exchange + encrypted IRC payloads and room-worker.js uses cloud-bind
    expect(ROOM_APP_JS).toContain("exchangeRoomHandoffToken");
    expect(ROOM_APP_JS).toContain("/auth/handoff/exchange");
    expect(ROOM_APP_JS).toContain("mp_irc");
    expect(ROOM_WORKER_JS).toContain("/api/v1/accounts/me/mls/cloud-bind");
    expect(ROOM_WORKER_JS).toContain("mp-mls-dev-pop-v1:");
    expect(ROOM_WORKER_JS).toContain("w.pushBytesU32(deviceListBytes)");
  });

  it("8. Wave 1 Security Fixes (P0-10, P1-1, P2-1, P2-4): fail-closed dev fallback host allowlist, strict /api/v1/* proxy allowlist, duplicate cookie counting, and HEAD rejection on OAuth callback", async () => {
    const { isDevFallbackHostAllowed } = await import("../src/cloud_crypto");
    // P0-10: Universal fail-closed allowlist ONLY permits loopback / *.test / *.local
    expect(isDevFallbackHostAllowed("localhost")).toBe(true);
    expect(isDevFallbackHostAllowed("localhost:8787")).toBe(true);
    expect(isDevFallbackHostAllowed("127.0.0.1:8787")).toBe(true);
    expect(isDevFallbackHostAllowed("[::1]:8787")).toBe(true);
    expect(isDevFallbackHostAllowed("api.multiplayer.test")).toBe(true);
    expect(isDevFallbackHostAllowed("https://room.local")).toBe(true);
    expect(isDevFallbackHostAllowed("staging.example.com")).toBe(false);
    expect(isDevFallbackHostAllowed("my-worker.workers.dev")).toBe(false);
    expect(isDevFallbackHostAllowed("api.multiplayer.tech")).toBe(false);
    expect(isDevFallbackHostAllowed("room.multiplayer.tech")).toBe(false);
    expect(isDevFallbackHostAllowed("")).toBe(false);
    expect(isDevFallbackHostAllowed(undefined)).toBe(false);

    // P0-10: Staging host MUST ALSO refuse ALLOW_DEV_FALLBACK_HANDOFF=1 when ROOM_HANDOFF_SECRET is unset!
    const stagingRoomEnv = makeRoomEnv({
      allowedHost: "room-staging.workers.dev",
      secret: "",
      allowDevFallback: "1",
    });
    const stagingHandoff = await handleRoomFetch(
      new Request("https://room-staging.workers.dev/auth/handoff/exchange", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://room-staging.workers.dev",
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: "a".repeat(200),
          device_pubkey_b64u: "b".repeat(43),
          pop_sig_b64u: "c".repeat(86),
        }),
      }),
      stagingRoomEnv,
    );
    expect(stagingHandoff.status).toBe(503);

    // P1-1: Strict /api/v1/* allowlist on room_worker rejects /api/v1/devices/me/renew & /api/v1/accounts/me!
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const devPubB64u = bytesToBase64Url(
      new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer),
    );
    const minted = await mintRoomHandoffToken({
      accountId: 1001,
      partyId: 555,
      devicePubkeyB64u: devPubB64u,
      targetOrigin: ROOM_ORIGIN,
      sessionCookieValue: `1001.${"d".repeat(43)}`,
      secret: TEST_HANDOFF_SECRET,
    });
    expect(minted.ok).toBe(true);
    if (!minted.ok) return;
    const popMsg = buildHandoffPopMessage(minted.token, ROOM_ORIGIN, devPubB64u);
    const popSigB64u = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, popMsg)),
    );
    const upstreamHits: string[] = [];
    const consumer = makeNonceConsumer();
    const roomEnv = makeRoomEnv({
      portalRpc: consumer.rpc,
      apiHandler: async (req) => {
        upstreamHits.push(new URL(req.url).pathname);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    const ex = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/auth/handoff/exchange`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ROOM_ORIGIN,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify({
          handoff_token: minted.token,
          device_pubkey_b64u: devPubB64u,
          pop_sig_b64u: popSigB64u,
        }),
      }),
      roomEnv,
    );
    expect(ex.status).toBe(200);
    const sessVal = (ex.headers.get("set-cookie") ?? "")
      .split(";")[0]!
      .slice(`${ROOM_SESSION_COOKIE}=`.length);

    for (const forbidden of [
      { method: "POST", path: "/api/v1/devices/me/renew" },
      { method: "GET", path: "/api/v1/accounts/me" },
      { method: "POST", path: "/api/v1/rooms/create" },
      { method: "GET", path: "/api/v1/parties/555/summary" },
    ]) {
      const resp = await handleRoomFetch(
        new Request(`${ROOM_ORIGIN}${forbidden.path}`, {
          method: forbidden.method,
          headers: {
            "content-type": "application/json",
            origin: ROOM_ORIGIN,
            "sec-fetch-site": "same-origin",
            cookie: `${ROOM_SESSION_COOKIE}=${sessVal}`,
          },
          ...(forbidden.method === "POST" ? { body: "{}" } : {}),
        }),
        roomEnv,
      );
      expect(resp.status).toBe(403);
      expect(await resp.json()).toEqual({ ok: false, error: "room_proxy_route_forbidden" });
    }
    expect(upstreamHits).toHaveLength(0);

    // Allowed routes pass through to API_SVC
    const okList = await handleRoomFetch(
      new Request(`${ROOM_ORIGIN}/api/v1/accounts/me/mls/device-list`, {
        method: "GET",
        headers: {
          "sec-fetch-site": "same-origin",
          cookie: `${ROOM_SESSION_COOKIE}=${sessVal}`,
        },
      }),
      roomEnv,
    );
    expect(okList.status).toBe(200);
    expect(upstreamHits).toEqual(["/v1/accounts/me/mls/device-list"]);

    // P2-1: Portal duplicate-cookie occurrence counting rejects invalid-first + valid-second __Host-mp_session!
    const portalEnv = makePortalEnv();
    const dupSessionResp = await handlePortalFetch(
      new Request("https://multiplayer.tech/account/", {
        method: "GET",
        headers: {
          cookie: `__Host-mp_session=invalid_short; __Host-mp_session=1001.${"e".repeat(43)}; __Host-mp_oauth_state=bad; __Host-mp_oauth_state=${"f".repeat(43)}`,
          "cf-connecting-ip": "198.51.100.77",
        },
      }),
      portalEnv,
    );
    expect(dupSessionResp.status).toBe(302);
    expect(dupSessionResp.headers.get("location")).toBe("/account/login");
    const cleared = dupSessionResp.headers.get("set-cookie") ?? "";
    expect(cleared).toContain("__Host-mp_session=;");
    expect(cleared).toContain("__Host-mp_oauth_state=;");

    // P2-4: HEAD on OAuth callback MUST be rejected with 405 Allow: GET (never consumes state!)
    const headCb = await handlePortalFetch(
      new Request("https://multiplayer.tech/login/oauth/github/callback?code=x&state=y", {
        method: "HEAD",
        headers: { "cf-connecting-ip": "198.51.100.78" },
      }),
      portalEnv,
    );
    expect(headCb.status).toBe(405);
    expect(headCb.headers.get("allow")).toBe("GET");
  });
});

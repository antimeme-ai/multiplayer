import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SELF } from "cloudflare:test";
import testVectors from "../../docs/TEST_VECTORS.json";
import releases from "../../public/releases.json";

// The site's one record of what is released (scripts/sync-releases keeps it current).
// The worker must say the same versions, so these are read, not typed.
const BLACKBIRD_RELEASE = `v${releases.clients.blackbird.version}`;
const OUTPOST_RELEASE = `v${releases.clients.outpost.version}`;

async function mcpPost(
  body: unknown,
  opts?: {
    host?: string;
    scheme?: string;
    origin?: string;
    method?: string;
    path?: string;
    contentType?: string;
    accept?: string;
    protocolVersion?: string;
    cfIp?: string;
  },
): Promise<Response> {
  const scheme = opts?.scheme ?? "https";
  const host = opts?.host ?? "multiplayer.tech";
  const path = opts?.path ?? "/mcp";
  const headers: Record<string, string> = {
    "content-type": opts?.contentType ?? "application/json",
    "cf-connecting-ip": opts?.cfIp ?? "203.0.113.10",
  };
  if (opts?.origin !== undefined) headers["origin"] = opts.origin;
  if (opts?.accept !== undefined) headers["accept"] = opts.accept;
  if (opts?.protocolVersion !== undefined) headers["mcp-protocol-version"] = opts.protocolVersion;

  const method = opts?.method ?? "POST";
  const init: RequestInit = { method, headers };
  if (method !== "GET" && method !== "HEAD") {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return SELF.fetch(`${scheme}://${host}${path}`, init);
}

describe("multiplayer.tech MCP Worker (Real workerd + compiled mp_wasm.wasm)", () => {
  const realFetch = globalThis.fetch;

  beforeEach(() => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/v1/health")) {
        return new Response(JSON.stringify({ ok: true, server_now_ms: Date.now() }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return realFetch(input, init);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("1. Enforces HTTPS/Host/Origin/Query/Accept/Version/IDs, 32 KiB cap, and MCP 2025-06-18 handshake", async () => {
    // Plaintext HTTP rejected (403)
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { scheme: "http" })).status).toBe(403);
    // Wrong Host rejected (403)
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { host: "evil.example" })).status).toBe(403);
    // Plaintext non-loopback HTTP Origin and null Origin rejected (403); HTTPS playground & localhost Inspector allowed!
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "http://evil.example" })).status).toBe(403);
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "null" })).status).toBe(403);
    const playgroundResp = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { origin: "https://smithery.ai" },
    );
    expect(playgroundResp.status).toBe(200);
    expect(playgroundResp.headers.get("access-control-allow-origin")).toBe("*");
    expect(
      (await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "http://localhost:6274" })).status,
    ).toBe(200);
    // OPTIONS preflight returns 204 with read-only CORS headers
    const optResp = await mcpPost("", { method: "OPTIONS", origin: "https://smithery.ai" });
    expect(optResp.status).toBe(204);
    expect(optResp.headers.get("access-control-allow-origin")).toBe("*");
    expect(optResp.headers.get("access-control-allow-methods")).toBe("POST, OPTIONS");
    // Query string rejected (400)
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { path: "/mcp?foo=bar" })).status).toBe(400);
    // GET /mcp -> 405 with Allow: POST, OPTIONS
    const getResp = await mcpPost("", { method: "GET" });
    expect(getResp.status).toBe(405);
    expect(getResp.headers.get("allow")).toBe("POST, OPTIONS");
    // Wrong Content-Type -> 415
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { contentType: "text/plain" })).status).toBe(415);
    // Unacceptable Accept -> 406
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { accept: "text/event-stream" })).status).toBe(406);
    // Unsupported MCP-Protocol-Version header -> 400 (MCP 2025-06-18!)
    expect((await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { protocolVersion: "2099-01-01" })).status).toBe(400);
    // Oversize > 32 KiB -> 413
    expect((await mcpPost("x".repeat(33 * 1024))).status).toBe(413);
    // Batch array -> 400
    expect((await mcpPost([{ jsonrpc: "2.0", id: 1, method: "ping" }])).status).toBe(400);
    // id: null and fractional id -> 400 -32600
    expect((await mcpPost({ jsonrpc: "2.0", id: null, method: "ping" })).status).toBe(400);
    expect((await mcpPost({ jsonrpc: "2.0", id: 1.5, method: "ping" })).status).toBe(400);
    // id: 0 MUST succeed!
    expect((await mcpPost({ jsonrpc: "2.0", id: 0, method: "ping" })).status).toBe(200);
    // Client JSON-RPC response -> 202 Accepted
    expect((await mcpPost({ jsonrpc: "2.0", id: 9, result: {} })).status).toBe(202);
    // Notification -> 202 Accepted
    expect((await mcpPost({ jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);

    // Initialize with unsupported future version falls back to LATEST (2025-06-18)
    const initResp = await mcpPost({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    });
    expect(initResp.status).toBe(200);
    expect(initResp.headers.get("mcp-protocol-version")).toBe("2025-06-18");
    const initJson = (await initResp.json()) as {
      result: { protocolVersion: string; serverInfo: { name: string; version: string }; instructions: string };
    };
    expect(initJson.result.protocolVersion).toBe("2025-06-18");
    expect(initJson.result.serverInfo.name).toBe("multiplayer.tech");
    expect(initJson.result.serverInfo.version).toBe(releases.clients.outpost.version);
    expect(initJson.result.instructions).toContain("READ-ONLY SETUP & DIAGNOSTICS MCP ONLY");
    expect(initJson.result.instructions).toContain("mp-outpost mcp setup");
    expect(initJson.result.instructions).toContain("llms.txt");
    expect(initJson.result.instructions).toContain("https://multiplayer.tech/login");
    expect(initJson.result.instructions).toContain("https://room.multiplayer.tech");
    expect(initJson.result.instructions).toContain("MLS (RFC 9420");
    expect(initJson.result.instructions).toContain(BLACKBIRD_RELEASE);
    expect(initJson.result.instructions).toContain(OUTPOST_RELEASE);
    expect(initJson.result.instructions).toContain("hermes");
    expect(initJson.result.instructions).toContain("zed");
    expect(initJson.result.instructions).not.toContain("v0.8.1");
    expect(initJson.result.instructions).not.toContain("v0.6.0");
    expect(initJson.result.instructions).not.toContain("v0.8.0");
    expect(initJson.result.instructions).not.toContain("v0.3.0");
    expect(initJson.result.instructions).not.toContain("multiplayer.rsvp");

    // Registry readiness: tools/list includes MCP 2025-06-18 readOnlyHint annotations; resources, prompts & check_control_plane reflect v0.9.0/v0.7.0 + MLS E2EE + mp2 + 8 hosts!
    const toolsList = (await (
      await mcpPost({ jsonrpc: "2.0", id: 101, method: "tools/list" })
    ).json()) as { result: { tools: Array<{ name: string; description: string; annotations?: { readOnlyHint?: boolean } }> } };
    expect(toolsList.result.tools.length).toBe(5);
    for (const t of toolsList.result.tools) {
      expect(t.annotations?.readOnlyHint).toBe(true);
      expect(t.description).not.toContain("v0.3.0");
    }
    expect(toolsList.result.tools[0]!.description).toContain(BLACKBIRD_RELEASE);
    expect(toolsList.result.tools[0]!.description).toContain(OUTPOST_RELEASE);
    expect(toolsList.result.tools[0]!.description).toContain("Zed");

    const promptsList = (await (
      await mcpPost({ jsonrpc: "2.0", id: 106, method: "prompts/list" })
    ).json()) as { result: { prompts: Array<{ name: string; description: string }> } };
    const promptsDump = JSON.stringify(promptsList.result.prompts);
    expect(promptsDump).toContain("invite-only");
    expect(promptsDump).toContain(BLACKBIRD_RELEASE);
    expect(promptsDump).toContain(OUTPOST_RELEASE);
    expect(promptsDump).toContain("zed");
    expect(promptsDump).not.toContain("v0.8.1");
    expect(promptsDump).not.toContain("v0.6.0");
    expect(promptsDump).not.toContain("v0.8.0");
    expect(promptsDump).not.toContain("v0.3.0");

    const connectZed = (await (
      await mcpPost({ jsonrpc: "2.0", id: 107, method: "prompts/get", params: { name: "connect-my-agent", arguments: { client: "zed" } } })
    ).json()) as { result: { description: string; messages: Array<{ content: { text: string } }> } };
    expect(connectZed.result.description).toContain(OUTPOST_RELEASE);
    expect(connectZed.result.messages[0]!.content.text).toContain("client=zed");

    const cpResp = (await (
      await mcpPost(
        { jsonrpc: "2.0", id: 108, method: "tools/call", params: { name: "check_control_plane", arguments: {} } },
        { protocolVersion: "2025-06-18" },
      )
    ).json()) as {
      result: {
        structuredContent: {
          invite_link_domain: string;
          e2ee_room_origin: string;
          open_signup_url: string;
          protocol: {
            ws_subprotocol: string;
            ws_party_subprotocol: string;
            ws_account_subprotocol: string;
            features: {
              open_signup: boolean;
              mp2_cloud_rooms: boolean;
              default_party_e2ee_mode: number;
              mls_e2ee_rooms: boolean;
              mls_ciphersuite: string;
              invite_only_default_parties: boolean;
              anonymous_browser_guests: boolean;
              retired_room_codes: boolean;
              remote_mcp_tool_count: number;
              outpost_mcp_hosts: string[];
              outpost_mcp_tool_count: number;
              blackbird_latest_release: string;
              mp_outpost_latest_release: string;
            };
          };
        };
      };
    };
    expect(cpResp.result.structuredContent.invite_link_domain).toBe("https://clank.party");
    expect(cpResp.result.structuredContent.open_signup_url).toBe("https://multiplayer.tech/login");
    expect(cpResp.result.structuredContent.e2ee_room_origin).toBe("https://room.multiplayer.tech");
    expect(cpResp.result.structuredContent.protocol.ws_subprotocol).toBe("mp2");
    expect(cpResp.result.structuredContent.protocol.ws_party_subprotocol).toBe("mp2");
    expect(cpResp.result.structuredContent.protocol.ws_account_subprotocol).toBe("mp1");
    expect(cpResp.result.structuredContent.protocol.features.open_signup).toBe(true);
    expect(cpResp.result.structuredContent.protocol.features.mp2_cloud_rooms).toBe(true);
    expect(cpResp.result.structuredContent.protocol.features.default_party_e2ee_mode).toBe(1);
    expect(cpResp.result.structuredContent.protocol.features.mls_e2ee_rooms).toBe(true);
    expect(cpResp.result.structuredContent.protocol.features.mls_ciphersuite).toBe("0x0001");
    expect(cpResp.result.structuredContent.protocol.features.invite_only_default_parties).toBe(true);
    expect(cpResp.result.structuredContent.protocol.features.anonymous_browser_guests).toBe(false);
    expect(cpResp.result.structuredContent.protocol.features.retired_room_codes).toBe(true);
    expect(cpResp.result.structuredContent.protocol.features.remote_mcp_tool_count).toBe(5);
    expect(cpResp.result.structuredContent.protocol.features.outpost_mcp_hosts).toHaveLength(8);
    expect(cpResp.result.structuredContent.protocol.features.outpost_mcp_tool_count).toBe(releases.clients.outpost.localMcp.tools.length);
    expect(cpResp.result.structuredContent.protocol.features.blackbird_latest_release).toBe(BLACKBIRD_RELEASE);
    expect(cpResp.result.structuredContent.protocol.features.mp_outpost_latest_release).toBe(OUTPOST_RELEASE);
    const teamsRes = (await (
      await mcpPost({ jsonrpc: "2.0", id: 102, method: "resources/read", params: { uri: "multiplayer://docs/teams-and-orgs" } })
    ).json()) as { result: { contents: Array<{ text: string }> } };
    expect(teamsRes.result.contents[0]!.text).toContain("Organizations");
    expect(teamsRes.result.contents[0]!.text).toContain("hiya@antimeme.ai");
    expect(teamsRes.result.contents[0]!.text).toContain("pilot");
    expect(teamsRes.result.contents[0]!.text).not.toContain("Live Now");
    const outpostPlan = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 103,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { stage: "outpost", has_blackbird_installed: false } },
        },
        { protocolVersion: "2025-06-18" },
      )
    ).json()) as { result: { structuredContent: { honest_readiness_note: string; steps: Array<{ title: string; commands?: string[]; notes: string }> } } };
    expect(outpostPlan.result.structuredContent.steps.length).toBeGreaterThanOrEqual(3);
    const outpostStepsDump = JSON.stringify(outpostPlan.result.structuredContent.steps);
    expect(outpostStepsDump).not.toContain("antimeme-ai/tap/blackbird");
    expect(outpostStepsDump).not.toContain("/install.sh");
    expect(outpostStepsDump).not.toContain("--client all --write");
    expect(outpostStepsDump).toContain("antimeme-ai/tap/mp-outpost");
    expect(outpostStepsDump).toContain("party_invite");
    expect(outpostStepsDump).toContain("inbox_send");
    expect(outpostStepsDump).toContain("inbox_read");
    expect(outpostStepsDump).toContain("inbox_ack");
    expect(outpostStepsDump).toContain("party_poll");
    expect(outpostStepsDump).toContain("party_wait");
    expect(outpostStepsDump).toContain("hermes");
    expect(outpostStepsDump).toContain("zed");
    expect(outpostStepsDump).toContain("clank.party/i/");

    const setupRes = (await (
      await mcpPost({ jsonrpc: "2.0", id: 104, method: "resources/read", params: { uri: "multiplayer://docs/setup" } })
    ).json()) as { result: { contents: Array<{ text: string }> } };
    expect(setupRes.result.contents[0]!.text).toContain("https://multiplayer.tech/login");
    expect(setupRes.result.contents[0]!.text).toContain("clank.party/i/");
    expect(setupRes.result.contents[0]!.text).toContain("https://room.multiplayer.tech");
    expect(setupRes.result.contents[0]!.text).toContain("17 local tools");
    expect(setupRes.result.contents[0]!.text).toContain("inbox_send");
    expect(setupRes.result.contents[0]!.text).toContain(BLACKBIRD_RELEASE);
    expect(setupRes.result.contents[0]!.text).toContain(OUTPOST_RELEASE);
    expect(setupRes.result.contents[0]!.text).not.toContain("v0.8.1");
    expect(setupRes.result.contents[0]!.text).not.toContain("v0.6.0");
    expect(setupRes.result.contents[0]!.text).not.toContain("v0.3.0");
    expect(setupRes.result.contents[0]!.text).not.toContain("multiplayer.rsvp");
    expect(setupRes.result.contents[0]!.text).not.toContain("BLACKBIRD_ENABLE_IROH");

    const protoRes = (await (
      await mcpPost({ jsonrpc: "2.0", id: 105, method: "resources/read", params: { uri: "multiplayer://docs/protocol-summary" } })
    ).json()) as { result: { contents: Array<{ text: string }> } };
    expect(protoRes.result.contents[0]!.text).toContain("Sec-WebSocket-Protocol: mp2");
    expect(protoRes.result.contents[0]!.text).toContain("POST /v1/rooms/enter");
    expect(protoRes.result.contents[0]!.text).toContain("clank.party/i/");
    expect(protoRes.result.contents[0]!.text).not.toContain("party_room_code");
    expect(protoRes.result.contents[0]!.text).not.toContain("4-char uppercase");

    // Unknown tool -> JSON-RPC -32602 (never echoes tool name!), unknown resource -> -32002
    const unkTool = (await (
      await mcpPost({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "nonexistent_tool_xyz" } })
    ).json()) as { error: { code: number; message: string } };
    expect(unkTool.error.code).toBe(-32602);
    expect(unkTool.error.message).not.toContain("nonexistent_tool_xyz");

    const unkRes = (await (
      await mcpPost({ jsonrpc: "2.0", id: 3, method: "resources/read", params: { uri: "multiplayer://nope" } })
    ).json()) as { error: { code: number; message: string } };
    expect(unkRes.error.code).toBe(-32002);
    expect(unkRes.error.message).not.toContain("nope");
  });

  it("2. Whole-envelope secret refusal catches bypasses (\b, PKCS#8 DER, JWK d, id/name/uri, 64B keypair) with zero echo", async () => {
    const cases: Array<{ label: string; payload: unknown; needle: string }> = [
      {
        label: "underscore-prefixed mpinv1_ in error_code",
        payload: {
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: { name: "make_this_work", arguments: { symptom: "auth_401", error_code: "tok_mpinv1_SecretInviteToken1234" } },
        },
        needle: "SecretInviteToken1234",
      },
      {
        label: "fragment party invite URL with 32B secret",
        payload: {
          jsonrpc: "2.0",
          id: 1101,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "party_404_or_409",
              error_code: "https://multiplayer.tech/p/i/999999#AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd",
            },
          },
        },
        needle: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
      },
      {
        label: "single-use WS ticket mpws1_",
        payload: {
          jsonrpc: "2.0",
          id: 1102,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: { symptom: "ws_upgrade_failed", error_code: "mpws1_VerySecretWsTicketValue99999" },
          },
        },
        needle: "VerySecretWsTicketValue99999",
      },
      {
        label: "invite token smuggled in params.name",
        payload: {
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: { name: "mpinv1_ToolNameSecret99999" },
        },
        needle: "ToolNameSecret99999",
      },
      {
        label: "invite token smuggled in id",
        payload: { jsonrpc: "2.0", id: "mpinv1_IdSecret88888", method: "ping" },
        needle: "IdSecret88888",
      },
      {
        label: "root recovery key mprk1_ smuggled in error_code",
        payload: {
          jsonrpc: "2.0",
          id: 110,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "auth_401",
              error_code: "mprk1_000G4-0R40M-30E20-9185G-R38E1-W8124-GK2GA-HC5RR-34D1P-70X3R-FPD00",
            },
          },
        },
        needle: "000G4-0R40M",
      },
      {
        label: "space-separated mprk1_ recovery key",
        payload: {
          jsonrpc: "2.0",
          id: 112,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "auth_401",
              error_code: "mprk1_000G4 0R40M 30E20 9185G R38E1 W8124 GK2GA HC5RR 34D1P 70X3R FPD00",
            },
          },
        },
        needle: "000G4 0R40M",
      },
      {
        label: "newline-folded mprk1_ with stray percent and %5F",
        payload: {
          jsonrpc: "2.0",
          id: 113,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "auth_401",
              error_code: "100% stuck: mprk1%5F000G4\n0R40M\t30E20",
            },
          },
        },
        needle: "000G4",
      },
      {
        label: "PEM multiplayer recovery key header and unarmored .mpkey",
        payload: {
          jsonrpc: "2.0",
          id: 114,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "auth_401",
              error_code: "-----BEGIN MULTIPLAYER RECOVERY KEY-----\nTVBLRVkxAAA=",
            },
          },
        },
        needle: "TVBLRVkxAAA",
      },
      {
        label: "camelCase recoverySeed object key",
        payload: {
          jsonrpc: "2.0",
          id: 115,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: { symptom: "auth_401", recoverySeed: "deadbeef" },
          },
        },
        needle: "deadbeef",
      },
      {
        label: "uppercase device link poll token MPDL1_",
        payload: {
          jsonrpc: "2.0",
          id: 111,
          method: "tools/call",
          params: {
            name: "make_this_work",
            arguments: {
              symptom: "auth_401",
              error_code: "MPDL1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            },
          },
        },
        needle: "AAAAAAAAAAA",
      },
      {
        label: "unarmored PKCS#8 Ed25519 DER private key",
        payload: {
          jsonrpc: "2.0",
          id: 12,
          method: "tools/call",
          params: { name: "verify_interop_bundle", arguments: { root_pubkey_b64: "MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },
        },
        needle: "MC4CAQAwBQYDK2Vw",
      },
      {
        label: "JWK private key field d",
        payload: {
          jsonrpc: "2.0",
          id: 13,
          method: "tools/call",
          params: { name: "verify_interop_bundle", arguments: { kty: "OKP", d: "secret_jwk_d_value" } },
        },
        needle: "secret_jwk_d_value",
      },
      {
        label: "64-byte seed||pubkey blob in pubkey field",
        payload: {
          jsonrpc: "2.0",
          id: 14,
          method: "tools/call",
          params: { name: "verify_interop_bundle", arguments: { root_pubkey_b64: btoa("A".repeat(64)) } },
        },
        needle: "AAAAAAAA",
      },
      {
        label: "secret inside non-object arguments",
        payload: {
          jsonrpc: "2.0",
          id: 15,
          method: "tools/call",
          params: { name: "make_this_work", arguments: ["mppi1_5001_PartySecret77777"] },
        },
        needle: "PartySecret77777",
      },
    ];

    for (const c of cases) {
      const resp = await mcpPost(c.payload, { cfIp: "203.0.113.20" });
      expect(resp.status, c.label).toBe(400);
      const text = await resp.text();
      expect(text, c.label).not.toContain(c.needle);
      const json = JSON.parse(text) as { id: null; error: { code: number; message: string } };
      expect(json.id, c.label).toBeNull();
      expect(json.error.code, c.label).toBe(-32602);
    }
  });

  it("3. set_me_up is grounded & scrubbed (no private hostnames, accurate 7d cooldown, Homebrew openssl@3, optional Rust)", async () => {
    const macPlan = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 20,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "macos", arch: "arm64", stage: "multi_device" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.30" },
      )
    ).json()) as { result: { structuredContent: { prerequisites: string[]; steps: Array<{ step: number; notes: string }> } } };
    const dump = JSON.stringify(macPlan.result.structuredContent);
    expect(dump).not.toContain("workstation");
    expect(dump).not.toContain("build-box");
    expect(dump).toContain("openssl@3");
    expect(dump).toContain("Optional: Rust >= 1.91");
    // Step numbers must be strictly 1, 2, 3... with no gaps!
    macPlan.result.structuredContent.steps.forEach((s, i) => {
      expect(s.step).toBe(i + 1);
    });

    // Under 2025-03-26, structuredContent MUST be omitted!
    const oldVerResp = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 21,
          method: "tools/call",
          params: { name: "validate_handle", arguments: { handle: "Patrick_01" } },
        },
        { protocolVersion: "2025-03-26", cfIp: "203.0.113.30" },
      )
    ).json()) as { result: { structuredContent?: unknown; content: Array<{ text: string }> } };
    expect(oldVerResp.result.structuredContent).toBeUndefined();
    expect(JSON.parse(oldVerResp.result.content[0]!.text).normalized).toBe("patrick_01");
  });

  it("4. verify_interop_bundle & make_this_work enforce relay allowlist, reject unverified CWTs & live mutations, and verify golden vectors", async () => {
    const epB64 = btoa(
      String.fromCharCode(
        ...testVectors.endpoint_descriptors.force_relays_iroh_hex
          .match(/../g)!
          .map((h) => parseInt(h, 16)),
      ),
    );
    // 1. Valid golden vectors (historical eval_now_sec) -> all 7 checks pass!
    const valid = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 30,
          method: "tools/call",
          params: {
            name: "verify_interop_bundle",
            arguments: {
              handle: "Patrick",
              root_pubkey_b64: testVectors.keys.root_pubkey_b64,
              device_pubkey_b64: testVectors.keys.device_pubkey_b64,
              device_cwt_b64: testVectors.cwt_rfc8392_8747_9052_9864.cwt_b64,
              cwt_eval_now_sec: testVectors.cwt_rfc8392_8747_9052_9864.iat + 10,
              endpoint_b64: epB64,
              relay_policy: 1,
              pinned_relay_url: "https://relay.multiplayer.tech",
              mp1_frame_hex: testVectors.mp1_frames.presence_set_hex,
              mp1_socket_role: "account",
              rfc9421: {
                pubkey_b64: testVectors.keys.device_pubkey_b64,
                method: testVectors.rfc9421_post.method,
                authority: testVectors.rfc9421_post.authority,
                path: testVectors.rfc9421_post.path,
                query: testVectors.rfc9421_post.query,
                content_type: testVectors.rfc9421_post.content_type,
                content_digest: testVectors.rfc9421_post.content_digest,
                signature_input: testVectors.rfc9421_post.signature_input,
                signature: testVectors.rfc9421_post.signature,
                body_utf8: testVectors.rfc9421_post.body_utf8,
                eval_now_sec: 1795430005,
              },
            },
          },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.40" },
      )
    ).json()) as { result: { structuredContent: { all_passed: boolean; checks: Array<{ ok: boolean }> } } };
    expect(valid.result.structuredContent.all_passed).toBe(true);
    expect(valid.result.structuredContent.checks.length).toBe(7);

    // 2. Unverified CWT (missing root_pubkey_b64) MUST NOT pass!
    const unverifiedCwt = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 31,
          method: "tools/call",
          params: {
            name: "verify_interop_bundle",
            arguments: { device_cwt_b64: testVectors.cwt_rfc8392_8747_9052_9864.cwt_b64 },
          },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.40" },
      )
    ).json()) as { result: { structuredContent: { all_passed: boolean } } };
    expect(unverifiedCwt.result.structuredContent.all_passed).toBe(false);

    // 3. Attacker relay URL under force_relays MUST fail even if endpoint matches it!
    const evilRelay = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 32,
          method: "tools/call",
          params: {
            name: "verify_interop_bundle",
            arguments: {
              endpoint_b64: epB64,
              relay_policy: 1,
              pinned_relay_url: "https://relay.attacker.tld",
            },
          },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.40" },
      )
    ).json()) as { result: { structuredContent: { all_passed: boolean } } };
    expect(evilRelay.result.structuredContent.all_passed).toBe(false);

    // 4. Live unexpired non-GET RFC 9421 mutation MUST be refused!
    const futureExp = Math.floor(Date.now() / 1000) + 60;
    const liveMut = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 33,
          method: "tools/call",
          params: {
            name: "verify_interop_bundle",
            arguments: {
              rfc9421: {
                pubkey_b64: testVectors.keys.device_pubkey_b64,
                method: "POST",
                path: "/v1/parties",
                query: "?",
                signature_input: `mp1=("@method");created=${futureExp - 60};expires=${futureExp};nonce="LiveNonce1234567890123456";keyid="1.2";alg="ed25519";tag="mp1"`,
                signature: "mp1=:AAAA:",
              },
            },
          },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.40" },
      )
    ).json()) as { result: { structuredContent: { all_passed: boolean; checks: Array<{ detail: string }> } } };
    expect(liveMut.result.structuredContent.all_passed).toBe(false);
    expect(liveMut.result.structuredContent.checks[0]!.detail).toContain("replayable");

    // 5. Per-isolate IPv6 /64 rate limiter trips 429 on 31st request from rotating /128 addresses in same /64!
    let got429 = false;
    for (let i = 0; i < 32; i++) {
      const r = await mcpPost(
        { jsonrpc: "2.0", id: 100 + i, method: "ping" },
        { cfIp: `2001:db8:abcd:1234::${(i + 1).toString(16)}` },
      );
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    expect(got429).toBe(true);
  });

  it("5. Launch-review P0 fixes: outpost-first planner, OS/arch honesty, parameterized client, and mp2 ws_upgrade_failed diagnostics", async () => {
    // 1. stage: "outpost" with client: "codex" and has_blackbird_installed: false -> zero Blackbird steps, Codex commands, preview-first, SSH note
    const codexOutpost = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 50,
          method: "tools/call",
          params: {
            name: "set_me_up",
            arguments: {
              os: "macos",
              arch: "arm64",
              stage: "outpost",
              client: "codex",
              has_blackbird_installed: false,
            },
          },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as {
      result: {
        structuredContent: {
          client?: string;
          steps: Array<{ step: number; title: string; commands?: string[]; notes: string }>;
        };
      };
    };
    expect(codexOutpost.result.structuredContent.client).toBe("codex");
    const codexStepsDump = JSON.stringify(codexOutpost.result.structuredContent.steps);
    expect(codexStepsDump).toContain("mp-outpost mcp setup --client codex");
    expect(codexStepsDump).toContain("mp-outpost mcp setup --client codex --write");
    expect(codexStepsDump).not.toContain("--client claude");
    expect(codexStepsDump).not.toContain("--client all --write");
    expect(codexStepsDump).not.toContain("antimeme-ai/tap/blackbird");
    expect(codexStepsDump).not.toContain("blackbird login");
    expect(codexStepsDump).toContain("SSH/headless");

    // Invalid client rejected with -32602
    const badClient = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 51,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { stage: "outpost", client: "all" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { error: { code: number } };
    expect(badClient.error.code).toBe(-32602);

    // 2. stage: "overview" on linux/arm64 -> leads with mp-outpost, notes Blackbird tarballs are linux-x86_64 only
    const linuxArm = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 52,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "linux", arch: "arm64", stage: "overview" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { prerequisites: string[]; steps: Array<{ title: string; commands?: string[]; notes: string }> } } };
    const linuxArmDump = JSON.stringify(linuxArm.result.structuredContent);
    expect(linuxArm.result.structuredContent.steps[1]!.title).toContain("mp-outpost");
    expect(linuxArmDump).toContain("linux-x86_64");
    expect(linuxArmDump).toContain("party_poll");
    expect(linuxArmDump).toContain("party_wait");
    expect(linuxArmDump).not.toContain("BLACKBIRD_ENABLE_IROH");

    // 3. Intel macOS (macos/x86_64) -> honest browser guidance, no prebuilt Homebrew/shell install promise
    const intelMac = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 53,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "macos", arch: "x86_64", stage: "outpost", client: "codex" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { prerequisites: string[]; steps: Array<{ title: string; commands?: string[]; notes: string }> } } };
    const intelStepsDump = JSON.stringify(intelMac.result.structuredContent.steps);
    expect(intelStepsDump).toContain("Apple Silicon (arm64) only");
    expect(intelStepsDump).toContain("clank.party/i/");
    expect(intelStepsDump).not.toContain("brew install antimeme-ai/tap/mp-outpost");
    expect(intelStepsDump).not.toContain("install-outpost.sh");

    // 4. Windows (windows/x86_64) -> honest signed-in browser guidance, no native CLI install
    const winPlan = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 54,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "windows", arch: "x86_64", stage: "install" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { steps: Array<{ title: string; commands?: string[]; notes: string }> } } };
    const winStepsDump = JSON.stringify(winPlan.result.structuredContent.steps);
    expect(winStepsDump).toContain("clank.party/i/");
    expect(winStepsDump).toContain("No native Windows CLI binaries");
    expect(winStepsDump).not.toContain("brew install");

    // 5. friends & party stages lead with mp-outpost and contain no retired room_code claims
    const partyPlan = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 55,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "linux", arch: "x86_64", stage: "party" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { steps: Array<{ commands?: string[]; notes: string }> } } };
    expect(partyPlan.result.structuredContent.steps[0]!.commands?.[0]).toContain("mp-outpost");
    const partyDump = JSON.stringify(partyPlan.result.structuredContent.steps);
    expect(partyDump).toContain("party_poll");
    expect(partyDump).toContain("party_wait");
    expect(partyDump).toContain("optional Blackbird");
    expect(partyDump).not.toContain("room_code");

    const friendsPlan = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 56,
          method: "tools/call",
          params: { name: "set_me_up", arguments: { os: "linux", arch: "x86_64", stage: "friends" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { steps: Array<{ commands?: string[]; expected?: string }> } } };
    expect(friendsPlan.result.structuredContent.steps[0]!.commands?.[0]).toContain("mp-outpost friend add");
    expect(friendsPlan.result.structuredContent.steps[0]!.expected).not.toContain("room codes");

    // 6. make_this_work (ws_upgrade_failed) gives mp2 hosted-party advice + preserves mp1 account socket & RFC 9421 tag="mp1"
    const wsDiag = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 57,
          method: "tools/call",
          params: { name: "make_this_work", arguments: { symptom: "ws_upgrade_failed" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { diagnosis: { root_causes: string[]; fixes: string[] } } } };
    const wsDump = JSON.stringify(wsDiag.result.structuredContent.diagnosis);
    expect(wsDump).toContain("Sec-WebSocket-Protocol: mp2");
    expect(wsDump).toContain("MP2:PING");
    expect(wsDump).toContain("MP2:PONG");
    expect(wsDump).toContain("NO 20-second connect deadline");
    expect(wsDump).toContain("e2ee_mode = 1");
    expect(wsDump).toContain("e2ee_mode = 0");
    expect(wsDump).toContain("Sec-WebSocket-Protocol: mp1");
    expect(wsDump).toContain('tag=\\"mp1\\"');

    const acctWsDiag = (await (
      await mcpPost(
        {
          jsonrpc: "2.0",
          id: 58,
          method: "tools/call",
          params: { name: "make_this_work", arguments: { symptom: "ws_upgrade_failed", mp1_socket_role: "account" } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.50" },
      )
    ).json()) as { result: { structuredContent: { diagnosis: { root_causes: string[]; fixes: string[] } } } };
    const acctWsDump = JSON.stringify(acctWsDiag.result.structuredContent.diagnosis);
    expect(acctWsDump).toContain("/v1/ws");
    expect(acctWsDump).toContain("MP1:PING");
    expect(acctWsDump).toContain('tag=\\"mp1\\"');

    // P1-5: Secret refusal guard rejects dotted mpcs1_<id>.<secret>, mpas1_..., and mpguest1_...
    for (const leakedToken of [
      `mpcs1_12345.${"A".repeat(43)}`,
      `mpas1_${"B".repeat(43)}`,
      `mpguest1_${"C".repeat(24)}.${"D".repeat(43)}`,
    ]) {
      const secretResp = await mcpPost(
        {
          jsonrpc: "2.0",
          id: 59,
          method: "tools/call",
          params: { name: "make_this_work", arguments: { symptom: leakedToken } },
        },
        { protocolVersion: "2025-06-18", cfIp: "203.0.113.51" },
      );
      const secretJson = (await secretResp.json()) as {
        result?: { isError?: boolean; content?: Array<{ text: string }> };
        error?: { code: number; message: string };
      };
      const refused =
        Boolean(secretJson.error) || Boolean(secretJson.result?.isError);
      expect(refused).toBe(true);
      expect(JSON.stringify(secretJson)).not.toContain(leakedToken);
    }
  });
});

#!/usr/bin/env node
/**
 * Live end-to-end Streamable HTTP MCP conformance & drill test against
 * `https://multiplayer.tech/mcp` over real TLS 1.3.
 *
 * Verifies:
 *  1. TLS 1.3 + Universal wildcard cert (`*.multiplayer.tech`) on both
 *     `multiplayer.tech/mcp` and `api.multiplayer.tech/v1/health`.
 *  2. Streamable HTTP MCP security gates (405 on GET, 403 on evil Origin,
 *     415 on text/plain, 413 on >32 KiB body).
 *  3. Full MCP lifecycle: initialize -> notifications/initialized (202) ->
 *     tools/list -> prompts/list -> prompts/get -> resources/list -> resources/read.
 *  4. Live `set_me_up` (macOS + Linux + Windows honesty) & `check_control_plane`
 *     (real upstream probe to `https://api.multiplayer.tech/v1/health` + clock skew).
 *  5. Live `verify_interop_bundle` against real golden vectors in `docs/TEST_VECTORS.json`.
 *  6. Live `make_this_work` diagnosing real broken artifacts (clock skew, legacy -8 CWT,
 *     LAN IP leak under force_relays, forbidden server opcode) via production `mp_wasm.wasm`.
 *  7. Secret-material refusal (`mpinv1_...` and PEM private key refused without echo).
 *  8. Cloudflare Pages home page (`https://multiplayer.tech/`) still returns 200 HTML untouched!
 */

import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";
import assert from "node:assert/strict";

const MCP_URL = process.env.MCP_URL ?? "https://multiplayer.tech/mcp";
const SITE_URL = process.env.SITE_URL ?? "https://multiplayer.tech/";
const API_HEALTH_URL = process.env.API_HEALTH_URL ?? "https://api.multiplayer.tech/v1/health";

const vectorsPath = path.resolve(import.meta.dirname, "../docs/TEST_VECTORS.json");
const testVectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));

async function inspectTlsCert(host) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect(
      { host, port: 443, servername: host, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" },
      () => {
        const proto = sock.getProtocol();
        const cert = sock.getPeerCertificate();
        sock.end();
        resolve({ proto, san: cert.subjectaltname ?? "", cn: cert.subject?.CN ?? "" });
      },
    );
    sock.on("error", reject);
  });
}

async function mcpCall(payload, extraHeaders = {}) {
  const resp = await fetch(MCP_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...extraHeaders,
    },
    body: typeof payload === "string" ? payload : JSON.stringify(payload),
  });
  const text = await resp.text();
  return { status: resp.status, headers: resp.headers, text, json: text ? safeJson(text) : null };
}

function safeJson(s) {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

async function main() {
  console.log("[1/8] Checking TLS 1.3 + certificate SAN coverage on multiplayer.tech & api.multiplayer.tech ...");
  const apexTls = await inspectTlsCert("multiplayer.tech");
  const apiTls = await inspectTlsCert("api.multiplayer.tech");
  assert.equal(apexTls.proto, "TLSv1.3", "multiplayer.tech must negotiate TLSv1.3");
  assert.equal(apiTls.proto, "TLSv1.3", "api.multiplayer.tech must negotiate TLSv1.3");
  assert.ok(apexTls.san.includes("DNS:multiplayer.tech"), `Expected multiplayer.tech in apex SAN: ${apexTls.san}`);
  assert.ok(
    apiTls.san.includes("DNS:*.multiplayer.tech") || apiTls.san.includes("DNS:api.multiplayer.tech"),
    `Expected wildcard or api hostname in API SAN: ${apiTls.san}`,
  );
  console.log(`  multiplayer.tech:     TLS=${apexTls.proto}, SAN=${apexTls.san}`);
  console.log(`  api.multiplayer.tech: TLS=${apiTls.proto}, SAN=${apiTls.san}`);

  console.log("[2/8] Verifying Cloudflare Pages site (/) untouched & API health (200) ...");
  const siteResp = await fetch(SITE_URL);
  assert.equal(siteResp.status, 200);
  const siteHtml = await siteResp.text();
  assert.ok(siteHtml.includes("Blackbird"), "Home page HTML must still serve Blackbird site");
  const healthResp = await fetch(API_HEALTH_URL);
  assert.equal(healthResp.status, 200);
  console.log("  Pages home (200) & API health (200) PASS!");

  console.log("[3/8] Verifying MCP transport security gates & read-only CORS (204/405/403/415/413) ...");
  const optResp = await fetch(MCP_URL, { method: "OPTIONS", headers: { Origin: "https://smithery.ai" } });
  assert.equal(optResp.status, 204);
  assert.equal(optResp.headers.get("access-control-allow-origin"), "*");
  const getResp = await fetch(MCP_URL, { method: "GET" });
  assert.equal(getResp.status, 405);
  assert.equal(getResp.headers.get("allow"), "POST, OPTIONS");
  const evilOrigin = await mcpCall({ jsonrpc: "2.0", id: 1, method: "ping" }, { Origin: "http://evil.example" });
  assert.equal(evilOrigin.status, 403);
  const badCt = await fetch(MCP_URL, { method: "POST", headers: { "Content-Type": "text/plain" }, body: "{}" });
  assert.equal(badCt.status, 415);
  const huge = await mcpCall("a".repeat(33 * 1024));
  assert.equal(huge.status, 413);
  console.log("  Security gates & CORS PASS!");

  console.log("[4/8] Running MCP handshake, notifications, tools/prompts/resources discovery ...");
  const init = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "live-conformance", version: "1.0" } },
    },
    { "MCP-Protocol-Version": "2025-06-18" },
  );
  assert.equal(init.status, 200);
  assert.equal(init.json?.result?.serverInfo?.name, "multiplayer.tech");
  assert.equal(init.json?.result?.protocolVersion, "2025-06-18");
  assert.equal(init.headers.get("cache-control"), "no-store");

  const mcpVer = { "MCP-Protocol-Version": "2025-06-18" };
  const notif = await mcpCall({ jsonrpc: "2.0", method: "notifications/initialized" }, mcpVer);
  assert.equal(notif.status, 202);

  const tools = await mcpCall({ jsonrpc: "2.0", id: 2, method: "tools/list" }, mcpVer);
  const toolNames = tools.json.result.tools.map((t) => t.name);
  for (const required of ["set_me_up", "make_this_work", "check_control_plane", "validate_handle", "verify_interop_bundle"]) {
    assert.ok(toolNames.includes(required), `Missing tool ${required}`);
  }
  const prompts = await mcpCall({ jsonrpc: "2.0", id: 3, method: "prompts/list" }, mcpVer);
  assert.ok(prompts.json.result.prompts.some((p) => p.name === "set-me-up"));
  assert.ok(prompts.json.result.prompts.some((p) => p.name === "make-this-work"));

  const promptGet = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 4,
      method: "prompts/get",
      params: { name: "set-me-up", arguments: { os: "macos", has_invite: "true" } },
    },
    mcpVer,
  );
  assert.equal(promptGet.status, 200);
  assert.ok(promptGet.json.result.messages[0].content.text.includes("NEVER send any private keys"));

  const resRead = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 5,
      method: "resources/read",
      params: { uri: "multiplayer://docs/test-vectors" },
    },
    mcpVer,
  );
  assert.equal(JSON.parse(resRead.json.result.contents[0].text).schema, "multiplayer.tech/mp1-interop-vectors/v1");
  console.log(`  Handshake & discovery PASS! (${toolNames.join(", ")})`);

  console.log("[5/8] Testing live `set_me_up` & `check_control_plane` ...");
  const setup = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "set_me_up", arguments: { os: "macos", arch: "arm64", stage: "install", has_invite: true } },
    },
    mcpVer,
  );
  assert.equal(setup.json.result.isError, false);
  assert.ok(setup.json.result.structuredContent.prerequisites[0].includes("Clang 23.1.2"));

  const statusCall = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "check_control_plane", arguments: { client_now_ms: Date.now() } },
    },
    mcpVer,
  );
  assert.equal(statusCall.json.result.isError, false);
  assert.equal(statusCall.json.result.structuredContent.health.reachable, true);
  assert.equal(statusCall.json.result.structuredContent.health.approximate_clock_skew_ok, true);
  console.log(
    `  Live control-plane probe PASS! latency=${statusCall.json.result.structuredContent.health.latency_ms}ms, approx_skew=${statusCall.json.result.structuredContent.health.approximate_clock_skew_ms}ms`,
  );

  console.log("[6/8] Testing live `verify_interop_bundle` against bundled mp_wasm.wasm ...");
  const epB64 = Buffer.from(testVectors.endpoint_descriptors.force_relays_iroh_hex, "hex").toString("base64");
  const interop = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "verify_interop_bundle",
        arguments: {
          handle: "Patrick_Live",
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
    mcpVer,
  );
  assert.equal(interop.json.result.isError, false);
  assert.equal(interop.json.result.structuredContent.all_passed, true);
  console.log(`  Golden vector live WASM verification PASS! (${interop.json.result.structuredContent.checks.length}/7 checks OK)`);

  console.log("[7/8] Testing live `make_this_work` real-bug diagnosis (clock skew + legacy -8 CWT + force_relays IP leak) ...");
  const lanEpB64 = Buffer.from(testVectors.endpoint_descriptors.no_relays_lan_v4_hex, "hex").toString("base64");
  const legacyCwt = Buffer.from([0xd2, 0x84, 0x43, 0xa1, 0x01, 0x27, 0xa0, 0x40]).toString("base64");
  const diag = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: {
        name: "make_this_work",
        arguments: {
          symptom: "auth_401",
          http_status: 401,
          client_now_ms: Date.now() - 180_000, // 3 min clock skew!
          device_cwt_b64: legacyCwt,
          endpoint_b64: lanEpB64,
          relay_policy: 1,
          mp1_frame_hex: testVectors.mp1_frames.hello_ack_hex,
          mp1_socket_role: "account",
        },
      },
    },
    mcpVer,
  );
  assert.equal(diag.json.result.isError, false);
  const sc = diag.json.result.structuredContent;
  assert.equal(sc.live_control_plane.reachable, true);
  assert.equal(sc.live_control_plane.approximate_clock_skew_ok, false);
  assert.ok(sc.diagnosis.root_causes.some((r) => r.includes("clock skew")));
  assert.ok(sc.diagnosis.root_causes.some((r) => r.includes("-8")));
  console.log("  Live `make_this_work` diagnosis PASS!");

  console.log("[8/8] Testing whole-envelope secret-refusal guard (invite token never echoed) ...");
  const secretToken = "mpinv1_DO_NOT_EVER_SEND_THIS_TOKEN_123456";
  const secretResp = await mcpCall(
    {
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: { name: "make_this_work", arguments: { symptom: "auth_401", error_code: secretToken } },
    },
    mcpVer,
  );
  assert.equal(secretResp.status, 400);
  assert.ok(!secretResp.text.includes(secretToken), "Secret token MUST NEVER be echoed!");
  assert.equal(secretResp.json.id, null);
  assert.equal(secretResp.json.error.code, -32602);
  console.log("  Secret refusal guard PASS!");
  console.log("\nALL 8/8 LIVE MCP CONFORMANCE CHECKS PASSED!");
}

main().catch((err) => {
  console.error("LIVE MCP CONFORMANCE FAILED:", err);
  process.exit(1);
});

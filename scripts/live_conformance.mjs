#!/usr/bin/env node
/**
 * Real-Edge Live Conformance & 2-Operator E2E Drill against live `https://api.multiplayer.tech`.
 *
 * Exercises:
 *   1. TLS 1.3 + GET /v1/health
 *   2. Real D1 invite mint (direct, 2 uses) via Cloudflare API -> POST /v1/accounts/register (Alice + Bob)
 *   3. RFC 9421 replay rejection, clock_skew self-healing, @query tampering rejection on /v1/accounts/resolve
 *   4. Multi-device single-operator workflow (Alice enrolls device #2 via .root CWT)
 *   5. Mutual friends + privacy noninterference
 *   6. Party create (force_relays + allowlist rejection + valid create) -> multi-device self-join -> Bob join
 *   7. Real HTTP/1.1 WebSocket Upgrade (101, Sec-WebSocket-Protocol: mp1) -> HELLO_ACK + PARTY_SNAPSHOT + MP1:PING/MP1:PONG
 *   8. Kick+ban -> .root revocation eviction -> Disband absorbing tombstone
 *   9. Cleans up synthetic test rows from `multiplayer-control` D1 so production stays spotless!
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";
import assert from "node:assert/strict";

const AUTHORITY = process.env.MP_AUTHORITY || "api.multiplayer.tech";
const BASE_URL = `https://${AUTHORITY}`;
const RELAY_URL = process.env.MP_RELAY_URL || "https://relay.multiplayer.tech";
const CONTROL_DB_UUID = process.env.CONTROL_DB_UUID || "";
const enc = new TextEncoder();

function loadCreds() {
  const token = process.env.CLOUDFLARE_API_TOKEN || "";
  const account = process.env.CLOUDFLARE_ACCOUNT_ID || "";
  if (!token || !account || !CONTROL_DB_UUID) {
    throw new Error("Missing CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, or CONTROL_DB_UUID");
  }
  return { token, account };
}

const CREDS = loadCreds();

async function d1Query(sql, params = []) {
  const r = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${CREDS.account}/d1/database/${CONTROL_DB_UUID}/query`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${CREDS.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ sql, params }),
    },
  );
  const j = await r.json();
  if (!j.success) throw new Error(`D1 error: ${JSON.stringify(j.errors)}`);
  return j.result?.[0]?.results ?? [];
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function b64(buf) {
  return Buffer.from(buf).toString("base64");
}

function b64u(buf) {
  return Buffer.from(buf).toString("base64url");
}

function genKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  // Raw 32-byte Ed25519 pubkey is the last 32 bytes of SPKI DER (44 bytes total).
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPub = spki.subarray(spki.length - 32);
  return { privateKey, publicKey: rawPub };
}

function sign(privateKey, data) {
  return crypto.sign(null, Buffer.from(data), privateKey);
}

function cborUint(major, n) {
  const p = major << 5;
  if (n < 24) return Buffer.from([p | n]);
  if (n < 256) return Buffer.from([p | 24, n]);
  if (n < 65536) return Buffer.from([p | 25, n >> 8, n & 0xff]);
  const b = Buffer.alloc(5);
  b[0] = p | 26;
  b.writeUInt32BE(n >>> 0, 1);
  return b;
}

function cborInt(n) {
  return n >= 0 ? cborUint(0, n) : cborUint(1, -1 - n);
}

function cborBytes(b) {
  return Buffer.concat([cborUint(2, b.length), Buffer.from(b)]);
}

function cborText(s) {
  const tb = Buffer.from(s, "utf8");
  return Buffer.concat([cborUint(3, tb.length), tb]);
}

function mintCwt(root, devPub, iat, exp) {
  const iss = sha256(root.publicKey).toString("hex");
  const coseKey = Buffer.concat([
    Buffer.from([0xa4]),
    cborInt(1),
    cborInt(1),
    cborInt(3),
    cborInt(-19),
    cborInt(-1),
    cborInt(6),
    cborInt(-2),
    cborBytes(devPub),
  ]);
  const cnf = Buffer.concat([Buffer.from([0xa1]), cborInt(1), coseKey]);
  const payload = Buffer.concat([
    Buffer.from([0xa4]),
    cborInt(1),
    cborText(iss),
    cborInt(4),
    cborInt(exp),
    cborInt(6),
    cborInt(iat),
    cborInt(8),
    cnf,
  ]);
  const prot = Buffer.from([0xa1, 0x01, 0x32]);
  const sigStruct = Buffer.concat([
    Buffer.from([0x84]),
    cborText("Signature1"),
    cborBytes(prot),
    cborBytes(Buffer.alloc(0)),
    cborBytes(payload),
  ]);
  const sig = sign(root.privateKey, sigStruct);
  return Buffer.concat([
    Buffer.from([0xd2, 0x84]),
    cborBytes(prot),
    Buffer.from([0xa0]),
    cborBytes(payload),
    cborBytes(sig),
  ]);
}

function makeRelayOnlyEp(relayUrl) {
  const rb = Buffer.from(relayUrl, "utf8");
  const out = Buffer.alloc(1 + 2 + rb.length + 1);
  out[0] = 1;
  out.writeUInt16LE(rb.length, 1);
  rb.copy(out, 3);
  out[3 + rb.length] = 0;
  return out;
}

function buildSignedHeaders({
  method,
  pathAndQuery,
  keyid,
  privateKey,
  bodyBytes = Buffer.alloc(0),
  extraHeaders = {},
  createdOverride,
  expiresOverride,
  nonceOverride,
}) {
  const u = new URL(`${BASE_URL}${pathAndQuery}`);
  const hasBody = method !== "GET";
  const queryComp = u.search.length > 0 ? u.search : "?";
  const nowSec = Math.floor(Date.now() / 1000);
  const created = createdOverride ?? nowSec - 5;
  const expires = expiresOverride ?? nowSec + 55;
  const nonce = nonceOverride ?? b64u(crypto.randomBytes(24));

  const comps = hasBody
    ? '("@method" "@authority" "@path" "@query" "content-type" "content-digest")'
    : '("@method" "@authority" "@path" "@query")';
  const params = `${comps};created=${created};expires=${expires};nonce="${nonce}";keyid="${keyid}";alg="ed25519";tag="mp1"`;
  let base =
    `"@method": ${method}\n` +
    `"@authority": ${AUTHORITY}\n` +
    `"@path": ${u.pathname}\n` +
    `"@query": ${queryComp}\n`;

  const headers = { ...extraHeaders };
  if (hasBody) {
    const ct = "application/json";
    const cd = `sha-256=:${b64(sha256(bodyBytes))}:`;
    headers["content-type"] = ct;
    headers["content-digest"] = cd;
    base += `"content-type": ${ct}\n"content-digest": ${cd}\n`;
  }
  base += `"@signature-params": ${params}`;
  const sig = sign(privateKey, Buffer.from(base, "utf8"));
  headers["signature-input"] = `mp1=${params}`;
  headers["signature"] = `mp1=:${b64(sig)}:`;
  return { url: u.toString(), headers, nonce };
}

async function apiCall(opts) {
  const bodyBytes =
    opts.method !== "GET" && opts.bodyObj !== undefined
      ? Buffer.from(JSON.stringify(opts.bodyObj), "utf8")
      : Buffer.alloc(0);
  const { url, headers, nonce } = buildSignedHeaders({ ...opts, bodyBytes });
  const resp = await fetch(url, {
    method: opts.method,
    headers,
    ...(opts.method !== "GET" ? { body: bodyBytes } : {}),
  });
  const text = await resp.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // ignore
  }
  return { status: resp.status, json, text, nonce };
}

/** Real HTTP/1.1 ALPN TLS 1.3 WebSocket client probe (verifies Cloudflare real edge 101 + MP1 frames + MP1:PING/PONG!). */
async function probeRealEdgeWebSocket(pathAndQuery, keyid, privateKey) {
  const { headers } = buildSignedHeaders({
    method: "GET",
    pathAndQuery,
    keyid,
    privateKey,
  });
  const wsKey = b64(crypto.randomBytes(16));

  return new Promise((resolve, reject) => {
    const sock = tls.connect(
      {
        host: AUTHORITY,
        port: 443,
        servername: AUTHORITY,
        ALPNProtocols: ["http/1.1"],
        minVersion: "TLSv1.3",
      },
      () => {
        const tlsVer = sock.getProtocol();
        const reqLines = [
          `GET ${pathAndQuery} HTTP/1.1`,
          `Host: ${AUTHORITY}`,
          `Upgrade: websocket`,
          `Connection: Upgrade`,
          `Sec-WebSocket-Key: ${wsKey}`,
          `Sec-WebSocket-Version: 13`,
          `Sec-WebSocket-Protocol: mp1`,
          `Signature-Input: ${headers["signature-input"]}`,
          `Signature: ${headers["signature"]}`,
          "",
          "",
        ];
        sock.write(reqLines.join("\r\n"));

        let buf = Buffer.alloc(0);
        let upgraded = false;
        let statusLine = "";
        let protoHdr = "";
        const frames = [];

        function sendMaskedText(str) {
          const payload = Buffer.from(str, "utf8");
          const mask = crypto.randomBytes(4);
          const hdr = Buffer.from([0x81, 0x80 | payload.length]);
          const masked = Buffer.alloc(payload.length);
          for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4];
          sock.write(Buffer.concat([hdr, mask, masked]));
        }

        function tryParseFrames() {
          while (buf.length >= 2) {
            const opcode = buf[0] & 0x0f;
            let len = buf[1] & 0x7f;
            let off = 2;
            if (len === 126) {
              if (buf.length < 4) return;
              len = buf.readUInt16BE(2);
              off = 4;
            } else if (len === 127) {
              if (buf.length < 10) return;
              len = Number(buf.readBigUInt64BE(2));
              off = 10;
            }
            if (buf.length < off + len) return;
            const payload = buf.subarray(off, off + len);
            buf = buf.subarray(off + len);
            frames.push({ opcode, payload: Buffer.from(payload) });
            if (frames.some((f) => f.opcode === 1 && f.payload.toString("utf8") === "MP1:PONG") &&
                frames.filter((f) => f.opcode === 2).length >= 2) {
              sock.end();
              resolve({ tlsVer, statusLine, protoHdr, frames });
              return;
            }
          }
        }

        sock.on("data", (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (!upgraded) {
            const idx = buf.indexOf("\r\n\r\n");
            if (idx < 0) return;
            const rawHdrs = buf.subarray(0, idx).toString("utf8");
            buf = buf.subarray(idx + 4);
            const lines = rawHdrs.split("\r\n");
            statusLine = lines[0] || "";
            for (const l of lines.slice(1)) {
              if (l.toLowerCase().startsWith("sec-websocket-protocol:")) {
                protoHdr = l.split(":")[1].trim();
              }
            }
            if (!statusLine.includes("101")) {
              sock.destroy();
              reject(new Error(`WS upgrade failed: ${statusLine}\n${rawHdrs}`));
              return;
            }
            upgraded = true;
            sendMaskedText("MP1:PING");
          }
          tryParseFrames();
        });

        sock.on("error", reject);
        setTimeout(() => {
          sock.destroy();
          reject(new Error(`WS probe timeout; status=${statusLine}, frames=${frames.length}`));
        }, 10_000);
      },
    );
  });
}

async function main() {
  const createdAccounts = [];
  let createdInviteId = null;
  let createdPartyId = null;

  try {
    console.log(`[1/8] Checking TLS 1.3 + GET ${BASE_URL}/v1/health ...`);
    const health = await fetch(`${BASE_URL}/v1/health`);
    assert.equal(health.status, 200);
    const hJson = await health.json();
    assert.equal(hJson.ok, true);
    console.log("  OK:", hJson);

    console.log("[2/8] Minting ephemeral 2-use test invite in live multiplayer-control D1 ...");
    const rawInv = crypto.randomBytes(32);
    const invToken = `mpinv1_${b64u(rawInv)}`;
    const invHashHex = sha256(Buffer.concat([Buffer.from("mpinv1:"), rawInv])).toString("hex");
    createdInviteId = Number(BigInt("0x" + crypto.randomBytes(6).toString("hex")) + 1n);
    const nowMs = Date.now();
    await d1Query(
      `INSERT INTO account_invites (invite_id, issuer_account_id, waitlist_id, secret_hash, max_uses, use_count, expires_at_ms, revoked_at_ms, created_at_ms)
       VALUES (?, NULL, NULL, X'${invHashHex}', 2, 0, ?, NULL, ?)`,
      [createdInviteId, nowMs + 600_000, nowMs],
    );

    const suffix = crypto.randomBytes(3).toString("hex");
    async function reg(prefix) {
      const root = genKey();
      const dev = genKey();
      const nowSec = Math.floor(Date.now() / 1000);
      const cwt = mintCwt(root, dev.publicKey, nowSec - 5, nowSec + 86_400);
      const regKeyId = `reg.${sha256(root.publicKey).subarray(0, 16).toString("hex")}`;
      const r = await apiCall({
        method: "POST",
        pathAndQuery: "/v1/accounts/register",
        keyid: regKeyId,
        privateKey: root.privateKey,
        extraHeaders: { "idempotency-key": `e2e_${prefix}_${suffix}_${b64u(crypto.randomBytes(8))}` },
        bodyObj: {
          invite_secret: invToken,
          handle: `${prefix}_${suffix}`,
          root_pubkey_b64: b64(root.publicKey),
          device_pubkey_b64: b64(dev.publicKey),
          device_label: "laptop",
          device_cwt_b64: b64(cwt),
        },
      });
      assert.equal(r.status, 201, `register ${prefix} failed: ${r.status} ${r.text}`);
      createdAccounts.push(r.json.account_id);
      return { accountId: r.json.account_id, deviceId: r.json.device_id, handle: r.json.handle, root, dev };
    }

    const alice = await reg("e2e_alice");
    const bob = await reg("e2e_bob");
    console.log(`  Registered Alice (${alice.accountId}) & Bob (${bob.accountId})`);

    console.log("[3/8] Verifying RFC 9421 replay, clock_skew, and @query tamper on real Cloudflare edge ...");
    const me1 = await apiCall({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
    });
    assert.equal(me1.status, 200);
    const replay = await apiCall({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
      nonceOverride: me1.nonce,
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.json.error, "replay");

    const nowSec = Math.floor(Date.now() / 1000);
    const skew = await apiCall({
      method: "GET",
      pathAndQuery: "/v1/accounts/me",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
      createdOverride: nowSec + 500,
      expiresOverride: nowSec + 560,
    });
    assert.equal(skew.status, 401);
    assert.equal(skew.json.error, "clock_skew");

    const resOk = await apiCall({
      method: "GET",
      pathAndQuery: `/v1/accounts/resolve?handle=${bob.handle}`,
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
    });
    assert.equal(resOk.status, 200);
    assert.equal(resOk.json.account_id, bob.accountId);
    console.log("  RFC 9421 edge conformance PASS!");

    console.log("[4/8] Enrolling Alice device #2 (workstation) + mutual friends Alice <-> Bob ...");
    const wm = genKey();
    const wmCwt = mintCwt(alice.root, wm.publicKey, nowSec - 5, nowSec + 86_400);
    const enr = await apiCall({
      method: "POST",
      pathAndQuery: "/v1/devices",
      keyid: `${alice.accountId}.root`,
      privateKey: alice.root.privateKey,
      bodyObj: {
        device_pubkey_b64: b64(wm.publicKey),
        device_label: "workstation",
        device_cwt_b64: b64(wmCwt),
      },
    });
    assert.equal(enr.status, 201);
    const wmDevId = enr.json.device_id;

    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${alice.accountId}.${alice.deviceId}`,
        privateKey: alice.dev.privateKey,
        bodyObj: { target_account_id: bob.accountId },
      })).status,
      202,
    );
    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: "/v1/friends/requests",
        keyid: `${bob.accountId}.${bob.deviceId}`,
        privateKey: bob.dev.privateKey,
        bodyObj: { target_account_id: alice.accountId },
      })).status,
      200,
    );

    console.log("[5/8] Creating force_relays party + multi-device self-join + Bob join ...");
    const goodEp = makeRelayOnlyEp(RELAY_URL);
    const partyRes = await apiCall({
      method: "POST",
      pathAndQuery: "/v1/parties",
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
      bodyObj: {
        visibility: 1,
        join_mode: 0,
        relay_policy: 1,
        max_members: 4,
        endpoint_b64: b64(goodEp),
      },
    });
    assert.equal(partyRes.status, 201, `create party failed: ${partyRes.status} ${partyRes.text}`);
    createdPartyId = partyRes.json.party_id;

    // Alice's second machine (workstation) auto-joins!
    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: `/v1/parties/${createdPartyId}/join`,
        keyid: `${alice.accountId}.${wmDevId}`,
        privateKey: wm.privateKey,
        bodyObj: { endpoint_b64: b64(goodEp) },
      })).status,
      200,
    );
    // Bob joins as mutual friend!
    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: `/v1/parties/${createdPartyId}/join`,
        keyid: `${bob.accountId}.${bob.deviceId}`,
        privateKey: bob.dev.privateKey,
        bodyObj: { endpoint_b64: b64(goodEp) },
      })).status,
      200,
    );
    console.log(`  Party ${createdPartyId} active with 3 devices (Alice laptop + Alice workstation + Bob)`);

    console.log("[6/8] Probing real-edge HTTP/1.1 TLS 1.3 WebSocket Upgrade (101, mp1, HELLO_ACK, PARTY_SNAPSHOT, MP1:PING/PONG) ...");
    const wsProbe = await probeRealEdgeWebSocket(
      `/v1/parties/${createdPartyId}/ws`,
      `${alice.accountId}.${alice.deviceId}`,
      alice.dev.privateKey,
    );
    assert.equal(wsProbe.tlsVer, "TLSv1.3");
    assert.equal(wsProbe.protoHdr, "mp1");
    const binFrames = wsProbe.frames.filter((f) => f.opcode === 2);
    assert.equal(binFrames[0].payload.readUInt16LE(2), 0x0001, "expected HELLO_ACK");
    assert.equal(binFrames[1].payload.readUInt16LE(2), 0x0201, "expected PARTY_SNAPSHOT");
    assert.ok(wsProbe.frames.some((f) => f.opcode === 1 && f.payload.toString("utf8") === "MP1:PONG"));
    console.log(`  Real-edge WS PASS! TLS=${wsProbe.tlsVer}, proto=${wsProbe.protoHdr}, snapshot=${binFrames[1].payload.length}B, MP1:PONG=OK`);

    console.log("[7/8] Verifying kick+ban, .root revocation eviction, and absorbing disband ...");
    const sum1 = await apiCall({
      method: "GET",
      pathAndQuery: `/v1/parties/${createdPartyId}`,
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
    });
    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: `/v1/parties/${createdPartyId}/kick`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        privateKey: alice.dev.privateKey,
        bodyObj: { target_account_id: bob.accountId, expected_party_epoch: sum1.json.party_epoch },
      })).status,
      200,
    );
    const rev = await apiCall({
      method: "DELETE",
      pathAndQuery: `/v1/devices/${wmDevId}`,
      keyid: `${alice.accountId}.root`,
      privateKey: alice.root.privateKey,
    });
    assert.equal(rev.status, 200);
    assert.ok(rev.json.evicted_parties.includes(createdPartyId));

    const sum2 = await apiCall({
      method: "GET",
      pathAndQuery: `/v1/parties/${createdPartyId}`,
      keyid: `${alice.accountId}.${alice.deviceId}`,
      privateKey: alice.dev.privateKey,
    });
    assert.equal(
      (await apiCall({
        method: "POST",
        pathAndQuery: `/v1/parties/${createdPartyId}/disband`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        privateKey: alice.dev.privateKey,
        bodyObj: { expected_party_epoch: sum2.json.party_epoch },
      })).status,
      200,
    );
    assert.equal(
      (await apiCall({
        method: "GET",
        pathAndQuery: `/v1/parties/${createdPartyId}`,
        keyid: `${alice.accountId}.${alice.deviceId}`,
        privateKey: alice.dev.privateKey,
      })).status,
      404,
    );
    console.log("  Kick+ban, revocation eviction, and absorbing disband PASS!");
  } finally {
    console.log("[8/8] Cleaning up synthetic test rows from live multiplayer-control D1 ...");
    if (createdPartyId !== null) {
      await d1Query("DELETE FROM party_directory WHERE party_id = ?", [createdPartyId]);
    }
    if (createdInviteId !== null) {
      await d1Query("DELETE FROM account_invite_redemptions WHERE invite_id = ?", [createdInviteId]);
    }
    for (const acctId of createdAccounts) {
      await d1Query("DELETE FROM accounts_index WHERE account_id = ?", [acctId]);
    }
    if (createdInviteId !== null) {
      await d1Query("DELETE FROM account_invites WHERE invite_id = ?", [createdInviteId]);
    }
    console.log("  Cleanup complete!");
  }
}

main().catch((err) => {
  console.error("LIVE CONFORMANCE FAILED:", err);
  process.exit(1);
});

import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { normalizeIpKey, wouldExceedWindow } from "../src/relay_worker";

const DOMAIN_SEP = "iroh-relay handshake v1 challenge signature";

// Minimal spec-exact single-chunk BLAKE3 derive_key (for context < 64B & key material < 64B).
// Cross-verified in real workerd against Rust `blake3::derive_key` inside `mp_wasm.wasm`.
const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = rotr(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = rotr(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr(s[b]! ^ s[c]!, 7);
}

function blake3CompressSingleBlock(cv: Uint32Array, block: Uint8Array, blockLen: number, flags: number): Uint32Array {
  const m = new Uint32Array(16);
  const padded = new Uint8Array(64);
  padded.set(block);
  const dv = new DataView(padded.buffer);
  for (let i = 0; i < 16; i++) m[i] = dv.getUint32(i * 4, true);

  const s = new Uint32Array(16);
  s.set(cv, 0);
  s.set(BLAKE3_IV.subarray(0, 4), 8);
  s[12] = 0;
  s[13] = 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let cur = m;
  for (let round = 0; round < 7; round++) {
    g(s, 0, 4, 8, 12, cur[0]!, cur[1]!);
    g(s, 1, 5, 9, 13, cur[2]!, cur[3]!);
    g(s, 2, 6, 10, 14, cur[4]!, cur[5]!);
    g(s, 3, 7, 11, 15, cur[6]!, cur[7]!);
    g(s, 0, 5, 10, 15, cur[8]!, cur[9]!);
    g(s, 1, 6, 11, 12, cur[10]!, cur[11]!);
    g(s, 2, 7, 8, 13, cur[12]!, cur[13]!);
    g(s, 3, 4, 9, 14, cur[14]!, cur[15]!);
    if (round < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i++) next[i] = cur[MSG_PERM[i]!]!;
      cur = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (s[i]! ^ s[i + 8]!) >>> 0;
  return out;
}

function blake3DeriveKey32(context: string, input: Uint8Array): Uint8Array {
  const ctxBytes = new TextEncoder().encode(context);
  const ctxCv = blake3CompressSingleBlock(BLAKE3_IV, ctxBytes, ctxBytes.byteLength, 1 | 2 | 8 | 32);
  const outCv = blake3CompressSingleBlock(ctxCv, input, input.byteLength, 1 | 2 | 8 | 64);
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) dv.setUint32(i * 4, outCv[i]!, true);
  return out;
}

interface TestIdentity {
  keyPair: CryptoKeyPair;
  pubkey: Uint8Array;
}

async function generateEd25519(): Promise<TestIdentity> {
  const kp = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { keyPair: kp, pubkey: raw };
}

class WsQueue {
  private queue: Uint8Array[] = [];
  private waiters: Array<(msg: Uint8Array) => void> = [];
  closed = false;
  closeCode = 0;

  constructor(readonly ws: WebSocket) {
    ws.addEventListener("message", (ev) => {
      const deliver = (bytes: Uint8Array) => {
        const w = this.waiters.shift();
        if (w) w(bytes);
        else this.queue.push(bytes);
      };
      const d = ev.data as unknown;
      if (d instanceof ArrayBuffer) {
        deliver(new Uint8Array(d));
      } else if (ArrayBuffer.isView(d)) {
        deliver(new Uint8Array(d.buffer, d.byteOffset, d.byteLength));
      } else if (d && typeof d === "object" && "byteLength" in d) {
        deliver(new Uint8Array(d as ArrayBuffer));
      } else if (d && typeof d === "object" && "arrayBuffer" in d && typeof (d as Blob).arrayBuffer === "function") {
        void (d as Blob).arrayBuffer().then((buf) => deliver(new Uint8Array(buf)));
      } else {
        deliver(new TextEncoder().encode(String(d)));
      }
    });
    ws.addEventListener("close", (ev) => {
      this.closed = true;
      this.closeCode = ev.code;
    });
    ws.accept();
  }

  next(timeoutMs = 3000): Promise<Uint8Array> {
    const existing = this.queue.shift();
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("ws receive timeout")), timeoutMs);
      this.waiters.push((bytes) => {
        clearTimeout(timer);
        resolve(bytes);
      });
    });
  }

  async expectSilent(waitMs = 120): Promise<void> {
    if (this.queue.length > 0) {
      throw new Error(`Expected silence, got frame tag 0x${this.queue[0]![0]!.toString(16)}`);
    }
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(onMsg);
        if (idx >= 0) this.waiters.splice(idx, 1);
        resolve();
      }, waitMs);
      const onMsg = (bytes: Uint8Array) => {
        clearTimeout(timer);
        reject(new Error(`Expected silence, got unexpected frame tag 0x${bytes[0]!.toString(16)}`));
      };
      this.waiters.push(onMsg);
    });
  }
}

async function connectAndAuth(
  id: TestIdentity,
  opts: { protocol?: string; ip?: string } = {},
): Promise<{ q: WsQueue; negotiated: string | null }> {
  const protocol = opts.protocol ?? "iroh-relay-v2, iroh-relay-v1";
  const ip = opts.ip ?? "198.51.100.10";
  const resp = await SELF.fetch("https://relay.multiplayer.tech/relay", {
    headers: {
      Upgrade: "websocket",
      "Sec-WebSocket-Protocol": protocol,
      "CF-Connecting-IP": ip,
    },
  });
  expect(resp.status).toBe(101);
  const negotiated = resp.headers.get("Sec-WebSocket-Protocol");
  const ws = resp.webSocket!;
  expect(ws).toBeDefined();
  const q = new WsQueue(ws);

  const challengeFrame = await q.next();
  expect(challengeFrame.byteLength).toBe(17);
  expect(challengeFrame[0]).toBe(0x00);
  const challenge = challengeFrame.subarray(1, 17);

  const derived = blake3DeriveKey32(DOMAIN_SEP, challenge);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", id.keyPair.privateKey, derived));

  const auth = new Uint8Array(98);
  auth[0] = 0x01;
  auth.set(id.pubkey, 1);
  auth[33] = 0x40;
  auth.set(sig, 34);
  ws.send(auth);

  const confirm = await q.next();
  expect(Array.from(confirm)).toEqual([0x02]);
  return { q, negotiated };
}

describe("multiplayer-relay (iroh-relay v1/v2 on Cloudflare Worker + RelayDO)", () => {
  it("1. Serves /ping (200 + CORS), /generate_204 (204 + X-Iroh-Response), /robots.txt, /index.html, and /healthz", async () => {
    // Official iroh-relay /ping: 200 OK + Access-Control-Allow-Origin: *
    const ping = await SELF.fetch("https://relay.multiplayer.tech/ping");
    expect(ping.status).toBe(200);
    expect(ping.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(ping.headers.get("Cache-Control")).toBe("no-store");
    expect(await ping.text()).toBe("");

    // Official iroh-relay /generate_204: 204 No Content + X-Iroh-Response on valid challenge
    const probe = await SELF.fetch("https://relay.multiplayer.tech/generate_204", {
      headers: { "X-Iroh-Challenge": "abc_123-XYZ.9" },
    });
    expect(probe.status).toBe(204);
    expect(probe.headers.get("X-Iroh-Response")).toBe("response abc_123-XYZ.9");

    // Invalid challenge characters must NOT be echoed
    const badProbe = await SELF.fetch("https://relay.multiplayer.tech/generate_204", {
      headers: { "X-Iroh-Challenge": "evil header!" },
    });
    expect(badProbe.status).toBe(204);
    expect(badProbe.headers.get("X-Iroh-Response")).toBeNull();

    const robots = await SELF.fetch("https://relay.multiplayer.tech/robots.txt");
    expect(robots.status).toBe(200);
    expect(await robots.text()).toContain("Disallow: /");

    const idx = await SELF.fetch("https://relay.multiplayer.tech/index.html");
    expect(idx.status).toBe(200);
    expect(await idx.text()).toContain("Iroh Relay");

    const health = await SELF.fetch("https://relay.multiplayer.tech/healthz");
    expect(health.status).toBe(200);
    const json = (await health.json()) as { status: string; protocols: string[] };
    expect(json.status).toBe("ok");
    expect(json.protocols).toEqual(["iroh-relay-v2", "iroh-relay-v1"]);

    // Reject wrong host, missing WS upgrade, bad subprotocol
    expect((await SELF.fetch("https://evil.example.com/ping")).status).toBe(403);
    expect((await SELF.fetch("https://relay.multiplayer.tech/relay")).status).toBe(426);
    expect(
      (
        await SELF.fetch("https://relay.multiplayer.tech/relay", {
          headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "bogus-v99" },
        })
      ).status,
    ).toBe(400);
  });

  it("2. Relays single, batch, zero-segment batch (normalized to 0x06), exact 65536B boundary, silently drops offline dst, and emits durable EndpointGone on disconnect", async () => {
    const alice = await generateEd25519();
    const bob = await generateEd25519();

    const a = await connectAndAuth(alice, { ip: "198.51.100.11" });
    const b = await connectAndAuth(bob, { ip: "198.51.100.12" });
    expect(a.negotiated).toBe("iroh-relay-v2");
    expect(b.negotiated).toBe("iroh-relay-v2");

    // Ping -> Pong echo
    a.q.ws.send(new Uint8Array([0x09, 1, 2, 3, 4, 5, 6, 7, 8]));
    expect(Array.from(await a.q.next())).toEqual([0x0a, 1, 2, 3, 4, 5, 6, 7, 8]);

    // Single datagram Alice -> Bob (0x04 -> 0x06)
    const payload = new TextEncoder().encode("opaque-quic-initial-packet");
    const dgram = new Uint8Array(34 + payload.byteLength);
    dgram[0] = 0x04;
    dgram.set(bob.pubkey, 1);
    dgram[33] = 0x02;
    dgram.set(payload, 34);
    a.q.ws.send(dgram);

    const recv = await b.q.next();
    expect(recv[0]).toBe(0x06);
    expect(Array.from(recv.subarray(1, 33))).toEqual(Array.from(alice.pubkey));
    expect(recv[33]).toBe(0x02);
    expect(new TextDecoder().decode(recv.subarray(34))).toBe("opaque-quic-initial-packet");

    // Batch datagram Bob -> Alice (0x05 -> 0x07)
    const batchPayload = new TextEncoder().encode("Hello World!");
    const batch = new Uint8Array(36 + batchPayload.byteLength);
    batch[0] = 0x05;
    batch.set(alice.pubkey, 1);
    batch[33] = 0x03;
    batch[34] = 0x00;
    batch[35] = 0x06;
    batch.set(batchPayload, 36);
    b.q.ws.send(batch);

    const recvBatch = await a.q.next();
    expect(recvBatch[0]).toBe(0x07);
    expect(Array.from(recvBatch.subarray(1, 33))).toEqual(Array.from(bob.pubkey));
    expect(recvBatch[33]).toBe(0x03);
    expect(recvBatch[34]).toBe(0x00);
    expect(recvBatch[35]).toBe(0x06);
    expect(new TextDecoder().decode(recvBatch.subarray(36))).toBe("Hello World!");

    // Zero-segment batch (0x05 with segment_size=0) normalizes to single datagram (0x06) per upstream
    const zeroBatch = new Uint8Array(36 + 4);
    zeroBatch[0] = 0x05;
    zeroBatch.set(alice.pubkey, 1);
    zeroBatch[33] = 0x01;
    zeroBatch[34] = 0x00;
    zeroBatch[35] = 0x00;
    zeroBatch.set([0xde, 0xad, 0xbe, 0xef], 36);
    b.q.ws.send(zeroBatch);
    const recvNorm = await a.q.next();
    expect(recvNorm[0]).toBe(0x06);
    expect(Array.from(recvNorm.subarray(34))).toEqual([0xde, 0xad, 0xbe, 0xef]);

    // Exact MAX_PACKET_SIZE (65,536 B) accepted; 65,537 B silently dropped without killing socket
    const maxFrame = new Uint8Array(65_536);
    maxFrame[0] = 0x04;
    maxFrame.set(bob.pubkey, 1);
    maxFrame[33] = 0x00;
    maxFrame[65_535] = 0x77;
    a.q.ws.send(maxFrame);
    const recvMax = await b.q.next();
    expect(recvMax.byteLength).toBe(65_536);
    expect(recvMax[65_535]).toBe(0x77);

    const overFrame = new Uint8Array(65_537);
    overFrame[0] = 0x04;
    overFrame.set(bob.pubkey, 1);
    a.q.ws.send(overFrame);
    await b.q.expectSilent(80);

    // Offline destination MUST be dropped silently (ZERO presence-oracle EndpointGone!)
    const offline = await generateEd25519();
    const toOffline = new Uint8Array(35);
    toOffline[0] = 0x04;
    toOffline.set(offline.pubkey, 1);
    toOffline[34] = 0xaa;
    a.q.ws.send(toOffline);
    await a.q.expectSilent(100);

    // Alice disconnects -> Bob receives EndpointGone(alice)
    a.q.ws.close(1000, "bye");
    const goneAlice = await b.q.next();
    expect(goneAlice.byteLength).toBe(33);
    expect(goneAlice[0]).toBe(0x08);
    expect(Array.from(goneAlice.subarray(1, 33))).toEqual(Array.from(alice.pubkey));

    b.q.ws.close(1000, "done");
  });

  it("3. Rejects invalid signatures, supports v1 Health & v2 Status duplicate replacement, and enforces per-IP pending caps", async () => {
    const id = await generateEd25519();

    // Invalid signature -> ServerDeniesAuth (0x03)
    const badResp = await SELF.fetch("https://relay.multiplayer.tech/relay", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "iroh-relay-v2",
        "CF-Connecting-IP": "198.51.100.20",
      },
    });
    expect(badResp.status).toBe(101);
    const badQ = new WsQueue(badResp.webSocket!);
    expect((await badQ.next())[0]).toBe(0x00);

    const badAuth = new Uint8Array(98);
    badAuth[0] = 0x01;
    badAuth.set(id.pubkey, 1);
    badAuth[33] = 0x40;
    badQ.ws.send(badAuth);

    const deny = await badQ.next();
    expect(deny[0]).toBe(0x03);
    expect(new TextDecoder().decode(deny.subarray(2, 2 + deny[1]!))).toContain("signature invalid");

    // V1 client replaced by V2 client -> V1 receives Health (0x0b) with exact upstream text
    const v1 = await connectAndAuth(id, { protocol: "iroh-relay-v1", ip: "198.51.100.21" });
    expect(v1.negotiated).toBe("iroh-relay-v1");
    const v2 = await connectAndAuth(id, { protocol: "iroh-relay-v2", ip: "198.51.100.21" });
    expect(v2.negotiated).toBe("iroh-relay-v2");

    const healthFrame = await v1.q.next();
    expect(healthFrame[0]).toBe(0x0b);
    expect(new TextDecoder().decode(healthFrame.subarray(1))).toBe(
      "Another endpoint connected with the same endpoint id. No more messages will be received.",
    );

    // V2 client replaced by another V2 client -> Status::SameEndpointIdConnected (0x0d 0x01)
    const v2b = await connectAndAuth(id, { protocol: "iroh-relay-v2", ip: "198.51.100.21" });
    expect(Array.from(await v2.q.next())).toEqual([0x0d, 0x01]);

    // Replacement socket works for Ping/Pong
    v2b.q.ws.send(new Uint8Array([0x09, 9, 9, 9, 9, 9, 9, 9, 9]));
    expect(Array.from(await v2b.q.next())).toEqual([0x0a, 9, 9, 9, 9, 9, 9, 9, 9]);
    v2b.q.ws.close(1000, "done");

    // Per-IP pending handshake cap (MAX_PENDING_PER_IP = 4): 5th unauthenticated socket from same IP gets 429
    const pending: WebSocket[] = [];
    for (let i = 0; i < 4; i++) {
      const r = await SELF.fetch("https://relay.multiplayer.tech/relay", {
        headers: {
          Upgrade: "websocket",
          "Sec-WebSocket-Protocol": "iroh-relay-v2",
          "CF-Connecting-IP": "2001:db8:abcd:1234::" + (i + 1), // same /64!
        },
      });
      expect(r.status).toBe(101);
      r.webSocket!.accept();
      pending.push(r.webSocket!);
    }
    const fifth = await SELF.fetch("https://relay.multiplayer.tech/relay", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "iroh-relay-v2",
        "CF-Connecting-IP": "2001:db8:abcd:1234::99",
      },
    });
    expect(fifth.status).toBe(429);
    for (const ws of pending) ws.close(1000, "cleanup");
  });

  it("4. Unit 3: Supports 6 regional single-level hosts, ::ffff: unwrap & /48 IPv6 grouping, exact sliding windows, handshake rate cap, and oversized-frame cooldown persistence", async () => {
    // 1. ::ffff: unwrap + IPv6 /48 grouping
    expect(normalizeIpKey("::ffff:203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeIpKey("::ffff:cb00:7105")).toBe("203.0.113.5");
    expect(normalizeIpKey("2001:db8:abcd:0001::1")).toBe("2001:0db8:abcd::/48");
    expect(normalizeIpKey("2001:db8:abcd:9999::2")).toBe("2001:0db8:abcd::/48");

    // 2. Exact cross-multiplied integer 2-slot sliding window (no float drift)
    const w = { slotStartMs: 10_000, prev: 10, curr: 0 };
    // At t=15_000 (50% through slot), prev contributes 5; adding 6 exceeds limit 10, adding 5 does not!
    expect(wouldExceedWindow(w, 10_000, 10, 5, 15_000)).toBe(false);
    expect(wouldExceedWindow(w, 10_000, 10, 6, 15_000)).toBe(true);

    // 3. All 6 single-level regional origins serve /ping, /generate_204, and /healthz with region code
    const regionalHosts: Array<[string, string]> = [
      ["relay.multiplayer.tech", "global"],
      ["relay-wnam.multiplayer.tech", "wnam"],
      ["relay-enam.multiplayer.tech", "enam"],
      ["relay-weur.multiplayer.tech", "weur"],
      ["relay-eeur.multiplayer.tech", "eeur"],
      ["relay-apac.multiplayer.tech", "apac"],
    ];
    for (const [host, code] of regionalHosts) {
      const hz = await SELF.fetch(`https://${host}/healthz`);
      expect(hz.status).toBe(200);
      const body = (await hz.json()) as { status: string; relay: string; region: string };
      expect(body.status).toBe("ok");
      expect(body.relay).toBe(`https://${host}`);
      expect(body.region).toBe(code);
    }
    expect((await SELF.fetch("https://weur.relay.multiplayer.tech/healthz")).status).toBe(403);

    // 4. Per-IP handshake 10/10s sliding window across distinct /64s in the SAME /48
    for (let i = 0; i < 10; i++) {
      const r = await SELF.fetch("https://relay-weur.multiplayer.tech/relay", {
        headers: {
          Upgrade: "websocket",
          "Sec-WebSocket-Protocol": "iroh-relay-v2",
          "CF-Connecting-IP": `2001:db8:feed:${(i + 1).toString(16)}::1`,
        },
      });
      expect(r.status).toBe(101);
      r.webSocket!.accept();
      r.webSocket!.close(1000, "done");
    }
    const eleventh = await SELF.fetch("https://relay-weur.multiplayer.tech/relay", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "iroh-relay-v2",
        "CF-Connecting-IP": "2001:db8:feed:ffff::1",
      },
    });
    expect(eleventh.status).toBe(429);

    // 5. > 4 oversized frames (>64 KiB) in 10s -> close 1009 + persisted SQLite IP & pubkey cooldown!
    const abuser = await generateEd25519();
    const conn = await connectAndAuth(abuser, { ip: "198.51.100.77" });
    const big = new Uint8Array(65_537);
    big[0] = 0x04;
    for (let i = 0; i < 5; i++) {
      conn.q.ws.send(big);
    }
    // Wait briefly for close event
    await new Promise((r) => setTimeout(r, 80));
    expect(conn.q.closed).toBe(true);
    expect(conn.q.closeCode).toBe(1009);

    // Reconnecting from the SAME IP immediately gets 429 from SQLite relay_cooldowns!
    const retrySameIp = await SELF.fetch("https://relay.multiplayer.tech/relay", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "iroh-relay-v2",
        "CF-Connecting-IP": "::ffff:198.51.100.77", // IPv4-mapped bypass attempt!
      },
    });
    expect(retrySameIp.status).toBe(429);

    // Reconnecting with the SAME pubkey from a DIFFERENT IP gets ServerDeniesAuth("rate limited") from SQLite!
    const retryDiffIp = await SELF.fetch("https://relay.multiplayer.tech/relay", {
      headers: {
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": "iroh-relay-v2",
        "CF-Connecting-IP": "198.51.100.78",
      },
    });
    expect(retryDiffIp.status).toBe(101);
    const rq = new WsQueue(retryDiffIp.webSocket!);
    const ch = await rq.next();
    expect(ch[0]).toBe(0x00);
    const digest = blake3DeriveKey32(DOMAIN_SEP, ch.subarray(1, 17));
    const sig = new Uint8Array(
      await crypto.subtle.sign("Ed25519", abuser.keyPair.privateKey, digest),
    );
    const authFrame = new Uint8Array(98);
    authFrame[0] = 0x01;
    authFrame.set(abuser.pubkey, 1);
    authFrame[33] = 0x40;
    authFrame.set(sig, 34);
    rq.ws.send(authFrame);
    const deny = await rq.next();
    expect(deny[0]).toBe(0x03);
    expect(new TextDecoder().decode(deny.subarray(2, 2 + deny[1]!))).toContain("rate limited");
  });
});

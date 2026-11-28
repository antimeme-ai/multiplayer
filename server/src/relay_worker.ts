/**
 * Isolated Cloudflare Worker + Hibernatable Durable Object implementing the
 * official n0 `iroh-relay` v1.5.0 WebSocket relay protocol (`iroh-relay-v2` &
 * `iroh-relay-v1`) across 6 single-level regional origins:
 *   - `https://relay.multiplayer.tech` (global default -> `global-v1`)
 *   - `https://relay-{wnam,enam,weur,eeur,apac}.multiplayer.tech` (regional `locationHint`)
 *
 * Security & Architectural Boundaries:
 * - ZERO D1 bindings, ZERO AccountDO/PartyDO bindings, ZERO secrets.
 * - Blind ciphertext forwarder: forwards opaque QUIC packets (TLS 1.3 Mutual
 *   Ed25519 RPK end-to-end encrypted between clients). Never inspects or
 *   decrypts packet payloads.
 * - Strict Ed25519 + BLAKE3 challenge-response authentication verified inside
 *   `mp_wasm.wasm` (`verify_iroh_relay_challenge`: `blake3::derive_key` +
 *   `ed25519-dalek::verify_strict`, rejecting small-order/mixed-order keys
 *   and non-canonical R/S).
 * - Multi-window integer cross-multiplied abuse & billing quotas (per-IP
 *   handshake, per-endpoint 10s/5m/1h, per-IP aggregate, global DO + O(1)
 *   fair-share shedding) + SQLite-persisted cooldowns (integer PK, Tenet #6).
 */

import { DurableObject } from "cloudflare:workers";
import { classifyRouteFamily, emitTelemetry } from "./telemetry";
import { wasmVerifyIrohRelayAuth } from "./wasm_bridge";

export interface RelayEnv {
  RELAY_DO: DurableObjectNamespace<RelayDO>;
  TELEMETRY?: AnalyticsEngineDataset;
  ALLOWED_RELAY_HOST?: string;
  /** Optional failover region override ("wnam"|"enam"|"weur"|"eeur"|"apac") for default relay.multiplayer.tech. */
  GLOBAL_RELAY_LOCATION_HINT?: string;
}

export interface RelayRegionConfig {
  code: string;
  doName: string;
  locationHint?: DurableObjectLocationHint;
  label: string;
}

export const RELAY_REGIONS: Record<string, RelayRegionConfig> = {
  "relay.multiplayer.tech": {
    code: "global",
    doName: "global-v1",
    label: "Global (default)",
  },
  "relay-wnam.multiplayer.tech": {
    code: "wnam",
    doName: "region-wnam-v1",
    locationHint: "wnam",
    label: "North America West",
  },
  "relay-enam.multiplayer.tech": {
    code: "enam",
    doName: "region-enam-v1",
    locationHint: "enam",
    label: "North America East",
  },
  "relay-weur.multiplayer.tech": {
    code: "weur",
    doName: "region-weur-v1",
    locationHint: "weur",
    label: "Western Europe",
  },
  "relay-eeur.multiplayer.tech": {
    code: "eeur",
    doName: "region-eeur-v1",
    locationHint: "eeur",
    label: "Eastern Europe",
  },
  "relay-apac.multiplayer.tech": {
    code: "apac",
    doName: "region-apac-v1",
    locationHint: "apac",
    label: "Asia-Pacific",
  },
};

// --- Wire Protocol Constants (iroh-relay v1.5.0: protos/{common,handshake,relay}.rs) ---
const FRAME_SERVER_CHALLENGE = 0x00;
const FRAME_CLIENT_AUTH = 0x01;
const FRAME_SERVER_CONFIRMS_AUTH = 0x02;
const FRAME_SERVER_DENIES_AUTH = 0x03;
const FRAME_CLIENT_TO_RELAY_DATAGRAM = 0x04;
const FRAME_CLIENT_TO_RELAY_DATAGRAM_BATCH = 0x05;
const FRAME_RELAY_TO_CLIENT_DATAGRAM = 0x06;
const FRAME_RELAY_TO_CLIENT_DATAGRAM_BATCH = 0x07;
const FRAME_ENDPOINT_GONE = 0x08;
const FRAME_PING = 0x09;
const FRAME_PONG = 0x0a;
const FRAME_HEALTH_V1 = 0x0b;
const FRAME_STATUS_V2 = 0x0d;

const STATUS_SAME_ENDPOINT_CONNECTED = 0x01;
const STATUS_RATE_LIMITED = 0x02;

const V1_SAME_ENDPOINT_TEXT =
  "Another endpoint connected with the same endpoint id. No more messages will be received.";

const PROTO_V2 = "iroh-relay-v2";
const PROTO_V1 = "iroh-relay-v1";
const NO_CONTENT_CHALLENGE_RE = /^[A-Za-z0-9._-]{1,63}$/;
const INTERNAL_IP_HEADER = "X-Relay-Client-Ip";

// --- Hard Resource, Abuse & Billing Caps ---
const MAX_PACKET_SIZE = 65_536; // iroh-relay MAX_PACKET_SIZE (64 KiB including frame type)
const MAX_HARD_CLOSE_FRAME_BYTES = 256 * 1024;
const MAX_UNAUTH_FRAME_BYTES = 256;
const CLIENT_AUTH_PAYLOAD_BYTES = 97; // [pk:32][0x40][sig:64] after QUIC varint tag
const MAX_CONCURRENT_SOCKETS = 2048;
const MAX_PENDING_HANDSHAKES = 64;
const MAX_PENDING_PER_IP = 4;
const MAX_READY_PER_IP = 16;
const MAX_SENT_PEERS = 256;
const MAX_DST_BUFFERED_BYTES = 256 * 1024;
const MAX_UNACKED_DST_BYTES = 2 * 1024 * 1024;
const SLOW_CONSUMER_IDLE_PROBE_MS = 15_000;

const HANDSHAKE_TIMEOUT_MS = 5_000;
const KEEPALIVE_IDLE_MS = 60_000;
const SERVER_PING_TIMEOUT_MS = 10_000;
const ATTACHMENT_TOUCH_INTERVAL_MS = 15_000;
const WINDOW_PRUNE_IDLE_MS = 5 * 60_000;

// Sliding-window durations
const WIN_10S_MS = 10_000;
const WIN_1M_MS = 60_000;
const WIN_5M_MS = 5 * 60_000;
const WIN_1H_MS = 60 * 60_000;

// Per-IP handshake rate windows
const IP_HS_10S_CAP = 10;
const IP_HS_1M_CAP = 30;

// Per-endpoint sliding windows (bytes + packets)
const EP_BYTES_10S_CAP = 4 * 1024 * 1024; // 4 MiB / 10s
const EP_PKTS_10S_CAP = 4096;
const EP_BYTES_5M_CAP = 32 * 1024 * 1024; // 32 MiB / 5m
const EP_PKTS_5M_CAP = 60_000;
const EP_BYTES_1H_CAP = 128 * 1024 * 1024; // 128 MiB / 1h

// Per-IP aggregate sliding windows
const IP_PKTS_10S_CAP = 16_384;
const IP_BYTES_5M_CAP = 64 * 1024 * 1024; // 64 MiB / 5m
const IP_PKTS_5M_CAP = 120_000;

// Per-DO global 10s ceiling + fair-share shedding threshold (80%)
const GLOBAL_BYTES_10S_CAP = 40 * 1024 * 1024; // 40 MiB / 10s
const GLOBAL_PKTS_10S_CAP = 40_000;
const GLOBAL_FAIR_SHARE_TRIGGER_BYTES = Math.floor(GLOBAL_BYTES_10S_CAP * 0.8);

// Oversized & flood-ignore hard disconnect + persisted SQLite cooldowns
const MAX_OVERSIZED_STRIKES_10S = 4;
const MAX_DROPPED_FRAMES_10S = 256;
const COOLDOWN_KIND_PUBKEY = 0;
const COOLDOWN_KIND_IP = 1;
const PUBKEY_COOLDOWN_MS = 15_000;
const IP_COOLDOWN_MS = 30_000;

// Dedicated small control-frame bucket (client Ping + unsolicited Pong)
const CTRL_PKT_BURST = 8;
const CTRL_PKT_REFILL_PER_SEC = 4;

// Per-destination backpressure bucket (prevents N-to-1 victim flood / DO OOM)
const DST_PKT_BURST = 1024;
const DST_PKT_REFILL_PER_SEC = 512;
const DST_BYTE_BURST = 2 * 1024 * 1024; // 2 MiB
const DST_BYTE_REFILL_PER_SEC = 1024 * 1024; // 1 MiB/s

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
};

const ROBOTS_TXT = "User-agent: *\nDisallow: /\n";
const INDEX_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>multiplayer.tech Iroh Relay</title></head>
<body><h1>Iroh Relay</h1><p>Blind <a href="https://iroh.computer/">iroh</a> relay operated by <a href="https://multiplayer.tech/">multiplayer.tech</a>. WebSocket endpoint: <code>/relay</code>.</p></body></html>
`;

const enc = new TextEncoder();
const HEX_TABLE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

interface SocketAttachment {
  phase: "challenge" | "ready";
  version: 1 | 2;
  ipKey: string;
  challengeHex: string;
  pubkeyHex: string | null;
  connectedAtMs: number;
  lastSeenMs: number;
  pendingPingHex: string | null;
  pingSentAtMs: number;
  replaced: boolean;
  rateLimitedNotified: boolean;
}

interface DualBucket {
  pktTokens: number;
  byteTokens: number;
  lastRefillMs: number;
}

interface SimpleBucket {
  tokens: number;
  lastRefillMs: number;
}

/** Exact integer 2-slot sliding window (zero floating-point drift). */
export interface TwoSlotWindow {
  slotStartMs: number;
  prev: number;
  curr: number;
}

interface EndpointWindows {
  bytes10s: TwoSlotWindow;
  pkts10s: TwoSlotWindow;
  bytes5m: TwoSlotWindow;
  pkts5m: TwoSlotWindow;
  bytes1h: TwoSlotWindow;
  oversized10s: TwoSlotWindow;
  dropped10s: TwoSlotWindow;
  lastTouchedMs: number;
}

interface IpWindows {
  hs10s: TwoSlotWindow;
  hs1m: TwoSlotWindow;
  bytes10s: TwoSlotWindow;
  pkts10s: TwoSlotWindow;
  bytes5m: TwoSlotWindow;
  pkts5m: TwoSlotWindow;
  lastTouchedMs: number;
}

function makeWindow(now: number, windowMs: number): TwoSlotWindow {
  return { slotStartMs: Math.floor(now / windowMs) * windowMs, prev: 0, curr: 0 };
}

function advanceWindow(w: TwoSlotWindow, windowMs: number, now: number): void {
  const slot = Math.floor(now / windowMs) * windowMs;
  if (slot <= w.slotStartMs) return;
  if (slot === w.slotStartMs + windowMs) {
    w.prev = w.curr;
    w.curr = 0;
  } else {
    w.prev = 0;
    w.curr = 0;
  }
  w.slotStartMs = slot;
}

/**
 * Exact integer cross-multiplied sliding-window estimate:
 *   prev * (W - elapsed) + (curr + cost) * W > limit * W
 */
export function wouldExceedWindow(
  w: TwoSlotWindow,
  windowMs: number,
  limit: number,
  cost: number,
  now: number,
): boolean {
  advanceWindow(w, windowMs, now);
  const elapsed = Math.min(windowMs, Math.max(0, now - w.slotStartMs));
  const lhs =
    BigInt(w.prev) * BigInt(windowMs - elapsed) + BigInt(w.curr + cost) * BigInt(windowMs);
  const rhs = BigInt(limit) * BigInt(windowMs);
  return lhs > rhs;
}

/** Exact integer weighted count scaled by W: `prev * (W - elapsed) + curr * W`. */
function windowScaledTotal(w: TwoSlotWindow, windowMs: number, now: number): bigint {
  advanceWindow(w, windowMs, now);
  const elapsed = Math.min(windowMs, Math.max(0, now - w.slotStartMs));
  return BigInt(w.prev) * BigInt(windowMs - elapsed) + BigInt(w.curr) * BigInt(windowMs);
}

function addWindowCost(w: TwoSlotWindow, windowMs: number, cost: number, now: number): void {
  advanceWindow(w, windowMs, now);
  w.curr += cost;
}

function windowBelowHalf(w: TwoSlotWindow, windowMs: number, limit: number, now: number): boolean {
  return windowScaledTotal(w, windowMs, now) * 2n < BigInt(limit) * BigInt(windowMs);
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += HEX_TABLE[bytes[i]!]!;
  }
  return out;
}

function fromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function hashCooldownKey16(kind: number, rawKey: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(`mp-relay-cd-v1:${kind}:${rawKey}`));
  return new Uint8Array(digest, 0, 16);
}

/**
 * Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d` and `::ffff:AABB:CCDD`) to canonical IPv4
 * and aggregates native IPv6 addresses to `/48` (3 groups) to prevent /64 rotation bypasses.
 */
export function normalizeIpKey(rawIp: string | null): string {
  const ip = (rawIp ?? "").trim().toLowerCase();
  if (!ip || ip === "unknown") return "unknown";

  if (ip.startsWith("::ffff:")) {
    const tail = ip.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(tail)) {
      return tail;
    }
    const m = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (m) {
      const hi = Number.parseInt(m[1]!, 16);
      const lo = Number.parseInt(m[2]!, 16);
      return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
    }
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
  // Check full expanded ::ffff:0:0/96 form (0000:0000:0000:0000:0000:ffff:xxxx:xxxx)
  if (
    groups.length === 8 &&
    groups.slice(0, 5).every((g) => Number.parseInt(g || "0", 16) === 0) &&
    Number.parseInt(groups[5] || "0", 16) === 0xffff
  ) {
    const hi = Number.parseInt(groups[6] || "0", 16);
    const lo = Number.parseInt(groups[7] || "0", 16);
    if (Number.isFinite(hi) && Number.isFinite(lo)) {
      return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return (
    groups
      .slice(0, 3)
      .map((g) => g.padStart(4, "0"))
      .join(":") + "::/48"
  );
}

/** Decodes an RFC 9000 QUIC variable-length integer (up to 4-byte range for frame tags). */
function decodeQuicVarInt(buf: Uint8Array): { value: number; width: number } | null {
  if (buf.byteLength < 1) return null;
  const first = buf[0]!;
  const prefix = first >> 6;
  const width = 1 << prefix;
  if (buf.byteLength < width) return null;
  if (width === 1) return { value: first & 0x3f, width: 1 };
  if (width === 2) return { value: ((first & 0x3f) << 8) | buf[1]!, width: 2 };
  if (width === 4) {
    const v =
      (((first & 0x3f) * 0x1000000) +
        ((buf[1]! << 16) | (buf[2]! << 8) | buf[3]!)) >>>
      0;
    return { value: v, width: 4 };
  }
  return null;
}

function encodeLeb128(n: number): Uint8Array {
  const bytes: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return new Uint8Array(bytes);
}

function negotiateRelayProtocol(headerVal: string | null): { proto: string; version: 1 | 2 } | null {
  if (!headerVal) return null;
  let hasV1 = false;
  let hasV2 = false;
  for (const raw of headerVal.split(",")) {
    const token = raw.trim();
    if (token === PROTO_V2) hasV2 = true;
    else if (token === PROTO_V1) hasV1 = true;
  }
  if (hasV2) return { proto: PROTO_V2, version: 2 };
  if (hasV1) return { proto: PROTO_V1, version: 1 };
  return null;
}

function encodeDeniesAuth(reason: string): Uint8Array {
  const utf8 = enc.encode(reason);
  const lenVar = encodeLeb128(utf8.byteLength);
  const out = new Uint8Array(1 + lenVar.byteLength + utf8.byteLength);
  out[0] = FRAME_SERVER_DENIES_AUTH;
  out.set(lenVar, 1);
  out.set(utf8, 1 + lenVar.byteLength);
  return out;
}

function encodeEndpointGone(pubkeyBytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(33);
  out[0] = FRAME_ENDPOINT_GONE;
  out.set(pubkeyBytes.subarray(0, 32), 1);
  return out;
}

function encodeStatusOrHealth(version: 1 | 2, code: number, v1Text: string): Uint8Array {
  if (version === 2) {
    return new Uint8Array([FRAME_STATUS_V2, code & 0xff]);
  }
  const msg = enc.encode(v1Text);
  const out = new Uint8Array(1 + msg.byteLength);
  out[0] = FRAME_HEALTH_V1;
  out.set(msg, 1);
  return out;
}

function serveNoContent(request: Request): Response {
  const headers = new Headers(SECURITY_HEADERS);
  const challenge = request.headers.get("X-Iroh-Challenge");
  if (challenge && NO_CONTENT_CHALLENGE_RE.test(challenge)) {
    headers.set("X-Iroh-Response", `response ${challenge}`);
  }
  return new Response(null, { status: 204, headers });
}

function getBufferedAmount(ws: WebSocket): number {
  const maybe = (ws as unknown as { bufferedAmount?: unknown }).bufferedAmount;
  return typeof maybe === "number" && Number.isFinite(maybe) ? maybe : 0;
}

export class RelayDO extends DurableObject<RelayEnv> {
  private schemaReady = false;
  private indexReady = false;
  private byPubkey = new Map<string, WebSocket>();
  private pubkeyBytesCache = new Map<string, Uint8Array>();
  private sentPeers = new Map<string, Set<string>>();
  private epWindows = new Map<string, EndpointWindows>();
  private ipWindows = new Map<string, IpWindows>();
  private activeIpSocketCount = new Map<string, number>();
  private globalBytes10s: TwoSlotWindow = makeWindow(0, WIN_10S_MS);
  private globalPkts10s: TwoSlotWindow = makeWindow(0, WIN_10S_MS);
  private dstBuckets = new Map<string, DualBucket>();
  private ctrlBuckets = new Map<string, SimpleBucket>();
  private unackedDstBytes = new Map<string, number>();
  private lastSeenMem = new Map<string, number>();
  private scheduledAlarmMs: number | null = null;

  private ensureSchema(): void {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS sent_peers (
        src_hex TEXT NOT NULL,
        dst_hex TEXT NOT NULL,
        updated_ms INTEGER NOT NULL,
        PRIMARY KEY (src_hex, dst_hex)
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS idx_sent_peers_dst ON sent_peers(dst_hex);
      CREATE TABLE IF NOT EXISTS relay_cooldowns (
        cooldown_id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind        INTEGER NOT NULL CHECK (kind IN (0, 1)),
        key_hash    BLOB NOT NULL CHECK (length(key_hash) = 16),
        until_ms    INTEGER NOT NULL,
        UNIQUE(kind, key_hash)
      );
      CREATE INDEX IF NOT EXISTS idx_relay_cooldowns_until ON relay_cooldowns(until_ms);
    `);
    this.schemaReady = true;
  }

  private ensureIndex(): void {
    this.ensureSchema();
    if (this.indexReady) return;
    this.byPubkey.clear();
    this.pubkeyBytesCache.clear();
    this.activeIpSocketCount.clear();

    const byPkMeta = new Map<string, { ws: WebSocket; connectedAtMs: number; ipKey: string }>();
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.readAttachment(ws);
      if (!att || att.replaced || att.phase !== "ready" || !att.pubkeyHex) continue;
      if (ws.readyState !== 1) continue;
      const pkBytes = fromHex(att.pubkeyHex);
      if (!pkBytes || pkBytes.byteLength !== 32) continue;

      const prev = byPkMeta.get(att.pubkeyHex);
      if (prev) {
        if (att.connectedAtMs >= prev.connectedAtMs) {
          this.retireSocket(prev.ws, 1000, "superseded");
          byPkMeta.set(att.pubkeyHex, { ws, connectedAtMs: att.connectedAtMs, ipKey: att.ipKey });
          this.byPubkey.set(att.pubkeyHex, ws);
          this.pubkeyBytesCache.set(att.pubkeyHex, pkBytes);
          this.lastSeenMem.set(att.pubkeyHex, att.lastSeenMs);
        } else {
          this.retireSocket(ws, 1000, "superseded");
        }
      } else {
        byPkMeta.set(att.pubkeyHex, { ws, connectedAtMs: att.connectedAtMs, ipKey: att.ipKey });
        this.byPubkey.set(att.pubkeyHex, ws);
        this.pubkeyBytesCache.set(att.pubkeyHex, pkBytes);
        if (!this.lastSeenMem.has(att.pubkeyHex)) {
          this.lastSeenMem.set(att.pubkeyHex, att.lastSeenMs);
        }
      }
    }
    for (const meta of byPkMeta.values()) {
      this.activeIpSocketCount.set(meta.ipKey, (this.activeIpSocketCount.get(meta.ipKey) ?? 0) + 1);
    }
    this.indexReady = true;
  }

  private getOrCreateEpWindows(pkHex: string, now: number): EndpointWindows {
    let w = this.epWindows.get(pkHex);
    if (!w) {
      w = {
        bytes10s: makeWindow(now, WIN_10S_MS),
        pkts10s: makeWindow(now, WIN_10S_MS),
        bytes5m: makeWindow(now, WIN_5M_MS),
        pkts5m: makeWindow(now, WIN_5M_MS),
        bytes1h: makeWindow(now, WIN_1H_MS),
        oversized10s: makeWindow(now, WIN_10S_MS),
        dropped10s: makeWindow(now, WIN_10S_MS),
        lastTouchedMs: now,
      };
      this.epWindows.set(pkHex, w);
    } else {
      w.lastTouchedMs = now;
    }
    return w;
  }

  private getOrCreateIpWindows(ipKey: string, now: number): IpWindows {
    let w = this.ipWindows.get(ipKey);
    if (!w) {
      w = {
        hs10s: makeWindow(now, WIN_10S_MS),
        hs1m: makeWindow(now, WIN_1M_MS),
        bytes10s: makeWindow(now, WIN_10S_MS),
        pkts10s: makeWindow(now, WIN_10S_MS),
        bytes5m: makeWindow(now, WIN_5M_MS),
        pkts5m: makeWindow(now, WIN_5M_MS),
        lastTouchedMs: now,
      };
      this.ipWindows.set(ipKey, w);
    } else {
      w.lastTouchedMs = now;
    }
    return w;
  }

  private async getActiveCooldownRemainingMs(
    kind: number,
    rawKey: string,
    now: number,
  ): Promise<number> {
    const keyHash = await hashCooldownKey16(kind, rawKey);
    const rows = this.ctx.storage.sql
      .exec<{ until_ms: number }>(
        "SELECT until_ms FROM relay_cooldowns WHERE kind = ? AND key_hash = ?",
        kind,
        keyHash,
      )
      .toArray();
    if (rows.length === 0) return 0;
    const rem = Number(rows[0]!.until_ms) - now;
    return rem > 0 ? rem : 0;
  }

  private async setCooldown(
    kind: number,
    rawKey: string,
    durationMs: number,
    now: number,
  ): Promise<void> {
    const keyHash = await hashCooldownKey16(kind, rawKey);
    const untilMs = now + durationMs;
    this.ctx.storage.sql.exec(
      `INSERT INTO relay_cooldowns (kind, key_hash, until_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(kind, key_hash) DO UPDATE SET until_ms = MAX(relay_cooldowns.until_ms, excluded.until_ms)`,
      kind,
      keyHash,
      untilMs,
    );
  }

  private async punishAbuser(
    ws: WebSocket,
    pubkeyHex: string,
    ipKey: string,
    closeCode: number,
    reason: string,
    now: number,
  ): Promise<void> {
    // M3: Close & clean up socket synchronously BEFORE awaiting cooldown hashes so pipelined frames cannot continue!
    this.cleanupSocket(ws);
    this.safeClose(ws, closeCode, reason);
    await Promise.all([
      this.setCooldown(COOLDOWN_KIND_PUBKEY, pubkeyHex, PUBKEY_COOLDOWN_MS, now),
      this.setCooldown(COOLDOWN_KIND_IP, ipKey, IP_COOLDOWN_MS, now),
    ]);
  }

  private readAttachment(ws: WebSocket): SocketAttachment | null {
    try {
      const raw = ws.deserializeAttachment() as SocketAttachment | null | undefined;
      if (!raw || typeof raw !== "object") return null;
      return raw;
    } catch {
      return null;
    }
  }

  private writeAttachment(ws: WebSocket, att: SocketAttachment): void {
    try {
      ws.serializeAttachment(att);
    } catch {
      // Socket already closing/closed
    }
  }

  private retireSocket(ws: WebSocket, code: number, reason: string): void {
    const att = this.readAttachment(ws);
    if (att && !att.replaced) {
      att.replaced = true;
      this.writeAttachment(ws, att);
    }
    this.safeClose(ws, code, reason);
  }

  private async ensureAlarmAt(targetMs: number): Promise<void> {
    if (this.scheduledAlarmMs !== null && this.scheduledAlarmMs <= targetMs) {
      return;
    }
    const current = await this.ctx.storage.getAlarm();
    if (current !== null && current <= targetMs) {
      this.scheduledAlarmMs = current;
      return;
    }
    await this.ctx.storage.setAlarm(targetMs);
    this.scheduledAlarmMs = targetMs;
  }

  private safeSend(ws: WebSocket, frame: Uint8Array): boolean {
    if (ws.readyState !== 1) return false;
    try {
      ws.send(frame);
      return true;
    } catch {
      return false;
    }
  }

  private safeClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed
    }
  }

  private consumeDualBucket(
    map: Map<string, DualBucket>,
    key: string,
    pkts: number,
    bytes: number,
    pktBurst: number,
    pktRefill: number,
    byteBurst: number,
    byteRefill: number,
    now: number,
  ): boolean {
    let b = map.get(key);
    if (!b) {
      b = { pktTokens: pktBurst, byteTokens: byteBurst, lastRefillMs: now };
      map.set(key, b);
    }
    const elapsedSec = Math.max(0, (now - b.lastRefillMs) / 1000);
    if (elapsedSec > 0) {
      b.pktTokens = Math.min(pktBurst, b.pktTokens + elapsedSec * pktRefill);
      b.byteTokens = Math.min(byteBurst, b.byteTokens + elapsedSec * byteRefill);
      b.lastRefillMs = now;
    }
    if (b.pktTokens < pkts || b.byteTokens < bytes) {
      return false;
    }
    b.pktTokens -= pkts;
    b.byteTokens -= bytes;
    return true;
  }

  private consumeCtrlBucket(key: string, now: number): boolean {
    let b = this.ctrlBuckets.get(key);
    if (!b) {
      b = { tokens: CTRL_PKT_BURST, lastRefillMs: now };
      this.ctrlBuckets.set(key, b);
    }
    const elapsedSec = Math.max(0, (now - b.lastRefillMs) / 1000);
    if (elapsedSec > 0) {
      b.tokens = Math.min(CTRL_PKT_BURST, b.tokens + elapsedSec * CTRL_PKT_REFILL_PER_SEC);
      b.lastRefillMs = now;
    }
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  private recordSentPeer(srcHex: string, dstHex: string, now: number): void {
    let set = this.sentPeers.get(srcHex);
    if (!set) {
      set = new Set<string>();
      this.sentPeers.set(srcHex, set);
    }
    if (set.has(dstHex)) {
      set.delete(dstHex);
      set.add(dstHex);
      return;
    }
    if (set.size >= MAX_SENT_PEERS) {
      const oldest = set.values().next().value;
      if (oldest !== undefined) {
        set.delete(oldest);
        this.ctx.storage.sql.exec(
          "DELETE FROM sent_peers WHERE src_hex = ? AND dst_hex = ?",
          srcHex,
          oldest,
        );
      }
    }
    set.add(dstHex);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO sent_peers (src_hex, dst_hex, updated_ms) VALUES (?, ?, ?)",
      srcHex,
      dstHex,
      now,
    );
  }

  private decIpActiveCount(ipKey: string): void {
    const prev = this.activeIpSocketCount.get(ipKey) ?? 0;
    if (prev <= 1) {
      this.activeIpSocketCount.delete(ipKey);
    } else {
      this.activeIpSocketCount.set(ipKey, prev - 1);
    }
  }

  private cleanupSocket(ws: WebSocket): void {
    this.ensureIndex();
    const att = this.readAttachment(ws);
    if (!att || att.replaced || att.phase !== "ready" || !att.pubkeyHex) {
      return;
    }
    const pkHex = att.pubkeyHex;
    att.replaced = true;
    this.writeAttachment(ws, att);

    const current = this.byPubkey.get(pkHex);
    if (current && current !== ws) {
      return;
    }
    if (current === ws) {
      this.byPubkey.delete(pkHex);
      this.decIpActiveCount(att.ipKey);
    }

    const pkBytes = this.pubkeyBytesCache.get(pkHex) ?? fromHex(pkHex);
    this.pubkeyBytesCache.delete(pkHex);
    this.lastSeenMem.delete(pkHex);
    this.unackedDstBytes.delete(pkHex);
    this.sentPeers.delete(pkHex);

    const rows = this.ctx.storage.sql
      .exec<{ dst_hex: string }>("SELECT dst_hex FROM sent_peers WHERE src_hex = ?", pkHex)
      .toArray();
    this.ctx.storage.sql.exec("DELETE FROM sent_peers WHERE src_hex = ?", pkHex);
    this.ctx.storage.sql.exec("DELETE FROM sent_peers WHERE dst_hex = ?", pkHex);

    for (const set of this.sentPeers.values()) {
      set.delete(pkHex);
    }

    if (rows.length > 0 && pkBytes && pkBytes.byteLength === 32) {
      const goneFrame = encodeEndpointGone(pkBytes);
      for (const row of rows) {
        const peerWs = this.byPubkey.get(row.dst_hex);
        if (peerWs) {
          this.safeSend(peerWs, goneFrame);
        }
      }
    }
  }

  private countSocketsForAdmission(ipKey: string): {
    totalOpen: number;
    totalPending: number;
    ipPending: number;
    ipReady: number;
  } {
    let totalOpen = 0;
    let totalPending = 0;
    let ipPending = 0;
    let ipReady = 0;
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== 1) continue;
      const att = this.readAttachment(ws);
      if (!att || att.replaced) continue;
      totalOpen++;
      if (att.phase === "challenge") {
        totalPending++;
        if (att.ipKey === ipKey) ipPending++;
      } else if (att.phase === "ready") {
        if (att.ipKey === ipKey) ipReady++;
      }
    }
    return { totalOpen, totalPending, ipPending, ipReady };
  }

  override async fetch(request: Request): Promise<Response> {
    this.ensureIndex();

    if (request.method !== "GET" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket Upgrade Required", {
        status: 426,
        headers: { ...SECURITY_HEADERS, Upgrade: "websocket" },
      });
    }

    const negotiated = negotiateRelayProtocol(request.headers.get("Sec-WebSocket-Protocol"));
    if (!negotiated) {
      return new Response("Unsupported Sec-WebSocket-Protocol", {
        status: 400,
        headers: SECURITY_HEADERS,
      });
    }

    const now = Date.now();
    const ipKey = request.headers.get(INTERNAL_IP_HEADER) || "unknown";

    // Check SQLite-persisted IP cooldown BEFORE accepting WebSocket
    const ipCdMs = await this.getActiveCooldownRemainingMs(COOLDOWN_KIND_IP, ipKey, now);
    if (ipCdMs > 0) {
      return new Response("Temporarily rate limited", {
        status: 429,
        headers: {
          ...SECURITY_HEADERS,
          "Retry-After": String(Math.max(1, Math.ceil(ipCdMs / 1000))),
        },
      });
    }

    // Per-IP handshake 10s (10) & 1m (30) sliding windows BEFORE accepting WebSocket
    const ipWin = this.getOrCreateIpWindows(ipKey, now);
    if (
      wouldExceedWindow(ipWin.hs10s, WIN_10S_MS, IP_HS_10S_CAP, 1, now) ||
      wouldExceedWindow(ipWin.hs1m, WIN_1M_MS, IP_HS_1M_CAP, 1, now)
    ) {
      return new Response("Too many handshakes from this IP", {
        status: 429,
        headers: { ...SECURITY_HEADERS, "Retry-After": "10" },
      });
    }

    const counts = this.countSocketsForAdmission(ipKey);
    if (counts.totalOpen >= MAX_CONCURRENT_SOCKETS) {
      return new Response("Relay at capacity", {
        status: 503,
        headers: { ...SECURITY_HEADERS, "Retry-After": "5" },
      });
    }
    if (counts.totalPending >= MAX_PENDING_HANDSHAKES || counts.ipPending >= MAX_PENDING_PER_IP) {
      return new Response("Too many pending handshakes", {
        status: 429,
        headers: { ...SECURITY_HEADERS, "Retry-After": "2" },
      });
    }
    if (counts.ipReady >= MAX_READY_PER_IP) {
      return new Response("Too many connections from this IP", {
        status: 429,
        headers: { ...SECURITY_HEADERS, "Retry-After": "5" },
      });
    }

    addWindowCost(ipWin.hs10s, WIN_10S_MS, 1, now);
    addWindowCost(ipWin.hs1m, WIN_1M_MS, 1, now);

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server);

    try {
      const challenge = new Uint8Array(16);
      crypto.getRandomValues(challenge);
      const att: SocketAttachment = {
        phase: "challenge",
        version: negotiated.version,
        ipKey,
        challengeHex: toHex(challenge),
        pubkeyHex: null,
        connectedAtMs: now,
        lastSeenMs: now,
        pendingPingHex: null,
        pingSentAtMs: 0,
        replaced: false,
        rateLimitedNotified: false,
      };
      this.writeAttachment(server, att);

      // Exact 17-byte ServerChallenge: [0x00][16 random bytes]
      const challengeFrame = new Uint8Array(17);
      challengeFrame[0] = FRAME_SERVER_CHALLENGE;
      challengeFrame.set(challenge, 1);
      server.send(challengeFrame);

      await this.ensureAlarmAt(now + HANDSHAKE_TIMEOUT_MS);

      return new Response(null, {
        status: 101,
        webSocket: client,
        headers: {
          "Sec-WebSocket-Protocol": negotiated.proto,
        },
      });
    } catch (err) {
      this.retireSocket(server, 1011, "init failed");
      throw err;
    }
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    this.ensureIndex();

    if (typeof message === "string") {
      this.cleanupSocket(ws);
      this.retireSocket(ws, 1003, "binary frames required");
      return;
    }

    const att = this.readAttachment(ws);
    if (!att || att.replaced || ws.readyState !== 1) {
      this.retireSocket(ws, 1008, "invalid session");
      return;
    }

    const data = new Uint8Array(message);
    const now = Date.now();

    // --- Phase 1: ClientAuth handshake ---
    if (att.phase === "challenge") {
      if (now - att.connectedAtMs > HANDSHAKE_TIMEOUT_MS) {
        this.retireSocket(ws, 1008, "handshake timeout");
        return;
      }
      if (data.byteLength > MAX_UNAUTH_FRAME_BYTES) {
        this.retireSocket(ws, 1009, "handshake frame too large");
        return;
      }

      const decodedTag = decodeQuicVarInt(data);
      const payload = decodedTag ? data.subarray(decodedTag.width) : null;
      if (
        !decodedTag ||
        !payload ||
        decodedTag.value !== FRAME_CLIENT_AUTH ||
        payload.byteLength !== CLIENT_AUTH_PAYLOAD_BYTES ||
        payload[32] !== 0x40
      ) {
        this.safeSend(ws, encodeDeniesAuth("malformed client auth"));
        this.retireSocket(ws, 1002, "malformed client auth");
        return;
      }

      const challengeBytes = fromHex(att.challengeHex);
      if (!challengeBytes || challengeBytes.byteLength !== 16) {
        this.retireSocket(ws, 1011, "missing challenge");
        return;
      }
      const pubkeyBytes = payload.subarray(0, 32);
      const sigBytes = payload.subarray(33, 97);

      let ok = false;
      try {
        ok = wasmVerifyIrohRelayAuth(challengeBytes, pubkeyBytes, sigBytes);
      } catch {
        this.safeSend(ws, encodeDeniesAuth("verification error"));
        this.retireSocket(ws, 1011, "verification error");
        return;
      }
      if (!ok) {
        this.safeSend(ws, encodeDeniesAuth("signature invalid"));
        this.retireSocket(ws, 1008, "signature invalid");
        return;
      }

      const pubkeyHex = toHex(pubkeyBytes);

      // Enforce SQLite-persisted per-pubkey cooldown across reconnects & hibernation!
      const pkCdMs = await this.getActiveCooldownRemainingMs(COOLDOWN_KIND_PUBKEY, pubkeyHex, now);
      // M3: Re-check socket phase after await so pipelined ClientAuth frames cannot double-promote!
      const freshAtt = this.readAttachment(ws);
      if (!freshAtt || freshAtt.replaced || freshAtt.phase !== "challenge" || ws.readyState !== 1) {
        return;
      }
      if (pkCdMs > 0) {
        this.safeSend(ws, encodeDeniesAuth("rate limited"));
        this.retireSocket(ws, 1008, "endpoint cooldown");
        return;
      }

      const existing = this.byPubkey.get(pubkeyHex);
      const existingAtt = existing ? this.readAttachment(existing) : null;
      const existingSameIp = existingAtt !== null && existingAtt.ipKey === att.ipKey;
      const counts = this.countSocketsForAdmission(att.ipKey);
      if (!existingSameIp && counts.ipReady >= MAX_READY_PER_IP) {
        this.safeSend(ws, encodeDeniesAuth("too many connections from IP"));
        this.retireSocket(ws, 1008, "ip connection limit");
        return;
      }

      const pkCopy = new Uint8Array(32);
      pkCopy.set(pubkeyBytes);

      // Evict any existing connection holding this same EndpointId
      if (existing && existing !== ws) {
        if (existingAtt) {
          this.decIpActiveCount(existingAtt.ipKey);
          existingAtt.replaced = true;
          this.writeAttachment(existing, existingAtt);
          this.safeSend(
            existing,
            encodeStatusOrHealth(
              existingAtt.version,
              STATUS_SAME_ENDPOINT_CONNECTED,
              V1_SAME_ENDPOINT_TEXT,
            ),
          );
        }
        this.safeClose(existing, 1000, "replaced by newer connection");
      }

      att.phase = "ready";
      att.challengeHex = "";
      att.pubkeyHex = pubkeyHex;
      att.lastSeenMs = now;
      att.pendingPingHex = null;
      att.pingSentAtMs = 0;
      this.writeAttachment(ws, att);

      this.byPubkey.set(pubkeyHex, ws);
      this.pubkeyBytesCache.set(pubkeyHex, pkCopy);
      this.lastSeenMem.set(pubkeyHex, now);
      this.activeIpSocketCount.set(att.ipKey, (this.activeIpSocketCount.get(att.ipKey) ?? 0) + 1);
      // Preserve existing sliding windows across reconnects to prevent burst reset bypass
      this.getOrCreateEpWindows(pubkeyHex, now);

      // Exact 1-byte ServerConfirmsAuth: [0x02]
      this.safeSend(ws, new Uint8Array([FRAME_SERVER_CONFIRMS_AUTH]));
      await this.ensureAlarmAt(now + KEEPALIVE_IDLE_MS);
      return;
    }

    // --- Phase 2: Authenticated Relay Framing ---
    const srcHex = att.pubkeyHex;
    if (!srcHex || this.byPubkey.get(srcHex) !== ws) {
      this.retireSocket(ws, 1008, "superseded");
      return;
    }

    if (data.byteLength > MAX_HARD_CLOSE_FRAME_BYTES) {
      await this.punishAbuser(ws, srcHex, att.ipKey, 1009, "frame too large", now);
      return;
    }

    const epWin = this.getOrCreateEpWindows(srcHex, now);
    const ipWin = this.getOrCreateIpWindows(att.ipKey, now);

    // Charge ALL inbound frames > MAX_PACKET_SIZE BEFORE dropping (prevents unmetered 65 KiB ingress flood!)
    if (data.byteLength < 1 || data.byteLength > MAX_PACKET_SIZE) {
      addWindowCost(epWin.bytes10s, WIN_10S_MS, data.byteLength, now);
      addWindowCost(epWin.pkts10s, WIN_10S_MS, 1, now);
      addWindowCost(epWin.bytes5m, WIN_5M_MS, data.byteLength, now);
      addWindowCost(epWin.pkts5m, WIN_5M_MS, 1, now);
      addWindowCost(epWin.bytes1h, WIN_1H_MS, data.byteLength, now);
      addWindowCost(ipWin.bytes10s, WIN_10S_MS, data.byteLength, now);
      addWindowCost(ipWin.pkts10s, WIN_10S_MS, 1, now);
      addWindowCost(ipWin.bytes5m, WIN_5M_MS, data.byteLength, now);
      addWindowCost(ipWin.pkts5m, WIN_5M_MS, 1, now);

      if (data.byteLength > MAX_PACKET_SIZE) {
        addWindowCost(epWin.oversized10s, WIN_10S_MS, 1, now);
        if (wouldExceedWindow(epWin.oversized10s, WIN_10S_MS, MAX_OVERSIZED_STRIKES_10S, 0, now)) {
          await this.punishAbuser(ws, srcHex, att.ipKey, 1009, "repeated oversized frames", now);
          return;
        }
      }
      return;
    }

    const decodedTag = decodeQuicVarInt(data);
    if (!decodedTag) {
      this.cleanupSocket(ws);
      this.safeClose(ws, 1002, "invalid frame tag");
      return;
    }
    const tag = decodedTag.value;
    const payload = data.subarray(decodedTag.width);

    // Pong (0x0a): exact 8-byte payload
    if (tag === FRAME_PONG) {
      if (payload.byteLength !== 8) {
        this.cleanupSocket(ws);
        this.safeClose(ws, 1002, "invalid pong frame");
        return;
      }
      // Valid response to our outstanding server Ping: clear pendingPing, refresh liveness, AND reset unackedDstBytes!
      if (att.pendingPingHex !== null && toHex(payload) === att.pendingPingHex) {
        att.pendingPingHex = null;
        att.pingSentAtMs = 0;
        att.lastSeenMs = now;
        this.lastSeenMem.set(srcHex, now);
        this.unackedDstBytes.set(srcHex, 0);
        this.writeAttachment(ws, att);
        return;
      }
      // Unsolicited Pong: charge control bucket and do NOT refresh idle liveness!
      this.consumeCtrlBucket(srcHex, now);
      return;
    }

    // Ping (0x09): exact 8-byte payload -> dedicated control bucket so datagram bursts never drop pings
    if (tag === FRAME_PING) {
      if (payload.byteLength !== 8) {
        this.cleanupSocket(ws);
        this.safeClose(ws, 1002, "invalid ping frame");
        return;
      }
      if (!this.consumeCtrlBucket(srcHex, now)) {
        return;
      }
      this.touchLiveness(ws, att, srcHex, now);
      const pong = new Uint8Array(9);
      pong[0] = FRAME_PONG;
      pong.set(payload, 1);
      this.safeSend(ws, pong);
      return;
    }

    // ClientToRelayDatagram (0x04) or ClientToRelayDatagramBatch (0x05)
    if (tag === FRAME_CLIENT_TO_RELAY_DATAGRAM || tag === FRAME_CLIENT_TO_RELAY_DATAGRAM_BATCH) {
      const isBatchIn = tag === FRAME_CLIENT_TO_RELAY_DATAGRAM_BATCH;
      const minPayloadLen = isBatchIn ? 35 : 33; // 32B dst + 1B ECN (+ 2B segment_size)
      if (payload.byteLength < minPayloadLen) {
        this.cleanupSocket(ws);
        this.safeClose(ws, 1002, "undersized datagram frame");
        return;
      }

      let segSize = 0;
      let segCount = 1;
      if (isBatchIn) {
        segSize = ((payload[33]! << 8) | payload[34]!) >>> 0;
        const bodyLen = payload.byteLength - 35;
        if (segSize > 0 && bodyLen > 0) {
          segCount = Math.min(64, Math.max(1, Math.ceil(bodyLen / segSize)));
        }
      }

      const frameBytes = data.byteLength;

      // 1. Multi-window per-endpoint + per-IP aggregate + global DO ceilings
      const epExceeded =
        wouldExceedWindow(epWin.bytes10s, WIN_10S_MS, EP_BYTES_10S_CAP, frameBytes, now) ||
        wouldExceedWindow(epWin.pkts10s, WIN_10S_MS, EP_PKTS_10S_CAP, segCount, now) ||
        wouldExceedWindow(epWin.bytes5m, WIN_5M_MS, EP_BYTES_5M_CAP, frameBytes, now) ||
        wouldExceedWindow(epWin.pkts5m, WIN_5M_MS, EP_PKTS_5M_CAP, segCount, now) ||
        wouldExceedWindow(epWin.bytes1h, WIN_1H_MS, EP_BYTES_1H_CAP, frameBytes, now);

      const ipExceeded =
        wouldExceedWindow(ipWin.pkts10s, WIN_10S_MS, IP_PKTS_10S_CAP, segCount, now) ||
        wouldExceedWindow(ipWin.bytes5m, WIN_5M_MS, IP_BYTES_5M_CAP, frameBytes, now) ||
        wouldExceedWindow(ipWin.pkts5m, WIN_5M_MS, IP_PKTS_5M_CAP, segCount, now);

      // O(1) fair-share shedding when global DO 10s bandwidth >= 80%
      const globalBytesScaled = windowScaledTotal(this.globalBytes10s, WIN_10S_MS, now);
      let fairShareShed = false;
      if (globalBytesScaled >= BigInt(GLOBAL_FAIR_SHARE_TRIGGER_BYTES) * BigInt(WIN_10S_MS)) {
        const activeIps = BigInt(Math.max(1, this.activeIpSocketCount.size));
        const ipBytesScaled = windowScaledTotal(ipWin.bytes10s, WIN_10S_MS, now);
        if (ipBytesScaled * activeIps > globalBytesScaled) {
          fairShareShed = true;
        }
      }

      const globalExceeded =
        fairShareShed ||
        wouldExceedWindow(this.globalBytes10s, WIN_10S_MS, GLOBAL_BYTES_10S_CAP, frameBytes, now) ||
        wouldExceedWindow(this.globalPkts10s, WIN_10S_MS, GLOBAL_PKTS_10S_CAP, segCount, now);

      if (epExceeded || ipExceeded || globalExceeded) {
        if (!att.rateLimitedNotified && att.version === 2) {
          att.rateLimitedNotified = true;
          this.writeAttachment(ws, att);
          this.safeSend(ws, new Uint8Array([FRAME_STATUS_V2, STATUS_RATE_LIMITED]));
        }
        // Flood-ignore detector: > 256 dropped frames in 10s -> close 1008 + persisted cooldown!
        addWindowCost(epWin.dropped10s, WIN_10S_MS, 1, now);
        if (wouldExceedWindow(epWin.dropped10s, WIN_10S_MS, MAX_DROPPED_FRAMES_10S, 0, now)) {
          await this.punishAbuser(ws, srcHex, att.ipKey, 1008, "rate limit flood", now);
        }
        return;
      }

      // Charge accepted ingress across all windows
      addWindowCost(epWin.bytes10s, WIN_10S_MS, frameBytes, now);
      addWindowCost(epWin.pkts10s, WIN_10S_MS, segCount, now);
      addWindowCost(epWin.bytes5m, WIN_5M_MS, frameBytes, now);
      addWindowCost(epWin.pkts5m, WIN_5M_MS, segCount, now);
      addWindowCost(epWin.bytes1h, WIN_1H_MS, frameBytes, now);
      addWindowCost(ipWin.bytes10s, WIN_10S_MS, frameBytes, now);
      addWindowCost(ipWin.pkts10s, WIN_10S_MS, segCount, now);
      addWindowCost(ipWin.bytes5m, WIN_5M_MS, frameBytes, now);
      addWindowCost(ipWin.pkts5m, WIN_5M_MS, segCount, now);
      addWindowCost(this.globalBytes10s, WIN_10S_MS, frameBytes, now);
      addWindowCost(this.globalPkts10s, WIN_10S_MS, segCount, now);

      // Re-arm rateLimitedNotified once 10s utilization drops below 50%
      if (
        att.rateLimitedNotified &&
        windowBelowHalf(epWin.bytes10s, WIN_10S_MS, EP_BYTES_10S_CAP, now) &&
        windowBelowHalf(epWin.pkts10s, WIN_10S_MS, EP_PKTS_10S_CAP, now)
      ) {
        att.rateLimitedNotified = false;
        this.writeAttachment(ws, att);
      }

      this.touchLiveness(ws, att, srcHex, now);

      const dstBytes = payload.subarray(0, 32);
      const dstHex = toHex(dstBytes);
      if (dstHex === srcHex) {
        return;
      }

      const dstWs = this.byPubkey.get(dstHex);
      if (!dstWs) {
        return;
      }
      if (dstWs.readyState !== 1) {
        this.cleanupSocket(dstWs);
        this.safeClose(dstWs, 1001, "closed");
        return;
      }

      // Destination backpressure
      if (getBufferedAmount(dstWs) + frameBytes > MAX_DST_BUFFERED_BYTES) {
        return;
      }
      const prevUnacked = this.unackedDstBytes.get(dstHex) ?? 0;
      if (prevUnacked + frameBytes > MAX_UNACKED_DST_BYTES) {
        // Probe slow/unidirectional consumer with server FRAME_PING if idle > 15s!
        const dstAtt = this.readAttachment(dstWs);
        const dstLastSeen = this.lastSeenMem.get(dstHex) ?? dstAtt?.lastSeenMs ?? now;
        if (
          dstAtt &&
          !dstAtt.replaced &&
          dstAtt.pendingPingHex === null &&
          now - dstLastSeen >= SLOW_CONSUMER_IDLE_PROBE_MS
        ) {
          const pingPayload = new Uint8Array(8);
          crypto.getRandomValues(pingPayload);
          const pingFrame = new Uint8Array(9);
          pingFrame[0] = FRAME_PING;
          pingFrame.set(pingPayload, 1);
          if (this.safeSend(dstWs, pingFrame)) {
            dstAtt.pendingPingHex = toHex(pingPayload);
            dstAtt.pingSentAtMs = now;
            this.writeAttachment(dstWs, dstAtt);
            await this.ensureAlarmAt(now + SERVER_PING_TIMEOUT_MS);
          }
        }
        return;
      }
      if (
        !this.consumeDualBucket(
          this.dstBuckets,
          dstHex,
          segCount,
          frameBytes,
          DST_PKT_BURST,
          DST_PKT_REFILL_PER_SEC,
          DST_BYTE_BURST,
          DST_BYTE_REFILL_PER_SEC,
          now,
        )
      ) {
        return;
      }

      const srcBytes = this.pubkeyBytesCache.get(srcHex) ?? fromHex(srcHex);
      if (!srcBytes || srcBytes.byteLength !== 32) {
        this.cleanupSocket(ws);
        this.safeClose(ws, 1011, "missing source key");
        return;
      }

      const emitBatch = isBatchIn && segSize > 0;
      const bodyStart = isBatchIn ? 35 : 33;
      const body = payload.subarray(bodyStart);
      const outLen = (emitBatch ? 36 : 34) + body.byteLength;
      const out = new Uint8Array(outLen);
      out[0] = emitBatch ? FRAME_RELAY_TO_CLIENT_DATAGRAM_BATCH : FRAME_RELAY_TO_CLIENT_DATAGRAM;
      out.set(srcBytes, 1);
      out[33] = payload[32]! & 0x03;
      if (emitBatch) {
        out[34] = (segSize >>> 8) & 0xff;
        out[35] = segSize & 0xff;
        out.set(body, 36);
      } else {
        out.set(body, 34);
      }

      if (!this.safeSend(dstWs, out)) {
        this.cleanupSocket(dstWs);
        this.safeClose(dstWs, 1011, "send failed");
        return;
      }
      this.unackedDstBytes.set(dstHex, prevUnacked + out.byteLength);
      this.recordSentPeer(srcHex, dstHex, now);
      return;
    }

    // Reject any unexpected or server-only frame tags
    this.cleanupSocket(ws);
    this.safeClose(ws, 1002, "unexpected frame type");
  }

  private touchLiveness(ws: WebSocket, att: SocketAttachment, srcHex: string, now: number): void {
    this.lastSeenMem.set(srcHex, now);
    this.unackedDstBytes.set(srcHex, 0);
    if (now - att.lastSeenMs >= ATTACHMENT_TOUCH_INTERVAL_MS) {
      att.lastSeenMs = now;
      this.writeAttachment(ws, att);
    }
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    this.cleanupSocket(ws);
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    this.cleanupSocket(ws);
  }

  override async alarm(): Promise<void> {
    this.ensureIndex();
    this.scheduledAlarmMs = null;
    const now = Date.now();
    let minNextWakeMs: number | null = null;
    const noteWake = (ts: number): void => {
      if (minNextWakeMs === null || ts < minNextWakeMs) {
        minNextWakeMs = ts;
      }
    };

    for (const ws of this.ctx.getWebSockets()) {
      const att = this.readAttachment(ws);
      if (!att || att.replaced || ws.readyState !== 1) {
        this.safeClose(ws, 1000, "closed");
        continue;
      }

      if (att.phase === "challenge") {
        const deadline = att.connectedAtMs + HANDSHAKE_TIMEOUT_MS;
        if (now >= deadline) {
          this.retireSocket(ws, 1008, "handshake timeout");
        } else {
          noteWake(deadline);
        }
        continue;
      }

      const pkHex = att.pubkeyHex;
      if (!pkHex || this.byPubkey.get(pkHex) !== ws) {
        this.retireSocket(ws, 1008, "superseded");
        continue;
      }

      if (att.pendingPingHex !== null) {
        const pingDeadline = att.pingSentAtMs + SERVER_PING_TIMEOUT_MS;
        if (now >= pingDeadline) {
          this.cleanupSocket(ws);
          this.safeClose(ws, 1001, "ping timeout");
        } else {
          noteWake(pingDeadline);
        }
        continue;
      }

      const lastSeen = this.lastSeenMem.get(pkHex) ?? att.lastSeenMs;
      const idleDeadline = lastSeen + KEEPALIVE_IDLE_MS;
      if (now >= idleDeadline) {
        const pingPayload = new Uint8Array(8);
        crypto.getRandomValues(pingPayload);
        const pingFrame = new Uint8Array(9);
        pingFrame[0] = FRAME_PING;
        pingFrame.set(pingPayload, 1);
        if (!this.safeSend(ws, pingFrame)) {
          this.cleanupSocket(ws);
          this.safeClose(ws, 1001, "keepalive send failed");
          continue;
        }
        att.pendingPingHex = toHex(pingPayload);
        att.pingSentAtMs = now;
        this.writeAttachment(ws, att);
        noteWake(now + SERVER_PING_TIMEOUT_MS);
      } else {
        noteWake(idleDeadline);
      }
    }

    // Prune expired SQLite cooldowns and stale in-memory window maps
    this.ctx.storage.sql.exec("DELETE FROM relay_cooldowns WHERE until_ms <= ?", now);

    for (const [k, w] of this.epWindows.entries()) {
      if (!this.byPubkey.has(k) && now - w.lastTouchedMs > WIN_1H_MS) {
        this.epWindows.delete(k);
      }
    }
    for (const [k, w] of this.ipWindows.entries()) {
      if (!this.activeIpSocketCount.has(k) && now - w.lastTouchedMs > WINDOW_PRUNE_IDLE_MS) {
        this.ipWindows.delete(k);
      }
    }
    for (const [k, b] of this.dstBuckets.entries()) {
      if (!this.byPubkey.has(k) && now - b.lastRefillMs > WINDOW_PRUNE_IDLE_MS) {
        this.dstBuckets.delete(k);
      }
    }
    for (const [k, b] of this.ctrlBuckets.entries()) {
      if (!this.byPubkey.has(k) && now - b.lastRefillMs > WINDOW_PRUNE_IDLE_MS) {
        this.ctrlBuckets.delete(k);
      }
    }

    if (minNextWakeMs !== null) {
      await this.ctx.storage.setAlarm(minNextWakeMs);
      this.scheduledAlarmMs = minNextWakeMs;
    }
  }
}

function resolveRegionForHost(hostname: string, env: RelayEnv): RelayRegionConfig | null {
  const known = RELAY_REGIONS[hostname];
  if (known) return known;
  if (env.ALLOWED_RELAY_HOST && hostname === env.ALLOWED_RELAY_HOST) {
    return { code: "global", doName: "global-v1", label: "Custom" };
  }
  return null;
}

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    const url = new URL(request.url);
    const region = resolveRegionForHost(url.hostname.toLowerCase(), env);

    if (!region) {
      return new Response("Forbidden host", { status: 403, headers: SECURITY_HEADERS });
    }
    if (url.protocol !== "https:") {
      return new Response("HTTPS required", { status: 426, headers: SECURITY_HEADERS });
    }

    const method = request.method;
    const path = url.pathname;

    if (path === "/ping") {
      if (method !== "GET" && method !== "HEAD") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { ...SECURITY_HEADERS, Allow: "GET, HEAD" },
        });
      }
      return new Response(null, {
        status: 200,
        headers: {
          ...SECURITY_HEADERS,
          "Access-Control-Allow-Origin": "*",
        },
      });
    }

    if (path === "/generate_204") {
      if (method !== "GET" && method !== "HEAD") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { ...SECURITY_HEADERS, Allow: "GET, HEAD" },
        });
      }
      return serveNoContent(request);
    }

    if (path === "/robots.txt" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : ROBOTS_TXT, {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    if (path === "/healthz" && (method === "GET" || method === "HEAD")) {
      const body = JSON.stringify({
        status: "ok",
        relay: `https://${url.hostname.toLowerCase()}`,
        region: region.code,
        protocols: [PROTO_V2, PROTO_V1],
      });
      return new Response(method === "HEAD" ? null : body, {
        status: 200,
        headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
      });
    }

    if ((path === "/" || path === "/index.html") && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : INDEX_HTML, {
        status: 200,
        headers: {
          ...SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        },
      });
    }

    if (path === "/relay") {
      if (method !== "GET") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { ...SECURITY_HEADERS, Allow: "GET" },
        });
      }
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("WebSocket Upgrade Required", {
          status: 426,
          headers: { ...SECURITY_HEADERS, Upgrade: "websocket" },
        });
      }
      if (!negotiateRelayProtocol(request.headers.get("Sec-WebSocket-Protocol"))) {
        return new Response("Unsupported Sec-WebSocket-Protocol", {
          status: 400,
          headers: SECURITY_HEADERS,
        });
      }

      const headers = new Headers(request.headers);
      headers.delete(INTERNAL_IP_HEADER);
      headers.set(INTERNAL_IP_HEADER, normalizeIpKey(request.headers.get("CF-Connecting-IP")));
      const forwarded = new Request(request, { headers });

      const id = env.RELAY_DO.idFromName(region.doName);
      const validHints = new Set(["wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"]);
      const overrideHint =
        region.code === "global" &&
        env.GLOBAL_RELAY_LOCATION_HINT &&
        validHints.has(env.GLOBAL_RELAY_LOCATION_HINT)
          ? (env.GLOBAL_RELAY_LOCATION_HINT as DurableObjectLocationHint)
          : undefined;
      const effectiveHint = region.locationHint ?? overrideHint;
      const stub = effectiveHint
        ? env.RELAY_DO.get(id, { locationHint: effectiveHint })
        : env.RELAY_DO.get(id);
      const t0 = Date.now();
      const resp = await stub.fetch(forwarded);
      emitTelemetry(env.TELEMETRY, {
        service: "relay",
        event: classifyRouteFamily(path),
        detail: region.code,
        status: resp.status,
        latencyMs: Date.now() - t0,
      });
      return resp;
    }

    emitTelemetry(env.TELEMETRY, {
      service: "relay",
      event: classifyRouteFamily(path),
      detail: region.code,
      status: 404,
    });
    return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
  },
} satisfies ExportedHandler<RelayEnv>;

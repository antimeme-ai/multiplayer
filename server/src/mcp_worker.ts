/**
 * Isolated zero-privilege MCP Server Worker for `https://multiplayer.tech/mcp`.
 *
 * Security invariants:
 * - ZERO D1 bindings, ZERO Durable Object bindings, ZERO secrets.
 * - Mounted on Cloudflare Worker Route `multiplayer.tech/mcp*` — reuses the
 *   existing zone TLS coverage without requiring a new subdomain or new cert.
 * - Implements Streamable HTTP MCP (JSON-RPC 2.0, 2025-06-18 & 2025-03-26) with
 *   strict HTTPS/Host/Origin/Accept checks, 32 KiB body cap, per-isolate LRU
 *   rate limiting (CF-Connecting-IP only, IPv6 /64 normalized), single-flight
 *   cached upstream health probes, and whole-envelope refusal of recognizable
 *   secret formats (private keys, PKCS#8 DER, JWK `d`, `mpinv1_`, `mppi1_`)
 *   with zero reflection of untrusted strings.
 * - Bundles `mp_wasm.wasm` (the Rust protocol/crypto verifier from `crates/mp-wasm`)
 *   so `make_this_work` and `verify_interop_bundle` execute real Rust checks.
 */

import {
  wasmValidateEndpoint,
  wasmValidateHandle,
  wasmValidateMp1ClientFrame,
  wasmValidateMp1Frame,
  wasmValidatePubkeyStrict,
  wasmVerifyDeviceCwt,
  wasmVerifyRfc9421,
} from "./wasm_bridge";
import {
  buildSetMeUpPlan,
  GOLDEN_TEST_VECTORS_TEXT,
  OUTPOST_CLIENT_HOSTS,
  type OutpostClientHost,
  PROTOCOL_SUMMARY_MARKDOWN,
  SETUP_DOC_MARKDOWN,
  TEAMS_AND_ORGS_MARKDOWN,
} from "./mcp_content";
import { OPERATOR_RELAYS, OPERATOR_RELAY_URLS } from "./org_policy";
import { classifyRouteFamily, emitTelemetry } from "./telemetry";

export interface McpEnv {
  API?: Fetcher;
  TELEMETRY?: AnalyticsEngineDataset;
  API_BASE_URL: string;
  EXPECTED_AUTHORITY: string;
  DEFAULT_RELAY_URL: string;
  ALLOWED_MCP_HOST: string;
}

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26"] as const;
const LATEST_PROTOCOL_VERSION = "2025-06-18";
const DEFAULT_HEADER_PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 32 * 1024;
const MAX_HEALTH_BODY_BYTES = 4 * 1024;
const MAX_SECRET_SCAN_DEPTH = 16;
const MAX_CLOCK_SKEW_MS = 60_000;
const HEALTH_CACHE_TTL_MS = 5_000;
const HEALTH_NEG_CACHE_TTL_MS = 2_000;

const SERVER_INFO = {
  name: "multiplayer.tech",
  title: "multiplayer.tech — Multiplayer Setup, Interop & Diagnostics",
  version: "0.7.1",
};

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

// ---------------------------------------------------------------------------
// Bounded Per-Isolate LRU Token Bucket (CF-Connecting-IP only, IPv6 /64 norm)
// ---------------------------------------------------------------------------
interface BucketState {
  tokensMicro: number;
  lastRefillMs: number;
}
const ipBuckets = new Map<string, BucketState>();
const MAX_TRACKED_IPS = 4096;
const IP_CAP_MICRO = 30_000_000;
const IP_REFILL_MILLI_PER_SEC = 1000;

function normalizeIpKey(rawIp: string): string {
  const ip = rawIp.trim().toLowerCase();
  if (!ip || ip === "unknown") return "unknown";
  if (!ip.includes(":")) return ip;
  // Normalize IPv6 to /64 prefix (first 4 hextets after expanding ::)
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
  return groups
    .slice(0, 4)
    .map((g) => g.padStart(4, "0"))
    .join(":") + "::/64";
}

function consumeIpRateLimit(rawIp: string, nowMs: number): { allowed: boolean; retryAfterSec: number } {
  const key = normalizeIpKey(rawIp);
  let b = ipBuckets.get(key);
  if (!b) {
    if (ipBuckets.size >= MAX_TRACKED_IPS) {
      const lruKey = ipBuckets.keys().next().value;
      if (lruKey !== undefined) ipBuckets.delete(lruKey);
    }
    b = { tokensMicro: IP_CAP_MICRO, lastRefillMs: nowMs };
  } else {
    // True LRU: refresh insertion order on hit so active IPs are never prematurely evicted!
    ipBuckets.delete(key);
    const elapsed = Math.max(0, nowMs - b.lastRefillMs);
    b.tokensMicro = Math.min(IP_CAP_MICRO, b.tokensMicro + elapsed * IP_REFILL_MILLI_PER_SEC);
    b.lastRefillMs = Math.max(b.lastRefillMs, nowMs);
  }
  if (b.tokensMicro < 1_000_000) {
    ipBuckets.set(key, b);
    const deficit = 1_000_000 - b.tokensMicro;
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil(deficit / 1_000_000)) };
  }
  b.tokensMicro -= 1_000_000;
  ipBuckets.set(key, b);
  return { allowed: true, retryAfterSec: 0 };
}

// ---------------------------------------------------------------------------
// Strict Byte & Body Helpers
// ---------------------------------------------------------------------------
function base64ToBytes(b64: string, maxEncodedLen = 16_384): Uint8Array | null {
  if (
    b64.length === 0 ||
    b64.length > maxEncodedLen ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(b64) ||
    b64.length % 4 !== 0
  ) {
    return null;
  }
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function hexToBytes(hex: string, maxHexChars = 16_384): Uint8Array | null {
  const clean = hex.trim().toLowerCase();
  if (
    clean.length === 0 ||
    clean.length % 2 !== 0 ||
    clean.length > maxHexChars ||
    !/^[0-9a-f]+$/.test(clean)
  ) {
    return null;
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.byteLength; i++) {
    out += b[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

async function readBoundedStream(
  body: ReadableStream<Uint8Array> | null,
  contentLengthHeader: string | null,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number }> {
  if (contentLengthHeader !== null) {
    const n = Number(contentLengthHeader);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) {
      return { ok: false, status: 413 };
    }
  }
  if (!body) return { ok: true, bytes: new Uint8Array(0) };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return { ok: true, bytes: out };
}

function hasUnknownKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Whole-Envelope Secret Refusal Guard (NEVER echoes detected value!)
// Note: rejects recognizable secret formats; cannot distinguish raw 32-byte
// Ed25519 seeds from 32-byte public keys.
// ---------------------------------------------------------------------------
const FORBIDDEN_KEY_RE =
  /(^|[_-])(priv(ate)?[_-]?key|privkey|secret([_-]?key)?|signing[_-]?key|seed|invite[_-]?(secret|token|link)|recovery([_-]?(key|seed|token))?|poll[_-]?token|mpkey|pass(w(or)?d|phrase)|api[_-]?key|auth[_-]?token|bearer|mnemonic|sk)($|[_-])|(privateKey|secretKey|signingKey|recoveryKey|recoverySeed|pollToken|inviteSecret|inviteToken|apiKey|authToken|rootSk|deviceSk)/i;

const FORBIDDEN_VALUE_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /mpinv1_[A-Za-z0-9_-]{4,}/i, label: "account invite token (mpinv1_...)" },
  { re: /mppi1_[0-9]+_[A-Za-z0-9_-]{4,}/i, label: "party invite token (mppi1_...)" },
  { re: /mpcs1_[0-9]+[._][A-Za-z0-9_-]{8,}/i, label: "cloud session bearer token (mpcs1_...)" },
  { re: /mpas1_[A-Za-z0-9_-]{8,}/i, label: "auth session poll token (mpas1_...)" },
  { re: /mpguest1_[A-Za-z0-9_-]{8,}/i, label: "guest room token (mpguest1_...)" },
  { re: /mpws1_[A-Za-z0-9_-]{12,}/i, label: "WebSocket ticket (mpws1_...)" },
  { re: /(?:multiplayer\.tech\/p\/i|clank\.party\/i)\/[1-9][0-9]{0,15}#[A-Za-z0-9_-]{24,}/i, label: "party invite fragment link" },
  { re: /mprk1_[\s-]*[0-9A-Za-z](?:[\s-]*[0-9A-Za-z]){7,}/i, label: "account root recovery key (mprk1_...)" },
  { re: /(?:[0-9A-HJKMNP-TV-Z]{5}[\s-]){10}[0-9A-HJKMNP-TV-Z]{5}/i, label: "possible unprefixed recovery key" },
  { re: /mpdl1_[A-Za-z0-9_-]{8,}/i, label: "device link poll token (mpdl1_...)" },
  { re: /BEGIN\s+[A-Z0-9\s]*(PRIVATE|RECOVERY)\s+KEY/i, label: "PEM private or recovery key" },
  { re: /TVBLRVkxAA[A-D]/, label: "unarmored .mpkey recovery container" },
  { re: /4d504b4559310000/i, label: "hex .mpkey recovery container" },
  { re: /MC4CAQAwBQYDK2Vw|MFECAQEwBQYDK2Vw/, label: "Ed25519 PKCS#8 DER private key" },
  { re: /302e020100300506032b657004220420/i, label: "Ed25519 PKCS#8 hex private key" },
  { re: /b3BlbnNzaC1rZXktdjE/, label: "OpenSSH private key" },
  { re: /(sk-ant-|sk-proj-|sk-live-|ghp_|github_pat_|cfut_)[A-Za-z0-9_-]{10,}/, label: "API token/secret" },
  { re: /AKIA[0-9A-Z]{16}/, label: "cloud access key" },
];

function safePercentDecodePass(s: string): string {
  // Safely decode valid %XX bytes without letting stray '%' (e.g. "100%") abort decoding!
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
}

function checkStringForSecrets(raw: string): string | null {
  const candidates = [raw];
  if (raw.includes("%")) {
    const pass1 = safePercentDecodePass(raw);
    if (pass1 !== raw) {
      candidates.push(pass1);
      if (pass1.includes("%")) {
        const pass2 = safePercentDecodePass(pass1);
        if (pass2 !== pass1) candidates.push(pass2);
      }
    }
  }
  for (const s of candidates) {
    for (const p of FORBIDDEN_VALUE_PATTERNS) {
      if (p.re.test(s)) return p.label;
    }
  }
  // Scan embedded JSON objects AND arrays up to MAX_BODY_BYTES (catches JSON-escaped secrets!)
  const trimmed = raw.trim();
  if (
    trimmed.length <= MAX_BODY_BYTES &&
    ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]")))
  ) {
    try {
      const inner = JSON.parse(trimmed) as unknown;
      const innerHit = scanForForbiddenSecrets(inner, 10);
      if (innerHit) return `embedded JSON ${innerHit}`;
    } catch {
      // not valid JSON
    }
  }
  return null;
}

function scanForForbiddenSecrets(val: unknown, depth = 0): string | null {
  if (depth > MAX_SECRET_SCAN_DEPTH) return "nesting depth limit exceeded";
  if (typeof val === "string") {
    return checkStringForSecrets(val);
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      const hit = scanForForbiddenSecrets(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (val !== null && typeof val === "object") {
    const rec = val as Record<string, unknown>;
    const isJwkLike = typeof rec.kty === "string";
    for (const [k, v] of Object.entries(rec)) {
      if (FORBIDDEN_KEY_RE.test(k) || (isJwkLike && k === "d")) {
        return "forbidden secret field name";
      }
      const keyValueHit = checkStringForSecrets(k);
      if (keyValueHit) return keyValueHit;
      // Also detect accidental 64-byte Ed25519 seed||pubkey blob in *_pubkey_b64 fields
      if (k.endsWith("pubkey_b64") && typeof v === "string") {
        const b = base64ToBytes(v, 256);
        if (b && b.byteLength === 64) {
          return "64-byte keypair blob (seed||pubkey) in public-key field";
        }
      }
      const hit = scanForForbiddenSecrets(v, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Cached, Single-Flight Live Control-Plane Health Probe (Zero Self-DoS)
// ---------------------------------------------------------------------------
interface CachedHealth {
  fetchedAtMs: number;
  reachable: boolean;
  status: number | null;
  latencyMs: number;
  serverNowMs: number | null;
  error?: string;
}

interface HealthProbeResult {
  reachable: boolean;
  status: number | null;
  latency_ms: number;
  server_now_ms: number | null;
  cached: boolean;
  approximate_clock_skew_ms: number | null;
  approximate_clock_skew_ok: boolean | null;
  clock_skew_note?: string;
  error?: string;
}

const healthCache = new Map<string, CachedHealth>();
const healthInFlight = new Map<string, Promise<CachedHealth>>();

async function fetchHealthFresh(env: McpEnv): Promise<CachedHealth> {
  const t0 = Date.now();
  try {
    const reqInit: RequestInit = {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    };
    let resp: Response;
    if (env.API) {
      try {
        resp = await env.API.fetch(new Request(`${env.API_BASE_URL}/v1/health`, reqInit));
      } catch {
        // Fallback to public edge fetch if Service Binding RPC throws transiently
        resp = await fetch(new Request(`${env.API_BASE_URL}/v1/health`, reqInit));
      }
    } else {
      resp = await fetch(new Request(`${env.API_BASE_URL}/v1/health`, reqInit));
    }
    const latencyMs = Math.max(0, Date.now() - t0);
    if (resp.status !== 200) {
      await resp.body?.cancel();
      return {
        fetchedAtMs: Date.now(),
        reachable: false,
        status: resp.status,
        latencyMs,
        serverNowMs: null,
        error: `Control plane health returned HTTP ${resp.status}`,
      };
    }
    const bodyRes = await readBoundedStream(
      resp.body,
      resp.headers.get("content-length"),
      MAX_HEALTH_BODY_BYTES,
    );
    if (!bodyRes.ok) {
      return {
        fetchedAtMs: Date.now(),
        reachable: false,
        status: resp.status,
        latencyMs,
        serverNowMs: null,
        error: "Health response exceeded size limit",
      };
    }
    const json = JSON.parse(dec.decode(bodyRes.bytes)) as { ok?: boolean; server_now_ms?: number };
    const serverNow =
      typeof json.server_now_ms === "number" && Number.isFinite(json.server_now_ms)
        ? json.server_now_ms
        : null;
    return {
      fetchedAtMs: Date.now(),
      reachable: json.ok === true,
      status: resp.status,
      latencyMs,
      serverNowMs: serverNow,
    };
  } catch (err) {
    return {
      fetchedAtMs: Date.now(),
      reachable: false,
      status: null,
      latencyMs: Math.max(0, Date.now() - t0),
      serverNowMs: null,
      error: err instanceof Error ? err.message : "network_error",
    };
  }
}

async function probeControlPlaneHealth(
  env: McpEnv,
  clientNowMs: number | null,
): Promise<HealthProbeResult> {
  const apiBaseUrl = env.API_BASE_URL;
  const nowMs = Date.now();
  const cached = healthCache.get(apiBaseUrl);
  let entry: CachedHealth;
  let fromCache = false;
  const cacheTtl = cached && !cached.reachable ? HEALTH_NEG_CACHE_TTL_MS : HEALTH_CACHE_TTL_MS;
  if (cached && nowMs - cached.fetchedAtMs < cacheTtl) {
    entry = cached;
    fromCache = true;
  } else {
    let inflight = healthInFlight.get(apiBaseUrl);
    if (!inflight) {
      inflight = fetchHealthFresh(env).finally(() => {
        healthInFlight.delete(apiBaseUrl);
      });
      healthInFlight.set(apiBaseUrl, inflight);
    }
    entry = await inflight;
    healthCache.set(apiBaseUrl, entry);
  }

  const extrapolatedServerNow =
    entry.serverNowMs !== null ? entry.serverNowMs + Math.max(0, Date.now() - entry.fetchedAtMs) : null;
  const skew =
    extrapolatedServerNow !== null && clientNowMs !== null
      ? extrapolatedServerNow - clientNowMs
      : null;

  return {
    reachable: entry.reachable,
    status: entry.status,
    latency_ms: entry.latencyMs,
    server_now_ms: extrapolatedServerNow,
    cached: fromCache,
    approximate_clock_skew_ms: skew,
    approximate_clock_skew_ok: skew !== null ? Math.abs(skew) <= MAX_CLOCK_SKEW_MS : null,
    ...(skew !== null
      ? {
          clock_skew_note:
            "Approximate only (includes any delay between capturing client_now_ms and calling this tool). For exact skew, run `curl -fsS --tlsv1.3 https://api.multiplayer.tech/v1/health` locally.",
        }
      : {}),
    ...(entry.error ? { error: entry.error } : {}),
  };
}

// ---------------------------------------------------------------------------
// Real `mp_wasm.wasm` Diagnostic Bundle Verifier (Zero Untrusted Echoes!)
// ---------------------------------------------------------------------------
interface CheckFinding {
  check: string;
  ok: boolean;
  eval_now_sec?: number;
  detail: string;
  fix?: string;
}

const VALID_HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_RFC9421_KEYS = new Set([
  "pubkey_b64",
  "method",
  "authority",
  "path",
  "query",
  "content_type",
  "content_digest",
  "has_content_encoding",
  "signature_input",
  "signature",
  "body_utf8",
  "eval_now_sec",
]);

function runPublicArtifactChecks(
  args: Record<string, unknown>,
  env: McpEnv,
  nowSec: number,
): CheckFinding[] {
  const findings: CheckFinding[] = [];

  if (typeof args.handle === "string" && args.handle.length > 0) {
    if (args.handle.length > 64) {
      findings.push({
        check: "handle",
        ok: false,
        detail: "Handle exceeds 64-character input bound.",
        fix: "Handles must be 3..32 ASCII chars starting with [a-z0-9] and using only [a-z0-9_-].",
      });
    } else {
      const hv = wasmValidateHandle(args.handle);
      if (hv.ok) {
        findings.push({
          check: "handle",
          ok: true,
          detail: `Valid handle syntax; canonical normalized form is '${hv.normalized}'.`,
        });
      } else {
        findings.push({
          check: "handle",
          ok: false,
          detail: hv.reserved
            ? "Supplied handle is reserved and cannot be registered."
            : "Supplied handle fails multiplayer.tech syntax rules.",
          fix: "Use 3..32 ASCII chars starting with [a-z0-9] and containing only [a-z0-9_-], avoiding reserved names.",
        });
      }
    }
  }

  let rootPk: Uint8Array | null = null;
  if (typeof args.root_pubkey_b64 === "string" && args.root_pubkey_b64.length > 0) {
    const bytes = base64ToBytes(args.root_pubkey_b64, 128);
    if (!bytes || bytes.byteLength !== 32) {
      findings.push({
        check: "root_pubkey_b64",
        ok: false,
        detail: `Expected standard base64 decoding to exactly 32 raw Ed25519 bytes (got ${bytes ? bytes.byteLength : "invalid base64"}).`,
        fix: "Export the raw 32-byte Ed25519 public key (not DER/SPKI/PEM) and standard-base64 encode it.",
      });
    } else if (!wasmValidatePubkeyStrict(bytes)) {
      findings.push({
        check: "root_pubkey_b64",
        ok: false,
        detail: "Public key failed strict RFC 8032 torsion-free Ed25519 validation (small-order, mixed-order, or non-canonical encoding).",
        fix: "Generate a fresh RFC 8032 Ed25519 keypair using OpenSSL 3 or ed25519-dalek.",
      });
    } else {
      rootPk = bytes;
      findings.push({
        check: "root_pubkey_b64",
        ok: true,
        detail: "Valid 32-byte strict torsion-free Ed25519 root public key.",
      });
    }
  }

  let devPk: Uint8Array | null = null;
  let devPkWasProvided = false;
  if (typeof args.device_pubkey_b64 === "string" && args.device_pubkey_b64.length > 0) {
    devPkWasProvided = true;
    const bytes = base64ToBytes(args.device_pubkey_b64, 128);
    if (!bytes || bytes.byteLength !== 32) {
      findings.push({
        check: "device_pubkey_b64",
        ok: false,
        detail: `Expected standard base64 decoding to exactly 32 raw Ed25519 bytes (got ${bytes ? bytes.byteLength : "invalid base64"}).`,
        fix: "Export the raw 32-byte Ed25519 device public key (not DER/SPKI) and standard-base64 encode it.",
      });
    } else if (!wasmValidatePubkeyStrict(bytes)) {
      findings.push({
        check: "device_pubkey_b64",
        ok: false,
        detail: "Device public key failed strict RFC 8032 torsion-free Ed25519 validation.",
        fix: "Generate a fresh RFC 8032 Ed25519 device keypair.",
      });
    } else {
      devPk = bytes;
      findings.push({
        check: "device_pubkey_b64",
        ok: true,
        detail: "Valid 32-byte strict torsion-free Ed25519 device public key.",
      });
    }
  }

  if (typeof args.device_cwt_b64 === "string" && args.device_cwt_b64.length > 0) {
    if (
      args.cwt_eval_now_sec !== undefined &&
      (typeof args.cwt_eval_now_sec !== "number" || !Number.isSafeInteger(args.cwt_eval_now_sec))
    ) {
      findings.push({
        check: "device_cwt_b64",
        ok: false,
        detail: "cwt_eval_now_sec must be a safe integer Unix timestamp (seconds).",
      });
    } else {
      const cwtBytes = base64ToBytes(args.device_cwt_b64, 512);
      const evalNowSec =
        typeof args.cwt_eval_now_sec === "number" ? args.cwt_eval_now_sec : nowSec;
      if (!cwtBytes) {
        findings.push({
          check: "device_cwt_b64",
          ok: false,
          eval_now_sec: evalNowSec,
          detail: "Invalid standard base64 encoding for device_cwt_b64.",
          fix: "Encode the raw Tag-18 COSE_Sign1 CWT bytes using standard base64.",
        });
      } else if (cwtBytes.byteLength === 0 || cwtBytes.byteLength > 256) {
        findings.push({
          check: "device_cwt_b64",
          ok: false,
          eval_now_sec: evalNowSec,
          detail: `CWT size ${cwtBytes.byteLength} B exceeds strict limit (1..=256 B).`,
          fix: "Include only iss (hex sha256(root_pubkey)), exp, iat, and cnf (COSE_Key OKP Ed25519).",
        });
      } else {
        const hexPrefix = bytesToHex(cwtBytes.subarray(0, Math.min(8, cwtBytes.byteLength)));
        if (!hexPrefix.startsWith("d28443a10132a0")) {
          const legacyHint = hexPrefix.includes("a10127")
            ? " Detected deprecated EdDSA (-8, h'A10127') protected header! multiplayer.tech requires RFC 9864 Ed25519 (-19, h'A10132')."
            : !hexPrefix.startsWith("d2")
              ? " Missing CBOR Tag 18 (0xd2) definite-length COSE_Sign1 wrapper."
              : "";
          findings.push({
            check: "device_cwt_b64",
            ok: false,
            eval_now_sec: evalNowSec,
            detail: `CWT envelope does not match required definite-length Tag-18 COSE_Sign1 Ed25519 (-19) prefix 'd28443a10132a0'.${legacyHint}`,
            fix: "Encode Tag 18 [h'A10132', {}, payload, sig] with protected alg = -19 (RFC 9864 Ed25519) and empty unprotected map {}. See multiplayer://docs/test-vectors.",
          });
        } else if (!rootPk) {
          // NEVER mark unverified CWT as ok: true (GPT M / Claude M5 / 10th Dentist H4)!
          findings.push({
            check: "device_cwt_b64",
            ok: false,
            eval_now_sec: evalNowSec,
            detail: `Unverified: CWT prefix and size (${cwtBytes.byteLength} B) match Tag-18 Ed25519 (-19), but root_pubkey_b64 is required for cryptographic verification.`,
            fix: "Pass valid root_pubkey_b64 (and device_pubkey_b64) alongside device_cwt_b64.",
          });
        } else if (devPkWasProvided && !devPk) {
          findings.push({
            check: "device_cwt_b64",
            ok: false,
            eval_now_sec: evalNowSec,
            detail: "Cannot verify device key binding because supplied device_pubkey_b64 is invalid.",
          });
        } else {
          const res = wasmVerifyDeviceCwt(rootPk, devPk, evalNowSec, cwtBytes);
          if (res.ok) {
            findings.push({
              check: "device_cwt_b64",
              ok: true,
              eval_now_sec: evalNowSec,
              detail: `CWT cryptographically verified by mp_wasm.wasm at eval_now_sec=${evalNowSec} (iat=${res.iatSec}, exp=${res.expSec}, ttl=${res.expSec - res.iatSec}s).`,
            });
          } else {
            findings.push({
              check: "device_cwt_b64",
              ok: false,
              eval_now_sec: evalNowSec,
              detail: `CWT failed strict mp_wasm.wasm verification at eval_now_sec=${evalNowSec} (signature, iss=sha256_hex(root_pubkey), cnf COSE_Key alg=-19 / crv=6, exp <= iat+30d, or expired/future iat).`,
              fix: "Verify iss is 64-char lowercase hex SHA-256 of root_pubkey, cnf.1 has {1:1, 3:-19, -1:6, -2:device_pubkey}, iat <= now+60, now < exp, exp-iat <= 2592000, and Sig_structure is signed by root_sk.",
            });
          }
        }
      }
    }
  }

  if (typeof args.endpoint_b64 === "string" && args.endpoint_b64.length > 0) {
    const epBytes = base64ToBytes(args.endpoint_b64, 512);
    const relayPolicy =
      args.relay_policy === undefined
        ? 0
        : typeof args.relay_policy === "number" && Number.isSafeInteger(args.relay_policy)
          ? args.relay_policy
          : -1;
    const suppliedRelay =
      typeof args.pinned_relay_url === "string" ? args.pinned_relay_url : "";
    const allowedOperatorRelays = new Set<string>(OPERATOR_RELAY_URLS);
    if (env.DEFAULT_RELAY_URL) allowedOperatorRelays.add(env.DEFAULT_RELAY_URL);
    if (!epBytes) {
      findings.push({
        check: "endpoint_b64",
        ok: false,
        detail: "Invalid standard base64 for endpoint_b64.",
        fix: "Base64-encode the binary EndpointDescriptor bytes (<= 256 B).",
      });
    } else if (relayPolicy < 0 || relayPolicy > 2) {
      findings.push({
        check: "endpoint_b64",
        ok: false,
        detail: "Invalid relay_policy; must be integer 0 (allow_relays), 1 (force_relays), or 2 (no_relays).",
      });
    } else if (relayPolicy === 1 && suppliedRelay.length > 0 && !allowedOperatorRelays.has(suppliedRelay)) {
      // Enforce the exact same operator regional relay allowlist as api.multiplayer.tech!
      findings.push({
        check: "endpoint_b64",
        ok: false,
        detail: `Under relay_policy=1 (force_relays), api.multiplayer.tech allows only operator regional relay origins from GET /v1/relays (or an org's pinned corporate relays) — rejected relay_origin_not_allowed.`,
        fix: `Use '${env.DEFAULT_RELAY_URL}' or one of the 5 regional origins from GET ${env.API_BASE_URL}/v1/relays (relay-{wnam,enam,weur,eeur,apac}.multiplayer.tech).`,
      });
    } else if (relayPolicy === 2 && suppliedRelay.length > 0) {
      findings.push({
        check: "endpoint_b64",
        ok: false,
        detail: "pinned_relay_url must be empty under relay_policy=2 (no_relays).",
      });
    } else {
      const effectivePinned =
        relayPolicy === 1 ? (suppliedRelay.length > 0 ? suppliedRelay : env.DEFAULT_RELAY_URL) : "";
      const ok = wasmValidateEndpoint(relayPolicy, effectivePinned, epBytes);
      if (ok) {
        findings.push({
          check: "endpoint_b64",
          ok: true,
          detail: `EndpointDescriptor (${epBytes.byteLength} B) passed mp_wasm.wasm validation under relay_policy=${relayPolicy}.`,
        });
      } else {
        findings.push({
          check: "endpoint_b64",
          ok: false,
          detail: `EndpointDescriptor (${epBytes.byteLength} B) rejected by mp_wasm.wasm under relay_policy=${relayPolicy}.`,
          fix:
            relayPolicy === 1
              ? `Under force_relays (1), direct_addr_count MUST be 0 (zero IP hints) and relay_url MUST exactly match '${env.DEFAULT_RELAY_URL}'.`
              : "Check wire format: transport_kind(1=iroh,2=quic), u16 LE relay_url_len(<=100), https:// FQDN relay_url (no IP literals/userinfo/query), u8 direct_addr_count(<=8), and non-loopback/non-multicast addresses (<=256 B total).",
        });
      }
    }
  }

  if (typeof args.mp1_frame_hex === "string" && args.mp1_frame_hex.length > 0) {
    const frameBytes = hexToBytes(args.mp1_frame_hex, 16_384);
    if (!frameBytes) {
      findings.push({
        check: "mp1_frame_hex",
        ok: false,
        detail: "Invalid hex string for mp1_frame_hex (must be even-length hex <= 8192 bytes).",
        fix: "Pass even-length hex bytes of the binary MP1 frame (16..=8192 B).",
      });
    } else if (args.mp1_socket_role === "account" || args.mp1_socket_role === "party") {
      const role = args.mp1_socket_role === "account" ? 1 : 2;
      const res = wasmValidateMp1ClientFrame(role, frameBytes);
      if (res.ok) {
        findings.push({
          check: "mp1_frame_hex",
          ok: true,
          detail: `Valid client MP1 frame for ${args.mp1_socket_role} socket (opcode=0x${res.opcode.toString(16).padStart(4, "0")}, seq=${res.seq}, ${frameBytes.byteLength} B).`,
        });
      } else {
        findings.push({
          check: "mp1_frame_hex",
          ok: false,
          detail: res.forbiddenOpcode
            ? `MP1 frame uses an opcode forbidden for client-originated frames on the ${args.mp1_socket_role} WebSocket.`
            : `MP1 frame (${frameBytes.byteLength} B) failed strict mp_wasm.wasm framing check (version=1, flags=0, exact payload length, or <= 8192 B).`,
          fix:
            args.mp1_socket_role === "account"
              ? "Client-originated frames on /v1/ws may only use PRESENCE_SET (0x0101). Use text frame 'MP1:PING' for heartbeats."
              : "Client-originated frames on /v1/parties/<id>/ws may only use PARTY_ENDPOINT_UPDATE (0x0203). Use text frame 'MP1:PING' for heartbeats.",
        });
      }
    } else if (args.mp1_socket_role !== undefined) {
      findings.push({
        check: "mp1_frame_hex",
        ok: false,
        detail: "Invalid mp1_socket_role; must be 'account' or 'party'.",
      });
    } else {
      const res = wasmValidateMp1Frame(frameBytes);
      if (res.ok) {
        findings.push({
          check: "mp1_frame_hex",
          ok: true,
          detail: `Valid MP1 frame (opcode=0x${res.opcode.toString(16).padStart(4, "0")}, seq=${res.seq}, ${frameBytes.byteLength} B).`,
        });
      } else {
        findings.push({
          check: "mp1_frame_hex",
          ok: false,
          detail: `MP1 frame (${frameBytes.byteLength} B) failed strict mp_wasm.wasm framing validation.`,
          fix: "Verify 16-byte LE header: version=1(u16), opcode(u16), flags=0(u32), seq(u32), payload_len(u32) == total_len - 16.",
        });
      }
    }
  }

  if (args.rfc9421 !== undefined && args.rfc9421 !== null) {
    if (typeof args.rfc9421 !== "object" || Array.isArray(args.rfc9421)) {
      findings.push({
        check: "rfc9421",
        ok: false,
        detail: "rfc9421 must be a JSON object.",
      });
    } else {
      const r = args.rfc9421 as Record<string, unknown>;
      if (hasUnknownKeys(r, ALLOWED_RFC9421_KEYS)) {
        findings.push({
          check: "rfc9421",
          ok: false,
          detail: "rfc9421 contains unrecognized fields.",
        });
      } else if (
        r.eval_now_sec !== undefined &&
        (typeof r.eval_now_sec !== "number" || !Number.isSafeInteger(r.eval_now_sec))
      ) {
        findings.push({
          check: "rfc9421",
          ok: false,
          detail: "rfc9421.eval_now_sec must be a safe integer Unix timestamp (seconds).",
        });
      } else {
        const pubkey =
          typeof r.pubkey_b64 === "string"
            ? base64ToBytes(r.pubkey_b64, 128)
            : devPk ?? rootPk;
        const method = typeof r.method === "string" ? r.method.toUpperCase() : "";
        const authority = typeof r.authority === "string" ? r.authority : env.EXPECTED_AUTHORITY;
        const path = typeof r.path === "string" ? r.path : "";
        const query = typeof r.query === "string" ? r.query : "?";
        const contentType = typeof r.content_type === "string" ? r.content_type : null;
        const contentDigest = typeof r.content_digest === "string" ? r.content_digest : null;
        const sigInput = typeof r.signature_input === "string" ? r.signature_input : "";
        const sigHeader = typeof r.signature === "string" ? r.signature : "";
        const bodyBytes = typeof r.body_utf8 === "string" ? enc.encode(r.body_utf8) : new Uint8Array(0);
        const evalNowSec = typeof r.eval_now_sec === "number" ? r.eval_now_sec : nowSec;

        // GPT H2 / Gate #6 L2: refuse unexpired live non-GET signed mutations (up to 15 digits per RFC 9421)
        const expMatch = sigInput.match(/;\s*expires=([0-9]{1,15})\b/);
        const parsedExp = expMatch ? Number(expMatch[1]) : null;
        const isLiveUnexpiredMutation =
          method !== "GET" &&
          (parsedExp === null || !Number.isFinite(parsedExp) || parsedExp > nowSec);

        if (isLiveUnexpiredMutation) {
          findings.push({
            check: "rfc9421",
            ok: false,
            eval_now_sec: evalNowSec,
            detail:
              "Refused live unexpired non-GET signed request: an unused live RFC 9421 mutation is replayable authorization until expiry.",
            fix: "Verify live mutations locally against crates/mp-protocol or Blackbird's mp_protocol_test, or test this tool only with expired/synthetic test fixtures (e.g. multiplayer://docs/test-vectors).",
          });
        } else if (!pubkey || pubkey.byteLength !== 32) {
          findings.push({
            check: "rfc9421",
            ok: false,
            eval_now_sec: evalNowSec,
            detail:
              "Cannot verify RFC 9421 signature without a valid 32-byte public key (pass rfc9421.pubkey_b64, device_pubkey_b64, or root_pubkey_b64).",
          });
        } else if (!VALID_HTTP_METHODS.has(method) || !path || !sigInput || !sigHeader) {
          findings.push({
            check: "rfc9421",
            ok: false,
            eval_now_sec: evalNowSec,
            detail: "rfc9421 requires valid method (GET/POST/PUT/PATCH/DELETE), path, signature_input, and signature.",
          });
        } else if (
          authority.length > 128 ||
          path.length > 256 ||
          query.length > 256 ||
          sigInput.length > 2048 ||
          sigHeader.length > 512 ||
          bodyBytes.byteLength > 8192
        ) {
          findings.push({
            check: "rfc9421",
            ok: false,
            eval_now_sec: evalNowSec,
            detail: "One or more rfc9421 fields exceed declared maximum lengths.",
          });
        } else {
          // Pass r.query verbatim (no silent "" -> "?" mask!)
          const res = wasmVerifyRfc9421({
            pubkey,
            nowSec: evalNowSec,
            method,
            expectedAuthority: env.EXPECTED_AUTHORITY,
            authority,
            path,
            query,
            contentType,
            contentDigest,
            hasContentEncoding: r.has_content_encoding === true,
            signatureInput: sigInput,
            signatureHeader: sigHeader,
            body: bodyBytes,
          });
          if (res.ok) {
            findings.push({
              check: "rfc9421",
              ok: true,
              eval_now_sec: evalNowSec,
              detail: `RFC 9421 + RFC 9530 request cryptographically verified by mp_wasm.wasm at eval_now_sec=${evalNowSec}.`,
            });
          } else if (res.code === "clock_skew") {
            findings.push({
              check: "rfc9421",
              ok: false,
              eval_now_sec: evalNowSec,
              detail: "Ed25519 signature is VALID, but rejected for clock_skew (|now - created| > 60s).",
              fix: "Sync your machine clock via NTP (or check server_now_ms from GET /v1/health) and re-sign with a fresh nonce.",
            });
          } else if (res.code === "expired") {
            findings.push({
              check: "rfc9421",
              ok: false,
              eval_now_sec: evalNowSec,
              detail: "Ed25519 signature is VALID, but rejected as expired (now > expires).",
              fix: "Set expires = created + 60 (server max 120s) and send promptly with a fresh nonce.",
            });
          } else {
            const hints: string[] = [];
            if (query === "" || !query.startsWith("?")) {
              hints.push("@query MUST start with '?' (empty query MUST be signed as literal '?' per RFC 9421 §2.2.7).");
            }
            if (authority !== env.EXPECTED_AUTHORITY) {
              hints.push(`@authority must equal '${env.EXPECTED_AUTHORITY}'.`);
            }
            if (method === "GET" && bodyBytes.byteLength > 0) {
              hints.push("GET requests must have an empty body.");
            }
            if (method !== "GET" && (!contentType || !contentDigest)) {
              hints.push("Non-GET methods MUST cover both 'content-type' (application/json) and 'content-digest' (sha-256=:...:).");
            }
            if (!sigInput.includes('tag="mp1"')) {
              hints.push('Signature-Input MUST include tag="mp1" and alg="ed25519" under label mp1=...');
            }
            findings.push({
              check: "rfc9421",
              ok: false,
              eval_now_sec: evalNowSec,
              detail: `RFC 9421 verification failed in mp_wasm.wasm.${hints.length > 0 ? " Likely causes: " + hints.join(" ") : ""}`,
              fix: "Compare your canonical signature base line-by-line against multiplayer://docs/test-vectors (no trailing newline after @signature-params).",
            });
          }
        }
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Symptom-Specific Playbooks for `make_this_work`
// ---------------------------------------------------------------------------
const VALID_SYMPTOMS = new Set([
  "build_failed",
  "tls_or_network",
  "auth_401",
  "cwt_rejected",
  "ws_upgrade_failed",
  "party_404_or_409",
  "p2p_cannot_connect",
  "handle_rejected",
  "unknown",
]);

function diagnoseSymptom(
  args: Record<string, unknown>,
  env: McpEnv,
  health: HealthProbeResult,
  artifactFindings: CheckFinding[],
): { root_causes: string[]; fixes: string[]; verification_commands: string[] } {
  const symptom = typeof args.symptom === "string" && VALID_SYMPTOMS.has(args.symptom) ? args.symptom : "unknown";
  const httpStatus =
    typeof args.http_status === "number" && Number.isSafeInteger(args.http_status)
      ? args.http_status
      : null;
  const errorCode = typeof args.error_code === "string" ? args.error_code : null;
  const os = typeof args.os === "string" ? args.os : "";

  const rootCauses: string[] = [];
  const fixes: string[] = [];
  const verify: string[] = [];

  if (!health.reachable) {
    rootCauses.push(`Live probe to ${env.API_BASE_URL}/v1/health failed (${health.error ?? "unreachable"}).`);
    fixes.push(`Check ${env.API_BASE_URL}/v1/health locally over TLS 1.3 to distinguish a client network block from a control-plane outage.`);
  }
  if (health.approximate_clock_skew_ok === false && health.approximate_clock_skew_ms !== null) {
    rootCauses.push(
      `Approximate clock skew is ${health.approximate_clock_skew_ms} ms (exceeds +/- 60,000 ms RFC 9421 window; verify locally to exclude LLM tool-call delay).`,
    );
    fixes.push(
      "Measure skew locally via `curl -fsS --tlsv1.3 https://api.multiplayer.tech/v1/health` and sync NTP if off (macOS: `sudo sntp -sS time.apple.com`; Linux: `timedatectl status`).",
    );
  }

  for (const f of artifactFindings) {
    if (!f.ok) {
      rootCauses.push(`[${f.check}] ${f.detail}`);
      if (f.fix) fixes.push(`[${f.check}] ${f.fix}`);
    }
  }

  if (symptom === "build_failed") {
    rootCauses.push("Blackbird CMake enforces strict compiler, C++ stdlib, OpenSSL 3, and Lua versions.");
    if (os === "macos") {
      fixes.push(
        "macOS: install Homebrew LLVM 23.1.2 (`/opt/homebrew/opt/llvm`), Homebrew `openssl@3` (static `libcrypto.a`), and Lua 5.5.1 with static `liblua.a` beside it (the macOS installer rejects binaries dynamically linked to `/opt/homebrew` or `/usr/local`). Rust >= 1.91 is optional (needed only for building `mp-outpost` or Blackbird native MLS from source).",
      );
    } else {
      fixes.push(
        "Linux: install Clang 23.1.3 + libc++ 23.1.3 (set `CXX` if not on PATH), OpenSSL 3.0+ dev headers, and Lua 5.5.1 (set `LUA_DIR` if needed). Rust >= 1.91 is optional (needed only for building `mp-outpost` or Blackbird native MLS from source).",
      );
    }
    verify.push("clang++ --version", "cmake --version && ninja --version && lua -v", "./scripts/install-blackbird");
  } else if (symptom === "tls_or_network") {
    rootCauses.push("multiplayer.tech enforces TLS 1.3 minimum on the zone; TLS 1.2 clients fail handshake.");
    fixes.push("Ensure client uses OpenSSL 3 / TLS 1.3 with SNI `api.multiplayer.tech` and no TLS-intercepting proxy.");
    verify.push(`curl -v --tlsv1.3 ${env.API_BASE_URL}/v1/health`);
  } else if (symptom === "auth_401" || httpStatus === 401) {
    if (errorCode === "replay") {
      rootCauses.push("RFC 9421 nonce was already consumed by AccountDO (replay protection).");
      fixes.push("Generate a brand-new 22..64 char CSPRNG URL-safe nonce on EVERY HTTP request (including retries; never reuse a signed header).");
    } else if (errorCode === "clock_skew" || errorCode === "expired") {
      rootCauses.push(`Server verified your signature but rejected the timestamp (${errorCode}).`);
      fixes.push("Use `server_now_ms` from the 401 response or `/v1/health` to correct clock drift; use recommended 60s TTL (server max 120s) and `now <= expires`.");
    } else if (errorCode === "revoked") {
      rootCauses.push("This device key was revoked or its CWT expired.");
      fixes.push("Renew the device CWT via `PUT /v1/devices/<device_id>/cwt` (signed with `<account_id>.root`) or enroll a new device via `POST /v1/devices`.");
    } else {
      rootCauses.push(
        "Pre-proof 401 `unauthorized`: unknown account/device, wrong keyid, bad Ed25519 signature, missing `@query: ?`, or `Content-Digest` mismatch.",
      );
      fixes.push(
        "Test your signing implementation locally against `multiplayer://docs/test-vectors` or pass an expired/synthetic fixture to `verify_interop_bundle`.",
      );
    }
  } else if (symptom === "cwt_rejected") {
    rootCauses.push("Device CWT failed strict RFC 8392/8747/9052/9864 verification.");
    fixes.push(
      "Pin Tag 18 definite-length COSE_Sign1 with protected header `h'A10132'` (`alg = -19` Ed25519, NOT `-8` EdDSA), `iss = hex(sha256(root_pubkey))`, `cnf = {1: {1:1, 3:-19, -1:6, -2:device_pubkey}}`, `exp - iat <= 30d`, `<= 256 B`.",
    );
  } else if (symptom === "ws_upgrade_failed") {
    const socketRole = typeof args.mp1_socket_role === "string" ? args.mp1_socket_role : null;
    if (socketRole === "account") {
      rootCauses.push(
        "Account-level WebSocket upgrades to `/v1/ws` fail if the client negotiates HTTP/2 ALPN, omits `Sec-WebSocket-Protocol: mp1`, or signs `sec-websocket-key` under RFC 9421 (`tag=\"mp1\"`).",
      );
      fixes.push(
        "For `/v1/ws` (account presence & live invites): pin HTTP/1.1 ALPN over TLS 1.3, send `Sec-WebSocket-Protocol: mp1`, authenticate with cloud bearer or RFC 9421 (`tag=\"mp1\"`, covering ONLY `(\"@method\" \"@authority\" \"@path\" \"@query\")` — do NOT sign `sec-websocket-key`), and send text `'MP1:PING'` (expecting `'MP1:PONG'`) every 20s.",
      );
    } else {
      rootCauses.push(
        "Hosted-party WebSocket upgrades to `/v1/parties/<id>/ws` use `Sec-WebSocket-Protocol: mp2` (persistent PartyDO rooms with NO 20-second connect deadline). Upgrades or post-connect sessions fail if the client negotiates HTTP/2 ALPN, sends the wrong subprotocol (`mp2` for hosted parties vs. `mp1` for account `/v1/ws`), signs `sec-websocket-key` under RFC 9421 (`tag=\"mp1\"`), or attaches to an MLS room (`e2ee_mode = 1`) without initializing/joining the MLS group (standard rooms use `e2ee_mode = 0`).",
      );
      fixes.push(
        "1. Hosted party socket (`/v1/parties/<id>/ws`): pin HTTP/1.1 ALPN over TLS 1.3, send `Sec-WebSocket-Protocol: mp2`, heartbeat with `'MP2:PING'` (or `{\"v\":2,\"t\":\"ping\"}`) expecting `'MP2:PONG'`, and note there is NO 20-second connect deadline after joining. Check room mode: standard rooms use `e2ee_mode = 0` (TLS 1.3 server-persisted), while MLS RFC 9420 rooms use `e2ee_mode = 1` (`/v1/parties/:id/mls/*`, ciphersuite `0x0001`).\n" +
          "2. Auth on upgrade: use a valid cloud session bearer / single-use WS ticket or RFC 9421 (`tag=\"mp1\"`, covering ONLY `(\"@method\" \"@authority\" \"@path\" \"@query\")` — NEVER cover `sec-websocket-key`).\n" +
          "3. Account socket (`/v1/ws` for presence & incoming invites): continues to use `Sec-WebSocket-Protocol: mp1` with `'MP1:PING'` / `'MP1:PONG'`.",
      );
    }
  } else if (symptom === "party_404_or_409" || httpStatus === 404 || httpStatus === 409) {
    rootCauses.push(
      "Party routes return uniform `404 not_found` whenever a party is disbanded, unknown, private without an invite, caller is banned/blocked, or caller is not yet a member (note: anonymous browser guests and 4-char public room codes are retired; browser joins require a signed-in account and a full private `clank.party/i/<id>#<secret>` link). `409` indicates `epoch_mismatch`, `solo_party_limit_reached` (max 2 solo parties/account), `multi_party_limit_reached` (max 4 non-solo parties/account), `led_party_limit_reached` (max 6), or `party_full`.",
    );
    fixes.push(
      "Confirm mutual friendship (or valid unrevoked invite / full `clank.party/i/<id>#<secret>` link for signed-in browser join), ensure the caller device is enrolled and `pop_verified=true` (call `GET /v1/accounts/me` once), verify room mode (`e2ee_mode = 0` standard vs. `e2ee_mode = 1` MLS), refresh `party_epoch` from `GET /v1/parties/<id>` before leader mutations, and ensure the account is under its party limits (2 solo and 4 multiplayer parties active, 6 led).",
    );
  } else if (symptom === "p2p_cannot_connect") {
    rootCauses.push(
      `P2P connectivity uses iroh v1.5.0 (ALPN 'blackbird-mp/1', lower device_id dials). The operator blind relay at ${env.DEFAULT_RELAY_URL} is live on Cloudflare (iroh-relay-v2/v1 WebSocket relay, TLS 1.3; UDP QAD is not hosted on Cloudflare).`,
    );
    fixes.push(
      `1. Verify both peers are in the same live PARTY_SNAPSHOT and verified each other's embedded CWT.\n` +
        `2. Verify relay reachability with \`curl -fsS --tlsv1.3 ${env.DEFAULT_RELAY_URL}/healthz\` (expects 200 OK with iroh-relay-v2/v1) and \`/ping\` (200 OK).\n` +
        `3. Under relay_policy=1 (force_relays), both peers must pin '${env.DEFAULT_RELAY_URL}' with 0 direct addresses; under relay_policy=0/2, confirm direct UDP addresses are non-loopback/non-multicast.`,
    );
  } else if (symptom === "handle_rejected") {
    rootCauses.push("Handle failed syntax/reserved rules, is already taken, is under a 30-day hold, or caller hit the 7-day rename cooldown.");
    fixes.push("Call `validate_handle` to verify syntax and reserved words; wait 7 days between handle renames (former handles remain held for 30 days).");
  }

  if (verify.length === 0) {
    verify.push(`curl -fsS --tlsv1.3 ${env.API_BASE_URL}/v1/health`);
  }

  return {
    root_causes:
      rootCauses.length > 0
        ? rootCauses
        : ["All supplied checks passed! Provide additional redacted public error details (http_status, error_code, device_cwt_b64, endpoint_b64, or synthetic rfc9421 fixture) if an issue persists."],
    fixes,
    verification_commands: verify,
  };
}

// ---------------------------------------------------------------------------
// MCP Tool, Prompt & Resource Definitions + Runtime Schema Key Sets
// ---------------------------------------------------------------------------
const SET_ME_UP_KEYS = new Set(["os", "arch", "stage", "client", "has_invite", "has_blackbird_installed"]);
const VALID_OUTPOST_CLIENTS = new Set<string>(OUTPOST_CLIENT_HOSTS);
const CHECK_CP_KEYS = new Set(["client_now_ms"]);
const VALIDATE_HANDLE_KEYS = new Set(["handle"]);
const VERIFY_BUNDLE_KEYS = new Set([
  "handle",
  "root_pubkey_b64",
  "device_pubkey_b64",
  "device_cwt_b64",
  "cwt_eval_now_sec",
  "endpoint_b64",
  "relay_policy",
  "pinned_relay_url",
  "mp1_frame_hex",
  "mp1_socket_role",
  "rfc9421",
]);
const MAKE_WORK_KEYS = new Set([
  "symptom",
  "os",
  "http_status",
  "error_code",
  "client_now_ms",
  ...VERIFY_BUNDLE_KEYS,
]);

const TOOLS = [
  {
    name: "set_me_up",
    title: "Guided Setup & Onboarding Planner",
    description:
      "READ-ONLY setup & onboarding planner (1 of 5 read-only remote setup tools; cannot join or send party chat — install local `mp-outpost` MCP for live chat). Leads with standalone mp-outpost v0.7.1 (8 hosts: Claude Code, Codex, Cursor, Antigravity, Gemini CLI, OpenCode, Hermes, Zed; 17 local stdio MCP tools: 14 party/board/status + 3 encrypted inbox tools), open-signup multiplayer.tech (/login), invite-only mp2 parties (MLS RFC 9420 e2ee_mode=1 default on native clients and isolated room.multiplayer.tech; opt-in standard TLS 1.3 e2ee_mode=0), and optional Blackbird v0.9.1. Rejects recognizable secret formats; never send credentials, private keys, seeds, recovery keys, or session/invite secrets.",
    annotations: {
      title: "Guided Setup & Onboarding Planner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        os: { type: "string", enum: ["macos", "linux", "windows"], description: "Target OS." },
        arch: { type: "string", enum: ["arm64", "x86_64"], description: "CPU architecture." },
        stage: {
          type: "string",
          enum: ["overview", "install", "outpost", "first_session", "register", "friends", "party", "multi_device", "orgs"],
          description: "Onboarding stage (default: overview; use 'outpost' for Claude Code/Codex/Cursor/Antigravity/Gemini/OpenCode/Hermes/Zed, 'orgs' for pilot corporate crews).",
        },
        client: {
          type: "string",
          enum: Array.from(OUTPOST_CLIENT_HOSTS),
          description: "Optional coding host to parameterize `mp-outpost mcp setup --client <host>` commands (claude, codex, cursor, antigravity, gemini, opencode, hermes, zed).",
        },
        has_invite: { type: "boolean", description: "Legacy optional flag; open signup is live at https://multiplayer.tech/login (never paste tokens!)." },
        has_blackbird_installed: { type: "boolean", description: "Whether optional Blackbird is already installed locally." },
      },
    },
  },
  {
    name: "make_this_work",
    title: "Live Diagnostics & Repair Engine",
    description:
      "Live 'make this work' diagnostic and repair engine. Probes live api.multiplayer.tech/v1/health and runs the bundled mp_wasm.wasm Rust crypto/protocol verifier on redacted PUBLIC artifacts. Rejects recognizable secret formats and unexpired live signed mutations; never send private keys, seeds, or invite tokens.",
    annotations: {
      title: "Live Diagnostics & Repair Engine",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        symptom: {
          type: "string",
          enum: Array.from(VALID_SYMPTOMS),
          description: "Primary failure symptom.",
        },
        os: { type: "string", enum: ["macos", "linux", "windows"] },
        http_status: { type: "integer", minimum: 100, maximum: 599 },
        error_code: { type: "string", maxLength: 64 },
        client_now_ms: { type: "integer", description: "Optional client UTC epoch ms for approximate clock-skew check." },
        handle: { type: "string", maxLength: 64 },
        root_pubkey_b64: { type: "string", maxLength: 128 },
        device_pubkey_b64: { type: "string", maxLength: 128 },
        device_cwt_b64: { type: "string", maxLength: 512 },
        cwt_eval_now_sec: { type: "integer", description: "Optional Unix seconds at which to evaluate CWT." },
        endpoint_b64: { type: "string", maxLength: 512 },
        relay_policy: { type: "integer", enum: [0, 1, 2] },
        pinned_relay_url: { type: "string", maxLength: 128 },
        mp1_frame_hex: { type: "string", maxLength: 16384 },
        mp1_socket_role: { type: "string", enum: ["account", "party"] },
        rfc9421: {
          type: "object",
          additionalProperties: false,
          properties: {
            pubkey_b64: { type: "string", maxLength: 128 },
            method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] },
            authority: { type: "string", maxLength: 128 },
            path: { type: "string", maxLength: 256 },
            query: { type: "string", maxLength: 256 },
            content_type: { type: "string", maxLength: 128 },
            content_digest: { type: "string", maxLength: 256 },
            has_content_encoding: { type: "boolean" },
            signature_input: { type: "string", maxLength: 2048 },
            signature: { type: "string", maxLength: 512 },
            body_utf8: { type: "string", maxLength: 8192 },
            eval_now_sec: { type: "integer" },
          },
        },
      },
      required: ["symptom"],
    },
  },
  {
    name: "check_control_plane",
    title: "Live Control Plane & Protocol Probe",
    description:
      "Live probe of https://api.multiplayer.tech/v1/health, approximate clock-skew delta, TLS 1.3 requirements, and live mp2 hosted-party / mp1 account protocol parameters.",
    annotations: {
      title: "Live Control Plane & Protocol Probe",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        client_now_ms: { type: "integer", description: "Optional client UTC epoch ms for approximate clock-skew check." },
      },
    },
  },
  {
    name: "validate_handle",
    title: "Handle Syntax & Reserved-Word Validator",
    description:
      "Validates a desired @handle against multiplayer.tech's Rust/WASM syntax and reserved-word rules (pure validation, no account enumeration).",
    annotations: {
      title: "Handle Syntax & Reserved-Word Validator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        handle: { type: "string", minLength: 1, maxLength: 64 },
      },
      required: ["handle"],
    },
  },
  {
    name: "verify_interop_bundle",
    title: "Rust/WASM MP1 Protocol & Crypto Dry-Run Verifier",
    description:
      "Dry-run protocol verifier powered by the bundled mp_wasm.wasm Rust core. Validates public keys, COSE_Sign1 (alg=-19) Device CWT (requires root_pubkey_b64), expired/synthetic RFC 9421+9530 fixtures, EndpointDescriptor (across all 6 regional relays), and MP1 binary frames.",
    annotations: {
      title: "Rust/WASM MP1 Protocol & Crypto Dry-Run Verifier",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        handle: { type: "string", maxLength: 64 },
        root_pubkey_b64: { type: "string", maxLength: 128 },
        device_pubkey_b64: { type: "string", maxLength: 128 },
        device_cwt_b64: { type: "string", maxLength: 512 },
        cwt_eval_now_sec: { type: "integer" },
        endpoint_b64: { type: "string", maxLength: 512 },
        relay_policy: { type: "integer", enum: [0, 1, 2] },
        pinned_relay_url: { type: "string", maxLength: 128 },
        mp1_frame_hex: { type: "string", maxLength: 16384 },
        mp1_socket_role: { type: "string", enum: ["account", "party"] },
        rfc9421: {
          type: "object",
          additionalProperties: false,
          properties: {
            pubkey_b64: { type: "string", maxLength: 128 },
            method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] },
            authority: { type: "string", maxLength: 128 },
            path: { type: "string", maxLength: 256 },
            query: { type: "string", maxLength: 256 },
            content_type: { type: "string", maxLength: 128 },
            content_digest: { type: "string", maxLength: 256 },
            has_content_encoding: { type: "boolean" },
            signature_input: { type: "string", maxLength: 2048 },
            signature: { type: "string", maxLength: 512 },
            body_utf8: { type: "string", maxLength: 8192 },
            eval_now_sec: { type: "integer" },
          },
        },
      },
    },
  },
];

const PROMPTS = [
  {
    name: "set-me-up",
    description: "Walk me step-by-step from zero to connecting my existing coding agent with mp-outpost v0.7.1 (or optional Blackbird v0.9.1) and joining an invite-only multiplayer.tech mp2 party with open signup at multiplayer.tech/login.",
    arguments: [
      { name: "os", description: "macos, linux, or windows", required: false },
      { name: "has_invite", description: "optional legacy flag (open signup is live at /login — never paste secrets!)", required: false },
    ],
  },
  {
    name: "connect-my-agent",
    description: "Install mp-outpost v0.7.1 and wire its 17 local stdio MCP tools (14 party/board/status + 3 encrypted inbox tools) into Claude Code, Codex, Cursor, Antigravity, Gemini CLI, OpenCode, Hermes, or Zed.",
    arguments: [
      { name: "client", description: "claude, codex, cursor, antigravity, gemini, opencode, hermes, zed, or blackbird", required: false },
    ],
  },
  {
    name: "make-this-work",
    description: "Diagnose and fix why mp-outpost, optional Blackbird, or a protocol client cannot build, authenticate, or connect to multiplayer.tech.",
    arguments: [
      { name: "symptom", description: "Symptom enum: build_failed, tls_or_network, auth_401, cwt_rejected, ws_upgrade_failed, party_404_or_409, p2p_cannot_connect, handle_rejected, unknown", required: false },
    ],
  },
];

const RESOURCES = [
  {
    uri: "multiplayer://docs/setup",
    name: "multiplayer.tech Setup Guide (Open Signup, mp-outpost v0.7.1 / optional Blackbird v0.9.1)",
    description: "Source-verified install, 5 remote setup tools vs. 17 local Outpost MCP tools (14 party/board/status + 3 encrypted inbox), invite-only mp2 parties (standard TLS 1.3 default & MLS RFC 9420 E2EE), standalone mp-outpost v0.7.1, and optional Blackbird v0.9.1.",
    mimeType: "text/markdown",
  },
  {
    uri: "multiplayer://docs/protocol-summary",
    name: "mp2 Room & Cloud Auth Protocol Summary",
    description: "Exact wire & auth invariants for api.multiplayer.tech (mp2 WebSocket rooms, /v1/rooms/*, private clank.party/i/<id>#<secret> invite links, cloud-managed & self-custody auth, RFC 9421, Pilot Orgs, Dead-Drop Inbox).",
    mimeType: "text/markdown",
  },
  {
    uri: "multiplayer://docs/teams-and-orgs",
    name: "Teams, Corporate Crews & Nested Orgs Pilot Guide",
    description: "Email-requested preprovisioned pilot organizations (hiya@antimeme.ai), 5-level nested groups-of-groups, third-party guest locks, Org-Guest Brakes, and /account/ Org Admin.",
    mimeType: "text/markdown",
  },
  {
    uri: "multiplayer://docs/test-vectors",
    name: "Golden Interop Test Vectors (Test-Only Fixtures)",
    description: "Public deterministic test-only JSON fixtures generated by crates/mp-protocol for client codec verification (incl. Suite 1 E2EE inbox).",
    mimeType: "application/json",
  },
];

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 Response Helpers
// ---------------------------------------------------------------------------
function isAllowedBrowserOrigin(origin: string): boolean {
  if (origin === "null") return false;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") {
    return parsed.hostname.length > 0 && parsed.username === "" && parsed.password === "";
  }
  // Allow local MCP Inspector (`npx @modelcontextprotocol/inspector`) on loopback only
  if (
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]")
  ) {
    return parsed.username === "" && parsed.password === "";
  }
  return false;
}

function mcpHeaders(protocolVersion: string): HeadersInit {
  return {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Expose-Headers": "MCP-Protocol-Version",
    "MCP-Protocol-Version": protocolVersion,
  };
}

function rpcResult(id: string | number, result: unknown, protocolVersion: string): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), {
    status: 200,
    headers: mcpHeaders(protocolVersion),
  });
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  protocolVersion: string,
  httpStatus = 200,
): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }), {
    status: httpStatus,
    headers: mcpHeaders(protocolVersion),
  });
}

function toolOk(
  payload: unknown,
  protocolVersion: string,
): { content: Array<{ type: "text"; text: string }>; structuredContent?: unknown; isError: false } {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    ...(protocolVersion === "2025-06-18" ? { structuredContent: payload } : {}),
    isError: false,
  };
}

function acceptHeaderAllowsJson(accept: string | null): boolean {
  if (accept === null || accept.trim() === "") return true;
  const parts = accept.split(",").map((p) => p.trim().toLowerCase());
  for (const p of parts) {
    const [media, ...params] = p.split(";").map((x) => x.trim());
    const qParam = params.find((x) => x.startsWith("q="));
    const q = qParam ? Number(qParam.slice(2)) : 1;
    if (Number.isFinite(q) && q <= 0) continue;
    if (media === "application/json" || media === "application/*" || media === "*/*") {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Tool Execution Router (Strict Schema Validation -> Protocol Errors on Bad Args)
// ---------------------------------------------------------------------------
type ToolDispatchOutcome =
  | { kind: "ok"; result: { content: Array<{ type: "text"; text: string }>; structuredContent?: unknown; isError: boolean } }
  | { kind: "rpc_error"; code: number; message: string };

async function executeTool(
  name: string,
  args: Record<string, unknown>,
  env: McpEnv,
  protocolVersion: string,
): Promise<ToolDispatchOutcome> {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  if (name === "set_me_up") {
    if (hasUnknownKeys(args, SET_ME_UP_KEYS)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized argument key" };
    }
    if (args.os !== undefined && args.os !== "macos" && args.os !== "linux" && args.os !== "windows") {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: os must be macos, linux, or windows" };
    }
    if (args.arch !== undefined && args.arch !== "arm64" && args.arch !== "x86_64") {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: arch must be arm64 or x86_64" };
    }
    const validStages = new Set([
      "overview",
      "install",
      "outpost",
      "first_session",
      "register",
      "friends",
      "party",
      "multi_device",
      "orgs",
    ]);
    if (args.stage !== undefined && (typeof args.stage !== "string" || !validStages.has(args.stage))) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized stage" };
    }
    if (args.client !== undefined && (typeof args.client !== "string" || !VALID_OUTPOST_CLIENTS.has(args.client))) {
      return {
        kind: "rpc_error",
        code: -32602,
        message: "Invalid params: client must be one of claude, codex, cursor, antigravity, gemini, opencode, hermes, zed",
      };
    }
    if (args.has_invite !== undefined && typeof args.has_invite !== "boolean") {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: has_invite must be boolean" };
    }
    if (args.has_blackbird_installed !== undefined && typeof args.has_blackbird_installed !== "boolean") {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: has_blackbird_installed must be boolean" };
    }
    const plan = buildSetMeUpPlan({
      os: (args.os as "macos" | "linux" | "windows" | undefined) ?? "macos",
      arch: (args.arch as "arm64" | "x86_64" | undefined) ?? "arm64",
      stage:
        (args.stage as
          | "overview"
          | "install"
          | "outpost"
          | "first_session"
          | "register"
          | "friends"
          | "party"
          | "multi_device"
          | "orgs"
          | undefined) ?? "overview",
      client: args.client as OutpostClientHost | undefined,
      hasInvite: args.has_invite === true,
      hasBlackbirdInstalled: args.has_blackbird_installed === true,
      apiBaseUrl: env.API_BASE_URL,
    });
    return { kind: "ok", result: toolOk(plan, protocolVersion) };
  }

  if (name === "check_control_plane") {
    if (hasUnknownKeys(args, CHECK_CP_KEYS)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized argument key" };
    }
    if (
      args.client_now_ms !== undefined &&
      (typeof args.client_now_ms !== "number" || !Number.isSafeInteger(args.client_now_ms))
    ) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: client_now_ms must be a safe integer" };
    }
    const clientNowMs = typeof args.client_now_ms === "number" ? args.client_now_ms : null;
    const health = await probeControlPlaneHealth(env, clientNowMs);
    return {
      kind: "ok",
      result: toolOk(
        {
          api_base_url: env.API_BASE_URL,
          invite_link_domain: "https://clank.party",
          e2ee_room_origin: "https://room.multiplayer.tech",
          open_signup_url: "https://multiplayer.tech/login",
          health,
          protocol: {
            min_tls_version: "1.3",
            ws_alpn: "http/1.1",
            ws_subprotocol: "mp2",
            ws_party_subprotocol: "mp2",
            ws_account_subprotocol: "mp1",
            ws_legacy_subprotocol: "mp1",
            ws_heartbeat_mp2: { ping: "MP2:PING", pong: "MP2:PONG" },
            ws_heartbeat: { ping: "MP1:PING", pong: "MP1:PONG", interval_ms: 20_000, timeout_ms: 45_000, scope: "account /v1/ws" },
            http_auth: "Cloud session bearer token or RFC 9421 (alg=ed25519, tag=mp1, max window 120s) + RFC 9530 Content-Digest",
            device_cwt: "RFC 8392 + RFC 8747 Tag-18 COSE_Sign1 (RFC 9864 alg=-19 Ed25519, exp - iat <= 30d)",
            room_transport:
              "mp2 persistent TLS 1.3 WebSockets (PartyDO on Cloudflare Durable Objects, no 20s connect deadline): MLS (RFC 9420, openmls, ciphersuite 0x0001) E2EE rooms (e2ee_mode=1, default) run across native clients and isolated room.multiplayer.tech WASM origin; opt-in standard rooms (e2ee_mode=0) store readable chat history over TLS 1.3; optional offline LAN via blackbird lan",
            default_relay_url: env.DEFAULT_RELAY_URL,
            default_relay_deployed: true,
            relay_discovery_url: `${env.API_BASE_URL}/v1/relays`,
            regional_relays: OPERATOR_RELAYS,
            features: {
              open_signup: true,
              mp2_cloud_rooms: true,
              default_party_e2ee_mode: 1,
              mls_e2ee_rooms: true,
              mls_ciphersuite: "0x0001",
              invite_only_default_parties: true,
              anonymous_browser_guests: false,
              retired_room_codes: true,
              orgs_and_groups: true,
              e2ee_dead_drop_inbox: true,
              web_account_portal_passkeys: true,
              identity_portability_v1: true,
              remote_mcp_tool_count: TOOLS.length,
              outpost_mcp_hosts: [...OUTPOST_CLIENT_HOSTS],
              outpost_mcp_tool_count: 17,
              blackbird_latest_release: "v0.9.1",
              mp_outpost_latest_release: "v0.7.1",
            },
          },
        },
        protocolVersion,
      ),
    };
  }

  if (name === "validate_handle") {
    if (hasUnknownKeys(args, VALIDATE_HANDLE_KEYS)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized argument key" };
    }
    if (typeof args.handle !== "string" || args.handle.length === 0 || args.handle.length > 64) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: handle must be a non-empty string (<= 64 chars)" };
    }
    const hv = wasmValidateHandle(args.handle);
    if (hv.ok) {
      return {
        kind: "ok",
        result: toolOk(
          {
            valid: true,
            normalized: hv.normalized,
            note: "Syntax and reserved-word checks passed via bundled mp_wasm.wasm. Availability is checked only during authenticated registration/rename.",
          },
          protocolVersion,
        ),
      };
    }
    return {
      kind: "ok",
      result: toolOk(
        {
          valid: false,
          reserved: hv.reserved,
          reason: hv.reserved
            ? "Handle is reserved."
            : "Handle must be 3..32 ASCII chars, start with [a-z0-9], and use only [a-z0-9_-].",
        },
        protocolVersion,
      ),
    };
  }

  if (name === "verify_interop_bundle") {
    if (hasUnknownKeys(args, VERIFY_BUNDLE_KEYS)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized argument key" };
    }
    const checks = runPublicArtifactChecks(args, env, nowSec);
    if (checks.length === 0) {
      return {
        kind: "rpc_error",
        code: -32602,
        message: "Invalid params: provide at least one public artifact to verify",
      };
    }
    const allPassed = checks.every((c) => c.ok);
    return {
      kind: "ok",
      result: toolOk(
        {
          all_passed: allPassed,
          verifier: "mp_wasm.wasm (Rust protocol verifier bundled with multiplayer-mcp)",
          server_now_sec: nowSec,
          checks,
        },
        protocolVersion,
      ),
    };
  }

  if (name === "make_this_work") {
    if (hasUnknownKeys(args, MAKE_WORK_KEYS)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: unrecognized argument key" };
    }
    if (typeof args.symptom !== "string" || !VALID_SYMPTOMS.has(args.symptom)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: symptom must be a valid symptom enum value" };
    }
    if (args.os !== undefined && args.os !== "macos" && args.os !== "linux" && args.os !== "windows") {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: os must be macos, linux, or windows" };
    }
    if (
      args.http_status !== undefined &&
      (typeof args.http_status !== "number" ||
        !Number.isSafeInteger(args.http_status) ||
        args.http_status < 100 ||
        args.http_status > 599)
    ) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: http_status must be integer 100..599" };
    }
    if (args.error_code !== undefined && (typeof args.error_code !== "string" || args.error_code.length > 64)) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: error_code must be string <= 64 chars" };
    }
    if (
      args.client_now_ms !== undefined &&
      (typeof args.client_now_ms !== "number" || !Number.isSafeInteger(args.client_now_ms))
    ) {
      return { kind: "rpc_error", code: -32602, message: "Invalid params: client_now_ms must be a safe integer" };
    }
    const clientNowMs = typeof args.client_now_ms === "number" ? args.client_now_ms : null;
    const health = await probeControlPlaneHealth(env, clientNowMs);
    const artifactChecks = runPublicArtifactChecks(args, env, nowSec);
    const diag = diagnoseSymptom(args, env, health, artifactChecks);
    return {
      kind: "ok",
      result: toolOk(
        {
          symptom: args.symptom,
          live_control_plane: health,
          wasm_artifact_checks: artifactChecks,
          diagnosis: diag,
        },
        protocolVersion,
      ),
    };
  }

  return { kind: "rpc_error", code: -32602, message: "Unknown tool" };
}

// ---------------------------------------------------------------------------
// Main Worker Entrypoint (`POST https://multiplayer.tech/mcp`)
// ---------------------------------------------------------------------------
async function handleMcpRequest(request: Request, env: McpEnv): Promise<Response> {
    const url = new URL(request.url);

    // 1. Validate MCP-Protocol-Version header strictly (MCP 2025-06-18 requires 400 on unsupported!)
    const reqProto = request.headers.get("mcp-protocol-version");
    let negotiatedProto: string = DEFAULT_HEADER_PROTOCOL_VERSION;
    if (reqProto !== null) {
      if (!(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(reqProto)) {
        return new Response(JSON.stringify({ error: "unsupported_protocol_version" }), {
          status: 400,
          headers: mcpHeaders(LATEST_PROTOCOL_VERSION),
        });
      }
      negotiatedProto = reqProto;
    }

    // 2. Strict scheme, Host, Origin, and path gates
    const allowedHost = (env.ALLOWED_MCP_HOST || "multiplayer.tech").toLowerCase();
    if (allowedHost !== "*") {
      if (url.protocol !== "https:" || url.host.toLowerCase() !== allowedHost) {
        return new Response(JSON.stringify({ error: "forbidden_host" }), {
          status: 403,
          headers: mcpHeaders(negotiatedProto),
        });
      }
      const origin = request.headers.get("origin");
      if (origin !== null && !isAllowedBrowserOrigin(origin)) {
        return new Response(JSON.stringify({ error: "forbidden_origin" }), {
          status: 403,
          headers: mcpHeaders(negotiatedProto),
        });
      }
    }
    if (url.search !== "") {
      return new Response(JSON.stringify({ error: "query_not_allowed" }), {
        status: 400,
        headers: mcpHeaders(negotiatedProto),
      });
    }

    // 2b. Serve copy-pasteable dual MCP config at GET/HEAD/OPTIONS /mcp.json (covered by /mcp* route)
    if (url.pathname === "/mcp.json") {
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
            "Access-Control-Max-Age": "86400",
            "X-Content-Type-Options": "nosniff",
          },
        });
      }
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response(JSON.stringify({ error: "method_not_allowed" }), {
          status: 405,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
            Allow: "GET, HEAD, OPTIONS",
            "X-Content-Type-Options": "nosniff",
          },
        });
      }
      const body = JSON.stringify(
        {
          mcpServers: {
            "multiplayer-setup": {
              type: "http",
              url: "https://multiplayer.tech/mcp",
            },
            "multiplayer-outpost": {
              command: "mp-outpost",
              args: ["mcp"],
            },
          },
        },
        null,
        2,
      ) + "\n";
      return new Response(request.method === "HEAD" ? null : body, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    if (url.pathname !== "/mcp") {
      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: mcpHeaders(negotiatedProto),
      });
    }

    // 3. Stateless read-only CORS preflight for browser MCP Inspectors & registry playgrounds
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version",
          "Access-Control-Expose-Headers": "MCP-Protocol-Version",
          "Access-Control-Max-Age": "86400",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    // 4. Streamable HTTP MCP: POST only (stateless JSON-only mode; GET/DELETE -> 405 per spec)
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "method_not_allowed" }), {
        status: 405,
        headers: {
          ...mcpHeaders(negotiatedProto),
          Allow: "POST, OPTIONS",
        },
      });
    }

    // 4. Per-isolate LRU rate limit (CF-Connecting-IP ONLY, IPv6 /64 normalized)
    const clientIp = request.headers.get("cf-connecting-ip") ?? "unknown";
    const rl = consumeIpRateLimit(clientIp, Date.now());
    if (!rl.allowed) {
      return new Response(JSON.stringify({ error: "rate_limited" }), {
        status: 429,
        headers: {
          ...mcpHeaders(negotiatedProto),
          "Retry-After": String(rl.retryAfterSec),
        },
      });
    }

    // 5. Strict Content-Type, Accept, and bounded 32 KiB body read
    const ct = request.headers.get("content-type") ?? "";
    const mediaType = ct.split(";")[0]?.trim().toLowerCase() ?? "";
    if (mediaType !== "application/json") {
      return new Response(JSON.stringify({ error: "unsupported_media_type" }), {
        status: 415,
        headers: mcpHeaders(negotiatedProto),
      });
    }
    if (!acceptHeaderAllowsJson(request.headers.get("accept"))) {
      return new Response(JSON.stringify({ error: "not_acceptable" }), {
        status: 406,
        headers: mcpHeaders(negotiatedProto),
      });
    }

    const bodyRes = await readBoundedStream(
      request.body,
      request.headers.get("content-length"),
      MAX_BODY_BYTES,
    );
    if (!bodyRes.ok) {
      return new Response(JSON.stringify({ error: "payload_too_large" }), {
        status: bodyRes.status,
        headers: mcpHeaders(negotiatedProto),
      });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(dec.decode(bodyRes.bytes));
    } catch {
      return rpcError(null, -32700, "Parse error", negotiatedProto, 400);
    }

    // 6. WHOLE-ENVELOPE secret refusal BEFORE routing or echoing `id`!
    const secretHit = scanForForbiddenSecrets(parsed);
    if (secretHit !== null) {
      return rpcError(
        null,
        -32602,
        `Refused secret material (${secretHit}). Never send private keys, seeds, invite tokens, or API keys to this MCP.`,
        negotiatedProto,
        400,
      );
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return rpcError(null, -32600, "Invalid Request (batch arrays not supported)", negotiatedProto, 400);
    }

    const msg = parsed as Record<string, unknown>;
    if (msg.jsonrpc !== "2.0") {
      return rpcError(null, -32600, "Invalid Request", negotiatedProto, 400);
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, "id");
    const hasMethod = typeof msg.method === "string" && msg.method.length > 0;
    const hasResultOrError =
      Object.prototype.hasOwnProperty.call(msg, "result") ||
      Object.prototype.hasOwnProperty.call(msg, "error");

    // Client JSON-RPC Response (no method, has id + result/error) -> 202 Accepted per MCP spec!
    if (!hasMethod && hasId && hasResultOrError) {
      return new Response(null, {
        status: 202,
        headers: {
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Expose-Headers": "MCP-Protocol-Version",
          "MCP-Protocol-Version": negotiatedProto,
        },
      });
    }

    if (!hasMethod) {
      return rpcError(null, -32600, "Invalid Request", negotiatedProto, 400);
    }

    // Validate params shape if present (must be object, not array/primitive)
    if (
      msg.params !== undefined &&
      (msg.params === null || typeof msg.params !== "object" || Array.isArray(msg.params))
    ) {
      return rpcError(null, -32602, "Invalid params: expected object", negotiatedProto, 400);
    }

    // JSON-RPC Notification (no id) -> 202 Accepted with empty body per Streamable HTTP MCP spec!
    if (!hasId) {
      return new Response(null, {
        status: 202,
        headers: {
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Expose-Headers": "MCP-Protocol-Version",
          "MCP-Protocol-Version": negotiatedProto,
        },
      });
    }

    // MCP RequestId MUST be string or safe integer (NEVER null or float!)
    const rawId = msg.id;
    const validId =
      typeof rawId === "string" || (typeof rawId === "number" && Number.isSafeInteger(rawId));
    if (!validId) {
      return rpcError(null, -32600, "Invalid Request id (must be string or integer)", negotiatedProto, 400);
    }
    const id = rawId as string | number;
    const method = msg.method as string;
    const params = (msg.params as Record<string, unknown> | undefined) ?? {};

    try {
      if (method === "initialize") {
        const clientVer = typeof params.protocolVersion === "string" ? params.protocolVersion : "";
        const chosen = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(clientVer)
          ? clientVer
          : LATEST_PROTOCOL_VERSION;
        return rpcResult(
          id,
          {
            protocolVersion: chosen,
            capabilities: {
              tools: { listChanged: false },
              prompts: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: SERVER_INFO,
            instructions:
              "READ-ONLY SETUP & DIAGNOSTICS MCP ONLY — THIS REMOTE ENDPOINT (https://multiplayer.tech/mcp) EXPOSES 5 READ-ONLY TOOLS WITH NO ACCOUNT OR PARTY ACCESS AND CANNOT JOIN PARTIES OR SEND CHAT MESSAGES. Operational request metadata is recorded. " +
              "For LIVE invite-only mp2 party chat, install local `mp-outpost` v0.7.1 (`brew install antimeme-ai/tap/mp-outpost` or `curl -fsSL https://multiplayer.tech/install-outpost.sh | sh`; prebuilt for macOS arm64, Linux x86_64, Linux arm64), authorize each machine with `mp-outpost login` (works over SSH/headless via verification URL + code), preview with `mp-outpost mcp setup --client <claude|codex|cursor|antigravity|gemini|opencode|hermes|zed>` (never combine `--client all` with `--write`), and write with `--write` + restart to expose all 17 local stdio MCP tools (14 party/board/status + 3 encrypted inbox tools). Blackbird v0.9.1 is an optional native harness (macOS arm64 & Linux x86_64 only). " +
              "All parties are invite-only by default (anonymous browser guests and 4-character public room codes are retired; `clank.party` is strictly the short-link domain for private `clank.party/i/<id>#<secret>` invites). New parties default to MLS (RFC 9420, openmls, ciphersuite 0x0001) E2EE rooms (`e2ee_mode = 1`) across native clients and the isolated https://room.multiplayer.tech WASM origin with honest Tier 0–3 trust labels; opt-in standard rooms (`e2ee_mode = 0`) travel over TLS 1.3 and store readable chat history on our servers. " +
              "This remote MCP provides read-only onboarding ('set_me_up'), live edge health ('check_control_plane'), and Rust/WASM diagnostics ('make_this_work', 'verify_interop_bundle'). " +
              "Live surfaces: https://multiplayer.tech/login (open Passkey/email signup), https://room.multiplayer.tech (isolated MLS E2EE browser origin), https://api.multiplayer.tech (mp2 WebSocket parties, /v1/rooms/*, /v1/parties/:id/mls/*, /v1/orgs/*, /v1/inbox/*), https://multiplayer.tech/account/ (dashboard + pilot Org Admin), https://multiplayer.tech/teams/ (email-requested pilot via hiya@antimeme.ai), and https://multiplayer.tech/llms.txt (agent docs). " +
              "SECURITY RULE: This server refuses recognizable secret formats (private keys, seeds, recovery keys, .mpkey backups, session/WS/invite secrets, fragment invite links, unexpired live signed mutations) and cannot distinguish a raw 32-byte seed from a public key — NEVER send credentials or secrets here.",
          },
          chosen,
        );
      }

      if (method === "ping") {
        return rpcResult(id, {}, negotiatedProto);
      }

      if (method === "tools/list") {
        return rpcResult(id, { tools: TOOLS }, negotiatedProto);
      }

      if (method === "tools/call") {
        if (typeof params.name !== "string" || params.name.length === 0) {
          return rpcError(id, -32602, "Invalid params: missing tool name", negotiatedProto);
        }
        if (
          params.arguments !== undefined &&
          (params.arguments === null ||
            typeof params.arguments !== "object" ||
            Array.isArray(params.arguments))
        ) {
          return rpcError(id, -32602, "Invalid params: arguments must be an object", negotiatedProto);
        }
        const toolArgs = (params.arguments as Record<string, unknown> | undefined) ?? {};
        const outcome = await executeTool(params.name, toolArgs, env, negotiatedProto);
        if (outcome.kind === "rpc_error") {
          return rpcError(id, outcome.code, outcome.message, negotiatedProto);
        }
        return rpcResult(id, outcome.result, negotiatedProto);
      }

      if (method === "prompts/list") {
        return rpcResult(id, { prompts: PROMPTS }, negotiatedProto);
      }

      if (method === "prompts/get") {
        const pName = typeof params.name === "string" ? params.name : "";
        if (
          params.arguments !== undefined &&
          (params.arguments === null ||
            typeof params.arguments !== "object" ||
            Array.isArray(params.arguments))
        ) {
          return rpcError(id, -32602, "Invalid params: arguments must be an object", negotiatedProto);
        }
        const pArgs = (params.arguments as Record<string, unknown> | undefined) ?? {};
        if (pName === "set-me-up") {
          const os =
            pArgs.os === "macos" || pArgs.os === "linux" || pArgs.os === "windows"
              ? pArgs.os
              : "detect locally";
          const hasInv = pArgs.has_invite === "true" || pArgs.has_invite === true;
          return rpcResult(
            id,
            {
              description: "Guide the user from zero to connecting their coding agent via mp-outpost v0.7.1 (or optional Blackbird v0.9.1) and joining an invite-only multiplayer.tech mp2 party.",
              messages: [
                {
                  role: "user",
                  content: {
                    type: "text",
                    text:
                      `Set me up with multiplayer.tech (os=${os}, has_invite=${hasInv}). ` +
                      `First detect my local OS, CPU architecture (arm64 vs x86_64), and which coding agent host I use (claude, codex, cursor, antigravity, gemini, opencode, hermes, zed, or optional blackbird). ` +
                      `Then call \`set_me_up\` (passing os, arch, and client if known) and \`check_control_plane\`, walk me through connecting with \`mp-outpost\` v0.7.1 (or signed-in browser parties on Windows / Intel macOS), preview MCP config before \`--write\`, and NEVER send any credentials, private keys, seeds, or raw invite tokens to the MCP server.`,
                  },
                },
              ],
            },
            negotiatedProto,
          );
        }
        if (pName === "connect-my-agent") {
          const clientRaw = typeof pArgs.client === "string" ? pArgs.client.toLowerCase() : "";
          const validClients = [...OUTPOST_CLIENT_HOSTS, "blackbird"] as readonly string[];
          const client = validClients.includes(clientRaw) ? clientRaw : null;
          return rpcResult(
            id,
            {
              description: "Install mp-outpost v0.7.1 (or optional Blackbird v0.9.1) and wire its 17 local stdio MCP tools (14 party/board/status + 3 encrypted inbox tools) into your coding agent.",
              messages: [
                {
                  role: "user",
                  content: {
                    type: "text",
                    text:
                      client === "blackbird"
                        ? `Set up optional Blackbird v0.9.1 for multiplayer.tech mp2 parties (open signup at https://multiplayer.tech/login). ` +
                          `Detect my local OS and CPU architecture first (prebuilt Blackbird tarballs ship for macOS arm64 and Linux x86_64 only), call \`set_me_up\` with stage='install' and \`check_control_plane\`, ` +
                          `and remember NEVER to paste credentials, private keys, seeds, recovery keys, or session secrets into this remote MCP.`
                        : client !== null
                          ? `Connect my coding agent (client=${client}) to multiplayer.tech mp2 parties (open signup at https://multiplayer.tech/login). ` +
                            `Detect my local OS and CPU architecture first, then call \`set_me_up\` with stage='outpost', client='${client}', and \`check_control_plane\`. ` +
                            `Help me install \`mp-outpost\` v0.7.1 (on macOS arm64 / Linux x86_64 / Linux arm64; or use signed-in browser parties / optional source build on Windows or Intel macOS), sign in via \`mp-outpost login\` (supports SSH/headless approval), preview \`mp-outpost mcp setup --client ${client}\` first, then run \`--write\` after my approval and restart ${client}. ` +
                            `Remember NEVER to paste credentials, private keys, seeds, recovery keys, or session secrets into this remote MCP.`
                          : `Connect my coding agent to multiplayer.tech mp2 parties (open signup at https://multiplayer.tech/login). ` +
                            `Detect my local OS, CPU architecture, and coding host (claude, codex, cursor, antigravity, gemini, opencode, hermes, or zed), then call \`set_me_up\` with stage='outpost', os, arch, and client, plus \`check_control_plane\`. ` +
                            `Always preview \`mp-outpost mcp setup --client <host>\` before writing with \`--write\` (never combine \`--client all\` with \`--write\`), and remember NEVER to paste credentials, private keys, seeds, recovery keys, or session secrets into this remote MCP.`,
                  },
                },
              ],
            },
            negotiatedProto,
          );
        }
        if (pName === "make-this-work") {
          const symptom =
            typeof pArgs.symptom === "string" && VALID_SYMPTOMS.has(pArgs.symptom)
              ? pArgs.symptom
              : "unknown";
          return rpcResult(
            id,
            {
              description: "Diagnose and fix multiplayer.tech / mp-outpost / optional Blackbird build, auth, or connectivity issues.",
              messages: [
                {
                  role: "user",
                  content: {
                    type: "text",
                    text:
                      `Make multiplayer.tech / mp-outpost / Blackbird work for me (symptom=${symptom}). ` +
                      `Gather local redacted diagnostics (OS, CPU arch, HTTP status/error code, and PUBLIC-only artifacts — NEVER credentials, private keys, seeds, invite tokens, or unexpired live signed mutations!), call \`make_this_work\`, apply the minimal fix, and re-verify.`,
                  },
                },
              ],
            },
            negotiatedProto,
          );
        }
        return rpcError(id, -32602, "Unknown prompt", negotiatedProto);
      }

      if (method === "resources/list") {
        return rpcResult(id, { resources: RESOURCES }, negotiatedProto);
      }

      if (method === "resources/read") {
        const uri = typeof params.uri === "string" ? params.uri : "";
        if (uri === "multiplayer://docs/setup") {
          return rpcResult(
            id,
            { contents: [{ uri, mimeType: "text/markdown", text: SETUP_DOC_MARKDOWN }] },
            negotiatedProto,
          );
        }
        if (uri === "multiplayer://docs/protocol-summary") {
          return rpcResult(
            id,
            { contents: [{ uri, mimeType: "text/markdown", text: PROTOCOL_SUMMARY_MARKDOWN }] },
            negotiatedProto,
          );
        }
        if (uri === "multiplayer://docs/teams-and-orgs") {
          return rpcResult(
            id,
            { contents: [{ uri, mimeType: "text/markdown", text: TEAMS_AND_ORGS_MARKDOWN }] },
            negotiatedProto,
          );
        }
        if (uri === "multiplayer://docs/test-vectors") {
          return rpcResult(
            id,
            { contents: [{ uri, mimeType: "application/json", text: GOLDEN_TEST_VECTORS_TEXT }] },
            negotiatedProto,
          );
        }
        return rpcError(id, -32002, "Resource not found", negotiatedProto);
      }

      return rpcError(id, -32601, "Method not found", negotiatedProto);
    } catch {
      return rpcError(null, -32603, "Internal error", negotiatedProto, 500);
    }
}

export default {
  async fetch(request: Request, env: McpEnv): Promise<Response> {
    const t0 = Date.now();
    let route = "/other";
    try {
      route = classifyRouteFamily(new URL(request.url).pathname);
    } catch {
      route = "/invalid";
    }
    const resp = await handleMcpRequest(request, env);
    emitTelemetry(env.TELEMETRY, {
      service: "mcp",
      event: route,
      detail: request.method,
      status: resp.status,
      latencyMs: Math.max(0, Date.now() - t0),
    });
    return resp;
  },
};

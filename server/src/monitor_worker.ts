/**
 * Isolated zero-route Synthetic Uptime Monitor & Waitlist Alert Worker (`multiplayer-monitor`).
 *
 * Security & operational invariants (hardened through Roadmap v2 Design Tribunal):
 * - ZERO public HTTP routes (`workers_dev = false`, `fetch()` always returns `404`),
 *   ZERO D1 bindings, ZERO API secrets.
 * - Platform-locked `send_email` binding (`ALERT_EMAIL`) restricted strictly to
 *   the configured operator alert address (`ALERT_EMAIL_ADDRESS`).
 * - `compatibility_flags: ["global_fetch_strictly_public"]` ensures every synthetic
 *   probe exits and re-enters Cloudflare's public front door like an external client.
 * - Strongly consistent `MonitorDO` SQLite state (100% integer PKs per BLACKBIRD.md
 *   Tenet #6): alerts only on >=2 consecutive failures, flips `alerting` strictly AFTER
 *   `ALERT_EMAIL.send()` resolves (never silences alerts on transient send failure), and
 *   sends ONE recovery email when back up.
 * - `NotifyRpc` Service Binding (bound strictly to production Cloudflare Pages
 *   `functions/waitlist.js`) enforces both per-IP-prefix (3/hr) and global (10/hr + 1
 *   burst summary) caps so one abusive IP cannot blind global waitlist alerts.
 */

import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { emitTelemetry } from "./telemetry";

export interface MonitorEnv {
  MONITOR_DO: DurableObjectNamespace<MonitorDO>;
  ALERT_EMAIL: SendEmail;
  TELEMETRY?: AnalyticsEngineDataset;
  /** Optional PagerDuty Events API v2 integration routing key (dormant when unset). */
  PAGERDUTY_ROUTING_KEY?: string;
  /** Operator alert sender/recipient email address (configured via wrangler var/override). */
  ALERT_EMAIL_ADDRESS?: string;
  /** Optional incident runbook URL included in PagerDuty payloads. */
  RUNBOOK_URL?: string;
}

export const PAGERDUTY_EVENTS_V2_URL = "https://events.pagerduty.com/v2/enqueue";

export function pagerDutySeverityForCheck(checkId: number): "critical" | "error" {
  if (
    checkId === PROBE_IDS.API_HEALTH ||
    checkId === PROBE_IDS.PAGES_HOME ||
    checkId === PROBE_IDS.RELAY_PING
  ) {
    return "critical";
  }
  return "error";
}

export async function dispatchPagerDutyEvent(
  routingKey: string | undefined,
  action: "trigger" | "resolve",
  item: { checkId: number; label: string; detail: string; consecutiveFailures?: number; downtimeMs?: number },
  nowMs: number,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  const key = (routingKey ?? "").trim();
  if (!key) return false;
  const dedupKey = `multiplayer-tech-check-${item.checkId}`;
  const body =
    action === "trigger"
      ? {
          routing_key: key,
          event_action: "trigger",
          dedup_key: dedupKey,
          payload: {
            summary: sanitizeSubject(`[multiplayer.tech] ${item.label} failing (${item.detail})`),
            source: "multiplayer-monitor",
            severity: pagerDutySeverityForCheck(item.checkId),
            timestamp: new Date(nowMs).toISOString(),
            component: item.label,
            group: "multiplayer.tech",
            custom_details: {
              check_id: item.checkId,
              consecutive_failures: item.consecutiveFailures ?? 2,
              detail: item.detail.slice(0, 300),
              runbook: "https://github.com/antimeme-ai/multiplayer/blob/master/SECURITY.md",
            },
          },
        }
      : {
          routing_key: key,
          event_action: "resolve",
          dedup_key: dedupKey,
        };
  const resp = await fetchImpl(PAGERDUTY_EVENTS_V2_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
  });
  return resp.status >= 200 && resp.status < 300;
}

export interface ProbeOutcome {
  checkId: number;
  label: string;
  ok: boolean;
  detail: string;
  durationMs?: number;
}

export interface WaitlistSignupNotice {
  id: number | null;
  email: string;
  note: string;
  createdAt: string;
  ipPrefixHashHex: string;
}

export const ALERT_ADDRESS = "alerts@example.com";
export const ALERT_SENDER_NAME = "multiplayer.tech monitor";
export const MAX_WAITLIST_ALERTS_PER_HOUR_GLOBAL = 10;
export const MAX_WAITLIST_ALERTS_PER_HOUR_PER_IP = 3;
const PROBE_TIMEOUT_MS = 10_000;
const MAX_CLOCK_SKEW_MS = 30_000;
export const ONGOING_REMINDER_MS = 60 * 60 * 1000;

export const PROBE_IDS = {
  PAGES_HOME: 1,
  PAGES_DOWNLOADS: 2,
  API_HEALTH: 3,
  RELAY_PING: 4,
  PORTAL_LOGIN: 5,
  MCP_INIT: 6,
  RELAY_WNAM: 7,
  RELAY_ENAM: 8,
  RELAY_WEUR: 9,
  RELAY_EEUR: 10,
  RELAY_APAC: 11,
  API_RELAYS: 12,
  AGENT_DISCOVERY: 13,
} as const;

export function sanitizeSubject(raw: string): string {
  const cleaned = raw
    .replace(/[\r\n\x00-\x1f\x7f]+/g, " ")
    .replace(/[^\x20-\x7e]/g, "?")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, 128) || "multiplayer.tech alert";
}

/**
 * Folds lines so no line exceeds 760 characters (safely below RFC 5322's 998-octet
 * line limit even for multi-byte UTF-8 input) and strips NUL/control characters.
 */
export function foldPlainText(raw: string, maxLineChars = 240): string {
  const normalized = raw
    .replace(/\r\n?/g, "\n")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
  const out: string[] = [];
  for (const line of normalized.split("\n")) {
    if (line.length <= maxLineChars) {
      out.push(line);
      continue;
    }
    for (let i = 0; i < line.length; i += maxLineChars) {
      out.push(line.slice(i, i + maxLineChars));
    }
  }
  return out.join("\n");
}

function hexTo16Bytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  const out = new Uint8Array(16);
  if (/^[0-9a-f]{32}$/.test(clean)) {
    for (let i = 0; i < 16; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
  }
  return out;
}

function formatDuration(ms: number): string {
  const sec = Math.max(0, Math.round(ms / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const rem = sec % 60;
  return rem === 0 ? `${min}m` : `${min}m ${rem}s`;
}

export async function runSyntheticProbes(
  fetchImpl: typeof fetch = fetch,
  nowMs: number = Date.now(),
): Promise<ProbeOutcome[]> {
  const commonHeaders = { "user-agent": "multiplayer-monitor/1.0" };

  const run = async (
    checkId: number,
    label: string,
    fn: () => Promise<string>,
  ): Promise<ProbeOutcome> => {
    const t0 = Date.now();
    try {
      const detail = await fn();
      return { checkId, label, ok: true, detail, durationMs: Math.max(0, Date.now() - t0) };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        checkId,
        label,
        ok: false,
        detail: msg.slice(0, 300),
        durationMs: Math.max(0, Date.now() - t0),
      };
    }
  };

  return Promise.all([
    run(PROBE_IDS.PAGES_HOME, "Pages /", async () => {
      const resp = await fetchImpl("https://multiplayer.tech/", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const body = await resp.text();
      if (resp.status !== 200) throw new Error(`HTTP ${resp.status}`);
      if (!body.includes("Blackbird")) throw new Error("missing expected home marker");
      if (resp.headers.has("set-cookie")) throw new Error("unexpected Set-Cookie on /");
      return "200 OK (0 cookies)";
    }),

    run(PROBE_IDS.PAGES_DOWNLOADS, "Pages /downloads/ & /llms.txt", async () => {
      const resp = await fetchImpl("https://multiplayer.tech/downloads/", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const body = await resp.text();
      if (resp.status !== 200) throw new Error(`/downloads/ HTTP ${resp.status}`);
      if (!body.includes("SHA256SUMS.txt")) throw new Error("missing SHA256SUMS.txt");
      const llms = await fetchImpl("https://multiplayer.tech/llms.txt", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const llmsText = await llms.text();
      if (llms.status !== 200 || !llmsText.includes("https://multiplayer.tech/mcp")) {
        throw new Error(`/llms.txt HTTP ${llms.status}`);
      }
      return "200 OK (/downloads/ + /llms.txt)";
    }),

    run(PROBE_IDS.API_HEALTH, "API /v1/health", async () => {
      const resp = await fetchImpl("https://api.multiplayer.tech/v1/health", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (resp.status !== 200) throw new Error(`HTTP ${resp.status}`);
      const d = (await resp.json()) as { ok?: unknown; db_ok?: unknown; server_now_ms?: unknown };
      if (d.ok !== true || d.db_ok !== true || typeof d.server_now_ms !== "number") {
        throw new Error("invalid health JSON or db_ok != true");
      }
      const skew = Math.abs(nowMs - d.server_now_ms);
      if (skew > MAX_CLOCK_SKEW_MS) {
        throw new Error(`clock skew ${skew}ms exceeds ${MAX_CLOCK_SKEW_MS}ms`);
      }
      return `200 OK (db_ok=true, skew=${skew}ms)`;
    }),

    run(PROBE_IDS.RELAY_PING, "Relay /ping & /generate_204", async () => {
      const r1 = await fetchImpl("https://relay.multiplayer.tech/ping", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      await r1.text();
      if (r1.status !== 200) throw new Error(`/ping HTTP ${r1.status}`);
      const r2 = await fetchImpl("https://relay.multiplayer.tech/generate_204", {
        headers: { ...commonHeaders, "x-iroh-challenge": "probe123" },
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (r2.status !== 204) throw new Error(`/generate_204 HTTP ${r2.status}`);
      const chal = r2.headers.get("x-iroh-response");
      if (chal !== "response probe123") {
        throw new Error(`unexpected x-iroh-response=${chal ?? "(missing)"}`);
      }
      return "200 + 204 OK";
    }),

    run(PROBE_IDS.PORTAL_LOGIN, "Portal /account/login", async () => {
      const resp = await fetchImpl("https://multiplayer.tech/account/login", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const body = await resp.text();
      if (resp.status !== 200) throw new Error(`HTTP ${resp.status}`);
      if (
        !body.includes('id="mp-passkey-login-btn"') &&
        !/sign in with (?:a )?passkey/i.test(body)
      ) {
        throw new Error("missing passkey button");
      }
      if (!resp.headers.get("strict-transport-security") || !resp.headers.get("content-security-policy")) {
        throw new Error("missing HSTS/CSP");
      }
      if (resp.headers.get("x-frame-options") !== "DENY") {
        throw new Error(`x-frame-options=${resp.headers.get("x-frame-options") ?? "(missing)"}`);
      }
      return "200 OK (HSTS+CSP+DENY)";
    }),

    run(PROBE_IDS.MCP_INIT, "Remote MCP /mcp (init + WASM)", async () => {
      const mcpHeaders = {
        ...commonHeaders,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
      };
      const resp = await fetchImpl("https://multiplayer.tech/mcp", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "multiplayer-monitor", version: "1.1" },
          },
        }),
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (resp.status !== 200) throw new Error(`init HTTP ${resp.status}`);
      const d = (await resp.json()) as { result?: { serverInfo?: { name?: unknown } } };
      const srvName = d?.result?.serverInfo?.name;
      if (typeof srvName !== "string" || srvName.length === 0) {
        throw new Error("missing serverInfo.name");
      }
      // Also exercise compiled Rust mp_wasm.wasm every 5 minutes via validate_handle
      const wResp = await fetchImpl("https://multiplayer.tech/mcp", {
        method: "POST",
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "validate_handle", arguments: { handle: "Probe_01" } },
        }),
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (wResp.status !== 200) throw new Error(`wasm HTTP ${wResp.status}`);
      const wd = (await wResp.json()) as {
        result?: { structuredContent?: { valid?: unknown; normalized?: unknown } };
      };
      if (
        wd?.result?.structuredContent?.valid !== true ||
        wd?.result?.structuredContent?.normalized !== "probe_01"
      ) {
        throw new Error("mp_wasm validate_handle mismatch");
      }
      return `200 OK (${srvName} + mp_wasm)`;
    }),

    ...(
      [
        [PROBE_IDS.RELAY_WNAM, "Relay WNAM", "https://relay-wnam.multiplayer.tech"],
        [PROBE_IDS.RELAY_ENAM, "Relay ENAM", "https://relay-enam.multiplayer.tech"],
        [PROBE_IDS.RELAY_WEUR, "Relay WEUR", "https://relay-weur.multiplayer.tech"],
        [PROBE_IDS.RELAY_EEUR, "Relay EEUR", "https://relay-eeur.multiplayer.tech"],
        [PROBE_IDS.RELAY_APAC, "Relay APAC", "https://relay-apac.multiplayer.tech"],
      ] as const
    ).map(([id, label, origin]) =>
      run(id, `${label} /ping & /generate_204`, async () => {
        const r1 = await fetchImpl(`${origin}/ping`, {
          headers: commonHeaders,
          redirect: "manual",
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        });
        await r1.text();
        if (r1.status !== 200) throw new Error(`/ping HTTP ${r1.status}`);
        const r2 = await fetchImpl(`${origin}/generate_204`, {
          headers: { ...commonHeaders, "x-iroh-challenge": "probe123" },
          redirect: "manual",
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        });
        if (r2.status !== 204) throw new Error(`/generate_204 HTTP ${r2.status}`);
        if (r2.headers.get("x-iroh-response") !== "response probe123") {
          throw new Error("unexpected x-iroh-response");
        }
        return "200 + 204 OK";
      }),
    ),

    run(PROBE_IDS.API_RELAYS, "API /v1/relays (6 regional)", async () => {
      const resp = await fetchImpl("https://api.multiplayer.tech/v1/relays", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (resp.status !== 200) throw new Error(`HTTP ${resp.status}`);
      const d = (await resp.json()) as { relays?: unknown };
      if (!Array.isArray(d.relays) || d.relays.length !== 6) {
        throw new Error(`expected 6 relays, got ${Array.isArray(d.relays) ? d.relays.length : "invalid"}`);
      }
      return "200 OK (6 relays)";
    }),

    run(PROBE_IDS.AGENT_DISCOVERY, "Agent Accept:text/markdown & OpenAPI", async () => {
      const md = await fetchImpl("https://multiplayer.tech/", {
        headers: { ...commonHeaders, accept: "text/markdown" },
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const mdBody = await md.text();
      const ct = md.headers.get("content-type") ?? "";
      if (md.status !== 200 || !ct.includes("text/markdown")) {
        throw new Error(`Accept:text/markdown HTTP ${md.status} ct=${ct}`);
      }
      const trimmed = mdBody.trimStart();
      if (
        trimmed.toLowerCase().startsWith("<!doctype") ||
        !/^#\s+\S/.test(trimmed) ||
        !mdBody.includes("https://multiplayer.tech/")
      ) {
        throw new Error(`Accept:text/markdown unexpected body prefix=${trimmed.slice(0, 48)}`);
      }
      const oa = await fetchImpl("https://multiplayer.tech/openapi.json", {
        headers: commonHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (oa.status !== 200) throw new Error(`/openapi.json HTTP ${oa.status}`);
      const oaJson = (await oa.json()) as { openapi?: unknown };
      if (typeof oaJson.openapi !== "string") throw new Error("invalid openapi.json");
      return `200 OK (text/markdown + OpenAPI ${oaJson.openapi})`;
    }),
  ]);
}

export class MonitorDO extends DurableObject<MonitorEnv> {
  #initialized = false;

  #ensureSchema(): void {
    if (this.#initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS probe_state (
        check_id             INTEGER PRIMARY KEY CHECK (check_id >= 1),
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        alerting             INTEGER NOT NULL DEFAULT 0 CHECK (alerting IN (0, 1)),
        first_failed_at_ms   INTEGER,
        last_error           TEXT NOT NULL DEFAULT '',
        last_ok_at_ms        INTEGER
      );
      CREATE TABLE IF NOT EXISTS waitlist_alert_window (
        window_hour_id       INTEGER PRIMARY KEY,
        sent_count           INTEGER NOT NULL DEFAULT 0,
        burst_notified       INTEGER NOT NULL DEFAULT 0 CHECK (burst_notified IN (0, 1))
      );
      CREATE TABLE IF NOT EXISTS waitlist_ip_window (
        ip_window_id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_hash              BLOB NOT NULL CHECK (length(ip_hash) = 16),
        window_hour_id       INTEGER NOT NULL,
        sent_count           INTEGER NOT NULL DEFAULT 0,
        UNIQUE(ip_hash, window_hour_id)
      );
      CREATE TABLE IF NOT EXISTS incident_log (
        incident_id          INTEGER PRIMARY KEY AUTOINCREMENT,
        check_id             INTEGER NOT NULL CHECK (check_id >= 1),
        label                TEXT NOT NULL,
        opened_at_ms         INTEGER NOT NULL,
        resolved_at_ms       INTEGER,
        peak_failures        INTEGER NOT NULL DEFAULT 2,
        last_error           TEXT NOT NULL DEFAULT ''
      );
      CREATE INDEX IF NOT EXISTS idx_incident_log_open
        ON incident_log (check_id, resolved_at_ms);
    `);
    // Backward-compatible additive columns on existing live MonitorDO SQLite instances
    for (const stmt of [
      "ALTER TABLE probe_state ADD COLUMN last_duration_ms INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE probe_state ADD COLUMN last_reminded_at_ms INTEGER",
    ]) {
      try {
        this.ctx.storage.sql.exec(stmt);
      } catch {
        // Column already exists
      }
    }
    this.#initialized = true;
  }

  async recordProbeBatch(
    outcomes: ProbeOutcome[],
    nowMs: number,
  ): Promise<{
    newlyDown: Array<{ checkId: number; label: string; consecutiveFailures: number; detail: string }>;
    ongoingReminder: Array<{ checkId: number; label: string; downtimeMs: number; consecutiveFailures: number; detail: string }>;
    newlyRecovered: Array<{ checkId: number; label: string; downtimeMs: number; detail: string }>;
  }> {
    this.#ensureSchema();
    const currentHour = Math.floor(nowMs / 3_600_000);

    return this.ctx.storage.transactionSync(() => {
      // Prune old waitlist windows (>24h) and old resolved incidents (>90d)
      this.ctx.storage.sql.exec(
        "DELETE FROM waitlist_alert_window WHERE window_hour_id < ?",
        currentHour - 24,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM waitlist_ip_window WHERE window_hour_id < ?",
        currentHour - 24,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM incident_log WHERE resolved_at_ms IS NOT NULL AND resolved_at_ms < ?",
        nowMs - 90 * 86_400_000,
      );

      const newlyDown: Array<{
        checkId: number;
        label: string;
        consecutiveFailures: number;
        detail: string;
      }> = [];
      const ongoingReminder: Array<{
        checkId: number;
        label: string;
        downtimeMs: number;
        consecutiveFailures: number;
        detail: string;
      }> = [];
      const newlyRecovered: Array<{
        checkId: number;
        label: string;
        downtimeMs: number;
        detail: string;
      }> = [];

      for (const o of outcomes) {
        const durMs = Math.max(0, Math.round(o.durationMs ?? 0));
        const rows = this.ctx.storage.sql
          .exec(
            "SELECT consecutive_failures, alerting, first_failed_at_ms, last_reminded_at_ms FROM probe_state WHERE check_id = ?",
            o.checkId,
          )
          .toArray();
        const prevFail = rows.length > 0 ? Number(rows[0]!.consecutive_failures) : 0;
        const prevAlerting = rows.length > 0 ? Number(rows[0]!.alerting) : 0;
        const prevFirstFail =
          rows.length > 0 && rows[0]!.first_failed_at_ms !== null
            ? Number(rows[0]!.first_failed_at_ms)
            : null;
        const prevLastReminded =
          rows.length > 0 && rows[0]!.last_reminded_at_ms !== null
            ? Number(rows[0]!.last_reminded_at_ms)
            : null;

        if (o.ok) {
          // Do NOT clear alerting here yet if prevAlerting === 1 — caller flips alerting=0 ONLY after recovery email succeeds!
          this.ctx.storage.sql.exec(
            `INSERT INTO probe_state (check_id, consecutive_failures, alerting, first_failed_at_ms, last_error, last_ok_at_ms, last_duration_ms, last_reminded_at_ms)
             VALUES (?, 0, ?, ?, '', ?, ?, NULL)
             ON CONFLICT(check_id) DO UPDATE SET
               consecutive_failures = 0,
               first_failed_at_ms = CASE WHEN probe_state.alerting = 1 THEN probe_state.first_failed_at_ms ELSE NULL END,
               last_error = '',
               last_ok_at_ms = excluded.last_ok_at_ms,
               last_duration_ms = excluded.last_duration_ms`,
            o.checkId,
            prevAlerting,
            prevAlerting === 1 ? prevFirstFail : null,
            nowMs,
            durMs,
          );
          if (prevAlerting === 1) {
            newlyRecovered.push({
              checkId: o.checkId,
              label: o.label,
              downtimeMs: prevFirstFail !== null ? Math.max(0, nowMs - prevFirstFail) : 0,
              detail: o.detail,
            });
          }
        } else {
          const nextFail = prevFail + 1;
          const firstFail = prevFirstFail ?? nowMs;
          // Do NOT set alerting=1 yet — caller flips alerting=1 ONLY after down email resolves!
          this.ctx.storage.sql.exec(
            `INSERT INTO probe_state (check_id, consecutive_failures, alerting, first_failed_at_ms, last_error, last_ok_at_ms, last_duration_ms)
             VALUES (?, ?, ?, ?, ?, NULL, ?)
             ON CONFLICT(check_id) DO UPDATE SET
               consecutive_failures = excluded.consecutive_failures,
               first_failed_at_ms = COALESCE(probe_state.first_failed_at_ms, excluded.first_failed_at_ms),
               last_error = excluded.last_error,
               last_duration_ms = excluded.last_duration_ms`,
            o.checkId,
            nextFail,
            prevAlerting,
            firstFail,
            o.detail.slice(0, 300),
            durMs,
          );
          if (prevAlerting === 1) {
            this.ctx.storage.sql.exec(
              `UPDATE incident_log
               SET peak_failures = MAX(peak_failures, ?), last_error = ?
               WHERE check_id = ? AND resolved_at_ms IS NULL`,
              nextFail,
              o.detail.slice(0, 300),
              o.checkId,
            );
            const refTime = prevLastReminded ?? firstFail;
            if (nowMs - refTime >= ONGOING_REMINDER_MS) {
              ongoingReminder.push({
                checkId: o.checkId,
                label: o.label,
                downtimeMs: Math.max(0, nowMs - firstFail),
                consecutiveFailures: nextFail,
                detail: o.detail,
              });
            }
          } else if (nextFail >= 2) {
            newlyDown.push({
              checkId: o.checkId,
              label: o.label,
              consecutiveFailures: nextFail,
              detail: o.detail,
            });
          }
        }
      }

      return { newlyDown, ongoingReminder, newlyRecovered };
    });
  }

  async markAlertState(
    items: Array<{ checkId: number; label: string; detail: string; consecutiveFailures?: number }>,
    alerting: 0 | 1,
    nowMs: number,
  ): Promise<void> {
    this.#ensureSchema();
    if (items.length === 0) return;
    this.ctx.storage.transactionSync(() => {
      for (const it of items) {
        if (alerting === 1) {
          this.ctx.storage.sql.exec(
            "UPDATE probe_state SET alerting = 1, last_reminded_at_ms = ? WHERE check_id = ?",
            nowMs,
            it.checkId,
          );
          const openRow = this.ctx.storage.sql
            .exec(
              "SELECT incident_id FROM incident_log WHERE check_id = ? AND resolved_at_ms IS NULL LIMIT 1",
              it.checkId,
            )
            .toArray();
          if (openRow.length === 0) {
            this.ctx.storage.sql.exec(
              `INSERT INTO incident_log (check_id, label, opened_at_ms, resolved_at_ms, peak_failures, last_error)
               VALUES (?, ?, ?, NULL, ?, ?)`,
              it.checkId,
              it.label.slice(0, 128),
              nowMs,
              it.consecutiveFailures ?? 2,
              it.detail.slice(0, 300),
            );
          }
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE probe_state SET alerting = 0, first_failed_at_ms = NULL, last_reminded_at_ms = NULL WHERE check_id = ?",
            it.checkId,
          );
          this.ctx.storage.sql.exec(
            "UPDATE incident_log SET resolved_at_ms = ? WHERE check_id = ? AND resolved_at_ms IS NULL",
            nowMs,
            it.checkId,
          );
        }
      }
    });
  }

  async markReminderSent(checkIds: number[], nowMs: number): Promise<void> {
    this.#ensureSchema();
    if (checkIds.length === 0) return;
    this.ctx.storage.transactionSync(() => {
      for (const id of checkIds) {
        this.ctx.storage.sql.exec(
          "UPDATE probe_state SET last_reminded_at_ms = ? WHERE check_id = ?",
          nowMs,
          id,
        );
      }
    });
  }

  async getIncidentSummary(): Promise<{
    openIncidents: Array<{ checkId: number; label: string; openedAtMs: number; peakFailures: number; lastError: string }>;
    recentResolved: number;
  }> {
    this.#ensureSchema();
    const open = this.ctx.storage.sql
      .exec(
        "SELECT check_id, label, opened_at_ms, peak_failures, last_error FROM incident_log WHERE resolved_at_ms IS NULL ORDER BY opened_at_ms DESC",
      )
      .toArray()
      .map((r) => ({
        checkId: Number(r.check_id),
        label: String(r.label),
        openedAtMs: Number(r.opened_at_ms),
        peakFailures: Number(r.peak_failures),
        lastError: String(r.last_error),
      }));
    const resRow = this.ctx.storage.sql
      .exec("SELECT COUNT(*) AS c FROM incident_log WHERE resolved_at_ms IS NOT NULL")
      .toArray();
    return {
      openIncidents: open,
      recentResolved: resRow.length > 0 ? Number(resRow[0]!.c) : 0,
    };
  }

  /**
   * M4: Atomically reserves a waitlist alert slot (or the single hourly burst summary)
   * inside `transactionSync` BEFORE `ALERT_EMAIL.send()` so concurrent RPC calls can
   * never exceed per-IP (3/hr) or global (10/hr + 1 burst) caps!
   */
  async reserveWaitlistAlertQuota(
    ipPrefixHashHex: string,
    nowMs: number,
  ): Promise<{ action: "send_signup" | "send_burst" | "suppress"; windowHourId: number }> {
    this.#ensureSchema();
    const windowHourId = Math.floor(nowMs / 3_600_000);
    const ipHash = hexTo16Bytes(ipPrefixHashHex);

    return this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "DELETE FROM waitlist_alert_window WHERE window_hour_id < ?",
        windowHourId - 24,
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM waitlist_ip_window WHERE window_hour_id < ?",
        windowHourId - 24,
      );

      const ipRow = this.ctx.storage.sql
        .exec(
          "SELECT sent_count FROM waitlist_ip_window WHERE ip_hash = ? AND window_hour_id = ?",
          ipHash,
          windowHourId,
        )
        .toArray();
      const ipSent = ipRow.length > 0 ? Number(ipRow[0]!.sent_count) : 0;
      if (ipSent >= MAX_WAITLIST_ALERTS_PER_HOUR_PER_IP) {
        return { action: "suppress" as const, windowHourId };
      }

      const globRow = this.ctx.storage.sql
        .exec(
          "SELECT sent_count, burst_notified FROM waitlist_alert_window WHERE window_hour_id = ?",
          windowHourId,
        )
        .toArray();
      const globSent = globRow.length > 0 ? Number(globRow[0]!.sent_count) : 0;
      const burstNotified = globRow.length > 0 ? Number(globRow[0]!.burst_notified) : 0;

      if (globSent < MAX_WAITLIST_ALERTS_PER_HOUR_GLOBAL) {
        this.ctx.storage.sql.exec(
          `INSERT INTO waitlist_alert_window (window_hour_id, sent_count, burst_notified)
           VALUES (?, 1, 0)
           ON CONFLICT(window_hour_id) DO UPDATE SET sent_count = sent_count + 1`,
          windowHourId,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO waitlist_ip_window (ip_hash, window_hour_id, sent_count)
           VALUES (?, ?, 1)
           ON CONFLICT(ip_hash, window_hour_id) DO UPDATE SET sent_count = sent_count + 1`,
          ipHash,
          windowHourId,
        );
        return { action: "send_signup" as const, windowHourId };
      }
      if (burstNotified === 0) {
        this.ctx.storage.sql.exec(
          `INSERT INTO waitlist_alert_window (window_hour_id, sent_count, burst_notified)
           VALUES (?, ?, 1)
           ON CONFLICT(window_hour_id) DO UPDATE SET burst_notified = 1`,
          windowHourId,
          MAX_WAITLIST_ALERTS_PER_HOUR_GLOBAL,
        );
        return { action: "send_burst" as const, windowHourId };
      }
      return { action: "suppress" as const, windowHourId };
    });
  }

  async rollbackWaitlistAlertQuota(
    kind: "send_signup" | "send_burst",
    ipPrefixHashHex: string,
    windowHourId: number,
  ): Promise<void> {
    this.#ensureSchema();
    const ipHash = hexTo16Bytes(ipPrefixHashHex);
    this.ctx.storage.transactionSync(() => {
      if (kind === "send_signup") {
        this.ctx.storage.sql.exec(
          `UPDATE waitlist_alert_window
           SET sent_count = CASE WHEN sent_count > 0 THEN sent_count - 1 ELSE 0 END
           WHERE window_hour_id = ?`,
          windowHourId,
        );
        this.ctx.storage.sql.exec(
          `UPDATE waitlist_ip_window
           SET sent_count = CASE WHEN sent_count > 0 THEN sent_count - 1 ELSE 0 END
           WHERE ip_hash = ? AND window_hour_id = ?`,
          ipHash,
          windowHourId,
        );
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE waitlist_alert_window SET burst_notified = 0 WHERE window_hour_id = ?",
          windowHourId,
        );
      }
    });
  }
}

export async function processMonitorTick(
  env: MonitorEnv,
  outcomes: ProbeOutcome[],
  nowMs: number = Date.now(),
  pagerDutyFetch: typeof fetch = fetch,
): Promise<{ downSent: number; reminderSent: number; recoveredSent: number; pdTriggered: number; pdResolved: number }> {
  const stub = env.MONITOR_DO.get(env.MONITOR_DO.idFromName("global"));
  const { newlyDown, ongoingReminder, newlyRecovered } = await stub.recordProbeBatch(outcomes, nowMs);
  let downSent = 0;
  let reminderSent = 0;
  let recoveredSent = 0;
  let pdTriggered = 0;
  let pdResolved = 0;

  // Emit per-check CloudWatch-style custom metrics into Workers Analytics Engine
  for (const o of outcomes) {
    emitTelemetry(env.TELEMETRY, {
      service: "monitor",
      event: `probe_${o.checkId}`,
      detail: o.ok ? "ok" : "fail",
      status: o.ok ? 200 : 500,
      latencyMs: o.durationMs ?? 0,
    });
  }

  // Privacy-clean structured JSON telemetry for Cloudflare Workers Logs (zero PII/secrets)
  const failedCount = outcomes.filter((o) => !o.ok).length;
  console.log(
    JSON.stringify({
      event: "monitor_tick",
      ts: new Date(nowMs).toISOString(),
      total: outcomes.length,
      failed: failedCount,
      newly_down: newlyDown.length,
      reminders: ongoingReminder.length,
      recovered: newlyRecovered.length,
      checks: outcomes.map((o) => ({
        id: o.checkId,
        ok: o.ok,
        ms: o.durationMs ?? 0,
      })),
    }),
  );

  const alertAddr = (env.ALERT_EMAIL_ADDRESS ?? ALERT_ADDRESS).trim() || ALERT_ADDRESS;
  if (newlyDown.length > 0) {
    const names = newlyDown.map((d) => d.label).join(", ");
    const lines = [
      `multiplayer.tech synthetic monitor detected ${newlyDown.length} failing check(s) (>=2 consecutive ticks):`,
      "",
      ...newlyDown.map(
        (d) => `- [${d.checkId}] ${d.label} (failures=${d.consecutiveFailures}): ${d.detail}`,
      ),
      "",
      `Time: ${new Date(nowMs).toISOString()}`,
    ];
    await env.ALERT_EMAIL.send({
      from: { name: ALERT_SENDER_NAME, email: alertAddr },
      to: alertAddr,
      subject: sanitizeSubject(`[ALERT] multiplayer.tech down: ${names}`),
      text: foldPlainText(lines.join("\n")),
    });
    await stub.markAlertState(newlyDown, 1, nowMs);
    downSent = newlyDown.length;
    // Dispatch PagerDuty Events API v2 trigger (dormant no-op when PAGERDUTY_ROUTING_KEY is unset; isolated from email)
    for (const d of newlyDown) {
      try {
        if (await dispatchPagerDutyEvent(env.PAGERDUTY_ROUTING_KEY, "trigger", d, nowMs, pagerDutyFetch)) {
          pdTriggered += 1;
        }
      } catch {
        // PagerDuty dispatch errors never roll back confirmed email alerts
      }
    }
  }

  if (ongoingReminder.length > 0) {
    const names = ongoingReminder.map((r) => r.label).join(", ");
    const lines = [
      `multiplayer.tech ONGOING outage reminder (${ongoingReminder.length} check(s) still failing):`,
      "",
      ...ongoingReminder.map(
        (r) =>
          `- [${r.checkId}] ${r.label} (down ~${formatDuration(r.downtimeMs)}, failures=${r.consecutiveFailures}): ${r.detail}`,
      ),
      "",
      `Time: ${new Date(nowMs).toISOString()}`,
    ];
    await env.ALERT_EMAIL.send({
      from: { name: ALERT_SENDER_NAME, email: alertAddr },
      to: alertAddr,
      subject: sanitizeSubject(`[ONGOING] multiplayer.tech still down: ${names}`),
      text: foldPlainText(lines.join("\n")),
    });
    await stub.markReminderSent(
      ongoingReminder.map((r) => r.checkId),
      nowMs,
    );
    reminderSent = ongoingReminder.length;
  }

  if (newlyRecovered.length > 0) {
    const names = newlyRecovered.map((r) => r.label).join(", ");
    const lines = [
      `multiplayer.tech synthetic monitor confirmed recovery for ${newlyRecovered.length} check(s):`,
      "",
      ...newlyRecovered.map(
        (r) =>
          `- [${r.checkId}] ${r.label} (downtime ~${formatDuration(r.downtimeMs)}): ${r.detail}`,
      ),
      "",
      `Time: ${new Date(nowMs).toISOString()}`,
    ];
    await env.ALERT_EMAIL.send({
      from: { name: ALERT_SENDER_NAME, email: alertAddr },
      to: alertAddr,
      subject: sanitizeSubject(`[RECOVERED] multiplayer.tech: ${names}`),
      text: foldPlainText(lines.join("\n")),
    });
    await stub.markAlertState(newlyRecovered, 0, nowMs);
    recoveredSent = newlyRecovered.length;
    for (const r of newlyRecovered) {
      try {
        if (await dispatchPagerDutyEvent(env.PAGERDUTY_ROUTING_KEY, "resolve", r, nowMs, pagerDutyFetch)) {
          pdResolved += 1;
        }
      } catch {
        // Isolated from email recovery confirmation
      }
    }
  }

  return { downSent, reminderSent, recoveredSent, pdTriggered, pdResolved };
}

export class NotifyRpc extends WorkerEntrypoint<MonitorEnv> {
  async notifyWaitlistSignup(notice: WaitlistSignupNotice): Promise<{ sent: boolean; reason: string }> {
    const nowMs = Date.now();
    const email = String(notice.email ?? "").trim().slice(0, 254);
    const note = String(notice.note ?? "").trim().slice(0, 1000);
    const createdAt = String(notice.createdAt ?? new Date(nowMs).toISOString()).slice(0, 64);
    const idStr = typeof notice.id === "number" && Number.isFinite(notice.id) ? `#${notice.id}` : "(new)";
    const ipHashHex = String(notice.ipPrefixHashHex ?? "").slice(0, 32);
    if (!email) return { sent: false, reason: "empty_email" };

    const stub = this.env.MONITOR_DO.get(this.env.MONITOR_DO.idFromName("global"));
    const decision = await stub.reserveWaitlistAlertQuota(ipHashHex, nowMs);
    if (decision.action === "suppress") {
      return { sent: false, reason: "rate_limited" };
    }

    const alertAddr = (this.env.ALERT_EMAIL_ADDRESS ?? ALERT_ADDRESS).trim() || ALERT_ADDRESS;
    try {
      if (decision.action === "send_burst") {
        await this.env.ALERT_EMAIL.send({
          from: { name: ALERT_SENDER_NAME, email: alertAddr },
          to: alertAddr,
          subject: sanitizeSubject("[waitlist] Burst detected (>10 new signups/hour)"),
          text: foldPlainText(
            [
              "More than 10 new waitlist signups arrived in the current UTC hour.",
              "Individual waitlist emails are suppressed until the next hour to prevent alert floods.",
            ].join("\n"),
          ),
        });
        return { sent: true, reason: "burst_summary" };
      }

      await this.env.ALERT_EMAIL.send({
        from: { name: ALERT_SENDER_NAME, email: alertAddr },
        to: alertAddr,
        subject: sanitizeSubject(`[waitlist ${idStr}] New invite request: ${email}`),
        text: foldPlainText(
          [
            `New multiplayer.tech waitlist request (${idStr})`,
            "",
            `Email:   ${email}`,
            `Created: ${createdAt}`,
            `Note:    ${note || "(none)"}`,
          ].join("\n"),
        ),
      });
      return { sent: true, reason: "sent" };
    } catch (err) {
      await stub.rollbackWaitlistAlertQuota(decision.action, ipHashHex, decision.windowHourId);
      throw err;
    }
  }
}

export default {
  async fetch(): Promise<Response> {
    return new Response("Not found", { status: 404 });
  },

  async scheduled(_controller: ScheduledController, env: MonitorEnv, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      (async () => {
        const nowMs = Date.now();
        const outcomes = await runSyntheticProbes(fetch, nowMs);
        await processMonitorTick(env, outcomes, nowMs);
      })(),
    );
  },
};

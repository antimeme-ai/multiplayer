import { env } from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";
import {
  ALERT_ADDRESS,
  foldPlainText,
  NotifyRpc,
  ONGOING_REMINDER_MS,
  PROBE_IDS,
  processMonitorTick,
  runSyntheticProbes,
  sanitizeSubject,
  type MonitorEnv,
  type ProbeOutcome,
} from "../src/monitor_worker";
import monitorDefault from "../src/monitor_worker";

interface SentMail {
  from: unknown;
  to: unknown;
  subject: string;
  text: string;
}

function makeMockEmail(shouldFailRef: { fail: boolean }): {
  binding: SendEmail;
  sent: SentMail[];
} {
  const sent: SentMail[] = [];
  const binding = {
    async send(msg: { from: unknown; to: unknown; subject?: string; text?: string }) {
      if (shouldFailRef.fail) {
        throw new Error("transient email send failure");
      }
      sent.push({
        from: msg.from,
        to: msg.to,
        subject: String(msg.subject ?? ""),
        text: String(msg.text ?? ""),
      });
      return { messageId: `msg_${sent.length}` };
    },
  } as unknown as SendEmail;
  return { binding, sent };
}

function allPassing(): ProbeOutcome[] {
  return [
    { checkId: PROBE_IDS.PAGES_HOME, label: "Pages /", ok: true, detail: "200 OK" },
    { checkId: PROBE_IDS.PAGES_DOWNLOADS, label: "Pages /downloads/", ok: true, detail: "200 OK" },
    { checkId: PROBE_IDS.API_HEALTH, label: "API /v1/health", ok: true, detail: "200 OK" },
    { checkId: PROBE_IDS.RELAY_PING, label: "Relay", ok: true, detail: "200+204 OK" },
    { checkId: PROBE_IDS.PORTAL_LOGIN, label: "Portal", ok: true, detail: "200 OK" },
    { checkId: PROBE_IDS.MCP_INIT, label: "MCP", ok: true, detail: "200 OK" },
  ];
}

describe("multiplayer-monitor (Real workerd + MonitorDO SQLite)", () => {
  it("1. Public fetch() fails closed with 404; subject & body sanitization prevent header/998-octet faults", async () => {
    const resp = await monitorDefault.fetch();
    expect(resp.status).toBe(404);

    const subj = sanitizeSubject("Hello\r\nBcc: evil@attacker.tld\x00\nWorld");
    expect(subj).not.toContain("\r");
    expect(subj).not.toContain("\n");
    expect(subj).not.toContain("\x00");
    expect(subj.length).toBeLessThanOrEqual(128);

    const longLine = "A".repeat(1000);
    const folded = foldPlainText(longLine);
    for (const line of folded.split("\n")) {
      expect(line.length).toBeLessThanOrEqual(240);
    }
  });

  it("2. Deduplicates outages (>=2 ticks), survives transient send_email throw (Seat #1 M1), and sends 1 recovery", async () => {
    const failRef = { fail: false };
    const { binding, sent } = makeMockEmail(failRef);
    const testEnv: MonitorEnv = {
      MONITOR_DO: (env as unknown as MonitorEnv).MONITOR_DO,
      ALERT_EMAIL: binding,
    };

    const t0 = 1_800_000_000_000;

    // Single transient blip -> ZERO emails!
    const blip = allPassing();
    blip[2] = { checkId: PROBE_IDS.API_HEALTH, label: "API /v1/health", ok: false, detail: "HTTP 502" };
    await processMonitorTick(testEnv, blip, t0);
    expect(sent.length).toBe(0);

    // Next tick recovers -> still ZERO emails!
    await processMonitorTick(testEnv, allPassing(), t0 + 300_000);
    expect(sent.length).toBe(0);

    // Outage tick 1 -> still 0 emails
    await processMonitorTick(testEnv, blip, t0 + 600_000);
    expect(sent.length).toBe(0);

    // Outage tick 2 with transient send_email failure -> throws and MUST NOT silence tick 3!
    failRef.fail = true;
    await expect(processMonitorTick(testEnv, blip, t0 + 900_000)).rejects.toThrow(
      "transient email send failure",
    );
    expect(sent.length).toBe(0);

    // Outage tick 3 with send_email healthy -> fires the down alert now!
    failRef.fail = false;
    const tick3 = await processMonitorTick(testEnv, blip, t0 + 1_200_000);
    expect(tick3.downSent).toBe(1);
    expect(sent.length).toBe(1);
    expect(sent[0]!.to).toBe(ALERT_ADDRESS);
    expect(sent[0]!.subject).toContain("[ALERT]");
    expect(sent[0]!.subject).toContain("API /v1/health");

    // Outage tick 4 & 5 -> ZERO additional emails (no alert storm!)
    await processMonitorTick(testEnv, blip, t0 + 1_500_000);
    await processMonitorTick(testEnv, blip, t0 + 1_800_000);
    expect(sent.length).toBe(1);

    // Recovery tick -> EXACTLY 1 recovery email!
    const rec = await processMonitorTick(testEnv, allPassing(), t0 + 2_100_000);
    expect(rec.recoveredSent).toBe(1);
    expect(sent.length).toBe(2);
    expect(sent[1]!.subject).toContain("[RECOVERED]");
    expect(sent[1]!.text).toContain("downtime");

    // Subsequent healthy tick -> ZERO emails!
    await processMonitorTick(testEnv, allPassing(), t0 + 2_400_000);
    expect(sent.length).toBe(2);
  });

  it("3. NotifyRpc enforces per-IP 3/hr cap (cannot blind global alerts) and 10/hr global cap + 1 burst summary", async () => {
    const failRef = { fail: false };
    const { binding, sent } = makeMockEmail(failRef);
    const testEnv: MonitorEnv = {
      MONITOR_DO: (env as unknown as MonitorEnv).MONITOR_DO,
      ALERT_EMAIL: binding,
    };
    const rpc = new NotifyRpc({} as ExecutionContext, testEnv);

    // Abusive IP #1 sends 5 signups -> only first 3 trigger email, 4 & 5 suppressed!
    const ip1 = "11".repeat(16);
    for (let i = 1; i <= 5; i++) {
      const r = await rpc.notifyWaitlistSignup({
        id: i,
        email: `spam${i}@example.com`,
        note: "X".repeat(1000),
        createdAt: "2026-11-23T21:00:00Z",
        ipPrefixHashHex: ip1,
      });
      expect(r.sent).toBe(i <= 3);
    }
    expect(sent.length).toBe(3);

    // Different legitimate IPs fill remaining 7 global slots (total 10/hr)
    for (let i = 4; i <= 10; i++) {
      const ipHex = i.toString(16).padStart(2, "0").repeat(16);
      const r = await rpc.notifyWaitlistSignup({
        id: i,
        email: `dev${i}@acme.example`,
        note: "Claude Code + Blackbird crew",
        createdAt: "2026-11-23T21:05:00Z",
        ipPrefixHashHex: ipHex,
      });
      expect(r.sent).toBe(true);
      expect(r.reason).toBe("sent");
    }
    expect(sent.length).toBe(10);

    // 11th signup from a new IP triggers ONE burst summary email
    const r11 = await rpc.notifyWaitlistSignup({
      id: 11,
      email: "dev11@acme.example",
      note: "hello",
      createdAt: "2026-11-23T21:06:00Z",
      ipPrefixHashHex: "aa".repeat(16),
    });
    expect(r11).toEqual({ sent: true, reason: "burst_summary" });
    expect(sent.length).toBe(11);
    expect(sent[10]!.subject).toContain("Burst detected");

    // 12th signup from yet another IP is suppressed cleanly until next hour
    const r12 = await rpc.notifyWaitlistSignup({
      id: 12,
      email: "dev12@acme.example",
      note: "hello",
      createdAt: "2026-11-23T21:07:00Z",
      ipPrefixHashHex: "bb".repeat(16),
    });
    expect(r12).toEqual({ sent: false, reason: "rate_limited" });
    expect(sent.length).toBe(11);
  });

  it("4. functions/waitlist.js rejects non-canonical hosts (403), silences duplicates, and hashes IPv6 /48 for NOTIFY_RPC", async () => {
    // @ts-expect-error plain JS Pages Function module
    const { onRequestPost } = await import("../../functions/waitlist.js");
    const dbCalls: string[] = [];
    const rpcCalls: Array<Record<string, unknown>> = [];
    const seenEmails = new Set<string>();
    const mockEnv = {
      DB: {
        prepare(sql: string) {
          return {
            bind(email: string, _note: string, _createdAt: string) {
              return {
                async run() {
                  dbCalls.push(`${sql}:${email}`);
                  if (seenEmails.has(email)) {
                    return { meta: { changes: 0, last_row_id: 0 } };
                  }
                  seenEmails.add(email);
                  return { meta: { changes: 1, last_row_id: seenEmails.size } };
                },
              };
            },
          };
        },
      },
      NOTIFY_RPC: {
        async notifyWaitlistSignup(payload: Record<string, unknown>) {
          rpcCalls.push(payload);
          return { sent: true, reason: "sent" };
        },
      },
    };
    const pending: Promise<unknown>[] = [];
    const waitUntil = (p: Promise<unknown>) => {
      pending.push(p);
    };

    const makeFormReq = (url: string, fields: Record<string, string>, ip = "2001:db8:abcd:1::1") => {
      const fd = new FormData();
      for (const [k, v] of Object.entries(fields)) fd.set(k, v);
      return new Request(url, {
        method: "POST",
        headers: { "cf-connecting-ip": ip },
        body: fd,
      });
    };

    // 1. pages.dev and www bypass attempts are rejected 403 before touching DB or RPC
    const rPagesDev = await onRequestPost({
      request: makeFormReq("https://multiplayer-site.pages.dev/waitlist", { email: "a@b.co" }),
      env: mockEnv,
      waitUntil,
    });
    expect(rPagesDev.status).toBe(403);
    const rWww = await onRequestPost({
      request: makeFormReq("https://www.multiplayer.tech/waitlist", { email: "a@b.co" }),
      env: mockEnv,
      waitUntil,
    });
    expect(rWww.status).toBe(403);
    expect(dbCalls.length).toBe(0);
    expect(rpcCalls.length).toBe(0);

    // 2. Honeypot gets silent 303 /#noted without DB or RPC
    const rBot = await onRequestPost({
      request: makeFormReq("https://multiplayer.tech/waitlist", {
        email: "bot@spam.example",
        website: "http://spam.example",
      }),
      env: mockEnv,
      waitUntil,
    });
    expect(rBot.status).toBe(303);
    expect(dbCalls.length).toBe(0);
    expect(rpcCalls.length).toBe(0);

    // 3. New signup calls NOTIFY_RPC with IPv6 /48 hash; duplicate is silent!
    const rNew = await onRequestPost({
      request: makeFormReq(
        "https://multiplayer.tech/waitlist",
        { email: "Alice@Acme.Example", note: "excited!" },
        "2001:db8:abcd:1::1",
      ),
      env: mockEnv,
      waitUntil,
    });
    expect(rNew.status).toBe(303);
    expect(rNew.headers.get("location")).toBe("https://multiplayer.tech/#noted");
    await Promise.all(pending.splice(0));
    expect(rpcCalls.length).toBe(1);
    expect(rpcCalls[0]!.email).toBe("alice@acme.example");

    const rDup = await onRequestPost({
      request: makeFormReq(
        "https://multiplayer.tech/waitlist",
        { email: "alice@acme.example", note: "again" },
        "2001:db8:abcd:9999::2",
      ),
      env: mockEnv,
      waitUntil,
    });
    expect(rDup.status).toBe(303);
    await Promise.all(pending.splice(0));
    expect(rpcCalls.length).toBe(1);

    // 4. Different email from same IPv6 /48 yields identical ipPrefixHashHex
    const rSecond = await onRequestPost({
      request: makeFormReq(
        "https://multiplayer.tech/waitlist",
        { email: "bob@acme.example", note: "same /48" },
        "2001:db8:abcd:9999::2",
      ),
      env: mockEnv,
      waitUntil,
    });
    expect(rSecond.status).toBe(303);
    await Promise.all(pending.splice(0));
    expect(rpcCalls.length).toBe(2);
    expect(rpcCalls[1]!.ipPrefixHashHex).toBe(rpcCalls[0]!.ipPrefixHashHex);
  });

  it("5. M4: Concurrent NotifyRpc calls atomically obey global 10/hr + 1 burst cap and roll back on send() failure", async () => {
    const spy = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 7_200_000);
    try {
      const failRef = { fail: false };
      const { binding, sent } = makeMockEmail(failRef);
      const testEnv: MonitorEnv = {
        MONITOR_DO: (env as unknown as MonitorEnv).MONITOR_DO,
        ALERT_EMAIL: binding,
      };
      const rpc = new NotifyRpc({} as ExecutionContext, testEnv);

      // 1. Transient send() error rolls back reserved slot so subsequent call still succeeds!
      failRef.fail = true;
      await expect(
        rpc.notifyWaitlistSignup({
          id: 900,
          email: "retry@example.com",
          note: "transient fail",
          createdAt: "2026-11-23T22:00:00Z",
          ipPrefixHashHex: "cc".repeat(16),
        }),
      ).rejects.toThrow("transient email send failure");
      expect(sent.length).toBe(0);
      failRef.fail = false;

      // 2. Fire 15 concurrent signups from 15 distinct IPs -> MUST deliver strictly 10 individual + 1 burst = 11 total!
      const results = await Promise.all(
        Array.from({ length: 15 }, (_, idx) => {
          const ipHex = (0x40 + idx).toString(16).padStart(2, "0").repeat(16);
          return rpc.notifyWaitlistSignup({
            id: 901 + idx,
            email: `conc${idx}@example.com`,
            note: "concurrent burst",
            createdAt: "2026-11-23T22:01:00Z",
            ipPrefixHashHex: ipHex,
          });
        }),
      );
      expect(sent.length).toBe(11);
      expect(results.filter((r) => r.reason === "sent").length).toBe(10);
      expect(results.filter((r) => r.reason === "burst_summary").length).toBe(1);
      expect(results.filter((r) => r.reason === "rate_limited").length).toBe(4);
    } finally {
      spy.mockRestore();
    }
  });

  it("6. Incident ledger opens/closes accurately and sends exactly ONE hourly ongoing-outage reminder (no alert storm)", async () => {
    const failRef = { fail: false };
    const { binding, sent } = makeMockEmail(failRef);
    const testEnv: MonitorEnv = {
      MONITOR_DO: (env as unknown as MonitorEnv).MONITOR_DO,
      ALERT_EMAIL: binding,
    };
    const stub = testEnv.MONITOR_DO.get(testEnv.MONITOR_DO.idFromName("global"));

    const t0 = 1_900_000_000_000;
    const down = [
      { checkId: PROBE_IDS.AGENT_DISCOVERY, label: "Agent Discovery", ok: false, detail: "HTTP 503", durationMs: 420 },
    ];
    const up = [
      { checkId: PROBE_IDS.AGENT_DISCOVERY, label: "Agent Discovery", ok: true, detail: "200 OK", durationMs: 85 },
    ];

    // Tick 1 & Tick 2 -> opens incident + sends 1 ALERT email
    await processMonitorTick(testEnv, down, t0);
    const r2 = await processMonitorTick(testEnv, down, t0 + 300_000);
    expect(r2).toEqual({ downSent: 1, reminderSent: 0, recoveredSent: 0, pdTriggered: 0, pdResolved: 0 });
    expect(sent.length).toBe(1);
    const mid = await stub.getIncidentSummary();
    expect(mid.openIncidents.some((i) => i.checkId === PROBE_IDS.AGENT_DISCOVERY)).toBe(true);

    // 30 minutes later -> still NO reminder
    const r30 = await processMonitorTick(testEnv, down, t0 + 300_000 + 30 * 60_000);
    expect(r30.reminderSent).toBe(0);
    expect(sent.length).toBe(1);

    // 60 minutes later -> fires exactly ONE [ONGOING] reminder
    const r60 = await processMonitorTick(testEnv, down, t0 + 300_000 + ONGOING_REMINDER_MS);
    expect(r60.reminderSent).toBe(1);
    expect(sent.length).toBe(2);
    expect(sent[1]!.subject).toContain("[ONGOING]");

    // 65 minutes later -> suppressed cleanly (no storm!)
    const r65 = await processMonitorTick(testEnv, down, t0 + 300_000 + ONGOING_REMINDER_MS + 300_000);
    expect(r65.reminderSent).toBe(0);
    expect(sent.length).toBe(2);

    // Recovery -> closes incident ledger & sends 1 [RECOVERED] email
    const rec = await processMonitorTick(testEnv, up, t0 + 300_000 + ONGOING_REMINDER_MS + 600_000);
    expect(rec.recoveredSent).toBe(1);
    expect(sent.length).toBe(3);
    expect(sent[2]!.subject).toContain("[RECOVERED]");
    const after = await stub.getIncidentSummary();
    expect(after.openIncidents.some((i) => i.checkId === PROBE_IDS.AGENT_DISCOVERY)).toBe(false);
    expect(after.recentResolved).toBeGreaterThanOrEqual(1);
  });

  it("7. PagerDuty Events API v2 interface triggers & auto-resolves with deterministic dedup_key when configured (dormant when unset)", async () => {
    const failRef = { fail: false };
    const { binding } = makeMockEmail(failRef);
    const pdPayloads: Array<Record<string, unknown>> = [];
    const mockPdFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      pdPayloads.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
      return new Response(JSON.stringify({ status: "success" }), { status: 202 });
    }) as typeof fetch;

    const testEnv: MonitorEnv = {
      MONITOR_DO: (env as unknown as MonitorEnv).MONITOR_DO,
      ALERT_EMAIL: binding,
      PAGERDUTY_ROUTING_KEY: "pd_test_routing_key_placeholder",
    };

    const t0 = 1_950_000_000_000;
    const down = [
      { checkId: PROBE_IDS.API_HEALTH, label: "API /v1/health", ok: false, detail: "HTTP 502", durationMs: 500 },
    ];
    const up = [
      { checkId: PROBE_IDS.API_HEALTH, label: "API /v1/health", ok: true, detail: "200 OK", durationMs: 60 },
    ];

    await processMonitorTick(testEnv, down, t0, mockPdFetch);
    expect(pdPayloads.length).toBe(0);

    const trig = await processMonitorTick(testEnv, down, t0 + 300_000, mockPdFetch);
    expect(trig.pdTriggered).toBe(1);
    expect(pdPayloads.length).toBe(1);
    expect(pdPayloads[0]!.event_action).toBe("trigger");
    expect(pdPayloads[0]!.dedup_key).toBe(`multiplayer-tech-check-${PROBE_IDS.API_HEALTH}`);
    expect((pdPayloads[0]!.payload as Record<string, unknown>).severity).toBe("critical");

    const res = await processMonitorTick(testEnv, up, t0 + 600_000, mockPdFetch);
    expect(res.pdResolved).toBe(1);
    expect(pdPayloads.length).toBe(2);
    expect(pdPayloads[1]!.event_action).toBe("resolve");
    expect(pdPayloads[1]!.dedup_key).toBe(`multiplayer-tech-check-${PROBE_IDS.API_HEALTH}`);
  });

  it("8. AGENT_DISCOVERY probe accepts the rewritten Markdown homepage twin and rejects HTML fallback", async () => {
    const makeFetch = (mdBody: string, ct = "text/markdown; charset=utf-8"): typeof fetch =>
      (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        if (url === "https://multiplayer.tech/" && headers.get("accept") === "text/markdown") {
          return new Response(mdBody, { status: 200, headers: { "content-type": ct } });
        }
        if (url === "https://multiplayer.tech/openapi.json") {
          return new Response(JSON.stringify({ openapi: "3.1.0" }), {
            status: 200,
            headers: { "content-type": "application/openapi+json; charset=utf-8" },
          });
        }
        return new Response("not mocked", { status: 500 });
      }) as typeof fetch;

    const okOutcomes = await runSyntheticProbes(
      makeFetch("# Drop a link. Bring your agents.\n\n[Connect](https://multiplayer.tech/connect/)\n"),
    );
    const okCheck = okOutcomes.find((o) => o.checkId === PROBE_IDS.AGENT_DISCOVERY);
    expect(okCheck?.ok).toBe(true);
    expect(okCheck?.detail).toContain("OpenAPI 3.1.0");

    const htmlOutcomes = await runSyntheticProbes(
      makeFetch("<!doctype html><html><body>https://multiplayer.tech/</body></html>"),
    );
    const htmlCheck = htmlOutcomes.find((o) => o.checkId === PROBE_IDS.AGENT_DISCOVERY);
    expect(htmlCheck?.ok).toBe(false);
    expect(htmlCheck?.detail).toContain("unexpected body");
  });
});

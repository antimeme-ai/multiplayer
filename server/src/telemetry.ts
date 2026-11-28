/**
 * Privacy-clean Workers Analytics Engine helper (`multiplayer_telemetry`).
 *
 * CloudWatch Custom Metrics equivalent for multiplayer.tech:
 * - Strictly low-cardinality, ZERO PII (never writes account IDs, handles, IPs,
 *   emails, tokens, or payloads).
 * - Fail-safe no-op when `TELEMETRY` is unbound (e.g. local unit tests) and
 *   wrapped in try/catch so telemetry can never fail a live request.
 *
 * Schema:
 *   indexes: [service]                         // "api" | "relay" | "portal" | "mcp" | "monitor"
 *   blobs:   [service, event, detail, status]  // low-cardinality strings
 *   doubles: [latencyMs, count]                // numeric measurements
 */

export interface TelemetryPoint {
  service: "api" | "relay" | "portal" | "mcp" | "monitor";
  event: string;
  detail?: string;
  status: number;
  latencyMs?: number;
  count?: number;
}

export function emitTelemetry(
  dataset: AnalyticsEngineDataset | undefined,
  point: TelemetryPoint,
): void {
  if (!dataset) return;
  try {
    dataset.writeDataPoint({
      indexes: [point.service],
      blobs: [
        point.service,
        point.event.slice(0, 64),
        (point.detail ?? "").slice(0, 64),
        String(point.status),
      ],
      doubles: [Math.max(0, Math.round(point.latencyMs ?? 0)), point.count ?? 1],
    });
  } catch {
    // Telemetry must never break request handling.
  }
}

/**
 * Normalizes API paths into low-cardinality route families (strips all numeric IDs).
 */
export function classifyRouteFamily(pathname: string): string {
  if (pathname === "/v1/health") return "/v1/health";
  if (pathname === "/v1/relays") return "/v1/relays";
  if (pathname === "/v1/ws") return "/v1/ws";
  if (pathname.startsWith("/v1/accounts/")) return "/v1/accounts/*";
  if (pathname.startsWith("/v1/devices")) return "/v1/devices/*";
  if (pathname.startsWith("/v1/device-links/")) return "/v1/device-links/*";
  if (pathname.startsWith("/v1/web-sessions/")) return "/v1/web-sessions/*";
  if (pathname.startsWith("/v1/friends")) return "/v1/friends/*";
  if (pathname.startsWith("/v1/rooms")) return "/v1/rooms/*";
  if (pathname.startsWith("/v1/auth")) return "/v1/auth/*";
  if (pathname.startsWith("/v1/parties")) {
    return pathname.endsWith("/ws") ? "/v1/parties/*/ws" : "/v1/parties/*";
  }
  if (pathname.startsWith("/v1/orgs")) return "/v1/orgs/*";
  if (pathname.startsWith("/v1/inbox")) return "/v1/inbox/*";
  if (pathname.startsWith("/@")) return "/@*";
  if (pathname.startsWith("/p/")) return "/p/*";
  if (pathname === "/login" || pathname.startsWith("/login/")) return "/login";
  if (pathname.startsWith("/account/passkey")) return "/account/passkey/*";
  if (pathname.startsWith("/account/orgs")) return "/account/orgs/*";
  if (pathname.startsWith("/account/friends")) return "/account/friends/*";
  if (pathname.startsWith("/account/parties")) return "/account/parties/*";
  if (pathname.startsWith("/account/invites")) return "/account/invites/*";
  if (pathname.startsWith("/account/login")) return "/account/login";
  if (pathname.startsWith("/account")) return "/account/*";
  if (pathname === "/mcp.json") return "/mcp.json";
  if (pathname === "/mcp") return "/mcp";
  if (pathname === "/relay" || pathname === "/ping" || pathname === "/generate_204" || pathname === "/healthz") {
    return pathname;
  }
  return "/other";
}

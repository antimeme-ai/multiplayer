import type { AccountDO } from "./account_do";
import type { PartyDO } from "./party_do";

export interface Env {
  CONTROL_DB: D1Database;
  ACCOUNT_DO: DurableObjectNamespace<AccountDO>;
  PARTY_DO: DurableObjectNamespace<PartyDO>;
  TELEMETRY?: AnalyticsEngineDataset;
  EXPECTED_AUTHORITY: string;
  DEFAULT_RELAY_URL: string;
  /** Optional Cloudflare DurableObjectLocationHint override for regional failover (e.g. "weur" | "wnam"). */
  DO_LOCATION_HINT?: string;
  /** Optional Workers secret for AES-256-GCM envelope encryption of cloud-managed Ed25519 seeds. */
  CLOUD_ACCOUNT_KEK?: string;
  /** Optional Workers secret for HMAC-SHA256 room-scoped browser guest tokens. */
  GUEST_TOKEN_SECRET?: string;
  /** Optional Workers secret for HMAC-SHA256 room handoff tokens & x-mp-room-assertion headers. */
  ROOM_HANDOFF_SECRET?: string;
  /** Explicit local/vitest opt-in ("1") to permit deterministic dev fallback when secrets are unbound. NEVER set in prod! */
  ALLOW_DEV_FALLBACK_KEK?: string;
  /** Public canonical site origin for share URLs (defaults to https://multiplayer.tech). */
  PUBLIC_SITE_URL?: string;
  /** Optional Resend API key for Email Magic Code delivery (`https://api.resend.com/emails`). */
  RESEND_API_KEY?: string;
  /** Optional sender address for Resend emails (defaults to `multiplayer.tech <login@multiplayer.tech>`). */
  RESEND_FROM?: string;
  /** Explicit test-only opt-in ("1") to permit email magic codes without RESEND_API_KEY. NEVER set in prod! */
  ALLOW_TEST_EMAIL_CODE?: string;
  /** Wave 4 OAuth 2.0 + PKCE client credentials (bound as Cloudflare Workers secrets). */
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  GOOGLE_OAUTH_CLIENT_ID?: string;
  GOOGLE_OAUTH_CLIENT_SECRET?: string;
  X_OAUTH_CLIENT_ID?: string;
  X_OAUTH_CLIENT_SECRET?: string;
}

export interface AuthResult {
  ok: true;
  accountId: number;
  deviceId: number | null; // null => .root call
  deviceGen?: number;
  isRoot: boolean;
  isCloudSession?: boolean;
  nonce: string;
  retainUntilMs: number;
}

export interface AuthFailure {
  ok: false;
  status: number;
  error: "not_found" | "clock_skew" | "expired" | "replay" | "revoked" | "rate_limited" | "unauthorized";
  retryAfterMs?: number;
  serverNowMs?: number;
}

export type AuthOutcome = AuthResult | AuthFailure;

export interface AccountBootstrap {
  accountId: number;
  rootPubkey: Uint8Array;
  handle: string;
  deviceId: number;
  devicePubkey: Uint8Array;
  deviceLabel: string;
  deviceCwt: Uint8Array;
  cwtExpiresMs: number;
  nowMs: number;
}

export interface PartyCreateParams {
  partyId: number;
  leaderAccountId: number;
  leaderDeviceId: number;
  leaderDeviceGen?: number;
  leaderRootPubkey: Uint8Array;
  leaderDevicePubkey: Uint8Array;
  leaderDeviceCwt: Uint8Array;
  leaderEndpoint: Uint8Array;
  visibility: number; // 0=private, 1=friends
  joinMode: number; // 0=invite_only, 1=approval_required
  relayPolicy: number; // 0=allow_relays, 1=force_relays, 2=no_relays
  pinnedRelayUrl: string;
  maxMembers: number;
  orgId?: number | null;
  groupId?: number | null;
  policyVersion?: number;
  orgAllowedRelays?: string[];
  roomCode?: string;
  partyName?: string;
  partyKind?: 0 | 1; // 0=multi (max 4/account), 1=solo (max 2/account)
  mp2Enabled?: boolean;
  e2eeMode?: 0 | 1;
  leaderHandle?: string;
  leaderClient?: string;
  leaderAgentName?: string;
  nowMs: number;
}

export interface PartyJoinParams {
  accountId: number;
  deviceId: number;
  deviceGen?: number;
  rootPubkey: Uint8Array;
  devicePubkey: Uint8Array;
  deviceCwt: Uint8Array;
  endpoint: Uint8Array;
  inviteSecretHash: Uint8Array | null;
  expectedLeaderAccountId?: number;
  isFriendOfLeader: boolean;
  blockedByLeader: boolean;
  orgPolicyVersion?: number;
  orgAccessAllowed?: boolean;
  orgIsMember?: boolean;
  orgGuestExpiresAtMs?: number | null;
  orgAllowedRelays?: string[];
  orgRequireForceRelays?: boolean;
  nowMs: number;
}

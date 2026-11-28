/**
 * Shared RPC contract between `multiplayer-portal` (zero-privilege HTML Worker)
 * and `multiplayer-api`'s internal `PortalRpc` WorkerEntrypoint.
 *
 * All values are plain JSON/structured-clone-safe primitives (no raw Uint8Array
 * across WorkerEntrypoint RPC boundaries, and NEVER any private keys or raw
 * session hashes exposed to the portal).
 */

export interface PortalLiveStatsResult {
  ok: boolean;
  online: number;
  activeRooms: number;
  updatedAtMs: number;
}

export interface PortalDeviceView {
  device_id: number;
  label: string;
  pop_verified: boolean;
  cwt_expires_ms: number;
  created_at_ms: number;
  revoked_at_ms: number | null;
}

export interface PortalSocialEdgeView {
  peer_account_id: number;
  peer_handle: string | null;
  peer_safety_number: string | null;
  state: number; // 0=friend, 1=outgoing_req, 2=incoming_req, 3=blocked
  presence_status: number | null; // 0=offline, 1=online, 2=away, 3=busy (mutual friends only)
  joinable_party_id: number | null; // non-null only if mutual friend is in a friends-visible party
  updated_at_ms: number;
}

export interface PortalWebSessionView {
  session_id: number;
  approved_device_id: number | null;
  approved_passkey_id: number | null;
  approved_by_root: boolean;
  requester_country: string;
  requester_client: string;
  created_at_ms: number;
  last_used_at_ms: number;
  expires_at_ms: number;
  is_current: boolean;
}

export interface PortalPasskeyView {
  passkey_id: number;
  label: string;
  alg: number;
  backed_up: boolean;
  created_at_ms: number;
  last_used_at_ms: number;
}

export interface PortalPartyDeviceView {
  device_id: number;
  client_kind: string;
  agent_name: string;
  nick: string;
  color?: string;
  connected: boolean;
}

export interface PortalPartyMemberView {
  account_id: number;
  handle: string | null;
  device_count: number;
  online_count: number;
  has_browser: boolean;
  is_leader: boolean;
  devices: PortalPartyDeviceView[];
}

export interface PortalPartyActiveInviteView {
  invite_id: number;
  max_uses: number;
  use_count: number;
  expires_at_ms: number;
  created_at_ms: number;
  target_account_id: number | null;
  target_handle: string | null;
}

export interface PortalPartyQuotaBucket {
  used: number;
  max: number;
  remaining: number;
}

export interface PortalPartyQuotasView {
  solo: PortalPartyQuotaBucket;
  multi: PortalPartyQuotaBucket;
  led: PortalPartyQuotaBucket;
  total: PortalPartyQuotaBucket;
}

export interface PortalPartyView {
  party_id: number;
  name: string;
  kind: "solo" | "multi";
  party_kind: 0 | 1;
  e2ee_mode: 0 | 1;
  leader_account_id: number;
  leader_handle: string | null;
  is_leader: boolean;
  visibility: number; // 0=private, 1=friends
  join_mode: number; // 0=invite, 1=approval, 2=open
  relay_policy: number; // 0=allow, 1=force, 2=no_relays
  member_count: number;
  device_count: number;
  online_device_count: number;
  max_members: number;
  members: PortalPartyMemberView[];
  active_invites: PortalPartyActiveInviteView[];
  created_at_ms: number;
  open_url: string;
}

export interface PortalInviteQuotaView {
  max_total: number;
  used_total: number;
  remaining_total: number;
  max_active: number;
  active_count: number;
}

export interface PortalIssuedInviteView {
  invite_id: number;
  status: "active" | "used" | "revoked" | "expired";
  created_at_ms: number;
  expires_at_ms: number;
  revoked_at_ms: number | null;
  redeemed_handle: string | null;
  redeemed_at_ms: number | null;
}

export interface PortalOrgGroupView {
  group_id: number;
  parent_group_id: number | null;
  depth: number;
  slug: string;
  display_name: string;
  external_policy: number | null;
  effective_external_policy: number;
  require_force_relays: number | null;
  my_group_role: number | null; // null if not a member, 0=member, 1=group_admin
}

export interface PortalOrgMemberView {
  account_id: number;
  handle: string | null;
  role: number; // 0=member, 1=admin, 2=owner
}

export interface PortalOrgGuestView {
  guest_grant_id: number;
  account_id: number;
  handle: string | null;
  group_id: number | null;
  expires_at_ms: number;
}

export interface PortalOrgView {
  org_id: number;
  slug: string;
  display_name: string;
  my_role: number; // 0=member, 1=admin, 2=owner
  external_policy: number; // 0=deny_all, 1=allow_guests, 2=allow_any_3rd_party
  require_force_relays: boolean;
  max_seats: number;
  active_seats: number;
  policy_version: number;
  allowed_relays: string[];
  groups: PortalOrgGroupView[];
  members: PortalOrgMemberView[];
  guests: PortalOrgGuestView[];
}

export interface PortalOAuthIdentityView {
  provider: "github" | "google" | "x";
  provider_label: string;
  created_at_ms: number;
}

export interface PortalAccountSnapshot {
  account_id: number;
  handle: string;
  custody_mode: number; // 0=cloud-managed, 1=self-custody
  recovery_email_masked: string | null;
  oauth_identities: PortalOAuthIdentityView[];
  configured_oauth_providers: Array<"github" | "google" | "x">;
  root_pubkey_b64: string;
  safety_number: string;
  created_at_ms: number;
  is_owner_trusted: boolean;
  current_session: PortalWebSessionView;
  devices: PortalDeviceView[];
  social_edges: PortalSocialEdgeView[];
  active_party_ids: number[];
  active_parties: PortalPartyView[];
  party_quotas: PortalPartyQuotasView;
  web_sessions: PortalWebSessionView[];
  passkeys: PortalPasskeyView[];
  invite_quota: PortalInviteQuotaView;
  issued_invites: PortalIssuedInviteView[];
  orgs: PortalOrgView[];
}

export interface PortalStartLoginContext {
  clientIp: string;
  country: string;
  clientSummary: string;
}

export type PortalStartLoginResult =
  | {
      ok: true;
      userCode: string;
      browserBinding: string;
      browserFingerprint: string;
      expiresAtMs: number;
    }
  | { ok: false; status: number; error: string };

export type PortalLoginStatusResult =
  | {
      ok: true;
      status: "pending" | "approved" | "none";
      userCode?: string;
      browserFingerprint?: string;
      expiresAtMs?: number;
    }
  | { ok: false; status: number; error: string };

export type PortalCompleteLoginResult =
  | {
      ok: true;
      sessionCookieValue: string;
      expiresAtMs: number;
      maxAgeSec: number;
      cliApproved?: boolean;
      cliError?: string;
      handle?: string;
    }
  | { ok: false; status: number; error: string };

export type PortalHasSessionResult =
  | { ok: true; valid: true }
  | { ok: false; status: number; error: string };

export type PortalSessionMeResult =
  | { ok: true; signedIn: true; accountId: number; handle: string }
  | { ok: true; signedIn: false }
  | { ok: false; status: number; error: string };

export type PortalEmailStartResult =
  | { ok: true; sent: true; expiresAtMs: number }
  | { ok: false; status: number; error: string; retryAfterSec?: number; message?: string };

export type PortalEmailLoginVerifyResult =
  | { ok: true; status: "needs_handle" }
  | {
      ok: true;
      status: "signed_in";
      accountId: number;
      handle: string;
      sessionCookieValue: string;
      expiresAtMs: number;
      maxAgeSec: number;
      cliApproved: boolean;
      cliError?: string;
    }
  | { ok: false; status: number; error: string };

export type PortalAccountEmailVerifyResult =
  | { ok: true; maskedEmail: string }
  | { ok: false; status: number; error: string };

export type PortalAccountEmailRemoveResult =
  | { ok: true }
  | { ok: false; status: number; error: string };

export type PortalSnapshotResult =
  | { ok: true; snapshot: PortalAccountSnapshot }
  | { ok: false; status: number; error: string };

export type PortalRevokeResult =
  | { ok: true; revokedCurrent: boolean; revokedCount: number }
  | { ok: false; status: number; error: string };

export type PortalSocialActionResult =
  | {
      ok: true;
      action: "sent" | "accepted" | "removed" | "blocked" | "unblocked";
      peerAccountId: number;
    }
  | { ok: false; status: number; error: string };

export type PortalPartyActionResult =
  | { ok: true; action: "left" | "disbanded"; partyId: number }
  | { ok: false; status: number; error: string };

export type PortalMintInviteResult =
  | { ok: true; inviteId: number; inviteToken: string; expiresAtMs: number }
  | { ok: false; status: number; error: string };

export type PortalRevokeInviteResult =
  | { ok: true; inviteId: number }
  | { ok: false; status: number; error: string };

export type PortalOrgActionResult =
  | { ok: true; orgId: number; evictedCount?: number; disbandedCount?: number }
  | { ok: false; status: number; error: string };

export type PortalPasskeyLoginBeginResult =
  | {
      ok: true;
      challenge: string;
      browserBinding: string;
      rpId: string;
      timeoutMs: number;
    }
  | { ok: false; status: number; error: string };

export type PortalPasskeyRegisterBeginResult =
  | {
      ok: true;
      challenge: string;
      browserBinding: string;
      rpId: string;
      rpName: string;
      userIdB64u: string;
      userName: string;
      userDisplayName: string;
      excludeCredentialIdsB64u: string[];
      timeoutMs: number;
    }
  | { ok: false; status: number; error: string };

export type PortalPasskeyRegisterFinishResult =
  | { ok: true; passkeyId: number }
  | { ok: false; status: number; error: string };

export type PortalPasskeyDeleteResult =
  | { ok: true; revokedCurrent: boolean }
  | { ok: false; status: number; error: string };

export type PortalPasskeySignupBeginResult =
  | {
      ok: true;
      challenge: string;
      signupCookie: string;
      rpId: string;
      rpName: string;
      userIdB64u: string;
      userName: string;
      userDisplayName: string;
      algs: number[];
      timeoutMs: number;
    }
  | { ok: false; status: number; error: string };

export type PortalPasskeySignupFinishResult =
  | {
      ok: true;
      accountId: number;
      handle: string;
      passkeyId: number;
      sessionCookieValue: string;
      expiresAtMs: number;
      maxAgeSec: number;
      cliApproved: boolean;
      cliError?: string;
    }
  | { ok: false; status: number; error: string };

export type PortalPublicRoomResult = {
  found: boolean;
  hostHandle: string | null;
  partyId: number | null;
  roomCode: string | null;
  partyName: string | null;
  memberCount: number;
  liveCount: number;
  members: Array<{
    handle: string;
    client: string;
    agent_name: string;
    agent_state: string;
    status: string;
    is_guest?: boolean;
  }>;
};

export type PortalGuestJoinResult =
  | {
      ok: true;
      partyId: number;
      roomCode: string;
      name: string;
      guestToken: string;
      wsPath: string;
      wsUrl: string;
      displayName: string;
      expiresAtMs: number;
    }
  | { ok: false; status: number; error: string };

export type PortalAuthJoinResult =
  | {
      ok: true;
      partyId: number;
      roomCode: string;
      name: string;
      accountId: number;
      handle: string;
      wsPath: string;
      wsUrl: string;
      wsTicket?: string;
      expiresAtMs?: number;
    }
  | { ok: false; status: number; error: string };

export type PortalStageInviteResult =
  | { ok: true; cookieValue: string; maxAgeSec: number }
  | { ok: false; status: number; error: string };

export type PortalWsTicketResult =
  | { ok: true; wsTicket: string; wsUrl: string; expiresAtMs: number }
  | { ok: false; status: number; error: string };

export type PortalMemberPartySummaryResult =
  | {
      ok: true;
      partyId: number;
      partyName: string;
      partyKind?: 0 | 1;
      hostAccountId: number;
      hostHandle: string;
      participantCount: number;
      isLeader: boolean;
      handle: string;
      accountId: number;
    }
  | { ok: false; status: number; error: string };

export type PortalUpdatePartyResult =
  | {
      ok: true;
      partyId: number;
      name: string;
      kind: "solo" | "multi";
      partyKind: 0 | 1;
      quotas: PortalPartyQuotasView;
    }
  | { ok: false; status: number; error: string };

export type PortalInviteFriendToPartyResult =
  | {
      ok: true;
      partyId: number;
      partyInviteId: number;
      invitedHandle: string;
      expiresAtMs: number;
      promotedToMulti: boolean;
    }
  | { ok: false; status: number; error: string };

export type PortalPartyInviteMintResult =
  | {
      ok: true;
      partyInviteId: number;
      partyId: number;
      inviteUrl: string;
      shortInviteUrl: string;
      maxUses: number;
      expiresAtMs: number;
      promotedToMulti: boolean;
    }
  | { ok: false; status: number; error: string };

export type PortalAuthFlowInspectResult = {
  found: boolean;
  userCode: string;
  clientKind: string;
  deviceLabel: string;
  expiresAtMs: number;
};

export type PortalOAuthStartResult =
  | {
      ok: true;
      authorizeUrl: string;
      stateBindingCookie: string;
      maxAgeSec: number;
    }
  | { ok: false; status: number; error: string };

export type PortalOAuthCallbackResult =
  | {
      ok: true;
      outcome: "signed_in";
      accountId: number;
      handle: string;
      sessionCookieValue: string;
      expiresAtMs: number;
      maxAgeSec: number;
      nextPath: string;
      cliApproved: boolean;
      cliError?: string;
    }
  | {
      ok: true;
      outcome: "linked";
      provider: "github" | "google" | "x";
    }
  | {
      ok: true;
      outcome: "needs_handle";
      provider: "github" | "google" | "x";
      providerLabel: string;
      suggestedHandle: string;
      claimCookieValue: string;
      claimMaxAgeSec: number;
    }
  | { ok: false; status: number; error: string };

export type PortalOAuthClaimInspectResult =
  | {
      ok: true;
      provider: "github" | "google" | "x";
      providerLabel: string;
      suggestedHandle: string;
      nextPath: string;
      cliUserCode: string;
    }
  | { ok: false; status: number; error: string };

export type PortalOAuthClaimCompleteResult =
  | {
      ok: true;
      accountId: number;
      handle: string;
      sessionCookieValue: string;
      expiresAtMs: number;
      maxAgeSec: number;
      nextPath: string;
      cliApproved: boolean;
      cliError?: string;
    }
  | { ok: false; status: number; error: string };

export type PortalApproveCliFlowResult =
  | { ok: true; handle: string; deviceId: number }
  | { ok: false; status: number; error: string };

export interface PortalRpcClient {
  startLogin(ctx: PortalStartLoginContext): Promise<PortalStartLoginResult>;
  getLoginStatus(browserBinding: string, clientIp: string): Promise<PortalLoginStatusResult>;
  cancelLogin(browserBinding: string, clientIp: string): Promise<void>;
  completeLogin(browserBinding: string, clientIp: string): Promise<PortalCompleteLoginResult>;
  hasValidSession(sessionCookieValue: string, clientIp: string): Promise<PortalHasSessionResult>;
  getSessionMe(sessionCookieValue: string, clientIp: string): Promise<PortalSessionMeResult>;
  getSessionSnapshot(sessionCookieValue: string, clientIp: string): Promise<PortalSnapshotResult>;
  revokeSession(
    sessionCookieValue: string,
    clientIp: string,
    targetSessionId: number | null,
    revokeAll: boolean,
  ): Promise<PortalRevokeResult>;
  addFriendByHandle(
    sessionCookieValue: string,
    clientIp: string,
    rawHandle: string,
  ): Promise<PortalSocialActionResult>;
  acceptFriendRequest(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult>;
  removeFriendOrUnblock(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult>;
  blockPeer(
    sessionCookieValue: string,
    clientIp: string,
    targetAccountId: number,
  ): Promise<PortalSocialActionResult>;
  beginPasskeyLogin(clientIp: string): Promise<PortalPasskeyLoginBeginResult>;
  finishPasskeyLogin(params: {
    browserBinding: string;
    clientIp: string;
    country: string;
    clientSummary: string;
    credentialIdB64u: string;
    authenticatorDataB64u: string;
    clientDataJsonB64u: string;
    signatureB64u: string;
    userCode?: string;
  }): Promise<PortalCompleteLoginResult>;
  beginPasskeySignup(params: {
    handle: string;
    label?: string;
    userCode?: string;
    clientIp: string;
  }): Promise<PortalPasskeySignupBeginResult>;
  finishPasskeySignup(params: {
    signupCookie: string;
    clientIp: string;
    country: string;
    clientSummary: string;
    label?: string;
    attestationObjectB64u: string;
    clientDataJsonB64u: string;
  }): Promise<PortalPasskeySignupFinishResult>;
  isEmailLoginConfigured(): Promise<boolean>;
  portalEmailStart(params: { email: string; clientIp: string }): Promise<PortalEmailStartResult>;
  portalEmailVerify(params: {
    email: string;
    code: string;
    handle?: string;
    userCode?: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalEmailLoginVerifyResult>;
  startAccountRecoveryEmail(params: {
    sessionCookieValue: string;
    clientIp: string;
    email: string;
  }): Promise<PortalEmailStartResult>;
  verifyAccountRecoveryEmail(params: {
    sessionCookieValue: string;
    clientIp: string;
    email: string;
    code: string;
  }): Promise<PortalAccountEmailVerifyResult>;
  removeAccountRecoveryEmail(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalAccountEmailRemoveResult>;
  beginPasskeyRegister(
    sessionCookieValue: string,
    clientIp: string,
  ): Promise<PortalPasskeyRegisterBeginResult>;
  finishPasskeyRegister(params: {
    sessionCookieValue: string;
    browserBinding: string;
    clientIp: string;
    label: string;
    attestationObjectB64u: string;
    clientDataJsonB64u: string;
  }): Promise<PortalPasskeyRegisterFinishResult>;
  deletePasskey(
    sessionCookieValue: string,
    clientIp: string,
    passkeyId: number,
  ): Promise<PortalPasskeyDeleteResult>;
  revokeDeviceFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    deviceId: number,
  ): Promise<{ ok: true; evictedParties: number[] } | { ok: false; status: number; error: string }>;
  leavePartyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    partyId: number,
  ): Promise<PortalPartyActionResult>;
  disbandPartyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    partyId: number,
  ): Promise<PortalPartyActionResult>;
  mintMemberInvite(
    sessionCookieValue: string,
    clientIp: string,
    mintNonce: string,
  ): Promise<PortalMintInviteResult>;
  revokeMemberInvite(
    sessionCookieValue: string,
    clientIp: string,
    inviteId: number,
  ): Promise<PortalRevokeInviteResult>;
  updateOrgPolicyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; externalPolicy: number; requireForceRelays: boolean },
  ): Promise<PortalOrgActionResult>;
  updateGroupPolicyFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; groupId: number; externalPolicy: number | null; requireForceRelays: boolean | null },
  ): Promise<PortalOrgActionResult>;
  offboardOrgMemberFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; targetAccountId: number },
  ): Promise<PortalOrgActionResult>;
  grantOrgGuestFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; groupId: number | null; rawHandle: string; ttlHours: number },
  ): Promise<PortalOrgActionResult>;
  revokeOrgGuestFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; guestGrantId: number },
  ): Promise<PortalOrgActionResult>;
  createOrgGroupFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: {
      orgId: number;
      parentGroupId: number | null;
      slug: string;
      displayName: string;
      externalPolicy: number | null;
      requireForceRelays: boolean | null;
    },
  ): Promise<PortalOrgActionResult>;
  addOrgRelayFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; relayUrl: string },
  ): Promise<PortalOrgActionResult>;
  removeOrgRelayFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    params: { orgId: number; relayUrl: string },
  ): Promise<PortalOrgActionResult>;
  getPublicRoomByHandle(rawHandle: string): Promise<PortalPublicRoomResult>;
  getPublicRoomByCode(rawCode: string): Promise<PortalPublicRoomResult>;
  guestJoinRoom(params: {
    partyId: number;
    displayName: string;
    clientIp: string;
  }): Promise<PortalGuestJoinResult>;
  authJoinRoom(params: {
    sessionCookieValue: string;
    partyId: number;
    pendingInviteCookie?: string | null;
    clientIp: string;
  }): Promise<PortalAuthJoinResult>;
  authCreateRoom(params: {
    sessionCookieValue: string;
    partyName?: string;
    partyKind?: 0 | 1;
    e2eeMode?: 0 | 1;
    operationId?: string;
    clientIp: string;
  }): Promise<PortalAuthJoinResult>;
  updatePartyFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    name?: string;
    partyKind?: 0 | 1;
    clientIp: string;
  }): Promise<PortalUpdatePartyResult>;
  inviteFriendToPartyFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    handle: string;
    ttlSec?: number;
    clientIp: string;
  }): Promise<PortalInviteFriendToPartyResult>;
  stagePendingInvite(params: {
    partyId: number;
    secret: string;
  }): Promise<PortalStageInviteResult>;
  hasStagedInviteForParty(params: {
    partyId: number;
    pendingInviteCookie: string;
  }): Promise<{ ok: boolean }>;
  mintBrowserWsTicket(params: {
    sessionCookieValue: string;
    partyId: number;
    clientIp: string;
  }): Promise<PortalWsTicketResult>;
  getMemberPartySummary(params: {
    sessionCookieValue: string;
    partyId: number;
    clientIp: string;
  }): Promise<PortalMemberPartySummaryResult>;
  mintPartyInviteFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    maxUses?: number;
    ttlSec?: number;
    clientIp: string;
  }): Promise<PortalPartyInviteMintResult>;
  revokePartyInviteFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    partyInviteId: number;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }>;
  kickMemberFromPortal(params: {
    sessionCookieValue: string;
    partyId: number;
    targetAccountId: number;
    ban?: boolean;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }>;
  inspectAuthSessionFlow(rawCode: string): Promise<PortalAuthFlowInspectResult>;
  approveAuthSessionFlowFromPortal(
    sessionCookieValue: string,
    clientIp: string,
    rawCode: string,
  ): Promise<PortalApproveCliFlowResult>;
  getLiveStats(): Promise<PortalLiveStatsResult>;
  listConfiguredOAuthProviders(): Promise<Array<"github" | "google" | "x">>;
  startOAuthFlow(params: {
    provider: string;
    mode: "login" | "link";
    sessionCookieValue?: string;
    nextPath?: string;
    userCode?: string;
    clientIp: string;
  }): Promise<PortalOAuthStartResult>;
  completeOAuthCallback(params: {
    provider: string;
    code: string;
    state: string;
    stateBindingCookie: string;
    sessionCookieValue?: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalOAuthCallbackResult>;
  inspectOAuthClaimCookie(claimCookieValue: string): Promise<PortalOAuthClaimInspectResult>;
  completeOAuthSignup(params: {
    claimCookieValue: string;
    handle: string;
    clientIp: string;
    country: string;
    clientSummary: string;
  }): Promise<PortalOAuthClaimCompleteResult>;
  unlinkOAuthProvider(params: {
    sessionCookieValue: string;
    provider: string;
    clientIp: string;
  }): Promise<{ ok: true } | { ok: false; status: number; error: string }>;
  consumeRoomHandoffNonce(
    accountId: number,
    nonceB64u: string,
    expiresAtMs: number,
  ): Promise<{ ok: true } | { ok: false; error?: string }>;
}

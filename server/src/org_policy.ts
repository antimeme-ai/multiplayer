/**
 * Monotonic Organization & Nested Group-of-Groups Policy Evaluator (Unit 4).
 *
 * Strictly uses a single 5-hop `WITH RECURSIVE` SQLite query (zero `lineage_path`
 * string pointers, Tenet #6) so every child group can ONLY tighten its ancestors:
 *   - `external_policy`: MIN(org.external_policy, ancestor.external_policy...)
 *     (0 = deny_all, 1 = allow_guests, 2 = allow_any_3rd_party)
 *   - `require_force_relays`: MAX(org.require_force_relays, ancestor.require_force_relays...)
 *   - `active`: org.status === 0 AND every ancestor group.status === 0
 *   - `allowedRelays`: normalized `org_allowed_relays` rows (empty => operator relays)
 */

export const ORG_ROLE = {
  MEMBER: 0,
  ADMIN: 1,
  OWNER: 2,
} as const;

export const OPERATOR_RELAYS = [
  { url: "https://relay.multiplayer.tech", region: "global", label: "Global (default)", default: true },
  { url: "https://relay-wnam.multiplayer.tech", region: "wnam", label: "North America West", default: false },
  { url: "https://relay-enam.multiplayer.tech", region: "enam", label: "North America East", default: false },
  { url: "https://relay-weur.multiplayer.tech", region: "weur", label: "Western Europe", default: false },
  { url: "https://relay-eeur.multiplayer.tech", region: "eeur", label: "Eastern Europe", default: false },
  { url: "https://relay-apac.multiplayer.tech", region: "apac", label: "Asia-Pacific", default: false },
] as const;

export const OPERATOR_RELAY_URLS = new Set<string>(OPERATOR_RELAYS.map((r) => r.url));

export const GROUP_ROLE = {
  MEMBER: 0,
  ADMIN: 1,
} as const;

export const EXTERNAL_POLICY = {
  DENY_ALL: 0,
  ALLOW_GUESTS: 1,
  ALLOW_ANY_3RD_PARTY: 2,
} as const;

export const ORG_AUDIT_ACTION = {
  ORG_POLICY_UPDATED: 1,
  GROUP_POLICY_UPDATED: 2,
  MEMBER_ADDED: 3,
  MEMBER_REMOVED: 4,
  MEMBER_ROLE_CHANGED: 5,
  GROUP_MEMBER_ADDED: 6,
  GROUP_MEMBER_REMOVED: 7,
  GUEST_GRANTED: 8,
  GUEST_REVOKED: 9,
  RELAY_ADDED: 10,
  RELAY_REMOVED: 11,
  ORG_INVITE_MINTED: 12,
  ORG_SUSPENDED: 13,
  GROUP_CREATED: 14,
} as const;

export interface EffectiveOrgPolicy {
  active: boolean;
  orgId: number;
  groupId: number | null;
  policyVersion: number;
  externalPolicy: 0 | 1 | 2;
  requireForceRelays: boolean;
  allowedRelays: string[];
  ancestorGroupIds: number[];
}

export interface OrgPartyAccessDecision {
  allowed: boolean;
  isOrgMember: boolean;
  guestExpiresAtMs: number | null;
  effective: EffectiveOrgPolicy;
}

export async function evaluateOrgEffectivePolicy(
  db: D1Database,
  orgId: number,
  groupId: number | null,
): Promise<EffectiveOrgPolicy> {
  const closed: EffectiveOrgPolicy = {
    active: false,
    orgId,
    groupId,
    policyVersion: 0,
    externalPolicy: 0,
    requireForceRelays: true,
    allowedRelays: [],
    ancestorGroupIds: [],
  };

  const [orgRow, relayRowsRes] = await Promise.all([
    db
      .prepare(
        "SELECT status, external_policy, require_force_relays, policy_version FROM orgs WHERE org_id = ?",
      )
      .bind(orgId)
      .first(),
    db
      .prepare("SELECT relay_url FROM org_allowed_relays WHERE org_id = ? ORDER BY relay_url ASC LIMIT 4")
      .bind(orgId)
      .all(),
  ]);

  if (!orgRow) return closed;

  const orgActive = Number(orgRow.status) === 0;
  let effectiveExt = Number(orgRow.external_policy) as 0 | 1 | 2;
  let effectiveForce = Number(orgRow.require_force_relays) === 1;
  const policyVersion = Number(orgRow.policy_version);
  const allowedRelays = (relayRowsRes.results ?? []).map((r) => String(r.relay_url));

  if (groupId === null) {
    return {
      active: orgActive,
      orgId,
      groupId: null,
      policyVersion,
      externalPolicy: effectiveExt,
      requireForceRelays: effectiveForce,
      allowedRelays,
      ancestorGroupIds: [],
    };
  }

  // Single 5-hop WITH RECURSIVE walk from `groupId` up to depth 0 root group (no lineage_path!)
  const chainRes = await db
    .prepare(
      `WITH RECURSIVE chain(group_id, parent_group_id, external_policy, require_force_relays, status, hop) AS (
         SELECT group_id, parent_group_id, external_policy, require_force_relays, status, 0
         FROM org_groups
         WHERE org_id = ? AND group_id = ?
         UNION ALL
         SELECT g.group_id, g.parent_group_id, g.external_policy, g.require_force_relays, g.status, c.hop + 1
         FROM org_groups g
         JOIN chain c ON g.org_id = ? AND g.group_id = c.parent_group_id
         WHERE c.hop < 5
       )
       SELECT group_id, external_policy, require_force_relays, status FROM chain`,
    )
    .bind(orgId, groupId, orgId)
    .all();

  const chain = chainRes.results ?? [];
  if (chain.length === 0) {
    return { ...closed, policyVersion };
  }

  let allAncestorsActive = orgActive;
  const ancestorGroupIds: number[] = [];
  for (const row of chain) {
    ancestorGroupIds.push(Number(row.group_id));
    if (Number(row.status) !== 0) {
      allAncestorsActive = false;
    }
    if (row.external_policy !== null && row.external_policy !== undefined) {
      const gp = Number(row.external_policy);
      if (gp < effectiveExt) {
        effectiveExt = gp as 0 | 1 | 2;
      }
    }
    if (Number(row.require_force_relays) === 1) {
      effectiveForce = true;
    }
  }

  return {
    active: allAncestorsActive,
    orgId,
    groupId,
    policyVersion,
    externalPolicy: effectiveExt,
    requireForceRelays: effectiveForce,
    allowedRelays,
    ancestorGroupIds,
  };
}

export async function evaluateAccountAccessToOrgParty(
  db: D1Database,
  orgId: number,
  groupId: number | null,
  accountId: number,
  nowMs: number,
): Promise<OrgPartyAccessDecision> {
  const effective = await evaluateOrgEffectivePolicy(db, orgId, groupId);
  if (!effective.active) {
    return { allowed: false, isOrgMember: false, guestExpiresAtMs: null, effective };
  }

  // Check org membership (H3: suspended/offboarded members with status != 0 are ALWAYS denied,
  // never falling through to guest or ALLOW_ANY_3RD_PARTY access!)
  const memRow = await db
    .prepare("SELECT role, status FROM org_members WHERE org_id = ? AND account_id = ?")
    .bind(orgId, accountId)
    .first();

  if (memRow && Number(memRow.status) !== 0) {
    return { allowed: false, isOrgMember: false, guestExpiresAtMs: null, effective };
  }

  if (memRow && Number(memRow.status) === 0) {
    const role = Number(memRow.role);
    if (groupId === null || role >= ORG_ROLE.ADMIN) {
      return { allowed: true, isOrgMember: true, guestExpiresAtMs: null, effective };
    }
    // Group-scoped party: check membership in the target group (or any ancestor group? No — exact group or child group!)
    const grpMem = await db
      .prepare(
        `WITH RECURSIVE subtree(group_id, hop) AS (
           SELECT group_id, 0 FROM org_groups WHERE org_id = ? AND group_id = ? AND status = 0
           UNION ALL
           SELECT g.group_id, s.hop + 1
           FROM org_groups g
           JOIN subtree s ON g.org_id = ? AND g.parent_group_id = s.group_id AND g.status = 0
           WHERE s.hop < 5
         )
         SELECT 1 AS ok
         FROM org_group_members m
         JOIN subtree s ON s.group_id = m.group_id
         WHERE m.org_id = ? AND m.account_id = ?
         LIMIT 1`,
      )
      .bind(orgId, groupId, orgId, orgId, accountId)
      .first();
    if (grpMem) {
      return { allowed: true, isOrgMember: true, guestExpiresAtMs: null, effective };
    }
  }

  // External / non-group-member evaluation under monotonic effective.externalPolicy
  if (effective.externalPolicy === EXTERNAL_POLICY.DENY_ALL) {
    return { allowed: false, isOrgMember: false, guestExpiresAtMs: null, effective };
  }

  if (effective.externalPolicy === EXTERNAL_POLICY.ALLOW_ANY_3RD_PARTY) {
    return { allowed: true, isOrgMember: false, guestExpiresAtMs: null, effective };
  }

  // externalPolicy === ALLOW_GUESTS (1): require active, non-revoked, unexpired guest grant
  // scoped to org-wide (group_id IS NULL) OR matching `groupId` / an ancestor group!
  const guestRows = await db
    .prepare(
      `SELECT group_id, expires_at_ms
       FROM org_external_guests
       WHERE org_id = ? AND account_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?`,
    )
    .bind(orgId, accountId, nowMs)
    .all();

  const ancestorSet = new Set(effective.ancestorGroupIds);
  let bestExpiry: number | null = null;
  for (const r of guestRows.results ?? []) {
    const gId = r.group_id === null || r.group_id === undefined ? null : Number(r.group_id);
    if (gId === null || (groupId !== null && ancestorSet.has(gId))) {
      const exp = Number(r.expires_at_ms);
      if (bestExpiry === null || exp > bestExpiry) {
        bestExpiry = exp;
      }
    }
  }
  if (bestExpiry !== null) {
    return { allowed: true, isOrgMember: false, guestExpiresAtMs: bestExpiry, effective };
  }

  return { allowed: false, isOrgMember: false, guestExpiresAtMs: null, effective };
}

/**
 * Checks whether an endpoint's relay URL is permitted by an org's `allowedRelays` list
 * (enforced on BOTH AllowRelays and ForceRelays so org members cannot smuggle rogue relays!).
 */
export function isRelayAllowedForOrg(
  relayPolicy: number,
  endpointRelayUrl: string,
  orgAllowedRelays: string[],
  operatorRelayUrls: Set<string>,
): boolean {
  if (relayPolicy === 2) {
    return endpointRelayUrl === "";
  }
  if (orgAllowedRelays.length > 0) {
    if (relayPolicy === 1) {
      return orgAllowedRelays.includes(endpointRelayUrl);
    }
    // AllowRelays (0): empty relay URL allowed (direct), non-empty MUST be in org's allowlist!
    return endpointRelayUrl === "" || orgAllowedRelays.includes(endpointRelayUrl);
  }
  // No custom org relays configured: ForceRelays must use operator relays; AllowRelays may use operator or empty
  if (relayPolicy === 1) {
    return operatorRelayUrls.has(endpointRelayUrl);
  }
  return endpointRelayUrl === "" || operatorRelayUrls.has(endpointRelayUrl);
}

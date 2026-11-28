/**
 * Authoritative Organization & Nested Group-of-Groups Service (Unit 4).
 *
 * Shared by BOTH RFC 9421 `/v1/orgs/*` routes and `PortalRpc` so role matrices,
 * root/root-passkey Owner tiering, atomic Last-Owner guards, Group Admin
 * tighten-only constraints, `policy_version` bumps, `org_audit_log`, and instant
 * push-eviction across all active `PartyDO`s are enforced identically everywhere.
 */

import { isValidSafeId, randomGlobalId } from "./binary";
import {
  evaluateOrgEffectivePolicy,
  GROUP_ROLE,
  ORG_AUDIT_ACTION,
  ORG_ROLE,
} from "./org_policy";
import type { PortalOrgGroupView, PortalOrgGuestView, PortalOrgMemberView, PortalOrgView } from "./portal_types";
import type { Env } from "./types";
import { wasmValidateCorporateRelayUrl } from "./wasm_bridge";

const GROUP_SLUG_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const MIN_GUEST_TTL_MS = 5 * 60 * 1000;
const MAX_GUEST_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ORG_RELAYS = 4;
const MAX_ORG_ACTIVE_GUESTS = 64;

const MAX_ENFORCEMENT_BACKOFF_MS = 15 * 60_000;
const ENFORCEMENT_RPC_CONCURRENCY = 32;

export type OrgMutationResult =
  | {
      ok: true;
      orgId: number;
      evictedCount: number;
      disbandedCount: number;
      id?: number;
      enforcementId?: number;
      targetPolicyGen?: number;
      pendingCount?: number;
      converged?: boolean;
    }
  | { ok: false; status: number; error: string };

export interface OrgEnforcementSummary {
  evictedCount: number;
  disbandedCount: number;
  enforcementId?: number;
  targetPolicyGen?: number;
  pendingCount: number;
  converged: boolean;
}

export interface RetryOrgEnforcementsResult {
  processedEnforcements: number;
  convergedEnforcements: number;
  stillPendingEnforcements: number;
  ackedTargets: number;
  failedTargets: number;
  evictedCount: number;
  disbandedCount: number;
}

function computeEnforcementBackoffMs(attempts: number): number {
  const exp = Math.min(Math.max(attempts, 1), 10);
  return Math.min(MAX_ENFORCEMENT_BACKOFF_MS, 1000 * 2 ** exp);
}

async function discoverActiveOrgPartyIds(
  db: D1Database,
  orgId: number,
  enforcementId: number,
  nowMs: number,
): Promise<number[]> {
  let cursor = 0;
  const allPartyIds: number[] = [];
  // Exhaustive cursor pagination (NO 16-page / 1,024-room cap!)
  while (true) {
    const rows = await db
      .prepare(
        "SELECT party_id FROM party_directory WHERE org_id = ? AND state = 0 AND party_id > ? ORDER BY party_id ASC LIMIT 64",
      )
      .bind(orgId, cursor)
      .all();
    const list = rows.results ?? [];
    if (list.length === 0) break;
    const pageIds: number[] = [];
    for (const r of list) {
      const pid = Number(r.party_id);
      if (isValidSafeId(pid)) {
        pageIds.push(pid);
        allPartyIds.push(pid);
      }
    }
    if (pageIds.length > 0) {
      // Only insert targets while enforcement is still open (status = 0), serialized with atomic finalization!
      await db.batch(
        pageIds.map((pid) =>
          db
            .prepare(
              `INSERT OR IGNORE INTO org_enforcement_targets
                 (enforcement_id, party_id, acked_at_ms, attempts, next_retry_ms)
               SELECT ?, ?, NULL, 0, ?
               WHERE EXISTS (SELECT 1 FROM org_policy_enforcements WHERE enforcement_id = ? AND status = 0)`,
            )
            .bind(enforcementId, pid, nowMs, enforcementId),
        ),
      );
    }
    cursor = Number(list[list.length - 1]!.party_id);
    if (list.length < 64) break;
  }
  return allPartyIds;
}

async function executeTargetDeliveries(
  env: Env,
  enforcementId: number,
  targetPolicyGen: number,
  targets: Array<{ targetRowId: number | null; partyId: number; attempts: number }>,
  nowMs: number,
): Promise<{ evictedCount: number; disbandedCount: number; ackedTargets: number; failedTargets: number }> {
  let evictedCount = 0;
  let disbandedCount = 0;
  let ackedTargets = 0;
  let failedTargets = 0;

  for (let i = 0; i < targets.length; i += ENFORCEMENT_RPC_CONCURRENCY) {
    const chunk = targets.slice(i, i + ENFORCEMENT_RPC_CONCURRENCY);
    const outcomes = await Promise.all(
      chunk.map(async (t) => {
        try {
          const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(t.partyId)));
          const res = await stub.enforceOrgPolicy(nowMs, targetPolicyGen);
          const validAck =
            Boolean(res) &&
            res.ok === true &&
            res.partyId === t.partyId &&
            res.appliedPolicyGen >= targetPolicyGen;
          return {
            target: t,
            acked: validAck,
            evicted: Array.isArray(res?.evictedAccounts) ? res.evictedAccounts.length : 0,
            disbanded: Boolean(res?.disbanded),
          };
        } catch {
          return {
            target: t,
            acked: false,
            evicted: 0,
            disbanded: false,
          };
        }
      }),
    );

    const dbStmts: D1PreparedStatement[] = [];
    for (const o of outcomes) {
      evictedCount += o.evicted;
      if (o.disbanded) disbandedCount++;
      if (o.acked) {
        ackedTargets++;
        if (o.target.targetRowId !== null) {
          dbStmts.push(
            env.CONTROL_DB.prepare(
              "UPDATE org_enforcement_targets SET acked_at_ms = ?, attempts = attempts + 1 WHERE target_row_id = ? AND acked_at_ms IS NULL",
            ).bind(nowMs, o.target.targetRowId),
          );
        } else {
          dbStmts.push(
            env.CONTROL_DB.prepare(
              "UPDATE org_enforcement_targets SET acked_at_ms = ?, attempts = attempts + 1 WHERE enforcement_id = ? AND party_id = ? AND acked_at_ms IS NULL",
            ).bind(nowMs, enforcementId, o.target.partyId),
          );
        }
      } else {
        failedTargets++;
        const nextAttempts = o.target.attempts + 1;
        const nextRetryMs = nowMs + computeEnforcementBackoffMs(nextAttempts);
        if (o.target.targetRowId !== null) {
          dbStmts.push(
            env.CONTROL_DB.prepare(
              "UPDATE org_enforcement_targets SET attempts = ?, next_retry_ms = ? WHERE target_row_id = ? AND acked_at_ms IS NULL",
            ).bind(nextAttempts, nextRetryMs, o.target.targetRowId),
          );
        } else {
          dbStmts.push(
            env.CONTROL_DB.prepare(
              "UPDATE org_enforcement_targets SET attempts = ?, next_retry_ms = ? WHERE enforcement_id = ? AND party_id = ? AND acked_at_ms IS NULL",
            ).bind(nextAttempts, nextRetryMs, enforcementId, o.target.partyId),
          );
        }
      }
    }
    if (dbStmts.length > 0) {
      await env.CONTROL_DB.batch(dbStmts);
    }
  }

  return { evictedCount, disbandedCount, ackedTargets, failedTargets };
}

/**
 * Atomically recomputes unacked target count and flips status = 1 in ONE single SQL statement
 * (closes Astra P1: no concurrent target insert can coexist with status = 1!).
 */
async function finalizeEnforcementCounts(
  db: D1Database,
  enforcementId: number,
  nowMs: number,
  scanComplete: boolean,
): Promise<{ pendingCount: number; converged: boolean }> {
  const sc = scanComplete ? 1 : 0;
  const row = await db
    .prepare(
      `UPDATE org_policy_enforcements
       SET
         scan_complete = CASE WHEN ? = 1 THEN 1 ELSE scan_complete END,
         pending_party_count = (
           SELECT COUNT(*)
           FROM org_enforcement_targets t
           WHERE t.enforcement_id = org_policy_enforcements.enforcement_id
             AND t.acked_at_ms IS NULL
         ),
         status = CASE
           WHEN (CASE WHEN ? = 1 THEN 1 ELSE scan_complete END) = 1
             AND (
               SELECT COUNT(*)
               FROM org_enforcement_targets t
               WHERE t.enforcement_id = org_policy_enforcements.enforcement_id
                 AND t.acked_at_ms IS NULL
             ) = 0
           THEN 1
           ELSE 0
         END,
         completed_at_ms = CASE
           WHEN (CASE WHEN ? = 1 THEN 1 ELSE scan_complete END) = 1
             AND (
               SELECT COUNT(*)
               FROM org_enforcement_targets t
               WHERE t.enforcement_id = org_policy_enforcements.enforcement_id
                 AND t.acked_at_ms IS NULL
             ) = 0
           THEN COALESCE(completed_at_ms, ?)
           ELSE NULL
         END
       WHERE enforcement_id = ?
       RETURNING pending_party_count, status`,
    )
    .bind(sc, sc, sc, nowMs, enforcementId)
    .first();
  const pendingCount = Number(row?.pending_party_count ?? 0);
  const converged = Number(row?.status ?? 0) === 1;
  return { pendingCount, converged };
}

export async function enforceOrgPolicyOnActiveParties(
  env: Env,
  orgId: number,
  nowMs: number,
  opts?: { enforcementId?: number; targetPolicyGen?: number },
): Promise<OrgEnforcementSummary> {
  let targetPolicyGen = opts?.targetPolicyGen;
  if (targetPolicyGen === undefined) {
    const orgRow = await env.CONTROL_DB.prepare("SELECT policy_version FROM orgs WHERE org_id = ?")
      .bind(orgId)
      .first();
    if (!orgRow) {
      return { evictedCount: 0, disbandedCount: 0, pendingCount: 0, converged: true };
    }
    targetPolicyGen = Number(orgRow.policy_version);
  }

  let enforcementId = opts?.enforcementId;
  if (enforcementId === undefined) {
    const ins = await env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       VALUES (?, ?, 0, 0, 0, ?, NULL)
       RETURNING enforcement_id`,
    )
      .bind(orgId, targetPolicyGen, nowMs)
      .first();
    enforcementId = Number(ins!.enforcement_id);
  }

  const partyIds = await discoverActiveOrgPartyIds(env.CONTROL_DB, orgId, enforcementId, nowMs);

  if (partyIds.length === 0) {
    const fin = await finalizeEnforcementCounts(env.CONTROL_DB, enforcementId, nowMs, true);
    return {
      evictedCount: 0,
      disbandedCount: 0,
      enforcementId,
      targetPolicyGen,
      pendingCount: fin.pendingCount,
      converged: fin.converged,
    };
  }

  // Mark exhaustive scan complete atomically with live unacked count before pushing RPCs.
  await finalizeEnforcementCounts(env.CONTROL_DB, enforcementId, nowMs, true);

  const delivery = await executeTargetDeliveries(
    env,
    enforcementId,
    targetPolicyGen,
    partyIds.map((pid) => ({ targetRowId: null, partyId: pid, attempts: 0 })),
    nowMs,
  );

  const fin = await finalizeEnforcementCounts(env.CONTROL_DB, enforcementId, nowMs, true);
  return {
    evictedCount: delivery.evictedCount,
    disbandedCount: delivery.disbandedCount,
    enforcementId,
    targetPolicyGen,
    pendingCount: fin.pendingCount,
    converged: fin.converged,
  };
}

export async function retryPendingOrgEnforcements(
  env: Env,
  nowMs: number,
): Promise<RetryOrgEnforcementsResult> {
  const res = await env.CONTROL_DB.prepare(
    `SELECT enforcement_id, org_id, target_policy_gen
     FROM org_policy_enforcements
     WHERE status = 0
     ORDER BY created_at_ms ASC
     LIMIT 32`,
  ).all();
  const pendingRows = res.results ?? [];

  let processedEnforcements = 0;
  let convergedEnforcements = 0;
  let stillPendingEnforcements = 0;
  let ackedTargets = 0;
  let failedTargets = 0;
  let evictedCount = 0;
  let disbandedCount = 0;

  for (const row of pendingRows) {
    const enforcementId = Number(row.enforcement_id);
    const orgId = Number(row.org_id);
    const targetPolicyGen = Number(row.target_policy_gen);
    processedEnforcements++;

    // Exhaustive re-scan catches pre-scan crashes (scan_complete = 0) and concurrently created rooms!
    await discoverActiveOrgPartyIds(env.CONTROL_DB, orgId, enforcementId, nowMs);

    // Deliver ALL due unacked targets across exhaustive pages!
    let targetCursor = 0;
    while (true) {
      const dueRes = await env.CONTROL_DB.prepare(
        `SELECT target_row_id, party_id, attempts
         FROM org_enforcement_targets
         WHERE enforcement_id = ? AND acked_at_ms IS NULL AND next_retry_ms <= ? AND target_row_id > ?
         ORDER BY target_row_id ASC
         LIMIT 64`,
      )
        .bind(enforcementId, nowMs, targetCursor)
        .all();
      const dueRows = dueRes.results ?? [];
      if (dueRows.length === 0) break;
      const dueTargets = dueRows.map((r) => ({
        targetRowId: Number(r.target_row_id),
        partyId: Number(r.party_id),
        attempts: Number(r.attempts),
      }));
      const delivery = await executeTargetDeliveries(
        env,
        enforcementId,
        targetPolicyGen,
        dueTargets,
        nowMs,
      );
      ackedTargets += delivery.ackedTargets;
      failedTargets += delivery.failedTargets;
      evictedCount += delivery.evictedCount;
      disbandedCount += delivery.disbandedCount;
      targetCursor = dueTargets[dueTargets.length - 1]!.targetRowId;
      if (dueRows.length < 64) break;
    }

    const fin = await finalizeEnforcementCounts(env.CONTROL_DB, enforcementId, nowMs, true);
    if (fin.converged) {
      convergedEnforcements++;
    } else {
      stillPendingEnforcements++;
    }
  }

  return {
    processedEnforcements,
    convergedEnforcements,
    stillPendingEnforcements,
    ackedTargets,
    failedTargets,
    evictedCount,
    disbandedCount,
  };
}

async function getActorOrgRole(
  db: D1Database,
  orgId: number,
  accountId: number,
): Promise<{ active: boolean; role: number } | null> {
  const row = await db
    .prepare(
      `SELECT m.role, m.status AS mem_status, o.status AS org_status
       FROM org_members m
       JOIN orgs o ON o.org_id = m.org_id
       WHERE m.org_id = ? AND m.account_id = ?`,
    )
    .bind(orgId, accountId)
    .first();
  if (!row) return null;
  return {
    active: Number(row.mem_status) === 0 && Number(row.org_status) === 0,
    role: Number(row.role),
  };
}

async function isActorGroupAdmin(
  db: D1Database,
  orgId: number,
  groupId: number,
  accountId: number,
): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS ok
       FROM org_group_members gm
       JOIN org_groups g ON g.group_id = gm.group_id AND g.org_id = gm.org_id
       WHERE gm.org_id = ? AND gm.group_id = ? AND gm.account_id = ? AND gm.role = ? AND g.status = 0`,
    )
    .bind(orgId, groupId, accountId, GROUP_ROLE.ADMIN)
    .first();
  return row !== null;
}

export async function listAccountOrgs(
  env: Env,
  accountId: number,
  nowMs: number,
): Promise<PortalOrgView[]> {
  const orgRowsRes = await env.CONTROL_DB.prepare(
    `SELECT o.org_id, o.slug, o.display_name, o.external_policy, o.require_force_relays,
            o.max_seats, o.policy_version, m.role AS my_role,
            (SELECT COUNT(*) FROM org_members om WHERE om.org_id = o.org_id AND om.status = 0) AS active_seats
     FROM org_members m
     JOIN orgs o ON o.org_id = m.org_id
     WHERE m.account_id = ? AND m.status = 0 AND o.status = 0
     ORDER BY o.display_name ASC
     LIMIT 16`,
  )
    .bind(accountId)
    .all();

  const out: PortalOrgView[] = [];
  for (const r of orgRowsRes.results ?? []) {
    const orgId = Number(r.org_id);
    const myRole = Number(r.my_role);

    const [relaysRes, groupsRes, myGroupRolesRes, membersRes, guestsRes] = await Promise.all([
      env.CONTROL_DB.prepare("SELECT relay_url FROM org_allowed_relays WHERE org_id = ? ORDER BY relay_url ASC")
        .bind(orgId)
        .all(),
      env.CONTROL_DB.prepare(
        `SELECT group_id, parent_group_id, depth, slug, display_name, external_policy, require_force_relays
         FROM org_groups WHERE org_id = ? AND status = 0 ORDER BY depth ASC, slug ASC LIMIT 64`,
      )
        .bind(orgId)
        .all(),
      env.CONTROL_DB.prepare(
        "SELECT group_id, role FROM org_group_members WHERE org_id = ? AND account_id = ?",
      )
        .bind(orgId, accountId)
        .all(),
      myRole >= ORG_ROLE.ADMIN
        ? env.CONTROL_DB.prepare(
            `SELECT m.account_id, a.handle, m.role
             FROM org_members m
             JOIN accounts_index a ON a.account_id = m.account_id
             WHERE m.org_id = ? AND m.status = 0
             ORDER BY m.role DESC, a.handle ASC LIMIT 100`,
          )
            .bind(orgId)
            .all()
        : Promise.resolve({ results: [] as Record<string, unknown>[] }),
      env.CONTROL_DB.prepare(
        `SELECT g.guest_grant_id, g.account_id, a.handle, g.group_id, g.expires_at_ms
         FROM org_external_guests g
         JOIN accounts_index a ON a.account_id = g.account_id
         WHERE g.org_id = ? AND g.revoked_at_ms IS NULL AND g.expires_at_ms > ?
         ORDER BY g.expires_at_ms DESC LIMIT 64`,
      )
        .bind(orgId, nowMs)
        .all(),
    ]);

    const myGroupRoleMap = new Map<number, number>();
    for (const gr of myGroupRolesRes.results ?? []) {
      myGroupRoleMap.set(Number(gr.group_id), Number(gr.role));
    }

    // M6: Compute monotonic effective_external_policy in-memory from already-fetched rows (0 extra D1 queries!)
    const rawGroupMap = new Map<
      number,
      { parent_group_id: number | null; external_policy: number | null }
    >();
    for (const g of groupsRes.results ?? []) {
      rawGroupMap.set(Number(g.group_id), {
        parent_group_id:
          g.parent_group_id === null || g.parent_group_id === undefined
            ? null
            : Number(g.parent_group_id),
        external_policy:
          g.external_policy === null || g.external_policy === undefined
            ? null
            : Number(g.external_policy),
      });
    }
    const orgExtPol = Number(r.external_policy);
    const groups: PortalOrgGroupView[] = (groupsRes.results ?? []).map((g) => {
      const gid = Number(g.group_id);
      let effExt = orgExtPol;
      let cur: number | null = gid;
      for (let hop = 0; hop < 6 && cur !== null; hop++) {
        const node = rawGroupMap.get(cur);
        if (!node) break;
        if (node.external_policy !== null && node.external_policy < effExt) {
          effExt = node.external_policy;
        }
        cur = node.parent_group_id;
      }
      return {
        group_id: gid,
        parent_group_id:
          g.parent_group_id === null || g.parent_group_id === undefined
            ? null
            : Number(g.parent_group_id),
        depth: Number(g.depth),
        slug: String(g.slug),
        display_name: String(g.display_name),
        external_policy:
          g.external_policy === null || g.external_policy === undefined
            ? null
            : Number(g.external_policy),
        effective_external_policy: effExt,
        require_force_relays:
          g.require_force_relays === null || g.require_force_relays === undefined
            ? null
            : Number(g.require_force_relays),
        my_group_role: myGroupRoleMap.get(gid) ?? null,
      };
    });

    const members: PortalOrgMemberView[] = (membersRes.results ?? []).map((m) => ({
      account_id: Number(m.account_id),
      handle: m.handle ? String(m.handle) : null,
      role: Number(m.role),
    }));

    // Only expose guests if caller is org Admin/Owner or Group Admin of that guest's group
    const guests: PortalOrgGuestView[] = (guestsRes.results ?? [])
      .filter((gu) => {
        if (myRole >= ORG_ROLE.ADMIN) return true;
        const gid = gu.group_id === null || gu.group_id === undefined ? null : Number(gu.group_id);
        return gid !== null && myGroupRoleMap.get(gid) === GROUP_ROLE.ADMIN;
      })
      .map((gu) => ({
        guest_grant_id: Number(gu.guest_grant_id),
        account_id: Number(gu.account_id),
        handle: gu.handle ? String(gu.handle) : null,
        group_id: gu.group_id === null || gu.group_id === undefined ? null : Number(gu.group_id),
        expires_at_ms: Number(gu.expires_at_ms),
      }));

    out.push({
      org_id: orgId,
      slug: String(r.slug),
      display_name: String(r.display_name),
      my_role: myRole,
      external_policy: Number(r.external_policy),
      require_force_relays: Number(r.require_force_relays) === 1,
      max_seats: Number(r.max_seats),
      active_seats: Number(r.active_seats),
      policy_version: Number(r.policy_version),
      allowed_relays: (relaysRes.results ?? []).map((rl) => String(rl.relay_url)),
      groups,
      members,
      guests,
    });
  }
  return out;
}

export async function updateOrgPolicy(
  env: Env,
  params: {
    orgId: number;
    actorAccountId: number;
    isRootOrOwnerTrusted: boolean;
    externalPolicy: number;
    requireForceRelays: boolean;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId)) return { ok: false, status: 404, error: "not_found" };
  if (
    !Number.isSafeInteger(params.externalPolicy) ||
    params.externalPolicy < 0 ||
    params.externalPolicy > 2
  ) {
    return { ok: false, status: 400, error: "invalid_external_policy" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };
  if (actor.role !== ORG_ROLE.OWNER) return { ok: false, status: 403, error: "owner_role_required" };
  if (!params.isRootOrOwnerTrusted) return { ok: false, status: 403, error: "root_key_required" };

  const prev = await env.CONTROL_DB.prepare(
    "SELECT external_policy FROM orgs WHERE org_id = ? AND status = 0",
  )
    .bind(params.orgId)
    .first();
  if (!prev) return { ok: false, status: 404, error: "not_found" };

  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      `UPDATE orgs
       SET external_policy = ?, require_force_relays = ?, policy_version = policy_version + 1, updated_at_ms = ?
       WHERE org_id = ? AND status = 0
       RETURNING policy_version`,
    ).bind(params.externalPolicy, params.requireForceRelays ? 1 : 0, params.nowMs, params.orgId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
    ).bind(
      randomGlobalId(),
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.ORG_POLICY_UPDATED,
      Number(prev.external_policy),
      params.externalPolicy,
      params.nowMs,
    ),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ? AND o.status = 0
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId),
  ]);

  const enfRow = batchRes[2]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, ...enforced };
}

export async function addOrgRelay(
  env: Env,
  params: {
    orgId: number;
    actorAccountId: number;
    isRootOrOwnerTrusted: boolean;
    relayUrl: string;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId)) return { ok: false, status: 404, error: "not_found" };
  if (!wasmValidateCorporateRelayUrl(params.relayUrl)) {
    return { ok: false, status: 400, error: "invalid_corporate_relay_url" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };
  if (actor.role !== ORG_ROLE.OWNER) return { ok: false, status: 403, error: "owner_role_required" };
  if (!params.isRootOrOwnerTrusted) return { ok: false, status: 403, error: "root_key_required" };

  const entryId = randomGlobalId();
  let inserted = 0;
  try {
    // M7: Execute conditional INSERT first so 0-row no-ops never bump policy_version or write phantom audit rows!
    const ins = await env.CONTROL_DB.prepare(
      `INSERT INTO org_allowed_relays (relay_entry_id, org_id, relay_url, created_at_ms)
       SELECT ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM org_allowed_relays WHERE org_id = ?) < ?`,
    )
      .bind(entryId, params.orgId, params.relayUrl, params.nowMs, params.orgId, MAX_ORG_RELAYS)
      .run();
    inserted = ins.meta?.changes ?? 0;
  } catch {
    return { ok: false, status: 409, error: "relay_already_added" };
  }
  if (inserted !== 1) {
    return { ok: false, status: 409, error: "relay_limit_reached" };
  }
  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ? AND status = 0 RETURNING policy_version",
    ).bind(params.nowMs, params.orgId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, ?)`,
    ).bind(
      randomGlobalId(),
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.RELAY_ADDED,
      params.nowMs,
    ),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ? AND o.status = 0
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId),
  ]);
  const enfRow = batchRes[2]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, id: entryId, ...enforced };
}

export async function removeOrgRelay(
  env: Env,
  params: {
    orgId: number;
    actorAccountId: number;
    isRootOrOwnerTrusted: boolean;
    relayUrl: string;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId)) return { ok: false, status: 404, error: "not_found" };
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };
  if (actor.role !== ORG_ROLE.OWNER) return { ok: false, status: 403, error: "owner_role_required" };
  if (!params.isRootOrOwnerTrusted) return { ok: false, status: 403, error: "root_key_required" };

  const del = await env.CONTROL_DB.prepare(
    "DELETE FROM org_allowed_relays WHERE org_id = ? AND relay_url = ?",
  )
    .bind(params.orgId, params.relayUrl)
    .run();
  if ((del.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ? AND status = 0 RETURNING policy_version",
    ).bind(params.nowMs, params.orgId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, ?)`,
    ).bind(
      randomGlobalId(),
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.RELAY_REMOVED,
      params.nowMs,
    ),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ? AND o.status = 0
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId),
  ]);
  const enfRow = batchRes[2]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, ...enforced };
}

export async function createOrgGroup(
  env: Env,
  params: {
    orgId: number;
    actorAccountId: number;
    parentGroupId: number | null;
    slug: string;
    displayName: string;
    externalPolicy: number | null;
    requireForceRelays: boolean | null;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId)) return { ok: false, status: 404, error: "not_found" };
  const cleanSlug = params.slug.trim().toLowerCase();
  const cleanName = params.displayName.trim();
  if (!GROUP_SLUG_RE.test(cleanSlug) || cleanName.length < 1 || cleanName.length > 80) {
    return { ok: false, status: 400, error: "invalid_group_params" };
  }
  if (
    params.externalPolicy !== null &&
    (!Number.isSafeInteger(params.externalPolicy) || params.externalPolicy < 0 || params.externalPolicy > 2)
  ) {
    return { ok: false, status: 400, error: "invalid_external_policy" };
  }

  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };
  if (actor.role < ORG_ROLE.ADMIN) return { ok: false, status: 403, error: "admin_role_required" };

  let depth = 0;
  if (params.parentGroupId !== null) {
    if (!isValidSafeId(params.parentGroupId)) return { ok: false, status: 400, error: "invalid_parent_group" };
    const parent = await env.CONTROL_DB.prepare(
      "SELECT depth FROM org_groups WHERE org_id = ? AND group_id = ? AND status = 0",
    )
      .bind(params.orgId, params.parentGroupId)
      .first();
    if (!parent) return { ok: false, status: 404, error: "parent_group_not_found" };
    depth = Number(parent.depth) + 1;
    if (depth > 4) return { ok: false, status: 400, error: "max_group_depth_exceeded" };
  }

  const groupId = randomGlobalId();
  try {
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT INTO org_groups
           (group_id, org_id, parent_group_id, depth, slug, display_name, external_policy, require_force_relays, status, created_at_ms, updated_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      ).bind(
        groupId,
        params.orgId,
        params.parentGroupId,
        depth,
        cleanSlug,
        cleanName,
        params.externalPolicy,
        params.requireForceRelays === null ? null : params.requireForceRelays ? 1 : 0,
        params.nowMs,
        params.nowMs,
      ),
      env.CONTROL_DB.prepare(
        "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ? AND status = 0",
      ).bind(params.nowMs, params.orgId),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_audit_log
           (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
         VALUES (?, ?, ?, ?, NULL, ?, NULL, ?, ?)`,
      ).bind(
        randomGlobalId(),
        params.orgId,
        params.actorAccountId,
        ORG_AUDIT_ACTION.GROUP_CREATED,
        groupId,
        params.externalPolicy,
        params.nowMs,
      ),
    ]);
  } catch {
    return { ok: false, status: 409, error: "group_slug_taken" };
  }
  return { ok: true, orgId: params.orgId, id: groupId, evictedCount: 0, disbandedCount: 0 };
}

export async function updateGroupPolicy(
  env: Env,
  params: {
    orgId: number;
    groupId: number;
    actorAccountId: number;
    externalPolicy: number | null;
    requireForceRelays: boolean | null;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId) || !isValidSafeId(params.groupId)) {
    return { ok: false, status: 404, error: "not_found" };
  }
  if (
    params.externalPolicy !== null &&
    (!Number.isSafeInteger(params.externalPolicy) || params.externalPolicy < 0 || params.externalPolicy > 2)
  ) {
    return { ok: false, status: 400, error: "invalid_external_policy" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };

  const isOrgAdmin = actor.role >= ORG_ROLE.ADMIN;
  const isGrpAdmin = isOrgAdmin
    ? false
    : await isActorGroupAdmin(env.CONTROL_DB, params.orgId, params.groupId, params.actorAccountId);
  if (!isOrgAdmin && !isGrpAdmin) {
    return { ok: false, status: 403, error: "group_admin_required" };
  }

  const [currentEff, grpOwnRow] = await Promise.all([
    evaluateOrgEffectivePolicy(env.CONTROL_DB, params.orgId, params.groupId),
    env.CONTROL_DB.prepare(
      "SELECT require_force_relays FROM org_groups WHERE org_id = ? AND group_id = ? AND status = 0",
    )
      .bind(params.orgId, params.groupId)
      .first(),
  ]);
  if (!currentEff.active || !grpOwnRow) return { ok: false, status: 404, error: "not_found" };

  // Tribunal + M1 invariant: Group Admin is STRICTLY tighten-only; cannot loosen external_policy
  // or unset the group's own require_force_relays=1 (ancestor-inherited force_relays stays enforced when null).
  const ownForceRelays = Number(grpOwnRow.require_force_relays) === 1;
  if (isGrpAdmin) {
    if (params.externalPolicy === null || params.externalPolicy > currentEff.externalPolicy) {
      return { ok: false, status: 403, error: "group_admin_tighten_only" };
    }
    if (ownForceRelays && params.requireForceRelays !== true) {
      return { ok: false, status: 403, error: "group_admin_tighten_only" };
    }
  }

  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      `UPDATE org_groups
       SET external_policy = ?, require_force_relays = ?, updated_at_ms = ?
       WHERE org_id = ? AND group_id = ? AND status = 0`,
    ).bind(
      params.externalPolicy,
      params.requireForceRelays === null ? null : params.requireForceRelays ? 1 : 0,
      params.nowMs,
      params.orgId,
      params.groupId,
    ),
    env.CONTROL_DB.prepare(
      "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ? AND status = 0 RETURNING policy_version",
    ).bind(params.nowMs, params.orgId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)`,
    ).bind(
      randomGlobalId(),
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.GROUP_POLICY_UPDATED,
      params.groupId,
      currentEff.externalPolicy,
      params.externalPolicy,
      params.nowMs,
    ),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ? AND o.status = 0
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId),
  ]);

  const enfRow = batchRes[3]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, ...enforced };
}

export async function offboardOrgMember(
  env: Env,
  params: {
    orgId: number;
    actorAccountId: number;
    isRootOrOwnerTrusted: boolean;
    targetAccountId: number;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId) || !isValidSafeId(params.targetAccountId)) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };
  if (actor.role < ORG_ROLE.ADMIN) return { ok: false, status: 403, error: "admin_role_required" };

  const target = await env.CONTROL_DB.prepare(
    "SELECT role, status FROM org_members WHERE org_id = ? AND account_id = ?",
  )
    .bind(params.orgId, params.targetAccountId)
    .first();
  if (!target || Number(target.status) !== 0) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const targetRole = Number(target.role);

  // Removing an Owner or Admin strictly requires Owner role + root/root-passkey trust!
  if (targetRole >= ORG_ROLE.ADMIN) {
    if (actor.role !== ORG_ROLE.OWNER) return { ok: false, status: 403, error: "owner_role_required" };
    if (!params.isRootOrOwnerTrusted) return { ok: false, status: 403, error: "root_key_required" };
  }

  // Atomic single-batch commit (closes Astra H3 & P2 concurrent duplicate removals!):
  // Statement 0 gates on unique `auditId` insert ONLY when target is active (status=0),
  // org is active, actor is still active with sufficient role, AND Last-Owner guard passes.
  // Every subsequent statement checks `EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)`
  // so a losing concurrent removal causes ZERO side effects (no policy_version bump, no duplicate
  // audit/enforcement row). Fails atomically if migration 0011 tables are absent!
  const auditId = randomGlobalId();
  const rootTrustedInt = params.isRootOrOwnerTrusted ? 1 : 0;
  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       SELECT ?, ?, ?, ?, ?, NULL, m.role, 1, ?
       FROM org_members m
       JOIN orgs o ON o.org_id = m.org_id
       JOIN org_members actor ON actor.org_id = m.org_id AND actor.account_id = ?
       WHERE m.org_id = ? AND m.account_id = ? AND m.status = 0 AND o.status = 0
         AND actor.status = 0
         AND (
           (m.role = 0 AND actor.role >= 1)
           OR (m.role >= 1 AND actor.role = 2 AND ? = 1)
         )
         AND (
           m.role != 2
           OR (SELECT COUNT(*) FROM org_members WHERE org_id = ? AND role = 2 AND status = 0) > 1
         )`,
    ).bind(
      auditId,
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.MEMBER_REMOVED,
      params.targetAccountId,
      params.nowMs,
      params.actorAccountId,
      params.orgId,
      params.targetAccountId,
      rootTrustedInt,
      params.orgId,
    ),
    env.CONTROL_DB.prepare(
      `UPDATE org_members
       SET status = 1, updated_at_ms = ?
       WHERE org_id = ? AND account_id = ? AND status = 0
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)`,
    ).bind(params.nowMs, params.orgId, params.targetAccountId, auditId),
    env.CONTROL_DB.prepare(
      `DELETE FROM org_group_members
       WHERE org_id = ? AND account_id = ?
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)`,
    ).bind(params.orgId, params.targetAccountId, auditId),
    // H3: Revoke any pre-existing external guest grants for this offboarded member!
    env.CONTROL_DB.prepare(
      `UPDATE org_external_guests
       SET revoked_at_ms = ?
       WHERE org_id = ? AND account_id = ? AND revoked_at_ms IS NULL
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)`,
    ).bind(params.nowMs, params.orgId, params.targetAccountId, auditId),
    env.CONTROL_DB.prepare(
      `UPDATE orgs
       SET policy_version = policy_version + 1, updated_at_ms = ?
       WHERE org_id = ?
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)
       RETURNING policy_version`,
    ).bind(params.nowMs, params.orgId, auditId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ?
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId, auditId),
  ]);

  if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
    return targetRole === ORG_ROLE.OWNER
      ? { ok: false, status: 409, error: "cannot_remove_last_owner" }
      : { ok: false, status: 404, error: "not_found" };
  }

  const enfRow = batchRes[5]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  // Immediately evict offboarded member from ALL active org parties!
  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, ...enforced };
}

export async function grantOrgGuest(
  env: Env,
  params: {
    orgId: number;
    groupId: number | null;
    actorAccountId: number;
    targetAccountId: number;
    ttlMs: number;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId) || !isValidSafeId(params.targetAccountId)) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };

  if (actor.role < ORG_ROLE.ADMIN) {
    // Group Admin may ONLY grant guests strictly on their own group_id (NEVER org-wide NULL!)
    if (params.groupId === null || !isValidSafeId(params.groupId)) {
      return { ok: false, status: 403, error: "admin_role_required" };
    }
    const okGrp = await isActorGroupAdmin(
      env.CONTROL_DB,
      params.orgId,
      params.groupId,
      params.actorAccountId,
    );
    if (!okGrp) return { ok: false, status: 403, error: "group_admin_required" };
  } else if (params.groupId !== null) {
    if (!isValidSafeId(params.groupId)) return { ok: false, status: 400, error: "invalid_group_id" };
    const gRow = await env.CONTROL_DB.prepare(
      "SELECT 1 AS ok FROM org_groups WHERE org_id = ? AND group_id = ? AND status = 0",
    )
      .bind(params.orgId, params.groupId)
      .first();
    if (!gRow) return { ok: false, status: 404, error: "group_not_found" };
  }

  const targetAcct = await env.CONTROL_DB.prepare(
    "SELECT 1 AS ok FROM accounts_index WHERE account_id = ? AND status = 0",
  )
    .bind(params.targetAccountId)
    .first();
  if (!targetAcct) return { ok: false, status: 404, error: "target_not_found" };

  const clampedTtl = Math.min(Math.max(Math.trunc(params.ttlMs), MIN_GUEST_TTL_MS), MAX_GUEST_TTL_MS);
  const expiresAtMs = params.nowMs + clampedTtl;
  const grantId = randomGlobalId();

  const ins = await env.CONTROL_DB.prepare(
    `INSERT INTO org_external_guests
       (guest_grant_id, org_id, group_id, account_id, granted_by_account_id, expires_at_ms, revoked_at_ms, created_at_ms)
     SELECT ?, ?, ?, ?, ?, ?, NULL, ?
     WHERE (
       SELECT COUNT(*) FROM org_external_guests
       WHERE org_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?
     ) < ?`,
  )
    .bind(
      grantId,
      params.orgId,
      params.groupId,
      params.targetAccountId,
      params.actorAccountId,
      expiresAtMs,
      params.nowMs,
      params.orgId,
      params.nowMs,
      MAX_ORG_ACTIVE_GUESTS,
    )
    .run();
  if ((ins.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "guest_limit_reached" };
  }

  await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      "UPDATE orgs SET policy_version = policy_version + 1, updated_at_ms = ? WHERE org_id = ?",
    ).bind(params.nowMs, params.orgId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
    ).bind(
      randomGlobalId(),
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.GUEST_GRANTED,
      params.targetAccountId,
      params.groupId,
      expiresAtMs,
      params.nowMs,
    ),
  ]);

  return { ok: true, orgId: params.orgId, id: grantId, evictedCount: 0, disbandedCount: 0 };
}

export async function revokeOrgGuest(
  env: Env,
  params: {
    orgId: number;
    guestGrantId: number;
    actorAccountId: number;
    nowMs: number;
  },
): Promise<OrgMutationResult> {
  if (!isValidSafeId(params.orgId) || !isValidSafeId(params.guestGrantId)) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const actor = await getActorOrgRole(env.CONTROL_DB, params.orgId, params.actorAccountId);
  if (!actor || !actor.active) return { ok: false, status: 404, error: "not_found" };

  const grant = await env.CONTROL_DB.prepare(
    "SELECT group_id, account_id FROM org_external_guests WHERE guest_grant_id = ? AND org_id = ? AND revoked_at_ms IS NULL",
  )
    .bind(params.guestGrantId, params.orgId)
    .first();
  if (!grant) return { ok: false, status: 404, error: "not_found" };

  const grantGroupId =
    grant.group_id === null || grant.group_id === undefined ? null : Number(grant.group_id);
  if (actor.role < ORG_ROLE.ADMIN) {
    if (grantGroupId === null) return { ok: false, status: 403, error: "admin_role_required" };
    const okGrp = await isActorGroupAdmin(
      env.CONTROL_DB,
      params.orgId,
      grantGroupId,
      params.actorAccountId,
    );
    if (!okGrp) return { ok: false, status: 403, error: "group_admin_required" };
  }

  // Atomic single-batch commit (closes Astra H3 & P2 concurrent duplicate revokes!):
  // Statement 0 gates on unique `auditId` insert ONLY when grant is still unrevoked, org is active,
  // and actor is still active with Org Admin+ OR Group Admin on the grant's group.
  // Fails atomically if migration 0011 tables are absent!
  const auditId = randomGlobalId();
  const batchRes = await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(
      `INSERT INTO org_audit_log
         (audit_id, org_id, actor_account_id, action_kind, target_account_id, target_group_id, prev_value, new_value, created_at_ms)
       SELECT ?, ?, ?, ?, g.account_id, g.group_id, NULL, NULL, ?
       FROM org_external_guests g
       JOIN orgs o ON o.org_id = g.org_id
       JOIN org_members actor ON actor.org_id = g.org_id AND actor.account_id = ?
       WHERE g.guest_grant_id = ? AND g.org_id = ? AND g.revoked_at_ms IS NULL AND o.status = 0
         AND actor.status = 0
         AND (
           actor.role >= 1
           OR (
             g.group_id IS NOT NULL
             AND EXISTS (
               SELECT 1
               FROM org_group_members gm
               JOIN org_groups grp ON grp.group_id = gm.group_id AND grp.org_id = gm.org_id
               WHERE gm.org_id = g.org_id AND gm.group_id = g.group_id
                 AND gm.account_id = actor.account_id AND gm.role = 1 AND grp.status = 0
             )
           )
         )`,
    ).bind(
      auditId,
      params.orgId,
      params.actorAccountId,
      ORG_AUDIT_ACTION.GUEST_REVOKED,
      params.nowMs,
      params.actorAccountId,
      params.guestGrantId,
      params.orgId,
    ),
    env.CONTROL_DB.prepare(
      `UPDATE org_external_guests
       SET revoked_at_ms = ?
       WHERE guest_grant_id = ? AND org_id = ? AND revoked_at_ms IS NULL
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)`,
    ).bind(params.nowMs, params.guestGrantId, params.orgId, auditId),
    env.CONTROL_DB.prepare(
      `UPDATE orgs
       SET policy_version = policy_version + 1, updated_at_ms = ?
       WHERE org_id = ?
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)
       RETURNING policy_version`,
    ).bind(params.nowMs, params.orgId, auditId),
    env.CONTROL_DB.prepare(
      `INSERT INTO org_policy_enforcements
         (org_id, target_policy_gen, pending_party_count, scan_complete, status, created_at_ms, completed_at_ms)
       SELECT o.org_id, o.policy_version,
              (SELECT COUNT(*) FROM party_directory WHERE org_id = ? AND state = 0),
              0, 0, ?, NULL
       FROM orgs o
       WHERE o.org_id = ?
         AND EXISTS (SELECT 1 FROM org_audit_log WHERE audit_id = ?)
       RETURNING enforcement_id, target_policy_gen`,
    ).bind(params.orgId, params.nowMs, params.orgId, auditId),
  ]);

  if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 404, error: "not_found" };
  }

  const enfRow = batchRes[3]?.results?.[0] as Record<string, unknown> | undefined;
  const enforcementId = enfRow ? Number(enfRow.enforcement_id) : undefined;
  const targetPolicyGen = enfRow ? Number(enfRow.target_policy_gen) : undefined;

  const enforced = await enforceOrgPolicyOnActiveParties(env, params.orgId, params.nowMs, {
    enforcementId,
    targetPolicyGen,
  });
  return { ok: true, orgId: params.orgId, ...enforced };
}

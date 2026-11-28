-- Phase 0 / Section 6: Durable Cross-DO Organization Policy Enforcements & Per-Room Targets.
-- Strict integer primary keys only (BLACKBIRD.md Tenet #6).

CREATE TABLE IF NOT EXISTS org_policy_enforcements (
  enforcement_id      INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id              INTEGER NOT NULL REFERENCES orgs(org_id),
  target_policy_gen   INTEGER NOT NULL CHECK (target_policy_gen >= 1),
  pending_party_count INTEGER NOT NULL DEFAULT 0 CHECK (pending_party_count >= 0),
  scan_complete       INTEGER NOT NULL DEFAULT 0 CHECK (scan_complete IN (0, 1)),
  status              INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)), -- 0=pending, 1=converged
  created_at_ms       INTEGER NOT NULL,
  completed_at_ms     INTEGER,
  CHECK (status = 0 OR (scan_complete = 1 AND pending_party_count = 0))
);
CREATE INDEX IF NOT EXISTS idx_org_policy_enforcements_pending
  ON org_policy_enforcements(status, created_at_ms)
  WHERE status = 0;
CREATE INDEX IF NOT EXISTS idx_org_policy_enforcements_org
  ON org_policy_enforcements(org_id, target_policy_gen DESC);

CREATE TABLE IF NOT EXISTS org_enforcement_targets (
  target_row_id  INTEGER PRIMARY KEY AUTOINCREMENT,
  enforcement_id INTEGER NOT NULL REFERENCES org_policy_enforcements(enforcement_id),
  party_id       INTEGER NOT NULL,
  acked_at_ms    INTEGER,
  attempts       INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_retry_ms  INTEGER NOT NULL,
  UNIQUE(enforcement_id, party_id)
);
CREATE INDEX IF NOT EXISTS idx_org_enforcement_targets_retry
  ON org_enforcement_targets(next_retry_ms)
  WHERE acked_at_ms IS NULL;

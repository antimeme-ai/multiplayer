-- Phase 1 (Lane B): MLS E2EE Rooms & Cross-Room Single-Use KeyPackageRef Uniqueness Fence.
-- Strict integer primary keys only (BLACKBIRD.md Tenet #6).

ALTER TABLE party_directory
  ADD COLUMN e2ee_mode INTEGER NOT NULL DEFAULT 0 CHECK (e2ee_mode IN (0, 1));

CREATE TABLE IF NOT EXISTS mls_consumed_key_packages (
  kp_ref_id     INTEGER PRIMARY KEY AUTOINCREMENT,
  kp_ref        BLOB NOT NULL UNIQUE CHECK (length(kp_ref) = 32),
  account_id    INTEGER NOT NULL,
  device_id     INTEGER NOT NULL,
  party_id      INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mls_consumed_kp_party
  ON mls_consumed_key_packages(party_id);
CREATE INDEX IF NOT EXISTS idx_mls_consumed_kp_acct_dev
  ON mls_consumed_key_packages(account_id, device_id);

-- Wave 1 Party Hardening Migration (separate from Wave 4 OAuth schema)
-- 1. Mixed-version-safe rebuild of `room_directory`:
--    - `room_code` nullable (no 4-char NOT NULL or active-code unique constraint).
--    - `visibility` defaults to 0 (invite-only).
--    - explicit `access_mode` enum (0 = invite_only, 1 = friends_only, 2 = org_only).
-- 2. `party_create_idempotency`: lost-response idempotency for fresh party creation.
-- 3. `email_login_challenges` + `email_send_budgets`: integer-PK purpose-bound email challenges
--    (fixing login-vs-recovery overwrite collisions) and atomic Resend send budgets.

CREATE TABLE IF NOT EXISTS room_directory_v2 (
  party_id           INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                     REFERENCES party_directory(party_id),
  room_code          TEXT DEFAULT NULL,
  leader_account_id  INTEGER NOT NULL REFERENCES accounts_index(account_id),
  leader_handle_norm TEXT NOT NULL,
  party_name         TEXT NOT NULL DEFAULT '',
  visibility         INTEGER NOT NULL DEFAULT 0 CHECK (visibility IN (0, 1)),
  access_mode        INTEGER NOT NULL DEFAULT 0 CHECK (access_mode IN (0, 1, 2)),
  mp2_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (mp2_enabled IN (0, 1)),
  state              INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1)),
  created_at_ms      INTEGER NOT NULL,
  updated_at_ms      INTEGER NOT NULL
);

INSERT INTO room_directory_v2 (
  party_id, room_code, leader_account_id, leader_handle_norm, party_name,
  visibility, access_mode, mp2_enabled, state, created_at_ms, updated_at_ms
)
SELECT
  party_id, NULL, leader_account_id, leader_handle_norm, party_name,
  0, 0, mp2_enabled, state, created_at_ms, updated_at_ms
FROM room_directory;

DROP TABLE room_directory;
ALTER TABLE room_directory_v2 RENAME TO room_directory;

CREATE INDEX IF NOT EXISTS idx_room_dir_active_handle
  ON room_directory(leader_handle_norm, state, updated_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_room_dir_active_leader
  ON room_directory(leader_account_id, state, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS party_create_idempotency (
  op_hash       BLOB PRIMARY KEY CHECK (length(op_hash) = 32),
  account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
  party_id      INTEGER NOT NULL REFERENCES party_directory(party_id),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_party_create_idem_exp
  ON party_create_idempotency(expires_at_ms);

CREATE TABLE IF NOT EXISTS email_login_challenges (
  challenge_id      INTEGER PRIMARY KEY CHECK (challenge_id >= 1 AND challenge_id <= 9007199254740991),
  purpose           INTEGER NOT NULL CHECK (purpose IN (0, 1)),
  target_account_id INTEGER,
  email_hash        BLOB NOT NULL CHECK (length(email_hash) = 32),
  code_hash         BLOB NOT NULL CHECK (length(code_hash) = 32),
  attempts          INTEGER NOT NULL DEFAULT 0,
  consumed_at_ms    INTEGER,
  created_at_ms     INTEGER NOT NULL,
  expires_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_chal_lookup
  ON email_login_challenges(email_hash, purpose, expires_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_email_chal_exp
  ON email_login_challenges(expires_at_ms);

CREATE TABLE IF NOT EXISTS email_send_budgets (
  bucket_key_hash BLOB PRIMARY KEY CHECK (length(bucket_key_hash) = 32),
  window_start_ms INTEGER NOT NULL,
  send_count      INTEGER NOT NULL DEFAULT 0,
  expires_at_ms   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_budgets_exp
  ON email_send_budgets(expires_at_ms);

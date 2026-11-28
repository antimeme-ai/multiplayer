-- Multiplayer Room Protocol v2 (`mp2`) & Non-Device-Bound Cloud Accounts
-- Adds:
--   1. `room_directory`: active `room_code -> party_id` and owner `@handle -> active party_id` lookup.
--   2. `cloud_account_emails`: email_hash -> account_id mapping for cloud-managed accounts (custody_mode = 0).
--   3. `auth_session_flows`: browser-first CLI login flows (`POST /v1/auth/session/start` -> `/login` -> `/poll`).
--   4. `email_magic_codes`: short-lived hashed email one-time login codes (zero raw emails/codes stored).

CREATE TABLE IF NOT EXISTS room_directory (
  party_id           INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                     REFERENCES party_directory(party_id),
  room_code          TEXT NOT NULL CHECK (length(room_code) = 4),
  leader_account_id  INTEGER NOT NULL REFERENCES accounts_index(account_id),
  leader_handle_norm TEXT NOT NULL,
  party_name         TEXT NOT NULL DEFAULT '',
  visibility         INTEGER NOT NULL DEFAULT 1 CHECK (visibility IN (0, 1)),
  mp2_enabled        INTEGER NOT NULL DEFAULT 1 CHECK (mp2_enabled IN (0, 1)),
  state              INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1)),
  created_at_ms      INTEGER NOT NULL,
  updated_at_ms      INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_room_dir_active_code
  ON room_directory(room_code) WHERE state = 0;

CREATE INDEX IF NOT EXISTS idx_room_dir_active_handle
  ON room_directory(leader_handle_norm, state, updated_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_room_dir_active_leader
  ON room_directory(leader_account_id, state, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS cloud_account_emails (
  email_hash    BLOB PRIMARY KEY CHECK (length(email_hash) = 32),
  account_id    INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_session_flows (
  flow_id         TEXT PRIMARY KEY,
  poll_token_hash BLOB NOT NULL UNIQUE CHECK (length(poll_token_hash) = 32),
  user_code_norm  TEXT NOT NULL UNIQUE,
  device_pubkey   BLOB NOT NULL CHECK (length(device_pubkey) = 32),
  device_label    TEXT NOT NULL DEFAULT '',
  client_kind     TEXT NOT NULL DEFAULT 'blackbird',
  status          INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1, 2)),
  account_id      INTEGER,
  handle          TEXT,
  device_id       INTEGER,
  root_pubkey     BLOB,
  device_cwt      BLOB,
  cwt_expires_ms  INTEGER,
  session_token   TEXT,
  ip_prefix_hash  BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
  created_at_ms   INTEGER NOT NULL,
  expires_at_ms   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_flows_exp ON auth_session_flows(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_auth_flows_ip ON auth_session_flows(ip_prefix_hash, expires_at_ms);

CREATE TABLE IF NOT EXISTS email_magic_codes (
  email_hash    BLOB PRIMARY KEY CHECK (length(email_hash) = 32),
  code_hash     BLOB NOT NULL CHECK (length(code_hash) = 32),
  attempts      INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_magic_exp ON email_magic_codes(expires_at_ms);

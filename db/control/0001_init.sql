-- Dedicated control-plane D1 database (`multiplayer-control`), strictly isolated
-- from the public `multiplayer-waitlist` Pages Function database.
-- All primary keys are 52-bit non-sequential random positive integers (NEVER strings).
-- Cloudflare D1 enforces PRAGMA foreign_keys = ON by default (verified live on multiplayer-control),
-- which makes the 3-statement invite redemption batch() roll back atomically on FK/CHECK failure.

CREATE TABLE IF NOT EXISTS account_invites (
  invite_id         INTEGER PRIMARY KEY CHECK (invite_id >= 1 AND invite_id <= 9007199254740991),
  issuer_account_id INTEGER,
  waitlist_id       INTEGER,
  secret_hash       BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
  max_uses          INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND max_uses <= 100),
  use_count         INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
  expires_at_ms     INTEGER NOT NULL,
  revoked_at_ms     INTEGER,
  created_at_ms     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts_index (
  account_id        INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991),
  handle            TEXT NOT NULL,
  handle_norm       TEXT NOT NULL UNIQUE CHECK (
                      length(handle_norm) BETWEEN 3 AND 32
                      AND handle_norm GLOB '[a-z0-9]*'
                      AND handle_norm NOT GLOB '*[^a-z0-9_-]*'
                    ),
  root_pubkey       BLOB NOT NULL UNIQUE CHECK (length(root_pubkey) = 32),
  status            INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
  created_at_ms     INTEGER NOT NULL,
  updated_at_ms     INTEGER NOT NULL
);

-- Atomic redemption receipt + kill-after-commit bootstrap recovery record.
-- Enforces 1-to-1 invite burn <-> account creation inside a single D1 batch():
--   1. UPDATE account_invites SET use_count = use_count + 1 WHERE invite_id = ?
--      (table CHECK use_count <= max_uses aborts batch if exhausted!)
--   2. INSERT INTO accounts_index (...) SELECT ... FROM account_invites
--      WHERE invite_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?
--      (yields 0 rows if revoked or expired!)
--   3. INSERT INTO account_invite_redemptions (...) VALUES (...)
--      (FOREIGN KEY account_id -> accounts_index aborts batch if step 2 inserted 0 rows!)
CREATE TABLE IF NOT EXISTS account_invite_redemptions (
  redemption_id     INTEGER PRIMARY KEY AUTOINCREMENT,
  invite_id         INTEGER NOT NULL REFERENCES account_invites(invite_id),
  account_id        INTEGER NOT NULL UNIQUE REFERENCES accounts_index(account_id),
  idempotency_hash  BLOB NOT NULL UNIQUE CHECK (length(idempotency_hash) = 32),
  root_pubkey       BLOB NOT NULL CHECK (length(root_pubkey) = 32),
  device_id         INTEGER NOT NULL CHECK (device_id >= 1 AND device_id <= 9007199254740991),
  device_pubkey     BLOB NOT NULL CHECK (length(device_pubkey) = 32),
  device_cwt        BLOB NOT NULL CHECK (length(device_cwt) BETWEEN 1 AND 256),
  handle            TEXT NOT NULL,
  redeemed_at_ms    INTEGER NOT NULL
);

-- 30-day cooldown on released handles + permanent reserved handle denylist (former_account_id = 0).
CREATE TABLE IF NOT EXISTS handle_holds (
  hold_id           INTEGER PRIMARY KEY AUTOINCREMENT,
  handle_norm       TEXT NOT NULL UNIQUE,
  former_account_id INTEGER NOT NULL,
  expires_at_ms     INTEGER NOT NULL
);

-- Existence gate preventing random party_id probes from instantiating empty PartyDOs.
CREATE TABLE IF NOT EXISTS party_directory (
  party_id          INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991),
  leader_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
  state             INTEGER NOT NULL CHECK (state IN (0, 1)),
  created_at_ms     INTEGER NOT NULL,
  disbanded_at_ms   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_party_dir_leader ON party_directory(leader_account_id, state);

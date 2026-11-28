-- Global live presence aggregates for the public `# online` counter on multiplayer.tech.
-- Integer primary keys only (account_id / party_id). Zero PII exposed publicly:
-- public endpoints read only COUNT(*) / SUM(guest_count) over unexpired rows.

CREATE TABLE IF NOT EXISTS online_accounts (
  account_id    INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991)
                REFERENCES accounts_index(account_id),
  updated_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_online_accounts_exp ON online_accounts(expires_at_ms);

CREATE TABLE IF NOT EXISTS online_rooms (
  party_id      INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991)
                REFERENCES party_directory(party_id),
  guest_count   INTEGER NOT NULL DEFAULT 0 CHECK (guest_count >= 0),
  member_count  INTEGER NOT NULL DEFAULT 0 CHECK (member_count >= 0),
  updated_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_online_rooms_exp ON online_rooms(expires_at_ms);

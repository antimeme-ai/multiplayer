-- Minimal D1 routing index for primary-initiated Device Linking (5-minute TTL).
-- Only .root-authenticated accounts can insert rows (bounded to <= 3 active links
-- per account inside AccountDO), eliminating unauthenticated D1 write DoS!
-- All authoritative link state, enrollment, CWT delivery, and PoP nonce replay
-- execute atomically inside AccountDO SQLite.

CREATE TABLE IF NOT EXISTS device_link_routes (
  link_code_hash  BLOB PRIMARY KEY CHECK (length(link_code_hash) = 32),
  account_id      INTEGER NOT NULL REFERENCES accounts_index(account_id),
  expires_at_ms   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dev_link_routes_exp ON device_link_routes(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_dev_link_routes_acct ON device_link_routes(account_id, expires_at_ms);

-- D1 routing index & single-use challenge store for Stage 1 WebAuthn Passkeys
-- on `https://multiplayer.tech/account/`.
--
-- Security invariants:
-- - Passkeys grant `web_account_portal` scope ONLY (inspect account/devices/parties,
--   manage friends/blocks, manage web sessions/passkeys) — NEVER root-key actions.
-- - `web_passkey_routes` rows are inserted ONLY by authenticated accounts (capped at
--   <= 8 passkeys per account inside AccountDO), eliminating unauthenticated write DoS.
-- - `web_passkey_challenges` are single-use (atomic DELETE ... RETURNING), bound to a
--   `__Host-mp_pk_chal` SameSite=Strict browser cookie, 5-minute TTL, durable per-IP cap.

CREATE TABLE IF NOT EXISTS web_passkey_routes (
  cred_id_hash   BLOB PRIMARY KEY CHECK (length(cred_id_hash) = 32),
  account_id     INTEGER NOT NULL REFERENCES accounts_index(account_id),
  created_at_ms  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_web_pk_routes_acct ON web_passkey_routes(account_id);

CREATE TABLE IF NOT EXISTS web_passkey_challenges (
  challenge_hash        BLOB PRIMARY KEY CHECK (length(challenge_hash) = 32),
  browser_binding_hash  BLOB NOT NULL CHECK (length(browser_binding_hash) = 32),
  ip_prefix_hash        BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
  purpose               INTEGER NOT NULL CHECK (purpose IN (0, 1)),
  account_id            INTEGER,
  created_at_ms         INTEGER NOT NULL,
  expires_at_ms         INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_web_pk_chal_exp ON web_passkey_challenges(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_web_pk_chal_ip ON web_passkey_challenges(ip_prefix_hash, expires_at_ms);

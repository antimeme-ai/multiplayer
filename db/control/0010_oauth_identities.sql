-- Wave 4: Social OAuth 2.0 + PKCE (GitHub, Google, X) keyed strictly on immutable provider subject IDs.
-- Zero email auto-linking: OAuth identities NEVER merge into existing accounts by matching email.
-- Strictly integer primary keys (`oauth_link_id`, `state_id`).

CREATE TABLE IF NOT EXISTS oauth_identities (
  oauth_link_id         INTEGER PRIMARY KEY CHECK (oauth_link_id >= 1 AND oauth_link_id <= 9007199254740991),
  account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
  provider_id           INTEGER NOT NULL CHECK (provider_id IN (1, 2, 3)), -- 1=github, 2=google, 3=x
  provider_subject_hash BLOB NOT NULL CHECK (length(provider_subject_hash) = 32),
  provider_label        TEXT NOT NULL DEFAULT '',
  created_at_ms         INTEGER NOT NULL,
  updated_at_ms         INTEGER NOT NULL,
  UNIQUE (provider_id, provider_subject_hash),
  UNIQUE (account_id, provider_id)
);

CREATE INDEX IF NOT EXISTS idx_oauth_identities_account
  ON oauth_identities(account_id);

CREATE TABLE IF NOT EXISTS oauth_auth_states (
  state_id             INTEGER PRIMARY KEY CHECK (state_id >= 1 AND state_id <= 9007199254740991),
  state_hash           BLOB NOT NULL UNIQUE CHECK (length(state_hash) = 32),
  browser_binding_hash BLOB NOT NULL CHECK (length(browser_binding_hash) = 32),
  provider_id          INTEGER NOT NULL CHECK (provider_id IN (1, 2, 3)),
  mode                 INTEGER NOT NULL CHECK (mode IN (0, 1)), -- 0=login/signup, 1=link_to_existing
  link_account_id      INTEGER,
  pkce_verifier        TEXT NOT NULL,
  oidc_nonce           TEXT NOT NULL DEFAULT '',
  next_path            TEXT NOT NULL DEFAULT '/account/',
  cli_user_code        TEXT NOT NULL DEFAULT '',
  ip_prefix_hash       BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
  created_at_ms        INTEGER NOT NULL,
  expires_at_ms        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_states_exp
  ON oauth_auth_states(expires_at_ms);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_states_ip
  ON oauth_auth_states(ip_prefix_hash, expires_at_ms);

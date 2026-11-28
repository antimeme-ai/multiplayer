-- Ephemeral RFC 8628-style device-approved web login challenges (5-minute TTL).
-- Zero raw session secrets or raw IP addresses are stored in D1: D1 only holds
-- SHA-256 hashes of the verification code (`mpweblogin1:`), browser binding
-- cookie (`mpwebbind1:`), and IP prefix (`mpwebip1:`), plus coarse requester
-- context (country + browser/OS family) for phishing-resistant client display.

CREATE TABLE IF NOT EXISTS web_login_requests (
  user_code_hash          BLOB PRIMARY KEY CHECK (length(user_code_hash) = 32),
  browser_binding_hash    BLOB NOT NULL UNIQUE CHECK (length(browser_binding_hash) = 32),
  ip_prefix_hash          BLOB NOT NULL CHECK (length(ip_prefix_hash) = 32),
  status                  INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
  requester_country       TEXT NOT NULL DEFAULT '',
  requester_client        TEXT NOT NULL DEFAULT '',
  account_id              INTEGER,
  approved_device_id      INTEGER,
  approved_by_root        INTEGER NOT NULL DEFAULT 0 CHECK (approved_by_root IN (0, 1)),
  approved_session_epoch  INTEGER NOT NULL DEFAULT 0,
  approved_cwt_expires_ms INTEGER,
  created_at_ms           INTEGER NOT NULL,
  expires_at_ms           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_web_login_exp ON web_login_requests(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_web_login_ip ON web_login_requests(ip_prefix_hash, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_web_login_status_created ON web_login_requests(status, created_at_ms);

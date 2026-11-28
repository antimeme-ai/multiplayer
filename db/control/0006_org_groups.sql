-- Unit 4: Preprovisioned Organizations & Nested Groups-of-Groups (`multiplayer-control` D1).
-- Strict BLACKBIRD.md Tenet #6 + Roadmap v2 Tribunal invariants:
--   - 100% 52-bit non-sequential random integer primary keys (ZERO string PKs).
--   - Explicit single-column `org_id INTEGER NOT NULL REFERENCES orgs(org_id)` alongside every
--     composite FK (defeats SQLite MATCH SIMPLE FK bypass when nullable child column is NULL).
--   - ZERO `lineage_path` string pointers (monotonic policy evaluated via 5-hop WITH RECURSIVE).
--   - ZERO JSON columns (normalized `org_allowed_relays`, `org_invite_binding_groups`, `org_audit_log`).

CREATE TABLE IF NOT EXISTS orgs (
  org_id               INTEGER PRIMARY KEY CHECK (org_id BETWEEN 1 AND 9007199254740991),
  slug                 TEXT NOT NULL UNIQUE CHECK (
                         length(slug) BETWEEN 3 AND 32
                         AND slug GLOB '[a-z0-9]*'
                         AND slug NOT GLOB '*[^a-z0-9-]*'
                       ),
  display_name         TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
  status               INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
  external_policy      INTEGER NOT NULL DEFAULT 0 CHECK (external_policy IN (0, 1, 2)),
  require_force_relays INTEGER NOT NULL DEFAULT 0 CHECK (require_force_relays IN (0, 1)),
  max_seats            INTEGER NOT NULL DEFAULT 25 CHECK (max_seats BETWEEN 1 AND 10000),
  policy_version       INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
  created_at_ms        INTEGER NOT NULL,
  updated_at_ms        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS org_allowed_relays (
  relay_entry_id INTEGER PRIMARY KEY CHECK (relay_entry_id BETWEEN 1 AND 9007199254740991),
  org_id         INTEGER NOT NULL REFERENCES orgs(org_id),
  relay_url      TEXT NOT NULL CHECK (length(relay_url) BETWEEN 1 AND 100),
  created_at_ms  INTEGER NOT NULL,
  UNIQUE(org_id, relay_url)
);
CREATE INDEX IF NOT EXISTS idx_org_allowed_relays_org ON org_allowed_relays(org_id);

CREATE TABLE IF NOT EXISTS org_groups (
  group_id             INTEGER PRIMARY KEY CHECK (group_id BETWEEN 1 AND 9007199254740991),
  org_id               INTEGER NOT NULL REFERENCES orgs(org_id),
  parent_group_id      INTEGER,
  depth                INTEGER NOT NULL DEFAULT 0 CHECK (depth BETWEEN 0 AND 4),
  slug                 TEXT NOT NULL CHECK (
                         length(slug) BETWEEN 2 AND 32
                         AND slug GLOB '[a-z0-9]*'
                         AND slug NOT GLOB '*[^a-z0-9-]*'
                       ),
  display_name         TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
  external_policy      INTEGER CHECK (external_policy IS NULL OR external_policy IN (0, 1, 2)),
  require_force_relays INTEGER CHECK (require_force_relays IS NULL OR require_force_relays IN (0, 1)),
  status               INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
  created_at_ms        INTEGER NOT NULL,
  updated_at_ms        INTEGER NOT NULL,
  UNIQUE(org_id, slug),
  UNIQUE(org_id, group_id),
  CHECK ((parent_group_id IS NULL AND depth = 0) OR (parent_group_id IS NOT NULL AND depth BETWEEN 1 AND 4)),
  FOREIGN KEY (org_id, parent_group_id) REFERENCES org_groups(org_id, group_id)
);
CREATE INDEX IF NOT EXISTS idx_org_groups_org_parent ON org_groups(org_id, parent_group_id);

CREATE TABLE IF NOT EXISTS org_members (
  org_id        INTEGER NOT NULL REFERENCES orgs(org_id),
  account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
  role          INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1, 2)),
  status        INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
  joined_at_ms  INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (org_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_org_members_acct ON org_members(account_id, status);

CREATE TABLE IF NOT EXISTS org_group_members (
  group_id     INTEGER NOT NULL REFERENCES org_groups(group_id),
  org_id       INTEGER NOT NULL REFERENCES orgs(org_id),
  account_id   INTEGER NOT NULL REFERENCES accounts_index(account_id),
  role         INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1)),
  joined_at_ms INTEGER NOT NULL,
  PRIMARY KEY (group_id, account_id),
  FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id),
  FOREIGN KEY (org_id, account_id) REFERENCES org_members(org_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_org_group_members_org_acct ON org_group_members(org_id, account_id);

CREATE TABLE IF NOT EXISTS org_external_guests (
  guest_grant_id        INTEGER PRIMARY KEY CHECK (guest_grant_id BETWEEN 1 AND 9007199254740991),
  org_id                INTEGER NOT NULL REFERENCES orgs(org_id),
  group_id              INTEGER,
  account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
  granted_by_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
  expires_at_ms         INTEGER NOT NULL,
  revoked_at_ms         INTEGER,
  created_at_ms         INTEGER NOT NULL,
  FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id)
);
CREATE INDEX IF NOT EXISTS idx_org_guests_lookup
  ON org_external_guests(org_id, account_id, revoked_at_ms, expires_at_ms);

CREATE TABLE IF NOT EXISTS org_invite_bindings (
  invite_id        INTEGER PRIMARY KEY REFERENCES account_invites(invite_id),
  org_id           INTEGER NOT NULL REFERENCES orgs(org_id),
  initial_org_role INTEGER NOT NULL DEFAULT 0 CHECK (initial_org_role IN (0, 1)),
  created_at_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_invite_bindings_org ON org_invite_bindings(org_id);

CREATE TABLE IF NOT EXISTS org_invite_binding_groups (
  invite_id  INTEGER NOT NULL REFERENCES org_invite_bindings(invite_id),
  org_id     INTEGER NOT NULL REFERENCES orgs(org_id),
  group_id   INTEGER NOT NULL REFERENCES org_groups(group_id),
  group_role INTEGER NOT NULL DEFAULT 0 CHECK (group_role IN (0, 1)),
  PRIMARY KEY (invite_id, group_id),
  FOREIGN KEY (org_id, group_id) REFERENCES org_groups(org_id, group_id)
);

CREATE TABLE IF NOT EXISTS org_audit_log (
  audit_id          INTEGER PRIMARY KEY CHECK (audit_id BETWEEN 1 AND 9007199254740991),
  org_id            INTEGER NOT NULL REFERENCES orgs(org_id),
  actor_account_id  INTEGER NOT NULL,
  action_kind       INTEGER NOT NULL CHECK (action_kind BETWEEN 1 AND 99),
  target_account_id INTEGER,
  target_group_id   INTEGER,
  prev_value        INTEGER,
  new_value         INTEGER,
  created_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_audit_org_ts ON org_audit_log(org_id, created_at_ms DESC);

ALTER TABLE party_directory ADD COLUMN org_id INTEGER;
ALTER TABLE party_directory ADD COLUMN group_id INTEGER;
ALTER TABLE party_directory ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_party_dir_org_state
  ON party_directory(org_id, state)
  WHERE org_id IS NOT NULL;

-- One row per person who asked for an invite. The address is a searchable,
-- unique property; the key is an integer. invited_at stays NULL until the
-- operator sends an invite (scripts/waitlist invite).
CREATE TABLE IF NOT EXISTS waitlist (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  invited_at TEXT
);

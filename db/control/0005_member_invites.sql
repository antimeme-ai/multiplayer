-- Unit 2: Member Referral Invites & Quotas on multiplayer-control D1.
-- Strict BLACKBIRD.md Tenet #6 compliance:
--   - Integer primary keys only (52-bit non-sequential random account_id / invite_id).
--   - Strict invite_kind discriminator (0=operator, 1=member_referral, 2=org_bound)
--     so member referral quotas/revocations/rate-limits NEVER collide with operator or org invites.
--   - Single-use mint_nonce_hash prevents F5/reload double-burn of lifetime member invite quotas.

ALTER TABLE account_invites ADD COLUMN invite_kind INTEGER NOT NULL DEFAULT 0 CHECK (invite_kind IN (0, 1, 2));
ALTER TABLE account_invites ADD COLUMN mint_nonce_hash BLOB;

CREATE UNIQUE INDEX IF NOT EXISTS idx_account_invites_mint_nonce
  ON account_invites(issuer_account_id, mint_nonce_hash)
  WHERE mint_nonce_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_account_invites_issuer
  ON account_invites(issuer_account_id, invite_kind, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_account_invites_member_created
  ON account_invites(created_at_ms)
  WHERE invite_kind = 1;

CREATE TABLE IF NOT EXISTS account_invite_quotas (
  account_id    INTEGER PRIMARY KEY CHECK (account_id BETWEEN 1 AND 9007199254740991)
                REFERENCES accounts_index(account_id),
  max_total     INTEGER NOT NULL DEFAULT 0 CHECK (max_total BETWEEN 0 AND 50),
  max_active    INTEGER NOT NULL DEFAULT 2 CHECK (max_active BETWEEN 0 AND 10),
  updated_at_ms INTEGER NOT NULL
);

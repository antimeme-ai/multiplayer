# Preprovisioned Groups & Org Access Policy Spec (`mp1-orgs/1`)

**Status:** Architecture & implementation spec for **corporate / team preprovisioning** on `multiplayer.tech`  
**Goal:** Let an engineering organization or crew preprovision a **group or hierarchy of groups** (e.g., `acme` → `platform` → `storage`, `frontend`, `security`), onboard members in one step with pre-wired team visibility, and let **org / group admins strictly control whether 3rd parties (external accounts) are permitted**—while preserving 100% of our zero-knowledge, peer-to-peer data-transmit invariants.

---

## 1. Core Security & Zero-Knowledge Invariants

1. **Zero-payload control plane stays sacred:** Orgs and groups govern *membership, discovery, party admission, and policy*—**never** party payloads. Code, diffs, board notes, and chat still fly end-to-end encrypted peer-to-peer over `iroh` v1.5.0 (or opaque packets over `relay.multiplayer.tech`).
2. **Server-side fail-closed policy enforcement (never client-honor-system):** When a group or org forbids 3rd parties (`external_policy = 0`), `PartyDO` enforces the restriction at **every** entry point (`POST /v1/parties`, `POST /v1/parties/:id/invites`, `POST /v1/parties/:id/join`, `POST /v1/parties/:id/requests/:req/approve`, and WebSocket upgrade). Even a leaked `mppi1_` invite link CANNOT admit a 3rd party!
3. **Monotonic policy inheritance (strictness only flows down):** A child group can tighten its parent's policy (e.g., org allows `admin_approved_guests`, while child group `security` locks down to `deny_external`), but a child group **can never weaken** its org's or parent group's policy floor.
4. **Safety Numbers still stay explicit:** Preprovisioning a crew exposes teammates' `@handle`, `account_id`, `root_pubkey_b64`, and canonical Safety Number in the group roster so teams don't have to friend 40 coworkers manually—while clients still enforce explicit Safety Number pinning (or org-signed key transparency in v2) with zero silent key swaps.
5. **Instant offboarding:** Removing an account from an org or group immediately evicts all of that account's devices from every active org/group-scoped `PartyDO` (reusing our existing audited eviction lane).

---

## 2. Data Model (`db/control/0005_org_groups.sql`)

All IDs remain **52-bit non-sequential random positive integers** (`1..=2^52-1`).

### Tables in `multiplayer-control` D1

```sql
-- Top-level organization (e.g., "acme-eng")
CREATE TABLE orgs (
  org_id                   INTEGER PRIMARY KEY,
  slug                     TEXT NOT NULL UNIQUE,      -- 3..32 lowercase [a-z0-9-]
  display_name             TEXT NOT NULL,             -- 1..64 printable ASCII
  -- Policy floor for ALL groups inside this org (children can only be stricter):
  --   0 = deny_external          (strict walled garden: org members only)
  --   1 = admin_approved_guests  (org members + explicitly allowlisted 3rd-party guests)
  --   2 = allow_external         (members may invite 3rd parties via standard party invites)
  external_policy          INTEGER NOT NULL DEFAULT 0 CHECK (external_policy IN (0, 1, 2)),
  allow_external_friends   INTEGER NOT NULL DEFAULT 1 CHECK (allow_external_friends IN (0, 1)),
  require_force_relays     INTEGER NOT NULL DEFAULT 0 CHECK (require_force_relays IN (0, 1)),
  max_seats                INTEGER NOT NULL DEFAULT 100,
  status                   INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)), -- 0=active, 1=archived
  created_at_ms            INTEGER NOT NULL,
  updated_at_ms            INTEGER NOT NULL
);

-- Groups & nested groups-of-groups inside an org (tree capped at depth <= 4)
CREATE TABLE org_groups (
  group_id                 INTEGER PRIMARY KEY,
  org_id                   INTEGER NOT NULL REFERENCES orgs(org_id),
  parent_group_id          INTEGER REFERENCES org_groups(group_id), -- NULL = top-level group
  depth                    INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 4),
  slug                     TEXT NOT NULL,             -- unique per org_id
  display_name             TEXT NOT NULL,
  -- Optional stricter override (effective = MIN(org.external_policy, ancestors..., group.external_policy))
  external_policy_override INTEGER CHECK (external_policy_override IS NULL OR external_policy_override IN (0, 1, 2)),
  require_force_relays     INTEGER NOT NULL DEFAULT 0 CHECK (require_force_relays IN (0, 1)),
  created_at_ms            INTEGER NOT NULL,
  UNIQUE(org_id, slug)
);

-- Org membership & roles (owner=2, admin=1, member=0)
CREATE TABLE org_members (
  org_id                   INTEGER NOT NULL REFERENCES orgs(org_id),
  account_id               INTEGER NOT NULL REFERENCES accounts_index(account_id),
  role                     INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1, 2)),
  added_by_account_id      INTEGER,
  created_at_ms            INTEGER NOT NULL,
  PRIMARY KEY (org_id, account_id)
);

-- Group membership (an account can belong to multiple groups; group_admin=1, member=0)
CREATE TABLE org_group_members (
  group_id                 INTEGER NOT NULL REFERENCES org_groups(group_id),
  org_id                   INTEGER NOT NULL REFERENCES orgs(org_id),
  account_id               INTEGER NOT NULL REFERENCES accounts_index(account_id),
  role                     INTEGER NOT NULL DEFAULT 0 CHECK (role IN (0, 1)),
  created_at_ms            INTEGER NOT NULL,
  PRIMARY KEY (group_id, account_id)
);

-- Explicitly allowlisted 3rd-party guests (used when effective external_policy == 1)
CREATE TABLE org_external_guests (
  org_id                   INTEGER NOT NULL REFERENCES orgs(org_id),
  group_id                 INTEGER NOT NULL DEFAULT 0, -- 0 = org-wide guest, else specific group_id
  guest_account_id         INTEGER NOT NULL REFERENCES accounts_index(account_id),
  approved_by_account_id   INTEGER NOT NULL,
  note                     TEXT NOT NULL DEFAULT '',
  expires_at_ms            INTEGER NOT NULL,
  created_at_ms            INTEGER NOT NULL,
  PRIMARY KEY (org_id, group_id, guest_account_id)
);

-- Preprovisioned group-bound invites (extends existing account_invites flow)
CREATE TABLE org_invite_bindings (
  invite_id                INTEGER PRIMARY KEY REFERENCES account_invites(invite_id),
  org_id                   INTEGER NOT NULL REFERENCES orgs(org_id),
  -- JSON array of group_ids to auto-enroll the registering account into (e.g., [101, 202])
  group_ids_json           TEXT NOT NULL DEFAULT '[]',
  assigned_org_role        INTEGER NOT NULL DEFAULT 0 CHECK (assigned_org_role IN (0, 1)),
  assigned_group_role      INTEGER NOT NULL DEFAULT 0 CHECK (assigned_group_role IN (0, 1))
);
```

### Party Scope Extension (`party_directory` & `PartyDO`)
Add two optional immutable fields at party creation (`POST /v1/parties`):
- `org_id: number | null` (must match an org the leader belongs to)
- `group_id: number | null` (optional; must belong to `org_id` and leader must be a member)
- New visibility value `visibility = 2` (**`group` / `org`** — visible to members of that group or org without needing 1-to-1 friend edges!).
- When `org_id !== null`, `PartyDO` snapshots `{ org_id, group_id }` at creation and queries live effective policy on admission:
  - **Effective `external_policy`:** `min(org.external_policy, ...ancestor_groups.external_policy_override, group.external_policy_override)`.
  - **`0` (`deny_external`):** Joiner MUST be an active member of `org_id` (and `group_id` if specified). Link invites (`mppi1_`) are rejected for non-members at both `POST /invites` (if `target_account_id` is external) and `POST /join`.
  - **`1` (`admin_approved_guests`):** Joiner MUST be an active org member OR have an unexpired row in `org_external_guests` for `(org_id, 0)` or `(org_id, group_id)`.
  - **`2` (`allow_external`):** Standard party invite / approval rules apply.
  - **Effective `require_force_relays`:** If org or any ancestor group sets `require_force_relays = 1`, `PartyDO` rejects any party creation or endpoint update with `relay_policy !== 1` (`force_relays`), guaranteeing zero direct corporate-IP exposure.

---

## 3. Preprovisioning Workflow (How a Corpo Crew Gets Onboarded in 60 Seconds)

### Option A — Operator CLI (`scripts/orgs`) for Early Corpo Pilots
1. **Create Org + Nested Groups from one YAML/JSON manifest:**
   ```bash
   ./scripts/orgs provision crew-manifest.json
   ```
   Example manifest:
   ```json
   {
     "org": {
       "slug": "acme-eng",
       "display_name": "Acme Engineering",
       "external_policy": "deny_external",
       "require_force_relays": true
     },
     "groups": [
       { "slug": "platform", "display_name": "Platform", "parent": null },
       { "slug": "storage", "display_name": "Storage", "parent": "platform" },
       { "slug": "security", "display_name": "Security", "parent": "platform", "external_policy": "deny_external" },
       { "slug": "contractors", "display_name": "Partner Integrations", "parent": null, "external_policy": "admin_approved_guests" }
     ],
     "invites": [
       { "email": "alice@acme.com", "org_role": "admin", "groups": ["platform", "security"] },
       { "email": "bob@acme.com", "org_role": "member", "groups": ["platform", "storage"] }
     ]
   }
   ```
2. **Atomic Invite Redemption:** When Alice or Bob runs `blackbird online register` or `mp-outpost account register` with their preprovisioned `mpinv1_...` invite:
   - `POST /v1/accounts/register` atomically creates their account, binds them into `org_members` + all listed `org_group_members` in `org_invite_bindings`, and returns their org/group memberships immediately.
   - Already-registered users can also accept an org seat via `POST /v1/orgs/join` (using a preprovisioned invite token or admin add).
3. **Zero-Friction Day-1 Team Roster & Parties:**
   - `GET /v1/orgs` and `GET /v1/orgs/:org_id/groups/:group_id/roster` return teammates' `@handle`, `account_id`, `role`, `root_pubkey_b64`, and canonical `safety_number`.
   - Any group member can create an org/group party (`visibility: "group"`), and teammates join cleanly while `PartyDO` hard-blocks unapproved 3rd parties!

### Option B — Self-Service Org Admin Panel on `https://multiplayer.tech/account/`
Org & group admins (signed into `/account/` via Passkey or device approval — zero root keys in browser!) get an **Organization & Groups** tab:
- View org hierarchy (groups & nested subgroups) and member rosters.
- Toggle **`3rd-Party Policy`** (`Deny external` / `Admin-approved guests only` / `Allow external`) and **`Require Force Relays`** with action-scoped HMAC-SHA256 CSRF protection.
- Mint group-scoped invite tokens (one-time display) or add/remove external guests with expiry dates.
- Remove a departed employee (immediately evicting all of their devices from active org/group parties).

---

## 4. Open Design Decisions (Quick Alignment Before Coding)

1. **Multi-org vs. single-org accounts:** Recommend **multi-org** (`PRIMARY KEY (org_id, account_id)` — already modeled above!) so a contractor or advisor can belong to `@personal` plus `acme-eng` without juggling two cryptographic identities, while each party explicitly declares whether it is personal (`org_id = null`) or org-scoped (`org_id = X`).
2. **External friends policy (`allow_external_friends`):** If an org sets `allow_external_friends = 0`, should it block adding non-org friends globally for that account (strict corporate-owned identity), or should `external_policy` strictly scope **org/group parties** (letting multi-org engineers keep personal friends outside work parties)? Recommend scoping `external_policy` strictly to **org/group parties** by default, with `allow_external_friends = 0` available only for dedicated single-org locked accounts.
3. **Rollout order:**
   - **Phase 1 (Control Plane + CLI Preprovisioning + `/account/` Org Admin):** `0005_org_groups.sql`, `POST /v1/accounts/register` auto-enrollment, `PartyDO` `external_policy` + `require_force_relays` enforcement + instant offboard eviction, `scripts/orgs` manifest provisioner, and `/account/` Org Admin UI.
   - **Phase 2 (Client CLI/TUI):** `blackbird online orgs` / `mp-outpost org` roster & `--group <slug>` party creation (coordinated via `xplat-board`).

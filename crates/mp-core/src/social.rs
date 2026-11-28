//! Transactional 4-state social graph & strictly friend-gated presence engine.
//!
//! Security invariants enforced by construction:
//! 1. Mutual friends capped at `MAX_MUTUAL_FRIENDS = 256` (keeping PRESENCE_SNAPSHOT < 8 KiB).
//! 2. Privacy noninterference: sending a friend request to someone who blocked you produces
//!    an indistinguishable `InviteSent` state on the sender side without notifying the blocker.
//! 3. Blocking preserves a mutual block (never erases target's `Blocked` edge) and immediately
//!    evicts bidirectional presence subscribers.
//! 4. Presence emission ALWAYS revalidates `edge == Friend` at emit time (surviving crashed
//!    purge RPCs!) and NEVER exposes `Private` party IDs in global presence.

use mp_protocol::{AccountId, DeviceId, PartyId, PartyVisibility, PresenceEntry, PresenceVisibility};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MUTUAL_FRIENDS: usize = 256;
pub const MAX_PENDING_INBOUND: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EdgeState {
    Friend = 0,
    InviteSent = 1,
    InviteReceived = 2,
    Blocked = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocialError {
    SelfAction,
    BlockedBySelf,
    FriendCapReached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocialActionResult {
    /// Request stored as `InviteSent` (same sender-visible outcome whether target is stranger or blocked us).
    PendingSent,
    /// Mutual pending upgraded both sides to `Friend`.
    BecameFriends,
    /// Already friends (idempotent).
    AlreadyFriends,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePresence {
    pub visibility: PresenceVisibility,
    pub share_party: bool,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivePartyRef {
    pub party_id: PartyId,
    pub visibility: PartyVisibility,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresenceState {
    pub devices: BTreeMap<DeviceId, DevicePresence>,
    /// Server-authored active parties (never client-supplied!).
    pub active_parties: BTreeMap<DeviceId, ActivePartyRef>,
    /// Candidate subscribers (ALWAYS revalidated against `EdgeState::Friend` on emit!).
    pub subscribers: BTreeSet<AccountId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountSocial {
    pub edges: BTreeMap<AccountId, EdgeState>,
    pub social_epoch: u64,
    pub presence: PresenceState,
}

impl AccountSocial {
    pub fn friend_count(&self) -> usize {
        self.edges
            .values()
            .filter(|&&s| s == EdgeState::Friend)
            .count()
    }

    pub fn is_friend(&self, other: AccountId) -> bool {
        self.edges.get(&other) == Some(&EdgeState::Friend)
    }

    pub fn has_blocked(&self, other: AccountId) -> bool {
        self.edges.get(&other) == Some(&EdgeState::Blocked)
    }
}

/// Pure multi-account social & presence model used for both DO logic and metamorphic DST.
#[derive(Debug, Clone, Default)]
pub struct SocialEngine {
    accounts: BTreeMap<AccountId, AccountSocial>,
}

impl SocialEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ensure_account(&mut self, id: AccountId) -> &mut AccountSocial {
        self.accounts.entry(id).or_default()
    }

    pub fn account(&self, id: AccountId) -> Option<&AccountSocial> {
        self.accounts.get(&id)
    }

    pub fn send_or_accept_friend_request(
        &mut self,
        from: AccountId,
        to: AccountId,
    ) -> Result<SocialActionResult, SocialError> {
        if from == to {
            return Err(SocialError::SelfAction);
        }
        let from_state = self
            .accounts
            .get(&from)
            .and_then(|a| a.edges.get(&to))
            .copied();
        let to_state = self
            .accounts
            .get(&to)
            .and_then(|a| a.edges.get(&from))
            .copied();

        if from_state == Some(EdgeState::Blocked) {
            return Err(SocialError::BlockedBySelf);
        }
        if from_state == Some(EdgeState::Friend) && to_state == Some(EdgeState::Friend) {
            return Ok(SocialActionResult::AlreadyFriends);
        }

        // Noninterference: if `to` blocked `from`, record `InviteSent` on `from` ONLY,
        // never notify `to`, never alter `to`'s `Blocked` edge!
        if to_state == Some(EdgeState::Blocked) {
            let a = self.ensure_account(from);
            a.edges.insert(to, EdgeState::InviteSent);
            a.social_epoch = a.social_epoch.saturating_add(1);
            return Ok(SocialActionResult::PendingSent);
        }

        // Mutual acceptance if `to` already sent a request to `from`.
        if from_state == Some(EdgeState::InviteReceived) && to_state == Some(EdgeState::InviteSent)
        {
            let from_friends = self.accounts.get(&from).map_or(0, AccountSocial::friend_count);
            let to_friends = self.accounts.get(&to).map_or(0, AccountSocial::friend_count);
            if from_friends >= MAX_MUTUAL_FRIENDS || to_friends >= MAX_MUTUAL_FRIENDS {
                return Err(SocialError::FriendCapReached);
            }
            {
                let a = self.ensure_account(from);
                a.edges.insert(to, EdgeState::Friend);
                a.social_epoch = a.social_epoch.saturating_add(1);
            }
            {
                let b = self.ensure_account(to);
                b.edges.insert(from, EdgeState::Friend);
                b.social_epoch = b.social_epoch.saturating_add(1);
            }
            return Ok(SocialActionResult::BecameFriends);
        }

        // Fresh outgoing request (idempotent if already InviteSent).
        let inbound_count = self.accounts.get(&to).map_or(0, |b| {
            b.edges
                .values()
                .filter(|&&s| s == EdgeState::InviteReceived)
                .count()
        });
        {
            let a = self.ensure_account(from);
            a.edges.insert(to, EdgeState::InviteSent);
            a.social_epoch = a.social_epoch.saturating_add(1);
        }
        // Cap target's inbound queue at MAX_PENDING_INBOUND; silently drop if full to preserve noninterference!
        if inbound_count < MAX_PENDING_INBOUND {
            let b = self.ensure_account(to);
            b.edges.insert(from, EdgeState::InviteReceived);
            b.social_epoch = b.social_epoch.saturating_add(1);
        }
        Ok(SocialActionResult::PendingSent)
    }

    /// Unfriend / cancel / reject / unblock.
    /// Preserves `to`'s `Blocked` edge AND preserves `to`'s `InviteSent` placeholder on unblock!
    pub fn remove_edge(&mut self, from: AccountId, to: AccountId) -> Result<(), SocialError> {
        if from == to {
            return Err(SocialError::SelfAction);
        }
        let prev_from = self
            .accounts
            .get(&from)
            .and_then(|a| a.edges.get(&to))
            .copied();
        if let Some(a) = self.accounts.get_mut(&from) {
            let removed = a.edges.remove(&to).is_some();
            let sub_removed = a.presence.subscribers.remove(&to);
            if removed || sub_removed {
                a.social_epoch = a.social_epoch.saturating_add(1);
            }
        }
        // Unblocking (`prev_from == Some(Blocked)`) does NOT touch target's projection (preserves noninterference!).
        if prev_from != Some(EdgeState::Blocked)
            && let Some(b) = self.accounts.get_mut(&to)
        {
            let mut changed = false;
            if b.edges.get(&from) != Some(&EdgeState::Blocked) && b.edges.remove(&from).is_some() {
                changed = true;
            }
            if b.presence.subscribers.remove(&from) {
                changed = true;
            }
            if changed {
                b.social_epoch = b.social_epoch.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Blocks `to` from `from`: commits `Blocked` on `from`, evicts bidirectional subscribers,
    /// preserves mutual `Blocked`, AND preserves `to`'s `InviteSent` edge so blocking an
    /// already-pending sender is indistinguishable from ignoring their request!
    pub fn block(&mut self, from: AccountId, to: AccountId) -> Result<(), SocialError> {
        if from == to {
            return Err(SocialError::SelfAction);
        }
        {
            let a = self.ensure_account(from);
            a.edges.insert(to, EdgeState::Blocked);
            a.presence.subscribers.remove(&to);
            a.social_epoch = a.social_epoch.saturating_add(1);
        }
        if let Some(b) = self.accounts.get_mut(&to) {
            let mut changed = false;
            let b_edge = b.edges.get(&from).copied();
            if b_edge != Some(EdgeState::Blocked)
                && b_edge != Some(EdgeState::InviteSent)
                && b.edges.remove(&from).is_some()
            {
                changed = true;
            }
            if b.presence.subscribers.remove(&from) {
                changed = true;
            }
            if changed {
                b.social_epoch = b.social_epoch.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Simulates a partial/crashed block where blocker committed locally before remote purge RPC ran.
    /// Used in DST to prove fan-out revalidation still leaks ZERO presence!
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn block_local_only_sim_crash(
        &mut self,
        from: AccountId,
        to: AccountId,
    ) -> Result<(), SocialError> {
        if from == to {
            return Err(SocialError::SelfAction);
        }
        let a = self.ensure_account(from);
        a.edges.insert(to, EdgeState::Blocked);
        // Deliberately leave `a.presence.subscribers` unpurged to test emit-time revalidation!
        a.social_epoch = a.social_epoch.saturating_add(1);
        Ok(())
    }

    pub fn subscribe_presence(&mut self, subscriber: AccountId, target: AccountId) -> bool {
        let allowed = self.are_mutual_friends(subscriber, target);
        if allowed {
            self.ensure_account(target)
                .presence
                .subscribers
                .insert(subscriber);
        }
        allowed
    }

    pub fn are_mutual_friends(&self, a: AccountId, b: AccountId) -> bool {
        let ab = self.accounts.get(&a).is_some_and(|x| x.is_friend(b));
        let ba = self.accounts.get(&b).is_some_and(|x| x.is_friend(a));
        ab && ba
    }

    /// Aggregates multi-device presence for `account_id`.
    /// Never exposes `Private` parties in global presence!
    pub fn aggregate_presence(&self, account_id: AccountId) -> Option<PresenceEntry> {
        let acct = self.accounts.get(&account_id)?;
        let mut best_vis: Option<PresenceVisibility> = None;
        let mut latest_ms = 0u64;
        let mut joinable_party: Option<PartyId> = None;

        for (dev_id, dp) in &acct.presence.devices {
            if dp.visibility == PresenceVisibility::Invisible {
                continue;
            }
            latest_ms = latest_ms.max(dp.updated_ms);
            best_vis = Some(match best_vis {
                None => dp.visibility,
                Some(cur) => prefer_visibility(cur, dp.visibility),
            });
            if dp.share_party
                && joinable_party.is_none()
                && let Some(party_ref) = acct.presence.active_parties.get(dev_id)
                && party_ref.visibility == PartyVisibility::Friends
            {
                joinable_party = Some(party_ref.party_id);
            }
        }

        let status = best_vis?;
        Some(PresenceEntry {
            account_id,
            status,
            joinable_party_id: joinable_party,
            updated_ms: latest_ms,
        })
    }

    /// Computes authorized recipients for a `PRESENCE_DELTA` from `sender`,
    /// **revalidating mutual friendship at emit time** (closing crashed purge RPCs!).
    pub fn authorized_presence_recipients(&self, sender: AccountId) -> Vec<AccountId> {
        let Some(acct) = self.accounts.get(&sender) else {
            return Vec::new();
        };
        acct.presence
            .subscribers
            .iter()
            .copied()
            .filter(|&sub| self.are_mutual_friends(sender, sub))
            .collect()
    }

    /// Builds a strictly friend-gated `PRESENCE_SNAPSHOT` for `viewer`.
    pub fn presence_snapshot_for(&self, viewer: AccountId) -> Vec<PresenceEntry> {
        let Some(acct) = self.accounts.get(&viewer) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (&peer_id, &state) in &acct.edges {
            if state == EdgeState::Friend
                && self.are_mutual_friends(viewer, peer_id)
                && let Some(entry) = self.aggregate_presence(peer_id)
            {
                out.push(entry);
                if out.len() >= MAX_MUTUAL_FRIENDS {
                    break;
                }
            }
        }
        out
    }
}

const fn prefer_visibility(a: PresenceVisibility, b: PresenceVisibility) -> PresenceVisibility {
    // Priority: Online > Busy > Idle > Invisible
    const fn rank(v: PresenceVisibility) -> u8 {
        match v {
            PresenceVisibility::Online => 3,
            PresenceVisibility::Busy => 2,
            PresenceVisibility::Idle => 1,
            PresenceVisibility::Invisible => 0,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

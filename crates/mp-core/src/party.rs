//! Pure Sans-IO `PartyEngine` state machine (Spec v2.1 + Gate #1 & blackbird-leader seq:4).
//!
//! Every invariant enforced deterministically with zero I/O:
//! - Max 12 members per party, up to 8 devices per `AccountId` (enabling single-operator
//!   multi-machine parties like `laptop` + `workstation` + `build-box` under one account!).
//! - `active_members + active_reservations <= max_members` at all times.
//! - Monotonic `party_epoch` floor; `Disbanded` is an absorbing terminal tombstone.
//! - Session-pinned `WsAttach`/`WsClose`: stale close callbacks never disconnect a replacement socket.
//! - Every WS close (including code 1000) enters grace window (30s leader / 60s member);
//!   only explicit `Leave` leaves immediately.
//! - When `connected_count() == 0`, `MemberDisconnectGrace` yields to the full 120s
//!   `EmptyPartyDisband` window so a briefly-disconnected party can reconnect cleanly.
//! - Parties with >= 1 connected member are NEVER reaped for idleness.
//! - `approve` pins `(expected_party_epoch, account_id, device_id, device_pubkey_sha256)`.
//! - `kick` adds `account_id` to bounded `party_bans` (<= 512) and evicts all devices of that account.
//! - Uniform `NotFound` for banned / blocked_by_leader / missing-invite joins (zero block oracle).

use mp_protocol::{
    AccountId, DeviceId, Ed25519PubKey, EndpointDescriptor, EndpointError, MAX_CWT_BYTES,
    MAX_PARTY_MEMBERS, MAX_SAFE_ID, MemberLeaveReason, Mp1Message, PartyDisbandReason, PartyId,
    PartyInviteId, PartyJoinMode, PartyLeaderChangeReason, PartyMemberRecord, PartySnapshot,
    PartyVisibility, RelayPolicy, RequestId, SessionId, Sha256Digest, sha256,
    validate_pinned_relay_url,
};
use std::collections::{BTreeMap, BTreeSet};

use crate::ratelimit::{BucketConfig, TokenBucket};
use crate::timer::{TimerKind, TimerMux};

pub const CONNECT_DEADLINE_MS: u64 = 300_000;
pub const RESERVATION_TTL_MS: u64 = 30_000;
pub const JOIN_REQUEST_TTL_MS: u64 = 300_000;
pub const LEADER_GRACE_MS: u64 = 30_000;
pub const MEMBER_GRACE_MS: u64 = 60_000;
pub const EMPTY_DISBAND_MS: u64 = 300_000;
pub const MAX_DEVICES_PER_ACCOUNT: usize = 8;
pub const MAX_JOIN_REQUESTS: usize = 32;
pub const MAX_ACTIVE_INVITES: usize = 32;
pub const MAX_BANS: usize = 512;

pub const ENDPOINT_UPDATE_BUCKET: BucketConfig = BucketConfig {
    capacity: 4,
    refill_milli_per_sec: 34, // ~2 updates / minute sustained
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyStatus {
    Active,
    Disbanded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberState {
    pub device_id: DeviceId,
    pub account_id: AccountId,
    pub root_pubkey: Ed25519PubKey,
    pub device_pubkey: Ed25519PubKey,
    pub device_cwt: Vec<u8>,
    pub endpoint: EndpointDescriptor,
    pub joined_seq: u64,
    pub connected: bool,
    pub active_session_id: Option<SessionId>,
    pub connect_deadline_ms: Option<u64>,
    pub disconnected_at_ms: Option<u64>,
}

impl MemberState {
    pub fn to_wire(&self) -> PartyMemberRecord {
        PartyMemberRecord {
            device_id: self.device_id,
            account_id: self.account_id,
            root_pubkey: self.root_pubkey,
            device_pubkey: self.device_pubkey,
            device_cwt: self.device_cwt.clone(),
            endpoint: self.endpoint.clone(),
            joined_seq: self.joined_seq,
            connected: self.connected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequestState {
    pub request_id: RequestId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub root_pubkey: Ed25519PubKey,
    pub device_pubkey: Ed25519PubKey,
    pub device_cwt: Vec<u8>,
    pub endpoint: EndpointDescriptor,
    pub requested_at_ms: u64,
    pub reserved_until_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartyInviteState {
    pub party_invite_id: PartyInviteId,
    pub secret_hash: Option<Sha256Digest>,
    pub target_account_id: Option<AccountId>,
    pub max_uses: u8,
    pub use_count: u8,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyError {
    AlreadyDisbanded,
    NotFound,
    NotLeader,
    NotMember,
    AlreadyMember,
    AccountDeviceLimit,
    BansFull,
    CannotKickSelf,
    CannotPromoteSelf,
    TargetNotConnected,
    EpochMismatch { expected: u64, actual: u64 },
    PartyFull,
    JoinRequestsFull,
    InvitesFull,
    InvalidInvite,
    DuplicateInviteHash,
    RequestNotFound,
    RequestPinMismatch,
    InvalidMaxMembers,
    InvalidCwtLength,
    RateLimited { retry_after_ms: u32 },
    Endpoint(EndpointError),
}

impl From<EndpointError> for PartyError {
    fn from(e: EndpointError) -> Self {
        Self::Endpoint(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyEffect {
    Broadcast(Mp1Message),
    SendToDevice {
        device_id: DeviceId,
        msg: Mp1Message,
    },
    CloseDeviceSocket {
        device_id: DeviceId,
        code: u16,
    },
    /// Durable outbox sync to `AccountDO` so revocation & caps stay consistent.
    SyncAccountMembership {
        account_id: AccountId,
        device_id: DeviceId,
        party_id: PartyId,
        party_epoch: u64,
        joined: bool,
    },
    /// Durable outbox sync to D1 `party_directory` on terminal disband.
    MarkDirectoryDisbanded {
        party_id: PartyId,
    },
    /// Exact alarm timestamp to arm via `ctx.storage.setAlarm` (`None` = deleteAlarm).
    SetAlarm(Option<u64>),
}

#[derive(Debug, Clone)]
pub struct JoinInput {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub root_pubkey: Ed25519PubKey,
    pub device_pubkey: Ed25519PubKey,
    pub device_cwt: Vec<u8>,
    pub endpoint: EndpointDescriptor,
    pub invite_secret_hash: Option<Sha256Digest>,
    pub is_friend_of_leader: bool,
    pub blocked_by_leader: bool,
}

#[derive(Debug, Clone)]
pub enum PartyCommand {
    CreateInvite {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        secret_hash: Option<Sha256Digest>,
        target_account_id: Option<AccountId>,
        max_uses: u8,
        expires_at_ms: u64,
    },
    RevokeInvite {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        party_invite_id: PartyInviteId,
    },
    Join(JoinInput),
    ApproveRequest {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        request_id: RequestId,
        account_id: AccountId,
        device_id: DeviceId,
        device_pubkey_sha256: Sha256Digest,
    },
    RejectRequest {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        request_id: RequestId,
    },
    WsAttach {
        device_id: DeviceId,
        session_id: SessionId,
    },
    WsClose {
        device_id: DeviceId,
        session_id: SessionId,
    },
    UpdateEndpoint {
        device_id: DeviceId,
        endpoint: EndpointDescriptor,
    },
    /// Precondition: caller (`AccountDO`/`PartyDO`) MUST have verified `device_cwt` via `verify_device_cwt`
    /// with `expected_device_pubkey = member.device_pubkey` before invoking.
    UpdateCwt {
        device_id: DeviceId,
        device_cwt: Vec<u8>,
    },
    Kick {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        target_account_id: AccountId,
    },
    Promote {
        actor_device: DeviceId,
        expected_party_epoch: u64,
        target_device_id: DeviceId,
    },
    Leave {
        device_id: DeviceId,
    },
    /// Precondition: authoritative revocation signal from `AccountDO` RPC or 60s revalidation.
    EvictRevokedDevice {
        device_id: DeviceId,
    },
    Disband {
        actor_device: DeviceId,
        expected_party_epoch: u64,
    },
    TickAlarms,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartyEngine {
    pub party_id: PartyId,
    pub party_epoch: u64,
    pub leader_account_id: AccountId,
    pub leader_device_id: DeviceId,
    pub visibility: PartyVisibility,
    pub join_mode: PartyJoinMode,
    pub relay_policy: RelayPolicy,
    pub pinned_relay_url: String,
    pub max_members: u8,
    pub status: PartyStatus,
    pub members: BTreeMap<DeviceId, MemberState>,
    pub join_requests: BTreeMap<RequestId, JoinRequestState>,
    pub bans: BTreeSet<AccountId>,
    pub invites: BTreeMap<PartyInviteId, PartyInviteState>,
    pub endpoint_buckets: BTreeMap<DeviceId, TokenBucket>,
    pub timers: TimerMux,
    next_joined_seq: u64,
    next_request_id: u64,
    next_invite_id: u64,
    pub empty_since_ms: Option<u64>,
    pub leader_suspect_since_ms: Option<u64>,
}

impl PartyEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        party_id: PartyId,
        leader_account_id: AccountId,
        leader_device_id: DeviceId,
        leader_root_pubkey: Ed25519PubKey,
        leader_device_pubkey: Ed25519PubKey,
        leader_device_cwt: Vec<u8>,
        leader_endpoint: EndpointDescriptor,
        visibility: PartyVisibility,
        join_mode: PartyJoinMode,
        relay_policy: RelayPolicy,
        pinned_relay_url: String,
        max_members: u8,
        now_ms: u64,
    ) -> Result<(Self, Vec<PartyEffect>), PartyError> {
        if max_members < 2 || usize::from(max_members) > MAX_PARTY_MEMBERS {
            return Err(PartyError::InvalidMaxMembers);
        }
        if leader_device_cwt.is_empty() || leader_device_cwt.len() > MAX_CWT_BYTES {
            return Err(PartyError::InvalidCwtLength);
        }
        validate_pinned_relay_url(relay_policy, &pinned_relay_url)?;
        leader_endpoint.validate_against_policy(relay_policy, &pinned_relay_url)?;

        let mut timers = TimerMux::new();
        let deadline = now_ms.saturating_add(CONNECT_DEADLINE_MS);
        timers.schedule(TimerKind::ConnectDeadline, leader_device_id.get(), deadline);
        let empty_due = now_ms.saturating_add(EMPTY_DISBAND_MS);
        timers.schedule(TimerKind::EmptyPartyDisband, 0, empty_due);

        let mut members = BTreeMap::new();
        members.insert(
            leader_device_id,
            MemberState {
                device_id: leader_device_id,
                account_id: leader_account_id,
                root_pubkey: leader_root_pubkey,
                device_pubkey: leader_device_pubkey,
                device_cwt: leader_device_cwt,
                endpoint: leader_endpoint,
                joined_seq: 1,
                connected: false,
                active_session_id: None,
                connect_deadline_ms: Some(deadline),
                disconnected_at_ms: None,
            },
        );

        let engine = Self {
            party_id,
            party_epoch: 1,
            leader_account_id,
            leader_device_id,
            visibility,
            join_mode,
            relay_policy,
            pinned_relay_url,
            max_members,
            status: PartyStatus::Active,
            members,
            join_requests: BTreeMap::new(),
            bans: BTreeSet::new(),
            invites: BTreeMap::new(),
            endpoint_buckets: BTreeMap::new(),
            timers,
            next_joined_seq: 2,
            next_request_id: 1,
            next_invite_id: 1,
            empty_since_ms: Some(now_ms),
            leader_suspect_since_ms: None,
        };

        let effects = vec![
            PartyEffect::SyncAccountMembership {
                account_id: leader_account_id,
                device_id: leader_device_id,
                party_id,
                party_epoch: 1,
                joined: true,
            },
            PartyEffect::SetAlarm(engine.timers.next_alarm_ms()),
        ];
        Ok((engine, effects))
    }

    pub fn active_reservation_count(&self, now_ms: u64) -> usize {
        self.join_requests
            .values()
            .filter(|r| r.reserved_until_ms.is_some_and(|u| u > now_ms))
            .count()
    }

    pub fn occupied_slots(&self, now_ms: u64) -> usize {
        self.members
            .len()
            .saturating_add(self.active_reservation_count(now_ms))
    }

    pub fn connected_count(&self) -> usize {
        self.members.values().filter(|m| m.connected).count()
    }

    pub fn snapshot(&self) -> PartySnapshot {
        let mut members: Vec<PartyMemberRecord> =
            self.members.values().map(MemberState::to_wire).collect();
        members.sort_by_key(|m| m.joined_seq);
        PartySnapshot {
            party_id: self.party_id,
            party_epoch: self.party_epoch,
            leader_account_id: self.leader_account_id,
            leader_device_id: self.leader_device_id,
            visibility: self.visibility,
            join_mode: self.join_mode,
            relay_policy: self.relay_policy,
            max_members: self.max_members,
            pinned_relay_url: self.pinned_relay_url.clone(),
            members,
        }
    }

    fn prune_stale_requests(&mut self, now_ms: u64) {
        let stale: Vec<RequestId> = self
            .join_requests
            .values()
            .filter(|r| {
                let is_reserved = r.reserved_until_ms.is_some_and(|u| u > now_ms);
                !is_reserved && r.requested_at_ms.saturating_add(JOIN_REQUEST_TTL_MS) <= now_ms
            })
            .map(|r| r.request_id)
            .collect();
        for rid in stale {
            self.join_requests.remove(&rid);
            self.timers.cancel(TimerKind::ReservationExpiry, rid.get());
        }
        // Clear expired reservations on still-fresh requests.
        for r in self.join_requests.values_mut() {
            if r.reserved_until_ms.is_some_and(|u| u <= now_ms) {
                r.reserved_until_ms = None;
            }
        }
    }

    fn prune_dead_invites(&mut self, now_ms: u64) {
        self.invites.retain(|_, inv| {
            inv.revoked_at_ms.is_none()
                && inv.expires_at_ms > now_ms
                && inv.use_count < inv.max_uses
        });
    }

    /// Processes any elapsed deadlines at `now_ms >= due_ms` so commands never race ahead of alarms.
    fn process_due_timers(&mut self, now_ms: u64, effects: &mut Vec<PartyEffect>) {
        let due = self.timers.drain_due(now_ms);
        for entry in due {
            if self.status == PartyStatus::Disbanded {
                break;
            }
            match entry.kind {
                TimerKind::ConnectDeadline => {
                    if let Ok(dev_id) = DeviceId::new(entry.target_id)
                        && let Some(m) = self.members.get(&dev_id)
                        && !m.connected
                        && m.connect_deadline_ms.is_some_and(|d| d <= now_ms)
                    {
                        self.remove_member(
                            dev_id,
                            MemberLeaveReason::ConnectTimeout,
                            4408,
                            now_ms,
                            effects,
                        );
                    }
                }
                TimerKind::ReservationExpiry => {
                    if let Ok(req_id) = RequestId::new(entry.target_id)
                        && let Some(r) = self.join_requests.get_mut(&req_id)
                        && r.reserved_until_ms.is_some_and(|u| u <= now_ms)
                    {
                        r.reserved_until_ms = None;
                        if r.requested_at_ms.saturating_add(JOIN_REQUEST_TTL_MS) <= now_ms {
                            self.join_requests.remove(&req_id);
                        }
                    }
                }
                TimerKind::LeaderDisconnectGrace => {
                    if entry.target_id == self.leader_device_id.get()
                        && self
                            .leader_suspect_since_ms
                            .is_some_and(|s| s.saturating_add(LEADER_GRACE_MS) <= now_ms)
                        && self
                            .members
                            .get(&self.leader_device_id)
                            .is_some_and(|m| !m.connected)
                    {
                        self.migrate_leader_if_possible(effects);
                    }
                }
                TimerKind::MemberDisconnectGrace => {
                    // While connected_count() == 0, pause MemberDisconnectGrace so the full
                    // 120s EmptyPartyDisband window protects momentarily disconnected parties!
                    if self.connected_count() > 0
                        && let Ok(dev_id) = DeviceId::new(entry.target_id)
                        && let Some(m) = self.members.get(&dev_id)
                        && !m.connected
                        && m.disconnected_at_ms
                            .is_some_and(|d| d.saturating_add(MEMBER_GRACE_MS) <= now_ms)
                    {
                        self.remove_member(
                            dev_id,
                            MemberLeaveReason::DisconnectedTimeout,
                            4408,
                            now_ms,
                            effects,
                        );
                    }
                }
                // Never reap a party with >= 1 connected member!
                TimerKind::EmptyPartyDisband
                    if self.connected_count() == 0
                        && self
                            .empty_since_ms
                            .is_some_and(|s| s.saturating_add(EMPTY_DISBAND_MS) <= now_ms) =>
                {
                    self.disband_now(PartyDisbandReason::EmptyTimeout, effects);
                }
                _ => {}
            }
        }
    }

    pub fn apply(&mut self, cmd: PartyCommand, now_ms: u64) -> Result<Vec<PartyEffect>, PartyError> {
        if self.status == PartyStatus::Disbanded {
            return Err(PartyError::AlreadyDisbanded);
        }
        let mut effects = Vec::new();
        // Always enforce elapsed deadlines before executing commands (expiry wins on tie `now_ms >= due_ms`).
        self.process_due_timers(now_ms, &mut effects);
        if self.status == PartyStatus::Disbanded {
            if matches!(cmd, PartyCommand::TickAlarms) {
                effects.push(PartyEffect::SetAlarm(self.timers.next_alarm_ms()));
                return Ok(effects);
            }
            return Err(PartyError::AlreadyDisbanded);
        }

        match cmd {
            PartyCommand::CreateInvite {
                actor_device,
                expected_party_epoch,
                secret_hash,
                target_account_id,
                max_uses,
                expires_at_ms,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                if secret_hash.is_some() == target_account_id.is_some()
                    || max_uses == 0
                    || usize::from(max_uses) > MAX_PARTY_MEMBERS
                    || expires_at_ms <= now_ms
                {
                    return Err(PartyError::InvalidInvite);
                }
                self.prune_dead_invites(now_ms);
                if self.invites.len() >= MAX_ACTIVE_INVITES {
                    return Err(PartyError::InvitesFull);
                }
                if let Some(sh) = secret_hash
                    && self.invites.values().any(|i| i.secret_hash == Some(sh))
                {
                    return Err(PartyError::DuplicateInviteHash);
                }
                let inv_id = PartyInviteId::new(self.next_invite_id)
                    .map_err(|_| PartyError::InvitesFull)?;
                self.next_invite_id = self.next_invite_id.saturating_add(1);
                self.invites.insert(
                    inv_id,
                    PartyInviteState {
                        party_invite_id: inv_id,
                        secret_hash,
                        target_account_id,
                        max_uses,
                        use_count: 0,
                        expires_at_ms,
                        revoked_at_ms: None,
                    },
                );
            }
            PartyCommand::RevokeInvite {
                actor_device,
                expected_party_epoch,
                party_invite_id,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                let inv = self
                    .invites
                    .get_mut(&party_invite_id)
                    .ok_or(PartyError::InvalidInvite)?;
                inv.revoked_at_ms = Some(now_ms);
            }
            PartyCommand::Join(input) => {
                self.handle_join(input, now_ms, &mut effects)?;
            }
            PartyCommand::ApproveRequest {
                actor_device,
                expected_party_epoch,
                request_id,
                account_id,
                device_id,
                device_pubkey_sha256,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                self.prune_stale_requests(now_ms);
                let req = self
                    .join_requests
                    .get(&request_id)
                    .ok_or(PartyError::RequestNotFound)?;
                if req.account_id != account_id
                    || req.device_id != device_id
                    || sha256(&req.device_pubkey) != device_pubkey_sha256
                {
                    return Err(PartyError::RequestPinMismatch);
                }
                if self.bans.contains(&account_id) {
                    return Err(PartyError::NotFound);
                }
                if self.members.contains_key(&device_id) {
                    return Err(PartyError::AlreadyMember);
                }
                // Idempotent if already reserved (do not extend live reservation indefinitely).
                if req.reserved_until_ms.is_some_and(|u| u > now_ms) {
                    effects.push(PartyEffect::SetAlarm(self.timers.next_alarm_ms()));
                    return Ok(effects);
                }
                if self.occupied_slots(now_ms) >= usize::from(self.max_members) {
                    return Err(PartyError::PartyFull);
                }
                let req_mut = self
                    .join_requests
                    .get_mut(&request_id)
                    .ok_or(PartyError::RequestNotFound)?;
                let until = now_ms.saturating_add(RESERVATION_TTL_MS);
                req_mut.reserved_until_ms = Some(until);
                self.timers
                    .schedule(TimerKind::ReservationExpiry, request_id.get(), until);
            }
            PartyCommand::RejectRequest {
                actor_device,
                expected_party_epoch,
                request_id,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                self.join_requests
                    .remove(&request_id)
                    .ok_or(PartyError::RequestNotFound)?;
                self.timers
                    .cancel(TimerKind::ReservationExpiry, request_id.get());
            }
            PartyCommand::WsAttach {
                device_id,
                session_id,
            } => {
                let Some(member) = self.members.get_mut(&device_id) else {
                    return Err(PartyError::NotMember);
                };
                let was_connected = member.connected;
                member.connected = true;
                member.active_session_id = Some(session_id);
                member.connect_deadline_ms = None;
                member.disconnected_at_ms = None;
                let cwt = member.device_cwt.clone();
                let ep = member.endpoint.clone();

                self.timers
                    .cancel(TimerKind::ConnectDeadline, device_id.get());
                self.timers
                    .cancel(TimerKind::MemberDisconnectGrace, device_id.get());
                if device_id == self.leader_device_id {
                    self.leader_suspect_since_ms = None;
                    self.timers
                        .cancel(TimerKind::LeaderDisconnectGrace, device_id.get());
                }
                self.empty_since_ms = None;
                self.timers.cancel(TimerKind::EmptyPartyDisband, 0);

                // If leader's grace had already expired while nobody was connected, migrate now!
                if device_id != self.leader_device_id
                    && self
                        .leader_suspect_since_ms
                        .is_some_and(|s| s.saturating_add(LEADER_GRACE_MS) <= now_ms)
                    && self
                        .members
                        .get(&self.leader_device_id)
                        .is_some_and(|m| !m.connected)
                {
                    self.migrate_leader_if_possible(&mut effects);
                }

                // Re-arm MemberDisconnectGrace for any other still-disconnected peers since party is now active.
                let disconn: Vec<(DeviceId, u64)> = self
                    .members
                    .values()
                    .filter_map(|m| {
                        if !m.connected {
                            m.disconnected_at_ms
                                .map(|d| (m.device_id, d.saturating_add(MEMBER_GRACE_MS)))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (did, due) in disconn {
                    self.timers
                        .schedule(TimerKind::MemberDisconnectGrace, did.get(), due);
                }

                effects.push(PartyEffect::SendToDevice {
                    device_id,
                    msg: Mp1Message::PartySnapshot(self.snapshot()),
                });
                if !was_connected {
                    effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberUpdated {
                        party_epoch: self.party_epoch,
                        device_id,
                        connected: true,
                        device_cwt: cwt,
                        endpoint: ep,
                    }));
                }
            }
            PartyCommand::WsClose {
                device_id,
                session_id,
            } => {
                let Some(member) = self.members.get_mut(&device_id) else {
                    effects.push(PartyEffect::SetAlarm(self.timers.next_alarm_ms()));
                    return Ok(effects);
                };
                // Ignore stale close callbacks from replaced sessions!
                if !member.connected || member.active_session_id != Some(session_id) {
                    effects.push(PartyEffect::SetAlarm(self.timers.next_alarm_ms()));
                    return Ok(effects);
                }
                member.connected = false;
                member.active_session_id = None;
                member.disconnected_at_ms = Some(now_ms);
                let cwt = member.device_cwt.clone();
                let ep = member.endpoint.clone();

                if device_id == self.leader_device_id {
                    self.leader_suspect_since_ms = Some(now_ms);
                    self.timers.schedule(
                        TimerKind::LeaderDisconnectGrace,
                        device_id.get(),
                        now_ms.saturating_add(LEADER_GRACE_MS),
                    );
                }
                self.timers.schedule(
                    TimerKind::MemberDisconnectGrace,
                    device_id.get(),
                    now_ms.saturating_add(MEMBER_GRACE_MS),
                );
                effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberUpdated {
                    party_epoch: self.party_epoch,
                    device_id,
                    connected: false,
                    device_cwt: cwt,
                    endpoint: ep,
                }));
                self.maybe_arm_empty_timer(now_ms);
            }
            PartyCommand::UpdateEndpoint {
                device_id,
                endpoint,
            } => {
                if !self.members.contains_key(&device_id) {
                    return Err(PartyError::NotMember);
                }
                endpoint.validate_against_policy(self.relay_policy, &self.pinned_relay_url)?;
                let bucket = self
                    .endpoint_buckets
                    .entry(device_id)
                    .or_insert_with(|| TokenBucket::new_full(ENDPOINT_UPDATE_BUCKET, now_ms));
                if let Err(retry_after_ms) = bucket.try_consume(ENDPOINT_UPDATE_BUCKET, 1, now_ms) {
                    return Err(PartyError::RateLimited { retry_after_ms });
                }
                if let Some(m) = self.members.get_mut(&device_id) {
                    m.endpoint = endpoint.clone();
                    effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberUpdated {
                        party_epoch: self.party_epoch,
                        device_id,
                        connected: m.connected,
                        device_cwt: m.device_cwt.clone(),
                        endpoint,
                    }));
                }
            }
            PartyCommand::UpdateCwt {
                device_id,
                device_cwt,
            } => {
                if device_cwt.is_empty() || device_cwt.len() > MAX_CWT_BYTES {
                    return Err(PartyError::InvalidCwtLength);
                }
                let m = self
                    .members
                    .get_mut(&device_id)
                    .ok_or(PartyError::NotMember)?;
                m.device_cwt = device_cwt.clone();
                effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberUpdated {
                    party_epoch: self.party_epoch,
                    device_id,
                    connected: m.connected,
                    device_cwt,
                    endpoint: m.endpoint.clone(),
                }));
            }
            PartyCommand::Kick {
                actor_device,
                expected_party_epoch,
                target_account_id,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                if target_account_id == self.leader_account_id {
                    return Err(PartyError::CannotKickSelf);
                }

                let target_devs: Vec<DeviceId> = self
                    .members
                    .values()
                    .filter(|m| m.account_id == target_account_id)
                    .map(|m| m.device_id)
                    .collect();
                let req_ids: Vec<RequestId> = self
                    .join_requests
                    .values()
                    .filter(|r| r.account_id == target_account_id)
                    .map(|r| r.request_id)
                    .collect();

                if target_devs.is_empty() && req_ids.is_empty() {
                    return Err(PartyError::NotMember);
                }
                if !self.bans.contains(&target_account_id) && self.bans.len() >= MAX_BANS {
                    return Err(PartyError::BansFull);
                }
                self.bans.insert(target_account_id);

                for rid in &req_ids {
                    self.join_requests.remove(rid);
                    self.timers.cancel(TimerKind::ReservationExpiry, rid.get());
                }
                if target_devs.is_empty() {
                    // Ban-only kick of a pending requester still mutates admission state -> bump epoch!
                    self.bump_epoch();
                } else {
                    for dev_id in target_devs {
                        self.remove_member(
                            dev_id,
                            MemberLeaveReason::Kicked,
                            4403,
                            now_ms,
                            &mut effects,
                        );
                    }
                }
            }
            PartyCommand::Promote {
                actor_device,
                expected_party_epoch,
                target_device_id,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                if target_device_id == self.leader_device_id {
                    return Err(PartyError::CannotPromoteSelf);
                }
                let target = self
                    .members
                    .get(&target_device_id)
                    .ok_or(PartyError::NotMember)?;
                if !target.connected {
                    return Err(PartyError::TargetNotConnected);
                }
                self.leader_account_id = target.account_id;
                self.leader_device_id = target.device_id;
                self.leader_suspect_since_ms = None;
                self.timers
                    .cancel(TimerKind::LeaderDisconnectGrace, actor_device.get());
                self.bump_epoch();
                effects.push(PartyEffect::Broadcast(Mp1Message::PartyLeaderChanged {
                    party_epoch: self.party_epoch,
                    new_leader_account_id: self.leader_account_id,
                    new_leader_device_id: self.leader_device_id,
                    reason: PartyLeaderChangeReason::Promoted,
                }));
            }
            PartyCommand::Leave { device_id } => {
                if !self.members.contains_key(&device_id) {
                    return Err(PartyError::NotMember);
                }
                self.remove_member(device_id, MemberLeaveReason::Left, 1000, now_ms, &mut effects);
            }
            PartyCommand::EvictRevokedDevice { device_id } => {
                let req_ids: Vec<RequestId> = self
                    .join_requests
                    .values()
                    .filter(|r| r.device_id == device_id)
                    .map(|r| r.request_id)
                    .collect();
                for rid in req_ids {
                    self.join_requests.remove(&rid);
                    self.timers.cancel(TimerKind::ReservationExpiry, rid.get());
                }
                if self.members.contains_key(&device_id) {
                    self.remove_member(
                        device_id,
                        MemberLeaveReason::DeviceRevoked,
                        4401,
                        now_ms,
                        &mut effects,
                    );
                }
            }
            PartyCommand::Disband {
                actor_device,
                expected_party_epoch,
            } => {
                self.require_leader(actor_device)?;
                self.require_epoch(expected_party_epoch)?;
                self.disband_now(PartyDisbandReason::LeaderDisbanded, &mut effects);
            }
            PartyCommand::TickAlarms => {
                // Already processed due timers at the top of `apply`.
            }
        }

        effects.push(PartyEffect::SetAlarm(self.timers.next_alarm_ms()));
        Ok(effects)
    }

    fn handle_join(
        &mut self,
        input: JoinInput,
        now_ms: u64,
        effects: &mut Vec<PartyEffect>,
    ) -> Result<(), PartyError> {
        // Uniform NotFound for banned or blocked_by_leader (zero block oracle!).
        if self.bans.contains(&input.account_id) || input.blocked_by_leader {
            return Err(PartyError::NotFound);
        }
        if input.device_cwt.is_empty() || input.device_cwt.len() > MAX_CWT_BYTES {
            return Err(PartyError::InvalidCwtLength);
        }
        input
            .endpoint
            .validate_against_policy(self.relay_policy, &self.pinned_relay_url)?;

        // Reject duplicate device_id unconditionally (never silently overwrite an existing member!).
        if self.members.contains_key(&input.device_id) {
            return Err(PartyError::AlreadyMember);
        }

        // Enforce per-account multi-device cap (<= 8 devices per account in same party).
        let acct_devs = self
            .members
            .values()
            .filter(|m| m.account_id == input.account_id)
            .count();
        if acct_devs >= MAX_DEVICES_PER_ACCOUNT {
            return Err(PartyError::AccountDeviceLimit);
        }

        self.prune_stale_requests(now_ms);

        // 1. Check if caller holds an active approved reservation for this exact device & key!
        let matching_res = self
            .join_requests
            .values()
            .find(|r| {
                r.account_id == input.account_id
                    && r.device_id == input.device_id
                    && r.device_pubkey == input.device_pubkey
                    && r.reserved_until_ms.is_some_and(|u| u > now_ms)
            })
            .map(|r| r.request_id);
        if let Some(req_id) = matching_res {
            self.join_requests.remove(&req_id);
            self.timers.cancel(TimerKind::ReservationExpiry, req_id.get());
            self.admit_member(input, now_ms, effects);
            return Ok(());
        }

        // 2. Leader's own additional devices (same account_id as leader -> instant multi-machine workflow!).
        if input.account_id == self.leader_account_id {
            let own_res = self.active_reservations_for_device(input.device_id, now_ms);
            if self.occupied_slots(now_ms).saturating_sub(own_res) >= usize::from(self.max_members) {
                return Err(PartyError::PartyFull);
            }
            self.admit_member(input, now_ms, effects);
            return Ok(());
        }

        // 3. Direct or hashed invite admission (invites explicitly authorize direct admission).
        let matched_invite = self
            .invites
            .values()
            .find(|inv| {
                if inv.revoked_at_ms.is_some()
                    || inv.expires_at_ms <= now_ms
                    || inv.use_count >= inv.max_uses
                {
                    return false;
                }
                if let Some(target) = inv.target_account_id {
                    return target == input.account_id;
                }
                if let (Some(want_hash), Some(got_hash)) =
                    (inv.secret_hash, input.invite_secret_hash)
                {
                    return want_hash == got_hash;
                }
                false
            })
            .map(|inv| inv.party_invite_id);

        if let Some(inv_id) = matched_invite {
            // Note: admit_member purges all stale requests/reservations for this account,
            // so exclude this account's own reservations when checking capacity!
            let own_res = self
                .join_requests
                .values()
                .filter(|r| {
                    r.account_id == input.account_id
                        && r.reserved_until_ms.is_some_and(|u| u > now_ms)
                })
                .count();
            if self.occupied_slots(now_ms).saturating_sub(own_res) >= usize::from(self.max_members) {
                return Err(PartyError::PartyFull);
            }
            if let Some(inv) = self.invites.get_mut(&inv_id) {
                inv.use_count = inv.use_count.saturating_add(1);
            }
            self.admit_member(input, now_ms, effects);
            return Ok(());
        }

        // 4. No valid invite: only permitted if visibility == Friends && is_friend_of_leader.
        if self.visibility != PartyVisibility::Friends || !input.is_friend_of_leader {
            return Err(PartyError::NotFound);
        }

        match self.join_mode {
            PartyJoinMode::InviteOnly => Err(PartyError::NotFound),
            PartyJoinMode::ApprovalRequired => {
                // Replace ONLY stale unreserved pending requests for this (account_id, device_id),
                // NEVER wiping a live leader-approved reservation!
                let existing_unreserved: Vec<RequestId> = self
                    .join_requests
                    .values()
                    .filter(|r| {
                        r.account_id == input.account_id
                            && r.device_id == input.device_id
                            && r.reserved_until_ms.is_none_or(|u| u <= now_ms)
                    })
                    .map(|r| r.request_id)
                    .collect();
                for rid in existing_unreserved {
                    self.join_requests.remove(&rid);
                    self.timers.cancel(TimerKind::ReservationExpiry, rid.get());
                }
                if self.join_requests.len() >= MAX_JOIN_REQUESTS {
                    return Err(PartyError::JoinRequestsFull);
                }
                let req_id = RequestId::new(self.next_request_id)
                    .map_err(|_| PartyError::JoinRequestsFull)?;
                self.next_request_id = self.next_request_id.saturating_add(1);
                let state = JoinRequestState {
                    request_id: req_id,
                    account_id: input.account_id,
                    device_id: input.device_id,
                    root_pubkey: input.root_pubkey,
                    device_pubkey: input.device_pubkey,
                    device_cwt: input.device_cwt,
                    endpoint: input.endpoint,
                    requested_at_ms: now_ms,
                    reserved_until_ms: None,
                };
                self.join_requests.insert(req_id, state);
                effects.push(PartyEffect::SendToDevice {
                    device_id: self.leader_device_id,
                    msg: Mp1Message::PartyJoinRequestEvent {
                        request_id: req_id,
                        account_id: input.account_id,
                        device_id: input.device_id,
                        root_pubkey: input.root_pubkey,
                        device_pubkey: input.device_pubkey,
                    },
                });
                Ok(())
            }
        }
    }

    fn active_reservations_for_device(&self, device_id: DeviceId, now_ms: u64) -> usize {
        self.join_requests
            .values()
            .filter(|r| r.device_id == device_id && r.reserved_until_ms.is_some_and(|u| u > now_ms))
            .count()
    }

    fn admit_member(&mut self, input: JoinInput, now_ms: u64, effects: &mut Vec<PartyEffect>) {
        // Purge all pending join requests/reservations for this account so occupied_slots never double-counts!
        let stale: Vec<RequestId> = self
            .join_requests
            .values()
            .filter(|r| r.account_id == input.account_id)
            .map(|r| r.request_id)
            .collect();
        for rid in stale {
            self.join_requests.remove(&rid);
            self.timers.cancel(TimerKind::ReservationExpiry, rid.get());
        }

        let joined_seq = self.next_joined_seq;
        self.next_joined_seq = self.next_joined_seq.saturating_add(1).min(MAX_SAFE_ID);
        let deadline = now_ms.saturating_add(CONNECT_DEADLINE_MS);
        let member = MemberState {
            device_id: input.device_id,
            account_id: input.account_id,
            root_pubkey: input.root_pubkey,
            device_pubkey: input.device_pubkey,
            device_cwt: input.device_cwt,
            endpoint: input.endpoint,
            joined_seq,
            connected: false,
            active_session_id: None,
            connect_deadline_ms: Some(deadline),
            disconnected_at_ms: None,
        };
        let wire = member.to_wire();
        self.members.insert(input.device_id, member);
        self.timers
            .schedule(TimerKind::ConnectDeadline, input.device_id.get(), deadline);
        self.bump_epoch();
        effects.push(PartyEffect::SyncAccountMembership {
            account_id: input.account_id,
            device_id: input.device_id,
            party_id: self.party_id,
            party_epoch: self.party_epoch,
            joined: true,
        });
        effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberJoined {
            party_epoch: self.party_epoch,
            member: wire,
        }));
    }

    fn remove_member(
        &mut self,
        device_id: DeviceId,
        reason: MemberLeaveReason,
        close_code: u16,
        now_ms: u64,
        effects: &mut Vec<PartyEffect>,
    ) {
        let Some(removed) = self.members.remove(&device_id) else {
            return;
        };
        // Keep endpoint_buckets persisted per device across leave/rejoin to prevent rate-limit reset!
        self.timers
            .cancel(TimerKind::ConnectDeadline, device_id.get());
        self.timers
            .cancel(TimerKind::MemberDisconnectGrace, device_id.get());
        self.timers
            .cancel(TimerKind::LeaderDisconnectGrace, device_id.get());

        self.bump_epoch();
        effects.push(PartyEffect::CloseDeviceSocket {
            device_id,
            code: close_code,
        });
        effects.push(PartyEffect::SyncAccountMembership {
            account_id: removed.account_id,
            device_id,
            party_id: self.party_id,
            party_epoch: self.party_epoch,
            joined: false,
        });
        effects.push(PartyEffect::Broadcast(Mp1Message::PartyMemberLeft {
            party_epoch: self.party_epoch,
            device_id,
            account_id: removed.account_id,
            reason,
        }));

        if self.members.is_empty() {
            self.disband_now(PartyDisbandReason::EmptyTimeout, effects);
            return;
        }

        if device_id == self.leader_device_id {
            self.leader_suspect_since_ms = None;
            if !self.migrate_leader_if_possible(effects) {
                // No connected members remain; pick smallest joined_seq overall,
                // ALWAYS bumping epoch, emitting PartyLeaderChanged, and arming LeaderDisconnectGrace!
                if let Some((next_acct, next_dev)) = self
                    .members
                    .values()
                    .min_by_key(|m| m.joined_seq)
                    .map(|m| (m.account_id, m.device_id))
                {
                    self.leader_account_id = next_acct;
                    self.leader_device_id = next_dev;
                    self.leader_suspect_since_ms = Some(now_ms);
                    self.timers.schedule(
                        TimerKind::LeaderDisconnectGrace,
                        next_dev.get(),
                        now_ms.saturating_add(LEADER_GRACE_MS),
                    );
                    self.bump_epoch();
                    effects.push(PartyEffect::Broadcast(Mp1Message::PartyLeaderChanged {
                        party_epoch: self.party_epoch,
                        new_leader_account_id: next_acct,
                        new_leader_device_id: next_dev,
                        reason: PartyLeaderChangeReason::AutoMigrated,
                    }));
                }
            }
        }
        self.maybe_arm_empty_timer(now_ms);
    }

    fn migrate_leader_if_possible(&mut self, effects: &mut Vec<PartyEffect>) -> bool {
        // Prefer another connected device of the same leader_account_id first, else lowest joined_seq!
        let next_connected = self
            .members
            .values()
            .filter(|m| {
                m.connected
                    && m.device_id != self.leader_device_id
                    && m.account_id == self.leader_account_id
            })
            .min_by_key(|m| m.joined_seq)
            .or_else(|| {
                self.members
                    .values()
                    .filter(|m| m.connected && m.device_id != self.leader_device_id)
                    .min_by_key(|m| m.joined_seq)
            })
            .map(|m| (m.account_id, m.device_id));

        if let Some((acct, dev)) = next_connected {
            self.leader_account_id = acct;
            self.leader_device_id = dev;
            self.leader_suspect_since_ms = None;
            self.bump_epoch();
            effects.push(PartyEffect::Broadcast(Mp1Message::PartyLeaderChanged {
                party_epoch: self.party_epoch,
                new_leader_account_id: acct,
                new_leader_device_id: dev,
                reason: PartyLeaderChangeReason::AutoMigrated,
            }));
            true
        } else {
            false
        }
    }

    fn maybe_arm_empty_timer(&mut self, now_ms: u64) {
        if self.connected_count() == 0 && self.empty_since_ms.is_none() {
            self.empty_since_ms = Some(now_ms);
            self.timers.schedule(
                TimerKind::EmptyPartyDisband,
                0,
                now_ms.saturating_add(EMPTY_DISBAND_MS),
            );
        }
    }

    fn disband_now(&mut self, reason: PartyDisbandReason, effects: &mut Vec<PartyEffect>) {
        if self.status == PartyStatus::Disbanded {
            return;
        }
        self.status = PartyStatus::Disbanded;
        self.bump_epoch();
        self.timers.clear();
        self.join_requests.clear();
        let departing: Vec<(AccountId, DeviceId)> = self
            .members
            .values()
            .map(|m| (m.account_id, m.device_id))
            .collect();
        self.members.clear();

        effects.push(PartyEffect::Broadcast(Mp1Message::PartyDisbanded {
            party_epoch: self.party_epoch,
            reason,
        }));
        for (acct, dev) in departing {
            effects.push(PartyEffect::CloseDeviceSocket {
                device_id: dev,
                code: 1000,
            });
            effects.push(PartyEffect::SyncAccountMembership {
                account_id: acct,
                device_id: dev,
                party_id: self.party_id,
                party_epoch: self.party_epoch,
                joined: false,
            });
        }
        effects.push(PartyEffect::MarkDirectoryDisbanded {
            party_id: self.party_id,
        });
    }

    fn require_leader(&self, actor: DeviceId) -> Result<(), PartyError> {
        if actor != self.leader_device_id {
            return Err(PartyError::NotLeader);
        }
        Ok(())
    }

    fn require_epoch(&self, expected: u64) -> Result<(), PartyError> {
        if expected != self.party_epoch {
            return Err(PartyError::EpochMismatch {
                expected,
                actual: self.party_epoch,
            });
        }
        Ok(())
    }

    fn bump_epoch(&mut self) {
        self.party_epoch = self.party_epoch.saturating_add(1).min(MAX_SAFE_ID);
    }
}

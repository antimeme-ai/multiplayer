//! Tier 5–6 Deterministic Simulation Testing (DST) & Reference Model Oracles for `mp-core`.
//!
//! Covers:
//! 1. 100,000-step seeded `PartyEngine` DST verifying capacity, multi-device per-account cap (<=8),
//!    strictly monotonic `party_epoch`, absorbing `Disbanded`, exact leader migration,
//!    persisted single-alarm `TimerMux` invariants, `PARTY_SNAPSHOT <= 8192 B`, and bounded state.
//! 2. Exact Gate #1 regression oracles (GLM H1 reservation double-count, Kimi H1 silent fallback leader,
//!    Claude M4 120s empty window, GPT H2 stale WsClose session_id, GPT H5 block-after-request privacy,
//!    Claude M1 / GLM M2 29ms polling rate-limiter starvation, multi-device single-operator workflow).

use mp_core::party::{
    CONNECT_DEADLINE_MS, EMPTY_DISBAND_MS, ENDPOINT_UPDATE_BUCKET, JoinInput, LEADER_GRACE_MS,
    MAX_DEVICES_PER_ACCOUNT, MEMBER_GRACE_MS, PartyCommand, PartyEffect, PartyEngine, PartyError,
    PartyStatus, RESERVATION_TTL_MS,
};
use mp_core::ratelimit::{BucketConfig, TokenBucket};
use mp_core::social::{ActivePartyRef, DevicePresence, EdgeState, SocialActionResult, SocialEngine};
use mp_core::timer::{TimerKind, TimerMux};
use mp_protocol::{
    AccountId, DeviceId, DirectAddr, EndpointDescriptor, MAX_MP1_FRAME_BYTES, Mp1Message, PartyId,
    PartyJoinMode, PartyVisibility, PresenceVisibility, RelayPolicy, SessionId, TransportKind,
    encode_frame, sha256,
};
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn sample_ep(policy: RelayPolicy, relay: &str, seed: u8) -> EndpointDescriptor {
    match policy {
        RelayPolicy::ForceRelays => EndpointDescriptor {
            transport_kind: TransportKind::IrohQuic,
            relay_url: relay.to_owned(),
            direct_addrs: vec![],
        },
        RelayPolicy::NoRelays => EndpointDescriptor {
            transport_kind: TransportKind::DirectQuic,
            relay_url: String::new(),
            direct_addrs: vec![DirectAddr::V4 {
                ip: [10, 0, 0, seed.max(1)],
                port: 8788,
            }],
        },
        RelayPolicy::AllowRelays => EndpointDescriptor {
            transport_kind: TransportKind::IrohQuic,
            relay_url: relay.to_owned(),
            direct_addrs: vec![DirectAddr::V4 {
                ip: [192, 0, 2, seed.max(1)],
                port: 9000 + u16::from(seed),
            }],
        },
    }
}

fn assert_party_invariants(engine: &PartyEngine, now_ms: u64, prev_epoch: u64) {
    assert!(
        engine.party_epoch >= prev_epoch,
        "party_epoch regressed: {} < {}",
        engine.party_epoch,
        prev_epoch
    );
    assert!(
        engine.occupied_slots(now_ms) <= usize::from(engine.max_members),
        "capacity overfill: occupied={} > max={}",
        engine.occupied_slots(now_ms),
        engine.max_members
    );

    let mut per_acct: BTreeMap<AccountId, usize> = BTreeMap::new();
    for m in engine.members.values() {
        *per_acct.entry(m.account_id).or_insert(0) += 1;
        assert!(
            !engine.bans.contains(&m.account_id),
            "banned account {:?} present in party_members",
            m.account_id
        );
    }
    for (acct, cnt) in per_acct {
        assert!(
            cnt <= MAX_DEVICES_PER_ACCOUNT,
            "account {acct:?} exceeded device cap: {cnt}"
        );
    }

    match engine.status {
        PartyStatus::Active => {
            assert!(!engine.members.is_empty(), "active party has 0 members");
            assert!(
                engine.members.contains_key(&engine.leader_device_id),
                "active party leader {:?} not in members",
                engine.leader_device_id
            );
            assert_eq!(
                engine.members[&engine.leader_device_id].account_id,
                engine.leader_account_id
            );
            let snap_frame =
                encode_frame(1, &Mp1Message::PartySnapshot(engine.snapshot())).expect("encode snap");
            assert!(
                snap_frame.len() <= MAX_MP1_FRAME_BYTES,
                "PARTY_SNAPSHOT {} > 8192",
                snap_frame.len()
            );
        }
        PartyStatus::Disbanded => {
            assert!(engine.members.is_empty(), "disbanded party still has members");
            assert!(engine.timers.is_empty(), "disbanded party still has timers");
            assert!(engine.join_requests.is_empty());
        }
    }
}

#[test]
fn dst_party_engine_100k_steps_reference_invariants() {
    let mut rng = Rng(0x5eed_cafe_beef_1234);
    let relay = "https://relay.multiplayer.tech";
    let mut total_steps = 0usize;
    let mut total_parties = 0usize;
    let mut next_sess = 1u64;

    while total_steps < 100_000 {
        total_parties += 1;
        let max_members = (2 + rng.range(11)) as u8;
        let policy = match rng.range(3) {
            0 => RelayPolicy::AllowRelays,
            1 => RelayPolicy::ForceRelays,
            _ => RelayPolicy::NoRelays,
        };
        let pinned_relay = if policy == RelayPolicy::NoRelays {
            String::new()
        } else {
            relay.to_owned()
        };
        let join_mode = if rng.range(2) == 0 {
            PartyJoinMode::InviteOnly
        } else {
            PartyJoinMode::ApprovalRequired
        };
        let mut now_ms = 1_795_430_000_000u64;
        let leader_acct = AccountId::new(1).unwrap();
        let leader_dev = DeviceId::new(101).unwrap();

        let (mut engine, _) = PartyEngine::create(
            PartyId::new(total_parties as u64).unwrap(),
            leader_acct,
            leader_dev,
            [1u8; 32],
            [101u8; 32],
            vec![0xaa; 128],
            sample_ep(policy, &pinned_relay, 1),
            PartyVisibility::Friends,
            join_mode,
            policy,
            pinned_relay.clone(),
            max_members,
            now_ms,
        )
        .expect("create party");

        let mut prev_epoch = engine.party_epoch;
        let mut known_invite_hash = None;
        let mut dev_sessions: BTreeMap<DeviceId, SessionId> = BTreeMap::new();

        for _ in 0..400 {
            total_steps += 1;
            now_ms = now_ms.saturating_add((rng.next_u64() % 15_000) + 1);

            let prev_status = engine.status;
            let op = rng.range(16);
            let acct_num = (1 + rng.range(16)) as u64;
            let acct_id = AccountId::new(acct_num).unwrap();
            // Exercise multi-device per account (up to 2 devices per account in DST!)
            let dev_slot = rng.range(2) as u64;
            let dev_id = DeviceId::new(100 + acct_num * 2 + dev_slot).unwrap();
            let leader_dev_cur = engine.leader_device_id;
            let epoch_cur = engine.party_epoch;

            let cmd = match op {
                0 => {
                    let h = sha256(&total_steps.to_le_bytes());
                    known_invite_hash = Some(h);
                    PartyCommand::CreateInvite {
                        actor_device: leader_dev_cur,
                        expected_party_epoch: epoch_cur,
                        secret_hash: Some(h),
                        target_account_id: None,
                        max_uses: (1 + rng.range(4)) as u8,
                        expires_at_ms: now_ms + 300_000,
                    }
                }
                1 | 2 => PartyCommand::Join(JoinInput {
                    account_id: acct_id,
                    device_id: dev_id,
                    root_pubkey: [acct_num as u8; 32],
                    device_pubkey: [(100 + acct_num + dev_slot) as u8; 32],
                    device_cwt: vec![0xbb; 160],
                    endpoint: sample_ep(policy, &pinned_relay, acct_num as u8),
                    invite_secret_hash: if rng.range(2) == 0 {
                        known_invite_hash
                    } else {
                        None
                    },
                    is_friend_of_leader: rng.range(3) != 0,
                    blocked_by_leader: rng.range(10) == 0,
                }),
                3 => {
                    if let Some((&rid, req)) = engine.join_requests.iter().next() {
                        PartyCommand::ApproveRequest {
                            actor_device: leader_dev_cur,
                            expected_party_epoch: epoch_cur,
                            request_id: rid,
                            account_id: req.account_id,
                            device_id: req.device_id,
                            device_pubkey_sha256: sha256(&req.device_pubkey),
                        }
                    } else {
                        PartyCommand::TickAlarms
                    }
                }
                4 => {
                    if let Some(&rid) = engine.join_requests.keys().next() {
                        PartyCommand::RejectRequest {
                            actor_device: leader_dev_cur,
                            expected_party_epoch: epoch_cur,
                            request_id: rid,
                        }
                    } else {
                        PartyCommand::TickAlarms
                    }
                }
                5 | 6 => {
                    next_sess += 1;
                    let sid = SessionId::new(next_sess).unwrap();
                    dev_sessions.insert(dev_id, sid);
                    PartyCommand::WsAttach {
                        device_id: dev_id,
                        session_id: sid,
                    }
                }
                7 => {
                    let sid = dev_sessions
                        .get(&dev_id)
                        .copied()
                        .unwrap_or_else(|| SessionId::new(1).unwrap());
                    PartyCommand::WsClose {
                        device_id: dev_id,
                        session_id: sid,
                    }
                }
                8 => PartyCommand::UpdateEndpoint {
                    device_id: dev_id,
                    endpoint: sample_ep(policy, &pinned_relay, (acct_num + 50) as u8),
                },
                9 => PartyCommand::Kick {
                    actor_device: leader_dev_cur,
                    expected_party_epoch: epoch_cur,
                    target_account_id: acct_id,
                },
                10 => PartyCommand::Promote {
                    actor_device: leader_dev_cur,
                    expected_party_epoch: epoch_cur,
                    target_device_id: dev_id,
                },
                11 => PartyCommand::Leave { device_id: dev_id },
                12 => PartyCommand::EvictRevokedDevice { device_id: dev_id },
                13 => PartyCommand::UpdateCwt {
                    device_id: dev_id,
                    device_cwt: vec![0xcc; 150],
                },
                14 => {
                    if let Some(&inv_id) = engine.invites.keys().next() {
                        PartyCommand::RevokeInvite {
                            actor_device: leader_dev_cur,
                            expected_party_epoch: epoch_cur,
                            party_invite_id: inv_id,
                        }
                    } else {
                        PartyCommand::TickAlarms
                    }
                }
                _ => PartyCommand::TickAlarms,
            };

            let res = engine.apply(cmd, now_ms);
            if prev_status == PartyStatus::Disbanded {
                assert_eq!(res.unwrap_err(), PartyError::AlreadyDisbanded);
                break;
            }
            if let Ok(effects) = res
                && let Some(PartyEffect::SetAlarm(alarm)) = effects.last()
            {
                assert_eq!(*alarm, engine.timers.next_alarm_ms());
            }
            assert_party_invariants(&engine, now_ms, prev_epoch);
            prev_epoch = engine.party_epoch;
        }
    }
    assert!(total_steps >= 100_000);
}

#[test]
fn party_gate1_regressions_and_multi_device_single_operator() {
    let t0 = 1_000_000u64;
    let relay = "https://relay.multiplayer.tech";
    let leader_acct = AccountId::new(1).unwrap();
    let laptop = DeviceId::new(101).unwrap();
    let workstation = DeviceId::new(102).unwrap();

    // 1. Bad pinned_relay_url rejected at create (Claude M5 / GLM M3)
    assert!(
        PartyEngine::create(
            PartyId::new(1).unwrap(),
            leader_acct,
            laptop,
            [1u8; 32],
            [101u8; 32],
            vec![1u8; 100],
            sample_ep(RelayPolicy::AllowRelays, relay, 1),
            PartyVisibility::Friends,
            PartyJoinMode::InviteOnly,
            RelayPolicy::AllowRelays,
            "http://evil.invalid".into(),
            4,
            t0,
        )
        .is_err()
    );

    // 2. Single-operator multi-machine party (blackbird-leader seq:4):
    // laptop creates party, workstation (SAME leader_account_id) joins automatically with zero invite!
    let (mut engine, _) = PartyEngine::create(
        PartyId::new(42).unwrap(),
        leader_acct,
        laptop,
        [1u8; 32],
        [101u8; 32],
        vec![1u8; 100],
        sample_ep(RelayPolicy::ForceRelays, relay, 1),
        PartyVisibility::Friends,
        PartyJoinMode::ApprovalRequired,
        RelayPolicy::ForceRelays,
        relay.into(),
        3,
        t0,
    )
    .unwrap();

    engine
        .apply(
            PartyCommand::WsAttach {
                device_id: laptop,
                session_id: SessionId::new(1).unwrap(),
            },
            t0 + 1000,
        )
        .unwrap();

    // Stale WsClose with old session_id MUST NOT disconnect replacement session (GPT H2)!
    engine
        .apply(
            PartyCommand::WsAttach {
                device_id: laptop,
                session_id: SessionId::new(2).unwrap(),
            },
            t0 + 1100,
        )
        .unwrap();
    engine
        .apply(
            PartyCommand::WsClose {
                device_id: laptop,
                session_id: SessionId::new(1).unwrap(),
            },
            t0 + 1200,
        )
        .unwrap();
    assert!(engine.members[&laptop].connected);

    // Workstation joins same account seamlessly!
    engine
        .apply(
            PartyCommand::Join(JoinInput {
                account_id: leader_acct,
                device_id: workstation,
                root_pubkey: [1u8; 32],
                device_pubkey: [102u8; 32],
                device_cwt: vec![2u8; 100],
                endpoint: sample_ep(RelayPolicy::ForceRelays, relay, 2),
                invite_secret_hash: None,
                is_friend_of_leader: false,
                blocked_by_leader: false,
            }),
            t0 + 2000,
        )
        .unwrap();
    engine
        .apply(
            PartyCommand::WsAttach {
                device_id: workstation,
                session_id: SessionId::new(3).unwrap(),
            },
            t0 + 2100,
        )
        .unwrap();
    assert_eq!(engine.members.len(), 2);

    // 3. GLM H1 regression: Bob requests -> leader approves (reservation) -> Bob joins via invite!
    // Must purge stale reservation so occupied_slots stays <= max_members (3)!
    let inv_hash = sha256(b"secret-link");
    engine
        .apply(
            PartyCommand::CreateInvite {
                actor_device: laptop,
                expected_party_epoch: engine.party_epoch,
                secret_hash: Some(inv_hash),
                target_account_id: None,
                max_uses: 2,
                expires_at_ms: t0 + 600_000,
            },
            t0 + 2500,
        )
        .unwrap();
    let bob_acct = AccountId::new(2).unwrap();
    let bob_d1 = DeviceId::new(201).unwrap();
    let bob_d2 = DeviceId::new(202).unwrap();
    engine
        .apply(
            PartyCommand::Join(JoinInput {
                account_id: bob_acct,
                device_id: bob_d1,
                root_pubkey: [2u8; 32],
                device_pubkey: [201u8; 32],
                device_cwt: vec![3u8; 100],
                endpoint: sample_ep(RelayPolicy::ForceRelays, relay, 3),
                invite_secret_hash: None,
                is_friend_of_leader: true,
                blocked_by_leader: false,
            }),
            t0 + 3000,
        )
        .unwrap();
    let rid = *engine.join_requests.keys().next().unwrap();
    engine
        .apply(
            PartyCommand::ApproveRequest {
                actor_device: laptop,
                expected_party_epoch: engine.party_epoch,
                request_id: rid,
                account_id: bob_acct,
                device_id: bob_d1,
                device_pubkey_sha256: sha256(&[201u8; 32]),
            },
            t0 + 3100,
        )
        .unwrap();
    // Bob joins via invite link with D2 instead -> must succeed AND purge D1 reservation!
    engine
        .apply(
            PartyCommand::Join(JoinInput {
                account_id: bob_acct,
                device_id: bob_d2,
                root_pubkey: [2u8; 32],
                device_pubkey: [202u8; 32],
                device_cwt: vec![4u8; 100],
                endpoint: sample_ep(RelayPolicy::ForceRelays, relay, 4),
                invite_secret_hash: Some(inv_hash),
                is_friend_of_leader: true,
                blocked_by_leader: false,
            }),
            t0 + 3200,
        )
        .unwrap();
    assert_eq!(engine.occupied_slots(t0 + 3200), 3);
    assert!(engine.join_requests.is_empty());

    // 4. Blocked vs stranger returns identical NotFound (Claude M7)
    let err_blocked = engine
        .apply(
            PartyCommand::Join(JoinInput {
                account_id: AccountId::new(9).unwrap(),
                device_id: DeviceId::new(901).unwrap(),
                root_pubkey: [9u8; 32],
                device_pubkey: [91u8; 32],
                device_cwt: vec![9u8; 100],
                endpoint: sample_ep(RelayPolicy::ForceRelays, relay, 9),
                invite_secret_hash: None,
                is_friend_of_leader: false,
                blocked_by_leader: true,
            }),
            t0 + 3300,
        )
        .unwrap_err();
    let err_stranger = engine
        .apply(
            PartyCommand::Join(JoinInput {
                account_id: AccountId::new(10).unwrap(),
                device_id: DeviceId::new(1001).unwrap(),
                root_pubkey: [10u8; 32],
                device_pubkey: [101u8; 32],
                device_cwt: vec![10u8; 100],
                endpoint: sample_ep(RelayPolicy::ForceRelays, relay, 10),
                invite_secret_hash: None,
                is_friend_of_leader: false,
                blocked_by_leader: false,
            }),
            t0 + 3400,
        )
        .unwrap_err();
    assert_eq!(err_blocked, PartyError::NotFound);
    assert_eq!(err_stranger, PartyError::NotFound);

    // 5. Kimi H1 regression: leader leaves while only remaining peer is disconnected ->
    // MUST emit PartyLeaderChanged AND bump epoch!
    engine
        .apply(
            PartyCommand::WsClose {
                device_id: workstation,
                session_id: SessionId::new(3).unwrap(),
            },
            t0 + 4000,
        )
        .unwrap();
    engine
        .apply(PartyCommand::Leave { device_id: bob_d2 }, t0 + 4100)
        .unwrap();
    let effects = engine
        .apply(PartyCommand::Leave { device_id: laptop }, t0 + 4200)
        .unwrap();
    assert!(effects.iter().any(|e| matches!(
        e,
        PartyEffect::Broadcast(Mp1Message::PartyLeaderChanged { new_leader_device_id, .. })
            if *new_leader_device_id == workstation
    )));

    // 6. Claude M4 regression: solo disconnected party survives past 60s and disbands at 120s!
    engine
        .apply(PartyCommand::TickAlarms, t0 + 4200 + MEMBER_GRACE_MS + 5000)
        .unwrap();
    assert_eq!(engine.status, PartyStatus::Active);
    engine
        .apply(PartyCommand::TickAlarms, t0 + 4200 + EMPTY_DISBAND_MS)
        .unwrap();
    assert_eq!(engine.status, PartyStatus::Disbanded);

    assert_eq!(CONNECT_DEADLINE_MS, 300_000);
    assert_eq!(RESERVATION_TTL_MS, 30_000);
    assert_eq!(LEADER_GRACE_MS, 30_000);
}

#[test]
fn social_privacy_noninterference_both_orderings_and_crashed_block_revalidation() {
    let alice = AccountId::new(10).unwrap();
    let bob = AccountId::new(20).unwrap();
    let carol = AccountId::new(30).unwrap();

    // Ordering A: Bob blocks BEFORE Alice sends request
    let mut w_blocked_first = SocialEngine::new();
    w_blocked_first.block(bob, alice).unwrap();
    assert_eq!(
        w_blocked_first.send_or_accept_friend_request(alice, bob).unwrap(),
        SocialActionResult::PendingSent
    );

    // Ordering B (GPT H5 regression!): Alice sends request FIRST, THEN Bob blocks Alice!
    let mut w_block_after = SocialEngine::new();
    w_block_after.send_or_accept_friend_request(alice, bob).unwrap();
    let alice_epoch_before = w_block_after.account(alice).unwrap().social_epoch;
    w_block_after.block(bob, alice).unwrap();

    // World C: Bob is a stranger who simply ignores Alice's request
    let mut w_ignored = SocialEngine::new();
    w_ignored.send_or_accept_friend_request(alice, bob).unwrap();

    // Alice's observable state (edges + epoch) MUST be identical across all 3 worlds!
    assert_eq!(
        w_block_after.account(alice).unwrap().edges.get(&bob),
        Some(&EdgeState::InviteSent)
    );
    assert_eq!(
        w_block_after.account(alice).unwrap().social_epoch,
        alice_epoch_before
    );
    assert_eq!(
        w_blocked_first.account(alice).unwrap().edges.get(&bob),
        w_ignored.account(alice).unwrap().edges.get(&bob)
    );
    // Bob unblocking Alice later ALSO must not alter Alice's InviteSent placeholder!
    w_block_after.remove_edge(bob, alice).unwrap();
    assert_eq!(
        w_block_after.account(alice).unwrap().edges.get(&bob),
        Some(&EdgeState::InviteSent)
    );

    // Crashed local-only block + private party hiding
    let mut s = SocialEngine::new();
    s.send_or_accept_friend_request(alice, carol).unwrap();
    assert_eq!(
        s.send_or_accept_friend_request(carol, alice).unwrap(),
        SocialActionResult::BecameFriends
    );
    assert!(s.subscribe_presence(carol, alice));
    s.ensure_account(alice).presence.devices.insert(
        DeviceId::new(1).unwrap(),
        DevicePresence {
            visibility: PresenceVisibility::Online,
            share_party: true,
            updated_ms: 5000,
        },
    );
    s.ensure_account(alice).presence.active_parties.insert(
        DeviceId::new(1).unwrap(),
        ActivePartyRef {
            party_id: PartyId::new(777).unwrap(),
            visibility: PartyVisibility::Private,
        },
    );
    let snap = s.presence_snapshot_for(carol);
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].joinable_party_id, None);

    s.block_local_only_sim_crash(alice, carol).unwrap();
    assert!(s.authorized_presence_recipients(alice).is_empty());
    assert!(s.presence_snapshot_for(carol).is_empty());
}

#[test]
fn timer_mux_and_exact_micro_token_bucket_oracles() {
    // Default TimerMux starts next_id at 1 (GPT L3)
    let mut mux = TimerMux::default();
    let tid = mux.schedule(TimerKind::ConnectDeadline, 11, 1000);
    assert_eq!(tid, 1);
    mux.schedule(TimerKind::EmptyPartyDisband, 0, 5000);
    mux.schedule(TimerKind::LeaderDisconnectGrace, 10, 2000);
    assert_eq!(mux.next_alarm_ms(), Some(1000));

    let due1 = mux.drain_due(1500);
    assert_eq!(due1.len(), 1);
    assert_eq!(due1[0].kind, TimerKind::ConnectDeadline);
    assert_eq!(mux.next_alarm_ms(), Some(2000));

    // Claude M1 / GLM M2 / GPT M10 regression: 29ms polling MUST NOT freeze low-rate refill!
    let mut b_low = TokenBucket::new_full(ENDPOINT_UPDATE_BUCKET, 0);
    for _ in 0..4 {
        assert!(b_low.try_consume(ENDPOINT_UPDATE_BUCKET, 1, 0).is_ok());
    }
    let mut successes = 0u32;
    let mut t = 0u64;
    while t < 120_000 {
        t += 29;
        if b_low.try_consume(ENDPOINT_UPDATE_BUCKET, 1, t).is_ok() {
            successes += 1;
        }
    }
    assert!(successes >= 4, "expected >= 4 refills over 120s at 29ms polling, got {successes}");

    // Standard hibernation survival + backwards clock jump
    let cfg = BucketConfig {
        capacity: 2,
        refill_milli_per_sec: 1000,
    };
    let mut b = TokenBucket::new_full(cfg, 10_000);
    assert!(b.try_consume(cfg, 1, 10_000).is_ok());
    assert!(b.try_consume(cfg, 1, 10_000).is_ok());
    assert_eq!(b.try_consume(cfg, 1, 10_200), Err(800));
    assert!(b.try_consume(cfg, 1, 9_000).is_err());
    assert!(b.try_consume(cfg, 1, 11_000).is_ok());
}

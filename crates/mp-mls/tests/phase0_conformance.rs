//! Phase 0 Executable RFC 9420 & Negative-Security-Vector Conformance Harness (`mp-mls`, Spec v3.1).
//!
//! Covers:
//! - RFC 9420 ciphersuite `0x0001` primitives, transcript hashes (`ds == client` across epochs 0..=5),
//!   wire codecs, and message protection
//! - Exact Spec v3.1 canonical binary sizes (`108/236/276 B`, `219 B` RootRotationStmtV1,
//!   `114 B` InviteFragmentV2, `93 B` InviteRecordV1, `177 B` WelcomeAuthV1, `40 B` AAD),
//!   MLS vector `2^30 - 1` bound, `policy_bits` validation, and secret-redacting `Debug`
//! - Full 4-party E2EE lifecycle + stateless `PublicGroup` DS snapshot reload across Commit 1 & Commit 2
//! - Exact wire bucket sizes (`512`, `2048`, `8192`, `24000` B) for max unpadded bodies (`292`, `1828`, `7972`, `23776` B)
//! - Post-removal forward secrecy + offline catch-up across DS External Remove + expired device bindings
//! - ALL 21 negative security & JSMNTL hardening conformance vectors.

use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use openmls::prelude::{
    CredentialWithKey, ExtensionType, ExternalCommitBuilder, ExternalProposal, GroupId,
    JoinProposal, KeyPackage, Lifetime, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    Proposal, ProtocolVersion, ReInitProposal, Sender, SenderExtensionIndex,
    SenderRatchetConfiguration, StagedWelcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{HashType, SignatureScheme},
    OpenMlsProvider,
};
use tls_codec::{DeserializeBytes, Serialize as TlsSerialize};

use mp_mls::{
    app_payload_len_for_wire_bucket, compute_interim_transcript_hash, compute_join_proof,
    compute_room_trust_tier, compute_safety_number_v2, extract_commit_confirmation_tag,
    format_epoch_authenticator, generate_single_use_key_package, hash_epoch_authenticator_for_ack,
    is_canonical_ed25519_scalar, leaf_capabilities, leaf_device_list_extensions, mp_join_config,
    unbounded_mls_lifetime, validate_ed25519_pubkey_strict, validate_key_package_admission,
    validate_leaf_identity_continuity, validate_proposal_deterministic, verify_ed25519_strict,
    AccountDeviceListV1, AccountRootPinStore, AckStatus, ActiveDeviceEntryV1, ClientClass,
    CommitAckV1, CustodyMode, DeviceIdentity, DeviceListTracker, InviteFragmentV2, InviteRecordV1,
    MpAppAadV1, MpAppPayloadV1, MpCryptoProvider, MpGroupId, MpMlsClient, MpMlsDeviceBindingBodyV1,
    MpMlsDeviceBindingV1, MpMlsError, MpMlsLeafCredV1, MpMlsPublicDs, MpRoomPolicyExtV1,
    MpStrictCrypto, MsgClass, QuorumOutcome, RoomTrustTier, RootRotationStmtV1, WelcomeAuthV1,
    ACTIVE_DEVICE_ENTRY_LEN, BUCKET_APP_LENS, DEVICE_BINDING_BODY_LEN, DEVICE_BINDING_LEN,
    INVITE_FRAGMENT_V2_LEN, INVITE_RECORD_V1_LEN, LEAF_CRED_LEN, MAX_APP_BODY_BYTES,
    MAX_MLS_VECTOR_LEN, MAX_SAFE_ID, MP_APP_AAD_LEN, MP_CIPHERSUITE, MP_LEAF_DEVICE_LIST_EXT_TYPE,
    MP_MAX_FORWARD_DISTANCE, MP_MAX_FRAMES_PER_EPOCH, MP_PAST_EPOCH_RETENTION_SECS,
    MP_PCS_UPDATE_FRAME_THRESHOLD, MP_ROOM_POLICY_EXT_TYPE, ROOT_ROTATION_BODY_LEN,
    ROOT_ROTATION_LEN, WELCOME_AUTH_V1_LEN, WIRE_BUCKETS,
};

// ---------------------------------------------------------------------------
// Deterministic test fixture helpers
// ---------------------------------------------------------------------------

struct TestAccount {
    account_id: u64,
    root_sk: SigningKey,
    root_gen: u32,
    custody_mode: CustodyMode,
    list_version: u64,
}

impl TestAccount {
    fn new(account_id: u64, seed: u8, custody_mode: CustodyMode) -> Self {
        Self {
            account_id,
            root_sk: SigningKey::from_bytes(&[seed; 32]),
            root_gen: 1,
            custody_mode,
            list_version: 1,
        }
    }

    fn root_pk(&self) -> [u8; 32] {
        self.root_sk.verifying_key().to_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_device(
        &self,
        device_id: u64,
        dev_seed: u8,
        device_gen: u32,
        client_class: ClientClass,
        agent_capable: bool,
        iat_s: u64,
        exp_s: u64,
    ) -> (DeviceIdentity, AccountDeviceListV1) {
        let device_sk = SigningKey::from_bytes(&[dev_seed; 32]);
        let dev_pk = device_sk.verifying_key().to_bytes();

        let body = MpMlsDeviceBindingBodyV1 {
            version: 1,
            account_id: self.account_id,
            root_gen: self.root_gen,
            device_id,
            device_gen,
            client_class,
            agent_capable,
            custody_mode: self.custody_mode,
            iat_s,
            exp_s,
            root_pubkey: self.root_pk(),
            mls_sig_pubkey: dev_pk,
        };
        let binding =
            MpMlsDeviceBindingV1::sign(body, &self.root_sk, &device_sk).expect("sign binding");
        let list = AccountDeviceListV1::sign(
            self.account_id,
            self.root_gen,
            self.list_version,
            iat_s,
            iat_s + 20 * 86_400,
            vec![ActiveDeviceEntryV1 {
                device_id,
                device_gen,
                mls_sig_pubkey: dev_pk,
            }],
            &self.root_sk,
        )
        .expect("sign device list");
        let list_hash = list.list_hash().expect("list hash");
        let cred = MpMlsLeafCredV1::new(binding, list.list_version, list_hash).expect("leaf cred");
        let identity = DeviceIdentity::new(cred, list.clone(), device_sk).expect("device identity");
        (identity, list)
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_device_with_list(
        &self,
        device_id: u64,
        dev_seed: u8,
        device_gen: u32,
        client_class: ClientClass,
        agent_capable: bool,
        iat_s: u64,
        exp_s: u64,
        list: AccountDeviceListV1,
    ) -> DeviceIdentity {
        let device_sk = SigningKey::from_bytes(&[dev_seed; 32]);
        let dev_pk = device_sk.verifying_key().to_bytes();
        let body = MpMlsDeviceBindingBodyV1 {
            version: 1,
            account_id: self.account_id,
            root_gen: self.root_gen,
            device_id,
            device_gen,
            client_class,
            agent_capable,
            custody_mode: self.custody_mode,
            iat_s,
            exp_s,
            root_pubkey: self.root_pk(),
            mls_sig_pubkey: dev_pk,
        };
        let binding =
            MpMlsDeviceBindingV1::sign(body, &self.root_sk, &device_sk).expect("sign binding");
        let list_hash = list.list_hash().expect("list hash");
        let cred = MpMlsLeafCredV1::new(binding, list.list_version, list_hash).expect("leaf cred");
        DeviceIdentity::new(cred, list, device_sk).expect("device identity")
    }
}

fn default_policy(party_id: u64, hosts: Vec<u64>) -> MpRoomPolicyExtV1 {
    MpRoomPolicyExtV1 {
        version: 1,
        party_id,
        e2ee_mode: 1,
        require_self_custody: true,
        allow_browser_devices: false,
        org_id: 0,
        host_account_ids: hosts,
        banned_account_ids: vec![],
        invite_epoch: 0,
    }
}

fn ds_keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    (sk.to_bytes(), sk.verifying_key().to_bytes())
}

// ===========================================================================
// PART A: RFC 9420 0x0001 Primitives & Canonical Spec v3.1 Binary Codec Oracles
// ===========================================================================

#[test]
fn rfc9420_ciphersuite_0001_primitives_and_transcript_hashes() {
    let crypto = MpStrictCrypto::default();

    assert!(crypto.supports(MP_CIPHERSUITE).is_ok());
    assert_eq!(crypto.supported_ciphersuites(), vec![MP_CIPHERSUITE]);
    assert!(crypto
        .supports(openmls::prelude::Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
        .is_err());

    let confirmation_tag = [0xABu8; 32];
    let ith = compute_interim_transcript_hash(b"", &confirmation_tag);
    let mut expected_input = Vec::new();
    expected_input.push(32u8);
    expected_input.extend_from_slice(&confirmation_tag);
    let expected_hash = crypto.hash(HashType::Sha2_256, &expected_input).expect("sha256");
    assert_eq!(ith.as_slice(), expected_hash.as_slice());

    let salt = [0x11u8; 32];
    let ikm = [0x22u8; 32];
    let prk = crypto
        .hkdf_extract(HashType::Sha2_256, &salt, &ikm)
        .expect("hkdf_extract");
    assert_eq!(prk.as_slice().len(), 32);

    let mut kdf_label = Vec::new();
    kdf_label.extend_from_slice(&32u16.to_be_bytes());
    let full_label = b"MLS 1.0 test";
    kdf_label.push(full_label.len() as u8);
    kdf_label.extend_from_slice(full_label);
    let ctx = b"ctx";
    kdf_label.push(ctx.len() as u8);
    kdf_label.extend_from_slice(ctx);

    let okm_openmls = crypto
        .hkdf_expand(HashType::Sha2_256, prk.as_slice(), &kdf_label, 32)
        .expect("hkdf_expand");
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &ikm);
    let mut okm_oracle = [0u8; 32];
    hk.expand(&kdf_label, &mut okm_oracle).expect("oracle expand");
    assert_eq!(okm_openmls.as_slice(), &okm_oracle);
}

#[test]
fn canonical_binary_codec_exact_sizes_and_safe_id_bounds() {
    // Exact Spec v3.1 fixed struct sizes:
    assert_eq!(DEVICE_BINDING_BODY_LEN, 108);
    assert_eq!(DEVICE_BINDING_LEN, 236);
    assert_eq!(ACTIVE_DEVICE_ENTRY_LEN, 44);
    assert_eq!(LEAF_CRED_LEN, 276);
    assert_eq!(ROOT_ROTATION_BODY_LEN, 91);
    assert_eq!(ROOT_ROTATION_LEN, 219);
    assert_eq!(INVITE_FRAGMENT_V2_LEN, 114);
    assert_eq!(INVITE_RECORD_V1_LEN, 93);
    assert_eq!(WELCOME_AUTH_V1_LEN, 177);
    assert_eq!(MP_APP_AAD_LEN, 40);

    // Exact bucket capacities + MLS vector 2^30 - 1 upper bound (Astra #2):
    assert_eq!(WIRE_BUCKETS, [512, 2048, 8192, 24_000]);
    assert_eq!(BUCKET_APP_LENS, [318, 1854, 7998, 23_802]);
    assert_eq!(BUCKET_APP_LENS[0] - 26, 292);
    assert_eq!(BUCKET_APP_LENS[1] - 26, 1828);
    assert_eq!(BUCKET_APP_LENS[2] - 26, 7972);
    assert_eq!(MAX_APP_BODY_BYTES, 23_776);
    assert!(app_payload_len_for_wire_bucket(MAX_MLS_VECTOR_LEN + 200).is_none());

    let max_ok = MpAppPayloadV1 {
        msg_class: MsgClass::DurableChat,
        inner_msg_id: [0x55; 16],
        body: vec![0x42; 23_776],
    };
    let (padded, wire_len) = max_ok.encode_padded().expect("23776 B must fit");
    assert_eq!(wire_len, 24_000);
    assert_eq!(padded.len(), 23_802);
    assert_eq!(MpAppPayloadV1::decode_padded(&padded).expect("decode"), max_ok);

    let overflow = MpAppPayloadV1 {
        msg_class: MsgClass::DurableChat,
        inner_msg_id: [0x55; 16],
        body: vec![0x42; 23_777],
    };
    assert!(matches!(
        overflow.encode_padded(),
        Err(MpMlsError::PayloadExceedsMaxBucket)
    ));

    // Safe ID & safe counter range checks (including iat_s / exp_s > MAX_SAFE_ID!).
    let acct = TestAccount::new(101, 0x11, CustodyMode::SelfCustody);
    let dev_sk = SigningKey::from_bytes(&[0x22; 32]);
    let mut bad_body = MpMlsDeviceBindingBodyV1 {
        version: 1,
        account_id: 101,
        root_gen: 1,
        device_id: 0,
        device_gen: 1,
        client_class: ClientClass::Blackbird,
        agent_capable: false,
        custody_mode: CustodyMode::SelfCustody,
        iat_s: 1_700_000_000,
        exp_s: 1_700_086_400,
        root_pubkey: acct.root_pk(),
        mls_sig_pubkey: dev_sk.verifying_key().to_bytes(),
    };
    assert!(matches!(
        bad_body.validate_fields(),
        Err(MpMlsError::InvalidSafeId(0))
    ));
    bad_body.device_id = MAX_SAFE_ID + 1;
    assert!(matches!(
        bad_body.validate_fields(),
        Err(MpMlsError::InvalidSafeId(_))
    ));
    bad_body.device_id = 1001;
    bad_body.exp_s = MAX_SAFE_ID + 1;
    assert!(matches!(
        bad_body.validate_fields(),
        Err(MpMlsError::InvalidSafeCounter(_))
    ));

    // Safety number v2 changes when custody_mode changes (39 chars).
    let sn_cloud = compute_safety_number_v2(101, &acct.root_pk(), CustodyMode::CloudManaged);
    let sn_self = compute_safety_number_v2(101, &acct.root_pk(), CustodyMode::SelfCustody);
    assert_eq!(sn_cloud.len(), 39);
    assert_eq!(sn_self.len(), 39);
    assert_ne!(sn_cloud, sn_self);

    let auth_code = format_epoch_authenticator(&[0x99u8; 32]).expect("auth code");
    assert_eq!(auth_code.len(), 29);
    assert_eq!(auth_code.split('-').count(), 6);

    // InviteFragmentV2 (114 B) binary & base64url round-trip + unknown policy_bits rejection + Debug redaction!
    let gid = MpGroupId::new(42, [1, 2, 3, 4, 5, 6, 7, 8]).expect("gid");
    let frag = InviteFragmentV2 {
        group_id: gid.encode(),
        invite_id: 777,
        invite_epoch: 3,
        expires_at_s: 1_800_000_000,
        policy_bits: 0x03,
        inviter_root_pk: acct.root_pk(),
        invite_seed: [0xAB; 32],
    };
    let raw = frag.encode().expect("encode frag");
    assert_eq!(raw.len(), 114);
    let b64 = frag.encode_b64url().expect("b64");
    assert_eq!(InviteFragmentV2::decode_b64url(&b64).expect("decode b64"), frag);

    // Unknown policy_bits (0x04) rejected on BOTH encode and decode (Fable M7).
    let mut bad_frag = frag.clone();
    bad_frag.policy_bits = 0x04;
    assert!(matches!(
        bad_frag.encode(),
        Err(MpMlsError::InvalidPolicyBits(0x04))
    ));
    let mut bad_raw = raw;
    bad_raw[49] = 0x80;
    assert!(matches!(
        InviteFragmentV2::decode(&bad_raw),
        Err(MpMlsError::InvalidPolicyBits(0x80))
    ));

    // Secret-redacting Debug check (Fable M8).
    let frag_dbg = format!("{frag:?}");
    assert!(frag_dbg.contains("[REDACTED]"));
    assert!(!frag_dbg.contains("171, 171, 171"));
    let sec = frag.derive_secrets().expect("secrets");
    let sec_dbg = format!("{sec:?}");
    assert!(sec_dbg.contains("[REDACTED]"));
    let rec = InviteRecordV1 {
        invite_id: 777,
        invite_epoch: 3,
        max_uses: 5,
        expires_at_s: 1_800_000_000,
        inviter_root_pk: acct.root_pk(),
        member_join_mac_key: sec.member_join_mac_key,
    };
    let rec_raw = rec.encode().expect("encode rec");
    assert_eq!(rec_raw.len(), 93);
    assert_eq!(InviteRecordV1::decode(&rec_raw).expect("decode rec"), rec);
    assert!(format!("{rec:?}").contains("[REDACTED]"));

    // WelcomeAuthV1 exact 177-byte binary codec round-trip.
    let wa = WelcomeAuthV1::new(
        &sec.member_join_mac_key,
        gid.encode(),
        5,
        777,
        3,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
    )
    .expect("wa");
    let wa_raw = wa.encode().expect("encode wa");
    assert_eq!(wa_raw.len(), 177);
    let wa_dec = WelcomeAuthV1::decode(&wa_raw).expect("decode wa");
    assert_eq!(wa_dec, wa);
    wa_dec.verify(&sec.member_join_mac_key).expect("verify wa");
}

// ===========================================================================
// PART B: Full 4-Party E2EE Lifecycle + Stateless DS Snapshot Reload + FS + Offline Catch-Up
// ===========================================================================

#[test]
fn e2e_four_party_lifecycle_public_ds_snapshot_reload_and_offline_catchup() {
    let party_id = 42u64;
    let nonce = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0xD5);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let charlie_acct = TestAccount::new(303, 0xC1, CustodyMode::SelfCustody);
    let dave_acct = TestAccount::new(404, 0xD1, CustodyMode::SelfCustody);

    let (alice_id, _) = alice_acct.mint_device(
        1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 60, now_s + 7 * 86_400,
    );
    let (bob_id, _) = bob_acct.mint_device(
        2001, 0xB2, 1, ClientClass::Outpost, true, now_s - 60, now_s + 7 * 86_400,
    );
    let (charlie_id, _) = charlie_acct.mint_device(
        3001, 0xC2, 1, ClientClass::Blackbird, false, now_s - 60, now_s + 7 * 86_400,
    );
    // Dave has a short 1-hour binding so it expires BEFORE his offline catch-up!
    let (dave_id, _) = dave_acct.mint_device(
        4001, 0xD2, 1, ClientClass::Blackbird, false, now_s - 60, now_s + 3600,
    );

    let policy = default_policy(party_id, vec![alice_acct.account_id]);
    let (mut alice, epoch0_gi) =
        MpMlsClient::create_room(party_id, nonce, &ds_pub, policy.clone(), alice_id)
            .expect("create room");
    assert_eq!(alice.epoch(), 0);
    let group_id = alice.group_id();

    // Bootstrap stateless DS PublicGroup at epoch 0 (NO ds_privkey stored!),
    // THEN serialize and reload from binary snapshot BEFORE Commit 1.
    let ds_boot = MpMlsPublicDs::bootstrap_epoch0(party_id, group_id, ds_pub, &epoch0_gi)
        .expect("DS epoch-0 bootstrap");
    assert_eq!(ds_boot.epoch(), 0);
    assert!(ds_boot.confirmed_transcript_hash().is_empty());
    assert_eq!(
        ds_boot.confirmed_transcript_hash(),
        alice.confirmed_transcript_hash()
    );

    let ds_snap_0 = ds_boot.export_snapshot().expect("export epoch-0 snapshot");
    // Verify ds_privkey is NEVER present inside DS public snapshot!
    assert!(!ds_snap_0.windows(32).any(|w| w == ds_priv));
    let mut ds = MpMlsPublicDs::import_snapshot(&ds_snap_0).expect("import epoch-0 snapshot");
    assert_eq!(ds.epoch(), 0);
    assert_eq!(ds.interim_transcript_hash(), ds_boot.interim_transcript_hash());

    let invite_frag = InviteFragmentV2 {
        group_id,
        invite_id: 9001,
        invite_epoch: 0,
        expires_at_s: now_s + 86_400,
        policy_bits: policy.policy_bits(),
        inviter_root_pk: alice_acct.root_pk(),
        invite_seed: [0x77; 32],
    };
    let invite_secrets = invite_frag.derive_secrets().expect("derive secrets");
    alice.register_active_invite(InviteRecordV1 {
        invite_id: invite_frag.invite_id,
        invite_epoch: invite_frag.invite_epoch,
        max_uses: 5,
        expires_at_s: invite_frag.expires_at_s,
        inviter_root_pk: invite_frag.inviter_root_pk,
        member_join_mac_key: invite_secrets.member_join_mac_key,
    });

    // --- COMMIT 1 (Epoch 0 -> 1): Add Bob ---
    let mut bob_provider = MpCryptoProvider::new();
    let (bob_kp, bob_kp_ref) =
        generate_single_use_key_package(&bob_id, &bob_provider).expect("bob kp");
    let bob_proof = compute_join_proof(
        &invite_secrets.member_join_mac_key,
        &group_id,
        invite_frag.invite_id,
        invite_frag.invite_epoch,
        invite_frag.expires_at_s,
        bob_acct.account_id,
        bob_id.device_id(),
        &bob_kp_ref,
    )
    .expect("bob join proof");

    let add_bob = alice
        .commit_add_member_with_invite(&bob_kp, invite_frag.invite_id, &bob_proof, now_s, false)
        .expect("alice commit add bob");
    let outcome1 = ds
        .stage_tentative_commit(&add_bob.commit_bytes, alice.identity().device_id(), &[], now_s, 5)
        .expect("ds commit 1");
    assert!(matches!(outcome1, QuorumOutcome::Finalized { new_epoch: 1, .. }));

    // Reload DS snapshot AGAIN between Commit 1 and Commit 2.
    let ds_snap_1 = ds.export_snapshot().expect("export epoch-1 snapshot");
    ds = MpMlsPublicDs::import_snapshot(&ds_snap_1).expect("import epoch-1 snapshot");
    assert_eq!(ds.epoch(), 1);

    alice
        .apply_finalized_commit(&add_bob.commit_bytes, now_s)
        .expect("alice merge 1");
    let mut bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes,
        &add_bob.welcome_auth,
        &invite_secrets.member_join_mac_key,
        &bob_kp_ref,
        group_id,
        party_id,
        &ds_pub,
        invite_frag.policy_bits,
        invite_frag.invite_epoch,
        &invite_frag.inviter_root_pk,
        bob_id,
        &mut bob_provider,
    )
    .expect("bob join welcome");
    assert_eq!(alice.epoch(), 1);
    assert_eq!(bob.epoch(), 1);
    assert_eq!(alice.epoch_authenticator(), bob.epoch_authenticator());
    assert_eq!(ds.confirmed_transcript_hash(), alice.confirmed_transcript_hash());
    assert_eq!(ds.confirmed_transcript_hash(), bob.confirmed_transcript_hash());

    // Trust tier check: Bob is agent_capable=true, unverified OOB -> Tier 2 + has_agent=true.
    assert_eq!(
        alice.room_trust_tier().expect("tier"),
        (RoomTrustTier::Tier2SelfCustodyNativeUnverified, true)
    );
    alice
        .pins_mut()
        .mark_verified_oob(bob_acct.account_id)
        .expect("oob verify bob");
    assert_eq!(
        alice.room_trust_tier().expect("tier"),
        (RoomTrustTier::Tier3SelfCustodyNativeAllVerified, true)
    );

    // --- COMMIT 2 (Epoch 1 -> 2): Add Charlie (verified through reloaded DS!) ---
    let mut charlie_provider = MpCryptoProvider::new();
    let (charlie_kp, charlie_kp_ref) =
        generate_single_use_key_package(&charlie_id, &charlie_provider).expect("charlie kp");
    let charlie_proof = compute_join_proof(
        &invite_secrets.member_join_mac_key,
        &group_id,
        invite_frag.invite_id,
        invite_frag.invite_epoch,
        invite_frag.expires_at_s,
        charlie_acct.account_id,
        charlie_id.device_id(),
        &charlie_kp_ref,
    )
    .expect("charlie join proof");

    let add_charlie = alice
        .commit_add_member_with_invite(&charlie_kp, invite_frag.invite_id, &charlie_proof, now_s, false)
        .expect("alice commit add charlie");
    let pending2 = ds
        .stage_tentative_commit(
            &add_charlie.commit_bytes,
            alice.identity().device_id(),
            &[bob_acct.account_id],
            now_s,
            5,
        )
        .expect("ds tentative commit 2");
    assert!(matches!(
        pending2,
        QuorumOutcome::Pending {
            acked_accounts: 0,
            eligible_online_accounts: 1
        }
    ));

    let bob_ack2 = bob
        .validate_tentative_commit_and_sign_ack(&add_charlie.commit_bytes)
        .expect("bob ack 2");
    assert_eq!(bob_ack2.status, AckStatus::Ok);
    let outcome2 = ds
        .record_commit_ack(&bob_ack2, now_s)
        .expect("ds finalize 2");
    assert!(matches!(outcome2, QuorumOutcome::Finalized { new_epoch: 2, .. }));

    alice.apply_finalized_commit(&add_charlie.commit_bytes, now_s).expect("alice merge 2");
    bob.apply_finalized_commit(&add_charlie.commit_bytes, now_s).expect("bob merge 2");
    let mut charlie = MpMlsClient::join_from_welcome(
        &add_charlie.welcome_bytes,
        &add_charlie.welcome_auth,
        &invite_secrets.member_join_mac_key,
        &charlie_kp_ref,
        group_id,
        party_id,
        &ds_pub,
        invite_frag.policy_bits,
        invite_frag.invite_epoch,
        &invite_frag.inviter_root_pk,
        charlie_id,
        &mut charlie_provider,
    )
    .expect("charlie join welcome");
    assert_eq!(alice.epoch_authenticator(), charlie.epoch_authenticator());
    assert_eq!(ds.confirmed_transcript_hash(), alice.confirmed_transcript_hash());

    // --- COMMIT 3 (Epoch 2 -> 3): Add Dave (online electorate = Bob + Charlie) ---
    let mut dave_provider = MpCryptoProvider::new();
    let (dave_kp, dave_kp_ref) =
        generate_single_use_key_package(&dave_id, &dave_provider).expect("dave kp");
    let dave_proof = compute_join_proof(
        &invite_secrets.member_join_mac_key,
        &group_id,
        invite_frag.invite_id,
        invite_frag.invite_epoch,
        invite_frag.expires_at_s,
        dave_acct.account_id,
        dave_id.device_id(),
        &dave_kp_ref,
    )
    .expect("dave join proof");

    let add_dave = alice
        .commit_add_member_with_invite(&dave_kp, invite_frag.invite_id, &dave_proof, now_s, false)
        .expect("alice commit add dave");
    ds.stage_tentative_commit(
        &add_dave.commit_bytes,
        alice.identity().device_id(),
        &[bob_acct.account_id, charlie_acct.account_id],
        now_s,
        5,
    )
    .expect("ds tentative 3");

    let bob_ack3 = bob
        .validate_tentative_commit_and_sign_ack(&add_dave.commit_bytes)
        .expect("bob ack 3");
    let charlie_ack3 = charlie
        .validate_tentative_commit_and_sign_ack(&add_dave.commit_bytes)
        .expect("charlie ack 3");
    assert!(matches!(
        ds.record_commit_ack(&bob_ack3, now_s).expect("bob ack"),
        QuorumOutcome::Pending {
            acked_accounts: 1,
            eligible_online_accounts: 2
        }
    ));
    assert!(matches!(
        ds.record_commit_ack(&charlie_ack3, now_s).expect("charlie ack"),
        QuorumOutcome::Finalized { new_epoch: 3, .. }
    ));

    alice.apply_finalized_commit(&add_dave.commit_bytes, now_s).expect("alice merge 3");
    bob.apply_finalized_commit(&add_dave.commit_bytes, now_s).expect("bob merge 3");
    charlie.apply_finalized_commit(&add_dave.commit_bytes, now_s).expect("charlie merge 3");
    let mut dave = MpMlsClient::join_from_welcome(
        &add_dave.welcome_bytes,
        &add_dave.welcome_auth,
        &invite_secrets.member_join_mac_key,
        &dave_kp_ref,
        group_id,
        party_id,
        &ds_pub,
        invite_frag.policy_bits,
        invite_frag.invite_epoch,
        &invite_frag.inviter_root_pk,
        dave_id,
        &mut dave_provider,
    )
    .expect("dave join welcome");
    assert_eq!(alice.epoch_authenticator(), dave.epoch_authenticator());
    assert_eq!(ds.confirmed_transcript_hash(), alice.confirmed_transcript_hash());

    // --- BIDIRECTIONAL EXACT-BUCKET PRIVATE MESSAGES (512, 2048, 8192, 24000 B) ---
    let bucket_test_cases: &[(usize, usize, MsgClass)] = &[
        (0, 512, MsgClass::EphemeralStatus),
        (292, 512, MsgClass::DurableChat),
        (293, 2048, MsgClass::DurableChat),
        (1828, 2048, MsgClass::DurableAgentCard),
        (1829, 8192, MsgClass::DurableChat),
        (7972, 8192, MsgClass::DurableChat),
        (7973, 24_000, MsgClass::DurableChat),
        (23_776, 24_000, MsgClass::DurableChat),
    ];
    for (idx, &(body_len, expected_wire, msg_class)) in bucket_test_cases.iter().enumerate() {
        let mut msg_id = [0u8; 16];
        msg_id[0] = idx as u8;
        let body = vec![(idx as u8).wrapping_add(0x30); body_len];
        let outbox = alice
            .encrypt_app_message(msg_id, msg_class, &body, now_s)
            .expect("alice encrypt");
        assert_eq!(outbox.wire_bytes.len(), expected_wire);
        let dec_bob = bob.decrypt_app_message(&outbox.wire_bytes).expect("bob decrypt");
        assert_eq!(dec_bob.body, body);
        assert_eq!(dec_bob.auth_account_id, alice_acct.account_id);
        assert_eq!(dec_bob.auth_device_id, alice.identity().device_id());
        assert_eq!(dec_bob.msg_class, msg_class);
        assert_eq!(dec_bob.inner_msg_id, msg_id);
        assert!(!dec_bob.is_duplicate);

        let dec_charlie = charlie.decrypt_app_message(&outbox.wire_bytes).expect("charlie decrypt");
        assert_eq!(dec_charlie.body, body);
    }

    let bob_reply = bob
        .encrypt_app_message([0xBB; 16], MsgClass::DurableChat, b"hello from bob", now_s)
        .expect("bob encrypt");
    assert_eq!(bob_reply.wire_bytes.len(), 512);
    let dec_alice = alice.decrypt_app_message(&bob_reply.wire_bytes).expect("alice decrypt bob");
    assert_eq!(dec_alice.body, b"hello from bob");

    // --- DAVE GOES OFFLINE NOW ---
    // --- COMMIT 4 (Epoch 3 -> 4): DS External Remove of Charlie + Host Ban + invite_epoch 0 -> 1 ---
    let charlie_leaf = charlie.own_leaf_index();
    let (_prop_ref, ext_remove_blob) = ds
        .create_external_remove(charlie_leaf, &ds_priv)
        .expect("DS external remove charlie");
    assert!(ds.mls_rekey_required());
    assert_eq!(ds.proposal_count(), 1);

    alice.apply_proposal(&ext_remove_blob).expect("alice ingest external remove");
    bob.apply_proposal(&ext_remove_blob).expect("bob ingest external remove");

    let mut updated_policy = alice.room_policy().expect("policy").with_bumped_invite_epoch().unwrap();
    updated_policy
        .add_banned_account(charlie_acct.account_id)
        .expect("ban charlie");
    let remove_commit = alice
        .commit_pending_proposals(Some(updated_policy))
        .expect("alice commit external remove");

    ds.stage_tentative_commit(
        &remove_commit,
        alice.identity().device_id(),
        &[bob_acct.account_id],
        now_s,
        5,
    )
    .expect("ds tentative 4");

    // Verify Charlie (removal target) CANNOT vote in Commit 4 quorum!
    let charlie_fake_ack = CommitAckV1::sign(
        group_id,
        3,
        4,
        mp_mls::sha256(&remove_commit),
        charlie_acct.account_id,
        charlie.identity().device_id(),
        AckStatus::Ok,
        Some([0x11; 32]),
        &charlie.identity().device_sk,
    )
    .expect("sign charlie ack");
    assert!(matches!(
        ds.record_commit_ack(&charlie_fake_ack, now_s),
        Err(MpMlsError::InvalidCommitAck(_))
    ));

    let bob_ack4 = bob
        .validate_tentative_commit_and_sign_ack(&remove_commit)
        .expect("bob ack 4");
    assert!(matches!(
        ds.record_commit_ack(&bob_ack4, now_s).expect("ds finalize 4"),
        QuorumOutcome::Finalized { new_epoch: 4, .. }
    ));
    assert!(!ds.mls_rekey_required());
    assert_eq!(ds.proposal_count(), 1);

    alice.apply_finalized_commit(&remove_commit, now_s).expect("alice merge 4");
    bob.apply_finalized_commit(&remove_commit, now_s).expect("bob merge 4");
    assert_eq!(alice.active_invite_count(), 0);
    assert_eq!(alice.room_policy().unwrap().invite_epoch, 1);
    assert_eq!(ds.confirmed_transcript_hash(), alice.confirmed_transcript_hash());

    // --- POST-REMOVAL FORWARD SECRECY PROOF ---
    let epoch4_secret_msg = alice
        .encrypt_app_message([0xE4; 16], MsgClass::DurableChat, b"post-kick secret epoch 4", now_s)
        .expect("alice encrypt epoch 4");
    let bob_dec4 = bob.decrypt_app_message(&epoch4_secret_msg.wire_bytes).expect("bob decrypt 4");
    assert_eq!(bob_dec4.body, b"post-kick secret epoch 4");
    assert!(
        charlie.decrypt_app_message(&epoch4_secret_msg.wire_bytes).is_err(),
        "kicked member Charlie MUST NOT decrypt Epoch-4 ciphertext"
    );

    // --- OFFLINE CATCH-UP PROOF (Dave catches up across kick + proposal resolution + expired binding!) ---
    assert!(dave.identity().cred.binding.verify_at_admission(now_s + 7200).is_err());
    let catchup = ds.get_catchup_commits(4, 32).expect("catchup commits");
    assert_eq!(catchup.len(), 1);
    assert_eq!(catchup[0].epoch, 4);
    assert_eq!(catchup[0].referenced_proposals.len(), 1);

    for prop in &catchup[0].referenced_proposals {
        dave.apply_proposal(prop).expect("dave apply referenced proposal");
    }
    dave.apply_finalized_commit(&catchup[0].commit_blob, now_s + 7200)
        .expect("dave merge epoch 4 deterministically despite expired binding");
    assert_eq!(dave.epoch(), 4);
    assert_eq!(dave.epoch_authenticator(), alice.epoch_authenticator());
    let dave_dec4 = dave.decrypt_app_message(&epoch4_secret_msg.wire_bytes).expect("dave decrypt 4");
    assert_eq!(dave_dec4.body, b"post-kick secret epoch 4");

    // --- COMMIT 5 (Epoch 4 -> 5): Self-Update PCS Commit with refreshed device_gen = 2 & 0xFF02 list ---
    let (alice_refreshed, _) = alice_acct.mint_device(
        1001, 0xA2, 2, ClientClass::Blackbird, false, now_s + 3600, now_s + 14 * 86_400,
    );
    let self_upd_commit = alice
        .commit_self_update(Some(alice_refreshed))
        .expect("alice self-update");
    ds.stage_tentative_commit(
        &self_upd_commit,
        alice.identity().device_id(),
        &[bob_acct.account_id, dave_acct.account_id],
        now_s + 3600,
        5,
    )
    .expect("ds tentative 5");
    let bob_ack5 = bob.validate_tentative_commit_and_sign_ack(&self_upd_commit).expect("bob ack 5");
    let dave_ack5 = dave.validate_tentative_commit_and_sign_ack(&self_upd_commit).expect("dave ack 5");
    ds.record_commit_ack(&bob_ack5, now_s + 3600).expect("bob ack 5");
    assert!(matches!(
        ds.record_commit_ack(&dave_ack5, now_s + 3600).expect("dave ack 5"),
        QuorumOutcome::Finalized { new_epoch: 5, .. }
    ));
    alice.apply_finalized_commit(&self_upd_commit, now_s + 3600).expect("alice 5");
    bob.apply_finalized_commit(&self_upd_commit, now_s + 3600).expect("bob 5");
    dave.apply_finalized_commit(&self_upd_commit, now_s + 3600).expect("dave 5");
    assert_eq!(alice.epoch_authenticator(), bob.epoch_authenticator());
    assert_eq!(alice.epoch_authenticator(), dave.epoch_authenticator());
    assert_eq!(ds.confirmed_transcript_hash(), alice.confirmed_transcript_hash());
}

// ===========================================================================
// PART C: ALL 21 NEGATIVE SECURITY & HARDENING CONFORMANCE VECTORS
// ===========================================================================

/// Vector #1: Fake-group Welcome without `member_join_mac_key`, Welcome KP binding mismatch,
/// isolated KP preservation, AND delegated Warm Welcome Tier-0 (`inviter_unconfirmed`) confirmation flow.
#[test]
fn neg_01_fake_group_welcome_delegated_tier0_and_isolated_kp_preservation() {
    let party_id = 77u64;
    let nonce = [1u8; 8];
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0x50);

    let alice_acct = TestAccount::new(101, 0x11, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0x22, CustodyMode::SelfCustody);
    let charlie_acct = TestAccount::new(303, 0x33, CustodyMode::SelfCustody);
    let evil_acct = TestAccount::new(999, 0x99, CustodyMode::SelfCustody);

    let (alice_id, _) = alice_acct.mint_device(1001, 0x12, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0x23, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (charlie_id, _) = charlie_acct.mint_device(3001, 0x34, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (evil_id, _) = evil_acct.mint_device(9001, 0x9A, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let real_policy = default_policy(party_id, vec![alice_acct.account_id]);
    let (mut alice, _) =
        MpMlsClient::create_room(party_id, nonce, &ds_pub, real_policy.clone(), alice_id)
            .expect("real room");
    let group_id = alice.group_id();

    let frag = InviteFragmentV2 {
        group_id,
        invite_id: 100,
        invite_epoch: 0,
        expires_at_s: now_s + 3600,
        policy_bits: real_policy.policy_bits(),
        inviter_root_pk: alice_acct.root_pk(),
        invite_seed: [0xEE; 32],
    };
    let real_secrets = frag.derive_secrets().expect("real secrets");
    let invite_rec = InviteRecordV1 {
        invite_id: frag.invite_id,
        invite_epoch: frag.invite_epoch,
        max_uses: 3,
        expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk,
        member_join_mac_key: real_secrets.member_join_mac_key,
    };
    alice.register_active_invite(invite_rec.clone());

    // Bob generates TWO KeyPackages in the same provider (to verify Welcome KP-ref binding Fable M6!).
    let mut bob_provider = MpCryptoProvider::new();
    let (bob_kp, bob_kp_ref) = generate_single_use_key_package(&bob_id, &bob_provider).expect("bob kp");
    let (_bob_kp2, bob_kp_ref2) = generate_single_use_key_package(&bob_id, &bob_provider).expect("bob kp2");
    let bob_proof = compute_join_proof(
        &real_secrets.member_join_mac_key,
        &group_id,
        frag.invite_id,
        frag.invite_epoch,
        frag.expires_at_s,
        bob_acct.account_id,
        bob_id.device_id(),
        &bob_kp_ref,
    )
    .expect("proof");

    // Malicious DS builds a FAKE group with same group_id and wrong MAC key.
    let evil_policy = default_policy(party_id, vec![evil_acct.account_id]);
    let (mut evil_ds_group, _) =
        MpMlsClient::create_room(party_id, nonce, &ds_pub, evil_policy, evil_id).expect("fake room");
    let evil_fake_key = [0x01u8; 32];
    evil_ds_group.register_active_invite(InviteRecordV1 {
        invite_id: frag.invite_id,
        invite_epoch: 0,
        max_uses: 2,
        expires_at_s: frag.expires_at_s,
        inviter_root_pk: evil_acct.root_pk(),
        member_join_mac_key: evil_fake_key,
    });
    let evil_proof = compute_join_proof(
        &evil_fake_key, &group_id, frag.invite_id, 0, frag.expires_at_s,
        bob_acct.account_id, bob_id.device_id(), &bob_kp_ref,
    ).expect("evil proof");
    let fake_add = evil_ds_group
        .commit_add_member_with_invite(&bob_kp, frag.invite_id, &evil_proof, now_s, false)
        .expect("evil fake welcome");

    // Attack 1a: Fake Welcome without `member_join_mac_key` -> MUST REJECT (KP preserved)!
    assert!(matches!(
        MpMlsClient::join_from_welcome(
            &fake_add.welcome_bytes, &fake_add.welcome_auth, &real_secrets.member_join_mac_key,
            &bob_kp_ref, group_id, party_id, &ds_pub, frag.policy_bits, 0, &frag.inviter_root_pk,
            bob_id.clone(), &mut bob_provider,
        ),
        Err(MpMlsError::InvalidMac)
    ));

    // Attack 1b: WelcomeAuthV1 bound to `bob_kp_ref2` paired with Welcome targeting `bob_kp_ref` -> WelcomeKeyPackageMismatch!
    let real_add = alice
        .commit_add_member_with_invite(&bob_kp, frag.invite_id, &bob_proof, now_s, false)
        .expect("real add");
    let swapped_kp_auth = WelcomeAuthV1::new(
        &real_secrets.member_join_mac_key,
        real_add.welcome_auth.group_id,
        real_add.welcome_auth.target_epoch,
        frag.invite_id,
        0,
        bob_kp_ref2, // WRONG KP ref!
        real_add.welcome_auth.tree_hash,
        real_add.welcome_auth.confirmation_tag,
    )
    .expect("swapped auth");
    assert!(matches!(
        MpMlsClient::join_from_welcome(
            &real_add.welcome_bytes, &swapped_kp_auth, &real_secrets.member_join_mac_key,
            &bob_kp_ref2, group_id, party_id, &ds_pub, frag.policy_bits, 0, &frag.inviter_root_pk,
            bob_id.clone(), &mut bob_provider,
        ),
        Err(MpMlsError::WelcomeKeyPackageMismatch)
    ));

    // Bob's real Welcome succeeds cleanly with exact same `bob_provider` (proving atomic isolation!)
    alice.apply_finalized_commit(&real_add.commit_bytes, now_s).expect("alice merge");
    let mut bob = MpMlsClient::join_from_welcome(
        &real_add.welcome_bytes, &real_add.welcome_auth, &real_secrets.member_join_mac_key,
        &bob_kp_ref, group_id, party_id, &ds_pub, frag.policy_bits, 0, &frag.inviter_root_pk,
        bob_id, &mut bob_provider,
    )
    .expect("genuine welcome MUST succeed after rejected attempts");
    assert!(!bob.inviter_unconfirmed());
    assert_eq!(bob.epoch_authenticator(), alice.epoch_authenticator());

    // Delegated Warm Welcome flow (Spec v3.1 §4.2.4 / Fable M1):
    // Bob holds Alice's invite_rec (`inviter_root_pk == alice_root_pk`).
    bob.register_active_invite(invite_rec);
    let mut charlie_prov = MpCryptoProvider::new();
    let (charlie_kp, charlie_ref) = generate_single_use_key_package(&charlie_id, &charlie_prov).unwrap();
    let charlie_proof = compute_join_proof(
        &real_secrets.member_join_mac_key, &group_id, frag.invite_id, 0, frag.expires_at_s,
        charlie_acct.account_id, charlie_id.device_id(), &charlie_ref,
    ).unwrap();
    // Without `allow_delegated = true`, Bob refuses to add on Alice's invite (prevents accidental ghost leaves)!
    assert!(matches!(
        bob.commit_add_member_with_invite(&charlie_kp, frag.invite_id, &charlie_proof, now_s, false),
        Err(MpMlsError::PinnedRootMismatch)
    ));
    // With `allow_delegated = true`, Bob commits Add -> Charlie installs in Tier 0 `Inviter Unconfirmed`!
    let delegated_add = bob
        .commit_add_member_with_invite(&charlie_kp, frag.invite_id, &charlie_proof, now_s, true)
        .expect("delegated add");
    bob.apply_finalized_commit(&delegated_add.commit_bytes, now_s).unwrap();
    alice.apply_finalized_commit(&delegated_add.commit_bytes, now_s).unwrap();

    let mut charlie = MpMlsClient::join_from_welcome(
        &delegated_add.welcome_bytes, &delegated_add.welcome_auth, &real_secrets.member_join_mac_key,
        &charlie_ref, group_id, party_id, &ds_pub, frag.policy_bits, 0, &frag.inviter_root_pk,
        charlie_id, &mut charlie_prov,
    )
    .expect("delegated welcome installs in Tier 0");
    assert!(charlie.inviter_unconfirmed());
    assert_eq!(
        charlie.room_trust_tier().unwrap().0,
        RoomTrustTier::Tier0UnverifiedPostWipe
    );
    // Outbound sends are blocked while `inviter_unconfirmed == true`!
    assert!(matches!(
        charlie.encrypt_app_message([1; 16], MsgClass::DurableChat, b"blocked", now_s),
        Err(MpMlsError::SendBlockedByLocalPolicy(_))
    ));
    // Once Alice (pinned inviter) sends a verified PrivateMessage in epoch >= join_epoch, Tier 0 clears!
    let alice_hi = alice.encrypt_app_message([2; 16], MsgClass::DurableChat, b"welcome!", now_s).unwrap();
    charlie.decrypt_app_message(&alice_hi.wire_bytes).unwrap();
    assert!(!charlie.inviter_unconfirmed());
    assert_eq!(
        charlie.room_trust_tier().unwrap().0,
        RoomTrustTier::Tier2SelfCustodyNativeUnverified
    );
    assert!(charlie.encrypt_app_message([3; 16], MsgClass::DurableChat, b"now allowed", now_s).is_ok());
}

/// Vector #2: "Taming the many EdDSAs" (explicit `S < L` scalar check, all 8 small-order, non-canonical, mixed-order).
#[test]
fn neg_02_taming_many_eddsas_small_order_non_canonical_mixed_order() {
    let sk = SigningKey::from_bytes(&[0x37; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"RFC 8032 strict test message";
    let valid_sig = sk.sign(msg).to_bytes();

    verify_ed25519_strict(&pk, msg, &valid_sig).expect("valid sig passes");
    let strict_crypto = MpStrictCrypto::default();
    strict_crypto
        .verify_signature(SignatureScheme::ED25519, msg, &pk, &valid_sig)
        .expect("MpStrictCrypto accepts valid sig");

    // Explicit constant-time S < L scalar boundary tests (Astra #1):
    let l_le: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];
    let mut l_minus_1 = l_le;
    l_minus_1[0] = 0xec;
    let mut l_plus_1 = l_le;
    l_plus_1[0] = 0xee;
    assert!(is_canonical_ed25519_scalar(&[0u8; 32]));
    assert!(is_canonical_ed25519_scalar(&l_minus_1));
    assert!(!is_canonical_ed25519_scalar(&l_le));
    assert!(!is_canonical_ed25519_scalar(&l_plus_1));
    assert!(!is_canonical_ed25519_scalar(&[0xffu8; 32]));

    // All 8 small-order Edwards25519 points:
    let small_order_points: [[u8; 32]; 8] = [
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        [0; 32],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a],
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa],
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05],
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85],
    ];
    for pt in &small_order_points {
        assert!(validate_ed25519_pubkey_strict(pt).is_err());
        let mut fake_sig = [0u8; 64];
        fake_sig[0..32].copy_from_slice(pt);
        assert!(verify_ed25519_strict(pt, msg, &fake_sig).is_err());
        assert!(verify_ed25519_strict(&pk, msg, &fake_sig).is_err());
        assert!(strict_crypto.verify_signature(SignatureScheme::ED25519, msg, pt, &fake_sig).is_err());
    }

    let non_canonical_p: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ];
    assert!(matches!(validate_ed25519_pubkey_strict(&non_canonical_p), Err(MpMlsError::InvalidPublicKey)));
    let mut bad_r_sig = valid_sig;
    bad_r_sig[0..32].copy_from_slice(&non_canonical_p);
    assert!(verify_ed25519_strict(&pk, msg, &bad_r_sig).is_err());

    let mut bad_s_sig = valid_sig;
    bad_s_sig[32..64].copy_from_slice(&l_le);
    assert!(verify_ed25519_strict(&pk, msg, &bad_s_sig).is_err());

    let vk_prime = ed25519_dalek::VerifyingKey::from_bytes(&pk).expect("vk");
    let order2 = ed25519_dalek::VerifyingKey::from_bytes(&small_order_points[1]).expect("order2");
    let mixed_pk = (vk_prime.to_edwards() + order2.to_edwards()).compress().to_bytes();
    assert!(matches!(validate_ed25519_pubkey_strict(&mixed_pk), Err(MpMlsError::WeakOrTorsionPoint)));
}

/// Vector #3: Forged / tampered bindings, missing `0xFF02`, wrong `0xFF02` hash, and non-catchup-safe KeyPackage lifetime.
#[test]
fn neg_03_forged_bindings_missing_0xff02_and_bad_kp_lifetime() {
    let now_s = 1_750_000_000u64;
    let alice = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let wrong_root = TestAccount::new(999, 0x99, CustodyMode::SelfCustody);
    let (id, _) = alice.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let valid_bytes = id.cred.binding.encode().expect("encode");
    MpMlsDeviceBindingV1::decode_and_verify(&valid_bytes).expect("valid");

    let mut tampered = valid_bytes;
    tampered[8] ^= 0x01;
    assert!(MpMlsDeviceBindingV1::decode_and_verify(&tampered).is_err());
    let mut bad_root_sig = valid_bytes;
    bad_root_sig[120] ^= 0xFF;
    assert!(MpMlsDeviceBindingV1::decode_and_verify(&bad_root_sig).is_err());
    let mut bad_pop_sig = valid_bytes;
    bad_pop_sig[200] ^= 0xFF;
    assert!(MpMlsDeviceBindingV1::decode_and_verify(&bad_pop_sig).is_err());
    assert!(MpMlsDeviceBindingV1::sign(id.cred.binding.body, &wrong_root.root_sk, &id.device_sk).is_err());

    let mut over_ttl = id.cred.binding.body;
    over_ttl.client_class = ClientClass::Browser;
    over_ttl.exp_s = over_ttl.iat_s + 8 * 86_400;
    assert!(matches!(over_ttl.validate_fields(), Err(MpMlsError::TtlExceeded { .. })));

    let provider = MpCryptoProvider::new();
    let policy = default_policy(42, vec![101]);

    // 1. KeyPackage MISSING mandatory 0xFF02 MpLeafDeviceListExtV1 -> MissingLeafDeviceListExtension!
    let kp_no_0xff02 = KeyPackage::builder()
        .leaf_node_capabilities(leaf_capabilities())
        .key_package_lifetime(unbounded_mls_lifetime())
        .build(MP_CIPHERSUITE, &provider, &id.openmls_signer(), id.credential_with_key().unwrap())
        .expect("build kp without 0xFF02");
    assert!(matches!(
        validate_key_package_admission(kp_no_0xff02.key_package(), now_s, &policy, None, None),
        Err(MpMlsError::MissingLeafDeviceListExtension)
    ));

    // 2. KeyPackage with short non-catchup-safe Lifetime (e.g. 60 seconds) -> KeyPackageAdmissionRejected!
    let kp_short_lt = KeyPackage::builder()
        .leaf_node_capabilities(leaf_capabilities())
        .leaf_node_extensions(leaf_device_list_extensions(&id.device_list).unwrap())
        .key_package_lifetime(Lifetime::init(now_s - 60, now_s + 60))
        .build(MP_CIPHERSUITE, &provider, &id.openmls_signer(), id.credential_with_key().unwrap())
        .expect("build kp short lifetime");
    assert!(matches!(
        validate_key_package_admission(kp_short_lt.key_package(), now_s, &policy, None, None),
        Err(MpMlsError::KeyPackageAdmissionRejected(_))
    ));

    // 3. Mismatched LeafNode.signature_key vs binding.mls_sig_pubkey -> LeafSignatureKeyMismatch!
    let other_dev_sk = SigningKey::from_bytes(&[0xEE; 32]);
    let other_signer = SignatureKeyPair::from_raw(
        SignatureScheme::ED25519,
        other_dev_sk.as_bytes().to_vec(),
        other_dev_sk.verifying_key().to_bytes().to_vec(),
    );
    let mismatched_cwk = CredentialWithKey {
        credential: id.cred.to_basic_credential().unwrap().into(),
        signature_key: other_dev_sk.verifying_key().to_bytes().to_vec().into(),
    };
    let bad_kp = KeyPackage::builder()
        .leaf_node_capabilities(leaf_capabilities())
        .leaf_node_extensions(leaf_device_list_extensions(&id.device_list).unwrap())
        .key_package_lifetime(unbounded_mls_lifetime())
        .build(MP_CIPHERSUITE, &provider, &other_signer, mismatched_cwk)
        .unwrap();
    assert!(matches!(
        validate_key_package_admission(bad_kp.key_package(), now_s, &policy, None, None),
        Err(MpMlsError::LeafSignatureKeyMismatch)
    ));
}

/// Vector #4: Custody flip rejection, 219-byte `RootRotationStmtV1` (`new_root_gen == old_root_gen + 1`),
/// `pending_oob_reverify` Tier-0 downgrade, and own-account root pin verification (Fable M5).
#[test]
fn neg_04_custody_mode_flip_root_rotation_219b_and_own_account_trust_tier() {
    let now_s = 1_750_000_000u64;
    let old_root_sk = SigningKey::from_bytes(&[0x41; 32]);
    let new_root_sk = SigningKey::from_bytes(&[0x42; 32]);
    let old_pk = old_root_sk.verifying_key().to_bytes();
    let new_pk = new_root_sk.verifying_key().to_bytes();

    let mut pins = AccountRootPinStore::new();
    pins.check_or_pin(101, old_pk, 1, CustodyMode::CloudManaged).expect("TOFU pin");

    // Custody flip under SAME root_pubkey -> REJECT!
    assert!(matches!(
        pins.check_or_pin(101, old_pk, 1, CustodyMode::SelfCustody),
        Err(MpMlsError::CustodyModeFlipUnderSameRoot)
    ));

    // Skipping root_gen (1 -> 3 instead of 1 -> 2) -> REJECT (Spec v3.1 §3.2.1)!
    assert!(RootRotationStmtV1::sign(
        101, 1, 3, CustodyMode::CloudManaged, CustodyMode::SelfCustody, now_s, &old_root_sk, &new_root_sk,
    ).is_err());

    // Reusing same root_sk -> REJECT!
    assert!(RootRotationStmtV1::sign(
        101, 1, 2, CustodyMode::CloudManaged, CustodyMode::SelfCustody, now_s, &old_root_sk, &old_root_sk,
    ).is_err());

    // Valid 219-byte "Take Custody" (0 -> 1) rotation: sets pending_oob_reverify = true & Tier 0!
    pins.mark_verified_oob(101).expect("mark verified");
    let stmt = RootRotationStmtV1::sign(
        101, 1, 2, CustodyMode::CloudManaged, CustodyMode::SelfCustody, now_s, &old_root_sk, &new_root_sk,
    )
    .expect("sign 219B rotation");
    let stmt_bytes = stmt.encode().expect("encode");
    assert_eq!(stmt_bytes.len(), 219);
    let decoded = RootRotationStmtV1::decode_and_verify(&stmt_bytes).expect("decode");
    pins.apply_root_rotation(&decoded).expect("apply rotation");

    let pinned = pins.get(101).expect("pinned");
    assert_eq!(pinned.root_pubkey, new_pk);
    assert_eq!(pinned.root_gen, 2);
    assert_eq!(pinned.custody_mode, CustodyMode::SelfCustody);
    assert!(!pinned.verified_oob);
    assert!(pinned.pending_oob_reverify, "0 -> 1 rotation MUST set pending_oob_reverify");

    // Room with rotated account stays Tier 0 until mark_verified_oob!
    let rotated_acct = TestAccount {
        account_id: 101,
        root_sk: new_root_sk.clone(),
        root_gen: 2,
        custody_mode: CustodyMode::SelfCustody,
        list_version: 1,
    };
    let (rot_dev, _) = rotated_acct.mint_device(1001, 0x43, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    assert_eq!(
        compute_room_trust_tier(&[rot_dev.cred], &pins, false, false).0,
        RoomTrustTier::Tier0UnverifiedPostWipe
    );
    pins.mark_verified_oob(101).unwrap();
    assert_eq!(
        compute_room_trust_tier(&[rot_dev.cred], &pins, false, false).0,
        RoomTrustTier::Tier3SelfCustodyNativeAllVerified
    );

    // Fable M5: Even for own account_id 101, a leaf under a DIFFERENT root_pubkey NEVER achieves Tier 3!
    let spoof_own_acct = TestAccount::new(101, 0x99, CustodyMode::SelfCustody);
    let (spoof_dev, _) = spoof_own_acct.mint_device(1002, 0x44, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    assert_eq!(
        compute_room_trust_tier(&[rot_dev.cred, spoof_dev.cred], &pins, false, false).0,
        RoomTrustTier::Tier2SelfCustodyNativeUnverified
    );
}

/// Vector #5: Pin-bound `DeviceListTracker`: rejects unpinned, `root_gen` mismatch/regression,
/// expired lists, stale versions, equivocation; older cached list NEVER revokes a newer leaf!
#[test]
fn neg_05_pin_bound_stale_equivocating_and_older_list_non_revocation() {
    let now_s = 1_750_000_000u64;
    let acct = TestAccount::new(101, 0x51, CustodyMode::SelfCustody);
    let pk1 = SigningKey::from_bytes(&[0x52; 32]).verifying_key().to_bytes();
    let pk2 = SigningKey::from_bytes(&[0x53; 32]).verifying_key().to_bytes();

    let mut pins = AccountRootPinStore::new();
    let list_v1 = AccountDeviceListV1::sign(
        101, 1, 1, now_s, now_s + 86_400,
        vec![ActiveDeviceEntryV1 { device_id: 1001, device_gen: 1, mls_sig_pubkey: pk1 }],
        &acct.root_sk,
    ).unwrap();
    let list_v2_a = AccountDeviceListV1::sign(
        101, 1, 2, now_s, now_s + 86_400,
        vec![
            ActiveDeviceEntryV1 { device_id: 1001, device_gen: 1, mls_sig_pubkey: pk1 },
            ActiveDeviceEntryV1 { device_id: 1002, device_gen: 1, mls_sig_pubkey: pk2 },
        ],
        &acct.root_sk,
    ).unwrap();
    let list_v2_b = AccountDeviceListV1::sign(
        101, 1, 2, now_s, now_s + 86_400,
        vec![ActiveDeviceEntryV1 { device_id: 1001, device_gen: 1, mls_sig_pubkey: pk1 }],
        &acct.root_sk,
    ).unwrap();
    let list_v3_revoked = AccountDeviceListV1::sign(
        101, 1, 3, now_s, now_s + 86_400,
        vec![ActiveDeviceEntryV1 { device_id: 1002, device_gen: 1, mls_sig_pubkey: pk2 }],
        &acct.root_sk,
    ).unwrap();

    let mut tracker = DeviceListTracker::new();
    // Unpinned account -> PinnedRootMismatch (Fable H2)!
    assert!(matches!(
        tracker.observe(list_v1.clone(), &pins, Some(now_s)),
        Err(MpMlsError::PinnedRootMismatch)
    ));

    pins.check_or_pin(101, acct.root_pk(), 1, CustodyMode::SelfCustody).unwrap();

    // Expired list rejected when `now_s >= exp_s`!
    assert!(matches!(
        tracker.observe(list_v1.clone(), &pins, Some(now_s + 86_400)),
        Err(MpMlsError::NotValidAtAdmissionTime { .. })
    ));

    // Observe v1 (only device 1001). A newer leaf from v2 (device 1002) MUST NOT be marked revoked by older cached v1!
    assert!(tracker.observe(list_v1.clone(), &pins, Some(now_s)).unwrap());
    let dev1002_v2 = acct.mint_device_with_list(
        1002, 0x53, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400, list_v2_a.clone(),
    );
    assert!(
        !tracker.is_leaf_revoked(&dev1002_v2.cred),
        "older cached list v1 MUST NOT mark newer leaf v2 revoked"
    );

    // Advance to v2a; idempotent repeat succeeds with Ok(false).
    assert!(tracker.observe(list_v2_a.clone(), &pins, Some(now_s)).unwrap());
    assert!(!tracker.observe(list_v2_a, &pins, Some(now_s)).unwrap());

    // Stale v1 < seen 2 -> REJECT!
    assert!(matches!(
        tracker.observe(list_v1, &pins, Some(now_s)),
        Err(MpMlsError::StaleDeviceList { got: 1, seen: 2 })
    ));

    // Equivocating v2b (same version 2, diff hash) -> REJECT & check_leaf_equivocation catches it!
    assert!(matches!(
        tracker.observe(list_v2_b.clone(), &pins, Some(now_s)),
        Err(MpMlsError::DeviceListEquivocation { version: 2 })
    ));
    let dev_equiv = acct.mint_device_with_list(
        1001, 0x52, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400, list_v2_b,
    );
    assert!(tracker.check_leaf_equivocation(&dev_equiv.cred));

    // Advance to v3 revoking device 1001 -> flags device 1001 as revoked!
    assert!(tracker.observe(list_v3_revoked, &pins, Some(now_s)).unwrap());
    let (dev1001_id, _) = acct.mint_device(1001, 0x52, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    assert!(tracker.is_leaf_revoked(&dev1001_id.cred));
}

/// Vector #6: `Sender::External` attempting forbidden proposals (`Add`, `GCE`, `ReInit`).
#[test]
fn neg_06_external_sender_attempting_forbidden_proposals() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0x66);
    let ds_signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, ds_priv.to_vec(), ds_pub.to_vec());

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![alice_acct.account_id]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [6u8; 8], &ds_pub, policy, alice_id).unwrap();

    let bob_prov = MpCryptoProvider::new();
    let (bob_kp_bytes, _) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let kp_in = match MlsMessageIn::tls_deserialize_exact_bytes(&bob_kp_bytes).unwrap().extract() {
        MlsMessageBodyIn::KeyPackage(k) => k,
        _ => unreachable!(),
    };
    let bob_kp = kp_in.validate(bob_prov.crypto(), ProtocolVersion::Mls10).unwrap();
    let ext_add = ExternalProposal::new_add::<MpCryptoProvider>(
        bob_kp,
        GroupId::from_slice(&alice.group_id()),
        openmls::prelude::GroupEpoch::from(0),
        &ds_signer,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    assert!(matches!(
        alice.apply_proposal(&ext_add.tls_serialize_detached().unwrap()),
        Err(MpMlsError::ForbiddenProposal(_))
    ));

    let cur_exts = alice.raw_group_and_provider_mut().0.extensions().clone();
    let ext_gce = ExternalProposal::new_group_context_extensions::<MpCryptoProvider>(
        cur_exts,
        GroupId::from_slice(&alice.group_id()),
        openmls::prelude::GroupEpoch::from(0),
        &ds_signer,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    assert!(matches!(
        alice.apply_proposal(&ext_gce.tls_serialize_detached().unwrap()),
        Err(MpMlsError::ForbiddenProposal(_))
    ));

    let leaves = alice.current_leaves_map().unwrap();
    let ctx = alice.raw_group_and_provider_mut().0.public_group().group_context().clone();
    let mut reinit_wire = Vec::new();
    let gid = alice.group_id();
    reinit_wire.push(gid.len() as u8);
    reinit_wire.extend_from_slice(&gid);
    reinit_wire.extend_from_slice(&1u16.to_be_bytes());
    reinit_wire.extend_from_slice(&1u16.to_be_bytes());
    reinit_wire.push(0u8);
    let reinit_prop = Proposal::ReInit(Box::new(ReInitProposal::tls_deserialize_exact_bytes(&reinit_wire).unwrap()));
    assert!(matches!(
        validate_proposal_deterministic(&Sender::External(SenderExtensionIndex::new(0)), &reinit_prop, &ctx, &leaves),
        Err(MpMlsError::ForbiddenProposal(_))
    ));
    assert!(matches!(
        validate_proposal_deterministic(&Sender::Member(openmls::prelude::LeafNodeIndex::new(0)), &reinit_prop, &ctx, &leaves),
        Err(MpMlsError::ForbiddenProposal(_))
    ));
}

/// Vector #7: `ExternalInit` / `NewMemberCommit` / `NewMemberProposal` MUST REJECT!
#[test]
fn neg_07_external_init_new_member_commit_new_member_proposal_reinit() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0x77);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let eve_acct = TestAccount::new(666, 0xE1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (eve_id, _) = eve_acct.mint_device(6001, 0xE2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![alice_acct.account_id]);
    let (mut alice, epoch0_gi) = MpMlsClient::create_room(party_id, [7u8; 8], &ds_pub, policy, alice_id).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice.group_id(), ds_pub, &epoch0_gi).unwrap();

    let eve_prov = MpCryptoProvider::new();
    let (eve_kp_bytes, _) = generate_single_use_key_package(&eve_id, &eve_prov).unwrap();
    let kp_in = match MlsMessageIn::tls_deserialize_exact_bytes(&eve_kp_bytes).unwrap().extract() {
        MlsMessageBodyIn::KeyPackage(k) => k,
        _ => unreachable!(),
    };
    let eve_kp = kp_in.validate(eve_prov.crypto(), ProtocolVersion::Mls10).unwrap();
    let join_prop = JoinProposal::new::<openmls_memory_storage::MemoryStorage>(
        eve_kp,
        GroupId::from_slice(&alice.group_id()),
        openmls::prelude::GroupEpoch::from(0),
        &eve_id.openmls_signer(),
    )
    .unwrap();
    assert!(matches!(
        alice.apply_proposal(&join_prop.tls_serialize_detached().unwrap()),
        Err(MpMlsError::ForbiddenProposal(_))
    ));

    let gi_in = match MlsMessageIn::tls_deserialize_exact_bytes(&epoch0_gi).unwrap().extract() {
        MlsMessageBodyIn::GroupInfo(gi) => gi,
        _ => unreachable!(),
    };
    let eve_signer = eve_id.openmls_signer();
    let (_eve_group, ext_commit_bundle) = ExternalCommitBuilder::new()
        .with_config(mp_join_config())
        .build_group(&eve_prov, gi_in, eve_id.credential_with_key().unwrap())
        .unwrap()
        .leaf_node_parameters(
            openmls::prelude::LeafNodeParameters::builder()
                .with_capabilities(leaf_capabilities())
                .with_extensions(leaf_device_list_extensions(&eve_id.device_list).unwrap())
                .build(),
        )
        .load_psks(eve_prov.storage())
        .unwrap()
        .build(eve_prov.rand(), eve_prov.crypto(), &eve_signer, |_| true)
        .unwrap()
        .finalize(&eve_prov)
        .unwrap();
    let ext_commit_bytes = ext_commit_bundle.into_commit().tls_serialize_detached().unwrap();

    assert!(matches!(
        alice.apply_finalized_commit(&ext_commit_bytes, now_s),
        Err(MpMlsError::ForbiddenProposal(_))
    ));
    assert!(matches!(
        ds.stage_tentative_commit(&ext_commit_bytes, eve_id.device_id(), &[], now_s, 5),
        Err(MpMlsError::ForbiddenProposal(_))
    ));
}

/// Vector #8: GCE tampering, policy loosening, non-host policy changes rejected, banned account
/// survival rejected, Remove without `invite_epoch + 1` rejected, AND non-host committing DS
/// External Remove with epoch-only `invite_epoch + 1` bump SUCCEEDS!
#[test]
fn neg_08_gce_tampering_non_host_remove_epoch_bump_and_ban_exclusion() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0x88);
    let (_evil_ds_priv, evil_ds_pub) = ds_keypair(0x89);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let charlie_acct = TestAccount::new(303, 0xC1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Outpost, false, now_s - 10, now_s + 86_400);
    let (charlie_id, _) = charlie_acct.mint_device(3001, 0xC2, 1, ClientClass::Outpost, false, now_s - 10, now_s + 86_400);

    let mut policy = default_policy(party_id, vec![alice_acct.account_id]);
    policy.require_self_custody = false;
    policy.allow_browser_devices = true;

    let (mut alice, gi) = MpMlsClient::create_room(party_id, [8u8; 8], &ds_pub, policy.clone(), alice_id).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice.group_id(), ds_pub, &gi).unwrap();

    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0x88; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 5, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });

    // Add Bob & Charlie.
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_bob.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let mut bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    let mut ch_prov = MpCryptoProvider::new();
    let (ch_kp, ch_ref) = generate_single_use_key_package(&charlie_id, &ch_prov).unwrap();
    let ch_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 303, 3001, &ch_ref).unwrap();
    let add_ch = alice.commit_add_member_with_invite(&ch_kp, 1, &ch_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_ch.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&add_ch.commit_bytes, now_s).unwrap();
    bob.apply_finalized_commit(&add_ch.commit_bytes, now_s).unwrap();
    let charlie = MpMlsClient::join_from_welcome(
        &add_ch.welcome_bytes, &add_ch.welcome_auth, &sec.member_join_mac_key, &ch_ref,
        alice.group_id(), party_id, &ds_pub, 0, 0, &frag.inviter_root_pk, charlie_id, &mut ch_prov,
    ).unwrap();

    // Positive: Host Alice tightens `require_self_custody: 0 -> 1` & `allow_browser_devices: 1 -> 0`.
    let mut tightened = policy.clone();
    tightened.require_self_custody = true;
    tightened.allow_browser_devices = false;
    let tighten_commit = alice.commit_policy_update(tightened.clone()).unwrap();
    ds.stage_tentative_commit(&tighten_commit, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&tighten_commit, now_s).unwrap();
    bob.apply_finalized_commit(&tighten_commit, now_s).unwrap();

    // 1. Loosening policy -> REJECT!
    let mut loose_custody = tightened.clone();
    loose_custody.require_self_custody = false;
    assert!(alice.commit_policy_update(loose_custody).is_err());

    // 2. Host tries to ban occupied member Charlie WITHOUT removing Charlie -> REJECTED on merge/recipient (Astra §3)!
    let mut ban_without_remove = tightened.clone();
    ban_without_remove.add_banned_account(303).unwrap();
    let bad_ban_commit = alice.commit_policy_update(ban_without_remove).unwrap();
    assert!(matches!(
        bob.apply_finalized_commit(&bad_ban_commit, now_s),
        Err(MpMlsError::RoomPolicyViolation(_))
    ));
    assert!(matches!(
        alice.apply_finalized_commit(&bad_ban_commit, now_s),
        Err(MpMlsError::RoomPolicyViolation(_))
    ));
    alice.discard_pending_commit().unwrap();

    // 3. Non-host Bob tries to modify ban list -> REJECTED!
    let mut bob_ban = tightened.clone();
    bob_ban.add_banned_account(999).unwrap();
    assert!(matches!(
        bob.commit_policy_update(bob_ban),
        Err(MpMlsError::ForbiddenProposal(_))
    ));

    // 4. Malicious Host Alice tampers ExternalSenders -> Bob REJECTS!
    let evil_ext_sender = mp_mls::build_ds_external_sender(party_id, &evil_ds_pub).unwrap();
    let alice_signer = alice.identity().openmls_signer();
    let bad_ext_commit = {
        let (raw_group, raw_prov) = alice.raw_group_and_provider_mut();
        let mut tampered_exts = raw_group.extensions().clone();
        tampered_exts
            .add_or_replace(openmls::prelude::Extension::ExternalSenders(vec![evil_ext_sender]))
            .unwrap();
        raw_group
            .commit_builder()
            .propose_group_context_extensions(tampered_exts)
            .unwrap()
            .force_self_update(true)
            .load_psks(raw_prov.storage())
            .unwrap()
            .build(raw_prov.rand(), raw_prov.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(raw_prov)
            .unwrap()
            .into_commit()
            .tls_serialize_detached()
            .unwrap()
    };
    assert!(matches!(
        bob.apply_finalized_commit(&bad_ext_commit, now_s),
        Err(MpMlsError::ExtensionPolicyViolation(_))
    ));
    alice.discard_pending_commit().unwrap();

    // 5. DS issues External Remove for Charlie ->
    //    (a) Raw Remove commit WITHOUT incrementing invite_epoch -> REJECTED!
    //    (b) Non-host Bob commits DS External Remove with automatic `invite_epoch + 1` GCE bump -> SUCCEEDS!
    let (_, ext_rem) = ds.create_external_remove(charlie.own_leaf_index(), &ds_priv).unwrap();
    alice.apply_proposal(&ext_rem).unwrap();
    bob.apply_proposal(&ext_rem).unwrap();

    let raw_rem_no_gce = {
        let (raw_group, raw_prov) = alice.raw_group_and_provider_mut();
        raw_group
            .commit_builder()
            .consume_proposal_store(true)
            .force_self_update(true)
            .load_psks(raw_prov.storage())
            .unwrap()
            .build(raw_prov.rand(), raw_prov.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(raw_prov)
            .unwrap()
            .into_commit()
            .tls_serialize_detached()
            .unwrap()
    };
    assert!(matches!(
        bob.apply_finalized_commit(&raw_rem_no_gce, now_s),
        Err(MpMlsError::ExtensionPolicyViolation(_))
    ));
    alice.discard_pending_commit().unwrap();
    // Re-apply ext_rem on Alice (discard cleared pending commit, proposal remains in store or re-apply).
    let _ = alice.apply_proposal(&ext_rem);

    // Non-host Bob commits DS External Remove cleanly (auto-bumps invite_epoch 0 -> 1)!
    let bob_rem_commit = bob.commit_pending_proposals(None).expect("non-host Bob commits DS Remove");
    ds.stage_tentative_commit(&bob_rem_commit, 2001, &[101], now_s, 5).expect("ds stages non-host remove");
    let alice_ack = alice.validate_tentative_commit_and_sign_ack(&bob_rem_commit).unwrap();
    assert_eq!(alice_ack.status, AckStatus::Ok);
    assert!(matches!(
        ds.record_commit_ack(&alice_ack, now_s).unwrap(),
        QuorumOutcome::Finalized { .. }
    ));
    bob.apply_finalized_commit(&bob_rem_commit, now_s).unwrap();
    alice.apply_finalized_commit(&bob_rem_commit, now_s).unwrap();
    assert_eq!(alice.room_policy().unwrap().invite_epoch, 1);
    assert_eq!(bob.room_policy().unwrap().invite_epoch, 1);
}

/// Vector #9: Leaf `Update` / `UpdatePath` attempting identity mutation rejected up front & at peer!
#[test]
fn neg_09_leaf_update_attempting_identity_mutation() {
    let now_s = 1_750_000_000u64;
    let alice = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let other_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (orig, _) = alice.mint_device(1001, 0xA2, 2, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let (diff_acct, _) = other_acct.mint_device(1001, 0xA2, 2, ClientClass::Blackbird, false, now_s, now_s + 86_400);
    assert!(matches!(
        validate_leaf_identity_continuity(&orig.cred, &diff_acct.cred),
        Err(MpMlsError::IdentityContinuityViolation(_))
    ));
    let (diff_dev, _) = alice.mint_device(1002, 0xA2, 2, ClientClass::Blackbird, false, now_s, now_s + 86_400);
    assert!(matches!(
        validate_leaf_identity_continuity(&orig.cred, &diff_dev.cred),
        Err(MpMlsError::IdentityContinuityViolation(_))
    ));
    let (regressed_gen, _) = alice.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s, now_s + 86_400);
    assert!(matches!(
        validate_leaf_identity_continuity(&orig.cred, &regressed_gen.cred),
        Err(MpMlsError::IdentityContinuityViolation(_))
    ));

    // Also verify `commit_self_update` rejects identity mutation UP FRONT without mutating `self.identity` (Fable H5)!
    let party_id = 42u64;
    let (_ds_priv, ds_pub) = ds_keypair(0x90);
    let policy = default_policy(party_id, vec![101]);
    let (mut alice_c, _) = MpMlsClient::create_room(party_id, [9u8; 8], &ds_pub, policy, orig).unwrap();
    assert!(matches!(
        alice_c.commit_self_update(Some(diff_dev)),
        Err(MpMlsError::IdentityContinuityViolation(_))
    ));
    assert_eq!(alice_c.identity().device_id(), 1001);
}

/// Vector #10: Replay of kicked device's `KeyPackage` / `join_proof` / stale `invite_epoch` / banned account.
#[test]
fn neg_10_replay_of_kicked_device_key_package_and_join_proof_after_remove() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0xAA);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, gi) = MpMlsClient::create_room(party_id, [10u8; 8], &ds_pub, policy, alice_id).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice.group_id(), ds_pub, &gi).unwrap();

    let frag1 = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xA0; 32],
    };
    let sec1 = frag1.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 5, expires_at_s: frag1.expires_at_s,
        inviter_root_pk: frag1.inviter_root_pk, member_join_mac_key: sec1.member_join_mac_key,
    });

    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec1.member_join_mac_key, &alice.group_id(), 1, 0, frag1.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_bob.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec1.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag1.inviter_root_pk, bob_id.clone(), &mut bob_prov,
    ).unwrap();

    // Remove Bob + ban account 202 + bump invite_epoch 0 -> 1.
    let (_, ext_rem) = ds.create_external_remove(bob.own_leaf_index(), &ds_priv).unwrap();
    alice.apply_proposal(&ext_rem).unwrap();
    let mut pol = alice.room_policy().unwrap().with_bumped_invite_epoch().unwrap();
    pol.add_banned_account(202).unwrap();
    let rem_commit = alice.commit_pending_proposals(Some(pol)).unwrap();
    ds.stage_tentative_commit(&rem_commit, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&rem_commit, now_s).unwrap();

    // Replay 1: Old invite_id = 1 was revoked on Remove -> REJECTED!
    assert!(matches!(
        alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false),
        Err(MpMlsError::UnknownOrRevokedInvite(1))
    ));

    // Replay 2: Stale invite with invite_epoch = 0 (current is 1) -> REJECTED!
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 99, invite_epoch: 0, max_uses: 5, expires_at_s: now_s + 3600,
        inviter_root_pk: alice_acct.root_pk(), member_join_mac_key: sec1.member_join_mac_key,
    });
    assert!(matches!(
        alice.commit_add_member_with_invite(&bob_kp, 99, &bob_proof, now_s, false),
        Err(MpMlsError::UnknownOrRevokedInvite(99))
    ));

    // Replay 3: New invite at invite_epoch = 1, replaying old kp_ref -> REJECTED!
    let frag2 = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 2, invite_epoch: 1, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xA1; 32],
    };
    let sec2 = frag2.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 2, invite_epoch: 1, max_uses: 5, expires_at_s: frag2.expires_at_s,
        inviter_root_pk: frag2.inviter_root_pk, member_join_mac_key: sec2.member_join_mac_key,
    });
    let bob_proof2 = compute_join_proof(&sec2.member_join_mac_key, &alice.group_id(), 2, 1, frag2.expires_at_s, 202, 2001, &bob_ref).unwrap();
    assert!(matches!(
        alice.commit_add_member_with_invite(&bob_kp, 2, &bob_proof2, now_s, false),
        Err(MpMlsError::KeyPackageAdmissionRejected(_))
    ));

    // Replay 4: Brand-new KeyPackage from banned account 202 -> RoomPolicyViolation!
    let (bob_kp_fresh, bob_ref_fresh) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof_fresh = compute_join_proof(&sec2.member_join_mac_key, &alice.group_id(), 2, 1, frag2.expires_at_s, 202, 2001, &bob_ref_fresh).unwrap();
    assert!(matches!(
        alice.commit_add_member_with_invite(&bob_kp_fresh, 2, &bob_proof_fresh, now_s, false),
        Err(MpMlsError::RoomPolicyViolation(_))
    ));
}

/// Vector #11: Tampered `confirmation_tag` triggers quorum REJECT (`"mp-mls-ack-v1:"`) without bricking,
/// AND `validate_tentative_commit_and_sign_ack` returns `Err(CannotEvaluateTentativeCommit)` (NO `REJECT`!)
/// on decode error, wrong epoch, or missing proposal (Fable M3)!
#[test]
fn neg_11_tampered_confirmation_tag_quorum_reject_and_cannot_evaluate_guard() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0xBB);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, gi) = MpMlsClient::create_room(party_id, [11u8; 8], &ds_pub, policy, alice_id).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice.group_id(), ds_pub, &gi).unwrap();

    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xB0; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_bob.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    // Fable M3: malformed commit bytes & wrong-epoch commit MUST return Err(CannotEvaluateTentativeCommit), NOT REJECT!
    assert!(matches!(
        bob.validate_tentative_commit_and_sign_ack(&[0xFF, 0x00, 0x01]),
        Err(MpMlsError::CannotEvaluateTentativeCommit(_))
    ));
    assert!(matches!(
        bob.validate_tentative_commit_and_sign_ack(&add_bob.commit_bytes), // epoch 0 commit while Bob is at epoch 1!
        Err(MpMlsError::CannotEvaluateTentativeCommit(_))
    ));

    // Also missing referenced proposal -> CannotEvaluateTentativeCommit (NOT REJECT)!
    let (_, ext_rem_missing) = ds.create_external_remove(bob.own_leaf_index(), &ds_priv).unwrap();
    alice.apply_proposal(&ext_rem_missing).unwrap();
    let rem_commit_missing_prop = alice.commit_pending_proposals(None).unwrap();
    assert!(matches!(
        bob.validate_tentative_commit_and_sign_ack(&rem_commit_missing_prop),
        Err(MpMlsError::CannotEvaluateTentativeCommit(_))
    ));
    alice.discard_pending_commit().unwrap();
    // Fresh DS/clients without pending removal to test confirmation_tag tamper cleanly:
    let (mut alice2, gi2) = MpMlsClient::create_room(party_id, [111u8; 8], &ds_pub, default_policy(party_id, vec![101]), alice.identity().clone()).unwrap();
    let mut ds2 = MpMlsPublicDs::bootstrap_epoch0(party_id, alice2.group_id(), ds_pub, &gi2).unwrap();
    let frag2 = InviteFragmentV2 {
        group_id: alice2.group_id(), invite_id: 2, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xB2; 32],
    };
    let sec2 = frag2.derive_secrets().unwrap();
    alice2.register_active_invite(InviteRecordV1 {
        invite_id: 2, invite_epoch: 0, max_uses: 2, expires_at_s: frag2.expires_at_s,
        inviter_root_pk: frag2.inviter_root_pk, member_join_mac_key: sec2.member_join_mac_key,
    });
    let mut bob2_prov = MpCryptoProvider::new();
    let (bob2_kp, bob2_ref) = generate_single_use_key_package(bob.identity(), &bob2_prov).unwrap();
    let bob2_proof = compute_join_proof(&sec2.member_join_mac_key, &alice2.group_id(), 2, 0, frag2.expires_at_s, 202, 2001, &bob2_ref).unwrap();
    let add_bob2 = alice2.commit_add_member_with_invite(&bob2_kp, 2, &bob2_proof, now_s, false).unwrap();
    ds2.stage_tentative_commit(&add_bob2.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice2.apply_finalized_commit(&add_bob2.commit_bytes, now_s).unwrap();
    let mut bob2 = MpMlsClient::join_from_welcome(
        &add_bob2.welcome_bytes, &add_bob2.welcome_auth, &sec2.member_join_mac_key, &bob2_ref,
        alice2.group_id(), party_id, &ds_pub, 0x03, 0, &frag2.inviter_root_pk, bob.identity().clone(), &mut bob2_prov,
    ).unwrap();

    let good_commit = alice2.commit_self_update(None).unwrap();
    let orig_tag = extract_commit_confirmation_tag(&good_commit).unwrap();
    let tag_pos = good_commit.windows(32).position(|w| w == orig_tag).unwrap();
    let mut tampered_commit = good_commit.clone();
    tampered_commit[tag_pos] ^= 0xFF;

    let staged_outcome = ds2.stage_tentative_commit(&tampered_commit, 1001, &[202], now_s, 5).unwrap();
    assert!(matches!(staged_outcome, QuorumOutcome::Pending { .. }));

    let bob_reject = bob2.validate_tentative_commit_and_sign_ack(&tampered_commit).unwrap();
    assert_eq!(bob_reject.status, AckStatus::Reject);
    assert!(bob_reject.epoch_auth_hash.is_none());

    // Verify Spec v3.1 exact `"mp-mls-ack-v1:"` signature bytes independently!
    let mut expected_msg = Vec::new();
    expected_msg.extend_from_slice(b"mp-mls-ack-v1:");
    expected_msg.extend_from_slice(&alice2.group_id());
    expected_msg.extend_from_slice(&1u64.to_be_bytes());
    expected_msg.extend_from_slice(&2u64.to_be_bytes());
    expected_msg.extend_from_slice(&mp_mls::sha256(&tampered_commit));
    expected_msg.push(AckStatus::Reject as u8);
    expected_msg.extend_from_slice(&[0u8; 32]);
    verify_ed25519_strict(
        &bob2.identity().cred.binding.body.mls_sig_pubkey,
        &expected_msg,
        &bob_reject.ack_sig,
    )
    .expect("ACK signature MUST match Spec v3.1 mp-mls-ack-v1: exact layout");

    let discard = ds2.record_commit_ack(&bob_reject, now_s).unwrap();
    assert!(matches!(discard, QuorumOutcome::Discarded { committer_device_id: 1001, .. }));
    assert!(!ds2.has_tentative_commit());
    assert_eq!(ds2.proposal_count(), 0, "REJECT MUST NOT auto-remove committer!");

    // Honest commit still advances cleanly!
    ds2.stage_tentative_commit(&good_commit, 1001, &[202], now_s, 5).unwrap();
    let bob_ok = bob2.validate_tentative_commit_and_sign_ack(&good_commit).unwrap();
    assert_eq!(bob_ok.status, AckStatus::Ok);
    assert!(matches!(
        ds2.record_commit_ack(&bob_ok, now_s).unwrap(),
        QuorumOutcome::Finalized { new_epoch: 2, .. }
    ));
    alice2.apply_finalized_commit(&good_commit, now_s).unwrap();
    bob2.apply_finalized_commit(&good_commit, now_s).unwrap();
    assert_eq!(alice2.epoch_authenticator(), bob2.epoch_authenticator());
}

/// Vector #12: `MpAppAadV1` spoofing, `msg_class` mismatch, and non-zero padding rejected cleanly.
#[test]
fn neg_12_app_aad_spoofing_sender_device_id_and_msg_class_mismatch() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xCC);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [12u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xC0; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let mut bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    let spoofed_aad = MpAppAadV1 {
        party_id, mls_epoch: 1, sender_device_id: 2001, device_epoch_seq: 0, msg_class: MsgClass::DurableChat,
    }.encode().unwrap();
    let (padded_ok, _) = MpAppPayloadV1 {
        msg_class: MsgClass::DurableChat, inner_msg_id: [1; 16], body: b"spoofed".to_vec(),
    }.encode_padded().unwrap();
    let alice_signer = alice.identity().openmls_signer();
    let spoofed_wire = {
        let (grp, prov) = alice.raw_group_and_provider_mut();
        grp.set_aad(spoofed_aad.to_vec());
        grp.create_message(prov, &alice_signer, &padded_ok).unwrap().tls_serialize_detached().unwrap()
    };
    assert!(matches!(bob.decrypt_app_message(&spoofed_wire), Err(MpMlsError::AadMismatch(_))));

    let honest_aad_chat = MpAppAadV1 {
        party_id, mls_epoch: 1, sender_device_id: 1001, device_epoch_seq: 1, msg_class: MsgClass::DurableChat,
    }.encode().unwrap();
    let (padded_ephem, _) = MpAppPayloadV1 {
        msg_class: MsgClass::EphemeralStatus, inner_msg_id: [2; 16], body: b"class-mismatch".to_vec(),
    }.encode_padded().unwrap();
    let mismatch_wire = {
        let (grp, prov) = alice.raw_group_and_provider_mut();
        grp.set_aad(honest_aad_chat.to_vec());
        grp.create_message(prov, &alice_signer, &padded_ephem).unwrap().tls_serialize_detached().unwrap()
    };
    assert!(matches!(bob.decrypt_app_message(&mismatch_wire), Err(MpMlsError::AadMismatch(_))));

    let mut bad_pad = padded_ok.clone();
    *bad_pad.last_mut().unwrap() = 0x01;
    let bad_pad_wire = {
        let (grp, prov) = alice.raw_group_and_provider_mut();
        grp.set_aad(honest_aad_chat.to_vec());
        grp.create_message(prov, &alice_signer, &bad_pad).unwrap().tls_serialize_detached().unwrap()
    };
    assert!(matches!(bob.decrypt_app_message(&bad_pad_wire), Err(MpMlsError::InvalidAppPayload(_))));

    let honest = alice.encrypt_app_message([3; 16], MsgClass::DurableChat, b"still works", now_s).unwrap();
    assert_eq!(bob.decrypt_app_message(&honest.wire_bytes).unwrap().body, b"still works");
}

/// Vector #13: PCS 500-frame threshold, 900-frame hard stop (`FrameLimitExceeded`),
/// oversized forward jump `> 1024`, and skipped-key replay rejection.
#[test]
fn neg_13_frame_limits_900_hard_stop_forward_jump_gt_1024_and_skipped_key_replay() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xDD);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [13u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xD0; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let mut bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    // Send 900 frames via honest `encrypt_app_message`: PCS advisory triggers at 500, hard stop at 900!
    let mut msgs = Vec::with_capacity((MP_MAX_FORWARD_DISTANCE as usize) + 2);
    for i in 0..(MP_MAX_FRAMES_PER_EPOCH as usize) {
        if i == (MP_PCS_UPDATE_FRAME_THRESHOLD as usize) {
            assert!(alice.needs_pcs_self_update());
        }
        let mut id = [0u8; 16];
        id[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        let entry = alice.encrypt_app_message(id, MsgClass::EphemeralStatus, b"ping", now_s).unwrap();
        msgs.push(entry.wire_bytes);
    }
    // 901st frame MUST fail with FrameLimitExceeded (Spec v3.1 §7.2 / Astra §6)!
    assert!(matches!(
        alice.encrypt_app_message([0xFF; 16], MsgClass::DurableChat, b"over 900", now_s),
        Err(MpMlsError::FrameLimitExceeded { sent: 900, max: 900 })
    ));

    // Malicious raw sender crafts generations 900..=1025 bypassing client 900-frame cap to test Bob's 1024 guard!
    let alice_signer = alice.identity().openmls_signer();
    for i in (MP_MAX_FRAMES_PER_EPOCH as usize)..((MP_MAX_FORWARD_DISTANCE as usize) + 2) {
        let mut id = [0u8; 16];
        id[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        let aad = MpAppAadV1 {
            party_id, mls_epoch: 1, sender_device_id: 1001, device_epoch_seq: i as u64,
            msg_class: MsgClass::EphemeralStatus,
        }.encode().unwrap();
        let (padded, _) = MpAppPayloadV1::encode_padded_slice(MsgClass::EphemeralStatus, id, b"ping").unwrap();
        let wire = {
            let (grp, prov) = alice.raw_group_and_provider_mut();
            grp.set_aad(aad.to_vec());
            grp.create_message(prov, &alice_signer, &padded).unwrap().tls_serialize_detached().unwrap()
        };
        msgs.push(wire);
    }

    assert!(bob.decrypt_app_message(&msgs[1025]).is_err(), "forward jump > 1024 MUST be rejected");
    assert!(bob.decrypt_app_message(&msgs[10]).is_ok());
    assert!(bob.decrypt_app_message(&msgs[5]).is_ok());
    assert!(bob.decrypt_app_message(&msgs[5]).is_err(), "replaying skipped key MUST be rejected");
}

/// Vector #14: Exact bucket overflow (`> 23,776 B`) rejected BEFORE OpenMLS `SecretTree` ratchet advances!
/// Strong oracle (Astra §6): receiver configured with `out_of_order_tolerance = 0, maximum_forward_distance = 0`
/// can ONLY decrypt generation 0 — proves the underlying MLS SecretTree generation did NOT advance!
#[test]
fn neg_14_exact_bucket_overflow_rejected_before_mls_secret_tree_ratchet_advances() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xEE);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [14u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xE0; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();

    // Join raw OpenMLS group for Bob with `maximum_forward_distance = 0, out_of_order_tolerance = 0`!
    // This strict oracle can ONLY decrypt MLS SecretTree generation `0` (generation 1+ fails with TooDistantInTheFuture)!
    let strict_gen0_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(0)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(0, 0))
        .build();
    let welcome = match MlsMessageIn::tls_deserialize_exact_bytes(&add_bob.welcome_bytes).unwrap().extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => unreachable!(),
    };
    let mut strict_bob_group = StagedWelcome::build_from_welcome(&bob_prov, &strict_gen0_cfg, welcome)
        .unwrap()
        .skip_lifetime_validation()
        .build()
        .unwrap()
        .into_group(&bob_prov)
        .unwrap();

    // Oversize payload (23,777 B = MAX_APP_BODY_BYTES + 1) -> MUST REJECT before SecretTree ratchet advances!
    let oversize = vec![0xFFu8; MAX_APP_BODY_BYTES + 1];
    assert!(matches!(
        alice.encrypt_app_message([0x01; 16], MsgClass::DurableChat, &oversize, now_s),
        Err(MpMlsError::PayloadExceedsMaxBucket)
    ));
    assert_eq!(alice.total_sent_frames_in_epoch(), 0);

    // Exact max payload (23,776 B) -> hits exact 24,000 B wire bucket at MLS generation 0!
    let exact_max = vec![0x77u8; MAX_APP_BODY_BYTES];
    let out = alice
        .encrypt_app_message([0x02; 16], MsgClass::DurableChat, &exact_max, now_s)
        .expect("exact max succeeds");
    assert_eq!(out.wire_bytes.len(), 24_000);
    assert_eq!(out.device_epoch_seq, 0);

    // Strict gen-0-only oracle MUST decrypt this frame (proving MLS generation == 0, NOT 1)!
    let proto_msg = MlsMessageIn::tls_deserialize_exact_bytes(&out.wire_bytes)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = strict_bob_group
        .process_message(&bob_prov, proto_msg)
        .expect("strict gen-0-only oracle MUST decrypt — proves SecretTree generation did NOT advance!");
    let app = match processed.into_content() {
        openmls::prelude::ProcessedMessageContent::ApplicationMessage(a) => a.into_bytes(),
        _ => unreachable!(),
    };
    assert_eq!(MpAppPayloadV1::decode_padded(&app).unwrap().body, exact_max);
}

/// Vector #15: Epoch-stale requeue `inner_msg_id` dedup AND 120-second `prune_past_epochs(now_s)` purge!
#[test]
fn neg_15_epoch_stale_requeue_dedup_and_120s_past_epoch_purge() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xF1);
    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [15u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xF0; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let mut bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    // Alice encrypts 2 messages in Epoch 1.
    let id_1 = [0x42u8; 16];
    let outbox_e1 = alice.encrypt_app_message(id_1, MsgClass::DurableChat, b"important order", now_s).unwrap();
    let outbox_e1_late = alice.encrypt_app_message([0x43u8; 16], MsgClass::DurableChat, b"too late", now_s).unwrap();

    // Epoch advances 1 -> 2 at `now_s + 10`.
    let upd_commit = bob.commit_self_update(None).unwrap();
    bob.apply_finalized_commit(&upd_commit, now_s + 10).unwrap();
    alice.apply_finalized_commit(&upd_commit, now_s + 10).unwrap();

    // At `now_s + 60` (< 120s), past epoch 1 is STILL retained -> Bob decrypts `outbox_e1`!
    assert_eq!(bob.prune_past_epochs(now_s + 60).unwrap(), 0);
    let dec1 = bob.decrypt_app_message(&outbox_e1.wire_bytes).expect("past epoch decrypt within 120s");
    assert_eq!(dec1.epoch, 1);
    assert!(!dec1.is_duplicate);

    // Requeue in Epoch 2 preserves `inner_msg_id` and deduplicates cleanly!
    let outbox_e2 = alice.requeue_stale_outbox_entry(&outbox_e1, now_s + 60).unwrap();
    let dec2 = bob.decrypt_app_message(&outbox_e2.wire_bytes).unwrap();
    assert!(dec2.is_duplicate);

    // At `now_s + 10 + MP_PAST_EPOCH_RETENTION_SECS` (120s elapsed), `prune_past_epochs` purges Epoch 1 secrets!
    assert_eq!(bob.prune_past_epochs(now_s + 10 + MP_PAST_EPOCH_RETENTION_SECS).unwrap(), 1);
    assert!(
        bob.decrypt_app_message(&outbox_e1_late.wire_bytes).is_err(),
        "past epoch secrets older than 120s MUST be purged!"
    );
}

/// Vector #16: Account-scoped quorum rules, surviving sibling of partially-removed account CAN vote,
/// timeout with `>= 1` matching `OK` PROMOTES to `Finalized`, and timeout with `0 OK` DISCARDS!
#[test]
fn neg_16_account_scoped_quorum_partial_removal_and_timeout_promotion() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0xF6);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let charlie_acct = TestAccount::new(303, 0xC1, CustodyMode::SelfCustody);

    let alice_d1_pk = SigningKey::from_bytes(&[0xA2; 32]).verifying_key().to_bytes();
    let alice_d2_pk = SigningKey::from_bytes(&[0xA3; 32]).verifying_key().to_bytes();
    let alice_shared_list = AccountDeviceListV1::sign(
        101,
        1,
        1,
        now_s - 10,
        now_s + 20 * 86_400,
        vec![
            ActiveDeviceEntryV1 { device_id: 1001, device_gen: 1, mls_sig_pubkey: alice_d1_pk },
            ActiveDeviceEntryV1 { device_id: 1002, device_gen: 1, mls_sig_pubkey: alice_d2_pk },
        ],
        &alice_acct.root_sk,
    )
    .unwrap();
    let alice_d1 = alice_acct.mint_device_with_list(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400, alice_shared_list.clone());
    let alice_d2 = alice_acct.mint_device_with_list(1002, 0xA3, 1, ClientClass::Outpost, false, now_s - 10, now_s + 86_400, alice_shared_list);

    let bob_d1_pk = SigningKey::from_bytes(&[0xB2; 32]).verifying_key().to_bytes();
    let bob_d2_pk = SigningKey::from_bytes(&[0xB3; 32]).verifying_key().to_bytes();
    let bob_shared_list = AccountDeviceListV1::sign(
        202,
        1,
        1,
        now_s - 10,
        now_s + 20 * 86_400,
        vec![
            ActiveDeviceEntryV1 { device_id: 2001, device_gen: 1, mls_sig_pubkey: bob_d1_pk },
            ActiveDeviceEntryV1 { device_id: 2002, device_gen: 1, mls_sig_pubkey: bob_d2_pk },
        ],
        &bob_acct.root_sk,
    )
    .unwrap();
    let bob_d1 = bob_acct.mint_device_with_list(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400, bob_shared_list.clone());
    let bob_d2 = bob_acct.mint_device_with_list(2002, 0xB3, 1, ClientClass::Outpost, false, now_s - 10, now_s + 86_400, bob_shared_list);
    let (charlie_d1, _) = charlie_acct.mint_device(3001, 0xC2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice1, gi) = MpMlsClient::create_room(party_id, [16u8; 8], &ds_pub, policy, alice_d1).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice1.group_id(), ds_pub, &gi).unwrap();

    let frag = InviteFragmentV2 {
        group_id: alice1.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xF5; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice1.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 5, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });

    // Add alice_d2, bob_d1, bob_d2, charlie_d1.
    let mut a2_prov = MpCryptoProvider::new();
    let (a2_kp, a2_ref) = generate_single_use_key_package(&alice_d2, &a2_prov).unwrap();
    let a2_proof = compute_join_proof(&sec.member_join_mac_key, &alice1.group_id(), 1, 0, frag.expires_at_s, 101, 1002, &a2_ref).unwrap();
    let add_a2 = alice1.commit_add_member_with_invite(&a2_kp, 1, &a2_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_a2.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice1.apply_finalized_commit(&add_a2.commit_bytes, now_s).unwrap();
    let mut alice2 = MpMlsClient::join_from_welcome(
        &add_a2.welcome_bytes, &add_a2.welcome_auth, &sec.member_join_mac_key, &a2_ref,
        alice1.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, alice_d2, &mut a2_prov,
    ).unwrap();

    let mut b1_prov = MpCryptoProvider::new();
    let (b1_kp, b1_ref) = generate_single_use_key_package(&bob_d1, &b1_prov).unwrap();
    let b1_proof = compute_join_proof(&sec.member_join_mac_key, &alice1.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &b1_ref).unwrap();
    let add_b1 = alice1.commit_add_member_with_invite(&b1_kp, 1, &b1_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_b1.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice1.apply_finalized_commit(&add_b1.commit_bytes, now_s).unwrap();
    alice2.apply_finalized_commit(&add_b1.commit_bytes, now_s).unwrap();
    let mut bob1 = MpMlsClient::join_from_welcome(
        &add_b1.welcome_bytes, &add_b1.welcome_auth, &sec.member_join_mac_key, &b1_ref,
        alice1.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_d1, &mut b1_prov,
    ).unwrap();

    let mut b2_prov = MpCryptoProvider::new();
    let (b2_kp, b2_ref) = generate_single_use_key_package(&bob_d2, &b2_prov).unwrap();
    let b2_proof = compute_join_proof(&sec.member_join_mac_key, &alice1.group_id(), 1, 0, frag.expires_at_s, 202, 2002, &b2_ref).unwrap();
    let add_b2 = alice1.commit_add_member_with_invite(&b2_kp, 1, &b2_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_b2.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice1.apply_finalized_commit(&add_b2.commit_bytes, now_s).unwrap();
    alice2.apply_finalized_commit(&add_b2.commit_bytes, now_s).unwrap();
    bob1.apply_finalized_commit(&add_b2.commit_bytes, now_s).unwrap();
    let mut bob2 = MpMlsClient::join_from_welcome(
        &add_b2.welcome_bytes, &add_b2.welcome_auth, &sec.member_join_mac_key, &b2_ref,
        alice1.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_d2, &mut b2_prov,
    ).unwrap();

    let mut c1_prov = MpCryptoProvider::new();
    let (c1_kp, c1_ref) = generate_single_use_key_package(&charlie_d1, &c1_prov).unwrap();
    let c1_proof = compute_join_proof(&sec.member_join_mac_key, &alice1.group_id(), 1, 0, frag.expires_at_s, 303, 3001, &c1_ref).unwrap();
    let add_c1 = alice1.commit_add_member_with_invite(&c1_kp, 1, &c1_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_c1.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice1.apply_finalized_commit(&add_c1.commit_bytes, now_s).unwrap();
    alice2.apply_finalized_commit(&add_c1.commit_bytes, now_s).unwrap();
    bob1.apply_finalized_commit(&add_c1.commit_bytes, now_s).unwrap();
    bob2.apply_finalized_commit(&add_c1.commit_bytes, now_s).unwrap();
    let _charlie1 = MpMlsClient::join_from_welcome(
        &add_c1.welcome_bytes, &add_c1.welcome_auth, &sec.member_join_mac_key, &c1_ref,
        alice1.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, charlie_d1, &mut c1_prov,
    ).unwrap();

    // 1. Alice1 commits with online electorate [202, 303]:
    let c = alice1.commit_self_update(None).unwrap();
    ds.stage_tentative_commit(&c, 1001, &[202, 303], now_s, 5).unwrap();

    // Alice2 (same account 101) CANNOT vote!
    let a2_ack = alice2.validate_tentative_commit_and_sign_ack(&c).unwrap();
    assert!(matches!(ds.record_commit_ack(&a2_ack, now_s), Err(MpMlsError::InvalidCommitAck(_))));

    // Bob1 AND Bob2 together count as ONLY 1 account!
    let b1_ack = bob1.validate_tentative_commit_and_sign_ack(&c).unwrap();
    let b2_ack = bob2.validate_tentative_commit_and_sign_ack(&c).unwrap();
    assert!(matches!(
        ds.record_commit_ack(&b1_ack, now_s).unwrap(),
        QuorumOutcome::Pending { acked_accounts: 1, eligible_online_accounts: 2 }
    ));
    assert!(matches!(
        ds.record_commit_ack(&b2_ack, now_s).unwrap(),
        QuorumOutcome::Pending { acked_accounts: 1, eligible_online_accounts: 2 }
    ));

    // Conflicting hash from Bob2 discards cleanly!
    let bad_b2_ack = CommitAckV1::sign(
        alice1.group_id(), 4, 5, mp_mls::sha256(&c), 202, 2002, AckStatus::Ok,
        Some(hash_epoch_authenticator_for_ack(b"wrong-authenticator")),
        &bob2.identity().device_sk,
    ).unwrap();
    assert!(matches!(
        ds.record_commit_ack(&bad_b2_ack, now_s).unwrap(),
        QuorumOutcome::Discarded { committer_device_id: 1001, .. }
    ));

    // 2. Timeout with 0 OKs -> DISCARDS!
    ds.stage_tentative_commit(&c, 1001, &[202, 303], now_s, 5).unwrap();
    assert!(matches!(
        ds.expire_tentative_if_overdue(now_s + 6).unwrap(),
        Some(QuorumOutcome::Discarded { committer_device_id: 1001, .. })
    ));

    // 3. Timeout with >= 1 matching OK (Bob voted, Charlie hung) -> PROMOTES TO FINALIZED (Spec v3.1 §5.2)!
    ds.stage_tentative_commit(&c, 1001, &[202, 303], now_s, 5).unwrap();
    assert!(matches!(
        ds.record_commit_ack(&b1_ack, now_s).unwrap(),
        QuorumOutcome::Pending { acked_accounts: 1, eligible_online_accounts: 2 }
    ));
    assert!(matches!(
        ds.expire_tentative_if_overdue(now_s + 6).unwrap(),
        Some(QuorumOutcome::Finalized { new_epoch: 5, .. })
    ));
    alice1.apply_finalized_commit(&c, now_s + 6).unwrap();
    bob1.apply_finalized_commit(&c, now_s + 6).unwrap();
    bob2.apply_finalized_commit(&c, now_s + 6).unwrap();

    // 4. Removing ONLY bob_d2 preserves surviving sibling bob_d1's voting right for account 202 (Astra §5)!
    let (_, ext_rem_b2) = ds.create_external_remove(bob2.own_leaf_index(), &ds_priv).unwrap();
    alice1.apply_proposal(&ext_rem_b2).unwrap();
    bob1.apply_proposal(&ext_rem_b2).unwrap();
    let rem_b2_commit = alice1.commit_pending_proposals(None).unwrap();
    assert!(matches!(
        ds.stage_tentative_commit(&rem_b2_commit, 1001, &[202], now_s + 10, 5).unwrap(),
        QuorumOutcome::Pending { acked_accounts: 0, eligible_online_accounts: 1 }
    ));
    let b1_rem_ack = bob1.validate_tentative_commit_and_sign_ack(&rem_b2_commit).unwrap();
    assert!(matches!(
        ds.record_commit_ack(&b1_rem_ack, now_s + 10).unwrap(),
        QuorumOutcome::Finalized { new_epoch: 6, .. }
    ));
}

/// Vector #17: Local policy evaluation detects revoked device list, expired binding, expired `0xFF02`
/// device list, AND `encrypt_app_message` enforces `should_block_send()`!
#[test]
fn neg_17_local_policy_flags_revoked_expired_and_blocks_encryption() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xF7);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 3600);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [17u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xF7; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();

    // At `now_s`, everything is clean and encryption works!
    let clean = alice.evaluate_local_policy(Some(now_s)).unwrap();
    assert!(!clean.should_block_send());
    assert!(alice.encrypt_app_message([1; 16], MsgClass::DurableChat, b"ok", now_s).is_ok());

    // At `now_s + 7200`, Bob's 1h binding is expired -> `should_block_send() == true` AND encrypt blocked!
    let expired = alice.evaluate_local_policy(Some(now_s + 7200)).unwrap();
    assert_eq!(expired.expired_binding_leaves.len(), 1);
    assert!(expired.should_block_send());
    assert!(matches!(
        alice.encrypt_app_message([2; 16], MsgClass::DurableChat, b"blocked", now_s + 7200),
        Err(MpMlsError::SendBlockedByLocalPolicy(_))
    ));

    // At `now_s + 21 * 86_400`, both bindings AND 20-day 0xFF02 device lists are expired!
    let expired_lists = alice.evaluate_local_policy(Some(now_s + 21 * 86_400)).unwrap();
    assert_eq!(expired_lists.expired_list_leaves.len(), 2);

    // Bob's root publishes AccountDeviceListV1 v2 revoking device 2001 -> Alice observes it -> send-block!
    let revoked_list = AccountDeviceListV1::sign(202, 1, 2, now_s, now_s + 86_400, vec![], &bob_acct.root_sk).unwrap();
    alice.observe_device_list(revoked_list, Some(now_s)).unwrap();
    let report = alice.evaluate_local_policy(Some(now_s)).unwrap();
    assert!(report.should_block_send());
    assert_eq!(report.pending_removal_leaves.len(), 1);
    assert!(matches!(
        alice.encrypt_app_message([3; 16], MsgClass::DurableChat, b"blocked", now_s),
        Err(MpMlsError::SendBlockedByLocalPolicy(_))
    ));
}

/// Vector #18: Honest clone detection (Fable H3 / Astra §6):
/// - Unverified `OwnPrivateMessage` echo returns `OwnPrivateMessageEcho` WITHOUT freezing honest sender!
/// - Unauthored **Commit** claiming our own leaf sets `cloned_device_key_suspected = true` BEFORE
///   OpenMLS `OwnCommitMismatch` and suspends outbound encryption!
#[test]
fn neg_18_clone_detection_commit_vs_unverified_own_private_message_echo() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0xF8);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [18u8; 8], &ds_pub, policy, alice_id).unwrap();
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0xF8; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 2, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();

    // 1. Receiving an echoed/spoofed `OwnPrivateMessage` MUST return `OwnPrivateMessageEcho`
    //    and MUST NOT suspend honest Alice (prevents DS unverified-echo DoS; Astra §6)!
    let own_msg = alice.encrypt_app_message([0x01; 16], MsgClass::DurableChat, b"hi", now_s).unwrap();
    assert!(matches!(
        alice.decrypt_app_message(&own_msg.wire_bytes),
        Err(MpMlsError::OwnPrivateMessageEcho)
    ));
    assert!(!alice.cloned_device_key_suspected());
    assert!(alice.encrypt_app_message([0x02; 16], MsgClass::DurableChat, b"still active", now_s).is_ok());

    // 2. Forged/unsigned Commit claiming Alice's own leaf with corrupted Ed25519 signature (P0-9):
    //    MUST be rejected cleanly (`InvalidSignature`) WITHOUT flagging `cloned_device_key_suspected`!
    let cloned_commit = alice.commit_self_update(None).unwrap();
    // Discard local pending commit so Alice has NO matching `pending_commit_meta`, simulating a clone!
    alice.discard_pending_commit().unwrap();

    let mut forged_commit = cloned_commit.clone();
    // Flip a bit inside the Ed25519 signature region of `FramedContentAuthData` (before the
    // 32-byte confirmation_tag + 32-byte membership_tag) so TLS framing and header fields
    // (`group_id`, `epoch`, `sender = own_leaf_index`, `content_type = Commit`) remain valid
    // while cryptographic signature verification fails!
    let sig_flip_idx = forged_commit.len() - 80;
    forged_commit[sig_flip_idx] ^= 0xff;
    let parsed_forged = MlsMessageIn::tls_deserialize_exact_bytes(&forged_commit)
        .expect("forged PublicMessage must still deserialize");
    match parsed_forged.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => {
            assert_eq!(pm.group_id().as_slice(), alice.group_id());
            assert_eq!(pm.epoch().as_u64(), alice.epoch());
            assert_eq!(pm.sender(), &Sender::Member(alice.own_leaf_index()));
        }
        other => panic!("expected PublicMessage, got {other:?}"),
    }
    assert!(matches!(
        alice.apply_finalized_commit(&forged_commit, now_s),
        Err(MpMlsError::InvalidSignature)
    ));
    assert!(
        !alice.cloned_device_key_suspected(),
        "forged PublicMessage with bad signature must NEVER set cloned_device_key_suspected"
    );
    assert!(
        alice
            .encrypt_app_message([0x03; 16], MsgClass::DurableChat, b"not DoSed", now_s)
            .is_ok()
    );

    // 3. Receiving an authentically signed unauthored Commit from Alice's own leaf (genuine cloned key!)
    //    MUST verify signature, catch it BEFORE OpenMLS `OwnCommitMismatch`, set
    //    `cloned_device_key_suspected`, and block sends!
    assert!(matches!(
        alice.apply_finalized_commit(&cloned_commit, now_s),
        Err(MpMlsError::ClonedDeviceKeySuspected)
    ));
    assert!(alice.cloned_device_key_suspected());
    assert!(matches!(
        alice.encrypt_app_message([0xAA; 16], MsgClass::DurableChat, b"blocked", now_s),
        Err(MpMlsError::ClonedDeviceKeySuspected)
    ));
}

/// Vector #19: RFC 9420 §7.2 `LeafNode.capabilities` omits ALL default extensions & proposals (Astra §3).
#[test]
fn neg_19_rfc9420_leaf_capabilities_omit_defaults_and_advertise_0xff01_0xff02() {
    let caps = leaf_capabilities();
    assert_eq!(
        caps.extensions(),
        &[
            ExtensionType::Unknown(MP_ROOM_POLICY_EXT_TYPE),
            ExtensionType::Unknown(MP_LEAF_DEVICE_LIST_EXT_TYPE),
        ]
    );
    assert!(caps.proposals().is_empty(), "RFC 9420 §7.2 forbids default proposals in LeafNode.capabilities");
    assert!(!caps.extensions().contains(&ExtensionType::RatchetTree));
    assert!(!caps.extensions().contains(&ExtensionType::ExternalSenders));
    assert!(!caps.extensions().contains(&ExtensionType::RequiredCapabilities));
    assert!(!caps.extensions().contains(&ExtensionType::ApplicationId));
    assert!(!caps.extensions().contains(&ExtensionType::ExternalPub));
}

/// Vector #20: DS wall-clock admission on Add & UpdatePath, `create_external_remove` aborting in-flight
/// tentative commit (Fable H6), DS snapshot preserving tentative commit + rejecting malicious `u32::MAX`
/// counts / duplicate / unsorted keys without OOM/panic (Fable H7), and catch-up page limit bounds.
#[test]
fn neg_20_ds_admission_revocation_race_snapshot_safety_and_catchup_limits() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (ds_priv, ds_pub) = ds_keypair(0xD2);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let charlie_acct = TestAccount::new(303, 0xC1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (charlie_id, _) = charlie_acct.mint_device(3001, 0xC2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 60);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, gi) = MpMlsClient::create_room(party_id, [20u8; 8], &ds_pub, policy, alice_id).unwrap();
    let mut ds = MpMlsPublicDs::bootstrap_epoch0(party_id, alice.group_id(), ds_pub, &gi).unwrap();

    // Catch-up page limits: 0 and 33 MUST reject!
    assert!(matches!(ds.get_catchup_commits(0, 0), Err(MpMlsError::InvalidCatchupLimit(0))));
    assert!(matches!(ds.get_catchup_commits(0, 33), Err(MpMlsError::InvalidCatchupLimit(33))));

    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0x20; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 5, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });

    // Add Bob to reach epoch 1.
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();
    let add_bob = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    ds.stage_tentative_commit(&add_bob.commit_bytes, 1001, &[], now_s, 5).unwrap();
    alice.apply_finalized_commit(&add_bob.commit_bytes, now_s).unwrap();
    let bob = MpMlsClient::join_from_welcome(
        &add_bob.welcome_bytes, &add_bob.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();

    // 1. DS wall-clock admission check rejects Add Commit for Charlie whose binding expired at `now_s + 120` (Fable H1)!
    let ch_prov = MpCryptoProvider::new();
    let (ch_kp, ch_ref) = generate_single_use_key_package(&charlie_id, &ch_prov).unwrap();
    let ch_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 303, 3001, &ch_ref).unwrap();
    let add_ch = alice.commit_add_member_with_invite(&ch_kp, 1, &ch_proof, now_s, false).unwrap();
    assert!(matches!(
        ds.stage_tentative_commit(&add_ch.commit_bytes, 1001, &[202], now_s + 120, 5),
        Err(MpMlsError::NotValidAtAdmissionTime { .. })
    ));
    alice.discard_pending_commit().unwrap();

    // 2. Tentative commit snapshot preservation across DO hibernation + `create_external_remove` aborting tentative (Fable H6)!
    let upd = alice.commit_self_update(None).unwrap();
    ds.stage_tentative_commit(&upd, 1001, &[202], now_s, 10).unwrap();
    assert!(ds.has_tentative_commit());

    // Export and re-import DS snapshot WITH tentative commit in flight!
    let snap_with_tentative = ds.export_snapshot().unwrap();
    ds = MpMlsPublicDs::import_snapshot(&snap_with_tentative).unwrap();
    assert!(ds.has_tentative_commit(), "snapshot MUST preserve in-flight tentative commit");

    // Wrong ds_privkey rejected by create_external_remove!
    assert!(matches!(
        ds.create_external_remove(bob.own_leaf_index(), &[0xFF; 32]),
        Err(MpMlsError::InvalidPublicKey)
    ));

    // Real revocation arrives during voting -> immediately aborts tentative commit and bumps roster_rev!
    let prev_rev = ds.roster_rev();
    let (_, ext_rem) = ds.create_external_remove(bob.own_leaf_index(), &ds_priv).unwrap();
    assert!(!ds.has_tentative_commit(), "create_external_remove MUST abort in-flight tentative commit");
    assert_eq!(ds.roster_rev(), prev_rev + 1);

    // Room is NOT deadlocked: Alice discards old commit, applies ext_rem, commits removal cleanly!
    alice.discard_pending_commit().unwrap();
    alice.apply_proposal(&ext_rem).unwrap();
    let rem_commit = alice.commit_pending_proposals(None).unwrap();
    assert!(matches!(
        ds.stage_tentative_commit(&rem_commit, 1001, &[], now_s, 5).unwrap(),
        QuorumOutcome::Finalized { new_epoch: 2, .. }
    ));
    assert!(!ds.mls_rekey_required());

    // 3. Malicious storage binary with `count = u32::MAX` -> TruncatedInput without OOM/panic (Fable H7)!
    let malicious_storage = [0xFFu8, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01];
    assert!(matches!(
        MpCryptoProvider::import_storage_binary(&malicious_storage),
        Err(MpMlsError::TruncatedInput)
    ));

    // Duplicate key in storage binary -> DuplicateOrUnsortedStorageKey!
    let mut dup_storage = Vec::new();
    dup_storage.extend_from_slice(&2u32.to_be_bytes());
    for _ in 0..2 {
        dup_storage.extend_from_slice(&1u32.to_be_bytes());
        dup_storage.extend_from_slice(&1u32.to_be_bytes());
        dup_storage.push(b'a');
        dup_storage.push(b'x');
    }
    assert!(matches!(
        MpCryptoProvider::import_storage_binary(&dup_storage),
        Err(MpMlsError::DuplicateOrUnsortedStorageKey)
    ));

    // Malicious DS snapshot with `rem_count = u32::MAX` -> TruncatedInput without OOM/panic!
    let mut bad_snap = snap_with_tentative[..106].to_vec(); // up through mls_rekey_required
    bad_snap.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        MpMlsPublicDs::import_snapshot(&bad_snap),
        Err(MpMlsError::TruncatedInput)
    ));
    let _ = bob.epoch();
}

/// Vector #21: Deferred pending-commit metadata rollback on `discard_pending_commit` (Fable H5 & M2):
/// discarding a pending Add or self-Update restores `uses_seen`, `consumed_kp_refs`, and `self.identity`!
#[test]
fn neg_21_discard_pending_commit_rolls_back_invite_uses_kp_ref_and_identity() {
    let party_id = 42u64;
    let now_s = 1_750_000_000u64;
    let (_ds_priv, ds_pub) = ds_keypair(0x21);

    let alice_acct = TestAccount::new(101, 0xA1, CustodyMode::SelfCustody);
    let bob_acct = TestAccount::new(202, 0xB1, CustodyMode::SelfCustody);
    let (alice_id, _) = alice_acct.mint_device(1001, 0xA2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);
    let (bob_id, _) = bob_acct.mint_device(2001, 0xB2, 1, ClientClass::Blackbird, false, now_s - 10, now_s + 86_400);

    let policy = default_policy(party_id, vec![101]);
    let (mut alice, _) = MpMlsClient::create_room(party_id, [21u8; 8], &ds_pub, policy, alice_id).unwrap();

    // 1. Pending self-Update with device_gen=2 -> discarded -> live identity stays device_gen=1!
    let (alice_gen2, _) = alice_acct.mint_device(1001, 0xA2, 2, ClientClass::Blackbird, false, now_s, now_s + 14 * 86_400);
    let _staged_upd = alice.commit_self_update(Some(alice_gen2)).unwrap();
    assert_eq!(alice.identity().cred.binding.body.device_gen, 1, "identity MUST NOT swap before merge!");
    alice.discard_pending_commit().unwrap();
    assert_eq!(alice.identity().cred.binding.body.device_gen, 1);

    // 2. Pending Add using single-use invite (max_uses = 1) -> discarded -> invite & kp_ref still usable!
    let frag = InviteFragmentV2 {
        group_id: alice.group_id(), invite_id: 1, invite_epoch: 0, expires_at_s: now_s + 3600,
        policy_bits: 0x03, inviter_root_pk: alice_acct.root_pk(), invite_seed: [0x21; 32],
    };
    let sec = frag.derive_secrets().unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 1, invite_epoch: 0, max_uses: 1, expires_at_s: frag.expires_at_s,
        inviter_root_pk: frag.inviter_root_pk, member_join_mac_key: sec.member_join_mac_key,
    });
    let mut bob_prov = MpCryptoProvider::new();
    let (bob_kp, bob_ref) = generate_single_use_key_package(&bob_id, &bob_prov).unwrap();
    let bob_proof = compute_join_proof(&sec.member_join_mac_key, &alice.group_id(), 1, 0, frag.expires_at_s, 202, 2001, &bob_ref).unwrap();

    let _aborted_add = alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false).unwrap();
    alice.discard_pending_commit().unwrap();

    // Retrying exact same single-use invite + KP succeeds cleanly because discard rolled them back!
    let real_add = alice
        .commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false)
        .expect("retry after discard MUST succeed");
    alice.apply_finalized_commit(&real_add.commit_bytes, now_s).unwrap();
    let bob = MpMlsClient::join_from_welcome(
        &real_add.welcome_bytes, &real_add.welcome_auth, &sec.member_join_mac_key, &bob_ref,
        alice.group_id(), party_id, &ds_pub, 0x03, 0, &frag.inviter_root_pk, bob_id, &mut bob_prov,
    ).unwrap();
    assert_eq!(alice.epoch_authenticator(), bob.epoch_authenticator());

    // Now that it ACTUALLY merged, max_uses=1 IS exhausted!
    assert!(matches!(
        alice.commit_add_member_with_invite(&bob_kp, 1, &bob_proof, now_s, false),
        Err(MpMlsError::InviteExhaustedOrExpired)
    ));
}

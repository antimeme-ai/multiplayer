use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use ed25519_dalek::{Signer, SigningKey};
use mp_protocol::{
    AccountId, DeviceId, DirectAddr, EndpointDescriptor, HttpMethod, Mp1Message,
    PartyLeaderChangeReason, PresenceVisibility, RelayPolicy, Rfc9421Request, SocketRole,
    TransportKind, build_signature_base, compute_content_digest, encode_device_cwt, encode_frame,
    parse_signature_input,
};
use mp_mls::{
    AccountDeviceListV1, AckStatus, ActiveDeviceEntryV1, ClientClass, CommitAckV1, CustodyMode,
    DeviceIdentity, InviteRecordV1, InviteSecrets, MpCryptoProvider, MpGroupId, MpMlsClient,
    MpMlsDeviceBindingBodyV1, MpMlsDeviceBindingV1, MpMlsLeafCredV1, MpMlsPublicDs,
    MpRoomPolicyExtV1, MsgClass, RootRotationStmtV1, compute_join_proof,
    generate_single_use_key_package, hash_epoch_authenticator_for_ack, sha256 as mls_sha256,
};
use mp_wasm::{
    mp_alloc, mp_dealloc, mp_mls_ds_init_public_group, mp_mls_ds_inspect_app_aad,
    mp_mls_ds_sign_external_remove, mp_mls_ds_validate_key_package, mp_mls_ds_verify_commit,
    mp_mls_ds_verify_commit_ack, mp_mls_verify_device_binding, mp_mls_verify_device_list,
    mp_mls_verify_root_rotation, mp_result_len, mp_result_ptr, mp_validate_endpoint,
    mp_validate_handle, mp_validate_mp1_client_frame, mp_validate_mp1_frame, mp_validate_pubkey,
    mp_verify_cwt, mp_verify_ed25519_strict, mp_verify_iroh_relay_auth, mp_verify_rfc9421,
};

fn read_result() -> Vec<u8> {
    let len = mp_result_len();
    let ptr = mp_result_ptr();
    unsafe { core::slice::from_raw_parts(ptr, len).to_vec() }
}

fn push_u16_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

#[test]
fn wasm_abi_entrypoints_roundtrip_and_reject_tampering() {
    let root_sk = SigningKey::from_bytes(&[7u8; 32]);
    let root_pk = root_sk.verifying_key().to_bytes();
    let dev_sk = SigningKey::from_bytes(&[42u8; 32]);
    let dev_pk = dev_sk.verifying_key().to_bytes();

    // 1. mp_validate_pubkey
    assert_eq!(unsafe { mp_validate_pubkey(root_pk.as_ptr(), root_pk.len()) }, 0);
    let mut weak = [0u8; 32];
    weak[0] = 1;
    assert_eq!(unsafe { mp_validate_pubkey(weak.as_ptr(), weak.len()) }, 3);

    // 2. mp_verify_ed25519_strict
    let msg = b"hello multiplayer.tech";
    let sig = root_sk.sign(msg).to_bytes();
    let mut raw_buf = Vec::new();
    raw_buf.extend_from_slice(&root_pk);
    raw_buf.extend_from_slice(&sig);
    raw_buf.extend_from_slice(msg);
    assert_eq!(
        unsafe { mp_verify_ed25519_strict(raw_buf.as_ptr(), raw_buf.len()) },
        0
    );
    raw_buf[96] ^= 0xff;
    assert_ne!(
        unsafe { mp_verify_ed25519_strict(raw_buf.as_ptr(), raw_buf.len()) },
        0
    );

    // 3. mp_verify_cwt
    let now_s = 1_795_430_000i64;
    let exp_s = now_s + 86_400;
    let cwt = encode_device_cwt(&root_sk, &dev_pk, now_s, exp_s).unwrap();
    let mut cwt_in = Vec::new();
    cwt_in.extend_from_slice(&root_pk);
    cwt_in.push(1);
    cwt_in.extend_from_slice(&dev_pk);
    cwt_in.extend_from_slice(&(now_s + 5).to_le_bytes());
    push_u16_bytes(&mut cwt_in, &cwt);
    assert_eq!(unsafe { mp_verify_cwt(cwt_in.as_ptr(), cwt_in.len()) }, 0);
    let res = read_result();
    assert_eq!(res.len(), 48);
    assert_eq!(i64::from_le_bytes(res[0..8].try_into().unwrap()), exp_s);
    assert_eq!(&res[16..48], &dev_pk);

    // 4. mp_verify_rfc9421
    let body = br#"{"handle":"alice"}"#;
    let cd = compute_content_digest(body);
    let nonce = "Nonce_12345678901234567890";
    let sig_in = format!(
        "mp1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-type\" \"content-digest\");created={};expires={};nonce=\"{nonce}\";keyid=\"1001.2002\";alg=\"ed25519\";tag=\"mp1\"",
        now_s - 5,
        now_s + 55
    );
    let parsed = parse_signature_input(&sig_in).unwrap();
    let req = Rfc9421Request {
        method: HttpMethod::Post,
        authority: "api.multiplayer.tech",
        path: "/v1/parties",
        query: "?",
        content_type: Some("application/json"),
        content_digest: Some(&cd),
        has_content_encoding: false,
        body,
        signature_input: &sig_in,
        signature: "",
    };
    let base = build_signature_base(&req, &parsed).unwrap();
    let sig_hdr = format!("mp1=:{}:", B64_STD.encode(dev_sk.sign(&base).to_bytes()));

    let mut rfc_in = Vec::new();
    rfc_in.extend_from_slice(&dev_pk);
    rfc_in.extend_from_slice(&now_s.to_le_bytes());
    push_u16_bytes(&mut rfc_in, b"POST");
    push_u16_bytes(&mut rfc_in, b"api.multiplayer.tech");
    push_u16_bytes(&mut rfc_in, b"api.multiplayer.tech");
    push_u16_bytes(&mut rfc_in, b"/v1/parties");
    push_u16_bytes(&mut rfc_in, b"?");
    rfc_in.push(1);
    push_u16_bytes(&mut rfc_in, b"application/json");
    rfc_in.push(1);
    push_u16_bytes(&mut rfc_in, cd.as_bytes());
    rfc_in.push(0);
    push_u16_bytes(&mut rfc_in, sig_in.as_bytes());
    push_u16_bytes(&mut rfc_in, sig_hdr.as_bytes());
    rfc_in.extend_from_slice(&(body.len() as u32).to_le_bytes());
    rfc_in.extend_from_slice(body);
    assert_eq!(
        unsafe { mp_verify_rfc9421(rfc_in.as_ptr(), rfc_in.len()) },
        0
    );

    // 5. mp_validate_handle + stale RESULT_BUF clearing on error (Claude M2 / Kimi M2!)
    let h = b"Alice_Dev";
    assert_eq!(unsafe { mp_validate_handle(h.as_ptr(), h.len()) }, 0);
    assert_eq!(read_result(), b"alice_dev");
    let resv = b"admin";
    assert_eq!(unsafe { mp_validate_handle(resv.as_ptr(), resv.len()) }, 3);
    assert_eq!(mp_result_len(), 0, "error call MUST clear stale RESULT_BUF!");

    // Mismatched len on mp_dealloc is UB-safe via ALLOC_MAP
    let alloc_ptr = mp_alloc(64);
    assert!(!alloc_ptr.is_null());
    unsafe { mp_dealloc(alloc_ptr, 999) };

    // 6. mp_validate_endpoint
    let ep = EndpointDescriptor {
        transport_kind: TransportKind::IrohQuic,
        relay_url: "https://relay.multiplayer.tech".into(),
        direct_addrs: vec![DirectAddr::V4 {
            ip: [192, 0, 2, 1],
            port: 8788,
        }],
    }
    .encode()
    .unwrap();
    let mut ep_in = Vec::new();
    ep_in.push(RelayPolicy::ForceRelays as u8);
    push_u16_bytes(&mut ep_in, b"https://relay.multiplayer.tech");
    push_u16_bytes(&mut ep_in, &ep);
    assert_eq!(unsafe { mp_validate_endpoint(ep_in.as_ptr(), ep_in.len()) }, 4);

    // 7. mp_validate_mp1_frame & mp_validate_mp1_client_frame direction allowlist (Claude M3!)
    let frame = encode_frame(
        99,
        &Mp1Message::PresenceSet {
            visibility: PresenceVisibility::Online,
            share_party: true,
        },
    )
    .unwrap();
    assert_eq!(
        unsafe { mp_validate_mp1_frame(frame.as_ptr(), frame.len()) },
        0
    );
    let fres = read_result();
    assert_eq!(u16::from_le_bytes(fres[0..2].try_into().unwrap()), 0x0101);
    assert_eq!(u32::from_le_bytes(fres[2..6].try_into().unwrap()), 99);

    // PresenceSet allowed on Account socket (role=1), forbidden on Party socket (role=2)
    let mut acct_in = vec![SocketRole::Account as u8];
    acct_in.extend_from_slice(&frame);
    assert_eq!(
        unsafe { mp_validate_mp1_client_frame(acct_in.as_ptr(), acct_in.len()) },
        0
    );
    let mut party_in = vec![SocketRole::Party as u8];
    party_in.extend_from_slice(&frame);
    assert_eq!(
        unsafe { mp_validate_mp1_client_frame(party_in.as_ptr(), party_in.len()) },
        3
    );

    // Server-only PartyLeaderChanged MUST be rejected from clients (code 3)!
    let server_only = encode_frame(
        1,
        &Mp1Message::PartyLeaderChanged {
            party_epoch: 2,
            new_leader_account_id: AccountId::new(1).unwrap(),
            new_leader_device_id: DeviceId::new(2).unwrap(),
            reason: PartyLeaderChangeReason::Promoted,
        },
    )
    .unwrap();
    let mut bad_client_in = vec![SocketRole::Party as u8];
    bad_client_in.extend_from_slice(&server_only);
    assert_eq!(
        unsafe { mp_validate_mp1_client_frame(bad_client_in.as_ptr(), bad_client_in.len()) },
        3
    );

    // 8. mp_verify_iroh_relay_auth
    let relay_challenge = [0x5au8; 16];
    let derived = blake3::derive_key(mp_protocol::IROH_RELAY_CHALLENGE_DOMAIN_SEP, &relay_challenge);
    let relay_sig = dev_sk.sign(&derived).to_bytes();
    let mut relay_in = Vec::with_capacity(112);
    relay_in.extend_from_slice(&relay_challenge);
    relay_in.extend_from_slice(&dev_pk);
    relay_in.extend_from_slice(&relay_sig);
    assert_eq!(
        unsafe { mp_verify_iroh_relay_auth(relay_in.as_ptr(), relay_in.len()) },
        0
    );
    relay_in[0] ^= 0x01;
    assert_eq!(
        unsafe { mp_verify_iroh_relay_auth(relay_in.as_ptr(), relay_in.len()) },
        2
    );
    assert_eq!(
        unsafe { mp_verify_iroh_relay_auth(relay_in.as_ptr(), 111) },
        1
    );

    // 9. Verify 2 MiB allocation limit bump (1.5 MiB succeeds, > 2 MiB returns null)
    let big_ptr = mp_alloc(1536 * 1024);
    assert!(!big_ptr.is_null());
    unsafe { mp_dealloc(big_ptr, 1536 * 1024) };
    assert!(mp_alloc(2 * 1024 * 1024 + 1).is_null());
}

fn push_u32_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn mint_mls_device(
    account_id: u64,
    root_seed: u8,
    device_id: u64,
    dev_seed: u8,
    iat_s: u64,
    exp_s: u64,
) -> (SigningKey, DeviceIdentity, AccountDeviceListV1) {
    let root_sk = SigningKey::from_bytes(&[root_seed; 32]);
    let root_pk = root_sk.verifying_key().to_bytes();
    let dev_sk = SigningKey::from_bytes(&[dev_seed; 32]);
    let dev_pk = dev_sk.verifying_key().to_bytes();

    let body = MpMlsDeviceBindingBodyV1 {
        version: 1,
        account_id,
        root_gen: 1,
        device_id,
        device_gen: 1,
        client_class: ClientClass::Blackbird,
        agent_capable: false,
        custody_mode: CustodyMode::SelfCustody,
        iat_s,
        exp_s,
        root_pubkey: root_pk,
        mls_sig_pubkey: dev_pk,
    };
    let binding = MpMlsDeviceBindingV1::sign(body, &root_sk, &dev_sk).unwrap();
    let list = AccountDeviceListV1::sign(
        account_id,
        1,
        1,
        iat_s,
        iat_s + 20 * 86_400,
        vec![ActiveDeviceEntryV1 {
            device_id,
            device_gen: 1,
            mls_sig_pubkey: dev_pk,
        }],
        &root_sk,
    )
    .unwrap();
    let list_hash = list.list_hash().unwrap();
    let cred = MpMlsLeafCredV1::new(binding, list.list_version, list_hash).unwrap();
    let ident = DeviceIdentity::new(cred, list.clone(), dev_sk).unwrap();
    (root_sk, ident, list)
}

#[test]
fn wasm_abi_mls_ds_full_lifecycle_and_negative_vectors() {
    let now_s = 1_795_500_000u64;
    let iat_s = now_s - 60;
    let exp_s = now_s + 7 * 86_400;
    let party_id = 42_001u64;
    let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let group_id = MpGroupId::new(party_id, nonce).unwrap().encode();

    let ds_sk = SigningKey::from_bytes(&[0xD5; 32]);
    let ds_priv = ds_sk.to_bytes();
    let ds_pub = ds_sk.verifying_key().to_bytes();

    let (alice_root_sk, alice_id, alice_list) = mint_mls_device(1001, 0xA1, 5001, 0xA2, iat_s, exp_s);
    let (_bob_root_sk, bob_id, _bob_list) = mint_mls_device(1002, 0xB1, 5002, 0xB2, iat_s, exp_s);

    // 1. mp_mls_verify_device_binding (valid + expired + tampered)
    let alice_binding_bytes = alice_id.cred.binding.encode().unwrap();
    assert_eq!(alice_binding_bytes.len(), 236);
    let mut bind_in = Vec::new();
    bind_in.push(1);
    bind_in.extend_from_slice(&now_s.to_le_bytes());
    push_u32_bytes(&mut bind_in, &alice_binding_bytes);
    assert_eq!(unsafe { mp_mls_verify_device_binding(bind_in.as_ptr(), bind_in.len()) }, 0);
    let bres = read_result();
    assert_eq!(bres.len(), 108);
    assert_eq!(u64::from_le_bytes(bres[1..9].try_into().unwrap()), 1001);
    assert_eq!(u64::from_le_bytes(bres[13..21].try_into().unwrap()), 5001);

    // Expired at exp_s
    let mut expired_bind_in = Vec::new();
    expired_bind_in.push(1);
    expired_bind_in.extend_from_slice(&exp_s.to_le_bytes());
    push_u32_bytes(&mut expired_bind_in, &alice_binding_bytes);
    assert_eq!(
        unsafe { mp_mls_verify_device_binding(expired_bind_in.as_ptr(), expired_bind_in.len()) },
        5
    );

    // Tampered S component of root_sig rejected with code 4 (InvalidSignature)
    let mut bad_binding = alice_binding_bytes;
    bad_binding[150] ^= 0x01;
    let mut bad_bind_in = Vec::new();
    bad_bind_in.push(0);
    bad_bind_in.extend_from_slice(&0u64.to_le_bytes());
    push_u32_bytes(&mut bad_bind_in, &bad_binding);
    assert_eq!(
        unsafe { mp_mls_verify_device_binding(bad_bind_in.as_ptr(), bad_bind_in.len()) },
        4
    );

    // 2. mp_mls_verify_device_list
    let alice_list_bytes = alice_list.encode().unwrap();
    let alice_root_pk = alice_root_sk.verifying_key().to_bytes();
    let mut list_in = Vec::new();
    list_in.extend_from_slice(&alice_root_pk);
    list_in.push(1);
    list_in.extend_from_slice(&now_s.to_le_bytes());
    push_u32_bytes(&mut list_in, &alice_list_bytes);
    assert_eq!(unsafe { mp_mls_verify_device_list(list_in.as_ptr(), list_in.len()) }, 0);
    let lres = read_result();
    assert_eq!(lres.len(), 71 + 44);
    assert_eq!(u64::from_le_bytes(lres[1..9].try_into().unwrap()), 1001);

    // Wrong root pubkey fails signature check (code 4)
    let mut bad_list_in = list_in.clone();
    bad_list_in[0..32].copy_from_slice(&ds_pub);
    assert_eq!(unsafe { mp_mls_verify_device_list(bad_list_in.as_ptr(), bad_list_in.len()) }, 4);

    // 3. mp_mls_verify_root_rotation (Spec v3.1: 219 B, includes old_custody_mode + rotated_at_s)
    let new_root_sk = SigningKey::from_bytes(&[0xA9; 32]);
    let rot = RootRotationStmtV1::sign(
        1001,
        1,
        2,
        CustodyMode::CloudManaged,
        CustodyMode::SelfCustody,
        now_s,
        &alice_root_sk,
        &new_root_sk,
    )
    .unwrap();
    let rot_bytes = rot.encode().unwrap();
    assert_eq!(rot_bytes.len(), 219);
    let mut rot_in = Vec::new();
    push_u32_bytes(&mut rot_in, &rot_bytes);
    assert_eq!(unsafe { mp_mls_verify_root_rotation(rot_in.as_ptr(), rot_in.len()) }, 0);
    let rres = read_result();
    assert_eq!(rres.len(), 91);
    assert_eq!(u32::from_le_bytes(rres[13..17].try_into().unwrap()), 2);
    assert_eq!(rres[17], CustodyMode::CloudManaged as u8);
    assert_eq!(rres[18], CustodyMode::SelfCustody as u8);
    assert_eq!(u64::from_le_bytes(rres[83..91].try_into().unwrap()), now_s);

    // 4. mp_mls_ds_init_public_group (epoch 0, 0-byte confirmed_transcript_hash, NO ds_privkey in snapshot!)
    let policy = MpRoomPolicyExtV1 {
        version: 1,
        party_id,
        e2ee_mode: 1,
        require_self_custody: true,
        allow_browser_devices: false,
        org_id: 0,
        host_account_ids: vec![1001],
        banned_account_ids: vec![],
        invite_epoch: 0,
    };
    let (mut alice, epoch0_gi) = MpMlsClient::create_room(
        party_id,
        nonce,
        &ds_pub,
        policy,
        alice_id.clone(),
    )
    .unwrap();

    let mut init_in = Vec::new();
    init_in.extend_from_slice(&party_id.to_le_bytes());
    init_in.extend_from_slice(&group_id);
    init_in.extend_from_slice(&ds_pub);
    push_u32_bytes(&mut init_in, &epoch0_gi);
    assert_eq!(unsafe { mp_mls_ds_init_public_group(init_in.as_ptr(), init_in.len()) }, 0);
    let init_res = read_result();
    assert_eq!(u64::from_le_bytes(init_res[0..8].try_into().unwrap()), 0);
    let conf0_len = u32::from_le_bytes(init_res[8..12].try_into().unwrap()) as usize;
    assert_eq!(conf0_len, 0, "epoch-0 confirmed_transcript_hash MUST be 0 bytes");
    let members0_off = 12 + 32;
    let members0_count = u16::from_le_bytes(init_res[members0_off..members0_off + 2].try_into().unwrap()) as usize;
    assert_eq!(members0_count, 1);
    let blob0_off = members0_off + 2 + members0_count * 59;
    let blob0_len = u32::from_le_bytes(init_res[blob0_off..blob0_off + 4].try_into().unwrap()) as usize;
    let pg_blob0 = init_res[blob0_off + 4..blob0_off + 4 + blob0_len].to_vec();
    // Snapshot v2 must NEVER contain ds_privkey bytes!
    assert!(!pg_blob0.windows(32).any(|w| w == ds_priv));

    // 5. mp_mls_ds_validate_key_package (Bob)
    let mut bob_provider = MpCryptoProvider::new();
    let (bob_kp_bytes, bob_kp_ref) = generate_single_use_key_package(&bob_id, &bob_provider).unwrap();
    let mut kp_in = Vec::new();
    kp_in.extend_from_slice(&now_s.to_le_bytes());
    push_u32_bytes(&mut kp_in, &pg_blob0);
    push_u32_bytes(&mut kp_in, &bob_kp_bytes);
    assert_eq!(unsafe { mp_mls_ds_validate_key_package(kp_in.as_ptr(), kp_in.len()) }, 0);
    let kpres = read_result();
    assert_eq!(kpres.len(), 179);
    assert_eq!(&kpres[0..32], &bob_kp_ref);
    assert_eq!(u64::from_le_bytes(kpres[32..40].try_into().unwrap()), 1002);

    // 6. Commit 1 (Alice adds Bob) -> mp_mls_ds_verify_commit (with explicit wall-clock now_s)
    let invite_seed = [0x77u8; 32];
    let inv_secrets = InviteSecrets::derive(&group_id, &invite_seed).unwrap();
    alice.register_active_invite(InviteRecordV1 {
        invite_id: 777,
        invite_epoch: 0,
        expires_at_s: now_s + 3600,
        max_uses: 2,
        inviter_root_pk: alice_root_pk,
        member_join_mac_key: inv_secrets.member_join_mac_key,
    });
    let join_proof = compute_join_proof(
        &inv_secrets.member_join_mac_key,
        &group_id,
        777,
        0,
        now_s + 3600,
        1002,
        5002,
        &bob_kp_ref,
    )
    .unwrap();
    let add_out = alice
        .commit_add_member_with_invite(&bob_kp_bytes, 777, &join_proof, now_s, false)
        .unwrap();

    // Commit 1 rejected at expired wall-clock exp_s (code 5)
    let mut c1_exp_in = Vec::new();
    push_u32_bytes(&mut c1_exp_in, &pg_blob0);
    c1_exp_in.extend_from_slice(&5001u64.to_le_bytes());
    c1_exp_in.extend_from_slice(&exp_s.to_le_bytes());
    push_u32_bytes(&mut c1_exp_in, &add_out.commit_bytes);
    assert_eq!(unsafe { mp_mls_ds_verify_commit(c1_exp_in.as_ptr(), c1_exp_in.len()) }, 5);

    let mut c1_in = Vec::new();
    push_u32_bytes(&mut c1_in, &pg_blob0);
    c1_in.extend_from_slice(&5001u64.to_le_bytes());
    c1_in.extend_from_slice(&now_s.to_le_bytes());
    push_u32_bytes(&mut c1_in, &add_out.commit_bytes);
    assert_eq!(unsafe { mp_mls_ds_verify_commit(c1_in.as_ptr(), c1_in.len()) }, 0);
    let c1_res = read_result();
    assert_eq!(u64::from_le_bytes(c1_res[0..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(c1_res[8..16].try_into().unwrap()), 1);
    let c1_sha = &c1_res[16..48];
    assert_eq!(c1_sha, mls_sha256(&add_out.commit_bytes).as_slice());
    let conf1_len = u32::from_le_bytes(c1_res[48..52].try_into().unwrap()) as usize;
    assert_eq!(conf1_len, 32);
    let m1_off = 52 + conf1_len + 32 + 1;
    let m1_cnt = u16::from_le_bytes(c1_res[m1_off..m1_off + 2].try_into().unwrap()) as usize;
    assert_eq!(m1_cnt, 2);
    let b1_off = m1_off + 2 + m1_cnt * 59;
    let b1_len = u32::from_le_bytes(c1_res[b1_off..b1_off + 4].try_into().unwrap()) as usize;
    let pg_blob1 = c1_res[b1_off + 4..b1_off + 4 + b1_len].to_vec();

    // Advance Alice & join Bob into epoch 1
    alice.apply_finalized_commit(&add_out.commit_bytes, now_s).unwrap();
    let mut bob = MpMlsClient::join_from_welcome(
        &add_out.welcome_bytes,
        &add_out.welcome_auth,
        &inv_secrets.member_join_mac_key,
        &bob_kp_ref,
        group_id,
        party_id,
        &ds_pub,
        0b11,
        0,
        &alice_root_pk,
        bob_id.clone(),
        &mut bob_provider,
    )
    .unwrap();

    // 7. mp_mls_ds_inspect_app_aad (Bob encrypts app message in epoch 1)
    let app_entry = bob
        .encrypt_app_message([0x99; 16], MsgClass::DurableChat, b"hello from bob", now_s)
        .unwrap();
    let mut aad_in = Vec::new();
    aad_in.push(1);
    aad_in.extend_from_slice(&group_id);
    push_u32_bytes(&mut aad_in, &app_entry.wire_bytes);
    assert_eq!(unsafe { mp_mls_ds_inspect_app_aad(aad_in.as_ptr(), aad_in.len()) }, 0);
    let aad_res = read_result();
    assert_eq!(aad_res.len(), 64);
    assert_eq!(&aad_res[0..24], &group_id);
    assert_eq!(u64::from_le_bytes(aad_res[24..32].try_into().unwrap()), party_id);
    assert_eq!(u64::from_le_bytes(aad_res[32..40].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(aad_res[40..48].try_into().unwrap()), 5002);
    assert_eq!(u32::from_le_bytes(aad_res[56..60].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(aad_res[60..64].try_into().unwrap()), 512);

    // 8. mp_mls_ds_sign_external_remove (DS removes Bob at leaf 1 with explicit ds_privkey)
    // Wrong ds_privkey must fail closed with code 3 (InvalidPublicKey)!
    let mut bad_rem_in = Vec::new();
    push_u32_bytes(&mut bad_rem_in, &pg_blob1);
    bad_rem_in.extend_from_slice(&1u32.to_le_bytes());
    bad_rem_in.extend_from_slice(&[0xEE; 32]);
    assert_eq!(unsafe { mp_mls_ds_sign_external_remove(bad_rem_in.as_ptr(), bad_rem_in.len()) }, 3);

    let mut rem_in = Vec::new();
    push_u32_bytes(&mut rem_in, &pg_blob1);
    rem_in.extend_from_slice(&1u32.to_le_bytes());
    rem_in.extend_from_slice(&ds_priv);
    assert_eq!(unsafe { mp_mls_ds_sign_external_remove(rem_in.as_ptr(), rem_in.len()) }, 0);
    let rem_res = read_result();
    assert_eq!(u64::from_le_bytes(rem_res[0..8].try_into().unwrap()), 1);
    let pref_len = u32::from_le_bytes(rem_res[8..12].try_into().unwrap()) as usize;
    let pblob_off = 12 + pref_len;
    let pblob_len = u32::from_le_bytes(rem_res[pblob_off..pblob_off + 4].try_into().unwrap()) as usize;
    let proposal_blob = rem_res[pblob_off + 4..pblob_off + 4 + pblob_len].to_vec();
    let b1r_off = pblob_off + 4 + pblob_len;
    let b1r_len = u32::from_le_bytes(rem_res[b1r_off..b1r_off + 4].try_into().unwrap()) as usize;
    let pg_blob1_with_rem = rem_res[b1r_off + 4..b1r_off + 4 + b1r_len].to_vec();

    // 9. Commit 2 (Alice applies External Remove and commits, auto-bumping invite_epoch 0 -> 1)
    alice.apply_proposal(&proposal_blob).unwrap();
    let commit2_bytes = alice.commit_pending_proposals(None).unwrap();
    let commit2_sha = mls_sha256(&commit2_bytes);

    let mut c2_in = Vec::new();
    push_u32_bytes(&mut c2_in, &pg_blob1_with_rem);
    c2_in.extend_from_slice(&5001u64.to_le_bytes());
    c2_in.extend_from_slice(&now_s.to_le_bytes());
    push_u32_bytes(&mut c2_in, &commit2_bytes);
    assert_eq!(unsafe { mp_mls_ds_verify_commit(c2_in.as_ptr(), c2_in.len()) }, 0);
    let c2_res = read_result();
    assert_eq!(u64::from_le_bytes(c2_res[0..8].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(c2_res[8..16].try_into().unwrap()), 2);

    // 10. mp_mls_ds_verify_commit_ack (Bob signs OK ack with "mp-mls-ack-v1:" on epoch 1 -> 2)
    let auth_hash = hash_epoch_authenticator_for_ack(&alice.epoch_authenticator());
    let bob_ack = CommitAckV1::sign(
        group_id,
        1,
        2,
        commit2_sha,
        1002,
        5002,
        AckStatus::Ok,
        Some(auth_hash),
        &bob_id.device_sk,
    )
    .unwrap();
    let mut ack_in = Vec::new();
    push_u32_bytes(&mut ack_in, &pg_blob1);
    ack_in.extend_from_slice(&group_id);
    ack_in.extend_from_slice(&1u64.to_le_bytes());
    ack_in.extend_from_slice(&2u64.to_le_bytes());
    ack_in.extend_from_slice(&commit2_sha);
    ack_in.extend_from_slice(&1002u64.to_le_bytes());
    ack_in.extend_from_slice(&5002u64.to_le_bytes());
    ack_in.push(AckStatus::Ok as u8);
    ack_in.push(1);
    ack_in.extend_from_slice(&auth_hash);
    ack_in.extend_from_slice(&bob_ack.ack_sig);
    assert_eq!(unsafe { mp_mls_ds_verify_commit_ack(ack_in.as_ptr(), ack_in.len()) }, 0);
    let ares = read_result();
    assert_eq!(ares.len(), 37);
    assert_eq!(u32::from_le_bytes(ares[0..4].try_into().unwrap()), 1);
    assert_eq!(ares[4], AckStatus::Ok as u8);
    assert_eq!(&ares[5..37], &bob_id.cred.binding.body.mls_sig_pubkey);

    // Tampered ack signature fails with code 4
    let mut bad_ack_in = ack_in.clone();
    let last = bad_ack_in.len() - 1;
    bad_ack_in[last] ^= 0xff;
    assert_eq!(unsafe { mp_mls_ds_verify_commit_ack(bad_ack_in.as_ptr(), bad_ack_in.len()) }, 4);

    let _ = MpMlsPublicDs::import_snapshot(&pg_blob1).unwrap();
}

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use ciborium::Value;
use ed25519_dalek::{Signer, SigningKey};
use mp_protocol::*;
use proptest::prelude::*;

fn test_signing_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

#[allow(clippy::too_many_arguments)]
fn sign_mp1_request(
    sk: &SigningKey,
    keyid: &str,
    method: HttpMethod,
    authority: &str,
    path: &str,
    query: &str,
    content_type: Option<&str>,
    body: &[u8],
    created: i64,
    expires: i64,
    nonce: &str,
) -> (String, String, Option<String>) {
    let cd = if method.requires_body_headers() {
        Some(compute_content_digest(body))
    } else {
        None
    };
    let comps = if method.requires_body_headers() {
        "(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-type\" \"content-digest\")"
    } else {
        "(\"@method\" \"@authority\" \"@path\" \"@query\")"
    };
    let sig_input = format!(
        "mp1={comps};created={created};expires={expires};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ed25519\";tag=\"mp1\""
    );
    let parsed = parse_signature_input(&sig_input).expect("valid sig input");
    let dummy_req = Rfc9421Request {
        method,
        authority,
        path,
        query,
        content_type,
        content_digest: cd.as_deref(),
        has_content_encoding: false,
        body,
        signature_input: &sig_input,
        signature: "",
    };
    let base = build_signature_base(&dummy_req, &parsed).expect("build base");
    let sig = sk.sign(&base).to_bytes();
    let sig_hdr = format!("mp1=:{}:", B64_STD.encode(sig));
    (sig_input, sig_hdr, cd)
}

#[test]
fn ed25519_rfc8032_vector1_and_chalkias_strict_rejection() {
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    let sk_bytes: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let pk_bytes: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let sig_bytes: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];
    let sk = SigningKey::from_bytes(&sk_bytes);
    assert_eq!(sk.verifying_key().to_bytes(), pk_bytes);
    assert!(verify_ed25519_strict(&pk_bytes, b"", &sig_bytes).is_ok());

    // Small-order torsion public keys (Chalkias et al. "Taming the many EdDSAs"):
    // 1. Identity point (0, 1) -> [0x01, 0x00, ..., 0x00]
    let mut id_pt = [0u8; 32];
    id_pt[0] = 1;
    assert_eq!(
        validate_ed25519_pubkey_strict(&id_pt).unwrap_err(),
        CryptoError::WeakPublicKey
    );
    // 2. Order-2 point (0, -1) -> [0xec, 0xff, ..., 0xff, 0x7f]
    let mut ord2 = [0xffu8; 32];
    ord2[0] = 0xec;
    ord2[31] = 0x7f;
    assert_eq!(
        validate_ed25519_pubkey_strict(&ord2).unwrap_err(),
        CryptoError::WeakPublicKey
    );
    // 3. Non-canonical Y = p = 2^255 - 19 -> [0xed, 0xff, ..., 0xff, 0x7f]
    let mut non_canon_p = [0xffu8; 32];
    non_canon_p[0] = 0xed;
    non_canon_p[31] = 0x7f;
    assert_eq!(
        validate_ed25519_pubkey_strict(&non_canon_p).unwrap_err(),
        CryptoError::InvalidPublicKey
    );
    // 4. Non-canonical R in signature must be rejected
    let mut bad_r_sig = sig_bytes;
    bad_r_sig[0..32].copy_from_slice(&non_canon_p);
    assert_eq!(
        verify_ed25519_strict(&pk_bytes, b"", &bad_r_sig).unwrap_err(),
        CryptoError::InvalidSignature
    );
    // 5. Real malleable S' = S + L (mod 2^256) where L = 2^252 + 27742317777372353535851937790883648493
    // (catches legacy_compatibility accidental re-enablement, unlike setting top byte 0xff!)
    let l_le: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut s_plus_l = sig_bytes;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s_plus_l[32 + i]) + u16::from(l_le[i]) + carry;
        s_plus_l[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(
        verify_ed25519_strict(&pk_bytes, b"", &s_plus_l).unwrap_err(),
        CryptoError::InvalidSignature
    );
    // 6. Real non-canonical Y = p + k where k in 2..=18 decompresses to a non-small-order point
    // (proves the canonical Y < p check catches it BEFORE is_weak/is_torsion_free!)
    let mut tested_non_canon_k = false;
    let mut tested_mixed_order = false;
    for k in 2u8..=18 {
        let mut canon = [0u8; 32];
        canon[0] = k;
        if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&canon)
            && !vk.is_weak()
        {
            if !vk.to_edwards().is_torsion_free() {
                // Mixed-order key MUST be rejected by our torsion-free gate!
                assert_eq!(
                    validate_ed25519_pubkey_strict(&canon).unwrap_err(),
                    CryptoError::WeakPublicKey
                );
                tested_mixed_order = true;
            }
            let mut non_canon = [0xffu8; 32];
            non_canon[0] = 0xed + k;
            non_canon[31] = 0x7f;
            assert_eq!(
                validate_ed25519_pubkey_strict(&non_canon).unwrap_err(),
                CryptoError::InvalidPublicKey
            );
            tested_non_canon_k = true;
        }
    }
    assert!(tested_non_canon_k, "expected a non-small-order k in 2..=18");
    assert!(tested_mixed_order, "expected a mixed-order key in 2..=18");
}

#[test]
fn cwt_rfc8392_8747_9052_9864_roundtrip_and_tamper_oracles() {
    let root_sk = test_signing_key(7);
    let root_pk = root_sk.verifying_key().to_bytes();
    let dev_sk = test_signing_key(42);
    let dev_pk = dev_sk.verifying_key().to_bytes();
    let other_sk = test_signing_key(99);
    let other_pk = other_sk.verifying_key().to_bytes();

    let now = 1_795_430_000i64;
    let exp = now + MAX_CWT_TTL_SECS;
    let cwt = encode_device_cwt(&root_sk, &dev_pk, now, exp).expect("encode cwt");
    assert!(cwt.len() <= MAX_CWT_BYTES, "CWT size {} > 256", cwt.len());

    let claims = verify_device_cwt(&cwt, &root_pk, Some(&dev_pk), now + 10).expect("verify cwt");
    assert_eq!(claims.device_pubkey, dev_pk);
    assert_eq!(claims.iat, now);
    assert_eq!(claims.exp, exp);

    // Wrong root key rejected
    assert!(verify_device_cwt(&cwt, &other_pk, Some(&dev_pk), now + 10).is_err());
    // Mismatched expected device key rejected
    assert_eq!(
        verify_device_cwt(&cwt, &root_pk, Some(&other_pk), now + 10).unwrap_err(),
        CwtError::DeviceKeyMismatch
    );
    // Expired at exact exp rejected (`now < exp`)
    assert_eq!(
        verify_device_cwt(&cwt, &root_pk, Some(&dev_pk), exp).unwrap_err(),
        CwtError::Expired
    );
    // Future iat > now + 60s rejected
    assert_eq!(
        verify_device_cwt(&cwt, &root_pk, Some(&dev_pk), now - 61).unwrap_err(),
        CwtError::FutureIssuedAt
    );
    // Trailing byte rejected
    let mut with_trail = cwt.clone();
    with_trail.push(0x00);
    assert_eq!(
        verify_device_cwt(&with_trail, &root_pk, Some(&dev_pk), now + 10).unwrap_err(),
        CwtError::InvalidCbor
    );
    // TTL > 30d and i64::MIN overflow rejected on encode (GPT M3)
    assert_eq!(
        encode_device_cwt(&root_sk, &dev_pk, now, now + MAX_CWT_TTL_SECS + 1).unwrap_err(),
        CwtError::TtlExceeded
    );
    assert_eq!(
        encode_device_cwt(&root_sk, &dev_pk, i64::MIN, 0).unwrap_err(),
        CwtError::InvalidClaims
    );
    // Stripped Tag 18 (untagged COSE_Sign1) MUST be rejected (Claude L2 / Kimi L3 / GLM L3)!
    assert_eq!(
        verify_device_cwt(&cwt[1..], &root_pk, Some(&dev_pk), now + 10).unwrap_err(),
        CwtError::InvalidEnvelopeShape
    );

    // Explicitly construct a COSE_Sign1 using deprecated EdDSA (-8) protected header h'A10127'
    // and verify it is REJECTED!
    let legacy_prot: &[u8] = &[0xa1, 0x01, 0x27]; // {1: -8}
    let dummy_payload = b"dummy";
    let sig_struct = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(legacy_prot.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(dummy_payload.to_vec()),
    ]);
    let mut tbs = Vec::new();
    ciborium::into_writer(&sig_struct, &mut tbs).unwrap();
    let sig = root_sk.sign(&tbs).to_bytes();
    let bad_cose = Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(legacy_prot.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(dummy_payload.to_vec()),
            Value::Bytes(sig.to_vec()),
        ])),
    );
    let mut bad_bytes = Vec::new();
    ciborium::into_writer(&bad_cose, &mut bad_bytes).unwrap();
    assert!(verify_device_cwt(&bad_bytes, &root_pk, None, now).is_err());
}

#[test]
fn rfc9421_conformance_replay_window_and_query_tamper_oracles() {
    let sk = test_signing_key(13);
    let pk = sk.verifying_key().to_bytes();
    let now = 1_795_430_000i64;
    let nonce = "AbCdEfGhIjKlMnOpQrStUvWx";

    // 1. Valid POST with JSON body + Content-Digest
    let body = br#"{"visibility":0,"join_mode":0,"relay_policy":1,"max_members":8}"#;
    let (sig_in, sig_hdr, cd) = sign_mp1_request(
        &sk,
        "1001.2002",
        HttpMethod::Post,
        "api.multiplayer.tech",
        "/v1/parties",
        "?",
        Some("application/json"),
        body,
        now - 5,
        now + 55,
        nonce,
    );
    let req = Rfc9421Request {
        method: HttpMethod::Post,
        authority: "api.multiplayer.tech",
        path: "/v1/parties",
        query: "?",
        content_type: Some("application/json"),
        content_digest: cd.as_deref(),
        has_content_encoding: false,
        body,
        signature_input: &sig_in,
        signature: &sig_hdr,
    };
    let verified = verify_rfc9421_request(&req, "api.multiplayer.tech", &pk, now).expect("valid POST");
    assert_eq!(
        verified.keyid,
        KeyId::Device {
            account_id: AccountId::new(1001).unwrap(),
            device_id: DeviceId::new(2002).unwrap(),
        }
    );
    // retain_until_ms = max(expires=now+55, created+60=now+55) * 1000 + 5000
    assert_eq!(verified.retain_until_ms, (now + 55) * 1000 + 5000);

    // Mutate single byte of body -> ContentDigestMismatch
    let mut bad_body = body.to_vec();
    bad_body[2] ^= 0x01;
    let mut bad_req = req.clone();
    bad_req.body = &bad_body;
    assert_eq!(
        verify_rfc9421_request(&bad_req, "api.multiplayer.tech", &pk, now).unwrap_err(),
        Rfc9421Error::ContentDigestMismatch
    );

    // Content-Encoding forbidden
    let mut ce_req = req.clone();
    ce_req.has_content_encoding = true;
    assert_eq!(
        verify_rfc9421_request(&ce_req, "api.multiplayer.tech", &pk, now).unwrap_err(),
        Rfc9421Error::ContentEncodingForbidden
    );

    // Wrong authority rejected
    assert_eq!(
        verify_rfc9421_request(&req, "evil.example.com", &pk, now).unwrap_err(),
        Rfc9421Error::InvalidAuthority
    );

    // 2. 10th Dentist C1 Regression Oracle: created=now-10, expires=now-9 MUST fail with Expired!
    let (exp_in, exp_hdr, exp_cd) = sign_mp1_request(
        &sk,
        "1001.2002",
        HttpMethod::Post,
        "api.multiplayer.tech",
        "/v1/parties",
        "?",
        Some("application/json"),
        body,
        now - 10,
        now - 9,
        nonce,
    );
    let exp_req = Rfc9421Request {
        signature_input: &exp_in,
        signature: &exp_hdr,
        content_digest: exp_cd.as_deref(),
        ..req.clone()
    };
    assert_eq!(
        verify_rfc9421_request(&exp_req, "api.multiplayer.tech", &pk, now).unwrap_err(),
        Rfc9421Error::Expired
    );

    // Gate #2 Oracle: an UNAUTHENTICATED (wrong-key) expired/drifted request MUST return
    // InvalidSignature, NOT Expired/ClockSkew (closes unauthenticated existence/clock oracle!).
    let wrong_sk = test_signing_key(99);
    let wrong_pk = wrong_sk.verifying_key().to_bytes();
    assert!(matches!(
        verify_rfc9421_request(&exp_req, "api.multiplayer.tech", &wrong_pk, now).unwrap_err(),
        Rfc9421Error::Crypto(_)
    ));

    // 3. Query-tampering metamorphic oracle on GET /v1/accounts/resolve?handle=alice
    let (q_in, q_hdr, _) = sign_mp1_request(
        &sk,
        "1001.2002",
        HttpMethod::Get,
        "api.multiplayer.tech",
        "/v1/accounts/resolve",
        "?handle=alice",
        None,
        b"",
        now,
        now + 60,
        nonce,
    );
    let q_req = Rfc9421Request {
        method: HttpMethod::Get,
        authority: "api.multiplayer.tech",
        path: "/v1/accounts/resolve",
        query: "?handle=alice",
        content_type: None,
        content_digest: None,
        has_content_encoding: false,
        body: b"",
        signature_input: &q_in,
        signature: &q_hdr,
    };
    assert!(verify_rfc9421_request(&q_req, "api.multiplayer.tech", &pk, now).is_ok());

    // Tamper query -> MUST fail signature verification!
    let mut tampered_q = q_req.clone();
    tampered_q.query = "?handle=bob";
    assert!(verify_rfc9421_request(&tampered_q, "api.multiplayer.tech", &pk, now).is_err());

    // Query on /v1/ws -> forbidden (no ?token= leaks!)
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1/ws", "?token=secret").unwrap_err(),
        Rfc9421Error::QueryNotAllowed
    );
    // Path traversal / double slash / %2f / %2e / malformed requests route rejected (Claude L1 / Kimi L4)
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1/../admin", "?").unwrap_err(),
        Rfc9421Error::InvalidPath
    );
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1//parties", "?").unwrap_err(),
        Rfc9421Error::InvalidPath
    );
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1/parties/1%2f2", "?").unwrap_err(),
        Rfc9421Error::InvalidPath
    );
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1/parties/%2e%2e/requests", "?x=1").unwrap_err(),
        Rfc9421Error::InvalidPath
    );
    assert_eq!(
        validate_path_and_query(HttpMethod::Get, "/v1/parties/requests", "?cursor=1").unwrap_err(),
        Rfc9421Error::QueryNotAllowed
    );
    assert!(validate_path_and_query(HttpMethod::Get, "/v1/parties/42/requests", "?cursor=1").is_ok());
    assert_eq!(
        validate_path_and_query(HttpMethod::Post, "/v1/parties/42/requests", "?cursor=1").unwrap_err(),
        Rfc9421Error::QueryNotAllowed
    );

    // 4. Independent RFC 8941 canonicalization oracle (GPT M4): extra SP + leading-zero int
    // must verify against an independently built canonical signature base!
    let canon_params = format!(
        "(\"@method\" \"@authority\" \"@path\" \"@query\");created={};expires={};nonce=\"{nonce}\";keyid=\"1001.2002\";alg=\"ed25519\";tag=\"mp1\"",
        now - 10,
        now + 110
    );
    let indep_base = format!(
        "\"@method\": GET\n\"@authority\": api.multiplayer.tech\n\"@path\": /v1/accounts/resolve\n\"@query\": ?handle=al%69ce\n\"@signature-params\": {canon_params}"
    );
    let indep_sig = format!(
        "mp1=:{}:",
        B64_STD.encode(sk.sign(indep_base.as_bytes()).to_bytes())
    );
    let two_space_in = format!(
        "mp1=(\"@method\"  \"@authority\" \"@path\" \"@query\");created={};expires={};nonce=\"{nonce}\";keyid=\"1001.2002\";alg=\"ed25519\";tag=\"mp1\"",
        now - 10,
        now + 110
    );
    let lead_zero_in = format!(
        "mp1=(\"@method\" \"@authority\" \"@path\" \"@query\");created=0{};expires={};nonce=\"{nonce}\";keyid=\"1001.2002\";alg=\"ed25519\";tag=\"mp1\"",
        now - 10,
        now + 110
    );
    for variant in [&two_space_in, &lead_zero_in] {
        let v_req = Rfc9421Request {
            method: HttpMethod::Get,
            authority: "api.multiplayer.tech",
            path: "/v1/accounts/resolve",
            query: "?handle=al%69ce",
            content_type: None,
            content_digest: None,
            has_content_encoding: false,
            body: b"",
            signature_input: variant,
            signature: &indep_sig,
        };
        assert!(verify_rfc9421_request(&v_req, "api.multiplayer.tech", &pk, now).is_ok());
    }
}

#[test]
fn endpoint_descriptor_exact_256b_max_and_force_relays_policy() {
    // Max legal EndpointDescriptor: 1 + 2 + 100 + 1 + 8*19 = 256 bytes EXACTLY (every DNS label <= 63B)!
    let relay_100 = format!(
        "https://{}.{}.relay.multiplayer.tech",
        "a".repeat(34),
        "b".repeat(34)
    );
    assert_eq!(relay_100.len(), 100);
    let addrs = vec![
        DirectAddr::V6 {
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 8788,
        };
        MAX_DIRECT_ADDRS
    ];
    let ep = EndpointDescriptor {
        transport_kind: TransportKind::IrohQuic,
        relay_url: relay_100.clone(),
        direct_addrs: addrs,
    };
    let enc = ep.encode().expect("encode max 256B endpoint");
    assert_eq!(enc.len(), MAX_ENDPOINT_DESCRIPTOR_BYTES);
    assert_eq!(EndpointDescriptor::decode(&enc).expect("decode"), ep);

    // Relay URL SSRF/loopback/DNS-hygiene rejection (Claude H1 & Test Gap #6)
    for bad_url in [
        "https://127.0.0.1",
        "https://2130706433",
        "https://0x7f.1",
        "https://localhost:9222",
        "https://169.254.169.254",
        "https://a.-b.c",
        "https://relay.multiplayer.tech:443",
    ] {
        assert_eq!(
            validate_relay_url(bad_url).unwrap_err(),
            EndpointError::InvalidRelayUrl,
            "expected invalid relay url: {bad_url}"
        );
    }

    // Direct address filtering: loopback/unspecified/multicast always rejected; RFC1918 allowed ONLY in NoRelays (Claude M6)
    let loopback_ep = EndpointDescriptor {
        transport_kind: TransportKind::DirectQuic,
        relay_url: String::new(),
        direct_addrs: vec![DirectAddr::V4 {
            ip: [127, 0, 0, 1],
            port: 53,
        }],
    };
    assert_eq!(
        loopback_ep.validate().unwrap_err(),
        EndpointError::DisallowedDirectAddr
    );
    let lan_ep = EndpointDescriptor {
        transport_kind: TransportKind::DirectQuic,
        relay_url: String::new(),
        direct_addrs: vec![DirectAddr::V4 {
            ip: [10, 0, 0, 5],
            port: 8788,
        }],
    };
    assert!(lan_ep.validate_against_policy(RelayPolicy::NoRelays, "").is_ok());
    assert_eq!(
        lan_ep
            .validate_against_policy(RelayPolicy::AllowRelays, "")
            .unwrap_err(),
        EndpointError::DisallowedDirectAddr
    );

    // Under force_relays: direct_addrs MUST be empty, transport MUST be IrohQuic, and relay_url MUST match pinned!
    assert_eq!(
        ep.validate_against_policy(RelayPolicy::ForceRelays, &relay_100)
            .unwrap_err(),
        EndpointError::ForceRelaysViolation
    );
    let relay_only = EndpointDescriptor {
        transport_kind: TransportKind::IrohQuic,
        relay_url: "https://relay.multiplayer.tech".into(),
        direct_addrs: vec![],
    };
    assert!(
        relay_only
            .validate_against_policy(RelayPolicy::ForceRelays, "https://relay.multiplayer.tech")
            .is_ok()
    );
    assert_eq!(
        relay_only
            .validate_against_policy(RelayPolicy::ForceRelays, "https://other.multiplayer.tech")
            .unwrap_err(),
        EndpointError::ForceRelaysViolation
    );
    assert_eq!(
        relay_only
            .validate_against_policy(RelayPolicy::NoRelays, "")
            .unwrap_err(),
        EndpointError::NoRelaysViolation
    );
}

#[test]
fn mp1_worst_case_12_member_party_snapshot_and_256_friend_presence_fit_8192b() {
    let relay_100 = format!(
        "https://{}.{}.relay.multiplayer.tech",
        "r".repeat(34),
        "s".repeat(34)
    );
    assert_eq!(relay_100.len(), 100);
    let max_ep = EndpointDescriptor {
        transport_kind: TransportKind::IrohQuic,
        relay_url: relay_100.clone(),
        direct_addrs: vec![
            DirectAddr::V6 {
                ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                port: 9000
            };
            MAX_DIRECT_ADDRS
        ],
    };
    assert_eq!(max_ep.encode().unwrap().len(), 256);

    let members: Vec<PartyMemberRecord> = (1..=MAX_PARTY_MEMBERS as u64)
        .map(|i| PartyMemberRecord {
            device_id: DeviceId::new(1000 + i).unwrap(),
            account_id: AccountId::new(2000 + i).unwrap(),
            root_pubkey: [i as u8; 32],
            device_pubkey: [(i + 100) as u8; 32],
            device_cwt: vec![0xaa; MAX_CWT_BYTES],
            endpoint: max_ep.clone(),
            joined_seq: i,
            connected: true,
        })
        .collect();

    let snap = Mp1Message::PartySnapshot(PartySnapshot {
        party_id: PartyId::new(999_999).unwrap(),
        party_epoch: 42,
        leader_account_id: AccountId::new(2001).unwrap(),
        leader_device_id: DeviceId::new(1001).unwrap(),
        visibility: PartyVisibility::Private,
        join_mode: PartyJoinMode::InviteOnly,
        relay_policy: RelayPolicy::AllowRelays,
        max_members: 12,
        pinned_relay_url: relay_100.clone(),
        members: members.clone(),
    });
    let encoded = encode_frame(7, &snap).expect("worst-case 12-member snapshot must fit");
    assert_eq!(encoded.len(), 7415);
    assert!(encoded.len() <= MAX_MP1_FRAME_BYTES);
    let (hdr, decoded) = decode_frame(&encoded).expect("decode worst-case snapshot");
    assert_eq!(hdr.seq, 7);
    assert_eq!(decoded, snap);

    // Snapshot with members.len() > max_members MUST be rejected (GPT oracle)
    let bad_snap = Mp1Message::PartySnapshot(PartySnapshot {
        party_id: PartyId::new(999_999).unwrap(),
        party_epoch: 42,
        leader_account_id: AccountId::new(2001).unwrap(),
        leader_device_id: DeviceId::new(1001).unwrap(),
        visibility: PartyVisibility::Private,
        join_mode: PartyJoinMode::InviteOnly,
        relay_policy: RelayPolicy::AllowRelays,
        max_members: 2,
        pinned_relay_url: relay_100,
        members: members[0..3].to_vec(),
    });
    assert_eq!(encode_frame(1, &bad_snap).unwrap_err(), Mp1Error::InvalidCount);

    // Non-zero flags / reserved / trailing bytes MUST be rejected
    let mut bad_flags = encoded.clone();
    bad_flags[1] = 1;
    assert_eq!(decode_frame(&bad_flags).unwrap_err(), Mp1Error::NonZeroFlags(1));
    let mut bad_res = encoded.clone();
    bad_res[4] = 1;
    assert_eq!(
        decode_frame(&bad_res).unwrap_err(),
        Mp1Error::NonZeroReserved(1)
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(decode_frame(&trailing).unwrap_err(), Mp1Error::LengthMismatch);

    // 256-friend PresenceSnapshot fits strictly under 8192 B
    let entries: Vec<PresenceEntry> = (1..=256u64)
        .map(|i| PresenceEntry {
            account_id: AccountId::new(i).unwrap(),
            status: PresenceVisibility::Online,
            joinable_party_id: Some(PartyId::new(5000 + i).unwrap()),
            updated_ms: 1_795_430_000_000,
        })
        .collect();
    let pres = Mp1Message::PresenceSnapshot { entries };
    let penc = encode_frame(1, &pres).expect("256-friend snapshot must fit");
    assert!(penc.len() <= MAX_MP1_FRAME_BYTES);
    let (_, pdec) = decode_frame(&penc).expect("decode 256-friend snapshot");
    assert_eq!(pdec, pres);
}

#[test]
fn safe_id_bounds_reject_zero_and_above_2_to_53() {
    assert_eq!(AccountId::new(0).unwrap_err(), IdError::Zero);
    assert!(AccountId::new(MAX_SAFE_ID).is_ok());
    assert_eq!(
        AccountId::new(MAX_SAFE_ID + 1).unwrap_err(),
        IdError::ExceedsSafeInt(MAX_SAFE_ID + 1)
    );
    assert!(AccountId::parse_decimal("01").is_err());
    assert!(AccountId::parse_decimal("9007199254740991").is_ok());
    assert!(AccountId::parse_decimal("9007199254740992").is_err());
    // Reserved & invalid handles
    assert_eq!(Handle::parse("admin").unwrap_err(), CryptoError::ReservedHandle);
    assert_eq!(Handle::parse("ab").unwrap_err(), CryptoError::InvalidHandle);
    assert_eq!(Handle::parse("a__b").unwrap_err(), CryptoError::InvalidHandle);
    assert_eq!(Handle::parse("Patrick_1").unwrap().normalized(), "patrick_1");
}

#[test]
fn iroh_relay_v1_v2_challenge_auth_blake3_ed25519_oracle() {
    let sk = test_signing_key(77);
    let pk = sk.verifying_key().to_bytes();
    let challenge: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let derived = blake3::derive_key(IROH_RELAY_CHALLENGE_DOMAIN_SEP, &challenge);
    let sig = sk.sign(&derived).to_bytes();

    assert!(verify_iroh_relay_challenge(&pk, &challenge, &sig).is_ok());

    // Tampered challenge rejected
    let mut bad_ch = challenge;
    bad_ch[0] ^= 0x01;
    assert_eq!(
        verify_iroh_relay_challenge(&pk, &bad_ch, &sig).unwrap_err(),
        CryptoError::InvalidSignature
    );

    // Tampered signature rejected
    let mut bad_sig = sig;
    bad_sig[63] ^= 0x01;
    assert_eq!(
        verify_iroh_relay_challenge(&pk, &challenge, &bad_sig).unwrap_err(),
        CryptoError::InvalidSignature
    );

    // Small-order identity pubkey rejected
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    assert_eq!(
        verify_iroh_relay_challenge(&weak_pk, &challenge, &sig).unwrap_err(),
        CryptoError::WeakPublicKey
    );
}

#[test]
fn canonical_safety_number_matches_blackbird_and_outpost_golden_vector() {
    // Golden vector agreed on xplat-board seq:17 (C++23 Blackbird + Rust Outpost + Python)
    let root_pubkey: [u8; 32] = [
        0xd0, 0x4a, 0xb2, 0x32, 0x74, 0x2b, 0xb4, 0xab, 0x3a, 0x13, 0x68, 0xbd, 0x46, 0x15, 0xe4,
        0xe6, 0xd0, 0x22, 0x4a, 0xb7, 0x1a, 0x01, 0x6b, 0xaf, 0x85, 0x20, 0xa3, 0x32, 0xc9, 0x77,
        0x87, 0x37,
    ];
    let sn = compute_safety_number(1001, &root_pubkey);
    assert_eq!(sn, "SP44-BGDF-SWJH-YXTV-ZWXT-MNGX-P342-B0TV");
    assert_eq!(sn.len(), 39);
}

#[test]
fn recovery_key_mprk1_and_device_link_keyid_oracles() {
    // Deterministic 32-byte seed: 0x00, 0x01, ..., 0x1f
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    let encoded = encode_recovery_key(&seed);
    assert_eq!(
        encoded,
        "mprk1_000G4-0R40M-30E20-9185G-R38E1-W8124-GK2GA-HC5RR-34D1P-70X3R-FPD00"
    );
    // 6 prefix + 55 chars + 10 dashes = 71 chars
    assert_eq!(encoded.len(), 71);
    assert_eq!(decode_recovery_key(&encoded).unwrap(), seed);

    // Lowercase, whitespace, no dashes, and Crockford typo aliases O->0, I/L->1 accepted in body
    let body = encoded.strip_prefix("mprk1_").unwrap();
    let fuzzy = format!(
        "  MPRK1_{}  ",
        body.to_ascii_lowercase()
            .replace('-', "")
            .replace('0', "o")
            .replace('1', "l")
    );
    assert_eq!(decode_recovery_key(&fuzzy).unwrap(), seed);

    // Single-character tamper fails checksum
    let mut tampered = encoded.clone().into_bytes();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] = if tampered[last_idx] == b'0' { b'8' } else { b'0' };
    let tampered_str = String::from_utf8(tampered).unwrap();
    assert_eq!(
        decode_recovery_key(&tampered_str).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Non-canonical trailing 3 padding bits rejected (last char LSB = 1 != 0)
    let mut non_canon = encoded.clone().into_bytes();
    non_canon[last_idx] = b'1';
    assert_eq!(
        decode_recovery_key(&String::from_utf8(non_canon).unwrap()).unwrap_err(),
        CryptoError::InvalidRecoveryKey
    );

    // Verify raw 2-byte checksum matches golden hex `6680`
    let mut chk_preimage = Vec::from(RECOVERY_KEY_DOMAIN_SEP.as_bytes());
    chk_preimage.extend_from_slice(&seed);
    let chk_digest = sha256(&chk_preimage);
    assert_eq!(&chk_digest[0..2], &[0x66, 0x80]);

    // Golden 128-bit mpdevfp2: device fingerprint vector (matches TEST_VECTORS root_pubkey)
    let golden_pk: [u8; 32] = [
        0xd0, 0x4a, 0xb2, 0x32, 0x74, 0x2b, 0xb4, 0xab, 0x3a, 0x13, 0x68, 0xbd, 0x46, 0x15, 0xe4,
        0xe6, 0xd0, 0x22, 0x4a, 0xb7, 0x1a, 0x01, 0x6b, 0xaf, 0x85, 0x20, 0xa3, 0x32, 0xc9, 0x77,
        0x87, 0x37,
    ];
    assert_eq!(
        compute_device_fingerprint(&golden_pk),
        "ad1a8375-03ecc659-ad64922d-16cf6eb6"
    );

    // RFC 9421 rec.<32hex> and link.<32hex> KeyId parsing + in-library digest binding!
    let rec_sk = test_signing_key(88);
    let rec_pk = rec_sk.verifying_key().to_bytes();
    let rec_digest = sha256(&rec_pk);
    let mut rec_prefix = [0u8; 16];
    rec_prefix.copy_from_slice(&rec_digest[0..16]);
    let rec_kid = KeyId::Recovery {
        root_pubkey_sha256_prefix: rec_prefix,
    };
    let link_kid = KeyId::DeviceLink {
        device_pubkey_sha256_prefix: rec_prefix,
    };
    assert_eq!(KeyId::parse(&rec_kid.format()).unwrap(), rec_kid);
    assert_eq!(KeyId::parse(&link_kid.format()).unwrap(), link_kid);
    assert!(KeyId::parse("rec.short").is_err());
    assert!(KeyId::parse("link.ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ").is_err());

    // Positive & mismatched-prefix negative verify_rfc9421_request tests for BOTH rec. and link.!
    let now_s = 1_795_450_000i64;
    let body = b"{\"test\":1}";
    let cd = compute_content_digest(body);
    for (path, good_kid, bad_kid) in [
        (
            "/v1/accounts/recover-lookup",
            rec_kid.format(),
            "rec.00000000000000000000000000000000".to_string(),
        ),
        (
            "/v1/device-links/claim",
            link_kid.format(),
            "link.00000000000000000000000000000000".to_string(),
        ),
    ] {
        for (kid, should_pass) in [(&good_kid, true), (&bad_kid, false)] {
            let params = format!(
                "(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-type\" \"content-digest\");created={};expires={};nonce=\"nonce_12345678901234567890\";keyid=\"{}\";alg=\"ed25519\";tag=\"mp1\"",
                now_s - 5,
                now_s + 55,
                kid
            );
            let sig_input_hdr = format!("mp1={params}");
            let parsed = parse_signature_input(&sig_input_hdr).unwrap();
            let dummy_req = Rfc9421Request {
                method: HttpMethod::Post,
                authority: "api.multiplayer.tech",
                path,
                query: "?",
                content_type: Some("application/json"),
                content_digest: Some(&cd),
                has_content_encoding: false,
                body,
                signature_input: &sig_input_hdr,
                signature: "",
            };
            let base = build_signature_base(&dummy_req, &parsed).unwrap();
            let sig = rec_sk.sign(&base).to_bytes();
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
            let sig_hdr = format!("mp1=:{sig_b64}:");
            let req = Rfc9421Request {
                signature: &sig_hdr,
                ..dummy_req
            };
            let res = verify_rfc9421_request(&req, "api.multiplayer.tech", &rec_pk, now_s);
            if should_pass {
                assert!(res.is_ok(), "expected {kid} on {path} to pass: {res:?}");
            } else {
                assert_eq!(res.unwrap_err(), Rfc9421Error::InvalidKeyId);
            }
        }
    }
}

proptest! {
    #[test]
    fn mp1_decoder_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..9000)) {
        let _ = decode_frame(&data);
    }

    #[test]
    fn endpoint_decoder_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = EndpointDescriptor::decode(&data);
    }

    #[test]
    fn presence_delta_roundtrips(
        acct in 1u64..=MAX_SAFE_ID,
        vis in 0u8..=3u8,
        party in proptest::option::of(1u64..=MAX_SAFE_ID),
        ts in 0u64..=MAX_SAFE_ID,
        seq in any::<u32>(),
    ) {
        let msg = Mp1Message::PresenceDelta(PresenceEntry {
            account_id: AccountId::new(acct).unwrap(),
            status: PresenceVisibility::from_u8(vis).unwrap(),
            joinable_party_id: party.map(|p| PartyId::new(p).unwrap()),
            updated_ms: ts,
        });
        let encoded = encode_frame(seq, &msg).unwrap();
        let (hdr, decoded) = decode_frame(&encoded).unwrap();
        prop_assert_eq!(hdr.seq, seq);
        prop_assert_eq!(decoded, msg);
    }
}

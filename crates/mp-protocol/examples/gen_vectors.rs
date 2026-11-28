use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use ed25519_dalek::{Signer, SigningKey};
use mp_protocol::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let root_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let root_pk = root_sk.verifying_key().to_bytes();
    let dev_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let dev_pk = dev_sk.verifying_key().to_bytes();

    let iat = 1_795_430_000i64;
    let exp = iat + 86_400;
    let cwt = encode_device_cwt(&root_sk, &dev_pk, iat, exp).unwrap();
    let _ = verify_device_cwt(&cwt, &root_pk, Some(&dev_pk), iat + 10).unwrap();

    // RFC 9421 POST vector
    let body = br#"{"visibility":1,"join_mode":0,"relay_policy":1,"max_members":4}"#;
    let cd = compute_content_digest(body);
    let nonce = "TestVectorNonce_0123456789";
    let keyid = "1001.2002";
    let post_sig_in = format!(
        "mp1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-type\" \"content-digest\");created={iat};expires={};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ed25519\";tag=\"mp1\"",
        iat + 60
    );
    let post_parsed = parse_signature_input(&post_sig_in).unwrap();
    let post_req = Rfc9421Request {
        method: HttpMethod::Post,
        authority: "api.multiplayer.tech",
        path: "/v1/parties",
        query: "?",
        content_type: Some("application/json"),
        content_digest: Some(&cd),
        has_content_encoding: false,
        body,
        signature_input: &post_sig_in,
        signature: "",
    };
    let post_base = build_signature_base(&post_req, &post_parsed).unwrap();
    let post_sig_hdr = format!("mp1=:{}:", B64_STD.encode(dev_sk.sign(&post_base).to_bytes()));

    // RFC 9421 GET with query vector
    let get_sig_in = format!(
        "mp1=(\"@method\" \"@authority\" \"@path\" \"@query\");created={iat};expires={};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ed25519\";tag=\"mp1\"",
        iat + 60
    );
    let get_parsed = parse_signature_input(&get_sig_in).unwrap();
    let get_req = Rfc9421Request {
        method: HttpMethod::Get,
        authority: "api.multiplayer.tech",
        path: "/v1/accounts/resolve",
        query: "?handle=patrick",
        content_type: None,
        content_digest: None,
        has_content_encoding: false,
        body: b"",
        signature_input: &get_sig_in,
        signature: "",
    };
    let get_base = build_signature_base(&get_req, &get_parsed).unwrap();
    let get_sig_hdr = format!("mp1=:{}:", B64_STD.encode(dev_sk.sign(&get_base).to_bytes()));

    // EndpointDescriptors
    let ep_force = EndpointDescriptor {
        transport_kind: TransportKind::IrohQuic,
        relay_url: "https://relay.multiplayer.tech".into(),
        direct_addrs: vec![],
    };
    let ep_force_bytes = ep_force.encode().unwrap();

    let ep_lan = EndpointDescriptor {
        transport_kind: TransportKind::DirectQuic,
        relay_url: String::new(),
        direct_addrs: vec![DirectAddr::V4 {
            ip: [10, 0, 0, 42],
            port: 8788,
        }],
    };
    let ep_lan_bytes = ep_lan.encode().unwrap();

    // MP1 frames
    let f_hello = encode_frame(
        0,
        &Mp1Message::HelloAck {
            session_id: SessionId::new(777).unwrap(),
            server_now_ms: 1_795_430_000_123,
            ping_interval_ms: 20_000,
        },
    )
    .unwrap();
    let f_presence = encode_frame(
        1,
        &Mp1Message::PresenceSet {
            visibility: PresenceVisibility::Online,
            share_party: true,
        },
    )
    .unwrap();
    let f_ep_update = encode_frame(
        2,
        &Mp1Message::PartyEndpointUpdate {
            endpoint: ep_force.clone(),
        },
    )
    .unwrap();
    let f_snapshot = encode_frame(
        0,
        &Mp1Message::PartySnapshot(PartySnapshot {
            party_id: PartyId::new(5001).unwrap(),
            party_epoch: 1,
            leader_account_id: AccountId::new(1001).unwrap(),
            leader_device_id: DeviceId::new(2002).unwrap(),
            visibility: PartyVisibility::Friends,
            join_mode: PartyJoinMode::ApprovalRequired,
            relay_policy: RelayPolicy::ForceRelays,
            max_members: 4,
            pinned_relay_url: "https://relay.multiplayer.tech".into(),
            members: vec![PartyMemberRecord {
                device_id: DeviceId::new(2002).unwrap(),
                account_id: AccountId::new(1001).unwrap(),
                root_pubkey: root_pk,
                device_pubkey: dev_pk,
                device_cwt: cwt.clone(),
                endpoint: ep_force,
                joined_seq: 1,
                connected: true,
            }],
        }),
    )
    .unwrap();

    // Invite hashes
    let raw_inv = [0x33u8; 32];
    let acct_inv_hash = hash_account_invite_secret(&raw_inv);
    let party_inv_hash = hash_party_invite_secret(PartyId::new(5001).unwrap(), &raw_inv);

    println!(
        r#"{{
  "schema": "multiplayer.tech/mp1-interop-vectors/v1",
  "keys": {{
    "root_seed_hex": "{}",
    "root_pubkey_hex": "{}",
    "root_pubkey_b64": "{}",
    "root_pubkey_sha256_hex": "{}",
    "device_seed_hex": "{}",
    "device_pubkey_hex": "{}",
    "device_pubkey_b64": "{}"
  }},
  "cwt_rfc8392_8747_9052_9864": {{
    "alg": -19,
    "protected_header_hex": "a10132",
    "iat": {iat},
    "exp": {exp},
    "cwt_hex": "{}",
    "cwt_b64": "{}"
  }},
  "rfc9421_post": {{
    "method": "POST",
    "authority": "api.multiplayer.tech",
    "path": "/v1/parties",
    "query": "?",
    "content_type": "application/json",
    "body_utf8": {},
    "content_digest": "{}",
    "signature_input": {},
    "signature_base_utf8": {},
    "signature": "{}"
  }},
  "rfc9421_get_query": {{
    "method": "GET",
    "authority": "api.multiplayer.tech",
    "path": "/v1/accounts/resolve",
    "query": "?handle=patrick",
    "signature_input": {},
    "signature_base_utf8": {},
    "signature": "{}"
  }},
  "endpoint_descriptors": {{
    "force_relays_iroh_hex": "{}",
    "no_relays_lan_v4_hex": "{}"
  }},
  "mp1_frames": {{
    "hello_ack_hex": "{}",
    "presence_set_hex": "{}",
    "party_endpoint_update_hex": "{}",
    "party_snapshot_1member_hex": "{}"
  }},
  "invite_hashes": {{
    "raw_secret_hex": "{}",
    "account_invite_token": "mpinv1_{}",
    "account_invite_sha256_hex": "{}",
    "party_id": 5001,
    "party_invite_link": "mppi1_5001_{}",
    "party_invite_sha256_hex": "{}"
  }}
}}"#,
        hex(&[0x11u8; 32]),
        hex(&root_pk),
        B64_STD.encode(root_pk),
        hex(&sha256(&root_pk)),
        hex(&[0x22u8; 32]),
        hex(&dev_pk),
        B64_STD.encode(dev_pk),
        hex(&cwt),
        B64_STD.encode(&cwt),
        serde_json_escape(std::str::from_utf8(body).unwrap()),
        cd,
        serde_json_escape(&post_sig_in),
        serde_json_escape(std::str::from_utf8(&post_base).unwrap()),
        post_sig_hdr,
        serde_json_escape(&get_sig_in),
        serde_json_escape(std::str::from_utf8(&get_base).unwrap()),
        get_sig_hdr,
        hex(&ep_force_bytes),
        hex(&ep_lan_bytes),
        hex(&f_hello),
        hex(&f_presence),
        hex(&f_ep_update),
        hex(&f_snapshot),
        hex(&raw_inv),
        B64_URL.encode(raw_inv),
        hex(&acct_inv_hash),
        B64_URL.encode(raw_inv),
        hex(&party_inv_hash),
    );
}

fn serde_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

//! Comprehensive integration tests for `zero_network` signaling, WebSocket hibernation attachment,
//! constant-time HMAC-SHA256 verification, single-use invite burning, and dead-drop piping.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use zero_network::{
    authenticate_host, constant_time_eq, default_ice_servers_json, extract_bearer_token,
    extract_peer_id, extract_secret_from_params, parse_custom_ice_servers, parse_host_secret,
    parse_query_secret, process_dead_drop, process_host_query_upgrade, process_host_upgrade,
    process_host_upgrade_authenticated, process_ice_servers, process_match_request,
    process_stage_invite, EphemeralRoomState, HibernatingSocket, HostAttachment, HttpResponse,
    MatchResponse, MockHostSocket, NetworkError, StageInviteRequest, MAX_BURNED_UUIDS,
    MAX_DROP_BODY_BYTES,
};
#[cfg(target_arch = "wasm32")]
use zero_network::{build_default_stun_response, cors_preflight_response, with_cors};
use zero_protocol::crypto::{compute_invite_token, X25519Keypair};
use zero_protocol::{
    from_json_str, to_json_bytes, to_json_string, DropPayload, InvitePayload, SdpAnswer, SdpOffer,
};

fn sample_invite_payload(
    do_id: &str,
    invite_uuid: &str,
    token: &str,
    host_pubkey: [u8; 32],
) -> InvitePayload {
    InvitePayload {
        do_id: do_id.to_string(),
        invite_uuid: invite_uuid.to_string(),
        token: token.to_string(),
        sdp_offer: SdpOffer {
            sdp: "v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\na=setup:actpass\r\n".to_string(),
        },
        host_public_key: host_pubkey,
        guest_private_key: None,
        host_peer_id: Some("host-peer-1".to_string()),
        assigned_peer_id: Some("guest-peer-1".to_string()),
        host_signing_key: None,
    }
}

fn sample_drop_payload(invite_uuid: &str, token: &str) -> DropPayload {
    let joiner_kp = X25519Keypair::from_private_key([0x42; 32]);
    DropPayload {
        invite_uuid: invite_uuid.to_string(),
        token: token.to_string(),
        sdp_answer: SdpAnswer {
            sdp: "v=0\r\no=- 999 2 IN IP4 127.0.0.1\r\na=setup:active\r\n".to_string(),
        },
        joiner_public_key: *joiner_kp.public_key_bytes(),
        joiner_peer_id: None,
        joiner_signing_key: None,
        sealed_sdp_answer: None,
        signature: None,
    }
}

#[test]
fn test_host_upgrade_accepts_hex_and_base64_secrets() {
    let raw_secret = [0xABu8; 32];
    let hex_secret = hex::encode(raw_secret);
    let b64_std_secret = STANDARD.encode(raw_secret);
    let b64_url_secret = URL_SAFE_NO_PAD.encode(raw_secret);

    // 1. 64-char hex secret
    let mut socket_hex = MockHostSocket::new();
    let res_hex = process_host_upgrade(Some("websocket"), Some(&hex_secret), &mut socket_hex)
        .expect("hex secret upgrade should succeed");
    assert_eq!(res_hex.status, 101);
    assert!(socket_hex.hibernating);
    assert_eq!(
        socket_hex.recover_host_secret().unwrap(),
        Some(HostAttachment::new(raw_secret))
    );

    // 2. Standard Base64 (44 chars) with Bearer prefix
    let mut socket_b64 = MockHostSocket::new();
    let bearer_b64 = format!("Bearer {b64_std_secret}");
    let res_b64 = process_host_upgrade(Some("WebSocket"), Some(&bearer_b64), &mut socket_b64)
        .expect("base64 secret upgrade should succeed");
    assert_eq!(res_b64.status, 101);
    assert!(socket_b64.hibernating);
    assert_eq!(
        socket_b64.recover_host_secret().unwrap(),
        Some(HostAttachment::new(raw_secret))
    );

    // 3. Base64URL no-pad (43 chars)
    let mut socket_url = MockHostSocket::new();
    let res_url = process_host_upgrade(Some("websocket"), Some(&b64_url_secret), &mut socket_url)
        .expect("base64url secret upgrade should succeed");
    assert_eq!(res_url.status, 101);
    assert_eq!(
        socket_url.recover_host_secret().unwrap(),
        Some(HostAttachment::new(raw_secret))
    );

    // 4. Missing or invalid Upgrade header -> 426 Upgrade Required
    let mut socket_no_upg = MockHostSocket::new();
    let err_no_upg = process_host_upgrade(None, Some(&hex_secret), &mut socket_no_upg)
        .expect_err("missing upgrade header must fail");
    assert_eq!(err_no_upg, NetworkError::MissingUpgradeHeader);
    assert_eq!(err_no_upg.status_code(), 426);
    assert!(!socket_no_upg.hibernating);

    // 5. Malformed or wrong-length secret -> 400 Bad Request
    let mut socket_bad_sec = MockHostSocket::new();
    let err_short = process_host_upgrade(Some("websocket"), Some("deadbeef"), &mut socket_bad_sec)
        .expect_err("short secret must fail");
    assert_eq!(err_short, NetworkError::InvalidHostSecret);
    assert_eq!(err_short.status_code(), 400);

    let err_missing = process_host_upgrade(Some("websocket"), None, &mut socket_bad_sec)
        .expect_err("missing secret must fail");
    assert_eq!(err_missing, NetworkError::InvalidHostSecret);
    assert_eq!(err_missing.status_code(), 400);

    // Verify extract_bearer_token helper directly
    assert_eq!(
        extract_bearer_token(Some("  Bearer abc123  ")),
        Some("abc123")
    );
    assert_eq!(extract_bearer_token(Some("bearer   xyz")), Some("xyz"));
    assert_eq!(extract_bearer_token(Some("Bearer   ")), None);
    assert_eq!(extract_bearer_token(Some("   ")), None);
    assert_eq!(extract_bearer_token(None), None);
    assert_eq!(parse_host_secret(&hex_secret).unwrap(), raw_secret);
}

#[test]
fn test_dead_drop_rejects_invalid_or_tampered_hmac_with_403() {
    let host_secret = [0x55u8; 32];
    let invite_uuid = "invite-uuid-001";

    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade");

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    // Compute valid token and tamper with the last character
    let valid_token = compute_invite_token(&host_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let mut tampered_token = valid_token.clone();
    let last_char = tampered_token.pop().unwrap();
    tampered_token.push(if last_char == 'a' { 'b' } else { 'a' });

    let bad_payload = sample_drop_payload(invite_uuid, &tampered_token);
    let bad_bytes = to_json_bytes(&bad_payload).expect("serialize payload");

    let err = process_dead_drop(invite_uuid, None, &bad_bytes, &mut room_state, &mut sockets)
        .expect_err("tampered HMAC must be rejected");
    assert_eq!(err, NetworkError::ForbiddenHmac);
    assert_eq!(err.status_code(), 403);

    // Verify invite UUID was NOT burned and no message was sent to the host WebSocket
    assert!(!room_state.is_burned(invite_uuid));
    assert_eq!(room_state.burned_count(), 0);
    assert!(sockets[0].sent_messages.is_empty());

    // Also test token signed with wrong host_secret
    let wrong_secret = [0x99u8; 32];
    let wrong_key_token = compute_invite_token(&wrong_secret, invite_uuid)
        .expect("compute wrong key token")
        .hmac_hex;
    let wrong_payload = sample_drop_payload(invite_uuid, &wrong_key_token);
    let wrong_bytes = to_json_bytes(&wrong_payload).expect("serialize wrong payload");

    let err_wrong_key = process_dead_drop(
        invite_uuid,
        Some(&format!("Bearer {wrong_key_token}")),
        &wrong_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("wrong key HMAC must be rejected");
    assert_eq!(err_wrong_key, NetworkError::ForbiddenHmac);
    assert_eq!(err_wrong_key.status_code(), 403);
    assert!(!room_state.is_burned(invite_uuid));
    assert!(sockets[0].sent_messages.is_empty());

    // Also test empty token
    let empty_token_payload = sample_drop_payload(invite_uuid, "   ");
    let empty_token_bytes = to_json_bytes(&empty_token_payload).expect("serialize");
    let err_empty = process_dead_drop(
        invite_uuid,
        None,
        &empty_token_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("empty token must be rejected");
    assert_eq!(err_empty, NetworkError::ForbiddenHmac);
    assert_eq!(err_empty.status_code(), 403);
}

#[test]
fn test_dead_drop_burns_uuid_and_rejects_replay_with_410() {
    let host_secret = [0x77u8; 32];
    let invite_uuid = "invite-single-use-42";

    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade");

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    let token = compute_invite_token(&host_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let payload = sample_drop_payload(invite_uuid, &token);
    let body_bytes = to_json_bytes(&payload).expect("serialize payload");

    // First submission succeeds with HTTP 200 and burns the invite_uuid
    let first_res = process_dead_drop(
        invite_uuid,
        Some(&format!("Bearer {token}")),
        &body_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect("first dead drop should succeed");
    assert_eq!(first_res.status, 200);
    assert!(room_state.is_burned(invite_uuid));
    assert_eq!(room_state.burned_count(), 1);
    assert_eq!(sockets[0].sent_messages.len(), 1);

    // Second submission (replay) with identical valid token is rejected with HTTP 410 Gone
    let replay_err = process_dead_drop(
        invite_uuid,
        Some(&format!("Bearer {token}")),
        &body_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("replayed invite_uuid must fail with 410 Gone");
    assert_eq!(replay_err, NetworkError::InviteAlreadyBurned);
    assert_eq!(replay_err.status_code(), 410);

    // Ensure no second message was piped to the host WebSocket
    assert_eq!(sockets[0].sent_messages.len(), 1);
}

#[test]
fn test_valid_dead_drop_pipes_answer_to_hibernating_websocket() {
    let host_secret = [0x33u8; 32];
    let invite_uuid = "invite-e2e-handshake-001";

    // Step 1: Host upgrades WebSocket and hibernates with attached secret
    let mut host_socket = MockHostSocket::new();
    let upgrade_res = process_host_upgrade(
        Some("websocket"),
        Some(&URL_SAFE_NO_PAD.encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade should succeed");
    assert_eq!(upgrade_res.status, 101);
    assert!(host_socket.hibernating);

    // Step 2: Host generates HMAC-SHA256 invite token
    let invite_token = compute_invite_token(&host_secret, invite_uuid).expect("compute token");

    // Step 3: Joiner posts DropPayload containing SDP answer and X25519 public key
    let expected_payload = sample_drop_payload(invite_uuid, &invite_token.hmac_hex);
    let body_bytes = to_json_bytes(&expected_payload).expect("serialize DropPayload");

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    let drop_res = process_dead_drop(
        invite_uuid,
        None,
        &body_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect("valid dead drop should succeed");
    assert_eq!(drop_res.status, 200);
    assert_eq!(drop_res.body, r#"{"status":"ok"}"#);

    // Step 4: Host receives the exact DropPayload over the awakened WebSocket
    assert_eq!(sockets[0].sent_messages.len(), 1);
    let forwarded_json = &sockets[0].sent_messages[0];
    let received_payload: DropPayload =
        from_json_str(forwarded_json).expect("deserialize forwarded DropPayload");
    assert_eq!(received_payload, expected_payload);
}

#[test]
fn test_dead_drop_preserves_joiner_peer_id_to_host_websocket() {
    let host_secret = [0x44u8; 32];
    let invite_uuid = "invite-joiner-peer-id-001";

    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade should succeed");

    let invite_token = compute_invite_token(&host_secret, invite_uuid).expect("compute token");

    let joiner_kp = X25519Keypair::from_private_key([0x55; 32]);
    let payload = DropPayload {
        invite_uuid: invite_uuid.to_string(),
        token: invite_token.hmac_hex.clone(),
        sdp_answer: SdpAnswer {
            sdp: "v=0\r\no=- 100 2 IN IP4 127.0.0.1\r\na=setup:active\r\n".to_string(),
        },
        joiner_public_key: *joiner_kp.public_key_bytes(),
        joiner_peer_id: Some("peer-bob-assigned-123".to_string()),
        joiner_signing_key: None,
        sealed_sdp_answer: None,
        signature: None,
    };
    let body_bytes = to_json_bytes(&payload).expect("serialize DropPayload");

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    let drop_res = process_dead_drop(
        invite_uuid,
        None,
        &body_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect("dead drop with joiner_peer_id should succeed");
    assert_eq!(drop_res.status, 200);

    // Host receives the exact DropPayload containing joiner_peer_id
    assert_eq!(sockets[0].sent_messages.len(), 1);
    let forwarded_json = &sockets[0].sent_messages[0];
    assert!(forwarded_json.contains("\"joiner_peer_id\":\"peer-bob-assigned-123\""));

    let received_payload: DropPayload =
        from_json_str(forwarded_json).expect("deserialize forwarded DropPayload");
    assert_eq!(received_payload, payload);
    assert_eq!(
        received_payload.joiner_peer_id.as_deref(),
        Some("peer-bob-assigned-123")
    );
}

#[test]
fn test_dead_drop_edge_cases_and_dos_guards() {
    let host_secret = [0xAAu8; 32];
    let invite_uuid = "invite-edge-case";

    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade");
    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    let valid_token = compute_invite_token(&host_secret, invite_uuid)
        .expect("token")
        .hmac_hex;
    let valid_payload = sample_drop_payload(invite_uuid, &valid_token);
    let valid_bytes = to_json_bytes(&valid_payload).expect("bytes");

    // 1. Mismatched path_invite_uuid vs payload.invite_uuid -> 400 Bad Request
    let err_mismatch = process_dead_drop(
        "different-invite-uuid",
        None,
        &valid_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("mismatched invite_uuid must fail");
    assert_eq!(err_mismatch, NetworkError::InviteUuidMismatch);
    assert_eq!(err_mismatch.status_code(), 400);

    // 2. Oversized payload (> MAX_DROP_BODY_BYTES) -> 413 Payload Too Large
    let oversized = vec![b'a'; MAX_DROP_BODY_BYTES + 1];
    let err_large = process_dead_drop(invite_uuid, None, &oversized, &mut room_state, &mut sockets)
        .expect_err("oversized body must fail");
    assert_eq!(err_large, NetworkError::PayloadTooLarge);
    assert_eq!(err_large.status_code(), 413);

    // 3. Mismatched Authorization: Bearer header vs payload.token -> 403 Forbidden
    let err_header_mismatch = process_dead_drop(
        invite_uuid,
        Some("Bearer conflicting-token"),
        &valid_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("conflicting header token must fail");
    assert_eq!(err_header_mismatch, NetworkError::ForbiddenHmac);
    assert_eq!(err_header_mismatch.status_code(), 403);

    // 4. Missing host socket -> 404 Not Found
    let mut empty_sockets: Vec<MockHostSocket> = Vec::new();
    let err_no_host = process_dead_drop(
        invite_uuid,
        None,
        &valid_bytes,
        &mut room_state,
        &mut empty_sockets,
    )
    .expect_err("missing host socket must return 404");
    assert_eq!(err_no_host, NetworkError::HostSocketUnavailable);
    assert_eq!(err_no_host.status_code(), 404);

    // 5. Burn capacity exhaustion -> 429 Too Many Requests
    let mut full_state = EphemeralRoomState::new();
    for i in 0..MAX_BURNED_UUIDS {
        assert!(full_state.burn_uuid(format!("burned-{i}")));
    }
    let err_capacity = process_dead_drop(
        invite_uuid,
        None,
        &valid_bytes,
        &mut full_state,
        &mut sockets,
    )
    .expect_err("full burn table must return 429");
    assert_eq!(err_capacity, NetworkError::BurnCapacityExceeded);
    assert_eq!(err_capacity.status_code(), 429);
}

#[test]
fn test_ice_endpoint_returns_default_stun_fallback() {
    let resp = process_ice_servers(None);
    assert_eq!(resp.status, 200);

    let json: serde_json::Value = serde_json::from_str(&resp.body).expect("parse JSON body");

    assert!(json.get("iceServers").is_some());
    let ice_servers = json["iceServers"]
        .as_array()
        .expect("iceServers should be an array");
    assert_eq!(ice_servers.len(), 2);

    let urls: Vec<&str> = ice_servers
        .iter()
        .map(|s| s["urls"].as_str().expect("urls string"))
        .collect();
    assert_eq!(
        urls,
        vec![
            "stun:stun.cloudflare.com:3478",
            "stun:stun.l.google.com:19302"
        ]
    );

    // Verify default_ice_servers_json helper consistency
    assert_eq!(json, default_ice_servers_json());
}

#[test]
fn test_parse_custom_ice_servers_modes() {
    // Mode 2a: Valid array wrapped into { "iceServers": ... }
    let raw_arr = r#"[{"urls":"turn:turn.example.com:3478","username":"user","credential":"pwd"}]"#;
    let parsed_arr = parse_custom_ice_servers(raw_arr).expect("parse custom array");
    let arr = parsed_arr["iceServers"]
        .as_array()
        .expect("iceServers array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["urls"], "turn:turn.example.com:3478");

    // Mode 2b: Valid object already containing iceServers
    let raw_obj = r#"{"iceServers":[{"urls":"turn:turn.override.com:3478"}]}"#;
    let parsed_obj = parse_custom_ice_servers(raw_obj).expect("parse custom object");
    let arr2 = parsed_obj["iceServers"]
        .as_array()
        .expect("iceServers array");
    assert_eq!(arr2.len(), 1);
    assert_eq!(arr2[0]["urls"], "turn:turn.override.com:3478");

    // Mode 2c: Flat credential object containing urls
    let raw_flat = r#"{"urls":"turn:turn.cloudflare.com:3478","username":"u","credential":"p"}"#;
    let parsed_flat = parse_custom_ice_servers(raw_flat).expect("parse flat credential object");
    let arr3 = parsed_flat["iceServers"]
        .as_array()
        .expect("iceServers array");
    assert_eq!(arr3.len(), 1);
    assert_eq!(arr3[0]["urls"], "turn:turn.cloudflare.com:3478");
    assert_eq!(arr3[0]["username"], "u");
    assert_eq!(arr3[0]["credential"], "p");

    // Malformed JSON -> None
    assert!(parse_custom_ice_servers("not valid json").is_none());

    // Object without iceServers -> None
    assert!(parse_custom_ice_servers(r#"{"other":"key"}"#).is_none());

    // Primitive number -> None
    assert!(parse_custom_ice_servers("123").is_none());
}

#[test]
fn test_stage_invite_and_match_atomic_consumption() {
    let host_secret = [0x11u8; 32];
    let host_hex = hex::encode(host_secret);
    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&host_hex), &mut host_socket)
        .expect("host upgrade");

    let mut sockets = vec![host_socket];
    let room_state = EphemeralRoomState::new();

    // 1. Initial match with no staged invites -> 200 OK with MatchResponse::Empty
    let match_res_empty =
        process_match_request(&room_state, &mut sockets, 0).expect("match request should succeed");
    assert_eq!(match_res_empty.status, 200);
    let decoded_empty: MatchResponse =
        from_json_str(&match_res_empty.body).expect("deserialize MatchResponse::Empty");
    assert_eq!(decoded_empty, MatchResponse::Empty);
    assert_eq!(match_res_empty.body, r#"{"status":"empty"}"#);

    // 2. Host stages a valid invite via process_stage_invite
    let invite_uuid = "staged-invite-001";
    let token = compute_invite_token(&host_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let invite = sample_invite_payload("room-alpha", invite_uuid, &token, [0x22u8; 32]);
    let stage_req = StageInviteRequest {
        invite: invite.clone(),
    };
    let stage_bytes = to_json_bytes(&stage_req).expect("serialize StageInviteRequest");

    let stage_res = process_stage_invite(
        Some(&format!("Bearer {host_hex}")),
        &stage_bytes,
        &room_state,
        &mut sockets,
    )
    .expect("stage invite should succeed");
    assert_eq!(stage_res.status, 200);

    // Verify attachment now contains staged_invite
    let att = sockets[0].recover_host_secret().unwrap().unwrap();
    assert_eq!(att.staged_invite, Some(invite.clone()));

    // 3. Match request selects the staged invite and atomically clears it
    let match_res = process_match_request(&room_state, &mut sockets, 0)
        .expect("match request with staged invite");
    assert_eq!(match_res.status, 200);
    let decoded_match: MatchResponse =
        from_json_str(&match_res.body).expect("deserialize MatchResponse::Matched");
    assert_eq!(decoded_match, MatchResponse::Matched { invite });

    // 4. Verify socket attachment had staged_invite atomically cleared (now None)
    let att_after = sockets[0].recover_host_secret().unwrap().unwrap();
    assert_eq!(att_after.staged_invite, None);

    // 5. Subsequent match request is Empty
    let match_res_empty2 =
        process_match_request(&room_state, &mut sockets, 0).expect("second match should be empty");
    let decoded_empty2: MatchResponse =
        from_json_str(&match_res_empty2.body).expect("deserialize MatchResponse::Empty");
    assert_eq!(decoded_empty2, MatchResponse::Empty);
}

#[test]
fn test_stage_invite_authorization_and_hmac_validation() {
    let host_secret = [0x33u8; 32];
    let host_hex = hex::encode(host_secret);
    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&host_hex), &mut host_socket)
        .expect("host upgrade");

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    let invite_uuid = "secure-invite-002";
    let valid_token = compute_invite_token(&host_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let valid_invite = sample_invite_payload("room-beta", invite_uuid, &valid_token, [0x44u8; 32]);
    let valid_bytes = to_json_bytes(&valid_invite).expect("serialize invite");

    // 1. Missing or invalid secret -> 400 Bad Request
    let err_no_sec = process_stage_invite(None, &valid_bytes, &room_state, &mut sockets)
        .expect_err("missing secret must fail");
    assert_eq!(err_no_sec, NetworkError::InvalidHostSecret);
    assert_eq!(err_no_sec.status_code(), 400);

    // 2. Secret does not match any connected host socket -> 404 HostSocketUnavailable
    let wrong_host_secret = [0x99u8; 32];
    let wrong_hex = hex::encode(wrong_host_secret);
    let err_wrong_sock =
        process_stage_invite(Some(&wrong_hex), &valid_bytes, &room_state, &mut sockets)
            .expect_err("unknown host secret socket must fail");
    assert_eq!(err_wrong_sock, NetworkError::HostSocketUnavailable);
    assert_eq!(err_wrong_sock.status_code(), 404);

    // 3. Tampered token in InvitePayload -> 403 Forbidden
    let tampered_invite =
        sample_invite_payload("room-beta", invite_uuid, "deadbeef-bad-hmac", [0x44u8; 32]);
    let tampered_bytes = to_json_bytes(&tampered_invite).expect("serialize tampered");
    let err_tampered =
        process_stage_invite(Some(&host_hex), &tampered_bytes, &room_state, &mut sockets)
            .expect_err("tampered HMAC must fail");
    assert_eq!(err_tampered, NetworkError::ForbiddenHmac);
    assert_eq!(err_tampered.status_code(), 403);

    // 4. Burned invite UUID -> 410 Gone
    assert!(room_state.burn_uuid(invite_uuid.to_string()));
    let err_burned = process_stage_invite(Some(&host_hex), &valid_bytes, &room_state, &mut sockets)
        .expect_err("burned invite must fail");
    assert_eq!(err_burned, NetworkError::InviteAlreadyBurned);
    assert_eq!(err_burned.status_code(), 410);

    // Ensure socket staged_invite was never populated
    let att = sockets[0].recover_host_secret().unwrap().unwrap();
    assert_eq!(att.staged_invite, None);
}

#[test]
fn test_match_skips_burned_staged_invites() {
    let host_secret = [0x55u8; 32];
    let host_hex = hex::encode(host_secret);
    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&host_hex), &mut host_socket)
        .expect("host upgrade");

    let invite_uuid = "pre-burned-invite-003";
    let token = compute_invite_token(&host_secret, invite_uuid)
        .expect("token")
        .hmac_hex;
    let invite = sample_invite_payload("room-gamma", invite_uuid, &token, [0x66u8; 32]);

    // Attach staged invite directly
    host_socket
        .attach_host_secret(&HostAttachment::with_staged_invite(host_secret, invite))
        .unwrap();

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    // Burn the UUID in room state
    assert!(room_state.burn_uuid(invite_uuid.to_string()));

    // Match request must skip the burned staged invite and return Empty
    let match_res =
        process_match_request(&room_state, &mut sockets, 0).expect("match request should succeed");
    let decoded: MatchResponse = from_json_str(&match_res.body).expect("deserialize");
    assert_eq!(decoded, MatchResponse::Empty);

    // Staged invite was NOT cleared because it was skipped
    let att = sockets[0].recover_host_secret().unwrap().unwrap();
    assert!(att.staged_invite.is_some());
}

#[test]
fn test_match_pseudo_random_distribution_multiple_hosts() {
    let secret_1 = [0x11u8; 32];
    let secret_2 = [0x22u8; 32];

    let mut sock_1 = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&hex::encode(secret_1)), &mut sock_1)
        .expect("host 1");
    let mut sock_2 = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&hex::encode(secret_2)), &mut sock_2)
        .expect("host 2");

    let invite_1 = sample_invite_payload(
        "room-multi",
        "inv-1",
        &compute_invite_token(&secret_1, "inv-1").unwrap().hmac_hex,
        [0xAA; 32],
    );
    let invite_2 = sample_invite_payload(
        "room-multi",
        "inv-2",
        &compute_invite_token(&secret_2, "inv-2").unwrap().hmac_hex,
        [0xBB; 32],
    );

    let mut sockets = vec![sock_1, sock_2];
    let room_state = EphemeralRoomState::new();

    // Stage invites on both hosts
    process_stage_invite(
        Some(&hex::encode(secret_1)),
        &to_json_bytes(&invite_1).unwrap(),
        &room_state,
        &mut sockets,
    )
    .unwrap();
    process_stage_invite(
        Some(&hex::encode(secret_2)),
        &to_json_bytes(&invite_2).unwrap(),
        &room_state,
        &mut sockets,
    )
    .unwrap();

    // With selector_seed = 1: 1 % 2 == index 1 (sock_2) selected
    let res_1 = process_match_request(&room_state, &mut sockets, 1).unwrap();
    let decoded_1: MatchResponse = from_json_str(&res_1.body).unwrap();
    assert_eq!(decoded_1, MatchResponse::Matched { invite: invite_2 });

    // Now only sock_1 has a staged invite: next call must return invite_1
    let res_2 = process_match_request(&room_state, &mut sockets, 5).unwrap();
    let decoded_2: MatchResponse = from_json_str(&res_2.body).unwrap();
    assert_eq!(decoded_2, MatchResponse::Matched { invite: invite_1 });

    // Both consumed -> Empty
    let res_3 = process_match_request(&room_state, &mut sockets, 0).unwrap();
    let decoded_3: MatchResponse = from_json_str(&res_3.body).unwrap();
    assert_eq!(decoded_3, MatchResponse::Empty);
}

#[test]
fn test_multi_host_targeted_dead_drop_routing() {
    let secret_a = [0xAAu8; 32];
    let secret_b = [0xBBu8; 32];
    let secret_c = [0xCCu8; 32];

    let mut sock_a = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&hex::encode(secret_a)), &mut sock_a).unwrap();
    let mut sock_b = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&hex::encode(secret_b)), &mut sock_b).unwrap();
    let mut sock_c = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&hex::encode(secret_c)), &mut sock_c).unwrap();

    let mut sockets = vec![sock_a, sock_b, sock_c];
    let mut room_state = EphemeralRoomState::new();

    // 1. Joiner sends dead drop targeted at Host B's invite UUID
    let uuid_b = "uuid-for-host-b";
    let token_b = compute_invite_token(&secret_b, uuid_b).unwrap().hmac_hex;
    let payload_b = sample_drop_payload(uuid_b, &token_b);
    let bytes_b = to_json_bytes(&payload_b).unwrap();

    let res_b = process_dead_drop(uuid_b, None, &bytes_b, &mut room_state, &mut sockets).unwrap();
    assert_eq!(res_b.status, 200);

    // Verify: STRICTLY socket B received the message; sockets A and C received NOTHING!
    assert!(
        sockets[0].sent_messages.is_empty(),
        "Host A must receive 0 messages"
    );
    assert_eq!(
        sockets[1].sent_messages.len(),
        1,
        "Host B must receive exactly 1 message"
    );
    assert!(
        sockets[2].sent_messages.is_empty(),
        "Host C must receive 0 messages"
    );

    let received_b: DropPayload = from_json_str(&sockets[1].sent_messages[0]).unwrap();
    assert_eq!(received_b, payload_b);

    // 2. Next joiner sends dead drop targeted at Host C's invite UUID
    let uuid_c = "uuid-for-host-c";
    let token_c = compute_invite_token(&secret_c, uuid_c).unwrap().hmac_hex;
    let payload_c = sample_drop_payload(uuid_c, &token_c);
    let bytes_c = to_json_bytes(&payload_c).unwrap();

    let res_c = process_dead_drop(uuid_c, None, &bytes_c, &mut room_state, &mut sockets).unwrap();
    assert_eq!(res_c.status, 200);

    assert!(
        sockets[0].sent_messages.is_empty(),
        "Host A still has 0 messages"
    );
    assert_eq!(
        sockets[1].sent_messages.len(),
        1,
        "Host B still has 1 message"
    );
    assert_eq!(
        sockets[2].sent_messages.len(),
        1,
        "Host C received its message"
    );

    let received_c: DropPayload = from_json_str(&sockets[2].sent_messages[0]).unwrap();
    assert_eq!(received_c, payload_c);

    // 3. Foreign token not matching ANY host -> 403 Forbidden; none of the sockets receive messages
    let foreign_secret = [0xEEu8; 32];
    let uuid_x = "uuid-foreign";
    let token_x = compute_invite_token(&foreign_secret, uuid_x)
        .unwrap()
        .hmac_hex;
    let payload_x = sample_drop_payload(uuid_x, &token_x);
    let bytes_x = to_json_bytes(&payload_x).unwrap();

    let err_foreign = process_dead_drop(uuid_x, None, &bytes_x, &mut room_state, &mut sockets)
        .expect_err("foreign token must fail");
    assert_eq!(err_foreign, NetworkError::ForbiddenHmac);
    assert_eq!(err_foreign.status_code(), 403);

    assert_eq!(sockets[0].sent_messages.len(), 0);
    assert_eq!(sockets[1].sent_messages.len(), 1);
    assert_eq!(sockets[2].sent_messages.len(), 1);
}

#[test]
fn test_stage_and_match_wire_json_serialization() {
    let invite = sample_invite_payload("room-test", "uuid-test", "tok-123", [0x77; 32]);

    // StageInviteRequest
    let req = StageInviteRequest {
        invite: invite.clone(),
    };
    let req_json = to_json_string(&req).unwrap();
    let req_decoded: StageInviteRequest = from_json_str(&req_json).unwrap();
    assert_eq!(req, req_decoded);

    // MatchResponse::Matched
    let res_matched = MatchResponse::Matched {
        invite: invite.clone(),
    };
    let matched_json = to_json_string(&res_matched).unwrap();
    assert!(matched_json.contains(r#""status":"matched""#));
    let matched_decoded: MatchResponse = from_json_str(&matched_json).unwrap();
    assert_eq!(res_matched, matched_decoded);

    // MatchResponse::Empty
    let res_empty = MatchResponse::Empty;
    let empty_json = to_json_string(&res_empty).unwrap();
    assert_eq!(empty_json, r#"{"status":"empty"}"#);
    let empty_decoded: MatchResponse = from_json_str(&empty_json).unwrap();
    assert_eq!(res_empty, empty_decoded);
}

#[test]
fn test_host_query_secret_authentication() {
    let valid_secret = [0x42u8; 32];
    let valid_hex = hex::encode(valid_secret);

    // Direct verification of parse_query_secret
    assert_eq!(parse_query_secret("/host/room1?secret=aabbcc"), Some("aabbcc".to_string()));
    assert_eq!(parse_query_secret("/host/room1?host_secret=ddeeff"), Some("ddeeff".to_string()));
    assert_eq!(parse_query_secret("/host/room1?other=123"), None);

    // Direct verification of authenticate_host
    assert_eq!(authenticate_host(Some(&valid_hex), None).unwrap(), valid_secret);
    assert_eq!(
        authenticate_host(Some("not_a_valid_hex"), None).unwrap_err(),
        NetworkError::Unauthorized
    );

    // 1. GET /host/:do_id?secret=<valid_hex> successfully authenticates
    let mut socket_ok = MockHostSocket::new();
    let url_valid = format!("/host/room-abc?secret={valid_hex}");
    let res = process_host_query_upgrade(Some("websocket"), &url_valid, None, &mut socket_ok)
        .expect("valid query secret upgrade should succeed");
    assert_eq!(res.status, 101);
    assert!(socket_ok.hibernating);
    assert_eq!(
        socket_ok.recover_host_secret().unwrap(),
        Some(HostAttachment::new(valid_secret))
    );

    // Also verify with ?host_secret= alias
    let mut socket_alias = MockHostSocket::new();
    let url_alias = format!("/host/room-abc?host_secret={valid_hex}");
    let res_alias = process_host_query_upgrade(Some("websocket"), &url_alias, None, &mut socket_alias)
        .expect("valid host_secret alias upgrade should succeed");
    assert_eq!(res_alias.status, 101);
    assert!(socket_alias.hibernating);

    // 2. GET /host/:do_id?secret=<invalid_hex> returns 401 Unauthorized
    let mut socket_bad_hex = MockHostSocket::new();
    let err_bad_hex = process_host_query_upgrade(
        Some("websocket"),
        "/host/room-abc?secret=not_a_valid_hex_string_12345",
        None,
        &mut socket_bad_hex,
    )
    .expect_err("invalid hex secret must fail");
    assert_eq!(err_bad_hex, NetworkError::Unauthorized);
    assert_eq!(err_bad_hex.status_code(), 401);
    assert!(!socket_bad_hex.hibernating);

    // Short hex secret (e.g. 8 chars instead of 64 chars) -> 401 Unauthorized
    let mut socket_short_hex = MockHostSocket::new();
    let err_short_hex = process_host_query_upgrade(
        Some("websocket"),
        "/host/room-abc?secret=deadbeef",
        None,
        &mut socket_short_hex,
    )
    .expect_err("short hex secret must fail");
    assert_eq!(err_short_hex, NetworkError::Unauthorized);
    assert_eq!(err_short_hex.status_code(), 401);

    // Missing secret parameter completely -> 401 Unauthorized
    let mut socket_missing = MockHostSocket::new();
    let err_missing = process_host_query_upgrade(
        Some("websocket"),
        "/host/room-abc",
        None,
        &mut socket_missing,
    )
    .expect_err("missing query secret must fail");
    assert_eq!(err_missing, NetworkError::Unauthorized);
    assert_eq!(err_missing.status_code(), 401);

    // 3. Constant-time comparison against expected room secret
    let room_secret = [0x55u8; 32];
    let other_secret = [0x99u8; 32];
    let room_hex = hex::encode(room_secret);
    let other_hex = hex::encode(other_secret);

    // Matching room secret succeeds
    let mut socket_room_match = MockHostSocket::new();
    let res_room = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-abc?secret={room_hex}"),
        Some(&room_secret),
        &mut socket_room_match,
    )
    .expect("matching room secret should succeed");
    assert_eq!(res_room.status, 101);

    // Mismatched room secret returns 401 Unauthorized
    let mut socket_mismatch = MockHostSocket::new();
    let err_mismatch = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-abc?secret={other_hex}"),
        Some(&room_secret),
        &mut socket_mismatch,
    )
    .expect_err("mismatched room secret must return 401");
    assert_eq!(err_mismatch, NetworkError::Unauthorized);
    assert_eq!(err_mismatch.status_code(), 401);

    // Verify constant_time_eq helper directly
    assert!(constant_time_eq(&room_secret, &room_secret));
    assert!(!constant_time_eq(&room_secret, &other_secret));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2]));

    // 4. Header precedence over query parameter
    let header_secret = [0x11u8; 32];
    let header_hex = hex::encode(header_secret);
    let query_hex = hex::encode(other_secret);

    // X-Host-Secret takes precedence over ?secret
    let extracted = extract_secret_from_params(Some(&header_hex), None, Some(&query_hex)).unwrap();
    assert_eq!(extracted, header_hex);

    // Authorization: Bearer takes precedence over ?secret
    let auth_header = format!("Bearer {header_hex}");
    let extracted_auth = extract_secret_from_params(None, Some(&auth_header), Some(&query_hex)).unwrap();
    assert_eq!(extracted_auth, header_hex);

    // Fallback to ?secret when headers absent
    let extracted_query = extract_secret_from_params(None, None, Some(&query_hex)).unwrap();
    assert_eq!(extracted_query, query_hex);

    // process_host_upgrade_authenticated with query secret
    let mut socket_auth = MockHostSocket::new();
    let res_auth = process_host_upgrade_authenticated(
        Some("websocket"),
        None,
        None,
        Some(&valid_hex),
        None,
        &mut socket_auth,
    )
    .expect("authenticated upgrade with query secret should succeed");
    assert_eq!(res_auth.status, 101);
}

#[test]
fn test_extract_peer_id_precedence_and_trimming() {
    // Header takes precedence over query parameter.
    assert_eq!(
        extract_peer_id(Some("header-peer"), Some("query-peer")),
        Some("header-peer".to_string())
    );

    // Whitespace around the header value is trimmed.
    assert_eq!(
        extract_peer_id(Some("   header-peer   "), None),
        Some("header-peer".to_string())
    );

    // Whitespace around the query value is trimmed when header is absent.
    assert_eq!(
        extract_peer_id(None, Some("  query-peer  ")),
        Some("query-peer".to_string())
    );

    // Empty/whitespace header falls back to query.
    assert_eq!(
        extract_peer_id(Some("   "), Some("query-peer")),
        Some("query-peer".to_string())
    );

    // Both empty -> None.
    assert_eq!(extract_peer_id(Some(""), Some("   ")), None);
    assert_eq!(extract_peer_id(None, None), None);
}

#[test]
fn test_dead_drop_staged_invite_requires_hmac_and_clears_staged() {
    let host_secret = [0x5Au8; 32];
    let invite_uuid = "staged-invite-hmac-required";

    // Host upgrades and stages an invite on its socket.
    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade");

    let valid_token = compute_invite_token(&host_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let invite = sample_invite_payload("room-staged", invite_uuid, &valid_token, [0x66u8; 32]);
    host_socket
        .attach_host_secret(&HostAttachment::with_staged_invite(host_secret, invite))
        .unwrap();

    let mut sockets = vec![host_socket];
    let mut room_state = EphemeralRoomState::new();

    // 1. Matching staged invite UUID but INVALID token must be rejected with 403.
    let bad_payload = sample_drop_payload(invite_uuid, "deadbeef-invalid-hmac");
    let bad_bytes = to_json_bytes(&bad_payload).expect("serialize bad payload");

    let err = process_dead_drop(invite_uuid, None, &bad_bytes, &mut room_state, &mut sockets)
        .expect_err("staged match with invalid HMAC must be rejected");
    assert_eq!(err, NetworkError::ForbiddenHmac);
    assert_eq!(err.status_code(), 403);

    // Invite must NOT be burned, no message sent, and staged invite must remain.
    assert!(!room_state.is_burned(invite_uuid));
    assert!(sockets[0].sent_messages.is_empty());
    assert!(sockets[0]
        .recover_host_secret()
        .unwrap()
        .unwrap()
        .staged_invite
        .is_some());

    // 2. Matching staged invite UUID with VALID token succeeds and clears staged invite.
    let good_payload = sample_drop_payload(invite_uuid, &valid_token);
    let good_bytes = to_json_bytes(&good_payload).expect("serialize good payload");

    let res = process_dead_drop(invite_uuid, None, &good_bytes, &mut room_state, &mut sockets)
        .expect("staged match with valid HMAC should succeed");
    assert_eq!(res.status, 200);

    // Invite burned, message delivered, staged invite cleared.
    assert!(room_state.is_burned(invite_uuid));
    assert_eq!(sockets[0].sent_messages.len(), 1);
    let received: DropPayload = from_json_str(&sockets[0].sent_messages[0]).unwrap();
    assert_eq!(received, good_payload);
    assert!(sockets[0]
        .recover_host_secret()
        .unwrap()
        .unwrap()
        .staged_invite
        .is_none());
}

#[test]
fn test_dead_drop_pass2_selects_unstaged_socket_over_staged_different() {
    let host_secret = [0x6Bu8; 32];
    let host_hex = hex::encode(host_secret);

    // Two host sockets sharing the same host secret.
    let mut sock_0 = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&host_hex), &mut sock_0).expect("host 0 upgrade");
    let mut sock_1 = MockHostSocket::new();
    process_host_upgrade(Some("websocket"), Some(&host_hex), &mut sock_1).expect("host 1 upgrade");

    // Socket 0 is staged for a DIFFERENT invite ("invite-B").
    let invite_b_uuid = "invite-B";
    let token_b = compute_invite_token(&host_secret, invite_b_uuid)
        .expect("compute token B")
        .hmac_hex;
    let invite_b = sample_invite_payload("room-pass2", invite_b_uuid, &token_b, [0x11u8; 32]);
    sock_0
        .attach_host_secret(&HostAttachment::with_staged_invite(host_secret, invite_b.clone()))
        .unwrap();

    // Socket 1 has no staged invite.
    assert!(sock_1
        .recover_host_secret()
        .unwrap()
        .unwrap()
        .staged_invite
        .is_none());

    let mut sockets = vec![sock_0, sock_1];
    let mut room_state = EphemeralRoomState::new();

    // Submit a dead drop for "invite-A" with a valid HMAC.
    let invite_a_uuid = "invite-A";
    let token_a = compute_invite_token(&host_secret, invite_a_uuid)
        .expect("compute token A")
        .hmac_hex;
    let payload_a = sample_drop_payload(invite_a_uuid, &token_a);
    let bytes_a = to_json_bytes(&payload_a).expect("serialize payload A");

    let res = process_dead_drop(invite_a_uuid, None, &bytes_a, &mut room_state, &mut sockets)
        .expect("dead drop for invite-A should succeed via un-staged socket");
    assert_eq!(res.status, 200);

    // Socket 0 (staged for invite-B) must NEVER receive the message.
    assert!(
        sockets[0].sent_messages.is_empty(),
        "Socket 0 staged for invite-B must not receive invite-A's answer"
    );
    // Socket 1 (un-staged) must receive exactly one message.
    assert_eq!(
        sockets[1].sent_messages.len(),
        1,
        "Socket 1 (un-staged) must receive invite-A's answer"
    );
    let received: DropPayload = from_json_str(&sockets[1].sent_messages[0]).unwrap();
    assert_eq!(received, payload_a);

    // Socket 0's staged invite must remain untouched.
    assert_eq!(
        sockets[0]
            .recover_host_secret()
            .unwrap()
            .unwrap()
            .staged_invite,
        Some(invite_b)
    );

    // Now stage Socket 1 for a DIFFERENT invite ("invite-C") as well.
    let invite_c_uuid = "invite-C";
    let token_c = compute_invite_token(&host_secret, invite_c_uuid)
        .expect("compute token C")
        .hmac_hex;
    let invite_c = sample_invite_payload("room-pass2", invite_c_uuid, &token_c, [0x22u8; 32]);
    sockets[1]
        .attach_host_secret(&HostAttachment::with_staged_invite(host_secret, invite_c))
        .unwrap();

    // A dead drop for "invite-A" must now fail with ForbiddenHmac: no socket
    // is un-staged, and neither staged socket matches invite-A.
    let invite_a2_uuid = "invite-A2";
    let token_a2 = compute_invite_token(&host_secret, invite_a2_uuid)
        .expect("compute token A2")
        .hmac_hex;
    let payload_a2 = sample_drop_payload(invite_a2_uuid, &token_a2);
    let bytes_a2 = to_json_bytes(&payload_a2).expect("serialize payload A2");

    let err = process_dead_drop(
        invite_a2_uuid,
        None,
        &bytes_a2,
        &mut room_state,
        &mut sockets,
    )
    .expect_err("dead drop must fail when all sockets are staged for other invites");
    assert_eq!(err, NetworkError::ForbiddenHmac);
    assert_eq!(err.status_code(), 403);

    // Neither socket received the failed payload.
    assert_eq!(sockets[0].sent_messages.len(), 0);
    assert_eq!(sockets[1].sent_messages.len(), 1);
}

#[test]
fn test_direct_host_flow_adopts_and_enforces_client_secret() {
    // Simulates the `zero_chat` flow: no `/match` call, so `expected` is `None` on the
    // first `/host` upgrade. The DO adopts the authenticated client secret and persists it.
    let client_secret = [0x7Au8; 32];
    let client_hex = hex::encode(client_secret);
    let other_secret = [0x8Bu8; 32];
    let other_hex = hex::encode(other_secret);

    // 1. Initial upgrade with `expected = None` and valid 32-byte client secret succeeds (101).
    let mut socket = MockHostSocket::new();
    let res = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-direct?secret={client_hex}"),
        None,
        &mut socket,
    )
    .expect("initial direct /host upgrade should succeed");
    assert_eq!(res.status, 101);
    assert!(socket.hibernating);
    assert_eq!(
        socket.recover_host_secret().unwrap(),
        Some(HostAttachment::new(client_secret))
    );

    // 2. Subsequent upgrade against the adopted `Some(room_secret)` succeeds with the
    //    matching secret.
    let mut socket_reconnect = MockHostSocket::new();
    let res_reconnect = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-direct?secret={client_hex}"),
        Some(&client_secret),
        &mut socket_reconnect,
    )
    .expect("reconnect with matching adopted secret should succeed");
    assert_eq!(res_reconnect.status, 101);
    assert!(socket_reconnect.hibernating);

    // 3. Subsequent upgrade with a different secret returns 401 Unauthorized.
    let mut socket_mismatch = MockHostSocket::new();
    let err = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-direct?secret={other_hex}"),
        Some(&client_secret),
        &mut socket_mismatch,
    )
    .expect_err("mismatched secret against adopted room secret must fail");
    assert_eq!(err, NetworkError::Unauthorized);
    assert_eq!(err.status_code(), 401);
    assert!(!socket_mismatch.hibernating);

    // 4. `process_dead_drop` succeeds against the adopted socket with a valid HMAC token.
    let invite_uuid = "direct-flow-invite-001";
    let token = compute_invite_token(&client_secret, invite_uuid)
        .expect("compute token")
        .hmac_hex;
    let payload = sample_drop_payload(invite_uuid, &token);
    let body_bytes = to_json_bytes(&payload).expect("serialize DropPayload");

    let mut sockets = vec![socket];
    let mut room_state = EphemeralRoomState::new();
    room_state.set_room_secret(client_secret);

    let drop_res = process_dead_drop(
        invite_uuid,
        None,
        &body_bytes,
        &mut room_state,
        &mut sockets,
    )
    .expect("dead drop against adopted socket should succeed");
    assert_eq!(drop_res.status, 200);
    assert_eq!(sockets[0].sent_messages.len(), 1);
    let received: DropPayload = from_json_str(&sockets[0].sent_messages[0]).unwrap();
    assert_eq!(received, payload);
}

#[test]
fn test_match_initialized_flow_enforces_do_room_secret() {
    // Simulates the `virtual_dog_walker` flow: `/match` already initialized the DO room
    // secret, so `GET /host` must reject any mismatched client secret with 401 and accept
    // the DO room secret with 101.
    let do_room_secret = [0x55u8; 32];
    let do_room_hex = hex::encode(do_room_secret);
    let client_secret = [0x99u8; 32];
    let client_hex = hex::encode(client_secret);

    // 1. Mismatched client secret -> 401 Unauthorized.
    let mut socket_mismatch = MockHostSocket::new();
    let err = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-match?secret={client_hex}"),
        Some(&do_room_secret),
        &mut socket_mismatch,
    )
    .expect_err("mismatched client secret must be rejected");
    assert_eq!(err, NetworkError::Unauthorized);
    assert_eq!(err.status_code(), 401);
    assert!(!socket_mismatch.hibernating);

    // 2. Matching DO room secret -> 101 Switching Protocols.
    let mut socket_match = MockHostSocket::new();
    let res = process_host_query_upgrade(
        Some("websocket"),
        &format!("/host/room-match?secret={do_room_hex}"),
        Some(&do_room_secret),
        &mut socket_match,
    )
    .expect("matching DO room secret should succeed");
    assert_eq!(res.status, 101);
    assert!(socket_match.hibernating);
    assert_eq!(
        socket_match.recover_host_secret().unwrap(),
        Some(HostAttachment::new(do_room_secret))
    );
}

#[test]
fn test_universal_cors_headers_and_options_preflight() {
    // 1. Target-independent preflight OPTIONS response returns 204 with universal CORS headers
    let preflight = HttpResponse::cors_preflight();
    assert_eq!(preflight.status, 204);
    assert_eq!(
        preflight.get_header("Access-Control-Allow-Origin"),
        Some("*")
    );
    assert_eq!(
        preflight.get_header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert_eq!(
        preflight.get_header("Access-Control-Allow-Headers"),
        Some("Content-Type, Authorization, X-Host-Secret, X-Peer-Id")
    );
    assert_eq!(
        preflight.get_header("Access-Control-Max-Age"),
        Some("86400")
    );

    // 2. /ice endpoint responses have CORS headers attached
    let ice_resp = process_ice_servers(None);
    assert_eq!(ice_resp.status, 200);
    assert_eq!(
        ice_resp.get_header("Access-Control-Allow-Origin"),
        Some("*")
    );
    assert_eq!(
        ice_resp.get_header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert_eq!(
        ice_resp.get_header("Access-Control-Allow-Headers"),
        Some("Content-Type, Authorization, X-Host-Secret, X-Peer-Id")
    );

    // 3. /match/:do_id standard response has CORS headers attached
    let room_state = EphemeralRoomState::new();
    let mut empty_sockets: Vec<MockHostSocket> = Vec::new();
    let match_resp = process_match_request(&room_state, &mut empty_sockets, 0)
        .expect("empty match request");
    assert_eq!(match_resp.status, 200);
    assert_eq!(
        match_resp.get_header("Access-Control-Allow-Origin"),
        Some("*")
    );
    assert_eq!(
        match_resp.get_header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert_eq!(
        match_resp.get_header("Access-Control-Allow-Headers"),
        Some("Content-Type, Authorization, X-Host-Secret, X-Peer-Id")
    );

    // 4. /stage/:do_id standard response has CORS headers attached
    let host_secret = [0x77u8; 32];
    let mut host_socket = MockHostSocket::new();
    process_host_upgrade(
        Some("websocket"),
        Some(&hex::encode(host_secret)),
        &mut host_socket,
    )
    .expect("host upgrade");
    let mut host_sockets = vec![host_socket];
    let invite_token = zero_protocol::crypto::compute_invite_token(&host_secret, "uuid-cors-stage")
        .unwrap()
        .hmac_hex;
    let invite = sample_invite_payload("room-cors", "uuid-cors-stage", &invite_token, [0x88; 32]);
    let stage_bytes = to_json_bytes(&StageInviteRequest { invite }).unwrap();
    let stage_resp = process_stage_invite(
        Some(&hex::encode(host_secret)),
        &stage_bytes,
        &room_state,
        &mut host_sockets,
    )
    .expect("stage invite");
    assert_eq!(stage_resp.status, 200);
    assert_eq!(
        stage_resp.get_header("Access-Control-Allow-Origin"),
        Some("*")
    );
    assert_eq!(
        stage_resp.get_header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert_eq!(
        stage_resp.get_header("Access-Control-Allow-Headers"),
        Some("Content-Type, Authorization, X-Host-Secret, X-Peer-Id")
    );

    // 5. In Wasm runtime contexts, verify worker::Response wrappers directly
    #[cfg(target_arch = "wasm32")]
    {
        let wasm_preflight = cors_preflight_response().expect("create cors preflight response");
        assert_eq!(wasm_preflight.status_code(), 204);
        let headers = wasm_preflight.headers();
        assert_eq!(headers.get("Access-Control-Allow-Origin").unwrap(), Some("*".to_string()));
    }
}

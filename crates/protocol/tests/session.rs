use bearnet_protocol::{
    DataFrame, HandshakeActivation, HandshakeOutput, PaddingPolicy, ProfileId, PublicKey,
    ReplayError, Session, SessionError, SessionEvent, SessionId, SessionLimits,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use std::{num::NonZeroU32, time::Duration, time::Instant};
use uuid::Uuid;

fn output(
    session_id: u64,
    send_key: u8,
    receive_key: u8,
    activation: HandshakeActivation,
) -> HandshakeOutput {
    HandshakeOutput {
        session_id: SessionId(session_id),
        send_key: [send_key; 32],
        receive_key: [receive_key; 32],
        profile_id: ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
        client_public_key: PublicKey::from_bytes([0x33; 32]),
        registry_generation: 0,
        activation,
    }
}

fn ready_pair(session_id: u64, now: Instant) -> (Session, Session) {
    (
        Session::new(
            output(session_id, 1, 2, HandshakeActivation::ClientReady),
            now,
        ),
        Session::new(
            output(session_id, 2, 1, HandshakeActivation::ClientReady),
            now,
        ),
    )
}

fn open_ip(session: &mut Session, frame: &DataFrame, now: Instant) -> Vec<u8> {
    match session.open_data(frame, now).unwrap() {
        SessionEvent::IpPacket(packet) => packet,
        event => panic!("expected an IP packet, got {event:?}"),
    }
}

#[test]
fn seal_open_works_in_both_directions_and_proves_server_transport() {
    let now = Instant::now();
    let mut client = Session::new(output(7, 1, 2, HandshakeActivation::ClientReady), now);
    let mut server = Session::new(
        output(7, 2, 1, HandshakeActivation::ServerPendingTransportProof),
        now,
    );
    assert!(!server.is_active());

    let request = client.seal_ip(b"client IP", now).unwrap();
    assert_eq!(request.session_id, SessionId(7));
    assert_eq!(request.counter, 0);
    assert_eq!(open_ip(&mut server, &request, now), b"client IP");
    assert!(server.is_active());

    let response = server.seal_ip(b"server IP", now).unwrap();
    assert_eq!(response.counter, 0);
    assert_eq!(open_ip(&mut client, &response, now), b"server IP");

    let next = client.seal_ip(b"next", now).unwrap();
    assert_eq!(next.counter, 1);
}

#[test]
fn wrong_session_id_is_rejected_without_consuming_the_frame() {
    let now = Instant::now();
    let (mut sender, mut receiver) = ready_pair(9, now);
    let frame = sender.seal_ip(b"packet", now).unwrap();
    let mut wrong = frame.clone();
    wrong.session_id = SessionId(10);

    assert_eq!(
        receiver.open_data(&wrong, now),
        Err(SessionError::WrongSessionId)
    );
    assert_eq!(open_ip(&mut receiver, &frame, now), b"packet");
}

#[test]
fn wrong_key_and_modified_header_do_not_mark_the_counter() {
    let now = Instant::now();
    let mut sender = Session::new(output(11, 1, 2, HandshakeActivation::ClientReady), now);
    let mut wrong_key = Session::new(output(11, 2, 3, HandshakeActivation::ClientReady), now);
    let frame = sender.seal_ip(b"packet", now).unwrap();
    assert_eq!(
        wrong_key.open_data(&frame, now),
        Err(SessionError::Authentication)
    );

    let (mut sender, mut receiver) = ready_pair(11, now);
    let frame = sender.seal_ip(b"packet", now).unwrap();
    let mut modified = frame.clone();
    modified.counter = 1;
    assert_eq!(
        receiver.open_data(&modified, now),
        Err(SessionError::Authentication)
    );
    assert_eq!(open_ip(&mut receiver, &frame, now), b"packet");
}

#[test]
fn duplicate_counter_is_rejected_only_after_successful_authentication() {
    let now = Instant::now();
    let (mut sender, mut receiver) = ready_pair(12, now);
    let frame = sender.seal_ip(b"packet", now).unwrap();
    let mut modified = frame.clone();
    *modified.ciphertext.last_mut().unwrap() ^= 1;

    assert_eq!(
        receiver.open_data(&modified, now),
        Err(SessionError::Authentication)
    );
    assert_eq!(open_ip(&mut receiver, &frame, now), b"packet");
    assert_eq!(
        receiver.open_data(&frame, now),
        Err(SessionError::Replay(ReplayError::Duplicate))
    );
}

#[test]
fn reserved_incoming_counter_is_exhausted_without_activating_a_server() {
    let now = Instant::now();
    let mut server = Session::new(
        output(13, 2, 1, HandshakeActivation::ServerPendingTransportProof),
        now,
    );
    let frame = DataFrame {
        session_id: SessionId(13),
        counter: u64::MAX,
        ciphertext: vec![0; 18],
    };

    assert_eq!(
        server.open_data(&frame, now),
        Err(SessionError::Replay(ReplayError::CounterExhausted))
    );
    assert!(!server.is_active());
}

#[test]
fn time_and_inner_byte_thresholds_request_rekey_and_rotation_resets_them() {
    let now = Instant::now();
    let limits = SessionLimits {
        rekey_interval: Duration::from_secs(10),
        rekey_bytes: 5,
        ..SessionLimits::default()
    };
    let mut session = Session::with_limits(
        output(14, 1, 2, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();

    assert!(!session.rekey_due(now + Duration::from_secs(9)));
    assert!(session.rekey_due(now + Duration::from_secs(10)));
    session
        .rotate(
            output(14, 3, 4, HandshakeActivation::ClientReady),
            now + Duration::from_secs(10),
        )
        .unwrap();
    assert!(!session.rekey_due(now + Duration::from_secs(10)));

    session
        .seal_ip(b"1234", now + Duration::from_secs(10))
        .unwrap();
    assert!(!session.rekey_due(now + Duration::from_secs(10)));
    session
        .seal_ip(b"5", now + Duration::from_secs(10))
        .unwrap();
    assert!(session.rekey_due(now + Duration::from_secs(10)));
}

#[test]
fn old_receive_key_has_a_bounded_grace_and_independent_replay_window() {
    let now = Instant::now();
    let limits = SessionLimits {
        old_key_grace: Duration::from_secs(5),
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(
        output(15, 1, 2, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let mut receiver = Session::with_limits(
        output(15, 2, 1, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let old_zero = sender.seal_ip(b"old zero", now).unwrap();
    let old_one = sender.seal_ip(b"old one", now).unwrap();

    sender
        .rotate(output(15, 3, 4, HandshakeActivation::ClientReady), now)
        .unwrap();
    receiver
        .rotate(output(15, 4, 3, HandshakeActivation::ClientReady), now)
        .unwrap();
    let current = sender.seal_ip(b"current", now).unwrap();
    assert_eq!(open_ip(&mut receiver, &current, now), b"current");

    assert_eq!(
        open_ip(&mut receiver, &old_zero, now + Duration::from_secs(4)),
        b"old zero"
    );
    assert!(receiver
        .open_data(&old_one, now + Duration::from_secs(5))
        .is_err());

    let next_current = sender.seal_ip(b"next current", now).unwrap();
    assert_eq!(
        open_ip(&mut receiver, &next_current, now + Duration::from_secs(5)),
        b"next current"
    );
}

#[test]
fn invalid_and_replayed_data_never_activates_pending_server_output() {
    let now = Instant::now();
    let mut client = Session::new(output(16, 1, 2, HandshakeActivation::ClientReady), now);
    let mut server = Session::new(
        output(16, 2, 1, HandshakeActivation::ServerPendingTransportProof),
        now,
    );
    let frame = client.seal_ip(b"proof", now).unwrap();
    let mut invalid = frame.clone();
    *invalid.ciphertext.last_mut().unwrap() ^= 1;

    assert_eq!(
        server.open_data(&invalid, now),
        Err(SessionError::Authentication)
    );
    assert!(!server.is_active());
    assert_eq!(open_ip(&mut server, &frame, now), b"proof");
    assert!(server.is_active());
    assert_eq!(
        server.open_data(&frame, now),
        Err(SessionError::Replay(ReplayError::Duplicate))
    );
    assert!(server.is_active());
}

#[test]
fn replayed_pending_handshake_does_not_displace_an_active_session() {
    let now = Instant::now();
    let (mut active, mut peer) = ready_pair(17, now);
    let replayed = output(17, 9, 9, HandshakeActivation::ServerPendingTransportProof);

    active.rotate(replayed, now).unwrap();
    assert_eq!(active.session_id(), SessionId(17));
    let outbound = active.seal_ip(b"still active", now).unwrap();
    assert_eq!(open_ip(&mut peer, &outbound, now), b"still active");

    let inbound = peer.seal_ip(b"old keys still work", now).unwrap();
    assert_eq!(open_ip(&mut active, &inbound, now), b"old keys still work");
}

#[test]
fn keepalive_is_an_authenticated_empty_frame_and_idle_timeout_closes() {
    let now = Instant::now();
    let limits = SessionLimits {
        keepalive_interval: Duration::from_secs(25),
        idle_timeout: Duration::from_secs(120),
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(
        output(18, 1, 2, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let mut receiver = Session::with_limits(
        output(18, 2, 1, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();

    assert!(sender
        .next_keepalive(now + Duration::from_secs(24))
        .unwrap()
        .is_none());
    let frame = match sender
        .next_keepalive(now + Duration::from_secs(25))
        .unwrap()
    {
        Some(SessionEvent::Keepalive(frame)) => frame,
        event => panic!("expected keepalive, got {event:?}"),
    };
    match receiver
        .open_data(&frame, now + Duration::from_secs(25))
        .unwrap()
    {
        SessionEvent::Keepalive(received) => assert_eq!(received, frame),
        event => panic!("expected inbound keepalive, got {event:?}"),
    }
    assert!(sender
        .next_keepalive(now + Duration::from_secs(25))
        .unwrap()
        .is_none());

    assert_eq!(
        sender.next_keepalive(now + Duration::from_secs(120)),
        Ok(Some(SessionEvent::Closed))
    );
    assert!(sender.is_closed());
    assert_eq!(sender.seal_ip(b"closed", now), Err(SessionError::Closed));
}

#[test]
fn empty_application_ip_is_rejected_without_consuming_a_counter() {
    let now = Instant::now();
    let (mut sender, _) = ready_pair(25, now);

    assert!(sender.seal_ip(&[], now).is_err());
    let frame = sender.seal_ip(b"nonempty", now).unwrap();
    assert_eq!(frame.counter, 0);
}

#[test]
fn disabled_padding_is_default_and_round_trips_with_only_length_and_tag_overhead() {
    let now = Instant::now();
    let (mut sender, mut receiver) = ready_pair(19, now);
    let packet = [0x45, 0, 0, 20, 1, 2, 3, 4];

    let frame = sender.seal_ip(&packet, now).unwrap();
    assert_eq!(frame.ciphertext.len(), packet.len() + 2 + 16);
    assert_eq!(open_ip(&mut receiver, &frame, now), packet);
}

#[test]
fn randomized_padding_round_trips_and_never_exceeds_the_exact_overhead_cap() {
    let now = Instant::now();
    let limits = SessionLimits {
        padding: PaddingPolicy::Randomized { max_padding: 32 },
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(
        output(20, 1, 2, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let mut receiver = Session::with_limits(
        output(20, 2, 1, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let packet = [0x45; 40];

    for _ in 0..32 {
        let frame = sender.seal_ip(&packet, now).unwrap();
        assert!(frame.ciphertext.len() >= packet.len() + 2 + 16);
        assert!(frame.ciphertext.len() <= packet.len() + 2 + 16 + 32);
        assert_eq!(open_ip(&mut receiver, &frame, now), packet);
    }
}

#[test]
fn authenticated_truncated_padding_is_rejected_without_activation() {
    let now = Instant::now();
    let limits = SessionLimits {
        padding: PaddingPolicy::Randomized { max_padding: 8 },
        ..SessionLimits::default()
    };
    let mut server = Session::with_limits(
        output(21, 2, 1, HandshakeActivation::ServerPendingTransportProof),
        limits,
        now,
    )
    .unwrap();
    let plaintext = [0, 4, 0x45, 0xaa, 0xbb];
    let cipher = ChaCha20Poly1305::new_from_slice(&[1; 32]).unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(&21_u64.to_be_bytes());
    aad.extend_from_slice(&0_u64.to_be_bytes());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&[0; 12]),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    let frame = DataFrame {
        session_id: SessionId(21),
        counter: 0,
        ciphertext,
    };

    assert_eq!(
        server.open_data(&frame, now),
        Err(SessionError::InvalidPadding)
    );
    assert!(!server.is_active());
}

#[test]
fn modified_padding_fails_authentication_and_does_not_consume_the_frame() {
    let now = Instant::now();
    let limits = SessionLimits {
        padding: PaddingPolicy::Randomized { max_padding: 1 },
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(
        output(22, 1, 2, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let mut receiver = Session::with_limits(
        output(22, 2, 1, HandshakeActivation::ClientReady),
        limits,
        now,
    )
    .unwrap();
    let packet = [0x45; 20];
    let base_len = packet.len() + 2 + 16;

    let frame = loop {
        let frame = sender.seal_ip(&packet, now).unwrap();
        if frame.ciphertext.len() > base_len {
            break frame;
        }
    };
    let mut modified = frame.clone();
    modified.ciphertext[2 + packet.len()] ^= 1;
    assert_eq!(
        receiver.open_data(&modified, now),
        Err(SessionError::Authentication)
    );
    assert_eq!(open_ip(&mut receiver, &frame, now), packet);
}

#[test]
fn data_nonce_uses_noise_little_endian_counter_encoding() {
    let now = Instant::now();
    let mut receiver = Session::new(output(24, 2, 1, HandshakeActivation::ClientReady), now);
    let plaintext = [0, 0, 0x45];
    let cipher = ChaCha20Poly1305::new_from_slice(&[1; 32]).unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(&24_u64.to_be_bytes());
    aad.extend_from_slice(&1_u64.to_be_bytes());
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&1_u64.to_le_bytes());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .unwrap();
    let frame = DataFrame {
        session_id: SessionId(24),
        counter: 1,
        ciphertext,
    };

    assert_eq!(open_ip(&mut receiver, &frame, now), [0x45]);
}

#[test]
fn excessive_padding_and_replay_configuration_are_rejected_or_bounded() {
    let now = Instant::now();
    let invalid = SessionLimits {
        padding: PaddingPolicy::Randomized { max_padding: 1_025 },
        ..SessionLimits::default()
    };
    assert_eq!(
        Session::with_limits(
            output(23, 1, 2, HandshakeActivation::ClientReady),
            invalid,
            now,
        )
        .err(),
        Some(SessionError::InvalidLimits)
    );

    let bounded = SessionLimits {
        padding: PaddingPolicy::Randomized { max_padding: 1_024 },
        replay_window_size: NonZeroU32::new(1).unwrap(),
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(
        output(23, 1, 2, HandshakeActivation::ClientReady),
        bounded,
        now,
    )
    .unwrap();
    let mut receiver = Session::with_limits(
        output(23, 2, 1, HandshakeActivation::ClientReady),
        bounded,
        now,
    )
    .unwrap();
    let first = sender.seal_ip(b"first", now).unwrap();
    let second = sender.seal_ip(b"second", now).unwrap();
    assert_eq!(open_ip(&mut receiver, &second, now), b"second");
    assert_eq!(
        receiver.open_data(&first, now),
        Err(SessionError::Replay(ReplayError::TooOld))
    );
}

use bearnet_protocol::{
    HandshakeActivation, HandshakeOutput, PathProbe, PathSample, PathTelemetry, ProfileId,
    PublicKey, QuotaUsage, Session, SessionError, SessionEvent, SessionId,
};
use std::time::{Duration, Instant};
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

fn ready_pair(now: Instant) -> (Session, Session) {
    (
        Session::new(output(42, 1, 2, HandshakeActivation::ClientReady), now),
        Session::new(output(42, 2, 1, HandshakeActivation::ClientReady), now),
    )
}

fn ping_frame(session: &mut Session, now: Instant) -> bearnet_protocol::DataFrame {
    session
        .next_path_ping(now)
        .unwrap()
        .expect("ping was not due")
}

fn ping_event(
    session: &mut Session,
    frame: &bearnet_protocol::DataFrame,
    now: Instant,
) -> PathProbe {
    match session.open_data(frame, now).unwrap() {
        SessionEvent::Ping(probe) => probe,
        event => panic!("expected an authenticated ping, got {event:?}"),
    }
}

fn sample_event(
    session: &mut Session,
    frame: &bearnet_protocol::DataFrame,
    now: Instant,
) -> PathSample {
    match session.open_data(frame, now).unwrap() {
        SessionEvent::PathSample(sample) => sample,
        event => panic!("expected an authenticated path sample, got {event:?}"),
    }
}

fn assert_bidirectional_sample(sender: &mut Session, receiver: &mut Session, sent: Instant) {
    let emitted = sent + Duration::from_secs(1);
    let ping = ping_frame(sender, emitted);
    let probe = ping_event(receiver, &ping, emitted + Duration::from_millis(5));
    let pong = receiver
        .seal_pong(probe, emitted + Duration::from_millis(5))
        .unwrap();
    let sample = sample_event(sender, &pong, emitted + Duration::from_millis(15));
    assert_eq!(sample.rtt, Duration::from_millis(15));
    assert_eq!(sample.loss, 0.0);
}

#[test]
fn authenticated_ping_pong_produces_samples_in_both_directions() {
    let now = Instant::now();
    let (mut client, mut server) = ready_pair(now);
    assert_bidirectional_sample(&mut client, &mut server, now);
    assert_bidirectional_sample(&mut server, &mut client, now + Duration::from_millis(20));
}

#[test]
fn quota_replies_are_authenticated_and_bound_to_a_recent_query() {
    let now = Instant::now();
    let (mut client, mut server) = ready_pair(now);
    let quota = QuotaUsage {
        limit_bytes: Some(500),
        used_bytes: 123,
    };
    let query = client.next_quota_query(now).unwrap().unwrap();
    let SessionEvent::QuotaRequest(id) = server.open_data(&query, now).unwrap() else {
        panic!("expected quota query")
    };
    let unrelated = server.seal_quota(id + 1, quota, now).unwrap();
    assert_eq!(
        client.open_data(&unrelated, now),
        Ok(SessionEvent::TelemetryIgnored)
    );
    let response = server.seal_quota(id, quota, now).unwrap();
    let mut forged = response.clone();
    forged.ciphertext[0] ^= 1;
    assert_eq!(
        client.open_data(&forged, now),
        Err(SessionError::Authentication)
    );
    assert_eq!(
        client.open_data(&response, now),
        Ok(SessionEvent::QuotaSample(quota))
    );
    assert!(matches!(
        client.open_data(&response, now),
        Err(SessionError::Replay(_))
    ));

    let next = now + Duration::from_secs(5);
    let query = client.next_quota_query(next).unwrap().unwrap();
    let SessionEvent::QuotaRequest(id) = server.open_data(&query, next).unwrap() else {
        panic!("expected quota query")
    };
    let unlimited = QuotaUsage {
        limit_bytes: None,
        used_bytes: 200,
    };
    let response = server.seal_quota(id, unlimited, next).unwrap();
    assert_eq!(
        client.open_data(&response, next),
        Ok(SessionEvent::QuotaSample(unlimited))
    );
    let delayed = server.seal_quota(id, unlimited, next).unwrap();
    assert_eq!(
        client.open_data(&delayed, next + Duration::from_secs(5)),
        Ok(SessionEvent::TelemetryIgnored)
    );
}

#[test]
fn forged_replayed_and_wrong_nonce_pongs_create_no_sample() {
    let now = Instant::now();
    let (mut sender, mut receiver) = ready_pair(now);
    let sent = now + Duration::from_secs(1);
    let ping = ping_frame(&mut sender, sent);
    let probe = ping_event(&mut receiver, &ping, sent);
    let mut forged = receiver.seal_pong(probe, sent).unwrap();
    *forged.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(
        sender.open_data(&forged, sent + Duration::from_millis(1)),
        Err(SessionError::Authentication)
    );

    let wrong = receiver
        .seal_pong(
            PathProbe {
                sequence: probe.sequence,
                nonce: probe.nonce ^ 1,
            },
            sent,
        )
        .unwrap();
    assert_eq!(
        sender.open_data(&wrong, sent + Duration::from_millis(1)),
        Ok(SessionEvent::TelemetryIgnored)
    );
    let pong = receiver.seal_pong(probe, sent).unwrap();
    sample_event(&mut sender, &pong, sent + Duration::from_millis(2));
    assert!(matches!(
        sender.open_data(&pong, sent + Duration::from_millis(3)),
        Err(SessionError::Replay(_))
    ));
}

#[test]
fn reordering_is_not_loss_but_timeouts_are_bounded_evidence() {
    let now = Instant::now();
    let mut telemetry = PathTelemetry::default();
    let first = telemetry.ping(now).unwrap().unwrap();
    let second = telemetry
        .ping(now + Duration::from_secs(1))
        .unwrap()
        .unwrap();
    let reordered = telemetry
        .on_pong(second, now + Duration::from_millis(1_100))
        .unwrap();
    assert_eq!(reordered.loss, 0.0);
    assert_eq!(telemetry.expire(now + Duration::from_secs(2)), 1);
    assert!(telemetry
        .on_pong(first, now + Duration::from_secs(2))
        .is_none());

    let third = telemetry
        .ping(now + Duration::from_secs(3))
        .unwrap()
        .unwrap();
    let sample = telemetry
        .on_pong(third, now + Duration::from_millis(3_100))
        .unwrap();
    assert!((sample.loss - 1.0 / 3.0).abs() < f64::EPSILON);
}

#[test]
fn unsent_ping_cannot_become_network_loss() {
    let now = Instant::now();
    let mut telemetry = PathTelemetry::default();
    let probe = telemetry.ping(now).unwrap().unwrap();
    telemetry.cancel_latest();
    assert_eq!(telemetry.expire(now + Duration::from_secs(2)), 0);
    assert!(telemetry
        .on_pong(probe, now + Duration::from_secs(2))
        .is_none());
    assert_eq!(telemetry.loss(), 0.0);
}

#[test]
fn outstanding_probes_and_loss_history_are_bounded() {
    let now = Instant::now();
    let mut telemetry = PathTelemetry::default();
    for sequence in 0..64 {
        let probe = telemetry
            .ping(now + Duration::from_secs(sequence))
            .unwrap()
            .unwrap();
        assert_eq!(probe.sequence, sequence);
        assert!(telemetry.outstanding_len() <= 64);
    }
    assert_eq!(telemetry.expire(now + Duration::from_secs(65)), 2);
    for sequence in 64..128 {
        let probe = telemetry
            .ping(now + Duration::from_secs(sequence))
            .unwrap()
            .unwrap();
        let sample = telemetry
            .on_pong(
                probe,
                now + Duration::from_secs(sequence) + Duration::from_millis(1),
            )
            .unwrap();
        assert!((0.0..=1.0).contains(&sample.loss));
    }
    assert_eq!(telemetry.loss(), 0.0);
}

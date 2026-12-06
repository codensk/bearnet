use bearnet_client_core::{ClientConfig, ClientError, ClientProfile, TransportMode, UdpClient};
use bearnet_protocol::{
    ClientHello, CongestionConfig, CookieIssuer, CookiePolicy, DataFrame, HandshakeOutput,
    HandshakeStep, IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey, QuotaUsage,
    ServerHandshake, ServerHello, Session, SessionError, SessionEvent, SessionLimits,
};
use std::{
    net::SocketAddr,
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    time::{timeout, Instant as TokioInstant},
};
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DATAGRAM_LEN: usize = 65_551;

struct Registry {
    server: IdentityKeyPair,
    client_public: PublicKey,
    profile_id: ProfileId,
}

impl ProfileRegistry for Registry {
    fn server_identity(&self) -> &IdentityKeyPair {
        &self.server
    }

    fn profile_by_public_key(&self, public_key: &PublicKey) -> Option<ProfileId> {
        (public_key == &self.client_public).then_some(self.profile_id)
    }

    fn registry_generation(&self) -> u64 {
        1
    }
}

fn config(server_addr: SocketAddr, limits: SessionLimits) -> (ClientConfig, Registry) {
    let server = IdentityKeyPair::generate().unwrap();
    let client = IdentityKeyPair::generate().unwrap();
    let registry = Registry {
        client_public: client.public_key(),
        server,
        profile_id: ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
    };
    let profile = ClientProfile {
        identity: client,
        server_public_key: registry.server.public_key(),
    };
    (
        ClientConfig {
            profile,
            server_addr,
            mode: TransportMode::UdpOnly,
            https: None,
            limits,
        },
        registry,
    )
}

async fn bind_server() -> (UdpSocket, UdpSocket) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alternate = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (socket, alternate)
}

fn now() -> Instant {
    TokioInstant::now().into_std()
}

async fn connect(config: ClientConfig) -> UdpClient {
    timeout(TEST_TIMEOUT, UdpClient::connect(config))
        .await
        .expect("client handshake timed out")
        .unwrap()
}

async fn recv_ip(client: &mut UdpClient) -> Vec<u8> {
    timeout(TEST_TIMEOUT, client.recv_ip())
        .await
        .expect("IP receive timed out")
        .unwrap()
}

async fn wait_for_handshake_completion(client: &UdpClient, previous: Option<Duration>) {
    timeout(TEST_TIMEOUT, async {
        while client.metrics().handshake_rtt == previous {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("client did not install the completed handshake");
}

async fn recv_frame(socket: &UdpSocket) -> (DataFrame, SocketAddr) {
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
    (DataFrame::decode(&buffer[..len]).unwrap(), source)
}

async fn send_frame(socket: &UdpSocket, frame: &DataFrame, target: SocketAddr) {
    let mut encoded = Vec::new();
    frame.encode(&mut encoded).unwrap();
    socket.send_to(&encoded, target).await.unwrap();
}

async fn recv_hello(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    loop {
        let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
        if ClientHello::decode(&buffer[..len]).is_ok() {
            return (buffer[..len].to_vec(), source);
        }
    }
}

async fn accept_request(
    socket: &UdpSocket,
    handshake: &mut ServerHandshake,
    registry: &Registry,
) -> (Vec<u8>, HandshakeOutput, SocketAddr) {
    let (request, source) = recv_hello(socket).await;
    let step = handshake
        .accept_from(source, &request, registry, None)
        .unwrap();
    let HandshakeStep::Complete { response, output } = step else {
        panic!("cookieless handshake unexpectedly required a cookie");
    };
    (response, output, source)
}

async fn accept_client(
    socket: &UdpSocket,
    handshake: &mut ServerHandshake,
    registry: &Registry,
    limits: SessionLimits,
) -> (Session, SocketAddr) {
    let (response, output, source) = accept_request(socket, handshake, registry).await;
    socket.send_to(&response, source).await.unwrap();
    let session = Session::with_limits(output, limits, now()).unwrap();
    assert!(!session.is_active());
    (session, source)
}

fn open_ip(session: &mut Session, frame: &DataFrame, expected: &[u8]) {
    match session.open_data(frame, now()).unwrap() {
        SessionEvent::IpPacket(packet) => assert_eq!(packet, expected),
        event => panic!("expected IP packet, got {event:?}"),
    }
}

async fn activate_and_reply(
    socket: &UdpSocket,
    session: &mut Session,
    source: SocketAddr,
    expected: &[u8],
    reply: &[u8],
) {
    loop {
        let (frame, received_from) = recv_frame(socket).await;
        assert_eq!(received_from, source);
        match session.open_data(&frame, now()) {
            Ok(SessionEvent::IpPacket(packet)) => {
                assert_eq!(packet, expected);
                break;
            }
            Ok(SessionEvent::Ping(probe)) => {
                if session.is_active() {
                    let pong = session.seal_pong(probe, now()).unwrap();
                    send_frame(socket, &pong, source).await;
                }
            }
            Ok(_) => {}
            Err(SessionError::WrongSessionId) => continue,
            Err(error) => panic!("cannot activate transport proof: {error}"),
        }
    }
    assert!(session.is_active());
    let response = session.seal_ip(reply, now()).unwrap();
    send_frame(socket, &response, source).await;
}

#[cfg(feature = "ffi")]
#[tokio::test(flavor = "current_thread")]
async fn ffi_exchanges_packets_and_reauthenticates_after_a_network_change() {
    use bearnet_client_core::ffi::*;
    use std::ptr::null_mut;

    async fn wait_for_state(handle: BearnetClient, expected: u32) {
        timeout(TEST_TIMEOUT, async {
            let mut event = BearnetEvent::default();
            loop {
                let result =
                    unsafe { bearnet_client_read_event(handle, &mut event, null_mut(), 0) };
                assert!(matches!(result, OK | NO_EVENT));
                if result == OK && event.kind == EVENT_STATE {
                    assert_eq!(event.state, expected);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    let (socket, _) = bind_server().await;
    let client_private = [0x53; 32];
    let client = IdentityKeyPair::from_private(client_private.to_vec()).unwrap();
    let server = IdentityKeyPair::generate().unwrap();
    let profile_id = Uuid::from_u128(1);
    let profile = serde_json::json!({
        "format_version": 1,
        "profile_id": profile_id,
        "identity_private_key": hex::encode(client_private),
        "server_public_key": hex::encode(server.public_key().as_bytes()),
        "udp_endpoint": socket.local_addr().unwrap().to_string(),
        "tunnel_ips": ["10.88.0.2"],
        "mtu": 1280
    })
    .to_string();
    let registry = Registry {
        server,
        client_public: client.public_key(),
        profile_id: ProfileId(profile_id),
    };
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        for reply in [b"first".as_slice(), b"second"] {
            let (mut session, source) =
                accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
            activate_and_reply(&socket, &mut session, source, b"packet", reply).await;
        }
    });

    let mut handle = 0;
    assert_eq!(
        unsafe { bearnet_client_new(profile.as_ptr(), profile.len(), 0, &mut handle) },
        OK
    );
    assert_eq!(bearnet_client_start(handle), OK);
    wait_for_state(handle, CONNECTING).await;
    for reply in [b"first".as_slice(), b"second"] {
        wait_for_state(handle, UDP_ACTIVE).await;
        assert_eq!(
            unsafe { bearnet_client_write_ip(handle, b"packet".as_ptr(), b"packet".len()) },
            OK
        );
        timeout(TEST_TIMEOUT, async {
            let mut event = BearnetEvent::default();
            loop {
                let result =
                    unsafe { bearnet_client_read_event(handle, &mut event, null_mut(), 0) };
                if result == BUFFER_TOO_SMALL {
                    assert_eq!(event.packet_length as usize, reply.len());
                    let mut buffer = [0; 16];
                    assert_eq!(
                        unsafe {
                            bearnet_client_read_event(
                                handle,
                                &mut event,
                                buffer.as_mut_ptr(),
                                buffer.len(),
                            )
                        },
                        OK
                    );
                    assert_eq!(&buffer[..event.packet_length as usize], reply);
                    break;
                }
                assert!(matches!(result, OK | NO_EVENT));
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        if reply == b"first" {
            assert_eq!(bearnet_client_network_changed(handle), OK);
            wait_for_state(handle, RECONNECTING).await;
        }
    }
    assert_eq!(bearnet_client_free(handle), OK);
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_rtt_and_transport_metrics_are_measured() {
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
    });

    let client = connect(config).await;
    let metrics = client.metrics();
    assert!(metrics.handshake_rtt.is_some_and(|rtt| !rtt.is_zero()));
    assert_eq!(metrics.transport, TransportMode::UdpOnly);
    assert_eq!(metrics.reconnects, 0);
    assert!(metrics.bytes_in > 0);
    assert!(metrics.bytes_out > 0);

    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn quota_is_delivered_as_metrics_and_expires_without_a_reply() {
    let (socket, _alternate) = bind_server().await;
    let limits = SessionLimits::default();
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let quota = QuotaUsage {
        limit_bytes: Some(1_000),
        used_bytes: 250,
    };
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        loop {
            let (frame, _) = recv_frame(&socket).await;
            if let SessionEvent::QuotaRequest(id) = session.open_data(&frame, now()).unwrap() {
                let response = session.seal_quota(id, quota, now()).unwrap();
                send_frame(&socket, &response, source).await;
                return;
            }
        }
    });
    let client = connect(config).await;
    assert_eq!(client.metrics().quota, None);
    timeout(TEST_TIMEOUT, async {
        while client.metrics().quota.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("authenticated quota was not published");
    assert_eq!(client.metrics().quota, Some(quota));
    server.await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(client.metrics().quota, None);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn cookie_challenge_is_retried_on_the_same_authenticated_handshake() {
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::RequireCookie);
        let issuer = CookieIssuer::from_secret([0x11; 32], Duration::from_secs(30));
        let wall_clock = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut buffer = vec![0; MAX_DATAGRAM_LEN];
        let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
        let step = handshake
            .accept_from(source, &buffer[..len], &registry, None)
            .unwrap();
        let HandshakeStep::CookieRequired {
            session_id,
            client_nonce,
        } = step
        else {
            panic!("initial hello was not challenged");
        };
        let cookie = issuer
            .issue(source, session_id, &client_nonce, wall_clock)
            .unwrap();
        let challenge = ServerHello {
            session_id,
            client_nonce,
            cookie: Some(*cookie.as_bytes()),
            noise_message: Vec::new(),
        };
        let mut encoded = Vec::new();
        challenge.encode(&mut encoded).unwrap();
        socket.send_to(&encoded, source).await.unwrap();

        let (len, retry_source) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(retry_source, source);
        let retry = ClientHello::decode(&buffer[..len]).unwrap();
        let verified = issuer
            .verify(
                source,
                retry.session_id,
                &retry.client_nonce,
                retry.cookie.as_ref().unwrap(),
                wall_clock,
            )
            .unwrap();
        let step = handshake
            .accept_from(source, &buffer[..len], &registry, Some(verified))
            .unwrap();
        let HandshakeStep::Complete { response, .. } = step else {
            panic!("retried hello did not complete");
        };
        socket.send_to(&response, source).await.unwrap();
    });

    let client = connect(config).await;
    assert!(client.metrics().handshake_rtt.is_some());
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_udp_never_reaches_application_ip_output() {
    let (socket, alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) =
            accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        alternate.send_to(b"bad", source).await.unwrap();
        let response = session.seal_ip(b"valid", now()).unwrap();
        send_frame(&socket, &response, source).await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    assert_eq!(recv_ip(&mut client).await, b"valid");
    assert_eq!(client.metrics().packets_lost, 0);
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn idle_keepalive_uses_paused_time_and_is_not_application_ip() {
    let limits = SessionLimits {
        keepalive_interval: Duration::from_secs(25),
        idle_timeout: Duration::from_secs(120),
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        let mut received_keepalive = false;
        for _ in 0..32 {
            let (frame, received_from) = recv_frame(&socket).await;
            assert_eq!(received_from, source);
            match session.open_data(&frame, now()).unwrap() {
                SessionEvent::Keepalive(received) => {
                    assert_eq!(received, frame);
                    received_keepalive = true;
                    break;
                }
                SessionEvent::Ping(probe) => {
                    let pong = session.seal_pong(probe, now()).unwrap();
                    send_frame(&socket, &pong, source).await;
                }
                _ => {}
            }
        }
        assert!(received_keepalive, "keepalive was not received");
        let response = match session.next_keepalive(now()).unwrap() {
            Some(SessionEvent::Keepalive(frame)) => frame,
            event => panic!("server did not produce keepalive: {event:?}"),
        };
        send_frame(&socket, &response, source).await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    let before = client.metrics();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(25)).await;
    tokio::time::resume();
    server.await.unwrap();
    assert!(timeout(Duration::from_millis(20), client.recv_ip())
        .await
        .is_err());
    let after = client.metrics();
    assert!(after.bytes_out > before.bytes_out);
    assert!(after.bytes_in > before.bytes_in);

    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unauthenticated_migration_does_not_change_the_active_path() {
    let (socket, alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let (forge_tx, forge_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) =
            accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        forge_rx.await.unwrap();
        let forged = DataFrame {
            session_id: session.session_id(),
            counter: 1,
            ciphertext: vec![0; 18],
        };
        send_frame(&alternate, &forged, source).await;
        let (frame, received_from) = recv_frame(&socket).await;
        assert_eq!(received_from, source);
        open_ip(&mut session, &frame, b"still original path");
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    let bytes_in = client.metrics().bytes_in;
    forge_tx.send(()).unwrap();
    timeout(TEST_TIMEOUT, async {
        while client.metrics().bytes_in == bytes_in {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client.send_ip(b"still original path").await.unwrap();
    server.await.unwrap();
    assert_eq!(client.metrics().reconnects, 0);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn authenticated_migration_updates_the_active_path() {
    let (socket, alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) =
            accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        let response = session.seal_ip(b"migrated", now()).unwrap();
        send_frame(&alternate, &response, source).await;
        let (frame, received_from) = recv_frame(&alternate).await;
        assert_eq!(received_from, source);
        open_ip(&mut session, &frame, b"new path");
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    assert_eq!(recv_ip(&mut client).await, b"migrated");
    assert_eq!(client.metrics().reconnects, 1);
    client.send_ip(b"new path").await.unwrap();
    server.await.unwrap();
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn saturated_egress_queue_returns_bounded_backpressure() {
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
    });

    let mut client = connect(config).await;
    let mut saturated = false;
    for _ in 0..1_024 {
        match client.send_ip(b"queued").await {
            Ok(()) => {}
            Err(ClientError::Backpressure) => {
                saturated = true;
                break;
            }
            Err(error) => panic!("unexpected send error: {error}"),
        }
    }
    assert!(saturated, "bounded egress queue never applied backpressure");
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn empty_application_ip_is_rejected_before_queueing() {
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
    });

    let mut client = connect(config).await;
    assert!(client.send_ip(&[]).await.is_err());
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn idle_reconnect_installs_a_fresh_authenticated_session() {
    let limits = SessionLimits {
        idle_timeout: Duration::from_millis(50),
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let (reconnected_tx, reconnected_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let first_id = first.session_id();
        let (mut second, second_source) =
            accept_client(&socket, &mut handshake, &registry, limits).await;
        assert_eq!(second_source, source);
        assert_ne!(second.session_id(), first_id);
        reconnected_tx.send(()).unwrap();
        activate_and_reply(&socket, &mut second, source, b"new session", b"reconnected").await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    timeout(TEST_TIMEOUT, reconnected_rx)
        .await
        .expect("fresh handshake timed out")
        .unwrap();
    client.send_ip(b"new session").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"reconnected");
    assert_eq!(client.metrics().reconnects, 1);
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn time_rekey_installs_a_fresh_authenticated_generation() {
    let limits = SessionLimits {
        rekey_interval: Duration::from_millis(50),
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let (rekeyed_tx, rekeyed_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let first_id = first.session_id();
        let (mut second, second_source) =
            accept_client(&socket, &mut handshake, &registry, limits).await;
        assert_eq!(second_source, source);
        assert_ne!(second.session_id(), first_id);
        rekeyed_tx.send(()).unwrap();
        activate_and_reply(&socket, &mut second, source, b"new generation", b"rekeyed").await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    let previous_handshake = client.metrics().handshake_rtt;
    timeout(TEST_TIMEOUT, rekeyed_rx)
        .await
        .expect("rekey handshake timed out")
        .unwrap();
    wait_for_handshake_completion(&client, previous_handshake).await;
    client.send_ip(b"new generation").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"rekeyed");
    assert_eq!(client.metrics().reconnects, 0);
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn close_cancels_a_background_handshake_promptly() {
    let limits = SessionLimits {
        rekey_bytes: 6,
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let (frame, _) = recv_frame(&socket).await;
        open_ip(&mut first, &frame, b"trigger");
        let (_response, _output, _) = accept_request(&socket, &mut handshake, &registry).await;
        started_tx.send(()).unwrap();
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    client.send_ip(b"trigger").await.unwrap();
    timeout(TEST_TIMEOUT, started_rx)
        .await
        .expect("rekey handshake did not start")
        .unwrap();
    timeout(Duration::from_millis(200), client.close())
        .await
        .expect("close waited for the background handshake");
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn old_session_ip_is_delivered_while_rekey_handshake_is_pending() {
    let limits = SessionLimits {
        rekey_bytes: 6,
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let (frame, _) = recv_frame(&socket).await;
        open_ip(&mut first, &frame, b"trigger");
        let (_response, _output, _) = accept_request(&socket, &mut handshake, &registry).await;
        let old = first.seal_ip(b"old during rekey", now()).unwrap();
        send_frame(&socket, &old, source).await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    client.send_ip(b"trigger").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"old during rekey");
    timeout(Duration::from_millis(200), client.close())
        .await
        .expect("close waited for the pending rekey");
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn lost_rekey_responses_retry_without_killing_the_old_session() {
    let limits = SessionLimits {
        rekey_bytes: 6,
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let (lost_tx, lost_rx) = tokio::sync::oneshot::channel();
    let (first_retry_tx, first_retry_rx) = tokio::sync::oneshot::channel();
    let (second_retry_tx, second_retry_rx) = tokio::sync::oneshot::channel();
    let (third_retry_tx, third_retry_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let (trigger, _) = recv_frame(&socket).await;
        open_ip(&mut first, &trigger, b"trigger");
        let (first_rekey_request, rekey_source) = recv_hello(&socket).await;
        assert_eq!(rekey_source, source);
        let first_rekey_nonce = ClientHello::decode(&first_rekey_request)
            .unwrap()
            .client_nonce;
        let (_, output) = match handshake
            .accept_from(source, &first_rekey_request, &registry, None)
            .unwrap()
        {
            HandshakeStep::Complete { response, output } => (response, output),
            _ => panic!("rekey did not complete"),
        };
        let first_rekey_id = output.session_id;
        lost_tx.send(()).unwrap();
        let old = first.seal_ip(b"old after lost response", now()).unwrap();
        send_frame(&socket, &old, source).await;

        let (request, retry_source) = recv_hello(&socket).await;
        assert_eq!(retry_source, source);
        let retry_hello = ClientHello::decode(&request).unwrap();
        assert_eq!(retry_hello.session_id, first_rekey_id);
        assert_eq!(retry_hello.client_nonce, first_rekey_nonce);
        first_retry_tx.send(()).unwrap();
        let old = first.seal_ip(b"old during retry backoff", now()).unwrap();
        send_frame(&socket, &old, source).await;

        let (request, retry_source) = recv_hello(&socket).await;
        assert_eq!(retry_source, source);
        let retry_hello = ClientHello::decode(&request).unwrap();
        assert_eq!(retry_hello.session_id, first_rekey_id);
        assert_eq!(retry_hello.client_nonce, first_rekey_nonce);
        second_retry_tx.send(()).unwrap();

        let (request, retry_source) = recv_hello(&socket).await;
        assert_eq!(retry_source, source);
        let fresh_hello = ClientHello::decode(&request).unwrap();
        assert_ne!(fresh_hello.session_id, first_rekey_id);
        assert_ne!(fresh_hello.client_nonce, first_rekey_nonce);
        let (response, output) = match handshake
            .accept_from(source, &request, &registry, None)
            .unwrap()
        {
            HandshakeStep::Complete { response, output } => (response, output),
            _ => panic!("fresh retry did not complete"),
        };
        let mut second = Session::with_limits(output, limits, now()).unwrap();
        third_retry_tx.send(()).unwrap();
        socket.send_to(&response, source).await.unwrap();
        activate_and_reply(
            &socket,
            &mut second,
            source,
            b"new after retry",
            b"rekey recovered",
        )
        .await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    client.send_ip(b"trigger").await.unwrap();
    timeout(TEST_TIMEOUT, lost_rx).await.unwrap().unwrap();
    assert_eq!(recv_ip(&mut client).await, b"old after lost response");
    let previous_handshake = client.metrics().handshake_rtt;

    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(5_250)).await;
    tokio::time::resume();
    timeout(TEST_TIMEOUT, first_retry_rx)
        .await
        .expect("first lost response was not retried")
        .unwrap();
    assert_eq!(recv_ip(&mut client).await, b"old during retry backoff");

    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(5_500)).await;
    tokio::time::resume();
    timeout(TEST_TIMEOUT, second_retry_rx)
        .await
        .expect("second lost response was not retried")
        .unwrap();

    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(5_500)).await;
    tokio::time::resume();
    timeout(TEST_TIMEOUT, third_retry_rx)
        .await
        .expect("expired response cache did not trigger a fresh handshake")
        .unwrap();
    wait_for_handshake_completion(&client, previous_handshake).await;
    client.send_ip(b"new after retry").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"rekey recovered");
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn one_send_produces_at_most_one_heuristic_rtt_sample() {
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), SessionLimits::default());
    let (first_tx, first_rx) = tokio::sync::oneshot::channel();
    let (second_tx, second_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) =
            accept_client(&socket, &mut handshake, &registry, SessionLimits::default()).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        let (frame, _) = recv_frame(&socket).await;
        open_ip(&mut session, &frame, b"sample");
        first_rx.await.unwrap();
        let response = session.seal_ip(b"first", now()).unwrap();
        send_frame(&socket, &response, source).await;
        second_rx.await.unwrap();
        let response = session.seal_ip(b"second", now()).unwrap();
        send_frame(&socket, &response, source).await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    client.send_ip(b"sample").await.unwrap();
    first_tx.send(()).unwrap();
    assert_eq!(recv_ip(&mut client).await, b"first");
    let first_rtt = client.metrics().rtt;
    tokio::time::sleep(Duration::from_millis(30)).await;
    second_tx.send(()).unwrap();
    assert_eq!(recv_ip(&mut client).await, b"second");
    assert_eq!(client.metrics().rtt, first_rtt);
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn authenticated_ping_pong_drives_production_delay_adaptation() {
    let limits = SessionLimits {
        congestion: CongestionConfig {
            initial_rate_bytes_per_second: 6_400,
            minimum_rate_bytes_per_second: 100,
            maximum_rate_bytes_per_second: 100_000,
            burst_bytes: 65_536,
        },
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ping = session.next_path_ping(now()).unwrap().unwrap();
        send_frame(&socket, &ping, source).await;
        let mut server_sample = false;
        for _ in 0..4 {
            let (frame, _) = recv_frame(&socket).await;
            match session.open_data(&frame, now()).unwrap() {
                SessionEvent::PathSample(_) => {
                    server_sample = true;
                    break;
                }
                SessionEvent::Ping(probe) => {
                    let pong = session.seal_pong(probe, now()).unwrap();
                    send_frame(&socket, &pong, source).await;
                }
                SessionEvent::QuotaRequest(_) => {}
                event => panic!("expected server telemetry, got {event:?}"),
            }
        }
        assert!(server_sample, "client did not answer the server ping");
        for _ in 0..3 {
            let probe = loop {
                let (ping, _) = recv_frame(&socket).await;
                match session.open_data(&ping, now()).unwrap() {
                    SessionEvent::Ping(probe) => break probe,
                    SessionEvent::QuotaRequest(_) => {}
                    event => panic!("expected client ping, got {event:?}"),
                }
            };
            let pong = session.seal_pong(probe, now()).unwrap();
            send_frame(&socket, &pong, source).await;
        }
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    timeout(Duration::from_secs(6), server)
        .await
        .expect("client did not exchange authenticated telemetry")
        .unwrap();
    timeout(TEST_TIMEOUT, async {
        while client.metrics().pacing_rate_bytes_per_second == 6_400 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("authenticated path samples did not adapt pacing");
    assert_ne!(client.metrics().pacing_rate_bytes_per_second, 6_400);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn heuristic_data_rtt_does_not_reduce_pacing_rate() {
    let limits = SessionLimits {
        congestion: CongestionConfig {
            initial_rate_bytes_per_second: 6_400,
            minimum_rate_bytes_per_second: 100,
            maximum_rate_bytes_per_second: 6_400,
            burst_bytes: 65_536,
        },
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        for expected in [&b"first"[..], &b"second"[..]] {
            let (frame, _) = recv_frame(&socket).await;
            open_ip(&mut session, &frame, expected);
            tokio::time::sleep(Duration::from_millis(30)).await;
            let response = session.seal_ip(expected, now()).unwrap();
            send_frame(&socket, &response, source).await;
        }
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    for expected in [&b"first"[..], &b"second"[..]] {
        client.send_ip(expected).await.unwrap();
        assert_eq!(recv_ip(&mut client).await, expected);
    }
    assert_eq!(client.metrics().pacing_rate_bytes_per_second, 6_400);
    client.close().await;
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn local_ingress_overflow_does_not_reduce_network_send_rate() {
    let limits = SessionLimits {
        congestion: CongestionConfig {
            initial_rate_bytes_per_second: 6_400,
            minimum_rate_bytes_per_second: 100,
            maximum_rate_bytes_per_second: 6_400,
            burst_bytes: 64,
        },
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let first_packet = [0x45; 30];
    let second_packet = [0x46; 30];
    let server_packets = (first_packet, second_packet);
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut session, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut session, source, b"proof", b"ready").await;
        for _ in 0..96 {
            let frame = session.seal_ip(b"x", now()).unwrap();
            send_frame(&socket, &frame, source).await;
        }
        let (first, _) = recv_frame(&socket).await;
        let first_at = Instant::now();
        open_ip(&mut session, &first, &server_packets.0);
        let (second, _) = recv_frame(&socket).await;
        let elapsed = first_at.elapsed();
        open_ip(&mut session, &second, &server_packets.1);
        elapsed
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    timeout(TEST_TIMEOUT, async {
        while client.metrics().packets_lost < 16 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client.send_ip(&first_packet).await.unwrap();
    client.send_ip(&second_packet).await.unwrap();
    let elapsed = server.await.unwrap();
    assert!(
        elapsed < Duration::from_millis(300),
        "local ingress overflow reduced network pacing rate: {elapsed:?}"
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn reordered_and_old_generation_counters_create_no_loss() {
    let limits = SessionLimits {
        rekey_bytes: 6,
        ..SessionLimits::default()
    };
    let (socket, _alternate) = bind_server().await;
    let (config, registry) = config(socket.local_addr().unwrap(), limits);
    let (rekeyed_tx, rekeyed_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (mut first, source) = accept_client(&socket, &mut handshake, &registry, limits).await;
        activate_and_reply(&socket, &mut first, source, b"proof", b"ready").await;
        let one = first.seal_ip(b"one", now()).unwrap();
        let two = first.seal_ip(b"two", now()).unwrap();
        let three = first.seal_ip(b"three", now()).unwrap();
        send_frame(&socket, &one, source).await;
        send_frame(&socket, &three, source).await;
        send_frame(&socket, &two, source).await;

        let (trigger, _) = recv_frame(&socket).await;
        open_ip(&mut first, &trigger, b"trigger");
        let (mut second, _) = accept_client(&socket, &mut handshake, &registry, limits).await;
        rekeyed_tx.send(()).unwrap();
        activate_and_reply(&socket, &mut second, source, b"new proof", b"new ready").await;
        let mut old = None;
        for _ in 0..4 {
            old = Some(first.seal_ip(b"old", now()).unwrap());
        }
        send_frame(&socket, &old.unwrap(), source).await;
    });

    let mut client = connect(config).await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    assert_eq!(recv_ip(&mut client).await, b"one");
    assert_eq!(recv_ip(&mut client).await, b"three");
    assert_eq!(recv_ip(&mut client).await, b"two");
    let previous_handshake = client.metrics().handshake_rtt;
    client.send_ip(b"trigger").await.unwrap();
    timeout(TEST_TIMEOUT, rekeyed_rx)
        .await
        .expect("rekey handshake timed out")
        .unwrap();
    wait_for_handshake_completion(&client, previous_handshake).await;
    client.send_ip(b"new proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"new ready");
    assert_eq!(recv_ip(&mut client).await, b"old");
    assert_eq!(client.metrics().packets_lost, 0);
    client.close().await;
    server.await.unwrap();
}

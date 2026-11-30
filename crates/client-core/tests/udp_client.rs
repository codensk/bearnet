use bearnet_client_core::{ClientConfig, ClientError, ClientProfile, TransportMode, UdpClient};
use bearnet_protocol::{
    ClientHello, CookieIssuer, CookiePolicy, DataFrame, HandshakeStep, IdentityKeyPair, ProfileId,
    ProfileRegistry, PublicKey, ServerHandshake, ServerHello, Session, SessionEvent, SessionLimits,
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

async fn accept_client(
    socket: &UdpSocket,
    handshake: &mut ServerHandshake,
    registry: &Registry,
    limits: SessionLimits,
) -> (Session, SocketAddr) {
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    let (request, source) = loop {
        let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
        if ClientHello::decode(&buffer[..len]).is_ok() {
            break (buffer[..len].to_vec(), source);
        }
    };
    let step = handshake
        .accept_from(source, &request, registry, None)
        .unwrap();
    let HandshakeStep::Complete { response, output } = step else {
        panic!("cookieless handshake unexpectedly required a cookie");
    };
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
    let (frame, received_from) = recv_frame(socket).await;
    assert_eq!(received_from, source);
    open_ip(session, &frame, expected);
    assert!(session.is_active());
    let response = session.seal_ip(reply, now()).unwrap();
    send_frame(socket, &response, source).await;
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
        let (frame, received_from) = recv_frame(&socket).await;
        assert_eq!(received_from, source);
        match session.open_data(&frame, now()).unwrap() {
            SessionEvent::Keepalive(received) => assert_eq!(received, frame),
            event => panic!("expected keepalive, got {event:?}"),
        }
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
    timeout(TEST_TIMEOUT, rekeyed_rx)
        .await
        .expect("rekey handshake timed out")
        .unwrap();
    client.send_ip(b"new generation").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"rekeyed");
    assert_eq!(client.metrics().reconnects, 0);
    client.close().await;
    server.await.unwrap();
}

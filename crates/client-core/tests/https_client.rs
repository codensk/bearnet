#![allow(clippy::result_large_err)]

use bearnet_client_core::{
    ClientConfig, ClientError, ClientProfile, HttpsConfig, HttpsConfigError, HttpsTransport,
    Transport, TransportKind, TransportMode,
};
use bearnet_protocol::{
    ClientHello, CookieIssuer, CookiePolicy, DataFrame, Error as ProtocolError, HandshakeStep,
    IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey, ServerHandshake, ServerHello, Session,
    SessionError, SessionEvent, SessionId, SessionLimits,
};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, StatusCode};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::{timeout, Instant as TokioInstant},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::{
            frame::{coding::Data, coding::OpCode, Frame},
            Message,
        },
    },
    WebSocketStream,
};
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(3);
const CREDENTIAL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const WEBSOCKET_PATH: &str = "/_bearnet";
const SOURCE: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 12345);

type GatewaySocket = WebSocketStream<TlsStream<TcpStream>>;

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

struct Certificate {
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl Certificate {
    fn self_signed() -> Self {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        Self {
            cert: certified.cert.der().to_vec(),
            key: certified.key_pair.serialize_der(),
        }
    }

    fn expired() -> Self {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self {
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    }

    fn pin(&self) -> String {
        hex::encode(Sha256::digest(&self.cert))
    }
}

fn certificate_acceptor(certificate: Certificate) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.cert)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certificate.key)),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

async fn accept_connection(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
) -> Option<GatewaySocket> {
    let (stream, _) = listener.accept().await.ok()?;
    let stream = acceptor.accept(stream).await.ok()?;
    let expected_authorization = format!("Bearer {CREDENTIAL}");
    let callback = |request: &Request, mut response: Response| {
        let authorized = request.uri().path() == WEBSOCKET_PATH
            && request
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                == Some(expected_authorization.as_str())
            && request
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok())
                == Some("bearnet.v1");
        if authorized {
            response.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static("bearnet.v1"),
            );
            Ok(response)
        } else {
            let mut denied = ErrorResponse::new(Some("ordinary request failed".to_owned()));
            *denied.status_mut() = StatusCode::FORBIDDEN;
            Err(denied)
        }
    };
    accept_hdr_async(stream, callback).await.ok()
}

struct TestGateway {
    address: SocketAddr,
    task: JoinHandle<bool>,
}

impl TestGateway {
    async fn start<F, Fut>(certificate: Certificate, serve: F) -> Self
    where
        F: FnOnce(GatewaySocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = certificate_acceptor(certificate);
        let task = tokio::spawn(async move {
            let Some(socket) = accept_connection(&listener, &acceptor).await else {
                return false;
            };
            serve(socket).await;
            true
        });
        Self { address, task }
    }

    async fn finish(self) -> bool {
        timeout(TEST_TIMEOUT, self.task)
            .await
            .expect("TLS gateway shutdown timed out")
            .unwrap()
    }
}

fn identities() -> (ClientProfile, Registry) {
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
    (profile, registry)
}

fn config(
    address: SocketAddr,
    pin: Option<String>,
    credential: &str,
    profile: ClientProfile,
    limits: SessionLimits,
) -> ClientConfig {
    let https = HttpsConfig::new(
        &format!("https://localhost:{}", address.port()),
        WEBSOCKET_PATH,
        credential,
        pin.as_deref(),
    )
    .unwrap();
    ClientConfig {
        profile,
        server_addr: address,
        mode: TransportMode::HttpsOnly,
        https: Some(https),
        limits,
    }
}

async fn connect(config: ClientConfig) -> HttpsTransport {
    timeout(TEST_TIMEOUT, HttpsTransport::connect(config))
        .await
        .expect("HTTPS connection timed out")
        .unwrap()
}

async fn recv_ip(client: &mut HttpsTransport) -> Vec<u8> {
    timeout(TEST_TIMEOUT, client.recv_ip())
        .await
        .expect("IP receive timed out")
        .unwrap()
}

async fn next_binary(socket: &mut GatewaySocket) -> Vec<u8> {
    loop {
        match socket.next().await.unwrap().unwrap() {
            Message::Binary(bytes) => return bytes.to_vec(),
            Message::Close(_) => panic!("client closed WebSocket unexpectedly"),
            _ => {}
        }
    }
}

async fn next_hello(socket: &mut GatewaySocket) -> Vec<u8> {
    loop {
        let bytes = next_binary(socket).await;
        if ClientHello::decode(&bytes).is_ok() {
            return bytes;
        }
    }
}

async fn send_binary(socket: &mut GatewaySocket, bytes: &[u8], fragmented: bool) {
    if fragmented {
        let split = bytes.len() / 2;
        socket
            .send(Message::Frame(Frame::message(
                bytes[..split].to_vec(),
                OpCode::Data(Data::Binary),
                false,
            )))
            .await
            .unwrap();
        socket
            .send(Message::Frame(Frame::message(
                bytes[split..].to_vec(),
                OpCode::Data(Data::Continue),
                true,
            )))
            .await
            .unwrap();
    } else {
        socket
            .send(Message::Binary(bytes.to_vec().into()))
            .await
            .unwrap();
    }
}

async fn accept_client(
    socket: &mut GatewaySocket,
    handshake: &mut ServerHandshake,
    registry: &Registry,
    limits: SessionLimits,
    fragmented: bool,
) -> Session {
    let request = next_binary(socket).await;
    let HandshakeStep::Complete { response, output } = handshake
        .accept_from(SOURCE, &request, registry, None)
        .unwrap()
    else {
        panic!("cookieless handshake unexpectedly required a cookie");
    };
    send_binary(socket, &response, fragmented).await;
    let session = Session::with_limits(output, limits, now()).unwrap();
    assert!(!session.is_active());
    session
}

fn encode(frame: &DataFrame) -> Vec<u8> {
    let mut encoded = Vec::new();
    frame.encode(&mut encoded).unwrap();
    encoded
}

async fn receive_frame(socket: &mut GatewaySocket) -> DataFrame {
    DataFrame::decode(&next_binary(socket).await).unwrap()
}

async fn send_frame(socket: &mut GatewaySocket, frame: &DataFrame) {
    send_binary(socket, &encode(frame), false).await;
}

async fn activate_and_reply(
    socket: &mut GatewaySocket,
    session: &mut Session,
    expected: &[u8],
    reply: &[u8],
) {
    loop {
        let frame = receive_frame(socket).await;
        match session.open_data(&frame, now()) {
            Ok(SessionEvent::IpPacket(packet)) => {
                assert_eq!(packet, expected);
                break;
            }
            Ok(SessionEvent::Ping(probe)) => {
                if session.is_active() {
                    let pong = session.seal_pong(probe, now()).unwrap();
                    send_frame(socket, &pong).await;
                }
            }
            Ok(_) => {}
            Err(SessionError::WrongSessionId) => continue,
            Err(error) => panic!("cannot activate transport proof: {error}"),
        }
    }
    assert!(session.is_active());
    let response = session.seal_ip(reply, now()).unwrap();
    send_frame(socket, &response).await;
}

fn now() -> Instant {
    TokioInstant::now().into_std()
}

#[tokio::test(flavor = "current_thread")]
async fn pinned_gateway_reassembles_hello_and_preserves_session_validation() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let gateway = TestGateway::start(certificate, move |mut socket| async move {
        let mut handshake = ServerHandshake::new(bearnet_protocol::CookiePolicy::AllowCookieless);
        let mut session = accept_client(
            &mut socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            true,
        )
        .await;
        activate_and_reply(&mut socket, &mut session, b"proof", b"ready").await;

        send_binary(&mut socket, b"not a BearNet message", false).await;
        let replayed = session.seal_ip(b"replayed", now()).unwrap();
        let encoded = encode(&replayed);
        send_binary(&mut socket, &encoded, false).await;
        send_binary(&mut socket, &encoded, false).await;
        let valid = session.seal_ip(b"valid", now()).unwrap();
        send_frame(&mut socket, &valid).await;
    })
    .await;

    let mut client = connect(config(
        gateway.address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    assert_eq!(client.kind(), TransportKind::Https);
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    assert_eq!(recv_ip(&mut client).await, b"replayed");
    assert_eq!(recv_ip(&mut client).await, b"valid");
    assert!(timeout(Duration::from_millis(100), client.recv_ip())
        .await
        .is_err());
    let metrics = client.metrics();
    assert_eq!(metrics.transport, TransportMode::HttpsOnly);
    assert!(metrics.handshake_rtt.is_some());
    assert!(metrics.tls_handshake_rtt.is_some());
    assert_eq!(metrics.websocket_reconnects, 0);
    assert_eq!(metrics.certificate_pin_failures, 0);
    assert_eq!(metrics.packets_lost, 0);

    let boxed: Box<dyn Transport> = Box::new(client);
    assert_eq!(boxed.kind(), TransportKind::Https);
    boxed.close().await;
    assert!(gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_certificate_pin_is_rejected_without_sensitive_errors() {
    let certificate = Certificate::self_signed();
    let (profile, _registry) = identities();
    let gateway = TestGateway::start(certificate, move |_socket| async move {}).await;
    let wrong_pin = hex::encode([0x42; 32]);

    let error = HttpsTransport::connect(config(
        gateway.address,
        Some(wrong_pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, ClientError::CertificatePinMismatch));
    assert!(!format!("{error:?}: {error}").contains(CREDENTIAL));

    assert!(!gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn expired_unpinned_certificate_is_rejected() {
    let certificate = Certificate::expired();
    let (profile, _registry) = identities();
    let gateway = TestGateway::start(certificate, move |_socket| async move {}).await;

    let error = HttpsTransport::connect(config(
        gateway.address,
        None,
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, ClientError::TlsHandshake));

    assert!(!gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_bearer_fails_the_websocket_upgrade_before_noise() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, _registry) = identities();
    let gateway = TestGateway::start(certificate, move |_socket| async move {}).await;
    let invalid = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x99; 32]);

    let error = HttpsTransport::connect(config(
        gateway.address,
        Some(pin),
        &invalid,
        profile,
        SessionLimits::default(),
    ))
    .await
    .unwrap_err();
    assert!(matches!(error, ClientError::WebSocketHandshake));
    assert!(!format!("{error:?}: {error}").contains(invalid.as_str()));

    assert!(!gateway.finish().await);
}

#[test]
fn http_scheme_is_rejected_before_any_connection() {
    assert_eq!(
        HttpsConfig::new("http://localhost", WEBSOCKET_PATH, CREDENTIAL, None).unwrap_err(),
        HttpsConfigError::InvalidEndpointScheme
    );
}

#[tokio::test(flavor = "current_thread")]
async fn saturated_egress_queue_returns_bounded_backpressure() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let gateway = TestGateway::start(certificate, move |mut socket| async move {
        let mut handshake = ServerHandshake::new(bearnet_protocol::CookiePolicy::AllowCookieless);
        let _session = accept_client(
            &mut socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        while let Some(Ok(message)) = socket.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
    .await;

    let mut client = connect(config(
        gateway.address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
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
    assert!(gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn cookie_challenge_retries_the_same_noise_handshake() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let gateway = TestGateway::start(certificate, move |mut socket| async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::RequireCookie);
        let issuer = CookieIssuer::from_secret([0x11; 32], Duration::from_secs(30));
        let wall_clock = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let request = next_binary(&mut socket).await;
        let HandshakeStep::CookieRequired {
            session_id,
            client_nonce,
        } = handshake
            .accept_from(SOURCE, &request, &registry, None)
            .unwrap()
        else {
            panic!("initial hello was not challenged");
        };
        let cookie = issuer
            .issue(SOURCE, session_id, &client_nonce, wall_clock)
            .unwrap();
        let challenge = ServerHello {
            session_id,
            client_nonce,
            cookie: Some(*cookie.as_bytes()),
            noise_message: Vec::new(),
        };
        let mut encoded = Vec::new();
        challenge.encode(&mut encoded).unwrap();
        send_binary(&mut socket, &encoded, false).await;

        let retry = next_binary(&mut socket).await;
        let hello = ClientHello::decode(&retry).unwrap();
        let verified = issuer
            .verify(
                SOURCE,
                hello.session_id,
                &hello.client_nonce,
                hello.cookie.as_ref().unwrap(),
                wall_clock,
            )
            .unwrap();
        let HandshakeStep::Complete { response, .. } = handshake
            .accept_from(SOURCE, &retry, &registry, Some(verified))
            .unwrap()
        else {
            panic!("retried hello did not complete");
        };
        send_binary(&mut socket, &response, false).await;
        let _ = socket.next().await;
    })
    .await;

    let client = connect(config(
        gateway.address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    assert!(client.metrics().handshake_rtt.is_some());
    client.close().await;
    assert!(gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn cached_rekey_response_preserves_old_session_ip_and_replays_no_ip() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let limits = SessionLimits {
        rekey_bytes: 6,
        ..SessionLimits::default()
    };
    let (first_rekey_tx, first_rekey_rx) = oneshot::channel();
    let (cached_sent_tx, cached_sent_rx) = oneshot::channel();
    let gateway = TestGateway::start(certificate, move |mut socket| async move {
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut first = accept_client(&mut socket, &mut handshake, &registry, limits, false).await;
        activate_and_reply(&mut socket, &mut first, b"proof", b"ready").await;
        let trigger = receive_frame(&mut socket).await;
        assert!(matches!(
            first.open_data(&trigger, now()).unwrap(),
            SessionEvent::IpPacket(packet) if packet == b"trigger"
        ));

        let request = next_hello(&mut socket).await;
        let HandshakeStep::Complete { response, output } = handshake
            .accept_from(SOURCE, &request, &registry, None)
            .unwrap()
        else {
            panic!("rekey did not complete");
        };
        let mut second = Session::with_limits(output, limits, now()).unwrap();
        first_rekey_tx.send(()).unwrap();
        let old = first.seal_ip(b"old during rekey", now()).unwrap();
        send_frame(&mut socket, &old).await;

        let duplicate = next_hello(&mut socket).await;
        assert_eq!(duplicate, request);
        let HandshakeStep::CachedResponse {
            response: cached_response,
        } = handshake
            .accept_from(SOURCE, &duplicate, &registry, None)
            .unwrap()
        else {
            panic!("duplicate rekey did not use the cached response");
        };
        assert_eq!(cached_response, response);
        send_binary(&mut socket, &cached_response, false).await;
        cached_sent_tx.send(()).unwrap();
        activate_and_reply(&mut socket, &mut second, b"new proof", b"rekeyed").await;
    })
    .await;

    let mut client = connect(config(
        gateway.address,
        Some(pin),
        CREDENTIAL,
        profile,
        limits,
    ))
    .await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    let previous_handshake = client.metrics().handshake_rtt;
    client.send_ip(b"trigger").await.unwrap();
    timeout(TEST_TIMEOUT, first_rekey_rx)
        .await
        .expect("rekey handshake did not start")
        .unwrap();
    assert_eq!(recv_ip(&mut client).await, b"old during rekey");

    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(5_250)).await;
    tokio::time::resume();
    timeout(TEST_TIMEOUT, cached_sent_rx)
        .await
        .expect("cached rekey response was not requested")
        .unwrap();
    timeout(TEST_TIMEOUT, async {
        while client.metrics().handshake_rtt == previous_handshake {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cached rekey response was not installed");
    client.send_ip(b"new proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"rekeyed");
    assert_eq!(client.metrics().reconnects, 0);
    assert_eq!(client.metrics().websocket_reconnects, 0);
    assert_eq!(client.metrics().packets_lost, 0);
    client.close().await;
    assert!(gateway.finish().await);
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_pong_timeout_reconnects_without_local_packet_loss() {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = certificate_acceptor(certificate);
    let (stage_tx, mut stage_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        stage_tx.send("accepting first TLS connection").unwrap();
        let first_socket = accept_connection(&listener, &acceptor).await.unwrap();
        let mut first_socket = first_socket;
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut first = accept_client(
            &mut first_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        activate_and_reply(&mut first_socket, &mut first, b"proof", b"ready").await;

        stage_tx.send("accepting second TLS connection").unwrap();
        let mut second_socket = accept_connection(&listener, &acceptor).await.unwrap();
        stage_tx.send("second WebSocket upgraded").unwrap();
        let mut second = accept_client(
            &mut second_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        stage_tx.send("second Noise handshake completed").unwrap();
        activate_and_reply(
            &mut second_socket,
            &mut second,
            b"after reconnect",
            b"reconnected",
        )
        .await;
        stage_tx.send("second session activated").unwrap();
    });

    let mut client = connect(config(
        address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");

    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(10_100)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(5_100)).await;
    tokio::time::resume();
    let reconnected = timeout(TEST_TIMEOUT, async {
        while client.metrics().reconnects == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let mut stages = Vec::new();
    while let Ok(stage) = stage_rx.try_recv() {
        stages.push(stage);
    }
    assert!(
        reconnected.is_ok(),
        "WebSocket pong timeout did not reconnect Noise; stages={stages:?}, server_finished={}",
        server.is_finished()
    );
    client.send_ip(b"after reconnect").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"reconnected");
    let metrics = client.metrics();
    assert_eq!(metrics.websocket_reconnects, 1);
    assert_eq!(metrics.reconnects, 1);
    assert_eq!(metrics.certificate_pin_failures, 0);
    assert_eq!(metrics.packets_lost, 0);
    client.close().await;
    timeout(TEST_TIMEOUT, server)
        .await
        .expect("reconnect gateway did not stop")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_pin_on_reconnect_is_fatal_and_counted() {
    let first_certificate = Certificate::self_signed();
    let pin = first_certificate.pin();
    let second_certificate = Certificate::self_signed();
    let (profile, registry) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let first_acceptor = certificate_acceptor(first_certificate);
    let second_acceptor = certificate_acceptor(second_certificate);
    let server = tokio::spawn(async move {
        let mut first_socket = accept_connection(&listener, &first_acceptor).await.unwrap();
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut first = accept_client(
            &mut first_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        activate_and_reply(&mut first_socket, &mut first, b"proof", b"ready").await;
        drop(first_socket);

        let (stream, _) = listener.accept().await.unwrap();
        assert!(second_acceptor.accept(stream).await.is_err());
    });

    let mut client = connect(config(
        address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");

    let error = timeout(TEST_TIMEOUT, client.recv_ip())
        .await
        .expect("fatal certificate pin failure was retried instead of closing")
        .unwrap_err();
    assert!(matches!(error, ClientError::CertificatePinMismatch));
    assert_eq!(client.metrics().certificate_pin_failures, 1);
    assert_eq!(client.metrics().websocket_reconnects, 0);
    assert_eq!(client.metrics().packets_lost, 0);
    timeout(TEST_TIMEOUT, server)
        .await
        .expect("wrong-pin reconnect did not finish")
        .unwrap();
}

async fn assert_reconnect_protocol_failure_is_fatal(expected: ProtocolError) {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = certificate_acceptor(certificate);
    let server = tokio::spawn(async move {
        let mut first_socket = accept_connection(&listener, &acceptor).await.unwrap();
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut first = accept_client(
            &mut first_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        activate_and_reply(&mut first_socket, &mut first, b"proof", b"ready").await;
        drop(first_socket);

        let mut second_socket = accept_connection(&listener, &acceptor).await.unwrap();
        let request = next_hello(&mut second_socket).await;
        let hello = ClientHello::decode(&request).unwrap();
        match expected {
            ProtocolError::InvalidField => {
                let response = ServerHello {
                    session_id: SessionId(hello.session_id.0 ^ 1),
                    client_nonce: hello.client_nonce,
                    cookie: None,
                    noise_message: vec![0x42],
                };
                let mut encoded = Vec::new();
                response.encode(&mut encoded).unwrap();
                send_binary(&mut second_socket, &encoded, false).await;
            }
            ProtocolError::InvalidCookie => {
                let challenge = ServerHello {
                    session_id: hello.session_id,
                    client_nonce: hello.client_nonce,
                    cookie: Some([0x42; 32]),
                    noise_message: Vec::new(),
                };
                let mut encoded = Vec::new();
                challenge.encode(&mut encoded).unwrap();
                send_binary(&mut second_socket, &encoded, false).await;
                let retry = ClientHello::decode(&next_hello(&mut second_socket).await).unwrap();
                assert!(retry.cookie.is_some());
                send_binary(&mut second_socket, &encoded, false).await;
            }
            _ => panic!("unexpected reconnect protocol failure"),
        }
        drop(second_socket);
        assert!(
            timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "terminal reconnect protocol failure opened another TLS connection"
        );
    });

    let mut client = connect(config(
        address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");

    let error = timeout(TEST_TIMEOUT, client.recv_ip())
        .await
        .expect("fatal reconnect protocol failure was not returned")
        .unwrap_err();
    assert!(matches!(
        &error,
        ClientError::Protocol(actual) if *actual == expected
    ));
    let rendered = format!("{error:?}: {error}");
    assert!(!rendered.contains(CREDENTIAL));
    assert!(!rendered.contains(WEBSOCKET_PATH));
    assert_eq!(client.metrics().websocket_reconnects, 1);
    client.close().await;
    timeout(TEST_TIMEOUT, server)
        .await
        .expect("protocol-failure reconnect server did not stop")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_field_on_reconnect_is_fatal_without_another_attempt() {
    assert_reconnect_protocol_failure_is_fatal(ProtocolError::InvalidField).await;
}

#[tokio::test(flavor = "current_thread")]
async fn repeated_cookie_on_reconnect_is_fatal_without_another_attempt() {
    assert_reconnect_protocol_failure_is_fatal(ProtocolError::InvalidCookie).await;
}

#[derive(Clone, Copy)]
enum SetupFailure {
    Tls,
    WebSocketUpgrade,
}

async fn assert_setup_eof_recovers(failure: SetupFailure) {
    let certificate = Certificate::self_signed();
    let pin = certificate.pin();
    let (profile, registry) = identities();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = certificate_acceptor(certificate);
    let (stage_tx, mut stage_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let mut first_socket = accept_connection(&listener, &acceptor).await.unwrap();
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut first = accept_client(
            &mut first_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        activate_and_reply(&mut first_socket, &mut first, b"proof", b"ready").await;
        stage_tx.send("first session ready").unwrap();
        drop(first_socket);

        stage_tx.send("accepting failing setup connection").unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        match failure {
            SetupFailure::Tls => {
                let mut stream = stream;
                let mut request = [0_u8; 1024];
                let read = stream.read(&mut request).await.unwrap();
                assert!(read > 0, "TLS ClientHello was not received");
                drop(stream);
            }
            SetupFailure::WebSocketUpgrade => {
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut request = [0_u8; 2048];
                let read = stream.read(&mut request).await.unwrap();
                assert!(read > 0, "WebSocket upgrade request was not received");
                drop(stream);
            }
        }
        stage_tx.send("failing setup connection dropped").unwrap();

        stage_tx.send("accepting recovery connection").unwrap();
        let mut recovered_socket = accept_connection(&listener, &acceptor).await.unwrap();
        stage_tx.send("recovery WebSocket upgraded").unwrap();
        let mut recovered = accept_client(
            &mut recovered_socket,
            &mut handshake,
            &registry,
            SessionLimits::default(),
            false,
        )
        .await;
        stage_tx.send("recovery Noise completed").unwrap();
        activate_and_reply(
            &mut recovered_socket,
            &mut recovered,
            b"after setup retry",
            b"recovered",
        )
        .await;
        stage_tx.send("recovered session activated").unwrap();
    });

    let mut client = connect(config(
        address,
        Some(pin),
        CREDENTIAL,
        profile,
        SessionLimits::default(),
    ))
    .await;
    client.send_ip(b"proof").await.unwrap();
    assert_eq!(recv_ip(&mut client).await, b"ready");
    timeout(TEST_TIMEOUT, async {
        while client.metrics().reconnects == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient setup EOF did not install a fresh Noise session");
    client.send_ip(b"after setup retry").await.unwrap();
    let recovered = timeout(TEST_TIMEOUT, client.recv_ip()).await;
    let mut stages = Vec::new();
    while let Ok(stage) = stage_rx.try_recv() {
        stages.push(stage);
    }
    assert!(
        recovered.is_ok(),
        "setup recovery timed out; stages={stages:?}, server_finished={}",
        server.is_finished()
    );
    assert_eq!(recovered.unwrap().unwrap(), b"recovered");
    let metrics = client.metrics();
    assert_eq!(metrics.websocket_reconnects, 1);
    assert_eq!(metrics.reconnects, 1);
    assert_eq!(metrics.certificate_pin_failures, 0);
    assert_eq!(metrics.packets_lost, 0);
    client.close().await;
    timeout(TEST_TIMEOUT, server)
        .await
        .expect("recovery gateway did not stop")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn tls_handshake_eof_during_reconnect_retries_and_recovers() {
    assert_setup_eof_recovers(SetupFailure::Tls).await;
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_upgrade_eof_during_reconnect_retries_and_recovers() {
    assert_setup_eof_recovers(SetupFailure::WebSocketUpgrade).await;
}

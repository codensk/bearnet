use bearnet_control::internal_api;
use bearnet_control::{
    AuthorizationDecision, AuthorizationService, ControlDb, ControlSessionId, DenyReason,
    Heartbeat, HttpsProfileConfig, NewUser, OpenSession, ProfileService, ProfileServiceConfig,
    UserId,
};
use bearnet_control_client::ControlClient;
use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::{
    ClientHandshake, DataFrame, HandshakeActivation, HandshakeOutput, IdentityKeyPair, ProfileId,
    PublicKey, QuotaUsage, ServerHello, Session, SessionEvent, SessionId,
};
use bearnet_server::{Forwarder, IpDevice, ServerConfig, SessionTableError, StaticProfile};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const TOKEN: &str = "internal-test-token-with-at-least-32-bytes";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    _directory: TempDir,
    path: PathBuf,
    db: Arc<ControlDb>,
    profiles: ProfileService,
    user_id: UserId,
}

fn fixture(user: NewUser) -> Fixture {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let runtime = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let user_id = db.create_user(user).unwrap().id;
    let mut config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x53; 32])
            .unwrap()
            .public_key(),
        "192.0.2.53:51820",
        runtime,
    );
    config.https = Some(HttpsProfileConfig {
        endpoint: "https://vpn.example".to_owned(),
        websocket_path: "/private-relay".to_owned(),
        certificate_sha256: None,
    });
    let profiles = ProfileService::new(Arc::clone(&db), config).unwrap();
    Fixture {
        _directory: directory,
        path,
        db,
        profiles,
        user_id,
    }
}

fn user(quota_bytes: Option<u64>, max_sessions: u32) -> NewUser {
    NewUser {
        name: "Alice".to_owned(),
        expires_at: None,
        quota_bytes,
        max_sessions,
    }
}

fn open(profile_id: ProfileId) -> OpenSession {
    OpenSession {
        profile_id,
        request_id: Uuid::new_v4(),
        transport: bearnet_control::SessionTransport::Udp,
    }
}

fn allowed(decision: AuthorizationDecision) -> ControlSessionId {
    match decision {
        AuthorizationDecision::Allowed {
            control_session_id, ..
        } => control_session_id,
        denied => panic!("expected authorization, got {denied:?}"),
    }
}

fn used_bytes(db: &ControlDb, user_id: UserId) -> u64 {
    db.list_users()
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.id == user_id)
        .unwrap()
        .used_bytes
}

#[test]
fn duplicate_heartbeats_and_close_retries_charge_once_across_connections_and_restart() {
    let fixture = fixture(user(None, 1));
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let session = allowed(authorization.open(open(profile.id)).unwrap());
    let heartbeat = Heartbeat {
        control_session_id: session,
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: 40,
        ip_bytes_out_delta: 60,
    };
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let path = fixture.path.clone();
            let heartbeat = heartbeat.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let db = Arc::new(ControlDb::open(path).unwrap());
                let authorization = AuthorizationService::new(db);
                barrier.wait();
                authorization.heartbeat(heartbeat).unwrap()
            })
        })
        .collect();
    for worker in workers {
        assert!(matches!(
            worker.join().unwrap(),
            AuthorizationDecision::Allowed { .. }
        ));
    }
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 100);

    let close = Heartbeat {
        control_session_id: session,
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: 10,
        ip_bytes_out_delta: 20,
    };
    authorization.close(close.clone()).unwrap();
    authorization.close(close).unwrap();
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 130);
    drop(authorization);

    let reopened = ControlDb::open(&fixture.path).unwrap();
    assert_eq!(used_bytes(&reopened, fixture.user_id), 130);
}

#[test]
fn quota_exhaustion_charges_the_final_batch_and_closes_every_profile_session() {
    let fixture = fixture(user(Some(150), 2));
    let first = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let second = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let first_session = allowed(authorization.open(open(first.id)).unwrap());
    let second_session = allowed(authorization.open(open(second.id)).unwrap());
    assert!(matches!(
        authorization
            .heartbeat(Heartbeat {
                control_session_id: first_session,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: 100,
                ip_bytes_out_delta: 0,
            })
            .unwrap(),
        AuthorizationDecision::Allowed { quota: Some(quota), .. }
            if quota.limit_bytes == Some(150) && quota.used_bytes == 100
    ));
    assert!(matches!(authorization.heartbeat(Heartbeat {
        control_session_id: second_session,
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: 0,
        ip_bytes_out_delta: 0,
    }).unwrap(), AuthorizationDecision::Allowed { quota: Some(quota), .. }
        if quota.limit_bytes == Some(150) && quota.used_bytes == 100));

    let exhausted = authorization
        .heartbeat(Heartbeat {
            control_session_id: second_session,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 20,
            ip_bytes_out_delta: 40,
        })
        .unwrap();
    assert_eq!(
        exhausted,
        AuthorizationDecision::Denied {
            reason: DenyReason::QuotaExceeded
        }
    );
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 160);
    assert!(matches!(
        authorization.open(open(first.id)).unwrap(),
        AuthorizationDecision::Denied {
            reason: DenyReason::QuotaExceeded
        }
    ));
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let closed: i64 = connection
        .query_row(
            "SELECT count(*) FROM control_sessions \
             WHERE user_id = ?1 AND closed_at IS NOT NULL AND termination = 'quota_exceeded'",
            [fixture.user_id.0.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(closed, 2);
}

#[test]
fn unrepresentable_counter_deltas_roll_back_without_changing_usage() {
    let fixture = fixture(user(None, 1));
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let session = allowed(authorization.open(open(profile.id)).unwrap());

    let result = authorization.heartbeat(Heartbeat {
        control_session_id: session,
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: u64::MAX,
        ip_bytes_out_delta: 1,
    });

    assert!(result.is_err());
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 0);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let receipts: i64 = connection
        .query_row("SELECT count(*) FROM session_accounting", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(receipts, 0);
}

struct RunningControl {
    address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningControl {
    async fn start(db: Arc<ControlDb>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        Self::start_at(address, listener, db).await
    }

    async fn start_at(address: SocketAddr, listener: TcpListener, db: Arc<ControlDb>) -> Self {
        let app = internal_api::router(Arc::new(AuthorizationService::new(db)), TOKEN.to_owned());
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(worker_shutdown.cancelled_owned())
            .await
            .unwrap();
        });
        Self {
            address,
            shutdown,
            task,
        }
    }

    fn client(&self) -> ControlClient {
        ControlClient::new(format!("http://{}", self.address), TOKEN.to_owned()).unwrap()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        timeout(TEST_TIMEOUT, self.task).await.unwrap().unwrap();
    }
}

struct MockDevice {
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
}

impl MockDevice {
    fn new() -> (
        Self,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();
        (
            Self {
                incoming: tokio::sync::Mutex::new(incoming_rx),
                outgoing: outgoing_tx,
            },
            incoming_tx,
            outgoing_rx,
        )
    }
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for MockDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            let packet =
                self.incoming.lock().await.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "test TUN closed")
                })?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            self.outgoing
                .send(packet.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "test TUN closed"))?;
            Ok(packet.len())
        }
    }
}

fn download(profile: &bearnet_control::IssuedProfile) -> Value {
    serde_json::from_str(&profile.download.contents).unwrap()
}

fn identity(profile: &bearnet_control::IssuedProfile) -> IdentityKeyPair {
    let download = download(profile);
    let private = download["identity_private_key"].as_str().unwrap();
    IdentityKeyPair::from_private(hex::decode(private).unwrap()).unwrap()
}

fn static_profile(profile: &bearnet_control::IssuedProfile) -> StaticProfile {
    StaticProfile {
        id: profile.profile.id,
        public_key: profile.profile.public_key,
        tunnel_ips: profile.profile.tunnel_ips.clone(),
    }
}

fn ipv4(source: IpAddr) -> Vec<u8> {
    let mut packet = vec![0_u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
    packet[8] = 64;
    match source {
        IpAddr::V4(source) => packet[12..16].copy_from_slice(&source.octets()),
        IpAddr::V6(_) => panic!("expected IPv4"),
    }
    packet[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 254).octets());
    packet
}

fn encode_ip(session: &mut Session, packet: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    session
        .seal_ip(packet, Instant::now())
        .unwrap()
        .encode(&mut encoded)
        .unwrap();
    encoded
}

fn encode_quota_query(session: &mut Session) -> Vec<u8> {
    let mut encoded = Vec::new();
    session
        .next_quota_query(Instant::now())
        .unwrap()
        .unwrap()
        .encode(&mut encoded)
        .unwrap();
    encoded
}

async fn direct_client(
    server: SocketAddr,
    server_public: PublicKey,
    profile: &bearnet_control::IssuedProfile,
) -> (UdpSocket, Session) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handshake, mut request) =
        ClientHandshake::start(server_public, identity(profile)).unwrap();
    let mut handshake = Some(handshake);
    let mut buffer = vec![0_u8; 65_551];
    let output = loop {
        socket.send_to(&request, server).await.unwrap();
        let (length, _) = timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let hello = ServerHello::decode(&buffer[..length]).unwrap();
        if hello.noise_message.is_empty() {
            request = handshake
                .as_ref()
                .unwrap()
                .retry(&buffer[..length])
                .unwrap();
            continue;
        }
        break handshake.take().unwrap().finish(&buffer[..length]).unwrap();
    };
    (socket, Session::new(output, Instant::now()))
}

type TestWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn websocket_client(
    gateway: SocketAddr,
    server_public: PublicKey,
    profile: &bearnet_control::IssuedProfile,
) -> (TestWebSocket, Session) {
    let credential = download(profile)["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("ws://{gateway}/private-relay"))
        .header("Host", gateway.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Protocol", "bearnet.v1")
        .header("Authorization", format!("Bearer {credential}"))
        .body(())
        .unwrap();
    let (mut socket, _) = timeout(TEST_TIMEOUT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let (handshake, mut request) =
        ClientHandshake::start(server_public, identity(profile)).unwrap();
    let mut handshake = Some(handshake);
    let output = loop {
        socket
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                request.clone().into(),
            ))
            .await
            .unwrap();
        let response = timeout(TEST_TIMEOUT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data();
        let hello = ServerHello::decode(&response).unwrap();
        if hello.noise_message.is_empty() {
            request = handshake.as_ref().unwrap().retry(&response).unwrap();
            continue;
        }
        break handshake.take().unwrap().finish(&response).unwrap();
    };
    (socket, Session::new(output, Instant::now()))
}

struct RunningGateway {
    address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<bearnet_gateway::Result<()>>,
}

async fn start_gateway(
    server: SocketAddr,
    credential: &str,
    profile_id: ProfileId,
) -> (RunningGateway, CancellationToken, JoinHandle<()>) {
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_address = decoy.local_addr().unwrap();
    let decoy_shutdown = CancellationToken::new();
    let worker_shutdown = decoy_shutdown.clone();
    let decoy_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = worker_shutdown.cancelled() => break,
                accepted = decoy.accept() => accepted,
            };
            if let Ok((mut stream, _)) = accepted {
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 1024];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        }
    });
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let config = GatewayConfig {
        listen: address,
        websocket_path: "/private-relay".to_owned(),
        credential_hashes: HashMap::from([(
            Sha256::digest(credential.as_bytes()).into(),
            profile_id,
        )]),
        decoy_upstream: url::Url::parse(&format!("http://{decoy_address}")).unwrap(),
        tunnel_upstream: server,
        max_frame_bytes: MAX_FRAME_BYTES,
    };
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run_gateway(config, shutdown.clone()));
    (
        RunningGateway {
            address,
            shutdown,
            task,
        },
        decoy_shutdown,
        decoy_task,
    )
}

async fn stop_gateway(gateway: RunningGateway) {
    gateway.shutdown.cancel();
    timeout(TEST_TIMEOUT, gateway.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authoritative_denial_terminates_direct_udp_and_https_backed_sessions() {
    let fixture = fixture(user(Some(1_000), 2));
    let udp_profile = fixture.profiles.create(fixture.user_id).unwrap();
    let https_profile = fixture.profiles.create(fixture.user_id).unwrap();
    let control = RunningControl::start(Arc::clone(&fixture.db)).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let mut config = ServerConfig::new(
        server_address,
        "bearnet-test0",
        IdentityKeyPair::from_private(vec![0x61; 32]).unwrap(),
        vec![static_profile(&udp_profile), static_profile(&https_profile)],
    )
    .unwrap();
    let server_public = config.server_public_key();
    config.control = Some(control.client());
    let (device, _tun_sender, mut tun_packets) = MockDevice::new();
    let server_shutdown = CancellationToken::new();
    let server = tokio::spawn(bearnet_server::run_with_socket(
        config,
        socket,
        device,
        server_shutdown.clone(),
    ));
    let credential = download(&https_profile)["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    let (gateway, decoy_shutdown, decoy_task) =
        start_gateway(server_address, &credential, https_profile.profile.id).await;

    let (udp_socket, mut udp_session) =
        direct_client(server_address, server_public, &udp_profile).await;
    udp_socket
        .send_to(&encode_quota_query(&mut udp_session), server_address)
        .await
        .unwrap();
    let expected = SessionEvent::QuotaSample(QuotaUsage {
        limit_bytes: Some(1_000),
        used_bytes: 0,
    });
    let mut buffer = vec![0_u8; 65_551];
    timeout(TEST_TIMEOUT, async {
        loop {
            let (count, _) = udp_socket.recv_from(&mut buffer).await.unwrap();
            let frame = DataFrame::decode(&buffer[..count]).unwrap();
            if let event @ SessionEvent::QuotaSample(_) =
                udp_session.open_data(&frame, Instant::now()).unwrap()
            {
                assert_eq!(event, expected);
                break;
            }
        }
    })
    .await
    .expect("UDP quota response");

    let (mut websocket, mut https_session) =
        websocket_client(gateway.address, server_public, &https_profile).await;
    websocket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            encode_quota_query(&mut https_session).into(),
        ))
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, async {
        while let Some(message) = websocket.next().await {
            let message = message.unwrap();
            let tokio_tungstenite::tungstenite::Message::Binary(bytes) = message else {
                continue;
            };
            let frame = DataFrame::decode(&bytes).unwrap();
            if let event @ SessionEvent::QuotaSample(_) =
                https_session.open_data(&frame, Instant::now()).unwrap()
            {
                assert_eq!(event, expected);
                return;
            }
        }
        panic!("WebSocket closed before the quota response");
    })
    .await
    .expect("WebSocket quota response");

    udp_socket
        .send_to(
            &encode_ip(&mut udp_session, &ipv4(udp_profile.profile.tunnel_ips[0])),
            server_address,
        )
        .await
        .unwrap();
    websocket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            encode_ip(
                &mut https_session,
                &ipv4(https_profile.profile.tunnel_ips[0]),
            )
            .into(),
        ))
        .await
        .unwrap();
    for _ in 0..2 {
        timeout(TEST_TIMEOUT, tun_packets.recv()).await.unwrap();
    }
    fixture.db.disable_user(fixture.user_id).unwrap();

    timeout(TEST_TIMEOUT, async {
        loop {
            let connection = rusqlite::Connection::open(&fixture.path).unwrap();
            let closed: i64 = connection
                .query_row(
                    "SELECT count(*) FROM control_sessions \
                     WHERE closed_at IS NOT NULL AND termination = 'disabled'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if closed == 2 {
                break;
            }
            drop(connection);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both transports were not terminated by the denied heartbeat");

    while tun_packets.try_recv().is_ok() {}
    udp_socket
        .send_to(
            &encode_ip(&mut udp_session, &ipv4(udp_profile.profile.tunnel_ips[0])),
            server_address,
        )
        .await
        .unwrap();
    websocket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            encode_ip(
                &mut https_session,
                &ipv4(https_profile.profile.tunnel_ips[0]),
            )
            .into(),
        ))
        .await
        .unwrap();
    assert!(timeout(Duration::from_millis(300), tun_packets.recv())
        .await
        .is_err());

    server_shutdown.cancel();
    timeout(TEST_TIMEOUT, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    stop_gateway(gateway).await;
    decoy_shutdown.cancel();
    timeout(TEST_TIMEOUT, decoy_task).await.unwrap().unwrap();
    control.stop().await;
}

fn manual_output(profile: &StaticProfile, session_id: u64) -> (Session, HandshakeOutput) {
    let client = Session::new(
        HandshakeOutput {
            session_id: SessionId(session_id),
            send_key: [0x22; 32],
            receive_key: [0x11; 32],
            profile_id: profile.id,
            client_public_key: profile.public_key,
            registry_generation: 1,
            activation: HandshakeActivation::ClientReady,
        },
        Instant::now(),
    );
    let server = HandshakeOutput {
        session_id: SessionId(session_id),
        send_key: [0x11; 32],
        receive_key: [0x22; 32],
        profile_id: profile.id,
        client_public_key: profile.public_key,
        registry_generation: 1,
        activation: HandshakeActivation::ServerPendingTransportProof,
    };
    (client, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporary_control_outage_blocks_traffic_and_reconnects_without_resetting_usage() {
    let fixture = fixture(user(None, 1));
    let issued = fixture.profiles.create(fixture.user_id).unwrap();
    let profile = static_profile(&issued);
    let control = RunningControl::start(Arc::clone(&fixture.db)).await;
    let address = control.address;
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test0",
        IdentityKeyPair::from_private(vec![0x67; 32]).unwrap(),
        vec![profile.clone()],
    )
    .unwrap();
    config.control = Some(control.client());
    let (forwarder, mut tun_packets, _udp_packets) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = manual_output(&profile, 9);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let packet = ipv4(profile.tunnel_ips[0]);
    let first = client.seal_ip(&packet, now).unwrap();
    forwarder.handle_frame(peer, &first, now).await;
    assert!(tun_packets.try_recv().is_ok());
    control.stop().await;

    forwarder.sync_control().await;
    let blocked = client.seal_ip(&packet, now).unwrap();
    forwarder.handle_frame(peer, &blocked, now).await;
    assert!(tun_packets.try_recv().is_err());

    let listener = TcpListener::bind(address).await.unwrap();
    let control = RunningControl::start_at(address, listener, Arc::clone(&fixture.db)).await;
    forwarder.sync_control().await;
    let recovered = client.seal_ip(&packet, now).unwrap();
    forwarder.handle_frame(peer, &recovered, now).await;
    assert!(tun_packets.try_recv().is_ok());
    forwarder.close().await;

    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 40);
    control.stop().await;
}

struct JsonRequest {
    path: String,
    body: Value,
}

async fn read_json_request(stream: &mut TcpStream) -> JsonRequest {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let length = stream.read(&mut buffer).await.unwrap();
        assert_ne!(length, 0, "request ended before its headers");
        bytes.extend_from_slice(&buffer[..length]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let path = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap()
        .to_owned();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() < header_end + content_length {
        let length = stream.read(&mut buffer).await.unwrap();
        assert_ne!(length, 0, "request ended before its body");
        bytes.extend_from_slice(&buffer[..length]);
    }
    let body = serde_json::from_slice(&bytes[header_end..header_end + content_length]).unwrap();
    JsonRequest { path, body }
}

async fn write_json_response(stream: &mut TcpStream, status: u16, body: Option<Value>) {
    let body = body.map_or_else(Vec::new, |body| serde_json::to_vec(&body).unwrap());
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        _ => unreachable!(),
    };
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
}

fn json_open(body: &Value) -> OpenSession {
    OpenSession {
        profile_id: ProfileId(Uuid::parse_str(body["profile_id"].as_str().unwrap()).unwrap()),
        request_id: Uuid::parse_str(body["request_id"].as_str().unwrap()).unwrap(),
        transport: serde_json::from_value(body["transport"].clone()).unwrap(),
    }
}

fn json_heartbeat(request: &JsonRequest) -> Heartbeat {
    Heartbeat {
        control_session_id: ControlSessionId(
            Uuid::parse_str(request.path.split('/').nth(4).unwrap()).unwrap(),
        ),
        request_id: Uuid::parse_str(request.body["request_id"].as_str().unwrap()).unwrap(),
        ip_bytes_in_delta: request.body["ip_bytes_in_delta"].as_u64().unwrap(),
        ip_bytes_out_delta: request.body["ip_bytes_out_delta"].as_u64().unwrap(),
    }
}

struct GatedCloseControl {
    client: ControlClient,
    close_started: Arc<Notify>,
    release_close: Arc<Notify>,
    task: JoinHandle<()>,
}

impl GatedCloseControl {
    async fn start(db: Arc<ControlDb>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let authorization = AuthorizationService::new(db);
        let close_started = Arc::new(Notify::new());
        let release_close = Arc::new(Notify::new());
        let started = Arc::clone(&close_started);
        let release = Arc::clone(&release_close);
        let task = tokio::spawn(async move {
            let (mut open_stream, _) = listener.accept().await.unwrap();
            let open_request = read_json_request(&mut open_stream).await;
            let opened = authorization.open(json_open(&open_request.body)).unwrap();
            write_json_response(
                &mut open_stream,
                200,
                Some(serde_json::to_value(opened).unwrap()),
            )
            .await;
            drop(open_stream);

            let (mut close_stream, _) = listener.accept().await.unwrap();
            let close_request = read_json_request(&mut close_stream).await;
            authorization.close(json_heartbeat(&close_request)).unwrap();
            started.notify_one();
            release.notified().await;
            write_json_response(&mut close_stream, 204, None).await;
        });
        Self {
            client: ControlClient::new(endpoint, TOKEN.to_owned()).unwrap(),
            close_started,
            release_close,
            task,
        }
    }
}

async fn terminal_open_retry_control(
    db: Arc<ControlDb>,
    user_id: UserId,
) -> (ControlClient, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let authorization = AuthorizationService::new(Arc::clone(&db));
    let task = tokio::spawn(async move {
        let (mut first_stream, _) = listener.accept().await.unwrap();
        let first_request = read_json_request(&mut first_stream).await;
        let first_body = first_request.body.clone();
        let opened = authorization.open(json_open(&first_request.body)).unwrap();
        let session = opened.control_session_id().unwrap();
        db.disable_user(user_id).unwrap();
        assert_eq!(
            authorization
                .heartbeat(Heartbeat {
                    control_session_id: session,
                    request_id: Uuid::new_v4(),
                    ip_bytes_in_delta: 0,
                    ip_bytes_out_delta: 0,
                })
                .unwrap(),
            AuthorizationDecision::Denied {
                reason: DenyReason::Disabled
            }
        );
        drop(first_stream);

        let (mut second_stream, _) = listener.accept().await.unwrap();
        let second_request = read_json_request(&mut second_stream).await;
        assert_eq!(second_request.body, first_body);
        let retried = authorization.open(json_open(&second_request.body)).unwrap();
        write_json_response(
            &mut second_stream,
            200,
            Some(serde_json::to_value(retried).unwrap()),
        )
        .await;
    });
    (
        ControlClient::new(endpoint, TOKEN.to_owned()).unwrap(),
        task,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_close_quiesces_both_packet_directions_and_accounts_exact_final_usage() {
    let fixture = fixture(user(None, 1));
    let issued = fixture.profiles.create(fixture.user_id).unwrap();
    let profile = static_profile(&issued);
    let control = GatedCloseControl::start(Arc::clone(&fixture.db)).await;
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test0",
        IdentityKeyPair::from_private(vec![0x71; 32]).unwrap(),
        vec![profile.clone()],
    )
    .unwrap();
    config.control = Some(control.client.clone());
    let (forwarder, mut tun_packets, mut udp_packets) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = manual_output(&profile, 71);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let inbound = ipv4(profile.tunnel_ips[0]);
    for _ in 0..2 {
        let frame = client.seal_ip(&inbound, now).unwrap();
        forwarder.handle_frame(peer, &frame, now).await;
        assert!(tun_packets.try_recv().is_ok());
    }
    let mut outbound = ipv4(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)));
    match profile.tunnel_ips[0] {
        IpAddr::V4(destination) => outbound[16..20].copy_from_slice(&destination.octets()),
        IpAddr::V6(_) => unreachable!(),
    }
    forwarder.handle_tun_packet(&outbound, now).await;
    assert!(udp_packets.try_recv().is_ok());

    let table = forwarder.table().clone();
    let profile_id = profile.id;
    let removal = tokio::spawn(async move { table.remove_profile(profile_id).await });
    timeout(TEST_TIMEOUT, control.close_started.notified())
        .await
        .expect("close did not reach the gated response");

    let during_close = client.seal_ip(&inbound, now).unwrap();
    forwarder.handle_frame(peer, &during_close, now).await;
    assert!(
        tun_packets.try_recv().is_err(),
        "inbound packet forwarded while graceful close was in flight"
    );
    forwarder.handle_tun_packet(&outbound, now).await;
    assert!(
        udp_packets.try_recv().is_err(),
        "outbound packet forwarded while graceful close was in flight"
    );

    control.release_close.notify_one();
    assert!(timeout(TEST_TIMEOUT, removal).await.unwrap().unwrap());
    timeout(TEST_TIMEOUT, control.task).await.unwrap().unwrap();
    forwarder.close().await;
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_open_retry_denies_local_session_without_forwarding_or_accounting() {
    let fixture = fixture(user(None, 1));
    let issued = fixture.profiles.create(fixture.user_id).unwrap();
    let profile = static_profile(&issued);
    let (client_control, control_task) =
        terminal_open_retry_control(Arc::clone(&fixture.db), fixture.user_id).await;
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test0",
        IdentityKeyPair::from_private(vec![0x73; 32]).unwrap(),
        vec![profile.clone()],
    )
    .unwrap();
    config.control = Some(client_control);
    let (forwarder, mut tun_packets, _udp_packets) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = manual_output(&profile, 73);

    let accepted = forwarder.accept_handshake(server, peer, now).await;
    let frame = client.seal_ip(&ipv4(profile.tunnel_ips[0]), now).unwrap();
    forwarder.handle_frame(peer, &frame, now).await;

    assert!(
        tun_packets.try_recv().is_err(),
        "terminal open retry installed a forwarding session"
    );
    assert!(matches!(accepted, Err(SessionTableError::Disabled)));
    timeout(TEST_TIMEOUT, control_task).await.unwrap().unwrap();
    forwarder.close().await;
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 0);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let sessions: i64 = connection
        .query_row("SELECT count(*) FROM control_sessions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(sessions, 1);
}

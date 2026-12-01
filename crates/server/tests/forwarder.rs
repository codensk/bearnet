use bearnet_client_core::{ClientConfig, ClientProfile, TransportMode, UdpClient};
use bearnet_protocol::{
    ClientHandshake, ClientHello, CongestionConfig, DataFrame, HandshakeActivation,
    HandshakeOutput, IdentityKeyPair, ProfileId, PublicKey, ServerHello, Session, SessionEvent,
    SessionId, SessionLimits,
};
use bearnet_server::{
    run_with_device, run_with_socket, run_with_socket_and_sender, ConfigError, DatagramSender,
    Forwarder, IpDevice, PublicConfig, ServerConfig, ServerError, StaticProfile,
};
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, Mutex, Notify},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(2);

struct MockIpDevice {
    incoming: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
}

impl MockIpDevice {
    fn new() -> (
        Self,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();
        (
            Self {
                incoming: Mutex::new(incoming_rx),
                outgoing: outgoing_tx,
            },
            incoming_tx,
            outgoing_rx,
        )
    }
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for MockIpDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            let packet =
                self.incoming.lock().await.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "mock TUN closed")
                })?;
            if packet.len() > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "packet too large",
                ));
            }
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
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mock TUN closed"))?;
            Ok(packet.len())
        }
    }
}

struct BlockingWriterDevice {
    incoming: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    block_write: AtomicBool,
    write_started: Arc<Notify>,
}

impl BlockingWriterDevice {
    fn new() -> (Self, mpsc::UnboundedSender<Vec<u8>>, Arc<Notify>) {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let write_started = Arc::new(Notify::new());
        (
            Self {
                incoming: Mutex::new(incoming_rx),
                block_write: AtomicBool::new(true),
                write_started: Arc::clone(&write_started),
            },
            incoming_tx,
            write_started,
        )
    }
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for BlockingWriterDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            let packet =
                self.incoming.lock().await.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "mock TUN closed")
                })?;
            if packet.len() > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "packet too large",
                ));
            }
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            if self.block_write.swap(false, Ordering::SeqCst) {
                self.write_started.notify_one();
                return std::future::pending().await;
            }
            Ok(packet.len())
        }
    }
}

struct BlockingDatagramSender {
    socket: Arc<UdpSocket>,
    block_write: AtomicBool,
    write_started: Arc<Notify>,
}

#[allow(clippy::manual_async_fn)]
impl DatagramSender for BlockingDatagramSender {
    fn send_to<'a>(
        &'a self,
        packet: &'a [u8],
        peer: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            if self.block_write.swap(false, Ordering::SeqCst) {
                self.write_started.notify_one();
                return std::future::pending().await;
            }
            UdpSocket::send_to(&self.socket, packet, peer).await
        }
    }
}

fn profile(index: u8, tunnel_ips: Vec<IpAddr>) -> (StaticProfile, IdentityKeyPair) {
    let identity = IdentityKeyPair::generate().unwrap();
    (
        StaticProfile {
            id: ProfileId(Uuid::from_u128(index as u128 + 1)),
            public_key: identity.public_key(),
            tunnel_ips,
        },
        identity,
    )
}

fn config(profiles: Vec<StaticProfile>) -> ServerConfig {
    ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test0",
        IdentityKeyPair::generate().unwrap(),
        profiles,
    )
    .unwrap()
}

fn outputs(session_id: u64, profile: &StaticProfile, now: Instant) -> (Session, HandshakeOutput) {
    (
        Session::new(
            HandshakeOutput {
                session_id: SessionId(session_id),
                send_key: [0x22; 32],
                receive_key: [0x11; 32],
                profile_id: profile.id,
                client_public_key: profile.public_key,
                registry_generation: 1,
                activation: HandshakeActivation::ClientReady,
            },
            now,
        ),
        HandshakeOutput {
            session_id: SessionId(session_id),
            send_key: [0x11; 32],
            receive_key: [0x22; 32],
            profile_id: profile.id,
            client_public_key: profile.public_key,
            registry_generation: 1,
            activation: HandshakeActivation::ServerPendingTransportProof,
        },
    )
}

async fn manual_handshake(
    server_addr: SocketAddr,
    server_public: PublicKey,
    identity: IdentityKeyPair,
    shard: usize,
) -> (UdpSocket, Session) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handshake, mut request) = loop {
        let (handshake, request) = ClientHandshake::start(server_public, identity.clone()).unwrap();
        let session_id = ClientHello::decode(&request).unwrap().session_id;
        if session_id.0 as usize % 2 == shard {
            break (handshake, request);
        }
    };
    socket.send_to(&request, server_addr).await.unwrap();
    let mut buffer = vec![0; 65_551];
    let output = loop {
        let (len, source) = timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .expect("manual handshake timed out")
            .unwrap();
        assert_eq!(source, server_addr);
        let hello = ServerHello::decode(&buffer[..len]).unwrap();
        if hello.noise_message.is_empty() {
            request = handshake.retry(&buffer[..len]).unwrap();
            socket.send_to(&request, server_addr).await.unwrap();
            continue;
        }
        break handshake.finish(&buffer[..len]).unwrap();
    };
    (socket, Session::new(output, Instant::now()))
}

fn encode_ip(session: &mut Session, packet: &[u8]) -> Vec<u8> {
    let frame = session.seal_ip(packet, Instant::now()).unwrap();
    let mut encoded = Vec::new();
    frame.encode(&mut encoded).unwrap();
    encoded
}

fn ipv4(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 24];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&24u16.to_be_bytes());
    packet[8] = 64;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet
}

fn ipv6(source: Ipv6Addr, destination: Ipv6Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&4u16.to_be_bytes());
    packet[6] = 59;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet
}

async fn activate(
    forwarder: &Forwarder,
    client: &mut Session,
    server: HandshakeOutput,
    source_ip: IpAddr,
    peer: SocketAddr,
    now: Instant,
) {
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let packet = match source_ip {
        IpAddr::V4(source) => ipv4(source, Ipv4Addr::new(10, 0, 0, 254)),
        IpAddr::V6(source) => ipv6(source, "fd00:8::fffe".parse().unwrap()),
    };
    let frame = client.seal_ip(&packet, now).unwrap();
    forwarder.handle_frame(peer, &frame, now).await;
}

#[tokio::test(flavor = "current_thread")]
async fn valid_ipv4_and_ipv6_packets_are_decrypted_and_forwarded() {
    let client_v4 = Ipv4Addr::new(10, 0, 0, 2);
    let client_v6: Ipv6Addr = "fd00:8::2".parse().unwrap();
    let (v4_profile, _) = profile(0, vec![client_v4.into()]);
    let (v6_profile, _) = profile(1, vec![client_v6.into()]);
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![v4_profile.clone(), v6_profile.clone()])).unwrap();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let now = Instant::now();
    let (mut v4_client, v4_server) = outputs(0, &v4_profile, now);
    let (mut v6_client, v6_server) = outputs(1, &v6_profile, now);

    activate(
        &forwarder,
        &mut v4_client,
        v4_server,
        client_v4.into(),
        peer,
        now,
    )
    .await;
    activate(
        &forwarder,
        &mut v6_client,
        v6_server,
        client_v6.into(),
        peer,
        now,
    )
    .await;

    assert_eq!(
        tun_rx.recv().await.unwrap(),
        ipv4(client_v4, Ipv4Addr::new(10, 0, 0, 254))
    );
    assert_eq!(
        tun_rx.recv().await.unwrap(),
        ipv6(client_v6, "fd00:8::fffe".parse().unwrap())
    );
    assert_eq!(forwarder.table().active_count().await, 2);
    assert_eq!(forwarder.metrics().tun_packets_out, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn key_only_profile_cannot_inject_arbitrary_source_addresses() {
    let (registered, _) = profile(0, Vec::new());
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![registered.clone()])).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &registered, now);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let packet = ipv4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(10, 0, 0, 254));
    let frame = client.seal_ip(&packet, now).unwrap();

    forwarder.handle_frame(peer, &frame, now).await;

    assert!(tun_rx.try_recv().is_err());
    assert_eq!(forwarder.metrics().invalid_frames, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn key_only_profile_cannot_spoof_another_profiles_address() {
    let (key_only, _) = profile(0, Vec::new());
    let (victim, _) = profile(1, vec![Ipv4Addr::new(10, 0, 0, 3).into()]);
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![key_only.clone(), victim])).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &key_only, now);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let packet = ipv4(Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 254));
    let frame = client.seal_ip(&packet, now).unwrap();

    forwarder.handle_frame(peer, &frame, now).await;

    assert!(tun_rx.try_recv().is_err());
    assert_eq!(forwarder.metrics().invalid_frames, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_authenticated_inner_packet_is_dropped_and_counted() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, _) = profile(0, vec![client_ip.into()]);
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![registered.clone()])).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &registered, now);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let malformed = client.seal_ip(&[0x45, 0, 0], now).unwrap();

    forwarder.handle_frame(peer, &malformed, now).await;

    assert!(tun_rx.try_recv().is_err());
    assert_eq!(forwarder.metrics().malformed_inner_packets, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_tun_packet_is_dropped_and_counted() {
    let (forwarder, _tun_rx, _udp_rx) = Forwarder::new(config(Vec::new())).unwrap();

    forwarder
        .handle_tun_packet(&[0x45, 0, 0], Instant::now())
        .await;

    assert_eq!(forwarder.metrics().malformed_inner_packets, 1);
    assert_eq!(forwarder.metrics().udp_packets_out, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn slow_tun_reader_cannot_grow_the_queue_without_bound() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, _) = profile(0, vec![client_ip.into()]);
    let mut config = config(vec![registered.clone()]);
    config.queue_capacity = NonZeroUsize::new(1).unwrap();
    let (forwarder, mut tun_rx, _udp_rx) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &registered, now);
    forwarder.accept_handshake(server, peer, now).await.unwrap();

    for _ in 0..2 {
        let packet = ipv4(client_ip, Ipv4Addr::new(10, 0, 0, 254));
        let frame = client.seal_ip(&packet, now).unwrap();
        forwarder.handle_frame(peer, &frame, now).await;
    }

    assert!(tun_rx.try_recv().is_ok());
    assert!(tun_rx.try_recv().is_err());
    assert_eq!(forwarder.metrics().queue_drops, 1);
    assert_eq!(forwarder.metrics().tun_packets_out, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn authenticated_keepalive_is_not_written_to_tun() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, _) = profile(0, vec![client_ip.into()]);
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![registered.clone()])).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &registered, now);
    forwarder.accept_handshake(server, peer, now).await.unwrap();
    let frame = match client
        .next_keepalive(now + Duration::from_secs(25))
        .unwrap()
    {
        Some(SessionEvent::Keepalive(frame)) => frame,
        event => panic!("expected keepalive, got {event:?}"),
    };

    forwarder
        .handle_frame(peer, &frame, now + Duration::from_secs(25))
        .await;

    assert!(tun_rx.try_recv().is_err());
    assert_eq!(forwarder.table().active_count().await, 1);
    assert_eq!(forwarder.metrics().keepalives_in, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn revoked_profile_is_removed_without_stopping_another_session() {
    let first_ip = Ipv4Addr::new(10, 0, 0, 2);
    let second_ip = Ipv4Addr::new(10, 0, 0, 3);
    let (first, _) = profile(0, vec![first_ip.into()]);
    let (second, _) = profile(1, vec![second_ip.into()]);
    let (forwarder, mut tun_rx, _udp_rx) =
        Forwarder::new(config(vec![first.clone(), second.clone()])).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut first_client, first_server) = outputs(0, &first, now);
    let (mut second_client, second_server) = outputs(1, &second, now);
    activate(
        &forwarder,
        &mut first_client,
        first_server,
        first_ip.into(),
        peer,
        now,
    )
    .await;
    activate(
        &forwarder,
        &mut second_client,
        second_server,
        second_ip.into(),
        peer,
        now,
    )
    .await;
    assert!(tun_rx.try_recv().is_ok());
    assert!(tun_rx.try_recv().is_ok());

    forwarder
        .apply_public_config(PublicConfig::new(vec![second.clone()]).unwrap())
        .await
        .unwrap();

    assert_eq!(forwarder.table().active_count().await, 1);
    assert_eq!(forwarder.table().active_session_id(first.id).await, None);
    assert!(forwarder
        .table()
        .active_session_id(second.id)
        .await
        .is_some());
    let revoked = first_client
        .seal_ip(&ipv4(first_ip, Ipv4Addr::new(10, 0, 0, 254)), now)
        .unwrap();
    forwarder.handle_frame(peer, &revoked, now).await;
    assert!(tun_rx.try_recv().is_err());
    let retained = second_client
        .seal_ip(&ipv4(second_ip, Ipv4Addr::new(10, 0, 0, 254)), now)
        .unwrap();
    forwarder.handle_frame(peer, &retained, now).await;
    assert!(tun_rx.try_recv().is_ok());
    assert_eq!(forwarder.metrics().revoked_sessions, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn tun_egress_reserves_session_pacing_credit() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, _) = profile(0, vec![client_ip.into()]);
    let mut config = config(vec![registered.clone()]);
    config.session_limits.congestion = CongestionConfig {
        initial_rate_bytes_per_second: 100,
        minimum_rate_bytes_per_second: 100,
        maximum_rate_bytes_per_second: 100,
        burst_bytes: 64,
    };
    let (forwarder, mut tun_rx, mut udp_rx) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut client, server) = outputs(0, &registered, now);
    activate(&forwarder, &mut client, server, client_ip.into(), peer, now).await;
    assert!(tun_rx.try_recv().is_ok());
    let packet = ipv4(Ipv4Addr::new(10, 0, 0, 1), client_ip);

    forwarder.handle_tun_packet(&packet, now).await;
    let first = udp_rx.recv().await.unwrap();
    assert_eq!(first.not_before, Some(now.into()));
    forwarder.handle_tun_packet(&packet, now).await;
    let second = udp_rx.recv().await.unwrap();

    assert!(second.not_before.unwrap() > now.into());
}

#[tokio::test(flavor = "current_thread")]
async fn udp_client_and_mock_tun_forward_in_both_directions() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, client_identity) = profile(0, vec![client_ip.into()]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = socket.local_addr().unwrap();
    let mut server_config = config(vec![registered]);
    server_config.listen_addr = server_addr;
    let server_public = server_config.server_public_key();
    let (device, tun_tx, mut tun_rx) = MockIpDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with_socket(
        server_config,
        socket,
        device,
        shutdown.clone(),
    ));
    let client = UdpClient::connect(ClientConfig {
        profile: ClientProfile {
            identity: client_identity,
            server_public_key: server_public,
        },
        server_addr,
        mode: TransportMode::UdpOnly,
        https: None,
        limits: SessionLimits::default(),
    });
    let mut client = timeout(TEST_TIMEOUT, client)
        .await
        .expect("handshake timed out")
        .unwrap();

    let request = ipv4(client_ip, Ipv4Addr::new(10, 0, 0, 1));
    client.send_ip(&request).await.unwrap();
    assert_eq!(
        timeout(TEST_TIMEOUT, tun_rx.recv()).await.unwrap().unwrap(),
        request
    );
    let response = ipv4(Ipv4Addr::new(10, 0, 0, 1), client_ip);
    tun_tx.send(response.clone()).unwrap();
    assert_eq!(
        timeout(TEST_TIMEOUT, client.recv_ip())
            .await
            .unwrap()
            .unwrap(),
        response
    );

    client.close().await;
    shutdown.cancel();
    assert!(timeout(TEST_TIMEOUT, server)
        .await
        .unwrap()
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_tun_writer_does_not_delay_graceful_cancellation() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (registered, client_identity) = profile(0, vec![client_ip.into()]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = socket.local_addr().unwrap();
    let mut server_config = config(vec![registered]);
    server_config.listen_addr = server_addr;
    server_config.shard_count = NonZeroUsize::new(2).unwrap();
    let server_public = server_config.server_public_key();
    let (device, _tun_tx, write_started) = BlockingWriterDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with_socket(
        server_config,
        socket,
        device,
        shutdown.clone(),
    ));
    let (client_socket, mut client) =
        manual_handshake(server_addr, server_public, client_identity, 0).await;
    let request = ipv4(client_ip, Ipv4Addr::new(10, 0, 0, 1));
    client_socket
        .send_to(&encode_ip(&mut client, &request), server_addr)
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, write_started.notified())
        .await
        .expect("TUN writer did not block");

    shutdown.cancel();

    assert!(timeout(Duration::from_millis(250), server)
        .await
        .expect("blocked TUN writer delayed cancellation")
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_writer_allows_handshake_and_unrelated_shard_progress() {
    let first_ip = Ipv4Addr::new(10, 0, 0, 2);
    let second_ip = Ipv4Addr::new(10, 0, 0, 3);
    let (first, first_identity) = profile(0, vec![first_ip.into()]);
    let (second, second_identity) = profile(1, vec![second_ip.into()]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = socket.local_addr().unwrap();
    let mut server_config = config(vec![first, second]);
    server_config.listen_addr = server_addr;
    server_config.shard_count = NonZeroUsize::new(2).unwrap();
    let server_public = server_config.server_public_key();
    let (device, tun_tx, write_started) = BlockingWriterDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with_socket(
        server_config,
        socket,
        device,
        shutdown.clone(),
    ));
    let (first_socket, mut first_client) =
        manual_handshake(server_addr, server_public, first_identity, 0).await;
    let first_request = ipv4(first_ip, Ipv4Addr::new(10, 0, 0, 1));
    first_socket
        .send_to(&encode_ip(&mut first_client, &first_request), server_addr)
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, write_started.notified())
        .await
        .expect("TUN writer did not block");

    let (second_socket, mut second_client) =
        manual_handshake(server_addr, server_public, second_identity, 1).await;
    let second_request = ipv4(second_ip, Ipv4Addr::new(10, 0, 0, 1));
    second_socket
        .send_to(&encode_ip(&mut second_client, &second_request), server_addr)
        .await
        .unwrap();
    let response = ipv4(Ipv4Addr::new(10, 0, 0, 1), second_ip);
    let mut buffer = vec![0; 65_551];
    let mut forwarded = false;
    for _ in 0..20 {
        tun_tx.send(response.clone()).unwrap();
        if let Ok(Ok((len, source))) = timeout(
            Duration::from_millis(100),
            second_socket.recv_from(&mut buffer),
        )
        .await
        {
            assert_eq!(source, server_addr);
            let frame = DataFrame::decode(&buffer[..len]).unwrap();
            if let Ok(SessionEvent::IpPacket(packet)) =
                second_client.open_data(&frame, Instant::now())
            {
                assert_eq!(packet, response);
                forwarded = true;
                break;
            }
        }
    }
    assert!(
        forwarded,
        "unrelated shard stalled behind the blocked TUN writer"
    );

    shutdown.cancel();
    assert!(timeout(Duration::from_millis(250), server)
        .await
        .expect("blocked TUN writer delayed cancellation")
        .unwrap()
        .is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_handshake_response_does_not_stall_receive_dispatch_or_cancellation() {
    let first_ip = Ipv4Addr::new(10, 0, 0, 2);
    let second_ip = Ipv4Addr::new(10, 0, 0, 3);
    let (first, first_identity) = profile(0, vec![first_ip.into()]);
    let (second, second_identity) = profile(1, vec![second_ip.into()]);
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = socket.local_addr().unwrap();
    let mut server_config = config(vec![first, second]);
    server_config.listen_addr = server_addr;
    server_config.shard_count = NonZeroUsize::new(2).unwrap();
    let server_public = server_config.server_public_key();
    let write_started = Arc::new(Notify::new());
    let response_sender = Arc::new(BlockingDatagramSender {
        socket: Arc::clone(&socket),
        block_write: AtomicBool::new(false),
        write_started: Arc::clone(&write_started),
    });
    let (device, _tun_tx, mut tun_rx) = MockIpDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with_socket_and_sender(
        server_config,
        Arc::clone(&socket),
        device,
        Arc::clone(&response_sender),
        shutdown.clone(),
    ));
    let (first_socket, mut first_client) =
        manual_handshake(server_addr, server_public, first_identity, 0).await;
    let first_request = ipv4(first_ip, Ipv4Addr::new(10, 0, 0, 1));
    first_socket
        .send_to(&encode_ip(&mut first_client, &first_request), server_addr)
        .await
        .unwrap();
    assert_eq!(
        timeout(TEST_TIMEOUT, tun_rx.recv()).await.unwrap().unwrap(),
        first_request
    );

    response_sender.block_write.store(true, Ordering::SeqCst);
    let second_handshake = tokio::spawn(manual_handshake(
        server_addr,
        server_public,
        second_identity,
        1,
    ));
    timeout(TEST_TIMEOUT, write_started.notified())
        .await
        .expect("handshake response writer did not block");
    let next_request = ipv4(first_ip, Ipv4Addr::new(10, 0, 0, 1));
    first_socket
        .send_to(&encode_ip(&mut first_client, &next_request), server_addr)
        .await
        .unwrap();

    assert_eq!(
        timeout(Duration::from_millis(250), tun_rx.recv())
            .await
            .expect("UDP ingress stalled behind a handshake response")
            .unwrap(),
        next_request
    );
    shutdown.cancel();
    assert!(timeout(Duration::from_millis(250), server)
        .await
        .expect("blocked handshake response delayed cancellation")
        .unwrap()
        .is_ok());
    second_handshake.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_programmatic_config_is_rejected_before_udp_allocation() {
    let (device, _tun_tx, _tun_rx) = MockIpDevice::new();
    let mut config = config(Vec::new());
    config.listen_addr = "192.0.2.1:0".parse().unwrap();
    config.queue_capacity = NonZeroUsize::new(4_097).unwrap();

    let error = run_with_device(config, device, CancellationToken::new())
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ServerError::Config(ConfigError::InvalidRuntimeOption("queue_capacity"))
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_stops_a_server_waiting_on_tun_and_udp() {
    let (device, _tun_tx, _tun_rx) = MockIpDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(run_with_device(
        config(Vec::new()),
        device,
        shutdown.clone(),
    ));
    tokio::task::yield_now().await;

    shutdown.cancel();

    assert!(timeout(Duration::from_millis(250), server)
        .await
        .expect("server ignored cancellation")
        .unwrap()
        .is_ok());
}

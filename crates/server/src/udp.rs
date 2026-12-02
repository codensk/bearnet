use crate::{
    config::{ConfigError, RegistryView, ServerConfig},
    forwarder::{Forwarder, OutboundDatagram},
    tun::{IpDevice, TunDevice},
};
use bearnet_control_client::SessionTransport;
use bearnet_protocol::{
    ClientHello, CookieIssuer, DataFrame, HandshakeOutput, HandshakeStep, IdentityKeyPair,
    ServerHandshake, ServerHello, COOKIE_ROTATION_INTERVAL,
};
use std::{
    cmp::Ordering, collections::BinaryHeap, fmt, future::Future, io, net::SocketAddr, sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant as TokioInstant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

const MAX_DATAGRAM_LEN: usize = 65_551;
const MAX_IP_PACKET_LEN: usize = 65_535;
const COOKIE_LIFETIME: Duration = Duration::from_secs(30);
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(50);
const METRICS_INTERVAL: Duration = Duration::from_secs(1);
const CONTROL_INTERVAL: Duration = Duration::from_secs(5);

pub trait DatagramSender: Send + Sync + 'static {
    fn send_to<'a>(
        &'a self,
        packet: &'a [u8],
        peer: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

#[allow(clippy::manual_async_fn)]
impl DatagramSender for UdpSocket {
    fn send_to<'a>(
        &'a self,
        packet: &'a [u8],
        peer: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move { UdpSocket::send_to(self, packet, peer).await }
    }
}

struct ScheduledOutbound {
    outbound: OutboundDatagram,
    sequence: u64,
}

impl PartialEq for ScheduledOutbound {
    fn eq(&self, other: &Self) -> bool {
        self.sequence == other.sequence
    }
}

impl Eq for ScheduledOutbound {}

impl Ord for ScheduledOutbound {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .outbound
            .not_before
            .cmp(&self.outbound.not_before)
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

impl PartialOrd for ScheduledOutbound {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct UdpContext {
    socket: Arc<UdpSocket>,
    forwarder: Forwarder,
    identity: Arc<IdentityKeyPair>,
    shards: Arc<Vec<mpsc::Sender<ShardCommand>>>,
    relay_only: bool,
}

enum ShardCommand {
    Udp {
        source: SocketAddr,
        frame: DataFrame,
        received_at: std::time::Instant,
    },
    Tun {
        packet: Vec<u8>,
        received_at: std::time::Instant,
    },
    Handshake {
        output: HandshakeOutput,
        peer: SocketAddr,
        response: Vec<u8>,
        request_len: usize,
    },
}

#[derive(Debug)]
pub enum ServerError {
    Io(io::Error),
    Config(ConfigError),
    Cookie,
    Worker,
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "server I/O failed: {error}"),
            Self::Config(error) => write!(formatter, "server configuration is invalid: {error}"),
            Self::Cookie => formatter.write_str("cookie secret management failed"),
            Self::Worker => formatter.write_str("server worker stopped unexpectedly"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::Cookie | Self::Worker => None,
        }
    }
}

impl From<io::Error> for ServerError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ConfigError> for ServerError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

pub type Result<T> = std::result::Result<T, ServerError>;

pub async fn run(config: ServerConfig, shutdown: CancellationToken) -> Result<()> {
    config.validate()?;
    let device = TunDevice::open(&config.tun_name)?;
    run_with_device(config, device, shutdown).await
}

pub async fn run_with_device<D: IpDevice>(
    config: ServerConfig,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    config.validate()?;
    let socket = bind_udp(config.listen_addr).await?;
    run_with_socket(config, socket, device, shutdown).await
}

pub async fn run_with_socket<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    run_with_socket_transport(config, socket, device, shutdown, SessionTransport::Udp).await
}

pub async fn run_relay_with_socket<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    config.validate()?;
    if !socket.local_addr()?.ip().is_loopback() {
        return Err(ServerError::Config(ConfigError::InvalidRuntimeOption(
            "relay_listen_addr",
        )));
    }
    run_with_socket_transport(config, socket, device, shutdown, SessionTransport::Https).await
}

async fn run_with_socket_transport<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    device: D,
    shutdown: CancellationToken,
    transport: SessionTransport,
) -> Result<()> {
    config.validate()?;
    let socket = Arc::new(socket);
    run_with_socket_and_sender_transport(
        config,
        Arc::clone(&socket),
        device,
        socket,
        shutdown,
        transport,
    )
    .await
}

pub async fn run_with_socket_and_sender<D: IpDevice, S: DatagramSender>(
    config: ServerConfig,
    socket: Arc<UdpSocket>,
    device: D,
    sender: Arc<S>,
    shutdown: CancellationToken,
) -> Result<()> {
    run_with_socket_and_sender_transport(
        config,
        socket,
        device,
        sender,
        shutdown,
        SessionTransport::Udp,
    )
    .await
}

async fn run_with_socket_and_sender_transport<D: IpDevice, S: DatagramSender>(
    config: ServerConfig,
    socket: Arc<UdpSocket>,
    device: D,
    sender: Arc<S>,
    shutdown: CancellationToken,
    transport: SessionTransport,
) -> Result<()> {
    config.validate()?;
    let queue_capacity = config.queue_capacity.get();
    let shard_count = config.shard_count.get();
    let (forwarder, tun_packets, udp_packets) = Forwarder::new_with_transport(config, transport)?;
    let device = Arc::new(device);
    let worker_shutdown = shutdown.child_token();
    let (shard_senders, shard_receivers): (Vec<_>, Vec<_>) = (0..shard_count)
        .map(|_| mpsc::channel(queue_capacity))
        .unzip();
    let shard_senders = Arc::new(shard_senders);
    let mut workers = JoinSet::new();

    for (shard, commands) in shard_receivers.into_iter().enumerate() {
        workers.spawn(run_shard_worker(
            shard,
            commands,
            forwarder.clone(),
            worker_shutdown.clone(),
        ));
    }
    workers.spawn(run_udp_worker(
        Arc::clone(&socket),
        forwarder.clone(),
        Arc::clone(&shard_senders),
        matches!(transport, SessionTransport::Https),
        worker_shutdown.clone(),
    ));
    workers.spawn(run_tun_reader(
        Arc::clone(&device),
        forwarder.clone(),
        Arc::clone(&shard_senders),
        worker_shutdown.clone(),
    ));
    workers.spawn(run_tun_writer(
        Arc::clone(&device),
        tun_packets,
        worker_shutdown.clone(),
    ));
    workers.spawn(run_scheduler(
        Arc::clone(&sender),
        udp_packets,
        queue_capacity,
        worker_shutdown.clone(),
    ));
    workers.spawn(run_metrics_worker(
        forwarder.clone(),
        worker_shutdown.clone(),
    ));
    workers.spawn(run_control_worker(
        forwarder.clone(),
        worker_shutdown.clone(),
    ));

    let mut result = Ok(());
    tokio::select! {
        _ = shutdown.cancelled() => {}
        completed = workers.join_next() => {
            if let Some(completed) = completed {
                record_worker_result(&mut result, completed);
            }
        }
    }
    worker_shutdown.cancel();
    while let Some(completed) = workers.join_next().await {
        record_worker_result(&mut result, completed);
    }
    forwarder.close().await;
    result
}

fn record_worker_result(
    result: &mut Result<()>,
    completed: std::result::Result<Result<()>, tokio::task::JoinError>,
) {
    match completed {
        Ok(Ok(())) => {}
        Ok(Err(_)) if result.is_err() => {}
        Ok(Err(error)) => *result = Err(error),
        Err(_) if result.is_err() => {}
        Err(_) => *result = Err(ServerError::Worker),
    }
}

async fn run_shard_worker(
    shard: usize,
    mut commands: mpsc::Receiver<ShardCommand>,
    forwarder: Forwarder,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut maintenance = tokio::time::interval(MAINTENANCE_INTERVAL);
    maintenance.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            command = commands.recv() => {
                let Some(command) = command else {
                    break Ok(());
                };
                tokio::select! {
                    _ = shutdown.cancelled() => break Ok(()),
                    _ = handle_shard_command(shard, command, &forwarder) => {}
                }
            }
            _ = maintenance.tick() => {
                tokio::select! {
                    _ = shutdown.cancelled() => break Ok(()),
                    _ = forwarder.maintenance_shard(shard, now()) => {}
                }
            }
        }
    }
}

async fn handle_shard_command(shard: usize, command: ShardCommand, forwarder: &Forwarder) {
    match command {
        ShardCommand::Udp {
            source,
            frame,
            received_at,
        } => forwarder.handle_frame(source, &frame, received_at).await,
        ShardCommand::Tun {
            packet,
            received_at,
        } => forwarder.handle_tun_packet(&packet, received_at).await,
        ShardCommand::Handshake {
            output,
            peer,
            response,
            request_len,
        } => {
            if forwarder
                .accept_handshake(output, peer, now())
                .await
                .is_ok()
                && response.len() <= request_len
            {
                forwarder.queue_response(shard, peer, response);
            }
        }
    }
}

async fn run_udp_worker(
    socket: Arc<UdpSocket>,
    forwarder: Forwarder,
    shards: Arc<Vec<mpsc::Sender<ShardCommand>>>,
    relay_only: bool,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut handshake = ServerHandshake::new(forwarder.cookie_policy());
    let mut cookies = CookieIssuer::new(COOKIE_LIFETIME).map_err(|_| ServerError::Cookie)?;
    let mut rotation = tokio::time::interval(COOKIE_ROTATION_INTERVAL);
    rotation.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let identity = forwarder.identity();
    let context = UdpContext {
        socket,
        forwarder,
        identity,
        shards,
        relay_only,
    };
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    loop {
        let (len, source) = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = rotation.tick() => {
                cookies.rotate_if_due(now()).map_err(|_| ServerError::Cookie)?;
                continue;
            }
            received = context.socket.recv_from(&mut buffer) => received?,
        };
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = handle_datagram(
                &context,
                &mut handshake,
                &mut cookies,
                source,
                &buffer[..len],
            ) => {}
        }
    }
}

async fn handle_datagram(
    context: &UdpContext,
    handshake: &mut ServerHandshake,
    cookies: &mut CookieIssuer,
    source: SocketAddr,
    message: &[u8],
) {
    if context.relay_only && !source.ip().is_loopback() {
        return;
    }
    if ClientHello::decode(message).is_ok() {
        handle_handshake(context, handshake, cookies, source, message);
    } else if let Ok(frame) = DataFrame::decode(message) {
        let shard = context.forwarder.frame_shard(frame.session_id).await;
        let command = ShardCommand::Udp {
            source,
            frame,
            received_at: now(),
        };
        if context.shards[shard].try_send(command).is_err() {
            context.forwarder.record_queue_drop(shard);
        }
    }
}

fn handle_handshake(
    context: &UdpContext,
    handshake: &mut ServerHandshake,
    cookies: &mut CookieIssuer,
    source: SocketAddr,
    message: &[u8],
) {
    let Ok(hello) = ClientHello::decode(message) else {
        return;
    };
    let verified = match hello.cookie.as_ref() {
        Some(cookie) => {
            let Ok(cookie) = cookies.verify(
                source,
                hello.session_id,
                &hello.client_nonce,
                cookie,
                std::time::SystemTime::now(),
            ) else {
                context.forwarder.record_handshake_error();
                return;
            };
            Some(cookie)
        }
        None => None,
    };
    let public = context.forwarder.public_config();
    let registry = RegistryView {
        identity: &context.identity,
        public: &public,
    };
    let step = match handshake.accept_from(source, message, &registry, verified) {
        Ok(step) => step,
        Err(_) => {
            context.forwarder.record_handshake_error();
            return;
        }
    };
    match step {
        HandshakeStep::CookieRequired {
            session_id,
            client_nonce,
        } => {
            let Ok(cookie) = cookies.issue(
                source,
                session_id,
                &client_nonce,
                std::time::SystemTime::now(),
            ) else {
                return;
            };
            let challenge = ServerHello {
                session_id,
                client_nonce,
                cookie: Some(*cookie.as_bytes()),
                noise_message: Vec::new(),
            };
            let mut response = Vec::new();
            if challenge.encode(&mut response).is_ok() && response.len() <= message.len() {
                let shard = context.forwarder.table().shard_index(session_id);
                context.forwarder.queue_response(shard, source, response);
            }
        }
        HandshakeStep::CachedResponse { response } => {
            if response.len() <= message.len() {
                let shard = context.forwarder.table().shard_index(hello.session_id);
                context.forwarder.queue_response(shard, source, response);
            }
        }
        HandshakeStep::Complete { response, output } => {
            if response.len() > message.len() {
                return;
            }
            let shard = context
                .forwarder
                .handshake_shard(output.profile_id, output.session_id);
            let command = ShardCommand::Handshake {
                output,
                peer: source,
                response,
                request_len: message.len(),
            };
            if context.shards[shard].try_send(command).is_err() {
                context.forwarder.record_queue_drop(shard);
            }
        }
    }
}

async fn run_tun_reader<D: IpDevice>(
    device: Arc<D>,
    forwarder: Forwarder,
    shards: Arc<Vec<mpsc::Sender<ShardCommand>>>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut buffer = vec![0; MAX_IP_PACKET_LEN];
    loop {
        let len = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            received = device.read_packet(&mut buffer) => match received? {
                0 => continue,
                len => len,
            },
        };
        let packet = buffer[..len].to_vec();
        let shard = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            shard = forwarder.tun_shard(&packet) => shard,
        };
        let command = ShardCommand::Tun {
            packet,
            received_at: now(),
        };
        if shards[shard].try_send(command).is_err() {
            forwarder.record_queue_drop(shard);
        }
    }
}

async fn run_tun_writer<D: IpDevice>(
    device: Arc<D>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        let packet = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            packet = packets.recv() => match packet {
                Some(packet) => packet,
                None => break Ok(()),
            },
        };
        let written = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            written = device.write_packet(&packet) => written?,
        };
        if written != packet.len() {
            return Err(ServerError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial TUN packet write",
            )));
        }
    }
}

async fn run_scheduler<S: DatagramSender>(
    socket: Arc<S>,
    mut packets: mpsc::Receiver<OutboundDatagram>,
    queue_capacity: usize,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut scheduled = BinaryHeap::new();
    let mut sequence = 0u64;
    loop {
        let next_deadline = scheduled.peek().map(|scheduled: &ScheduledOutbound| {
            scheduled
                .outbound
                .not_before
                .unwrap_or_else(TokioInstant::now)
        });
        let wait = async move {
            match next_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            () = wait, if next_deadline.is_some() => {
                let scheduled = scheduled.pop().expect("scheduled UDP datagram exists");
                let send = socket.send_to(&scheduled.outbound.bytes, scheduled.outbound.peer);
                tokio::select! {
                    _ = shutdown.cancelled() => break Ok(()),
                    _ = send => {}
                }
            }
            packet = packets.recv(), if scheduled.len() < queue_capacity => {
                let Some(outbound) = packet else {
                    break Ok(());
                };
                scheduled.push(ScheduledOutbound {
                    outbound,
                    sequence,
                });
                sequence = sequence.wrapping_add(1);
            }
        }
    }
}

async fn run_metrics_worker(forwarder: Forwarder, shutdown: CancellationToken) -> Result<()> {
    let mut interval = tokio::time::interval(METRICS_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = interval.tick() => forwarder.aggregate_metrics(),
        }
    }
}

async fn run_control_worker(forwarder: Forwarder, shutdown: CancellationToken) -> Result<()> {
    let mut interval = tokio::time::interval(CONTROL_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = interval.tick() => {
                forwarder.sync_control().await;
                forwarder.report_event_metrics().await;
            }
        }
    }
}

async fn bind_udp(address: SocketAddr) -> Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    if let Ok(socket) = bind_reuse_port(address) {
        return Ok(socket);
    }
    Ok(UdpSocket::bind(address).await?)
}

#[cfg(target_os = "linux")]
fn bind_reuse_port(address: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_port(true)?;
    socket.bind(&SockAddr::from(address))?;
    UdpSocket::from_std(socket.into())
}

fn now() -> std::time::Instant {
    TokioInstant::now().into_std()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{PublicConfig, StaticProfile},
        Forwarder,
    };
    use bearnet_protocol::{ClientHandshake, CookiePolicy, ProfileId, ProfileRegistry, PublicKey};
    use uuid::Uuid;

    #[tokio::test(flavor = "current_thread")]
    async fn queued_same_id_reissue_drops_old_handshake_and_response() {
        let old_client = IdentityKeyPair::generate().unwrap();
        let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
        let tunnel_ips = vec!["10.0.0.2".parse().unwrap()];
        let old_profile = StaticProfile {
            id: profile_id,
            public_key: old_client.public_key(),
            tunnel_ips: tunnel_ips.clone(),
        };
        let config = crate::ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "bearnet-test0",
            IdentityKeyPair::generate().unwrap(),
            vec![old_profile],
        )
        .unwrap();
        let public = config.public_config();
        let identity = config.identity.clone();
        let registry = RegistryView {
            identity: &identity,
            public: &public,
        };
        let (client_handshake, request) =
            ClientHandshake::start(registry.server_identity().public_key(), old_client).unwrap();
        let mut server_handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let (response, output) = match server_handshake
            .accept_from(
                "127.0.0.1:10000".parse().unwrap(),
                &request,
                &registry,
                None,
            )
            .unwrap()
        {
            HandshakeStep::Complete { response, output } => (response, output),
            HandshakeStep::CookieRequired { .. } => panic!("unexpected cookie challenge"),
            HandshakeStep::CachedResponse { .. } => panic!("unexpected cached response"),
        };
        client_handshake.finish(&response).unwrap();

        let (forwarder, _tun_rx, mut udp_rx) = Forwarder::new(config).unwrap();
        let (command_tx, mut command_rx) = mpsc::channel(1);
        command_tx
            .try_send(ShardCommand::Handshake {
                output,
                peer: "127.0.0.1:10000".parse().unwrap(),
                response,
                request_len: request.len(),
            })
            .unwrap();
        let replacement = StaticProfile {
            id: profile_id,
            public_key: PublicKey::from_bytes([0x77; 32]),
            tunnel_ips,
        };
        forwarder
            .apply_public_config(PublicConfig::new(vec![replacement]).unwrap())
            .await
            .unwrap();
        let queued = command_rx.recv().await.unwrap();

        handle_shard_command(0, queued, &forwarder).await;

        assert_eq!(forwarder.table().active_count().await, 0);
        assert_eq!(forwarder.table().pending_count().await, 0);
        assert!(udp_rx.try_recv().is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn relay_receive_path_rejects_non_loopback_datagram_peer() {
        let client = IdentityKeyPair::generate().unwrap();
        let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
        let profile = StaticProfile {
            id: profile_id,
            public_key: client.public_key(),
            tunnel_ips: vec!["10.0.0.2".parse().unwrap()],
        };
        let mut config = crate::ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "bearnet-rly0",
            IdentityKeyPair::generate().unwrap(),
            vec![profile],
        )
        .unwrap();
        config.cookie_policy = CookiePolicy::AllowCookieless;
        let public = config.public_config();
        let identity = config.identity.clone();
        let registry = RegistryView {
            identity: &identity,
            public: &public,
        };
        let (_client_handshake, request) =
            ClientHandshake::start(registry.server_identity().public_key(), client).unwrap();
        let (forwarder, _tun_rx, _udp_rx) =
            Forwarder::new_with_transport(config, SessionTransport::Https).unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (command_tx, mut command_rx) = mpsc::channel(1);
        let context = UdpContext {
            socket,
            forwarder,
            identity,
            shards: Arc::new(vec![command_tx]),
            relay_only: true,
        };
        let mut handshake = ServerHandshake::new(CookiePolicy::AllowCookieless);
        let mut cookies = CookieIssuer::new(COOKIE_LIFETIME).unwrap();

        handle_datagram(
            &context,
            &mut handshake,
            &mut cookies,
            "192.0.2.10:10000".parse().unwrap(),
            &request,
        )
        .await;

        assert!(
            command_rx.try_recv().is_err(),
            "non-loopback direct datagram reached the relay handshake queue"
        );
    }
}

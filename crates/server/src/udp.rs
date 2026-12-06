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
    cmp::Ordering,
    collections::BinaryHeap,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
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

    fn send_to_with_source<'a>(
        &'a self,
        packet: &'a [u8],
        peer: SocketAddr,
        source: Option<IpAddr>,
        state: &'a quinn_udp::UdpSocketState,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        let _ = (source, state);
        self.send_to(packet, peer)
    }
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

    fn send_to_with_source<'a>(
        &'a self,
        packet: &'a [u8],
        peer: SocketAddr,
        source: Option<IpAddr>,
        state: &'a quinn_udp::UdpSocketState,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            let Some(source) = source else {
                return UdpSocket::send_to(self, packet, peer).await;
            };
            let transmit = quinn_udp::Transmit {
                destination: peer,
                ecn: None,
                contents: packet,
                segment_size: None,
                src_ip: Some(source),
            };
            state
                .try_send(quinn_udp::UdpSockRef::from(self), &transmit)
                .map(|_| packet.len())
        }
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
    udp_state: Arc<quinn_udp::UdpSocketState>,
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
        transport: SessionTransport,
        response_source: Option<IpAddr>,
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
    let socket = bind_udp(config.listen_addr).await?;
    let relay = match config.relay_listen_addr {
        Some(address) => Some(bind_udp(address).await?),
        None => None,
    };
    run_with_sockets(config, socket, relay, device, shutdown).await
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

pub async fn run_with_sockets<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    relay: Option<UdpSocket>,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    match relay {
        Some(relay) => run_dual(config, socket, relay, device, shutdown).await,
        None => run_with_socket(config, socket, device, shutdown).await,
    }
}

async fn run_dual<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    relay: UdpSocket,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    config.validate()?;
    if !relay.local_addr()?.ip().is_loopback() {
        return Err(ServerError::Config(ConfigError::InvalidRuntimeOption(
            "relay_listen_addr",
        )));
    }
    let runtime = config
        .runtime_path
        .clone()
        .map(|path| (path, config.runtime_revision));
    let queue_capacity = config.queue_capacity.get();
    let shard_count = config.shard_count.get();
    let (forwarder, tun_packets, udp_packets, relay_packets) = Forwarder::new_dual(config)?;
    let socket = Arc::new(socket);
    let relay = Arc::new(relay);
    let udp_state = new_udp_state(&socket)?;
    let relay_state = new_udp_state(&relay)?;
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
        Arc::clone(&udp_state),
        forwarder.clone(),
        Arc::clone(&shard_senders),
        false,
        worker_shutdown.clone(),
    ));
    workers.spawn(run_udp_worker(
        Arc::clone(&relay),
        Arc::clone(&relay_state),
        forwarder.clone(),
        Arc::clone(&shard_senders),
        true,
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
        socket,
        udp_packets,
        queue_capacity,
        SessionTransport::Udp,
        udp_state,
        worker_shutdown.clone(),
    ));
    workers.spawn(run_scheduler(
        relay,
        relay_packets,
        queue_capacity,
        SessionTransport::Https,
        relay_state,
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
    if let Some((path, revision)) = runtime {
        let runtime_forwarder = forwarder.clone();
        let runtime_shutdown = worker_shutdown.clone();
        workers.spawn(async move {
            crate::ServerRuntimeReloader::new(path, runtime_forwarder, revision)
                .run(runtime_shutdown)
                .await;
            Ok(())
        });
    }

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
    let udp_state = new_udp_state(&socket)?;
    let runtime = config
        .runtime_path
        .clone()
        .map(|path| (path, config.runtime_revision));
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
        Arc::clone(&udp_state),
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
        transport,
        udp_state,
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
    if let Some((path, revision)) = runtime {
        let runtime_forwarder = forwarder.clone();
        let runtime_shutdown = worker_shutdown.clone();
        workers.spawn(async move {
            crate::ServerRuntimeReloader::new(path, runtime_forwarder, revision)
                .run(runtime_shutdown)
                .await;
            Ok(())
        });
    }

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
            transport,
            response_source,
        } => {
            let accepted = forwarder
                .accept_handshake_with_transport(output, peer, now(), transport, response_source)
                .await;
            match accepted {
                Ok(_) if response.len() <= request_len => {
                    crate::report_handshake_transition(
                        crate::HandshakeTransition::HandshakeAccepted,
                        transport,
                    );
                    forwarder.queue_response_with_transport(
                        shard,
                        peer,
                        response,
                        transport,
                        false,
                        response_source,
                    );
                }
                Ok(_) => crate::report_handshake_rejection("response-size"),
                Err(error) => crate::report_handshake_rejection(session_rejection_class(&error)),
            }
        }
    }
}

async fn run_udp_worker(
    socket: Arc<UdpSocket>,
    udp_state: Arc<quinn_udp::UdpSocketState>,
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
        udp_state,
        forwarder,
        identity,
        shards,
        relay_only,
    };
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    loop {
        let (len, source, response_source) = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = rotation.tick() => {
                cookies.rotate_if_due(now()).map_err(|_| ServerError::Cookie)?;
                continue;
            }
            received = receive_udp(&context.socket, &context.udp_state, &mut buffer) => received?,
        };
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            _ = handle_datagram(
                &context,
                &mut handshake,
                &mut cookies,
                source,
                &buffer[..len],
                response_source,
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
    response_source: Option<IpAddr>,
) {
    if context.relay_only && !source.ip().is_loopback() {
        return;
    }
    if ClientHello::decode(message).is_ok() {
        handle_handshake(
            context,
            handshake,
            cookies,
            source,
            message,
            response_source,
        );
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

fn handshake_rejection_class(error: bearnet_protocol::Error) -> &'static str {
    use bearnet_protocol::Error;
    match error {
        Error::UnknownProfile => "unknown-profile",
        Error::InvalidCookie | Error::CookieExpired => "cookie-invalid",
        Error::Replay => "replay",
        Error::RateLimited => "rate-limited",
        Error::Truncated
        | Error::Oversized
        | Error::UnknownVersion
        | Error::InvalidField
        | Error::Handshake
        | Error::RandomnessUnavailable => "crypto-or-protocol",
    }
}

fn session_rejection_class(error: &crate::SessionTableError) -> &'static str {
    use crate::SessionTableError;
    match error {
        SessionTableError::ControlUnavailable => "control-open",
        SessionTableError::Disabled
        | SessionTableError::Expired
        | SessionTableError::QuotaExceeded
        | SessionTableError::SessionLimit => "authorization-denied",
        SessionTableError::Revoked => "runtime-revoked",
        SessionTableError::ProfilePending
        | SessionTableError::SessionCollision
        | SessionTableError::Session(_) => "session-rejected",
    }
}

fn handle_handshake(
    context: &UdpContext,
    handshake: &mut ServerHandshake,
    cookies: &mut CookieIssuer,
    source: SocketAddr,
    message: &[u8],
    response_source: Option<IpAddr>,
) {
    let Ok(hello) = ClientHello::decode(message) else {
        return;
    };
    crate::report_handshake_transition(
        crate::HandshakeTransition::ClientHelloReceived,
        if context.relay_only {
            SessionTransport::Https
        } else {
            SessionTransport::Udp
        },
    );
    if hello.cookie.is_some() {
        crate::report_handshake_transition(
            crate::HandshakeTransition::CookieProofReceived,
            if context.relay_only {
                SessionTransport::Https
            } else {
                SessionTransport::Udp
            },
        );
    }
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
                crate::report_handshake_rejection("cookie-invalid");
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
        Err(error) => {
            context.forwarder.record_handshake_error();
            crate::report_handshake_rejection(handshake_rejection_class(error));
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
                crate::report_handshake_rejection("crypto-or-protocol");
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
                context.forwarder.queue_response_with_transport(
                    shard,
                    source,
                    response,
                    if context.relay_only {
                        SessionTransport::Https
                    } else {
                        SessionTransport::Udp
                    },
                    true,
                    response_source,
                );
            } else {
                crate::report_handshake_rejection("response-size");
            }
        }
        HandshakeStep::CachedResponse { response } => {
            if response.len() <= message.len() {
                let shard = context.forwarder.table().shard_index(hello.session_id);
                context.forwarder.queue_response_with_transport(
                    shard,
                    source,
                    response,
                    if context.relay_only {
                        SessionTransport::Https
                    } else {
                        SessionTransport::Udp
                    },
                    false,
                    response_source,
                );
            } else {
                crate::report_handshake_rejection("response-size");
            }
        }
        HandshakeStep::Complete { response, output } => {
            if response.len() > message.len() {
                crate::report_handshake_rejection("response-size");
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
                transport: if context.relay_only {
                    SessionTransport::Https
                } else {
                    SessionTransport::Udp
                },
                response_source,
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
    transport: SessionTransport,
    udp_state: Arc<quinn_udp::UdpSocketState>,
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
                let send = socket.send_to_with_source(
                    &scheduled.outbound.bytes,
                    scheduled.outbound.peer,
                    scheduled.outbound.response_source,
                    udp_state.as_ref(),
                );
                tokio::select! {
                    _ = shutdown.cancelled() => break Ok(()),
                    result = send => {
                        if scheduled.outbound.handshake
                            && result.as_ref().is_ok_and(|sent| {
                                *sent == scheduled.outbound.bytes.len()
                            })
                        {
                            crate::report_handshake_transition(
                                crate::HandshakeTransition::HandshakeResponseSent,
                                transport,
                            );
                            if scheduled.outbound.cookie_challenge {
                                crate::report_handshake_transition(
                                    crate::HandshakeTransition::CookieChallengeSent,
                                    transport,
                                );
                            }
                        }
                    }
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

fn new_udp_state(socket: &UdpSocket) -> Result<Arc<quinn_udp::UdpSocketState>> {
    Ok(Arc::new(quinn_udp::UdpSocketState::new(
        quinn_udp::UdpSockRef::from(socket),
    )?))
}

async fn receive_udp(
    socket: &UdpSocket,
    state: &quinn_udp::UdpSocketState,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    loop {
        socket.readable().await?;
        let attempt = socket.try_io(tokio::io::Interest::READABLE, || {
            let mut buffers = [std::io::IoSliceMut::new(buffer)];
            let mut metadata = [quinn_udp::RecvMeta::default()];
            state.recv(
                quinn_udp::UdpSockRef::from(socket),
                &mut buffers,
                &mut metadata,
            )?;
            Ok((metadata[0].len, metadata[0].addr, metadata[0].dst_ip))
        });
        match attempt {
            Ok(packet) => return Ok(packet),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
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
                transport: SessionTransport::Udp,
                response_source: None,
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
            udp_state: new_udp_state(&socket).unwrap(),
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
            None,
        )
        .await;

        assert!(
            command_rx.try_recv().is_err(),
            "non-loopback direct datagram reached the relay handshake queue"
        );
    }

    #[test]
    fn rejection_classifiers_return_only_fixed_non_sensitive_labels() {
        for (error, expected) in [
            (bearnet_protocol::Error::UnknownProfile, "unknown-profile"),
            (bearnet_protocol::Error::InvalidCookie, "cookie-invalid"),
            (bearnet_protocol::Error::CookieExpired, "cookie-invalid"),
            (bearnet_protocol::Error::Replay, "replay"),
            (bearnet_protocol::Error::RateLimited, "rate-limited"),
            (bearnet_protocol::Error::Handshake, "crypto-or-protocol"),
        ] {
            assert_eq!(handshake_rejection_class(error), expected);
        }
        for (error, expected) in [
            (crate::SessionTableError::ControlUnavailable, "control-open"),
            (crate::SessionTableError::Disabled, "authorization-denied"),
            (crate::SessionTableError::Expired, "authorization-denied"),
            (
                crate::SessionTableError::QuotaExceeded,
                "authorization-denied",
            ),
            (
                crate::SessionTableError::SessionLimit,
                "authorization-denied",
            ),
            (crate::SessionTableError::Revoked, "runtime-revoked"),
            (crate::SessionTableError::ProfilePending, "session-rejected"),
        ] {
            assert_eq!(session_rejection_class(&error), expected);
        }
    }

    #[test]
    fn positive_lifecycle_markers_use_fixed_names_and_transport() {
        for (event, expected) in [
            (
                crate::HandshakeTransition::ClientHelloReceived,
                "client-hello-received",
            ),
            (
                crate::HandshakeTransition::HandshakeAccepted,
                "handshake-accepted",
            ),
            (
                crate::HandshakeTransition::ControlSessionOpened,
                "control-session-opened",
            ),
            (
                crate::HandshakeTransition::HandshakeResponseQueued,
                "handshake-response-queued",
            ),
            (
                crate::HandshakeTransition::HandshakeResponseSent,
                "handshake-response-sent",
            ),
            (
                crate::HandshakeTransition::CookieChallengeSent,
                "cookie-challenge-sent",
            ),
            (
                crate::HandshakeTransition::CookieProofReceived,
                "cookie-proof-received",
            ),
        ] {
            assert_eq!(event.as_str(), expected);
        }
        assert_eq!(SessionTransport::Udp.as_str(), "udp");
        assert_eq!(SessionTransport::Https.as_str(), "https");
    }
}

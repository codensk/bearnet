use crate::{
    config::{ConfigError, RegistryView, ServerConfig},
    forwarder::{Forwarder, OutboundDatagram},
    tun::{IpDevice, TunDevice},
};
use bearnet_protocol::{
    ClientHello, CookieIssuer, DataFrame, HandshakeOutput, HandshakeStep, IdentityKeyPair,
    ServerHandshake, ServerHello,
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
    Worker,
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "server I/O failed: {error}"),
            Self::Config(error) => write!(formatter, "server configuration is invalid: {error}"),
            Self::Worker => formatter.write_str("server worker stopped unexpectedly"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::Worker => None,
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
    let device = TunDevice::open(&config.tun_name)?;
    run_with_device(config, device, shutdown).await
}

pub async fn run_with_device<D: IpDevice>(
    config: ServerConfig,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    let socket = bind_udp(config.listen_addr).await?;
    run_with_socket(config, socket, device, shutdown).await
}

pub async fn run_with_socket<D: IpDevice>(
    config: ServerConfig,
    socket: UdpSocket,
    device: D,
    shutdown: CancellationToken,
) -> Result<()> {
    let socket = Arc::new(socket);
    run_with_socket_and_sender(config, Arc::clone(&socket), device, socket, shutdown).await
}

pub async fn run_with_socket_and_sender<D: IpDevice, S: DatagramSender>(
    config: ServerConfig,
    socket: Arc<UdpSocket>,
    device: D,
    sender: Arc<S>,
    shutdown: CancellationToken,
) -> Result<()> {
    let queue_capacity = config.queue_capacity.get();
    let shard_count = config.shard_count.get();
    let (forwarder, tun_packets, udp_packets) = Forwarder::new(config)?;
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
    shutdown: CancellationToken,
) -> Result<()> {
    let mut handshake = ServerHandshake::new(forwarder.cookie_policy());
    let mut cookies = CookieIssuer::new(COOKIE_LIFETIME);
    let identity = forwarder.identity();
    let context = UdpContext {
        socket,
        forwarder,
        identity,
        shards,
    };
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    loop {
        let (len, source) = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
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
        Err(_) => return,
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

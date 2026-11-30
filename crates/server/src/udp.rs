use crate::{
    config::{RegistryView, ServerConfig},
    forwarder::{Forwarder, OutboundDatagram},
    tun::{IpDevice, TunDevice},
};
use bearnet_protocol::{
    ClientHello, CookieIssuer, DataFrame, HandshakeStep, ServerHandshake, ServerHello,
};
use std::{cmp::Ordering, collections::BinaryHeap, fmt, io, net::SocketAddr, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{Instant as TokioInstant, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

const MAX_DATAGRAM_LEN: usize = 65_551;
const MAX_IP_PACKET_LEN: usize = 65_535;
const COOKIE_LIFETIME: Duration = Duration::from_secs(30);
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(50);
const METRICS_INTERVAL: Duration = Duration::from_secs(1);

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

#[derive(Debug)]
pub enum ServerError {
    Io(io::Error),
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "server I/O failed: {error}"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for ServerError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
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
    let queue_capacity = config.queue_capacity.get();
    let (forwarder, mut tun_packets, mut udp_packets) = Forwarder::new(config);
    let mut handshake = ServerHandshake::new(forwarder.cookie_policy());
    let mut cookies = CookieIssuer::new(COOKIE_LIFETIME);
    let identity = forwarder.identity();
    let mut maintenance = tokio::time::interval(MAINTENANCE_INTERVAL);
    maintenance.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut metrics = tokio::time::interval(METRICS_INTERVAL);
    metrics.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut udp_buffer = vec![0; MAX_DATAGRAM_LEN];
    let mut tun_buffer = vec![0; MAX_IP_PACKET_LEN];
    let mut scheduled = BinaryHeap::new();
    let mut sequence = 0u64;

    let result = loop {
        let next_udp_deadline = scheduled.peek().map(|scheduled: &ScheduledOutbound| {
            scheduled
                .outbound
                .not_before
                .unwrap_or_else(TokioInstant::now)
        });
        let udp_wait = async move {
            match next_udp_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            received = socket.recv_from(&mut udp_buffer) => {
                let (len, source) = match received {
                    Ok(received) => received,
                    Err(error) => break Err(ServerError::Io(error)),
                };
                let message = &udp_buffer[..len];
                if ClientHello::decode(message).is_ok() {
                    handle_handshake(
                        &socket,
                        &forwarder,
                        &identity,
                        &mut handshake,
                        &mut cookies,
                        source,
                        message,
                    ).await;
                } else if let Ok(frame) = DataFrame::decode(message) {
                    forwarder.handle_frame(source, &frame, now()).await;
                }
            }
            received = device.read_packet(&mut tun_buffer) => {
                let len = match received {
                    Ok(0) => continue,
                    Ok(len) => len,
                    Err(error) => break Err(ServerError::Io(error)),
                };
                forwarder.handle_tun_packet(&tun_buffer[..len], now()).await;
            }
            () = udp_wait, if next_udp_deadline.is_some() => {
                let scheduled = scheduled.pop().expect("scheduled UDP datagram exists");
                let _ = socket.send_to(&scheduled.outbound.bytes, scheduled.outbound.peer).await;
            }
            outbound = udp_packets.recv(), if scheduled.len() < queue_capacity => {
                let Some(outbound) = outbound else {
                    break Ok(());
                };
                scheduled.push(ScheduledOutbound {
                    outbound,
                    sequence,
                });
                sequence = sequence.wrapping_add(1);
            }
            packet = tun_packets.recv() => {
                let Some(packet) = packet else {
                    break Ok(());
                };
                match device.write_packet(&packet).await {
                    Ok(written) if written == packet.len() => {}
                    Ok(_) => break Err(ServerError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial TUN packet write",
                    ))),
                    Err(error) => break Err(ServerError::Io(error)),
                }
            }
            _ = maintenance.tick() => forwarder.maintenance(now()).await,
            _ = metrics.tick() => forwarder.aggregate_metrics(),
        }
    };
    forwarder.close().await;
    result
}

async fn handle_handshake(
    socket: &UdpSocket,
    forwarder: &Forwarder,
    identity: &bearnet_protocol::IdentityKeyPair,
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
    let public = forwarder.public_config();
    let registry = RegistryView {
        identity,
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
                let _ = socket.send_to(&response, source).await;
            }
        }
        HandshakeStep::Complete { response, output } => {
            if forwarder
                .accept_handshake(output, source, now())
                .await
                .is_err()
                || response.len() > message.len()
            {
                return;
            }
            let _ = socket.send_to(&response, source).await;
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

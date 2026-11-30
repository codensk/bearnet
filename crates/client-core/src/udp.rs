use crate::{metrics::SharedMetrics, ClientConfig, ClientMetrics, ClientProfile};
use bearnet_protocol::{
    ClientHandshake, DataFrame, Error as ProtocolError, HandshakeOutput, PathSample, ServerHello,
    Session, SessionError, SessionEvent,
};
use std::{
    fmt, io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{timeout, Instant as TokioInstant, MissedTickBehavior},
};

const QUEUE_CAPACITY: usize = 64;
const MAX_DATAGRAM_LEN: usize = 65_551;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TICK: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol(ProtocolError),
    Session(SessionError),
    HandshakeTimeout,
    Backpressure,
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "UDP I/O failed: {error}"),
            Self::Protocol(error) => write!(formatter, "protocol handshake failed: {error}"),
            Self::Session(error) => write!(formatter, "session operation failed: {error}"),
            Self::HandshakeTimeout => formatter.write_str("UDP handshake timed out"),
            Self::Backpressure => formatter.write_str("UDP egress queue is full"),
            Self::Closed => formatter.write_str("UDP client is closed"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Session(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ProtocolError> for ClientError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<SessionError> for ClientError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

pub struct UdpClient {
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: mpsc::Receiver<Vec<u8>>,
    metrics: Arc<SharedMetrics>,
    shutdown: Option<oneshot::Sender<()>>,
    owner: Option<JoinHandle<()>>,
}

impl UdpClient {
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        let bind_address = if config.server_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_address).await?;
        let metrics = Arc::new(SharedMetrics::new(config.mode));
        let output =
            perform_handshake(&socket, config.server_addr, &config.profile, &metrics).await?;
        let session = Session::with_limits(output, config.limits, now())?;
        let (outgoing, outgoing_rx) = mpsc::channel(QUEUE_CAPACITY);
        let (incoming_tx, incoming) = mpsc::channel(QUEUE_CAPACITY);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let owner = tokio::spawn(run_owner(
            socket,
            config,
            session,
            Arc::clone(&metrics),
            outgoing_rx,
            incoming_tx,
            shutdown_rx,
        ));

        Ok(Self {
            outgoing,
            incoming,
            metrics,
            shutdown: Some(shutdown),
            owner: Some(owner),
        })
    }

    pub async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() {
            return Err(ClientError::Session(SessionError::EmptyIpPacket));
        }
        self.outgoing
            .try_send(packet.to_vec())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ClientError::Backpressure,
                mpsc::error::TrySendError::Closed(_) => ClientError::Closed,
            })
    }

    pub async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        self.incoming.recv().await.ok_or(ClientError::Closed)
    }

    pub fn metrics(&self) -> ClientMetrics {
        self.metrics.snapshot()
    }

    pub async fn close(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(owner) = self.owner.take() {
            let _ = owner.await;
        }
    }
}

struct PendingOutbound {
    encoded: Vec<u8>,
    deadline: TokioInstant,
}

struct HandshakeExchange {
    handshake: ClientHandshake,
    request: Vec<u8>,
    target: SocketAddr,
    started: TokioInstant,
    retried: bool,
    needs_send: bool,
}

impl HandshakeExchange {
    fn new(profile: &ClientProfile, target: SocketAddr) -> Result<Self> {
        let (handshake, request) =
            ClientHandshake::start(profile.server_public_key, profile.identity.clone())?;
        Ok(Self {
            handshake,
            request,
            target,
            started: TokioInstant::now(),
            retried: false,
            needs_send: true,
        })
    }

    fn deadline(&self) -> TokioInstant {
        self.started + HANDSHAKE_TIMEOUT
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum HandshakePurpose {
    Rekey,
    Reconnect,
}

struct BackgroundHandshake {
    exchange: HandshakeExchange,
    purpose: HandshakePurpose,
}

async fn perform_handshake(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    profile: &ClientProfile,
    metrics: &SharedMetrics,
) -> Result<HandshakeOutput> {
    let mut exchange = HandshakeExchange::new(profile, server_addr)?;
    let started = exchange.started;
    let exchange_future = async {
        let mut buffer = [0; MAX_DATAGRAM_LEN];
        'attempts: loop {
            let sent = socket.send_to(&exchange.request, exchange.target).await?;
            metrics.add_bytes_out(sent);
            loop {
                let (len, source) = socket.recv_from(&mut buffer).await?;
                metrics.add_bytes_in(len);
                if source != exchange.target {
                    continue;
                }
                let Ok(hello) = ServerHello::decode(&buffer[..len]) else {
                    continue;
                };
                if hello.noise_message.is_empty() {
                    if exchange.retried {
                        return Err(ClientError::Protocol(ProtocolError::InvalidCookie));
                    }
                    exchange.request = exchange.handshake.retry(&buffer[..len])?;
                    exchange.retried = true;
                    continue 'attempts;
                }
                return Ok(exchange.handshake.finish(&buffer[..len])?);
            }
        }
    };
    let output = timeout(HANDSHAKE_TIMEOUT, exchange_future)
        .await
        .map_err(|_| ClientError::HandshakeTimeout)??;
    metrics.record_handshake_rtt(started.elapsed());
    Ok(output)
}

async fn run_owner(
    socket: UdpSocket,
    config: ClientConfig,
    mut session: Session,
    metrics: Arc<SharedMetrics>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut active_path = config.server_addr;
    let mut pending: Option<PendingOutbound> = None;
    let mut background: Option<BackgroundHandshake> = None;
    let mut last_sent_at: Option<Instant> = None;
    let mut timer = tokio::time::interval(KEEPALIVE_TICK);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];

    loop {
        if session.is_closed() && pending.take().is_some() {
            metrics.add_packets_lost(1);
        }
        if background.is_none() && session.is_closed() {
            let exchange = match HandshakeExchange::new(&config.profile, active_path) {
                Ok(exchange) => exchange,
                Err(_) => break,
            };
            background = Some(BackgroundHandshake {
                exchange,
                purpose: HandshakePurpose::Reconnect,
            });
        } else if background.is_none() && pending.is_none() && session.rekey_due(now()) {
            let exchange = match HandshakeExchange::new(&config.profile, active_path) {
                Ok(exchange) => exchange,
                Err(_) => break,
            };
            background = Some(BackgroundHandshake {
                exchange,
                purpose: HandshakePurpose::Rekey,
            });
        }

        if background
            .as_ref()
            .is_some_and(|background| background.exchange.needs_send)
        {
            let sent = {
                let exchange = &background.as_ref().expect("handshake exists").exchange;
                tokio::select! {
                    _ = &mut shutdown => break,
                    result = socket.send_to(&exchange.request, exchange.target) => result,
                }
            };
            match sent {
                Ok(sent) => {
                    metrics.add_bytes_out(sent);
                    background
                        .as_mut()
                        .expect("handshake exists")
                        .exchange
                        .needs_send = false;
                }
                Err(_) => break,
            }
            continue;
        }

        let deadline = pending.as_ref().map(|packet| packet.deadline);
        let send_wait = async move {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let handshake_deadline = background
            .as_ref()
            .map(|background| background.exchange.deadline());
        let handshake_wait = async move {
            match handshake_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = &mut shutdown => break,
            () = handshake_wait, if handshake_deadline.is_some() => break,
            received = socket.recv_from(&mut buffer) => {
                let Ok((len, source)) = received else {
                    break;
                };
                metrics.add_bytes_in(len);
                if let Ok(frame) = DataFrame::decode(&buffer[..len]) {
                    let received_at = now();
                    if let Ok(event) = session.open_data(&frame, received_at) {
                        if source != active_path {
                            active_path = source;
                            metrics.add_reconnect();
                        }
                        if let Some(sent_at) = last_sent_at.take() {
                            if let Some(rtt) = received_at.checked_duration_since(sent_at) {
                                metrics.record_rtt(rtt);
                                session.congestion_mut().on_ack_sample(PathSample {
                                    rtt,
                                    loss: 0.0,
                                    now: received_at,
                                });
                            }
                        }

                        if let SessionEvent::IpPacket(packet) = event {
                            if incoming.try_send(packet).is_err() {
                                metrics.add_packets_lost(1);
                            }
                        }
                        continue;
                    }
                }

                if background.as_ref().is_none_or(|background| {
                    background.exchange.target != source
                }) {
                    continue;
                }
                let Ok(hello) = ServerHello::decode(&buffer[..len]) else {
                    continue;
                };
                if hello.noise_message.is_empty() {
                    let exchange = &mut background
                        .as_mut()
                        .expect("handshake exists")
                        .exchange;
                    if exchange.retried {
                        break;
                    }
                    match exchange.handshake.retry(&buffer[..len]) {
                        Ok(request) => {
                            exchange.request = request;
                            exchange.retried = true;
                            exchange.needs_send = true;
                        }
                        Err(_) => break,
                    }
                    continue;
                }

                let current = background.take().expect("handshake exists");
                let handshake_rtt = current.exchange.started.elapsed();
                let output = match current.exchange.handshake.finish(&buffer[..len]) {
                    Ok(output) => output,
                    Err(_) => break,
                };
                metrics.record_handshake_rtt(handshake_rtt);
                if pending.take().is_some() {
                    metrics.add_packets_lost(1);
                }
                last_sent_at = None;
                if current.purpose == HandshakePurpose::Rekey && !session.is_closed() {
                    if session.rotate(output, now()).is_err() {
                        break;
                    }
                } else {
                    match Session::with_limits(output, config.limits, now()) {
                        Ok(fresh) => {
                            session = fresh;
                            metrics.add_reconnect();
                        }
                        Err(_) => break,
                    }
                }
            }
            packet = outgoing.recv(), if deadline.is_none() && !session.is_closed() => {
                let Some(packet) = packet else {
                    break;
                };
                let sent_at = now();
                match session.seal_ip(&packet, sent_at) {
                    Ok(frame) => {
                        let mut encoded = Vec::new();
                        if frame.encode(&mut encoded).is_err() {
                            metrics.add_packets_lost(1);
                            continue;
                        }
                        let send_deadline = session
                            .congestion()
                            .next_send_time(encoded.len() as u64, sent_at);
                        pending = Some(PendingOutbound {
                            encoded,
                            deadline: TokioInstant::from_std(send_deadline),
                        });
                    }
                    Err(_) => metrics.add_packets_lost(1),
                }
            }
            () = send_wait, if deadline.is_some() && !session.is_closed() => {
                let Some(packet) = pending.take() else {
                    continue;
                };
                match socket.send_to(&packet.encoded, active_path).await {
                    Ok(sent) => {
                        let sent_at = now();
                        metrics.add_bytes_out(sent);
                        session.congestion_mut().on_sent(sent as u64, sent_at);
                        last_sent_at = Some(sent_at);
                    }
                    Err(_) => metrics.add_packets_lost(1),
                }
            }
            _ = timer.tick() => {
                match session.next_keepalive(now()) {
                    Ok(Some(SessionEvent::Keepalive(frame))) => {
                        let mut encoded = Vec::new();
                        if frame.encode(&mut encoded).is_err() {
                            break;
                        }
                        match socket.send_to(&encoded, active_path).await {
                            Ok(sent) => {
                                let sent_at = now();
                                metrics.add_bytes_out(sent);
                                last_sent_at = Some(sent_at);
                            }
                            Err(_) => metrics.add_packets_lost(1),
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }

    session.close();
}

fn now() -> Instant {
    TokioInstant::now().into_std()
}

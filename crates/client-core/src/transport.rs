use crate::{metrics::SharedMetrics, ClientConfig, ClientMetrics, ClientProfile, TransportMode};
use async_trait::async_trait;
use bearnet_protocol::{
    ClientHandshake, DataFrame, Error as ProtocolError, HandshakeOutput, ServerHello, Session,
    SessionError, SessionEvent,
};
use std::{
    fmt, io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{timeout, Instant as TokioInstant, MissedTickBehavior},
};

pub(crate) const QUEUE_CAPACITY: usize = 64;
pub(crate) const MAX_DATAGRAM_LEN: usize = 65_551;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_FRESH_AFTER: Duration = Duration::from_secs(15);
const KEEPALIVE_TICK: Duration = Duration::from_millis(50);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportKind {
    Udp,
    Https,
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol(ProtocolError),
    Session(SessionError),
    MissingHttpsConfig,
    TlsHandshake,
    WebSocketHandshake,
    CertificatePinMismatch,
    ConnectTimeout,
    HandshakeTimeout,
    Backpressure,
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "transport I/O failed: {error}"),
            Self::Protocol(error) => write!(formatter, "protocol handshake failed: {error}"),
            Self::Session(error) => write!(formatter, "session operation failed: {error}"),
            Self::MissingHttpsConfig => formatter.write_str("HTTPS configuration is missing"),
            Self::TlsHandshake => formatter.write_str("TLS handshake failed"),
            Self::WebSocketHandshake => formatter.write_str("WebSocket upgrade failed"),
            Self::CertificatePinMismatch => {
                formatter.write_str("server certificate does not match the configured pin")
            }
            Self::ConnectTimeout => formatter.write_str("transport connection timed out"),
            Self::HandshakeTimeout => formatter.write_str("transport handshake timed out"),
            Self::Backpressure => formatter.write_str("transport egress queue is full"),
            Self::Closed => formatter.write_str("transport client is closed"),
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

pub(crate) fn is_fatal_transport_error(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Protocol(_)
            | ClientError::TlsHandshake
            | ClientError::WebSocketHandshake
            | ClientError::CertificatePinMismatch
    )
}

fn preserve_fatal_error(slot: &Mutex<Option<ClientError>>, error: ClientError) {
    if is_fatal_transport_error(&error) {
        let mut retained = slot.lock().expect("fatal error lock is not poisoned");
        if retained.is_none() {
            *retained = Some(error);
        }
    }
}

#[async_trait]
pub trait Transport: Send {
    async fn connect(config: ClientConfig) -> Result<Self>
    where
        Self: Sized;

    fn kind(&self) -> TransportKind;

    async fn send_ip(&mut self, packet: &[u8]) -> Result<()>;

    async fn recv_ip(&mut self) -> Result<Vec<u8>>;

    fn metrics(&self) -> ClientMetrics;

    #[doc(hidden)]
    fn take_fatal_error(&mut self) -> Option<ClientError> {
        None
    }

    async fn close(self: Box<Self>);
}

#[async_trait]
pub(crate) trait SessionIo: Send + 'static {
    async fn send_to(&mut self, packet: &[u8], target: SocketAddr) -> Result<usize>;

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)>;

    async fn tick(&mut self) -> Result<()> {
        Ok(())
    }

    fn disconnect(&mut self) -> bool {
        false
    }

    fn is_disconnected(&self) -> bool {
        false
    }

    async fn reconnect(&mut self, _config: &ClientConfig, _metrics: &SharedMetrics) -> Result<()> {
        Err(ClientError::Closed)
    }

    async fn close(&mut self) {}
}

struct OwnerControl {
    fatal_error: Arc<Mutex<Option<ClientError>>>,
    shutdown: oneshot::Receiver<()>,
}

pub(crate) struct TransportHandle {
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: mpsc::Receiver<Vec<u8>>,
    metrics: Arc<SharedMetrics>,
    fatal_error: Arc<Mutex<Option<ClientError>>>,
    shutdown: Option<oneshot::Sender<()>>,
    owner: Option<JoinHandle<()>>,
}

impl TransportHandle {
    pub(crate) fn new<I: SessionIo>(
        config: ClientConfig,
        session: Session,
        io: I,
        metrics: Arc<SharedMetrics>,
    ) -> Self {
        let (outgoing, outgoing_rx) = mpsc::channel(QUEUE_CAPACITY);
        let (incoming_tx, incoming) = mpsc::channel(QUEUE_CAPACITY);
        let (shutdown, shutdown_rx) = oneshot::channel();
        let fatal_error = Arc::new(Mutex::new(None));
        let owner = tokio::spawn(run_owner(
            io,
            config,
            session,
            Arc::clone(&metrics),
            outgoing_rx,
            incoming_tx,
            OwnerControl {
                fatal_error: Arc::clone(&fatal_error),
                shutdown: shutdown_rx,
            },
        ));
        Self {
            outgoing,
            incoming,
            metrics,
            fatal_error,
            shutdown: Some(shutdown),
            owner: Some(owner),
        }
    }

    pub(crate) async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() {
            return Err(ClientError::Session(SessionError::EmptyIpPacket));
        }
        self.outgoing
            .try_send(packet.to_vec())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ClientError::Backpressure,
                mpsc::error::TrySendError::Closed(_) => {
                    self.take_fatal_error().unwrap_or(ClientError::Closed)
                }
            })
    }

    pub(crate) async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        match self.incoming.recv().await {
            Some(packet) => Ok(packet),
            None => Err(self.take_fatal_error().unwrap_or(ClientError::Closed)),
        }
    }

    pub(crate) fn take_fatal_error(&self) -> Option<ClientError> {
        self.fatal_error
            .lock()
            .expect("fatal error lock is not poisoned")
            .take()
    }

    pub(crate) fn metrics(&self) -> ClientMetrics {
        self.metrics.snapshot()
    }

    pub(crate) async fn close(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(mut owner) = self.owner.take() {
            if timeout(SHUTDOWN_TIMEOUT, &mut owner).await.is_err() {
                owner.abort();
            }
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
    attempt_started: TokioInstant,
    retried: bool,
    needs_send: bool,
}

impl HandshakeExchange {
    fn new(profile: &ClientProfile, target: SocketAddr) -> Result<Self> {
        let (handshake, request) =
            ClientHandshake::start(profile.server_public_key, profile.identity.clone())?;
        let started = TokioInstant::now();
        Ok(Self {
            handshake,
            request,
            target,
            started,
            attempt_started: started,
            retried: false,
            needs_send: true,
        })
    }

    fn deadline(&self) -> TokioInstant {
        self.attempt_started + HANDSHAKE_TIMEOUT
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
    backoff: RetryBackoff,
    retry_at: Option<TokioInstant>,
    fresh_on_retry: bool,
}

impl BackgroundHandshake {
    fn new(profile: &ClientProfile, target: SocketAddr, purpose: HandshakePurpose) -> Result<Self> {
        Ok(Self {
            exchange: HandshakeExchange::new(profile, target)?,
            purpose,
            backoff: RetryBackoff::default(),
            retry_at: None,
            fresh_on_retry: false,
        })
    }
}

struct RetryBackoff {
    next: Duration,
}

impl Default for RetryBackoff {
    fn default() -> Self {
        Self {
            next: Duration::from_millis(250),
        }
    }
}

impl RetryBackoff {
    fn next_delay(&mut self) -> Duration {
        let current = self.next;
        self.next = self.next.saturating_mul(2).min(MAX_RETRY_BACKOFF);
        current
    }
}

fn schedule_retry(background: &mut BackgroundHandshake) {
    if background.exchange.started.elapsed() >= HANDSHAKE_FRESH_AFTER {
        background.fresh_on_retry = true;
    }
    let delay = background.backoff.next_delay();
    background.retry_at = Some(TokioInstant::now() + delay);
    background.exchange.needs_send = true;
}

pub(crate) async fn perform_handshake<I: SessionIo>(
    io: &mut I,
    server_addr: SocketAddr,
    profile: &ClientProfile,
    metrics: &SharedMetrics,
    transport: TransportKind,
) -> Result<HandshakeOutput> {
    let mut exchange = HandshakeExchange::new(profile, server_addr)?;
    let started = exchange.started;
    let exchange_future = async {
        let mut buffer = [0; MAX_DATAGRAM_LEN];
        'attempts: loop {
            let sent = io.send_to(&exchange.request, exchange.target).await?;
            metrics.add_bytes_out(sent);
            if exchange.retried && sent == exchange.request.len() {
                crate::report_client_cookie_transition(
                    crate::ClientCookieTransition::ProofSent,
                    transport,
                );
            }
            loop {
                let (len, source) = io.recv_from(&mut buffer).await?;
                metrics.add_bytes_in(len);
                if source != exchange.target {
                    continue;
                }
                let Ok(hello) = ServerHello::decode(&buffer[..len]) else {
                    continue;
                };
                if hello.noise_message.is_empty() {
                    crate::report_client_cookie_transition(
                        crate::ClientCookieTransition::ChallengeReceived,
                        transport,
                    );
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

fn disconnect_io<I: SessionIo>(
    io: &mut I,
    pending: &mut Option<PendingOutbound>,
    background: &mut Option<BackgroundHandshake>,
    last_sent_at: &mut Option<Instant>,
    transport_retry_at: &mut Option<TokioInstant>,
    transport_backoff: &mut RetryBackoff,
    metrics: &SharedMetrics,
) -> bool {
    if !io.disconnect() {
        return false;
    }
    metrics.set_quota(None);
    if pending.take().is_some() {
        metrics.add_packets_lost(1);
    }
    *background = None;
    *last_sent_at = None;
    let delay = transport_backoff.next_delay();
    *transport_retry_at = Some(TokioInstant::now() + delay);
    true
}

async fn run_owner<I: SessionIo>(
    mut io: I,
    config: ClientConfig,
    mut session: Session,
    metrics: Arc<SharedMetrics>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
    control: OwnerControl,
) {
    let OwnerControl {
        fatal_error,
        mut shutdown,
    } = control;
    let mut active_path = config.server_addr;
    let mut pending: Option<PendingOutbound> = None;
    let mut background: Option<BackgroundHandshake> = None;
    let mut last_sent_at: Option<Instant> = None;
    let mut transport_backoff = RetryBackoff::default();
    let mut transport_retry_at = None;
    let mut last_path_response = now();
    let mut timer = tokio::time::interval(KEEPALIVE_TICK);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut buffer = vec![0; MAX_DATAGRAM_LEN];
    metrics.refresh_pacing_rate(&session);

    loop {
        metrics.refresh_pacing_rate(&session);
        if config.mode == TransportMode::Auto
            && (session.is_closed()
                || io.is_disconnected()
                || now().saturating_duration_since(last_path_response)
                    >= config.limits.idle_timeout)
        {
            // AutoClient owns recovery so it can authenticate an alternate transport.
            break;
        }
        if session.is_closed() && pending.take().is_some() {
            metrics.add_packets_lost(1);
        }
        let connected = !io.is_disconnected();
        if connected && background.is_none() && session.is_closed() {
            match BackgroundHandshake::new(
                &config.profile,
                active_path,
                HandshakePurpose::Reconnect,
            ) {
                Ok(handshake) => background = Some(handshake),
                Err(error) => {
                    preserve_fatal_error(&fatal_error, error);
                    break;
                }
            }
        } else if connected && background.is_none() && pending.is_none() && session.rekey_due(now())
        {
            match BackgroundHandshake::new(&config.profile, active_path, HandshakePurpose::Rekey) {
                Ok(handshake) => background = Some(handshake),
                Err(error) => {
                    preserve_fatal_error(&fatal_error, error);
                    break;
                }
            }
        }

        if connected
            && background.as_ref().is_some_and(|background| {
                background.exchange.needs_send && background.retry_at.is_none()
            })
        {
            let sent = {
                let exchange = &background.as_ref().expect("handshake exists").exchange;
                tokio::select! {
                    _ = &mut shutdown => break,
                    result = io.send_to(&exchange.request, exchange.target) => result,
                }
            };
            match sent {
                Ok(sent) => {
                    metrics.add_bytes_out(sent);
                    let exchange = &mut background.as_mut().expect("handshake exists").exchange;
                    exchange.needs_send = false;
                    exchange.attempt_started = TokioInstant::now();
                }
                Err(_) => {
                    let reconnectable = io.disconnect();
                    if reconnectable {
                        if pending.take().is_some() {
                            metrics.add_packets_lost(1);
                        }
                        background = None;
                        last_sent_at = None;
                        let delay = transport_backoff.next_delay();
                        transport_retry_at = Some(TokioInstant::now() + delay);
                    } else {
                        schedule_retry(background.as_mut().expect("handshake exists"));
                    }
                }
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
            .filter(|background| !background.exchange.needs_send)
            .map(|background| background.exchange.deadline());
        let handshake_wait = async move {
            match handshake_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let retry_deadline = background
            .as_ref()
            .and_then(|background| background.retry_at);
        let retry_wait = async move {
            match retry_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let reconnect_wait = async move {
            match transport_retry_at {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = &mut shutdown => break,
            () = reconnect_wait, if transport_retry_at.is_some() => {
                transport_retry_at = None;
                let reconnected = tokio::select! {
                    _ = &mut shutdown => break,
                    result = io.reconnect(&config, &metrics) => result,
                };
                match reconnected {
                    Ok(()) => {
                        metrics.add_websocket_reconnect();
                        transport_backoff = RetryBackoff::default();
                        match BackgroundHandshake::new(
                            &config.profile,
                            active_path,
                            HandshakePurpose::Reconnect,
                        ) {
                            Ok(handshake) => background = Some(handshake),
                            Err(error) => {
                                preserve_fatal_error(&fatal_error, error);
                                break;
                            }
                        }
                    }
                    Err(error) if is_fatal_transport_error(&error) => {
                        preserve_fatal_error(&fatal_error, error);
                        break;
                    }
                    Err(_) => {
                        io.disconnect();
                        let delay = transport_backoff.next_delay();
                        transport_retry_at = Some(TokioInstant::now() + delay);
                    }
                }
            }
            () = handshake_wait, if handshake_deadline.is_some() => {
                schedule_retry(background.as_mut().expect("handshake exists"));
            }
            () = retry_wait, if retry_deadline.is_some() => {
                let background = background.as_mut().expect("handshake exists");
                if background.fresh_on_retry {
                    let target = background.exchange.target;
                    match HandshakeExchange::new(&config.profile, target) {
                        Ok(exchange) => background.exchange = exchange,
                        Err(error) => {
                            preserve_fatal_error(&fatal_error, error);
                            break;
                        }
                    }
                    background.fresh_on_retry = false;
                }
                background.retry_at = None;
            }
            received = io.recv_from(&mut buffer), if connected => {
                let Ok((len, source)) = received else {
                    if !disconnect_io(
                        &mut io,
                        &mut pending,
                        &mut background,
                        &mut last_sent_at,
                        &mut transport_retry_at,
                        &mut transport_backoff,
                        &metrics,
                    ) {
                        break;
                    }
                    continue;
                };
                metrics.add_bytes_in(len);
                if let Ok(frame) = DataFrame::decode(&buffer[..len]) {
                    let received_at = now();
                    if let Ok(event) = session.open_data(&frame, received_at) {
                        if source != active_path {
                            active_path = source;
                            metrics.add_reconnect();
                        }
                        match event {
                            SessionEvent::IpPacket(packet) => {
                                if let Some(sent_at) = last_sent_at.take() {
                                    if let Some(rtt) = received_at.checked_duration_since(sent_at) {
                                        metrics.record_rtt(rtt);
                                    }
                                }
                                if incoming.try_send(packet).is_err() {
                                    metrics.add_packets_lost(1);
                                }
                            }
                            SessionEvent::Ping(probe) => {
                                if let Ok(frame) = session.seal_pong(probe, received_at) {
                                    let mut encoded = Vec::new();
                                    if frame.encode(&mut encoded).is_ok() {
                                        match io.send_to(&encoded, active_path).await {
                                            Ok(sent) => metrics.add_bytes_out(sent),
                                            Err(_) => {
                                                metrics.add_packets_lost(1);
                                                disconnect_io(
                                                    &mut io,
                                                    &mut pending,
                                                    &mut background,
                                                    &mut last_sent_at,
                                                    &mut transport_retry_at,
                                                    &mut transport_backoff,
                                                    &metrics,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            SessionEvent::PathSample(sample) => {
                                last_path_response = received_at;
                                session.congestion_mut().on_ack_sample(sample);
                                metrics.record_path_rtt(sample.rtt);
                            }
                            SessionEvent::QuotaSample(quota) => metrics.set_quota(Some(quota)),
                            SessionEvent::Keepalive(_)
                            | SessionEvent::QuotaRequest(_)
                            | SessionEvent::TelemetryIgnored
                            | SessionEvent::Rekey
                            | SessionEvent::Closed => {}
                        }
                        metrics.refresh_pacing_rate(&session);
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
                        preserve_fatal_error(
                            &fatal_error,
                            ClientError::Protocol(ProtocolError::InvalidCookie),
                        );
                        break;
                    }
                    match exchange.handshake.retry(&buffer[..len]) {
                        Ok(request) => {
                            exchange.request = request;
                            exchange.retried = true;
                            exchange.needs_send = true;
                        }
                        Err(error) => {
                            preserve_fatal_error(&fatal_error, error.into());
                            break;
                        }
                    }
                    continue;
                }

                let current = background.take().expect("handshake exists");
                let handshake_rtt = current.exchange.started.elapsed();
                let output = match current.exchange.handshake.finish(&buffer[..len]) {
                    Ok(output) => output,
                    Err(error) => {
                        preserve_fatal_error(&fatal_error, error.into());
                        break;
                    }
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
                            metrics.set_quota(None);
                            metrics.add_reconnect();
                        }
                        Err(error) => {
                            preserve_fatal_error(&fatal_error, error.into());
                            break;
                        }
                    }
                }
                metrics.refresh_pacing_rate(&session);
            }
            packet = outgoing.recv(), if connected && deadline.is_none() && !session.is_closed() => {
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
            () = send_wait, if connected && deadline.is_some() && !session.is_closed() => {
                let Some(packet) = pending.take() else {
                    continue;
                };
                let sent = tokio::select! {
                    _ = &mut shutdown => break,
                    result = io.send_to(&packet.encoded, active_path) => result,
                };
                match sent {
                    Ok(sent) => {
                        let sent_at = now();
                        metrics.add_bytes_out(sent);
                        session.congestion_mut().on_sent(sent as u64, sent_at);
                        metrics.refresh_pacing_rate(&session);
                        last_sent_at = Some(sent_at);
                    }
                    Err(_) => {
                        metrics.add_packets_lost(1);
                        if !disconnect_io(
                            &mut io,
                            &mut pending,
                            &mut background,
                            &mut last_sent_at,
                            &mut transport_retry_at,
                            &mut transport_backoff,
                            &metrics,
                        ) {
                            continue;
                        }
                    }
                }
            }
            _ = timer.tick() => {
                let ticked = tokio::select! {
                    _ = &mut shutdown => break,
                    result = io.tick() => result,
                };
                if ticked.is_err() && !disconnect_io(
                    &mut io,
                    &mut pending,
                    &mut background,
                    &mut last_sent_at,
                    &mut transport_retry_at,
                    &mut transport_backoff,
                    &metrics,
                ) {
                    break;
                }
                match session.next_keepalive(now()) {
                    Ok(Some(SessionEvent::Keepalive(frame))) => {
                        let mut encoded = Vec::new();
                        if frame.encode(&mut encoded).is_err() {
                            break;
                        }
                        if !io.is_disconnected() {
                            match io.send_to(&encoded, active_path).await {
                                Ok(sent) => {
                                    let sent_at = now();
                                    metrics.add_bytes_out(sent);
                                    last_sent_at = Some(sent_at);
                                }
                                Err(_) => {
                                    metrics.add_packets_lost(1);
                                    disconnect_io(
                                        &mut io,
                                        &mut pending,
                                        &mut background,
                                        &mut last_sent_at,
                                        &mut transport_retry_at,
                                        &mut transport_backoff,
                                        &metrics,
                                    );
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        preserve_fatal_error(&fatal_error, error.into());
                        break;
                    }
                }
                let sampled_at = now();
                if session.expire_path_telemetry(sampled_at) > 0 {
                    session.congestion_mut().on_loss(sampled_at);
                    metrics.refresh_pacing_rate(&session);
                }
                if !io.is_disconnected() {
                    if let Ok(Some(frame)) = session.next_path_ping(sampled_at) {
                        let quota = session.next_quota_query(sampled_at).ok().flatten();
                        for (frame, is_ping) in [(Some(frame), true), (quota, false)] {
                            let Some(frame) = frame else { continue };
                            let mut encoded = Vec::new();
                            if frame.encode(&mut encoded).is_err() {
                                if is_ping { session.cancel_path_ping(); }
                                continue;
                            }
                            match io.send_to(&encoded, active_path).await {
                                Ok(sent) => metrics.add_bytes_out(sent),
                                Err(_) => {
                                    if is_ping { session.cancel_path_ping(); }
                                    metrics.add_packets_lost(1);
                                    disconnect_io(
                                        &mut io,
                                        &mut pending,
                                        &mut background,
                                        &mut last_sent_at,
                                        &mut transport_retry_at,
                                        &mut transport_backoff,
                                        &metrics,
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    session.close();
    io.close().await;
}

pub(crate) fn now() -> Instant {
    TokioInstant::now().into_std()
}

#[cfg(test)]
mod tests {
    use super::RetryBackoff;
    use std::time::Duration;

    #[test]
    fn retry_backoff_is_bounded_exponential() {
        let mut backoff = RetryBackoff::default();
        for expected in [250, 500, 1_000, 2_000, 4_000, 5_000, 5_000] {
            assert_eq!(backoff.next_delay(), Duration::from_millis(expected));
        }
    }
}

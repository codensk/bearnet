use crate::{
    client::{ClientEvent, ConnectionState},
    transport::is_fatal_transport_error,
    ClientConfig, ClientError, ClientMetrics, HttpsTransport, Result, Transport, TransportKind,
    TransportMode, UdpTransport,
};
use std::{
    collections::hash_map::RandomState,
    future::Future,
    hash::{BuildHasher, Hasher},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{sleep_until, Instant},
};

const INITIAL_RETRY: Duration = Duration::from_millis(250);
const MAX_RETRY: Duration = Duration::from_secs(5);

fn is_fatal_https(error: &ClientError) -> bool {
    matches!(error, ClientError::MissingHttpsConfig) || is_fatal_transport_error(error)
}

#[doc(hidden)]
pub type TransportFuture =
    Pin<Box<dyn Future<Output = Result<Box<dyn Transport>>> + Send + 'static>>;

type CloseFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[doc(hidden)]
pub trait TransportFactory: Send + Sync + 'static {
    fn connect(self: Arc<Self>, kind: TransportKind, config: ClientConfig) -> TransportFuture;

    fn jitter(&self, upper: Duration) -> Duration;
}

pub(crate) struct NetworkFactory;

impl TransportFactory for NetworkFactory {
    fn connect(self: Arc<Self>, kind: TransportKind, config: ClientConfig) -> TransportFuture {
        Box::pin(async move {
            match kind {
                TransportKind::Udp => {
                    Ok(Box::new(UdpTransport::connect(config).await?) as Box<dyn Transport>)
                }
                TransportKind::Https => {
                    Ok(Box::new(HttpsTransport::connect(config).await?) as Box<dyn Transport>)
                }
            }
        })
    }

    fn jitter(&self, upper: Duration) -> Duration {
        let upper = upper.as_nanos().min(u64::MAX as u128) as u64;
        if upper == 0 {
            return Duration::ZERO;
        }
        let sample = RandomState::new().build_hasher().finish();
        Duration::from_nanos(sample % (upper + 1))
    }
}

struct RetryBackoff {
    next: Duration,
}

impl Default for RetryBackoff {
    fn default() -> Self {
        Self {
            next: INITIAL_RETRY,
        }
    }
}

impl RetryBackoff {
    fn reset(&mut self) {
        self.next = INITIAL_RETRY;
    }

    fn next_delay(&mut self, factory: &dyn TransportFactory) -> Duration {
        let base = self.next;
        self.next = self.next.saturating_mul(2).min(MAX_RETRY);
        base.saturating_add(factory.jitter(base / 4)).min(MAX_RETRY)
    }
}

struct PendingConnection {
    kind: TransportKind,
    future: TransportFuture,
}

enum PollOutcome {
    Received(Result<Vec<u8>>),
    Connected(TransportKind, Result<Box<dyn Transport>>),
    Retry,
}

pub(crate) struct AutoClient {
    config: ClientConfig,
    factory: Arc<dyn TransportFactory>,
    active: Option<Box<dyn Transport>>,
    retiring: Option<CloseFuture>,
    candidate: Option<PendingConnection>,
    state: ConnectionState,
    events: watch::Sender<ClientEvent>,
    retry: RetryBackoff,
    retry_at: Option<Instant>,
    https_fatal: bool,
    terminal_error: Option<ClientError>,
    retired_metrics: ClientMetrics,
}

impl AutoClient {
    pub(crate) async fn connect(
        config: ClientConfig,
        factory: Arc<dyn TransportFactory>,
    ) -> Result<Self> {
        let (events, _) = watch::channel(ClientEvent::StateChanged(ConnectionState::Connecting));
        let mode = config.mode;
        let mut client = Self {
            config,
            factory,
            active: None,
            retiring: None,
            candidate: None,
            state: ConnectionState::Connecting,
            events,
            retry: RetryBackoff::default(),
            retry_at: None,
            https_fatal: false,
            terminal_error: None,
            retired_metrics: ClientMetrics::empty(mode),
        };
        client.start_candidate(client.first_kind());
        while client.active.is_none() {
            let (kind, result) = client.await_candidate().await;
            if mode == TransportMode::HttpsOnly && result.as_ref().is_err_and(is_fatal_https) {
                return Err(result.err().expect("fatal HTTPS error exists"));
            }
            client.finish_candidate(kind, result).await;
            if client.state == ConnectionState::Blocked {
                break;
            }
        }
        Ok(client)
    }

    pub(crate) fn state(&self) -> ConnectionState {
        self.state
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<ClientEvent> {
        self.events.subscribe()
    }

    pub(crate) fn metrics(&self) -> ClientMetrics {
        match &self.active {
            Some(active) => self.retired_metrics.merged(active.metrics()),
            None => {
                let mut metrics = self.retired_metrics;
                metrics.pacing_rate_bytes_per_second = 0;
                metrics.quota = None;
                metrics
            }
        }
    }

    pub(crate) async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        self.finish_retirement().await;
        if self.state == ConnectionState::Closed {
            return Err(self.closed_error());
        }
        while self.active.is_none() {
            if self.candidate.is_none() {
                if self
                    .retry_at
                    .is_some_and(|deadline| Instant::now() < deadline)
                {
                    return Err(ClientError::Backpressure);
                }
                self.retry_at = None;
                self.transition(ConnectionState::Reconnecting);
                self.start_candidate(self.first_kind());
            }
            let (kind, result) = self.await_candidate().await;
            self.finish_candidate(kind, result).await;
            if let Some(error) = self.terminal_error.take() {
                return Err(error);
            }
            if self.state == ConnectionState::Closed {
                return Err(self.closed_error());
            }
            if self.active.is_none() && self.candidate.is_none() {
                return Err(ClientError::Backpressure);
            }
        }

        let failed_kind = self
            .active
            .as_ref()
            .expect("active transport exists")
            .kind();
        let result = self
            .active
            .as_mut()
            .expect("active transport exists")
            .send_ip(packet)
            .await;
        match result {
            Err(error @ ClientError::Backpressure)
            | Err(error @ ClientError::Session(bearnet_protocol::SessionError::EmptyIpPacket)) => {
                Err(error)
            }
            Err(error) => {
                let fatal = failed_kind == TransportKind::Https && is_fatal_https(&error);
                let retained = self.handle_active_failure(failed_kind, fatal).await;
                Err(retained.unwrap_or(error))
            }
            Ok(()) => Ok(()),
        }
    }

    pub(crate) async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        loop {
            self.finish_retirement().await;
            if self.state == ConnectionState::Closed {
                return Err(self.closed_error());
            }
            if self.active.is_none() {
                if self.candidate.is_none() {
                    if let Some(deadline) = self.retry_at {
                        sleep_until(deadline).await;
                    }
                    self.retry_at = None;
                    self.transition(ConnectionState::Reconnecting);
                    self.start_candidate(self.first_kind());
                    continue;
                }
                let (kind, result) = self.await_candidate().await;
                self.finish_candidate(kind, result).await;
                if let Some(error) = self.terminal_error.take() {
                    return Err(error);
                }
                continue;
            }

            self.start_udp_recovery_if_due();
            let outcome = if let Some(candidate) = self.candidate.as_mut() {
                let active = self.active.as_mut().expect("active transport exists");
                tokio::select! {
                    biased;
                    connected = &mut candidate.future => {
                        PollOutcome::Connected(candidate.kind, connected)
                    }
                    received = active.recv_ip() => PollOutcome::Received(received),
                }
            } else if let Some(deadline) = self.retry_at {
                let active = self.active.as_mut().expect("active transport exists");
                tokio::select! {
                    received = active.recv_ip() => PollOutcome::Received(received),
                    () = sleep_until(deadline) => PollOutcome::Retry,
                }
            } else {
                let received = self
                    .active
                    .as_mut()
                    .expect("active transport exists")
                    .recv_ip()
                    .await;
                PollOutcome::Received(received)
            };

            match outcome {
                PollOutcome::Received(Ok(packet)) => return Ok(packet),
                PollOutcome::Received(Err(error)) => {
                    let kind = self
                        .active
                        .as_ref()
                        .expect("active transport exists")
                        .kind();
                    let fatal = kind == TransportKind::Https && is_fatal_https(&error);
                    let retained = self.handle_active_failure(kind, fatal).await;
                    if let Some(retained) = retained {
                        return Err(retained);
                    }
                    if fatal {
                        return Err(error);
                    }
                }
                PollOutcome::Connected(kind, result) => {
                    self.finish_candidate(kind, result).await;
                    if let Some(error) = self.terminal_error.take() {
                        return Err(error);
                    }
                }
                PollOutcome::Retry => {}
            }
        }
    }

    pub(crate) async fn close(mut self) {
        self.candidate = None;
        self.retry_at = None;
        let _ = self.retire_active();
        self.finish_retirement().await;
        self.transition(ConnectionState::Closed);
    }

    fn first_kind(&self) -> TransportKind {
        match self.config.mode {
            TransportMode::Auto | TransportMode::UdpOnly => TransportKind::Udp,
            TransportMode::HttpsOnly => TransportKind::Https,
        }
    }

    fn clone_config(&self) -> ClientConfig {
        self.config.clone()
    }

    fn transition(&mut self, state: ConnectionState) {
        if self.state == state {
            return;
        }
        self.state = state;
        self.events.send_replace(ClientEvent::StateChanged(state));
    }

    fn start_candidate(&mut self, kind: TransportKind) {
        let future = Arc::clone(&self.factory).connect(kind, self.clone_config());
        self.candidate = Some(PendingConnection { kind, future });
    }

    async fn await_candidate(&mut self) -> (TransportKind, Result<Box<dyn Transport>>) {
        let candidate = self.candidate.as_mut().expect("candidate exists");
        let kind = candidate.kind;
        let result = (&mut candidate.future).await;
        (kind, result)
    }

    async fn finish_candidate(&mut self, kind: TransportKind, result: Result<Box<dyn Transport>>) {
        self.candidate = None;
        match result {
            Ok(transport) => {
                if self.active.is_some() {
                    self.transition(ConnectionState::Reconnecting);
                    if let Some(error) = self.retire_active() {
                        self.terminal_error = Some(error);
                        self.transition(ConnectionState::Blocked);
                        self.schedule_retry();
                        self.finish_retirement().await;
                        transport.close().await;
                        return;
                    }
                    // A receive poll may be interrupted by a send or metrics tick.
                    // Keep both the authenticated candidate and old shutdown future.
                    self.candidate = Some(PendingConnection {
                        kind,
                        future: Box::pin(async move { Ok(transport) }),
                    });
                    self.finish_retirement().await;
                    let (_, result) = self.await_candidate().await;
                    self.candidate = None;
                    self.install(result.expect("authenticated candidate"));
                    return;
                }
                self.install(transport);
            }
            Err(error) => {
                let fatal = kind == TransportKind::Https && is_fatal_https(&error);
                self.https_fatal |= fatal;
                if self.active.is_some() {
                    self.schedule_retry();
                } else if fatal && self.config.mode == TransportMode::HttpsOnly {
                    self.retry_at = None;
                    self.terminal_error = Some(error);
                    self.transition(ConnectionState::Closed);
                } else if self.config.mode == TransportMode::Auto
                    && kind == TransportKind::Udp
                    && !self.https_fatal
                {
                    self.transition(ConnectionState::Reconnecting);
                    self.start_candidate(TransportKind::Https);
                } else {
                    self.transition(ConnectionState::Blocked);
                    self.schedule_retry();
                }
            }
        }
    }

    fn install(&mut self, transport: Box<dyn Transport>) {
        let kind = transport.kind();
        self.active = Some(transport);
        self.retry.reset();
        self.retry_at = (self.config.mode == TransportMode::Auto && kind == TransportKind::Https)
            .then(|| {
                let delay = self.retry.next_delay(self.factory.as_ref());
                Instant::now() + delay
            });
        self.transition(match kind {
            TransportKind::Udp => ConnectionState::UdpActive,
            TransportKind::Https => ConnectionState::HttpsActive,
        });
    }

    fn schedule_retry(&mut self) {
        let delay = self.retry.next_delay(self.factory.as_ref());
        self.retry_at = Some(Instant::now() + delay);
    }

    fn start_udp_recovery_if_due(&mut self) {
        if self.config.mode != TransportMode::Auto
            || self
                .active
                .as_ref()
                .is_none_or(|active| active.kind() != TransportKind::Https)
            || self.candidate.is_some()
            || self
                .retry_at
                .is_none_or(|deadline| Instant::now() < deadline)
        {
            return;
        }
        self.retry_at = None;
        self.start_candidate(TransportKind::Udp);
    }

    async fn handle_active_failure(
        &mut self,
        kind: TransportKind,
        fatal: bool,
    ) -> Option<ClientError> {
        self.transition(ConnectionState::Reconnecting);
        let retained = self.retire_active();
        self.retry_at = None;
        if fatal || retained.is_some() {
            self.https_fatal = true;
            if self.config.mode == TransportMode::HttpsOnly {
                self.transition(ConnectionState::Closed);
                return retained;
            }
            if retained.is_some() {
                self.transition(ConnectionState::Blocked);
                self.schedule_retry();
                return retained;
            }
        }
        if self.candidate.is_none() {
            let next = match (self.config.mode, kind) {
                (TransportMode::Auto, TransportKind::Udp) if self.https_fatal => {
                    self.transition(ConnectionState::Blocked);
                    self.schedule_retry();
                    return retained;
                }
                (TransportMode::Auto, TransportKind::Udp) => TransportKind::Https,
                (TransportMode::Auto, TransportKind::Https) => TransportKind::Udp,
                (TransportMode::UdpOnly, _) => TransportKind::Udp,
                (TransportMode::HttpsOnly, _) => TransportKind::Https,
            };
            self.start_candidate(next);
        }
        retained
    }

    fn closed_error(&mut self) -> ClientError {
        self.terminal_error.take().unwrap_or(ClientError::Closed)
    }

    fn retire_active(&mut self) -> Option<ClientError> {
        let mut active = self.active.take()?;
        let kind = active.kind();
        self.retired_metrics.absorb(active.metrics());
        let error = active
            .take_fatal_error()
            .filter(|error| kind == TransportKind::Https && is_fatal_https(error));
        if error.is_some() {
            self.https_fatal = true;
            self.candidate = None;
        }
        self.retiring = Some(active.close());
        error
    }

    async fn finish_retirement(&mut self) {
        if let Some(closing) = &mut self.retiring {
            closing.await;
            self.retiring = None;
        }
    }
}

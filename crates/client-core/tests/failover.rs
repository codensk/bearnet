use bearnet_client_core::{
    BearNetClient, ClientConfig, ClientError, ClientEvent, ClientMetrics, ClientProfile,
    ConnectionState, HttpsConfig, Result, Transport, TransportFactory, TransportFuture,
    TransportKind, TransportMode,
};
use bearnet_protocol::{Error as ProtocolError, IdentityKeyPair, SessionError, SessionLimits};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{mpsc, watch, Notify};

const CREDENTIAL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Connect(TransportKind),
    Open(TransportKind, usize),
    Close(TransportKind, usize),
    Send(usize, Vec<u8>),
    Emit(usize),
}

struct Plan {
    kind: TransportKind,
    gate: Option<Arc<Notify>>,
    succeeds: bool,
    failure: ClientError,
    packets: Vec<Vec<u8>>,
}

impl Plan {
    fn fail(kind: TransportKind) -> Self {
        Self {
            kind,
            gate: None,
            succeeds: false,
            failure: ClientError::Closed,
            packets: Vec::new(),
        }
    }

    fn fail_with(kind: TransportKind, error: ClientError) -> Self {
        Self {
            kind,
            gate: None,
            succeeds: false,
            failure: error,
            packets: Vec::new(),
        }
    }

    fn open(kind: TransportKind) -> Self {
        Self {
            kind,
            gate: None,
            succeeds: true,
            failure: ClientError::Closed,
            packets: Vec::new(),
        }
    }

    fn gated(kind: TransportKind, gate: Arc<Notify>) -> Self {
        Self {
            kind,
            gate: Some(gate),
            succeeds: true,
            failure: ClientError::Closed,
            packets: Vec::new(),
        }
    }

    fn with_packets(mut self, packets: impl IntoIterator<Item = Vec<u8>>) -> Self {
        self.packets = packets.into_iter().collect();
        self
    }
}

struct FakeHandle {
    incoming: mpsc::Sender<Result<Vec<u8>>>,
    send_results: Arc<Mutex<VecDeque<Result<()>>>>,
}

#[derive(Clone, Copy)]
enum Jitter {
    Zero,
    Full,
}

struct FakeFactory {
    plans: Mutex<VecDeque<Plan>>,
    attempts: Mutex<Vec<TransportKind>>,
    events: Arc<Mutex<Vec<Event>>>,
    handles: Mutex<Vec<FakeHandle>>,
    next_id: AtomicUsize,
    jitter: Mutex<Jitter>,
}

impl FakeFactory {
    fn new(plans: impl IntoIterator<Item = Plan>) -> Arc<Self> {
        Arc::new(Self {
            plans: Mutex::new(plans.into_iter().collect()),
            attempts: Mutex::new(Vec::new()),
            events: Arc::new(Mutex::new(Vec::new())),
            handles: Mutex::new(Vec::new()),
            next_id: AtomicUsize::new(0),
            jitter: Mutex::new(Jitter::Zero),
        })
    }

    fn with_jitter(&self, jitter: Jitter) {
        *self.jitter.lock().unwrap() = jitter;
    }

    fn attempts(&self) -> Vec<TransportKind> {
        self.attempts.lock().unwrap().clone()
    }

    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    async fn emit(&self, id: usize, packet: &[u8]) {
        let sender = self.handles.lock().unwrap()[id].incoming.clone();
        sender.send(Ok(packet.to_vec())).await.unwrap();
    }

    async fn fail(&self, id: usize) {
        self.fail_with(id, ClientError::Closed).await;
    }

    async fn fail_with(&self, id: usize, error: ClientError) {
        let sender = self.handles.lock().unwrap()[id].incoming.clone();
        sender.send(Err(error)).await.unwrap();
    }

    fn queue_send_error(&self, id: usize, error: ClientError) {
        let send_results = Arc::clone(&self.handles.lock().unwrap()[id].send_results);
        send_results.lock().unwrap().push_back(Err(error));
    }

    fn sent_packets(&self) -> Vec<(usize, Vec<u8>)> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Send(id, packet) => Some((id, packet)),
                _ => None,
            })
            .collect()
    }

    fn position(&self, sought: Event) -> usize {
        self.events()
            .iter()
            .position(|event| *event == sought)
            .unwrap_or_else(|| panic!("missing event {sought:?}"))
    }

    async fn connect(
        self: Arc<Self>,
        kind: TransportKind,
        config: ClientConfig,
    ) -> Result<Box<dyn Transport>> {
        self.attempts.lock().unwrap().push(kind);
        self.events.lock().unwrap().push(Event::Connect(kind));
        let plan = self.plans.lock().unwrap().pop_front().unwrap_or(Plan {
            kind,
            gate: None,
            succeeds: false,
            failure: ClientError::Closed,
            packets: Vec::new(),
        });
        assert_eq!(plan.kind, kind, "transport connection order changed");
        if let Some(gate) = plan.gate {
            gate.notified().await;
        }
        if !plan.succeeds {
            return Err(plan.failure);
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let open = Arc::new(AtomicBool::new(true));
        let (incoming, incoming_rx) = mpsc::channel(16);
        for packet in plan.packets {
            incoming.try_send(Ok(packet)).unwrap();
        }
        let send_results = Arc::new(Mutex::new(VecDeque::new()));
        self.handles.lock().unwrap().push(FakeHandle {
            incoming,
            send_results: Arc::clone(&send_results),
        });
        self.events.lock().unwrap().push(Event::Open(kind, id));
        Ok(Box::new(FakeTransport {
            id,
            kind,
            open,
            incoming: incoming_rx,
            send_results,
            events: Arc::clone(&self.events),
            metrics: ClientMetrics {
                rtt: None,
                path_rtt: None,
                handshake_rtt: None,
                tls_handshake_rtt: None,
                websocket_reconnects: 0,
                certificate_pin_failures: 0,
                bytes_in: 0,
                bytes_out: 0,
                udp_datagrams_in: 0,
                udp_datagrams_out: 0,
                pacing_rate_bytes_per_second: 0,
                packets_lost: 0,
                reconnects: 0,
                transport: config.mode,
                quota: None,
            },
        }))
    }
}

impl TransportFactory for FakeFactory {
    fn connect(self: Arc<Self>, kind: TransportKind, config: ClientConfig) -> TransportFuture {
        Box::pin(FakeFactory::connect(self, kind, config))
    }

    fn jitter(&self, upper: Duration) -> Duration {
        match *self.jitter.lock().unwrap() {
            Jitter::Zero => Duration::ZERO,
            Jitter::Full => upper,
        }
    }
}

struct FakeTransport {
    id: usize,
    kind: TransportKind,
    open: Arc<AtomicBool>,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    send_results: Arc<Mutex<VecDeque<Result<()>>>>,
    events: Arc<Mutex<Vec<Event>>>,
    metrics: ClientMetrics,
}

#[async_trait::async_trait]
impl Transport for FakeTransport {
    async fn connect(_config: ClientConfig) -> Result<Self> {
        Err(ClientError::Closed)
    }

    fn kind(&self) -> TransportKind {
        self.kind
    }

    async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        if !self.open.load(Ordering::Acquire) {
            return Err(ClientError::Closed);
        }
        self.events
            .lock()
            .unwrap()
            .push(Event::Send(self.id, packet.to_vec()));
        if let Some(result) = self.send_results.lock().unwrap().pop_front() {
            return result;
        }
        self.metrics.bytes_out += packet.len() as u64;
        Ok(())
    }

    async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        let received = self.incoming.recv().await.ok_or(ClientError::Closed)?;
        let packet = received?;
        if !self.open.load(Ordering::Acquire) {
            return Err(ClientError::Closed);
        }
        self.events.lock().unwrap().push(Event::Emit(self.id));
        self.metrics.bytes_in += packet.len() as u64;
        Ok(packet)
    }

    fn metrics(&self) -> ClientMetrics {
        self.metrics
    }

    fn take_fatal_error(&mut self) -> Option<ClientError> {
        while let Ok(received) = self.incoming.try_recv() {
            if let Err(error) = received {
                if matches!(
                    &error,
                    ClientError::Protocol(ProtocolError::Handshake)
                        | ClientError::TlsHandshake
                        | ClientError::WebSocketHandshake
                        | ClientError::CertificatePinMismatch
                ) {
                    return Some(error);
                }
            }
        }
        None
    }

    async fn close(self: Box<Self>) {
        if self.open.swap(false, Ordering::AcqRel) {
            self.events
                .lock()
                .unwrap()
                .push(Event::Close(self.kind, self.id));
        }
    }
}

fn config(mode: TransportMode) -> ClientConfig {
    let server = IdentityKeyPair::generate().unwrap();
    let client = IdentityKeyPair::generate().unwrap();
    ClientConfig {
        profile: ClientProfile {
            identity: client,
            server_public_key: server.public_key(),
        },
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51_820),
        mode,
        https: Some(
            HttpsConfig::new("https://localhost:5443", "/_bearnet", CREDENTIAL, None).unwrap(),
        ),
        limits: SessionLimits::default(),
    }
}

async fn connect(mode: TransportMode, factory: Arc<FakeFactory>) -> Result<BearNetClient> {
    BearNetClient::connect_with_factory(config(mode), factory).await
}

fn assert_protocol_error(error: &ClientError, expected: ProtocolError) {
    assert!(matches!(
        error,
        ClientError::Protocol(actual) if *actual == expected
    ));
    let rendered = format!("{error:?}: {error}");
    assert!(!rendered.contains(CREDENTIAL));
    assert!(!rendered.contains("/_bearnet"));
}

async fn expect_event(events: &mut watch::Receiver<ClientEvent>, state: ConnectionState) {
    tokio::time::timeout(Duration::from_secs(1), events.changed())
        .await
        .expect("state event timed out")
        .unwrap();
    assert_eq!(
        *events.borrow_and_update(),
        ClientEvent::StateChanged(state)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn auto_tries_udp_before_https() {
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Https).with_packets([b"https".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();

    assert_eq!(client.state(), ConnectionState::HttpsActive);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https]
    );
    assert_eq!(client.recv_ip().await.unwrap(), b"https");
    let mut events = client.subscribe();
    assert_eq!(
        *events.borrow_and_update(),
        ClientEvent::StateChanged(ConnectionState::HttpsActive)
    );

    client.close().await;
    assert_eq!(
        *events.borrow_and_update(),
        ClientEvent::StateChanged(ConnectionState::Closed)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn udp_only_never_constructs_https() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Udp),
    ]);
    let mut client = connect(TransportMode::UdpOnly, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert!(matches!(
        client.send_ip(b"not sent").await,
        Err(ClientError::Backpressure)
    ));
    assert_eq!(factory.attempts(), [TransportKind::Udp]);

    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(factory.attempts(), [TransportKind::Udp, TransportKind::Udp]);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_never_constructs_udp() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Https),
        Plan::open(TransportKind::Https),
    ]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::Blocked);
    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"https").await.unwrap();

    assert_eq!(client.state(), ConnectionState::HttpsActive);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Https, TransportKind::Https]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_transports_block_instead_of_routing_directly() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::fail(TransportKind::Https),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();

    assert_eq!(client.state(), ConnectionState::Blocked);
    assert!(client.send_ip(b"must not escape").await.is_err());
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https]
    );
    assert!(!factory
        .events()
        .iter()
        .any(|event| { matches!(event, Event::Send(..) | Event::Emit(_)) }));
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn backpressure_preserves_the_healthy_active_transport() {
    let factory = FakeFactory::new([Plan::open(TransportKind::Udp)]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory.queue_send_error(0, ClientError::Backpressure);

    assert!(matches!(
        client.send_ip(b"full queue").await,
        Err(ClientError::Backpressure)
    ));
    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(factory.attempts(), [TransportKind::Udp]);
    assert!(!factory
        .events()
        .contains(&Event::Close(TransportKind::Udp, 0)));

    client.send_ip(b"healthy").await.unwrap();
    assert_eq!(
        factory.sent_packets(),
        [(0, b"full queue".to_vec()), (0, b"healthy".to_vec())]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_caller_input_preserves_the_healthy_active_transport() {
    let factory = FakeFactory::new([Plan::open(TransportKind::Https)]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();
    factory.queue_send_error(0, ClientError::Session(SessionError::EmptyIpPacket));

    assert!(matches!(
        client.send_ip(&[]).await,
        Err(ClientError::Session(SessionError::EmptyIpPacket))
    ));
    assert_eq!(client.state(), ConnectionState::HttpsActive);
    assert_eq!(factory.attempts(), [TransportKind::Https]);
    assert!(!factory
        .events()
        .contains(&Event::Close(TransportKind::Https, 0)));

    client.send_ip(b"valid").await.unwrap();
    assert_eq!(
        factory.sent_packets(),
        [(0, Vec::new()), (0, b"valid".to_vec())]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_application_send_is_never_replayed_on_the_replacement() {
    let factory = FakeFactory::new([
        Plan::open(TransportKind::Udp),
        Plan::open(TransportKind::Https).with_packets([b"ready".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory.queue_send_error(0, ClientError::Closed);

    assert!(matches!(
        client.send_ip(b"do not replay").await,
        Err(ClientError::Closed)
    ));
    assert_eq!(client.recv_ip().await.unwrap(), b"ready");
    assert_eq!(client.state(), ConnectionState::HttpsActive);
    client.send_ip(b"fresh packet").await.unwrap();

    assert_eq!(
        factory.sent_packets(),
        [
            (0, b"do not replay".to_vec()),
            (1, b"fresh packet".to_vec())
        ]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn later_https_only_send_retry_returns_fatal_noise_authentication() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Https),
        Plan::fail_with(
            TransportKind::Https,
            ClientError::Protocol(ProtocolError::Handshake),
        ),
    ]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::Blocked);

    tokio::time::advance(Duration::from_millis(250)).await;
    let error = client.send_ip(b"retry").await.unwrap_err();
    assert!(matches!(
        error,
        ClientError::Protocol(ProtocolError::Handshake)
    ));
    assert_eq!(client.state(), ConnectionState::Closed);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Https, TransportKind::Https]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn later_https_only_receive_retry_returns_fatal_noise_authentication() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Https),
        Plan::fail_with(
            TransportKind::Https,
            ClientError::Protocol(ProtocolError::Handshake),
        ),
    ]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();

    tokio::time::advance(Duration::from_millis(250)).await;
    let error = tokio::time::timeout(Duration::from_secs(1), client.recv_ip())
        .await
        .expect("fatal Noise retry was not returned")
        .unwrap_err();
    assert!(matches!(
        error,
        ClientError::Protocol(ProtocolError::Handshake)
    ));
    assert_eq!(client.state(), ConnectionState::Closed);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Https, TransportKind::Https]
    );
    client.close().await;
}

async fn assert_fatal_latch_blocks_https_after_udp_fails(protocol_error: ProtocolError) {
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::fail_with(TransportKind::Https, ClientError::Protocol(protocol_error)),
        Plan::open(TransportKind::Udp),
        Plan::open(TransportKind::Udp),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https]
    );

    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp recovery").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);

    factory.queue_send_error(0, ClientError::Closed);
    assert!(client.send_ip(b"udp failure").await.is_err());
    assert_eq!(client.state(), ConnectionState::Blocked);
    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp only retry").await.unwrap();

    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(
        factory.attempts(),
        [
            TransportKind::Udp,
            TransportKind::Https,
            TransportKind::Udp,
            TransportKind::Udp
        ]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn protocol_fatal_latch_blocks_https_after_recovered_udp_fails() {
    tokio::time::pause();
    for error in [
        ProtocolError::Handshake,
        ProtocolError::InvalidField,
        ProtocolError::InvalidCookie,
    ] {
        assert_fatal_latch_blocks_https_after_udp_fails(error).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn auto_runtime_https_fatal_is_returned_before_udp_recovery() {
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Https),
        Plan::open(TransportKind::Udp).with_packets([b"udp recovered".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory
        .fail_with(0, ClientError::CertificatePinMismatch)
        .await;

    let error = client.recv_ip().await.unwrap_err();
    assert!(matches!(error, ClientError::CertificatePinMismatch));
    assert_eq!(client.state(), ConnectionState::Reconnecting);
    assert_eq!(client.recv_ip().await.unwrap(), b"udp recovered");
    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https, TransportKind::Udp]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn simultaneous_https_fatal_and_udp_candidate_never_activates_candidate() {
    tokio::time::pause();
    let udp_gate = Arc::new(Notify::new());
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Https),
        Plan::gated(TransportKind::Udp, Arc::clone(&udp_gate))
            .with_packets([b"must not escape candidate".to_vec()]),
        Plan::open(TransportKind::Udp),
        Plan::open(TransportKind::Udp),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory.emit(0, b"start recovery").await;
    tokio::time::advance(Duration::from_millis(250)).await;
    assert_eq!(client.recv_ip().await.unwrap(), b"start recovery");
    assert_eq!(client.state(), ConnectionState::HttpsActive);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https, TransportKind::Udp]
    );

    factory
        .fail_with(0, ClientError::CertificatePinMismatch)
        .await;
    udp_gate.notify_one();
    let error = client.recv_ip().await.unwrap_err();
    assert!(matches!(error, ClientError::CertificatePinMismatch));
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert!(!factory.events().contains(&Event::Emit(1)));
    assert!(factory
        .events()
        .contains(&Event::Close(TransportKind::Https, 0)));
    assert!(factory
        .events()
        .contains(&Event::Close(TransportKind::Udp, 1)));

    tokio::time::advance(Duration::from_millis(500)).await;
    client.send_ip(b"fresh udp").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    factory.queue_send_error(2, ClientError::Closed);
    assert!(client.send_ip(b"udp failure").await.is_err());
    assert_eq!(client.state(), ConnectionState::Blocked);

    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp remains latched").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(
        factory.attempts(),
        [
            TransportKind::Udp,
            TransportKind::Https,
            TransportKind::Udp,
            TransportKind::Udp,
            TransportKind::Udp
        ]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_runtime_fatal_is_returned_without_reconnecting() {
    let factory = FakeFactory::new([Plan::open(TransportKind::Https)]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();
    factory.queue_send_error(0, ClientError::WebSocketHandshake);

    let error = client.send_ip(b"fatal").await.unwrap_err();
    assert!(matches!(error, ClientError::WebSocketHandshake));
    assert!(matches!(
        client.send_ip(b"must not reconnect").await,
        Err(ClientError::Closed)
    ));
    assert_eq!(client.state(), ConnectionState::Closed);
    assert_eq!(factory.attempts(), [TransportKind::Https]);
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn failed_udp_is_closed_before_https_becomes_active() {
    let https_gate = Arc::new(Notify::new());
    let factory = FakeFactory::new([
        Plan::open(TransportKind::Udp),
        Plan::gated(TransportKind::Https, Arc::clone(&https_gate))
            .with_packets([b"https recovery".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    let mut events = client.subscribe();
    factory.fail(0).await;

    let driver = tokio::spawn(async move {
        let packet = client.recv_ip().await.unwrap();
        (client, packet)
    });
    expect_event(&mut events, ConnectionState::Reconnecting).await;
    assert!(
        factory.position(Event::Close(TransportKind::Udp, 0))
            < factory.position(Event::Connect(TransportKind::Https))
    );

    https_gate.notify_one();
    expect_event(&mut events, ConnectionState::HttpsActive).await;
    let (client, packet) = tokio::time::timeout(Duration::from_secs(1), driver)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet, b"https recovery");
    assert!(
        factory.position(Event::Close(TransportKind::Udp, 0))
            < factory.position(Event::Open(TransportKind::Https, 1))
    );
    assert!(
        factory.position(Event::Open(TransportKind::Https, 1)) < factory.position(Event::Emit(1))
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn udp_recovery_waits_for_authenticated_connection_and_single_activation() {
    tokio::time::pause();
    let udp_gate = Arc::new(Notify::new());
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Https),
        Plan::gated(TransportKind::Udp, Arc::clone(&udp_gate))
            .with_packets([b"fresh udp".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory.emit(0, b"https remains active").await;

    tokio::time::advance(Duration::from_millis(250)).await;
    assert_eq!(client.recv_ip().await.unwrap(), b"https remains active");
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https, TransportKind::Udp]
    );
    assert_eq!(client.state(), ConnectionState::HttpsActive);
    assert!(!factory
        .events()
        .contains(&Event::Close(TransportKind::Https, 0)));

    udp_gate.notify_one();
    assert_eq!(client.recv_ip().await.unwrap(), b"fresh udp");
    assert_eq!(client.state(), ConnectionState::UdpActive);
    let https_closed = factory.position(Event::Close(TransportKind::Https, 0));
    let udp_opened = factory.position(Event::Open(TransportKind::Udp, 1));
    let udp_emitted = factory.position(Event::Emit(1));
    assert!(udp_opened < https_closed);
    assert!(https_closed < udp_emitted);
    assert!(!factory.events()[https_closed..].contains(&Event::Emit(0)));
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_preserves_fatal_certificate_errors() {
    let factory = FakeFactory::new([Plan::fail_with(
        TransportKind::Https,
        ClientError::CertificatePinMismatch,
    )]);

    let result = connect(TransportMode::HttpsOnly, Arc::clone(&factory)).await;
    assert!(matches!(result, Err(ClientError::CertificatePinMismatch)));
    assert_eq!(factory.attempts(), [TransportKind::Https]);
}

async fn assert_https_only_initial_protocol_fatal(error: ProtocolError) {
    let factory = FakeFactory::new([Plan::fail_with(
        TransportKind::Https,
        ClientError::Protocol(error),
    )]);

    let result = connect(TransportMode::HttpsOnly, Arc::clone(&factory)).await;
    let Err(actual) = result else {
        panic!("terminal HTTPS setup error unexpectedly returned a client");
    };
    assert_protocol_error(&actual, error);
    assert_eq!(factory.attempts(), [TransportKind::Https]);
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_initial_invalid_field_is_terminal_without_retry() {
    assert_https_only_initial_protocol_fatal(ProtocolError::InvalidField).await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_initial_invalid_cookie_is_terminal_without_retry() {
    assert_https_only_initial_protocol_fatal(ProtocolError::InvalidCookie).await;
}

async fn assert_https_only_reconnect_protocol_fatal(error: ProtocolError) {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Https),
        Plan::fail_with(TransportKind::Https, ClientError::Protocol(error)),
        Plan::open(TransportKind::Https),
    ]);
    let mut client = connect(TransportMode::HttpsOnly, Arc::clone(&factory))
        .await
        .unwrap();

    tokio::time::advance(Duration::from_millis(250)).await;
    let actual = client.send_ip(b"retry").await.unwrap_err();
    assert_protocol_error(&actual, error);
    assert_eq!(client.state(), ConnectionState::Closed);
    assert!(matches!(
        client.send_ip(b"must not retry").await,
        Err(ClientError::Closed)
    ));
    assert_eq!(
        factory.attempts(),
        [TransportKind::Https, TransportKind::Https]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_reconnect_invalid_field_is_terminal_without_retry() {
    assert_https_only_reconnect_protocol_fatal(ProtocolError::InvalidField).await;
}

#[tokio::test(flavor = "current_thread")]
async fn https_only_reconnect_invalid_cookie_is_terminal_without_retry() {
    assert_https_only_reconnect_protocol_fatal(ProtocolError::InvalidCookie).await;
}

async fn assert_auto_reconnect_protocol_fatal_latches_https(error: ProtocolError) {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::open(TransportKind::Udp),
        Plan::fail_with(TransportKind::Https, ClientError::Protocol(error)),
        Plan::open(TransportKind::Udp),
        Plan::open(TransportKind::Udp),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    factory.queue_send_error(0, ClientError::Closed);
    assert!(client.send_ip(b"udp failure").await.is_err());
    assert!(matches!(
        client.send_ip(b"candidate failure").await,
        Err(ClientError::Backpressure)
    ));
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https]
    );

    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp recovery").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    factory.queue_send_error(1, ClientError::Closed);
    assert!(client.send_ip(b"later udp failure").await.is_err());
    assert_eq!(client.state(), ConnectionState::Blocked);
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https, TransportKind::Udp]
    );

    tokio::time::advance(Duration::from_millis(250)).await;
    client.send_ip(b"udp remains latched").await.unwrap();
    assert_eq!(
        factory.attempts(),
        [
            TransportKind::Udp,
            TransportKind::Https,
            TransportKind::Udp,
            TransportKind::Udp
        ]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn auto_reconnect_invalid_field_latches_https_without_later_candidates() {
    assert_auto_reconnect_protocol_fatal_latches_https(ProtocolError::InvalidField).await;
}

#[tokio::test(flavor = "current_thread")]
async fn auto_reconnect_invalid_cookie_latches_https_without_later_candidates() {
    assert_auto_reconnect_protocol_fatal_latches_https(ProtocolError::InvalidCookie).await;
}

#[tokio::test(flavor = "current_thread")]
async fn fatal_https_setup_disables_https_retries_but_not_udp_recovery() {
    tokio::time::pause();
    let factory = FakeFactory::new([
        Plan::fail(TransportKind::Udp),
        Plan::fail_with(TransportKind::Https, ClientError::TlsHandshake),
        Plan::fail(TransportKind::Udp),
        Plan::open(TransportKind::Udp),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    assert_eq!(client.state(), ConnectionState::Blocked);

    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(client.send_ip(b"still blocked").await.is_err());
    assert_eq!(
        factory.attempts(),
        [TransportKind::Udp, TransportKind::Https, TransportKind::Udp]
    );

    tokio::time::advance(Duration::from_millis(500)).await;
    client.send_ip(b"recovered").await.unwrap();
    assert_eq!(client.state(), ConnectionState::UdpActive);
    assert_eq!(
        factory.attempts(),
        [
            TransportKind::Udp,
            TransportKind::Https,
            TransportKind::Udp,
            TransportKind::Udp
        ]
    );
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn retry_backoff_is_bounded_with_deterministic_jitter() {
    tokio::time::pause();
    let factory = FakeFactory::new([]);
    factory.with_jitter(Jitter::Full);
    let mut client = connect(TransportMode::UdpOnly, Arc::clone(&factory))
        .await
        .unwrap();
    let delays = [
        Duration::from_nanos(312_500_000),
        Duration::from_nanos(625_000_000),
        Duration::from_nanos(1_250_000_000),
        Duration::from_nanos(2_500_000_000),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ];

    for (index, delay) in delays.into_iter().enumerate() {
        let attempts = index + 1;
        assert_eq!(factory.attempts().len(), attempts);
        tokio::time::advance(delay - Duration::from_nanos(1)).await;
        assert!(client.send_ip(b"too early").await.is_err());
        assert_eq!(factory.attempts().len(), attempts);
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert!(client.send_ip(b"retry").await.is_err());
        assert_eq!(factory.attempts().len(), attempts + 1);
        assert_eq!(client.state(), ConnectionState::Blocked);
    }
    client.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn metrics_include_retired_and_active_transports() {
    let factory = FakeFactory::new([
        Plan::open(TransportKind::Udp),
        Plan::open(TransportKind::Https).with_packets([b"in".to_vec()]),
    ]);
    let mut client = connect(TransportMode::Auto, Arc::clone(&factory))
        .await
        .unwrap();
    client.send_ip(b"old").await.unwrap();
    assert_eq!(client.metrics().bytes_out, 3);
    factory.fail(0).await;

    assert_eq!(client.recv_ip().await.unwrap(), b"in");
    client.send_ip(b"new").await.unwrap();
    let metrics = client.metrics();
    assert_eq!(metrics.bytes_out, 6);
    assert_eq!(metrics.bytes_in, 2);
    assert_eq!(metrics.transport, TransportMode::Auto);
    client.close().await;
}

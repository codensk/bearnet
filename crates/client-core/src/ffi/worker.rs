use super::*;
use crate::{auto::NetworkFactory, TransportFactory};
use crate::{
    BearNetClient, ClientConfig, ClientError, ClientEvent, ClientMetrics, ConnectionState,
};
use std::{collections::VecDeque, thread, time::Duration};
use tokio::{
    runtime::Builder,
    sync::{mpsc, watch},
    time::{interval, sleep, MissedTickBehavior},
};

const PACKET_QUEUE: usize = 64;
const STATE_QUEUE: usize = 32;
const INITIAL_RETRY: Duration = Duration::from_millis(250);
const MAX_RETRY: Duration = Duration::from_secs(5);

fn is_active(state: u32) -> bool {
    matches!(state, UDP_ACTIVE | HTTPS_ACTIVE)
}

fn publish_state(events: &mut Events, state: ConnectionState) {
    let (state, code) = match state {
        ConnectionState::Connecting => (CONNECTING, OK),
        ConnectionState::UdpActive => (UDP_ACTIVE, OK),
        ConnectionState::HttpsActive => (HTTPS_ACTIVE, OK),
        ConnectionState::Reconnecting => (RECONNECTING, OK),
        ConnectionState::Blocked => (BLOCKED, CONNECTION_FAILED),
        ConnectionState::Closed => (CLOSED, CONNECTION_FAILED),
    };
    events.set_state(state, code);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Run,
    Stop,
}

enum Lifecycle {
    New(Box<ClientConfig>),
    Running {
        control: watch::Sender<Command>,
        packets: mpsc::Sender<(u64, Vec<u8>)>,
        thread: thread::JoinHandle<()>,
    },
    Stopped,
}

pub(super) struct Client {
    lifecycle: Mutex<Lifecycle>,
    events: Arc<Mutex<Events>>,
    mtu: usize,
    pub(super) bridge: Option<Arc<native_https::Bridge>>,
}

#[derive(Default)]
struct Events {
    generation: u64,
    current: Option<(u32, u32)>,
    states: VecDeque<(u32, u32)>,
    metrics: Option<ClientMetrics>,
    packets: VecDeque<Vec<u8>>,
    dropped: u64,
}

pub(super) enum Event {
    None,
    State(u32, u32),
    Metrics(ClientMetrics),
    Packet(Vec<u8>),
    BufferRequired(usize),
}

impl Events {
    fn set_state(&mut self, state: u32, code: u32) {
        if self.current == Some((state, code)) {
            return;
        }
        if !is_active(state) {
            self.packets.clear();
            self.metrics = None;
        }
        self.current = Some((state, code));
        if self.states.len() == STATE_QUEUE {
            self.states.pop_front();
        }
        self.states.push_back((state, code));
    }
}

impl Client {
    pub(super) fn new(config: ClientConfig, mtu: u32, native_https: bool) -> Self {
        Self {
            lifecycle: Mutex::new(Lifecycle::New(Box::new(config))),
            events: Arc::default(),
            mtu: mtu as usize,
            bridge: native_https.then(Arc::default),
        }
    }

    pub(super) fn start(&self) -> u32 {
        let mut lifecycle = self.lifecycle.lock().unwrap();
        let Lifecycle::New(config) = &*lifecycle else {
            return INVALID_STATE;
        };
        let config = (**config).clone();
        let (control, commands) = watch::channel(Command::Run);
        let (packets, outgoing) = mpsc::channel(PACKET_QUEUE);
        let events = Arc::clone(&self.events);
        let factory: Arc<dyn TransportFactory> = match &self.bridge {
            Some(bridge) => Arc::new(native_https::Factory(Arc::clone(bridge))),
            None => Arc::new(NetworkFactory),
        };
        events.lock().unwrap().set_state(CONNECTING, OK);
        let thread = thread::Builder::new()
            .name("bearnet-ffi".into())
            .spawn(move || {
                let result = status(|| {
                    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
                        return INTERNAL_ERROR;
                    };
                    runtime.block_on(run(config, factory, &events, commands, outgoing));
                    OK
                });
                events.lock().unwrap().set_state(CLOSED, result);
            });
        match thread {
            Ok(thread) => {
                *lifecycle = Lifecycle::Running {
                    control,
                    packets,
                    thread,
                };
                OK
            }
            Err(_) => {
                self.events
                    .lock()
                    .unwrap()
                    .set_state(BLOCKED, INTERNAL_ERROR);
                INTERNAL_ERROR
            }
        }
    }

    pub(super) fn stop(&self) -> u32 {
        let mut lifecycle = self.lifecycle.lock().unwrap();
        match std::mem::replace(&mut *lifecycle, Lifecycle::Stopped) {
            Lifecycle::Running {
                control, thread, ..
            } => {
                control.send_replace(Command::Stop);
                if thread.join().is_err() {
                    return INTERNAL_ERROR;
                }
            }
            Lifecycle::New(_) => self.events.lock().unwrap().set_state(CLOSED, OK),
            Lifecycle::Stopped => {}
        }
        OK
    }

    pub(super) fn network_changed(&self) -> u32 {
        let lifecycle = self.lifecycle.lock().unwrap();
        let Lifecycle::Running { control, .. } = &*lifecycle else {
            return INVALID_STATE;
        };
        let mut events = self.events.lock().unwrap();
        if control.receiver_count() == 0 || events.current.is_some_and(|(state, _)| state == CLOSED)
        {
            return INVALID_STATE;
        }
        events.generation += 1;
        events.set_state(RECONNECTING, OK);
        control.send_replace(Command::Run);
        OK
    }

    pub(super) fn write_packet(&self, bytes: &[u8]) -> u32 {
        if bytes.len() > self.mtu {
            return INVALID_ARGUMENT;
        }
        let lifecycle = self.lifecycle.lock().unwrap();
        let Lifecycle::Running { packets, .. } = &*lifecycle else {
            return INVALID_STATE;
        };
        let mut events = self.events.lock().unwrap();
        if !events
            .current
            .is_some_and(|(state, code)| is_active(state) && code == OK)
        {
            return INVALID_STATE;
        }
        let result = match packets.try_reserve() {
            Ok(permit) => {
                permit.send((events.generation, bytes.to_vec()));
                OK
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                events.dropped = events.dropped.saturating_add(1);
                QUEUE_FULL
            }
            Err(mpsc::error::TrySendError::Closed(_)) => INVALID_STATE,
        };
        result
    }

    pub(super) fn read_event(&self, capacity: usize) -> Event {
        let mut events = self.events.lock().unwrap();
        if let Some((state, code)) = events.states.pop_front() {
            return Event::State(state, code);
        }
        if let Some(mut metrics) = events.metrics.take() {
            metrics.packets_lost = metrics.packets_lost.saturating_add(events.dropped);
            return Event::Metrics(metrics);
        }
        match events.packets.front() {
            Some(packet) if packet.len() > capacity => Event::BufferRequired(packet.len()),
            Some(_) => Event::Packet(events.packets.pop_front().unwrap()),
            None => Event::None,
        }
    }
}

async fn run(
    config: ClientConfig,
    factory: Arc<dyn TransportFactory>,
    events: &Mutex<Events>,
    mut commands: watch::Receiver<Command>,
    mut outgoing: mpsc::Receiver<(u64, Vec<u8>)>,
) {
    let mut retry = INITIAL_RETRY;
    let mut retired = ClientMetrics::empty(config.mode);
    loop {
        if *commands.borrow_and_update() == Command::Stop {
            return;
        }
        let generation = events.lock().unwrap().generation;
        let transport = tokio::select! {
            biased;
            _ = commands.changed() => continue,
            result = BearNetClient::connect_with_factory(config.clone(), Arc::clone(&factory)) => result,
        };
        if let Ok(mut client) = transport {
            retry = INITIAL_RETRY;
            // Writes stay paused until the new transport is authenticated.
            while outgoing.try_recv().is_ok() {}
            let current = {
                let mut events = events.lock().unwrap();
                let current = events.generation == generation;
                if current {
                    publish_state(&mut events, client.state());
                }
                current
            };
            if !current {
                client.close().await;
                continue;
            }
            drive(
                &mut client,
                events,
                generation,
                &mut commands,
                &mut outgoing,
                retired,
            )
            .await;
            retired.absorb(client.metrics());
            client.close().await;
        }

        if commands.has_changed().unwrap_or(true) {
            retry = INITIAL_RETRY;
            continue;
        }
        {
            let mut events = events.lock().unwrap();
            if events.generation != generation {
                continue;
            }
            events.set_state(BLOCKED, CONNECTION_FAILED);
        }
        tokio::select! {
            _ = commands.changed() => retry = INITIAL_RETRY,
            _ = sleep(retry) => retry = (retry * 2).min(MAX_RETRY),
        }
        let mut events = events.lock().unwrap();
        if *commands.borrow() == Command::Run {
            events.set_state(RECONNECTING, OK);
        }
    }
}

async fn drive(
    client: &mut BearNetClient,
    events: &Mutex<Events>,
    generation: u64,
    commands: &mut watch::Receiver<Command>,
    outgoing: &mut mpsc::Receiver<(u64, Vec<u8>)>,
    retired: ClientMetrics,
) {
    let mut metrics_tick = interval(Duration::from_millis(250));
    metrics_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // Keep the control signal unseen so the outer loop can distinguish a network change from failure.
    let mut signal = commands.clone();
    let mut states = client.subscribe();
    loop {
        tokio::select! {
            _ = signal.changed() => return,
            result = states.changed() => {
                if result.is_err() {
                    return;
                }
                let ClientEvent::StateChanged(state) = *states.borrow_and_update();
                let mut events = events.lock().unwrap();
                if events.generation != generation {
                    return;
                }
                if state != ConnectionState::Closed {
                    publish_state(&mut events, state);
                }
            }
            result = client.recv_ip() => {
                let Ok(packet) = result else {
                    if client.state() == ConnectionState::Closed { return; }
                    continue;
                };
                let mut events = events.lock().unwrap();
                if events.generation != generation {
                    return;
                }
                publish_state(&mut events, client.state());
                if events.packets.len() < PACKET_QUEUE && packet.len() <= MAX_PACKET {
                    events.packets.push_back(packet);
                } else {
                    events.dropped = events.dropped.saturating_add(1);
                }
            }
            request = outgoing.recv() => {
                let Some((epoch, packet)) = request else { return };
                if epoch != generation || signal.has_changed().unwrap_or(true) {
                    return;
                }
                if !matches!(client.state(), ConnectionState::UdpActive | ConnectionState::HttpsActive) {
                    continue;
                }
                match client.send_ip(&packet).await {
                    Ok(()) => {},
                    Err(ClientError::Backpressure) => {
                        let mut events = events.lock().unwrap();
                        events.dropped = events.dropped.saturating_add(1);
                    }
                    Err(_) if client.state() == ConnectionState::Closed => return,
                    Err(_) => {},
                }
            }
            _ = metrics_tick.tick() => {
                let mut events = events.lock().unwrap();
                if events.generation != generation {
                    return;
                }
                events.metrics = Some(retired.merged(client.metrics()));
            }
        }
    }
}

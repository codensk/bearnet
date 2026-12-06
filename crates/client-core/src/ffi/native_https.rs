use super::*;
use crate::{
    auto::NetworkFactory,
    metrics::SharedMetrics,
    transport::{perform_handshake, SessionIo, MAX_DATAGRAM_LEN},
    ClientConfig, ClientError, HttpsTransport, TransportFactory, TransportFuture, TransportKind,
};
use async_trait::async_trait;
use std::{collections::VecDeque, net::SocketAddr, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::timeout,
};

const FRAME_QUEUE: usize = 32;
const OPEN_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) const OPEN: u32 = 1;
pub(super) const SEND: u32 = 2;
pub(super) const CLOSE: u32 = 3;
pub(super) const READY: u32 = 1;
pub(super) const DISCONNECTED: u32 = 2;
pub(super) const BAD_PIN: u32 = 3;
pub(super) const BAD_UPGRADE: u32 = 4;
pub(super) const BAD_TLS: u32 = 5;

#[derive(Default)]
pub(super) struct Bridge {
    state: Mutex<BridgeState>,
}

#[derive(Default)]
struct BridgeState {
    next: u64,
    connection: Option<Connection>,
    events: VecDeque<WireEvent>,
}

struct Connection {
    id: u64,
    status: watch::Sender<u32>,
    frames: mpsc::Sender<Vec<u8>>,
}

pub(super) struct WireEvent {
    pub id: u64,
    pub kind: u32,
    pub frame: Vec<u8>,
}

pub(super) struct Factory(pub Arc<Bridge>);

impl TransportFactory for Factory {
    fn connect(self: Arc<Self>, kind: TransportKind, config: ClientConfig) -> TransportFuture {
        if kind == TransportKind::Udp {
            return Arc::new(NetworkFactory).connect(kind, config);
        }
        Box::pin(async move {
            let metrics = Arc::new(SharedMetrics::new_https(config.mode));
            let mut io = self.0.open(config.server_addr)?;
            timeout(OPEN_TIMEOUT, io.ready())
                .await
                .map_err(|_| ClientError::ConnectTimeout)??;
            let handshake = perform_handshake(
                &mut io,
                config.server_addr,
                &config.profile,
                &metrics,
                crate::TransportKind::Https,
            )
            .await?;
            Ok(Box::new(HttpsTransport::from_session(
                config, metrics, io, handshake,
            )?) as Box<dyn crate::Transport>)
        })
    }

    fn jitter(&self, upper: Duration) -> Duration {
        NetworkFactory.jitter(upper)
    }
}

impl Bridge {
    fn open(self: &Arc<Self>, path: SocketAddr) -> crate::Result<NativeIo> {
        let mut state = self.state.lock().unwrap();
        if state.connection.is_some() {
            return Err(ClientError::Closed);
        }
        state.next = state.next.checked_add(1).ok_or(ClientError::Closed)?;
        let id = state.next;
        let (status, changes) = watch::channel(0);
        let (frames, incoming) = mpsc::channel(FRAME_QUEUE);
        // The new ID supersedes an unconsumed close notification.
        state.events.clear();
        state.events.push_back(WireEvent {
            id,
            kind: OPEN,
            frame: Vec::new(),
        });
        state.connection = Some(Connection { id, status, frames });
        Ok(NativeIo {
            id,
            bridge: Arc::clone(self),
            path,
            changes,
            incoming,
        })
    }

    pub fn read(&self, capacity: usize) -> Result<Option<WireEvent>, u32> {
        let mut state = self.state.lock().unwrap();
        if state
            .events
            .front()
            .is_some_and(|event| event.frame.len() > capacity)
        {
            return Err(BUFFER_TOO_SMALL);
        }
        Ok(state.events.pop_front())
    }

    pub fn update(&self, id: u64, status: u32) -> u32 {
        if !(READY..=BAD_TLS).contains(&status) {
            return INVALID_ARGUMENT;
        }
        let state = self.state.lock().unwrap();
        let Some(connection) = state
            .connection
            .as_ref()
            .filter(|connection| connection.id == id)
        else {
            return INVALID_STATE;
        };
        let previous = *connection.status.borrow();
        if previous > READY || previous == status {
            return INVALID_STATE;
        }
        connection.status.send_replace(status);
        OK
    }

    pub fn receive(&self, id: u64, frame: &[u8]) -> u32 {
        let state = self.state.lock().unwrap();
        let Some(connection) = state
            .connection
            .as_ref()
            .filter(|connection| connection.id == id)
        else {
            return INVALID_STATE;
        };
        if *connection.status.borrow() != READY {
            return INVALID_STATE;
        }
        let result = match connection.frames.try_reserve() {
            Ok(permit) => {
                permit.send(frame.to_vec());
                OK
            }
            Err(mpsc::error::TrySendError::Full(_)) => QUEUE_FULL,
            Err(mpsc::error::TrySendError::Closed(_)) => INVALID_STATE,
        };
        result
    }
}

struct NativeIo {
    id: u64,
    bridge: Arc<Bridge>,
    path: SocketAddr,
    changes: watch::Receiver<u32>,
    incoming: mpsc::Receiver<Vec<u8>>,
}

impl NativeIo {
    async fn ready(&mut self) -> crate::Result<()> {
        let status = *self
            .changes
            .wait_for(|status| *status != 0)
            .await
            .map_err(|_| ClientError::Closed)?;
        if status == READY {
            Ok(())
        } else {
            Err(error(status))
        }
    }
}

fn error(status: u32) -> ClientError {
    match status {
        BAD_PIN => ClientError::CertificatePinMismatch,
        BAD_UPGRADE => ClientError::WebSocketHandshake,
        BAD_TLS => ClientError::TlsHandshake,
        DISCONNECTED => ClientError::Closed,
        _ => ClientError::Closed,
    }
}

#[async_trait]
impl SessionIo for NativeIo {
    async fn send_to(&mut self, frame: &[u8], _target: SocketAddr) -> crate::Result<usize> {
        let status = *self.changes.borrow();
        if status != READY {
            return Err(error(status));
        }
        let mut state = self.bridge.state.lock().unwrap();
        if state.events.len() >= FRAME_QUEUE {
            return Err(ClientError::Backpressure);
        }
        state.events.push_back(WireEvent {
            id: self.id,
            kind: SEND,
            frame: frame.to_vec(),
        });
        Ok(frame.len())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> crate::Result<(usize, SocketAddr)> {
        tokio::select! {
            biased;
            status = self.changes.wait_for(|status| *status > READY) => {
                Err(status.map_or(ClientError::Closed, |status| error(*status)))
            }
            frame = self.incoming.recv() => {
                let frame = frame.ok_or(ClientError::Closed)?;
                if frame.len() > buffer.len() || frame.len() > MAX_DATAGRAM_LEN { return Err(ClientError::Closed); }
                buffer[..frame.len()].copy_from_slice(&frame);
                Ok((frame.len(), self.path))
            }
        }
    }
}

impl Drop for NativeIo {
    fn drop(&mut self) {
        let mut state = self.bridge.state.lock().unwrap();
        state.connection = None;
        state.events.clear();
        state.events.push_back(WireEvent {
            id: self.id,
            kind: CLOSE,
            frame: Vec::new(),
        });
    }
}

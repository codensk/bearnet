use crate::TransportMode;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const NO_RTT: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientMetrics {
    /// Latest heuristic path RTT, sampled at most once per outbound datagram.
    /// This is not a delivery acknowledgement or an exact round-trip measurement.
    pub rtt: Option<Duration>,
    pub handshake_rtt: Option<Duration>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Exact local send/ingress-drop count. Network gaps and reordering are not included.
    pub packets_lost: u64,
    pub reconnects: u64,
    pub transport: TransportMode,
}

pub(crate) struct SharedMetrics {
    rtt_nanos: AtomicU64,
    handshake_rtt_nanos: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    packets_lost: AtomicU64,
    reconnects: AtomicU64,
    transport: TransportMode,
}

impl SharedMetrics {
    pub(crate) fn new(transport: TransportMode) -> Self {
        Self {
            rtt_nanos: AtomicU64::new(NO_RTT),
            handshake_rtt_nanos: AtomicU64::new(NO_RTT),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            packets_lost: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
            transport,
        }
    }

    pub(crate) fn record_handshake_rtt(&self, rtt: Duration) {
        self.handshake_rtt_nanos
            .store(duration_nanos(rtt), Ordering::Relaxed);
        self.record_rtt(rtt);
    }

    pub(crate) fn record_rtt(&self, rtt: Duration) {
        self.rtt_nanos.store(duration_nanos(rtt), Ordering::Relaxed);
    }

    pub(crate) fn add_bytes_in(&self, bytes: usize) {
        self.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn add_bytes_out(&self, bytes: usize) {
        self.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn add_packets_lost(&self, packets: u64) {
        self.packets_lost.fetch_add(packets, Ordering::Relaxed);
    }

    pub(crate) fn add_reconnect(&self) {
        self.reconnects.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> ClientMetrics {
        ClientMetrics {
            rtt: load_duration(&self.rtt_nanos),
            handshake_rtt: load_duration(&self.handshake_rtt_nanos),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            packets_lost: self.packets_lost.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            transport: self.transport,
        }
    }
}

fn duration_nanos(duration: Duration) -> u64 {
    duration.as_nanos().try_into().unwrap_or(NO_RTT - 1)
}

fn load_duration(value: &AtomicU64) -> Option<Duration> {
    match value.load(Ordering::Relaxed) {
        NO_RTT => None,
        nanos => Some(Duration::from_nanos(nanos)),
    }
}

use crate::TransportMode;
use bearnet_protocol::{QuotaUsage, Session};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const NO_RTT: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientMetrics {
    /// Latest authenticated telemetry RTT or application-reply heuristic metric.
    /// Application-reply heuristics are not delivery acknowledgements or congestion feedback.
    pub rtt: Option<Duration>,
    pub path_rtt: Option<Duration>,
    pub handshake_rtt: Option<Duration>,
    pub tls_handshake_rtt: Option<Duration>,
    pub websocket_reconnects: u64,
    pub certificate_pin_failures: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub udp_datagrams_in: u64,
    pub udp_datagrams_out: u64,
    pub pacing_rate_bytes_per_second: u64,
    /// Exact local send/ingress-drop count. Network gaps and reordering are not included.
    pub packets_lost: u64,
    pub reconnects: u64,
    pub transport: TransportMode,
    pub quota: Option<QuotaUsage>,
}

impl ClientMetrics {
    pub(crate) fn empty(transport: TransportMode) -> Self {
        Self {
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
            transport,
            quota: None,
        }
    }

    pub(crate) fn absorb(&mut self, retired: Self) {
        *self = self.merged(retired);
    }

    pub(crate) fn merged(&self, newer: Self) -> Self {
        Self {
            rtt: newer.rtt.or(self.rtt),
            path_rtt: newer.path_rtt,
            handshake_rtt: newer.handshake_rtt.or(self.handshake_rtt),
            tls_handshake_rtt: newer.tls_handshake_rtt.or(self.tls_handshake_rtt),
            websocket_reconnects: self
                .websocket_reconnects
                .saturating_add(newer.websocket_reconnects),
            certificate_pin_failures: self
                .certificate_pin_failures
                .saturating_add(newer.certificate_pin_failures),
            bytes_in: self.bytes_in.saturating_add(newer.bytes_in),
            bytes_out: self.bytes_out.saturating_add(newer.bytes_out),
            udp_datagrams_in: self.udp_datagrams_in.saturating_add(newer.udp_datagrams_in),
            udp_datagrams_out: self
                .udp_datagrams_out
                .saturating_add(newer.udp_datagrams_out),
            pacing_rate_bytes_per_second: newer.pacing_rate_bytes_per_second,
            packets_lost: self.packets_lost.saturating_add(newer.packets_lost),
            reconnects: self.reconnects.saturating_add(newer.reconnects),
            transport: self.transport,
            quota: newer.quota,
        }
    }
}

pub(crate) struct SharedMetrics {
    rtt_nanos: AtomicU64,
    path_rtt_nanos: AtomicU64,
    handshake_rtt_nanos: AtomicU64,
    tls_handshake_rtt_nanos: AtomicU64,
    websocket_reconnects: AtomicU64,
    certificate_pin_failures: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    udp_datagrams_in: AtomicU64,
    udp_datagrams_out: AtomicU64,
    pacing_rate_bytes_per_second: AtomicU64,
    packets_lost: AtomicU64,
    reconnects: AtomicU64,
    transport: TransportMode,
    count_udp_datagrams: bool,
    quota: Mutex<Option<(QuotaUsage, Instant)>>,
}

impl SharedMetrics {
    pub(crate) fn new(transport: TransportMode) -> Self {
        Self::with_datagram_accounting(transport, true)
    }

    pub(crate) fn new_https(transport: TransportMode) -> Self {
        Self::with_datagram_accounting(transport, false)
    }

    fn with_datagram_accounting(transport: TransportMode, count_udp_datagrams: bool) -> Self {
        Self {
            rtt_nanos: AtomicU64::new(NO_RTT),
            path_rtt_nanos: AtomicU64::new(NO_RTT),
            handshake_rtt_nanos: AtomicU64::new(NO_RTT),
            tls_handshake_rtt_nanos: AtomicU64::new(NO_RTT),
            websocket_reconnects: AtomicU64::new(0),
            certificate_pin_failures: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            udp_datagrams_in: AtomicU64::new(0),
            udp_datagrams_out: AtomicU64::new(0),
            pacing_rate_bytes_per_second: AtomicU64::new(0),
            packets_lost: AtomicU64::new(0),
            reconnects: AtomicU64::new(0),
            transport,
            count_udp_datagrams,
            quota: Mutex::new(None),
        }
    }

    pub(crate) fn record_handshake_rtt(&self, rtt: Duration) {
        self.handshake_rtt_nanos
            .store(duration_nanos(rtt), Ordering::Relaxed);
        self.path_rtt_nanos.store(NO_RTT, Ordering::Relaxed);
        self.record_rtt(rtt);
    }

    pub(crate) fn set_quota(&self, quota: Option<QuotaUsage>) {
        *self.quota.lock().unwrap() = quota.map(|usage| (usage, crate::transport::now()));
    }

    pub(crate) fn record_rtt(&self, rtt: Duration) {
        self.rtt_nanos.store(duration_nanos(rtt), Ordering::Relaxed);
    }

    pub(crate) fn record_path_rtt(&self, rtt: Duration) {
        self.path_rtt_nanos
            .store(duration_nanos(rtt), Ordering::Relaxed);
        self.record_rtt(rtt);
    }

    pub(crate) fn record_tls_handshake_rtt(&self, rtt: Duration) {
        self.tls_handshake_rtt_nanos
            .store(duration_nanos(rtt), Ordering::Relaxed);
    }

    pub(crate) fn add_websocket_reconnect(&self) {
        self.websocket_reconnects.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add_certificate_pin_failure(&self) {
        self.certificate_pin_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add_bytes_in(&self, bytes: usize) {
        self.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
        if self.count_udp_datagrams {
            self.udp_datagrams_in.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_bytes_out(&self, bytes: usize) {
        self.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
        if self.count_udp_datagrams {
            self.udp_datagrams_out.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_pacing_rate(&self, bytes_per_second: u64) {
        self.pacing_rate_bytes_per_second
            .store(bytes_per_second, Ordering::Relaxed);
    }

    pub(crate) fn refresh_pacing_rate(&self, session: &Session) {
        self.record_pacing_rate(session.congestion().rate_bytes_per_second());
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
            path_rtt: load_duration(&self.path_rtt_nanos),
            handshake_rtt: load_duration(&self.handshake_rtt_nanos),
            tls_handshake_rtt: load_duration(&self.tls_handshake_rtt_nanos),
            websocket_reconnects: self.websocket_reconnects.load(Ordering::Relaxed),
            certificate_pin_failures: self.certificate_pin_failures.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            udp_datagrams_in: self.udp_datagrams_in.load(Ordering::Relaxed),
            udp_datagrams_out: self.udp_datagrams_out.load(Ordering::Relaxed),
            pacing_rate_bytes_per_second: self.pacing_rate_bytes_per_second.load(Ordering::Relaxed),
            packets_lost: self.packets_lost.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
            transport: self.transport,
            quota: self.quota.lock().unwrap().and_then(|(quota, at)| {
                (crate::transport::now().saturating_duration_since(at) < Duration::from_secs(15))
                    .then_some(quota)
            }),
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

#[cfg(test)]
mod tests {
    use super::*;
    use bearnet_protocol::{HandshakeActivation, HandshakeOutput, ProfileId, PublicKey, SessionId};
    use std::time::Instant;
    use uuid::Uuid;

    fn session() -> Session {
        Session::new(
            HandshakeOutput {
                session_id: SessionId(7),
                send_key: [0x11; 32],
                receive_key: [0x22; 32],
                profile_id: ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
                client_public_key: PublicKey::from_bytes([0x33; 32]),
                registry_generation: 0,
                activation: HandshakeActivation::ClientReady,
            },
            Instant::now(),
        )
    }

    #[test]
    fn pacing_metric_is_refreshed_from_live_session_state() {
        let mut session = session();
        let metrics = SharedMetrics::new(TransportMode::UdpOnly);
        metrics.refresh_pacing_rate(&session);
        assert_eq!(
            metrics.snapshot().pacing_rate_bytes_per_second,
            4 * 1024 * 1024
        );

        session.congestion_mut().on_loss(Instant::now());
        metrics.refresh_pacing_rate(&session);
        assert_eq!(
            metrics.snapshot().pacing_rate_bytes_per_second,
            2 * 1024 * 1024
        );
    }

    #[test]
    fn byte_accounting_also_counts_each_udp_datagram_once() {
        let metrics = SharedMetrics::new(TransportMode::UdpOnly);
        metrics.add_bytes_in(48);
        metrics.add_bytes_in(52);
        metrics.add_bytes_out(96);

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.bytes_in, 100);
        assert_eq!(snapshot.bytes_out, 96);
        assert_eq!(snapshot.udp_datagrams_in, 2);
        assert_eq!(snapshot.udp_datagrams_out, 1);
        metrics.record_pacing_rate(6_400);
        assert_eq!(metrics.snapshot().pacing_rate_bytes_per_second, 6_400);
    }

    #[test]
    fn https_in_auto_mode_does_not_count_websocket_messages_as_udp() {
        let metrics = SharedMetrics::new_https(TransportMode::Auto);
        metrics.add_bytes_in(48);
        metrics.add_bytes_out(96);

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.bytes_in, 48);
        assert_eq!(snapshot.bytes_out, 96);
        assert_eq!(snapshot.udp_datagrams_in, 0);
        assert_eq!(snapshot.udp_datagrams_out, 0);
        assert_eq!(snapshot.transport, TransportMode::Auto);
    }
}

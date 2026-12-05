use crate::{
    config::{ConfigError, PublicConfig, ServerConfig},
    metrics::{Metrics, ServerMetrics},
    session_table::{SessionTable, SessionTableError},
};
use bearnet_control_client::{DataPlaneEventCounters, SessionTransport};
use bearnet_protocol::{
    CookiePolicy, DataFrame, HandshakeOutput, IdentityKeyPair, ProfileId, SessionEvent, SessionId,
    SessionLimits,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Instant,
};
use tokio::{
    sync::{mpsc, Mutex},
    time::Instant as TokioInstant,
};

#[derive(Clone)]
pub struct Forwarder {
    table: SessionTable,
    metrics: Arc<Metrics>,
    public: Arc<RwLock<Arc<PublicConfig>>>,
    identity: Arc<IdentityKeyPair>,
    cookie_policy: CookiePolicy,
    session_limits: SessionLimits,
    tun_sink: mpsc::Sender<Vec<u8>>,
    udp_sink: mpsc::Sender<OutboundDatagram>,
    relay_udp_sink: Option<mpsc::Sender<OutboundDatagram>>,
    control: Arc<Mutex<()>>,
    transport: SessionTransport,
    metrics_source_id: uuid::Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundDatagram {
    pub peer: SocketAddr,
    pub bytes: Vec<u8>,
    pub not_before: Option<TokioInstant>,
    pub handshake: bool,
    pub cookie_challenge: bool,
    pub response_source: Option<IpAddr>,
}

pub type ForwarderParts = (
    Forwarder,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<OutboundDatagram>,
);

impl Forwarder {
    pub fn new(config: ServerConfig) -> Result<ForwarderParts, ConfigError> {
        Self::new_with_transport(config, SessionTransport::Udp)
    }

    pub(crate) fn new_with_transport(
        config: ServerConfig,
        transport: SessionTransport,
    ) -> Result<ForwarderParts, ConfigError> {
        let (forwarder, tun_rx, udp_rx, _) = Self::new_inner(config, transport, false)?;
        Ok((forwarder, tun_rx, udp_rx))
    }

    pub(crate) fn new_dual(
        config: ServerConfig,
    ) -> Result<
        (
            Forwarder,
            mpsc::Receiver<Vec<u8>>,
            mpsc::Receiver<OutboundDatagram>,
            mpsc::Receiver<OutboundDatagram>,
        ),
        ConfigError,
    > {
        let (forwarder, tun_rx, udp_rx, relay_rx) =
            Self::new_inner(config, SessionTransport::Udp, true)?;
        Ok((
            forwarder,
            tun_rx,
            udp_rx,
            relay_rx.expect("dual forwarder always has a relay receiver"),
        ))
    }

    fn new_inner(
        config: ServerConfig,
        transport: SessionTransport,
        dual: bool,
    ) -> Result<
        (
            Forwarder,
            mpsc::Receiver<Vec<u8>>,
            mpsc::Receiver<OutboundDatagram>,
            Option<mpsc::Receiver<OutboundDatagram>>,
        ),
        ConfigError,
    > {
        config.validate()?;
        let (tun_sink, tun_rx) = mpsc::channel(config.queue_capacity.get());
        let (udp_sink, udp_rx) = mpsc::channel(config.queue_capacity.get());
        let (relay_udp_sink, relay_rx) = if dual {
            let (sender, receiver) = mpsc::channel(config.queue_capacity.get());
            (Some(sender), Some(receiver))
        } else {
            (None, None)
        };
        let table = match &config.control {
            Some(control) => SessionTable::with_control_and_transport(
                config.shard_count,
                control.clone(),
                transport,
            ),
            None => SessionTable::new(config.shard_count),
        };
        let forwarder = Self {
            metrics: Arc::new(Metrics::new(config.shard_count.get())),
            public: Arc::new(RwLock::new(Arc::clone(&config.public))),
            identity: Arc::clone(&config.identity),
            cookie_policy: config.cookie_policy,
            session_limits: config.session_limits,
            table,
            tun_sink,
            udp_sink,
            relay_udp_sink,
            control: Arc::new(Mutex::new(())),
            transport,
            metrics_source_id: uuid::Uuid::new_v4(),
        };
        Ok((forwarder, tun_rx, udp_rx, relay_rx))
    }

    pub fn table(&self) -> &SessionTable {
        &self.table
    }

    pub fn metrics(&self) -> ServerMetrics {
        self.metrics.refresh()
    }

    pub(crate) fn aggregate_metrics(&self) {
        self.metrics.aggregate();
    }

    pub(crate) fn identity(&self) -> Arc<IdentityKeyPair> {
        Arc::clone(&self.identity)
    }

    pub(crate) fn public_config(&self) -> Arc<PublicConfig> {
        Arc::clone(
            &self
                .public
                .read()
                .expect("public configuration lock poisoned"),
        )
    }

    pub(crate) fn cookie_policy(&self) -> CookiePolicy {
        self.cookie_policy
    }

    pub(crate) async fn frame_shard(&self, session_id: SessionId) -> usize {
        self.table
            .lookup(session_id)
            .await
            .map(|entry| entry.home_shard)
            .unwrap_or_else(|| self.table.shard_index(session_id))
    }

    pub(crate) fn handshake_shard(&self, profile_id: ProfileId, session_id: SessionId) -> usize {
        self.table
            .profile_shard(profile_id)
            .unwrap_or_else(|| self.table.shard_index(session_id))
    }

    pub(crate) async fn tun_shard(&self, packet: &[u8]) -> usize {
        let Some(info) = ip_packet_info(packet) else {
            return 0;
        };
        self.table
            .route(info.destination)
            .await
            .map(|entry| entry.home_shard)
            .unwrap_or_else(|| self.table.address_shard_index(info.destination))
    }

    pub(crate) fn record_queue_drop(&self, shard: usize) {
        self.metrics
            .shard(shard)
            .queue_drops
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn record_handshake_error(&self) {
        self.metrics
            .shard(0)
            .handshake_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) async fn report_event_metrics(&self) {
        let Some(client) = self.table.control_client() else {
            return;
        };
        let metrics = self.metrics.refresh();
        let _ = client
            .report_events(DataPlaneEventCounters {
                source_id: self.metrics_source_id,
                transport: self.transport,
                reconnects: metrics.reconnects,
                handshake_errors: metrics.handshake_errors,
            })
            .await;
    }

    pub(crate) fn queue_response_with_transport(
        &self,
        shard: usize,
        peer: SocketAddr,
        bytes: Vec<u8>,
        transport: SessionTransport,
        cookie_challenge: bool,
        response_source: Option<IpAddr>,
    ) {
        let response = OutboundDatagram {
            peer,
            bytes,
            not_before: None,
            handshake: true,
            cookie_challenge,
            response_source,
        };
        if self.sink(transport).try_send(response).is_err() {
            self.record_queue_drop(shard);
            crate::report_handshake_rejection("response-queue");
        } else {
            crate::report_handshake_transition(
                crate::HandshakeTransition::HandshakeResponseQueued,
                transport,
            );
        }
    }

    fn sink(&self, transport: SessionTransport) -> &mpsc::Sender<OutboundDatagram> {
        match transport {
            SessionTransport::Https => self.relay_udp_sink.as_ref().unwrap_or(&self.udp_sink),
            SessionTransport::Udp => &self.udp_sink,
        }
    }

    pub async fn accept_handshake(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<SessionId, SessionTableError> {
        self.accept_handshake_with_transport(output, peer, now, self.transport, None)
            .await
    }

    pub(crate) async fn accept_handshake_with_transport(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        now: Instant,
        transport: SessionTransport,
        response_source: Option<IpAddr>,
    ) -> Result<SessionId, SessionTableError> {
        let _control = self.control.lock().await;
        let profile_id = output.profile_id;
        let public = self.public_config();
        if public.generation != output.registry_generation {
            return Err(SessionTableError::Revoked);
        }
        let profile = public
            .profile(profile_id)
            .filter(|profile| profile.public_key == output.client_public_key)
            .cloned()
            .ok_or(SessionTableError::Revoked)?;
        let reconnect = self.table.active_session_id(profile_id).await.is_some();
        let result = self
            .table
            .accept_with_transport(
                output,
                peer,
                profile.tunnel_ips,
                self.session_limits,
                now,
                transport,
                response_source,
            )
            .await;
        let counters = self.metrics.shard(0);
        match result {
            Ok(session_id) => {
                if reconnect {
                    counters
                        .reconnects
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(session_id)
            }
            Err(error) => {
                counters
                    .handshake_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(error)
            }
        }
    }

    pub async fn apply_public_config(&self, public: PublicConfig) -> Result<(), ConfigError> {
        self.apply_config(public, None).await
    }

    pub(crate) async fn apply_runtime_config(
        &self,
        public: PublicConfig,
        revision: u64,
    ) -> Result<(), ConfigError> {
        self.apply_config(public, Some(revision)).await
    }

    async fn apply_config(
        &self,
        mut public: PublicConfig,
        revision: Option<u64>,
    ) -> Result<(), ConfigError> {
        let _control = self.control.lock().await;
        let previous = self.public_config();
        public.generation = match revision {
            Some(revision) => revision,
            None => previous
                .generation
                .checked_add(1)
                .ok_or(ConfigError::RegistryGenerationExhausted)?,
        };
        let changed = previous
            .profiles()
            .filter(|profile| public.profile(profile.id) != Some(profile))
            .map(|profile| profile.id)
            .collect::<Vec<_>>();
        *self
            .public
            .write()
            .expect("public configuration lock poisoned") = Arc::new(public);
        for profile_id in changed {
            if self.table.remove_profile(profile_id).await {
                let counters = self.metrics.shard(0);
                counters
                    .revoked_sessions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(())
    }

    pub async fn handle_frame(&self, source: SocketAddr, frame: &DataFrame, now: Instant) {
        let counters = self.metrics.shard(self.table.shard_index(frame.session_id));
        counters
            .udp_packets_in
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counters.udp_bytes_in.fetch_add(
            (16 + frame.ciphertext.len()) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        let Some(entry) = self.table.lookup(frame.session_id).await else {
            counters
                .invalid_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let mut state = entry.state.lock().await;
        if state.revoked {
            counters
                .invalid_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        let previous = state.session.session_id();
        let event = match state.session.open_data(frame, now) {
            Ok(event) => event,
            Err(_) => {
                counters
                    .invalid_frames
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
        };
        if matches!(&event, SessionEvent::IpPacket(_)) && entry.control_blocked() {
            return;
        }
        state.peer = source;
        if !self
            .table
            .activate(&entry, &mut state, frame.session_id, previous, now)
            .await
        {
            counters
                .invalid_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        match event {
            SessionEvent::Keepalive(_) => {
                counters
                    .keepalives_in
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            SessionEvent::IpPacket(packet) => {
                let Some(info) = ip_packet_info(&packet) else {
                    counters
                        .malformed_inner_packets
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                };
                if state.tunnel_ips.is_empty() || !state.tunnel_ips.contains(&info.source) {
                    counters
                        .invalid_frames
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                let packet_len = packet.len() as u64;
                match self.tun_sink.try_send(packet) {
                    Ok(()) => {
                        entry.record_ip_in(packet_len);
                        counters
                            .tun_packets_out
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        counters
                            .tun_bytes_out
                            .fetch_add(packet_len, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) => {
                        counters
                            .queue_drops
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            SessionEvent::Ping(probe) => {
                let frame = match state.session.seal_pong(probe, now) {
                    Ok(frame) => frame,
                    Err(_) => return,
                };
                let mut encoded = Vec::new();
                if frame.encode(&mut encoded).is_err() {
                    return;
                }
                let outbound = OutboundDatagram {
                    peer: state.peer,
                    bytes: encoded,
                    not_before: None,
                    handshake: false,
                    cookie_challenge: false,
                    response_source: state.response_source,
                };
                if self.sink(state.transport).try_send(outbound).is_err() {
                    counters
                        .queue_drops
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            SessionEvent::PathSample(sample) => {
                state.session.congestion_mut().on_ack_sample(sample);
            }
            SessionEvent::TelemetryIgnored | SessionEvent::Rekey | SessionEvent::Closed => {}
        }
    }

    pub async fn handle_tun_packet(&self, packet: &[u8], now: Instant) {
        let Some(info) = ip_packet_info(packet) else {
            self.metrics
                .shard(0)
                .malformed_inner_packets
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let counters = self
            .metrics
            .shard(self.table.address_shard_index(info.destination));
        counters
            .tun_packets_in
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counters
            .tun_bytes_in
            .fetch_add(packet.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let Some(entry) = self.table.route(info.destination).await else {
            return;
        };
        let mut state = entry.state.lock().await;
        if state.revoked || !state.active || entry.control_blocked() {
            return;
        }
        let packet_len = packet.len() as u64;
        let frame = match state.session.seal_ip(packet, now) {
            Ok(frame) => frame,
            Err(_) => {
                counters
                    .invalid_frames
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
        };
        let mut encoded = Vec::new();
        if frame.encode(&mut encoded).is_err() {
            counters
                .invalid_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        let encoded_len = encoded.len() as u64;
        let not_before = state.session.congestion().next_send_time(encoded_len, now);
        let outbound = OutboundDatagram {
            peer: state.peer,
            bytes: encoded,
            not_before: Some(not_before.into()),
            handshake: false,
            cookie_challenge: false,
            response_source: state.response_source,
        };
        match self.sink(state.transport).try_send(outbound) {
            Ok(()) => {
                entry.record_ip_out(packet_len);
                state.session.congestion_mut().on_sent(encoded_len, now);
                counters
                    .udp_packets_out
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                counters
                    .udp_bytes_out
                    .fetch_add(encoded_len, std::sync::atomic::Ordering::Relaxed);
            }
            Err(_) => {
                counters
                    .queue_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    pub(crate) async fn maintenance_shard(&self, shard: usize, now: Instant) {
        for entry in self
            .table
            .entries()
            .into_iter()
            .filter(|entry| entry.home_shard == shard)
        {
            let mut state = entry.state.lock().await;
            if state.revoked {
                continue;
            }
            let pending_expired = !state.active
                && state
                    .aliases
                    .get(&state.session.session_id())
                    .is_some_and(|alias| {
                        alias.pending
                            && alias.expires_at.is_some_and(|expires| {
                                now.checked_duration_since(expires).is_some()
                            })
                    });
            if pending_expired {
                state.session.close();
                drop(state);
                self.table.remove_if_closed(&entry).await;
                continue;
            }
            self.table.expire_old_aliases(&entry, &mut state, now).await;
            let event = match state.session.next_keepalive(now) {
                Ok(event) => event,
                Err(_) => {
                    drop(state);
                    self.table.remove_if_closed(&entry).await;
                    continue;
                }
            };
            match event {
                Some(SessionEvent::Keepalive(frame)) => {
                    let mut encoded = Vec::new();
                    if frame.encode(&mut encoded).is_err() {
                        continue;
                    }
                    let outbound = OutboundDatagram {
                        peer: state.peer,
                        bytes: encoded,
                        not_before: None,
                        handshake: false,
                        cookie_challenge: false,
                        response_source: state.response_source,
                    };
                    let counters = self.metrics.shard(self.table.shard_index(frame.session_id));
                    match self.sink(state.transport).try_send(outbound) {
                        Ok(()) => {
                            counters
                                .keepalives_out
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(_) => {
                            counters
                                .queue_drops
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                Some(SessionEvent::Closed) => {
                    drop(state);
                    self.table.remove_if_closed(&entry).await;
                    continue;
                }
                _ => {}
            }
            if state.session.expire_path_telemetry(now) > 0 {
                state.session.congestion_mut().on_loss(now);
            }
            let frame = match state.session.next_path_ping(now) {
                Ok(Some(frame)) => frame,
                Ok(None) => continue,
                Err(_) => continue,
            };
            let mut encoded = Vec::new();
            if frame.encode(&mut encoded).is_err() {
                state.session.cancel_path_ping();
                continue;
            }
            let counters = self.metrics.shard(self.table.shard_index(frame.session_id));
            let outbound = OutboundDatagram {
                peer: state.peer,
                bytes: encoded,
                not_before: None,
                handshake: false,
                cookie_challenge: false,
                response_source: state.response_source,
            };
            if self.sink(state.transport).try_send(outbound).is_err() {
                state.session.cancel_path_ping();
                counters
                    .queue_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    pub async fn sync_control(&self) {
        self.table.sync_control().await;
    }

    pub async fn close(&self) {
        self.table.close_all().await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IpPacketInfo {
    source: IpAddr,
    destination: IpAddr,
}

fn ip_packet_info(packet: &[u8]) -> Option<IpPacketInfo> {
    match packet.first()? >> 4 {
        4 => ipv4_packet_info(packet),
        6 => ipv6_packet_info(packet),
        _ => None,
    }
}

fn ipv4_packet_info(packet: &[u8]) -> Option<IpPacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() || total_len < header_len {
        return None;
    }
    Some(IpPacketInfo {
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
    })
}

fn ipv6_packet_info(packet: &[u8]) -> Option<IpPacketInfo> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len + 40 != packet.len() {
        return None;
    }
    let mut source = [0; 16];
    source.copy_from_slice(&packet[8..24]);
    let mut destination = [0; 16];
    destination.copy_from_slice(&packet[24..40]);
    Some(IpPacketInfo {
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConfig, StaticProfile};
    use bearnet_protocol::{HandshakeActivation, PublicKey, Session};
    use uuid::Uuid;

    #[tokio::test(flavor = "current_thread")]
    async fn initial_pending_handshake_expires_independently_of_idle_timeout() {
        let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
        let client_public_key = PublicKey::from_bytes([0x44; 32]);
        let profile = StaticProfile {
            id: profile_id,
            public_key: client_public_key,
            tunnel_ips: vec!["10.0.0.2".parse().unwrap()],
        };
        let config = ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "bearnet-test0",
            IdentityKeyPair::generate().unwrap(),
            vec![profile],
        )
        .unwrap();
        let (forwarder, _tun_rx, _udp_rx) = Forwarder::new(config).unwrap();
        let output = |session_id| HandshakeOutput {
            session_id,
            send_key: [0x11; 32],
            receive_key: [0x22; 32],
            profile_id,
            client_public_key,
            registry_generation: 1,
            activation: HandshakeActivation::ServerPendingTransportProof,
        };
        let now = Instant::now();
        let peer = "127.0.0.1:10000".parse().unwrap();
        forwarder
            .accept_handshake(output(SessionId(1)), peer, now)
            .await
            .unwrap();
        let shard = forwarder.table().shard_index(SessionId(1));

        forwarder
            .maintenance_shard(shard, now + std::time::Duration::from_secs(14))
            .await;
        assert_eq!(forwarder.table().pending_count().await, 1);
        forwarder
            .maintenance_shard(shard, now + std::time::Duration::from_secs(15))
            .await;
        assert_eq!(forwarder.table().pending_count().await, 0);
        assert_eq!(forwarder.table().active_count().await, 0);

        forwarder
            .accept_handshake(
                output(SessionId(2)),
                peer,
                now + std::time::Duration::from_secs(15),
            )
            .await
            .unwrap();
        assert_eq!(forwarder.table().pending_count().await, 1);
        forwarder.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn server_worker_uses_authenticated_pong_samples_for_pacing() {
        let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
        let client_public_key = PublicKey::from_bytes([0x44; 32]);
        let profile = StaticProfile {
            id: profile_id,
            public_key: client_public_key,
            tunnel_ips: vec!["10.0.0.2".parse().unwrap()],
        };
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "bearnet-test0",
            IdentityKeyPair::generate().unwrap(),
            vec![profile],
        )
        .unwrap();
        config.session_limits.congestion = bearnet_protocol::CongestionConfig {
            initial_rate_bytes_per_second: 6_400,
            minimum_rate_bytes_per_second: 100,
            maximum_rate_bytes_per_second: 100_000,
            burst_bytes: 65_536,
        };
        let (forwarder, mut tun_rx, mut udp_rx) = Forwarder::new(config).unwrap();
        let now = Instant::now();
        let peer = "127.0.0.1:10000".parse().unwrap();
        let mut client = Session::new(
            HandshakeOutput {
                session_id: SessionId(77),
                send_key: [0x22; 32],
                receive_key: [0x11; 32],
                profile_id,
                client_public_key,
                registry_generation: 1,
                activation: HandshakeActivation::ClientReady,
            },
            now,
        );
        let server = HandshakeOutput {
            session_id: SessionId(77),
            send_key: [0x11; 32],
            receive_key: [0x22; 32],
            profile_id,
            client_public_key,
            registry_generation: 1,
            activation: HandshakeActivation::ServerPendingTransportProof,
        };
        forwarder.accept_handshake(server, peer, now).await.unwrap();
        let mut packet = vec![0_u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 254]);
        let proof = client.seal_ip(&packet, now).unwrap();
        forwarder.handle_frame(peer, &proof, now).await;
        assert!(tun_rx.try_recv().is_ok());
        let entry = forwarder.table().lookup(SessionId(77)).await.unwrap();

        for offset in [1, 2] {
            let sent = now + std::time::Duration::from_secs(offset);
            forwarder
                .maintenance_shard(forwarder.table().shard_index(SessionId(77)), sent)
                .await;
            let outbound = udp_rx.try_recv().unwrap();
            let frame = DataFrame::decode(&outbound.bytes).unwrap();
            let probe = match client.open_data(&frame, sent).unwrap() {
                SessionEvent::Ping(probe) => probe,
                event => panic!("expected server ping, got {event:?}"),
            };
            let pong = client.seal_pong(probe, sent).unwrap();
            forwarder
                .handle_frame(peer, &pong, sent + std::time::Duration::from_millis(10))
                .await;
        }

        let state = entry.state.lock().await;
        assert!(state.session.congestion().rate_bytes_per_second() > 6_400);
        drop(state);
        forwarder.close().await;
    }
}

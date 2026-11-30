use crate::{
    config::{ConfigError, PublicConfig, ServerConfig},
    metrics::{Metrics, ServerMetrics},
    session_table::{SessionTable, SessionTableError},
};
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
    control: Arc<Mutex<()>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundDatagram {
    pub peer: SocketAddr,
    pub bytes: Vec<u8>,
    pub not_before: Option<TokioInstant>,
}

pub type ForwarderParts = (
    Forwarder,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<OutboundDatagram>,
);

impl Forwarder {
    pub fn new(config: ServerConfig) -> Result<ForwarderParts, ConfigError> {
        config.validate()?;
        let (tun_sink, tun_rx) = mpsc::channel(config.queue_capacity.get());
        let (udp_sink, udp_rx) = mpsc::channel(config.queue_capacity.get());
        let table = SessionTable::new(config.shard_count);
        let forwarder = Self {
            metrics: Arc::new(Metrics::new(config.shard_count.get())),
            public: Arc::new(RwLock::new(Arc::clone(&config.public))),
            identity: Arc::clone(&config.identity),
            cookie_policy: config.cookie_policy,
            session_limits: config.session_limits,
            table,
            tun_sink,
            udp_sink,
            control: Arc::new(Mutex::new(())),
        };
        Ok((forwarder, tun_rx, udp_rx))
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

    pub(crate) fn queue_response(&self, shard: usize, peer: SocketAddr, bytes: Vec<u8>) {
        let response = OutboundDatagram {
            peer,
            bytes,
            not_before: None,
        };
        if self.udp_sink.try_send(response).is_err() {
            self.record_queue_drop(shard);
        }
    }

    pub async fn accept_handshake(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        now: Instant,
    ) -> Result<SessionId, SessionTableError> {
        let _control = self.control.lock().await;
        let profile_id = output.profile_id;
        let profile = self
            .public_config()
            .profile(profile_id)
            .cloned()
            .ok_or(SessionTableError::Revoked)?;
        self.table
            .accept(output, peer, profile.tunnel_ips, self.session_limits, now)
            .await
    }

    pub async fn apply_public_config(&self, public: PublicConfig) -> Result<(), ConfigError> {
        let _control = self.control.lock().await;
        let previous = self.public_config();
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
            SessionEvent::Rekey | SessionEvent::Closed => {}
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
        if state.revoked || !state.active {
            return;
        }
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
        };
        match self.udp_sink.try_send(outbound) {
            Ok(()) => {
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
                    };
                    let counters = self.metrics.shard(self.table.shard_index(frame.session_id));
                    match self.udp_sink.try_send(outbound) {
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
                }
                _ => {}
            }
        }
    }

    pub(crate) async fn close(&self) {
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

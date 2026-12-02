use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServerMetrics {
    pub udp_packets_in: u64,
    pub udp_packets_out: u64,
    pub udp_bytes_in: u64,
    pub udp_bytes_out: u64,
    pub tun_packets_in: u64,
    pub tun_packets_out: u64,
    pub tun_bytes_in: u64,
    pub tun_bytes_out: u64,
    pub malformed_inner_packets: u64,
    pub invalid_frames: u64,
    pub queue_drops: u64,
    pub keepalives_in: u64,
    pub keepalives_out: u64,
    pub revoked_sessions: u64,
    pub reconnects: u64,
    pub handshake_errors: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub udp_packets_in: AtomicU64,
    pub udp_packets_out: AtomicU64,
    pub udp_bytes_in: AtomicU64,
    pub udp_bytes_out: AtomicU64,
    pub tun_packets_in: AtomicU64,
    pub tun_packets_out: AtomicU64,
    pub tun_bytes_in: AtomicU64,
    pub tun_bytes_out: AtomicU64,
    pub malformed_inner_packets: AtomicU64,
    pub invalid_frames: AtomicU64,
    pub queue_drops: AtomicU64,
    pub keepalives_in: AtomicU64,
    pub keepalives_out: AtomicU64,
    pub revoked_sessions: AtomicU64,
    pub reconnects: AtomicU64,
    pub handshake_errors: AtomicU64,
}

pub(crate) struct ShardMetrics {
    pub counters: Counters,
}

pub(crate) struct Metrics {
    shards: Vec<ShardMetrics>,
    aggregated: Counters,
}

impl Metrics {
    pub fn new(shard_count: usize) -> Self {
        Self {
            shards: (0..shard_count)
                .map(|_| ShardMetrics {
                    counters: Counters::default(),
                })
                .collect(),
            aggregated: Counters::default(),
        }
    }

    pub fn shard(&self, shard: usize) -> &Counters {
        &self.shards[shard].counters
    }

    pub fn aggregate(&self) {
        let snapshot = self
            .shards
            .iter()
            .fold(ServerMetrics::default(), |mut total, shard| {
                let counters = &shard.counters;
                total.udp_packets_in += counters.udp_packets_in.load(Ordering::Relaxed);
                total.udp_packets_out += counters.udp_packets_out.load(Ordering::Relaxed);
                total.udp_bytes_in += counters.udp_bytes_in.load(Ordering::Relaxed);
                total.udp_bytes_out += counters.udp_bytes_out.load(Ordering::Relaxed);
                total.tun_packets_in += counters.tun_packets_in.load(Ordering::Relaxed);
                total.tun_packets_out += counters.tun_packets_out.load(Ordering::Relaxed);
                total.tun_bytes_in += counters.tun_bytes_in.load(Ordering::Relaxed);
                total.tun_bytes_out += counters.tun_bytes_out.load(Ordering::Relaxed);
                total.malformed_inner_packets +=
                    counters.malformed_inner_packets.load(Ordering::Relaxed);
                total.invalid_frames += counters.invalid_frames.load(Ordering::Relaxed);
                total.queue_drops += counters.queue_drops.load(Ordering::Relaxed);
                total.keepalives_in += counters.keepalives_in.load(Ordering::Relaxed);
                total.keepalives_out += counters.keepalives_out.load(Ordering::Relaxed);
                total.revoked_sessions += counters.revoked_sessions.load(Ordering::Relaxed);
                total.reconnects += counters.reconnects.load(Ordering::Relaxed);
                total.handshake_errors += counters.handshake_errors.load(Ordering::Relaxed);
                total
            });
        self.aggregated
            .udp_packets_in
            .store(snapshot.udp_packets_in, Ordering::Relaxed);
        self.aggregated
            .udp_packets_out
            .store(snapshot.udp_packets_out, Ordering::Relaxed);
        self.aggregated
            .udp_bytes_in
            .store(snapshot.udp_bytes_in, Ordering::Relaxed);
        self.aggregated
            .udp_bytes_out
            .store(snapshot.udp_bytes_out, Ordering::Relaxed);
        self.aggregated
            .tun_packets_in
            .store(snapshot.tun_packets_in, Ordering::Relaxed);
        self.aggregated
            .tun_packets_out
            .store(snapshot.tun_packets_out, Ordering::Relaxed);
        self.aggregated
            .tun_bytes_in
            .store(snapshot.tun_bytes_in, Ordering::Relaxed);
        self.aggregated
            .tun_bytes_out
            .store(snapshot.tun_bytes_out, Ordering::Relaxed);
        self.aggregated
            .malformed_inner_packets
            .store(snapshot.malformed_inner_packets, Ordering::Relaxed);
        self.aggregated
            .invalid_frames
            .store(snapshot.invalid_frames, Ordering::Relaxed);
        self.aggregated
            .queue_drops
            .store(snapshot.queue_drops, Ordering::Relaxed);
        self.aggregated
            .keepalives_in
            .store(snapshot.keepalives_in, Ordering::Relaxed);
        self.aggregated
            .keepalives_out
            .store(snapshot.keepalives_out, Ordering::Relaxed);
        self.aggregated
            .revoked_sessions
            .store(snapshot.revoked_sessions, Ordering::Relaxed);
        self.aggregated
            .reconnects
            .store(snapshot.reconnects, Ordering::Relaxed);
        self.aggregated
            .handshake_errors
            .store(snapshot.handshake_errors, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ServerMetrics {
        ServerMetrics {
            udp_packets_in: self.aggregated.udp_packets_in.load(Ordering::Relaxed),
            udp_packets_out: self.aggregated.udp_packets_out.load(Ordering::Relaxed),
            udp_bytes_in: self.aggregated.udp_bytes_in.load(Ordering::Relaxed),
            udp_bytes_out: self.aggregated.udp_bytes_out.load(Ordering::Relaxed),
            tun_packets_in: self.aggregated.tun_packets_in.load(Ordering::Relaxed),
            tun_packets_out: self.aggregated.tun_packets_out.load(Ordering::Relaxed),
            tun_bytes_in: self.aggregated.tun_bytes_in.load(Ordering::Relaxed),
            tun_bytes_out: self.aggregated.tun_bytes_out.load(Ordering::Relaxed),
            malformed_inner_packets: self
                .aggregated
                .malformed_inner_packets
                .load(Ordering::Relaxed),
            invalid_frames: self.aggregated.invalid_frames.load(Ordering::Relaxed),
            queue_drops: self.aggregated.queue_drops.load(Ordering::Relaxed),
            keepalives_in: self.aggregated.keepalives_in.load(Ordering::Relaxed),
            keepalives_out: self.aggregated.keepalives_out.load(Ordering::Relaxed),
            revoked_sessions: self.aggregated.revoked_sessions.load(Ordering::Relaxed),
            reconnects: self.aggregated.reconnects.load(Ordering::Relaxed),
            handshake_errors: self.aggregated.handshake_errors.load(Ordering::Relaxed),
        }
    }

    pub fn refresh(&self) -> ServerMetrics {
        self.aggregate();
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_includes_byte_counters_from_every_shard() {
        let metrics = Metrics::new(2);
        for (shard, bytes) in [(0, 100), (1, 250)] {
            let counters = metrics.shard(shard);
            counters.udp_bytes_in.store(bytes, Ordering::Relaxed);
            counters.udp_bytes_out.store(bytes + 1, Ordering::Relaxed);
            counters.tun_bytes_in.store(bytes + 2, Ordering::Relaxed);
            counters.tun_bytes_out.store(bytes + 3, Ordering::Relaxed);
        }

        let snapshot = metrics.refresh();
        assert_eq!(snapshot.udp_bytes_in, 350);
        assert_eq!(snapshot.udp_bytes_out, 352);
        assert_eq!(snapshot.tun_bytes_in, 354);
        assert_eq!(snapshot.tun_bytes_out, 356);
    }
}

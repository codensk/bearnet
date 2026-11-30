use std::{
    collections::HashMap,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::{Duration, Instant},
};

const DEFAULT_CHALLENGE_LIMIT: u32 = 64;
const DEFAULT_NOISE_LIMIT: u32 = 8;
const DEFAULT_SOURCE_CAPACITY: usize = 1_024;

pub struct HandshakeRateLimiter {
    challenge_limit: NonZeroU32,
    noise_limit: NonZeroU32,
    interval: Duration,
    source_capacity: NonZeroUsize,
    challenges: Window,
    sources: HashMap<SocketAddr, SourceState>,
}

impl HandshakeRateLimiter {
    pub fn new(
        challenge_limit: NonZeroU32,
        noise_limit: NonZeroU32,
        interval: Duration,
        source_capacity: NonZeroUsize,
    ) -> Self {
        assert!(!interval.is_zero(), "rate limit interval must be nonzero");
        Self {
            challenge_limit,
            noise_limit,
            interval,
            source_capacity,
            challenges: Window::default(),
            sources: HashMap::new(),
        }
    }

    pub(crate) fn allow_challenge(&mut self, now: Instant) -> bool {
        self.challenges
            .allow(now, self.challenge_limit, self.interval)
    }

    pub(crate) fn allow_noise(&mut self, source: SocketAddr, now: Instant) -> bool {
        if !self.sources.contains_key(&source) && self.sources.len() >= self.source_capacity.get() {
            let oldest = self
                .sources
                .iter()
                .map(|(address, state)| (*address, state.last_seen))
                .min_by_key(|(_, last_seen)| *last_seen)
                .map(|(address, _)| address);
            if let Some(oldest) = oldest {
                self.sources.remove(&oldest);
            }
        }

        let state = self.sources.entry(source).or_insert_with(|| SourceState {
            window: Window::default(),
            last_seen: now,
        });
        state.last_seen = now;
        state.window.allow(now, self.noise_limit, self.interval)
    }

    pub(crate) fn source_len(&self) -> usize {
        self.sources.len()
    }
}

impl Default for HandshakeRateLimiter {
    fn default() -> Self {
        Self::new(
            NonZeroU32::new(DEFAULT_CHALLENGE_LIMIT).expect("default challenge limit is nonzero"),
            NonZeroU32::new(DEFAULT_NOISE_LIMIT).expect("default Noise limit is nonzero"),
            Duration::from_secs(1),
            NonZeroUsize::new(DEFAULT_SOURCE_CAPACITY).expect("default source capacity is nonzero"),
        )
    }
}

#[derive(Default)]
struct Window {
    started: Option<Instant>,
    count: u32,
}

impl Window {
    fn allow(&mut self, now: Instant, limit: NonZeroU32, interval: Duration) -> bool {
        let reset = self.started.is_none_or(|started| {
            now.checked_duration_since(started)
                .is_some_and(|elapsed| elapsed >= interval)
        });
        if reset {
            self.started = Some(now);
            self.count = 0;
        }
        if self.count >= limit.get() {
            return false;
        }
        self.count += 1;
        true
    }
}

struct SourceState {
    window: Window,
    last_seen: Instant,
}

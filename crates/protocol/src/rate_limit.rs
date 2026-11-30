use std::{
    collections::HashMap,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::{Duration, Instant},
};

const DEFAULT_CHALLENGE_LIMIT: u32 = 64;
const DEFAULT_GLOBAL_NOISE_LIMIT: u32 = 256;
const DEFAULT_SOURCE_NOISE_LIMIT: u32 = 8;
const DEFAULT_SOURCE_CAPACITY: usize = 1_024;

pub struct HandshakeRateLimiter {
    challenge_limit: NonZeroU32,
    global_noise_limit: NonZeroU32,
    noise_limit: NonZeroU32,
    interval: Duration,
    source_capacity: NonZeroUsize,
    challenges: Window,
    noise: Window,
    sources: HashMap<SocketAddr, SourceState>,
}

impl HandshakeRateLimiter {
    pub fn new(
        challenge_limit: NonZeroU32,
        noise_limit: NonZeroU32,
        interval: Duration,
        source_capacity: NonZeroUsize,
    ) -> Self {
        Self::with_global_noise_limit(
            challenge_limit,
            NonZeroU32::new(DEFAULT_GLOBAL_NOISE_LIMIT)
                .expect("default global Noise limit is nonzero"),
            noise_limit,
            interval,
            source_capacity,
        )
    }

    pub fn with_global_noise_limit(
        challenge_limit: NonZeroU32,
        global_noise_limit: NonZeroU32,
        noise_limit: NonZeroU32,
        interval: Duration,
        source_capacity: NonZeroUsize,
    ) -> Self {
        assert!(!interval.is_zero(), "rate limit interval must be nonzero");
        Self {
            challenge_limit,
            global_noise_limit,
            noise_limit,
            interval,
            source_capacity,
            challenges: Window::default(),
            noise: Window::default(),
            sources: HashMap::new(),
        }
    }

    pub(crate) fn allow_challenge(&mut self, now: Instant) -> bool {
        self.challenges
            .allow(now, self.challenge_limit, self.interval)
    }

    pub(crate) fn allow_noise(&mut self, source: SocketAddr, now: Instant) -> bool {
        if !self
            .noise
            .allow(now, self.global_noise_limit, self.interval)
        {
            return false;
        }
        if !self.sources.contains_key(&source) && self.sources.len() >= self.source_capacity.get() {
            let stale = self.sources.iter().find_map(|(address, state)| {
                state
                    .window
                    .is_stale(now, self.interval)
                    .then_some(*address)
            });
            let Some(stale) = stale else {
                return false;
            };
            self.sources.remove(&stale);
        }

        let state = self.sources.entry(source).or_insert_with(|| SourceState {
            window: Window::default(),
        });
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
            NonZeroU32::new(DEFAULT_SOURCE_NOISE_LIMIT)
                .expect("default source Noise limit is nonzero"),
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

    fn is_stale(&self, now: Instant, interval: Duration) -> bool {
        self.started.is_none_or(|started| {
            now.checked_duration_since(started)
                .is_none_or(|elapsed| elapsed >= interval)
        })
    }
}

struct SourceState {
    window: Window,
}

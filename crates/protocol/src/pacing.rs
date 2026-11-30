use std::{
    fmt,
    time::{Duration, Instant},
};

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const LOSS_THRESHOLD: f64 = 0.05;
const SUSTAINED_SAMPLES: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CongestionConfig {
    pub initial_rate_bytes_per_second: u64,
    pub minimum_rate_bytes_per_second: u64,
    pub maximum_rate_bytes_per_second: u64,
    pub burst_bytes: u64,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            initial_rate_bytes_per_second: 4 * 1024 * 1024,
            minimum_rate_bytes_per_second: 64 * 1024,
            maximum_rate_bytes_per_second: 128 * 1024 * 1024,
            burst_bytes: 128 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CongestionError;

impl fmt::Display for CongestionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid congestion controller configuration")
    }
}

impl std::error::Error for CongestionError {}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathSample {
    pub rtt: Duration,
    pub loss: f64,
    pub now: Instant,
}

pub struct CongestionController {
    config: CongestionConfig,
    rate: u64,
    token_nanos: u128,
    last_refill: Instant,
    base_rtt: Option<Duration>,
    sustained_loss: u32,
    sustained_delay: u32,
}

impl CongestionController {
    pub fn new(config: CongestionConfig, now: Instant) -> Result<Self, CongestionError> {
        if config.minimum_rate_bytes_per_second == 0
            || config.initial_rate_bytes_per_second < config.minimum_rate_bytes_per_second
            || config.maximum_rate_bytes_per_second < config.initial_rate_bytes_per_second
            || config.burst_bytes == 0
        {
            return Err(CongestionError);
        }
        Ok(Self {
            rate: config.initial_rate_bytes_per_second,
            token_nanos: u128::from(config.burst_bytes) * NANOS_PER_SECOND,
            config,
            last_refill: now,
            base_rtt: None,
            sustained_loss: 0,
            sustained_delay: 0,
        })
    }

    pub fn on_sent(&mut self, bytes: u64, now: Instant) {
        self.refill(now);
        self.token_nanos = self
            .token_nanos
            .saturating_sub(u128::from(bytes) * NANOS_PER_SECOND);
    }

    pub fn on_ack_sample(&mut self, sample: PathSample) {
        if sample.now < self.last_refill
            || sample.rtt.is_zero()
            || !sample.loss.is_finite()
            || !(0.0..=1.0).contains(&sample.loss)
        {
            return;
        }
        self.refill(sample.now);
        let first_sample = self.base_rtt.is_none();
        let base_rtt = *self.base_rtt.get_or_insert(sample.rtt);
        if sample.loss > LOSS_THRESHOLD {
            self.sustained_loss_sample();
            return;
        }
        self.sustained_loss = 0;

        if sample.rtt > base_rtt.saturating_mul(3) / 2 {
            self.sustained_delay = self.sustained_delay.saturating_add(1);
            if self.sustained_delay >= SUSTAINED_SAMPLES {
                self.rate = (self.rate.saturating_mul(8) / 10)
                    .max(self.config.minimum_rate_bytes_per_second);
            }
            return;
        }

        self.sustained_delay = 0;
        self.base_rtt = Some(base_rtt.min(sample.rtt));
        if first_sample && self.rate == self.config.initial_rate_bytes_per_second {
            return;
        }
        let increase = (self.config.initial_rate_bytes_per_second / 10).max(1);
        self.rate = self
            .rate
            .saturating_add(increase)
            .min(self.config.maximum_rate_bytes_per_second);
    }

    pub fn on_loss(&mut self, now: Instant) {
        if now < self.last_refill {
            return;
        }
        self.refill(now);
        self.rate = (self.rate / 2).max(self.config.minimum_rate_bytes_per_second);
    }

    pub fn next_send_time(&self, bytes: u64, now: Instant) -> Instant {
        let now = now.max(self.last_refill);
        let required = u128::from(bytes) * NANOS_PER_SECOND;
        let deficit = required.saturating_sub(self.token_nanos_at(now));
        if deficit == 0 {
            return now;
        }
        let nanos = deficit.div_ceil(u128::from(self.rate));
        let delay = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        now.checked_add(delay)
            .expect("pacing deadline exceeds the Instant range")
    }

    pub fn rate_bytes_per_second(&self) -> u64 {
        self.rate
    }

    fn sustained_loss_sample(&mut self) {
        self.sustained_loss = self.sustained_loss.saturating_add(1);
        self.sustained_delay = 0;
        if self.sustained_loss >= SUSTAINED_SAMPLES {
            self.rate = (self.rate / 2).max(self.config.minimum_rate_bytes_per_second);
        }
    }

    fn refill(&mut self, now: Instant) {
        let now = now.max(self.last_refill);
        self.token_nanos = self.token_nanos_at(now);
        self.last_refill = now;
    }

    fn token_nanos_at(&self, now: Instant) -> u128 {
        let elapsed = now
            .checked_duration_since(self.last_refill)
            .unwrap_or(Duration::ZERO);
        let added = elapsed.as_nanos() * u128::from(self.rate);
        self.token_nanos
            .saturating_add(added)
            .min(u128::from(self.config.burst_bytes) * NANOS_PER_SECOND)
    }
}

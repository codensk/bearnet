use crate::{pacing::PathSample, PROTOCOL_VERSION};
use rand::{rngs::OsRng, TryRngCore};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(1);
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_OUTSTANDING: usize = 64;
const LOSS_WINDOW: usize = 32;
pub(crate) const CONTROL_PAYLOAD_LEN: usize = 19;
pub(crate) const QUOTA_REQUEST: [u8; 3] = [0, PROTOCOL_VERSION, 3];
pub(crate) const QUOTA_RESPONSE: [u8; 3] = [0, PROTOCOL_VERSION, 4];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuotaUsage {
    pub limit_bytes: Option<u64>,
    pub used_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathProbe {
    pub sequence: u64,
    pub nonce: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TelemetryError {
    RandomnessUnavailable,
    SequenceExhausted,
}

struct PendingPing {
    probe: PathProbe,
    sent_at: Instant,
}

pub struct PathTelemetry {
    next_sequence: u64,
    last_ping_at: Option<Instant>,
    pending: VecDeque<PendingPing>,
    outcomes: VecDeque<bool>,
    lost: usize,
}

impl Default for PathTelemetry {
    fn default() -> Self {
        Self {
            next_sequence: 0,
            last_ping_at: None,
            pending: VecDeque::with_capacity(MAX_OUTSTANDING),
            outcomes: VecDeque::with_capacity(LOSS_WINDOW),
            lost: 0,
        }
    }
}

impl PathTelemetry {
    pub fn ping(&mut self, now: Instant) -> Result<Option<PathProbe>, TelemetryError> {
        self.expire(now);
        if self.last_ping_at.is_some_and(|sent| {
            now.checked_duration_since(sent)
                .is_none_or(|elapsed| elapsed < PING_INTERVAL)
        }) || self.pending.len() == MAX_OUTSTANDING
        {
            return Ok(None);
        }
        if self.next_sequence == u64::MAX {
            return Err(TelemetryError::SequenceExhausted);
        }
        let mut nonce = [0_u8; 8];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| TelemetryError::RandomnessUnavailable)?;
        let probe = PathProbe {
            sequence: self.next_sequence,
            nonce: u64::from_be_bytes(nonce),
        };
        self.next_sequence += 1;
        self.last_ping_at = Some(now);
        self.pending.push_back(PendingPing {
            probe,
            sent_at: now,
        });
        Ok(Some(probe))
    }

    pub fn on_pong(&mut self, probe: PathProbe, now: Instant) -> Option<PathSample> {
        self.expire(now);
        let index = self.pending.iter().position(|pending| {
            pending.probe.sequence == probe.sequence && pending.probe.nonce == probe.nonce
        })?;
        let pending = self.pending.remove(index)?;
        let rtt = now.checked_duration_since(pending.sent_at)?;
        self.record_outcome(false);
        Some(PathSample {
            rtt,
            loss: self.loss(),
            now,
        })
    }

    pub fn expire(&mut self, now: Instant) -> usize {
        let mut retained = VecDeque::with_capacity(MAX_OUTSTANDING);
        let mut expired = 0;
        while let Some(pending) = self.pending.pop_front() {
            if now
                .checked_duration_since(pending.sent_at)
                .is_some_and(|elapsed| elapsed >= PING_TIMEOUT)
            {
                self.record_outcome(true);
                expired += 1;
            } else {
                retained.push_back(pending);
            }
        }
        self.pending = retained;
        expired
    }

    pub fn cancel_latest(&mut self) {
        self.pending.pop_back();
    }

    pub fn outstanding_len(&self) -> usize {
        self.pending.len()
    }

    pub fn loss(&self) -> f64 {
        if self.outcomes.is_empty() {
            0.0
        } else {
            self.lost as f64 / self.outcomes.len() as f64
        }
    }

    fn record_outcome(&mut self, lost: bool) {
        if self.outcomes.len() == LOSS_WINDOW && self.outcomes.pop_front() == Some(true) {
            self.lost -= 1;
        }
        if lost {
            self.lost += 1;
        }
        self.outcomes.push_back(lost);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ControlMessage {
    Ping,
    Pong,
}

pub(crate) fn encode_control(
    message: ControlMessage,
    probe: PathProbe,
) -> [u8; CONTROL_PAYLOAD_LEN] {
    let mut payload = [0_u8; CONTROL_PAYLOAD_LEN];
    payload[0] = 0;
    payload[1] = PROTOCOL_VERSION;
    payload[2] = match message {
        ControlMessage::Ping => 1,
        ControlMessage::Pong => 2,
    };
    payload[3..11].copy_from_slice(&probe.sequence.to_be_bytes());
    payload[11..19].copy_from_slice(&probe.nonce.to_be_bytes());
    payload
}

pub(crate) fn decode_control(payload: &[u8]) -> Option<(ControlMessage, PathProbe)> {
    if payload.len() != CONTROL_PAYLOAD_LEN || payload[0] != 0 || payload[1] != PROTOCOL_VERSION {
        return None;
    }
    let message = match payload[2] {
        1 => ControlMessage::Ping,
        2 => ControlMessage::Pong,
        _ => return None,
    };
    Some((
        message,
        PathProbe {
            sequence: u64::from_be_bytes(payload[3..11].try_into().ok()?),
            nonce: u64::from_be_bytes(payload[11..19].try_into().ok()?),
        },
    ))
}

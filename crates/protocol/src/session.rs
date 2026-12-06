use crate::{
    pacing::{CongestionConfig, CongestionController},
    padding::{self, PaddingError, PaddingPolicy, MAX_PADDING_LEN},
    telemetry::{self, ControlMessage, PathProbe, PathTelemetry},
    DataFrame, HandshakeActivation, HandshakeOutput, ProfileId, QuotaUsage, ReplayError,
    ReplayWindow, SessionId,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use std::{
    fmt,
    num::NonZeroU32,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_CIPHERTEXT_LEN: usize = 65_535;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SessionLimits {
    pub rekey_interval: Duration,
    pub rekey_bytes: u64,
    pub old_key_grace: Duration,
    pub idle_timeout: Duration,
    pub keepalive_interval: Duration,
    pub replay_window_size: NonZeroU32,
    pub padding: PaddingPolicy,
    pub congestion: CongestionConfig,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            rekey_interval: Duration::from_secs(900),
            rekey_bytes: 1 << 30,
            old_key_grace: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(120),
            keepalive_interval: Duration::from_secs(25),
            replay_window_size: NonZeroU32::new(2_048).expect("default replay window is nonzero"),
            padding: PaddingPolicy::Disabled,
            congestion: CongestionConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum SessionEvent {
    IpPacket(Vec<u8>),
    Rekey,
    Keepalive(DataFrame),
    Ping(PathProbe),
    PathSample(crate::PathSample),
    QuotaRequest(u64),
    QuotaSample(QuotaUsage),
    TelemetryIgnored,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    Closed,
    Inactive,
    WrongSessionId,
    Authentication,
    Replay(ReplayError),
    CounterExhausted,
    Oversized,
    InvalidPadding,
    EmptyIpPacket,
    InvalidHandshake,
    InvalidLimits,
    InvalidControl,
    Telemetry,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("session is closed"),
            Self::Inactive => formatter.write_str("session has not proved its transport path"),
            Self::WrongSessionId => formatter.write_str("frame belongs to a different session"),
            Self::Authentication => formatter.write_str("data-frame authentication failed"),
            Self::Replay(error) => write!(formatter, "data-frame replay check failed: {error}"),
            Self::CounterExhausted => formatter.write_str("data-frame counter space is exhausted"),
            Self::Oversized => formatter.write_str("data frame exceeds the protocol size limit"),
            Self::InvalidPadding => formatter.write_str("authenticated padding is invalid"),
            Self::EmptyIpPacket => formatter.write_str("application IP packet is empty"),
            Self::InvalidHandshake => {
                formatter.write_str("key rotation handshake is not compatible")
            }
            Self::InvalidLimits => formatter.write_str("session limits are invalid"),
            Self::InvalidControl => formatter.write_str("authenticated control payload is invalid"),
            Self::Telemetry => formatter.write_str("path telemetry is unavailable"),
        }
    }
}

impl std::error::Error for SessionError {}

pub struct Session {
    profile_id: ProfileId,
    active: Option<KeyState>,
    pending: Option<KeyState>,
    old_receive: Option<OldReceive>,
    limits: SessionLimits,
    congestion: CongestionController,
    telemetry: PathTelemetry,
    quota_query: Option<(u64, Instant)>,
    quota_supported: bool,
    last_received: Instant,
    last_sent: Instant,
    closed: bool,
}

impl Session {
    pub fn new(output: HandshakeOutput, now: Instant) -> Self {
        Self::with_limits(output, SessionLimits::default(), now)
            .expect("default session limits are valid")
    }

    pub fn with_limits(
        mut output: HandshakeOutput,
        limits: SessionLimits,
        now: Instant,
    ) -> Result<Self, SessionError> {
        let session_id = output.session_id;
        let profile_id = output.profile_id;
        let activation = output.activation;
        let (send_key, receive_key) = take_keys(&mut output);
        if matches!(limits.padding, PaddingPolicy::Randomized { max_padding } if max_padding > MAX_PADDING_LEN)
        {
            return Err(SessionError::InvalidLimits);
        }
        let congestion = CongestionController::new(limits.congestion, now)
            .map_err(|_| SessionError::InvalidLimits)?;
        let state = KeyState::new(
            session_id,
            send_key,
            receive_key,
            limits.replay_window_size,
            now,
        );
        let (active, pending) = match activation {
            HandshakeActivation::ClientReady => (Some(state), None),
            HandshakeActivation::ServerPendingTransportProof => (None, Some(state)),
        };
        Ok(Self {
            profile_id,
            active,
            pending,
            old_receive: None,
            limits,
            congestion,
            telemetry: PathTelemetry::default(),
            quota_query: None,
            quota_supported: false,
            last_received: now,
            last_sent: now,
            closed: false,
        })
    }

    pub fn session_id(&self) -> SessionId {
        self.active
            .as_ref()
            .or(self.pending.as_ref())
            .expect("a session always owns a key state")
            .session_id
    }

    pub fn profile_id(&self) -> ProfileId {
        self.profile_id
    }

    pub fn is_active(&self) -> bool {
        !self.closed && self.active.is_some()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn congestion(&self) -> &CongestionController {
        &self.congestion
    }

    pub fn congestion_mut(&mut self) -> &mut CongestionController {
        &mut self.congestion
    }

    pub fn seal_ip(&mut self, packet: &[u8], now: Instant) -> Result<DataFrame, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        if packet.is_empty() {
            return Err(SessionError::EmptyIpPacket);
        }
        self.seal(packet, now)
    }

    pub fn next_path_ping(&mut self, now: Instant) -> Result<Option<DataFrame>, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        let Some(active) = self.active.as_ref() else {
            return Ok(None);
        };
        if now
            .checked_duration_since(active.started_at)
            .is_none_or(|elapsed| elapsed < telemetry::PING_INTERVAL)
        {
            return Ok(None);
        }
        let Some(probe) = self
            .telemetry
            .ping(now)
            .map_err(|_| SessionError::Telemetry)?
        else {
            return Ok(None);
        };
        self.seal_control(ControlMessage::Ping, probe, now)
            .map(Some)
    }

    pub fn seal_pong(&mut self, probe: PathProbe, now: Instant) -> Result<DataFrame, SessionError> {
        self.seal_control(ControlMessage::Pong, probe, now)
    }

    pub fn next_quota_query(&mut self, now: Instant) -> Result<Option<DataFrame>, SessionError> {
        let interval = Duration::from_secs(if self.quota_supported { 5 } else { 30 });
        if self
            .quota_query
            .is_some_and(|(_, sent)| now.saturating_duration_since(sent) < interval)
        {
            return Ok(None);
        }
        let id = self.quota_query.map_or(0, |(id, _)| id.wrapping_add(1));
        let mut payload = [0; 11];
        payload[..3].copy_from_slice(&telemetry::QUOTA_REQUEST);
        payload[3..].copy_from_slice(&id.to_be_bytes());
        let frame = self.seal(&payload, now)?;
        self.quota_query = Some((id, now));
        Ok(Some(frame))
    }

    pub fn seal_quota(
        &mut self,
        id: u64,
        quota: QuotaUsage,
        now: Instant,
    ) -> Result<DataFrame, SessionError> {
        let mut payload = [0; 28];
        payload[..3].copy_from_slice(&telemetry::QUOTA_RESPONSE);
        payload[3..11].copy_from_slice(&id.to_be_bytes());
        payload[11..19].copy_from_slice(&quota.used_bytes.to_be_bytes());
        if let Some(limit) = quota.limit_bytes {
            payload[19] = 1;
            payload[20..].copy_from_slice(&limit.to_be_bytes());
        }
        self.seal(&payload, now)
    }

    pub fn expire_path_telemetry(&mut self, now: Instant) -> usize {
        self.telemetry.expire(now)
    }

    pub fn cancel_path_ping(&mut self) {
        self.telemetry.cancel_latest();
    }

    fn seal_empty_control(&mut self, now: Instant) -> Result<DataFrame, SessionError> {
        self.seal(&[], now)
    }

    fn seal_control(
        &mut self,
        message: ControlMessage,
        probe: PathProbe,
        now: Instant,
    ) -> Result<DataFrame, SessionError> {
        self.seal(&telemetry::encode_control(message, probe), now)
    }

    fn seal(&mut self, packet: &[u8], now: Instant) -> Result<DataFrame, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        if self
            .active
            .as_ref()
            .ok_or(SessionError::Inactive)?
            .send_counter
            == u64::MAX
        {
            return Err(SessionError::CounterExhausted);
        }
        let plaintext = padding::seal(packet, self.limits.padding).map_err(padding_error)?;
        let active = self.active.as_mut().ok_or(SessionError::Inactive)?;
        let counter = active.send_counter;
        let session_id = active.session_id;
        let aad = frame_header(session_id, counter);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&active.send_key[..]));
        let ciphertext = cipher
            .encrypt(
                &nonce(counter),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::Oversized)?;
        active.send_counter += 1;
        active.sent_bytes = active.sent_bytes.saturating_add(packet.len() as u64);
        self.last_sent = now;
        Ok(DataFrame {
            session_id,
            counter,
            ciphertext,
        })
    }

    pub fn open_data(
        &mut self,
        frame: &DataFrame,
        now: Instant,
    ) -> Result<SessionEvent, SessionError> {
        if self.closed {
            return Err(SessionError::Closed);
        }
        if frame.ciphertext.len() > MAX_CIPHERTEXT_LEN {
            return Err(SessionError::Oversized);
        }
        self.expire_old_key(now);

        let mut matched_session = false;
        let mut replay_hint = None;
        for target in [
            ReceiveTarget::Active,
            ReceiveTarget::Pending,
            ReceiveTarget::Old,
        ] {
            let Some((session_id, _, window)) = self.receive_state(target) else {
                continue;
            };
            if session_id != frame.session_id {
                continue;
            }
            matched_session = true;
            if let Err(error) = window.check(frame.counter) {
                replay_hint.get_or_insert(error);
                continue;
            }

            let aad = frame_header(frame.session_id, frame.counter);
            let plaintext = {
                let (_, receive_key, _) =
                    self.receive_state(target).expect("candidate still exists");
                let cipher = ChaCha20Poly1305::new(Key::from_slice(&receive_key[..]));
                cipher.decrypt(
                    &nonce(frame.counter),
                    Payload {
                        msg: &frame.ciphertext,
                        aad: &aad,
                    },
                )
            };
            let Ok(plaintext) = plaintext else {
                continue;
            };
            let plaintext = Zeroizing::new(plaintext);
            let window = self
                .replay_window_mut(target)
                .expect("candidate still exists");
            if let Err(error) = window.check_and_mark(frame.counter) {
                return Err(SessionError::Replay(error));
            }
            let packet = padding::open(&plaintext, self.limits.padding).map_err(padding_error)?;
            if target == ReceiveTarget::Pending {
                self.promote_pending(now);
            }
            self.last_received = now;
            if packet.is_empty() {
                return Ok(SessionEvent::Keepalive(frame.clone()));
            }
            if let Some((message, probe)) = telemetry::decode_control(&packet) {
                return Ok(match message {
                    ControlMessage::Ping => SessionEvent::Ping(probe),
                    ControlMessage::Pong => self
                        .telemetry
                        .on_pong(probe, now)
                        .map(SessionEvent::PathSample)
                        .unwrap_or(SessionEvent::TelemetryIgnored),
                });
            }
            if packet.first() == Some(&0) {
                return self.open_quota(&packet, now);
            }
            return Ok(SessionEvent::IpPacket(packet));
        }

        if !matched_session {
            return Err(SessionError::WrongSessionId);
        }
        if let Some(error) = replay_hint {
            return Err(SessionError::Replay(error));
        }
        Err(SessionError::Authentication)
    }

    fn open_quota(&mut self, packet: &[u8], now: Instant) -> Result<SessionEvent, SessionError> {
        if packet.len() == 11 && packet.starts_with(&telemetry::QUOTA_REQUEST) {
            return Ok(SessionEvent::QuotaRequest(u64::from_be_bytes(
                packet[3..11].try_into().unwrap(),
            )));
        }
        if packet.len() != 28 || !packet.starts_with(&telemetry::QUOTA_RESPONSE) || packet[19] > 1 {
            return Err(SessionError::InvalidControl);
        }
        let id = u64::from_be_bytes(packet[3..11].try_into().unwrap());
        if !self.quota_query.is_some_and(|(expected, sent)| {
            id == expected && now.saturating_duration_since(sent) < Duration::from_secs(5)
        }) {
            return Ok(SessionEvent::TelemetryIgnored);
        }
        self.quota_supported = true;
        Ok(SessionEvent::QuotaSample(QuotaUsage {
            used_bytes: u64::from_be_bytes(packet[11..19].try_into().unwrap()),
            limit_bytes: (packet[19] == 1)
                .then(|| u64::from_be_bytes(packet[20..].try_into().unwrap())),
        }))
    }

    pub fn rekey_due(&self, now: Instant) -> bool {
        if self.closed {
            return false;
        }
        let Some(active) = self.active.as_ref() else {
            return false;
        };
        active.send_counter == u64::MAX
            || active.sent_bytes >= self.limits.rekey_bytes
            || now
                .checked_duration_since(active.started_at)
                .is_some_and(|elapsed| elapsed >= self.limits.rekey_interval)
    }

    pub fn rotate(
        &mut self,
        mut output: HandshakeOutput,
        now: Instant,
    ) -> Result<SessionEvent, SessionError> {
        let session_id = output.session_id;
        let profile_id = output.profile_id;
        let activation = output.activation;
        let (send_key, receive_key) = take_keys(&mut output);
        if self.closed {
            return Err(SessionError::Closed);
        }
        if self.active.is_none() {
            return Err(SessionError::Inactive);
        }
        if self.pending.is_some() || profile_id != self.profile_id {
            return Err(SessionError::InvalidHandshake);
        }
        let state = KeyState::new(
            session_id,
            send_key,
            receive_key,
            self.limits.replay_window_size,
            now,
        );
        self.pending = Some(state);
        if activation == HandshakeActivation::ClientReady {
            self.promote_pending(now);
        }
        Ok(SessionEvent::Rekey)
    }

    pub fn next_keepalive(&mut self, now: Instant) -> Result<Option<SessionEvent>, SessionError> {
        if self.closed {
            return Ok(None);
        }
        if now
            .checked_duration_since(self.last_received)
            .is_some_and(|elapsed| elapsed >= self.limits.idle_timeout)
        {
            return Ok(Some(self.close()));
        }
        if self.active.is_none()
            || now
                .checked_duration_since(self.last_sent)
                .is_none_or(|elapsed| elapsed < self.limits.keepalive_interval)
        {
            return Ok(None);
        }
        let frame = self.seal_empty_control(now)?;
        Ok(Some(SessionEvent::Keepalive(frame)))
    }

    pub fn close(&mut self) -> SessionEvent {
        self.closed = true;
        for state in [&mut self.active, &mut self.pending].into_iter().flatten() {
            state.zeroize_keys();
        }
        if let Some(old) = self.old_receive.as_mut() {
            old.receive_key.zeroize();
        }
        SessionEvent::Closed
    }

    fn promote_pending(&mut self, now: Instant) {
        let pending = self.pending.take().expect("pending key state exists");
        if let Some(mut old) = self.active.replace(pending) {
            old.send_key.zeroize();
            let old_receive = OldReceive {
                session_id: old.session_id,
                receive_key: old.receive_key,
                replay_window: old.replay_window,
                expires_at: now
                    .checked_add(self.limits.old_key_grace)
                    .expect("old-key grace exceeds the Instant range"),
            };
            self.old_receive = Some(old_receive);
        }
        let active = self.active.as_mut().expect("promoted key state exists");
        active.started_at = now;
        active.sent_bytes = 0;
        self.telemetry = PathTelemetry::default();
    }

    fn expire_old_key(&mut self, now: Instant) {
        let expired = self
            .old_receive
            .as_ref()
            .is_some_and(|old| now.checked_duration_since(old.expires_at).is_some());
        if expired {
            if let Some(mut old) = self.old_receive.take() {
                old.receive_key.zeroize();
            }
        }
    }

    fn receive_state(
        &self,
        target: ReceiveTarget,
    ) -> Option<(SessionId, &Zeroizing<[u8; 32]>, &ReplayWindow)> {
        match target {
            ReceiveTarget::Active => self
                .active
                .as_ref()
                .map(|state| (state.session_id, &state.receive_key, &state.replay_window)),
            ReceiveTarget::Pending => self
                .pending
                .as_ref()
                .map(|state| (state.session_id, &state.receive_key, &state.replay_window)),
            ReceiveTarget::Old => self
                .old_receive
                .as_ref()
                .map(|state| (state.session_id, &state.receive_key, &state.replay_window)),
        }
    }

    fn replay_window_mut(&mut self, target: ReceiveTarget) -> Option<&mut ReplayWindow> {
        match target {
            ReceiveTarget::Active => self.active.as_mut().map(|state| &mut state.replay_window),
            ReceiveTarget::Pending => self.pending.as_mut().map(|state| &mut state.replay_window),
            ReceiveTarget::Old => self
                .old_receive
                .as_mut()
                .map(|state| &mut state.replay_window),
        }
    }
}

struct KeyState {
    session_id: SessionId,
    send_key: Zeroizing<[u8; 32]>,
    receive_key: Zeroizing<[u8; 32]>,
    send_counter: u64,
    replay_window: ReplayWindow,
    started_at: Instant,
    sent_bytes: u64,
}

impl KeyState {
    fn new(
        session_id: SessionId,
        send_key: Zeroizing<[u8; 32]>,
        receive_key: Zeroizing<[u8; 32]>,
        replay_window_size: NonZeroU32,
        now: Instant,
    ) -> Self {
        Self {
            session_id,
            send_key,
            receive_key,
            send_counter: 0,
            replay_window: ReplayWindow::new(replay_window_size),
            started_at: now,
            sent_bytes: 0,
        }
    }

    fn zeroize_keys(&mut self) {
        self.send_key.zeroize();
        self.receive_key.zeroize();
    }
}

struct OldReceive {
    session_id: SessionId,
    receive_key: Zeroizing<[u8; 32]>,
    replay_window: ReplayWindow,
    expires_at: Instant,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceiveTarget {
    Active,
    Pending,
    Old,
}

fn take_keys(output: &mut HandshakeOutput) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let send_key = Zeroizing::new(std::mem::take(&mut output.send_key));
    let receive_key = Zeroizing::new(std::mem::take(&mut output.receive_key));
    output.send_key.zeroize();
    output.receive_key.zeroize();
    (send_key, receive_key)
}

fn frame_header(session_id: SessionId, counter: u64) -> [u8; 16] {
    let mut header = [0; 16];
    header[..8].copy_from_slice(&session_id.0.to_be_bytes());
    header[8..].copy_from_slice(&counter.to_be_bytes());
    header
}

fn nonce(counter: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn padding_error(error: PaddingError) -> SessionError {
    match error {
        PaddingError::Oversized => SessionError::Oversized,
        PaddingError::Invalid => SessionError::InvalidPadding,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HandshakeActivation, HandshakeOutput, ProfileId, PublicKey, SessionId};
    use std::time::Instant;
    use uuid::Uuid;

    fn output(send_key: u8, receive_key: u8, activation: HandshakeActivation) -> HandshakeOutput {
        HandshakeOutput {
            session_id: SessionId(42),
            send_key: [send_key; 32],
            receive_key: [receive_key; 32],
            profile_id: ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
            client_public_key: PublicKey::from_bytes([0x33; 32]),
            registry_generation: 0,
            activation,
        }
    }

    #[test]
    fn send_counter_uses_the_last_value_then_never_wraps() {
        let now = Instant::now();
        let mut session = Session::new(output(1, 2, HandshakeActivation::ClientReady), now);
        session.active.as_mut().unwrap().send_counter = u64::MAX - 1;

        let frame = session.seal_ip(b"last", now).unwrap();
        assert_eq!(frame.counter, u64::MAX - 1);
        assert_eq!(
            session.seal_ip(b"exhausted", now),
            Err(SessionError::CounterExhausted)
        );
        assert_eq!(session.active.as_mut().unwrap().send_counter, u64::MAX);
    }

    #[test]
    fn dropping_unconsumed_handshake_output_zeroizes_directional_keys() {
        let mut output = output(1, 2, HandshakeActivation::ServerPendingTransportProof);

        output.zeroize_keys();

        assert!(output.send_key.iter().all(|byte| *byte == 0));
        assert!(output.receive_key.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn close_zeroizes_active_pending_and_old_receive_keys() {
        let now = Instant::now();
        let mut session = Session::new(output(1, 2, HandshakeActivation::ClientReady), now);
        session
            .rotate(output(3, 4, HandshakeActivation::ClientReady), now)
            .unwrap();
        session
            .rotate(
                output(5, 6, HandshakeActivation::ServerPendingTransportProof),
                now,
            )
            .unwrap();

        session.close();
        let active = session.active.as_ref().unwrap();
        assert!(active.send_key.iter().all(|byte| *byte == 0));
        assert!(active.receive_key.iter().all(|byte| *byte == 0));
        let pending = session.pending.as_ref().unwrap();
        assert!(pending.send_key.iter().all(|byte| *byte == 0));
        assert!(pending.receive_key.iter().all(|byte| *byte == 0));
        assert!(session
            .old_receive
            .as_ref()
            .unwrap()
            .receive_key
            .iter()
            .all(|byte| *byte == 0));
    }
}

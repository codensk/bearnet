use crate::{
    ClientHello, Cookie, Error, HandshakeRateLimiter, ProfileId, Result, ServerHello, SessionId,
    CIPHER_SUITE, CLIENT_NONCE_LEN, MAX_NOISE_MESSAGE_LEN, PROTOCOL_VERSION,
};
use rand::{rngs::OsRng, TryRngCore};
use snow::{
    params::{DHChoice, NoiseParams},
    resolvers::{CryptoResolver, DefaultResolver},
    Builder, HandshakeState,
};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::SocketAddr,
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const NOISE_PROTOCOL_NAME: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const DEFAULT_HANDSHAKE_STATE_CAPACITY: usize = 1_024;

const PROFILE_PAYLOAD_LEN: usize = 16;
const CLIENT_IK_NOISE_LEN: usize = 96;
const PROLOGUE_LEN: usize = 2 + 8 + CLIENT_NONCE_LEN;
const REPLAY_TTL: Duration = Duration::from_secs(300);
const FINAL_RESPONSE_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct IdentityKeyPair {
    private: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl IdentityKeyPair {
    pub fn generate() -> Result<Self> {
        let keypair = Builder::new(noise_params()?)
            .generate_keypair()
            .map_err(|_| Error::Handshake)?;
        let public = PublicKey(
            keypair
                .public
                .as_slice()
                .try_into()
                .map_err(|_| Error::Handshake)?,
        );
        if keypair.private.len() != 32 {
            return Err(Error::Handshake);
        }

        Ok(Self {
            private: Zeroizing::new(keypair.private),
            public,
        })
    }

    pub fn from_private(private: impl Into<Vec<u8>>) -> Result<Self> {
        let private = private.into();
        if private.len() != 32 {
            return Err(Error::Handshake);
        }
        let mut dh = DefaultResolver
            .resolve_dh(&DHChoice::Curve25519)
            .ok_or(Error::Handshake)?;
        dh.set(&private);
        let public = PublicKey::from_slice(dh.pubkey())?;
        Ok(Self {
            private: Zeroizing::new(private),
            public,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_slice(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.try_into().map_err(|_| Error::Handshake)?))
    }
}

pub trait ProfileRegistry {
    fn server_identity(&self) -> &IdentityKeyPair;
    fn profile_by_public_key(&self, public_key: &PublicKey) -> Option<ProfileId>;
    fn registry_generation(&self) -> u64;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CookiePolicy {
    AllowCookieless,
    RequireCookie,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeActivation {
    ClientReady,
    ServerPendingTransportProof,
}

pub struct HandshakeOutput {
    pub session_id: SessionId,
    pub send_key: [u8; 32],
    pub receive_key: [u8; 32],
    pub profile_id: ProfileId,
    pub client_public_key: PublicKey,
    pub registry_generation: u64,
    pub activation: HandshakeActivation,
}

impl HandshakeOutput {
    pub(crate) fn zeroize_keys(&mut self) {
        self.send_key.zeroize();
        self.receive_key.zeroize();
    }
}

impl Drop for HandshakeOutput {
    fn drop(&mut self) {
        self.zeroize_keys();
    }
}

impl fmt::Debug for HandshakeOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandshakeOutput")
            .field("session_id", &self.session_id)
            .field("profile_id", &self.profile_id)
            .field("registry_generation", &self.registry_generation)
            .field("activation", &self.activation)
            .finish_non_exhaustive()
    }
}

pub enum HandshakeStep {
    CookieRequired {
        session_id: SessionId,
        client_nonce: [u8; CLIENT_NONCE_LEN],
    },
    Complete {
        response: Vec<u8>,
        output: HandshakeOutput,
    },
    CachedResponse {
        response: Vec<u8>,
    },
}

pub struct ClientHandshake {
    state: HandshakeState,
    session_id: SessionId,
    client_nonce: [u8; CLIENT_NONCE_LEN],
    client_public_key: PublicKey,
    first_noise_message: Vec<u8>,
}

impl ClientHandshake {
    pub fn start(server_public: PublicKey, client: IdentityKeyPair) -> Result<(Self, Vec<u8>)> {
        let mut session_id = [0; 8];
        let mut client_nonce = [0; CLIENT_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut session_id)
            .map_err(|_| Error::Handshake)?;
        OsRng
            .try_fill_bytes(&mut client_nonce)
            .map_err(|_| Error::Handshake)?;
        let session_id = SessionId(u64::from_be_bytes(session_id));
        let prologue = prologue(session_id, &client_nonce);
        let client_public_key = client.public_key();

        let mut state = Builder::new(noise_params()?)
            .local_private_key(&client.private)
            .map_err(|_| Error::Handshake)?
            .remote_public_key(server_public.as_bytes())
            .map_err(|_| Error::Handshake)?
            .prologue(&prologue)
            .map_err(|_| Error::Handshake)?
            .build_initiator()
            .map_err(|_| Error::Handshake)?;
        let first_noise_message = write_noise(&mut state, &[])?;
        let hello = ClientHello {
            session_id,
            client_nonce,
            cookie: None,
            noise_message: first_noise_message.clone(),
        };
        let mut message = Vec::new();
        hello.encode(&mut message)?;

        Ok((
            Self {
                state,
                session_id,
                client_nonce,
                client_public_key,
                first_noise_message,
            },
            message,
        ))
    }

    pub fn retry(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        let challenge = ServerHello::decode(challenge)?;
        if challenge.session_id != self.session_id
            || challenge.client_nonce != self.client_nonce
            || !challenge.noise_message.is_empty()
        {
            return Err(Error::InvalidField);
        }
        let Some(cookie) = challenge.cookie else {
            return Err(Error::InvalidCookie);
        };
        let retry = ClientHello {
            session_id: self.session_id,
            client_nonce: self.client_nonce,
            cookie: Some(cookie),
            noise_message: self.first_noise_message.clone(),
        };
        let mut message = Vec::new();
        retry.encode(&mut message)?;
        Ok(message)
    }

    pub fn finish(mut self, message: &[u8]) -> Result<HandshakeOutput> {
        let hello = ServerHello::decode(message)?;
        if hello.session_id != self.session_id
            || hello.client_nonce != self.client_nonce
            || hello.cookie.is_some()
            || hello.noise_message.is_empty()
        {
            return Err(Error::InvalidField);
        }

        let mut payload = vec![0; MAX_NOISE_MESSAGE_LEN];
        let payload_len = self
            .state
            .read_message(&hello.noise_message, &mut payload)
            .map_err(|_| Error::Handshake)?;
        if payload_len != PROFILE_PAYLOAD_LEN {
            return Err(Error::Handshake);
        }
        let profile_id = ProfileId(Uuid::from_bytes(
            payload[..PROFILE_PAYLOAD_LEN]
                .try_into()
                .map_err(|_| Error::Handshake)?,
        ));
        let (send_key, receive_key) = self.state.dangerously_get_raw_split();

        Ok(HandshakeOutput {
            session_id: self.session_id,
            send_key,
            receive_key,
            profile_id,
            client_public_key: self.client_public_key,
            registry_generation: 0,
            activation: HandshakeActivation::ClientReady,
        })
    }
}

pub struct ServerHandshake {
    cookie_policy: CookiePolicy,
    replay: ReplayHistory,
    rate_limiter: HandshakeRateLimiter,
}

impl ServerHandshake {
    pub fn new(cookie_policy: CookiePolicy) -> Self {
        Self::with_state_capacity(
            cookie_policy,
            NonZeroUsize::new(DEFAULT_HANDSHAKE_STATE_CAPACITY)
                .expect("default handshake state capacity is nonzero"),
        )
    }

    pub fn with_state_capacity(cookie_policy: CookiePolicy, capacity: NonZeroUsize) -> Self {
        Self::with_rate_limiter(cookie_policy, capacity, HandshakeRateLimiter::default())
    }

    pub fn with_rate_limiter(
        cookie_policy: CookiePolicy,
        capacity: NonZeroUsize,
        rate_limiter: HandshakeRateLimiter,
    ) -> Self {
        Self {
            cookie_policy,
            replay: ReplayHistory {
                capacity,
                seen: HashMap::new(),
                order: VecDeque::new(),
            },
            rate_limiter,
        }
    }

    pub fn state_len(&self) -> usize {
        self.replay.seen.len()
    }

    pub fn state_capacity(&self) -> usize {
        self.replay.capacity.get()
    }

    pub fn source_state_len(&self) -> usize {
        self.rate_limiter.source_len()
    }

    pub fn accept_from(
        &mut self,
        source: SocketAddr,
        message: &[u8],
        registry: &dyn ProfileRegistry,
        cookie: Option<Cookie>,
    ) -> Result<HandshakeStep> {
        self.accept_from_at(source, message, registry, cookie, Instant::now())
    }

    pub fn accept_from_at(
        &mut self,
        source: SocketAddr,
        message: &[u8],
        registry: &dyn ProfileRegistry,
        cookie: Option<Cookie>,
        now: Instant,
    ) -> Result<HandshakeStep> {
        let hello = ClientHello::decode(message)?;
        if hello.noise_message.len() != CLIENT_IK_NOISE_LEN {
            return Err(Error::Handshake);
        }
        if let Some(response) =
            self.replay
                .cached_response(&hello.client_nonce, source, message, now)
        {
            return Ok(HandshakeStep::CachedResponse { response });
        }
        if self.replay.contains(&hello.client_nonce, now) {
            return Err(Error::Replay);
        }
        if let Some(cookie) = cookie {
            if hello.cookie.as_ref() != Some(cookie.as_bytes()) {
                return Err(Error::InvalidCookie);
            }
        } else if self.cookie_policy == CookiePolicy::RequireCookie {
            if hello.cookie.is_some() {
                return Err(Error::InvalidCookie);
            }
            if !self.rate_limiter.allow_challenge(now) {
                return Err(Error::RateLimited);
            }
            return Ok(HandshakeStep::CookieRequired {
                session_id: hello.session_id,
                client_nonce: hello.client_nonce,
            });
        }
        if !self.rate_limiter.allow_noise(source, now) {
            return Err(Error::RateLimited);
        }

        let prologue = prologue(hello.session_id, &hello.client_nonce);
        let identity = registry.server_identity();
        let mut state = Builder::new(noise_params()?)
            .local_private_key(&identity.private)
            .map_err(|_| Error::Handshake)?
            .prologue(&prologue)
            .map_err(|_| Error::Handshake)?
            .build_responder()
            .map_err(|_| Error::Handshake)?;
        let mut payload = vec![0; MAX_NOISE_MESSAGE_LEN];
        let payload_len = state
            .read_message(&hello.noise_message, &mut payload)
            .map_err(|_| Error::Handshake)?;
        if payload_len != 0 {
            return Err(Error::Handshake);
        }

        let remote_static = state.get_remote_static().ok_or(Error::Handshake)?;
        let client_public = PublicKey::from_slice(remote_static)?;
        let profile_id = registry
            .profile_by_public_key(&client_public)
            .ok_or(Error::UnknownProfile)?;
        let response_noise = write_noise(&mut state, profile_id.0.as_bytes())?;
        let response = ServerHello {
            session_id: hello.session_id,
            client_nonce: hello.client_nonce,
            cookie: None,
            noise_message: response_noise,
        };
        let mut response_message = Vec::new();
        response.encode(&mut response_message)?;
        let (initiator_key, responder_key) = state.dangerously_get_raw_split();
        self.replay.insert(
            hello.client_nonce,
            now,
            source,
            message.to_vec(),
            response_message.clone(),
        );

        Ok(HandshakeStep::Complete {
            response: response_message,
            output: HandshakeOutput {
                session_id: hello.session_id,
                send_key: responder_key,
                receive_key: initiator_key,
                profile_id,
                client_public_key: client_public,
                registry_generation: registry.registry_generation(),
                activation: HandshakeActivation::ServerPendingTransportProof,
            },
        })
    }
}

struct ReplayHistory {
    capacity: NonZeroUsize,
    seen: HashMap<[u8; CLIENT_NONCE_LEN], ReplayEntry>,
    order: VecDeque<([u8; CLIENT_NONCE_LEN], Instant)>,
}

struct ReplayEntry {
    request: Vec<u8>,
    response: Vec<u8>,
    source: SocketAddr,
    inserted_at: Instant,
}

impl ReplayHistory {
    fn cached_response(
        &mut self,
        nonce: &[u8; CLIENT_NONCE_LEN],
        source: SocketAddr,
        request: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.prune(now);
        let entry = self.seen.get(nonce)?;
        if entry.source == source
            && entry.request == request
            && now
                .checked_duration_since(entry.inserted_at)
                .is_some_and(|elapsed| elapsed < FINAL_RESPONSE_CACHE_TTL)
        {
            Some(entry.response.clone())
        } else {
            None
        }
    }

    fn contains(&mut self, nonce: &[u8; CLIENT_NONCE_LEN], now: Instant) -> bool {
        self.prune(now);
        self.seen.contains_key(nonce)
    }

    fn insert(
        &mut self,
        nonce: [u8; CLIENT_NONCE_LEN],
        now: Instant,
        source: SocketAddr,
        request: Vec<u8>,
        response: Vec<u8>,
    ) {
        self.prune(now);
        while self.seen.len() >= self.capacity.get() {
            let Some((oldest, _)) = self.order.pop_front() else {
                break;
            };
            self.seen.remove(&oldest);
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = self.seen.entry(nonce) {
            entry.insert(ReplayEntry {
                request,
                response,
                source,
                inserted_at: now,
            });
            self.order.push_back((nonce, now));
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((nonce, inserted)) = self.order.front() {
            if now
                .checked_duration_since(*inserted)
                .is_none_or(|elapsed| elapsed < REPLAY_TTL)
            {
                break;
            }
            let nonce = *nonce;
            self.order.pop_front();
            self.seen.remove(&nonce);
        }
    }
}

fn noise_params() -> Result<NoiseParams> {
    NOISE_PROTOCOL_NAME.parse().map_err(|_| Error::Handshake)
}

fn prologue(session_id: SessionId, client_nonce: &[u8; CLIENT_NONCE_LEN]) -> [u8; PROLOGUE_LEN] {
    let mut prologue = [0; PROLOGUE_LEN];
    prologue[0] = PROTOCOL_VERSION;
    prologue[1] = CIPHER_SUITE;
    prologue[2..10].copy_from_slice(&session_id.0.to_be_bytes());
    prologue[10..].copy_from_slice(client_nonce);
    prologue
}

fn write_noise(state: &mut HandshakeState, payload: &[u8]) -> Result<Vec<u8>> {
    let mut message = vec![0; MAX_NOISE_MESSAGE_LEN];
    let len = state
        .write_message(payload, &mut message)
        .map_err(|_| Error::Handshake)?;
    message.truncate(len);
    Ok(message)
}

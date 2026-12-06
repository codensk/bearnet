mod codec;
mod cookie;
mod error;
mod frame;
mod ids;
mod noise;
mod pacing;
mod padding;
mod rate_limit;
mod replay;
mod session;
mod telemetry;

pub use codec::{ClientHello, ServerHello};
pub use cookie::{Cookie, CookieIssuer, COOKIE_ROTATION_INTERVAL};
pub use error::{Error, Result};
pub use frame::DataFrame;
pub use ids::{ProfileId, SessionId};
pub use noise::{
    ClientHandshake, CookiePolicy, HandshakeActivation, HandshakeOutput, HandshakeStep,
    IdentityKeyPair, ProfileRegistry, PublicKey, ServerHandshake, DEFAULT_HANDSHAKE_STATE_CAPACITY,
    NOISE_PROTOCOL_NAME,
};
pub use pacing::{CongestionConfig, CongestionController, CongestionError, PathSample};
pub use padding::PaddingPolicy;
pub use rate_limit::HandshakeRateLimiter;
pub use replay::{ReplayError, ReplayWindow};
pub use session::{Session, SessionError, SessionEvent, SessionLimits};
pub use telemetry::{PathProbe, PathTelemetry, QuotaUsage, TelemetryError};

pub const PROTOCOL_VERSION: u8 = 1;
pub const CIPHER_SUITE: u8 = 1;
pub const CLIENT_NONCE_LEN: usize = 32;
pub const COOKIE_LEN: usize = 32;
pub const MAX_HANDSHAKE_SIZE: usize = 1_480;

const HELLO_FIXED_LEN: usize = 3 + 8 + CLIENT_NONCE_LEN + 2 + 2;
pub const MAX_NOISE_MESSAGE_LEN: usize = MAX_HANDSHAKE_SIZE - HELLO_FIXED_LEN;

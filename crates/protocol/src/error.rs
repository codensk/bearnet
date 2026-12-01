use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    Oversized,
    UnknownVersion,
    InvalidField,
    Handshake,
    UnknownProfile,
    Replay,
    InvalidCookie,
    CookieExpired,
    RateLimited,
    RandomnessUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Truncated => "input is truncated",
            Self::Oversized => "message exceeds the protocol size limit",
            Self::UnknownVersion => "unknown protocol version",
            Self::InvalidField => "invalid protocol field",
            Self::Handshake => "Noise handshake failed",
            Self::UnknownProfile => "client public key is not registered",
            Self::Replay => "handshake was already accepted",
            Self::InvalidCookie => "cookie authentication failed",
            Self::CookieExpired => "cookie has expired",
            Self::RateLimited => "handshake attempt rate limit exceeded",
            Self::RandomnessUnavailable => "operating system randomness is unavailable",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

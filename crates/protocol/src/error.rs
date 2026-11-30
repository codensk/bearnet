use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    Oversized,
    UnknownVersion,
    InvalidField,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Truncated => "input is truncated",
            Self::Oversized => "message exceeds the protocol size limit",
            Self::UnknownVersion => "unknown protocol version",
            Self::InvalidField => "invalid protocol field",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

use crate::{ClientConfig, ClientMetrics};
use async_trait::async_trait;
use bearnet_protocol::{Error as ProtocolError, SessionError};
use std::{fmt, io};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportKind {
    Udp,
    Https,
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol(ProtocolError),
    Session(SessionError),
    HandshakeTimeout,
    Backpressure,
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "UDP I/O failed: {error}"),
            Self::Protocol(error) => write!(formatter, "protocol handshake failed: {error}"),
            Self::Session(error) => write!(formatter, "session operation failed: {error}"),
            Self::HandshakeTimeout => formatter.write_str("UDP handshake timed out"),
            Self::Backpressure => formatter.write_str("UDP egress queue is full"),
            Self::Closed => formatter.write_str("UDP client is closed"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Session(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ProtocolError> for ClientError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<SessionError> for ClientError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[async_trait]
pub trait Transport: Send {
    async fn connect(config: ClientConfig) -> Result<Self>
    where
        Self: Sized;

    fn kind(&self) -> TransportKind;

    async fn send_ip(&mut self, packet: &[u8]) -> Result<()>;

    async fn recv_ip(&mut self) -> Result<Vec<u8>>;

    fn metrics(&self) -> ClientMetrics;

    async fn close(self: Box<Self>);
}

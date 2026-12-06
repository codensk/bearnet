use crate::HttpsConfig;
use bearnet_protocol::{IdentityKeyPair, PublicKey, SessionLimits};
use std::{fmt, net::SocketAddr, str::FromStr};

#[derive(Clone)]
pub struct ClientProfile {
    pub identity: IdentityKeyPair,
    pub server_public_key: PublicKey,
}

#[derive(Clone)]
pub struct ClientConfig {
    pub profile: ClientProfile,
    pub server_addr: SocketAddr,
    pub mode: TransportMode,
    pub https: Option<HttpsConfig>,
    pub limits: SessionLimits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportMode {
    Auto,
    UdpOnly,
    HttpsOnly,
}

impl FromStr for TransportMode {
    type Err = ParseTransportModeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "udp-only" => Ok(Self::UdpOnly),
            "https-only" => Ok(Self::HttpsOnly),
            _ => Err(ParseTransportModeError),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseTransportModeError;

impl fmt::Display for ParseTransportModeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("transport mode must be auto, udp-only, or https-only")
    }
}

impl std::error::Error for ParseTransportModeError {}

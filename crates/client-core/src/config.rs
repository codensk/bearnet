use bearnet_protocol::{IdentityKeyPair, PublicKey, SessionLimits};
use std::net::SocketAddr;

#[derive(Clone)]
pub struct ClientProfile {
    pub identity: IdentityKeyPair,
    pub server_public_key: PublicKey,
}

pub struct ClientConfig {
    pub profile: ClientProfile,
    pub server_addr: SocketAddr,
    pub mode: TransportMode,
    pub limits: SessionLimits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportMode {
    UdpOnly,
}

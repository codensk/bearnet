mod auto;
mod client;
mod config;
#[cfg(feature = "ffi")]
pub mod ffi;
mod https;
mod metrics;
mod profile;
mod transport;
mod udp;

pub use auto::{TransportFactory, TransportFuture};
pub use client::{BearNetClient, ClientEvent, ConnectionState};
pub use config::{ClientConfig, ClientProfile, ParseTransportModeError, TransportMode};
pub use https::{HttpsConfig, HttpsConfigError, HttpsTransport};
pub use metrics::ClientMetrics;
pub use profile::{parse_profile, ProfileError, MAX_PROFILE_SIZE};
pub use transport::{ClientError, Result, Transport, TransportKind};
pub use udp::{UdpClient, UdpTransport};

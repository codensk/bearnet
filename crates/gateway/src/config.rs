use bearnet_protocol::ProfileId;
use std::{collections::HashMap, fmt, net::SocketAddr};
use url::Url;

pub const MAX_FRAME_BYTES: usize = 65_551;

#[derive(Clone)]
pub struct GatewayConfig {
    pub listen: SocketAddr,
    pub websocket_path: String,
    pub credential_hashes: HashMap<[u8; 32], ProfileId>,
    pub decoy_upstream: Url,
    pub tunnel_upstream: SocketAddr,
    pub max_frame_bytes: usize,
}

impl GatewayConfig {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.websocket_path.is_empty()
            || !self.websocket_path.starts_with('/')
            || self.websocket_path.contains(['?', '#'])
        {
            return Err(ConfigError::WebSocketPath);
        }
        if !matches!(self.decoy_upstream.scheme(), "http" | "https")
            || self.decoy_upstream.host_str().is_none()
            || self.decoy_upstream.cannot_be_a_base()
        {
            return Err(ConfigError::DecoyUpstream);
        }
        if self.tunnel_upstream.port() == 0 {
            return Err(ConfigError::TunnelUpstream);
        }
        if self.max_frame_bytes == 0 || self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(ConfigError::FrameLimit);
        }
        Ok(())
    }
}

impl fmt::Debug for GatewayConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayConfig")
            .field("listen", &self.listen)
            .field("websocket_path", &"[redacted]")
            .field("credential_hashes", &"[redacted]")
            .field(
                "decoy_upstream",
                &self.decoy_upstream.origin().ascii_serialization(),
            )
            .field("tunnel_upstream", &self.tunnel_upstream)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    WebSocketPath,
    DecoyUpstream,
    TunnelUpstream,
    FrameLimit,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WebSocketPath => "invalid WebSocket path",
            Self::DecoyUpstream => "invalid decoy upstream",
            Self::TunnelUpstream => "invalid tunnel upstream",
            Self::FrameLimit => "invalid WebSocket frame limit",
        })
    }
}

impl std::error::Error for ConfigError {}

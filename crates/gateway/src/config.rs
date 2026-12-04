use bearnet_protocol::ProfileId;
use serde::Deserialize;
use std::{
    collections::HashMap,
    fmt, fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::Url;

pub const MAX_FRAME_BYTES: usize = 65_551;
const CONFIG_VERSION: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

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
    pub fn load(path: impl AsRef<Path>) -> Result<(Self, PathBuf), ConfigError> {
        let file = open_static_file(path.as_ref())?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigError::Io)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| ConfigError::InvalidToml)?;
        let raw: RawConfig = toml::from_str(&text).map_err(|_| ConfigError::InvalidToml)?;
        if raw.version != CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion);
        }
        if !raw.listen.ip().is_loopback() || raw.listen.port() == 0 {
            return Err(ConfigError::Listen);
        }
        let decoy_upstream =
            Url::parse(&raw.decoy_upstream).map_err(|_| ConfigError::DecoyUpstream)?;
        if decoy_upstream.scheme() != "https"
            || !decoy_upstream.username().is_empty()
            || decoy_upstream.password().is_some()
        {
            return Err(ConfigError::DecoyUpstream);
        }
        if !raw.tunnel_upstream.ip().is_loopback() {
            return Err(ConfigError::TunnelUpstream);
        }
        if raw.runtime_path.as_os_str().is_empty() || raw.runtime_path.file_name().is_none() {
            return Err(ConfigError::RuntimePath);
        }
        let config = Self {
            listen: raw.listen,
            websocket_path: raw.websocket_path,
            credential_hashes: HashMap::new(),
            decoy_upstream,
            tunnel_upstream: raw.tunnel_upstream,
            max_frame_bytes: raw.max_frame_bytes.unwrap_or(MAX_FRAME_BYTES),
        };
        config.validate()?;
        Ok((config, raw.runtime_path))
    }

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

#[cfg(unix)]
fn open_static_file(path: &Path) -> Result<fs::File, ConfigError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ConfigError::Io)?;
    let metadata = file.metadata().map_err(|_| ConfigError::Io)?;
    if !metadata.is_file() {
        return Err(ConfigError::NotRegularFile);
    }
    let current_user = unsafe { libc::geteuid() };
    if metadata.mode() & 0o022 != 0
        || (metadata.uid() != 0 && metadata.uid() != current_user)
    {
        return Err(ConfigError::UnsafePermissions);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_static_file(path: &Path) -> Result<fs::File, ConfigError> {
    if fs::symlink_metadata(path)
        .map_err(|_| ConfigError::Io)?
        .file_type()
        .is_symlink()
    {
        return Err(ConfigError::NotRegularFile);
    }
    let file = fs::File::open(path).map_err(|_| ConfigError::Io)?;
    if !file.metadata().map_err(|_| ConfigError::Io)?.is_file() {
        return Err(ConfigError::NotRegularFile);
    }
    Ok(file)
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
    Io,
    TooLarge,
    InvalidToml,
    UnsupportedVersion,
    NotRegularFile,
    UnsafePermissions,
    Listen,
    WebSocketPath,
    DecoyUpstream,
    TunnelUpstream,
    RuntimePath,
    FrameLimit,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Io => "configuration cannot be read",
            Self::TooLarge => "configuration exceeds 64 KiB",
            Self::InvalidToml => "configuration TOML is invalid",
            Self::UnsupportedVersion => "unsupported configuration version",
            Self::NotRegularFile => "configuration must be a regular non-symlink file",
            Self::UnsafePermissions => "configuration ownership or permissions are unsafe",
            Self::Listen => "listen must be a nonzero loopback socket address",
            Self::WebSocketPath => "invalid WebSocket path",
            Self::DecoyUpstream => "invalid decoy upstream",
            Self::TunnelUpstream => "invalid tunnel upstream",
            Self::RuntimePath => "invalid runtime snapshot path",
            Self::FrameLimit => "invalid WebSocket frame limit",
        })
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    version: u32,
    listen: SocketAddr,
    websocket_path: String,
    decoy_upstream: String,
    tunnel_upstream: SocketAddr,
    runtime_path: PathBuf,
    max_frame_bytes: Option<usize>,
}

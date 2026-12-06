use bearnet_control_client::ControlClient;
use bearnet_protocol::{
    CookiePolicy, IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey, SessionLimits,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fmt, fs,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

const CONFIG_VERSION: u32 = 1;
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;
const DEFAULT_QUEUE_CAPACITY: usize = 256;
const DEFAULT_SHARD_COUNT: usize = 4;
pub const MAX_QUEUE_CAPACITY: usize = 4096;
pub const MAX_SHARD_COUNT: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticProfile {
    pub id: ProfileId,
    pub public_key: PublicKey,
    pub tunnel_ips: Vec<IpAddr>,
}

#[derive(Clone, Debug)]
pub struct PublicConfig {
    profiles: HashMap<ProfileId, StaticProfile>,
    profile_ids: HashMap<PublicKey, ProfileId>,
    routes: HashMap<IpAddr, ProfileId>,
    pub(crate) generation: u64,
}

impl PublicConfig {
    pub fn new(profiles: Vec<StaticProfile>) -> Result<Self, ConfigError> {
        let mut by_id = HashMap::with_capacity(profiles.len());
        let mut profile_ids = HashMap::with_capacity(profiles.len());
        let mut routes = HashMap::new();
        for profile in profiles {
            if profile_ids.insert(profile.public_key, profile.id).is_some() {
                return Err(ConfigError::DuplicateProfileKey);
            }
            for address in &profile.tunnel_ips {
                if routes.insert(*address, profile.id).is_some() {
                    return Err(ConfigError::DuplicateTunnelAddress);
                }
            }
            if by_id.insert(profile.id, profile).is_some() {
                return Err(ConfigError::DuplicateProfileId);
            }
        }
        Ok(Self {
            profiles: by_id,
            profile_ids,
            routes,
            generation: 1,
        })
    }

    pub fn profile(&self, id: ProfileId) -> Option<&StaticProfile> {
        self.profiles.get(&id)
    }

    pub fn profile_id(&self, public_key: &PublicKey) -> Option<ProfileId> {
        self.profile_ids.get(public_key).copied()
    }

    pub fn route(&self, destination: IpAddr) -> Option<ProfileId> {
        self.routes.get(&destination).copied()
    }

    pub fn profiles(&self) -> impl Iterator<Item = &StaticProfile> {
        self.profiles.values()
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
}

pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub relay_listen_addr: Option<SocketAddr>,
    pub runtime_path: Option<PathBuf>,
    pub tun_name: String,
    pub queue_capacity: NonZeroUsize,
    pub shard_count: NonZeroUsize,
    pub cookie_policy: CookiePolicy,
    pub session_limits: SessionLimits,
    pub control: Option<ControlClient>,
    pub(crate) identity: Arc<IdentityKeyPair>,
    pub(crate) public: Arc<PublicConfig>,
    pub(crate) runtime_revision: u64,
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let file = fs::File::open(path).map_err(|error| ConfigError::Io {
            path: path.to_path_buf(),
            error,
        })?;
        let mut bytes = Vec::new();
        io::Read::take(&file, MAX_CONFIG_SIZE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| ConfigError::Io {
                path: path.to_path_buf(),
                error,
            })?;
        if bytes.len() as u64 > MAX_CONFIG_SIZE {
            return Err(ConfigError::TooLarge);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::InvalidToml)?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        if text.len() as u64 > MAX_CONFIG_SIZE {
            return Err(ConfigError::TooLarge);
        }
        let raw: RawConfig = toml::from_str(text).map_err(|_| ConfigError::InvalidToml)?;
        if raw.version != CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion);
        }
        validate_resource_values(
            raw.queue_capacity.unwrap_or(DEFAULT_QUEUE_CAPACITY),
            raw.shard_count.unwrap_or(DEFAULT_SHARD_COUNT),
        )?;
        validate_tun_name(&raw.tun_name)?;
        let identity = IdentityKeyPair::from_private(decode_key(
            &raw.server.identity_private_key,
            "server identity",
        )?)?;
        let profiles = raw
            .profiles
            .into_iter()
            .map(|profile| {
                Ok(StaticProfile {
                    id: ProfileId(profile.id),
                    public_key: PublicKey::from_bytes(decode_key(
                        &profile.public_key,
                        "profile public key",
                    )?),
                    tunnel_ips: profile.tunnel_ips,
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let mut config = Self::new(raw.listen_addr, raw.tun_name, identity, profiles)?;
        config.relay_listen_addr = raw.relay_listen_addr;
        config.runtime_path = raw.runtime_path;
        config.validate()?;
        if let Some(capacity) = raw.queue_capacity {
            config.queue_capacity = NonZeroUsize::new(capacity)
                .ok_or(ConfigError::InvalidRuntimeOption("queue_capacity"))?;
        }
        if let Some(shards) = raw.shard_count {
            config.shard_count = NonZeroUsize::new(shards)
                .ok_or(ConfigError::InvalidRuntimeOption("shard_count"))?;
        }
        if let Some(policy) = raw.cookie_policy {
            config.cookie_policy = policy.into();
        }
        if let Some(control) = raw.control {
            config.control = Some(
                ControlClient::new(control.endpoint, control.service_token)
                    .map_err(|_| ConfigError::InvalidControl)?,
            );
        }
        Ok(config)
    }

    pub fn new(
        listen_addr: SocketAddr,
        tun_name: impl Into<String>,
        identity: IdentityKeyPair,
        profiles: Vec<StaticProfile>,
    ) -> Result<Self, ConfigError> {
        let tun_name = tun_name.into();
        validate_tun_name(&tun_name)?;
        Ok(Self {
            listen_addr,
            relay_listen_addr: None,
            runtime_path: None,
            tun_name,
            queue_capacity: NonZeroUsize::new(DEFAULT_QUEUE_CAPACITY)
                .expect("default queue capacity is nonzero"),
            shard_count: NonZeroUsize::new(DEFAULT_SHARD_COUNT)
                .expect("default shard count is nonzero"),
            cookie_policy: CookiePolicy::RequireCookie,
            session_limits: SessionLimits::default(),
            control: None,
            identity: Arc::new(identity),
            public: Arc::new(PublicConfig::new(profiles)?),
            runtime_revision: 0,
        })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_resource_values(self.queue_capacity.get(), self.shard_count.get())?;
        if self.relay_listen_addr.is_some_and(|address| {
            !address.ip().is_loopback()
                || address.port() == 0
                || address.port() == self.listen_addr.port()
        }) {
            return Err(ConfigError::InvalidRuntimeOption("relay_listen_addr"));
        }
        if self
            .runtime_path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty() || path.file_name().is_none())
        {
            return Err(ConfigError::InvalidRuntimeOption("runtime_path"));
        }
        Ok(())
    }

    pub fn server_public_key(&self) -> PublicKey {
        self.identity.public_key()
    }

    pub fn public_config(&self) -> Arc<PublicConfig> {
        Arc::clone(&self.public)
    }

    pub fn profile_count(&self) -> usize {
        self.public.len()
    }

    pub fn profile(&self, id: ProfileId) -> Option<StaticProfile> {
        self.public.profile(id).cloned()
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerConfig")
            .field("listen_addr", &self.listen_addr)
            .field("tun_name", &self.tun_name)
            .field("queue_capacity", &self.queue_capacity)
            .field("shard_count", &self.shard_count)
            .field("cookie_policy", &self.cookie_policy)
            .field("control", &self.control.as_ref().map(|_| "loopback"))
            .field("profile_count", &self.profile_count())
            .finish_non_exhaustive()
    }
}

pub(crate) struct RegistryView<'a> {
    pub identity: &'a IdentityKeyPair,
    pub public: &'a PublicConfig,
}

impl ProfileRegistry for RegistryView<'_> {
    fn server_identity(&self) -> &IdentityKeyPair {
        self.identity
    }

    fn profile_by_public_key(&self, public_key: &PublicKey) -> Option<ProfileId> {
        self.public.profile_id(public_key)
    }

    fn registry_generation(&self) -> u64 {
        self.public.generation
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io { path: PathBuf, error: io::Error },
    TooLarge,
    InvalidToml,
    UnsupportedVersion,
    InvalidKey(&'static str),
    InvalidTunName,
    InvalidRuntimeOption(&'static str),
    InvalidControl,
    DuplicateProfileId,
    DuplicateProfileKey,
    DuplicateTunnelAddress,
    RegistryGenerationExhausted,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => {
                write!(
                    formatter,
                    "cannot read configuration {}: {error}",
                    path.display()
                )
            }
            Self::TooLarge => formatter.write_str("configuration exceeds 1 MiB"),
            Self::InvalidToml => formatter.write_str("configuration TOML is invalid"),
            Self::UnsupportedVersion => formatter.write_str("unsupported configuration version"),
            Self::InvalidKey(field) => write!(formatter, "{field} is not a 32-byte hex key"),
            Self::InvalidTunName => formatter.write_str("TUN name is invalid"),
            Self::InvalidRuntimeOption("queue_capacity") => {
                write!(
                    formatter,
                    "queue_capacity must be in 1..={MAX_QUEUE_CAPACITY}"
                )
            }
            Self::InvalidRuntimeOption("shard_count") => {
                write!(formatter, "shard_count must be in 1..={MAX_SHARD_COUNT}")
            }
            Self::InvalidRuntimeOption(option) => {
                write!(formatter, "{option} has an invalid value")
            }
            Self::InvalidControl => formatter.write_str("control configuration is invalid"),
            Self::DuplicateProfileId => formatter.write_str("duplicate profile identifier"),
            Self::DuplicateProfileKey => formatter.write_str("duplicate profile public key"),
            Self::DuplicateTunnelAddress => formatter.write_str("duplicate tunnel IP address"),
            Self::RegistryGenerationExhausted => {
                formatter.write_str("registry generation is exhausted")
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<bearnet_protocol::Error> for ConfigError {
    fn from(_: bearnet_protocol::Error) -> Self {
        Self::InvalidKey("server identity")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    version: u32,
    listen_addr: SocketAddr,
    relay_listen_addr: Option<SocketAddr>,
    runtime_path: Option<PathBuf>,
    tun_name: String,
    queue_capacity: Option<usize>,
    shard_count: Option<usize>,
    cookie_policy: Option<RawCookiePolicy>,
    server: RawServer,
    control: Option<RawControl>,
    #[serde(default)]
    profiles: Vec<RawProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    identity_private_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    endpoint: String,
    service_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    id: Uuid,
    public_key: String,
    #[serde(default)]
    tunnel_ips: Vec<IpAddr>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawCookiePolicy {
    RequireCookie,
    AllowCookieless,
}

impl From<RawCookiePolicy> for CookiePolicy {
    fn from(policy: RawCookiePolicy) -> Self {
        match policy {
            RawCookiePolicy::RequireCookie => Self::RequireCookie,
            RawCookiePolicy::AllowCookieless => Self::AllowCookieless,
        }
    }
}

fn decode_key(value: &str, field: &'static str) -> Result<[u8; 32], ConfigError> {
    let decoded = hex::decode(value).map_err(|_| ConfigError::InvalidKey(field))?;
    decoded
        .try_into()
        .map_err(|_| ConfigError::InvalidKey(field))
}

fn validate_resource_values(queue: usize, shards: usize) -> Result<(), ConfigError> {
    if !(1..=MAX_QUEUE_CAPACITY).contains(&queue) {
        return Err(ConfigError::InvalidRuntimeOption("queue_capacity"));
    }
    if !(1..=MAX_SHARD_COUNT).contains(&shards) {
        return Err(ConfigError::InvalidRuntimeOption("shard_count"));
    }
    Ok(())
}

fn validate_tun_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || name.as_bytes().contains(&0)
        || name.contains('/')
    {
        return Err(ConfigError::InvalidTunName);
    }
    Ok(())
}

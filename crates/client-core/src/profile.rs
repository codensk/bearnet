use crate::{ClientConfig, ClientProfile, HttpsConfig, HttpsConfigError, TransportMode};
use bearnet_protocol::{IdentityKeyPair, PaddingPolicy, PublicKey, SessionLimits};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAX_PROFILE_SIZE: usize = 1024 * 1024;
const PROFILE_VERSION: u32 = 1;
const MIN_MTU: u32 = 1280;
const MAX_MTU: u32 = 65_517;
const MAX_PADDING: u16 = 1_024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    format_version: u32,
    profile_id: Uuid,
    identity_private_key: Zeroizing<String>,
    server_public_key: String,
    udp_endpoint: String,
    #[serde(default)]
    https_endpoint: Option<String>,
    #[serde(default)]
    websocket_path: Option<String>,
    #[serde(default)]
    https_credential: Option<Zeroizing<String>>,
    #[serde(default)]
    certificate_sha256: Option<String>,
    tunnel_ips: Vec<IpAddr>,
    mtu: u32,
    #[serde(default)]
    transport_mode: Option<ProfileTransportMode>,
    #[serde(default)]
    padding: Option<u16>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ProfileTransportMode {
    Auto,
    UdpOnly,
    HttpsOnly,
}

impl From<ProfileTransportMode> for TransportMode {
    fn from(mode: ProfileTransportMode) -> Self {
        match mode {
            ProfileTransportMode::Auto => Self::Auto,
            ProfileTransportMode::UdpOnly => Self::UdpOnly,
            ProfileTransportMode::HttpsOnly => Self::HttpsOnly,
        }
    }
}

#[derive(Debug)]
pub enum ProfileError {
    ProfileTooLarge,
    ProfileJson,
    ProfileVersion,
    ProfileExpired,
    InvalidEndpoint,
    InvalidMtu,
    InvalidPadding,
    InvalidIdentity,
    InvalidServerKey,
    IncompleteHttps,
    Https(HttpsConfigError),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileTooLarge => formatter.write_str("profile exceeds 1 MiB"),
            Self::ProfileJson => formatter.write_str("profile JSON is invalid"),
            Self::ProfileVersion => formatter.write_str("unsupported profile version"),
            Self::ProfileExpired => formatter.write_str("profile has expired"),
            Self::InvalidEndpoint => formatter.write_str("UDP endpoint is not a socket address"),
            Self::InvalidMtu => {
                write!(formatter, "MTU must be in {MIN_MTU}..={MAX_MTU}")
            }
            Self::InvalidPadding => formatter.write_str("profile padding exceeds 1024 bytes"),
            Self::InvalidIdentity => {
                formatter.write_str("profile identity is not a 32-byte hex key")
            }
            Self::InvalidServerKey => {
                formatter.write_str("server public key is not a 32-byte hex key")
            }
            Self::IncompleteHttps => formatter.write_str("HTTPS settings are incomplete"),
            Self::Https(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ProfileError {}

pub fn parse_profile(
    bytes: &[u8],
    mode_override: Option<TransportMode>,
) -> Result<(ClientConfig, u32), ProfileError> {
    if bytes.len() > MAX_PROFILE_SIZE {
        return Err(ProfileError::ProfileTooLarge);
    }
    let profile: ProfileFile =
        serde_json::from_slice(bytes).map_err(|_| ProfileError::ProfileJson)?;
    if profile.format_version != PROFILE_VERSION {
        return Err(ProfileError::ProfileVersion);
    }
    if profile.profile_id.is_nil() || profile.tunnel_ips.is_empty() {
        return Err(ProfileError::ProfileJson);
    }
    if !(MIN_MTU..=MAX_MTU).contains(&profile.mtu) {
        return Err(ProfileError::InvalidMtu);
    }
    if profile
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(ProfileError::ProfileExpired);
    }
    if profile.padding.is_some_and(|padding| padding > MAX_PADDING) {
        return Err(ProfileError::InvalidPadding);
    }
    let mode = mode_override
        .or(profile.transport_mode.map(TransportMode::from))
        .unwrap_or(TransportMode::UdpOnly);
    let limits = SessionLimits {
        padding: match profile.padding {
            None | Some(0) => PaddingPolicy::Disabled,
            Some(max_padding) => PaddingPolicy::Randomized { max_padding },
        },
        ..SessionLimits::default()
    };
    let server_addr: SocketAddr = profile
        .udp_endpoint
        .parse()
        .map_err(|_| ProfileError::InvalidEndpoint)?;
    if server_addr.port() == 0 {
        return Err(ProfileError::InvalidEndpoint);
    }
    let https_present = profile.https_endpoint.is_some()
        || profile.websocket_path.is_some()
        || profile.https_credential.is_some()
        || profile.certificate_sha256.is_some();
    let https_complete = profile.https_endpoint.is_some()
        && profile.websocket_path.is_some()
        && profile.https_credential.is_some();
    if (https_present && !https_complete) || (mode != TransportMode::UdpOnly && !https_complete) {
        return Err(ProfileError::IncompleteHttps);
    }
    let https = if https_complete {
        Some(
            HttpsConfig::new(
                profile
                    .https_endpoint
                    .as_deref()
                    .expect("complete HTTPS endpoint"),
                profile
                    .websocket_path
                    .as_deref()
                    .expect("complete HTTPS path"),
                profile
                    .https_credential
                    .as_ref()
                    .map(|credential| credential.as_str())
                    .expect("complete HTTPS credential"),
                profile.certificate_sha256.as_deref(),
            )
            .map_err(ProfileError::Https)?,
        )
    } else {
        None
    };
    let mut private = Zeroizing::new([0; 32]);
    hex::decode_to_slice(profile.identity_private_key.as_bytes(), private.as_mut())
        .map_err(|_| ProfileError::InvalidIdentity)?;
    let identity = IdentityKeyPair::from_private(private.to_vec())
        .map_err(|_| ProfileError::InvalidIdentity)?;
    let mut server_key = [0; 32];
    hex::decode_to_slice(profile.server_public_key, &mut server_key)
        .map_err(|_| ProfileError::InvalidServerKey)?;
    let server_public_key = PublicKey::from_bytes(server_key);
    Ok((
        ClientConfig {
            profile: ClientProfile {
                identity,
                server_public_key,
            },
            server_addr,
            mode,
            https,
            limits,
        },
        profile.mtu,
    ))
}

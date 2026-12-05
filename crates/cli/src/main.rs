use bearnet_cli::{drive_tunnel, DriveError};
use bearnet_client_core::{
    BearNetClient, ClientConfig, ClientError, ClientProfile, HttpsConfig, HttpsConfigError,
    TransportMode,
};
use bearnet_protocol::{IdentityKeyPair, PaddingPolicy, PublicKey, SessionLimits};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    ffi::OsString,
    fmt, fs,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
};
use uuid::Uuid;

const PROFILE_VERSION: u32 = 1;
const MAX_PROFILE_SIZE: u64 = 1024 * 1024;
const MIN_MTU: u32 = 1280;
const MAX_MTU: u32 = 65_517;
const MAX_PADDING: u16 = 1_024;
const USAGE: &str =
    "usage: bearnet-cli connect --profile <path> --tun <name> [--mode auto|https-only|udp-only]";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    format_version: u32,
    profile_id: Uuid,
    identity_private_key: String,
    server_public_key: String,
    udp_endpoint: String,
    #[serde(default)]
    https_endpoint: Option<String>,
    #[serde(default)]
    websocket_path: Option<String>,
    #[serde(default)]
    https_credential: Option<String>,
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

struct ConnectOptions {
    profile: PathBuf,
    tun: String,
    mode: Option<TransportMode>,
}

#[derive(Debug)]
enum CliError {
    Usage,
    ProfileIo { path: PathBuf, error: io::Error },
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
    Tun(io::Error),
    Client(ClientError),
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => formatter.write_str(USAGE),
            Self::ProfileIo { path, error } => {
                write!(formatter, "cannot read profile {}: {error}", path.display())
            }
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
            Self::Tun(error) => write!(formatter, "cannot open TUN device: {error}"),
            Self::Client(error) => write!(formatter, "connection failed: {error}"),
        }
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self::Tun(error)
    }
}

impl From<ClientError> for CliError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<DriveError> for CliError {
    fn from(error: DriveError) -> Self {
        match error {
            DriveError::Io(error) => Self::Tun(error),
            DriveError::Client(error) => Self::Client(error),
        }
    }
}

fn parse_connect(arguments: Vec<OsString>) -> Result<Option<ConnectOptions>, CliError> {
    if arguments.len() == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
        println!("{USAGE}");
        return Ok(None);
    }
    if arguments
        .first()
        .is_none_or(|argument| argument != "connect")
    {
        return Err(CliError::Usage);
    }
    let mut profile = None;
    let mut tun = None;
    let mut mode = None;
    let mut arguments = arguments.into_iter().skip(1);
    while let Some(flag) = arguments.next() {
        let value = arguments.next().ok_or(CliError::Usage)?;
        match flag.to_str() {
            Some("--profile") if profile.is_none() => profile = Some(PathBuf::from(value)),
            Some("--tun") if tun.is_none() => {
                tun = Some(value.into_string().map_err(|_| CliError::Usage)?);
            }
            Some("--mode") if mode.is_none() => {
                let value = value.into_string().map_err(|_| CliError::Usage)?;
                mode = Some(value.parse().map_err(|_| CliError::Usage)?);
            }
            _ => return Err(CliError::Usage),
        }
    }
    Ok(Some(ConnectOptions {
        profile: profile.ok_or(CliError::Usage)?,
        tun: tun.ok_or(CliError::Usage)?,
        mode,
    }))
}

fn decode_key(value: &str, identity: bool) -> Result<[u8; 32], CliError> {
    let decoded = hex::decode(value).map_err(|_| {
        if identity {
            CliError::InvalidIdentity
        } else {
            CliError::InvalidServerKey
        }
    })?;
    decoded.try_into().map_err(|_| {
        if identity {
            CliError::InvalidIdentity
        } else {
            CliError::InvalidServerKey
        }
    })
}

fn load_profile(
    path: &Path,
    mode_override: Option<TransportMode>,
) -> Result<(ClientConfig, u32), CliError> {
    let file = fs::File::open(path).map_err(|error| CliError::ProfileIo {
        path: path.to_path_buf(),
        error,
    })?;
    let mut bytes = Vec::new();
    io::Read::take(&file, MAX_PROFILE_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| CliError::ProfileIo {
            path: path.to_path_buf(),
            error,
        })?;
    if bytes.len() as u64 > MAX_PROFILE_SIZE {
        return Err(CliError::ProfileTooLarge);
    }
    let profile: ProfileFile = serde_json::from_slice(&bytes).map_err(|_| CliError::ProfileJson)?;
    if profile.format_version != PROFILE_VERSION {
        return Err(CliError::ProfileVersion);
    }
    if profile.profile_id.is_nil() || profile.tunnel_ips.is_empty() {
        return Err(CliError::ProfileJson);
    }
    if !(MIN_MTU..=MAX_MTU).contains(&profile.mtu) {
        return Err(CliError::InvalidMtu);
    }
    if profile
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(CliError::ProfileExpired);
    }
    if profile.padding.is_some_and(|padding| padding > MAX_PADDING) {
        return Err(CliError::InvalidPadding);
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
        .map_err(|_| CliError::InvalidEndpoint)?;
    if server_addr.port() == 0 {
        return Err(CliError::InvalidEndpoint);
    }
    let https_present = profile.https_endpoint.is_some()
        || profile.websocket_path.is_some()
        || profile.https_credential.is_some()
        || profile.certificate_sha256.is_some();
    let https_complete = profile.https_endpoint.is_some()
        && profile.websocket_path.is_some()
        && profile.https_credential.is_some();
    if (https_present && !https_complete) || (mode != TransportMode::UdpOnly && !https_complete) {
        return Err(CliError::IncompleteHttps);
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
                    .as_deref()
                    .expect("complete HTTPS credential"),
                profile.certificate_sha256.as_deref(),
            )
            .map_err(CliError::Https)?,
        )
    } else {
        None
    };
    let identity =
        IdentityKeyPair::from_private(decode_key(&profile.identity_private_key, true)?.to_vec())
            .map_err(|_| CliError::InvalidIdentity)?;
    let server_public_key = PublicKey::from_bytes(decode_key(&profile.server_public_key, false)?);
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

struct TunDevice {
    #[cfg(target_os = "linux")]
    file: tokio::io::unix::AsyncFd<fs::File>,
}

impl TunDevice {
    fn open(name: &str, mtu: u32) -> io::Result<Self> {
        if name.is_empty()
            || name.len() >= libc::IFNAMSIZ
            || name.as_bytes().contains(&0)
            || name.contains('/')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN name",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::{os::fd::AsRawFd, os::unix::fs::OpenOptionsExt};
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open("/dev/net/tun")?;
            // SAFETY: Linux ifreq is plain C data for which an all-zero value is valid.
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            for (target, source) in request
                .ifr_name
                .iter_mut()
                .zip(name.as_bytes().iter().copied())
            {
                *target = source as libc::c_char;
            }
            request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
            const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
            // SAFETY: the descriptor is open and request is a writable, initialized ifreq.
            if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if socket < 0 {
                return Err(io::Error::last_os_error());
            }
            request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
            // SAFETY: socket is valid and request remains a writable, initialized ifreq.
            let result = unsafe { libc::ioctl(socket, libc::SIOCSIFMTU, &mut request) };
            let error = io::Error::last_os_error();
            // SAFETY: socket is owned here and is closed exactly once.
            unsafe { libc::close(socket) };
            if result < 0 {
                return Err(error);
            }
            // SAFETY: ownership of the nonblocking descriptor moves into this one AsyncFd.
            let file = unsafe { tokio::io::unix::AsyncFd::register(file)? };
            Ok(Self { file })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mtu;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN devices are supported only on Linux",
            ))
        }
    }

    #[cfg(target_os = "linux")]
    async fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.file.readable().await?;
            match ready.try_io(|inner| {
                let mut file = inner.get_ref();
                io::Read::read(&mut file, buffer)
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.file.writable().await?;
            match ready.try_io(|inner| {
                let mut file = inner.get_ref();
                io::Write::write(&mut file, packet)
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    async fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let _ = buffer;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN devices are supported only on Linux",
        ))
    }

    #[cfg(not(target_os = "linux"))]
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        let _ = packet;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN devices are supported only on Linux",
        ))
    }
}

impl bearnet_cli::TunnelDevice for TunDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        TunDevice::read_packet(self, buffer)
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        TunDevice::write_packet(self, packet)
    }
}

async fn connect(options: ConnectOptions) -> Result<(), CliError> {
    let (config, mtu) = load_profile(&options.profile, options.mode)?;
    let device = TunDevice::open(&options.tun, mtu)?;
    let mut client = BearNetClient::connect(config).await?;
    let result = drive_tunnel(&device, &mut client, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(CliError::from);
    client.close().await;
    result
}

async fn entry() -> Result<(), CliError> {
    let Some(options) = parse_connect(std::env::args_os().skip(1).collect())? else {
        return Ok(());
    };
    connect(options).await
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();
    match entry().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bearnet-cli: {error}");
            ExitCode::from(1)
        }
    }
}

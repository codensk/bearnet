use bearnet_cli::{drive_tunnel, DriveError};
use bearnet_client_core::{
    parse_profile, BearNetClient, ClientConfig, ClientError, ProfileError, TransportMode,
    MAX_PROFILE_SIZE,
};
use std::{
    ffi::OsString,
    fmt, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const USAGE: &str =
    "usage: bearnet-cli connect --profile <path> --tun <name> [--mode auto|https-only|udp-only]";

struct ConnectOptions {
    profile: PathBuf,
    tun: String,
    mode: Option<TransportMode>,
}

#[derive(Debug)]
enum CliError {
    Usage,
    ProfileIo { path: PathBuf, error: io::Error },
    Profile(ProfileError),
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
            Self::Profile(error) => error.fmt(formatter),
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

fn load_profile(
    path: &Path,
    mode_override: Option<TransportMode>,
) -> Result<(ClientConfig, u32), CliError> {
    let file = fs::File::open(path).map_err(|error| CliError::ProfileIo {
        path: path.to_path_buf(),
        error,
    })?;
    let mut bytes = Zeroizing::new(Vec::new());
    io::Read::take(&file, MAX_PROFILE_SIZE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| CliError::ProfileIo {
            path: path.to_path_buf(),
            error,
        })?;
    parse_profile(&bytes, mode_override).map_err(CliError::Profile)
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

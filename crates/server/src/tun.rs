use std::{future::Future, io};

pub trait IpDevice: Send + Sync + 'static {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

pub struct TunDevice {
    #[cfg(target_os = "linux")]
    file: tokio::io::unix::AsyncFd<std::fs::File>,
}

impl TunDevice {
    pub fn open(name: &str) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::{os::fd::AsRawFd, os::unix::fs::OpenOptionsExt};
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
            let file = std::fs::OpenOptions::new()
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
            // SAFETY: the file descriptor remains open, and TUNSETIFF receives a valid,
            // writable ifreq whose name is NUL-terminated and whose flags union is initialized.
            let result = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request) };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: ownership of the open, nonblocking descriptor is transferred to this
            // single AsyncFd registration, which keeps it alive for every readiness operation.
            let file = unsafe { tokio::io::unix::AsyncFd::register(file)? };
            Ok(Self { file })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN devices are supported only on Linux",
            ))
        }
    }
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for TunDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            #[cfg(target_os = "linux")]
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
            #[cfg(not(target_os = "linux"))]
            {
                let _ = buffer;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TUN devices are supported only on Linux",
                ))
            }
        }
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            #[cfg(target_os = "linux")]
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
            #[cfg(not(target_os = "linux"))]
            {
                let _ = packet;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TUN devices are supported only on Linux",
                ))
            }
        }
    }
}

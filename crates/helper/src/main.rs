#[cfg(target_os = "linux")]
mod actions;
#[cfg(target_os = "linux")]
mod protocol;

#[cfg(target_os = "linux")]
fn main() {
    if let Err(error) = run() {
        eprintln!("bearnet-helper: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bearnet-helper: maintenance is supported only on Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use actions::{ActionService, SystemActionExecutor};
    use protocol::{serve_connection, validate_root_peer, validate_root_socket};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    const SOCKET_PATH: &str = "/run/bearnet/helper.sock";
    const STATE_PATH: &str = "/var/lib/bearnet/helper";

    if unsafe { libc::geteuid() } != 0 {
        return Err("bearnet-helper must run as root".into());
    }

    fn root_directory(path: &Path, mode: u32) -> std::io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.permissions().mode() & 0o022 != 0
                {
                    return Err(std::io::Error::other("unsafe BearNet directory"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(false)
                    .mode(mode)
                    .create(path)?;
            }
            Err(error) => return Err(error),
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    root_directory(Path::new("/run/bearnet"), 0o755)?;
    root_directory(Path::new("/var/lib/bearnet"), 0o755)?;
    root_directory(Path::new(STATE_PATH), 0o700)?;
    let socket_path = Path::new(SOCKET_PATH);
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() || metadata.uid() != 0 {
                return Err(std::io::Error::other("unsafe existing helper socket").into());
            }
            std::fs::remove_file(socket_path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    validate_root_socket(socket_path)?;
    let service = Arc::new(ActionService::new(
        STATE_PATH,
        SystemActionExecutor::default(),
    )?);

    loop {
        let (mut stream, _) = listener.accept()?;
        if validate_root_peer(&stream).is_err() {
            continue;
        }
        let service = service.clone();
        std::thread::spawn(move || {
            let _ = serve_connection(&mut stream, Duration::from_secs(30), move |request| {
                service.handle(request)
            });
        });
    }
}

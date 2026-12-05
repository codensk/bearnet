#[cfg(target_os = "linux")]
mod actions;
#[cfg(target_os = "linux")]
mod client;
#[cfg(target_os = "linux")]
mod protocol;

#[cfg(target_os = "linux")]
fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.len() == 1 && arguments[0] == "--client" {
        if let Err(error) = client_main() {
            eprintln!("bearnet-helper client: {error}");
            std::process::exit(1);
        }
        return;
    }
    if arguments.is_empty() && unsafe { libc::getuid() } != 0 && unsafe { libc::geteuid() } == 0 {
        eprintln!("usage: bearnet-helper [--client]");
        std::process::exit(2);
    }
    if !arguments.is_empty() {
        eprintln!("usage: bearnet-helper [--client]");
        std::process::exit(2);
    }
    if let Err(error) = run() {
        eprintln!("bearnet-helper: {error}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn client_main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    let mut request = Vec::new();
    std::io::stdin()
        .take((protocol::MAX_REQUEST_BYTES + 2) as u64)
        .read_to_end(&mut request)?;
    if request.len() > protocol::MAX_REQUEST_BYTES + 1 {
        return Err(protocol::ProtocolError::RequestTooLarge.into());
    }
    let response = client::execute(&request)?;
    std::io::stdout().write_all(&response)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bearnet-helper: maintenance is supported only on Linux");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn root_directory(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
            actions::create_directory_durable(path, mode)?;
        }
        Err(error) => return Err(error),
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    actions::sync_directory(path)?;
    if let Some(parent) = path.parent() {
        actions::sync_directory(parent)?;
    }
    Ok(())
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::root_directory;
    use crate::actions::{clear_directory_sync_observer, set_directory_sync_observer};
    use std::sync::{Arc, Mutex};

    #[test]
    fn existing_root_directory_syncs_its_parent_not_only_itself() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("existing-root-directory");
        std::fs::create_dir(&path).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let observed = events.clone();
        set_directory_sync_observer(move |path| {
            observed.lock().unwrap().push(path.to_path_buf());
        });
        root_directory(&path, 0o700).unwrap();
        clear_directory_sync_observer();

        let events = events.lock().unwrap();
        assert!(events.iter().any(|synced| synced == &path));
        assert!(
            events.iter().any(|synced| synced == directory.path()),
            "production existing-directory sync omitted its parent: {events:?}"
        );
    }
}

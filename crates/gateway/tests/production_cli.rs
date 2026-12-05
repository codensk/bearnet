#![cfg(unix)]

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

const TEST_TIMEOUT: Duration = Duration::from_secs(4);
const USAGE: &str = "usage: bearnet-gateway run --config <path>";
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bearnet-gateway-cli-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ManagedChild {
    child: Option<Child>,
}

impl ManagedChild {
    fn spawn(config: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_bearnet-gateway"))
            .args(["run", "--config"])
            .arg(config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self { child: Some(child) }
    }

    fn wait_until_ready(&mut self, address: SocketAddr) {
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
                return;
            }
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("gateway exited during startup with {status}");
            }
            assert!(Instant::now() < deadline, "gateway startup timed out");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal_and_wait(mut self, signal: &str) -> Output {
        let mut child = self.child.take().unwrap();
        let status = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success(), "failed to send SIG{signal}");
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("gateway did not stop after SIG{signal}");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn expect_fifo_rejection(mut self, expected_error: &str) {
        let mut child = self.child.take().unwrap();
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            if child.try_wait().unwrap().is_some() {
                let output = child.wait_with_output().unwrap();
                assert!(!output.status.success());
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(
                    stderr.contains(expected_error),
                    "unexpected FIFO rejection error: {stderr}"
                );
                assert!(stderr.len() <= 512);
                return;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("gateway blocked instead of rejecting a FIFO");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_private(path: &Path, contents: &[u8]) {
    fs::write(path, contents).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).unwrap();
}

fn make_fifo(path: &Path) {
    assert!(fs::symlink_metadata(path).is_err());
    let status = Command::new("mkfifo").arg("--").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo failed");
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.file_type().is_fifo(), "fixture is not a FIFO");
    let mut permissions = metadata.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).unwrap();
}

fn write_config(path: &Path, runtime: &Path, address: SocketAddr, frame_limit: bool) {
    let contents = format!(
        "version = 1\nlisten = \"{address}\"\nwebsocket_path = \"/private-relay\"\ndecoy_upstream = \"https://127.0.0.1:9/\"\ntunnel_upstream = \"127.0.0.1:9\"\nruntime_path = \"{}\"\n{}",
        runtime.display(),
        if frame_limit {
            "max_frame_bytes = 4096\n"
        } else {
            ""
        }
    );
    write_private(path, contents.as_bytes());
}

fn credential_hash(credential: &str) -> String {
    hex::encode(Sha256::digest(credential.as_bytes()))
}

fn snapshot(revision: u64, credential: &str) -> Vec<u8> {
    format!(
        "{{\"revision\":{revision},\"profiles\":[{{\"id\":\"00112233-4455-6677-8899-aabbccddeeff\",\"user_id\":\"ffeeddcc-bbaa-9988-7766-554433221100\",\"public_key\":\"{}\",\"credential_hash\":\"{}\",\"tunnel_ips\":[\"10.20.0.2\",\"fd20::2\"],\"expires_at\":null,\"quota_bytes\":null,\"used_bytes\":0,\"max_sessions\":1,\"padding\":null}}]}}",
        "11".repeat(32),
        credential_hash(credential)
    )
    .into_bytes()
}

fn replace_snapshot(path: &Path, contents: &[u8]) {
    let temporary = path.with_extension("new");
    write_private(&temporary, contents);
    fs::rename(temporary, path).unwrap();
}

fn unused_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn upgrade_status(address: SocketAddr, credential: &str) -> u16 {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(250)).unwrap();
    stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    write!(
        stream,
        "GET /private-relay HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: bearnet.v1\r\nAuthorization: Bearer {credential}\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let mut buffer = [0_u8; 512];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        let length = stream.read(&mut buffer).unwrap();
        assert_ne!(length, 0, "gateway closed before its upgrade response");
        response.extend_from_slice(&buffer[..length]);
    }
    String::from_utf8(response)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

fn wait_for_upgrade(address: SocketAddr, credential: &str) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if upgrade_status(address, credential) == 101 {
            return;
        }
        assert!(Instant::now() < deadline, "runtime revision was not loaded");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn help_succeeds_and_invalid_arguments_print_usage() {
    for flag in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_bearnet-gateway"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout).unwrap().contains(USAGE));
        assert!(output.stderr.is_empty());
    }

    let invalid_arguments: &[&[&str]] = &[
        &[],
        &["run"],
        &["run", "--config"],
        &["--config", "gateway.toml"],
        &["run", "--config", "gateway.toml", "extra"],
        &["unknown"],
    ];
    for arguments in invalid_arguments {
        let output = Command::new(env!("CARGO_BIN_EXE_bearnet-gateway"))
            .args(*arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8(output.stderr).unwrap().contains(USAGE));
    }
}

#[test]
fn production_binary_uses_initial_credentials_and_revision_then_stops_on_sigterm() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    let address = unused_address();
    let original = "original-high-entropy-loopback-test-credential";
    let reissued = "reissued-high-entropy-loopback-test-credential";
    write_config(&config_path, &runtime_path, address, true);
    write_private(&runtime_path, &snapshot(7, original));

    let mut child = ManagedChild::spawn(&config_path);
    child.wait_until_ready(address);
    assert_eq!(upgrade_status(address, original), 101);

    replace_snapshot(&runtime_path, &snapshot(7, reissued));
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        upgrade_status(address, original),
        101,
        "a snapshot at the initial revision must not replace initial credentials"
    );

    replace_snapshot(&runtime_path, &snapshot(8, reissued));
    wait_for_upgrade(address, reissued);

    let output = child.signal_and_wait("TERM");
    assert!(output.status.success(), "SIGTERM exit was not successful");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains(original));
    assert!(!stderr.contains(reissued));
    assert!(!stderr.contains(&credential_hash(original)));
    assert!(!stderr.contains(&credential_hash(reissued)));
}

#[test]
fn empty_revision_zero_snapshot_starts_and_sigint_stops_gracefully() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    let address = unused_address();
    write_config(&config_path, &runtime_path, address, false);
    write_private(&runtime_path, br#"{"revision":0,"profiles":[]}"#);

    let mut child = ManagedChild::spawn(&config_path);
    child.wait_until_ready(address);
    let output = child.signal_and_wait("INT");
    assert!(output.status.success(), "SIGINT exit was not successful");
}

#[test]
fn startup_bind_failure_is_nonzero_and_concise() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    write_config(&config_path, &runtime_path, address, true);
    write_private(&runtime_path, br#"{"revision":0,"profiles":[]}"#);

    let output = Command::new(env!("CARGO_BIN_EXE_bearnet-gateway"))
        .args(["run", "--config"])
        .arg(&config_path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("gateway I/O failed"),
        "unexpected error: {stderr}"
    );
    assert!(stderr.len() <= 512);
}

#[test]
fn fifo_static_config_is_rejected_without_blocking() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    write_private(&runtime_path, br#"{"revision":0,"profiles":[]}"#);
    make_fifo(&config_path);

    ManagedChild::spawn(&config_path).expect_fifo_rejection("configuration");
}

#[test]
fn fifo_initial_runtime_is_rejected_without_blocking() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    let address = unused_address();
    write_config(&config_path, &runtime_path, address, true);
    make_fifo(&runtime_path);

    ManagedChild::spawn(&config_path).expect_fifo_rejection("runtime snapshot");
}

#[test]
fn fifo_runtime_reload_does_not_block_sigterm() {
    let directory = Directory::new();
    let config_path = directory.0.join("gateway.toml");
    let runtime_path = directory.0.join("runtime.json");
    let address = unused_address();
    write_config(&config_path, &runtime_path, address, true);
    write_private(&runtime_path, br#"{"revision":0,"profiles":[]}"#);

    let mut child = ManagedChild::spawn(&config_path);
    child.wait_until_ready(address);
    let fifo = directory.0.join("runtime.fifo");
    make_fifo(&fifo);
    fs::rename(fifo, &runtime_path).unwrap();
    assert!(fs::symlink_metadata(&runtime_path)
        .unwrap()
        .file_type()
        .is_fifo());
    thread::sleep(Duration::from_millis(300));

    let output = child.signal_and_wait("TERM");
    assert!(
        output.status.success(),
        "SIGTERM was blocked by a FIFO runtime reload"
    );
}

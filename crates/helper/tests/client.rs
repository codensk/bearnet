#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../src/client.rs"]
mod client;
#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;

use protocol::{MaintenanceState, Operation};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use std::time::Duration;

static SOCKET_FIXTURE: Mutex<()> = Mutex::new(());

#[test]
fn privileged_client_uses_only_the_fixed_root_socket_and_typed_protocol() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _fixture = SOCKET_FIXTURE.lock().unwrap();
    let directory = std::path::Path::new("/run/bearnet");
    let socket = directory.join("helper.sock");
    assert!(!socket.exists(), "disposable test socket already exists");
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    protocol::validate_root_socket(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        protocol::validate_root_peer(&stream).unwrap();
        let request = protocol::read_request(&mut stream, Duration::from_secs(1)).unwrap();
        assert!(matches!(request.operation, Operation::Status));
        protocol::write_response(
            &mut stream,
            Duration::from_secs(1),
            &protocol::MaintenanceStatus {
                state: MaintenanceState::Healthy,
                current_version: Some("0.1.0".to_owned()),
                available_version: None,
                receipt: None,
            },
        )
        .unwrap();
    });

    std::env::set_var("BEARNET_HELPER_SOCKET", "/tmp/arbitrary-helper.sock");
    let response = client::execute(b"{\"operation\":\"status\"}\n").unwrap();

    let status: protocol::MaintenanceStatus = serde_json::from_slice(&response).unwrap();
    assert_eq!(status.state, MaintenanceState::Healthy);
    assert_eq!(status.current_version.as_deref(), Some("0.1.0"));
    assert!(client::execute(b"{\"operation\":\"invented\"}\n").is_err());
    server.join().unwrap();
    fs::remove_file(socket).unwrap();
    fs::remove_dir(directory).unwrap();
}

fn assert_real_root_identity(stream: &UnixStream) {
    use std::os::fd::AsRawFd;
    let mut credential: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credential as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    assert_eq!(result, 0);
    let status = fs::read_to_string(format!("/proc/{}/status", credential.pid)).unwrap();
    let ids = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap()
        .split_whitespace()
        .skip(1)
        .collect::<Vec<_>>();
    assert_eq!(ids, ["0", "0", "0", "0"], "real UID was not normalized");
}

fn install_setuid_client(directory: &std::path::Path) -> std::path::PathBuf {
    let client = directory.join("bearnet-maintenance-client");
    fs::copy(env!("CARGO_BIN_EXE_bearnet-helper"), &client).unwrap();
    let status = std::process::Command::new("chown")
        .args(["root:bearnet-control"])
        .arg(&client)
        .status()
        .unwrap();
    assert!(status.success());
    fs::set_permissions(&client, fs::Permissions::from_mode(0o4750)).unwrap();
    assert_eq!(
        fs::metadata(&client).unwrap().permissions().mode() & 0o7777,
        0o4750
    );
    client
}

fn run_as_control(client: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new("/usr/bin/setpriv");
    command
        .args([
            "--reuid=bearnet-control",
            "--regid=bearnet-control",
            "--clear-groups",
        ])
        .arg(client)
        .args(arguments)
        .env("BEARNET_HELPER_SOCKET", "/tmp/arbitrary-helper.sock")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().unwrap();
    if arguments == ["--client"] {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"{\"operation\":\"status\"}\n")
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn real_unprivileged_setuid_client_is_a_root_peer_for_all_four_operations() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _fixture = SOCKET_FIXTURE.lock().unwrap();
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let client = install_setuid_client(directory.path());
    let socket_directory = std::path::Path::new("/run/bearnet");
    let socket = socket_directory.join("helper.sock");
    assert!(!socket.exists());
    fs::create_dir(socket_directory).unwrap();
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let server = std::thread::spawn(move || {
        for expected in [
            Operation::Status,
            Operation::CheckUpdate,
            Operation::ApplyUpdate,
            Operation::Rollback,
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            protocol::validate_root_peer(&stream).unwrap();
            assert_real_root_identity(&stream);
            let request = protocol::read_request(&mut stream, Duration::from_secs(2)).unwrap();
            assert!(matches!(request.operation, actual if actual == expected));
            let receipt = match request.operation {
                Operation::ApplyUpdate | Operation::Rollback => {
                    request.operation_id.map(|id| protocol::OperationReceipt {
                        operation_id: id,
                        operation: match request.operation {
                            Operation::ApplyUpdate => protocol::OperationKind::ApplyUpdate,
                            Operation::Rollback => protocol::OperationKind::Rollback,
                            _ => unreachable!(),
                        },
                        outcome: protocol::MaintenanceReceiptOutcome::Completed,
                    })
                }
                _ => None,
            };
            protocol::write_response(
                &mut stream,
                Duration::from_secs(2),
                &protocol::MaintenanceStatus {
                    state: MaintenanceState::Healthy,
                    current_version: Some("0.1.0".to_owned()),
                    available_version: None,
                    receipt,
                },
            )
            .unwrap();
        }
    });

    for operation in ["status", "check_update", "apply_update", "rollback"] {
        let request = if operation == "status" || operation == "check_update" {
            format!("{{\"operation\":\"{operation}\"}}\n")
        } else {
            format!(
                "{{\"operation\":\"{operation}\",\"operation_id\":\"{}\"}}\n",
                uuid::Uuid::new_v4()
            )
        };
        let mut command = std::process::Command::new("/usr/bin/setpriv");
        command
            .args([
                "--reuid=bearnet-control",
                "--regid=bearnet-control",
                "--clear-groups",
            ])
            .arg(&client)
            .arg("--client")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "real setuid operation {operation} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    server.join().unwrap();
    fs::remove_file(socket).unwrap();
    fs::remove_dir(socket_directory).unwrap();
}

#[test]
fn setuid_client_rejects_daemon_and_arbitrary_arguments_before_root_actions() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let _fixture = SOCKET_FIXTURE.lock().unwrap();
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let client = install_setuid_client(directory.path());
    let socket_directory = std::path::Path::new("/run/bearnet");
    let socket = socket_directory.join("helper.sock");
    fs::create_dir(socket_directory).unwrap();
    assert!(!socket.exists());
    let mut child = std::process::Command::new("/usr/bin/setpriv")
        .args([
            "--reuid=bearnet-control",
            "--regid=bearnet-control",
            "--clear-groups",
        ])
        .arg(&client)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2));
            break;
        }
        assert!(
            !socket.exists(),
            "setuid no-arg invocation started a root daemon"
        );
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no-arg setuid invocation remained running as a daemon");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!socket.exists());
    let output = run_as_control(&client, &["--client", "--socket", "/tmp/arbitrary"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!socket.exists());
    fs::remove_dir(socket_directory).unwrap();
}

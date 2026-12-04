#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../src/actions.rs"]
mod actions;
#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;

use actions::{ActionError, ActionExecutor, ActionService, ExecutionLock};
use protocol::{
    decode_request, encode_response, read_request, serve_connection, validate_root_peer,
    validate_root_socket, MaintenanceReceiptOutcome, MaintenanceState, MaintenanceStatus,
    Operation, OperationKind, OperationReceipt, ProtocolError, MAX_REQUEST_BYTES,
};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;
use uuid::Uuid;

fn parse(payload: &str) -> Result<protocol::MaintenanceRequest, ProtocolError> {
    decode_request(format!("{payload}\n").as_bytes())
}

#[test]
fn request_json_accepts_exactly_four_control_operations_and_rejects_extra_capabilities() {
    assert_eq!(
        parse(r#"{"operation":"status"}"#).unwrap().operation,
        Operation::Status
    );
    assert_eq!(
        parse(r#"{"operation":"check_update"}"#).unwrap().operation,
        Operation::CheckUpdate
    );
    let apply_id = Uuid::new_v4();
    let rollback_id = Uuid::new_v4();
    let apply = parse(&format!(
        r#"{{"operation":"apply_update","operation_id":"{apply_id}"}}"#
    ))
    .unwrap();
    assert_eq!(apply.operation, Operation::ApplyUpdate);
    assert_eq!(apply.operation_id, Some(apply_id));
    assert_eq!(apply.operation_kind, None);
    let rollback = parse(&format!(
        r#"{{"operation":"rollback","operation_id":"{rollback_id}"}}"#
    ))
    .unwrap();
    assert_eq!(rollback.operation, Operation::Rollback);
    let query = parse(&format!(
        r#"{{"operation":"status","operation_id":"{apply_id}","operation_kind":"apply_update"}}"#
    ))
    .unwrap();
    assert_eq!(query.operation_id, Some(apply_id));
    assert_eq!(query.operation_kind, Some(OperationKind::ApplyUpdate));

    for invalid in [
        r#"{"operation":"render_config"}"#.to_owned(),
        r#"{"operation":"reload"}"#.to_owned(),
        r#"{"operation":"backup"}"#.to_owned(),
        r#"{"operation":"restore"}"#.to_owned(),
        r#"{"operation":"status","unknown":true}"#.to_owned(),
        r#"{"operation":"status","command":"id"}"#.to_owned(),
        r#"{"operation":"apply_update","path":"/tmp/x"}"#.to_owned(),
        r#"{"operation":"apply_update","requested_version":"9.9.9"}"#.to_owned(),
        r#"{"operation":"apply_update"}"#.to_owned(),
        format!(
            r#"{{"operation":"apply_update","operation_id":"{apply_id}","operation_kind":"apply_update"}}"#
        ),
        format!(r#"{{"operation":"check_update","operation_id":"{apply_id}"}}"#),
        format!(r#"{{"operation":"status","operation_id":"{apply_id}"}}"#),
        r#"{"operation":"status","operation_kind":"apply_update"}"#.to_owned(),
        format!(
            r#"{{"operation":"rollback","operation_id":"{rollback_id}","operation_kind":"rollback"}}"#
        ),
    ] {
        assert!(
            parse(&invalid).is_err(),
            "accepted invalid request: {invalid}"
        );
    }
}

fn read_payload(
    payload: Vec<u8>,
    timeout: Duration,
) -> Result<protocol::MaintenanceRequest, ProtocolError> {
    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    let writer_thread = std::thread::spawn(move || {
        writer.write_all(&payload).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let result = read_request(&mut reader, timeout);
    writer_thread.join().unwrap();
    result
}

#[test]
fn request_reader_enforces_256_bytes_one_newline_and_timeouts() {
    let prefix = r#"{"operation":"status"}"#;
    let exact = format!(
        "{}{}\n",
        prefix,
        " ".repeat(MAX_REQUEST_BYTES - prefix.len())
    );
    assert_eq!(exact.len(), MAX_REQUEST_BYTES + 1);
    assert_eq!(
        read_payload(exact.into_bytes(), Duration::from_secs(1))
            .unwrap()
            .operation,
        Operation::Status
    );

    let oversized = format!(
        "{}{}\n",
        prefix,
        " ".repeat(MAX_REQUEST_BYTES + 1 - prefix.len())
    );
    assert!(matches!(
        read_payload(oversized.into_bytes(), Duration::from_secs(1)),
        Err(ProtocolError::RequestTooLarge)
    ));
    assert!(read_payload(
        br#"{"operation":"status"}"#.to_vec(),
        Duration::from_secs(1)
    )
    .is_err());
    assert!(read_payload(
        b"{\"operation\":\"status\"}\n{}\n".to_vec(),
        Duration::from_secs(1)
    )
    .is_err());

    let (mut reader, writer) = UnixStream::pair().unwrap();
    let started = Instant::now();
    assert!(matches!(
        read_request(&mut reader, Duration::from_millis(30)),
        Err(ProtocolError::Timeout)
    ));
    assert!(started.elapsed() >= Duration::from_millis(20));
    drop(writer);
}

#[test]
fn response_json_deserializes_as_control_maintenance_status_and_is_capped() {
    let id = Uuid::new_v4();
    let status = MaintenanceStatus {
        state: MaintenanceState::Failed,
        current_version: None,
        available_version: None,
        receipt: Some(OperationReceipt {
            operation_id: id,
            operation: OperationKind::Rollback,
            outcome: MaintenanceReceiptOutcome::NotReceived,
        }),
    };
    let encoded = encode_response(&status).unwrap();
    assert!(encoded.ends_with(b"\n"));
    let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(value["state"], "failed");
    assert!(value.as_object().unwrap().contains_key("current_version"));
    assert!(value["current_version"].is_null());
    assert!(value.as_object().unwrap().contains_key("available_version"));
    assert_eq!(value["receipt"]["operation_id"], id.to_string());
    assert_eq!(value["receipt"]["operation"], "rollback");
    assert_eq!(value["receipt"]["outcome"], "not_received");
    let control: bearnet_control::MaintenanceStatus = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(control.state, bearnet_control::MaintenanceState::Failed);
    let control_receipt = control.receipt.unwrap();
    assert_eq!(control_receipt.operation_id, id);
    assert_eq!(
        control_receipt.operation,
        bearnet_control::MaintenanceOperationKind::Rollback
    );
    assert_eq!(
        control_receipt.outcome,
        bearnet_control::MaintenanceReceiptOutcome::NotReceived
    );

    let without_receipt = MaintenanceStatus {
        state: MaintenanceState::Healthy,
        current_version: Some("1.0.0".to_owned()),
        available_version: None,
        receipt: None,
    };
    let value: serde_json::Value =
        serde_json::from_slice(&encode_response(&without_receipt).unwrap()).unwrap();
    assert!(value.get("receipt").is_none());
    let oversized = MaintenanceStatus {
        current_version: Some("x".repeat(17 * 1024)),
        ..without_receipt
    };
    assert!(matches!(
        encode_response(&oversized),
        Err(ProtocolError::ResponseTooLarge)
    ));
}

#[derive(Default)]
struct FakeState {
    calls: usize,
    block: bool,
    started: bool,
    released: bool,
}

#[derive(Clone, Default)]
struct FakeExecutor {
    state: Arc<(Mutex<FakeState>, Condvar)>,
}

impl FakeExecutor {
    fn calls(&self) -> usize {
        self.state.0.lock().unwrap().calls
    }

    fn block(&self) {
        self.state.0.lock().unwrap().block = true;
    }

    fn wait_until_started(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut state = self.state.0.lock().unwrap();
        while !state.started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "operation did not start");
            let (next, _) = self.state.1.wait_timeout(state, remaining).unwrap();
            state = next;
        }
    }

    fn release(&self) {
        let mut state = self.state.0.lock().unwrap();
        state.released = true;
        self.state.1.notify_all();
    }
}

impl ActionExecutor for FakeExecutor {
    fn current_version(&self) -> Result<String, ActionError> {
        Ok("1.0.0".to_owned())
    }

    fn available_version(&self) -> Result<Option<String>, ActionError> {
        Ok(Some("1.1.0".to_owned()))
    }

    fn execute(
        &self,
        _operation: OperationKind,
        _id: Uuid,
        _execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError> {
        let mut state = self.state.0.lock().unwrap();
        state.calls += 1;
        state.started = true;
        self.state.1.notify_all();
        while state.block && !state.released {
            state = self.state.1.wait(state).unwrap();
        }
        Ok(())
    }
}

fn listener(path: &Path) -> UnixListener {
    let listener = UnixListener::bind(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    listener
}

fn spawn_control_server(
    listener: UnixListener,
    service: Arc<ActionService<FakeExecutor>>,
    connections: usize,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().unwrap();
            validate_root_peer(&stream).unwrap();
            let service = service.clone();
            let _ = serve_connection(&mut stream, Duration::from_secs(5), move |request| {
                service.handle(request)
            });
        }
    })
}

#[test]
fn control_client_uses_all_four_operations_over_the_real_socket() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let directory = tempdir().unwrap();
        let socket = directory.path().join("helper.sock");
        let executor = FakeExecutor::default();
        let service =
            Arc::new(ActionService::new(directory.path().join("state"), executor.clone()).unwrap());
        let server = spawn_control_server(listener(&socket), service, 4);
        let client = bearnet_control::MaintenanceService::new(&socket);

        let status = client.status().await.unwrap();
        assert_eq!(status.current_version.as_deref(), Some("1.0.0"));
        let update = client.check_update().await.unwrap();
        assert_eq!(
            update.state,
            bearnet_control::MaintenanceState::UpdateAvailable
        );
        assert_eq!(update.available_version.as_deref(), Some("1.1.0"));
        let apply = client.apply_update(Uuid::new_v4()).await.unwrap();
        assert_eq!(
            apply.receipt.unwrap().outcome,
            bearnet_control::MaintenanceReceiptOutcome::Completed
        );
        let rollback = client.rollback(Uuid::new_v4()).await.unwrap();
        assert_eq!(
            rollback.receipt.unwrap().outcome,
            bearnet_control::MaintenanceReceiptOutcome::Completed
        );
        server.join().unwrap();
        assert_eq!(executor.calls(), 2);
    });
}

#[test]
fn client_timeout_and_disconnect_do_not_cancel_or_lose_the_final_receipt() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let directory = tempdir().unwrap();
        let socket = directory.path().join("helper.sock");
        let executor = FakeExecutor::default();
        executor.block();
        let service =
            Arc::new(ActionService::new(directory.path().join("state"), executor.clone()).unwrap());
        let server = spawn_control_server(listener(&socket), service.clone(), 3);
        let id = Uuid::new_v4();
        let short_timeout =
            bearnet_control::MaintenanceService::with_timeout(&socket, Duration::from_millis(50));
        assert!(matches!(
            short_timeout.apply_update(id).await,
            Err(bearnet_control::Error::MaintenanceTimeout)
        ));
        executor.wait_until_started();
        executor.release();

        let client = bearnet_control::MaintenanceService::new(&socket);
        let recovered = client
            .status_for(id, bearnet_control::MaintenanceOperationKind::ApplyUpdate)
            .await
            .unwrap();
        assert_eq!(
            recovered.receipt.unwrap().outcome,
            bearnet_control::MaintenanceReceiptOutcome::Completed
        );
        let duplicate = client.apply_update(id).await.unwrap();
        assert_eq!(
            duplicate.receipt.unwrap().outcome,
            bearnet_control::MaintenanceReceiptOutcome::Completed
        );
        assert_eq!(executor.calls(), 1);
        server.join().unwrap();
        let persisted = service.status_for(id, OperationKind::ApplyUpdate);
        assert_eq!(
            persisted.receipt.unwrap().outcome,
            MaintenanceReceiptOutcome::Completed
        );
    });
}

#[test]
fn malformed_socket_request_gets_structured_failure_without_dispatch() {
    let (mut client, mut server) = UnixStream::pair().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server_calls = calls.clone();
    let thread = std::thread::spawn(move || {
        serve_connection(&mut server, Duration::from_secs(1), move |_| {
            server_calls.fetch_add(1, Ordering::SeqCst);
            panic!("invalid request was dispatched")
        })
        .unwrap();
    });
    client
        .write_all(br#"{"operation":"status","command":"id"}"#)
        .unwrap();
    client.write_all(b"\n").unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    thread.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let status: MaintenanceStatus = serde_json::from_slice(&response).unwrap();
    assert_eq!(status.state, MaintenanceState::Failed);
    assert!(status.receipt.is_none());
}

#[test]
fn production_socket_adapter_rejects_open_permissions_wrong_owner_and_non_root_peer() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = tempdir().unwrap();
    let socket = directory.path().join("helper.sock");
    let server = listener(&socket);
    validate_root_socket(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(validate_root_socket(&socket).is_err());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::chown(&socket, Some(65534), Some(65534)).unwrap();
    assert!(validate_root_socket(&socket).is_err());
    std::os::unix::fs::chown(&socket, Some(0), Some(0)).unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o711)).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "non_root_socket_client_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BEARNET_TEST_SOCKET", &socket)
        .spawn()
        .unwrap();
    let (stream, _) = server.accept().unwrap();
    assert!(validate_root_peer(&stream).is_err());
    drop(stream);
    wait_for_child(child);

    let regular = directory.path().join("regular");
    fs::write(&regular, b"not a socket").unwrap();
    assert!(validate_root_socket(&regular).is_err());
}

fn wait_for_child(mut child: std::process::Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("non-root client child timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore]
fn non_root_socket_client_child() {
    let socket = std::env::var_os("BEARNET_TEST_SOCKET").unwrap();
    unsafe {
        assert_eq!(libc::setgid(65534), 0);
        assert_eq!(libc::setuid(65534), 0);
    }
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut response = Vec::new();
    match stream.read_to_end(&mut response) {
        Ok(0) => {}
        Ok(read) => panic!("non-root client received {read} response bytes"),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("unexpected non-root client error: {error}"),
    }
}

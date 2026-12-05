#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../src/actions.rs"]
mod actions;
#[allow(dead_code)]
#[path = "../src/protocol.rs"]
mod protocol;

use actions::{
    clear_artifact_test_hook, clear_directory_sync_observer, set_artifact_test_hook,
    set_directory_sync_observer, ActionError, ActionExecutor, ActionService, ExecutionLock,
    SystemActionExecutor,
};
use protocol::{MaintenanceReceiptOutcome, MaintenanceState, OperationKind};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;
use uuid::Uuid;

#[derive(Default)]
struct FakeState {
    calls: Vec<(OperationKind, Uuid)>,
    failures: HashSet<Uuid>,
    blocked: Option<Uuid>,
    released: bool,
    available_version: Option<String>,
    fail_current_version: bool,
}

#[derive(Clone, Default)]
struct FakeExecutor {
    state: Arc<(Mutex<FakeState>, Condvar)>,
}

impl FakeExecutor {
    fn calls(&self) -> Vec<(OperationKind, Uuid)> {
        self.state.0.lock().unwrap().calls.clone()
    }

    fn fail(&self, id: Uuid) {
        self.state.0.lock().unwrap().failures.insert(id);
    }

    fn block_on(&self, id: Uuid) {
        let mut state = self.state.0.lock().unwrap();
        state.blocked = Some(id);
        state.released = false;
    }

    fn release(&self) {
        let mut state = self.state.0.lock().unwrap();
        state.released = true;
        self.state.1.notify_all();
    }

    fn wait_for_calls(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut state = self.state.0.lock().unwrap();
        while state.calls.len() < count {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "executor call count stayed at {}",
                state.calls.len()
            );
            let (next, timeout) = self.state.1.wait_timeout(state, remaining).unwrap();
            state = next;
            assert!(!timeout.timed_out() || state.calls.len() >= count);
        }
    }

    fn set_available(&self, version: Option<&str>) {
        self.state.0.lock().unwrap().available_version = version.map(str::to_owned);
    }

    fn fail_current_version(&self) {
        self.state.0.lock().unwrap().fail_current_version = true;
    }
}

impl ActionExecutor for FakeExecutor {
    fn current_version(&self) -> Result<String, ActionError> {
        if self.state.0.lock().unwrap().fail_current_version {
            Err(ActionError::from(std::io::Error::other(
                "missing installation",
            )))
        } else {
            Ok("1.0.0".to_owned())
        }
    }

    fn available_version(&self) -> Result<Option<String>, ActionError> {
        Ok(self.state.0.lock().unwrap().available_version.clone())
    }

    fn execute(
        &self,
        operation: OperationKind,
        id: Uuid,
        _execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError> {
        let mut state = self.state.0.lock().unwrap();
        state.calls.push((operation, id));
        self.state.1.notify_all();
        while state.blocked == Some(id) && !state.released {
            state = self.state.1.wait(state).unwrap();
        }
        if state.failures.contains(&id) {
            Err(ActionError::from(std::io::Error::other("injected failure")))
        } else {
            Ok(())
        }
    }
}

fn service(path: &Path, executor: FakeExecutor) -> ActionService<FakeExecutor> {
    ActionService::new(path, executor).unwrap()
}

fn receipt(status: &protocol::MaintenanceStatus) -> &protocol::OperationReceipt {
    status.receipt.as_ref().expect("missing operation receipt")
}

#[test]
fn status_and_check_update_are_honest_and_typed() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let service = service(directory.path(), executor.clone());

    let status = service.status();
    assert_eq!(status.state, MaintenanceState::Healthy);
    assert_eq!(status.current_version.as_deref(), Some("1.0.0"));
    assert_eq!(status.available_version, None);
    assert!(status.receipt.is_none());

    assert_eq!(service.check_update().state, MaintenanceState::Healthy);
    executor.set_available(Some("1.1.0"));
    let update = service.check_update();
    assert_eq!(update.state, MaintenanceState::UpdateAvailable);
    assert_eq!(update.available_version.as_deref(), Some("1.1.0"));

    executor.set_available(None);
    assert_eq!(service.check_update().state, MaintenanceState::Healthy);
    assert_eq!(service.check_update().available_version, None);
    executor.fail_current_version();
    let unavailable = service.status();
    assert_eq!(unavailable.state, MaintenanceState::Failed);
    assert_eq!(unavailable.current_version, None);
    assert_eq!(unavailable.available_version, None);
}

#[test]
fn completed_receipts_survive_restart_and_duplicates_never_execute_twice() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let apply_id = Uuid::new_v4();
    let rollback_id = Uuid::new_v4();

    {
        let service = service(directory.path(), executor.clone());
        for (kind, id) in [
            (OperationKind::ApplyUpdate, apply_id),
            (OperationKind::Rollback, rollback_id),
        ] {
            let first = service.execute(kind, id);
            assert_eq!(first.state, MaintenanceState::Healthy);
            assert_eq!(
                receipt(&first).outcome,
                MaintenanceReceiptOutcome::Completed
            );
            let duplicate = service.execute(kind, id);
            assert_eq!(
                receipt(&duplicate).outcome,
                MaintenanceReceiptOutcome::Completed
            );
        }
    }

    let restarted = service(directory.path(), executor.clone());
    for (kind, id) in [
        (OperationKind::ApplyUpdate, apply_id),
        (OperationKind::Rollback, rollback_id),
    ] {
        let after_restart = restarted.execute(kind, id);
        assert_eq!(
            receipt(&after_restart).outcome,
            MaintenanceReceiptOutcome::Completed
        );
        let queried = restarted.status_for(id, kind);
        assert_eq!(
            receipt(&queried).outcome,
            MaintenanceReceiptOutcome::Completed
        );
    }
    assert_eq!(executor.calls().len(), 2);
}

#[test]
fn failed_receipt_requires_an_explicit_new_uuid() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let failed_id = Uuid::new_v4();
    executor.fail(failed_id);
    let service = service(directory.path(), executor.clone());

    let failed = service.execute(OperationKind::ApplyUpdate, failed_id);
    assert_eq!(failed.state, MaintenanceState::Failed);
    assert_eq!(receipt(&failed).outcome, MaintenanceReceiptOutcome::Failed);
    let retry = service.execute(OperationKind::ApplyUpdate, failed_id);
    assert_eq!(receipt(&retry).outcome, MaintenanceReceiptOutcome::Failed);
    assert_eq!(executor.calls().len(), 1);

    let fresh_id = Uuid::new_v4();
    let fresh = service.execute(OperationKind::ApplyUpdate, fresh_id);
    assert_eq!(
        receipt(&fresh).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    assert_eq!(executor.calls().len(), 2);
}

#[test]
fn negative_fence_is_durable_and_blocks_late_delivery_after_restart() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let id = Uuid::new_v4();

    {
        let service = service(directory.path(), executor.clone());
        let unknown = service.status_for(id, OperationKind::ApplyUpdate);
        assert_eq!(
            receipt(&unknown).outcome,
            MaintenanceReceiptOutcome::NotReceived
        );
        let repeated = service.status_for(id, OperationKind::ApplyUpdate);
        assert_eq!(
            receipt(&repeated).outcome,
            MaintenanceReceiptOutcome::NotReceived
        );
    }

    let restarted = service(directory.path(), executor.clone());
    let late = restarted.execute(OperationKind::ApplyUpdate, id);
    assert_eq!(
        receipt(&late).outcome,
        MaintenanceReceiptOutcome::NotReceived
    );
    assert!(executor.calls().is_empty());
    let queried = restarted.status_for(id, OperationKind::ApplyUpdate);
    assert_eq!(
        receipt(&queried).outcome,
        MaintenanceReceiptOutcome::NotReceived
    );
}

#[test]
fn uuid_reuse_for_the_other_operation_is_rejected_without_overwriting_receipt() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let service = service(directory.path(), executor.clone());
    let id = Uuid::new_v4();

    let applied = service.execute(OperationKind::ApplyUpdate, id);
    assert_eq!(
        receipt(&applied).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    let wrong = service.execute(OperationKind::Rollback, id);
    assert_eq!(wrong.state, MaintenanceState::Failed);
    assert_eq!(receipt(&wrong).operation, OperationKind::ApplyUpdate);
    assert_eq!(
        receipt(&wrong).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    let wrong_query = service.status_for(id, OperationKind::Rollback);
    assert_eq!(wrong_query.state, MaintenanceState::Failed);
    assert_eq!(receipt(&wrong_query).operation, OperationKind::ApplyUpdate);
    assert_eq!(executor.calls(), vec![(OperationKind::ApplyUpdate, id)]);

    let fenced_id = Uuid::new_v4();
    service.status_for(fenced_id, OperationKind::ApplyUpdate);
    let wrong_fence = service.status_for(fenced_id, OperationKind::Rollback);
    assert_eq!(receipt(&wrong_fence).operation, OperationKind::ApplyUpdate);
    assert_eq!(
        receipt(&wrong_fence).outcome,
        MaintenanceReceiptOutcome::NotReceived
    );
    let late = service.execute(OperationKind::Rollback, fenced_id);
    assert_eq!(late.state, MaintenanceState::Failed);
    assert_eq!(receipt(&late).operation, OperationKind::ApplyUpdate);
}

#[test]
fn accepted_is_observable_and_one_mutation_executes_at_a_time() {
    let directory = tempdir().unwrap();
    let executor = FakeExecutor::default();
    let first_id = Uuid::new_v4();
    let second_id = Uuid::new_v4();
    executor.block_on(first_id);
    let service = Arc::new(service(directory.path(), executor.clone()));

    let first_service = service.clone();
    let first =
        std::thread::spawn(move || first_service.execute(OperationKind::ApplyUpdate, first_id));
    executor.wait_for_calls(1);
    let accepted = service.status_for(first_id, OperationKind::ApplyUpdate);
    assert_eq!(accepted.state, MaintenanceState::Applying);
    assert_eq!(
        receipt(&accepted).outcome,
        MaintenanceReceiptOutcome::Accepted
    );

    let second_service = service.clone();
    let second =
        std::thread::spawn(move || second_service.execute(OperationKind::Rollback, second_id));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        executor.calls().len(),
        1,
        "second mutation entered concurrently"
    );

    executor.release();
    assert_eq!(
        receipt(&first.join().unwrap()).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    assert_eq!(
        receipt(&second.join().unwrap()).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    assert_eq!(executor.calls().len(), 2);
}

fn write_file(path: &Path, contents: &str, mode: u32) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    file.write_all(contents.as_bytes()).unwrap();
}

fn root_tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in("/artifacts").unwrap()
}

#[test]
fn system_executor_uses_only_fixed_programs_no_arguments_and_only_uuid_environment() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let update_log = directory.path().join("update.log");
    let rollback_log = directory.path().join("rollback.log");
    let update = directory.path().join("bearnet-update");
    let rollback = directory.path().join("bearnet-rollback");
    let version = directory.path().join("VERSION");
    let metadata = directory.path().join("verified-update.json");
    let script = |log: &Path, name: &str| {
        format!(
            "#!/bin/sh\n{{\n/bin/echo program={name}\n/bin/echo argc=$#\n/bin/echo uuid=$BEARNET_OPERATION_ID\n/usr/bin/env\n}} > {}\n",
            log.display()
        )
    };
    write_file(&update, &script(&update_log, "update"), 0o700);
    write_file(&rollback, &script(&rollback_log, "rollback"), 0o700);
    write_file(&version, "1.0.0\n", 0o600);
    write_file(&metadata, r#"{"version":"1.1.0"}"#, 0o600);
    let executor = SystemActionExecutor::with_paths(&update, &rollback, &version, &metadata);
    let execution_lock =
        ExecutionLock::for_test(directory.path().join("direct-execution.lock")).unwrap();

    assert_eq!(executor.current_version().unwrap(), "1.0.0");
    assert_eq!(
        executor.available_version().unwrap().as_deref(),
        Some("1.1.0")
    );
    for (kind, id, log, name) in [
        (
            OperationKind::ApplyUpdate,
            Uuid::new_v4(),
            update_log,
            "update",
        ),
        (
            OperationKind::Rollback,
            Uuid::new_v4(),
            rollback_log,
            "rollback",
        ),
    ] {
        executor.execute(kind, id, &execution_lock).unwrap();
        let output = fs::read_to_string(log).unwrap();
        assert!(output.contains(&format!("program={name}\n")));
        assert!(output.contains("argc=0\n"));
        assert!(output.contains(&format!("uuid={id}\n")));
        assert!(!output.contains("BEARNET_VERSION"));
        assert!(!output.contains("REQUESTED_VERSION"));
        for line in output.lines().filter(|line| line.contains('=')) {
            if line.starts_with("uuid=")
                || line.starts_with("argc=")
                || line.starts_with("program=")
            {
                continue;
            }
            assert!(
                line.starts_with("BEARNET_OPERATION_ID=") || line.starts_with("PWD="),
                "unexpected environment injected by executor: {line}"
            );
        }
    }
}

#[test]
fn system_executor_rejects_unsafe_executables_and_missing_artifacts() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let update = directory.path().join("bearnet-update");
    let rollback = directory.path().join("bearnet-rollback");
    let version = directory.path().join("VERSION");
    let metadata = directory.path().join("verified-update.json");
    write_file(&update, "#!/bin/sh\nexit 0\n", 0o700);
    write_file(&rollback, "#!/bin/sh\nexit 0\n", 0o700);
    let executor = SystemActionExecutor::with_paths(&update, &rollback, &version, &metadata);
    let execution_lock =
        ExecutionLock::for_test(directory.path().join("direct-execution.lock")).unwrap();
    let id = Uuid::new_v4();

    assert!(executor.current_version().is_err());
    assert_eq!(executor.available_version().unwrap(), None);
    fs::remove_file(&update).unwrap();
    assert!(executor
        .execute(OperationKind::ApplyUpdate, id, &execution_lock)
        .is_err());
    write_file(&update, "#!/bin/sh\nexit 0\n", 0o600);
    assert!(executor
        .execute(OperationKind::ApplyUpdate, id, &execution_lock)
        .is_err());
    fs::set_permissions(&update, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(executor
        .execute(OperationKind::ApplyUpdate, id, &execution_lock)
        .is_err());
    fs::set_permissions(&update, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(&update, Some(65534), Some(65534)).unwrap();
    assert_eq!(fs::metadata(&update).unwrap().uid(), 65534);
    assert!(executor
        .execute(OperationKind::ApplyUpdate, id, &execution_lock)
        .is_err());

    write_file(&version, "1.0.0\n", 0o600);
    write_file(
        &metadata,
        r#"{"version":"1.1.0","path":"/tmp/arbitrary"}"#,
        0o600,
    );
    assert!(executor.available_version().is_err());
    fs::write(&metadata, r#"{"version":""}"#).unwrap();
    assert!(executor.available_version().is_err());
}

#[derive(Default)]
struct ChildExecutor;

impl ChildExecutor {
    fn append_execution(kind: OperationKind, id: Uuid) {
        let path = PathBuf::from(std::env::var_os("BEARNET_TEST_EXECUTIONS").unwrap());
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{kind:?}:{id}").unwrap();
        file.sync_all().unwrap();
    }

    fn gate() {
        if let Some(gate) = std::env::var_os("BEARNET_TEST_GATE") {
            wait_for_path(Path::new(&gate));
        }
    }
}

impl ActionExecutor for ChildExecutor {
    fn current_version(&self) -> Result<String, ActionError> {
        Ok("1.0.0".to_owned())
    }

    fn available_version(&self) -> Result<Option<String>, ActionError> {
        Ok(None)
    }

    fn execute(
        &self,
        kind: OperationKind,
        id: Uuid,
        _execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError> {
        Self::append_execution(kind, id);
        if let Some(started) = std::env::var_os("BEARNET_TEST_STARTED") {
            fs::write(started, b"started").unwrap();
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        Ok(())
    }
}

fn wait_for_path(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn child_service() -> ActionService<ChildExecutor> {
    let state = PathBuf::from(std::env::var_os("BEARNET_TEST_STATE").unwrap());
    ActionService::new(state, ChildExecutor).unwrap()
}

fn child_ids() -> (Uuid, OperationKind) {
    let id = Uuid::parse_str(&std::env::var("BEARNET_TEST_ID").unwrap()).unwrap();
    let kind = match std::env::var("BEARNET_TEST_KIND").unwrap().as_str() {
        "apply_update" => OperationKind::ApplyUpdate,
        "rollback" => OperationKind::Rollback,
        other => panic!("unknown test operation {other}"),
    };
    (id, kind)
}

fn write_child_status(status: protocol::MaintenanceStatus) {
    let result = PathBuf::from(std::env::var_os("BEARNET_TEST_RESULT").unwrap());
    let bytes = serde_json::to_vec(&status).unwrap();
    fs::write(result, bytes).unwrap();
}

#[test]
#[ignore]
fn cross_process_apply_child() {
    ChildExecutor::gate();
    let (id, kind) = child_ids();
    write_child_status(child_service().execute(kind, id));
}

#[test]
#[ignore]
fn cross_process_status_child() {
    ChildExecutor::gate();
    let (id, kind) = child_ids();
    write_child_status(child_service().status_for(id, kind));
}

#[test]
#[ignore]
fn interrupted_apply_child() {
    let state = PathBuf::from(std::env::var_os("BEARNET_TEST_STATE").unwrap());
    std::env::set_var("BEARNET_TEST_STARTED", state.join("started"));
    let (id, kind) = child_ids();
    write_child_status(child_service().execute(kind, id));
}

fn spawn_child(test_name: &str, state: &Path, id: Uuid, kind: OperationKind) -> (Child, PathBuf) {
    let result = state.join(format!("{test_name}-{}.json", Uuid::new_v4()));
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            test_name,
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BEARNET_TEST_STATE", state)
        .env("BEARNET_TEST_ID", id.to_string())
        .env(
            "BEARNET_TEST_KIND",
            match kind {
                OperationKind::ApplyUpdate => "apply_update",
                OperationKind::Rollback => "rollback",
            },
        )
        .env("BEARNET_TEST_RESULT", &result)
        .env("BEARNET_TEST_EXECUTIONS", state.join("executions"))
        .env("BEARNET_TEST_GATE", state.join("gate"))
        .spawn()
        .unwrap();
    (child, result)
}

fn wait_child(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "child failed: {status}");
            return;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("child timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn read_child_status(path: &Path) -> protocol::MaintenanceStatus {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn cross_process_status_and_late_apply_race_is_atomic() {
    for _ in 0..12 {
        let directory = tempdir().unwrap();
        let id = Uuid::new_v4();
        let (mut status_child, status_result) = spawn_child(
            "cross_process_status_child",
            directory.path(),
            id,
            OperationKind::ApplyUpdate,
        );
        let (mut apply_child, apply_result) = spawn_child(
            "cross_process_apply_child",
            directory.path(),
            id,
            OperationKind::ApplyUpdate,
        );
        std::thread::sleep(Duration::from_millis(50));
        fs::write(directory.path().join("gate"), b"go").unwrap();
        wait_child(&mut status_child);
        wait_child(&mut apply_child);
        let status = read_child_status(&status_result);
        let apply = read_child_status(&apply_result);
        let executions = fs::read_to_string(directory.path().join("executions"))
            .unwrap_or_default()
            .lines()
            .count();

        match receipt(&apply).outcome {
            MaintenanceReceiptOutcome::NotReceived => {
                assert_eq!(executions, 0);
                assert_eq!(
                    receipt(&status).outcome,
                    MaintenanceReceiptOutcome::NotReceived
                );
            }
            MaintenanceReceiptOutcome::Completed => {
                assert_eq!(executions, 1);
                assert!(matches!(
                    receipt(&status).outcome,
                    MaintenanceReceiptOutcome::Accepted | MaintenanceReceiptOutcome::Completed
                ));
            }
            other => panic!("unexpected racing apply outcome {other:?}"),
        }

        let final_service = service(directory.path(), FakeExecutor::default());
        let final_receipt = final_service.status_for(id, OperationKind::ApplyUpdate);
        assert_eq!(receipt(&final_receipt).outcome, receipt(&apply).outcome);
    }
}

#[test]
fn restart_reconciles_killed_accepted_operation_to_failed_without_retry() {
    let directory = tempdir().unwrap();
    let id = Uuid::new_v4();
    let started = directory.path().join("started");
    let (mut child, result) = spawn_child(
        "interrupted_apply_child",
        directory.path(),
        id,
        OperationKind::ApplyUpdate,
    );
    fs::write(directory.path().join("gate"), b"go").unwrap();
    wait_for_path(&started);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!result.exists());

    let executor = FakeExecutor::default();
    let restarted = service(directory.path(), executor.clone());
    let status = restarted.status_for(id, OperationKind::ApplyUpdate);
    assert_eq!(status.state, MaintenanceState::Failed);
    assert_eq!(receipt(&status).outcome, MaintenanceReceiptOutcome::Failed);
    let duplicate = restarted.execute(OperationKind::ApplyUpdate, id);
    assert_eq!(
        receipt(&duplicate).outcome,
        MaintenanceReceiptOutcome::Failed
    );
    assert!(
        executor.calls().is_empty(),
        "interrupted UUID was automatically retried"
    );

    let fresh = restarted.execute(OperationKind::ApplyUpdate, Uuid::new_v4());
    assert_eq!(
        receipt(&fresh).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    assert_eq!(executor.calls().len(), 1);
}

struct ReleaseGuard {
    path: PathBuf,
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, b"release");
    }
}

#[test]
#[ignore]
fn surviving_system_action_child() {
    let state = PathBuf::from(std::env::var_os("BEARNET_TEST_STATE").unwrap());
    let executor = SystemActionExecutor::with_paths(
        PathBuf::from(std::env::var_os("BEARNET_TEST_UPDATE").unwrap()),
        PathBuf::from(std::env::var_os("BEARNET_TEST_ROLLBACK").unwrap()),
        PathBuf::from(std::env::var_os("BEARNET_TEST_VERSION").unwrap()),
        PathBuf::from(std::env::var_os("BEARNET_TEST_METADATA").unwrap()),
    );
    let service = ActionService::new(state, executor).unwrap();
    let (id, kind) = child_ids();
    write_child_status(service.execute(kind, id));
}

fn spawn_surviving_system_action(
    state: &Path,
    id: Uuid,
    kind: OperationKind,
    update: &Path,
    rollback: &Path,
    version: &Path,
    metadata: &Path,
) -> (Child, PathBuf) {
    let result = state.join(format!("system-result-{}-{id}.json", Uuid::new_v4()));
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "surviving_system_action_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BEARNET_TEST_STATE", state)
        .env("BEARNET_TEST_ID", id.to_string())
        .env(
            "BEARNET_TEST_KIND",
            match kind {
                OperationKind::ApplyUpdate => "apply_update",
                OperationKind::Rollback => "rollback",
            },
        )
        .env("BEARNET_TEST_RESULT", &result)
        .env("BEARNET_TEST_UPDATE", update)
        .env("BEARNET_TEST_ROLLBACK", rollback)
        .env("BEARNET_TEST_VERSION", version)
        .env("BEARNET_TEST_METADATA", metadata)
        .spawn()
        .unwrap();
    (child, result)
}

#[test]
fn surviving_action_retains_exclusion_until_the_real_child_exits_after_restart() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let state = directory.path().join("state");
    let update = directory.path().join("bearnet-update");
    let rollback = directory.path().join("bearnet-rollback");
    let version = directory.path().join("VERSION");
    let metadata = directory.path().join("verified-update.json");
    let started = directory.path().join("first.started");
    let finished = directory.path().join("first.finished");
    let release = directory.path().join("release");
    let second_started = directory.path().join("second.started");
    let release_guard = ReleaseGuard {
        path: release.clone(),
    };
    write_file(
        &update,
        &format!(
            "#!/bin/sh\n/bin/touch {}\nwhile [ ! -f {} ]; do /bin/sleep 0.05; done\n/bin/touch {}\n",
            started.display(),
            release.display(),
            finished.display()
        ),
        0o700,
    );
    write_file(
        &rollback,
        &format!("#!/bin/sh\n/bin/touch {}\n", second_started.display()),
        0o700,
    );
    write_file(&version, "1.0.0\n", 0o600);

    let first_id = Uuid::new_v4();
    let second_id = Uuid::new_v4();
    let (mut first_helper, _) = spawn_surviving_system_action(
        &state,
        first_id,
        OperationKind::ApplyUpdate,
        &update,
        &rollback,
        &version,
        &metadata,
    );
    wait_for_path(&started);
    first_helper.kill().unwrap();
    first_helper.wait().unwrap();
    assert!(
        !finished.exists(),
        "blocking action did not survive helper kill"
    );

    let (mut second_helper, second_result) = spawn_surviving_system_action(
        &state,
        second_id,
        OperationKind::Rollback,
        &update,
        &rollback,
        &version,
        &metadata,
    );
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !second_started.exists(),
        "a post-restart action overlapped the surviving first action"
    );

    fs::write(&release, b"release").unwrap();
    wait_for_path(&finished);
    wait_child(&mut second_helper);
    let second = read_child_status(&second_result);
    assert_eq!(
        receipt(&second).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    drop(release_guard);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let reconciled = service(&state, FakeExecutor::default());
        let first = reconciled.status_for(first_id, OperationKind::ApplyUpdate);
        if receipt(&first).outcome == MaintenanceReceiptOutcome::Failed {
            break;
        }
        assert_ne!(
            receipt(&first).outcome,
            MaintenanceReceiptOutcome::Completed,
            "killed helper fabricated a completed receipt"
        );
        assert!(Instant::now() < deadline, "old receipt was not reconciled");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn metadata_read_survives_directory_substitution_between_validation_and_use() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let original = directory.path().join("original");
    let replacement = directory.path().join("replacement");
    let retired = directory.path().join("retired");
    fs::create_dir(&original).unwrap();
    fs::create_dir(&replacement).unwrap();
    write_file(&original.join("VERSION"), "1.0.0\n", 0o600);
    write_file(&replacement.join("VERSION"), "9.9.9\n", 0o600);
    let version = original.join("VERSION");
    let executor = SystemActionExecutor::with_paths(
        directory.path().join("bearnet-update"),
        directory.path().join("bearnet-rollback"),
        &version,
        directory.path().join("verified-update.json"),
    );
    set_artifact_test_hook(move || {
        fs::rename(&original, &retired).unwrap();
        fs::rename(&replacement, &original).unwrap();
    });
    let result = executor.current_version();
    clear_artifact_test_hook();
    assert_eq!(result.unwrap(), "1.0.0");
}

#[test]
fn script_execution_survives_file_substitution_between_validation_and_use() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let update = directory.path().join("bearnet-update");
    let replacement = directory.path().join("replacement");
    let log = directory.path().join("action.log");
    let version = directory.path().join("VERSION");
    write_file(
        &update,
        &format!(
            "#!/bin/sh\n/bin/echo original:$BEARNET_OPERATION_ID > {}\n",
            log.display()
        ),
        0o700,
    );
    write_file(
        &replacement,
        &format!(
            "#!/bin/sh\n/bin/echo substituted:$BEARNET_OPERATION_ID > {}\n",
            log.display()
        ),
        0o700,
    );
    write_file(&version, "1.0.0\n", 0o600);
    let executor = SystemActionExecutor::with_paths(
        &update,
        directory.path().join("bearnet-rollback"),
        &version,
        directory.path().join("verified-update.json"),
    );
    let execution_lock =
        ExecutionLock::for_test(directory.path().join("direct-execution.lock")).unwrap();
    let id = Uuid::new_v4();
    let replaced = update.clone();
    set_artifact_test_hook(move || {
        fs::rename(&replacement, &replaced).unwrap();
    });
    let result = executor.execute(OperationKind::ApplyUpdate, id, &execution_lock);
    clear_artifact_test_hook();
    result.unwrap();
    assert_eq!(fs::read_to_string(log).unwrap(), format!("original:{id}\n"));
}

#[test]
fn system_executor_rejects_group_writable_and_non_root_ancestors() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let directory = root_tempdir();
    let writable = directory.path().join("writable");
    let non_root = directory.path().join("non-root");
    fs::create_dir(&writable).unwrap();
    fs::create_dir(&non_root).unwrap();
    write_file(&writable.join("VERSION"), "1.0.0\n", 0o600);
    write_file(&non_root.join("VERSION"), "1.0.0\n", 0o600);
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
    std::os::unix::fs::chown(&non_root, Some(10001), Some(10001)).unwrap();

    for path in [writable.join("VERSION"), non_root.join("VERSION")] {
        let executor = SystemActionExecutor::with_paths(
            directory.path().join("bearnet-update"),
            directory.path().join("bearnet-rollback"),
            path,
            directory.path().join("verified-update.json"),
        );
        assert!(executor.current_version().is_err());
    }
}

#[derive(Clone)]
struct ObservedExecutor {
    events: Arc<Mutex<Vec<String>>>,
}

impl ActionExecutor for ObservedExecutor {
    fn current_version(&self) -> Result<String, ActionError> {
        Ok("1.0.0".to_owned())
    }

    fn available_version(&self) -> Result<Option<String>, ActionError> {
        Ok(None)
    }

    fn execute(
        &self,
        _operation: OperationKind,
        _id: Uuid,
        _execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError> {
        self.events.lock().unwrap().push("execute".to_owned());
        Ok(())
    }
}

#[test]
fn nested_state_creation_fsyncs_each_new_parent_before_execution() {
    let directory = tempdir().unwrap();
    let first = directory.path().join("first");
    let second = first.join("second");
    let state = second.join("state");
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    set_directory_sync_observer(move |path| {
        observed
            .lock()
            .unwrap()
            .push(format!("sync:{}", path.display()));
    });
    let service = ActionService::new(
        &state,
        ObservedExecutor {
            events: events.clone(),
        },
    )
    .unwrap();
    let result = service.execute(OperationKind::ApplyUpdate, Uuid::new_v4());
    clear_directory_sync_observer();
    assert_eq!(
        receipt(&result).outcome,
        MaintenanceReceiptOutcome::Completed
    );

    let events = events.lock().unwrap();
    let execute = events.iter().position(|event| event == "execute").unwrap();
    for parent in [directory.path(), &first, &second] {
        let expected = format!("sync:{}", parent.display());
        let synced = events
            .iter()
            .position(|event| event == &expected)
            .unwrap_or_else(|| panic!("missing parent fsync: {expected}; events={events:?}"));
        assert!(
            synced < execute,
            "parent fsync followed execution: {events:?}"
        );
    }
}

#[test]
#[ignore]
fn nested_state_abrupt_exit_child() {
    let state = PathBuf::from(std::env::var_os("BEARNET_TEST_STATE").unwrap());
    let _service = ActionService::new(state, ChildExecutor).unwrap();
    unsafe { libc::_exit(0) }
}

#[test]
fn nested_state_creation_survives_abrupt_exit_and_restart() {
    let directory = tempdir().unwrap();
    let state = directory.path().join("one/two/state");
    let mut creator = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "nested_state_abrupt_exit_child",
            "--test-threads=1",
        ])
        .env("BEARNET_TEST_STATE", &state)
        .spawn()
        .unwrap();
    wait_child(&mut creator);
    assert!(state.is_dir());

    let executor = FakeExecutor::default();
    let id = Uuid::new_v4();
    {
        let restarted = service(&state, executor.clone());
        let completed = restarted.execute(OperationKind::ApplyUpdate, id);
        assert_eq!(
            receipt(&completed).outcome,
            MaintenanceReceiptOutcome::Completed
        );
    }
    let restarted = service(&state, executor.clone());
    let duplicate = restarted.execute(OperationKind::ApplyUpdate, id);
    assert_eq!(
        receipt(&duplicate).outcome,
        MaintenanceReceiptOutcome::Completed
    );
    assert_eq!(executor.calls().len(), 1);
}

#[test]
fn existing_state_after_mkdir_crash_window_syncs_parent_before_execution() {
    let directory = tempdir().unwrap();
    let state = directory.path().join("existing-state");
    fs::create_dir(&state).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    set_directory_sync_observer(move |path| {
        observed
            .lock()
            .unwrap()
            .push(format!("sync:{}", path.display()));
    });
    let service = ActionService::new(
        &state,
        ObservedExecutor {
            events: events.clone(),
        },
    )
    .unwrap();
    let result = service.execute(OperationKind::ApplyUpdate, Uuid::new_v4());
    clear_directory_sync_observer();
    assert_eq!(
        receipt(&result).outcome,
        MaintenanceReceiptOutcome::Completed
    );

    let events = events.lock().unwrap();
    let execute = events.iter().position(|event| event == "execute").unwrap();
    let expected = format!("sync:{}", directory.path().display());
    let synced = events
        .iter()
        .position(|event| event == &expected)
        .unwrap_or_else(|| panic!("existing state parent was not synced: {events:?}"));
    assert!(
        synced < execute,
        "parent sync followed execution: {events:?}"
    );
}

#[test]
fn deepest_existing_ancestor_crash_window_syncs_its_parent_before_nested_execution() {
    let directory = tempdir().unwrap();
    let existing = directory.path().join("existing-after-mkdir");
    let state = existing.join("new-child/state");
    fs::create_dir(&existing).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    set_directory_sync_observer(move |path| {
        observed
            .lock()
            .unwrap()
            .push(format!("sync:{}", path.display()));
    });
    let service = ActionService::new(
        &state,
        ObservedExecutor {
            events: events.clone(),
        },
    )
    .unwrap();
    let result = service.execute(OperationKind::ApplyUpdate, Uuid::new_v4());
    clear_directory_sync_observer();
    assert_eq!(
        receipt(&result).outcome,
        MaintenanceReceiptOutcome::Completed
    );

    let events = events.lock().unwrap();
    let execute = events.iter().position(|event| event == "execute").unwrap();
    let expected = format!("sync:{}", directory.path().display());
    let synced = events
        .iter()
        .position(|event| event == &expected)
        .unwrap_or_else(|| panic!("deepest existing ancestor's parent was not synced: {events:?}"));
    assert!(
        synced < execute,
        "ancestor parent sync followed execution: {events:?}"
    );
}

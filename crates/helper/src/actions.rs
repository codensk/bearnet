use crate::protocol::{
    failed_status, MaintenanceReceiptOutcome, MaintenanceRequest, MaintenanceState,
    MaintenanceStatus, Operation, OperationKind, OperationReceipt,
};
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

pub const UPDATE_PROGRAM: &str = "/opt/bearnet/libexec/bearnet-update";
pub const ROLLBACK_PROGRAM: &str = "/opt/bearnet/libexec/bearnet-rollback";
pub const CURRENT_VERSION_FILE: &str = "/opt/bearnet/VERSION";
pub const VERIFIED_UPDATE_FILE: &str = "/var/lib/bearnet/verified-update.json";
pub const OPERATION_ID_ENV: &str = "BEARNET_OPERATION_ID";

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub struct ActionError(String);

impl fmt::Display for ActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ActionError {}

impl From<std::io::Error> for ActionError {
    fn from(error: std::io::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<serde_json::Error> for ActionError {
    fn from(_: serde_json::Error) -> Self {
        Self("invalid maintenance receipt or release metadata".to_owned())
    }
}

pub trait ActionExecutor: Send + Sync + 'static {
    fn current_version(&self) -> Result<String, ActionError>;
    fn available_version(&self) -> Result<Option<String>, ActionError>;
    fn execute(&self, operation: OperationKind, operation_id: Uuid) -> Result<(), ActionError>;
}

pub struct ActionService<E> {
    state_directory: PathBuf,
    executor: E,
}

impl<E: ActionExecutor> ActionService<E> {
    pub fn new(state_directory: impl AsRef<Path>, executor: E) -> Result<Self, ActionError> {
        let state_directory = state_directory.as_ref().to_path_buf();
        match fs::symlink_metadata(&state_directory) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(ActionError(
                    "maintenance state path is not a directory".to_owned(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&state_directory)?;
            }
            Err(error) => return Err(error.into()),
        }
        let service = Self {
            state_directory,
            executor,
        };
        service.reconcile_interrupted()?;
        Ok(service)
    }

    pub fn handle(&self, request: MaintenanceRequest) -> MaintenanceStatus {
        match request.operation {
            Operation::Status => match (request.operation_id, request.operation_kind) {
                (Some(id), Some(kind)) => self.status_for(id, kind),
                _ => self.status(),
            },
            Operation::CheckUpdate => self.check_update(),
            Operation::ApplyUpdate => match request.operation_id {
                Some(id) => self.execute(OperationKind::ApplyUpdate, id),
                None => failed_status(),
            },
            Operation::Rollback => match request.operation_id {
                Some(id) => self.execute(OperationKind::Rollback, id),
                None => failed_status(),
            },
        }
    }

    pub fn status(&self) -> MaintenanceStatus {
        match self.executor.current_version() {
            Ok(version) => MaintenanceStatus {
                state: MaintenanceState::Healthy,
                current_version: Some(version),
                available_version: None,
                receipt: None,
            },
            Err(_) => failed_status(),
        }
    }

    pub fn check_update(&self) -> MaintenanceStatus {
        let current_version = match self.executor.current_version() {
            Ok(version) => version,
            Err(_) => return failed_status(),
        };
        match self.executor.available_version() {
            Ok(available_version) => MaintenanceStatus {
                state: if available_version.is_some() {
                    MaintenanceState::UpdateAvailable
                } else {
                    MaintenanceState::Healthy
                },
                current_version: Some(current_version),
                available_version,
                receipt: None,
            },
            Err(_) => failed_status(),
        }
    }

    pub fn status_for(&self, operation_id: Uuid, operation: OperationKind) -> MaintenanceStatus {
        let result = (|| {
            let _state_lock = FileLock::lock(&self.lock_path("state"))?;
            let receipt = match self.read_receipt(operation_id)? {
                Some(receipt) => receipt,
                None => {
                    let receipt = OperationReceipt {
                        operation_id,
                        operation,
                        outcome: MaintenanceReceiptOutcome::NotReceived,
                    };
                    self.write_receipt(&receipt)?;
                    receipt
                }
            };
            Ok::<_, ActionError>(receipt)
        })();
        match result {
            Ok(receipt) if receipt.operation == operation => self.receipt_status(receipt),
            Ok(receipt) => MaintenanceStatus {
                state: MaintenanceState::Failed,
                current_version: self.executor.current_version().ok(),
                available_version: None,
                receipt: Some(receipt),
            },
            Err(_) => failed_status(),
        }
    }

    pub fn execute(&self, operation: OperationKind, operation_id: Uuid) -> MaintenanceStatus {
        let execution_lock = match FileLock::lock(&self.lock_path("execution")) {
            Ok(lock) => lock,
            Err(_) => return failed_status(),
        };
        let accepted = {
            let state_lock = match FileLock::lock(&self.lock_path("state")) {
                Ok(lock) => lock,
                Err(_) => return failed_status(),
            };
            let existing = match self.read_receipt(operation_id) {
                Ok(receipt) => receipt,
                Err(_) => return failed_status(),
            };
            if let Some(receipt) = existing {
                if receipt.operation != operation {
                    return MaintenanceStatus {
                        state: MaintenanceState::Failed,
                        current_version: self.executor.current_version().ok(),
                        available_version: None,
                        receipt: Some(receipt),
                    };
                }
                if receipt.outcome == MaintenanceReceiptOutcome::Accepted {
                    let receipt = OperationReceipt {
                        outcome: MaintenanceReceiptOutcome::Failed,
                        ..receipt
                    };
                    if self.write_receipt(&receipt).is_err() {
                        return failed_status();
                    }
                    return self.receipt_status(receipt);
                }
                return self.receipt_status(receipt);
            }

            let accepted = OperationReceipt {
                operation_id,
                operation,
                outcome: MaintenanceReceiptOutcome::Accepted,
            };
            if self.write_receipt(&accepted).is_err() {
                return failed_status();
            }
            drop(state_lock);
            accepted
        };
        let outcome = match self.executor.execute(operation, operation_id) {
            Ok(()) => MaintenanceReceiptOutcome::Completed,
            Err(_) => MaintenanceReceiptOutcome::Failed,
        };
        let final_receipt = OperationReceipt {
            outcome,
            ..accepted
        };
        if self.update_receipt(&final_receipt).is_err() {
            return self.receipt_status(OperationReceipt {
                outcome: MaintenanceReceiptOutcome::Accepted,
                ..final_receipt
            });
        }
        drop(execution_lock);
        self.receipt_status(final_receipt)
    }

    fn update_receipt(&self, receipt: &OperationReceipt) -> Result<(), ActionError> {
        let _state_lock = FileLock::lock(&self.lock_path("state"))?;
        self.write_receipt(receipt)
    }

    fn receipt_status(&self, receipt: OperationReceipt) -> MaintenanceStatus {
        let current_version = self.executor.current_version().ok();
        let state = match receipt.outcome {
            MaintenanceReceiptOutcome::Accepted => MaintenanceState::Applying,
            MaintenanceReceiptOutcome::Failed => MaintenanceState::Failed,
            MaintenanceReceiptOutcome::Completed | MaintenanceReceiptOutcome::NotReceived => {
                if current_version.is_some() {
                    MaintenanceState::Healthy
                } else {
                    MaintenanceState::Failed
                }
            }
        };
        MaintenanceStatus {
            state,
            current_version,
            available_version: None,
            receipt: Some(receipt),
        }
    }

    fn reconcile_interrupted(&self) -> Result<(), ActionError> {
        let Some(_execution_lock) = FileLock::try_lock(&self.lock_path("execution"))? else {
            return Ok(());
        };
        let _state_lock = FileLock::lock(&self.lock_path("state"))?;
        for entry in fs::read_dir(&self.state_directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(uuid) = name
                .strip_suffix(".json")
                .and_then(|name| Uuid::parse_str(name).ok())
            else {
                continue;
            };
            let Some(receipt) = self.read_receipt(uuid)? else {
                continue;
            };
            if receipt.outcome == MaintenanceReceiptOutcome::Accepted {
                self.write_receipt(&OperationReceipt {
                    outcome: MaintenanceReceiptOutcome::Failed,
                    ..receipt
                })?;
            }
        }
        Ok(())
    }

    fn read_receipt(&self, operation_id: Uuid) -> Result<Option<OperationReceipt>, ActionError> {
        let path = self.receipt_path(operation_id);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file() || metadata.len() > 4096 {
            return Err(ActionError("invalid maintenance receipt file".to_owned()));
        }
        let receipt: OperationReceipt = serde_json::from_slice(&fs::read(path)?)?;
        if receipt.operation_id != operation_id {
            return Err(ActionError("maintenance receipt UUID mismatch".to_owned()));
        }
        Ok(Some(receipt))
    }

    fn write_receipt(&self, receipt: &OperationReceipt) -> Result<(), ActionError> {
        let destination = self.receipt_path(receipt.operation_id);
        let counter = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = self.state_directory.join(format!(
            ".{}.{}.{}.tmp",
            receipt.operation_id,
            std::process::id(),
            counter
        ));
        let result = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&serde_json::to_vec(receipt)?)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &destination)?;
            fs::File::open(&self.state_directory)?.sync_all()?;
            Ok::<_, ActionError>(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn receipt_path(&self, operation_id: Uuid) -> PathBuf {
        self.state_directory.join(format!("{operation_id}.json"))
    }

    fn lock_path(&self, name: &str) -> PathBuf {
        self.state_directory.join(format!("{name}.lock"))
    }
}

struct FileLock {
    _file: fs::File,
}

impl FileLock {
    fn lock(path: &Path) -> Result<Self, ActionError> {
        let file = Self::open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { _file: file })
    }

    fn try_lock(path: &Path) -> Result<Option<Self>, ActionError> {
        let file = Self::open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(Self { _file: file }));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(error.into())
        }
    }

    fn open(path: &Path) -> Result<fs::File, ActionError> {
        Ok(fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(path)?)
    }
}

#[derive(Clone)]
pub struct SystemActionExecutor {
    update_program: PathBuf,
    rollback_program: PathBuf,
    current_version_file: PathBuf,
    verified_update_file: PathBuf,
}

impl Default for SystemActionExecutor {
    fn default() -> Self {
        Self {
            update_program: PathBuf::from(UPDATE_PROGRAM),
            rollback_program: PathBuf::from(ROLLBACK_PROGRAM),
            current_version_file: PathBuf::from(CURRENT_VERSION_FILE),
            verified_update_file: PathBuf::from(VERIFIED_UPDATE_FILE),
        }
    }
}

impl SystemActionExecutor {
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn with_paths(
        update_program: impl AsRef<Path>,
        rollback_program: impl AsRef<Path>,
        current_version_file: impl AsRef<Path>,
        verified_update_file: impl AsRef<Path>,
    ) -> Self {
        Self {
            update_program: update_program.as_ref().to_path_buf(),
            rollback_program: rollback_program.as_ref().to_path_buf(),
            current_version_file: current_version_file.as_ref().to_path_buf(),
            verified_update_file: verified_update_file.as_ref().to_path_buf(),
        }
    }

    fn program(&self, operation: OperationKind) -> &Path {
        match operation {
            OperationKind::ApplyUpdate => &self.update_program,
            OperationKind::Rollback => &self.rollback_program,
        }
    }
}

impl ActionExecutor for SystemActionExecutor {
    fn current_version(&self) -> Result<String, ActionError> {
        let bytes = read_root_owned_file(&self.current_version_file)?;
        validate_version(
            String::from_utf8(bytes)
                .map_err(|_| ActionError("installed version is not UTF-8".to_owned()))?,
        )
    }

    fn available_version(&self) -> Result<Option<String>, ActionError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct VerifiedUpdate {
            version: String,
        }

        let bytes = match read_root_owned_file(&self.verified_update_file) {
            Ok(bytes) => bytes,
            Err(error) if error.0 == "not found" => return Ok(None),
            Err(error) => return Err(error),
        };
        let update: VerifiedUpdate = serde_json::from_slice(&bytes)?;
        Ok(Some(validate_version(update.version)?))
    }

    fn execute(&self, operation: OperationKind, operation_id: Uuid) -> Result<(), ActionError> {
        let program = self.program(operation);
        validate_executable(program)?;
        let status = Command::new(program)
            .env_clear()
            .env(OPERATION_ID_ENV, operation_id.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(ActionError("maintenance program failed".to_owned()))
        }
    }
}

fn read_root_owned_file(path: &Path) -> Result<Vec<u8>, ActionError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ActionError("not found".to_owned()));
        }
        Err(error) => return Err(error.into()),
    };
    let mode = metadata.permissions().mode();
    if !metadata.is_file() || metadata.uid() != 0 || mode & 0o022 != 0 || metadata.len() > 4096 {
        return Err(ActionError("unsafe BearNet metadata file".to_owned()));
    }
    Ok(fs::read(path)?)
}

fn validate_executable(path: &Path) -> Result<(), ActionError> {
    let metadata = fs::symlink_metadata(path)?;
    let mode = metadata.permissions().mode();
    if !metadata.is_file()
        || metadata.uid() != 0
        || mode & 0o100 == 0
        || mode & 0o022 != 0
        || mode & 0o6000 != 0
    {
        return Err(ActionError(
            "unsafe BearNet maintenance executable".to_owned(),
        ));
    }
    Ok(())
}

fn validate_version(version: String) -> Result<String, ActionError> {
    let version = version.trim();
    if version.is_empty()
        || version.len() > 128
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(ActionError("invalid BearNet version metadata".to_owned()));
    }
    Ok(version.to_owned())
}

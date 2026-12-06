use crate::protocol::{
    failed_status, MaintenanceReceiptOutcome, MaintenanceRequest, MaintenanceState,
    MaintenanceStatus, Operation, OperationKind, OperationReceipt,
};
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

pub const UPDATE_PROGRAM: &str = "/opt/bearnet/libexec/bearnet-update";
pub const ROLLBACK_PROGRAM: &str = "/opt/bearnet/libexec/bearnet-rollback";
pub const CURRENT_VERSION_FILE: &str = "/opt/bearnet/VERSION";
pub const OPERATION_ID_ENV: &str = "BEARNET_OPERATION_ID";

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static ARTIFACT_TEST_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[allow(dead_code)]
pub fn set_artifact_test_hook(hook: impl Fn() + 'static) {
    ARTIFACT_TEST_HOOK.with(|current| *current.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
#[allow(dead_code)]
pub fn clear_artifact_test_hook() {
    ARTIFACT_TEST_HOOK.with(|current| *current.borrow_mut() = None);
}

#[cfg(test)]
fn run_artifact_test_hook() {
    ARTIFACT_TEST_HOOK.with(|current| {
        if let Some(hook) = current.borrow().as_ref() {
            hook();
        }
    });
}

#[cfg(not(test))]
fn run_artifact_test_hook() {}

#[cfg(test)]
type DirectorySyncObserver = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    static DIRECTORY_SYNC_OBSERVER: std::cell::RefCell<Option<DirectorySyncObserver>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[allow(dead_code)]
pub fn set_directory_sync_observer(observer: impl Fn(&Path) + 'static) {
    DIRECTORY_SYNC_OBSERVER.with(|current| *current.borrow_mut() = Some(Box::new(observer)));
}

#[cfg(test)]
#[allow(dead_code)]
pub fn clear_directory_sync_observer() {
    DIRECTORY_SYNC_OBSERVER.with(|current| *current.borrow_mut() = None);
}

#[cfg(test)]
fn observe_directory_sync(path: &Path) {
    DIRECTORY_SYNC_OBSERVER.with(|current| {
        if let Some(observer) = current.borrow().as_ref() {
            observer(path);
        }
    });
}

#[cfg(not(test))]
fn observe_directory_sync(_path: &Path) {}

pub(crate) fn sync_directory(path: &Path) -> std::io::Result<()> {
    fs::File::open(path)?.sync_all()?;
    observe_directory_sync(path);
    Ok(())
}

pub(crate) fn create_directory_durable(path: &Path, mode: u32) -> std::io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut missing = Vec::new();
    let mut cursor = absolute.as_path();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) if metadata.is_dir() => {
                if let Some(parent) = cursor.parent() {
                    sync_directory(parent)?;
                }
                break;
            }
            Ok(_) => {
                return Err(std::io::Error::other(
                    "maintenance directory ancestor is not a directory",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                cursor = cursor.parent().ok_or_else(|| {
                    std::io::Error::other("maintenance directory has no existing ancestor")
                })?;
            }
            Err(error) => return Err(error),
        }
    }

    for directory in missing.into_iter().rev() {
        let parent = directory
            .parent()
            .ok_or_else(|| std::io::Error::other("new maintenance directory has no parent"))?;
        match fs::DirBuilder::new()
            .recursive(false)
            .mode(mode)
            .create(&directory)
        {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&directory)?.is_dir() {
                    return Err(std::io::Error::other(
                        "concurrently created maintenance path is not a directory",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        sync_directory(parent)?;
        sync_directory(&directory)?;
    }
    Ok(())
}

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
    fn execute(
        &self,
        operation: OperationKind,
        operation_id: Uuid,
        execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError>;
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
            Ok(_) => create_directory_durable(&state_directory, 0o700)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_directory_durable(&state_directory, 0o700)?;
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
        let execution_lock = match ExecutionLock::lock(&self.lock_path("execution")) {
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
        let outcome = match self
            .executor
            .execute(operation, operation_id, &execution_lock)
        {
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
        let Some(_execution_lock) = ExecutionLock::try_lock(&self.lock_path("execution"))? else {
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
            .truncate(false)
            .mode(0o600)
            .open(path)?)
    }
}

pub struct ExecutionLock {
    file: fs::File,
}

impl ExecutionLock {
    fn lock(path: &Path) -> Result<Self, ActionError> {
        let lock = FileLock::lock(path)?;
        Ok(Self { file: lock._file })
    }

    fn try_lock(path: &Path) -> Result<Option<Self>, ActionError> {
        let lock = FileLock::try_lock(path)?;
        Ok(lock.map(|lock| Self { file: lock._file }))
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn for_test(path: impl AsRef<Path>) -> Result<Self, ActionError> {
        Self::lock(path.as_ref())
    }
}

#[derive(Clone)]
pub struct SystemActionExecutor {
    update_program: PathBuf,
    rollback_program: PathBuf,
    current_version_file: PathBuf,
    verified_update_file: Option<PathBuf>,
}

impl Default for SystemActionExecutor {
    fn default() -> Self {
        Self {
            update_program: PathBuf::from(UPDATE_PROGRAM),
            rollback_program: PathBuf::from(ROLLBACK_PROGRAM),
            current_version_file: PathBuf::from(CURRENT_VERSION_FILE),
            // Release operations are confirmed locally. These fixed programs apply and
            // recover Control settings and cannot replace an installed release.
            verified_update_file: None,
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
            verified_update_file: Some(verified_update_file.as_ref().to_path_buf()),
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

        let Some(path) = &self.verified_update_file else {
            return Ok(None);
        };
        let bytes = match read_root_owned_file(path) {
            Ok(bytes) => bytes,
            Err(error) if error.0 == "not found" => return Ok(None),
            Err(error) => return Err(error),
        };
        let update: VerifiedUpdate = serde_json::from_slice(&bytes)?;
        Ok(Some(validate_version(update.version)?))
    }

    fn execute(
        &self,
        operation: OperationKind,
        operation_id: Uuid,
        execution_lock: &ExecutionLock,
    ) -> Result<(), ActionError> {
        use std::os::unix::process::CommandExt;
        let program_file = open_root_owned_artifact(self.program(operation), true)?;
        let program_fd = program_file.as_raw_fd();
        let execution_fd = execution_lock.file.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{program_fd}"));
        command
            .env_clear()
            .env(OPERATION_ID_ENV, operation_id.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        unsafe {
            command.pre_exec(move || {
                for fd in [program_fd, execution_fd] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let status = command.status()?;
        if status.success() {
            Ok(())
        } else {
            Err(ActionError("maintenance program failed".to_owned()))
        }
    }
}

fn read_root_owned_file(path: &Path) -> Result<Vec<u8>, ActionError> {
    use std::io::Read;
    let file = open_root_owned_artifact(path, false)?;
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(ActionError("BearNet metadata file is too large".to_owned()));
    }
    Ok(bytes)
}

fn open_root_owned_artifact(path: &Path, executable: bool) -> Result<fs::File, ActionError> {
    use std::ffi::{CString, OsStr};
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::path::Component;

    fn open_at(
        directory: RawFd,
        name: &OsStr,
        directory_required: bool,
    ) -> std::io::Result<OwnedFd> {
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if directory_required {
            flags |= libc::O_DIRECTORY;
        }
        let descriptor = unsafe { libc::openat(directory, name.as_ptr(), flags) };
        if descriptor == -1 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
        }
    }

    fn fstat(descriptor: RawFd) -> Result<libc::stat, ActionError> {
        let mut metadata = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(descriptor, &mut metadata) } == -1 {
            Err(std::io::Error::last_os_error().into())
        } else {
            Ok(metadata)
        }
    }

    fn open_error(error: std::io::Error) -> ActionError {
        if error.kind() == std::io::ErrorKind::NotFound {
            ActionError("not found".to_owned())
        } else {
            error.into()
        }
    }

    let mut components = path.components();
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(ActionError(
            "BearNet artifact path is not absolute".to_owned(),
        ));
    }
    let mut names = Vec::new();
    for component in components {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(ActionError("unsafe BearNet artifact path".to_owned())),
        }
    }
    let Some((file_name, ancestors)) = names.split_last() else {
        return Err(ActionError("BearNet artifact path has no file".to_owned()));
    };

    let mut directory = open_at(libc::AT_FDCWD, OsStr::new("/"), true).map_err(open_error)?;
    for ancestor in ancestors {
        let metadata = fstat(directory.as_raw_fd())?;
        if metadata.st_uid != 0
            || metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
            || metadata.st_mode & 0o022 != 0
        {
            return Err(ActionError("unsafe BearNet artifact ancestor".to_owned()));
        }
        directory = open_at(directory.as_raw_fd(), ancestor, true).map_err(open_error)?;
    }
    let metadata = fstat(directory.as_raw_fd())?;
    if metadata.st_uid != 0
        || metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
        || metadata.st_mode & 0o022 != 0
    {
        return Err(ActionError("unsafe BearNet artifact ancestor".to_owned()));
    }
    let file = open_at(directory.as_raw_fd(), file_name, false).map_err(open_error)?;
    let metadata = fstat(file.as_raw_fd())?;
    let invalid_executable = executable
        && (metadata.st_mode & 0o100 == 0
            || metadata.st_mode & 0o022 != 0
            || metadata.st_mode & 0o6000 != 0);
    if metadata.st_uid != 0
        || metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        || metadata.st_mode & 0o022 != 0
        || (!executable && metadata.st_size > 4096)
        || invalid_executable
    {
        return Err(ActionError("unsafe BearNet artifact file".to_owned()));
    }
    run_artifact_test_hook();
    Ok(fs::File::from(file))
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

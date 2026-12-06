use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const MAX_REQUEST_BYTES: usize = 256;
#[cfg(target_os = "linux")]
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceState {
    Healthy,
    UpdateAvailable,
    Applying,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceOperationKind {
    ApplyUpdate,
    Rollback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceReceiptOutcome {
    Accepted,
    Completed,
    Failed,
    NotReceived,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceOperationReceipt {
    pub operation_id: Uuid,
    pub operation: MaintenanceOperationKind,
    pub outcome: MaintenanceReceiptOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStatus {
    pub state: MaintenanceState,
    pub current_version: Option<String>,
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MaintenanceOperationReceipt>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum MaintenanceOperation {
    Status,
    CheckUpdate,
    ApplyUpdate,
    Rollback,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
struct MaintenanceRequest {
    operation: MaintenanceOperation,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_kind: Option<MaintenanceOperationKind>,
}

#[derive(Clone, Debug)]
pub struct MaintenanceService {
    #[cfg(target_os = "linux")]
    socket_path: PathBuf,
    #[cfg(target_os = "linux")]
    timeout: Duration,
    #[cfg(target_os = "linux")]
    client_path: Option<PathBuf>,
}

impl MaintenanceService {
    pub fn new(path: impl AsRef<std::path::Path>) -> Self {
        Self::with_timeout(path, DEFAULT_TIMEOUT)
    }

    pub fn with_timeout(path: impl AsRef<std::path::Path>, timeout: Duration) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = (path, timeout);
        Self {
            #[cfg(target_os = "linux")]
            socket_path: path.as_ref().to_path_buf(),
            #[cfg(target_os = "linux")]
            timeout,
            #[cfg(target_os = "linux")]
            client_path: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn production() -> Self {
        Self::with_privileged_client("/opt/bearnet/libexec/bearnet-maintenance-client")
    }

    #[cfg(target_os = "linux")]
    pub fn with_privileged_client(path: impl AsRef<std::path::Path>) -> Self {
        Self {
            socket_path: PathBuf::from("/run/bearnet/helper.sock"),
            timeout: DEFAULT_TIMEOUT,
            client_path: Some(path.as_ref().to_path_buf()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn production() -> Self {
        Self::new("/run/bearnet/helper.sock")
    }

    pub async fn status(&self) -> Result<MaintenanceStatus> {
        self.call(MaintenanceOperation::Status, None, None).await
    }

    pub async fn status_for(
        &self,
        operation_id: Uuid,
        operation_kind: MaintenanceOperationKind,
    ) -> Result<MaintenanceStatus> {
        self.call(
            MaintenanceOperation::Status,
            Some(operation_id),
            Some(operation_kind),
        )
        .await
    }

    pub async fn check_update(&self) -> Result<MaintenanceStatus> {
        self.call(MaintenanceOperation::CheckUpdate, None, None)
            .await
    }

    pub async fn apply_update(&self, operation_id: Uuid) -> Result<MaintenanceStatus> {
        self.call(MaintenanceOperation::ApplyUpdate, Some(operation_id), None)
            .await
    }

    pub async fn rollback(&self, operation_id: Uuid) -> Result<MaintenanceStatus> {
        self.call(MaintenanceOperation::Rollback, Some(operation_id), None)
            .await
    }

    #[cfg(target_os = "linux")]
    async fn call(
        &self,
        operation: MaintenanceOperation,
        operation_id: Option<Uuid>,
        operation_kind: Option<MaintenanceOperationKind>,
    ) -> Result<MaintenanceStatus> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let request = serde_json::to_vec(&MaintenanceRequest {
            operation,
            operation_id,
            operation_kind,
        })
        .map_err(|_| Error::MaintenanceProtocol)?;
        if request.len() > MAX_REQUEST_BYTES {
            return Err(Error::MaintenanceProtocol);
        }
        if self.client_path.is_some() {
            let timeout = if matches!(
                operation,
                MaintenanceOperation::ApplyUpdate | MaintenanceOperation::Rollback
            ) {
                Duration::from_secs(185)
            } else {
                self.timeout
            };
            return tokio::time::timeout(timeout, self.call_privileged(&request))
                .await
                .map_err(|_| Error::MaintenanceTimeout)?;
        }
        let call = async {
            validate_socket(&self.socket_path)?;
            let mut stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|_| Error::MaintenanceUnavailable)?;
            validate_peer(&stream)?;
            stream
                .write_all(&request)
                .await
                .map_err(|_| Error::MaintenanceUncertain)?;
            stream
                .write_all(b"\n")
                .await
                .map_err(|_| Error::MaintenanceUncertain)?;
            let mut response = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let read = stream
                    .read(&mut buffer)
                    .await
                    .map_err(|_| Error::MaintenanceUncertain)?;
                if read == 0 {
                    break;
                }
                response.extend_from_slice(&buffer[..read]);
                if response.len() > MAX_RESPONSE_BYTES {
                    return Err(Error::MaintenanceProtocol);
                }
                if response.contains(&b'\n') {
                    break;
                }
            }
            let newline = response
                .iter()
                .position(|byte| *byte == b'\n')
                .ok_or(Error::MaintenanceProtocol)?;
            if response[newline + 1..]
                .iter()
                .any(|byte| !byte.is_ascii_whitespace())
            {
                return Err(Error::MaintenanceProtocol);
            }
            serde_json::from_slice(&response[..newline]).map_err(|_| Error::MaintenanceProtocol)
        };
        tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_| Error::MaintenanceTimeout)?
    }

    #[cfg(target_os = "linux")]
    async fn call_privileged(&self, request: &[u8]) -> Result<MaintenanceStatus> {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut child = tokio::process::Command::new(
            self.client_path
                .as_ref()
                .ok_or(Error::MaintenanceUnavailable)?,
        )
        .arg("--client")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| Error::MaintenanceUnavailable)?;
        let mut stdin = child.stdin.take().ok_or(Error::MaintenanceUnavailable)?;
        stdin
            .write_all(request)
            .await
            .map_err(|_| Error::MaintenanceUncertain)?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|_| Error::MaintenanceUncertain)?;
        drop(stdin);
        let mut stdout = child.stdout.take().ok_or(Error::MaintenanceUncertain)?;
        let mut response = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let read = stdout
                .read(&mut buffer)
                .await
                .map_err(|_| Error::MaintenanceUncertain)?;
            if read == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..read]);
            if response.len() > MAX_RESPONSE_BYTES {
                return Err(Error::MaintenanceProtocol);
            }
            if response.contains(&b'\n') {
                break;
            }
        }
        let status = child
            .wait()
            .await
            .map_err(|_| Error::MaintenanceUncertain)?;
        if !status.success() {
            return Err(Error::MaintenanceUncertain);
        }
        let newline = response
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or(Error::MaintenanceProtocol)?;
        if response[newline + 1..]
            .iter()
            .any(|byte| !byte.is_ascii_whitespace())
        {
            return Err(Error::MaintenanceProtocol);
        }
        serde_json::from_slice(&response[..newline]).map_err(|_| Error::MaintenanceProtocol)
    }

    #[cfg(not(target_os = "linux"))]
    async fn call(
        &self,
        _operation: MaintenanceOperation,
        _operation_id: Option<Uuid>,
        _operation_kind: Option<MaintenanceOperationKind>,
    ) -> Result<MaintenanceStatus> {
        ensure_maintenance_platform(std::env::consts::OS)?;
        Err(Error::MaintenanceUnsupportedPlatform)
    }
}

pub(crate) fn definite_pre_dispatch(error: &Error) -> bool {
    matches!(
        error,
        Error::MaintenanceUnavailable
            | Error::MaintenancePermission
            | Error::MaintenanceUnsupportedPlatform
    )
}

#[cfg(target_os = "linux")]
fn validate_socket(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::MaintenanceUnavailable)?;
    if !metadata.file_type().is_socket() {
        return Err(Error::MaintenanceUnavailable);
    }
    if metadata.uid() != 0 || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::MaintenancePermission);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_peer(stream: &tokio::net::UnixStream) -> Result<()> {
    let credential = stream
        .peer_cred()
        .map_err(|_| Error::MaintenancePermission)?;
    if credential.uid() != 0 {
        return Err(Error::MaintenancePermission);
    }
    Ok(())
}

#[cfg(any(not(target_os = "linux"), test))]
fn ensure_maintenance_platform(platform: &str) -> Result<()> {
    if platform == "linux" {
        Ok(())
    } else {
        Err(Error::MaintenanceUnsupportedPlatform)
    }
}

/// Fixed local commands used by the root maintenance CLI.
pub enum LocalMaintenance {
    Info,
    Migrate,
    Bootstrap,
    RecoverRestore,
    Backup,
    Restore(PathBuf),
}

impl LocalMaintenance {
    pub fn run(self, config_path: &std::path::Path) -> Result<()> {
        use crate::backup::MAX_ARCHIVE_BYTES;
        use crate::{
            AdminAuthService, AgeEncryptedArchive, BackupService, ControlConfig, ControlDb,
        };
        use std::io::{Read, Write};
        use std::sync::Arc;
        use zeroize::Zeroizing;

        if !matches!(self, Self::Migrate) && unsafe { libc::geteuid() } != 0 {
            return Err(Error::MaintenancePermission);
        }
        if matches!(self, Self::RecoverRestore) {
            return BackupService::recover_interrupted(config_path).map(|_| ());
        }
        let config = ControlConfig::load(config_path)?;
        if matches!(self, Self::Info) {
            let settings = &config.settings;
            return write_local_json(&serde_json::json!({
                "panel_url": settings.panel_url,
                "vpn_url": settings.vpn_url,
                "public_addresses": config.public_addresses,
                "self_signed": config.certificate_sha256.is_some(),
                "direct_udp_listen": settings.direct_udp_listen,
                "relay_listen": settings.relay_listen,
                "gateway_listen": settings.gateway_listen,
            }));
        }
        let db = Arc::new(ControlDb::open(&config.database_path)?);
        match self {
            Self::Info | Self::RecoverRestore => {
                unreachable!("handled before opening the database")
            }
            Self::Migrate => {
                db.migrate()?;
                let connection = db.lock_connection()?;
                let result: String =
                    connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
                if result != "ok" || connection.prepare("PRAGMA foreign_key_check")?.exists([])? {
                    return Err(Error::BackupValidation);
                }
                Ok(())
            }
            Self::Bootstrap => {
                let auth = AdminAuthService::new(db)?;
                write_local_json(&auth.reissue_pending_bootstrap()?)
            }
            Self::Backup | Self::Restore(_) => {
                let mut bytes = Zeroizing::new(Vec::new());
                std::io::stdin()
                    .take(1025)
                    .read_to_end(&mut bytes)
                    .map_err(Error::BackupIo)?;
                let passphrase =
                    std::str::from_utf8(&bytes).map_err(|_| Error::BackupInvalidRequest)?;
                let backup = BackupService::new(
                    Arc::clone(&db),
                    Arc::new(AdminAuthService::new(db)?),
                    config_path,
                    &config,
                    tokio_util::sync::CancellationToken::new(),
                )?;
                if let Self::Restore(path) = self {
                    let mut bytes = Vec::new();
                    std::fs::File::open(path)
                        .map_err(Error::BackupIo)?
                        .take(MAX_ARCHIVE_BYTES as u64 + 1)
                        .read_to_end(&mut bytes)
                        .map_err(Error::BackupIo)?;
                    backup.restore_local(AgeEncryptedArchive::new(bytes)?, passphrase)
                } else {
                    let archive = backup.export_local(passphrase)?;
                    std::io::stdout()
                        .write_all(archive.as_bytes())
                        .map_err(Error::BackupIo)
                }
            }
        }
    }
}

fn write_local_json(value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(std::io::stdout().lock(), value).map_err(|_| Error::MaintenanceProtocol)
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn non_linux_unix_maintenance_is_rejected_as_unsupported() {
        assert!(ensure_maintenance_platform("linux").is_ok());
        for platform in ["macos", "freebsd", "ios"] {
            let error = ensure_maintenance_platform(platform).unwrap_err();
            assert_eq!(error.to_string(), "maintenance is supported only on Linux");
        }
    }
}

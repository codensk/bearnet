use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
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
        }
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

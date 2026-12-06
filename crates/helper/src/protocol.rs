use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

pub const MAX_REQUEST_BYTES: usize = 256;
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Status,
    CheckUpdate,
    ApplyUpdate,
    Rollback,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    ApplyUpdate,
    Rollback,
}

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
pub enum MaintenanceReceiptOutcome {
    Accepted,
    Completed,
    Failed,
    NotReceived,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationReceipt {
    pub operation_id: Uuid,
    pub operation: OperationKind,
    pub outcome: MaintenanceReceiptOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceStatus {
    pub state: MaintenanceState,
    pub current_version: Option<String>,
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<OperationReceipt>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceRequest {
    pub operation: Operation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_kind: Option<OperationKind>,
}

#[derive(Debug)]
pub enum ProtocolError {
    RequestTooLarge,
    ResponseTooLarge,
    Timeout,
    Permission,
    Invalid,
    Io(std::io::Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestTooLarge => formatter.write_str("maintenance request exceeds 256 bytes"),
            Self::ResponseTooLarge => formatter.write_str("maintenance response exceeds 16 KiB"),
            Self::Timeout => formatter.write_str("maintenance socket I/O timed out"),
            Self::Permission => formatter.write_str("maintenance socket or peer is not root-only"),
            Self::Invalid => formatter.write_str("invalid maintenance protocol message"),
            Self::Io(error) => write!(formatter, "maintenance socket I/O failed: {error}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<std::io::Error> for ProtocolError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn failed_status() -> MaintenanceStatus {
    MaintenanceStatus {
        state: MaintenanceState::Failed,
        current_version: None,
        available_version: None,
        receipt: None,
    }
}

pub fn decode_request(bytes: &[u8]) -> Result<MaintenanceRequest, ProtocolError> {
    let Some((&b'\n', payload)) = bytes.split_last() else {
        return Err(ProtocolError::Invalid);
    };
    if payload.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::RequestTooLarge);
    }
    if payload.contains(&b'\n') {
        return Err(ProtocolError::Invalid);
    }
    let request: MaintenanceRequest =
        serde_json::from_slice(payload).map_err(|_| ProtocolError::Invalid)?;
    let valid = match request.operation {
        Operation::Status => matches!(
            (request.operation_id, request.operation_kind),
            (None, None) | (Some(_), Some(_))
        ),
        Operation::CheckUpdate => {
            request.operation_id.is_none() && request.operation_kind.is_none()
        }
        Operation::ApplyUpdate | Operation::Rollback => {
            request.operation_id.is_some() && request.operation_kind.is_none()
        }
    };
    if valid {
        Ok(request)
    } else {
        Err(ProtocolError::Invalid)
    }
}

pub fn encode_response(status: &MaintenanceStatus) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = serde_json::to_vec(status).map_err(|_| ProtocolError::Invalid)?;
    if bytes.len() + 1 > MAX_RESPONSE_BYTES {
        return Err(ProtocolError::ResponseTooLarge);
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn read_request(
    stream: &mut UnixStream,
    timeout: Duration,
) -> Result<MaintenanceRequest, ProtocolError> {
    stream.set_read_timeout(Some(timeout))?;
    let mut request = Vec::with_capacity(MAX_REQUEST_BYTES + 1);
    let mut buffer = [0_u8; 64];
    loop {
        let read = stream.read(&mut buffer).map_err(|error| {
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                ProtocolError::Timeout
            } else {
                ProtocolError::Io(error)
            }
        })?;
        if read == 0 {
            return Err(ProtocolError::Invalid);
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(newline) = request.iter().position(|byte| *byte == b'\n') {
            if request.len() != newline + 1 {
                return Err(ProtocolError::Invalid);
            }
            return decode_request(&request);
        }
        if request.len() > MAX_REQUEST_BYTES {
            return Err(ProtocolError::RequestTooLarge);
        }
    }
}

pub fn write_response(
    stream: &mut UnixStream,
    timeout: Duration,
    status: &MaintenanceStatus,
) -> Result<(), ProtocolError> {
    stream.set_write_timeout(Some(timeout))?;
    let response = encode_response(status)?;
    stream.write_all(&response)?;
    Ok(())
}

pub fn serve_connection(
    stream: &mut UnixStream,
    timeout: Duration,
    handler: impl FnOnce(MaintenanceRequest) -> MaintenanceStatus,
) -> Result<(), ProtocolError> {
    let status = match read_request(stream, timeout) {
        Ok(request) => handler(request),
        Err(_) => failed_status(),
    };
    write_response(stream, timeout, &status)
}

pub fn validate_root_socket(path: &Path) -> Result<(), ProtocolError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ProtocolError::Permission)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o7777 != 0o600
    {
        return Err(ProtocolError::Permission);
    }
    Ok(())
}

pub fn validate_root_peer(stream: &UnixStream) -> Result<(), ProtocolError> {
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
    if result != 0 || length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(ProtocolError::Permission);
    }
    if credential.uid == 0 {
        Ok(())
    } else {
        Err(ProtocolError::Permission)
    }
}

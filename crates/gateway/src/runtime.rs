use crate::CredentialVerifier;
use bearnet_protocol::ProfileId;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_RUNTIME_BYTES: u64 = 1024 * 1024;

pub struct GatewayRuntimeReloader {
    path: PathBuf,
    verifier: CredentialVerifier,
    revision: u64,
}

impl GatewayRuntimeReloader {
    pub fn new(path: PathBuf, verifier: CredentialVerifier, revision: u64) -> Self {
        Self {
            path,
            verifier,
            revision,
        }
    }

    pub async fn load(
        path: impl AsRef<Path>,
    ) -> Result<(u64, HashMap<[u8; 32], ProfileId>), RuntimeReloadError> {
        let bytes = read_snapshot(path.as_ref()).await?;
        parse_snapshot(&bytes)
    }

    pub async fn run(mut self, shutdown: CancellationToken) {
        loop {
            let _ = self.reload_once().await;
            if tokio::select! {
                _ = shutdown.cancelled() => true,
                _ = tokio::time::sleep(POLL_INTERVAL) => false,
            } {
                break;
            }
        }
    }

    async fn reload_once(&mut self) -> Result<bool, RuntimeReloadError> {
        let bytes = read_snapshot(&self.path).await?;
        let (revision, credential_hashes) = parse_snapshot(&bytes)?;
        if revision <= self.revision {
            return Ok(false);
        }
        self.verifier.replace(credential_hashes);
        self.revision = revision;
        Ok(true)
    }
}

async fn read_snapshot(path: &Path) -> Result<Vec<u8>, RuntimeReloadError> {
    let file = open_snapshot(path).await?;
    let metadata = file.metadata().await.map_err(RuntimeReloadError::Io)?;
    if !metadata.is_file() || metadata.len() > MAX_RUNTIME_BYTES {
        return Err(RuntimeReloadError::InvalidSnapshot);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_RUNTIME_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(RuntimeReloadError::Io)?;
    if bytes.len() as u64 > MAX_RUNTIME_BYTES {
        return Err(RuntimeReloadError::InvalidSnapshot);
    }
    Ok(bytes)
}

#[cfg(unix)]
async fn open_snapshot(path: &Path) -> Result<tokio::fs::File, RuntimeReloadError> {
    tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .await
        .map_err(RuntimeReloadError::Io)
}

#[cfg(not(unix))]
async fn open_snapshot(path: &Path) -> Result<tokio::fs::File, RuntimeReloadError> {
    if tokio::fs::symlink_metadata(path)
        .await
        .map_err(RuntimeReloadError::Io)?
        .file_type()
        .is_symlink()
    {
        return Err(RuntimeReloadError::InvalidSnapshot);
    }
    tokio::fs::File::open(path)
        .await
        .map_err(RuntimeReloadError::Io)
}

fn parse_snapshot(
    bytes: &[u8],
) -> Result<(u64, HashMap<[u8; 32], ProfileId>), RuntimeReloadError> {
    let snapshot: RuntimeSnapshot =
        serde_json::from_slice(bytes).map_err(|_| RuntimeReloadError::InvalidSnapshot)?;
    snapshot.into_credential_hashes()
}

#[derive(Debug)]
pub enum RuntimeReloadError {
    Io(io::Error),
    InvalidSnapshot,
}

impl fmt::Display for RuntimeReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => formatter.write_str("runtime snapshot read failed"),
            Self::InvalidSnapshot => formatter.write_str("runtime snapshot is invalid"),
        }
    }
}

impl std::error::Error for RuntimeReloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidSnapshot => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSnapshot {
    revision: u64,
    profiles: Vec<RuntimeProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeProfile {
    id: Uuid,
    user_id: Uuid,
    public_key: String,
    credential_hash: String,
    tunnel_ips: Vec<IpAddr>,
    expires_at: Option<DateTime<Utc>>,
    quota_bytes: Option<u64>,
    used_bytes: u64,
    max_sessions: u32,
    padding: Option<u16>,
}

impl RuntimeSnapshot {
    fn into_credential_hashes(
        self,
    ) -> Result<(u64, HashMap<[u8; 32], ProfileId>), RuntimeReloadError> {
        let mut profile_ids = HashSet::new();
        let mut public_keys = HashSet::new();
        let mut credential_hashes = HashSet::new();
        let mut tunnel_addresses = HashSet::new();
        let mut profiles = HashMap::with_capacity(self.profiles.len());
        for profile in self.profiles {
            let RuntimeProfile {
                id,
                user_id,
                public_key,
                credential_hash,
                tunnel_ips,
                expires_at,
                quota_bytes,
                used_bytes,
                max_sessions,
                padding,
            } = profile;
            let _ = (expires_at, quota_bytes, used_bytes);
            let public_key = decode_32(&public_key).ok_or(RuntimeReloadError::InvalidSnapshot)?;
            let credential_hash =
                decode_32(&credential_hash).ok_or(RuntimeReloadError::InvalidSnapshot)?;
            if id.is_nil()
                || user_id.is_nil()
                || tunnel_ips.len() != 2
                || !matches!(tunnel_ips[0], IpAddr::V4(_))
                || !matches!(tunnel_ips[1], IpAddr::V6(_))
                || max_sessions == 0
                || padding.is_some_and(|padding| padding > 1_024)
                || !profile_ids.insert(id)
                || !public_keys.insert(public_key)
                || !credential_hashes.insert(credential_hash)
                || !tunnel_ips
                    .iter()
                    .all(|address| tunnel_addresses.insert(*address))
            {
                return Err(RuntimeReloadError::InvalidSnapshot);
            }
            profiles.insert(credential_hash, ProfileId(id));
        }
        Ok((self.revision, profiles))
    }
}

fn decode_32(value: &str) -> Option<[u8; 32]> {
    hex::decode(value).ok()?.try_into().ok()
}

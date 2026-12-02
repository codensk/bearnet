use crate::CredentialVerifier;
use bearnet_protocol::ProfileId;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    net::IpAddr,
    path::PathBuf,
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const POLL_INTERVAL: Duration = Duration::from_millis(50);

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
        let bytes = tokio::fs::read(&self.path)
            .await
            .map_err(RuntimeReloadError::Io)?;
        let snapshot: RuntimeSnapshot =
            serde_json::from_slice(&bytes).map_err(|_| RuntimeReloadError::InvalidSnapshot)?;
        let (revision, credential_hashes) = snapshot.into_credential_hashes()?;
        if revision <= self.revision {
            return Ok(false);
        }
        self.verifier.replace(credential_hashes);
        self.revision = revision;
        Ok(true)
    }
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

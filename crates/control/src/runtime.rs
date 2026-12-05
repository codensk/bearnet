use crate::error::{Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    path::Path,
};
use uuid::Uuid;

#[cfg(test)]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct RuntimeFaults {
    pub rename: Arc<AtomicBool>,
    pub directory_sync: Arc<AtomicBool>,
    pub commit: Arc<AtomicBool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSnapshot {
    pub revision: u64,
    pub profiles: Vec<RuntimeProfile>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub id: Uuid,
    pub user_id: Uuid,
    pub public_key: String,
    pub credential_hash: String,
    pub tunnel_ips: Vec<IpAddr>,
    pub expires_at: Option<DateTime<Utc>>,
    pub quota_bytes: Option<u64>,
    pub used_bytes: u64,
    pub max_sessions: u32,
    pub padding: Option<u16>,
}

impl RuntimeSnapshot {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = fs::read(path).map_err(Error::RuntimeIo)?;
        let snapshot: Self =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidRuntimeSnapshot)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn write_atomic(&self, path: impl AsRef<Path>) -> Result<()> {
        #[cfg(not(test))]
        return self.write_atomic_inner(path);
        #[cfg(test)]
        return self.write_atomic_inner(path, None);
    }

    #[cfg(test)]
    pub(crate) fn write_atomic_with_faults(
        &self,
        path: impl AsRef<Path>,
        faults: &RuntimeFaults,
    ) -> Result<()> {
        self.write_atomic_inner(path, Some(faults))
    }

    fn write_atomic_inner(
        &self,
        path: impl AsRef<Path>,
        #[cfg(test)] faults: Option<&RuntimeFaults>,
    ) -> Result<()> {
        self.validate()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .ok_or(Error::InvalidProfileConfig("runtime_path"))?;
        let filename = path
            .file_name()
            .ok_or(Error::InvalidProfileConfig("runtime_path"))?
            .to_string_lossy();
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| Error::ProfileSerialization)?;
        let temporary = parent.join(format!(".{filename}.{}.tmp", Uuid::new_v4()));
        #[cfg(not(test))]
        let result = write_and_rename(&temporary, path, &bytes);
        #[cfg(test)]
        let result = write_and_rename(&temporary, path, &bytes, faults);
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let mut profile_ids = HashSet::new();
        let mut public_keys = HashSet::new();
        let mut credential_hashes = HashSet::new();
        let mut tunnel_ips = HashSet::new();
        for profile in &self.profiles {
            if profile.id.is_nil()
                || profile.user_id.is_nil()
                || decode_32(&profile.public_key).is_none()
                || decode_32(&profile.credential_hash).is_none()
                || profile.tunnel_ips.len() != 2
                || !matches!(profile.tunnel_ips[0], IpAddr::V4(_))
                || !matches!(profile.tunnel_ips[1], IpAddr::V6(_))
                || profile.max_sessions == 0
                || profile.padding.is_some_and(|padding| padding > 1_024)
                || !profile_ids.insert(profile.id)
                || !public_keys.insert(profile.public_key.as_str())
                || !credential_hashes.insert(profile.credential_hash.as_str())
                || !profile
                    .tunnel_ips
                    .iter()
                    .all(|address| tunnel_ips.insert(address))
            {
                return Err(Error::InvalidRuntimeSnapshot);
            }
        }
        Ok(())
    }
}

fn decode_32(value: &str) -> Option<[u8; 32]> {
    hex::decode(value).ok()?.try_into().ok()
}

fn write_and_rename(
    temporary: &Path,
    destination: &Path,
    bytes: &[u8],
    #[cfg(test)] faults: Option<&RuntimeFaults>,
) -> Result<()> {
    #[cfg(unix)]
    let shared_metadata = match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.is_file() => {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = metadata.permissions().mode() & 0o777;
            if !matches!(mode, 0o600 | 0o640) {
                return Err(Error::InvalidRuntimeSnapshot);
            }
            Some((metadata.uid(), metadata.gid(), mode))
        }
        Ok(_) => return Err(Error::InvalidRuntimeSnapshot),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(Error::RuntimeIo(error)),
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary).map_err(Error::RuntimeIo)?;
    #[cfg(unix)]
    if let Some((uid, gid, mode)) = shared_metadata {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(Error::RuntimeIo(std::io::Error::last_os_error()));
        }
        fs::set_permissions(temporary, fs::Permissions::from_mode(mode))
            .map_err(Error::RuntimeIo)?;
    }
    file.write_all(bytes).map_err(Error::RuntimeIo)?;
    file.sync_all().map_err(Error::RuntimeIo)?;
    drop(file);
    #[cfg(test)]
    if faults.is_some_and(|faults| faults.rename.load(Ordering::SeqCst)) {
        return Err(Error::RuntimeIo(std::io::Error::other(
            "injected rename fault",
        )));
    }
    fs::rename(temporary, destination).map_err(Error::RuntimeIo)?;
    let directory = fs::File::open(
        destination
            .parent()
            .ok_or(Error::InvalidProfileConfig("runtime_path"))?,
    )
    .map_err(Error::RuntimeIo)?;
    #[cfg(test)]
    if faults.is_some_and(|faults| faults.directory_sync.load(Ordering::SeqCst)) {
        return Err(Error::RuntimeIo(std::io::Error::other(
            "injected directory sync fault",
        )));
    }
    directory.sync_all().map_err(Error::RuntimeIo)
}

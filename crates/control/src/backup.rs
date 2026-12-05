use crate::audit::{insert_event, AuditAction, AuditMetadata};
use crate::settings::{active_settings, ValidatedSettings};
use crate::{
    AdminAuthService, AdminReauth, AvailablePorts, ControlConfig, ControlDb, Error, Result,
};
use age::secrecy::SecretString;
use bearnet_protocol::IdentityKeyPair;
use rusqlite::{backup::Backup, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::iter;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_DATABASE_BYTES: u64 = 192 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_PLAINTEXT_BYTES: u64 = MAX_DATABASE_BYTES + 2 * MAX_CONFIG_BYTES + 64 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const MAX_PASSPHRASE_BYTES: usize = 1024;
const SCRYPT_WORK_FACTOR: u8 = 18;
const ARCHIVE_MAGIC: &[u8; 8] = b"BEARNET\0";
const ARCHIVE_VERSION: u32 = 1;
const CONTROL_ARCHIVE_ENTRIES: u32 = 3;
const FULL_NODE_ARCHIVE_ENTRIES: u32 = 4;
const DATABASE_ENTRY: &str = "control.db";
const CONFIG_ENTRY: &str = "control.toml";
const IDENTITY_ENTRY: &str = "server_identity.key";
const SERVER_CONFIG_ENTRY: &str = "server.toml";

pub struct AgeEncryptedArchive(Vec<u8>);

impl AgeEncryptedArchive {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() > MAX_ARCHIVE_BYTES {
            return Err(Error::BackupTooLarge);
        }
        if bytes.is_empty() {
            return Err(Error::BackupValidation);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for AgeEncryptedArchive {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgeEncryptedArchive")
            .field("bytes", &self.0.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RestoreReport {
    pub restart_required: bool,
    pub users: u64,
    pub profiles: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreFault {
    DatabaseBackup,
    JournalWrite,
    DatabaseInstall,
    DatabaseRollback,
    DatabaseInstallAndRollback,
    ConfigBackup,
    ConfigInstall,
    ServerConfigBackup,
    ServerConfigInstall,
    Commit,
    InstallPrepared,
    RetireLock,
}

#[cfg(debug_assertions)]
#[derive(Default)]
struct InstallGate {
    paused: bool,
    released: bool,
}

#[derive(Clone)]
struct BackupPaths {
    config: PathBuf,
    database: PathBuf,
    runtime: PathBuf,
    maintenance_socket: PathBuf,
    server_config: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalState {
    Prepared,
    Committed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryJournal {
    version: u32,
    state: JournalState,
    database: PathBuf,
    config: PathBuf,
    staged_database: PathBuf,
    staged_config: PathBuf,
    rollback_database: PathBuf,
    rollback_config: PathBuf,
    #[serde(default)]
    server_config: Option<PathBuf>,
    #[serde(default)]
    staged_server_config: Option<PathBuf>,
    #[serde(default)]
    rollback_server_config: Option<PathBuf>,
}

struct ParsedArchive {
    database: Zeroizing<Vec<u8>>,
    config: Zeroizing<Vec<u8>>,
    identity: Zeroizing<Vec<u8>>,
    server_config: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Deserialize)]
struct DependentConfigFile {
    server: DependentServer,
    control: Option<DependentControl>,
    #[serde(default)]
    profiles: Vec<DependentProfile>,
}

#[derive(Deserialize)]
struct DependentServer {
    identity_private_key: String,
}

#[derive(Deserialize)]
struct DependentControl {
    endpoint: String,
    service_token: String,
}

#[derive(Deserialize)]
struct DependentProfile {
    id: uuid::Uuid,
}

struct PreparedRestore {
    journal: RecoveryJournal,
    report: RestoreReport,
}

struct CleanupFiles(Vec<PathBuf>);

impl CleanupFiles {
    fn disarm(mut self) {
        self.0.clear();
    }
}

impl Drop for CleanupFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
            remove_sidecars(path);
        }
    }
}

pub struct BackupService {
    db: Arc<ControlDb>,
    auth: Arc<AdminAuthService>,
    paths: BackupPaths,
    server_identity_private: Zeroizing<Vec<u8>>,
    restart_required: AtomicBool,
    shutdown: CancellationToken,
    #[cfg(debug_assertions)]
    fault: std::sync::Mutex<Option<RestoreFault>>,
    #[cfg(debug_assertions)]
    install_gate: Arc<(std::sync::Mutex<InstallGate>, std::sync::Condvar)>,
}

impl BackupService {
    pub fn new(
        db: Arc<ControlDb>,
        auth: Arc<AdminAuthService>,
        config_path: impl AsRef<Path>,
        config: &ControlConfig,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        let private = decode_identity(&config.server_identity_private_key)?;
        let identity = IdentityKeyPair::from_private(private.as_slice().to_vec())
            .map_err(|_| Error::BackupValidation)?;
        let config_public = identity.public_key();
        let configured = ControlConfig::load(config_path.as_ref())?;
        if configured.server_identity_private_key != config.server_identity_private_key
            || configured.database_path != config.database_path
            || configured.runtime_path != config.runtime_path
            || configured.server_config_path != config.server_config_path
            || configured.gateway_config_path != config.gateway_config_path
            || configured.caddy_config_path != config.caddy_config_path
            || configured.public_addresses != config.public_addresses
        {
            return Err(Error::BackupValidation);
        }
        let _ = config_public;
        Ok(Self {
            db,
            auth,
            paths: BackupPaths {
                config: config_path.as_ref().to_path_buf(),
                database: config.database_path.clone(),
                runtime: config.runtime_path.clone(),
                maintenance_socket: config.maintenance_socket.clone(),
                server_config: config.server_config_path.clone(),
            },
            server_identity_private: Zeroizing::new(private),
            restart_required: AtomicBool::new(false),
            shutdown,
            #[cfg(debug_assertions)]
            fault: std::sync::Mutex::new(None),
            #[cfg(debug_assertions)]
            install_gate: Arc::default(),
        })
    }

    pub fn restart_required(&self) -> bool {
        self.restart_required.load(Ordering::Acquire)
    }

    #[cfg(debug_assertions)]
    pub fn fail_next(&self, fault: RestoreFault) {
        *self.fault.lock().unwrap() = Some(fault);
    }

    #[cfg(debug_assertions)]
    pub fn wait_for_install_pause(&self) {
        let (lock, wake) = &*self.install_gate;
        let mut gate = lock.lock().unwrap();
        while !gate.paused {
            gate = wake.wait(gate).unwrap();
        }
    }

    #[cfg(debug_assertions)]
    pub fn release_install_pause(&self) {
        let (lock, wake) = &*self.install_gate;
        lock.lock().unwrap().released = true;
        wake.notify_all();
    }

    #[cfg(debug_assertions)]
    fn pause_at_install_if_requested(&self) {
        if *self.fault.lock().unwrap() != Some(RestoreFault::InstallPrepared) {
            return;
        }
        *self.fault.lock().unwrap() = None;
        let (lock, wake) = &*self.install_gate;
        let mut gate = lock.lock().unwrap();
        gate.paused = true;
        wake.notify_all();
        while !gate.released {
            gate = wake.wait(gate).unwrap();
        }
    }

    #[cfg(not(debug_assertions))]
    fn pause_at_install_if_requested(&self) {}

    fn retire_and_lock_for_restore(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        #[cfg(debug_assertions)]
        if *self.fault.lock().unwrap() == Some(RestoreFault::RetireLock) {
            *self.fault.lock().unwrap() = None;
            let connection = self.db.retire_and_lock()?;
            drop(connection);
            return Err(Error::ConnectionPoisoned);
        }
        self.db.retire_and_lock()
    }

    pub fn export(
        &self,
        admin_reauth: AdminReauth,
        passphrase: &str,
    ) -> Result<AgeEncryptedArchive> {
        validate_passphrase(passphrase, &admin_reauth.password)?;
        let receipt = self.auth.reauthenticate(&admin_reauth)?;
        let result = self.export_snapshot(passphrase);
        match result {
            Ok(archive) => {
                self.audit_live(AuditAction::BackupExport, &receipt.username)?;
                Ok(archive)
            }
            Err(error) => {
                let _ = self.audit_live(AuditAction::BackupExportFailed, &receipt.username);
                Err(error)
            }
        }
    }

    pub(crate) fn export_local(&self, passphrase: &str) -> Result<AgeEncryptedArchive> {
        validate_passphrase(passphrase, "")?;
        let archive = self.export_snapshot(passphrase)?;
        self.audit_live(AuditAction::BackupExport, "root")?;
        Ok(archive)
    }

    pub(crate) fn restore_local(
        &self,
        archive: AgeEncryptedArchive,
        passphrase: &str,
    ) -> Result<()> {
        validate_passphrase(passphrase, "")?;
        let old_connection = self.retire_and_lock_for_restore()?;
        match self.restore_validated(archive, passphrase, "root", -1, &old_connection) {
            Ok(prepared) => self.install_prepared(prepared, old_connection).map(|_| ()),
            Err(error) => {
                self.resume_after_rollback(&old_connection);
                Err(error)
            }
        }
    }

    fn export_snapshot(&self, passphrase: &str) -> Result<AgeEncryptedArchive> {
        let config_bytes = read_limited(&self.paths.config, MAX_CONFIG_BYTES)?;
        let config_text =
            std::str::from_utf8(&config_bytes).map_err(|_| Error::BackupValidation)?;
        let current = ControlConfig::parse(config_text)?;
        if !bool::from(
            decode_identity(&current.server_identity_private_key)?
                .as_slice()
                .ct_eq(self.server_identity_private.as_slice()),
        ) {
            return Err(Error::BackupValidation);
        }

        if current.server_config_path != self.paths.server_config {
            return Err(Error::BackupValidation);
        }
        let server_config = self
            .paths
            .server_config
            .as_ref()
            .map(|path| read_limited(path, MAX_CONFIG_BYTES))
            .transpose()?;
        let snapshot_path = temporary_path(&self.paths.database, "export");
        create_empty_private(&snapshot_path)?;
        let cleanup = CleanupFiles(vec![snapshot_path.clone()]);
        let mut destination = Connection::open(&snapshot_path)?;
        {
            let source = self.db.lock_connection()?;
            let backup = Backup::new(&source, &mut destination)?;
            backup.run_to_completion(128, Duration::ZERO, None)?;
        }
        check_integrity(&destination)?;
        let server_config = server_config
            .map(|bytes| prepare_exported_server_config(bytes, &current, &destination))
            .transpose()?;
        drop(destination);
        let metadata = fs::metadata(&snapshot_path).map_err(Error::BackupIo)?;
        if metadata.len() > MAX_DATABASE_BYTES {
            return Err(Error::BackupTooLarge);
        }
        let database = read_limited(&snapshot_path, MAX_DATABASE_BYTES)?;
        drop(cleanup);
        let payload = encode_archive(
            &database,
            &config_bytes,
            &self.server_identity_private,
            server_config.as_ref().map(|bytes| bytes.as_slice()),
        )?;
        encrypt_payload(&payload, passphrase)
    }

    pub fn restore(
        &self,
        archive: AgeEncryptedArchive,
        admin_reauth: AdminReauth,
        passphrase: &str,
    ) -> Result<RestoreReport> {
        validate_passphrase(passphrase, &admin_reauth.password)?;
        let receipt = self.auth.reauthenticate(&admin_reauth)?;
        self.restart_required.store(true, Ordering::Release);
        let old_connection = match self.retire_and_lock_for_restore() {
            Ok(connection) => connection,
            Err(error) => return Err(error),
        };
        let result = match self.restore_validated(
            archive,
            passphrase,
            &receipt.username,
            receipt.totp_step,
            &old_connection,
        ) {
            Ok(prepared) => self.install_prepared(prepared, old_connection),
            Err(error) => {
                self.resume_after_rollback(&old_connection);
                drop(old_connection);
                Err(error)
            }
        };
        if result.is_err() && !self.restart_required() {
            let _ = self.audit_live(AuditAction::BackupRestoreFailed, &receipt.username);
        }
        result
    }

    fn restore_validated(
        &self,
        archive: AgeEncryptedArchive,
        passphrase: &str,
        actor: &str,
        totp_step: i64,
        old_connection: &Connection,
    ) -> Result<PreparedRestore> {
        let plaintext = decrypt_payload(&archive, passphrase)?;
        let parsed = parse_archive(&plaintext)?;
        if parsed.server_config.is_some() != self.paths.server_config.is_some() {
            return Err(Error::BackupValidation);
        }
        let config = self.validate_restored_config(&parsed.config, &parsed.identity)?;
        let current_step = Self::current_replay_boundary(old_connection, totp_step)?;
        self.stage_restore(&parsed, &config, current_step, actor)
    }

    fn validate_restored_config(
        &self,
        bytes: &[u8],
        separate_identity: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if separate_identity.len() != 32 {
            return Err(Error::BackupValidation);
        }
        let separate = IdentityKeyPair::from_private(separate_identity.to_vec())
            .map_err(|_| Error::BackupValidation)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::BackupValidation)?;
        let mut config = ControlConfig::parse(text).map_err(|_| Error::BackupValidation)?;
        let configured_private = decode_identity(&config.server_identity_private_key)?;
        let configured = IdentityKeyPair::from_private(configured_private.clone())
            .map_err(|_| Error::BackupValidation)?;
        if configured.public_key() != separate.public_key()
            || !bool::from(configured_private.as_slice().ct_eq(separate_identity))
        {
            return Err(Error::BackupValidation);
        }
        ValidatedSettings::validate(config.settings.clone(), None, &AvailablePorts)
            .map_err(|_| Error::BackupValidation)?;
        if config.server_config_path.is_some() != self.paths.server_config.is_some() {
            return Err(Error::BackupValidation);
        }
        config.database_path = self.paths.database.clone();
        config.runtime_path = self.paths.runtime.clone();
        config.maintenance_socket = self.paths.maintenance_socket.clone();
        config.server_config_path = self.paths.server_config.clone();
        let serialized = toml::to_string(&config).map_err(|_| Error::BackupValidation)?;
        if serialized.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Error::BackupTooLarge);
        }
        Ok(Zeroizing::new(serialized.into_bytes()))
    }

    fn current_replay_boundary(connection: &Connection, receipt_step: i64) -> Result<i64> {
        let stored: Option<i64> = connection
            .query_row(
                "SELECT last_totp_step FROM admins WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(stored.unwrap_or(receipt_step).max(receipt_step))
    }

    fn stage_restore(
        &self,
        parsed: &ParsedArchive,
        config: &[u8],
        current_step: i64,
        actor: &str,
    ) -> Result<PreparedRestore> {
        if parsed.database.len() < 100 || &parsed.database[..16] != b"SQLite format 3\0" {
            return Err(Error::BackupValidation);
        }
        let staged_database = temporary_path(&self.paths.database, "restore-new");
        let staged_config = temporary_path(&self.paths.config, "restore-new");
        let rollback_database = temporary_path(&self.paths.database, "restore-old");
        let rollback_config = temporary_path(&self.paths.config, "restore-old");
        let staged_server_config = self
            .paths
            .server_config
            .as_ref()
            .map(|path| temporary_path(path, "restore-new"));
        let rollback_server_config = self
            .paths
            .server_config
            .as_ref()
            .map(|path| temporary_path(path, "restore-old"));
        let mut cleanup_paths = vec![staged_database.clone(), staged_config.clone()];
        cleanup_paths.extend(staged_server_config.iter().cloned());
        let cleanup = CleanupFiles(cleanup_paths);
        write_new_private(&staged_database, &parsed.database)?;
        write_new_private(&staged_config, config)?;
        if let (Some(path), Some(bytes)) = (&staged_server_config, &parsed.server_config) {
            write_new_private(path, bytes)?;
        }
        let report = self
            .validate_staged_database(&staged_database, current_step, actor)
            .inspect_err(|_| {
                remove_sidecars(&staged_database);
            })?;
        if let Some(server_bytes) = &parsed.server_config {
            let restored_config = ControlConfig::parse(
                std::str::from_utf8(config).map_err(|_| Error::BackupValidation)?,
            )?;
            let staged_connection = Connection::open(&staged_database)?;
            validate_dependent_config(server_bytes, &restored_config, &staged_connection)?;
        }
        let journal = RecoveryJournal {
            version: 1,
            state: JournalState::Prepared,
            database: self.paths.database.clone(),
            config: self.paths.config.clone(),
            staged_database,
            staged_config,
            rollback_database,
            rollback_config,
            server_config: self.paths.server_config.clone(),
            staged_server_config,
            rollback_server_config,
        };
        cleanup.disarm();
        Ok(PreparedRestore { journal, report })
    }

    fn validate_staged_database(
        &self,
        path: &Path,
        current_step: i64,
        actor: &str,
    ) -> Result<RestoreReport> {
        let staged = ControlDb::open(path).map_err(|_| Error::BackupValidation)?;
        {
            let connection = staged
                .lock_connection()
                .map_err(|_| Error::BackupValidation)?;
            check_integrity(&connection).map_err(|_| Error::BackupValidation)?;
            check_foreign_keys(&connection).map_err(|_| Error::BackupValidation)?;
        }
        staged.migrate().map_err(|_| Error::BackupValidation)?;
        let mut connection = staged
            .lock_connection()
            .map_err(|_| Error::BackupValidation)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::BackupValidation)?;
        transaction.execute(
            "UPDATE admins SET last_totp_step = max(coalesce(last_totp_step, -1), ?1) WHERE id = 1",
            [current_step],
        )?;
        transaction.execute("DELETE FROM admin_sessions", [])?;
        let now = crate::db::format_timestamp(chrono::Utc::now());
        transaction.execute(
            "UPDATE control_sessions SET closed_at = ?1, close_request_id = 'restore-' || id, \
             termination = 'revoked' WHERE closed_at IS NULL",
            [&now],
        )?;
        insert_event(
            &transaction,
            actor,
            AuditAction::BackupRestore,
            None,
            AuditMetadata::None,
        )?;
        let users = nonnegative_count(&transaction, "users")?;
        let profiles = nonnegative_count(&transaction, "profiles")?;
        transaction.commit()?;
        check_integrity(&connection).map_err(|_| Error::BackupValidation)?;
        check_foreign_keys(&connection).map_err(|_| Error::BackupValidation)?;
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")?;
        drop(connection);
        drop(staged);
        remove_sidecars(path);
        Ok(RestoreReport {
            restart_required: true,
            users,
            profiles,
        })
    }

    fn install_prepared(
        &self,
        prepared: PreparedRestore,
        old_connection: std::sync::MutexGuard<'_, Connection>,
    ) -> Result<RestoreReport> {
        self.pause_at_install_if_requested();
        if let Err(error) = old_connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
        {
            self.db.resume();
            self.restart_required.store(false, Ordering::Release);
            return Err(error.into());
        }
        remove_sidecars(&self.paths.database);
        if let Err(error) = self
            .inject_fault(RestoreFault::JournalWrite)
            .and_then(|()| write_journal(&prepared.journal))
        {
            cleanup_prepared_files(&prepared.journal);
            let _ = remove_journal(&prepared.journal);
            self.resume_after_rollback(&old_connection);
            return Err(error);
        }

        let replacement = self.replace_files(&prepared.journal).and_then(|()| {
            self.inject_fault(RestoreFault::Commit)?;
            let mut committed = prepared.journal.clone();
            committed.state = JournalState::Committed;
            write_journal(&committed)
        });
        if let Err(error) = replacement {
            let rollback = self.rollback_files(&prepared.journal);
            if rollback.is_err() {
                return Err(Error::BackupRecoveryRequired);
            }
            remove_journal(&prepared.journal)?;
            self.resume_after_rollback(&old_connection);
            cleanup_prepared_files(&prepared.journal);
            return Err(error);
        }

        old_connection
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .ok();
        drop(old_connection);
        cleanup_committed_files(&prepared.journal);
        self.shutdown.cancel();
        Ok(prepared.report)
    }

    fn resume_after_rollback(&self, connection: &Connection) {
        let _ = connection.execute_batch("PRAGMA journal_mode = WAL;");
        self.db.resume();
        self.restart_required.store(false, Ordering::Release);
    }

    fn replace_files(&self, journal: &RecoveryJournal) -> Result<()> {
        self.inject_fault(RestoreFault::DatabaseBackup)?;
        rename_synced(&journal.database, &journal.rollback_database)?;
        self.inject_fault(RestoreFault::DatabaseInstall)?;
        rename_synced(&journal.staged_database, &journal.database)?;
        self.inject_fault(RestoreFault::ConfigBackup)?;
        rename_synced(&journal.config, &journal.rollback_config)?;
        self.inject_fault(RestoreFault::ConfigInstall)?;
        rename_synced(&journal.staged_config, &journal.config)?;
        if let (Some(destination), Some(staged), Some(rollback)) = (
            &journal.server_config,
            &journal.staged_server_config,
            &journal.rollback_server_config,
        ) {
            self.inject_fault(RestoreFault::ServerConfigBackup)?;
            rename_synced(destination, rollback)?;
            self.inject_fault(RestoreFault::ServerConfigInstall)?;
            rename_synced(staged, destination)?;
        }
        Ok(())
    }

    fn rollback_files(&self, journal: &RecoveryJournal) -> Result<()> {
        if let (Some(destination), Some(rollback)) =
            (&journal.server_config, &journal.rollback_server_config)
        {
            restore_old_file(destination, rollback)?;
        }
        restore_old_file(&journal.config, &journal.rollback_config)?;
        self.inject_fault(RestoreFault::DatabaseRollback)?;
        restore_old_file(&journal.database, &journal.rollback_database)?;
        Ok(())
    }

    fn audit_live(&self, action: AuditAction, actor: &str) -> Result<()> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_event(&transaction, actor, action, None, AuditMetadata::None)?;
        transaction.commit()?;
        Ok(())
    }

    fn inject_fault(&self, expected: RestoreFault) -> Result<()> {
        #[cfg(debug_assertions)]
        {
            let mut fault = self.fault.lock().unwrap();
            if *fault == Some(RestoreFault::DatabaseInstallAndRollback)
                && expected == RestoreFault::DatabaseInstall
            {
                *fault = Some(RestoreFault::DatabaseRollback);
                return Err(Error::BackupIo(std::io::Error::other(
                    "injected primary restore fault",
                )));
            }
            if *fault == Some(expected) {
                *fault = None;
                return Err(Error::BackupIo(std::io::Error::other(
                    "injected restore replacement fault",
                )));
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = expected;
        Ok(())
    }

    pub fn recovery_journal_path(config_path: impl AsRef<Path>) -> PathBuf {
        config_path
            .as_ref()
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".bearnet-control-restore-v1.json")
    }

    pub fn recover_interrupted(config_path: impl AsRef<Path>) -> Result<usize> {
        let path = Self::recovery_journal_path(config_path);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(Error::BackupIo(error)),
        };
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(Error::BackupRecoveryRequired);
        }
        let journal: RecoveryJournal =
            serde_json::from_slice(&bytes).map_err(|_| Error::BackupRecoveryRequired)?;
        if journal.version != 1
            || !matches!(
                (
                    &journal.server_config,
                    &journal.staged_server_config,
                    &journal.rollback_server_config,
                ),
                (Some(_), Some(_), Some(_)) | (None, None, None)
            )
        {
            return Err(Error::BackupRecoveryRequired);
        }
        if journal.state == JournalState::Prepared {
            if let (Some(destination), Some(rollback)) =
                (&journal.server_config, &journal.rollback_server_config)
            {
                restore_old_file(destination, rollback)?;
            }
            restore_old_file(&journal.config, &journal.rollback_config)?;
            restore_old_file(&journal.database, &journal.rollback_database)?;
            cleanup_prepared_files(&journal);
        } else {
            cleanup_committed_files(&journal);
        }
        let _ = fs::remove_file(&journal.staged_database);
        let _ = fs::remove_file(&journal.staged_config);
        if let Some(staged) = &journal.staged_server_config {
            let _ = fs::remove_file(staged);
        }
        fs::remove_file(&path).map_err(Error::BackupIo)?;
        sync_parent(&journal.database)?;
        sync_parent(&journal.config)?;
        if let Some(server_config) = &journal.server_config {
            sync_parent(server_config)?;
        }
        Ok(1)
    }
}

fn prepare_exported_server_config(
    mut bytes: Zeroizing<Vec<u8>>,
    control: &ControlConfig,
    database: &Connection,
) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::BackupValidation)?;
    let mut document: toml::Table = toml::from_str(text).map_err(|_| Error::BackupValidation)?;
    if let Some(runtime) = document.get("runtime_path") {
        if runtime.as_str().map(Path::new) != Some(control.runtime_path.as_path()) {
            return Err(Error::BackupValidation);
        }
        // Production changes the runtime profile snapshot without rewriting server.toml.
        // Archive the public profile set from the same SQLite snapshot as the backup.
        let snapshot = crate::profiles::runtime_snapshot(database, 0)?;
        snapshot.validate()?;
        let profiles = crate::settings_renderer::server_profiles(&snapshot);
        document.insert(
            "profiles".to_owned(),
            toml::Value::try_from(profiles).map_err(|_| Error::BackupValidation)?,
        );
        bytes = Zeroizing::new(
            toml::to_string(&document)
                .map_err(|_| Error::BackupValidation)?
                .into_bytes(),
        );
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Error::BackupTooLarge);
        }
    }
    validate_dependent_config(&bytes, control, database)?;
    Ok(bytes)
}

fn validate_dependent_config(
    bytes: &[u8],
    control: &ControlConfig,
    database: &Connection,
) -> Result<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::BackupValidation)?;
    let raw: DependentConfigFile = toml::from_str(text).map_err(|_| Error::BackupValidation)?;
    let parsed = bearnet_server::ServerConfig::parse(text).map_err(|_| Error::BackupValidation)?;
    parsed.validate().map_err(|_| Error::BackupValidation)?;
    let active = active_settings(database)
        .map_err(|_| Error::BackupValidation)?
        .ok_or(Error::BackupValidation)?
        .settings;
    let dependent_private = decode_identity(&raw.server.identity_private_key)?;
    let control_private = decode_identity(&control.server_identity_private_key)?;
    if !bool::from(
        dependent_private
            .as_slice()
            .ct_eq(control_private.as_slice()),
    ) || parsed.listen_addr != active.direct_udp_listen
    {
        return Err(Error::BackupValidation);
    }
    let dependent_control = raw.control.ok_or(Error::BackupValidation)?;
    let endpoint =
        url::Url::parse(&dependent_control.endpoint).map_err(|_| Error::BackupValidation)?;
    let expected_endpoint = url::Url::parse(&format!("http://127.0.0.1:{}", active.admin_port))
        .map_err(|_| Error::BackupValidation)?;
    if endpoint != expected_endpoint
        || !bool::from(
            dependent_control
                .service_token
                .as_bytes()
                .ct_eq(control.service_token.as_bytes()),
        )
    {
        return Err(Error::BackupValidation);
    }

    let mut statement = database.prepare(
        "SELECT p.id, p.public_key, p.tunnel_ipv4, p.tunnel_ipv6 \
         FROM profiles p JOIN users u ON u.id = p.user_id \
         WHERE p.revoked_at IS NULL AND u.enabled = 1 \
           AND p.public_key IS NOT NULL AND p.tunnel_ipv4 IS NOT NULL \
           AND p.tunnel_ipv6 IS NOT NULL",
    )?;
    let expected = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .map(|row| {
            let (id, public_key, ipv4, ipv6) = row?;
            let id = uuid::Uuid::parse_str(&id).map_err(|_| Error::BackupValidation)?;
            let ipv4 = ipv4.parse().map_err(|_| Error::BackupValidation)?;
            let ipv6 = ipv6.parse().map_err(|_| Error::BackupValidation)?;
            Ok((id, (public_key, vec![ipv4, ipv6])))
        })
        .collect::<Result<BTreeMap<_, (Vec<u8>, Vec<IpAddr>)>>>()?;
    let public = parsed.public_config();
    let actual = public
        .profiles()
        .map(|profile| {
            (
                profile.id.0,
                (profile.public_key, profile.tunnel_ips.clone()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    if actual.len() != expected.len() || raw.profiles.len() != expected.len() {
        return Err(Error::BackupValidation);
    }
    for (id, (public_key, tunnel_ips)) in expected {
        if !raw.profiles.iter().any(|profile| profile.id == id) {
            return Err(Error::BackupValidation);
        }
        let Some((actual_key, actual_ips)) = actual.get(&id) else {
            return Err(Error::BackupValidation);
        };
        if actual_key.as_bytes().as_slice() != public_key || *actual_ips != tunnel_ips {
            return Err(Error::BackupValidation);
        }
    }
    Ok(())
}

fn validate_passphrase(passphrase: &str, admin_password: &str) -> Result<()> {
    if passphrase.is_empty()
        || passphrase.len() > MAX_PASSPHRASE_BYTES
        || passphrase == admin_password
    {
        return Err(Error::BackupInvalidRequest);
    }
    Ok(())
}

fn decode_identity(value: &str) -> Result<Vec<u8>> {
    let private = hex::decode(value).map_err(|_| Error::BackupValidation)?;
    if private.len() != 32 {
        return Err(Error::BackupValidation);
    }
    Ok(private)
}

fn encrypt_payload(payload: &[u8], passphrase: &str) -> Result<AgeEncryptedArchive> {
    let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    recipient.set_work_factor(SCRYPT_WORK_FACTOR);
    let encryptor = age::Encryptor::with_recipients(iter::once(&recipient as _))
        .map_err(|_| Error::BackupEncryption)?;
    let mut encrypted = Vec::with_capacity(payload.len().saturating_add(1024));
    {
        let mut writer = encryptor
            .wrap_output(&mut encrypted)
            .map_err(|_| Error::BackupEncryption)?;
        writer
            .write_all(payload)
            .map_err(|_| Error::BackupEncryption)?;
        writer.finish().map_err(|_| Error::BackupEncryption)?;
    }
    AgeEncryptedArchive::new(encrypted)
}

fn decrypt_payload(archive: &AgeEncryptedArchive, passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(SCRYPT_WORK_FACTOR);
    let decryptor = age::Decryptor::new_buffered(archive.as_bytes())
        .map_err(|_| Error::BackupAuthentication)?;
    let reader = decryptor
        .decrypt(iter::once(&identity as &dyn age::Identity))
        .map_err(|_| Error::BackupAuthentication)?;
    let mut plaintext = Vec::new();
    let read = reader
        .take(MAX_PLAINTEXT_BYTES + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| Error::BackupAuthentication)?;
    if read as u64 > MAX_PLAINTEXT_BYTES {
        plaintext.zeroize();
        return Err(Error::BackupTooLarge);
    }
    Ok(Zeroizing::new(plaintext))
}

fn encode_archive(
    database: &[u8],
    config: &[u8],
    identity: &[u8],
    server_config: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    if database.len() as u64 > MAX_DATABASE_BYTES
        || config.len() as u64 > MAX_CONFIG_BYTES
        || server_config.is_some_and(|bytes| bytes.len() as u64 > MAX_CONFIG_BYTES)
        || identity.len() != 32
    {
        return Err(Error::BackupTooLarge);
    }
    let entries = [
        (DATABASE_ENTRY, database),
        (CONFIG_ENTRY, config),
        (IDENTITY_ENTRY, identity),
    ];
    let count = if server_config.is_some() {
        FULL_NODE_ARCHIVE_ENTRIES
    } else {
        CONTROL_ARCHIVE_ENTRIES
    };
    let size = entries
        .iter()
        .map(|(name, bytes)| 10_usize + name.len() + bytes.len())
        .chain(server_config.map(|bytes| 10_usize + SERVER_CONFIG_ENTRY.len() + bytes.len()))
        .try_fold(16_usize, |size, entry| size.checked_add(entry))
        .ok_or(Error::BackupTooLarge)?;
    if size as u64 > MAX_PLAINTEXT_BYTES {
        return Err(Error::BackupTooLarge);
    }
    let mut payload = Vec::with_capacity(size);
    payload.extend_from_slice(ARCHIVE_MAGIC);
    payload.extend_from_slice(&ARCHIVE_VERSION.to_le_bytes());
    payload.extend_from_slice(&count.to_le_bytes());
    for (name, bytes) in entries
        .into_iter()
        .chain(server_config.map(|bytes| (SERVER_CONFIG_ENTRY, bytes)))
    {
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        payload.extend_from_slice(bytes);
    }
    Ok(Zeroizing::new(payload))
}

struct PayloadCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PayloadCursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(Error::BackupValidation)?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(Error::BackupValidation)?;
        self.offset = end;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

fn parse_archive(payload: &[u8]) -> Result<ParsedArchive> {
    let mut cursor = PayloadCursor {
        bytes: payload,
        offset: 0,
    };
    if cursor.take(8)? != ARCHIVE_MAGIC || cursor.u32()? != ARCHIVE_VERSION {
        return Err(Error::BackupValidation);
    }
    let entry_count = cursor.u32()?;
    if !matches!(
        entry_count,
        CONTROL_ARCHIVE_ENTRIES | FULL_NODE_ARCHIVE_ENTRIES
    ) {
        return Err(Error::BackupValidation);
    }
    let mut database = None;
    let mut config = None;
    let mut identity = None;
    let mut server_config = None;
    for _ in 0..entry_count {
        let name_length = usize::from(cursor.u16()?);
        if name_length == 0 || name_length > 64 {
            return Err(Error::BackupValidation);
        }
        let name =
            std::str::from_utf8(cursor.take(name_length)?).map_err(|_| Error::BackupValidation)?;
        let length = cursor.u64()?;
        let maximum = match name {
            DATABASE_ENTRY => MAX_DATABASE_BYTES,
            CONFIG_ENTRY | SERVER_CONFIG_ENTRY => MAX_CONFIG_BYTES,
            IDENTITY_ENTRY => 32,
            _ => return Err(Error::BackupValidation),
        };
        if length > maximum || length > usize::MAX as u64 {
            return Err(Error::BackupTooLarge);
        }
        let contents = Zeroizing::new(cursor.take(length as usize)?.to_vec());
        let target = match name {
            DATABASE_ENTRY => &mut database,
            CONFIG_ENTRY => &mut config,
            IDENTITY_ENTRY => &mut identity,
            SERVER_CONFIG_ENTRY => &mut server_config,
            _ => unreachable!(),
        };
        if target.replace(contents).is_some() {
            return Err(Error::BackupValidation);
        }
    }
    if cursor.offset != payload.len()
        || (entry_count == CONTROL_ARCHIVE_ENTRIES) != server_config.is_none()
    {
        return Err(Error::BackupValidation);
    }
    Ok(ParsedArchive {
        database: database.ok_or(Error::BackupValidation)?,
        config: config.ok_or(Error::BackupValidation)?,
        identity: identity.ok_or(Error::BackupValidation)?,
        server_config,
    })
}

fn read_limited(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>> {
    let file = File::open(path).map_err(Error::BackupIo)?;
    let mut bytes = Vec::new();
    let read = file
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::BackupIo)?;
    if read as u64 > maximum {
        bytes.zeroize();
        return Err(Error::BackupTooLarge);
    }
    Ok(Zeroizing::new(bytes))
}

fn create_empty_private(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(Error::BackupIo)?;
    Ok(())
}

fn write_new_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(path).map_err(Error::BackupIo)?;
        file.write_all(bytes).map_err(Error::BackupIo)?;
        file.sync_all().map_err(Error::BackupIo)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn temporary_path(destination: &Path, purpose: &str) -> PathBuf {
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let name = destination
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("bearnet"))
        .to_string_lossy();
    parent.join(format!(".{name}.{purpose}-{}.tmp", Uuid::new_v4()))
}

fn rename_synced(source: &Path, destination: &Path) -> Result<()> {
    fs::rename(source, destination).map_err(Error::BackupIo)?;
    sync_parent(destination)
}

fn sync_parent(path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(Error::BackupIo)
}

fn write_journal(journal: &RecoveryJournal) -> Result<()> {
    let path = BackupService::recovery_journal_path(&journal.config);
    let bytes = serde_json::to_vec(journal).map_err(|_| Error::BackupRecoveryRequired)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(Error::BackupRecoveryRequired);
    }
    let temporary = temporary_path(&path, "journal");
    write_new_private(&temporary, &bytes)?;
    if let Err(error) = fs::rename(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(Error::BackupIo(error));
    }
    sync_parent(&path)
}

fn remove_journal(journal: &RecoveryJournal) -> Result<()> {
    let path = BackupService::recovery_journal_path(&journal.config);
    match fs::remove_file(path) {
        Ok(()) => sync_parent(&journal.config),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::BackupIo(error)),
    }
}

fn restore_old_file(destination: &Path, rollback: &Path) -> Result<()> {
    if !rollback.exists() {
        return Ok(());
    }
    if destination.exists() {
        fs::remove_file(destination).map_err(Error::BackupIo)?;
        remove_sidecars(destination);
    }
    rename_synced(rollback, destination)
}

fn cleanup_prepared_files(journal: &RecoveryJournal) {
    let _ = fs::remove_file(&journal.staged_database);
    let _ = fs::remove_file(&journal.staged_config);
    let _ = fs::remove_file(&journal.rollback_database);
    let _ = fs::remove_file(&journal.rollback_config);
    for path in [
        &journal.staged_server_config,
        &journal.rollback_server_config,
    ]
    .into_iter()
    .flatten()
    {
        let _ = fs::remove_file(path);
    }
    remove_sidecars(&journal.staged_database);
}

fn cleanup_committed_files(journal: &RecoveryJournal) {
    let _ = fs::remove_file(&journal.rollback_database);
    let _ = fs::remove_file(&journal.rollback_config);
    let _ = fs::remove_file(&journal.staged_database);
    let _ = fs::remove_file(&journal.staged_config);
    for path in [
        &journal.staged_server_config,
        &journal.rollback_server_config,
    ]
    .into_iter()
    .flatten()
    {
        let _ = fs::remove_file(path);
    }
    let path = BackupService::recovery_journal_path(&journal.config);
    let _ = fs::remove_file(path);
}

fn remove_sidecars(path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut value = path.as_os_str().to_os_string();
        value.push(suffix);
        let _ = fs::remove_file(PathBuf::from(value));
    }
}

fn check_integrity(connection: &Connection) -> Result<()> {
    let rows = connection
        .prepare("PRAGMA integrity_check")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if rows.len() == 1 && rows[0] == "ok" {
        Ok(())
    } else {
        Err(Error::BackupValidation)
    }
}

fn check_foreign_keys(connection: &Connection) -> Result<()> {
    let violations = connection
        .prepare("PRAGMA foreign_key_check")?
        .query_map([], |_row| Ok(()))?
        .count();
    if violations == 0 {
        Ok(())
    } else {
        Err(Error::BackupValidation)
    }
}

fn nonnegative_count(connection: &Connection, table: &str) -> Result<u64> {
    let sql = match table {
        "users" => "SELECT count(*) FROM users",
        "profiles" => "SELECT count(*) FROM profiles",
        _ => return Err(Error::BackupValidation),
    };
    let count = connection.query_row(sql, [], |row| row.get::<_, i64>(0))?;
    u64::try_from(count).map_err(|_| Error::BackupValidation)
}

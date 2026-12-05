use crate::audit::{insert_event, AuditAction, AuditMetadata};
use crate::maintenance::{
    MaintenanceOperationKind, MaintenanceReceiptOutcome, MaintenanceService, MaintenanceStatus,
};
use crate::{ControlDb, Error, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};
use uuid::Uuid;

const MIN_MTU: u32 = 1280;
const MAX_MTU: u32 = 65517;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PortProtocol {
    Tcp,
    Udp,
}

pub trait PortChecker: Send + Sync + 'static {
    fn is_occupied(&self, address: SocketAddr, protocol: PortProtocol) -> bool;
}

#[derive(Clone, Copy, Debug)]
pub struct AvailablePorts;

impl PortChecker for AvailablePorts {
    fn is_occupied(&self, _address: SocketAddr, _protocol: PortProtocol) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPortChecker;

impl PortChecker for SystemPortChecker {
    fn is_occupied(&self, address: SocketAddr, protocol: PortProtocol) -> bool {
        match protocol {
            PortProtocol::Tcp => TcpListener::bind(address).is_err(),
            PortProtocol::Udp => UdpSocket::bind(address).is_err(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsInput {
    pub admin_port: u32,
    pub domain: String,
    pub panel_url: String,
    pub vpn_url: String,
    pub decoy_url: String,
    pub public_udp_endpoint: SocketAddr,
    pub direct_udp_listen: SocketAddr,
    pub relay_listen: SocketAddr,
    pub gateway_listen: SocketAddr,
    pub gateway_upstream: SocketAddr,
    pub dns_servers: Vec<IpAddr>,
    pub mtu: u32,
    pub retention_days: u64,
    pub websocket_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedSettings {
    pub admin_port: u16,
    pub domain: String,
    pub panel_url: String,
    pub vpn_url: String,
    pub decoy_url: String,
    pub public_udp_endpoint: SocketAddr,
    pub direct_udp_listen: SocketAddr,
    pub relay_listen: SocketAddr,
    pub gateway_listen: SocketAddr,
    pub gateway_upstream: SocketAddr,
    pub dns_servers: Vec<IpAddr>,
    pub mtu: u32,
    pub retention_days: u64,
    pub websocket_path: String,
}

impl ValidatedSettings {
    pub fn validate(
        input: SettingsInput,
        current: Option<&ValidatedSettings>,
        checker: &dyn PortChecker,
    ) -> Result<Self> {
        if !(1024..=65535).contains(&input.admin_port) {
            return Err(Error::InvalidSettingsField("admin_port"));
        }
        let admin_port = input.admin_port as u16;
        validate_domain(&input.domain)?;
        validate_url(
            &input.panel_url,
            "panel_url",
            Some(&input.domain),
            Some(admin_port),
        )?;
        validate_url(&input.vpn_url, "vpn_url", Some(&input.domain), None)?;
        validate_url(&input.decoy_url, "decoy_url", None, None)?;
        if !(MIN_MTU..=MAX_MTU).contains(&input.mtu) {
            return Err(Error::InvalidSettingsField("mtu"));
        }
        if input.retention_days == 0 || input.retention_days > 3650 {
            return Err(Error::InvalidSettingsField("retention_days"));
        }
        if input.dns_servers.is_empty()
            || input.dns_servers.len() > 4
            || input
                .dns_servers
                .iter()
                .any(|address| address.is_unspecified() || address.is_multicast())
            || input.dns_servers.iter().collect::<HashSet<_>>().len() != input.dns_servers.len()
        {
            return Err(Error::InvalidSettingsField("dns_servers"));
        }
        if input.websocket_path.is_empty()
            || input.websocket_path.len() > 256
            || !input.websocket_path.starts_with('/')
            || input.websocket_path.contains(['?', '#'])
        {
            return Err(Error::InvalidSettingsField("websocket_path"));
        }
        if input.public_udp_endpoint.ip().is_unspecified()
            || input.public_udp_endpoint.ip().is_multicast()
            || input.public_udp_endpoint.port() == 0
            || input.public_udp_endpoint.port() != input.direct_udp_listen.port()
        {
            return Err(Error::InvalidSettingsField("public_udp_endpoint"));
        }
        if input.direct_udp_listen.port() == 0 {
            return Err(Error::InvalidSettingsField("direct_udp_listen"));
        }
        if input.relay_listen.port() == 0 || !input.relay_listen.ip().is_loopback() {
            return Err(Error::InvalidSettingsField("relay_listen"));
        }
        if input.gateway_listen.port() == 0 || !input.gateway_listen.ip().is_loopback() {
            return Err(Error::InvalidSettingsField("gateway_listen"));
        }
        if input.gateway_upstream != input.relay_listen {
            return Err(Error::InvalidSettingsField("gateway_upstream"));
        }
        let listeners = [
            (admin_port, "admin_port"),
            (input.direct_udp_listen.port(), "direct_udp_listen"),
            (input.relay_listen.port(), "relay_listen"),
            (input.gateway_listen.port(), "gateway_listen"),
        ];
        let mut ports = HashSet::new();
        if listeners.iter().any(|(port, _)| !ports.insert(*port)) {
            return Err(Error::InvalidSettingsField("ports"));
        }
        let admin_address = SocketAddr::from(([127, 0, 0, 1], admin_port));
        if current.map(|current| current.admin_port) != Some(admin_port)
            && checker.is_occupied(admin_address, PortProtocol::Tcp)
        {
            return Err(Error::PortOccupied("admin_port"));
        }
        for (field, address, protocol, unchanged) in [
            (
                "direct_udp_listen",
                input.direct_udp_listen,
                PortProtocol::Udp,
                current.is_some_and(|current| current.direct_udp_listen == input.direct_udp_listen),
            ),
            (
                "relay_listen",
                input.relay_listen,
                PortProtocol::Udp,
                current.is_some_and(|current| current.relay_listen == input.relay_listen),
            ),
            (
                "gateway_listen",
                input.gateway_listen,
                PortProtocol::Tcp,
                current.is_some_and(|current| current.gateway_listen == input.gateway_listen),
            ),
        ] {
            if !unchanged && checker.is_occupied(address, protocol) {
                return Err(Error::PortOccupied(field));
            }
        }
        Ok(Self {
            admin_port,
            domain: input.domain,
            panel_url: input.panel_url,
            vpn_url: input.vpn_url,
            decoy_url: input.decoy_url,
            public_udp_endpoint: input.public_udp_endpoint,
            direct_udp_listen: input.direct_udp_listen,
            relay_listen: input.relay_listen,
            gateway_listen: input.gateway_listen,
            gateway_upstream: input.gateway_upstream,
            dns_servers: input.dns_servers,
            mtu: input.mtu,
            retention_days: input.retention_days,
            websocket_path: input.websocket_path,
        })
    }
}

fn validate_domain(domain: &str) -> Result<()> {
    if domain.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if domain
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || domain.len() > 253
        || !domain.is_ascii()
        || domain != domain.to_ascii_lowercase()
        || domain.split('.').count() < 2
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(Error::InvalidSettingsField("domain"));
    }
    Ok(())
}

fn validate_url(
    value: &str,
    field: &'static str,
    expected_domain: Option<&str>,
    expected_port: Option<u16>,
) -> Result<()> {
    let url = Url::parse(value).map_err(|_| Error::InvalidSettingsField(field))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.cannot_be_a_base()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (field != "decoy_url" && (url.query().is_some() || !matches!(url.path(), "" | "/")))
        || expected_domain.is_some_and(|domain| !url_host_matches(&url, domain))
        || expected_port.is_some_and(|port| url.port_or_known_default() != Some(port))
    {
        return Err(Error::InvalidSettingsField(field));
    }
    Ok(())
}

fn url_host_matches(url: &Url, expected: &str) -> bool {
    match (url.host(), expected.parse::<IpAddr>()) {
        (Some(Host::Ipv4(actual)), Ok(IpAddr::V4(expected))) => actual == expected,
        (Some(Host::Ipv6(actual)), Ok(IpAddr::V6(expected))) => actual == expected,
        (Some(Host::Domain(actual)), Err(_)) => actual == expected,
        _ => false,
    }
}

pub trait SettingsHelper: Send + Sync + 'static {
    fn render_config(&self, revision: u64, settings: &ValidatedSettings) -> Result<()>;
    fn reload(&self, revision: u64) -> Result<()>;
    fn rollback(&self, revision: u64) -> Result<()>;
}

#[derive(Clone, Copy, Debug)]
pub struct UnavailableSettingsHelper;

impl SettingsHelper for UnavailableSettingsHelper {
    fn render_config(&self, _revision: u64, _settings: &ValidatedSettings) -> Result<()> {
        Err(Error::MaintenanceUnavailable)
    }

    fn reload(&self, _revision: u64) -> Result<()> {
        Err(Error::MaintenanceUnavailable)
    }

    fn rollback(&self, _revision: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct MaintenanceSettingsHelper {
    db: Arc<ControlDb>,
    maintenance: MaintenanceService,
}

impl MaintenanceSettingsHelper {
    pub fn new(db: Arc<ControlDb>, maintenance: MaintenanceService) -> Self {
        Self { db, maintenance }
    }

    pub fn operation_id(revision: u64, operation: MaintenanceOperationKind) -> Uuid {
        const NAMESPACE: Uuid = Uuid::from_u128(0x6f9619ff_8b86_4d01_b42d_5b5b7a6f54e1);
        use sha1::{Digest, Sha1};
        let operation = match operation {
            MaintenanceOperationKind::ApplyUpdate => "apply",
            MaintenanceOperationKind::Rollback => "rollback",
        };
        let mut hash = Sha1::new();
        hash.update(NAMESPACE.as_bytes());
        hash.update(format!("{operation}:{revision}").as_bytes());
        let digest = hash.finalize();
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid::from_bytes(bytes)
    }

    fn validate_pending(&self, revision: u64, expected: Option<&ValidatedSettings>) -> Result<()> {
        let connection = self.db.lock_connection()?;
        let Some((pending_revision, pending)) = pending_settings(&connection)? else {
            return Err(Error::MaintenanceUnavailable);
        };
        if pending_revision != revision || expected.is_some_and(|expected| pending != *expected) {
            return Err(Error::SettingsConflict);
        }
        Ok(())
    }

    fn call(
        maintenance: MaintenanceService,
        operation: MaintenanceOperationKind,
        operation_id: Uuid,
    ) -> Result<MaintenanceStatus> {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| Error::MaintenanceUnavailable)?;
                runtime.block_on(async move {
                    match operation {
                        MaintenanceOperationKind::ApplyUpdate => {
                            maintenance.apply_update(operation_id).await
                        }
                        MaintenanceOperationKind::Rollback => {
                            maintenance.rollback(operation_id).await
                        }
                    }
                })
            })
            .map_err(|_| Error::MaintenanceUnavailable)?
            .join()
            .map_err(|_| Error::MaintenanceUnavailable)?
    }

    fn status_for(
        maintenance: MaintenanceService,
        operation: MaintenanceOperationKind,
        operation_id: Uuid,
    ) -> Result<MaintenanceStatus> {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| Error::MaintenanceUnavailable)?;
                runtime.block_on(maintenance.status_for(operation_id, operation))
            })
            .map_err(|_| Error::MaintenanceUnavailable)?
            .join()
            .map_err(|_| Error::MaintenanceUnavailable)?
    }

    fn wait_terminal(&self, operation: MaintenanceOperationKind, operation_id: Uuid) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut status = Self::call(self.maintenance.clone(), operation, operation_id)?;
        loop {
            let Some(receipt) = status.receipt.as_ref().filter(|receipt| {
                receipt.operation_id == operation_id && receipt.operation == operation
            }) else {
                return Err(Error::MaintenanceProtocol);
            };
            match receipt.outcome {
                MaintenanceReceiptOutcome::Completed => return Ok(()),
                MaintenanceReceiptOutcome::Failed | MaintenanceReceiptOutcome::NotReceived => {
                    return Err(Error::MaintenanceUnavailable);
                }
                MaintenanceReceiptOutcome::Accepted => {}
            }
            if std::time::Instant::now() >= deadline {
                return Err(Error::MaintenanceTimeout);
            }
            std::thread::sleep(Duration::from_millis(25));
            status = Self::status_for(self.maintenance.clone(), operation, operation_id)?;
        }
    }
}

impl SettingsHelper for MaintenanceSettingsHelper {
    fn render_config(&self, revision: u64, settings: &ValidatedSettings) -> Result<()> {
        self.validate_pending(revision, Some(settings))
    }

    fn reload(&self, revision: u64) -> Result<()> {
        self.validate_pending(revision, None)?;
        self.wait_terminal(
            MaintenanceOperationKind::ApplyUpdate,
            Self::operation_id(revision, MaintenanceOperationKind::ApplyUpdate),
        )
    }

    fn rollback(&self, revision: u64) -> Result<()> {
        self.validate_pending(revision, None)?;
        self.wait_terminal(
            MaintenanceOperationKind::Rollback,
            Self::operation_id(revision, MaintenanceOperationKind::Rollback),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SettingsView {
    pub revision: u64,
    pub restart_required: bool,
    pub settings: ValidatedSettings,
}

pub struct SettingsService {
    db: Arc<ControlDb>,
    checker: Arc<dyn PortChecker>,
    helper: Arc<dyn SettingsHelper>,
    restart_required: AtomicBool,
    shutdown: CancellationToken,
}

impl SettingsService {
    pub fn new(
        db: Arc<ControlDb>,
        initial: SettingsInput,
        checker: Arc<dyn PortChecker>,
        helper: Arc<dyn SettingsHelper>,
    ) -> Result<Self> {
        Self::new_with_shutdown(db, initial, checker, helper, CancellationToken::new())
    }

    pub fn new_with_shutdown(
        db: Arc<ControlDb>,
        initial: SettingsInput,
        checker: Arc<dyn PortChecker>,
        helper: Arc<dyn SettingsHelper>,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        let service = Self {
            db,
            checker,
            helper,
            restart_required: AtomicBool::new(false),
            shutdown,
        };
        if let Some((revision, _)) = service.pending()? {
            service.recover_pending(revision, "system")?;
        }
        if service.current_optional()?.is_some() {
            return Ok(service);
        }
        let validated = ValidatedSettings::validate(initial, None, service.checker.as_ref())?;
        let serialized = serialize_settings(&validated)?;
        let mut connection = service.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if active_settings(&transaction)?.is_some() || pending_revision(&transaction)?.is_some() {
            return Err(Error::SettingsConflict);
        }
        transaction.execute(
            "INSERT INTO settings_revisions (revision, state, settings_json, created_at) \
             VALUES (1, 'active', ?1, ?2)",
            params![serialized, crate::db::format_timestamp(chrono::Utc::now())],
        )?;
        transaction.commit()?;
        drop(connection);
        Ok(service)
    }

    pub fn db(&self) -> Arc<ControlDb> {
        Arc::clone(&self.db)
    }

    pub fn restart_required(&self) -> bool {
        self.restart_required.load(Ordering::Acquire)
    }

    pub fn current(&self) -> Result<SettingsView> {
        self.current_optional()?
            .ok_or(Error::SettingsNotInitialized)
    }

    fn current_optional(&self) -> Result<Option<SettingsView>> {
        let connection = self.db.lock_connection()?;
        active_settings(&connection)
    }

    fn pending(&self) -> Result<Option<(u64, ValidatedSettings)>> {
        let connection = self.db.lock_connection()?;
        pending_settings(&connection)
    }

    pub fn apply(&self, input: SettingsInput) -> Result<SettingsView> {
        let current = self.current()?;
        self.apply_at("admin", current.revision, input)
    }

    pub fn apply_at(
        &self,
        actor: &str,
        expected_revision: u64,
        input: SettingsInput,
    ) -> Result<SettingsView> {
        let current = self.current()?;
        if current.revision != expected_revision {
            return Err(Error::SettingsConflict);
        }
        let validated =
            ValidatedSettings::validate(input, Some(&current.settings), self.checker.as_ref())?;
        let revision = self.begin_pending(current.revision, &validated)?;
        let applied = self
            .helper
            .render_config(revision, &validated)
            .and_then(|()| self.helper.reload(revision));
        if let Err(error) = applied {
            let recovery = self.recover_pending(revision, actor);
            return Err(match recovery {
                Ok(()) => error,
                Err(_) => Error::SettingsRecoveryRequired,
            });
        }
        match self.commit_active(current.revision, revision, validated, actor) {
            Ok(view) => Ok(view),
            Err(error) => match self.recover_pending(revision, actor) {
                Ok(()) => Err(error),
                Err(_) => Err(Error::SettingsRecoveryRequired),
            },
        }
    }

    fn recover_pending(&self, revision: u64, actor: &str) -> Result<()> {
        self.helper
            .rollback(revision)
            .map_err(|_| Error::SettingsRecoveryRequired)?;
        self.mark_failed(revision, actor)
            .map_err(|_| Error::SettingsRecoveryRequired)
    }

    fn begin_pending(&self, active_revision: u64, settings: &ValidatedSettings) -> Result<u64> {
        let serialized = serialize_settings(settings)?;
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if pending_revision(&transaction)?.is_some()
            || active_settings(&transaction)?.map(|view| view.revision) != Some(active_revision)
        {
            return Err(Error::SettingsConflict);
        }
        let maximum: Option<i64> =
            transaction.query_row("SELECT max(revision) FROM settings_revisions", [], |row| {
                row.get(0)
            })?;
        let maximum = maximum
            .map_or(Ok(0), u64::try_from)
            .map_err(|_| Error::IntegerOverflow {
                field: "settings_revision",
            })?;
        let revision = maximum.checked_add(1).ok_or(Error::IntegerOverflow {
            field: "settings_revision",
        })?;
        let stored_revision = i64::try_from(revision).map_err(|_| Error::IntegerOverflow {
            field: "settings_revision",
        })?;
        transaction.execute(
            "INSERT INTO settings_revisions (revision, state, settings_json, created_at) \
             VALUES (?1, 'pending', ?2, ?3)",
            params![
                stored_revision,
                serialized,
                crate::db::format_timestamp(chrono::Utc::now())
            ],
        )?;
        transaction.commit()?;
        Ok(revision)
    }

    fn commit_active(
        &self,
        previous_revision: u64,
        revision: u64,
        settings: ValidatedSettings,
        actor: &str,
    ) -> Result<SettingsView> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if pending_revision(&transaction)? != Some(revision)
            || active_settings(&transaction)?.map(|view| view.revision) != Some(previous_revision)
        {
            return Err(Error::SettingsConflict);
        }
        let previous = i64::try_from(previous_revision).map_err(|_| Error::IntegerOverflow {
            field: "settings_revision",
        })?;
        let current = i64::try_from(revision).map_err(|_| Error::IntegerOverflow {
            field: "settings_revision",
        })?;
        transaction.execute(
            "UPDATE settings_revisions SET state = 'superseded' WHERE revision = ?1 AND state = 'active'",
            [previous],
        )?;
        transaction.execute(
            "UPDATE settings_revisions SET state = 'active' WHERE revision = ?1 AND state = 'pending'",
            [current],
        )?;
        insert_event(
            &transaction,
            actor,
            AuditAction::SettingsApply,
            None,
            AuditMetadata::Revision(revision),
        )?;
        transaction.commit()?;
        self.db.retire();
        self.restart_required.store(true, Ordering::Release);
        self.shutdown.cancel();
        drop(connection);
        Ok(SettingsView {
            revision,
            restart_required: true,
            settings,
        })
    }

    fn mark_failed(&self, revision: u64, actor: &str) -> Result<()> {
        let revision_i64 = i64::try_from(revision).map_err(|_| Error::IntegerOverflow {
            field: "settings_revision",
        })?;
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "UPDATE settings_revisions SET state = 'failed' WHERE revision = ?1 AND state = 'pending'",
            [revision_i64],
        )?;
        insert_event(
            &transaction,
            actor,
            AuditAction::SettingsApplyFailed,
            None,
            AuditMetadata::Revision(revision),
        )?;
        transaction.commit()?;
        Ok(())
    }
}

fn serialize_settings(settings: &ValidatedSettings) -> Result<String> {
    serde_json::to_string(settings).map_err(|_| Error::SettingsSerialization)
}

pub(crate) fn active_settings(connection: &Connection) -> Result<Option<SettingsView>> {
    connection
        .query_row(
            "SELECT revision, settings_json FROM settings_revisions WHERE state = 'active'",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .map(|(revision, settings)| {
            decode_settings(revision, &settings).map(|settings| SettingsView {
                revision: settings.0,
                restart_required: false,
                settings: settings.1,
            })
        })
        .transpose()
}

pub(crate) fn pending_settings(
    connection: &Connection,
) -> Result<Option<(u64, ValidatedSettings)>> {
    connection
        .query_row(
            "SELECT revision, settings_json FROM settings_revisions WHERE state = 'pending'",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
        .map(|(revision, settings)| decode_settings(revision, &settings))
        .transpose()
}

fn pending_revision(connection: &Connection) -> Result<Option<u64>> {
    connection
        .query_row(
            "SELECT revision FROM settings_revisions WHERE state = 'pending'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(|revision| {
            u64::try_from(revision).map_err(|_| Error::IntegerOverflow {
                field: "settings_revision",
            })
        })
        .transpose()
}

fn decode_settings(revision: i64, serialized: &str) -> Result<(u64, ValidatedSettings)> {
    let revision = u64::try_from(revision).map_err(|_| Error::IntegerOverflow {
        field: "settings_revision",
    })?;
    let settings = serde_json::from_str(serialized).map_err(|_| Error::InvalidSettingsStorage)?;
    Ok((revision, settings))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub version: u32,
    pub database_path: PathBuf,
    pub runtime_path: PathBuf,
    pub service_token: String,
    pub server_identity_private_key: String,
    pub maintenance_socket: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(default)]
    pub server_config_path: Option<PathBuf>,
    #[serde(default)]
    pub gateway_config_path: Option<PathBuf>,
    #[serde(default)]
    pub caddy_config_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_addresses: Vec<IpAddr>,
    pub settings: SettingsInput,
}

impl ControlConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).map_err(|_| Error::InvalidControlConfig)?;
        if config.version != 1 || config.service_token.len() < 16 || config.service_token.is_empty()
        {
            return Err(Error::InvalidControlConfig);
        }
        config.certificate_sha256()?;
        Ok(config)
    }

    pub fn certificate_sha256(&self) -> Result<Option<[u8; 32]>> {
        self.certificate_sha256
            .as_deref()
            .map(|value| {
                if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(Error::InvalidControlConfig);
                }
                let decoded = hex::decode(value).map_err(|_| Error::InvalidControlConfig)?;
                <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| Error::InvalidControlConfig)
            })
            .transpose()
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let file = std::fs::File::open(path).map_err(|_| Error::InvalidControlConfig)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::InvalidControlConfig)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(Error::InvalidControlConfig);
        }
        let text = String::from_utf8(bytes).map_err(|_| Error::InvalidControlConfig)?;
        Self::parse(&text)
    }
}

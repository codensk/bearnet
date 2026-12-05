use thiserror::Error as ThisError;

#[derive(Debug, ThisError)]
pub enum Error {
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error("user name must contain 1 to 200 Unicode scalar characters after trimming")]
    InvalidName,
    #[error("user name already exists")]
    DuplicateName,
    #[error("max_sessions must be at least 1")]
    InvalidMaxSessions,
    #[error("user not found")]
    UserNotFound,
    #[error("{field} exceeds the SQLite integer range")]
    IntegerOverflow { field: &'static str },
    #[error("schema version {0} is not supported")]
    UnsupportedSchemaVersion(i64),
    #[error("database connection lock is poisoned")]
    ConnectionPoisoned,
    #[error("control request is invalid")]
    InvalidControlRequest,
    #[error("control request conflicts with its idempotency key")]
    ControlRequestConflict,
    #[error("control session not found")]
    ControlSessionNotFound,
    #[error("control session is already closed")]
    ControlSessionClosed,
    #[error("metric range is invalid")]
    InvalidMetricRange,
    #[error("pagination must use page >= 1 and page_size from 1 to 100")]
    InvalidPagination,
    #[error("retention days must be nonzero and representable")]
    InvalidRetention,
    #[error("administrator username must use 1 to 64 ASCII letters, digits, '.', '_' or '-'")]
    InvalidUsername,
    #[error("admin bootstrap is not available")]
    BootstrapUnavailable,
    #[error("bootstrap confirmation failed")]
    BootstrapConfirmationFailed,
    #[error("new password must be 12 to 128 bytes and differ from the current password")]
    InvalidPassword,
    #[error("authentication failed")]
    InvalidCredentials,
    #[error("too many authentication attempts")]
    RateLimited,
    #[error("authentication required")]
    Unauthorized,
    #[error("CSRF validation failed")]
    InvalidCsrf,
    #[error("authentication cryptography failed")]
    AuthenticationCryptography,
    #[error("authentication state lock is poisoned")]
    AuthenticationStatePoisoned,
    #[error("profile not found")]
    ProfileNotFound,
    #[error("profile has been revoked")]
    ProfileRevoked,
    #[error("tunnel address pool is exhausted")]
    AddressPoolExhausted,
    #[error("tunnel address pool is invalid")]
    InvalidAddressPool,
    #[error("profile configuration field {0} is invalid")]
    InvalidProfileConfig(&'static str),
    #[error("profile key or credential generation failed")]
    ProfileCryptography,
    #[error("profile serialization failed")]
    ProfileSerialization,
    #[error("runtime snapshot is invalid")]
    InvalidRuntimeSnapshot,
    #[error("runtime snapshot I/O failed")]
    RuntimeIo(#[source] std::io::Error),
    #[error("settings recovery is required before further changes")]
    SettingsRecoveryRequired,
    #[error("maintenance outcome is uncertain and requires recovery")]
    MaintenanceRecoveryRequired,
    #[error("maintenance transport outcome is uncertain")]
    MaintenanceUncertain,
    #[error("maintenance operation is unknown")]
    MaintenanceOperationUnknown,
    #[error("maintenance operation was fenced as not received")]
    MaintenanceNotReceived,
    #[error("maintenance reconciliation target is ambiguous")]
    MaintenanceOperationAmbiguous,
    #[error("maintenance is supported only on Linux")]
    MaintenanceUnsupportedPlatform,
    #[error("settings field {0} is invalid")]
    InvalidSettingsField(&'static str),
    #[error("port for {0} is occupied")]
    PortOccupied(&'static str),
    #[error("settings revision conflict")]
    SettingsConflict,
    #[error("settings are not initialized")]
    SettingsNotInitialized,
    #[error("settings serialization failed")]
    SettingsSerialization,
    #[error("settings rendering or activation failed")]
    SettingsRender,
    #[error("stored settings are invalid")]
    InvalidSettingsStorage,
    #[error("control configuration is invalid")]
    InvalidControlConfig,
    #[error("audit serialization failed")]
    AuditSerialization,
    #[error("maintenance helper is unavailable")]
    MaintenanceUnavailable,
    #[error("maintenance helper permissions are invalid")]
    MaintenancePermission,
    #[error("maintenance helper response is invalid")]
    MaintenanceProtocol,
    #[error("maintenance helper timed out")]
    MaintenanceTimeout,
    #[error("backup authentication failed")]
    BackupAuthentication,
    #[error("backup archive or restored configuration is invalid")]
    BackupValidation,
    #[error("backup archive exceeds its configured bound")]
    BackupTooLarge,
    #[error("backup request is invalid")]
    BackupInvalidRequest,
    #[error("backup encryption failed")]
    BackupEncryption,
    #[error("backup restore recovery is required before opening the node")]
    BackupRecoveryRequired,
    #[error("control service restart is required after committed administrative changes")]
    RestartRequired,
    #[error("backup I/O failed")]
    BackupIo(#[source] std::io::Error),
    #[error("control server I/O failed")]
    ControlServerIo(#[source] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

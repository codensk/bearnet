use thiserror::Error as ThisError;

#[derive(Debug, ThisError)]
pub enum Error {
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error("user name must not be empty")]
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
}

pub type Result<T> = std::result::Result<T, Error>;

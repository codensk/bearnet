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
}

pub type Result<T> = std::result::Result<T, Error>;

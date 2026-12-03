use crate::error::{Error, Result};
use crate::models::{NewUser, User, UserId};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::Type;
use rusqlite::{
    params, Connection, Error as SqliteError, ErrorCode, OptionalExtension, Row,
    TransactionBehavior,
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use uuid::Uuid;

const SCHEMA_VERSION: i64 = 9;
const INITIAL_MIGRATION: &str = include_str!("../migrations/0001_initial.sql");
const PROFILES_MIGRATION: &str = include_str!("../migrations/0002_profiles.sql");
const RUNTIME_OUTBOX_MIGRATION: &str = include_str!("../migrations/0003_runtime_outbox.sql");
const AUTHORIZATION_MIGRATION: &str = include_str!("../migrations/0004_authorization.sql");
const SESSION_LEASES_MIGRATION: &str = include_str!("../migrations/0005_session_leases.sql");
const METRICS_MIGRATION: &str = include_str!("../migrations/0006_metrics.sql");
const ADMIN_API_MIGRATION: &str = include_str!("../migrations/0007_admin_api.sql");
const ADMINISTRATIVE_RECOVERY_MIGRATION: &str =
    include_str!("../migrations/0008_administrative_recovery.sql");
const MAINTENANCE_FENCES_MIGRATION: &str =
    include_str!("../migrations/0009_maintenance_fences.sql");
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const SELECT_USER: &str = "SELECT id, name, enabled, expires_at, quota_bytes, used_bytes, max_sessions, created_at FROM users";

pub struct ControlDb {
    connection: Mutex<Connection>,
    retired: AtomicBool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserPage {
    pub users: Vec<User>,
    pub total: u64,
}

struct PreparedUser {
    name: String,
    normalized_name: String,
    expires_at: Option<String>,
    quota_bytes: Option<i64>,
    max_sessions: i64,
}

impl ControlDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;\
             PRAGMA journal_mode = WAL;",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
            retired: AtomicBool::new(false),
        })
    }

    pub fn migrate(&self) -> Result<()> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                transaction.execute_batch(INITIAL_MIGRATION)?;
                transaction.execute_batch(PROFILES_MIGRATION)?;
                transaction.execute_batch(RUNTIME_OUTBOX_MIGRATION)?;
                transaction.execute_batch(AUTHORIZATION_MIGRATION)?;
                transaction.execute_batch(SESSION_LEASES_MIGRATION)?;
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            1 => {
                transaction.execute_batch(PROFILES_MIGRATION)?;
                transaction.execute_batch(RUNTIME_OUTBOX_MIGRATION)?;
                transaction.execute_batch(AUTHORIZATION_MIGRATION)?;
                transaction.execute_batch(SESSION_LEASES_MIGRATION)?;
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            2 => {
                transaction.execute_batch(RUNTIME_OUTBOX_MIGRATION)?;
                transaction.execute_batch(AUTHORIZATION_MIGRATION)?;
                transaction.execute_batch(SESSION_LEASES_MIGRATION)?;
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            3 => {
                transaction.execute_batch(AUTHORIZATION_MIGRATION)?;
                transaction.execute_batch(SESSION_LEASES_MIGRATION)?;
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            4 => {
                transaction.execute_batch(SESSION_LEASES_MIGRATION)?;
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            5 => {
                transaction.execute_batch(METRICS_MIGRATION)?;
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            6 => {
                transaction.execute_batch(ADMIN_API_MIGRATION)?;
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            7 => {
                transaction.execute_batch(ADMINISTRATIVE_RECOVERY_MIGRATION)?;
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            8 => {
                transaction.execute_batch(MAINTENANCE_FENCES_MIGRATION)?;
                transaction.execute_batch("PRAGMA user_version = 9;")?;
            }
            SCHEMA_VERSION => {}
            version => return Err(Error::UnsupportedSchemaVersion(version)),
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn create_user(&self, new_user: NewUser) -> Result<User> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user = create_user_in(&transaction, new_user)?;
        transaction.commit()?;
        Ok(user)
    }

    pub fn update_user(&self, id: UserId, new_user: NewUser) -> Result<User> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user = update_user_in(&transaction, id, new_user)?;
        transaction.commit()?;
        Ok(user)
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let connection = self.lock_connection()?;
        let mut statement =
            connection.prepare(&format!("{SELECT_USER} ORDER BY created_at, id"))?;
        let users = statement
            .query_map([], user_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(users)
    }

    pub fn disable_user(&self, id: UserId) -> Result<()> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        disable_user_in(&transaction, id)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn delete_user(&self, id: UserId) -> Result<()> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        delete_user_in(&transaction, id)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn reset_user_quota(&self, id: UserId) -> Result<()> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        reset_user_quota_in(&transaction, id)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn user(&self, id: UserId) -> Result<User> {
        let connection = self.lock_connection()?;
        query_user(&connection, id)
    }

    pub fn list_users_page(
        &self,
        search: Option<&str>,
        page: u32,
        page_size: u32,
    ) -> Result<UserPage> {
        if page == 0 || page_size == 0 || page_size > 100 {
            return Err(Error::InvalidPagination);
        }
        let offset = u64::from(page - 1)
            .checked_mul(u64::from(page_size))
            .ok_or(Error::InvalidPagination)?;
        let offset = i64::try_from(offset).map_err(|_| Error::InvalidPagination)?;
        let search = search.map(str::trim).filter(|search| !search.is_empty());
        let connection = self.lock_connection()?;
        let (total, users) = if let Some(search) = search {
            let pattern = format!(
                "%{}%",
                search
                    .to_lowercase()
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            );
            let total = connection.query_row(
                "SELECT count(*) FROM users WHERE normalized_name LIKE ?1 ESCAPE '\\'",
                [&pattern],
                |row| row.get::<_, i64>(0),
            )?;
            let users = connection
                .prepare(&format!(
                    "{SELECT_USER} WHERE normalized_name LIKE ?1 ESCAPE '\\' \
                     ORDER BY created_at, id LIMIT ?2 OFFSET ?3"
                ))?
                .query_map(params![pattern, page_size, offset], user_from_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            (total, users)
        } else {
            let total = connection
                .query_row("SELECT count(*) FROM users", [], |row| row.get::<_, i64>(0))?;
            let users = connection
                .prepare(&format!(
                    "{SELECT_USER} ORDER BY created_at, id LIMIT ?1 OFFSET ?2"
                ))?
                .query_map(params![page_size, offset], user_from_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            (total, users)
        };
        let total = u64::try_from(total).map_err(|_| Error::IntegerOverflow {
            field: "user_total",
        })?;
        Ok(UserPage { users, total })
    }

    pub(crate) fn lock_connection(&self) -> Result<MutexGuard<'_, Connection>> {
        if self.retired.load(Ordering::Acquire) {
            return Err(Error::RestartRequired);
        }
        let connection = self
            .connection
            .lock()
            .map_err(|_| Error::ConnectionPoisoned)?;
        if self.retired.load(Ordering::Acquire) {
            return Err(Error::RestartRequired);
        }
        Ok(connection)
    }

    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub(crate) fn retire_and_lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.retire();
        self.connection
            .lock()
            .map_err(|_| Error::ConnectionPoisoned)
    }

    pub(crate) fn resume(&self) {
        self.retired.store(false, Ordering::Release);
    }
}

pub(crate) fn create_user_in(connection: &Connection, new_user: NewUser) -> Result<User> {
    let prepared = PreparedUser::new(new_user)?;
    let id = UserId(Uuid::new_v4());
    let created_at = Utc::now();
    connection
        .execute(
            "INSERT INTO users (\
                id, name, normalized_name, enabled, expires_at, quota_bytes, used_bytes, max_sessions, created_at\
             ) VALUES (?1, ?2, ?3, 1, ?4, ?5, 0, ?6, ?7)",
            params![
                id.0.to_string(),
                prepared.name,
                prepared.normalized_name,
                prepared.expires_at,
                prepared.quota_bytes,
                prepared.max_sessions,
                format_timestamp(created_at),
            ],
        )
        .map_err(map_user_write_error)?;
    query_user(connection, id)
}

pub(crate) fn update_user_in(
    connection: &Connection,
    id: UserId,
    new_user: NewUser,
) -> Result<User> {
    let prepared = PreparedUser::new(new_user)?;
    let affected = connection
        .execute(
            "UPDATE users \
             SET name = ?2, normalized_name = ?3, expires_at = ?4, quota_bytes = ?5, max_sessions = ?6 \
             WHERE id = ?1",
            params![
                id.0.to_string(),
                prepared.name,
                prepared.normalized_name,
                prepared.expires_at,
                prepared.quota_bytes,
                prepared.max_sessions,
            ],
        )
        .map_err(map_user_write_error)?;
    if affected == 0 {
        return Err(Error::UserNotFound);
    }
    query_user(connection, id)
}

pub(crate) fn disable_user_in(connection: &Connection, id: UserId) -> Result<()> {
    let affected = connection.execute(
        "UPDATE users SET enabled = 0 WHERE id = ?1",
        params![id.0.to_string()],
    )?;
    if affected == 0 {
        return Err(Error::UserNotFound);
    }
    Ok(())
}

pub(crate) fn delete_user_in(connection: &Connection, id: UserId) -> Result<()> {
    let affected =
        connection.execute("DELETE FROM users WHERE id = ?1", params![id.0.to_string()])?;
    if affected == 0 {
        return Err(Error::UserNotFound);
    }
    Ok(())
}

pub(crate) fn reset_user_quota_in(connection: &Connection, id: UserId) -> Result<()> {
    connection.execute(
        "UPDATE profile_usage SET used_bytes = 0 \
         WHERE profile_id IN (SELECT id FROM profiles WHERE user_id = ?1)",
        params![id.0.to_string()],
    )?;
    let affected = connection.execute(
        "UPDATE users SET used_bytes = 0 WHERE id = ?1",
        params![id.0.to_string()],
    )?;
    if affected == 0 {
        return Err(Error::UserNotFound);
    }
    Ok(())
}

impl PreparedUser {
    fn new(new_user: NewUser) -> Result<Self> {
        let name = new_user.name.trim().to_owned();
        if !(1..=200).contains(&name.chars().count()) {
            return Err(Error::InvalidName);
        }
        if new_user.max_sessions == 0 {
            return Err(Error::InvalidMaxSessions);
        }
        let quota_bytes = new_user
            .quota_bytes
            .map(i64::try_from)
            .transpose()
            .map_err(|_| Error::IntegerOverflow {
                field: "quota_bytes",
            })?;
        Ok(Self {
            normalized_name: name.to_lowercase(),
            name,
            expires_at: new_user.expires_at.map(format_timestamp),
            quota_bytes,
            max_sessions: i64::from(new_user.max_sessions),
        })
    }
}

pub(crate) fn query_user(connection: &Connection, id: UserId) -> Result<User> {
    connection
        .query_row(
            &format!("{SELECT_USER} WHERE id = ?1"),
            params![id.0.to_string()],
            user_from_row,
        )
        .optional()?
        .ok_or(Error::UserNotFound)
}

fn user_from_row(row: &Row<'_>) -> rusqlite::Result<User> {
    let id = row.get::<_, String>(0)?;
    let id = Uuid::parse_str(&id).map_err(|error| conversion_error(0, Type::Text, error))?;
    let expires_at = row
        .get::<_, Option<String>>(3)?
        .map(|value| parse_timestamp(&value, 3))
        .transpose()?;
    let quota_bytes = row
        .get::<_, Option<i64>>(4)?
        .map(|value| {
            u64::try_from(value).map_err(|error| conversion_error(4, Type::Integer, error))
        })
        .transpose()?;
    let used_bytes = row.get::<_, i64>(5)?;
    let used_bytes =
        u64::try_from(used_bytes).map_err(|error| conversion_error(5, Type::Integer, error))?;
    let max_sessions = row.get::<_, i64>(6)?;
    let max_sessions =
        u32::try_from(max_sessions).map_err(|error| conversion_error(6, Type::Integer, error))?;
    let created_at = row.get::<_, String>(7)?;
    let created_at = parse_timestamp(&created_at, 7)?;
    Ok(User {
        id: UserId(id),
        name: row.get(1)?,
        enabled: row.get(2)?,
        expires_at,
        quota_bytes,
        used_bytes,
        max_sessions,
        created_at,
    })
}

pub(crate) fn format_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub(crate) fn parse_timestamp(value: &str, column: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .map_err(|error| conversion_error(column, Type::Text, error))
}

pub(crate) fn conversion_error(
    column: usize,
    column_type: Type,
    error: impl std::error::Error + Send + Sync + 'static,
) -> SqliteError {
    SqliteError::FromSqlConversionFailure(column, column_type, Box::new(error))
}

fn map_user_write_error(error: SqliteError) -> Error {
    if let SqliteError::SqliteFailure(code, Some(message)) = &error {
        if code.code == ErrorCode::ConstraintViolation && message.contains("users.normalized_name")
        {
            return Error::DuplicateName;
        }
    }
    Error::Database(error)
}

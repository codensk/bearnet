use crate::db::{format_timestamp, parse_timestamp};
use crate::{ControlDb, Error, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, Row};
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub(crate) enum AuditAction {
    AuthBootstrapBegin,
    AuthBootstrapConfirm,
    AuthLogin,
    UserCreate,
    UserUpdate,
    UserDisable,
    UserDelete,
    UserResetQuota,
    ProfileCreate,
    ProfileReissue,
    ProfileRevoke,
    SettingsApply,
    SettingsApplyFailed,
    MaintenanceApplyUpdate,
    MaintenanceRollback,
}

impl AuditAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::AuthBootstrapBegin => "auth.bootstrap_begin",
            Self::AuthBootstrapConfirm => "auth.bootstrap_confirm",
            Self::AuthLogin => "auth.login",
            Self::UserCreate => "user.create",
            Self::UserUpdate => "user.update",
            Self::UserDisable => "user.disable",
            Self::UserDelete => "user.delete",
            Self::UserResetQuota => "user.reset_quota",
            Self::ProfileCreate => "profile.create",
            Self::ProfileReissue => "profile.reissue",
            Self::ProfileRevoke => "profile.revoke",
            Self::SettingsApply => "settings.apply",
            Self::SettingsApplyFailed => "settings.apply_failed",
            Self::MaintenanceApplyUpdate => "maintenance.apply_update",
            Self::MaintenanceRollback => "maintenance.rollback",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum AuditMetadata {
    None,
    Revision(u64),
    ChangedFields(&'static [&'static str]),
}

impl AuditMetadata {
    fn value(self) -> Value {
        match self {
            Self::None => serde_json::json!({}),
            Self::Revision(revision) => serde_json::json!({"revision": revision}),
            Self::ChangedFields(fields) => serde_json::json!({"changed_fields": fields}),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuditEvent {
    pub id: u64,
    pub created_at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub entity_id: Option<String>,
    pub metadata: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub total: u64,
    pub page: u32,
    pub page_size: u32,
}

#[derive(Clone)]
pub struct AuditService {
    db: Arc<ControlDb>,
}

impl AuditService {
    pub fn new(db: Arc<ControlDb>) -> Self {
        Self { db }
    }

    pub fn list(&self, page: u32, page_size: u32) -> Result<AuditPage> {
        let (limit, offset) = pagination(page, page_size)?;
        let connection = self.db.lock_connection()?;
        let total = connection.query_row("SELECT count(*) FROM audit_events", [], |row| {
            row.get::<_, i64>(0)
        })?;
        let total = u64::try_from(total).map_err(|_| Error::IntegerOverflow {
            field: "audit_total",
        })?;
        let events = connection
            .prepare(
                "SELECT id, created_at, actor, action, entity_id, metadata_json \
                 FROM audit_events ORDER BY id DESC LIMIT ?1 OFFSET ?2",
            )?
            .query_map(params![limit, offset], event_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(AuditPage {
            events,
            total,
            page,
            page_size,
        })
    }

    pub(crate) fn record(
        &self,
        actor: &str,
        action: AuditAction,
        entity_id: Option<Uuid>,
        metadata: AuditMetadata,
    ) -> Result<u64> {
        let connection = self.db.lock_connection()?;
        insert_event(&connection, actor, action, entity_id, metadata)
    }
}

pub(crate) fn insert_event(
    connection: &Connection,
    actor: &str,
    action: AuditAction,
    entity_id: Option<Uuid>,
    metadata: AuditMetadata,
) -> Result<u64> {
    let metadata =
        serde_json::to_string(&metadata.value()).map_err(|_| Error::AuditSerialization)?;
    connection.execute(
        "INSERT INTO audit_events (created_at, actor, action, entity_id, metadata_json) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            format_timestamp(Utc::now()),
            actor,
            action.as_str(),
            entity_id.map(|id| id.to_string()),
            metadata,
        ],
    )?;
    Ok(connection.last_insert_rowid() as u64)
}

fn event_from_row(row: &Row<'_>) -> rusqlite::Result<AuditEvent> {
    let id = u64::try_from(row.get::<_, i64>(0)?)
        .map_err(|error| crate::db::conversion_error(0, rusqlite::types::Type::Integer, error))?;
    let created_at = row.get::<_, String>(1)?;
    let created_at = parse_timestamp(&created_at, 1)?;
    let metadata = row.get::<_, String>(5)?;
    let metadata = serde_json::from_str(&metadata)
        .map_err(|error| crate::db::conversion_error(5, rusqlite::types::Type::Text, error))?;
    Ok(AuditEvent {
        id,
        created_at,
        actor: row.get(2)?,
        action: row.get(3)?,
        entity_id: row.get(4)?,
        metadata,
    })
}

fn pagination(page: u32, page_size: u32) -> Result<(i64, i64)> {
    if page == 0 || page_size == 0 || page_size > 100 {
        return Err(Error::InvalidPagination);
    }
    let offset = u64::from(page - 1)
        .checked_mul(u64::from(page_size))
        .ok_or(Error::InvalidPagination)?;
    Ok((
        i64::from(page_size),
        i64::try_from(offset).map_err(|_| Error::InvalidPagination)?,
    ))
}

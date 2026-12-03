use crate::db::{format_timestamp, parse_timestamp};
use crate::maintenance::MaintenanceOperationKind;
use crate::{ControlDb, Error, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub(crate) enum AuditAction {
    AuthBootstrapBegin,
    AuthBootstrapConfirm,
    AuthLogin,
    AuthReauth,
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
    MaintenanceApplyUpdateIntent,
    MaintenanceRollbackIntent,
    MaintenanceApplyUpdateFailed,
    MaintenanceRollbackFailed,
    MaintenanceApplyUpdateUncertain,
    MaintenanceRollbackUncertain,
    MaintenanceApplyUpdateNotReceived,
    MaintenanceRollbackNotReceived,
    BackupExport,
    BackupExportFailed,
    BackupRestore,
    BackupRestoreFailed,
}

impl AuditAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::AuthBootstrapBegin => "auth.bootstrap_begin",
            Self::AuthBootstrapConfirm => "auth.bootstrap_confirm",
            Self::AuthLogin => "auth.login",
            Self::AuthReauth => "auth.reauth",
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
            Self::MaintenanceApplyUpdateIntent => "maintenance.apply_update_intent",
            Self::MaintenanceRollbackIntent => "maintenance.rollback_intent",
            Self::MaintenanceApplyUpdateFailed => "maintenance.apply_update_failed",
            Self::MaintenanceRollbackFailed => "maintenance.rollback_failed",
            Self::MaintenanceApplyUpdateUncertain => "maintenance.apply_update_uncertain",
            Self::MaintenanceRollbackUncertain => "maintenance.rollback_uncertain",
            Self::MaintenanceApplyUpdateNotReceived => "maintenance.apply_update_not_received",
            Self::MaintenanceRollbackNotReceived => "maintenance.rollback_not_received",
            Self::BackupExport => "backup.export",
            Self::BackupExportFailed => "backup.export_failed",
            Self::BackupRestore => "backup.restore",
            Self::BackupRestoreFailed => "backup.restore_failed",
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
}

impl MaintenanceOperationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ApplyUpdate => "apply_update",
            Self::Rollback => "rollback",
        }
    }

    fn intent_action(self) -> AuditAction {
        match self {
            Self::ApplyUpdate => AuditAction::MaintenanceApplyUpdateIntent,
            Self::Rollback => AuditAction::MaintenanceRollbackIntent,
        }
    }

    fn outcome_action(self, succeeded: bool) -> AuditAction {
        match (self, succeeded) {
            (Self::ApplyUpdate, true) => AuditAction::MaintenanceApplyUpdate,
            (Self::ApplyUpdate, false) => AuditAction::MaintenanceApplyUpdateFailed,
            (Self::Rollback, true) => AuditAction::MaintenanceRollback,
            (Self::Rollback, false) => AuditAction::MaintenanceRollbackFailed,
        }
    }

    fn uncertain_action(self) -> AuditAction {
        match self {
            Self::ApplyUpdate => AuditAction::MaintenanceApplyUpdateUncertain,
            Self::Rollback => AuditAction::MaintenanceRollbackUncertain,
        }
    }

    fn not_received_action(self) -> AuditAction {
        match self {
            Self::ApplyUpdate => AuditAction::MaintenanceApplyUpdateNotReceived,
            Self::Rollback => AuditAction::MaintenanceRollbackNotReceived,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MaintenanceRecoveryMetadata {
    pub operation_id: Uuid,
    pub operation: MaintenanceOperationKind,
    pub state: String,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MaintenanceRecoveryTarget {
    pub id: Uuid,
    pub operation: MaintenanceOperationKind,
}

pub struct MaintenanceJournal {
    db: Arc<ControlDb>,
}

impl MaintenanceJournal {
    pub fn new(db: Arc<ControlDb>) -> Self {
        Self { db }
    }

    pub(crate) fn begin(&self, actor: &str, operation: MaintenanceOperationKind) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let now = format_timestamp(Utc::now());
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if unresolved_maintenance(&transaction)? {
            return Err(Error::MaintenanceRecoveryRequired);
        }
        transaction.execute(
            "INSERT INTO maintenance_operations \
             (id, actor, operation, state, created_at, completed_at) \
             VALUES (?1, ?2, ?3, 'pending', ?4, NULL)",
            params![id.to_string(), actor, operation.as_str(), now],
        )?;
        insert_event(
            &transaction,
            actor,
            operation.intent_action(),
            Some(id),
            AuditMetadata::None,
        )?;
        transaction.commit()?;
        Ok(id)
    }

    pub(crate) fn finish(
        &self,
        id: Uuid,
        operation: MaintenanceOperationKind,
        succeeded: bool,
        actor: &str,
    ) -> Result<()> {
        let state = if succeeded { "completed" } else { "failed" };
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = transaction.execute(
            "UPDATE maintenance_operations SET state = ?2, completed_at = ?3 \
             WHERE id = ?1 AND state = 'pending'",
            params![id.to_string(), state, format_timestamp(Utc::now())],
        )?;
        if affected != 1 {
            return Err(Error::MaintenanceRecoveryRequired);
        }
        insert_event(
            &transaction,
            actor,
            operation.outcome_action(succeeded),
            Some(id),
            AuditMetadata::None,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn mark_uncertain(
        &self,
        id: Uuid,
        operation: MaintenanceOperationKind,
        actor: &str,
    ) -> Result<()> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = transaction.execute(
            "UPDATE maintenance_operations SET state = 'recovery_required', completed_at = ?2 \
             WHERE id = ?1 AND state = 'pending'",
            params![id.to_string(), format_timestamp(Utc::now())],
        )?;
        if affected != 1 {
            return Err(Error::MaintenanceRecoveryRequired);
        }
        insert_event(
            &transaction,
            actor,
            operation.uncertain_action(),
            Some(id),
            AuditMetadata::None,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn reconcile(
        &self,
        id: Uuid,
        operation: MaintenanceOperationKind,
        succeeded: bool,
        actor: &str,
    ) -> Result<()> {
        let state = if succeeded { "completed" } else { "failed" };
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = transaction.execute(
            "UPDATE maintenance_operations SET state = ?2, completed_at = ?3 \
             WHERE id = ?1 AND state IN ('pending', 'recovery_required')",
            params![id.to_string(), state, format_timestamp(Utc::now())],
        )?;
        if affected != 1 {
            return Err(Error::MaintenanceRecoveryRequired);
        }
        insert_event(
            &transaction,
            actor,
            operation.outcome_action(succeeded),
            Some(id),
            AuditMetadata::None,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn not_received(
        &self,
        id: Uuid,
        operation: MaintenanceOperationKind,
        actor: &str,
    ) -> Result<()> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = transaction.execute(
            "UPDATE maintenance_operations SET state = 'not_received', completed_at = ?2 \
             WHERE id = ?1 AND state IN ('pending', 'recovery_required')",
            params![id.to_string(), format_timestamp(Utc::now())],
        )?;
        if affected == 0 {
            let existing = transaction.query_row(
                "SELECT operation FROM maintenance_operations \
                 WHERE id = ?1 AND state = 'not_received'",
                [id.to_string()],
                |row| row.get::<_, String>(0),
            );
            let valid = existing.is_ok_and(|existing| {
                matches!(
                    (existing.as_str(), operation),
                    ("apply_update", MaintenanceOperationKind::ApplyUpdate)
                        | ("rollback", MaintenanceOperationKind::Rollback)
                )
            });
            if valid {
                transaction.commit()?;
                return Ok(());
            }
            return Err(Error::MaintenanceRecoveryRequired);
        }
        insert_event(
            &transaction,
            actor,
            operation.not_received_action(),
            Some(id),
            AuditMetadata::None,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn unresolved(&self) -> Result<Vec<MaintenanceRecoveryMetadata>> {
        let connection = self.db.lock_connection()?;
        unresolved_rows(&connection)
    }

    pub(crate) fn reconciliation_target(
        &self,
        requested: Option<Uuid>,
    ) -> Result<MaintenanceRecoveryTarget> {
        let connection = self.db.lock_connection()?;
        let rows = unresolved_rows(&connection)?;
        let row = match requested {
            Some(id) => match rows.iter().find(|row| row.operation_id == id).cloned() {
                Some(row) => row,
                None => {
                    let operation = connection
                        .query_row(
                            "SELECT operation FROM maintenance_operations \
                             WHERE id = ?1 AND state = 'not_received'",
                            [id.to_string()],
                            |row| row.get::<_, String>(0),
                        )
                        .optional()?
                        .ok_or(Error::MaintenanceOperationUnknown)?;
                    let operation = match operation.as_str() {
                        "apply_update" => MaintenanceOperationKind::ApplyUpdate,
                        "rollback" => MaintenanceOperationKind::Rollback,
                        _ => return Err(Error::MaintenanceOperationUnknown),
                    };
                    MaintenanceRecoveryMetadata {
                        operation_id: id,
                        operation,
                        state: "not_received".to_owned(),
                    }
                }
            },
            None if rows.len() == 1 => rows
                .into_iter()
                .next()
                .ok_or(Error::MaintenanceOperationUnknown)?,
            None if rows.is_empty() => return Err(Error::MaintenanceOperationUnknown),
            None => return Err(Error::MaintenanceOperationAmbiguous),
        };
        Ok(MaintenanceRecoveryTarget {
            id: row.operation_id,
            operation: row.operation,
        })
    }

    pub fn recover_interrupted(&self) -> Result<usize> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let interrupted = transaction
            .prepare(
                "SELECT id, actor, operation FROM maintenance_operations \
                 WHERE state = 'pending' ORDER BY created_at, id",
            )?
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, actor, operation) in &interrupted {
            let id = Uuid::parse_str(id).map_err(|_| Error::MaintenanceRecoveryRequired)?;
            let operation = match operation.as_str() {
                "apply_update" => MaintenanceOperationKind::ApplyUpdate,
                "rollback" => MaintenanceOperationKind::Rollback,
                _ => return Err(Error::MaintenanceRecoveryRequired),
            };
            transaction.execute(
                "UPDATE maintenance_operations SET state = 'recovery_required', completed_at = ?2 \
                 WHERE id = ?1 AND state = 'pending'",
                params![id.to_string(), format_timestamp(Utc::now())],
            )?;
            insert_event(
                &transaction,
                actor,
                operation.uncertain_action(),
                Some(id),
                AuditMetadata::None,
            )?;
        }
        transaction.commit()?;
        Ok(interrupted.len())
    }
}

fn unresolved_rows(connection: &Connection) -> Result<Vec<MaintenanceRecoveryMetadata>> {
    let rows = connection
        .prepare(
            "SELECT id, operation, state FROM maintenance_operations \
             WHERE state IN ('pending', 'recovery_required') ORDER BY created_at, id",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(id, operation, state)| {
            let operation_id =
                Uuid::parse_str(&id).map_err(|_| Error::MaintenanceRecoveryRequired)?;
            let operation = match operation.as_str() {
                "apply_update" => MaintenanceOperationKind::ApplyUpdate,
                "rollback" => MaintenanceOperationKind::Rollback,
                _ => return Err(Error::MaintenanceRecoveryRequired),
            };
            Ok(MaintenanceRecoveryMetadata {
                operation_id,
                operation,
                state,
            })
        })
        .collect()
}

fn unresolved_maintenance(connection: &Connection) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM maintenance_operations \
         WHERE state IN ('pending', 'recovery_required'))",
        [],
        |row| row.get(0),
    )?)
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

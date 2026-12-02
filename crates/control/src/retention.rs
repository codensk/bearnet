use crate::db::format_timestamp;
use crate::{ControlDb, Error, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, TransactionBehavior};
use std::sync::Arc;

pub const DEFAULT_RETENTION_DAYS: u64 = 30;
const DELETE_BATCH_SIZE: u32 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionReport {
    pub sessions_deleted: u64,
    pub rollups_deleted: u64,
    pub has_more: bool,
}

#[derive(Clone)]
pub struct RetentionService {
    db: Arc<ControlDb>,
    retention_days: u64,
    retention: ChronoDuration,
}

impl RetentionService {
    pub fn new(db: Arc<ControlDb>, retention_days: u64) -> Result<Self> {
        let days = i64::try_from(retention_days).map_err(|_| Error::InvalidRetention)?;
        let retention = ChronoDuration::try_days(days).ok_or(Error::InvalidRetention)?;
        if retention_days == 0 {
            return Err(Error::InvalidRetention);
        }
        Ok(Self {
            db,
            retention_days,
            retention,
        })
    }

    pub fn with_default_retention(db: Arc<ControlDb>) -> Self {
        Self::new(db, DEFAULT_RETENTION_DAYS).expect("default retention is valid")
    }

    pub fn retention_days(&self) -> u64 {
        self.retention_days
    }

    pub fn run_once(&self, now: DateTime<Utc>) -> Result<RetentionReport> {
        let cutoff = now
            .checked_sub_signed(self.retention)
            .ok_or(Error::InvalidRetention)?;
        let cutoff_timestamp = cutoff.timestamp();
        let cutoff_text = format_timestamp(cutoff);
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rollups_deleted = transaction.execute(
            "DELETE FROM metric_rollups WHERE rowid IN (\
                SELECT rowid FROM metric_rollups \
                WHERE bucket_start <= ?1 - bucket_seconds \
                ORDER BY bucket_start, bucket_seconds, transport LIMIT ?2\
             )",
            params![cutoff_timestamp, DELETE_BATCH_SIZE],
        )?;
        let sessions_deleted = transaction.execute(
            "DELETE FROM control_sessions WHERE id IN (\
                SELECT id FROM control_sessions \
                WHERE closed_at IS NOT NULL AND closed_at <= ?1 \
                ORDER BY closed_at, id LIMIT ?2\
             )",
            params![cutoff_text, DELETE_BATCH_SIZE],
        )?;
        let more_rollups = transaction.query_row(
            "SELECT EXISTS(\
                SELECT 1 FROM metric_rollups WHERE bucket_start <= ?1 - bucket_seconds\
             )",
            [cutoff_timestamp],
            |row| row.get::<_, bool>(0),
        )?;
        let more_sessions = transaction.query_row(
            "SELECT EXISTS(\
                SELECT 1 FROM control_sessions \
                WHERE closed_at IS NOT NULL AND closed_at <= ?1\
             )",
            [cutoff_text],
            |row| row.get::<_, bool>(0),
        )?;
        let report = RetentionReport {
            sessions_deleted: sessions_deleted as u64,
            rollups_deleted: rollups_deleted as u64,
            has_more: more_rollups || more_sessions,
        };
        transaction.commit()?;
        Ok(report)
    }
}

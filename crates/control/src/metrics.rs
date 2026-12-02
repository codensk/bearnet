use crate::{ControlDb, Error, Result, SessionTransport};
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::Serialize;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::time::Duration;

const MINUTE_SECONDS: i64 = 60;
const HOUR_SECONDS: i64 = 3_600;
const MAX_PAGE_SIZE: u32 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricRange {
    OneHour,
    TwentyFourHours,
    SevenDays,
    ThirtyDays,
}

impl MetricRange {
    pub fn duration(self) -> ChronoDuration {
        match self {
            Self::OneHour => ChronoDuration::hours(1),
            Self::TwentyFourHours => ChronoDuration::hours(24),
            Self::SevenDays => ChronoDuration::days(7),
            Self::ThirtyDays => ChronoDuration::days(30),
        }
    }

    pub fn auto_bucket_seconds(self) -> u32 {
        match self {
            Self::OneHour => 60,
            Self::TwentyFourHours => 300,
            Self::SevenDays => 3_600,
            Self::ThirtyDays => 21_600,
        }
    }

    fn stored_resolution(self) -> i64 {
        match self {
            Self::OneHour | Self::TwentyFourHours => MINUTE_SECONDS,
            Self::SevenDays | Self::ThirtyDays => HOUR_SECONDS,
        }
    }
}

impl FromStr for MetricRange {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "1h" => Ok(Self::OneHour),
            "24h" => Ok(Self::TwentyFourHours),
            "7d" => Ok(Self::SevenDays),
            "30d" => Ok(Self::ThirtyDays),
            _ => Err(Error::InvalidMetricRange),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct MetricsSummary {
    pub active_sessions: u64,
    pub udp_sessions: u64,
    pub https_sessions: u64,
    pub bits_per_second_in: u64,
    pub bits_per_second_out: u64,
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
    pub reconnects: u64,
    pub handshake_errors: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MetricsBucket {
    pub timestamp: DateTime<Utc>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub bits_per_second_in: u64,
    pub bits_per_second_out: u64,
    pub reconnects: u64,
    pub handshake_errors: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MetricsTimeseries {
    pub bucket_seconds: u32,
    pub points: Vec<MetricsBucket>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SessionRecord {
    pub profile_id: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub transport: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub termination: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SessionHistory {
    pub sessions: Vec<SessionRecord>,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HostMetrics {
    pub cpu_percent: Option<f64>,
    pub memory_bytes: Option<u64>,
}

pub trait HostMetricsSource: Send + Sync {
    fn sample(&self) -> HostMetrics;
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct CpuSnapshot {
    total: u64,
    idle: u64,
}

pub struct SystemHostMetrics {
    #[cfg(target_os = "linux")]
    previous: Mutex<Option<CpuSnapshot>>,
}

impl Default for SystemHostMetrics {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            previous: Mutex::new(None),
        }
    }
}

impl HostMetricsSource for SystemHostMetrics {
    fn sample(&self) -> HostMetrics {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(not(target_os = "linux"))]
        {
            HostMetrics::default()
        }
    }
}

#[cfg(target_os = "linux")]
impl SystemHostMetrics {
    fn sample_linux(&self) -> HostMetrics {
        let Ok(mut previous) = self.previous.lock() else {
            return HostMetrics::default();
        };
        let mut first = *previous;
        if first.is_none() {
            first = read_cpu_snapshot();
            if first.is_some() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let current = read_cpu_snapshot();
        let cpu_percent = match (first, current) {
            (Some(first), Some(current)) if current.total > first.total => {
                let total = current.total - first.total;
                let idle = current.idle.saturating_sub(first.idle).min(total);
                Some((total - idle) as f64 * 100.0 / total as f64)
            }
            _ => None,
        };
        *previous = current;
        HostMetrics {
            cpu_percent,
            memory_bytes: read_memory_bytes(),
        }
    }
}

#[cfg(target_os = "linux")]
fn read_cpu_snapshot() -> Option<CpuSnapshot> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let values = text
        .lines()
        .next()?
        .strip_prefix("cpu ")?
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    let total = values
        .iter()
        .try_fold(0_u64, |total, value| total.checked_add(*value))?;
    let idle = values
        .first()
        .copied()
        .map(|_| values[3].saturating_add(values.get(4).copied().unwrap_or(0)))?;
    Some(CpuSnapshot { total, idle })
}

#[cfg(target_os = "linux")]
fn read_memory_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let (name, value) = line.split_once(':')?;
        let value = match value.split_whitespace().next() {
            Some(value) => value.parse::<u64>().ok()?.checked_mul(1024),
            None => continue,
        };
        match name {
            "MemTotal" => total = value,
            "MemAvailable" => available = value,
            _ => {}
        }
    }
    total?.checked_sub(available?)
}

#[derive(Clone, Debug)]
pub struct EventCounters {
    pub source_id: uuid::Uuid,
    pub transport: SessionTransport,
    pub observed_at: DateTime<Utc>,
    pub reconnects: u64,
    pub handshake_errors: u64,
}

#[derive(Clone)]
pub struct MetricsService {
    db: Arc<ControlDb>,
    host: Arc<dyn HostMetricsSource>,
}

#[derive(Clone, Copy, Debug, Default)]
struct RollupTotals {
    bytes_in: u64,
    bytes_out: u64,
    reconnects: u64,
    handshake_errors: u64,
}

impl RollupTotals {
    fn is_empty(self) -> bool {
        self.bytes_in == 0
            && self.bytes_out == 0
            && self.reconnects == 0
            && self.handshake_errors == 0
    }

    fn add(&mut self, other: Self) {
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(other.bytes_out);
        self.reconnects = self.reconnects.saturating_add(other.reconnects);
        self.handshake_errors = self.handshake_errors.saturating_add(other.handshake_errors);
    }
}

impl MetricsService {
    pub fn new(db: Arc<ControlDb>) -> Self {
        Self::with_host_source(db, Arc::new(SystemHostMetrics::default()))
    }

    pub fn with_host_source(db: Arc<ControlDb>, host: Arc<dyn HostMetricsSource>) -> Self {
        Self { db, host }
    }

    pub fn record_events(&self, counters: EventCounters) -> Result<()> {
        if counters.source_id.is_nil() {
            return Err(Error::InvalidControlRequest);
        }
        let transport = counters.transport.as_str();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous = transaction
            .query_row(
                "SELECT reconnects, handshake_errors FROM metric_event_cursors \
                 WHERE source_id = ?1 AND transport = ?2",
                params![counters.source_id.to_string(), transport],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
            .map(|(reconnects, errors)| {
                Ok::<_, Error>((
                    counter(reconnects, "reconnects")?,
                    counter(errors, "handshake_errors")?,
                ))
            })
            .transpose()?;
        let totals = RollupTotals {
            reconnects: reset_delta(counters.reconnects, previous.map(|value| value.0)),
            handshake_errors: reset_delta(counters.handshake_errors, previous.map(|value| value.1)),
            ..RollupTotals::default()
        };
        transaction.execute(
            "INSERT INTO metric_event_cursors (source_id, transport, reconnects, handshake_errors) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(source_id, transport) DO UPDATE SET \
                reconnects = excluded.reconnects, handshake_errors = excluded.handshake_errors",
            params![
                counters.source_id.to_string(),
                transport,
                sqlite_counter(counters.reconnects, "reconnects")?,
                sqlite_counter(counters.handshake_errors, "handshake_errors")?,
            ],
        )?;
        write_rollups(
            &transaction,
            counters.observed_at,
            counters.transport,
            totals,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn rollup(&self, now: DateTime<Utc>) -> Result<()> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sessions = transaction
            .prepare(
                "SELECT id, transport, ip_bytes_in, ip_bytes_out FROM control_sessions \
                 WHERE transport IN ('udp', 'https')",
            )?
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, transport, bytes_in, bytes_out) in sessions {
            let Some(transport) = SessionTransport::parse(&transport) else {
                continue;
            };
            let bytes_in = counter(bytes_in, "ip_bytes_in")?;
            let bytes_out = counter(bytes_out, "ip_bytes_out")?;
            let previous = transaction
                .query_row(
                    "SELECT bytes_in, bytes_out FROM metric_session_cursors \
                     WHERE control_session_id = ?1",
                    [&id],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?
                .map(|(previous_in, previous_out)| {
                    Ok::<_, Error>((
                        counter(previous_in, "ip_bytes_in")?,
                        counter(previous_out, "ip_bytes_out")?,
                    ))
                })
                .transpose()?;
            let totals = RollupTotals {
                bytes_in: reset_delta(bytes_in, previous.map(|value| value.0)),
                bytes_out: reset_delta(bytes_out, previous.map(|value| value.1)),
                ..RollupTotals::default()
            };
            transaction.execute(
                "INSERT INTO metric_session_cursors (control_session_id, bytes_in, bytes_out) \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT(control_session_id) DO UPDATE SET \
                    bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out",
                params![
                    id,
                    sqlite_counter(bytes_in, "ip_bytes_in")?,
                    sqlite_counter(bytes_out, "ip_bytes_out")?,
                ],
            )?;
            write_rollups(&transaction, now, transport, totals)?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn summary(&self, range: MetricRange, now: DateTime<Utc>) -> Result<MetricsSummary> {
        let host = self.host.sample();
        let connection = self.db.lock_connection()?;
        let (active_sessions, udp_sessions, https_sessions) = connection.query_row(
            "SELECT count(*), \
                COALESCE(SUM(CASE WHEN transport = 'udp' THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN transport = 'https' THEN 1 ELSE 0 END), 0) \
             FROM control_sessions WHERE closed_at IS NULL",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        let totals = query_totals(&connection, range, now)?;
        let seconds =
            u64::try_from(range.duration().num_seconds()).map_err(|_| Error::InvalidMetricRange)?;
        Ok(MetricsSummary {
            active_sessions: counter(active_sessions, "active_sessions")?,
            udp_sessions: counter(udp_sessions, "udp_sessions")?,
            https_sessions: counter(https_sessions, "https_sessions")?,
            bits_per_second_in: bits_per_second(totals.bytes_in, seconds),
            bits_per_second_out: bits_per_second(totals.bytes_out, seconds),
            cpu_percent: host.cpu_percent,
            memory_bytes: host.memory_bytes,
            reconnects: totals.reconnects,
            handshake_errors: totals.handshake_errors,
        })
    }

    pub fn timeseries(&self, range: MetricRange, now: DateTime<Utc>) -> Result<MetricsTimeseries> {
        let bucket_seconds = i64::from(range.auto_bucket_seconds());
        let start = align_bucket(range_start(range, now)?.timestamp(), bucket_seconds);
        let end = align_bucket(now.timestamp(), bucket_seconds);
        let connection = self.db.lock_connection()?;
        let rows = connection
            .prepare(
                "SELECT bucket_start, bytes_in, bytes_out, reconnects, handshake_errors \
                 FROM metric_rollups \
                 WHERE bucket_seconds = ?1 AND bucket_start >= ?2 AND bucket_start < ?3 \
                 ORDER BY bucket_start, transport",
            )?
            .query_map(
                params![range.stored_resolution(), start, end],
                rollup_from_row,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(connection);
        let mut grouped = BTreeMap::<i64, RollupTotals>::new();
        for (bucket_start, totals) in rows {
            if totals.is_empty() {
                continue;
            }
            grouped
                .entry(align_bucket(bucket_start, bucket_seconds))
                .or_default()
                .add(totals);
        }
        let mut points = Vec::new();
        for (bucket_start, totals) in grouped {
            let timestamp = Utc
                .timestamp_opt(bucket_start, 0)
                .single()
                .ok_or(Error::InvalidMetricRange)?;
            points.push(MetricsBucket {
                timestamp,
                bytes_in: totals.bytes_in,
                bytes_out: totals.bytes_out,
                bits_per_second_in: bits_per_second(totals.bytes_in, bucket_seconds as u64),
                bits_per_second_out: bits_per_second(totals.bytes_out, bucket_seconds as u64),
                reconnects: totals.reconnects,
                handshake_errors: totals.handshake_errors,
            });
        }
        Ok(MetricsTimeseries {
            bucket_seconds: range.auto_bucket_seconds(),
            points,
        })
    }

    pub fn sessions(&self, page: u32, page_size: u32) -> Result<SessionHistory> {
        if page == 0 || page_size == 0 || page_size > MAX_PAGE_SIZE {
            return Err(Error::InvalidPagination);
        }
        let offset = u64::from(page - 1)
            .checked_mul(u64::from(page_size))
            .ok_or(Error::InvalidPagination)?;
        let offset = i64::try_from(offset).map_err(|_| Error::InvalidPagination)?;
        let connection = self.db.lock_connection()?;
        let total = connection.query_row(
            "SELECT count(*) FROM control_sessions WHERE closed_at IS NOT NULL",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        let sessions = connection
            .prepare(
                "SELECT profile_id, started_at, closed_at, transport, \
                        ip_bytes_in, ip_bytes_out, termination \
                 FROM control_sessions WHERE closed_at IS NOT NULL \
                 ORDER BY closed_at DESC, profile_id LIMIT ?1 OFFSET ?2",
            )?
            .query_map(params![page_size, offset], session_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(SessionHistory {
            sessions,
            total: counter(total, "session_total")?,
        })
    }
}

fn query_totals(
    connection: &Connection,
    range: MetricRange,
    now: DateTime<Utc>,
) -> Result<RollupTotals> {
    let start = range_start(range, now)?;
    connection
        .query_row(
            "SELECT COALESCE(SUM(bytes_in), 0), COALESCE(SUM(bytes_out), 0), \
                    COALESCE(SUM(reconnects), 0), COALESCE(SUM(handshake_errors), 0) \
             FROM metric_rollups \
             WHERE bucket_seconds = ?1 AND bucket_start >= ?2 AND bucket_start < ?3",
            params![
                range.stored_resolution(),
                start.timestamp(),
                now.timestamp()
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .map_err(Error::from)
        .and_then(|(bytes_in, bytes_out, reconnects, handshake_errors)| {
            Ok(RollupTotals {
                bytes_in: counter(bytes_in, "bytes_in")?,
                bytes_out: counter(bytes_out, "bytes_out")?,
                reconnects: counter(reconnects, "reconnects")?,
                handshake_errors: counter(handshake_errors, "handshake_errors")?,
            })
        })
}

fn rollup_from_row(row: &Row<'_>) -> rusqlite::Result<(i64, RollupTotals)> {
    Ok((
        row.get(0)?,
        RollupTotals {
            bytes_in: nonnegative_row(row, 1)?,
            bytes_out: nonnegative_row(row, 2)?,
            reconnects: nonnegative_row(row, 3)?,
            handshake_errors: nonnegative_row(row, 4)?,
        },
    ))
}

fn session_from_row(row: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    let profile_id = row.get::<_, String>(0)?;
    let started_at = row.get::<_, String>(1)?;
    let ended_at = row.get::<_, String>(2)?;
    Ok(SessionRecord {
        profile_id,
        started_at: crate::db::parse_timestamp(&started_at, 1)?,
        ended_at: crate::db::parse_timestamp(&ended_at, 2)?,
        transport: row.get(3)?,
        bytes_in: nonnegative_row(row, 4)?,
        bytes_out: nonnegative_row(row, 5)?,
        termination: row.get(6)?,
    })
}

fn nonnegative_row(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(column)?)
        .map_err(|error| crate::db::conversion_error(column, rusqlite::types::Type::Integer, error))
}

fn write_rollups(
    transaction: &Transaction<'_>,
    observed_at: DateTime<Utc>,
    transport: SessionTransport,
    totals: RollupTotals,
) -> Result<()> {
    if totals.is_empty() {
        return Ok(());
    }
    for resolution in [MINUTE_SECONDS, HOUR_SECONDS] {
        transaction.execute(
            "INSERT INTO metric_rollups (\
                bucket_start, bucket_seconds, transport, bytes_in, bytes_out, reconnects, handshake_errors\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(bucket_start, bucket_seconds, transport) DO UPDATE SET \
                bytes_in = metric_rollups.bytes_in + excluded.bytes_in, \
                bytes_out = metric_rollups.bytes_out + excluded.bytes_out, \
                reconnects = metric_rollups.reconnects + excluded.reconnects, \
                handshake_errors = metric_rollups.handshake_errors + excluded.handshake_errors",
            params![
                align_bucket(observed_at.timestamp(), resolution),
                resolution,
                transport.as_str(),
                sqlite_counter(totals.bytes_in, "bytes_in")?,
                sqlite_counter(totals.bytes_out, "bytes_out")?,
                sqlite_counter(totals.reconnects, "reconnects")?,
                sqlite_counter(totals.handshake_errors, "handshake_errors")?,
            ],
        )?;
    }
    Ok(())
}

fn align_bucket(timestamp: i64, seconds: i64) -> i64 {
    timestamp.div_euclid(seconds) * seconds
}

fn reset_delta(current: u64, previous: Option<u64>) -> u64 {
    match previous {
        Some(previous) if current >= previous => current - previous,
        Some(_) => current,
        None => current,
    }
}

fn range_start(range: MetricRange, now: DateTime<Utc>) -> Result<DateTime<Utc>> {
    now.checked_sub_signed(range.duration())
        .ok_or(Error::InvalidMetricRange)
}

fn bits_per_second(bytes: u64, seconds: u64) -> u64 {
    if seconds == 0 {
        return 0;
    }
    u64::try_from((u128::from(bytes) * 8) / u128::from(seconds)).unwrap_or(u64::MAX)
}

fn counter(value: i64, field: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::IntegerOverflow { field })
}

fn sqlite_counter(value: u64, field: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::IntegerOverflow { field })
}

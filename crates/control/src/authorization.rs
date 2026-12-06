use crate::{
    db::{format_timestamp, parse_timestamp, query_user},
    ControlDb, ControlSessionId, DataPlaneEventCounters, Error, EventCounters, MetricsService,
    Result, User, UserId,
};
use bearnet_control_client::{
    AuthorizationDecision, DenyReason, Heartbeat, OpenSession, SessionQuota,
};
use bearnet_protocol::ProfileId;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::sync::Arc;
use uuid::Uuid;

const CONTROL_SESSION_LEASE_SECONDS: i64 = 20;

fn session_quota(user: &User) -> SessionQuota {
    SessionQuota {
        limit_bytes: user.quota_bytes,
        used_bytes: user.used_bytes,
    }
}

#[derive(Clone)]
pub struct AuthorizationService {
    db: Arc<ControlDb>,
    metrics: MetricsService,
}

struct StoredSession {
    profile_id: ProfileId,
    user_id: UserId,
    closed_at: Option<String>,
    close_request_id: Option<Uuid>,
    last_heartbeat_at: DateTime<Utc>,
}

struct AccountingReceipt {
    control_session_id: ControlSessionId,
    operation: String,
    ip_bytes_in_delta: u64,
    ip_bytes_out_delta: u64,
}

impl AuthorizationService {
    pub fn new(db: Arc<ControlDb>) -> Self {
        let metrics = MetricsService::new(Arc::clone(&db));
        Self { db, metrics }
    }

    pub fn record_events(&self, counters: DataPlaneEventCounters) -> Result<()> {
        self.metrics.record_events(EventCounters {
            source_id: counters.source_id,
            transport: counters.transport,
            observed_at: Utc::now(),
            reconnects: counters.reconnects,
            handshake_errors: counters.handshake_errors,
        })
    }

    pub fn open(&self, request: OpenSession) -> Result<AuthorizationDecision> {
        validate_request_id(request.request_id)?;
        let now = Utc::now();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((profile_id, user_id, control_session_id, closed_at, termination, transport)) =
            transaction
                .query_row(
                    "SELECT profile_id, user_id, id, closed_at, termination, transport \
                 FROM control_sessions WHERE open_request_id = ?1",
                    [request.request_id.to_string()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, Option<String>>(4)?,
                            row.get::<_, String>(5)?,
                        ))
                    },
                )
                .optional()?
        {
            if profile_id != request.profile_id.0.to_string()
                || transport != request.transport.as_str()
            {
                return Err(Error::ControlRequestConflict);
            }
            if closed_at.is_some() {
                return Ok(denied(terminal_denial_reason(termination.as_deref())));
            }
            let user_id = UserId(parse_uuid(&user_id)?);
            let user = query_user(&transaction, user_id)?;
            let revoked = profile_revoked(&transaction, request.profile_id)?;
            if let Some(reason) = denial_reason(&user, revoked, now) {
                return Ok(denied(reason));
            }
            return Ok(AuthorizationDecision::Allowed {
                control_session_id: ControlSessionId(parse_uuid(&control_session_id)?),
                user_id,
                quota: Some(session_quota(&user)),
            });
        }
        let association = transaction
            .query_row(
                "SELECT user_id, revoked_at FROM profiles WHERE id = ?1",
                [request.profile_id.0.to_string()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        let Some((stored_user_id, revoked_at)) = association else {
            return Ok(denied(DenyReason::Revoked));
        };
        let user_id = UserId(parse_uuid(&stored_user_id)?);
        let user = query_user(&transaction, user_id)?;
        reap_expired_sessions(&transaction, user_id, now)?;
        if let Some(reason) = denial_reason(&user, revoked_at.is_some(), now) {
            transaction.commit()?;
            return Ok(denied(reason));
        }
        let active = transaction.query_row(
            "SELECT count(*) FROM control_sessions WHERE user_id = ?1 AND closed_at IS NULL",
            [user_id.0.to_string()],
            |row| row.get::<_, i64>(0),
        )?;
        if active >= i64::from(user.max_sessions) {
            transaction.commit()?;
            return Ok(denied(DenyReason::SessionLimit));
        }
        let control_session_id = ControlSessionId(Uuid::new_v4());
        transaction.execute(
            "INSERT INTO control_sessions (\
                id, open_request_id, profile_id, user_id, started_at, last_heartbeat_at, ip_bytes_in, ip_bytes_out, transport\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)",
            params![
                control_session_id.0.to_string(),
                request.request_id.to_string(),
                request.profile_id.0.to_string(),
                user_id.0.to_string(),
                format_timestamp(now),
                format_timestamp(now),
                request.transport.as_str(),
            ],
        )?;
        transaction.commit()?;
        Ok(AuthorizationDecision::Allowed {
            control_session_id,
            user_id,
            quota: Some(session_quota(&user)),
        })
    }

    pub fn heartbeat(&self, request: Heartbeat) -> Result<AuthorizationDecision> {
        validate_request_id(request.request_id)?;
        let now = Utc::now();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(session) = stored_session(&transaction, request.control_session_id)? else {
            return Ok(denied(DenyReason::Revoked));
        };
        if session.closed_at.is_some() {
            return Ok(denied(DenyReason::Revoked));
        }
        if lease_expired(session.last_heartbeat_at, now) {
            close_expired_lease(&transaction, request.control_session_id, now)?;
            transaction.commit()?;
            return Ok(denied(DenyReason::Revoked));
        }
        if let Some(receipt) = accounting_receipt(&transaction, request.request_id)? {
            ensure_receipt(&receipt, &request, "heartbeat")?;
        } else {
            apply_accounting(&transaction, &request, "heartbeat")?;
        }
        transaction.execute(
            "UPDATE control_sessions SET last_heartbeat_at = ?2 WHERE id = ?1",
            params![
                request.control_session_id.0.to_string(),
                format_timestamp(now)
            ],
        )?;
        let user = query_user(&transaction, session.user_id)?;
        let revoked = profile_revoked(&transaction, session.profile_id)?;
        if let Some(reason) = denial_reason(&user, revoked, now) {
            terminate_sessions(&transaction, &session, reason, now)?;
            transaction.commit()?;
            return Ok(denied(reason));
        }
        transaction.commit()?;
        Ok(AuthorizationDecision::Allowed {
            control_session_id: request.control_session_id,
            user_id: session.user_id,
            quota: Some(session_quota(&user)),
        })
    }

    pub fn close(&self, request: Heartbeat) -> Result<()> {
        validate_request_id(request.request_id)?;
        let now = Utc::now();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(session) = stored_session(&transaction, request.control_session_id)? else {
            return Err(Error::ControlSessionNotFound);
        };
        if session.closed_at.is_some() {
            if session.close_request_id == Some(request.request_id) {
                return Ok(());
            }
            return Err(Error::ControlSessionClosed);
        }
        if let Some(receipt) = accounting_receipt(&transaction, request.request_id)? {
            ensure_receipt(&receipt, &request, "close")?;
        } else {
            apply_accounting(&transaction, &request, "close")?;
        }
        transaction.execute(
            "UPDATE control_sessions \
             SET closed_at = ?2, close_request_id = ?3, termination = 'closed' WHERE id = ?1",
            params![
                request.control_session_id.0.to_string(),
                format_timestamp(now),
                request.request_id.to_string(),
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }
}

fn stored_session(connection: &Connection, id: ControlSessionId) -> Result<Option<StoredSession>> {
    connection
        .query_row(
            "SELECT profile_id, user_id, closed_at, close_request_id, last_heartbeat_at \
             FROM control_sessions WHERE id = ?1",
            [id.0.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?
        .map(
            |(profile_id, user_id, closed_at, close_request_id, last_heartbeat_at)| {
                Ok(StoredSession {
                    profile_id: ProfileId(parse_uuid(&profile_id)?),
                    user_id: UserId(parse_uuid(&user_id)?),
                    closed_at,
                    close_request_id: close_request_id
                        .map(|value| parse_uuid(&value))
                        .transpose()?,
                    last_heartbeat_at: parse_timestamp(&last_heartbeat_at, 4)?,
                })
            },
        )
        .transpose()
}

fn accounting_receipt(
    connection: &Connection,
    request_id: Uuid,
) -> Result<Option<AccountingReceipt>> {
    connection
        .query_row(
            "SELECT control_session_id, operation, ip_bytes_in_delta, ip_bytes_out_delta \
             FROM session_accounting WHERE request_id = ?1",
            [request_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?
        .map(|(session, operation, bytes_in, bytes_out)| {
            Ok(AccountingReceipt {
                control_session_id: ControlSessionId(parse_uuid(&session)?),
                operation,
                ip_bytes_in_delta: u64::try_from(bytes_in)
                    .map_err(|_| Error::ControlRequestConflict)?,
                ip_bytes_out_delta: u64::try_from(bytes_out)
                    .map_err(|_| Error::ControlRequestConflict)?,
            })
        })
        .transpose()
}

fn ensure_receipt(receipt: &AccountingReceipt, request: &Heartbeat, operation: &str) -> Result<()> {
    if receipt.control_session_id != request.control_session_id
        || receipt.operation != operation
        || receipt.ip_bytes_in_delta != request.ip_bytes_in_delta
        || receipt.ip_bytes_out_delta != request.ip_bytes_out_delta
    {
        return Err(Error::ControlRequestConflict);
    }
    Ok(())
}

fn apply_accounting(
    transaction: &Transaction<'_>,
    request: &Heartbeat,
    operation: &str,
) -> Result<()> {
    let bytes_in = sqlite_counter(request.ip_bytes_in_delta)?;
    let bytes_out = sqlite_counter(request.ip_bytes_out_delta)?;
    let total = request
        .ip_bytes_in_delta
        .checked_add(request.ip_bytes_out_delta)
        .ok_or(Error::IntegerOverflow { field: "ip_bytes" })?;
    let total = sqlite_counter(total)?;
    transaction.execute(
        "INSERT INTO session_accounting (\
            request_id, control_session_id, operation, ip_bytes_in_delta, ip_bytes_out_delta\
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            request.request_id.to_string(),
            request.control_session_id.0.to_string(),
            operation,
            bytes_in,
            bytes_out,
        ],
    )?;
    transaction.execute(
        "INSERT INTO profile_usage (profile_id, used_bytes) \
         SELECT profile_id, ?2 FROM control_sessions WHERE id = ?1 \
         ON CONFLICT(profile_id) DO UPDATE SET used_bytes = used_bytes + excluded.used_bytes",
        params![request.control_session_id.0.to_string(), total],
    )?;
    let updated = transaction.execute(
        "UPDATE control_sessions \
         SET ip_bytes_in = ip_bytes_in + ?2, ip_bytes_out = ip_bytes_out + ?3 WHERE id = ?1",
        params![
            request.control_session_id.0.to_string(),
            bytes_in,
            bytes_out
        ],
    )?;
    if updated == 0 {
        return Err(Error::ControlSessionNotFound);
    }
    Ok(())
}

fn lease_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - ChronoDuration::seconds(CONTROL_SESSION_LEASE_SECONDS)
}

fn lease_expired(last_heartbeat_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    last_heartbeat_at <= lease_cutoff(now)
}

fn reap_expired_sessions(
    transaction: &Transaction<'_>,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<()> {
    let expired = transaction
        .prepare(
            "SELECT id FROM control_sessions \
             WHERE user_id = ?1 AND closed_at IS NULL AND last_heartbeat_at <= ?2",
        )?
        .query_map(
            params![user_id.0.to_string(), format_timestamp(lease_cutoff(now))],
            |row| row.get::<_, String>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for id in expired {
        close_expired_lease(transaction, ControlSessionId(parse_uuid(&id)?), now)?;
    }
    Ok(())
}

fn close_expired_lease(
    transaction: &Transaction<'_>,
    control_session_id: ControlSessionId,
    now: DateTime<Utc>,
) -> Result<()> {
    transaction.execute(
        "UPDATE control_sessions \
         SET closed_at = ?2, close_request_id = ?3, termination = 'expired' \
         WHERE id = ?1 AND closed_at IS NULL",
        params![
            control_session_id.0.to_string(),
            format_timestamp(now),
            Uuid::new_v4().to_string(),
        ],
    )?;
    Ok(())
}

fn terminate_sessions(
    transaction: &Transaction<'_>,
    session: &StoredSession,
    reason: DenyReason,
    now: DateTime<Utc>,
) -> Result<()> {
    let scope = match reason {
        DenyReason::Revoked => "profile_id",
        DenyReason::Disabled | DenyReason::Expired | DenyReason::QuotaExceeded => "user_id",
        DenyReason::SessionLimit => return Ok(()),
    };
    let id = match scope {
        "profile_id" => session.profile_id.0.to_string(),
        _ => session.user_id.0.to_string(),
    };
    let sessions = transaction
        .prepare(&format!(
            "SELECT id FROM control_sessions WHERE {scope} = ?1 AND closed_at IS NULL"
        ))?
        .query_map([id.clone()], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for control_session_id in sessions {
        transaction.execute(
            "UPDATE control_sessions \
             SET closed_at = ?2, close_request_id = ?3, termination = ?4 \
             WHERE id = ?1 AND closed_at IS NULL",
            params![
                control_session_id,
                format_timestamp(now),
                Uuid::new_v4().to_string(),
                reason.as_str(),
            ],
        )?;
    }
    Ok(())
}

fn profile_revoked(connection: &Connection, profile_id: ProfileId) -> Result<bool> {
    Ok(connection
        .query_row(
            "SELECT revoked_at IS NOT NULL FROM profiles WHERE id = ?1",
            [profile_id.0.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(true))
}

fn denial_reason(user: &User, profile_revoked: bool, now: DateTime<Utc>) -> Option<DenyReason> {
    if !user.enabled {
        Some(DenyReason::Disabled)
    } else if profile_revoked {
        Some(DenyReason::Revoked)
    } else if user.expires_at.is_some_and(|expires| expires <= now) {
        Some(DenyReason::Expired)
    } else if user
        .quota_bytes
        .is_some_and(|quota| user.used_bytes >= quota)
    {
        Some(DenyReason::QuotaExceeded)
    } else {
        None
    }
}

fn validate_request_id(request_id: Uuid) -> Result<()> {
    if request_id.is_nil() {
        Err(Error::InvalidControlRequest)
    } else {
        Ok(())
    }
}

fn sqlite_counter(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::IntegerOverflow { field: "ip_bytes" })
}

fn parse_uuid(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value).map_err(|_| Error::InvalidControlRequest)
}

fn terminal_denial_reason(termination: Option<&str>) -> DenyReason {
    match termination {
        Some("disabled") => DenyReason::Disabled,
        Some("expired") => DenyReason::Expired,
        Some("quota_exceeded") => DenyReason::QuotaExceeded,
        _ => DenyReason::Revoked,
    }
}

fn denied(reason: DenyReason) -> AuthorizationDecision {
    AuthorizationDecision::Denied { reason }
}

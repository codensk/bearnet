use bearnet_control::{
    AuthorizationDecision, AuthorizationService, ControlDb, ControlSessionId, Heartbeat,
    MetricRange, MetricsService, NewUser, OpenSession, ProfileService, ProfileServiceConfig,
    RetentionService, SessionTransport, DEFAULT_RETENTION_DAYS,
};
use bearnet_protocol::{IdentityKeyPair, ProfileId};
use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::params;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use uuid::Uuid;

struct Fixture {
    _directory: TempDir,
    path: PathBuf,
    db: Arc<ControlDb>,
    profiles: ProfileService,
    user_id: bearnet_control::UserId,
}

fn fixture() -> Fixture {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let user_id = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: None,
            quota_bytes: Some(10_000),
            max_sessions: 2,
        })
        .unwrap()
        .id;
    let profiles = ProfileService::new(
        Arc::clone(&db),
        ProfileServiceConfig::new(
            IdentityKeyPair::from_private(vec![0x53; 32])
                .unwrap()
                .public_key(),
            "192.0.2.53:51820",
            directory.path().join("runtime.json"),
        ),
    )
    .unwrap();
    Fixture {
        _directory: directory,
        path,
        db,
        profiles,
        user_id,
    }
}

fn open(profile_id: ProfileId) -> OpenSession {
    OpenSession {
        profile_id,
        request_id: Uuid::new_v4(),
        transport: SessionTransport::Udp,
    }
}

fn allowed(decision: AuthorizationDecision) -> ControlSessionId {
    match decision {
        AuthorizationDecision::Allowed {
            control_session_id, ..
        } => control_session_id,
        denied => panic!("expected authorization, got {denied:?}"),
    }
}

fn used_bytes(fixture: &Fixture) -> u64 {
    fixture
        .db
        .list_users()
        .unwrap()
        .into_iter()
        .find(|user| user.id == fixture.user_id)
        .unwrap()
        .used_bytes
}

#[test]
fn retention_rejects_zero_and_overflow_and_defaults_to_thirty_days() {
    let fixture = fixture();
    assert!(RetentionService::new(Arc::clone(&fixture.db), 0).is_err());
    assert!(RetentionService::new(Arc::clone(&fixture.db), u64::MAX).is_err());
    let retention = RetentionService::with_default_retention(Arc::clone(&fixture.db));
    assert_eq!(DEFAULT_RETENTION_DAYS, 30);
    assert_eq!(retention.retention_days(), 30);
}

#[test]
fn cleanup_preserves_live_receipts_and_committed_quota_after_ended_session_delete() {
    let fixture = fixture();
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let live_open = open(profile.id);
    let live = allowed(authorization.open(live_open.clone()).unwrap());
    let live_heartbeat = Heartbeat {
        control_session_id: live,
        request_id: Uuid::new_v4(),
        ip_bytes_in_delta: 40,
        ip_bytes_out_delta: 60,
    };
    assert!(matches!(
        authorization.heartbeat(live_heartbeat.clone()).unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    let ended = allowed(authorization.open(open(profile.id)).unwrap());
    authorization
        .close(Heartbeat {
            control_session_id: ended,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 10,
            ip_bytes_out_delta: 20,
        })
        .unwrap();
    assert_eq!(used_bytes(&fixture), 130);

    let now = Utc::now();
    let old = now - ChronoDuration::days(31);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET started_at = ?2 WHERE id = ?1",
            params![live.0.to_string(), old.to_rfc3339()],
        )
        .unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET started_at = ?2, closed_at = ?2 WHERE id = ?1",
            params![ended.0.to_string(), old.to_rfc3339()],
        )
        .unwrap();
    drop(connection);
    let retention = RetentionService::with_default_retention(Arc::clone(&fixture.db));
    let report = retention.run_once(now).unwrap();
    assert_eq!(report.sessions_deleted, 1);
    assert_eq!(used_bytes(&fixture), 130);

    assert!(matches!(
        authorization.heartbeat(live_heartbeat.clone()).unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    assert_eq!(used_bytes(&fixture), 130);
    assert_eq!(
        allowed(authorization.open(live_open).unwrap()),
        live,
        "the retained live open idempotency row remains authoritative"
    );
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let live_receipts: i64 = connection
        .query_row(
            "SELECT count(*) FROM session_accounting WHERE control_session_id = ?1",
            [live.0.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(live_receipts, 1);
    let ended_rows: i64 = connection
        .query_row(
            "SELECT count(*) FROM control_sessions WHERE id = ?1",
            [ended.0.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ended_rows, 0);
}

#[test]
fn cleanup_is_bounded_and_repeatable_for_sessions_and_both_rollup_resolutions() {
    let fixture = fixture();
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let now = Utc::now();
    let old = now - ChronoDuration::days(31);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    for index in 0..205 {
        let id = Uuid::new_v4();
        connection
            .execute(
                "INSERT INTO control_sessions (\
                    id, open_request_id, profile_id, user_id, started_at, last_heartbeat_at, \
                    closed_at, close_request_id, ip_bytes_in, ip_bytes_out, termination, transport\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5, ?6, 1, 2, 'closed', 'https')",
                params![
                    id.to_string(),
                    Uuid::new_v4().to_string(),
                    profile.id.0.to_string(),
                    fixture.user_id.0.to_string(),
                    old.to_rfc3339(),
                    Uuid::new_v4().to_string(),
                ],
            )
            .unwrap();
        if index < 150 {
            connection
                .execute(
                    "INSERT INTO metric_rollups (\
                        bucket_start, bucket_seconds, transport, bytes_in, bytes_out, reconnects, handshake_errors\
                     ) VALUES (?1, 60, 'udp', 1, 2, 0, 0)",
                    [old.timestamp() - index * 60],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO metric_rollups (\
                        bucket_start, bucket_seconds, transport, bytes_in, bytes_out, reconnects, handshake_errors\
                     ) VALUES (?1, 3600, 'udp', 1, 2, 0, 0)",
                    [old.timestamp() - index * 3_600],
                )
                .unwrap();
        }
    }
    drop(connection);
    let retention = RetentionService::with_default_retention(Arc::clone(&fixture.db));

    let first = retention.run_once(now).unwrap();
    assert_eq!(first.sessions_deleted, 100);
    assert_eq!(first.rollups_deleted, 100);
    assert!(first.has_more);
    let second = retention.run_once(now).unwrap();
    assert_eq!(second.sessions_deleted, 100);
    assert_eq!(second.rollups_deleted, 100);
    assert!(second.has_more);
    let third = retention.run_once(now).unwrap();
    assert_eq!(third.sessions_deleted, 5);
    assert_eq!(third.rollups_deleted, 100);
    assert!(!third.has_more);
    let fourth = retention.run_once(now).unwrap();
    assert_eq!(fourth.sessions_deleted, 0);
    assert_eq!(fourth.rollups_deleted, 0);
    assert!(!fourth.has_more);
    assert_eq!(used_bytes(&fixture), 0);

    let metrics = MetricsService::new(Arc::clone(&fixture.db));
    assert!(metrics
        .timeseries(MetricRange::ThirtyDays, now)
        .unwrap()
        .points
        .is_empty());
}

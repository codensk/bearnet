use bearnet_control::internal_api;
use bearnet_control::{
    AuthorizationDecision, AuthorizationService, ControlDb, ControlSessionId, DenyReason,
    Heartbeat, NewUser, OpenSession, ProfileService, ProfileServiceConfig, UserId,
};
use bearnet_protocol::{IdentityKeyPair, ProfileId};
use chrono::{Duration, SecondsFormat, Utc};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "internal-test-token-with-at-least-32-bytes";

struct Fixture {
    _directory: TempDir,
    path: PathBuf,
    db: Arc<ControlDb>,
    profiles: ProfileService,
    user_id: UserId,
}

fn fixture(mut user: NewUser) -> Fixture {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let runtime = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    if user.name.is_empty() {
        user.name = "Alice".to_owned();
    }
    let user_id = db.create_user(user).unwrap().id;
    let profiles = ProfileService::new(
        Arc::clone(&db),
        ProfileServiceConfig::new(
            IdentityKeyPair::from_private(vec![0x47; 32])
                .unwrap()
                .public_key(),
            "192.0.2.47:51820",
            runtime,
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

fn user(name: &str, quota_bytes: Option<u64>, max_sessions: u32) -> NewUser {
    NewUser {
        name: name.to_owned(),
        expires_at: None,
        quota_bytes,
        max_sessions,
    }
}

fn open(profile_id: ProfileId) -> OpenSession {
    OpenSession {
        profile_id,
        request_id: Uuid::new_v4(),
        transport: bearnet_control::SessionTransport::Udp,
    }
}

fn allowed(decision: AuthorizationDecision) -> (ControlSessionId, UserId) {
    match decision {
        AuthorizationDecision::Allowed {
            control_session_id,
            user_id,
            ..
        } => (control_session_id, user_id),
        denied => panic!("expected authorization, got {denied:?}"),
    }
}

fn denied(decision: AuthorizationDecision) -> DenyReason {
    match decision {
        AuthorizationDecision::Denied { reason } => reason,
        allowed => panic!("expected denial, got {allowed:?}"),
    }
}

fn used_bytes(db: &ControlDb, user_id: UserId) -> u64 {
    db.list_users()
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.id == user_id)
        .unwrap()
        .used_bytes
}

#[test]
fn concurrent_opens_enforce_one_cap_across_profiles_and_retry_returns_the_same_session() {
    let fixture = fixture(user("Alice", None, 2));
    let first = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let second = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let barrier = Arc::new(Barrier::new(3));
    let workers: Vec<_> = (0..3)
        .map(|index| {
            let path = fixture.path.clone();
            let profile_id = if index == 1 { second.id } else { first.id };
            let user_id = fixture.user_id;
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let db = Arc::new(ControlDb::open(path).unwrap());
                let authorization = AuthorizationService::new(db);
                let request = open(profile_id);
                barrier.wait();
                let decision = authorization.open(request.clone()).unwrap();
                (request, decision, user_id)
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    let allowed_results: Vec<_> = results
        .iter()
        .filter(|(_, decision, _)| matches!(decision, AuthorizationDecision::Allowed { .. }))
        .collect();
    assert_eq!(allowed_results.len(), 2);
    assert_eq!(
        results
            .iter()
            .filter(|(_, decision, _)| {
                matches!(
                    decision,
                    AuthorizationDecision::Denied {
                        reason: DenyReason::SessionLimit
                    }
                )
            })
            .count(),
        1
    );
    for (_, decision, user_id) in &results {
        if let AuthorizationDecision::Allowed {
            user_id: actual, ..
        } = decision
        {
            assert_eq!(actual, user_id);
        }
    }

    let db = Arc::new(ControlDb::open(&fixture.path).unwrap());
    let authorization = AuthorizationService::new(db);
    let original = allowed_results[0];
    let retried = authorization.open(original.0.clone()).unwrap();
    assert_eq!(retried, original.1.clone());

    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let active: i64 = connection
        .query_row(
            "SELECT count(*) FROM control_sessions WHERE closed_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active, 2);
}

#[test]
fn delayed_heartbeat_expires_its_own_lease_before_accounting_or_open_reconciliation() {
    let fixture = fixture(user("Alice", None, 1));
    let first = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let second = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let (orphaned, _) = allowed(authorization.open(open(first.id)).unwrap());
    authorization
        .heartbeat(Heartbeat {
            control_session_id: orphaned,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 5,
            ip_bytes_out_delta: 0,
        })
        .unwrap();
    let old = (Utc::now() - Duration::seconds(21)).to_rfc3339_opts(SecondsFormat::Micros, true);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET started_at = ?2, last_heartbeat_at = ?2 WHERE id = ?1",
            rusqlite::params![orphaned.0.to_string(), old],
        )
        .unwrap();
    drop(connection);

    let delayed = delayed_decision(&authorization, orphaned);
    assert_eq!(denied(delayed), DenyReason::Revoked);
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 5);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let termination: String = connection
        .query_row(
            "SELECT termination FROM control_sessions WHERE id = ?1",
            [orphaned.0.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(termination, "expired");
    drop(connection);
    assert!(matches!(
        authorization.open(open(second.id)).unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
}

fn delayed_decision(
    authorization: &AuthorizationService,
    control_session_id: ControlSessionId,
) -> AuthorizationDecision {
    authorization
        .heartbeat(Heartbeat {
            control_session_id,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 100,
            ip_bytes_out_delta: 100,
        })
        .unwrap()
}

#[test]
fn orphaned_session_lease_recovers_shared_cap_after_service_reopen_without_resurrecting_it() {
    let fixture = fixture(user("Alice", None, 1));
    let first = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let second = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let (orphaned, _) = allowed(authorization.open(open(first.id)).unwrap());
    assert!(matches!(
        authorization
            .heartbeat(Heartbeat {
                control_session_id: orphaned,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: 5,
                ip_bytes_out_delta: 0,
            })
            .unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));

    // Simulate a dead data plane after its last committed batch; no close arrives.
    let old = (Utc::now() - Duration::seconds(21)).to_rfc3339_opts(SecondsFormat::Micros, true);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET started_at = ?2, last_heartbeat_at = ?2 WHERE id = ?1",
            rusqlite::params![orphaned.0.to_string(), old],
        )
        .unwrap();
    drop(connection);
    drop(authorization);

    let reopened_db = Arc::new(ControlDb::open(&fixture.path).unwrap());
    let reopened = AuthorizationService::new(reopened_db);
    let (replacement, _) = allowed(reopened.open(open(second.id)).unwrap());

    let delayed = reopened
        .heartbeat(Heartbeat {
            control_session_id: orphaned,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 100,
            ip_bytes_out_delta: 100,
        })
        .unwrap();
    assert_eq!(denied(delayed), DenyReason::Revoked);
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 5);

    assert!(matches!(
        reopened
            .heartbeat(Heartbeat {
                control_session_id: replacement,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: 7,
                ip_bytes_out_delta: 11,
            })
            .unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 23);

    // A recent heartbeat, not the original start time, keeps a healthy session leased.
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET started_at = ?2 WHERE id = ?1",
            rusqlite::params![replacement.0.to_string(), old],
        )
        .unwrap();
    drop(connection);
    assert_eq!(
        denied(reopened.open(open(first.id)).unwrap()),
        DenyReason::SessionLimit
    );
}

#[test]
fn disabled_expired_exhausted_and_revoked_profiles_cannot_open() {
    let disabled = fixture(user("Disabled", None, 1));
    let disabled_profile = disabled.profiles.create(disabled.user_id).unwrap().profile;
    disabled.db.disable_user(disabled.user_id).unwrap();
    let authorization = AuthorizationService::new(Arc::clone(&disabled.db));
    assert_eq!(
        denied(authorization.open(open(disabled_profile.id)).unwrap()),
        DenyReason::Disabled
    );

    let mut expired_user = user("Expired", None, 1);
    expired_user.expires_at = Some(Utc::now() - Duration::seconds(1));
    let expired = fixture(expired_user);
    let expired_profile = expired.profiles.create(expired.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&expired.db));
    assert_eq!(
        denied(authorization.open(open(expired_profile.id)).unwrap()),
        DenyReason::Expired
    );

    let exhausted = fixture(user("Exhausted", Some(0), 1));
    let exhausted_profile = exhausted
        .profiles
        .create(exhausted.user_id)
        .unwrap()
        .profile;
    let authorization = AuthorizationService::new(Arc::clone(&exhausted.db));
    assert_eq!(
        denied(authorization.open(open(exhausted_profile.id)).unwrap()),
        DenyReason::QuotaExceeded
    );

    let revoked = fixture(user("Revoked", None, 1));
    let revoked_profile = revoked.profiles.create(revoked.user_id).unwrap().profile;
    revoked.profiles.revoke(revoked_profile.id).unwrap();
    let authorization = AuthorizationService::new(Arc::clone(&revoked.db));
    assert_eq!(
        denied(authorization.open(open(revoked_profile.id)).unwrap()),
        DenyReason::Revoked
    );
}

#[test]
fn heartbeat_rechecks_authorization_and_records_the_terminal_reason() {
    let fixture = fixture(user("Alice", None, 4));
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let (session, _) = allowed(authorization.open(open(profile.id)).unwrap());
    fixture.db.disable_user(fixture.user_id).unwrap();

    let decision = authorization
        .heartbeat(Heartbeat {
            control_session_id: session,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 7,
            ip_bytes_out_delta: 11,
        })
        .unwrap();

    assert_eq!(denied(decision), DenyReason::Disabled);
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 18);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let (closed_at, termination): (String, String) = connection
        .query_row(
            "SELECT closed_at, termination FROM control_sessions WHERE id = ?1",
            [session.0.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert!(!closed_at.is_empty());
    assert_eq!(termination, "disabled");
}

#[test]
fn open_retries_deny_terminal_sessions_after_disable_quota_and_revocation() {
    for expected in [
        DenyReason::Disabled,
        DenyReason::QuotaExceeded,
        DenyReason::Revoked,
    ] {
        let quota = (expected == DenyReason::QuotaExceeded).then_some(5);
        let fixture = fixture(user(&format!("{expected:?}"), quota, 1));
        let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
        let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
        let request = open(profile.id);
        let (session, _) = allowed(authorization.open(request.clone()).unwrap());
        match expected {
            DenyReason::Disabled => fixture.db.disable_user(fixture.user_id).unwrap(),
            DenyReason::Revoked => {
                fixture.profiles.revoke(profile.id).unwrap();
            }
            DenyReason::QuotaExceeded => {}
            _ => unreachable!(),
        }
        let terminal = authorization
            .heartbeat(Heartbeat {
                control_session_id: session,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: if quota.is_some() { 5 } else { 0 },
                ip_bytes_out_delta: 0,
            })
            .unwrap();
        assert_eq!(denied(terminal), expected);

        let retried = authorization.open(request).unwrap();
        assert_eq!(denied(retried), expected);
        let connection = rusqlite::Connection::open(&fixture.path).unwrap();
        let sessions: i64 = connection
            .query_row("SELECT count(*) FROM control_sessions", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(sessions, 1);
    }
}

#[test]
fn heartbeat_after_close_is_rejected_even_when_the_session_id_is_known() {
    let fixture = fixture(user("Alice", None, 1));
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let (session, _) = allowed(authorization.open(open(profile.id)).unwrap());
    authorization
        .close(Heartbeat {
            control_session_id: session,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 0,
            ip_bytes_out_delta: 0,
        })
        .unwrap();

    let decision = authorization
        .heartbeat(Heartbeat {
            control_session_id: session,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 100,
            ip_bytes_out_delta: 100,
        })
        .unwrap();

    assert_eq!(denied(decision), DenyReason::Revoked);
    assert_eq!(used_bytes(&fixture.db, fixture.user_id), 0);
}

async fn api_request(
    app: &axum::Router,
    peer: Option<SocketAddr>,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/internal/v1/sessions/open")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut request = builder
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn internal_api_requires_a_loopback_peer_and_the_service_token() {
    let fixture = fixture(user("Alice", None, 1));
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = Arc::new(AuthorizationService::new(Arc::clone(&fixture.db)));
    let app = internal_api::router(authorization, TOKEN.to_owned());
    let body =
        json!({"profile_id": profile.id.0, "request_id": Uuid::new_v4(), "transport": "udp"});
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 12345));
    let public = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 12345));

    assert_eq!(
        api_request(&app, None, Some(TOKEN), body.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api_request(&app, Some(public), Some(TOKEN), body.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api_request(&app, Some(loopback), Some("wrong-token"), body.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, response) = api_request(&app, Some(loopback), Some(TOKEN), body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["decision"], "allowed");
}

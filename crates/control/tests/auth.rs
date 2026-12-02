use bearnet_control::{
    AdminAuthService, AdminSession, BootstrapConfirmRequest, ControlDb, Error, LoginRequest,
};
use chrono::{DateTime, Utc};
use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha1::Sha1;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use tempfile::{tempdir, TempDir};

const NEW_PASSWORD: &str = "new correct horse battery staple";

fn database() -> (TempDir, PathBuf, Arc<ControlDb>) {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    (directory, path, db)
}

fn service() -> (TempDir, PathBuf, Arc<AdminAuthService>) {
    let (directory, path, db) = database();
    let service = Arc::new(AdminAuthService::new(db).unwrap());
    (directory, path, service)
}

fn totp_code(secret: &str, timestamp: DateTime<Utc>) -> String {
    let secret = BASE32.decode(secret.as_bytes()).unwrap();
    let step = u64::try_from(timestamp.timestamp()).unwrap() / 30;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&secret).unwrap();
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

fn wrong_totp(secret: &str) -> String {
    let now = Utc::now();
    let valid =
        [-30, 0, 30].map(|seconds| totp_code(secret, now + chrono::Duration::seconds(seconds)));
    (0..1_000_000)
        .map(|code| format!("{code:06}"))
        .find(|code| !valid.contains(code))
        .unwrap()
}

fn fresh_totp(secret: &str) -> String {
    totp_code(secret, Utc::now() + chrono::Duration::seconds(30))
}

fn confirm_request(
    bootstrap: &bearnet_control::BootstrapBegin,
    new_password: &str,
) -> BootstrapConfirmRequest {
    BootstrapConfirmRequest {
        bootstrap_token: bootstrap.bootstrap_token.clone(),
        password: bootstrap.password.clone(),
        new_password: new_password.to_owned(),
        totp: totp_code(&bootstrap.totp_secret, Utc::now()),
    }
}

struct ActiveAdmin {
    _directory: TempDir,
    path: PathBuf,
    service: Arc<AdminAuthService>,
    bootstrap: bearnet_control::BootstrapBegin,
}

fn active_admin() -> ActiveAdmin {
    let (directory, path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();
    service
        .bootstrap_confirm(confirm_request(&bootstrap, NEW_PASSWORD))
        .unwrap();
    ActiveAdmin {
        _directory: directory,
        path,
        service,
        bootstrap,
    }
}

fn login_request(password: &str, totp: &str) -> LoginRequest {
    LoginRequest {
        username: "admin".to_owned(),
        password: password.to_owned(),
        totp: totp.to_owned(),
    }
}

fn login_with_secret(service: &AdminAuthService, secret: &str) -> AdminSession {
    service
        .login(
            login_request(NEW_PASSWORD, &fresh_totp(secret)),
            IpAddr::from(Ipv4Addr::LOCALHOST),
        )
        .unwrap()
}

#[test]
fn bootstrap_confirm_hashes_credentials_and_activates_only_the_new_password() {
    let (_directory, path, service) = service();
    let bootstrap = service.bootstrap_begin("  Admin  ").unwrap();
    assert_eq!(bootstrap.username, "Admin");
    assert!(bootstrap.expires_at > Utc::now());
    assert!(bootstrap.expires_at <= Utc::now() + chrono::Duration::minutes(11));
    assert!(bootstrap.totp_uri.contains("otpauth://totp/BearNet:Admin"));

    let connection = Connection::open(&path).unwrap();
    let (initial_hash, stored_token, pending): (String, Vec<u8>, i64) = connection
        .query_row(
            "SELECT password_hash, bootstrap_token_hash, totp_pending FROM admins WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert!(initial_hash.starts_with("$argon2id$"));
    assert_ne!(initial_hash, bootstrap.password);
    assert_eq!(stored_token.len(), 32);
    assert_ne!(stored_token, bootstrap.bootstrap_token.as_bytes());
    assert_eq!(pending, 1);

    service
        .bootstrap_confirm(confirm_request(&bootstrap, NEW_PASSWORD))
        .unwrap();

    let (new_hash, consumed_token, pending): (String, Option<Vec<u8>>, i64) = connection
        .query_row(
            "SELECT password_hash, bootstrap_token_hash, totp_pending FROM admins WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert!(new_hash.starts_with("$argon2id$"));
    assert_ne!(new_hash, initial_hash);
    assert_ne!(new_hash, NEW_PASSWORD);
    assert!(consumed_token.is_none());
    assert_eq!(pending, 0);

    let code = totp_code(&bootstrap.totp_secret, Utc::now());
    assert!(matches!(
        service.login(
            login_request(&bootstrap.password, &code),
            IpAddr::from(Ipv4Addr::LOCALHOST)
        ),
        Err(Error::InvalidCredentials)
    ));
    let session = login_with_secret(&service, &bootstrap.totp_secret);
    assert_eq!(session.info.username, "Admin");
    assert!(!session.token.is_empty());
    assert!(!session.info.csrf_token.is_empty());
    assert!(session.info.expires_at > Utc::now());

    let stored_session: Vec<u8> = connection
        .query_row("SELECT token_hash FROM admin_sessions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(stored_session.len(), 32);
    assert_ne!(stored_session, session.token.as_bytes());
}

#[test]
fn replacement_password_is_required_before_totp_activation() {
    let (_directory, path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();

    assert!(matches!(
        service.bootstrap_confirm(confirm_request(&bootstrap, &bootstrap.password)),
        Err(Error::InvalidPassword)
    ));
    assert!(matches!(
        service.bootstrap_confirm(confirm_request(&bootstrap, "too short")),
        Err(Error::InvalidPassword)
    ));
    let pending: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT totp_pending FROM admins WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(pending, 1);

    service
        .bootstrap_confirm(confirm_request(&bootstrap, NEW_PASSWORD))
        .unwrap();
    let pending: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT totp_pending FROM admins WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(pending, 0);
}

#[test]
fn bootstrap_token_is_single_use_and_a_second_admin_cannot_be_created() {
    let active = active_admin();
    let replay = BootstrapConfirmRequest {
        bootstrap_token: active.bootstrap.bootstrap_token.clone(),
        password: NEW_PASSWORD.to_owned(),
        new_password: "another sufficiently long password".to_owned(),
        totp: totp_code(&active.bootstrap.totp_secret, Utc::now()),
    };

    assert!(matches!(
        active.service.bootstrap_confirm(replay),
        Err(Error::BootstrapConfirmationFailed)
    ));
    assert!(matches!(
        active.service.bootstrap_begin("second-admin"),
        Err(Error::BootstrapUnavailable)
    ));
    let count: i64 = Connection::open(&active.path)
        .unwrap()
        .query_row("SELECT count(*) FROM admins", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn expired_bootstrap_is_rejected_and_can_be_replaced_without_reusing_the_old_token() {
    let (_directory, path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE admins SET bootstrap_expires_at = '2000-01-01T00:00:00.000000Z' WHERE id = 1",
            [],
        )
        .unwrap();

    assert!(matches!(
        service.bootstrap_confirm(confirm_request(&bootstrap, NEW_PASSWORD)),
        Err(Error::BootstrapConfirmationFailed)
    ));
    let replacement = service.bootstrap_begin("admin").unwrap();
    assert_ne!(replacement.bootstrap_token, bootstrap.bootstrap_token);
    assert!(matches!(
        service.bootstrap_confirm(confirm_request(&bootstrap, NEW_PASSWORD)),
        Err(Error::BootstrapConfirmationFailed)
    ));
    service
        .bootstrap_confirm(confirm_request(&replacement, NEW_PASSWORD))
        .unwrap();
}

#[test]
fn wrong_username_password_and_totp_have_one_generic_login_error() {
    let active = active_admin();
    let code = totp_code(&active.bootstrap.totp_secret, Utc::now());
    let attempts = [
        LoginRequest {
            username: "missing".to_owned(),
            password: NEW_PASSWORD.to_owned(),
            totp: code.clone(),
        },
        login_request("definitely the wrong password", &code),
        login_request(NEW_PASSWORD, &wrong_totp(&active.bootstrap.totp_secret)),
    ];

    let mut rendered = Vec::new();
    for attempt in attempts {
        let error = active
            .service
            .login(attempt, IpAddr::from(Ipv4Addr::LOCALHOST))
            .err()
            .unwrap();
        assert!(matches!(error, Error::InvalidCredentials));
        rendered.push(error.to_string());
    }
    assert_eq!(rendered, vec!["authentication failed"; 3]);
}

#[test]
fn active_fixture_preserves_the_enrollment_replay_boundary() {
    let active = active_admin();
    let last_step: Option<i64> = Connection::open(&active.path)
        .unwrap()
        .query_row(
            "SELECT last_totp_step FROM admins WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(last_step.is_some());
}

#[test]
fn enrollment_code_cannot_be_replayed_for_login_and_a_fresh_step_succeeds() {
    let (_directory, _path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();
    let enrollment_code = totp_code(&bootstrap.totp_secret, Utc::now());
    service
        .bootstrap_confirm(BootstrapConfirmRequest {
            bootstrap_token: bootstrap.bootstrap_token,
            password: bootstrap.password,
            new_password: NEW_PASSWORD.to_owned(),
            totp: enrollment_code.clone(),
        })
        .unwrap();

    assert!(matches!(
        service.login(
            login_request(NEW_PASSWORD, &enrollment_code),
            IpAddr::from(Ipv4Addr::LOCALHOST)
        ),
        Err(Error::InvalidCredentials)
    ));
    let session = service.login(
        login_request(NEW_PASSWORD, &fresh_totp(&bootstrap.totp_secret)),
        IpAddr::from(Ipv4Addr::new(127, 0, 0, 2)),
    );
    assert!(session.is_ok());
}

#[test]
fn totp_replay_in_the_same_timestep_is_rejected() {
    let active = active_admin();
    let code = fresh_totp(&active.bootstrap.totp_secret);
    active
        .service
        .login(
            login_request(NEW_PASSWORD, &code),
            IpAddr::from(Ipv4Addr::LOCALHOST),
        )
        .unwrap();

    let replay = active.service.login(
        login_request(NEW_PASSWORD, &code),
        IpAddr::from(Ipv4Addr::new(127, 0, 0, 2)),
    );
    assert!(matches!(replay, Err(Error::InvalidCredentials)));
}

#[test]
fn expired_sessions_are_revoked_for_reads_and_csrf_checks() {
    let active = active_admin();
    let session = login_with_secret(&active.service, &active.bootstrap.totp_secret);
    Connection::open(&active.path)
        .unwrap()
        .execute(
            "UPDATE admin_sessions SET expires_at = '2000-01-01T00:00:00.000000Z'",
            [],
        )
        .unwrap();

    assert!(matches!(
        active.service.session(&session.token),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        active
            .service
            .authenticate_csrf(&session.token, &session.info.csrf_token),
        Err(Error::Unauthorized)
    ));
    let remaining: i64 = Connection::open(&active.path)
        .unwrap()
        .query_row("SELECT count(*) FROM admin_sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn logout_requires_csrf_and_revokes_the_server_side_session() {
    let active = active_admin();
    let session = login_with_secret(&active.service, &active.bootstrap.totp_secret);

    assert!(matches!(
        active
            .service
            .authenticate_csrf(&session.token, "wrong-csrf"),
        Err(Error::InvalidCsrf)
    ));
    assert!(matches!(
        active.service.logout(&session.token, "wrong-csrf"),
        Err(Error::InvalidCsrf)
    ));
    assert!(active.service.session(&session.token).is_ok());

    active
        .service
        .logout(&session.token, &session.info.csrf_token)
        .unwrap();
    assert!(matches!(
        active.service.session(&session.token),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        active
            .service
            .logout(&session.token, &session.info.csrf_token),
        Err(Error::Unauthorized)
    ));
}

#[test]
fn concurrent_bootstrap_has_exactly_one_winner() {
    let (_directory, path, service) = service();
    let barrier = Arc::new(Barrier::new(2));
    let workers: Vec<_> = ["first-admin", "second-admin"]
        .into_iter()
        .map(|username| {
            let service = Arc::clone(&service);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                service.bootstrap_begin(username)
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();

    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::BootstrapUnavailable)))
            .count(),
        1
    );
    let count: i64 = Connection::open(path)
        .unwrap()
        .query_row("SELECT count(*) FROM admins", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn concurrent_confirmation_consumes_the_pending_token_once() {
    let (_directory, path, first) = service();
    let second_db = Arc::new(ControlDb::open(&path).unwrap());
    second_db.migrate().unwrap();
    let second = Arc::new(AdminAuthService::new(second_db).unwrap());
    let bootstrap = first.bootstrap_begin("admin").unwrap();
    let code = totp_code(&bootstrap.totp_secret, Utc::now());
    let barrier = Arc::new(Barrier::new(2));

    let workers: Vec<_> = [first, second]
        .into_iter()
        .map(|service| {
            let barrier = Arc::clone(&barrier);
            let request = BootstrapConfirmRequest {
                bootstrap_token: bootstrap.bootstrap_token.clone(),
                password: bootstrap.password.clone(),
                new_password: NEW_PASSWORD.to_owned(),
                totp: code.clone(),
            };
            thread::spawn(move || {
                barrier.wait();
                service.bootstrap_confirm(request)
            })
        })
        .collect();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();

    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::BootstrapConfirmationFailed)))
            .count(),
        1
    );
    let (admins, pending): (i64, i64) = Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT count(*), min(totp_pending) FROM admins",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((admins, pending), (1, 0));
}

#[test]
fn account_rate_limit_remains_effective_across_source_ips() {
    let active = active_admin();
    let code = totp_code(&active.bootstrap.totp_secret, Utc::now());
    for index in 0..5 {
        let result = active.service.login(
            login_request("definitely the wrong password", &code),
            IpAddr::from(Ipv4Addr::new(10, 0, 0, index + 1)),
        );
        assert!(matches!(result, Err(Error::InvalidCredentials)));
    }

    let blocked = active.service.login(
        login_request(NEW_PASSWORD, &code),
        IpAddr::from(Ipv4Addr::new(10, 0, 0, 100)),
    );
    assert!(matches!(blocked, Err(Error::RateLimited)));
}

#[test]
fn global_backstop_keeps_the_original_source_blocked_during_churn() {
    let (_directory, _path, service) = service();
    let original = IpAddr::from(Ipv4Addr::new(192, 0, 2, 10));
    for _ in 0..5 {
        let result = service.login(
            LoginRequest {
                username: "missing".to_owned(),
                password: "not a valid password".to_owned(),
                totp: "000000".to_owned(),
            },
            original,
        );
        assert!(matches!(result, Err(Error::InvalidCredentials)));
    }
    assert!(matches!(
        service.login(
            LoginRequest {
                username: "missing".to_owned(),
                password: "not a valid password".to_owned(),
                totp: "000000".to_owned(),
            },
            original,
        ),
        Err(Error::RateLimited)
    ));

    for index in 0..70_u32 {
        let address = Ipv4Addr::new(
            198,
            18,
            u8::try_from(index / 250).unwrap(),
            u8::try_from(index % 250 + 1).unwrap(),
        );
        let _ = service.login(
            LoginRequest {
                username: "missing".to_owned(),
                password: "not a valid password".to_owned(),
                totp: "000000".to_owned(),
            },
            IpAddr::from(address),
        );
    }
    assert!(matches!(
        service.login(
            LoginRequest {
                username: "missing".to_owned(),
                password: "not a valid password".to_owned(),
                totp: "000000".to_owned(),
            },
            original,
        ),
        Err(Error::RateLimited)
    ));
}

#[derive(Clone)]
struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl Write for SharedLog {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn authentication_events_and_errors_do_not_log_secrets() {
    let (_directory, _path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = SharedLog(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("auth-log-capture-ready");
        let confirmation = service.bootstrap_confirm(BootstrapConfirmRequest {
            bootstrap_token: "invalid bootstrap token marker".to_owned(),
            password: bootstrap.password.clone(),
            new_password: NEW_PASSWORD.to_owned(),
            totp: "123456".to_owned(),
        });
        assert!(confirmation.is_err());
        let login_error = service
            .login(
                login_request("password login failure marker", "654321"),
                IpAddr::from(Ipv4Addr::LOCALHOST),
            )
            .err()
            .unwrap();
        let rendered = format!("{login_error:?}");
        assert!(!rendered.contains("password login failure marker"));
        assert!(!rendered.contains("654321"));
    });

    let logs = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("auth-log-capture-ready"));
    for secret in [
        bootstrap.bootstrap_token.as_str(),
        bootstrap.password.as_str(),
        bootstrap.totp_secret.as_str(),
        NEW_PASSWORD,
        "invalid bootstrap token marker",
        "password login failure marker",
        "123456",
        "654321",
    ] {
        assert!(!logs.contains(secret), "log contains sensitive test marker");
    }
}

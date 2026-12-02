use crate::error::{Error, Result};
use crate::{password, totp, ControlDb};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

const BOOTSTRAP_TTL: Duration = Duration::minutes(10);
const SESSION_TTL: Duration = Duration::hours(8);
const FAILURE_WINDOW: Duration = Duration::minutes(5);
const LOCK_DURATION: Duration = Duration::minutes(15);
const MAX_ATTEMPTS: i64 = 5;
const MAX_GLOBAL_ATTEMPTS: i64 = 64;
const MAX_SOURCE_WINDOWS: usize = 256;

#[derive(Serialize)]
pub struct BootstrapBegin {
    pub bootstrap_token: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub totp_uri: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapBeginRequest {
    pub username: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfirmRequest {
    pub bootstrap_token: String,
    pub password: String,
    pub new_password: String,
    pub totp: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub totp: String,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionInfo {
    pub username: String,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

pub struct AdminSession {
    pub token: String,
    pub info: SessionInfo,
}

pub struct AdminAuthService {
    db: Arc<ControlDb>,
    dummy_password_hash: String,
    limiter: Mutex<AttemptLimiter>,
}

impl AdminAuthService {
    pub fn new(db: Arc<ControlDb>) -> Result<Self> {
        Ok(Self {
            db,
            dummy_password_hash: password::hash("unused administrator credential")?,
            limiter: Mutex::new(AttemptLimiter::new(Utc::now())),
        })
    }

    pub fn bootstrap_begin(&self, username: &str) -> Result<BootstrapBegin> {
        let (username, normalized_username) = prepare_username(username)?;
        let bootstrap_token = random_token(32)?;
        let initial_password = random_token(24)?;
        let totp_secret = totp::generate_secret()?;
        let csrf_key = random_bytes()?;
        let now = Utc::now();
        let expires_at = now + BOOTSTRAP_TTL;
        let bootstrap_token_hash = hash_token(&bootstrap_token);

        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(existing) = repository::single_admin(&transaction)? {
            let replaceable = existing.totp_pending
                && existing
                    .bootstrap_expires_at
                    .is_some_and(|expiry| expiry <= now);
            if !replaceable {
                return Err(Error::BootstrapUnavailable);
            }
            repository::delete_admin(&transaction)?;
        }
        let password_hash = password::hash(&initial_password)?;
        repository::insert_admin(
            &transaction,
            &username,
            &normalized_username,
            &password_hash,
            totp_secret,
            bootstrap_token_hash,
            expires_at,
            csrf_key,
            now,
        )?;
        transaction.commit()?;

        let totp_secret = totp::encode_secret(&totp_secret);
        let totp_uri = totp::provisioning_uri(&username, &totp_secret);
        Ok(BootstrapBegin {
            bootstrap_token,
            username,
            password: initial_password,
            totp_secret,
            totp_uri,
            expires_at,
        })
    }

    pub fn bootstrap_confirm(&self, request: BootstrapConfirmRequest) -> Result<()> {
        let now = Utc::now();
        let provided_token_hash = hash_token(&request.bootstrap_token);
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let admin = repository::single_admin(&transaction)?
            .filter(|admin| admin.totp_pending)
            .ok_or(Error::BootstrapConfirmationFailed)?;
        if admin
            .bootstrap_expires_at
            .is_none_or(|expiry| expiry <= now)
            || !constant_time_eq(
                admin.bootstrap_token_hash.as_deref().unwrap_or_default(),
                &provided_token_hash,
            )
            || !password::verify(&admin.password_hash, &request.password)
        {
            return Err(Error::BootstrapConfirmationFailed);
        }
        password::validate_new(&request.new_password, &request.password)?;
        let password_hash = password::hash(&request.new_password)?;
        let step = totp::verify(&admin.totp_secret, &request.totp, now, None)
            .ok_or(Error::BootstrapConfirmationFailed)?;
        repository::activate_admin(&transaction, &password_hash, step, now)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn login(&self, request: LoginRequest, source_ip: IpAddr) -> Result<AdminSession> {
        let now = Utc::now();
        self.check_source(source_ip, now)?;
        let normalized_username = normalize_username(&request.username)
            .ok()
            .map(|(_, normalized)| normalized);
        let admin = match normalized_username.as_deref() {
            Some(username) => {
                let connection = self.db.lock_connection()?;
                repository::admin_by_name(&connection, username)?
            }
            None => None,
        };
        let password_hash = admin
            .as_ref()
            .map_or(&self.dummy_password_hash, |admin| &admin.password_hash);
        let password_valid = password::verify(password_hash, &request.password);
        let totp_step = admin.as_ref().and_then(|admin| {
            totp::verify(&admin.totp_secret, &request.totp, now, admin.last_totp_step)
        });

        if admin.as_ref().is_some_and(account_locked) {
            return Err(Error::RateLimited);
        }
        let valid = password_valid
            && totp_step.is_some()
            && admin.as_ref().is_some_and(|admin| !admin.totp_pending);
        if !valid {
            self.record_failure(normalized_username.as_deref(), source_ip, now)?;
            return Err(Error::InvalidCredentials);
        }
        self.complete_login(
            admin.expect("valid login has an admin"),
            totp_step.expect("valid login has a TOTP step"),
            source_ip,
            now,
        )
    }

    fn complete_login(
        &self,
        attempted: repository::AdminRecord,
        totp_step: i64,
        source_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<AdminSession> {
        let token = random_token(32)?;
        let token_hash = hash_token(&token);
        let expires_at = now + SESSION_TTL;
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = repository::admin_by_name(&transaction, &attempted.normalized_username)?;
        let Some(current) = current else {
            return Err(Error::InvalidCredentials);
        };
        if current.totp_pending || current.password_hash != attempted.password_hash {
            return Err(Error::InvalidCredentials);
        }
        if account_locked(&current) {
            return Err(Error::RateLimited);
        }
        if current.last_totp_step.is_some_and(|last| totp_step <= last) {
            repository::record_failure(&transaction, &current, now)?;
            transaction.commit()?;
            self.record_source(source_ip, now)?;
            return Err(Error::InvalidCredentials);
        }
        let csrf_token = derive_csrf(&current.csrf_key, &token)?;
        repository::record_success(&transaction, totp_step, now)?;
        repository::delete_expired_sessions(&transaction, now)?;
        repository::insert_session(&transaction, token_hash, now, expires_at)?;
        transaction.commit()?;
        self.clear_source(source_ip)?;
        Ok(AdminSession {
            token,
            info: SessionInfo {
                username: current.username,
                csrf_token,
                expires_at,
            },
        })
    }

    pub fn session(&self, session_token: &str) -> Result<SessionInfo> {
        let token_hash = hash_token(session_token);
        let now = Utc::now();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let session =
            repository::session_by_hash(&transaction, &token_hash)?.ok_or(Error::Unauthorized)?;
        if !constant_time_eq(&session.token_hash, &token_hash) {
            return Err(Error::Unauthorized);
        }
        if session.expires_at <= now {
            repository::delete_session(&transaction, &token_hash)?;
            transaction.commit()?;
            return Err(Error::Unauthorized);
        }
        let csrf_token = derive_csrf(&session.csrf_key, session_token)?;
        transaction.commit()?;
        Ok(SessionInfo {
            username: session.username,
            csrf_token,
            expires_at: session.expires_at,
        })
    }

    pub fn authenticate_csrf(&self, session_token: &str, csrf_token: &str) -> Result<SessionInfo> {
        let session = self.session(session_token)?;
        if !constant_time_eq(session.csrf_token.as_bytes(), csrf_token.as_bytes()) {
            return Err(Error::InvalidCsrf);
        }
        Ok(session)
    }

    pub fn logout(&self, session_token: &str, csrf_token: &str) -> Result<()> {
        self.authenticate_csrf(session_token, csrf_token)?;
        let token_hash = hash_token(session_token);
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = repository::delete_session(&transaction, &token_hash)?;
        transaction.commit()?;
        if removed {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    fn record_failure(
        &self,
        normalized_username: Option<&str>,
        source_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if let Some(username) = normalized_username {
            let mut connection = self.db.lock_connection()?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(admin) = repository::admin_by_name(&transaction, username)? {
                repository::record_failure(&transaction, &admin, now)?;
            }
            transaction.commit()?;
        }
        self.record_source(source_ip, now)
    }

    fn check_source(&self, source_ip: IpAddr, now: DateTime<Utc>) -> Result<()> {
        let mut limiter = self
            .limiter
            .lock()
            .map_err(|_| Error::AuthenticationStatePoisoned)?;
        if limiter.allow(source_ip, now) {
            Ok(())
        } else {
            Err(Error::RateLimited)
        }
    }

    fn record_source(&self, source_ip: IpAddr, now: DateTime<Utc>) -> Result<()> {
        self.limiter
            .lock()
            .map_err(|_| Error::AuthenticationStatePoisoned)?
            .record(source_ip, now);
        Ok(())
    }

    fn clear_source(&self, source_ip: IpAddr) -> Result<()> {
        self.limiter
            .lock()
            .map_err(|_| Error::AuthenticationStatePoisoned)?
            .clear(source_ip);
        Ok(())
    }
}

fn prepare_username(username: &str) -> Result<(String, String)> {
    normalize_username(username).map_err(|_| Error::InvalidUsername)
}

fn normalize_username(username: &str) -> std::result::Result<(String, String), ()> {
    let username = username.trim();
    if username.is_empty()
        || username.len() > 64
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(());
    }
    Ok((username.to_owned(), username.to_ascii_lowercase()))
}

fn account_locked(admin: &repository::AdminRecord) -> bool {
    admin.locked_until.is_some_and(|locked| locked > Utc::now())
}

fn random_bytes() -> Result<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::AuthenticationCryptography)?;
    Ok(bytes)
}

fn random_token(length: usize) -> Result<String> {
    let mut bytes = vec![0_u8; length];
    getrandom::fill(&mut bytes).map_err(|_| Error::AuthenticationCryptography)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

fn derive_csrf(key: &[u8], session_token: &str) -> Result<String> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| Error::AuthenticationCryptography)?;
    mac.update(b"bearnet-admin-csrf-v1\0");
    mac.update(session_token.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[derive(Clone, Copy)]
struct AttemptWindow {
    started_at: DateTime<Utc>,
    failures: i64,
    locked_until: Option<DateTime<Utc>>,
}

impl AttemptWindow {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            started_at: now,
            failures: 0,
            locked_until: None,
        }
    }
}

struct AttemptLimiter {
    sources: HashMap<IpAddr, AttemptWindow>,
    global: AttemptWindow,
}

impl AttemptLimiter {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            sources: HashMap::new(),
            global: AttemptWindow::new(now),
        }
    }

    fn allow(&mut self, source_ip: IpAddr, now: DateTime<Utc>) -> bool {
        if !window_allows(&mut self.global, now) {
            return false;
        }
        self.sources
            .get_mut(&source_ip)
            .is_none_or(|window| window_allows(window, now))
    }

    fn record(&mut self, source_ip: IpAddr, now: DateTime<Utc>) {
        record_window(&mut self.global, now, MAX_GLOBAL_ATTEMPTS);
        self.sources.retain(|_, window| {
            window.locked_until.is_some_and(|locked| locked > now)
                || now - window.started_at < FAILURE_WINDOW
        });
        if self.sources.len() >= MAX_SOURCE_WINDOWS && !self.sources.contains_key(&source_ip) {
            if let Some(oldest) = self
                .sources
                .iter()
                .min_by_key(|(_, window)| window.started_at)
                .map(|(source, _)| *source)
            {
                self.sources.remove(&oldest);
            }
        }
        let window = self
            .sources
            .entry(source_ip)
            .or_insert_with(|| AttemptWindow::new(now));
        record_window(window, now, MAX_ATTEMPTS);
    }

    fn clear(&mut self, source_ip: IpAddr) {
        self.sources.remove(&source_ip);
    }
}

fn window_allows(window: &mut AttemptWindow, now: DateTime<Utc>) -> bool {
    if window.locked_until.is_some_and(|locked| locked > now) {
        return false;
    }
    if window.locked_until.is_some() || now - window.started_at >= FAILURE_WINDOW {
        *window = AttemptWindow::new(now);
    }
    true
}

fn record_window(window: &mut AttemptWindow, now: DateTime<Utc>, maximum: i64) {
    if window.locked_until.is_some() || now - window.started_at >= FAILURE_WINDOW {
        *window = AttemptWindow::new(now);
    }
    window.failures += 1;
    if window.failures >= maximum {
        window.locked_until = Some(now + LOCK_DURATION);
    }
}

mod repository {
    use super::{account_locked, FAILURE_WINDOW, LOCK_DURATION, MAX_ATTEMPTS};
    use crate::db::{format_timestamp, parse_timestamp};
    use crate::error::Result;
    use chrono::{DateTime, Utc};
    use rusqlite::{params, Connection, OptionalExtension, Row};

    const SELECT_ADMIN: &str = "SELECT \
        username, normalized_username, password_hash, totp_secret, totp_pending, \
        bootstrap_token_hash, bootstrap_expires_at, csrf_key, last_totp_step, \
        failed_attempts, window_started_at, locked_until \
        FROM admins";

    pub(super) struct AdminRecord {
        pub(super) username: String,
        pub(super) normalized_username: String,
        pub(super) password_hash: String,
        pub(super) totp_secret: Vec<u8>,
        pub(super) totp_pending: bool,
        pub(super) bootstrap_token_hash: Option<Vec<u8>>,
        pub(super) bootstrap_expires_at: Option<DateTime<Utc>>,
        pub(super) csrf_key: Vec<u8>,
        pub(super) last_totp_step: Option<i64>,
        failed_attempts: i64,
        window_started_at: DateTime<Utc>,
        pub(super) locked_until: Option<DateTime<Utc>>,
    }

    pub(super) struct SessionRecord {
        pub(super) token_hash: Vec<u8>,
        pub(super) username: String,
        pub(super) csrf_key: Vec<u8>,
        pub(super) expires_at: DateTime<Utc>,
    }

    pub(super) fn single_admin(connection: &Connection) -> Result<Option<AdminRecord>> {
        connection
            .query_row(&format!("{SELECT_ADMIN} WHERE id = 1"), [], admin_from_row)
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn admin_by_name(
        connection: &Connection,
        normalized_username: &str,
    ) -> Result<Option<AdminRecord>> {
        connection
            .query_row(
                &format!("{SELECT_ADMIN} WHERE normalized_username = ?1"),
                params![normalized_username],
                admin_from_row,
            )
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn delete_admin(connection: &Connection) -> Result<()> {
        connection.execute("DELETE FROM admins WHERE id = 1", [])?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_admin(
        connection: &Connection,
        username: &str,
        normalized_username: &str,
        password_hash: &str,
        totp_secret: [u8; 20],
        bootstrap_token_hash: [u8; 32],
        bootstrap_expires_at: DateTime<Utc>,
        csrf_key: [u8; 32],
        now: DateTime<Utc>,
    ) -> Result<()> {
        connection.execute(
            "INSERT INTO admins (\
                id, username, normalized_username, password_hash, totp_secret, totp_pending, \
                bootstrap_token_hash, bootstrap_expires_at, csrf_key, last_totp_step, \
                failed_attempts, window_started_at, locked_until, created_at\
             ) VALUES (1, ?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, NULL, 0, ?8, NULL, ?8)",
            params![
                username,
                normalized_username,
                password_hash,
                totp_secret.as_slice(),
                bootstrap_token_hash.as_slice(),
                format_timestamp(bootstrap_expires_at),
                csrf_key.as_slice(),
                format_timestamp(now),
            ],
        )?;
        Ok(())
    }

    pub(super) fn activate_admin(
        connection: &Connection,
        password_hash: &str,
        last_totp_step: i64,
        now: DateTime<Utc>,
    ) -> Result<()> {
        connection.execute(
            "UPDATE admins SET \
                password_hash = ?1, totp_pending = 0, bootstrap_token_hash = NULL, \
                bootstrap_expires_at = NULL, last_totp_step = ?2, failed_attempts = 0, \
                window_started_at = ?3, locked_until = NULL \
             WHERE id = 1 AND totp_pending = 1",
            params![password_hash, last_totp_step, format_timestamp(now)],
        )?;
        Ok(())
    }

    pub(super) fn record_failure(
        connection: &Connection,
        admin: &AdminRecord,
        now: DateTime<Utc>,
    ) -> Result<()> {
        if account_locked(admin) {
            return Ok(());
        }
        let reset = admin.locked_until.is_some() || now - admin.window_started_at >= FAILURE_WINDOW;
        let failures = if reset { 1 } else { admin.failed_attempts + 1 };
        let window_started_at = if reset { now } else { admin.window_started_at };
        let locked_until = (failures >= MAX_ATTEMPTS).then(|| now + LOCK_DURATION);
        connection.execute(
            "UPDATE admins SET failed_attempts = ?1, window_started_at = ?2, locked_until = ?3 \
             WHERE id = 1",
            params![
                failures,
                format_timestamp(window_started_at),
                locked_until.map(format_timestamp),
            ],
        )?;
        Ok(())
    }

    pub(super) fn record_success(
        connection: &Connection,
        last_totp_step: i64,
        now: DateTime<Utc>,
    ) -> Result<()> {
        connection.execute(
            "UPDATE admins SET last_totp_step = ?1, failed_attempts = 0, \
                window_started_at = ?2, locked_until = NULL WHERE id = 1",
            params![last_totp_step, format_timestamp(now)],
        )?;
        Ok(())
    }

    pub(super) fn delete_expired_sessions(
        connection: &Connection,
        now: DateTime<Utc>,
    ) -> Result<()> {
        connection.execute(
            "DELETE FROM admin_sessions WHERE expires_at <= ?1",
            params![format_timestamp(now)],
        )?;
        Ok(())
    }

    pub(super) fn insert_session(
        connection: &Connection,
        token_hash: [u8; 32],
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        connection.execute(
            "INSERT INTO admin_sessions (token_hash, admin_id, created_at, expires_at) \
             VALUES (?1, 1, ?2, ?3)",
            params![
                token_hash.as_slice(),
                format_timestamp(now),
                format_timestamp(expires_at),
            ],
        )?;
        Ok(())
    }

    pub(super) fn session_by_hash(
        connection: &Connection,
        token_hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>> {
        connection
            .query_row(
                "SELECT s.token_hash, a.username, a.csrf_key, s.expires_at \
                 FROM admin_sessions s JOIN admins a ON a.id = s.admin_id \
                 WHERE s.token_hash = ?1",
                params![token_hash.as_slice()],
                |row| {
                    let expires_at: String = row.get(3)?;
                    Ok(SessionRecord {
                        token_hash: row.get(0)?,
                        username: row.get(1)?,
                        csrf_key: row.get(2)?,
                        expires_at: parse_timestamp(&expires_at, 3)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn delete_session(connection: &Connection, token_hash: &[u8; 32]) -> Result<bool> {
        Ok(connection.execute(
            "DELETE FROM admin_sessions WHERE token_hash = ?1",
            params![token_hash.as_slice()],
        )? == 1)
    }

    fn admin_from_row(row: &Row<'_>) -> rusqlite::Result<AdminRecord> {
        let bootstrap_expires_at = row
            .get::<_, Option<String>>(6)?
            .map(|value| parse_timestamp(&value, 6))
            .transpose()?;
        let window_started_at: String = row.get(10)?;
        let locked_until = row
            .get::<_, Option<String>>(11)?
            .map(|value| parse_timestamp(&value, 11))
            .transpose()?;
        Ok(AdminRecord {
            username: row.get(0)?,
            normalized_username: row.get(1)?,
            password_hash: row.get(2)?,
            totp_secret: row.get(3)?,
            totp_pending: row.get(4)?,
            bootstrap_token_hash: row.get(5)?,
            bootstrap_expires_at,
            csrf_key: row.get(7)?,
            last_totp_step: row.get(8)?,
            failed_attempts: row.get(9)?,
            window_started_at: parse_timestamp(&window_started_at, 10)?,
            locked_until,
        })
    }
}

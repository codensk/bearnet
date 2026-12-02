use axum::body::Body;
use bearnet_control::http::router;
use bearnet_control::{
    AdminAuthService, BootstrapBegin, BootstrapConfirmRequest, ControlDb, LoginRequest,
};
use chrono::{DateTime, Utc};
use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    ORIGIN, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha1::Sha1;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;

const NEW_PASSWORD: &str = "new correct horse battery staple";
const SESSION_COOKIE: &str = "bearnet_admin_session";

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

fn service() -> (TempDir, PathBuf, Arc<AdminAuthService>) {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let service = Arc::new(AdminAuthService::new(db).unwrap());
    (directory, path, service)
}

fn active_service() -> (TempDir, PathBuf, Arc<AdminAuthService>, BootstrapBegin) {
    let (directory, path, service) = service();
    let bootstrap = service.bootstrap_begin("admin").unwrap();
    service
        .bootstrap_confirm(BootstrapConfirmRequest {
            bootstrap_token: bootstrap.bootstrap_token.clone(),
            password: bootstrap.password.clone(),
            new_password: NEW_PASSWORD.to_owned(),
            totp: totp_code(&bootstrap.totp_secret, Utc::now()),
        })
        .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE admins SET last_totp_step = NULL WHERE id = 1", [])
        .unwrap();
    (directory, path, service, bootstrap)
}

fn request(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let mut request = builder.body(body).unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            12345,
        ))));
    request
}

struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn send(app: &axum::Router, request: Request<Body>) -> TestResponse {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    TestResponse {
        status,
        headers,
        body,
    }
}

fn assert_security_headers(headers: &HeaderMap) {
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        headers[CONTENT_SECURITY_POLICY],
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(headers[X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[REFERRER_POLICY], "no-referrer");
}

fn session_cookie(headers: &HeaderMap) -> String {
    let cookie = headers[SET_COOKIE].to_str().unwrap();
    for attribute in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/api/v1"] {
        assert!(
            cookie.contains(attribute),
            "missing cookie attribute: {cookie}"
        );
    }
    let max_age = cookie
        .split("; ")
        .find_map(|part| part.strip_prefix("Max-Age="))
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(max_age > 0 && max_age <= 43_200);
    cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn complete_http_bootstrap_login_session_csrf_and_logout_flow() {
    let (_directory, path, service) = service();
    let app = router(service);

    let begin = send(
        &app,
        request(
            Method::POST,
            "/api/v1/auth/bootstrap/begin",
            Some(json!({"username": "Admin"})),
        ),
    )
    .await;
    assert_eq!(begin.status, StatusCode::CREATED);
    assert_security_headers(&begin.headers);
    assert!(!begin.headers.contains_key(SET_COOKIE));
    let bootstrap = begin.json();
    let bootstrap_token = bootstrap["bootstrap_token"].as_str().unwrap();
    let initial_password = bootstrap["password"].as_str().unwrap();
    let totp_secret = bootstrap["totp_secret"].as_str().unwrap();
    assert_eq!(bootstrap["username"], "Admin");
    assert!(bootstrap["totp_uri"]
        .as_str()
        .unwrap()
        .contains("BearNet:Admin"));

    let confirm = send(
        &app,
        request(
            Method::POST,
            "/api/v1/auth/bootstrap/confirm",
            Some(json!({
                "bootstrap_token": bootstrap_token,
                "password": initial_password,
                "new_password": NEW_PASSWORD,
                "totp": totp_code(totp_secret, Utc::now()),
            })),
        ),
    )
    .await;
    assert_eq!(confirm.status, StatusCode::NO_CONTENT);
    assert_security_headers(&confirm.headers);
    assert!(confirm.body.is_empty());
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE admins SET last_totp_step = NULL WHERE id = 1", [])
        .unwrap();

    let code = totp_code(totp_secret, Utc::now());
    let login = send(
        &app,
        request(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": "Admin", "password": NEW_PASSWORD, "totp": code})),
        ),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    assert_security_headers(&login.headers);
    let cookie = session_cookie(&login.headers);
    let raw_session_token = cookie.split_once('=').unwrap().1;
    let login_json = login.json();
    assert_eq!(login_json["username"], "Admin");
    assert!(!login_json["csrf_token"].as_str().unwrap().is_empty());
    assert!(login_json["expires_at"].as_str().unwrap().ends_with('Z'));
    let rendered_login = String::from_utf8(login.body.to_vec()).unwrap();
    for secret in [
        raw_session_token,
        NEW_PASSWORD,
        initial_password,
        bootstrap_token,
        totp_secret,
        code.as_str(),
    ] {
        assert!(!rendered_login.contains(secret));
    }

    let mut session_request = request(Method::GET, "/api/v1/auth/session", None);
    session_request
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    let session = send(&app, session_request).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_security_headers(&session.headers);
    assert_eq!(session.json()["csrf_token"], login_json["csrf_token"]);

    let mut missing_csrf = request(Method::POST, "/api/v1/auth/logout", None);
    missing_csrf
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    let rejected = send(&app, missing_csrf).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert_security_headers(&rejected.headers);

    let mut logout_request = request(Method::POST, "/api/v1/auth/logout", None);
    logout_request
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    logout_request.headers_mut().insert(
        "x-csrf-token",
        login_json["csrf_token"].as_str().unwrap().parse().unwrap(),
    );
    let logout = send(&app, logout_request).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert_security_headers(&logout.headers);
    let cleared = logout.headers[SET_COOKIE].to_str().unwrap();
    for attribute in [
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Path=/api/v1",
        "Max-Age=0",
    ] {
        assert!(cleared.contains(attribute));
    }

    let mut revoked_request = request(Method::GET, "/api/v1/auth/session", None);
    revoked_request
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    let revoked = send(&app, revoked_request).await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
    assert!(!String::from_utf8(revoked.body.to_vec())
        .unwrap()
        .contains(raw_session_token));
}

#[tokio::test]
async fn login_http_errors_are_generic_and_never_set_a_session_cookie() {
    let (_directory, _path, service, bootstrap) = active_service();
    let app = router(service);
    let code = totp_code(&bootstrap.totp_secret, Utc::now());
    let attempts = [
        json!({"username": "missing", "password": NEW_PASSWORD, "totp": code}),
        json!({"username": "admin", "password": "definitely the wrong password", "totp": totp_code(&bootstrap.totp_secret, Utc::now())}),
        json!({"username": "admin", "password": NEW_PASSWORD, "totp": wrong_totp(&bootstrap.totp_secret)}),
    ];

    for attempt in attempts {
        let response = send(
            &app,
            request(Method::POST, "/api/v1/auth/login", Some(attempt)),
        )
        .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(response.json(), json!({"error": "authentication failed"}));
        assert!(!response.headers.contains_key(SET_COOKIE));
        assert_security_headers(&response.headers);
        let body = String::from_utf8(response.body.to_vec()).unwrap();
        assert!(!body.contains(NEW_PASSWORD));
        assert!(!body.contains(&bootstrap.totp_secret));
    }
}

#[tokio::test]
async fn security_headers_cover_transport_rejections_cors_and_oversized_bodies() {
    let (_directory, _path, service) = service();
    let app = router(service);

    let mut public = request(
        Method::POST,
        "/api/v1/auth/login",
        Some(json!({"username": "admin", "password": "public cleartext marker", "totp": "123456"})),
    );
    public
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            Ipv4Addr::new(203, 0, 113, 10),
            12345,
        ))));
    public
        .headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let rejected = send(&app, public).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert_security_headers(&rejected.headers);
    assert!(!String::from_utf8(rejected.body.to_vec())
        .unwrap()
        .contains("public cleartext marker"));

    let mut proxied_http = request(
        Method::POST,
        "/api/v1/auth/login",
        Some(
            json!({"username": "admin", "password": "proxied cleartext marker", "totp": "123456"}),
        ),
    );
    proxied_http
        .headers_mut()
        .insert("x-forwarded-proto", "http".parse().unwrap());
    let rejected = send(&app, proxied_http).await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);
    assert_security_headers(&rejected.headers);

    let mut unauthorized_request = request(Method::GET, "/api/v1/auth/session", None);
    unauthorized_request
        .headers_mut()
        .insert(ORIGIN, "https://evil.example".parse().unwrap());
    let unauthorized = send(&app, unauthorized_request).await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_security_headers(&unauthorized.headers);
    assert!(!unauthorized
        .headers
        .contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));

    let preflight = send(&app, request(Method::OPTIONS, "/api/v1/auth/login", None)).await;
    assert_eq!(preflight.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_security_headers(&preflight.headers);
    assert!(!preflight.headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));

    let oversized = send(
        &app,
        request(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"username": "admin", "password": "x".repeat(20_000), "totp": "123456"})),
        ),
    )
    .await;
    assert_eq!(oversized.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&oversized.headers);

    let missing = send(&app, request(Method::GET, "/api/v1/not-a-route", None)).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_security_headers(&missing.headers);
}

#[tokio::test]
async fn duplicate_session_cookies_are_rejected() {
    let (_directory, _path, service, bootstrap) = active_service();
    let session = service
        .login(
            LoginRequest {
                username: "admin".to_owned(),
                password: NEW_PASSWORD.to_owned(),
                totp: totp_code(&bootstrap.totp_secret, Utc::now()),
            },
            IpAddr::from(Ipv4Addr::LOCALHOST),
        )
        .unwrap();
    let app = router(service);
    let mut request = request(Method::GET, "/api/v1/auth/session", None);
    request.headers_mut().insert(
        COOKIE,
        format!(
            "{SESSION_COOKIE}={}; {SESSION_COOKIE}={}",
            session.token, session.token
        )
        .parse()
        .unwrap(),
    );

    let response = send(&app, request).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_security_headers(&response.headers);
    assert!(!response.headers.contains_key(SET_COOKIE));
}

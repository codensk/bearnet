use axum::body::Body;
use bearnet_control::http::{admin_router, admin_router_with_mode, AdminHttpMode, AdminServices};
use bearnet_control::{
    AdminAuthService, AuditService, AvailablePorts, BackupService, BootstrapConfirmRequest,
    ControlConfig, ControlDb, HttpsProfileConfig, LoginRequest, MaintenanceService, NewUser,
    ProfileService, ProfileServiceConfig, RuntimeSnapshot, SettingsHelper, SettingsInput,
    SettingsService, ValidatedSettings,
};
use bearnet_protocol::IdentityKeyPair;
use chrono::{DateTime, Utc};
use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use http::header::{CONTENT_TYPE, COOKIE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha1::Sha1;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "new correct horse battery staple";
const SOURCE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

struct SuccessfulSettingsHelper;

impl SettingsHelper for SuccessfulSettingsHelper {
    fn render_config(
        &self,
        _revision: u64,
        _settings: &ValidatedSettings,
    ) -> bearnet_control::Result<()> {
        Ok(())
    }

    fn reload(&self, _revision: u64) -> bearnet_control::Result<()> {
        Ok(())
    }

    fn rollback(&self, _revision: u64) -> bearnet_control::Result<()> {
        Ok(())
    }
}

struct Fixture {
    _directory: TempDir,
    database_path: PathBuf,
    runtime_path: PathBuf,
    db: Arc<ControlDb>,
    app: axum::Router,
    services: AdminServices,
    cookie: String,
    csrf: String,
    session_secret: String,
    bootstrap_secret: String,
}

fn totp_code_at(secret: &str, timestamp: DateTime<Utc>) -> String {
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

fn settings() -> SettingsInput {
    SettingsInput {
        admin_port: 9443,
        domain: "vpn.example".to_owned(),
        panel_url: "https://vpn.example:9443".to_owned(),
        vpn_url: "https://vpn.example".to_owned(),
        decoy_url: "https://decoy.example/news".to_owned(),
        public_udp_endpoint: "192.0.2.20:51820".parse().unwrap(),
        direct_udp_listen: "0.0.0.0:51820".parse().unwrap(),
        relay_listen: "127.0.0.1:51821".parse().unwrap(),
        gateway_listen: "127.0.0.1:8443".parse().unwrap(),
        gateway_upstream: "127.0.0.1:51821".parse().unwrap(),
        dns_servers: vec![
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ],
        mtu: 1420,
        retention_days: 30,
        websocket_path: "/private-relay".to_owned(),
    }
}

impl Fixture {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let database_path = directory.path().join("control.db");
        let runtime_path = directory.path().join("runtime.json");
        let db = Arc::new(ControlDb::open(&database_path).unwrap());
        db.migrate().unwrap();
        let auth = Arc::new(AdminAuthService::new(Arc::clone(&db)).unwrap());
        let bootstrap = auth.bootstrap_begin("admin").unwrap();
        let bootstrap_secret = bootstrap.totp_secret.clone();
        auth.bootstrap_confirm(BootstrapConfirmRequest {
            bootstrap_token: bootstrap.bootstrap_token.clone(),
            password: bootstrap.password.clone(),
            new_password: PASSWORD.to_owned(),
            totp: totp_code_at(&bootstrap.totp_secret, Utc::now()),
        })
        .unwrap();
        let session = auth
            .login(
                LoginRequest {
                    username: "admin".to_owned(),
                    password: PASSWORD.to_owned(),
                    totp: totp_code_at(
                        &bootstrap.totp_secret,
                        Utc::now() + chrono::Duration::seconds(30),
                    ),
                },
                SOURCE_IP,
            )
            .unwrap();
        let session_secret = session.token.clone();
        let cookie = format!("bearnet_admin_session={}", session.token);
        let csrf = session.info.csrf_token.clone();
        let identity = IdentityKeyPair::from_private(vec![0x42; 32]).unwrap();
        let mut profile_config = ProfileServiceConfig::new(
            identity.public_key(),
            "192.0.2.20:51820",
            runtime_path.clone(),
        );
        profile_config.https = Some(HttpsProfileConfig {
            endpoint: "https://vpn.example".to_owned(),
            websocket_path: "/private-relay".to_owned(),
            certificate_sha256: None,
        });
        profile_config.transport_mode = bearnet_control::ProfileTransportMode::Auto;
        let profiles = Arc::new(ProfileService::new(Arc::clone(&db), profile_config).unwrap());
        let settings_service = Arc::new(
            SettingsService::new(
                Arc::clone(&db),
                settings(),
                Arc::new(AvailablePorts),
                Arc::new(SuccessfulSettingsHelper),
            )
            .unwrap(),
        );
        let audit = Arc::new(AuditService::new(Arc::clone(&db)));
        let maintenance = Arc::new(MaintenanceService::new(
            directory.path().join("missing-helper.sock"),
        ));
        let config_path = directory.path().join("control.toml");
        let control_config = ControlConfig {
            version: 1,
            database_path: database_path.clone(),
            runtime_path: runtime_path.clone(),
            service_token: "admin-api-test-service-token".to_owned(),
            server_identity_private_key: hex::encode([0x42; 32]),
            maintenance_socket: directory.path().join("missing-helper.sock"),
            certificate_sha256: None,
            server_config_path: None,
            gateway_config_path: None,
            caddy_config_path: None,
            public_addresses: vec![],
            settings: settings(),
        };
        std::fs::write(&config_path, toml::to_string(&control_config).unwrap()).unwrap();
        let backup = Arc::new(
            BackupService::new(
                Arc::clone(&db),
                Arc::clone(&auth),
                &config_path,
                &control_config,
                CancellationToken::new(),
            )
            .unwrap(),
        );
        let services = AdminServices {
            db: Arc::clone(&db),
            auth,
            profiles: Arc::clone(&profiles),
            settings: settings_service,
            audit,
            maintenance,
            backup,
        };
        let app = admin_router_with_mode(services.clone(), AdminHttpMode::LoopbackTest);
        Self {
            _directory: directory,
            database_path,
            runtime_path,
            db,
            app,
            services,
            cookie,
            csrf,
            session_secret,
            bootstrap_secret,
        }
    }

    fn auth(&self, mut request: Request<Body>, csrf: bool) -> Request<Body> {
        request
            .headers_mut()
            .insert(COOKIE, self.cookie.parse().unwrap());
        if csrf {
            request
                .headers_mut()
                .insert("x-csrf-token", self.csrf.parse().unwrap());
        }
        request
    }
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

    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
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

fn request(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let mut request = builder
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            12345,
        ))));
    request
}

fn proxy_headers(request: &mut Request<Body>) {
    request
        .headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    request
        .headers_mut()
        .insert("x-bearnet-client-ip", "192.0.2.10".parse().unwrap());
}

fn user_body(name: &str) -> Value {
    json!({
        "name": name,
        "expires_at": "2030-01-02T03:04:05Z",
        "quota_bytes": 1000,
        "max_sessions": 2
    })
}

fn mutation_cases() -> Vec<(Method, String, Option<Value>)> {
    let id = Uuid::new_v4();
    vec![
        (
            Method::POST,
            "/api/v1/users".to_owned(),
            Some(user_body("Alice")),
        ),
        (
            Method::PUT,
            format!("/api/v1/users/{id}"),
            Some(user_body("Alice")),
        ),
        (
            Method::POST,
            format!("/api/v1/users/{id}/disable"),
            Some(json!({})),
        ),
        (
            Method::POST,
            format!("/api/v1/users/{id}/reset-quota"),
            Some(json!({})),
        ),
        (Method::DELETE, format!("/api/v1/users/{id}"), None),
        (
            Method::POST,
            "/api/v1/profiles".to_owned(),
            Some(json!({"user_id": id})),
        ),
        (
            Method::POST,
            format!("/api/v1/profiles/{id}/reissue"),
            Some(json!({})),
        ),
        (Method::DELETE, format!("/api/v1/profiles/{id}"), None),
        (
            Method::PUT,
            "/api/v1/settings".to_owned(),
            Some(serde_json::to_value(settings()).unwrap()),
        ),
        (Method::POST, "/api/v1/backup".to_owned(), Some(json!({}))),
        (
            Method::POST,
            "/api/v1/backup/restore".to_owned(),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/v1/maintenance/apply-update".to_owned(),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/v1/maintenance/rollback".to_owned(),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/v1/maintenance/reconcile".to_owned(),
            Some(json!({})),
        ),
    ]
}

#[tokio::test]
async fn every_management_route_requires_admin_and_every_mutation_requires_csrf() {
    let fixture = Fixture::new();
    for uri in [
        "/api/v1/users?page=1&page_size=100",
        "/api/v1/profiles?page=1&page_size=100",
        "/api/v1/settings",
        "/api/v1/audit?page=1&page_size=100",
        "/api/v1/maintenance/status",
        "/api/v1/maintenance/check-update",
        "/api/v1/openapi.json",
    ] {
        let response = send(&fixture.app, request(Method::GET, uri, None)).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "GET {uri}");
        assert_eq!(response.json()["code"], "authentication_required");
    }

    for (method, uri, body) in mutation_cases() {
        let response = send(&fixture.app, request(method.clone(), &uri, body.clone())).await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "unauthenticated {method} {uri}"
        );
        let missing_csrf = fixture.auth(request(method.clone(), &uri, body.clone()), false);
        let response = send(&fixture.app, missing_csrf).await;
        assert_eq!(
            response.status,
            StatusCode::FORBIDDEN,
            "missing CSRF {method} {uri}"
        );
        assert_eq!(response.json()["code"], "invalid_csrf");
        assert!(!response.json()["message"].as_str().unwrap().is_ascii());
    }
}

#[tokio::test]
async fn mutations_reject_wrong_content_types_oversized_unknown_and_invalid_bodies() {
    let fixture = Fixture::new();
    for (method, uri, _) in mutation_cases() {
        let mut request = request(method.clone(), &uri, None);
        request
            .headers_mut()
            .insert(CONTENT_TYPE, "text/plain".parse().unwrap());
        *request.body_mut() = Body::from("not json");
        let response = send(&fixture.app, fixture.auth(request, true)).await;
        assert_eq!(
            response.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{method} {uri}"
        );
        assert_eq!(response.json()["code"], "unsupported_media_type");
    }

    let unknown = fixture.auth(
        request(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "name": "Alice",
                "expires_at": null,
                "quota_bytes": null,
                "max_sessions": 1,
                "unexpected": true
            })),
        ),
        true,
    );
    let response = send(&fixture.app, unknown).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.json()["code"], "invalid_request");

    let mut malformed = request(Method::POST, "/api/v1/users", None);
    malformed
        .headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    *malformed.body_mut() = Body::from("{broken");
    let response = send(&fixture.app, fixture.auth(malformed, true)).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.json()["code"], "invalid_request");

    let oversized = fixture.auth(
        request(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "name": "x".repeat(17 * 1024),
                "expires_at": null,
                "quota_bytes": null,
                "max_sessions": 1
            })),
        ),
        true,
    );
    let response = send(&fixture.app, oversized).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.json()["code"], "payload_too_large");
}

#[tokio::test]
async fn crud_profile_secrets_runtime_revocation_and_audit_follow_the_privacy_contract() {
    let fixture = Fixture::new();
    let created = send(
        &fixture.app,
        fixture.auth(
            request(Method::POST, "/api/v1/users", Some(user_body("Alice"))),
            true,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let user = created.json();
    let user_id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(user["used_bytes"], 0);
    assert_eq!(user["max_sessions"], 2);

    let fetched = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, &format!("/api/v1/users/{user_id}"), None),
            false,
        ),
    )
    .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.json()["name"], "Alice");

    let updated = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::PUT,
                &format!("/api/v1/users/{user_id}"),
                Some(json!({
                    "name": "Alice renamed",
                    "expires_at": "2031-02-03T04:05:06Z",
                    "quota_bytes": 2000,
                    "max_sessions": 3
                })),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.json()["max_sessions"], 3);
    assert_eq!(updated.json()["used_bytes"], 0);

    let issued = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/profiles",
                Some(json!({"user_id": user_id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED);
    let issued_json = issued.json();
    let profile_id = issued_json["profile"]["id"].as_str().unwrap().to_owned();
    assert!(issued_json["download"]["filename"]
        .as_str()
        .unwrap()
        .ends_with(".bearnet"));
    let download_text = issued_json["download"]["contents"]
        .as_str()
        .unwrap()
        .to_owned();
    let download: Value = serde_json::from_str(&download_text).unwrap();
    assert_eq!(download["format_version"], 1);
    assert_eq!(download["profile_id"], profile_id);
    let old_private = download["identity_private_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_credential = download["https_credential"].as_str().unwrap().to_owned();
    assert_eq!(download["transport_mode"], "auto");

    for uri in [
        format!("/api/v1/profiles?user_id={user_id}&page=1&page_size=100"),
        format!("/api/v1/profiles/{profile_id}"),
    ] {
        let response = send(
            &fixture.app,
            fixture.auth(request(Method::GET, &uri, None), false),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{uri}");
        assert!(!response.text().contains(&old_private));
        assert!(!response.text().contains(&old_credential));
        assert!(response.json().get("identity_private_key").is_none());
        assert!(response.json().get("https_credential").is_none());
    }
    let download_again = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::GET,
                &format!("/api/v1/profiles/{profile_id}/download"),
                None,
            ),
            false,
        ),
    )
    .await;
    assert_eq!(download_again.status, StatusCode::GONE);
    assert_eq!(download_again.json()["code"], "profile_secret_unavailable");
    assert!(!download_again.text().contains(&old_private));

    let reissued = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                &format!("/api/v1/profiles/{profile_id}/reissue"),
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(reissued.status, StatusCode::OK);
    let reissued_json = reissued.json();
    let reissued_download: Value =
        serde_json::from_str(reissued_json["download"]["contents"].as_str().unwrap()).unwrap();
    let new_private = reissued_download["identity_private_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let new_credential = reissued_download["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(old_private, new_private);
    assert_ne!(old_credential, new_credential);
    assert_eq!(
        RuntimeSnapshot::load(&fixture.runtime_path)
            .unwrap()
            .profiles
            .len(),
        1
    );

    let disabled = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                &format!("/api/v1/users/{user_id}/disable"),
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::NO_CONTENT);
    assert!(RuntimeSnapshot::load(&fixture.runtime_path)
        .unwrap()
        .profiles
        .is_empty());
    assert!(
        !fixture
            .db
            .user(bearnet_control::UserId(user_id.parse().unwrap()))
            .unwrap()
            .enabled
    );

    let reset = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                &format!("/api/v1/users/{user_id}/reset-quota"),
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);

    let revoked = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::DELETE,
                &format!("/api/v1/profiles/{profile_id}"),
                None,
            ),
            true,
        ),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);

    let audit = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, "/api/v1/audit?page=1&page_size=100", None),
            false,
        ),
    )
    .await;
    assert_eq!(audit.status, StatusCode::OK);
    let audit_text = audit.text();
    let audit_json = audit.json();
    let actions: Vec<_> = audit_json["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["action"].as_str().unwrap())
        .collect();
    for expected in [
        "auth.bootstrap_begin",
        "auth.bootstrap_confirm",
        "auth.login",
        "user.create",
        "user.update",
        "profile.create",
        "profile.reissue",
        "user.disable",
        "user.reset_quota",
        "profile.revoke",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}"
        );
    }
    for secret in [
        old_private,
        old_credential,
        new_private,
        new_credential,
        fixture.session_secret.clone(),
        fixture.csrf.clone(),
        fixture.bootstrap_secret.clone(),
        PASSWORD.to_owned(),
        SOURCE_IP.to_string(),
        download_text,
    ] {
        assert!(!audit_text.contains(&secret), "audit exposed a secret");
        let stored = std::fs::read_to_string(&fixture.database_path).unwrap_or_default();
        assert!(!stored.contains(&secret));
    }
    let connection = Connection::open(&fixture.database_path).unwrap();
    let stored_audit: String = connection
        .query_row(
            "SELECT group_concat(action || ':' || metadata_json, '\n') FROM audit_events",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!stored_audit.contains(&SOURCE_IP.to_string()));
    assert!(!stored_audit.contains(&fixture.csrf));

    let deleted = send(
        &fixture.app,
        fixture.auth(
            request(Method::DELETE, &format!("/api/v1/users/{user_id}"), None),
            true,
        ),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        send(
            &fixture.app,
            fixture.auth(
                request(Method::GET, &format!("/api/v1/users/{user_id}"), None),
                false
            ),
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn user_names_over_200_unicode_scalars_are_rejected_with_the_stable_contract_error() {
    let fixture = Fixture::new();
    let created = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/users",
                Some(user_body("Name target")),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let user_id = created.json()["id"].as_str().unwrap().to_owned();
    let over_limit = "王".repeat(201);

    let rejected_create = send(
        &fixture.app,
        fixture.auth(
            request(Method::POST, "/api/v1/users", Some(user_body(&over_limit))),
            true,
        ),
    )
    .await;
    assert_eq!(rejected_create.status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected_create.json()["code"], "invalid_name");
    assert_eq!(
        rejected_create.json()["message"],
        "Имя пользователя должно содержать от 1 до 200 символов"
    );

    let rejected_update = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::PUT,
                &format!("/api/v1/users/{user_id}"),
                Some(user_body(&over_limit)),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(rejected_update.status, StatusCode::BAD_REQUEST);
    assert_eq!(rejected_update.json()["code"], "invalid_name");
    let unchanged = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, &format!("/api/v1/users/{user_id}"), None),
            false,
        ),
    )
    .await;
    assert_eq!(unchanged.json()["name"], "Name target");
}

#[tokio::test]
async fn real_api_returns_a_client_bounded_page_of_100_maximum_cjk_names() {
    let fixture = Fixture::new();
    for index in 0..100_u32 {
        let name = format!(
            "{}{}",
            "王".repeat(199),
            char::from_u32(0x4e00 + index).unwrap()
        );
        assert_eq!(name.chars().count(), 200);
        let created = send(
            &fixture.app,
            fixture.auth(
                request(Method::POST, "/api/v1/users", Some(user_body(&name))),
                true,
            ),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "user {index}");
    }

    let page = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, "/api/v1/users?page=1&page_size=100", None),
            false,
        ),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.len() > 64 * 1024,
        "page did not exercise the large-response path"
    );
    assert!(
        page.body.len() <= 128 * 1024,
        "valid page exceeds the shared client bound"
    );
    let body = page.json();
    assert_eq!(body["users"].as_array().unwrap().len(), 100);
    assert_eq!(body["total"], 100);
    for user in body["users"].as_array().unwrap() {
        assert_eq!(user["name"].as_str().unwrap().chars().count(), 200);
    }
}

#[tokio::test]
async fn user_and_profile_pages_are_bounded_and_searchable() {
    let fixture = Fixture::new();
    for index in 0..105 {
        fixture
            .db
            .create_user(NewUser {
                name: format!("Person {index:03}"),
                expires_at: None,
                quota_bytes: None,
                max_sessions: 1,
            })
            .unwrap();
    }
    let first = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, "/api/v1/users?page=1&page_size=100", None),
            false,
        ),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.json()["users"].as_array().unwrap().len(), 100);
    assert_eq!(first.json()["total"], 105);
    let second = send(
        &fixture.app,
        fixture.auth(
            request(Method::GET, "/api/v1/users?page=2&page_size=100", None),
            false,
        ),
    )
    .await;
    assert_eq!(second.json()["users"].as_array().unwrap().len(), 5);
    let search = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::GET,
                "/api/v1/users?search=person%20010&page=1&page_size=100",
                None,
            ),
            false,
        ),
    )
    .await;
    assert_eq!(search.json()["total"], 1);

    for uri in [
        "/api/v1/users?page=1&page_size=101",
        "/api/v1/users?page=0&page_size=100",
        "/api/v1/users?page=1&page_size=0",
        "/api/v1/profiles?page=1&page_size=101",
        "/api/v1/audit?page=1&page_size=101",
    ] {
        let response = send(
            &fixture.app,
            fixture.auth(request(Method::GET, uri, None), false),
        )
        .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(response.json()["code"], "invalid_pagination");
    }
}

#[tokio::test]
async fn settings_backup_maintenance_and_openapi_routes_are_honest_and_versioned() {
    let fixture = Fixture::new();
    let mut changed = settings();
    changed.retention_days = 45;
    let applied = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::PUT,
                "/api/v1/settings",
                Some(json!({"expected_revision": 1, "settings": changed})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK);
    assert_eq!(applied.json()["revision"], 2);
    assert_eq!(applied.json()["restart_required"], true);
    assert_eq!(applied.json()["settings"]["retention_days"], 45);
    let current = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/settings", None), false),
    )
    .await;
    assert_eq!(current.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(current.json()["code"], "restart_required");

    let fixture = Fixture::new();
    let backup = send(
        &fixture.app,
        fixture.auth(
            request(Method::POST, "/api/v1/backup", Some(json!({}))),
            true,
        ),
    )
    .await;
    assert_eq!(backup.status, StatusCode::BAD_REQUEST);
    assert_eq!(backup.json()["code"], "invalid_request");
    let restore = send(
        &fixture.app,
        fixture.auth(
            request(Method::POST, "/api/v1/backup/restore", Some(json!({}))),
            true,
        ),
    )
    .await;
    assert_eq!(restore.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(restore.json()["code"], "unsupported_media_type");
    for (method, uri) in [
        (Method::GET, "/api/v1/maintenance/status"),
        (Method::GET, "/api/v1/maintenance/check-update"),
        (Method::POST, "/api/v1/maintenance/apply-update"),
        (Method::POST, "/api/v1/maintenance/rollback"),
    ] {
        let body = (method == Method::POST).then(|| json!({}));
        let response = send(&fixture.app, fixture.auth(request(method, uri, body), true)).await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let expected = if cfg!(target_os = "linux") {
            "maintenance_unavailable"
        } else {
            "maintenance_unsupported_platform"
        };
        assert_eq!(response.json()["code"], expected);
    }

    let schema = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/openapi.json", None), false),
    )
    .await;
    assert_eq!(schema.status, StatusCode::OK);
    let response_headers = schema.headers.clone();
    let schema = schema.json();
    assert_eq!(schema["openapi"], "3.0.3");
    for path in [
        "/api/v1/users",
        "/api/v1/profiles",
        "/api/v1/settings",
        "/api/v1/audit",
        "/api/v1/backup",
        "/api/v1/maintenance/status",
        "/api/v1/auth/login",
        "/api/v1/metrics/summary",
    ] {
        assert!(
            schema["paths"].get(path).is_some(),
            "missing OpenAPI path {path}"
        );
    }
    assert_eq!(
        schema["components"]["schemas"]["ApiError"]["example"]["code"],
        "invalid_csrf"
    );
    assert_eq!(
        schema["components"]["schemas"]["LegacyAuthError"]["example"],
        json!({"error": "authentication failed"})
    );
    assert_eq!(
        schema["paths"]["/api/v1/auth/session"]["get"]["responses"]["401"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/LegacyAuthError"
    );
    assert!(
        schema["paths"]["/api/v1/profiles/{id}/download"]["get"]["responses"]
            .get("410")
            .is_some()
    );
    assert!(schema["paths"]["/api/v1/backup"]["post"]["responses"]
        .get("501")
        .is_none());
    assert_eq!(
        schema["paths"]["/api/v1/backup"]["post"]["responses"]["200"]["content"]["application/age"]
            ["schema"]["format"],
        "binary"
    );
    assert_eq!(
        schema["paths"]["/api/v1/backup/restore"]["post"]["requestBody"]["content"]
            ["multipart/form-data"]["schema"]["$ref"],
        "#/components/schemas/BackupRestoreRequest"
    );
    assert!(
        schema["paths"]["/api/v1/maintenance/status"]["get"]["responses"]
            .get("503")
            .is_some()
    );
    assert_eq!(
        schema["paths"]["/api/v1/settings"]["put"]["requestBody"]["content"]["application/json"]
            ["example"]["expected_revision"],
        1
    );
    assert_eq!(response_headers[http::header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn production_admin_router_keeps_proxy_https_policy() {
    let fixture = Fixture::new();
    let production = admin_router(fixture.services.clone());
    let response = send(&production, request(Method::GET, "/api/v1/users", None)).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let mut proxied = request(Method::GET, "/api/v1/users", None);
    proxy_headers(&mut proxied);
    let response = send(&production, proxied).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

struct SlowSettingsHelper {
    events: Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>,
}

impl SettingsHelper for SlowSettingsHelper {
    fn render_config(
        &self,
        _revision: u64,
        _settings: &ValidatedSettings,
    ) -> bearnet_control::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(("entered", std::time::Instant::now()));
        std::thread::sleep(std::time::Duration::from_millis(200));
        self.events
            .lock()
            .unwrap()
            .push(("finished", std::time::Instant::now()));
        Ok(())
    }

    fn reload(&self, _revision: u64) -> bearnet_control::Result<()> {
        Ok(())
    }

    fn rollback(&self, _revision: u64) -> bearnet_control::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn settings_http_apply_uses_a_blocking_bridge_without_stalling_tokio() {
    let fixture = Fixture::new();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut services = fixture.services.clone();
    services.settings = Arc::new(
        SettingsService::new(
            fixture.db.clone(),
            settings(),
            Arc::new(AvailablePorts),
            Arc::new(SlowSettingsHelper {
                events: events.clone(),
            }),
        )
        .unwrap(),
    );
    let app = admin_router_with_mode(services, AdminHttpMode::LoopbackTest);
    let heartbeat_events = events.clone();
    let heartbeat = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        heartbeat_events
            .lock()
            .unwrap()
            .push(("heartbeat", std::time::Instant::now()));
    });
    tokio::task::yield_now().await;
    let mut changed = settings();
    changed.mtu = 1400;

    let response = send(
        &app,
        fixture.auth(
            request(
                Method::PUT,
                "/api/v1/settings",
                Some(json!({"expected_revision": 1, "settings": changed})),
            ),
            true,
        ),
    )
    .await;
    heartbeat.await.unwrap();

    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let events = events.lock().unwrap();
    let finished = events
        .iter()
        .find_map(|(name, at)| (*name == "finished").then_some(*at))
        .unwrap();
    let heartbeat = events
        .iter()
        .find_map(|(name, at)| (*name == "heartbeat").then_some(*at))
        .unwrap();
    assert!(
        heartbeat < finished,
        "Tokio heartbeat stalled behind helper: {events:?}"
    );
}

#[test]
fn settings_fixture_uses_nonproduction_coherent_values() {
    let parsed =
        bearnet_control::ControlConfig::parse(include_str!("fixtures/control.toml")).unwrap();
    assert_eq!(parsed.version, 1);
    assert!(parsed.service_token.starts_with("test-only-"));
    let validated = ValidatedSettings::validate(parsed.settings, None, &AvailablePorts).unwrap();
    assert_eq!(validated.gateway_upstream, validated.relay_listen);
    assert!(validated.relay_listen.ip().is_loopback());
    assert!(validated.gateway_listen.ip().is_loopback());
    assert!(validated.admin_port >= 1024);
}

#[tokio::test]
async fn complete_production_application_mounts_admin_and_internal_routers_without_panic() {
    let fixture = Fixture::new();
    let metrics = Arc::new(bearnet_control::MetricsService::new(Arc::clone(
        &fixture.db,
    )));
    let authorization = Arc::new(bearnet_control::AuthorizationService::new(Arc::clone(
        &fixture.db,
    )));
    let app = bearnet_control::production_router(
        fixture.services.clone(),
        metrics,
        authorization,
        "test-only-internal-token".to_owned(),
    );

    let mut admin = request(Method::GET, "/api/v1/users", None);
    proxy_headers(&mut admin);
    let response = send(&app, admin).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    let mut internal = request(
        Method::POST,
        "/internal/v1/metrics/events",
        Some(json!({
            "source_id": Uuid::new_v4(),
            "transport": "udp",
            "reconnects": 0,
            "handshake_errors": 0
        })),
    );
    internal.headers_mut().insert(
        http::header::AUTHORIZATION,
        "Bearer test-only-internal-token".parse().unwrap(),
    );
    let response = send(&app, internal).await;
    assert_eq!(response.status, StatusCode::NO_CONTENT);
}

fn reject_audit_inserts(database_path: &std::path::Path) {
    let connection = Connection::open(database_path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_administrative_audit \
             BEFORE INSERT ON audit_events BEGIN \
             SELECT RAISE(ABORT, 'injected audit failure'); \
             END;",
        )
        .unwrap();
}

fn stored_audit_count(database_path: &std::path::Path, action: &str) -> i64 {
    let connection = Connection::open(database_path).unwrap();
    connection
        .query_row(
            "SELECT count(*) FROM audit_events WHERE action = ?1",
            [action],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn administrative_audit_failure_rolls_back_user_and_profile_creation_without_exposing_secrets(
) {
    let user_fixture = Fixture::new();
    reject_audit_inserts(&user_fixture.database_path);
    let response = send(
        &user_fixture.app,
        user_fixture.auth(
            request(
                Method::POST,
                "/api/v1/users",
                Some(user_body("Audit rollback")),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    let connection = Connection::open(&user_fixture.database_path).unwrap();
    let users: i64 = connection
        .query_row("SELECT count(*) FROM users", [], |row| row.get(0))
        .unwrap();
    assert_eq!(users, 0);
    assert_eq!(
        RuntimeSnapshot::load(&user_fixture.runtime_path)
            .unwrap()
            .revision,
        0
    );

    let profile_fixture = Fixture::new();
    let user = profile_fixture
        .db
        .create_user(NewUser {
            name: "Profile audit rollback".to_owned(),
            expires_at: None,
            quota_bytes: None,
            max_sessions: 1,
        })
        .unwrap();
    reject_audit_inserts(&profile_fixture.database_path);
    let response = send(
        &profile_fixture.app,
        profile_fixture.auth(
            request(
                Method::POST,
                "/api/v1/profiles",
                Some(json!({"user_id": user.id.0})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.json().get("download").is_none());
    let connection = Connection::open(&profile_fixture.database_path).unwrap();
    let profiles: i64 = connection
        .query_row("SELECT count(*) FROM profiles", [], |row| row.get(0))
        .unwrap();
    assert_eq!(profiles, 0);
    assert_eq!(
        RuntimeSnapshot::load(&profile_fixture.runtime_path)
            .unwrap()
            .revision,
        0
    );
}

#[tokio::test]
async fn administrative_audit_survives_post_commit_publication_failure() {
    let fixture = Fixture::new();
    let user = fixture
        .db
        .create_user(NewUser {
            name: "Before publication failure".to_owned(),
            expires_at: None,
            quota_bytes: Some(1000),
            max_sessions: 2,
        })
        .unwrap();
    std::fs::remove_file(&fixture.runtime_path).unwrap();
    std::fs::create_dir(&fixture.runtime_path).unwrap();

    let response = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::PUT,
                &format!("/api/v1/users/{}", user.id.0),
                Some(json!({
                    "name": "Committed with audit",
                    "expires_at": null,
                    "quota_bytes": 1000,
                    "max_sessions": 2
                })),
            ),
            true,
        ),
    )
    .await;

    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        fixture.db.user(user.id).unwrap().name,
        "Committed with audit"
    );
    let connection = Connection::open(&fixture.database_path).unwrap();
    let revision: i64 = connection
        .query_row(
            "SELECT revision FROM runtime_outbox WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(revision, 1);
    assert_eq!(stored_audit_count(&fixture.database_path, "user.update"), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn administrative_audit_maintenance_persists_intent_before_helper_and_completion_afterward() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fixture = Fixture::new();
    let database_path = fixture.database_path.clone();
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        let connection = Connection::open(database_path).unwrap();
        let pending: i64 = connection
            .query_row(
                "SELECT count(*) FROM maintenance_operations \
                 WHERE operation = 'apply_update' AND state = 'pending'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, 1, "helper ran without a durable pending intent");
        let response = format!(
            "{}\n",
            helper_status(
                &serde_json::from_str(&request).unwrap(),
                "healthy",
                Some(("apply_update", "completed")),
            )
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let mut services = fixture.services.clone();
    services.maintenance = Arc::new(MaintenanceService::new(&socket_path));
    let app = admin_router_with_mode(services, AdminHttpMode::LoopbackTest);

    let response = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    peer.await.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    let connection = Connection::open(&fixture.database_path).unwrap();
    let completed: i64 = connection
        .query_row(
            "SELECT count(*) FROM maintenance_operations \
             WHERE operation = 'apply_update' AND state = 'completed'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(completed, 1);
    assert_eq!(
        stored_audit_count(&fixture.database_path, "maintenance.apply_update_intent"),
        1
    );
    assert_eq!(
        stored_audit_count(&fixture.database_path, "maintenance.apply_update"),
        1
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn administrative_audit_maintenance_outcome_failure_is_explicit_and_recoverable() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.database_path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_maintenance_completion_audit \
             BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'maintenance.apply_update' BEGIN \
             SELECT RAISE(ABORT, 'injected completion audit failure'); \
             END;",
        )
        .unwrap();
    drop(connection);
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        let response = format!(
            "{}\n",
            helper_status(
                &serde_json::from_str(&request).unwrap(),
                "healthy",
                Some(("apply_update", "completed")),
            )
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let mut services = fixture.services.clone();
    services.maintenance = Arc::new(MaintenanceService::new(&socket_path));
    let app = admin_router_with_mode(services, AdminHttpMode::LoopbackTest);

    let response = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    peer.await.unwrap();
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["code"], "maintenance_recovery_required");
    let connection = Connection::open(&fixture.database_path).unwrap();
    let pending: i64 = connection
        .query_row(
            "SELECT count(*) FROM maintenance_operations \
             WHERE operation = 'apply_update' AND state = 'pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        pending, 1,
        "uncertain helper outcome lost its durable intent"
    );
}

fn assert_documented_response(document: &Value, path: &str, method: &str, status: StatusCode) {
    let responses = document["paths"][path][method]["responses"]
        .as_object()
        .unwrap();
    assert!(
        responses.contains_key(status.as_str()),
        "missing documented {status} for {method} {path}"
    );
    if status != StatusCode::OK {
        assert!(
            !responses.contains_key("200"),
            "generic 200 remains on {method} {path}, whose observed status is {status}"
        );
    }
}

#[tokio::test]
async fn openapi_contract_settings_example_deserializes_and_validates() {
    let fixture = Fixture::new();
    let document = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/openapi.json", None), false),
    )
    .await
    .json();
    let example = document["paths"]["/api/v1/settings"]["put"]["requestBody"]["content"]
        ["application/json"]["example"]
        .clone();
    assert_eq!(example["expected_revision"], 1);
    let settings: SettingsInput = serde_json::from_value(example["settings"].clone())
        .expect("documented settings example must satisfy the real request deserializer");
    ValidatedSettings::validate(settings, None, &AvailablePorts)
        .expect("documented complete settings example must pass validation");
}

#[tokio::test]
async fn openapi_contract_matches_live_create_no_content_and_unavailable_responses() {
    let fixture = Fixture::new();
    let document = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/openapi.json", None), false),
    )
    .await
    .json();

    let created = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/users",
                Some(user_body("OpenAPI user")),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let user_id = created.json()["id"].as_str().unwrap().to_owned();
    assert_documented_response(&document, "/api/v1/users", "post", created.status);
    assert_eq!(
        document["paths"]["/internal/v1/sessions/{id}/close"]["post"]["responses"]["404"]
            ["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/LegacyAuthError"
    );
    assert_eq!(
        document["paths"]["/api/v1/metrics/summary"]["get"]["responses"]["401"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/LegacyAuthError"
    );
    assert_eq!(
        document["paths"]["/api/v1/users"]["post"]["responses"]["201"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/UserResponse"
    );

    let issued = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/profiles",
                Some(json!({"user_id": user_id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(issued.status, StatusCode::CREATED);
    let profile_id = issued.json()["profile"]["id"].as_str().unwrap().to_owned();
    assert_documented_response(&document, "/api/v1/profiles", "post", issued.status);
    assert_eq!(
        document["paths"]["/api/v1/profiles"]["post"]["responses"]["201"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/IssuedProfileResponse"
    );

    let download = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::GET,
                &format!("/api/v1/profiles/{profile_id}/download"),
                None,
            ),
            false,
        ),
    )
    .await;
    assert_documented_response(
        &document,
        "/api/v1/profiles/{id}/download",
        "get",
        download.status,
    );

    let backup = send(
        &fixture.app,
        fixture.auth(
            request(Method::POST, "/api/v1/backup", Some(json!({}))),
            true,
        ),
    )
    .await;
    assert_eq!(backup.status, StatusCode::BAD_REQUEST);
    assert!(document["paths"]["/api/v1/backup"]["post"]["responses"]
        .get(backup.status.as_str())
        .is_some());
    assert_eq!(
        document["paths"]["/api/v1/backup"]["post"]["responses"]["200"]["content"]
            ["application/age"]["schema"]["format"],
        "binary"
    );

    let disabled = send(
        &fixture.app,
        fixture.auth(
            request(
                Method::POST,
                &format!("/api/v1/users/{user_id}/disable"),
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::NO_CONTENT);
    assert_documented_response(
        &document,
        "/api/v1/users/{id}/disable",
        "post",
        disabled.status,
    );
    assert!(
        document["paths"]["/api/v1/users/{id}/disable"]["post"]["responses"]["204"]
            .get("content")
            .is_none()
    );
}

#[cfg(target_os = "linux")]
fn maintenance_test_listener(path: &std::path::Path) -> tokio::net::UnixListener {
    use std::os::unix::fs::PermissionsExt;
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener
}

#[cfg(target_os = "linux")]
fn maintenance_test_app(
    fixture: &Fixture,
    path: &std::path::Path,
    timeout: std::time::Duration,
) -> axum::Router {
    let mut services = fixture.services.clone();
    services.maintenance = Arc::new(MaintenanceService::with_timeout(path, timeout));
    admin_router_with_mode(services, AdminHttpMode::LoopbackTest)
}

#[cfg(target_os = "linux")]
async fn accept_helper_request(
    listener: &tokio::net::UnixListener,
) -> (tokio::io::BufReader<tokio::net::UnixStream>, Value) {
    use tokio::io::AsyncBufReadExt;
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = tokio::io::BufReader::new(stream);
    let mut request = String::new();
    stream.read_line(&mut request).await.unwrap();
    let request = serde_json::from_str(&request).unwrap();
    (stream, request)
}

#[cfg(target_os = "linux")]
async fn send_helper_response(
    stream: &mut tokio::io::BufReader<tokio::net::UnixStream>,
    response: Value,
) {
    use tokio::io::AsyncWriteExt;
    stream
        .write_all(response.to_string().as_bytes())
        .await
        .unwrap();
    stream.write_all(b"\n").await.unwrap();
}

#[cfg(target_os = "linux")]
fn helper_status(request: &Value, state: &str, receipt: Option<(&str, &str)>) -> Value {
    let mut response = json!({
        "state": state,
        "current_version": "1.0.0",
        "available_version": null
    });
    if let (Some((operation, outcome)), Some(id)) =
        (receipt, request.get("operation_id").and_then(Value::as_str))
    {
        response["receipt"] = json!({
            "operation_id": id,
            "operation": operation,
            "outcome": outcome
        });
    }
    response
}

#[cfg(target_os = "linux")]
fn insert_maintenance_operation(fixture: &Fixture, id: Uuid, state: &str) {
    let completed_at = (state != "pending").then_some("2026-01-01T00:01:00Z");
    let connection = Connection::open(&fixture.database_path).unwrap();
    connection
        .execute(
            "INSERT INTO maintenance_operations \
             (id, actor, operation, state, created_at, completed_at) \
             VALUES (?1, 'admin', 'apply_update', ?2, '2026-01-01T00:00:00Z', ?3)",
            rusqlite::params![id.to_string(), state, completed_at],
        )
        .unwrap();
}

#[cfg(target_os = "linux")]
fn maintenance_operation_state(database_path: &std::path::Path, id: Uuid) -> String {
    let connection = Connection::open(database_path).unwrap();
    connection
        .query_row(
            "SELECT state FROM maintenance_operations WHERE id = ?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_recovery_timeout_after_actual_apply_reconciles_exact_receipt_and_unblocks() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_millis(50));
    let applied = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_applied = applied.clone();
    let (resume_peer, resume) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "apply_update");
        peer_applied.store(true, std::sync::atomic::Ordering::SeqCst);
        let first_id = request["operation_id"].as_str().unwrap().to_owned();
        resume.await.unwrap();
        drop(stream);

        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "status");
        assert!(request.get("operation_id").is_none());
        send_helper_response(&mut stream, helper_status(&request, "healthy", None)).await;

        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "check_update");
        send_helper_response(
            &mut stream,
            helper_status(&request, "update_available", None),
        )
        .await;

        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "status");
        assert_eq!(request["operation_id"], first_id);
        send_helper_response(
            &mut stream,
            helper_status(&request, "healthy", Some(("apply_update", "completed"))),
        )
        .await;

        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "apply_update");
        send_helper_response(
            &mut stream,
            helper_status(&request, "healthy", Some(("apply_update", "completed"))),
        )
        .await;
    });

    let response = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert!(applied.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["code"], "maintenance_recovery_required");
    resume_peer.send(()).unwrap();
    let connection = Connection::open(&fixture.database_path).unwrap();
    let (id, state): (String, String) = connection
        .query_row("SELECT id, state FROM maintenance_operations", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    let id: Uuid = id.parse().unwrap();
    assert_eq!(state, "recovery_required");

    let status = send(
        &app,
        fixture.auth(
            request(Method::GET, "/api/v1/maintenance/status", None),
            false,
        ),
    )
    .await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["recovery"]["required"], true);
    assert_eq!(
        status.json()["recovery"]["operations"][0]["operation_id"],
        id.to_string()
    );
    let check = send(
        &app,
        fixture.auth(
            request(Method::GET, "/api/v1/maintenance/check-update", None),
            false,
        ),
    )
    .await;
    assert_eq!(check.status, StatusCode::OK);
    assert_eq!(check.json()["recovery"]["required"], true);
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "recovery_required"
    );

    let blocked = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(blocked.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked.json()["code"], "maintenance_recovery_required");

    let reconciled = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(reconciled.status, StatusCode::OK);
    assert_eq!(reconciled.json()["recovery"]["required"], false);
    assert_eq!(reconciled.json()["receipt"]["operation_id"], id.to_string());
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "completed"
    );

    let allowed = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK);
    peer.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_recovery_acknowledged_and_pre_dispatch_failures_are_terminal() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&listener).await;
        send_helper_response(
            &mut stream,
            helper_status(&request, "failed", Some(("apply_update", "failed"))),
        )
        .await;
        let (mut stream, request) = accept_helper_request(&listener).await;
        send_helper_response(
            &mut stream,
            helper_status(&request, "healthy", Some(("apply_update", "completed"))),
        )
        .await;
    });
    let failed = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.json()["code"], "maintenance_unavailable");
    let connection = Connection::open(&fixture.database_path).unwrap();
    let (_id, state): (String, String) = connection
        .query_row("SELECT id, state FROM maintenance_operations", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(state, "failed");
    let allowed = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK);
    peer.await.unwrap();

    let pre_dispatch = Fixture::new();
    let response = send(
        &pre_dispatch.app,
        pre_dispatch.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/apply-update",
                Some(json!({})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["code"], "maintenance_unavailable");
    let connection = Connection::open(&pre_dispatch.database_path).unwrap();
    let state: String = connection
        .query_row("SELECT state FROM maintenance_operations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(state, "failed");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_recovery_restart_pending_reconciles_by_id_and_rejects_unknown_id() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let id = Uuid::new_v4();
    insert_maintenance_operation(&fixture, id, "pending");
    bearnet_control::MaintenanceJournal::new(fixture.db.clone())
        .recover_interrupted()
        .unwrap();
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "recovery_required"
    );
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "status");
        assert_eq!(request["operation_id"], id.to_string());
        send_helper_response(
            &mut stream,
            helper_status(&request, "failed", Some(("apply_update", "failed"))),
        )
        .await;
    });

    let unknown = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": Uuid::new_v4()})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json()["code"], "maintenance_operation_unknown");
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "recovery_required"
    );

    let reconciled = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(reconciled.status, StatusCode::OK);
    assert_eq!(reconciled.json()["recovery"]["required"], false);
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "failed"
    );
    peer.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_recovery_accepted_receipt_keeps_reconciliation_pending() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let id = Uuid::new_v4();
    insert_maintenance_operation(&fixture, id, "recovery_required");
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&listener).await;
        send_helper_response(
            &mut stream,
            helper_status(&request, "applying", Some(("apply_update", "accepted"))),
        )
        .await;
    });
    let response = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["code"], "maintenance_recovery_required");
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "recovery_required"
    );
    peer.await.unwrap();
}

#[tokio::test]
async fn maintenance_recovery_openapi_documents_typed_receipts_and_reconcile() {
    let fixture = Fixture::new();
    let document = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/openapi.json", None), false),
    )
    .await
    .json();
    let reconcile = &document["paths"]["/api/v1/maintenance/reconcile"]["post"];
    assert_eq!(
        reconcile["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/MaintenanceReconcileRequest"
    );
    assert!(reconcile["responses"].get("200").is_some());
    assert!(reconcile["responses"].get("404").is_some());
    assert!(reconcile["responses"].get("503").is_some());
    let receipt = &document["components"]["schemas"]["MaintenanceOperationReceipt"];
    for field in ["operation_id", "operation", "outcome"] {
        assert!(receipt["required"]
            .as_array()
            .unwrap()
            .contains(&json!(field)));
    }
    assert_eq!(
        receipt["properties"]["outcome"]["enum"],
        json!(["accepted", "completed", "failed", "not_received"])
    );
    assert!(document["components"]["schemas"]["MaintenanceRecovery"].is_object());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_recovery_unresolved_reads_remain_available_without_finalizing() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let id = Uuid::new_v4();
    insert_maintenance_operation(&fixture, id, "recovery_required");
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "status");
        send_helper_response(&mut stream, helper_status(&request, "healthy", None)).await;
        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "check_update");
        send_helper_response(
            &mut stream,
            helper_status(&request, "update_available", None),
        )
        .await;
    });

    let status = send(
        &app,
        fixture.auth(
            request(Method::GET, "/api/v1/maintenance/status", None),
            false,
        ),
    )
    .await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["recovery"]["required"], true);
    assert_eq!(
        status.json()["recovery"]["operations"][0]["operation_id"],
        id.to_string()
    );
    let check = send(
        &app,
        fixture.auth(
            request(Method::GET, "/api/v1/maintenance/check-update", None),
            false,
        ),
    )
    .await;
    assert_eq!(check.status, StatusCode::OK);
    assert_eq!(check.json()["recovery"]["required"], true);
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "recovery_required"
    );
    peer.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_fence_never_received_reconcile_is_idempotent_and_blocks_late_delivery() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let id = Uuid::new_v4();
    insert_maintenance_operation(&fixture, id, "recovery_required");
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let executions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peer_executions = executions.clone();
    let peer = tokio::spawn(async move {
        let mut fences = std::collections::HashMap::<(String, String), String>::new();
        for _ in 0..4 {
            let (mut stream, request) = accept_helper_request(&listener).await;
            let operation = request["operation"].as_str().unwrap();
            if operation == "status" {
                let id = request["operation_id"].as_str().unwrap().to_owned();
                let kind = request
                    .get("operation_kind")
                    .and_then(Value::as_str)
                    .unwrap_or("apply_update")
                    .to_owned();
                assert_eq!(kind, "apply_update");
                fences
                    .entry((id, kind))
                    .or_insert_with(|| "not_received".to_owned());
                send_helper_response(
                    &mut stream,
                    helper_status(&request, "healthy", Some(("apply_update", "not_received"))),
                )
                .await;
                continue;
            }
            assert_eq!(operation, "apply_update");
            let id = request["operation_id"].as_str().unwrap().to_owned();
            if fences.contains_key(&(id, "apply_update".to_owned())) {
                send_helper_response(
                    &mut stream,
                    helper_status(&request, "healthy", Some(("apply_update", "not_received"))),
                )
                .await;
            } else {
                peer_executions.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                send_helper_response(
                    &mut stream,
                    helper_status(&request, "healthy", Some(("apply_update", "completed"))),
                )
                .await;
            }
        }
    });

    let first = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.json()["receipt"]["outcome"], "not_received");
    assert_eq!(first.json()["recovery"]["required"], false);
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "not_received"
    );

    let second = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(second.json()["receipt"]["outcome"], "not_received");
    assert_eq!(
        stored_audit_count(
            &fixture.database_path,
            "maintenance.apply_update_not_received"
        ),
        1
    );

    let client = MaintenanceService::new(&socket_path);
    let late = client.apply_update(id).await.unwrap();
    assert_eq!(
        serde_json::to_value(late.receipt.unwrap()).unwrap()["outcome"],
        "not_received"
    );
    assert_eq!(executions.load(std::sync::atomic::Ordering::SeqCst), 0);

    let fresh = client.apply_update(Uuid::new_v4()).await.unwrap();
    assert_eq!(
        serde_json::to_value(fresh.receipt.unwrap()).unwrap()["outcome"],
        "completed"
    );
    assert_eq!(executions.load(std::sync::atomic::Ordering::SeqCst), 1);
    peer.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_fence_restart_pending_and_wrong_kind_remain_safe() {
    let socket_directory = tempdir().unwrap();
    let socket_path = socket_directory.path().join("helper.sock");
    let listener = maintenance_test_listener(&socket_path);
    let fixture = Fixture::new();
    let id = Uuid::new_v4();
    insert_maintenance_operation(&fixture, id, "pending");
    let connection = Connection::open(&fixture.database_path).unwrap();
    connection
        .execute(
            "UPDATE maintenance_operations SET operation = 'rollback' WHERE id = ?1",
            [id.to_string()],
        )
        .unwrap();
    bearnet_control::MaintenanceJournal::new(fixture.db.clone())
        .recover_interrupted()
        .unwrap();
    let app = maintenance_test_app(&fixture, &socket_path, std::time::Duration::from_secs(1));
    let peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&listener).await;
        assert_eq!(request["operation"], "status");
        if request.get("operation_kind").is_some() {
            assert_eq!(request["operation_kind"], "rollback");
        }
        send_helper_response(
            &mut stream,
            helper_status(&request, "healthy", Some(("rollback", "not_received"))),
        )
        .await;
    });
    let reconciled = send(
        &app,
        fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(reconciled.status, StatusCode::OK);
    assert_eq!(reconciled.json()["receipt"]["outcome"], "not_received");
    assert_eq!(
        maintenance_operation_state(&fixture.database_path, id),
        "not_received"
    );
    assert_eq!(
        stored_audit_count(&fixture.database_path, "maintenance.rollback_not_received"),
        1
    );
    peer.await.unwrap();

    let wrong_directory = tempdir().unwrap();
    let wrong_path = wrong_directory.path().join("helper.sock");
    let wrong_listener = maintenance_test_listener(&wrong_path);
    let wrong_fixture = Fixture::new();
    let wrong_id = Uuid::new_v4();
    insert_maintenance_operation(&wrong_fixture, wrong_id, "recovery_required");
    let wrong_app = maintenance_test_app(
        &wrong_fixture,
        &wrong_path,
        std::time::Duration::from_secs(1),
    );
    let wrong_peer = tokio::spawn(async move {
        let (mut stream, request) = accept_helper_request(&wrong_listener).await;
        send_helper_response(
            &mut stream,
            helper_status(&request, "healthy", Some(("rollback", "not_received"))),
        )
        .await;
    });
    let response = send(
        &wrong_app,
        wrong_fixture.auth(
            request(
                Method::POST,
                "/api/v1/maintenance/reconcile",
                Some(json!({"operation_id": wrong_id})),
            ),
            true,
        ),
    )
    .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.json()["code"], "maintenance_recovery_required");
    assert_eq!(
        maintenance_operation_state(&wrong_fixture.database_path, wrong_id),
        "recovery_required"
    );
    wrong_peer.await.unwrap();
}

#[tokio::test]
async fn maintenance_fence_openapi_documents_not_received_outcome() {
    let fixture = Fixture::new();
    let document = send(
        &fixture.app,
        fixture.auth(request(Method::GET, "/api/v1/openapi.json", None), false),
    )
    .await
    .json();
    assert_eq!(
        document["components"]["schemas"]["MaintenanceOperationReceipt"]["properties"]["outcome"]
            ["enum"],
        json!(["accepted", "completed", "failed", "not_received"])
    );
    assert!(
        document["components"]["schemas"]["MaintenanceOperationReceipt"]["description"]
            .as_str()
            .unwrap()
            .contains("late")
    );
}

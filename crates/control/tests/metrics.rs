use axum::body::Body;
use bearnet_control::http as admin_http;
use bearnet_control::http::AdminHttpMode;
use bearnet_control::{
    AdminAuthService, AuthorizationDecision, AuthorizationService, BootstrapConfirmRequest,
    ControlDb, ControlSessionId, EventCounters, Heartbeat, HostMetrics, HostMetricsSource,
    HttpsProfileConfig, IssuedProfile, MetricRange, MetricsService, NewUser, OpenSession,
    ProfileService, ProfileServiceConfig, SessionTransport, SystemHostMetrics, UserId,
};
use bearnet_control_client::ControlClient;
use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::{
    ClientHandshake, IdentityKeyPair, ProfileId, PublicKey, ServerHello, Session,
};
use bearnet_server::{IpDevice, ServerConfig, StaticProfile};
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use data_encoding::BASE32;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use http::header::{COOKIE, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "internal-test-token-with-at-least-32-bytes";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const NEW_PASSWORD: &str = "new correct horse battery staple";

struct Fixture {
    _directory: TempDir,
    path: PathBuf,
    db: Arc<ControlDb>,
    profiles: ProfileService,
    user_id: UserId,
}

fn fixture(max_sessions: u32) -> Fixture {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let runtime = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let user_id = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: None,
            quota_bytes: None,
            max_sessions,
        })
        .unwrap()
        .id;
    let mut config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x53; 32])
            .unwrap()
            .public_key(),
        "192.0.2.53:51820",
        runtime,
    );
    config.https = Some(HttpsProfileConfig {
        endpoint: "https://vpn.example".to_owned(),
        websocket_path: "/private-relay".to_owned(),
        certificate_sha256: None,
    });
    let profiles = ProfileService::new(Arc::clone(&db), config).unwrap();
    Fixture {
        _directory: directory,
        path,
        db,
        profiles,
        user_id,
    }
}

fn open(profile_id: ProfileId, transport: SessionTransport) -> OpenSession {
    OpenSession {
        profile_id,
        request_id: Uuid::new_v4(),
        transport,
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

fn account(
    authorization: &AuthorizationService,
    session: ControlSessionId,
    bytes_in: u64,
    bytes_out: u64,
) {
    assert!(matches!(
        authorization
            .heartbeat(Heartbeat {
                control_session_id: session,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: bytes_in,
                ip_bytes_out_delta: bytes_out,
            })
            .unwrap(),
        AuthorizationDecision::Allowed { .. }
    ));
}

#[derive(Clone)]
struct FixedHost(HostMetrics);

impl HostMetricsSource for FixedHost {
    fn sample(&self) -> HostMetrics {
        self.0
    }
}

fn unavailable_host() -> Arc<FixedHost> {
    Arc::new(FixedHost(HostMetrics {
        cpu_percent: None,
        memory_bytes: None,
    }))
}

fn timestamp(second: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, second)
        .single()
        .unwrap()
}

#[test]
fn auto_buckets_have_aligned_half_open_boundaries_and_empty_ranges() {
    let fixture = fixture(1);
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let session = allowed(
        authorization
            .open(open(profile.id, SessionTransport::Udp))
            .unwrap(),
    );
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let range_start = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).single().unwrap();
    let end = range_start + ChronoDuration::hours(1);

    account(&authorization, session, 8, 16);
    metrics
        .rollup(range_start - ChronoDuration::milliseconds(1))
        .unwrap();
    account(&authorization, session, 60, 30);
    metrics.rollup(range_start).unwrap();
    account(&authorization, session, 120, 60);
    metrics
        .rollup(range_start + ChronoDuration::seconds(60) - ChronoDuration::milliseconds(1))
        .unwrap();
    account(&authorization, session, 240, 120);
    metrics
        .rollup(range_start + ChronoDuration::seconds(60))
        .unwrap();
    account(&authorization, session, 32, 64);
    metrics.rollup(end).unwrap();

    let timeseries = metrics.timeseries(MetricRange::OneHour, end).unwrap();
    assert_eq!(timeseries.bucket_seconds, 60);
    assert_eq!(timeseries.points.len(), 2);
    assert_eq!(timeseries.points[0].timestamp, range_start);
    assert_eq!(timeseries.points[0].bytes_in, 180);
    assert_eq!(timeseries.points[0].bytes_out, 90);
    assert_eq!(timeseries.points[0].bits_per_second_in, 24);
    assert_eq!(timeseries.points[0].bits_per_second_out, 12);
    assert_eq!(
        timeseries.points[1].timestamp,
        range_start + ChronoDuration::seconds(60)
    );
    assert_eq!(timeseries.points[1].bytes_in, 240);
    assert_eq!(timeseries.points[1].bytes_out, 120);

    let summary = metrics.summary(MetricRange::OneHour, end).unwrap();
    assert_eq!(summary.bits_per_second_in, 0);
    assert_eq!(summary.bits_per_second_out, 0);
    assert_eq!(summary.active_sessions, 1);
    assert_eq!(summary.udp_sessions, 1);
    assert_eq!(summary.https_sessions, 0);

    for (range, seconds) in [
        (MetricRange::OneHour, 60),
        (MetricRange::TwentyFourHours, 300),
        (MetricRange::SevenDays, 3_600),
        (MetricRange::ThirtyDays, 21_600),
    ] {
        let empty = metrics
            .timeseries(range, range_start - ChronoDuration::days(31))
            .unwrap();
        assert_eq!(empty.bucket_seconds, seconds);
        assert!(empty.points.is_empty());
    }
}

#[test]
fn summary_rates_use_bits_per_second_while_timeseries_keeps_byte_counts() {
    let fixture = fixture(1);
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let session = allowed(
        authorization
            .open(open(profile.id, SessionTransport::Udp))
            .unwrap(),
    );
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let start = timestamp(0);
    account(&authorization, session, 45_000, 22_500);
    metrics.rollup(start).unwrap();
    let end = start + ChronoDuration::hours(1);

    let summary = metrics.summary(MetricRange::OneHour, end).unwrap();
    assert_eq!(summary.bits_per_second_in, 100);
    assert_eq!(summary.bits_per_second_out, 50);
    let timeseries = metrics.timeseries(MetricRange::OneHour, end).unwrap();
    assert_eq!(timeseries.points[0].bytes_in, 45_000);
    assert_eq!(timeseries.points[0].bytes_out, 22_500);
    assert_eq!(timeseries.points[0].bits_per_second_in, 6_000);
    assert_eq!(timeseries.points[0].bits_per_second_out, 3_000);
}

#[test]
fn counter_decrease_after_service_restart_produces_nonnegative_reset_deltas() {
    let fixture = fixture(1);
    let profile = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let session = allowed(
        authorization
            .open(open(profile.id, SessionTransport::Udp))
            .unwrap(),
    );
    let start = timestamp(0);
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    account(&authorization, session, 100, 200);
    metrics.rollup(start).unwrap();
    account(&authorization, session, 20, 40);
    metrics.rollup(start + ChronoDuration::seconds(60)).unwrap();
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    connection
        .execute(
            "UPDATE control_sessions SET ip_bytes_in = 5, ip_bytes_out = 7 WHERE id = ?1",
            [session.0.to_string()],
        )
        .unwrap();
    drop(connection);
    drop(metrics);

    let reopened = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    reopened
        .rollup(start + ChronoDuration::seconds(120))
        .unwrap();
    let timeseries = reopened
        .timeseries(MetricRange::OneHour, start + ChronoDuration::seconds(180))
        .unwrap();
    let bytes_in: Vec<u64> = timeseries
        .points
        .iter()
        .map(|point| point.bytes_in)
        .collect();
    let bytes_out: Vec<u64> = timeseries
        .points
        .iter()
        .map(|point| point.bytes_out)
        .collect();
    assert_eq!(bytes_in, [100, 20, 5]);
    assert_eq!(bytes_out, [200, 40, 7]);
    assert!(timeseries
        .points
        .iter()
        .all(|point| point.bits_per_second_in < u64::MAX));
}

#[test]
fn event_counters_are_reset_safe_and_scoped_to_their_source() {
    let fixture = fixture(1);
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let start = timestamp(0);
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    for (source, at, reconnects, errors) in [
        (first, start, 10, 20),
        (first, start + ChronoDuration::seconds(60), 15, 25),
        (second, start + ChronoDuration::seconds(60), 3, 4),
        (first, start + ChronoDuration::seconds(120), 2, 1),
    ] {
        metrics
            .record_events(EventCounters {
                source_id: source,
                transport: SessionTransport::Https,
                observed_at: at,
                reconnects,
                handshake_errors: errors,
            })
            .unwrap();
    }
    let timeseries = metrics
        .timeseries(MetricRange::OneHour, start + ChronoDuration::seconds(180))
        .unwrap();
    let reconnects: Vec<u64> = timeseries
        .points
        .iter()
        .map(|point| point.reconnects)
        .collect();
    let errors: Vec<u64> = timeseries
        .points
        .iter()
        .map(|point| point.handshake_errors)
        .collect();
    assert_eq!(reconnects, [10, 8, 2]);
    assert_eq!(errors, [20, 9, 1]);
}

#[test]
fn transport_totals_use_actual_open_transport_not_profile_auto_mode() {
    let fixture = fixture(2);
    let udp = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let https = fixture.profiles.create(fixture.user_id).unwrap().profile;
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let udp_session = allowed(
        authorization
            .open(open(udp.id, SessionTransport::Udp))
            .unwrap(),
    );
    allowed(
        authorization
            .open(open(https.id, SessionTransport::Https))
            .unwrap(),
    );
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let summary = metrics.summary(MetricRange::OneHour, Utc::now()).unwrap();
    assert_eq!(summary.active_sessions, 2);
    assert_eq!(summary.udp_sessions, 1);
    assert_eq!(summary.https_sessions, 1);

    authorization
        .close(Heartbeat {
            control_session_id: udp_session,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: 0,
            ip_bytes_out_delta: 0,
        })
        .unwrap();
    let summary = metrics.summary(MetricRange::OneHour, Utc::now()).unwrap();
    assert_eq!(summary.active_sessions, 1);
    assert_eq!(summary.udp_sessions, 0);
    assert_eq!(summary.https_sessions, 1);
}

#[test]
fn summary_has_exact_fields_and_real_or_explicitly_unavailable_host_metrics() {
    let fixture = fixture(1);
    let host = Arc::new(FixedHost(HostMetrics {
        cpu_percent: Some(12.5),
        memory_bytes: Some(4_096),
    }));
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), host);
    let summary = metrics.summary(MetricRange::OneHour, Utc::now()).unwrap();
    let value = serde_json::to_value(summary).unwrap();
    assert_eq!(
        value,
        json!({
            "active_sessions": 0,
            "udp_sessions": 0,
            "https_sessions": 0,
            "bits_per_second_in": 0,
            "bits_per_second_out": 0,
            "cpu_percent": 12.5,
            "memory_bytes": 4096,
            "reconnects": 0,
            "handshake_errors": 0
        })
    );

    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let value =
        serde_json::to_value(metrics.summary(MetricRange::OneHour, Utc::now()).unwrap()).unwrap();
    assert!(value["cpu_percent"].is_null());
    assert!(value["memory_bytes"].is_null());
}

#[test]
fn system_host_sampler_never_fabricates_unsupported_values() {
    let sampler = SystemHostMetrics::default();
    let sample = sampler.sample();
    if cfg!(target_os = "linux") {
        assert!(sample
            .cpu_percent
            .is_some_and(|value| value.is_finite() && (0.0..=100.0).contains(&value)));
        assert!(sample.memory_bytes.is_some_and(|value| value > 0));
    } else {
        assert_eq!(sample.cpu_percent, None);
        assert_eq!(sample.memory_bytes, None);
    }
}

#[test]
fn ended_session_history_is_paginated_and_contains_only_allowed_fields() {
    let fixture = fixture(3);
    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    let mut expected_profiles = Vec::new();
    let mut private_material = Vec::new();
    for index in 0..3 {
        let issued = fixture.profiles.create(fixture.user_id).unwrap();
        let download: Value = serde_json::from_str(&issued.download.contents).unwrap();
        private_material.push(
            download["identity_private_key"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
        private_material.push(download["https_credential"].as_str().unwrap().to_owned());
        let session = allowed(
            authorization
                .open(open(
                    issued.profile.id,
                    if index == 1 {
                        SessionTransport::Https
                    } else {
                        SessionTransport::Udp
                    },
                ))
                .unwrap(),
        );
        authorization
            .close(Heartbeat {
                control_session_id: session,
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: 10 + index,
                ip_bytes_out_delta: 20 + index,
            })
            .unwrap();
        expected_profiles.push(issued.profile.id);
    }
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    for (index, profile) in expected_profiles.iter().enumerate() {
        connection
            .execute(
                "UPDATE control_sessions SET closed_at = ?2 WHERE profile_id = ?1",
                rusqlite::params![
                    profile.0.to_string(),
                    format!("2026-01-01T00:00:0{index}.000000Z")
                ],
            )
            .unwrap();
    }
    drop(connection);
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let first = metrics.sessions(1, 2).unwrap();
    let second = metrics.sessions(2, 2).unwrap();
    let beyond = metrics.sessions(3, 2).unwrap();
    assert_eq!(first.total, 3);
    assert_eq!(first.sessions.len(), 2);
    assert_eq!(second.sessions.len(), 1);
    assert!(beyond.sessions.is_empty());
    assert!(metrics.sessions(1, 101).is_err());
    assert!(metrics.sessions(0, 100).is_err());
    assert!(metrics.sessions(1, 0).is_err());

    let serialized = serde_json::to_string(&first).unwrap();
    assert!(!serialized.contains("203.0.113.77"));
    assert!(!serialized.contains("192.0.2.53"));
    for secret in private_material {
        assert!(!serialized.contains(&secret));
    }
    let value = serde_json::to_value(&first.sessions[0]).unwrap();
    let keys: HashSet<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        HashSet::from([
            "profile_id",
            "started_at",
            "ended_at",
            "transport",
            "bytes_in",
            "bytes_out",
            "termination",
        ])
    );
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

fn totp_code(secret: &str) -> String {
    totp_code_at(secret, Utc::now())
}

fn loopback_request(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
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

async fn response(
    app: &axum::Router,
    request: Request<Body>,
) -> (StatusCode, Vec<u8>, Option<String>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_owned);
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body, cookie)
}

#[tokio::test]
async fn metrics_and_history_routes_require_admin_and_reject_invalid_queries() {
    let fixture = fixture(1);
    let auth = Arc::new(AdminAuthService::new(Arc::clone(&fixture.db)).unwrap());
    let bootstrap = auth.bootstrap_begin("admin").unwrap();
    auth.bootstrap_confirm(BootstrapConfirmRequest {
        bootstrap_token: bootstrap.bootstrap_token.clone(),
        password: bootstrap.password.clone(),
        new_password: NEW_PASSWORD.to_owned(),
        totp: totp_code(&bootstrap.totp_secret),
    })
    .unwrap();
    let auth_app = admin_http::router_with_mode(Arc::clone(&auth), AdminHttpMode::LoopbackTest);
    let (status, _, cookie) = response(
        &auth_app,
        loopback_request(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({
                "username": "admin",
                "password": NEW_PASSWORD,
                "totp": totp_code_at(&bootstrap.totp_secret, Utc::now() + ChronoDuration::seconds(30))
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.unwrap();
    let metrics = Arc::new(MetricsService::with_host_source(
        Arc::clone(&fixture.db),
        unavailable_host(),
    ));
    let app = admin_http::metrics::router_with_mode(
        Arc::clone(&metrics),
        Arc::clone(&auth),
        AdminHttpMode::LoopbackTest,
    );

    for uri in [
        "/api/v1/metrics/summary?range=1h",
        "/api/v1/metrics/timeseries?range=1h&bucket=auto",
        "/api/v1/sessions?page=1&page_size=100",
    ] {
        let (status, _, _) = response(&app, loopback_request(Method::GET, uri, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "unauthenticated {uri}");
    }
    for uri in [
        "/api/v1/metrics/summary?range=1d",
        "/api/v1/metrics/summary?range=0",
        "/api/v1/metrics/timeseries?range=1h&bucket=minute",
        "/api/v1/sessions?page=1&page_size=101",
        "/api/v1/sessions?page=1&page_size=0",
        "/api/v1/sessions?page=999999999999999999999&page_size=100",
    ] {
        let mut request = loopback_request(Method::GET, uri, None);
        request
            .headers_mut()
            .insert(COOKIE, cookie.parse().unwrap());
        let (status, _, _) = response(&app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "invalid query {uri}");
    }
    let mut request = loopback_request(Method::GET, "/api/v1/metrics/summary?range=1h", None);
    request
        .headers_mut()
        .insert(COOKIE, cookie.parse().unwrap());
    let (status, body, _) = response(&app, request).await;
    assert_eq!(status, StatusCode::OK);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 9);

    let production = admin_http::metrics::router(metrics, auth);
    let (status, _, _) = response(
        &production,
        loopback_request(Method::GET, "/api/v1/metrics/summary?range=1h", None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn download(profile: &IssuedProfile) -> Value {
    serde_json::from_str(&profile.download.contents).unwrap()
}

fn identity(profile: &IssuedProfile) -> IdentityKeyPair {
    let value = download(profile);
    IdentityKeyPair::from_private(
        hex::decode(value["identity_private_key"].as_str().unwrap()).unwrap(),
    )
    .unwrap()
}

fn static_profile(profile: &IssuedProfile) -> StaticProfile {
    StaticProfile {
        id: profile.profile.id,
        public_key: profile.profile.public_key,
        tunnel_ips: profile.profile.tunnel_ips.clone(),
    }
}

fn ipv4(source: IpAddr) -> Vec<u8> {
    let mut packet = vec![0_u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
    packet[8] = 64;
    match source {
        IpAddr::V4(source) => packet[12..16].copy_from_slice(&source.octets()),
        IpAddr::V6(_) => panic!("expected IPv4"),
    }
    packet[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 254).octets());
    packet
}

fn encode_ip(session: &mut Session, packet: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    session
        .seal_ip(packet, std::time::Instant::now())
        .unwrap()
        .encode(&mut encoded)
        .unwrap();
    encoded
}

struct MockDevice {
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
}

impl MockDevice {
    fn new() -> (
        Self,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();
        (
            Self {
                incoming: tokio::sync::Mutex::new(incoming_rx),
                outgoing: outgoing_tx,
            },
            incoming_tx,
            outgoing_rx,
        )
    }
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for MockDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            let packet =
                self.incoming.lock().await.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "test TUN closed")
                })?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            self.outgoing
                .send(packet.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "test TUN closed"))?;
            Ok(packet.len())
        }
    }
}

struct RunningControl {
    address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningControl {
    async fn start(db: Arc<ControlDb>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = bearnet_control::internal_api::router(
            Arc::new(AuthorizationService::new(db)),
            TOKEN.to_owned(),
        );
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(worker_shutdown.cancelled_owned())
            .await
            .unwrap();
        });
        Self {
            address,
            shutdown,
            task,
        }
    }

    fn client(&self) -> ControlClient {
        ControlClient::new(format!("http://{}", self.address), TOKEN.to_owned()).unwrap()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        timeout(TEST_TIMEOUT, self.task).await.unwrap().unwrap();
    }
}

async fn direct_client(
    server: SocketAddr,
    server_public: PublicKey,
    profile: &IssuedProfile,
) -> (UdpSocket, Session) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handshake, mut request) =
        ClientHandshake::start(server_public, identity(profile)).unwrap();
    let mut handshake = Some(handshake);
    let mut buffer = vec![0_u8; 65_551];
    let output = loop {
        socket.send_to(&request, server).await.unwrap();
        let (length, _) = timeout(TEST_TIMEOUT, socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let hello = ServerHello::decode(&buffer[..length]).unwrap();
        if hello.noise_message.is_empty() {
            request = handshake
                .as_ref()
                .unwrap()
                .retry(&buffer[..length])
                .unwrap();
            continue;
        }
        break handshake.take().unwrap().finish(&buffer[..length]).unwrap();
    };
    (socket, Session::new(output, std::time::Instant::now()))
}

type TestWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn websocket_client(
    gateway: SocketAddr,
    server_public: PublicKey,
    profile: &IssuedProfile,
) -> (TestWebSocket, Session) {
    let credential = download(profile)["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = Request::builder()
        .method("GET")
        .uri(format!("ws://{gateway}/private-relay"))
        .header("Host", gateway.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Protocol", "bearnet.v1")
        .header("Authorization", format!("Bearer {credential}"))
        .body(())
        .unwrap();
    let (mut socket, _) = timeout(TEST_TIMEOUT, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let (handshake, mut request) =
        ClientHandshake::start(server_public, identity(profile)).unwrap();
    let mut handshake = Some(handshake);
    let output = loop {
        socket
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                request.clone().into(),
            ))
            .await
            .unwrap();
        let response = timeout(TEST_TIMEOUT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data();
        let hello = ServerHello::decode(&response).unwrap();
        if hello.noise_message.is_empty() {
            request = handshake.as_ref().unwrap().retry(&response).unwrap();
            continue;
        }
        break handshake.take().unwrap().finish(&response).unwrap();
    };
    (socket, Session::new(output, std::time::Instant::now()))
}

struct RunningGateway {
    address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<bearnet_gateway::Result<()>>,
}

async fn start_gateway(
    relay_server: SocketAddr,
    credential: &str,
    profile_id: ProfileId,
) -> (RunningGateway, CancellationToken, JoinHandle<()>) {
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_address = decoy.local_addr().unwrap();
    let decoy_shutdown = CancellationToken::new();
    let worker_shutdown = decoy_shutdown.clone();
    let decoy_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = worker_shutdown.cancelled() => break,
                accepted = decoy.accept() => accepted,
            };
            if let Ok((mut stream, _)) = accepted {
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 1024];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        }
    });
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let config = GatewayConfig {
        listen: address,
        websocket_path: "/private-relay".to_owned(),
        credential_hashes: HashMap::from([(
            Sha256::digest(credential.as_bytes()).into(),
            profile_id,
        )]),
        decoy_upstream: url::Url::parse(&format!("http://{decoy_address}")).unwrap(),
        tunnel_upstream: relay_server,
        max_frame_bytes: MAX_FRAME_BYTES,
    };
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(run_gateway(config, shutdown.clone()));
    (
        RunningGateway {
            address,
            shutdown,
            task,
        },
        decoy_shutdown,
        decoy_task,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_direct_udp_and_websocket_relay_sessions_have_distinct_trusted_transport_labels() {
    let fixture = fixture(2);
    let udp_profile = fixture.profiles.create(fixture.user_id).unwrap();
    let https_profile = fixture.profiles.create(fixture.user_id).unwrap();
    let control = RunningControl::start(Arc::clone(&fixture.db)).await;
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_address = udp_socket.local_addr().unwrap();
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_address = relay_socket.local_addr().unwrap();
    let profiles = vec![static_profile(&udp_profile), static_profile(&https_profile)];
    let mut udp_config = ServerConfig::new(
        udp_address,
        "bearnet-test0",
        IdentityKeyPair::from_private(vec![0x61; 32]).unwrap(),
        profiles.clone(),
    )
    .unwrap();
    let server_public = udp_config.server_public_key();
    udp_config.control = Some(control.client());
    let mut relay_config = ServerConfig::new(
        relay_address,
        "bearnet-test1",
        IdentityKeyPair::from_private(vec![0x61; 32]).unwrap(),
        profiles,
    )
    .unwrap();
    relay_config.control = Some(control.client());
    let (udp_device, _udp_tun_sender, mut udp_tun_packets) = MockDevice::new();
    let (relay_device, _relay_tun_sender, mut relay_tun_packets) = MockDevice::new();
    let udp_shutdown = CancellationToken::new();
    let relay_shutdown = CancellationToken::new();
    let udp_server = tokio::spawn(bearnet_server::run_with_socket(
        udp_config,
        udp_socket,
        udp_device,
        udp_shutdown.clone(),
    ));
    let relay_server = tokio::spawn(bearnet_server::run_relay_with_socket(
        relay_config,
        relay_socket,
        relay_device,
        relay_shutdown.clone(),
    ));
    let credential = download(&https_profile)["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    let (gateway, decoy_shutdown, decoy_task) =
        start_gateway(relay_address, &credential, https_profile.profile.id).await;

    let (udp_client_socket, mut udp_session) =
        direct_client(udp_address, server_public, &udp_profile).await;
    let udp_source = udp_client_socket.local_addr().unwrap();
    let (mut websocket, mut https_session) =
        websocket_client(gateway.address, server_public, &https_profile).await;
    udp_client_socket
        .send_to(
            &encode_ip(&mut udp_session, &ipv4(udp_profile.profile.tunnel_ips[0])),
            udp_address,
        )
        .await
        .unwrap();
    websocket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            encode_ip(
                &mut https_session,
                &ipv4(https_profile.profile.tunnel_ips[0]),
            )
            .into(),
        ))
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, udp_tun_packets.recv()).await.unwrap();
    timeout(TEST_TIMEOUT, relay_tun_packets.recv())
        .await
        .unwrap();

    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let mut statement = connection
        .prepare("SELECT profile_id, id, transport FROM control_sessions")
        .unwrap();
    let rows: Vec<(String, String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    drop(statement);
    drop(connection);
    assert_eq!(rows.len(), 2);
    for profile in [&udp_profile, &https_profile] {
        let row = rows
            .iter()
            .find(|row| row.0 == profile.profile.id.0.to_string())
            .unwrap();
        let expected = if profile.profile.id == udp_profile.profile.id {
            "udp"
        } else {
            "https"
        };
        assert_eq!(row.2, expected);
    }
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let summary = metrics.summary(MetricRange::OneHour, Utc::now()).unwrap();
    assert_eq!(
        (
            summary.active_sessions,
            summary.udp_sessions,
            summary.https_sessions
        ),
        (2, 1, 1)
    );

    let authorization = AuthorizationService::new(Arc::clone(&fixture.db));
    for (_, id, _) in &rows {
        authorization
            .close(Heartbeat {
                control_session_id: ControlSessionId(Uuid::parse_str(id).unwrap()),
                request_id: Uuid::new_v4(),
                ip_bytes_in_delta: 0,
                ip_bytes_out_delta: 0,
            })
            .unwrap();
    }
    let history = serde_json::to_string(&metrics.sessions(1, 100).unwrap()).unwrap();
    assert!(!history.contains(&udp_source.ip().to_string()));
    assert!(!history.contains(&udp_source.port().to_string()));
    assert!(!history.contains("127.0.0.1"));

    udp_shutdown.cancel();
    relay_shutdown.cancel();
    timeout(TEST_TIMEOUT, udp_server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, relay_server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    gateway.shutdown.cancel();
    timeout(TEST_TIMEOUT, gateway.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    decoy_shutdown.cancel();
    timeout(TEST_TIMEOUT, decoy_task).await.unwrap().unwrap();
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_udp_cannot_bypass_gateway_on_non_loopback_relay_listener() {
    let fixture = fixture(1);
    let profile = fixture.profiles.create(fixture.user_id).unwrap();
    let control = RunningControl::start(Arc::clone(&fixture.db)).await;
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let relay_address = socket.local_addr().unwrap();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_address.port()));
    let mut config = ServerConfig::new(
        relay_address,
        "bearnet-rly0",
        IdentityKeyPair::from_private(vec![0x62; 32]).unwrap(),
        vec![static_profile(&profile)],
    )
    .unwrap();
    let server_public = config.server_public_key();
    config.control = Some(control.client());
    let (device, _tun_sender, _tun_packets) = MockDevice::new();
    let shutdown = CancellationToken::new();
    let server = tokio::spawn(bearnet_server::run_relay_with_socket(
        config,
        socket,
        device,
        shutdown.clone(),
    ));

    let direct = timeout(
        Duration::from_secs(1),
        direct_client(target, server_public, &profile),
    )
    .await;
    let bypassed_gateway = direct.is_ok();
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    let https_sessions: i64 = connection
        .query_row(
            "SELECT count(*) FROM control_sessions WHERE transport = 'https'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(connection);

    shutdown.cancel();
    let server_result = timeout(TEST_TIMEOUT, server).await.unwrap().unwrap();
    control.stop().await;

    assert!(
        !bypassed_gateway,
        "direct UDP completed a handshake on the relay listener without traversing the gateway"
    );
    assert_eq!(https_sessions, 0);
    assert!(matches!(
        server_result,
        Err(bearnet_server::ServerError::Config(
            bearnet_server::config::ConfigError::InvalidRuntimeOption("relay_listen_addr")
        ))
    ));
}

fn insert_rollup(
    connection: &rusqlite::Connection,
    timestamp: DateTime<Utc>,
    stored_seconds: i64,
    bytes_in: u64,
) {
    connection
        .execute(
            "INSERT INTO metric_rollups (\
                bucket_start, bucket_seconds, transport, bytes_in, bytes_out, reconnects, handshake_errors\
             ) VALUES (?1, ?2, 'udp', ?3, ?4, 0, 0)",
            rusqlite::params![
                timestamp.timestamp(),
                stored_seconds,
                i64::try_from(bytes_in).unwrap(),
                i64::try_from(bytes_in / 2).unwrap()
            ],
        )
        .unwrap();
}

fn point_values(
    points: &[bearnet_control::MetricsBucket],
) -> Vec<(DateTime<Utc>, u64, u64, u64, u64)> {
    points
        .iter()
        .map(|point| {
            (
                point.timestamp,
                point.bytes_in,
                point.bytes_out,
                point.bits_per_second_in,
                point.bits_per_second_out,
            )
        })
        .collect()
}

#[test]
fn non_aligned_24h_timeseries_returns_only_complete_sparse_buckets() {
    let fixture = fixture(1);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    for (day, hour, minute, bytes) in [
        (1, 11, 59, 16),
        (1, 12, 0, 100),
        (1, 12, 1, 200),
        (1, 12, 2, 400),
        (1, 12, 3, 800),
        (1, 12, 4, 1_600),
        (1, 12, 5, 3_200),
        (2, 11, 59, 1_600),
        (2, 12, 0, 6_400),
        (2, 12, 2, 12_800),
    ] {
        let timestamp = Utc
            .with_ymd_and_hms(2026, 1, day, hour, minute, 0)
            .single()
            .unwrap();
        insert_rollup(&connection, timestamp, 60, bytes);
    }
    drop(connection);
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let now = Utc.with_ymd_and_hms(2026, 1, 2, 12, 3, 0).single().unwrap();

    let timeseries = metrics
        .timeseries(MetricRange::TwentyFourHours, now)
        .unwrap();
    let at = |day, hour, minute| {
        Utc.with_ymd_and_hms(2026, 1, day, hour, minute, 0)
            .single()
            .unwrap()
    };
    assert_eq!(timeseries.bucket_seconds, 300);
    assert_eq!(
        point_values(&timeseries.points),
        vec![
            (at(1, 12, 0), 3_100, 1_550, 82, 41),
            (at(1, 12, 5), 3_200, 1_600, 85, 42),
            (at(2, 11, 55), 1_600, 800, 42, 21),
        ]
    );
}

#[test]
fn non_aligned_30d_timeseries_returns_only_complete_sparse_buckets() {
    let fixture = fixture(1);
    let connection = rusqlite::Connection::open(&fixture.path).unwrap();
    for (day, hour, bytes) in [
        (1, 11, 1_000),
        (1, 12, 27_000),
        (1, 13, 27_000),
        (1, 17, 27_000),
        (1, 18, 27_000),
        (31, 11, 27_000),
        (31, 12, 99_000),
        (31, 13, 99_000),
    ] {
        let timestamp = Utc
            .with_ymd_and_hms(2026, 1, day, hour, 0, 0)
            .single()
            .unwrap();
        insert_rollup(&connection, timestamp, 3_600, bytes);
    }
    drop(connection);
    let metrics = MetricsService::with_host_source(Arc::clone(&fixture.db), unavailable_host());
    let now = Utc
        .with_ymd_and_hms(2026, 1, 31, 13, 7, 0)
        .single()
        .unwrap();

    let timeseries = metrics.timeseries(MetricRange::ThirtyDays, now).unwrap();
    let at = |day, hour| {
        Utc.with_ymd_and_hms(2026, 1, day, hour, 0, 0)
            .single()
            .unwrap()
    };
    assert_eq!(timeseries.bucket_seconds, 21_600);
    assert_eq!(
        point_values(&timeseries.points),
        vec![
            (at(1, 12), 81_000, 40_500, 30, 15),
            (at(1, 18), 27_000, 13_500, 10, 5),
            (at(31, 6), 27_000, 13_500, 10, 5),
        ]
    );
}

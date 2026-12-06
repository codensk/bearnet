#[cfg(target_os = "linux")]
use bearnet_control::MaintenanceService;
use bearnet_control::{
    spawn_schedulers, AuditService, AvailablePorts, ControlConfig, ControlDb, Error, PortChecker,
    PortProtocol, Result, RetentionReport, RollupTask, SettingsHelper, SettingsInput,
    SettingsService, ValidatedSettings,
};
use rusqlite::Connection;
use serde_json::json;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use tempfile::{tempdir, TempDir};
use tokio_util::sync::CancellationToken;

fn input() -> SettingsInput {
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

#[derive(Default)]
struct OccupiedPorts {
    ports: HashSet<(SocketAddr, PortProtocol)>,
}

impl OccupiedPorts {
    fn with(mut self, address: &str, protocol: PortProtocol) -> Self {
        self.ports.insert((address.parse().unwrap(), protocol));
        self
    }
}

impl PortChecker for OccupiedPorts {
    fn is_occupied(&self, address: SocketAddr, protocol: PortProtocol) -> bool {
        self.ports.contains(&(address, protocol))
    }
}

#[test]
fn settings_validate_urls_domain_mtu_dns_retention_and_admin_port_boundaries() {
    for port in [1024, 9443, 65535] {
        let mut valid = input();
        valid.admin_port = port;
        valid.panel_url = format!("https://vpn.example:{port}");
        assert!(ValidatedSettings::validate(valid, None, &AvailablePorts).is_ok());
    }
    for port in [0, 1, 1023, 65536, u32::MAX] {
        let mut invalid = input();
        invalid.admin_port = port;
        assert!(matches!(
            ValidatedSettings::validate(invalid, None, &AvailablePorts),
            Err(Error::InvalidSettingsField("admin_port"))
        ));
    }

    let cases: Vec<(SettingsInput, &'static str)> = vec![
        (
            {
                let mut value = input();
                value.domain = "bad_domain".to_owned();
                value
            },
            "domain",
        ),
        (
            {
                let mut value = input();
                value.domain = "-bad.example".to_owned();
                value
            },
            "domain",
        ),
        (
            {
                let mut value = input();
                value.panel_url = "http://vpn.example:9443".to_owned();
                value
            },
            "panel_url",
        ),
        (
            {
                let mut value = input();
                value.panel_url = "https://vpn.example:9444".to_owned();
                value
            },
            "panel_url",
        ),
        (
            {
                let mut value = input();
                value.vpn_url = "https://other.example".to_owned();
                value
            },
            "vpn_url",
        ),
        (
            {
                let mut value = input();
                value.decoy_url = "ftp://decoy.example/news".to_owned();
                value
            },
            "decoy_url",
        ),
        (
            {
                let mut value = input();
                value.decoy_url = "https://user:pass@decoy.example/news".to_owned();
                value
            },
            "decoy_url",
        ),
        (
            {
                let mut value = input();
                value.decoy_url = "https://decoy.example/news#fragment".to_owned();
                value
            },
            "decoy_url",
        ),
        (
            {
                let mut value = input();
                value.mtu = 1279;
                value
            },
            "mtu",
        ),
        (
            {
                let mut value = input();
                value.mtu = 65518;
                value
            },
            "mtu",
        ),
        (
            {
                let mut value = input();
                value.dns_servers.clear();
                value
            },
            "dns_servers",
        ),
        (
            {
                let mut value = input();
                value.dns_servers = vec!["0.0.0.0".parse().unwrap()];
                value
            },
            "dns_servers",
        ),
        (
            {
                let mut value = input();
                value.dns_servers = vec!["1.1.1.1".parse().unwrap(), "1.1.1.1".parse().unwrap()];
                value
            },
            "dns_servers",
        ),
        (
            {
                let mut value = input();
                value.retention_days = 0;
                value
            },
            "retention_days",
        ),
        (
            {
                let mut value = input();
                value.retention_days = 3651;
                value
            },
            "retention_days",
        ),
        (
            {
                let mut value = input();
                value.websocket_path = "private-relay".to_owned();
                value
            },
            "websocket_path",
        ),
    ];
    for (candidate, field) in cases {
        assert!(
            matches!(
                ValidatedSettings::validate(candidate, None, &AvailablePorts),
                Err(Error::InvalidSettingsField(actual)) if actual == field
            ),
            "expected invalid {field}"
        );
    }
}

#[test]
fn public_ipv4_and_bracketed_ipv6_settings_use_canonical_host_matching() {
    for (domain, panel_url, vpn_url) in [
        (
            "203.0.113.7",
            "https://203.0.113.7:9443",
            "https://203.0.113.7",
        ),
        ("fd00::1", "https://[fd00::1]:9443", "https://[fd00::1]"),
        (
            "fd00:0:0:0:0:0:0:1",
            "https://[fd00::1]:9443",
            "https://[fd00::1]",
        ),
    ] {
        let mut candidate = input();
        candidate.domain = domain.to_owned();
        candidate.panel_url = panel_url.to_owned();
        candidate.vpn_url = vpn_url.to_owned();
        assert!(
            ValidatedSettings::validate(candidate, None, &AvailablePorts).is_ok(),
            "valid IP-only settings were rejected: {domain}"
        );
    }

    for (domain, panel_url, vpn_url, field) in [
        (
            "[fd00::1]",
            "https://[fd00::1]:9443",
            "https://[fd00::1]",
            "domain",
        ),
        (
            "fd00::1%eth0",
            "https://[fd00::1%eth0]:9443",
            "https://[fd00::1%eth0]",
            "domain",
        ),
        (
            "203.0.113.999",
            "https://203.0.113.999:9443",
            "https://203.0.113.999",
            "domain",
        ),
        (
            "fd00::1",
            "https://fd00::1:9443",
            "https://[fd00::1]",
            "panel_url",
        ),
        (
            "fd00::1",
            "https://[fd00::2]:9443",
            "https://[fd00::1]",
            "panel_url",
        ),
        (
            "203.0.113.7",
            "https://203.0.113.7:9443",
            "https://203.0.113.8",
            "vpn_url",
        ),
        (
            "203.0.113.7",
            "https://user:pass@203.0.113.7:9443",
            "https://203.0.113.7",
            "panel_url",
        ),
    ] {
        let mut candidate = input();
        candidate.domain = domain.to_owned();
        candidate.panel_url = panel_url.to_owned();
        candidate.vpn_url = vpn_url.to_owned();
        assert!(
            matches!(
                ValidatedSettings::validate(candidate, None, &AvailablePorts),
                Err(Error::InvalidSettingsField(actual)) if actual == field
            ),
            "expected {field} rejection for {domain}"
        );
    }
}

#[test]
fn listener_conflicts_occupied_ports_and_transport_labels_fail_closed() {
    let occupied = OccupiedPorts::default()
        .with("127.0.0.1:9443", PortProtocol::Tcp)
        .with("0.0.0.0:51820", PortProtocol::Udp);
    assert!(matches!(
        ValidatedSettings::validate(input(), None, &occupied),
        Err(Error::PortOccupied("admin_port"))
    ));

    let cases = vec![
        {
            let mut value = input();
            value.admin_port = 8443;
            value.panel_url = "https://vpn.example:8443".to_owned();
            value
        },
        {
            let mut value = input();
            value.relay_listen = "0.0.0.0:51821".parse().unwrap();
            value.gateway_upstream = value.relay_listen;
            value
        },
        {
            let mut value = input();
            value.gateway_listen = "0.0.0.0:8443".parse().unwrap();
            value
        },
        {
            let mut value = input();
            value.gateway_upstream = "127.0.0.1:51822".parse().unwrap();
            value
        },
        {
            let mut value = input();
            value.public_udp_endpoint = "192.0.2.20:51822".parse().unwrap();
            value
        },
        {
            let mut value = input();
            value.relay_listen = "127.0.0.1:51820".parse().unwrap();
            value.gateway_upstream = value.relay_listen;
            value
        },
    ];
    for candidate in cases {
        assert!(ValidatedSettings::validate(candidate, None, &AvailablePorts).is_err());
    }

    let valid = ValidatedSettings::validate(input(), None, &AvailablePorts).unwrap();
    assert_eq!(valid.gateway_upstream, valid.relay_listen);
    assert_ne!(valid.direct_udp_listen, valid.relay_listen);
    assert!(valid.relay_listen.ip().is_loopback());
    assert!(valid.gateway_listen.ip().is_loopback());
}

#[test]
fn current_admin_listener_is_excluded_but_a_new_occupied_admin_port_is_rejected() {
    let current = ValidatedSettings::validate(input(), None, &AvailablePorts).unwrap();
    let own_listeners = OccupiedPorts::default()
        .with("127.0.0.1:9443", PortProtocol::Tcp)
        .with("0.0.0.0:51820", PortProtocol::Udp)
        .with("127.0.0.1:51821", PortProtocol::Udp)
        .with("127.0.0.1:8443", PortProtocol::Tcp);
    assert!(ValidatedSettings::validate(input(), Some(&current), &own_listeners).is_ok());

    let mut changed = input();
    changed.admin_port = 9444;
    changed.panel_url = "https://vpn.example:9444".to_owned();
    let occupied = OccupiedPorts::default().with("127.0.0.1:9444", PortProtocol::Tcp);
    assert!(matches!(
        ValidatedSettings::validate(changed, Some(&current), &occupied),
        Err(Error::PortOccupied("admin_port"))
    ));
}

#[derive(Default)]
struct RecordingHelper {
    calls: Mutex<Vec<String>>,
    fail_reload: AtomicBool,
    fail_rollback: AtomicBool,
    observed_pending: AtomicBool,
    database_path: Mutex<Option<PathBuf>>,
}

impl RecordingHelper {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SettingsHelper for RecordingHelper {
    fn render_config(&self, revision: u64, _settings: &ValidatedSettings) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("render:{revision}"));
        if let Some(path) = self.database_path.lock().unwrap().as_ref() {
            let connection = Connection::open(path).unwrap();
            let state: String = connection
                .query_row(
                    "SELECT state FROM settings_revisions WHERE revision = ?1",
                    [i64::try_from(revision).unwrap()],
                    |row| row.get(0),
                )
                .unwrap();
            self.observed_pending
                .store(state == "pending", Ordering::SeqCst);
        }
        Ok(())
    }

    fn reload(&self, revision: u64) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("reload:{revision}"));
        if self.fail_reload.load(Ordering::SeqCst) {
            return Err(Error::MaintenanceUnavailable);
        }
        Ok(())
    }

    fn rollback(&self, revision: u64) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("rollback:{revision}"));
        if self.fail_rollback.load(Ordering::SeqCst) {
            return Err(Error::MaintenanceUnavailable);
        }
        Ok(())
    }
}

struct ServiceFixture {
    _directory: TempDir,
    database_path: PathBuf,
    service: Arc<SettingsService>,
    helper: Arc<RecordingHelper>,
}

fn service(helper: Arc<RecordingHelper>) -> ServiceFixture {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&database_path).unwrap());
    db.migrate().unwrap();
    let service = Arc::new(
        SettingsService::new(db, input(), Arc::new(AvailablePorts), helper.clone()).unwrap(),
    );
    ServiceFixture {
        _directory: directory,
        database_path,
        service,
        helper,
    }
}

#[test]
fn apply_persists_pending_before_render_then_commits_one_active_revision_and_audit() {
    let helper = Arc::new(RecordingHelper::default());
    let fixture = service(helper.clone());
    *fixture.helper.database_path.lock().unwrap() = Some(fixture.database_path.clone());
    // The trait object used during construction points to the same allocation; interior setup is complete before apply.
    let mut changed = input();
    changed.mtu = 1400;

    let applied = fixture.service.apply(changed).unwrap();

    assert_eq!(applied.revision, 2);
    assert_eq!(applied.settings.mtu, 1400);
    assert!(fixture.helper.observed_pending.load(Ordering::SeqCst));
    assert_eq!(fixture.helper.calls(), vec!["render:2", "reload:2"]);
    let connection = Connection::open(&fixture.database_path).unwrap();
    let states: Vec<(i64, String)> = connection
        .prepare("SELECT revision, state FROM settings_revisions ORDER BY revision")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert_eq!(
        states,
        vec![(1, "superseded".to_owned()), (2, "active".to_owned())]
    );
    let audit = AuditService::new(Arc::new(ControlDb::open(&fixture.database_path).unwrap()));
    let events = audit.list(1, 100).unwrap();
    let event = events
        .events
        .iter()
        .find(|event| event.action == "settings.apply")
        .unwrap();
    assert_eq!(event.metadata, json!({"revision": 2}));
    assert!(!event.metadata.to_string().contains("decoy"));
}

#[test]
fn control_config_validates_and_preserves_an_optional_certificate_pin() {
    let pin = "42".repeat(32);
    let configured = include_str!("fixtures/control.toml").replace(
        "\n[settings]\n",
        &format!("\ncertificate_sha256 = \"{pin}\"\n\n[settings]\n"),
    );
    let parsed = ControlConfig::parse(&configured).unwrap();
    assert_eq!(parsed.certificate_sha256().unwrap(), Some([0x42; 32]));
    assert!(toml::to_string(&parsed)
        .unwrap()
        .contains(&format!("certificate_sha256 = \"{pin}\"")));

    for invalid in [
        "".to_owned(),
        "0".repeat(63),
        "0".repeat(65),
        format!("{}g", "0".repeat(63)),
        "00:11:22".to_owned(),
    ] {
        let candidate = include_str!("fixtures/control.toml").replace(
            "\n[settings]\n",
            &format!("\ncertificate_sha256 = \"{invalid}\"\n\n[settings]\n"),
        );
        assert!(matches!(
            ControlConfig::parse(&candidate),
            Err(Error::InvalidControlConfig)
        ));
    }
}

struct BlockingHelper {
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
    calls: Mutex<Vec<String>>,
}

impl SettingsHelper for BlockingHelper {
    fn render_config(&self, revision: u64, _settings: &ValidatedSettings) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("render:{revision}"));
        if revision == 2 {
            self.entered.wait();
            self.release.wait();
        }
        Ok(())
    }

    fn reload(&self, revision: u64) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("reload:{revision}"));
        Ok(())
    }

    fn rollback(&self, revision: u64) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("rollback:{revision}"));
        Ok(())
    }
}

#[test]
fn concurrent_revision_conflicts_do_not_lose_updates_and_can_be_retried() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&database_path).unwrap());
    db.migrate().unwrap();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let helper = Arc::new(BlockingHelper {
        entered: entered.clone(),
        release: release.clone(),
        calls: Mutex::new(Vec::new()),
    });
    let service = Arc::new(
        SettingsService::new(db, input(), Arc::new(AvailablePorts), helper.clone()).unwrap(),
    );
    let mut first = input();
    first.mtu = 1400;
    let first_service = service.clone();
    let worker = std::thread::spawn(move || first_service.apply(first));
    entered.wait();

    let mut second = input();
    second.retention_days = 45;
    assert!(matches!(
        service.apply(second.clone()),
        Err(Error::SettingsConflict)
    ));
    release.wait();
    assert_eq!(worker.join().unwrap().unwrap().settings.mtu, 1400);
    let service = SettingsService::new(
        Arc::new(ControlDb::open(&database_path).unwrap()),
        input(),
        Arc::new(AvailablePorts),
        helper,
    )
    .unwrap();
    assert_eq!(service.current().unwrap().revision, 2);
    assert!(matches!(
        service.apply_at("admin", 1, second.clone()),
        Err(Error::SettingsConflict)
    ));

    let current = service.current().unwrap();
    let mut rebased = second;
    rebased.mtu = current.settings.mtu;
    let retried = service
        .apply_at("admin", current.revision, rebased)
        .unwrap();
    assert_eq!(retried.revision, 3);
    assert_eq!(retried.settings.mtu, 1400);
    assert_eq!(retried.settings.retention_days, 45);
    let connection = Connection::open(&database_path).unwrap();
    let active: i64 = connection
        .query_row(
            "SELECT count(*) FROM settings_revisions WHERE state = 'active'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active, 1);
}

#[test]
fn helper_failure_marks_pending_failed_keeps_active_revision_and_rolls_back() {
    let helper = Arc::new(RecordingHelper::default());
    helper.fail_reload.store(true, Ordering::SeqCst);
    let fixture = service(helper);
    let mut changed = input();
    changed.mtu = 1380;

    assert!(matches!(
        fixture.service.apply(changed),
        Err(Error::MaintenanceUnavailable)
    ));
    assert_eq!(fixture.service.current().unwrap().revision, 1);
    assert_eq!(fixture.service.current().unwrap().settings.mtu, 1420);
    assert_eq!(
        fixture.helper.calls(),
        vec!["render:2", "reload:2", "rollback:2"]
    );
    let connection = Connection::open(&fixture.database_path).unwrap();
    let states: Vec<(i64, String)> = connection
        .prepare("SELECT revision, state FROM settings_revisions ORDER BY revision")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert_eq!(
        states,
        vec![(1, "active".to_owned()), (2, "failed".to_owned())]
    );
}

#[cfg(target_os = "linux")]
async fn fake_maintenance_peer(
    listener: tokio::net::UnixListener,
    expected: Vec<&'static str>,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    tokio::spawn(async move {
        for operation in expected {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).await.unwrap();
            let request = serde_json::from_str::<serde_json::Value>(&request).unwrap();
            assert_eq!(request["operation"], operation);
            let operation_id = request
                .get("operation_id")
                .and_then(|value| value.as_str())
                .map(|value| value.parse::<uuid::Uuid>().unwrap());
            if matches!(operation, "apply_update" | "rollback") {
                assert!(
                    operation_id.is_some(),
                    "mutation omitted its operation UUID"
                );
            } else {
                assert!(operation_id.is_none());
            }
            let mut response = if operation == "check_update" {
                json!({"state":"update_available","current_version":"1.0.0","available_version":"1.1.0"})
            } else {
                json!({"state":"healthy","current_version":"1.0.0","available_version":null})
            };
            if let Some(id) = operation_id {
                response["receipt"] = json!({
                    "operation_id": id,
                    "operation": operation,
                    "outcome": "completed"
                });
            }
            stream
                .write_all(response.to_string().as_bytes())
                .await
                .unwrap();
            stream.write_all(b"\n").await.unwrap();
        }
    })
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_socket_supports_exactly_four_bounded_typed_operations() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let directory = tempdir().unwrap();
    let path = directory.path().join("helper.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().uid(), 0);
    let peer = fake_maintenance_peer(
        listener,
        vec!["status", "check_update", "apply_update", "rollback"],
    )
    .await;
    let service = MaintenanceService::new(&path);

    assert_eq!(
        service.status().await.unwrap().current_version.as_deref(),
        Some("1.0.0")
    );
    let update = service.check_update().await.unwrap();
    assert_eq!(update.available_version.as_deref(), Some("1.1.0"));
    let apply_id = uuid::Uuid::new_v4();
    let rollback_id = uuid::Uuid::new_v4();
    assert_eq!(
        service.apply_update(apply_id).await.unwrap().state,
        bearnet_control::MaintenanceState::Healthy
    );
    assert_eq!(
        service.rollback(rollback_id).await.unwrap().state,
        bearnet_control::MaintenanceState::Healthy
    );
    peer.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn maintenance_rejects_open_permissions_oversized_responses_and_timeouts() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncWriteExt;
    use tokio::time::Duration;

    let directory = tempdir().unwrap();
    let path = directory.path().join("helper.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let service = MaintenanceService::new(&path);
    assert!(matches!(
        service.status().await,
        Err(Error::MaintenancePermission)
    ));
    drop(listener);

    let bounded_path = directory.path().join("bounded.sock");
    let listener = tokio::net::UnixListener::bind(&bounded_path).unwrap();
    std::fs::set_permissions(&bounded_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(&vec![b'x'; 17 * 1024]).await.unwrap();
    });
    let service = MaintenanceService::new(&bounded_path);
    assert!(matches!(
        service.status().await,
        Err(Error::MaintenanceProtocol)
    ));
    peer.await.unwrap();

    let timeout_path = directory.path().join("timeout.sock");
    let listener = tokio::net::UnixListener::bind(&timeout_path).unwrap();
    std::fs::set_permissions(&timeout_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let peer = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let service = MaintenanceService::with_timeout(&timeout_path, Duration::from_millis(50));
    assert!(matches!(
        service.status().await,
        Err(Error::MaintenanceTimeout)
    ));
    peer.abort();
}

#[derive(Default)]
struct CountingRollup {
    calls: AtomicUsize,
    fail_first: AtomicBool,
}

impl RollupTask for CountingRollup {
    fn rollup(&self) -> Result<()> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 && self.fail_first.load(Ordering::SeqCst) {
            return Err(Error::InvalidRuntimeSnapshot);
        }
        Ok(())
    }
}

struct CountingRetention {
    calls: AtomicUsize,
    batches: AtomicUsize,
    fail_first: bool,
}

impl bearnet_control::RetentionTask for CountingRetention {
    fn run_once(&self) -> Result<RetentionReport> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call == 0 && self.fail_first {
            return Err(Error::InvalidRuntimeSnapshot);
        }
        let has_more = self.batches.load(Ordering::SeqCst) > 0;
        if has_more {
            self.batches.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(RetentionReport {
            sessions_deleted: u64::from(has_more),
            rollups_deleted: 0,
            has_more,
        })
    }
}

async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn scheduler_rolls_up_immediately_then_every_sixty_seconds_and_retries_errors() {
    let metrics = Arc::new(CountingRollup::default());
    metrics.fail_first.store(true, Ordering::SeqCst);
    let retention = Arc::new(CountingRetention {
        calls: AtomicUsize::new(0),
        batches: AtomicUsize::new(0),
        fail_first: false,
    });
    let shutdown = CancellationToken::new();
    let handles = spawn_schedulers(metrics.clone(), retention, shutdown.clone());
    settle().await;
    assert_eq!(metrics.calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    settle().await;
    assert_eq!(metrics.calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(metrics.calls.load(Ordering::SeqCst), 2);

    shutdown.cancel();
    settle().await;
    assert!(handles.metrics.is_finished());
    assert!(handles.retention.is_finished());
}

#[tokio::test(start_paused = true)]
async fn scheduler_repeats_bounded_retention_batches_cooperatively_then_retries_hourly() {
    let metrics = Arc::new(CountingRollup::default());
    let retention = Arc::new(CountingRetention {
        calls: AtomicUsize::new(0),
        batches: AtomicUsize::new(3),
        fail_first: false,
    });
    let shutdown = CancellationToken::new();
    let handles = spawn_schedulers(metrics, retention.clone(), shutdown.clone());
    settle().await;
    assert_eq!(retention.calls.load(Ordering::SeqCst), 4);

    tokio::time::advance(std::time::Duration::from_secs(3599)).await;
    settle().await;
    assert_eq!(retention.calls.load(Ordering::SeqCst), 4);
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(retention.calls.load(Ordering::SeqCst), 5);

    shutdown.cancel();
    settle().await;
    assert!(handles.metrics.is_finished());
    assert!(handles.retention.is_finished());
}

#[test]
fn occupied_checker_distinguishes_tcp_and_udp() {
    let checker = OccupiedPorts::default().with("127.0.0.1:9443", PortProtocol::Tcp);
    assert!(checker.is_occupied("127.0.0.1:9443".parse().unwrap(), PortProtocol::Tcp));
    assert!(!checker.is_occupied("127.0.0.1:9443".parse().unwrap(), PortProtocol::Udp));
}

#[tokio::test(start_paused = true)]
async fn scheduler_retries_a_failed_retention_pass_on_the_next_hour() {
    let metrics = Arc::new(CountingRollup::default());
    let retention = Arc::new(CountingRetention {
        calls: AtomicUsize::new(0),
        batches: AtomicUsize::new(0),
        fail_first: true,
    });
    let shutdown = CancellationToken::new();
    let handles = spawn_schedulers(metrics, retention.clone(), shutdown.clone());
    settle().await;
    assert_eq!(retention.calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(std::time::Duration::from_secs(3600)).await;
    settle().await;
    assert_eq!(retention.calls.load(Ordering::SeqCst), 2);

    shutdown.cancel();
    settle().await;
    assert!(handles.metrics.is_finished());
    assert!(handles.retention.is_finished());
}

#[test]
fn settings_recovery_failed_rollback_after_commit_failure_stays_pending_until_restart_recovers() {
    let helper = Arc::new(RecordingHelper::default());
    let fixture = service(helper.clone());
    let connection = Connection::open(&fixture.database_path).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_settings_active_commit \
             BEFORE UPDATE OF state ON settings_revisions \
             WHEN OLD.state = 'pending' AND NEW.state = 'active' BEGIN \
             SELECT RAISE(ABORT, 'injected active commit failure'); \
             END;",
        )
        .unwrap();
    drop(connection);
    fixture.helper.fail_rollback.store(true, Ordering::SeqCst);
    let mut changed = input();
    changed.mtu = 1380;

    let error = fixture.service.apply(changed).unwrap_err();
    let connection = Connection::open(&fixture.database_path).unwrap();
    let state: String = connection
        .query_row(
            "SELECT state FROM settings_revisions WHERE revision = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "pending", "failed rollback escaped startup recovery");
    assert_eq!(
        error.to_string(),
        "settings recovery is required before further changes"
    );
    assert_eq!(fixture.service.current().unwrap().revision, 1);
    assert_eq!(fixture.service.current().unwrap().settings.mtu, 1420);

    fixture.helper.fail_rollback.store(false, Ordering::SeqCst);
    let recovered = SettingsService::new(
        fixture.service.db(),
        input(),
        Arc::new(AvailablePorts),
        helper.clone(),
    )
    .unwrap();
    assert_eq!(recovered.current().unwrap().revision, 1);
    assert_eq!(recovered.current().unwrap().settings.mtu, 1420);
    let rollback_calls = helper
        .calls()
        .into_iter()
        .filter(|call| call == "rollback:2")
        .count();
    assert_eq!(
        rollback_calls, 2,
        "restart did not retry the interrupted rollback"
    );
    let state: String = connection
        .query_row(
            "SELECT state FROM settings_revisions WHERE revision = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "failed");
}

#[test]
fn settings_recovery_interrupted_pending_restart_retries_until_rollback_succeeds() {
    let helper = Arc::new(RecordingHelper::default());
    let fixture = service(helper.clone());
    let settings_json =
        serde_json::to_string(&fixture.service.current().unwrap().settings).unwrap();
    let connection = Connection::open(&fixture.database_path).unwrap();
    connection
        .execute(
            "INSERT INTO settings_revisions (revision, state, settings_json, created_at) \
             VALUES (2, 'pending', ?1, '2026-01-01T00:00:00Z')",
            [settings_json],
        )
        .unwrap();
    fixture.helper.fail_rollback.store(true, Ordering::SeqCst);

    let error = match SettingsService::new(
        fixture.service.db(),
        input(),
        Arc::new(AvailablePorts),
        helper.clone(),
    ) {
        Ok(_) => panic!("restart ignored a failed rollback"),
        Err(error) => error,
    };
    assert_eq!(
        error.to_string(),
        "settings recovery is required before further changes"
    );
    let state: String = connection
        .query_row(
            "SELECT state FROM settings_revisions WHERE revision = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "pending");

    fixture.helper.fail_rollback.store(false, Ordering::SeqCst);
    let recovered = SettingsService::new(
        fixture.service.db(),
        input(),
        Arc::new(AvailablePorts),
        helper,
    )
    .unwrap();
    assert_eq!(recovered.current().unwrap().revision, 1);
    let state: String = connection
        .query_row(
            "SELECT state FROM settings_revisions WHERE revision = 2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "failed");
}

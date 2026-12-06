#![cfg(target_os = "linux")]

use bearnet_control::{
    AvailablePorts, ControlConfig, ControlDb, MaintenanceOperationKind, MaintenanceSettingsHelper,
    RuntimeSnapshot, SettingsHelper, SettingsInput, SettingsRenderer, SettingsService,
    ValidatedSettings,
};
use rusqlite::Connection;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::tempdir;
use uuid::Uuid;

struct LocalHelper;

impl SettingsHelper for LocalHelper {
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

fn input() -> SettingsInput {
    SettingsInput {
        admin_port: 9443,
        domain: "192.0.2.20".to_owned(),
        panel_url: "https://192.0.2.20:9443".to_owned(),
        vpn_url: "https://192.0.2.20:443".to_owned(),
        decoy_url: "https://decoy.example/".to_owned(),
        public_udp_endpoint: "192.0.2.20:51820".parse().unwrap(),
        direct_udp_listen: "0.0.0.0:51820".parse().unwrap(),
        relay_listen: "127.0.0.1:51821".parse().unwrap(),
        gateway_listen: "127.0.0.1:18443".parse().unwrap(),
        gateway_upstream: "127.0.0.1:51821".parse().unwrap(),
        dns_servers: vec!["1.1.1.1".parse().unwrap()],
        mtu: 1420,
        retention_days: 30,
        websocket_path: "/private-relay".to_owned(),
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    db: Arc<ControlDb>,
    config_path: PathBuf,
    server_path: PathBuf,
    gateway_path: PathBuf,
    caddy_path: PathBuf,
    systemctl_log: PathBuf,
    fail_caddy: PathBuf,
    fail_gateway: PathBuf,
    control_activating: PathBuf,
    renderer: SettingsRenderer,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let root = directory.path();
        let config_path = root.join("control.toml");
        let server_path = root.join("server.toml");
        let gateway_path = root.join("gateway.toml");
        let caddy_path = root.join("Caddyfile");
        let runtime_path = root.join("runtime.json");
        let database_path = root.join("control.db");
        RuntimeSnapshot {
            revision: 0,
            profiles: vec![],
        }
        .write_atomic(&runtime_path)
        .unwrap();
        let config = ControlConfig {
            version: 1,
            database_path: database_path.clone(),
            runtime_path,
            service_token: "test-only-service-token".to_owned(),
            server_identity_private_key: "11".repeat(32),
            maintenance_socket: PathBuf::from("/run/bearnet/helper.sock"),
            certificate_sha256: None,
            server_config_path: Some(server_path.clone()),
            gateway_config_path: Some(gateway_path.clone()),
            caddy_config_path: Some(caddy_path.clone()),
            public_addresses: vec!["192.0.2.20".parse().unwrap()],
            settings: input(),
        };
        fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let db = Arc::new(ControlDb::open(database_path).unwrap());
        db.migrate().unwrap();
        SettingsService::new(
            db.clone(),
            input(),
            Arc::new(AvailablePorts),
            Arc::new(LocalHelper),
        )
        .unwrap();
        let caddy_program = root.join("caddy-apply");
        let fail_caddy = root.join("fail-caddy");
        fs::write(
            &caddy_program,
            format!(
                "#!/bin/bash\nset -Eeuo pipefail\n[[ ! -e {} ]] || exit 1\nout=$1\ndir=$(dirname -- \"$out\")\nmkdir -p \"$dir/caddy\"\nprintf 'gateway=%s\\nadmin=%s\\n' \"$BEARNET_GATEWAY_ADDR\" \"$BEARNET_ADMIN_PORT\" >\"$out\"\nprintf 'decoy\\n' >\"$dir/caddy/decoy.snippet\"\nprintf 'admin\\n' >\"$dir/caddy/admin.snippet\"\nprintf 'certificate\\n' >\"$BEARNET_CERTIFICATE_OUTPUT\"\nprintf 'private-key\\n' >\"$BEARNET_PRIVATE_KEY_OUTPUT\"\nprintf 'BEARNET_CERTIFICATE_SHA256=%s\\n' '{}'\n",
                fail_caddy.display(),
                "ab".repeat(32),
            ),
        )
        .unwrap();
        fs::set_permissions(&caddy_program, fs::Permissions::from_mode(0o700)).unwrap();
        let systemctl = root.join("systemctl");
        let systemctl_log = root.join("systemctl.log");
        let fail_gateway = root.join("fail-gateway");
        let control_activating = root.join("control-activating");
        fs::write(
            &systemctl,
            format!(
                "#!/bin/bash\nset -Eeuo pipefail\nprintf '%s\\n' \"$*\" >>{}\nif [[ $1 == show ]]; then\nif [[ -e {} ]]; then echo activating; else echo active; fi\nexit 0\nfi\nif [[ $* == *bearnet-gateway.service* && -e {} ]]; then\nexit 1\nfi\n",
                systemctl_log.display(),
                control_activating.display(),
                fail_gateway.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o700)).unwrap();
        let state_root = root.join("transactions");
        let renderer =
            SettingsRenderer::new(config_path.clone(), caddy_program, systemctl, state_root);
        Self {
            _directory: directory,
            db,
            config_path,
            server_path,
            gateway_path,
            caddy_path,
            systemctl_log,
            fail_caddy,
            fail_gateway,
            control_activating,
            renderer,
        }
    }

    fn pending(&self, revision: u64, settings: SettingsInput) {
        let active = SettingsService::new(
            self.db.clone(),
            input(),
            Arc::new(AvailablePorts),
            Arc::new(LocalHelper),
        )
        .unwrap()
        .current()
        .unwrap();
        let validated =
            ValidatedSettings::validate(settings, Some(&active.settings), &AvailablePorts).unwrap();
        Connection::open(&self.config().database_path)
            .unwrap()
            .execute(
                "INSERT INTO settings_revisions (revision, state, settings_json, created_at) VALUES (?1, 'pending', ?2, '2030-01-01T00:00:00Z')",
                rusqlite::params![i64::try_from(revision).unwrap(), serde_json::to_string(&validated).unwrap()],
            )
            .unwrap();
    }

    fn config(&self) -> ControlConfig {
        ControlConfig::load(&self.config_path).unwrap()
    }

    fn states(&self) -> Vec<(i64, String)> {
        Connection::open(self.config().database_path)
            .unwrap()
            .prepare("SELECT revision, state FROM settings_revisions ORDER BY revision")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    }
}

fn changed() -> SettingsInput {
    let mut settings = input();
    settings.mtu = 1400;
    settings.relay_listen = "127.0.0.1:51831".parse().unwrap();
    settings.gateway_upstream = settings.relay_listen;
    settings.gateway_listen = "127.0.0.1:18444".parse().unwrap();
    settings
}

fn operation(revision: u64, kind: MaintenanceOperationKind) -> Uuid {
    MaintenanceSettingsHelper::operation_id(revision, kind)
}

#[test]
fn fixed_renderer_applies_pending_settings_and_rolls_back_only_configuration() {
    let fixture = Fixture::new();
    let binary = fixture
        .config_path
        .parent()
        .unwrap()
        .join("bearnet-server-binary");
    fs::write(&binary, "release-binary-must-not-change").unwrap();
    fixture.renderer.render_install().unwrap();
    let server_before = fs::read(&fixture.server_path).unwrap();
    let gateway_before = fs::read(&fixture.gateway_path).unwrap();
    let caddy_before = fs::read(&fixture.caddy_path).unwrap();
    fixture.pending(2, changed());

    let random_release = Uuid::new_v4();
    assert!(fixture.renderer.apply_pending(random_release).is_err());
    assert_eq!(fs::read(&fixture.server_path).unwrap(), server_before);
    fixture
        .renderer
        .apply_pending(operation(2, MaintenanceOperationKind::ApplyUpdate))
        .unwrap();

    let server_after = fs::read_to_string(&fixture.server_path).unwrap();
    assert!(server_after.contains("127.0.0.1:51831"));
    assert!(fs::read_to_string(&fixture.gateway_path)
        .unwrap()
        .contains("127.0.0.1:18444"));
    assert!(fs::read_to_string(&fixture.caddy_path)
        .unwrap()
        .contains("127.0.0.1:18444"));
    assert_eq!(fixture.config().settings.mtu, 1400);
    assert_eq!(
        fixture.states(),
        vec![(1, "active".to_owned()), (2, "pending".to_owned())]
    );
    assert_eq!(
        fs::read_to_string(&binary).unwrap(),
        "release-binary-must-not-change"
    );
    let log = fs::read_to_string(&fixture.systemctl_log).unwrap();
    assert!(!log.contains("bearnet-control.service"));
    assert!(log.contains("restart bearnet-server.service bearnet-gateway.service"));
    assert!(log.contains("restart caddy.service"));
    assert!(!log.contains("reload caddy.service"));

    fixture
        .renderer
        .rollback_pending(operation(2, MaintenanceOperationKind::Rollback))
        .unwrap();
    assert_eq!(fs::read(&fixture.server_path).unwrap(), server_before);
    assert_eq!(fs::read(&fixture.gateway_path).unwrap(), gateway_before);
    assert_eq!(fs::read(&fixture.caddy_path).unwrap(), caddy_before);
    assert_eq!(
        fs::read_to_string(&binary).unwrap(),
        "release-binary-must-not-change"
    );
}

#[test]
fn failed_dependent_restart_restores_previous_working_configuration() {
    let fixture = Fixture::new();
    fixture.renderer.render_install().unwrap();
    let before = fs::read(&fixture.server_path).unwrap();
    fixture.pending(2, changed());
    fs::write(&fixture.fail_gateway, "injected failure").unwrap();

    assert!(fixture
        .renderer
        .apply_pending(operation(2, MaintenanceOperationKind::ApplyUpdate))
        .is_err());

    assert_eq!(fs::read(&fixture.server_path).unwrap(), before);
    assert_eq!(
        fixture.states(),
        vec![(1, "active".to_owned()), (2, "pending".to_owned())]
    );
    fs::remove_file(&fixture.fail_gateway).unwrap();
    fixture
        .renderer
        .rollback_pending(operation(2, MaintenanceOperationKind::Rollback))
        .unwrap();
    assert_eq!(fs::read(&fixture.server_path).unwrap(), before);
}

#[test]
fn startup_rollback_restores_config_and_queues_units_waiting_for_control_readiness() {
    let fixture = Fixture::new();
    fixture.renderer.render_install().unwrap();
    fs::set_permissions(&fixture.server_path, fs::Permissions::from_mode(0o600)).unwrap();
    let original = fs::read(&fixture.server_path).unwrap();
    let original_metadata = fs::metadata(&fixture.server_path).unwrap();
    fixture.pending(2, changed());
    fixture
        .renderer
        .apply_pending(operation(2, MaintenanceOperationKind::ApplyUpdate))
        .unwrap();
    fs::write(&fixture.control_activating, b"").unwrap();
    fs::write(&fixture.systemctl_log, b"").unwrap();

    fixture
        .renderer
        .rollback_pending(operation(2, MaintenanceOperationKind::Rollback))
        .unwrap();

    assert_eq!(fs::read(&fixture.server_path).unwrap(), original);
    let restored = fs::metadata(&fixture.server_path).unwrap();
    assert_eq!(restored.mode(), original_metadata.mode());
    assert_eq!(restored.uid(), original_metadata.uid());
    assert_eq!(restored.gid(), original_metadata.gid());
    let commands = fs::read_to_string(&fixture.systemctl_log).unwrap();
    assert!(commands.lines().any(|command| {
        command == "--no-block restart bearnet-server.service bearnet-gateway.service"
    }));
    assert!(commands
        .lines()
        .any(|command| command == "restart caddy.service"));
}

#[test]
fn renderer_rejects_missing_pending_revision_without_touching_configs() {
    let fixture = Fixture::new();
    fixture.renderer.render_install().unwrap();
    let before = fs::read(&fixture.server_path).unwrap();

    assert!(fixture
        .renderer
        .apply_pending(operation(2, MaintenanceOperationKind::ApplyUpdate))
        .is_err());
    assert!(fixture
        .renderer
        .rollback_pending(operation(2, MaintenanceOperationKind::Rollback))
        .is_err());
    assert_eq!(fs::read(&fixture.server_path).unwrap(), before);
}

#[test]
fn pre_activation_caddy_failure_neither_deletes_configs_nor_restarts_services() {
    let fixture = Fixture::new();
    fixture.renderer.render_install().unwrap();
    let control_before = fs::read(&fixture.config_path).unwrap();
    let server_before = fs::read(&fixture.server_path).unwrap();
    fixture.pending(2, changed());
    fs::write(&fixture.fail_caddy, "injected candidate failure").unwrap();

    assert!(fixture
        .renderer
        .apply_pending(operation(2, MaintenanceOperationKind::ApplyUpdate))
        .is_err());

    assert_eq!(fs::read(&fixture.config_path).unwrap(), control_before);
    assert_eq!(fs::read(&fixture.server_path).unwrap(), server_before);
    assert!(!fixture.systemctl_log.exists());
}

#[test]
fn renderer_makes_caddy_snippets_traversable_by_their_readers() {
    let fixture = Fixture::new();
    fixture.renderer.render_install().unwrap();

    let directory = fixture.caddy_path.parent().unwrap().join("caddy");
    let metadata = fs::metadata(&directory).unwrap();
    let snippet = fs::metadata(directory.join("decoy.snippet")).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o750);
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.gid(), snippet.gid());
    assert_eq!(snippet.permissions().mode() & 0o777, 0o640);
}

#[test]
fn production_renderer_uses_fixed_paths_not_panel_supplied_paths() {
    let renderer = SettingsRenderer::production();
    assert_eq!(
        renderer.config_path(),
        Path::new("/etc/bearnet/control.toml")
    );
}

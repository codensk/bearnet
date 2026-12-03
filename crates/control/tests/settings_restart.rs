use bearnet_control::{
    AvailablePorts, ControlDb, Error, Result, SettingsHelper, SettingsInput, SettingsService,
    ValidatedSettings,
};
use rusqlite::Connection;
use std::sync::Arc;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

struct SuccessfulHelper;

impl SettingsHelper for SuccessfulHelper {
    fn render_config(&self, _revision: u64, _settings: &ValidatedSettings) -> Result<()> {
        Ok(())
    }

    fn reload(&self, _revision: u64) -> Result<()> {
        Ok(())
    }

    fn rollback(&self, _revision: u64) -> Result<()> {
        Ok(())
    }
}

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
        dns_servers: vec!["1.1.1.1".parse().unwrap()],
        mtu: 1420,
        retention_days: 30,
        websocket_path: "/private-relay".to_owned(),
    }
}

#[test]
fn successful_commit_cancels_injected_shutdown_after_active_revision_and_audit() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("control.db");
    let db = Arc::new(ControlDb::open(&database_path).unwrap());
    db.migrate().unwrap();
    SettingsService::new(
        db.clone(),
        input(),
        Arc::new(AvailablePorts),
        Arc::new(SuccessfulHelper),
    )
    .unwrap();
    let shutdown = CancellationToken::new();
    let service = SettingsService::new_with_shutdown(
        db,
        input(),
        Arc::new(AvailablePorts),
        Arc::new(SuccessfulHelper),
        shutdown.clone(),
    )
    .unwrap();
    let mut changed = input();
    changed.mtu = 1400;

    let applied = service.apply(changed).unwrap();

    assert_eq!(
        serde_json::to_value(&applied).unwrap()["restart_required"],
        true
    );
    assert!(shutdown.is_cancelled());
    assert!(matches!(service.current(), Err(Error::RestartRequired)));
    let connection = Connection::open(&database_path).unwrap();
    let active: String = connection
        .query_row(
            "SELECT settings_json FROM settings_revisions WHERE revision = 2 AND state = 'active'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(active.contains("1400"));
    let audit: i64 = connection
        .query_row(
            "SELECT count(*) FROM audit_events WHERE action = 'settings.apply'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audit, 1);
}

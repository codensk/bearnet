#![cfg(target_os = "linux")]

use bearnet_control::{
    AvailablePorts, ControlDb, Error, MaintenanceOperationKind, MaintenanceService,
    MaintenanceSettingsHelper, Result, SettingsHelper, SettingsInput, SettingsService,
    ValidatedSettings,
};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct LocalHelper;

impl SettingsHelper for LocalHelper {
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
        domain: "192.0.2.20".to_owned(),
        panel_url: "https://192.0.2.20:9443".to_owned(),
        vpn_url: "https://192.0.2.20".to_owned(),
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

fn database() -> (tempfile::TempDir, Arc<ControlDb>) {
    let directory = tempdir().unwrap();
    let db = Arc::new(ControlDb::open(directory.path().join("control.db")).unwrap());
    db.migrate().unwrap();
    SettingsService::new(
        db.clone(),
        input(),
        Arc::new(AvailablePorts),
        Arc::new(LocalHelper),
    )
    .unwrap();
    (directory, db)
}

fn service_with_maintenance(db: Arc<ControlDb>, socket: &std::path::Path) -> Arc<SettingsService> {
    let maintenance = MaintenanceService::with_timeout(socket, Duration::from_secs(1));
    Arc::new(
        SettingsService::new_with_shutdown(
            db.clone(),
            input(),
            Arc::new(AvailablePorts),
            Arc::new(MaintenanceSettingsHelper::new(db, maintenance)),
            CancellationToken::new(),
        )
        .unwrap(),
    )
}

fn listener(path: &std::path::Path) -> UnixListener {
    use std::os::unix::fs::PermissionsExt;
    let listener = UnixListener::bind(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener
}

async fn respond(
    listener: UnixListener,
    responses: Vec<(&'static str, &'static str)>,
) -> Vec<Uuid> {
    let mut received = Vec::new();
    for (operation, outcome) in responses {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        let request: serde_json::Value = serde_json::from_str(&request).unwrap();
        assert_eq!(request["operation"], operation);
        if operation == "status" {
            assert_eq!(request["operation_kind"], "apply_update");
        }
        let id = Uuid::parse_str(request["operation_id"].as_str().unwrap()).unwrap();
        received.push(id);
        let receipt_operation = if operation == "status" {
            "apply_update"
        } else {
            operation
        };
        let response = json!({
            "state": if outcome == "accepted" { "applying" } else { "healthy" },
            "current_version": "0.1.0",
            "available_version": null,
            "receipt": {
                "operation_id": id,
                "operation": receipt_operation,
                "outcome": outcome,
            }
        });
        stream
            .write_all(response.to_string().as_bytes())
            .await
            .unwrap();
        stream.write_all(b"\n").await.unwrap();
    }
    received
}

#[test]
fn settings_uuid_namespace_is_deterministic_and_separates_operations() {
    assert_eq!(
        MaintenanceSettingsHelper::operation_id(2, MaintenanceOperationKind::ApplyUpdate),
        Uuid::parse_str("3c0aac01-9539-59f0-949d-485dd186e810").unwrap()
    );
    assert_eq!(
        MaintenanceSettingsHelper::operation_id(2, MaintenanceOperationKind::Rollback),
        Uuid::parse_str("52253925-5009-55e4-88e0-61eb9f3cd7b6").unwrap()
    );
    assert_ne!(
        MaintenanceSettingsHelper::operation_id(3, MaintenanceOperationKind::ApplyUpdate),
        MaintenanceSettingsHelper::operation_id(2, MaintenanceOperationKind::ApplyUpdate)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_apply_uses_the_real_four_operation_maintenance_boundary() {
    let (_directory, db) = database();
    let socket_directory = tempdir().unwrap();
    let socket = socket_directory.path().join("helper.sock");
    let peer = tokio::spawn(respond(
        listener(&socket),
        vec![("apply_update", "completed")],
    ));
    let service = service_with_maintenance(db, &socket);
    let mut changed = input();
    changed.mtu = 1400;

    let applied = service.apply(changed).unwrap();

    assert_eq!(applied.revision, 2);
    assert_eq!(applied.settings.mtu, 1400);
    assert_eq!(
        peer.await.unwrap(),
        vec![MaintenanceSettingsHelper::operation_id(
            2,
            MaintenanceOperationKind::ApplyUpdate
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_receipt_is_polled_until_a_terminal_matching_receipt() {
    let (_directory, db) = database();
    let socket_directory = tempdir().unwrap();
    let socket = socket_directory.path().join("helper.sock");
    let peer = tokio::spawn(respond(
        listener(&socket),
        vec![("apply_update", "accepted"), ("status", "completed")],
    ));
    let service = service_with_maintenance(db, &socket);
    let mut changed = input();
    changed.mtu = 1400;

    let applied = service.apply(changed).unwrap();

    assert_eq!(applied.revision, 2);
    let ids = peer.await.unwrap();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|id| *id == ids[0]));
}

#[tokio::test]
async fn production_maintenance_uses_only_the_fixed_privileged_client() {
    let directory = tempdir().unwrap();
    let request_log = directory.path().join("request.json");
    let client = directory.path().join("maintenance-client");
    std::fs::write(
        &client,
        format!(
            "#!/bin/sh\ncat >{}\nprintf '%s\\n' '{{\"state\":\"healthy\",\"current_version\":\"0.1.0\",\"available_version\":null}}'\n",
            request_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755)).unwrap();
    let service = MaintenanceService::with_privileged_client(&client);

    let status = service.status().await.unwrap();

    assert_eq!(status.current_version.as_deref(), Some("0.1.0"));
    let request: serde_json::Value =
        serde_json::from_slice(&std::fs::read(request_log).unwrap()).unwrap();
    assert_eq!(request, json!({"operation":"status"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_terminal_receipt_rolls_back_without_committing_settings() {
    let (_directory, db) = database();
    let socket_directory = tempdir().unwrap();
    let socket = socket_directory.path().join("helper.sock");
    let peer_socket = socket.clone();
    let peer = tokio::spawn(async move {
        let listener = listener(&peer_socket);
        let first = tokio::spawn(respond(
            listener,
            vec![("apply_update", "failed"), ("rollback", "completed")],
        ));
        first.await.unwrap()
    });
    let service = service_with_maintenance(db, &socket);
    let mut changed = input();
    changed.mtu = 1400;

    assert!(matches!(
        service.apply(changed),
        Err(Error::MaintenanceUnavailable)
    ));
    assert_eq!(service.current().unwrap().revision, 1);
    let ids = peer.await.unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
}

use age::secrecy::SecretString;
use axum::body::Body;
use bearnet_control::http::{admin_router_with_mode, AdminHttpMode, AdminServices};
use bearnet_control::{
    AdminAuthService, AdminReauth, AgeEncryptedArchive, AuditService, AvailablePorts,
    BackupService, BootstrapConfirmRequest, ControlConfig, ControlDb, Error, HttpsProfileConfig,
    IssuedProfile, MaintenanceService, NewUser, ProfileService, ProfileServiceConfig, RestoreFault,
    RestoreReport, RuntimeSnapshot, SettingsHelper, SettingsService, ValidatedSettings,
};
use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::{ClientHandshake, IdentityKeyPair, PublicKey, ServerHello, Session};
use bearnet_server::{IpDevice, ServerConfig, StaticProfile};
use chrono::{DateTime, Utc};
use data_encoding::BASE32;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use rusqlite::Connection;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use tempfile::{tempdir, TempDir};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const PASSWORD: &str = "backup-test-admin-password";
const PASSPHRASE: &str = "a unique backup passphrase that is not the admin password";
const SERVER_PRIVATE: [u8; 32] = [0x42; 32];
const ARCHIVE_MAGIC: &[u8; 8] = b"BEARNET\0";
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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

fn config_text(directory: &Path, private_key: &str) -> String {
    format!(
        r#"version = 1
database_path = {database}
runtime_path = {runtime}
service_token = "backup-test-service-token-at-least-32-bytes"
server_identity_private_key = "{private_key}"
maintenance_socket = {maintenance}

[settings]
admin_port = 19443
domain = "vpn.example"
panel_url = "https://vpn.example:19443"
vpn_url = "https://vpn.example"
decoy_url = "https://decoy.example/news"
public_udp_endpoint = "192.0.2.20:51820"
direct_udp_listen = "127.0.0.1:51820"
relay_listen = "127.0.0.1:51821"
gateway_listen = "127.0.0.1:18443"
gateway_upstream = "127.0.0.1:51821"
dns_servers = ["1.1.1.1", "2606:4700:4700::1111"]
mtu = 1420
retention_days = 30
websocket_path = "/private-relay"
"#,
        database = format_args!("{:?}", directory.join("control.db")),
        runtime = format_args!("{:?}", directory.join("runtime.json")),
        maintenance = format_args!("{:?}", directory.join("helper.sock")),
    )
}

struct Fixture {
    _directory: TempDir,
    directory: PathBuf,
    config_path: PathBuf,
    database_path: PathBuf,
    runtime_path: PathBuf,
    db: Arc<ControlDb>,
    auth: Arc<AdminAuthService>,
    profiles: Arc<ProfileService>,
    settings: Arc<SettingsService>,
    service: Arc<BackupService>,
    server_config_path: Option<PathBuf>,
    totp_secret: String,
}

impl Fixture {
    fn new() -> Self {
        Self::new_with_server_config(false)
    }

    fn new_with_server_config(full_node: bool) -> Self {
        let directory = tempdir().unwrap();
        let config_path = directory.path().join("control.toml");
        let database_path = directory.path().join("control.db");
        let runtime_path = directory.path().join("runtime.json");
        let mut text = config_text(directory.path(), &hex::encode(SERVER_PRIVATE));
        let server_config_path = full_node.then(|| directory.path().join("server.toml"));
        if let Some(path) = &server_config_path {
            text = text.replace(
                "\n[settings]\n",
                &format!("\nserver_config_path = {:?}\n\n[settings]\n", path),
            );
        }
        std::fs::write(&config_path, &text).unwrap();
        let config = ControlConfig::parse(&text).unwrap();
        let db = Arc::new(ControlDb::open(&database_path).unwrap());
        db.migrate().unwrap();
        let auth = Arc::new(AdminAuthService::new(Arc::clone(&db)).unwrap());
        let bootstrap = auth.bootstrap_begin("Admin").unwrap();
        let totp_secret = bootstrap.totp_secret.clone();
        auth.bootstrap_confirm(BootstrapConfirmRequest {
            bootstrap_token: bootstrap.bootstrap_token,
            password: bootstrap.password,
            new_password: PASSWORD.to_owned(),
            totp: totp_code_at(&totp_secret, Utc::now()),
        })
        .unwrap();
        let identity = IdentityKeyPair::from_private(SERVER_PRIVATE.to_vec()).unwrap();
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
        let settings = Arc::new(
            SettingsService::new(
                Arc::clone(&db),
                config.settings.clone(),
                Arc::new(AvailablePorts),
                Arc::new(bearnet_control::UnavailableSettingsHelper),
            )
            .unwrap(),
        );
        let service = Arc::new(
            BackupService::new(
                Arc::clone(&db),
                Arc::clone(&auth),
                &config_path,
                &config,
                CancellationToken::new(),
            )
            .unwrap(),
        );
        Self {
            directory: directory.path().to_path_buf(),
            _directory: directory,
            config_path,
            database_path,
            runtime_path,
            db,
            auth,
            profiles,
            settings,
            service,
            server_config_path,
            totp_secret,
        }
    }

    fn new_full_node() -> Self {
        let fixture = Self::new_with_server_config(true);
        fixture.create_profile("Full-node restored profile", 9_000);
        fixture.write_server_config(
            SERVER_PRIVATE,
            "backup-test-service-token-at-least-32-bytes",
        );
        fixture
    }

    fn write_server_config(&self, private: [u8; 32], service_token: &str) {
        self.write_server_config_with_listeners(private, service_token, 19443, 51820);
    }

    fn write_server_config_with_listeners(
        &self,
        private: [u8; 32],
        service_token: &str,
        admin_port: u16,
        udp_port: u16,
    ) {
        let path = self.server_config_path.as_ref().unwrap();
        let snapshot = RuntimeSnapshot::load(&self.runtime_path).unwrap();
        let profiles = snapshot
            .profiles
            .iter()
            .map(|profile| {
                format!(
                    "[[profiles]]\nid = \"{}\"\npublic_key = \"{}\"\ntunnel_ips = [{}]\n",
                    profile.id,
                    profile.public_key,
                    profile
                        .tunnel_ips
                        .iter()
                        .map(|address| format!("\"{address}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect::<String>();
        std::fs::write(
            path,
            format!(
                "version = 1\nlisten_addr = \"127.0.0.1:{}\"\ntun_name = \"bn9restore0\"\nqueue_capacity = 321\nshard_count = 3\ncookie_policy = \"allow-cookieless\"\n\n[server]\nidentity_private_key = \"{}\"\n\n[control]\nendpoint = \"http://127.0.0.1:{}\"\nservice_token = \"{}\"\n\n{}",
                udp_port,
                hex::encode(private),
                admin_port,
                service_token,
                profiles,
            ),
        )
        .unwrap();
        ServerConfig::load(path).unwrap();
    }

    fn reauth(&self) -> AdminReauth {
        AdminReauth::new(
            "Admin",
            PASSWORD.to_owned(),
            totp_code_at(
                &self.totp_secret,
                Utc::now() + chrono::Duration::seconds(30),
            ),
        )
    }

    fn permit_another_test_step(&self) {
        let step = Utc::now().timestamp() / 30 - 1;
        Connection::open(&self.database_path)
            .unwrap()
            .execute("UPDATE admins SET last_totp_step = ?1 WHERE id = 1", [step])
            .unwrap();
    }

    fn export(&self) -> AgeEncryptedArchive {
        self.permit_another_test_step();
        self.service.export(self.reauth(), PASSPHRASE).unwrap()
    }

    fn restore(
        &self,
        archive: AgeEncryptedArchive,
        passphrase: &str,
    ) -> bearnet_control::Result<RestoreReport> {
        self.permit_another_test_step();
        self.service.restore(archive, self.reauth(), passphrase)
    }

    fn create_profile(&self, name: &str, quota: u64) -> IssuedProfile {
        let user = self
            .db
            .create_user(NewUser {
                name: name.to_owned(),
                expires_at: None,
                quota_bytes: Some(quota),
                max_sessions: 3,
            })
            .unwrap();
        self.profiles.create(user.id).unwrap()
    }

    fn router(&self) -> (axum::Router, String, String) {
        self.permit_another_test_step();
        let session = self
            .auth
            .login(
                bearnet_control::LoginRequest {
                    username: "Admin".to_owned(),
                    password: PASSWORD.to_owned(),
                    totp: totp_code_at(
                        &self.totp_secret,
                        Utc::now() + chrono::Duration::seconds(30),
                    ),
                },
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .unwrap();
        let services = AdminServices {
            db: Arc::clone(&self.db),
            auth: Arc::clone(&self.auth),
            profiles: Arc::clone(&self.profiles),
            settings: Arc::clone(&self.settings),
            audit: Arc::new(AuditService::new(Arc::clone(&self.db))),
            maintenance: Arc::new(MaintenanceService::new(
                self.directory.join("missing-helper.sock"),
            )),
            backup: Arc::clone(&self.service),
        };
        (
            admin_router_with_mode(services, AdminHttpMode::LoopbackTest),
            format!("bearnet_admin_session={}", session.token),
            session.info.csrf_token,
        )
    }
}

fn encrypt_payload(payload: &[u8], passphrase: &str) -> AgeEncryptedArchive {
    let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    recipient.set_work_factor(18);
    AgeEncryptedArchive::new(age::encrypt(&recipient, payload).unwrap()).unwrap()
}

fn decrypt_payload(archive: &AgeEncryptedArchive, passphrase: &str) -> Vec<u8> {
    let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(18);
    age::decrypt(&identity, archive.as_bytes()).unwrap()
}

fn encode_payload(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(ARCHIVE_MAGIC);
    payload.extend_from_slice(&1_u32.to_le_bytes());
    payload.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, contents) in entries {
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(contents.len() as u64).to_le_bytes());
        payload.extend_from_slice(contents);
    }
    payload
}

fn decode_payload(payload: &[u8]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(&payload[..8], ARCHIVE_MAGIC);
    assert_eq!(u32::from_le_bytes(payload[8..12].try_into().unwrap()), 1);
    let count = u32::from_le_bytes(payload[12..16].try_into().unwrap()) as usize;
    let mut offset = 16;
    let mut entries = Vec::new();
    for _ in 0..count {
        let name_length =
            u16::from_le_bytes(payload[offset..offset + 2].try_into().unwrap()) as usize;
        offset += 2;
        let name = String::from_utf8(payload[offset..offset + name_length].to_vec()).unwrap();
        offset += name_length;
        let length = u64::from_le_bytes(payload[offset..offset + 8].try_into().unwrap()) as usize;
        offset += 8;
        entries.push((name, payload[offset..offset + length].to_vec()));
        offset += length;
    }
    assert_eq!(offset, payload.len());
    entries
}

fn replace_entry(payload: &[u8], name: &str, replacement: Option<Vec<u8>>) -> Vec<u8> {
    let mut encoded = Vec::new();
    for (entry_name, contents) in decode_payload(payload) {
        if entry_name == name {
            if let Some(replacement) = &replacement {
                encoded.push((entry_name, replacement.clone()));
            }
        } else {
            encoded.push((entry_name, contents));
        }
    }
    let borrowed: Vec<_> = encoded
        .iter()
        .map(|(name, contents)| (name.as_str(), contents.clone()))
        .collect();
    encode_payload(&borrowed)
}

const ACTIVE_ADMIN_PORT: u32 = 20443;
const ACTIVE_UDP_PORT: u16 = 52820;

fn write_active_settings(config_path: &Path, database_path: &Path) {
    let config = ControlConfig::load(config_path).unwrap();
    let mut input = config.settings;
    input.admin_port = ACTIVE_ADMIN_PORT;
    input.panel_url = format!("https://vpn.example:{ACTIVE_ADMIN_PORT}");
    input.direct_udp_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, ACTIVE_UDP_PORT));
    input.public_udp_endpoint = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 20), ACTIVE_UDP_PORT));
    let validated = ValidatedSettings::validate(input, None, &AvailablePorts).unwrap();
    let serialized = serde_json::to_string(&validated).unwrap();
    Connection::open(database_path)
        .unwrap()
        .execute(
            "UPDATE settings_revisions SET settings_json = ?1 WHERE state = 'active'",
            [serialized],
        )
        .unwrap();
}

fn make_divergent_archive(
    fixture: &Fixture,
    dependent_matches_active: bool,
) -> AgeEncryptedArchive {
    let archive = fixture.export();
    let mut payload = decrypt_payload(&archive, PASSPHRASE);
    let entries = decode_payload(&payload);
    let database = entries
        .iter()
        .find(|(name, _)| name == "control.db")
        .unwrap()
        .1
        .clone();
    let path = fixture.directory.join("divergent-active.db");
    std::fs::write(&path, database).unwrap();
    write_active_settings(&fixture.config_path, &path);
    let database = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    payload = replace_entry(&payload, "control.db", Some(database));
    if dependent_matches_active {
        let server = decode_payload(&payload)
            .into_iter()
            .find(|(name, _)| name == "server.toml")
            .unwrap()
            .1;
        let server = String::from_utf8(server)
            .unwrap()
            .replace("19443", &ACTIVE_ADMIN_PORT.to_string())
            .replace("51820", &ACTIVE_UDP_PORT.to_string());
        payload = replace_entry(&payload, "server.toml", Some(server.into_bytes()));
    }
    encrypt_payload(&payload, PASSPHRASE)
}

fn public_state(path: &Path) -> (Vec<bearnet_control::User>, Vec<(String, String, i64)>, i64) {
    let connection = Connection::open(path).unwrap();
    let users = bearnet_control::ControlDb::open(path)
        .unwrap()
        .list_users()
        .unwrap();
    let mut statement = connection
        .prepare("SELECT id, public_key, length(credential_hash) FROM profiles ORDER BY id")
        .unwrap();
    let profiles = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                hex::encode(row.get::<_, Vec<u8>>(1)?),
                row.get::<_, i64>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let sessions = connection
        .query_row("SELECT count(*) FROM admin_sessions", [], |row| row.get(0))
        .unwrap();
    (users, profiles, sessions)
}

#[test]
fn export_uses_online_backup_and_archive_round_trip_preserves_public_node_state() {
    let fixture = Fixture::new();
    let issued = fixture.create_profile("Restored operator", 9_000);
    let user_id = issued.profile.user_id;
    Connection::open(&fixture.database_path)
        .unwrap()
        .execute(
            "UPDATE users SET used_bytes = 2345 WHERE id = ?1",
            [user_id.0.to_string()],
        )
        .unwrap();
    let archive = fixture.export();
    assert!(archive.len() > 128);
    let plaintext = decrypt_payload(&archive, PASSPHRASE);
    let entries = decode_payload(&plaintext);
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().any(|(name, _)| name == "control.db"));
    assert!(entries.iter().any(|(name, _)| name == "control.toml"));
    assert!(entries
        .iter()
        .any(|(name, _)| name == "server_identity.key"));
    let download: Value = serde_json::from_str(&issued.download.contents).unwrap();
    let profile_private = download["identity_private_key"].as_str().unwrap();
    let credential = download["https_credential"].as_str().unwrap();
    assert!(!String::from_utf8_lossy(&plaintext).contains(profile_private));
    assert!(!String::from_utf8_lossy(&plaintext).contains(credential));
    assert!(!String::from_utf8_lossy(archive.as_bytes()).contains(profile_private));
    assert!(!String::from_utf8_lossy(archive.as_bytes()).contains(credential));

    fixture.create_profile("Post-backup operator", 12_000);
    let report = fixture.restore(archive, PASSPHRASE).unwrap();
    assert!(report.restart_required);
    assert_eq!(report.users, 1);
    assert_eq!(report.profiles, 1);
    assert!(matches!(
        fixture.db.list_users(),
        Err(Error::RestartRequired)
    ));

    let (users, profiles, sessions) = public_state(&fixture.database_path);
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].name, "Restored operator");
    assert_eq!(users[0].used_bytes, 2345);
    assert_eq!(users[0].quota_bytes, Some(9_000));
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].0, issued.profile.id.0.to_string());
    assert_eq!(sessions, 0);
    let config = ControlConfig::load(&fixture.config_path).unwrap();
    assert_eq!(config.database_path, fixture.database_path);
    assert_eq!(config.runtime_path, fixture.runtime_path);
    assert_eq!(
        config.server_identity_private_key,
        hex::encode(SERVER_PRIVATE)
    );
    let restored_db_bytes = std::fs::read(&fixture.database_path).unwrap();
    let restored_config = std::fs::read_to_string(&fixture.config_path).unwrap();
    assert!(!String::from_utf8_lossy(&restored_db_bytes).contains(profile_private));
    assert!(!String::from_utf8_lossy(&restored_db_bytes).contains(credential));
    assert!(!restored_config.contains(profile_private));
    assert!(!restored_config.contains(credential));
}

#[test]
fn full_node_backup_refreshes_the_archived_profile_set_for_runtime_config() {
    let fixture = Fixture::new_with_server_config(true);
    fixture.write_server_config(
        SERVER_PRIVATE,
        "backup-test-service-token-at-least-32-bytes",
    );
    let path = fixture.server_config_path.as_ref().unwrap();
    let config = std::fs::read_to_string(path).unwrap();
    let runtime_path = toml::Value::try_from(&fixture.runtime_path).unwrap();
    let config = format!("runtime_path = {runtime_path}\n{config}");
    std::fs::write(path, &config).unwrap();
    let issued = fixture.create_profile("Profile issued after server config was rendered", 9_000);
    assert!(ServerConfig::load(path).unwrap().public_config().is_empty());

    let archive = fixture.export();
    assert_eq!(std::fs::read_to_string(path).unwrap(), config);
    let payload = decrypt_payload(&archive, PASSPHRASE);
    let (_, server) = decode_payload(&payload)
        .into_iter()
        .find(|(name, _)| name == "server.toml")
        .unwrap();
    let parsed = ServerConfig::parse(std::str::from_utf8(&server).unwrap()).unwrap();
    let profiles = parsed.public_config();
    let profile = profiles.profile(issued.profile.id).unwrap();
    assert_eq!(profile.public_key, issued.profile.public_key);
    assert_eq!(profile.tunnel_ips, issued.profile.tunnel_ips);
}

#[test]
fn full_node_archive_restores_dependent_identity_token_options_and_public_profiles() {
    let fixture = Fixture::new_full_node();
    let archived_server = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
    let archive = fixture.export();
    let entries = decode_payload(&decrypt_payload(&archive, PASSPHRASE));
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().any(|(name, _)| name == "server.toml"));

    fixture.create_profile("Post-backup profile", 12_000);
    fixture.write_server_config([0x24; 32], "deliberately-different-service-token");
    assert_ne!(
        std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
        archived_server
    );
    fixture.restore(archive, PASSPHRASE).unwrap();

    let restored = std::fs::read_to_string(fixture.server_config_path.as_ref().unwrap()).unwrap();
    assert_eq!(restored.as_bytes(), archived_server);
    assert!(restored.contains(&hex::encode(SERVER_PRIVATE)));
    assert!(restored.contains("backup-test-service-token-at-least-32-bytes"));
    assert!(!restored.contains("deliberately-different-service-token"));
    let parsed = ServerConfig::load(fixture.server_config_path.as_ref().unwrap()).unwrap();
    assert_eq!(parsed.queue_capacity.get(), 321);
    assert_eq!(parsed.shard_count.get(), 3);
    assert_eq!(parsed.tun_name, "bn9restore0");
    assert_eq!(parsed.profile_count(), 1);
    let (_, profiles, _) = public_state(&fixture.database_path);
    assert_eq!(profiles.len(), 1);
}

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

#[test]
fn successful_settings_revision_fences_old_profiles_and_restart_uses_active_settings() {
    let fixture = Fixture::new_full_node();
    let user_id = fixture.db.list_users().unwrap()[0].id;
    let control = ControlConfig::load(&fixture.config_path).unwrap();
    let settings = SettingsService::new(
        Arc::clone(&fixture.db),
        control.settings.clone(),
        Arc::new(AvailablePorts),
        Arc::new(SuccessfulSettingsHelper),
    )
    .unwrap();
    let mut changed = control.settings.clone();
    changed.admin_port = ACTIVE_ADMIN_PORT;
    changed.panel_url = format!("https://vpn.example:{ACTIVE_ADMIN_PORT}");
    changed.vpn_url = "https://vpn.example:444".to_owned();
    changed.direct_udp_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, ACTIVE_UDP_PORT));
    changed.public_udp_endpoint = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 20), ACTIVE_UDP_PORT));
    changed.mtu = 1360;
    changed.websocket_path = "/restarted-private-relay".to_owned();

    let applied = settings.apply(changed).unwrap();

    assert!(matches!(
        fixture.profiles.create(user_id),
        Err(Error::RestartRequired)
    ));
    assert!(matches!(
        fixture.db.list_users(),
        Err(Error::RestartRequired)
    ));
    assert_eq!(
        serde_json::to_value(&applied).unwrap()["restart_required"],
        true
    );

    let restarted_db = Arc::new(ControlDb::open(&fixture.database_path).unwrap());
    let restarted_settings = SettingsService::new(
        Arc::clone(&restarted_db),
        control.settings.clone(),
        Arc::new(AvailablePorts),
        Arc::new(bearnet_control::UnavailableSettingsHelper),
    )
    .unwrap();
    let active = restarted_settings.current().unwrap().settings;
    assert_eq!(active.admin_port, ACTIVE_ADMIN_PORT as u16);
    assert_eq!(active.direct_udp_listen.port(), ACTIVE_UDP_PORT);
    let identity = IdentityKeyPair::from_private(SERVER_PRIVATE.to_vec()).unwrap();
    let mut profile_config = ProfileServiceConfig::new(
        identity.public_key(),
        active.public_udp_endpoint.to_string(),
        fixture.runtime_path.clone(),
    );
    profile_config.https = Some(HttpsProfileConfig {
        endpoint: active.vpn_url.clone(),
        websocket_path: active.websocket_path.clone(),
        certificate_sha256: None,
    });
    profile_config.mtu = active.mtu;
    profile_config.transport_mode = bearnet_control::ProfileTransportMode::Auto;
    let restarted_profiles = ProfileService::new(restarted_db.clone(), profile_config).unwrap();
    let issued = restarted_profiles.create(user_id).unwrap();
    let download: Value = serde_json::from_str(&issued.download.contents).unwrap();
    assert_eq!(download["udp_endpoint"], "192.0.2.20:52820");
    assert_eq!(download["https_endpoint"], "https://vpn.example:444");
    assert_eq!(download["websocket_path"], "/restarted-private-relay");
    assert_eq!(download["mtu"], 1360);

    fixture.write_server_config_with_listeners(
        SERVER_PRIVATE,
        "backup-test-service-token-at-least-32-bytes",
        ACTIVE_ADMIN_PORT as u16,
        ACTIVE_UDP_PORT,
    );
    let restarted_auth = AdminAuthService::new(restarted_db.clone()).unwrap();
    let restarted_backup = BackupService::new(
        restarted_db,
        Arc::new(restarted_auth),
        &fixture.config_path,
        &control,
        CancellationToken::new(),
    )
    .unwrap();
    fixture.permit_another_test_step();
    restarted_backup
        .export(fixture.reauth(), PASSPHRASE)
        .unwrap();
}

#[test]
fn certificate_pin_survives_encrypted_backup_and_restore() {
    let fixture = Fixture::new();
    let pin = "42".repeat(32);
    let configured = std::fs::read_to_string(&fixture.config_path)
        .unwrap()
        .replace(
            "\n[settings]\n",
            &format!("\ncertificate_sha256 = \"{pin}\"\n\n[settings]\n"),
        );
    std::fs::write(&fixture.config_path, configured).unwrap();

    let archive = fixture.export();
    fixture.restore(archive, PASSPHRASE).unwrap();

    let restored = std::fs::read_to_string(&fixture.config_path).unwrap();
    assert!(restored.contains(&format!("certificate_sha256 = \"{pin}\"")));
    ControlConfig::parse(&restored).unwrap();
}

#[test]
fn export_uses_active_settings_for_dependent_endpoint_and_udp_listener() {
    let fixture = Fixture::new_full_node();
    write_active_settings(&fixture.config_path, &fixture.database_path);
    fixture.write_server_config_with_listeners(
        SERVER_PRIVATE,
        "backup-test-service-token-at-least-32-bytes",
        ACTIVE_ADMIN_PORT as u16,
        ACTIVE_UDP_PORT,
    );
    let archive = fixture.export();
    let entries = decode_payload(&decrypt_payload(&archive, PASSPHRASE));
    let server = entries
        .into_iter()
        .find(|(name, _)| name == "server.toml")
        .unwrap()
        .1;
    let server = String::from_utf8(server).unwrap();
    assert!(server.contains(&format!(
        "endpoint = \"http://127.0.0.1:{ACTIVE_ADMIN_PORT}\""
    )));
    assert!(server.contains(&format!("listen_addr = \"127.0.0.1:{ACTIVE_UDP_PORT}\"")));
    let control = ControlConfig::load(&fixture.config_path).unwrap();
    assert_eq!(control.settings.admin_port, 19443);
    assert_eq!(control.settings.direct_udp_listen.port(), 51820);
}

#[test]
fn export_rejects_dependent_values_that_match_only_static_settings() {
    let fixture = Fixture::new_full_node();
    write_active_settings(&fixture.config_path, &fixture.database_path);
    let before = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
    fixture.permit_another_test_step();
    assert!(matches!(
        fixture.service.export(fixture.reauth(), PASSPHRASE),
        Err(Error::BackupValidation)
    ));
    assert_eq!(
        std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
        before
    );
}

#[test]
fn restore_accepts_divergent_archive_when_dependent_values_match_staged_active_settings() {
    let source = Fixture::new_full_node();
    let expected_profiles = public_state(&source.database_path).1;
    let archive = make_divergent_archive(&source, true);
    let fixture = Fixture::new_full_node();
    fixture.restore(archive, PASSPHRASE).unwrap();

    let control = ControlConfig::load(&fixture.config_path).unwrap();
    assert_eq!(control.settings.admin_port, 19443);
    assert_eq!(control.settings.direct_udp_listen.port(), 51820);
    let server = ServerConfig::load(fixture.server_config_path.as_ref().unwrap()).unwrap();
    assert_eq!(server.listen_addr.port(), ACTIVE_UDP_PORT);
    let restored = std::fs::read_to_string(fixture.server_config_path.as_ref().unwrap()).unwrap();
    assert!(restored.contains(&format!(
        "endpoint = \"http://127.0.0.1:{ACTIVE_ADMIN_PORT}\""
    )));
    let settings = SettingsService::new(
        Arc::new(ControlDb::open(&fixture.database_path).unwrap()),
        control.settings,
        Arc::new(AvailablePorts),
        Arc::new(bearnet_control::UnavailableSettingsHelper),
    )
    .unwrap();
    let active = settings.current().unwrap().settings;
    assert_eq!(active.admin_port, ACTIVE_ADMIN_PORT as u16);
    assert_eq!(active.direct_udp_listen.port(), ACTIVE_UDP_PORT);
    assert_eq!(active.public_udp_endpoint.port(), ACTIVE_UDP_PORT);
    assert_eq!(public_state(&fixture.database_path).1, expected_profiles);
}

#[test]
fn restore_rejects_static_only_dependent_values_against_staged_active_settings_without_mutation() {
    let source = Fixture::new_full_node();
    let archive = make_divergent_archive(&source, false);
    let fixture = Fixture::new_full_node();
    let database = std::fs::read(&fixture.database_path).unwrap();
    let config = std::fs::read(&fixture.config_path).unwrap();
    let server = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
    let runtime = std::fs::read(&fixture.runtime_path).unwrap();
    assert!(matches!(
        fixture.restore(archive, PASSPHRASE),
        Err(Error::BackupValidation)
    ));
    assert_eq!(std::fs::read(&fixture.database_path).unwrap(), database);
    assert_eq!(std::fs::read(&fixture.config_path).unwrap(), config);
    assert_eq!(
        std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
        server
    );
    assert_eq!(std::fs::read(&fixture.runtime_path).unwrap(), runtime);
    assert!(!fixture.service.restart_required());
    assert_eq!(fixture.db.list_users().unwrap().len(), 1);
}

#[test]
fn dependent_config_missing_mismatch_or_wrong_deployment_shape_fails_before_mutation() {
    for mode in [
        "missing-entry",
        "identity",
        "token",
        "endpoint",
        "listen",
        "profile",
        "resources",
        "tun",
    ] {
        let fixture = Fixture::new_full_node();
        let archive = fixture.export();
        let mut payload = decrypt_payload(&archive, PASSPHRASE);
        if mode == "missing-entry" {
            payload = replace_entry(&payload, "server.toml", None);
        } else {
            let server = decode_payload(&payload)
                .into_iter()
                .find(|(name, _)| name == "server.toml")
                .unwrap()
                .1;
            let mut server = String::from_utf8(server).unwrap();
            match mode {
                "identity" => {
                    server = server.replace(&hex::encode(SERVER_PRIVATE), &hex::encode([0x24; 32]))
                }
                "token" => {
                    server = server.replace("backup-test-service-token-at-least-32-bytes", "wrong")
                }
                "endpoint" => server = server.replace("19443", "19444"),
                "listen" => server = server.replace("51820", "51821"),
                "profile" => {
                    server = server.replace("tunnel_ips = [", "tunnel_ips = [\"198.51.100.99\", ")
                }
                "resources" => {
                    server = server.replace("queue_capacity = 321", "queue_capacity = 0")
                }
                "tun" => server = server.replace("bn9restore0", "invalid/name"),
                _ => unreachable!(),
            }
            payload = replace_entry(&payload, "server.toml", Some(server.into_bytes()));
        }
        let before = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
        let modified = encrypt_payload(&payload, PASSPHRASE);
        assert!(fixture.restore(modified, PASSPHRASE).is_err(), "{mode}");
        assert_eq!(
            std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
            before,
            "{mode}"
        );
        assert_eq!(fixture.db.list_users().unwrap().len(), 1, "{mode}");
        assert!(!fixture.service.restart_required(), "{mode}");
    }

    let full = Fixture::new_full_node();
    let archive = full.export();
    let control_only = Fixture::new();
    control_only.create_profile("Control-only profile", 1_000);
    assert!(matches!(
        control_only.restore(archive, PASSPHRASE),
        Err(Error::BackupValidation)
    ));
    assert_eq!(
        control_only.db.list_users().unwrap()[0].name,
        "Control-only profile"
    );
    assert!(!control_only.service.restart_required());
}

#[test]
fn restore_fences_newer_authentication_before_replay_capture_and_installation() {
    let fixture = Fixture::new();
    let archive = fixture.export();
    let restore_time = Utc::now();
    let restore_step = restore_time.timestamp() / 30;
    Connection::open(&fixture.database_path)
        .unwrap()
        .execute(
            "UPDATE admins SET last_totp_step = ?1 WHERE id = 1",
            [restore_step - 1],
        )
        .unwrap();
    fixture.service.fail_next(RestoreFault::InstallPrepared);
    let restoring = Arc::clone(&fixture.service);
    let credentials = AdminReauth::new(
        "Admin",
        PASSWORD.to_owned(),
        totp_code_at(&fixture.totp_secret, restore_time),
    );
    let worker = std::thread::spawn(move || restoring.restore(archive, credentials, PASSPHRASE));
    fixture.service.wait_for_install_pause();

    let auth = Arc::clone(&fixture.auth);
    let secret = fixture.totp_secret.clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    let login = std::thread::spawn(move || {
        let result = auth.login(
            bearnet_control::LoginRequest {
                username: "Admin".to_owned(),
                password: PASSWORD.to_owned(),
                totp: totp_code_at(&secret, restore_time + chrono::Duration::seconds(30)),
            },
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        sender.send(result).unwrap();
    });
    let early = receiver.recv_timeout(Duration::from_secs(2));
    if early.is_ok() {
        fixture.service.release_install_pause();
    }
    let login_result = match early {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            fixture.service.release_install_pause();
            receiver.recv_timeout(TEST_TIMEOUT).unwrap()
        }
        Err(error) => panic!("authentication worker disconnected: {error}"),
    };
    assert!(matches!(login_result, Err(Error::RestartRequired)));
    worker.join().unwrap().unwrap();
    login.join().unwrap();

    let connection = Connection::open(&fixture.database_path).unwrap();
    let boundary: i64 = connection
        .query_row(
            "SELECT last_totp_step FROM admins WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(boundary >= restore_step);
    let sessions: i64 = connection
        .query_row("SELECT count(*) FROM admin_sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sessions, 0);
}

#[test]
fn exported_archive_uses_a_portable_bounded_scrypt_work_factor() {
    let fixture = Fixture::new();
    let archive = fixture.export();
    let header = String::from_utf8_lossy(&archive.as_bytes()[..archive.len().min(1024)]);
    let stanza = header
        .lines()
        .find(|line| line.starts_with("-> scrypt "))
        .expect("age archive has an scrypt recipient stanza");
    let work_factor = stanza
        .split_whitespace()
        .next_back()
        .unwrap()
        .parse::<u8>()
        .unwrap();
    assert_eq!(work_factor, 18);
    let mut identity = age::scrypt::Identity::new(SecretString::from(PASSPHRASE.to_owned()));
    identity.set_max_work_factor(18);
    let plaintext = age::decrypt(&identity, archive.as_bytes()).unwrap();
    assert_eq!(decode_payload(&plaintext).len(), 3);
}

#[test]
fn wrong_passphrase_tampering_and_truncated_ciphertext_do_not_replace_node_data() {
    for mode in ["wrong", "tampered", "truncated"] {
        let fixture = Fixture::new();
        let issued = fixture.create_profile("Before failure", 4_000);
        let archive = fixture.export();
        let before_config = std::fs::read(&fixture.config_path).unwrap();
        let before_runtime = std::fs::read(&fixture.runtime_path).unwrap();
        let mut bytes = archive.as_bytes().to_vec();
        match mode {
            "wrong" => {}
            "tampered" => {
                let index = bytes.len() - 20;
                bytes[index] ^= 1;
            }
            "truncated" => {
                bytes.truncate(bytes.len() - 20);
            }
            _ => unreachable!(),
        }
        let archive = AgeEncryptedArchive::new(bytes).unwrap();
        let error = fixture
            .restore(
                archive,
                if mode == "wrong" {
                    "definitely wrong passphrase"
                } else {
                    PASSPHRASE
                },
            )
            .unwrap_err();
        assert!(matches!(error, Error::BackupAuthentication));
        let (users, profiles, _) = public_state(&fixture.database_path);
        assert_eq!(users.len(), 1);
        assert_eq!(profiles[0].0, issued.profile.id.0.to_string());
        assert_eq!(std::fs::read(&fixture.config_path).unwrap(), before_config);
        assert_eq!(
            std::fs::read(&fixture.runtime_path).unwrap(),
            before_runtime
        );
        assert!(!fixture.service.restart_required());
    }
}

#[test]
fn missing_mismatched_and_invalid_server_identity_are_rejected_before_mutation() {
    for mode in ["missing", "mismatch", "short", "config-mismatch"] {
        let fixture = Fixture::new();
        fixture.create_profile("Identity guard", 4_000);
        let archive = fixture.export();
        let plaintext = decrypt_payload(&archive, PASSPHRASE);
        let replacement = match mode {
            "missing" => None,
            "mismatch" => Some(vec![0x24; 32]),
            "short" => Some(vec![0x42; 31]),
            "config-mismatch" => Some(SERVER_PRIVATE.to_vec()),
            _ => unreachable!(),
        };
        let mut payload = replace_entry(&plaintext, "server_identity.key", replacement);
        if mode == "config-mismatch" {
            let entries = decode_payload(&payload);
            let config = entries
                .iter()
                .find(|(name, _)| name == "control.toml")
                .unwrap()
                .1
                .clone();
            let config = String::from_utf8(config)
                .unwrap()
                .replace(&hex::encode(SERVER_PRIVATE), &hex::encode([0x24; 32]));
            payload = replace_entry(&payload, "control.toml", Some(config.into_bytes()));
        }
        let modified = encrypt_payload(&payload, PASSPHRASE);
        assert!(matches!(
            fixture.restore(modified, PASSPHRASE),
            Err(Error::BackupValidation)
        ));
        assert!(fixture.db.list_users().is_ok());
        assert!(!fixture.service.restart_required());
    }
}

#[test]
fn malformed_archive_unknown_version_partial_sqlite_and_excess_entries_fail_closed() {
    for mode in [
        "magic",
        "version",
        "partial-sqlite",
        "extra-entry",
        "trailing",
    ] {
        let fixture = Fixture::new();
        fixture.create_profile("Archive parser guard", 4_000);
        let archive = fixture.export();
        let mut plaintext = decrypt_payload(&archive, PASSPHRASE);
        match mode {
            "magic" => plaintext[0] ^= 1,
            "version" => plaintext[8..12].copy_from_slice(&2_u32.to_le_bytes()),
            "partial-sqlite" => {
                let db = decode_payload(&plaintext)
                    .into_iter()
                    .find(|(name, _)| name == "control.db")
                    .unwrap()
                    .1;
                plaintext =
                    replace_entry(&plaintext, "control.db", Some(db[..db.len() / 2].to_vec()));
            }
            "extra-entry" => {
                let mut entries = decode_payload(&plaintext);
                entries.push(("unexpected".to_owned(), vec![0; 8]));
                let borrowed: Vec<_> = entries
                    .iter()
                    .map(|(name, contents)| (name.as_str(), contents.clone()))
                    .collect();
                plaintext = encode_payload(&borrowed);
            }
            "trailing" => plaintext.push(0),
            _ => unreachable!(),
        }
        let modified = encrypt_payload(&plaintext, PASSPHRASE);
        assert!(matches!(
            fixture.restore(modified, PASSPHRASE),
            Err(Error::BackupValidation) | Err(Error::BackupAuthentication)
        ));
        assert_eq!(
            fixture.db.list_users().unwrap()[0].name,
            "Archive parser guard"
        );
    }
}

#[test]
fn repeated_and_concurrent_same_step_reauth_have_exactly_one_winner_without_secret_debug() {
    let repeated = Fixture::new();
    let credentials = repeated.reauth();
    let repeated_code = totp_code_at(
        &repeated.totp_secret,
        Utc::now() + chrono::Duration::seconds(30),
    );
    let debug = format!("{credentials:?}");
    assert!(!debug.contains(PASSWORD));
    assert!(!debug.contains(&repeated_code));
    repeated.permit_another_test_step();
    let archive = repeated.service.export(credentials, PASSPHRASE).unwrap();
    assert!(!format!("{archive:?}").contains(PASSPHRASE));
    repeated.permit_another_test_step();
    let code = totp_code_at(
        &repeated.totp_secret,
        Utc::now() + chrono::Duration::seconds(30),
    );
    let first = repeated
        .service
        .export(repeated.reauth(), PASSPHRASE)
        .unwrap();
    assert!(!first.is_empty());
    let error = repeated
        .service
        .export(
            AdminReauth::new("Admin", PASSWORD.to_owned(), code),
            PASSPHRASE,
        )
        .unwrap_err();
    assert!(matches!(error, Error::InvalidCredentials));
    assert!(!format!("{error:?} {error}").contains(PASSWORD));

    let concurrent = Fixture::new();
    concurrent.permit_another_test_step();
    let barrier = Arc::new(Barrier::new(2));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let service = Arc::clone(&concurrent.service);
        let credentials = concurrent.reauth();
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            service.export(credentials, PASSPHRASE)
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::InvalidCredentials)))
            .count(),
        1
    );
    let audit = AuditService::new(Arc::clone(&concurrent.db))
        .list(1, 100)
        .unwrap();
    let reauth_events: Vec<_> = audit
        .events
        .iter()
        .filter(|event| event.action == "auth.reauth")
        .collect();
    assert_eq!(reauth_events.len(), 1);
    assert_eq!(reauth_events[0].metadata, serde_json::json!({}));
    let serialized = serde_json::to_string(&audit).unwrap();
    assert!(!serialized.contains(PASSWORD));
    assert!(!serialized.contains(PASSPHRASE));
}

#[test]
fn online_snapshot_includes_committed_wal_state_and_remains_consistent_during_writes() {
    let fixture = Fixture::new();
    let issued = fixture.create_profile("WAL committed", 1000);
    let external = Connection::open(&fixture.database_path).unwrap();
    external
        .execute(
            "UPDATE users SET used_bytes = 777 WHERE id = ?1",
            [issued.profile.user_id.0.to_string()],
        )
        .unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let path = fixture.database_path.clone();
    let writer = std::thread::spawn(move || {
        let connection = Connection::open(path).unwrap();
        connection.busy_timeout(Duration::from_secs(10)).unwrap();
        let mut value = 0;
        while !writer_stop.load(std::sync::atomic::Ordering::Relaxed) {
            connection
                .execute("UPDATE users SET used_bytes = used_bytes + 0 WHERE id = (SELECT id FROM users LIMIT 1)", [])
                .unwrap();
            value += 1;
        }
        value
    });
    let archive = fixture.export();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(writer.join().unwrap() >= 0);
    let payload = decrypt_payload(&archive, PASSPHRASE);
    let db = decode_payload(&payload)
        .into_iter()
        .find(|(name, _)| name == "control.db")
        .unwrap()
        .1;
    let snapshot = fixture.directory.join("snapshot-check.db");
    std::fs::write(&snapshot, db).unwrap();
    let connection = Connection::open(snapshot).unwrap();
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let used: i64 = connection
        .query_row("SELECT used_bytes FROM users", [], |row| row.get(0))
        .unwrap();
    assert!(used >= 777);
}

#[test]
fn replacement_faults_roll_back_and_interrupted_journal_recovers_on_startup() {
    for fault in [
        RestoreFault::DatabaseBackup,
        RestoreFault::DatabaseInstall,
        RestoreFault::ConfigBackup,
        RestoreFault::ConfigInstall,
        RestoreFault::Commit,
    ] {
        let fixture = Fixture::new();
        fixture.create_profile("Rollback operator", 4_000);
        let archive = fixture.export();
        let before_config = std::fs::read(&fixture.config_path).unwrap();
        fixture.service.fail_next(fault);
        assert!(fixture.restore(archive, PASSPHRASE).is_err());
        assert_eq!(
            fixture.db.list_users().unwrap()[0].name,
            "Rollback operator"
        );
        assert_eq!(std::fs::read(&fixture.config_path).unwrap(), before_config);
        assert!(!fixture.service.restart_required());
        assert_eq!(
            BackupService::recover_interrupted(&fixture.config_path).unwrap(),
            0
        );
    }

    let fixture = Fixture::new();
    fixture.create_profile("Startup recovery", 4_000);
    let archive = fixture.export();
    let before_config = std::fs::read(&fixture.config_path).unwrap();
    fixture
        .service
        .fail_next(RestoreFault::DatabaseInstallAndRollback);
    assert!(matches!(
        fixture.restore(archive, PASSPHRASE),
        Err(Error::BackupRecoveryRequired)
    ));
    assert!(BackupService::recovery_journal_path(&fixture.config_path).exists());
    assert_eq!(
        BackupService::recover_interrupted(&fixture.config_path).unwrap(),
        1
    );
    assert_eq!(std::fs::read(&fixture.config_path).unwrap(), before_config);
    let connection = Connection::open(&fixture.database_path).unwrap();
    let name: String = connection
        .query_row("SELECT name FROM users", [], |row| row.get(0))
        .unwrap();
    assert_eq!(name, "Startup recovery");
    assert!(!BackupService::recovery_journal_path(&fixture.config_path).exists());
}

#[test]
fn dependent_replacement_faults_roll_back_and_startup_recovers_the_same_journal() {
    for fault in [
        RestoreFault::ServerConfigBackup,
        RestoreFault::ServerConfigInstall,
    ] {
        let fixture = Fixture::new_full_node();
        let archive = fixture.export();
        let before = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
        fixture.service.fail_next(fault);
        assert!(fixture.restore(archive, PASSPHRASE).is_err());
        assert_eq!(
            std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
            before
        );
        assert_eq!(fixture.db.list_users().unwrap().len(), 1);
        assert!(!fixture.service.restart_required());
        assert_eq!(
            BackupService::recover_interrupted(&fixture.config_path).unwrap(),
            0
        );
    }

    let fixture = Fixture::new_full_node();
    let archive = fixture.export();
    let before = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();
    fixture
        .service
        .fail_next(RestoreFault::DatabaseInstallAndRollback);
    assert!(matches!(
        fixture.restore(archive, PASSPHRASE),
        Err(Error::BackupRecoveryRequired)
    ));
    assert_eq!(
        BackupService::recover_interrupted(&fixture.config_path).unwrap(),
        1
    );
    assert_eq!(
        std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
        before
    );
    assert!(!BackupService::recovery_journal_path(&fixture.config_path).exists());
}

#[test]
fn retirement_lock_failure_keeps_service_and_database_fenced() {
    let fixture = Fixture::new();
    let archive = fixture.export();
    let before_config = std::fs::read(&fixture.config_path).unwrap();
    fixture.service.fail_next(RestoreFault::RetireLock);
    assert!(matches!(
        fixture.restore(archive, PASSPHRASE),
        Err(Error::ConnectionPoisoned)
    ));
    assert!(fixture.service.restart_required());
    assert!(matches!(
        fixture.db.list_users(),
        Err(Error::RestartRequired)
    ));
    assert_eq!(std::fs::read(&fixture.config_path).unwrap(), before_config);
}

#[test]
fn incomplete_dependent_journal_shapes_fail_recovery_without_mutating_destinations() {
    let fixture = Fixture::new_full_node();
    let archive = fixture.export();
    fixture
        .service
        .fail_next(RestoreFault::DatabaseInstallAndRollback);
    assert!(matches!(
        fixture.restore(archive, PASSPHRASE),
        Err(Error::BackupRecoveryRequired)
    ));
    let journal_path = BackupService::recovery_journal_path(&fixture.config_path);
    let valid: Value = serde_json::from_slice(&std::fs::read(&journal_path).unwrap()).unwrap();
    let database = std::fs::read(&fixture.database_path).ok();
    let config = std::fs::read(&fixture.config_path).unwrap();
    let server = std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap();

    for field in [
        "server_config",
        "staged_server_config",
        "rollback_server_config",
    ] {
        let mut malformed = valid.clone();
        malformed.as_object_mut().unwrap().remove(field);
        std::fs::write(&journal_path, serde_json::to_vec(&malformed).unwrap()).unwrap();
        assert!(matches!(
            BackupService::recover_interrupted(&fixture.config_path),
            Err(Error::BackupRecoveryRequired)
        ));
        assert_eq!(std::fs::read(&fixture.database_path).ok(), database);
        assert_eq!(std::fs::read(&fixture.config_path).unwrap(), config);
        assert_eq!(
            std::fs::read(fixture.server_config_path.as_ref().unwrap()).unwrap(),
            server
        );
        assert!(journal_path.exists(), "{field}");
    }

    std::fs::write(&journal_path, serde_json::to_vec(&valid).unwrap()).unwrap();
    assert_eq!(
        BackupService::recover_interrupted(&fixture.config_path).unwrap(),
        1
    );
    assert!(!journal_path.exists());
}

#[test]
fn journal_write_fault_cleans_staging_and_resumes_the_active_service() {
    let fixture = Fixture::new();
    fixture.create_profile("Journal cleanup", 4_000);
    let archive = fixture.export();
    fixture.service.fail_next(RestoreFault::JournalWrite);
    assert!(fixture.restore(archive, PASSPHRASE).is_err());
    assert_eq!(fixture.db.list_users().unwrap()[0].name, "Journal cleanup");
    assert!(!fixture.service.restart_required());
    let leftovers = std::fs::read_dir(fixture.directory.as_path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.contains("restore-new") || name.contains("restore-old") || name.contains("journal")
        })
        .collect::<Vec<_>>();
    assert_eq!(leftovers, Vec::<String>::new());
    assert_eq!(
        BackupService::recover_interrupted(&fixture.config_path).unwrap(),
        0
    );
}

#[test]
fn restore_retains_maximum_replay_boundary_revokes_sessions_and_rebases_archive_paths() {
    let fixture = Fixture::new();
    fixture.create_profile("Replay guard", 4_000);
    let archive = fixture.export();
    let mut payload = decrypt_payload(&archive, PASSPHRASE);
    let database = decode_payload(&payload)
        .iter()
        .find(|(name, _)| name == "control.db")
        .unwrap()
        .1
        .clone();
    let older_path = fixture.directory.join("older-replay-boundary.db");
    std::fs::write(&older_path, database).unwrap();
    Connection::open(&older_path)
        .unwrap()
        .execute("UPDATE admins SET last_totp_step = 0 WHERE id = 1", [])
        .unwrap();
    let older = std::fs::read(&older_path).unwrap();
    payload = replace_entry(&payload, "control.db", Some(older));
    let config = decode_payload(&payload)
        .iter()
        .find(|(name, _)| name == "control.toml")
        .unwrap()
        .1
        .clone();
    let escaped = String::from_utf8(config).unwrap().replace(
        &format!("{:?}", fixture.database_path),
        &format!("{:?}", fixture.directory.join("attacker-controlled.db")),
    );
    let payload = replace_entry(&payload, "control.toml", Some(escaped.into_bytes()));
    let archive = encrypt_payload(&payload, PASSPHRASE);
    let reauth_time = Utc::now() + chrono::Duration::seconds(30);
    let expected_step = reauth_time.timestamp() / 30;
    Connection::open(&fixture.database_path)
        .unwrap()
        .execute("UPDATE admins SET last_totp_step = ?1", [expected_step - 1])
        .unwrap();
    Connection::open(&fixture.database_path)
        .unwrap()
        .execute(
            "INSERT INTO admin_sessions (token_hash, admin_id, created_at, expires_at) \
             VALUES (?1, 1, '2026-01-01T00:00:00Z', '2999-01-01T00:00:00Z')",
            [[0x33_u8; 32].as_slice()],
        )
        .unwrap();
    fixture
        .service
        .restore(archive, fixture.reauth(), PASSPHRASE)
        .unwrap();
    assert!(!fixture.directory.join("attacker-controlled.db").exists());
    let connection = Connection::open(&fixture.database_path).unwrap();
    let restored_step: i64 = connection
        .query_row(
            "SELECT last_totp_step FROM admins WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(restored_step, expected_step);
    let sessions: i64 = connection
        .query_row("SELECT count(*) FROM admin_sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sessions, 0);
}

struct HttpResponse {
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

async fn http_request(
    app: &axum::Router,
    cookie: &str,
    csrf: &str,
    method: http::Method,
    path: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> HttpResponse {
    let mut builder = http::Request::builder()
        .method(&method)
        .uri(path)
        .header(http::header::COOKIE, cookie);
    if method != http::Method::GET {
        builder = builder.header("x-csrf-token", csrf);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(http::header::CONTENT_TYPE, content_type);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            12345,
        ))));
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
    HttpResponse {
        status,
        headers,
        body,
    }
}

fn restore_multipart(totp: &str, passphrase: &str, archive: &[u8]) -> (String, Vec<u8>) {
    let boundary = "bearnet-restore-boundary";
    let mut body = Vec::new();
    for (name, value) in [
        ("password", PASSWORD),
        ("totp", totp),
        ("passphrase", passphrase),
    ] {
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
    }
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"node.age\"\r\nContent-Type: application/age\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(archive);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

#[tokio::test]
async fn http_backup_export_restore_reauth_limits_openapi_and_restart_fence_are_real() {
    let fixture = Fixture::new();
    fixture.create_profile("HTTP restore", 8_000);
    let (app, cookie, csrf) = fixture.router();
    let document = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::GET,
        "/api/v1/openapi.json",
        None,
        Vec::new(),
    )
    .await;
    let document: Value = serde_json::from_slice(&document.body).unwrap();
    assert!(
        document["paths"]["/api/v1/backup"]["post"]["responses"]
            .get("200")
            .is_some(),
        "{document}"
    );
    assert!(
        document["paths"]["/api/v1/backup/restore"]["post"]["requestBody"]["content"]
            .get("multipart/form-data")
            .is_some()
    );
    assert!(document["paths"]["/api/v1/backup"]["post"]["responses"]
        .get("501")
        .is_none());

    fixture.permit_another_test_step();
    let code = totp_code_at(
        &fixture.totp_secret,
        Utc::now() + chrono::Duration::seconds(30),
    );
    let export_body = serde_json::to_vec(&serde_json::json!({
        "password": PASSWORD,
        "totp": code,
        "passphrase": PASSPHRASE
    }))
    .unwrap();
    let exported = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::POST,
        "/api/v1/backup",
        Some("application/json"),
        export_body.clone(),
    )
    .await;
    assert_eq!(
        exported.status,
        http::StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&exported.body)
    );
    assert_eq!(
        exported.headers[http::header::CONTENT_TYPE],
        "application/age"
    );
    assert_eq!(exported.headers[http::header::CACHE_CONTROL], "no-store");
    assert!(exported.body.len() > 16 * 1024);
    assert!(exported.headers[http::header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .starts_with("attachment; filename=\"bearnet-node-"));
    for value in exported.headers.values() {
        let value = String::from_utf8_lossy(value.as_bytes());
        assert!(!value.contains(PASSWORD));
        assert!(!value.contains(PASSPHRASE));
    }
    let repeated = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::POST,
        "/api/v1/backup",
        Some("application/json"),
        export_body,
    )
    .await;
    assert_eq!(repeated.status, http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&repeated.body).unwrap()["code"],
        "invalid_reauthentication"
    );

    fixture.permit_another_test_step();
    let wrong_code = totp_code_at(
        &fixture.totp_secret,
        Utc::now() + chrono::Duration::seconds(30),
    );
    let (content_type, body) =
        restore_multipart(&wrong_code, "wrong archive passphrase", &exported.body);
    let wrong = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::POST,
        "/api/v1/backup/restore",
        Some(&content_type),
        body,
    )
    .await;
    assert_eq!(
        wrong.status,
        http::StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&wrong.body)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong.body).unwrap()["code"],
        "backup_authentication_failed"
    );
    assert_eq!(fixture.db.list_users().unwrap()[0].name, "HTTP restore");

    fixture.permit_another_test_step();
    let restore_code = totp_code_at(
        &fixture.totp_secret,
        Utc::now() + chrono::Duration::seconds(30),
    );
    let (content_type, body) = restore_multipart(&restore_code, PASSPHRASE, &exported.body);
    let restored = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::POST,
        "/api/v1/backup/restore",
        Some(&content_type),
        body,
    )
    .await;
    assert_eq!(
        restored.status,
        http::StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&restored.body)
    );
    let report: Value = serde_json::from_slice(&restored.body).unwrap();
    assert_eq!(report["restart_required"], true);
    assert_eq!(report["profiles"], 1);
    let fenced = http_request(
        &app,
        &cookie,
        &csrf,
        http::Method::GET,
        "/api/v1/users",
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(fenced.status, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_slice::<Value>(&fenced.body).unwrap()["code"],
        "restart_required"
    );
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

fn profile_identity(issued: &IssuedProfile) -> IdentityKeyPair {
    let download: Value = serde_json::from_str(&issued.download.contents).unwrap();
    IdentityKeyPair::from_private(
        hex::decode(download["identity_private_key"].as_str().unwrap()).unwrap(),
    )
    .unwrap()
}

fn static_profiles(snapshot: &RuntimeSnapshot) -> Vec<StaticProfile> {
    snapshot
        .profiles
        .iter()
        .map(|profile| StaticProfile {
            id: bearnet_protocol::ProfileId(profile.id),
            public_key: PublicKey::from_bytes(
                hex::decode(&profile.public_key)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            tunnel_ips: profile.tunnel_ips.clone(),
        })
        .collect()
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
        .seal_ip(packet, Instant::now())
        .unwrap()
        .encode(&mut encoded)
        .unwrap();
    encoded
}

async fn direct_client(
    server: SocketAddr,
    server_public: PublicKey,
    issued: &IssuedProfile,
) -> (UdpSocket, Session) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handshake, mut request) =
        ClientHandshake::start(server_public, profile_identity(issued)).unwrap();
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
    (socket, Session::new(output, Instant::now()))
}

type TestWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn websocket_client(
    gateway: SocketAddr,
    server_public: PublicKey,
    issued: &IssuedProfile,
) -> (TestWebSocket, Session) {
    let download: Value = serde_json::from_str(&issued.download.contents).unwrap();
    let credential = download["https_credential"].as_str().unwrap();
    let request = http::Request::builder()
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
        ClientHandshake::start(server_public, profile_identity(issued)).unwrap();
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
    (socket, Session::new(output, Instant::now()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn previous_profile_noise_and_ip_packets_work_after_restore_restart_over_udp_and_websocket() {
    let fixture = Fixture::new();
    let udp = fixture.create_profile("UDP restored", 10_000);
    let https = fixture.create_profile("HTTPS restored", 10_000);
    let archive = fixture.export();
    fixture.restore(archive, PASSPHRASE).unwrap();

    let reopened = Arc::new(ControlDb::open(&fixture.database_path).unwrap());
    reopened.migrate().unwrap();
    let config = ControlConfig::load(&fixture.config_path).unwrap();
    let identity =
        IdentityKeyPair::from_private(hex::decode(&config.server_identity_private_key).unwrap())
            .unwrap();
    let mut profile_config = ProfileServiceConfig::new(
        identity.public_key(),
        config.settings.public_udp_endpoint.to_string(),
        fixture.runtime_path.clone(),
    );
    profile_config.https = Some(HttpsProfileConfig {
        endpoint: config.settings.vpn_url.clone(),
        websocket_path: config.settings.websocket_path.clone(),
        certificate_sha256: None,
    });
    profile_config.transport_mode = bearnet_control::ProfileTransportMode::Auto;
    let _profiles = ProfileService::new(reopened, profile_config).unwrap();
    let snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    assert_eq!(snapshot.profiles.len(), 2);

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_config = ServerConfig::new(
        server_address,
        "bearnet-backup0",
        identity,
        static_profiles(&snapshot),
    )
    .unwrap();
    let server_public = server_config.server_public_key();
    let (device, _tun_sender, mut tun_packets) = MockDevice::new();
    let server_shutdown = CancellationToken::new();
    let server = tokio::spawn(bearnet_server::run_with_socket(
        server_config,
        socket,
        device,
        server_shutdown.clone(),
    ));

    let (udp_socket, mut udp_session) = direct_client(server_address, server_public, &udp).await;
    udp_socket
        .send_to(
            &encode_ip(&mut udp_session, &ipv4(udp.profile.tunnel_ips[0])),
            server_address,
        )
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, tun_packets.recv())
        .await
        .unwrap()
        .unwrap();

    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_address = decoy.local_addr().unwrap();
    let decoy_shutdown = CancellationToken::new();
    let decoy_worker = decoy_shutdown.clone();
    let decoy_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = decoy_worker.cancelled() => break,
                _ = decoy.accept() => {}
            }
        }
    });
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_address = reservation.local_addr().unwrap();
    drop(reservation);
    let download: Value = serde_json::from_str(&https.download.contents).unwrap();
    let credential = download["https_credential"].as_str().unwrap();
    let gateway_config = GatewayConfig {
        listen: gateway_address,
        websocket_path: "/private-relay".to_owned(),
        credential_hashes: HashMap::from([(
            Sha256::digest(credential.as_bytes()).into(),
            https.profile.id,
        )]),
        decoy_upstream: url::Url::parse(&format!("http://{decoy_address}")).unwrap(),
        tunnel_upstream: server_address,
        max_frame_bytes: MAX_FRAME_BYTES,
    };
    let gateway_shutdown = CancellationToken::new();
    let gateway = tokio::spawn(run_gateway(gateway_config, gateway_shutdown.clone()));
    timeout(TEST_TIMEOUT, async {
        loop {
            if TcpStream::connect(gateway_address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("gateway did not bind its listener");
    let (mut websocket, mut https_session) =
        websocket_client(gateway_address, server_public, &https).await;
    websocket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            encode_ip(&mut https_session, &ipv4(https.profile.tunnel_ips[0])).into(),
        ))
        .await
        .unwrap();
    timeout(TEST_TIMEOUT, tun_packets.recv())
        .await
        .unwrap()
        .unwrap();

    server_shutdown.cancel();
    timeout(TEST_TIMEOUT, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    gateway_shutdown.cancel();
    timeout(TEST_TIMEOUT, gateway)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    decoy_shutdown.cancel();
    timeout(TEST_TIMEOUT, decoy_task).await.unwrap().unwrap();
}

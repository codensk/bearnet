use base64::{engine::general_purpose::STANDARD, Engine as _};
use bearnet_control::{
    ControlDb, HttpsProfileConfig, IpamConfig, NewUser, ProfileDownload, ProfileService,
    ProfileServiceConfig, ProfileTransportMode, RuntimeSnapshot,
};
use bearnet_protocol::{IdentityKeyPair, PaddingPolicy};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::Arc,
};
use tempfile::{tempdir, TempDir};

struct Fixture {
    _directory: TempDir,
    database_path: PathBuf,
    runtime_path: PathBuf,
    service: Arc<ProfileService>,
    user: bearnet_control::User,
}

fn base_config(runtime_path: PathBuf) -> ProfileServiceConfig {
    let server = IdentityKeyPair::from_private(vec![0x51; 32]).unwrap();
    ProfileServiceConfig {
        server_public_key: server.public_key(),
        udp_endpoint: "192.0.2.10:51820".to_owned(),
        https: Some(HttpsProfileConfig {
            endpoint: "https://vpn.example:443".to_owned(),
            websocket_path: "/private-relay-marker".to_owned(),
            certificate_sha256: Some([0x42; 32]),
        }),
        ipam: IpamConfig::new("10.10.0.0/29", "fd00:10::/125").unwrap(),
        mtu: 1_400,
        transport_mode: ProfileTransportMode::Auto,
        padding: PaddingPolicy::Randomized { max_padding: 32 },
        runtime_path,
    }
}

fn fixture() -> Fixture {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("control.db");
    let runtime_path = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&database_path).unwrap());
    db.migrate().unwrap();
    let expires_at = Utc::now() + Duration::hours(2);
    let user = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: Some(expires_at),
            quota_bytes: Some(10_000),
            max_sessions: 3,
        })
        .unwrap();
    let service = Arc::new(ProfileService::new(db, base_config(runtime_path.clone())).unwrap());
    Fixture {
        _directory: directory,
        database_path,
        runtime_path,
        service,
        user,
    }
}

fn profile_json(download: &ProfileDownload) -> Value {
    serde_json::from_str(download.contents.as_str()).unwrap()
}

fn assert_not_present(haystack: &[u8], needle: &[u8]) {
    assert!(
        !haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "secret material was persisted"
    );
}

#[test]
fn issued_download_has_the_exact_flat_v1_schema_and_redacted_debug() {
    let fixture = fixture();
    let issued = fixture.service.create(fixture.user.id).unwrap();
    let json = profile_json(&issued.download);
    let keys = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let expected = BTreeSet::from([
        "certificate_sha256",
        "expires_at",
        "format_version",
        "https_credential",
        "https_endpoint",
        "identity_private_key",
        "mtu",
        "padding",
        "profile_id",
        "server_public_key",
        "transport_mode",
        "tunnel_ips",
        "udp_endpoint",
        "websocket_path",
    ]);
    assert_eq!(keys, expected);
    assert_eq!(
        issued.download.filename,
        format!("{}.bearnet", issued.profile.id.0)
    );
    assert_eq!(json["format_version"], 1);
    assert_eq!(json["profile_id"], issued.profile.id.0.to_string());
    assert_eq!(json["udp_endpoint"], "192.0.2.10:51820");
    assert_eq!(json["https_endpoint"], "https://vpn.example:443");
    assert_eq!(json["websocket_path"], "/private-relay-marker");
    assert_eq!(json["certificate_sha256"], hex::encode([0x42; 32]));
    assert_eq!(
        json["tunnel_ips"],
        serde_json::json!(["10.10.0.2", "fd00:10::2"])
    );
    assert_eq!(json["mtu"], 1_400);
    assert_eq!(json["transport_mode"], "auto");
    assert_eq!(json["padding"], 32);
    let expiry = DateTime::parse_from_rfc3339(json["expires_at"].as_str().unwrap()).unwrap();
    assert_eq!(expiry.with_timezone(&Utc), fixture.user.expires_at.unwrap());

    let private_key = json["identity_private_key"].as_str().unwrap();
    let credential = json["https_credential"].as_str().unwrap();
    assert_eq!(hex::decode(private_key).unwrap().len(), 32);
    assert_eq!(STANDARD.decode(credential).unwrap().len(), 32);
    let identity = IdentityKeyPair::from_private(hex::decode(private_key).unwrap()).unwrap();
    assert_eq!(identity.public_key(), issued.profile.public_key);
    let debug = format!("{issued:?} {:#?}", issued.download);
    assert!(!debug.contains(private_key));
    assert!(!debug.contains(credential));
    assert!(!debug.contains("private-relay-marker"));
}

#[test]
fn only_public_keys_and_credential_hashes_survive_creation() {
    let fixture = fixture();
    let issued = fixture.service.create(fixture.user.id).unwrap();
    let json = profile_json(&issued.download);
    let private_key = json["identity_private_key"].as_str().unwrap();
    let credential = json["https_credential"].as_str().unwrap();
    let snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    let runtime = &snapshot.profiles[0];
    assert_eq!(
        runtime.public_key,
        hex::encode(issued.profile.public_key.as_bytes())
    );
    assert_eq!(
        runtime.credential_hash,
        hex::encode(Sha256::digest(credential.as_bytes()))
    );
    assert!(runtime.credential_hash != credential);

    let connection = Connection::open(&fixture.database_path).unwrap();
    let (stored_public, stored_hash): (Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT public_key, credential_hash FROM profiles WHERE id = ?1",
            params![issued.profile.id.0.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(stored_public, issued.profile.public_key.as_bytes());
    assert_eq!(
        stored_hash,
        Sha256::digest(credential.as_bytes()).as_slice()
    );
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(connection);

    let mut persisted = fs::read(&fixture.database_path).unwrap();
    persisted.extend(fs::read(&fixture.runtime_path).unwrap());
    for secret in [
        private_key.as_bytes().to_vec(),
        credential.as_bytes().to_vec(),
        hex::decode(private_key).unwrap(),
        STANDARD.decode(credential).unwrap(),
    ] {
        assert_not_present(&persisted, &secret);
    }
    assert!(!format!("{:?}", fixture.service.list(fixture.user.id).unwrap()).contains(private_key));
}

#[test]
fn runtime_snapshot_is_root_only_strict_and_atomically_replaced() {
    let fixture = fixture();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&fixture.runtime_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let first = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    assert_eq!(first.revision, 0);
    assert!(first.profiles.is_empty());
    let issued = fixture.service.create(fixture.user.id).unwrap();
    let second = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    assert_eq!(second.revision, 1);
    assert_eq!(second.profiles.len(), 1);
    assert_eq!(second.profiles[0].id, issued.profile.id.0);
    assert_eq!(second.profiles[0].user_id, fixture.user.id.0);
    assert_eq!(second.profiles[0].quota_bytes, Some(10_000));
    assert_eq!(second.profiles[0].used_bytes, 0);
    assert_eq!(second.profiles[0].max_sessions, 3);
    assert_eq!(second.profiles[0].padding, Some(32));
    let entries = fs::read_dir(fixture.runtime_path.parent().unwrap())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(entries
        .iter()
        .all(|entry| { !entry.file_name().to_string_lossy().ends_with(".tmp") }));

    for (name, value) in [
        ("unexpected", Value::from(true)),
        ("public_key", Value::from("not-a-key")),
    ] {
        let mut json = serde_json::to_value(&second).unwrap();
        if name == "unexpected" {
            json[name] = value;
        } else {
            json["profiles"][0][name] = value;
        }
        let path = fixture
            .runtime_path
            .with_file_name(format!("invalid-{name}.json"));
        fs::write(&path, json.to_string()).unwrap();
        assert!(RuntimeSnapshot::load(path).is_err());
    }
}

#[cfg(unix)]
#[test]
fn runtime_atomic_replacement_preserves_shared_read_only_owner_group_and_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let directory = tempdir().unwrap();
    let path = directory.path().join("runtime.json");
    RuntimeSnapshot {
        revision: 0,
        profiles: vec![],
    }
    .write_atomic(&path)
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(&path).unwrap();

    RuntimeSnapshot {
        revision: 1,
        profiles: vec![],
    }
    .write_atomic(&path)
    .unwrap();

    let after = fs::metadata(&path).unwrap();
    assert_eq!(after.permissions().mode() & 0o777, 0o640);
    assert_eq!(after.uid(), before.uid());
    assert_eq!(after.gid(), before.gid());
    assert_eq!(RuntimeSnapshot::load(path).unwrap().revision, 1);
}

#[test]
fn issuer_rejects_invalid_endpoints_mtu_padding_and_redacts_private_paths() {
    let directory = tempdir().unwrap();
    let db = Arc::new(ControlDb::open(directory.path().join("control.db")).unwrap());
    db.migrate().unwrap();
    let mut invalid = Vec::new();
    for endpoint in ["not-a-socket", "127.0.0.1:0"] {
        let mut config = base_config(directory.path().join("runtime.json"));
        config.udp_endpoint = endpoint.to_owned();
        invalid.push(config);
    }
    for mtu in [1_279, 65_518] {
        let mut config = base_config(directory.path().join("runtime.json"));
        config.mtu = mtu;
        invalid.push(config);
    }
    for endpoint in ["http://vpn.example", "https://"] {
        let mut config = base_config(directory.path().join("runtime.json"));
        config.https.as_mut().unwrap().endpoint = endpoint.to_owned();
        invalid.push(config);
    }
    for path in ["relative", "/relay?secret=1", "/relay#fragment"] {
        let mut config = base_config(directory.path().join("runtime.json"));
        config.https.as_mut().unwrap().websocket_path = path.to_owned();
        invalid.push(config);
    }
    let mut config = base_config(directory.path().join("runtime.json"));
    config.padding = PaddingPolicy::Randomized { max_padding: 1_025 };
    invalid.push(config);

    for (index, mut config) in invalid.into_iter().enumerate() {
        config.runtime_path = directory.path().join(format!("invalid-{index}.json"));
        let debug = format!("{config:?}");
        assert!(!debug.contains("private-relay-marker"));
        let runtime_path = config.runtime_path.clone();
        let error = ProfileService::new(Arc::clone(&db), config).err().unwrap();
        assert!(!error.to_string().contains("private-relay-marker"));
        assert!(!runtime_path.exists());
    }
}

#[test]
fn default_profile_settings_match_legacy_udp_and_disabled_padding() {
    let directory = tempdir().unwrap();
    let config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x61; 32])
            .unwrap()
            .public_key(),
        "127.0.0.1:51820",
        directory.path().join("runtime.json"),
    );
    assert_eq!(config.udp_endpoint, "127.0.0.1:51820");
    assert_eq!(config.mtu, 1_420);
    assert_eq!(config.transport_mode, ProfileTransportMode::UdpOnly);
    assert_eq!(config.padding, PaddingPolicy::Disabled);
    assert!(config.https.is_none());
    assert_eq!(config.ipam.first_ipv4(), Ipv4Addr::new(10, 10, 0, 2));
    assert_eq!(
        config.ipam.first_ipv6(),
        Ipv6Addr::new(0xfd00, 0x10, 0, 0, 0, 0, 0, 2)
    );
}

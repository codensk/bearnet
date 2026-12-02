use bearnet_control::{
    ControlDb, Error, HttpsProfileConfig, NewUser, ProfileService, ProfileServiceConfig,
    RuntimeProfile, RuntimeSnapshot,
};
use bearnet_gateway::CredentialVerifier;
use bearnet_protocol::{
    HandshakeActivation, HandshakeOutput, IdentityKeyPair, ProfileId, PublicKey, SessionId,
};
use bearnet_server::{Forwarder, PublicConfig, ServerConfig, SessionTableError, StaticProfile};
use rusqlite::{params, Connection};
use serde_json::Value;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc};
use tempfile::{tempdir, TempDir};
use uuid::Uuid;

struct Fixture {
    _directory: TempDir,
    database_path: PathBuf,
    runtime_path: PathBuf,
    service: ProfileService,
    user: bearnet_control::User,
}

fn config(runtime_path: PathBuf) -> ProfileServiceConfig {
    let mut config = ProfileServiceConfig::new(
        IdentityKeyPair::from_private(vec![0x21; 32])
            .unwrap()
            .public_key(),
        "192.0.2.20:51820",
        runtime_path,
    );
    config.https = Some(HttpsProfileConfig {
        endpoint: "https://vpn.example".to_owned(),
        websocket_path: "/_private-relay".to_owned(),
        certificate_sha256: None,
    });
    config
}

fn fixture() -> Fixture {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("control.db");
    let runtime_path = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&database_path).unwrap());
    db.migrate().unwrap();
    let user = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: None,
            quota_bytes: Some(1_000),
            max_sessions: 4,
        })
        .unwrap();
    let service = ProfileService::new(db, config(runtime_path.clone())).unwrap();
    Fixture {
        _directory: directory,
        database_path,
        runtime_path,
        service,
        user,
    }
}

fn download_json(contents: &str) -> Value {
    serde_json::from_str(contents).unwrap()
}

fn credential_hashes(snapshot: &RuntimeSnapshot) -> HashMap<[u8; 32], ProfileId> {
    snapshot
        .profiles
        .iter()
        .map(|profile| {
            (
                hex::decode(&profile.credential_hash)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                ProfileId(profile.id),
            )
        })
        .collect()
}

fn static_profiles(profiles: &[RuntimeProfile]) -> Vec<StaticProfile> {
    profiles
        .iter()
        .map(|profile| StaticProfile {
            id: ProfileId(profile.id),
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

fn public_config(snapshot: &RuntimeSnapshot) -> PublicConfig {
    PublicConfig::new(static_profiles(&snapshot.profiles)).unwrap()
}

fn output(profile: &StaticProfile, session_id: u64, generation: u64) -> HandshakeOutput {
    HandshakeOutput {
        session_id: SessionId(session_id),
        send_key: [0x11; 32],
        receive_key: [0x22; 32],
        profile_id: profile.id,
        client_public_key: profile.public_key,
        registry_generation: generation,
        activation: HandshakeActivation::ClientReady,
    }
}

fn find_user(db: &ControlDb, id: bearnet_control::UserId) -> bearnet_control::User {
    db.list_users()
        .unwrap()
        .into_iter()
        .find(|user| user.id == id)
        .unwrap()
}

#[test]
fn reissue_rotates_key_and_token_without_changing_usage_or_addresses() {
    let fixture = fixture();
    let original = fixture.service.create(fixture.user.id).unwrap();
    let original_json = download_json(original.download.contents.as_str());
    let old_private = original_json["identity_private_key"].as_str().unwrap();
    let old_credential = original_json["https_credential"].as_str().unwrap();
    let old_snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    let old_verifier = CredentialVerifier::new(credential_hashes(&old_snapshot));
    assert_eq!(
        old_verifier.verify(old_credential),
        Some(original.profile.id)
    );
    {
        let connection = Connection::open(&fixture.database_path).unwrap();
        connection
            .execute(
                "INSERT INTO profile_usage (profile_id, used_bytes) VALUES (?1, 0) \
                 ON CONFLICT(profile_id) DO NOTHING",
                params![original.profile.id.0.to_string()],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE profile_usage SET used_bytes = 75 WHERE profile_id = ?1",
                params![original.profile.id.0.to_string()],
            )
            .unwrap();
    }
    let db = ControlDb::open(&fixture.database_path).unwrap();
    assert_eq!(find_user(&db, fixture.user.id).used_bytes, 75);

    let reissued = fixture.service.reissue(original.profile.id).unwrap();
    let new_json = download_json(reissued.download.contents.as_str());
    let new_private = new_json["identity_private_key"].as_str().unwrap();
    let new_credential = new_json["https_credential"].as_str().unwrap();
    assert_eq!(reissued.profile.id, original.profile.id);
    assert_eq!(reissued.profile.tunnel_ips, original.profile.tunnel_ips);
    assert_ne!(reissued.profile.public_key, original.profile.public_key);
    assert_ne!(new_private, old_private);
    assert_ne!(new_credential, old_credential);
    assert_eq!(find_user(&db, fixture.user.id).used_bytes, 75);
    assert_eq!(fixture.service.list(fixture.user.id).unwrap().len(), 1);

    let snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    assert_eq!(snapshot.revision, 2);
    assert_eq!(snapshot.profiles.len(), 1);
    assert_eq!(snapshot.profiles[0].used_bytes, 75);
    let public = public_config(&snapshot);
    assert_eq!(public.profile_id(&original.profile.public_key), None);
    assert_eq!(
        public.profile_id(&reissued.profile.public_key),
        Some(original.profile.id)
    );
    let verifier = CredentialVerifier::new(credential_hashes(&snapshot));
    assert_eq!(verifier.verify(old_credential), None);
    assert_eq!(verifier.verify(new_credential), Some(original.profile.id));
    let debug = format!("{reissued:?}");
    for secret in [old_private, old_credential, new_private, new_credential] {
        assert!(!debug.contains(secret));
        assert!(!std::fs::read_to_string(&fixture.runtime_path)
            .unwrap()
            .contains(secret));
    }
}

#[test]
fn revocation_removes_runtime_access_and_cannot_be_reissued() {
    let fixture = fixture();
    let issued = fixture.service.create(fixture.user.id).unwrap();
    let json = download_json(issued.download.contents.as_str());
    let credential = json["https_credential"].as_str().unwrap();

    let revoked = fixture.service.revoke(issued.profile.id).unwrap();

    assert_eq!(revoked.id, issued.profile.id);
    assert!(revoked.revoked_at.is_some());
    let snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    assert_eq!(snapshot.revision, 2);
    assert!(snapshot.profiles.is_empty());
    assert!(public_config(&snapshot).is_empty());
    assert_eq!(
        CredentialVerifier::new(credential_hashes(&snapshot)).verify(credential),
        None
    );
    assert!(matches!(
        fixture.service.reissue(issued.profile.id),
        Err(Error::ProfileRevoked)
    ));
    assert!(matches!(
        fixture.service.revoke(issued.profile.id),
        Err(Error::ProfileRevoked)
    ));
    let listed = fixture.service.list(fixture.user.id).unwrap();
    assert_eq!(listed, vec![revoked]);
}

#[test]
fn missing_users_have_generic_redacted_errors() {
    let fixture = fixture();
    assert!(matches!(
        fixture
            .service
            .create(bearnet_control::UserId(Uuid::new_v4())),
        Err(Error::UserNotFound)
    ));
}

#[test]
fn missing_profile_operations_do_not_publish_a_new_revision() {
    let fixture = fixture();
    let before = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    let missing = ProfileId(Uuid::new_v4());
    assert!(matches!(
        fixture.service.reissue(missing),
        Err(Error::ProfileNotFound)
    ));
    assert!(matches!(
        fixture.service.revoke(missing),
        Err(Error::ProfileNotFound)
    ));
    assert_eq!(
        RuntimeSnapshot::load(&fixture.runtime_path).unwrap(),
        before
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reissued_snapshot_atomically_removes_the_old_forwarder_session() {
    let fixture = fixture();
    let original = fixture.service.create(fixture.user.id).unwrap();
    let old_snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    let old_profiles = static_profiles(&old_snapshot.profiles);
    let old_profile = old_profiles[0].clone();
    let server_identity = IdentityKeyPair::from_private(vec![0x71; 32]).unwrap();
    let server = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        "bn-test0",
        server_identity,
        old_profiles,
    )
    .unwrap();
    let (forwarder, _tun_rx, _udp_rx) = Forwarder::new(server).unwrap();
    forwarder
        .accept_handshake(
            output(&old_profile, 41, old_snapshot.revision),
            "127.0.0.1:10000".parse().unwrap(),
            std::time::Instant::now(),
        )
        .await
        .unwrap();
    assert!(forwarder.table().lookup(SessionId(41)).await.is_some());

    fixture.service.reissue(original.profile.id).unwrap();
    let new_snapshot = RuntimeSnapshot::load(&fixture.runtime_path).unwrap();
    forwarder
        .apply_public_config(public_config(&new_snapshot))
        .await
        .unwrap();

    assert!(forwarder.table().lookup(SessionId(41)).await.is_none());
    assert!(matches!(
        forwarder
            .accept_handshake(
                output(&old_profile, 42, old_snapshot.revision),
                "127.0.0.1:10000".parse().unwrap(),
                std::time::Instant::now(),
            )
            .await,
        Err(SessionTableError::Revoked)
    ));
    let new_profile = static_profiles(&new_snapshot.profiles)[0].clone();
    assert_ne!(new_profile.public_key, old_profile.public_key);
    forwarder
        .accept_handshake(
            output(&new_profile, 43, new_snapshot.revision),
            "127.0.0.1:10000".parse().unwrap(),
            std::time::Instant::now(),
        )
        .await
        .unwrap();
    assert!(forwarder.table().lookup(SessionId(43)).await.is_some());
}

#[test]
fn reopening_the_service_reloads_without_changing_the_revision() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("control.db");
    let runtime_path = directory.path().join("runtime.json");
    let db = Arc::new(ControlDb::open(&path).unwrap());
    db.migrate().unwrap();
    let user = db
        .create_user(NewUser {
            name: "Alice".to_owned(),
            expires_at: None,
            quota_bytes: None,
            max_sessions: 1,
        })
        .unwrap();
    let service = ProfileService::new(Arc::clone(&db), config(runtime_path.clone())).unwrap();
    service.create(user.id).unwrap();
    let before = RuntimeSnapshot::load(&runtime_path).unwrap();
    drop(service);

    let _reopened = ProfileService::new(db, config(runtime_path.clone())).unwrap();

    assert_eq!(RuntimeSnapshot::load(runtime_path).unwrap(), before);
}

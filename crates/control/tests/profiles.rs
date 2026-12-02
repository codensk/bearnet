use bearnet_control::{
    ControlDb, Error, HttpsProfileConfig, NewUser, ProfileService, ProfileServiceConfig,
    RuntimeProfile, RuntimeSnapshot,
};
use bearnet_gateway::{
    run_gateway_with_runtime, CredentialVerifier, GatewayConfig, MAX_FRAME_BYTES,
};
use bearnet_protocol::{
    HandshakeActivation, HandshakeOutput, IdentityKeyPair, ProfileId, PublicKey, SessionId,
};
use bearnet_server::{
    Forwarder, PublicConfig, ServerConfig, ServerRuntimeReloader, SessionTableError, StaticProfile,
};
use rusqlite::{params, Connection};
use serde_json::Value;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tempfile::{tempdir, TempDir};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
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
async fn long_lived_server_reloader_applies_create_reissue_and_revoke() {
    let fixture = fixture();
    let server_identity = IdentityKeyPair::from_private(vec![0x71; 32]).unwrap();
    let server = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        "bn-test0",
        server_identity,
        Vec::new(),
    )
    .unwrap();
    let (forwarder, _tun_rx, _udp_rx) = Forwarder::new(server).unwrap();
    let reloader = ServerRuntimeReloader::new(fixture.runtime_path.clone(), forwarder.clone(), 0);
    let shutdown = CancellationToken::new();
    let reloader_task = tokio::spawn(reloader.run(shutdown.clone()));
    let peer = "127.0.0.1:10000".parse().unwrap();

    let original = fixture.service.create(fixture.user.id).unwrap();
    let old_profile = StaticProfile {
        id: original.profile.id,
        public_key: original.profile.public_key,
        tunnel_ips: original.profile.tunnel_ips.clone(),
    };
    timeout(Duration::from_secs(3), async {
        loop {
            match forwarder
                .accept_handshake(output(&old_profile, 41, 1), peer, std::time::Instant::now())
                .await
            {
                Ok(_) => break,
                Err(SessionTableError::Revoked) => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("unexpected handshake error: {error}"),
            }
        }
    })
    .await
    .expect("server reloader did not apply profile creation");
    assert!(forwarder.table().lookup(SessionId(41)).await.is_some());

    let reissued = fixture.service.reissue(original.profile.id).unwrap();
    timeout(Duration::from_secs(3), async {
        while forwarder.table().lookup(SessionId(41)).await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server reloader did not remove the reissued session");
    let new_profile = StaticProfile {
        id: reissued.profile.id,
        public_key: reissued.profile.public_key,
        tunnel_ips: reissued.profile.tunnel_ips.clone(),
    };
    assert!(matches!(
        forwarder
            .accept_handshake(output(&old_profile, 42, 1), peer, std::time::Instant::now())
            .await,
        Err(SessionTableError::Revoked)
    ));
    forwarder
        .accept_handshake(output(&new_profile, 51, 2), peer, std::time::Instant::now())
        .await
        .unwrap();
    assert!(forwarder.table().lookup(SessionId(51)).await.is_some());

    fixture.service.revoke(original.profile.id).unwrap();
    timeout(Duration::from_secs(3), async {
        while forwarder.table().lookup(SessionId(51)).await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server reloader did not remove the revoked session");
    assert!(matches!(
        forwarder
            .accept_handshake(output(&new_profile, 52, 2), peer, std::time::Instant::now())
            .await,
        Err(SessionTableError::Revoked)
    ));
    shutdown.cancel();
    timeout(Duration::from_secs(3), reloader_task)
        .await
        .expect("server reloader did not stop")
        .expect("server reloader panicked");
}

async fn gateway_upgrade_accepted(address: SocketAddr, credential: &str) -> std::io::Result<bool> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream
        .write_all(
            format!(
                "GET /_private-relay HTTP/1.1\r\n\
                 Host: vpn.example\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Protocol: bearnet.v1\r\n\
                 Authorization: Bearer {credential}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    let mut chunk = [0_u8; 256];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await?;
        if read == 0 || response.len() > 16_384 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
    }
    let first_line = response
        .split(|byte| *byte == b'\r')
        .next()
        .unwrap_or_default();
    Ok(first_line.starts_with(b"HTTP/1.1 101"))
}

async fn wait_for_gateway_auth(address: SocketAddr, credential: &str, expected: bool) {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(actual) = gateway_upgrade_accepted(address, credential).await {
                if actual == expected {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("gateway reloader did not reach the expected authorization state");
}

#[tokio::test(flavor = "current_thread")]
async fn long_lived_gateway_reloader_applies_create_reissue_and_revoke() {
    use tokio::io::AsyncWriteExt;

    let fixture = fixture();
    let decoy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_address = decoy.local_addr().unwrap();
    let decoy_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = decoy.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway_address = listener.local_addr().unwrap();
    drop(listener);
    let config = GatewayConfig {
        listen: gateway_address,
        websocket_path: "/_private-relay".to_owned(),
        credential_hashes: HashMap::new(),
        decoy_upstream: url::Url::parse(&format!("http://{decoy_address}")).unwrap(),
        tunnel_upstream: "127.0.0.1:9".parse().unwrap(),
        max_frame_bytes: MAX_FRAME_BYTES,
    };
    let shutdown = CancellationToken::new();
    let gateway_task = tokio::spawn(run_gateway_with_runtime(
        config,
        fixture.runtime_path.clone(),
        0,
        shutdown.clone(),
    ));

    let original = fixture.service.create(fixture.user.id).unwrap();
    let original_json = download_json(original.download.contents.as_str());
    let old_credential = original_json["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_for_gateway_auth(gateway_address, &old_credential, true).await;

    let reissued = fixture.service.reissue(original.profile.id).unwrap();
    let reissued_json = download_json(reissued.download.contents.as_str());
    let new_credential = reissued_json["https_credential"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_for_gateway_auth(gateway_address, &new_credential, true).await;
    wait_for_gateway_auth(gateway_address, &old_credential, false).await;

    fixture.service.revoke(original.profile.id).unwrap();
    wait_for_gateway_auth(gateway_address, &new_credential, false).await;

    shutdown.cancel();
    timeout(Duration::from_secs(3), gateway_task)
        .await
        .expect("gateway did not stop")
        .expect("gateway task panicked")
        .expect("gateway returned an error");
    decoy_task.abort();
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

use bearnet_protocol::{
    DataFrame, HandshakeActivation, HandshakeOutput, IdentityKeyPair, ProfileId, PublicKey,
    Session, SessionId, SessionLimits,
};
use bearnet_server::{
    ConfigError, Forwarder, PublicConfig, ServerConfig, SessionTable, StaticProfile,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
use uuid::Uuid;

static TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

fn profile(index: u8) -> StaticProfile {
    StaticProfile {
        id: ProfileId(Uuid::from_u128(index as u128 + 1)),
        public_key: IdentityKeyPair::generate().unwrap().public_key(),
        tunnel_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, index + 2))],
    }
}

fn config(profiles: Vec<StaticProfile>) -> ServerConfig {
    ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test0",
        IdentityKeyPair::generate().unwrap(),
        profiles,
    )
    .unwrap()
}

fn outputs(session_id: u64, profile: &StaticProfile) -> (Session, HandshakeOutput) {
    let client = Session::new(
        HandshakeOutput {
            session_id: SessionId(session_id),
            send_key: [0x22; 32],
            receive_key: [0x11; 32],
            profile_id: profile.id,
            client_public_key: profile.public_key,
            registry_generation: 1,
            activation: HandshakeActivation::ClientReady,
        },
        Instant::now(),
    );
    let server = HandshakeOutput {
        session_id: SessionId(session_id),
        send_key: [0x11; 32],
        receive_key: [0x22; 32],
        profile_id: profile.id,
        client_public_key: profile.public_key,
        registry_generation: 1,
        activation: HandshakeActivation::ServerPendingTransportProof,
    };
    (client, server)
}

fn ipv4(source: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&20u16.to_be_bytes());
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 254).octets());
    packet
}

fn temp_config(contents: &str) -> PathBuf {
    let sequence = TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "bearnet-server-config-{}-{sequence}.toml",
        std::process::id()
    ));
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn static_toml_loads_server_identity_and_public_profiles() {
    let server = IdentityKeyPair::from_private(vec![0x11; 32]).unwrap();
    let client_public = PublicKey::from_bytes([0x22; 32]);
    let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
    let path = temp_config(&format!(
        r#"
version = 1
listen_addr = "127.0.0.1:51820"
tun_name = "bearnet0"
queue_capacity = 8
shard_count = 2
cookie_policy = "require-cookie"

[server]
identity_private_key = "{}"

[[profiles]]
id = "{}"
public_key = "{}"
tunnel_ips = ["10.8.0.2", "fd00:8::2"]
"#,
        hex::encode([0x11; 32]),
        profile_id.0,
        hex::encode(client_public.as_bytes()),
    ));

    let loaded = ServerConfig::load(&path).unwrap();
    std::fs::remove_file(path).unwrap();

    assert_eq!(loaded.listen_addr, "127.0.0.1:51820".parse().unwrap());
    assert_eq!(loaded.tun_name, "bearnet0");
    assert_eq!(loaded.queue_capacity, NonZeroUsize::new(8).unwrap());
    assert_eq!(loaded.shard_count, NonZeroUsize::new(2).unwrap());
    assert_eq!(loaded.server_public_key(), server.public_key());
    assert_eq!(loaded.profile_count(), 1);
    let loaded_profile = loaded.profile(profile_id).unwrap();
    assert_eq!(loaded_profile.public_key, client_public);
    assert_eq!(loaded_profile.tunnel_ips.len(), 2);
}

#[test]
fn profile_private_keys_are_rejected_without_leaking_secret_values() {
    let profile_secret = hex::encode([0xab; 32]);
    let path = temp_config(&format!(
        r#"
version = 1
listen_addr = "127.0.0.1:51820"
tun_name = "bearnet0"
[server]
identity_private_key = "{}"
[[profiles]]
id = "00112233-4455-6677-8899-aabbccddeeff"
public_key = "{}"
private_key = "{profile_secret}"
tunnel_ips = ["10.8.0.2"]
"#,
        hex::encode([0x11; 32]),
        hex::encode([0x22; 32]),
    ));

    let error = ServerConfig::load(&path).unwrap_err();
    std::fs::remove_file(path).unwrap();

    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains(&profile_secret));
}

#[tokio::test(flavor = "current_thread")]
async fn two_pending_sessions_use_distinct_shards() {
    let table = SessionTable::new(NonZeroUsize::new(2).unwrap());
    let first = profile(0);
    let second = profile(1);
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (_, first_output) = outputs(0, &first);
    let (_, second_output) = outputs(1, &second);

    table
        .insert_pending(
            first_output,
            peer,
            first.tunnel_ips.clone(),
            SessionLimits::default(),
            now,
        )
        .await
        .unwrap();
    table
        .insert_pending(
            second_output,
            peer,
            second.tunnel_ips.clone(),
            SessionLimits::default(),
            now,
        )
        .await
        .unwrap();

    assert_ne!(
        table.shard_index(SessionId(0)),
        table.shard_index(SessionId(1))
    );
    assert_eq!(table.pending_count().await, 2);
    assert_eq!(table.active_count().await, 0);
    table.close_all().await;
}

#[tokio::test(flavor = "current_thread")]
async fn old_handshake_cannot_displace_an_active_session_before_transport_proof() {
    let registered = profile(0);
    let config = config(vec![registered.clone()]);
    let (forwarder, _tun_rx, _udp_rx) = Forwarder::new(config).unwrap();
    let now = Instant::now();
    let peer: SocketAddr = "127.0.0.1:10000".parse().unwrap();
    let (mut first_client, first_server) = outputs(10, &registered);
    forwarder
        .accept_handshake(first_server, peer, now)
        .await
        .unwrap();
    let first_frame = first_client
        .seal_ip(&ipv4(Ipv4Addr::new(10, 0, 0, 2)), now)
        .unwrap();
    forwarder.handle_frame(peer, &first_frame, now).await;
    assert_eq!(
        forwarder.table().active_session_id(registered.id).await,
        Some(SessionId(10))
    );

    let (mut replay_client, replay_output) = outputs(11, &registered);
    forwarder
        .accept_handshake(replay_output, peer, now)
        .await
        .unwrap();
    assert_eq!(
        forwarder.table().active_session_id(registered.id).await,
        Some(SessionId(10))
    );
    let forged = DataFrame {
        session_id: SessionId(11),
        counter: 0,
        ciphertext: vec![0; 18],
    };
    forwarder.handle_frame(peer, &forged, now).await;
    assert_eq!(
        forwarder.table().active_session_id(registered.id).await,
        Some(SessionId(10))
    );

    let proof = replay_client
        .seal_ip(&ipv4(Ipv4Addr::new(10, 0, 0, 2)), now)
        .unwrap();
    forwarder.handle_frame(peer, &proof, now).await;
    assert_eq!(
        forwarder.table().active_session_id(registered.id).await,
        Some(SessionId(11))
    );
    assert_eq!(forwarder.table().active_count().await, 1);
    assert_eq!(forwarder.table().pending_count().await, 0);
}

#[test]
fn control_toml_is_loopback_only_and_never_renders_the_service_token() {
    let token = "server-config-test-token-with-at-least-32-bytes";
    let valid = temp_config(&format!(
        r#"
version = 1
listen_addr = "127.0.0.1:51820"
tun_name = "bearnet0"
[server]
identity_private_key = "{}"
[control]
endpoint = "http://127.0.0.1:9000"
service_token = "{token}"
"#,
        hex::encode([0x11; 32]),
    ));
    let loaded = ServerConfig::load(&valid).unwrap();
    std::fs::remove_file(valid).unwrap();
    assert!(loaded.control.is_some());
    assert!(!format!("{loaded:?}").contains(token));

    let invalid = temp_config(&format!(
        r#"
version = 1
listen_addr = "127.0.0.1:51820"
tun_name = "bearnet0"
[server]
identity_private_key = "{}"
[control]
endpoint = "http://192.0.2.1:9000"
service_token = "{token}"
"#,
        hex::encode([0x11; 32]),
    ));
    let error = ServerConfig::load(&invalid).unwrap_err();
    std::fs::remove_file(invalid).unwrap();
    assert!(matches!(error, ConfigError::InvalidControl));
    assert!(!format!("{error} {error:?}").contains(token));
}

#[test]
fn toml_resource_limits_reject_values_outside_documented_ranges() {
    for (shards, queue) in [(65, 1), (1, 4097), (usize::MAX, usize::MAX)] {
        let path = temp_config(&format!(
            r#"
version = 1
listen_addr = "127.0.0.1:51820"
tun_name = "bearnet0"
queue_capacity = {queue}
shard_count = {shards}
[server]
identity_private_key = "{}"
"#,
            hex::encode([0x11; 32]),
        ));
        let result = ServerConfig::load(&path);
        std::fs::remove_file(path).unwrap();
        assert!(
            result.is_err(),
            "accepted shard_count={shards}, queue_capacity={queue}"
        );
    }
}

#[test]
fn server_allocation_rejects_programmatic_resource_overruns() {
    for (shards, queue) in [(65, 1), (1, 4097), (usize::MAX, usize::MAX)] {
        let mut config = config(Vec::new());
        config.shard_count = NonZeroUsize::new(shards).unwrap();
        config.queue_capacity = NonZeroUsize::new(queue).unwrap();
        assert!(Forwarder::new(config).is_err());
    }
}

#[test]
fn public_configuration_snapshots_reject_duplicate_tunnel_addresses() {
    let first = profile(0);
    let mut second = profile(1);
    second.tunnel_ips = first.tunnel_ips.clone();

    assert!(PublicConfig::new(vec![first, second]).is_err());
}

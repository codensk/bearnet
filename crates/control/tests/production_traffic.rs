#![cfg(target_os = "linux")]

use bearnet_client_core::{BearNetClient, ClientConfig, ClientProfile, TransportMode};
use bearnet_control::{
    internal_api, AuthorizationDecision, AuthorizationService, ControlDb, NewUser, OpenSession,
    ProfileService, ProfileServiceConfig, SessionTransport,
};
use bearnet_protocol::{CookiePolicy, IdentityKeyPair, SessionLimits};
use bearnet_server::{run_with_sockets, IpDevice, ServerConfig, StaticProfile};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

const TEST_TIMEOUT: Duration = Duration::from_secs(2);

struct ChannelDevice {
    incoming: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    outgoing: tokio::sync::mpsc::Sender<Vec<u8>>,
}

#[allow(clippy::manual_async_fn)]
impl IpDevice for ChannelDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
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
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        async move {
            self.outgoing
                .send(packet.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "test TUN closed"))?;
            Ok(packet.len())
        }
    }
}

fn packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0_u8; 24];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&24_u16.to_be_bytes());
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_control_authorizes_dual_transport_ip_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("control.db");
    let runtime = directory.path().join("runtime.json");
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = direct.local_addr().unwrap();
    let server_identity = IdentityKeyPair::generate().unwrap();
    let db = Arc::new(ControlDb::open(database).unwrap());
    db.migrate().unwrap();
    let user_id = db
        .create_user(NewUser {
            name: "Production traffic test".to_owned(),
            expires_at: None,
            quota_bytes: None,
            max_sessions: 2,
        })
        .unwrap()
        .id;
    let profiles = ProfileService::new(
        Arc::clone(&db),
        ProfileServiceConfig::new(
            server_identity.public_key(),
            server_addr.to_string(),
            runtime.clone(),
        ),
    )
    .unwrap();
    let issued = profiles.create(user_id).unwrap();
    let download: serde_json::Value = serde_json::from_str(&issued.download.contents).unwrap();
    let client_identity = IdentityKeyPair::from_private(
        hex::decode(download["identity_private_key"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let authorization = Arc::new(AuthorizationService::new(db));
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control_listener.local_addr().unwrap();
    let control_task = tokio::spawn(async move {
        axum::serve(
            control_listener,
            internal_api::router(authorization, "test-only-control-token".to_owned())
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let control = bearnet_control_client::ControlClient::new(
        format!("http://{control_addr}"),
        "test-only-control-token".to_owned(),
    )
    .unwrap();
    let direct_decision = tokio::time::timeout(
        TEST_TIMEOUT,
        control.open(OpenSession {
            profile_id: issued.profile.id,
            request_id: uuid::Uuid::new_v4(),
            transport: SessionTransport::Udp,
        }),
    )
    .await
    .expect("direct real-Control open timed out")
    .unwrap();
    assert!(matches!(
        direct_decision,
        AuthorizationDecision::Allowed { .. }
    ));

    let server_public = server_identity.public_key();
    let mut config = ServerConfig::new(
        server_addr,
        "bearnet-test",
        server_identity,
        vec![StaticProfile {
            id: issued.profile.id,
            public_key: issued.profile.public_key,
            tunnel_ips: issued.profile.tunnel_ips.clone(),
        }],
    )
    .unwrap();
    config.cookie_policy = CookiePolicy::RequireCookie;
    config.runtime_path = Some(runtime);
    config.load_runtime_snapshot().await.unwrap();
    config.control = Some(control);
    let (tun_output, mut outbound) = tokio::sync::mpsc::channel(2);
    let (tun_input, incoming) = tokio::sync::mpsc::channel(2);
    let device = ChannelDevice {
        incoming: tokio::sync::Mutex::new(incoming),
        outgoing: tun_output,
    };
    let shutdown = CancellationToken::new();
    let running = tokio::spawn(run_with_sockets(
        config,
        direct,
        Some(relay),
        device,
        shutdown.clone(),
    ));
    let client_result = tokio::time::timeout(
        TEST_TIMEOUT,
        BearNetClient::connect(ClientConfig {
            profile: ClientProfile {
                identity: client_identity,
                server_public_key: server_public,
            },
            server_addr,
            mode: TransportMode::UdpOnly,
            https: None,
            limits: SessionLimits::default(),
        }),
    )
    .await;
    let sessions: i64 = rusqlite::Connection::open(&directory.path().join("control.db"))
        .unwrap()
        .query_row("SELECT count(*) FROM control_sessions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(sessions, 2, "server did not open a real Control session");
    let mut client = client_result
        .expect("real Control prevented the client handshake")
        .unwrap();

    let source = [10, 10, 0, 2];
    let destination = [203, 0, 113, 2];
    let request = packet(source, destination);
    client.send_ip(&request).await.unwrap();
    let forwarded = tokio::time::timeout(TEST_TIMEOUT, outbound.recv())
        .await
        .expect("real Control path dropped the transport proof")
        .unwrap();
    assert_eq!(forwarded, request);
    let response = packet(destination, source);
    tun_input.send(response.clone()).await.unwrap();
    let received = tokio::time::timeout(TEST_TIMEOUT, client.recv_ip())
        .await
        .expect("real Control path dropped the response")
        .unwrap();
    assert_eq!(received, response);

    client.close().await;
    shutdown.cancel();
    tokio::time::timeout(TEST_TIMEOUT, running)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    control_task.abort();
}

use bearnet_protocol::{
    ClientHandshake, DataFrame, IdentityKeyPair, ProfileId, PublicKey, Session, SessionEvent,
};
use bearnet_server::{run_with_sockets, IpDevice, ServerConfig, StaticProfile};
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(std::path::PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn directory() -> Directory {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "bearnet-dual-transport-{}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir(&path).unwrap();
    Directory(path)
}

struct NullDevice;

#[allow(clippy::manual_async_fn)]
impl IpDevice for NullDevice {
    fn read_packet<'a>(
        &'a self,
        _buffer: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        async move { pending().await }
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        async move { Ok(packet.len()) }
    }
}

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

#[allow(clippy::manual_async_fn)]
impl bearnet_cli::TunnelDevice for ChannelDevice {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        IpDevice::read_packet(self, buffer)
    }

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        IpDevice::write_packet(self, packet)
    }
}

async fn allow_control_fixture() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                let mut expected = None;
                while request.len() <= 8192 {
                    let count =
                        tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buffer))
                            .await
                            .unwrap()
                            .unwrap();
                    if count == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(headers) = request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|position| position + 4)
                    {
                        let content_length = std::str::from_utf8(&request[..headers])
                            .ok()
                            .and_then(|headers| {
                                headers.lines().find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                })
                            })
                            .flatten()
                            .unwrap_or(0);
                        expected = Some(headers + content_length);
                    }
                    if expected.is_some_and(|expected| request.len() >= expected) {
                        break;
                    }
                }
                if expected.is_none_or(|expected| request.len() < expected) {
                    return;
                }
                stream.write_all(concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "content-type: application/json\r\n",
                    "connection: close\r\n",
                    "content-length: 131\r\n\r\n",
                    "{\"decision\":\"allowed\",\"control_session_id\":\"11111111-1111-1111-1111-111111111111\",\"user_id\":\"22222222-2222-2222-2222-222222222222\"}"
                ).as_bytes()).await.unwrap();
            });
        }
    });
    (address, task)
}

async fn handshake(
    client_socket: &UdpSocket,
    server_public: PublicKey,
    client: &IdentityKeyPair,
) -> Option<Session> {
    let (state, request) = ClientHandshake::start(server_public, client.clone()).unwrap();
    client_socket.send(&request).await.unwrap();
    let mut response = vec![0; 2048];
    let size = tokio::time::timeout(
        Duration::from_millis(300),
        client_socket.recv(&mut response),
    )
    .await
    .ok()?
    .unwrap();
    Some(Session::new(
        state.finish(&response[..size]).unwrap(),
        Instant::now() - Duration::from_secs(1),
    ))
}

async fn prove_path(socket: &UdpSocket, mut session: Session) {
    let ping = session.next_path_ping(Instant::now()).unwrap().unwrap();
    let mut outgoing = Vec::new();
    ping.encode(&mut outgoing).unwrap();
    socket.send(&outgoing).await.unwrap();
    let mut incoming = vec![0; 2048];
    let size = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut incoming))
        .await
        .expect("the listener receiving the authenticated ping must also send the response")
        .unwrap();
    let response = DataFrame::decode(&incoming[..size]).unwrap();
    assert!(matches!(
        session.open_data(&response, Instant::now()).unwrap(),
        SessionEvent::PathSample(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_and_relay_share_profiles_and_runtime_revocation() {
    let directory = directory();
    let runtime = directory.0.join("runtime.json");
    std::fs::write(&runtime, br#"{"revision":0,"profiles":[]}"#).unwrap();
    let identity = IdentityKeyPair::generate().unwrap();
    let client = IdentityKeyPair::generate().unwrap();
    let relay_identity = IdentityKeyPair::generate().unwrap();
    let profile_id = Uuid::new_v4();
    let profile = StaticProfile {
        id: ProfileId(profile_id),
        public_key: client.public_key(),
        tunnel_ips: vec!["10.10.0.2".parse().unwrap(), "fd00:10::2".parse().unwrap()],
    };
    let relay_profile = StaticProfile {
        id: ProfileId(Uuid::new_v4()),
        public_key: relay_identity.public_key(),
        tunnel_ips: vec!["10.10.0.3".parse().unwrap(), "fd00:10::3".parse().unwrap()],
    };
    let server_public = identity.public_key();
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test",
        identity,
        vec![profile, relay_profile],
    )
    .unwrap();
    config.cookie_policy = bearnet_protocol::CookiePolicy::AllowCookieless;
    config.runtime_path = Some(runtime.clone());
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let switched_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    direct_client
        .connect(direct.local_addr().unwrap())
        .await
        .unwrap();
    relay_client
        .connect(relay.local_addr().unwrap())
        .await
        .unwrap();
    switched_client
        .connect(relay.local_addr().unwrap())
        .await
        .unwrap();
    let shutdown = CancellationToken::new();
    let running = tokio::spawn(run_with_sockets(
        config,
        direct,
        Some(relay),
        NullDevice,
        shutdown.clone(),
    ));

    let session = handshake(&direct_client, server_public, &client)
        .await
        .unwrap();
    prove_path(&direct_client, session).await;
    let session = handshake(&relay_client, server_public, &relay_identity)
        .await
        .unwrap();
    prove_path(&relay_client, session).await;
    let session = handshake(&switched_client, server_public, &client)
        .await
        .expect("the active direct UDP profile should reconnect over the relay");
    prove_path(&switched_client, session).await;
    std::fs::write(&runtime, br#"{"revision":1,"profiles":[]}"#).unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        handshake(&direct_client, server_public, &client)
            .await
            .is_none(),
        "runtime revocation did not reach the running dual-listener server"
    );
    assert!(
        handshake(&relay_client, server_public, &relay_identity)
            .await
            .is_none(),
        "runtime revocation did not reach the relay listener"
    );

    shutdown.cancel();
    assert!(running.await.unwrap().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_listener_forwards_control_authorized_transport_proof_and_response() {
    use bearnet_client_core::{BearNetClient, ClientConfig, ClientProfile, TransportMode};
    use bearnet_protocol::SessionLimits;

    let identity = IdentityKeyPair::generate().unwrap();
    let client_identity = IdentityKeyPair::generate().unwrap();
    let client_ip = "10.10.0.2".parse().unwrap();
    let profile_id = Uuid::new_v4();
    let profile = StaticProfile {
        id: ProfileId(profile_id),
        public_key: client_identity.public_key(),
        tunnel_ips: vec![client_ip, "fd00:10::2".parse().unwrap()],
    };
    let server_public = identity.public_key();
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "bearnet-test",
        identity,
        vec![profile],
    )
    .unwrap();
    config.cookie_policy = bearnet_protocol::CookiePolicy::RequireCookie;
    let directory = directory();
    let runtime = directory.0.join("runtime.json");
    std::fs::write(&runtime, br#"{"revision":0,"profiles":[]}"#).unwrap();
    config.runtime_path = Some(runtime.clone());
    config.load_runtime_snapshot().await.unwrap();
    let (control_address, control_task) = allow_control_fixture().await;
    config.control = Some(
        bearnet_control_client::ControlClient::new(
            format!("http://{control_address}"),
            "test-only-control-token".to_owned(),
        )
        .unwrap(),
    );
    let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = direct.local_addr().unwrap();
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
    std::fs::write(
        &runtime,
        format!(
            "{{\"revision\":1,\"profiles\":[{{\"id\":\"{profile_id}\",\"user_id\":\"22222222-2222-2222-2222-222222222222\",\"public_key\":\"{}\",\"credential_hash\":\"{}\",\"tunnel_ips\":[\"10.10.0.2\",\"fd00:10::2\"],\"expires_at\":null,\"quota_bytes\":null,\"used_bytes\":0,\"max_sessions\":2,\"padding\":null}}]}}",
            hex::encode(client_identity.public_key().as_bytes()),
            "33".repeat(32),
        ),
    )
    .unwrap();
    let mut client = tokio::time::timeout(
        Duration::from_secs(2),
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
    .await
    .expect("runtime profile was not applied to the running dual server")
    .unwrap();
    let (client_tun_output, mut client_received) = tokio::sync::mpsc::channel(2);
    let (client_tun_input, client_incoming) = tokio::sync::mpsc::channel(2);
    let client_device = ChannelDevice {
        incoming: tokio::sync::Mutex::new(client_incoming),
        outgoing: client_tun_output,
    };
    let drive_shutdown = CancellationToken::new();
    let client_drive_shutdown = drive_shutdown.clone();
    let driving = tokio::spawn(async move {
        let result = bearnet_cli::drive_tunnel(&client_device, &mut client, async move {
            client_drive_shutdown.cancelled().await;
        })
        .await;
        (client, result)
    });

    let mut request = vec![0_u8; 24];
    request[0] = 0x45;
    request[2..4].copy_from_slice(&24_u16.to_be_bytes());
    request[12..16].copy_from_slice(&[10, 10, 0, 2]);
    request[16..20].copy_from_slice(&[203, 0, 113, 2]);
    client_tun_input.send(request.clone()).await.unwrap();
    let forwarded = tokio::time::timeout(Duration::from_secs(2), outbound.recv())
        .await
        .expect("dual listener dropped the transport proof")
        .unwrap();
    assert_eq!(forwarded, request);

    let mut response = request.clone();
    response[12..16].copy_from_slice(&[203, 0, 113, 2]);
    response[16..20].copy_from_slice(&[10, 10, 0, 2]);
    tun_input.send(response.clone()).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), client_received.recv())
        .await
        .expect("dual listener dropped the response")
        .unwrap();
    assert_eq!(received, response);

    drive_shutdown.cancel();
    let (client, drive_result) = driving.await.unwrap();
    drive_result.unwrap();
    client.close().await;
    shutdown.cancel();
    assert!(running.await.unwrap().is_ok());
    control_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_listener_preserves_the_original_destination_as_response_source() {
    let identity = IdentityKeyPair::generate().unwrap();
    let client_identity = IdentityKeyPair::generate().unwrap();
    let profile = StaticProfile {
        id: ProfileId(Uuid::new_v4()),
        public_key: client_identity.public_key(),
        tunnel_ips: vec!["10.10.0.2".parse().unwrap(), "fd00:10::2".parse().unwrap()],
    };
    let direct = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = SocketAddr::new(
        "127.0.0.2".parse().unwrap(),
        direct.local_addr().unwrap().port(),
    );
    let server_public = identity.public_key();
    let mut config = ServerConfig::new(
        direct.local_addr().unwrap(),
        "bearnet-test",
        identity,
        vec![profile],
    )
    .unwrap();
    config.cookie_policy = bearnet_protocol::CookiePolicy::AllowCookieless;
    let shutdown = CancellationToken::new();
    let running = tokio::spawn(run_with_sockets(
        config,
        direct,
        None,
        NullDevice,
        shutdown.clone(),
    ));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_handshake, request) = ClientHandshake::start(server_public, client_identity).unwrap();
    client.send_to(&request, target).await.unwrap();
    let mut buffer = [0_u8; 2048];
    let (_, source) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .expect("wildcard listener did not respond")
        .unwrap();

    assert_eq!(source, target, "response used a different source path");

    shutdown.cancel();
    assert!(running.await.unwrap().is_ok());
}

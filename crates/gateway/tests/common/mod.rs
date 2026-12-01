#![allow(dead_code)]

use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::ProfileId;
use http::{HeaderMap, Method};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{
        protocol::{Message, WebSocketConfig},
        Error as WebSocketError,
    },
    MaybeTlsStream, WebSocketStream,
};
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

pub const TOKEN: &str = "a-high-entropy-test-credential-with-at-least-32-bytes";
pub const WEBSOCKET_PATH: &str = "/private-relay";
pub const TEST_TIMEOUT: Duration = Duration::from_secs(3);

pub type ClientSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct RunningGateway {
    pub address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<bearnet_gateway::Result<()>>,
}

impl RunningGateway {
    pub async fn start(tunnel_upstream: SocketAddr, decoy_upstream: Url) -> Self {
        Self::start_with_frame_limit(tunnel_upstream, decoy_upstream, MAX_FRAME_BYTES).await
    }

    pub async fn start_with_frame_limit(
        tunnel_upstream: SocketAddr,
        decoy_upstream: Url,
        max_frame_bytes: usize,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
        let credential_hashes =
            HashMap::from([(Sha256::digest(TOKEN.as_bytes()).into(), profile_id)]);
        let config = GatewayConfig {
            listen: address,
            websocket_path: WEBSOCKET_PATH.to_owned(),
            credential_hashes,
            decoy_upstream,
            tunnel_upstream,
            max_frame_bytes,
        };
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_gateway(config, shutdown.clone()));
        for _ in 0..100 {
            if TcpStream::connect(address).await.is_ok() {
                break;
            }
            if task.is_finished() {
                panic!("gateway stopped during startup");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self {
            address,
            shutdown,
            task,
        }
    }

    pub async fn stop(self) {
        self.shutdown.cancel();
        timeout(TEST_TIMEOUT, self.task)
            .await
            .expect("gateway shutdown exceeded its bound")
            .expect("gateway task panicked")
            .expect("gateway returned an error");
    }
}

pub struct UdpUpstream {
    pub address: SocketAddr,
    pub received: mpsc::Receiver<Vec<u8>>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl UdpUpstream {
    pub async fn echo() -> Self {
        Self::start(true, 1).await
    }

    pub async fn silent() -> Self {
        Self::start(false, 1).await
    }

    pub async fn flooding() -> Self {
        Self::start(true, 4_096).await
    }

    async fn start(echo: bool, echoes: usize) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (sender, received) = mpsc::channel(32);
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 65_535];
            loop {
                let (length, peer) = tokio::select! {
                    _ = worker_shutdown.cancelled() => break,
                    received = socket.recv_from(&mut buffer) => received.unwrap(),
                };
                let bytes = buffer[..length].to_vec();
                if sender.send(bytes.clone()).await.is_err() {
                    break;
                }
                if echo {
                    for _ in 0..echoes {
                        if socket.send_to(&bytes, peer).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            address,
            received,
            shutdown,
            task,
        }
    }

    pub async fn stop(self) {
        self.shutdown.cancel();
        timeout(TEST_TIMEOUT, self.task)
            .await
            .expect("UDP upstream shutdown exceeded its bound")
            .unwrap();
    }
}

pub struct Decoy {
    pub url: Url,
    pub requests: mpsc::Receiver<String>,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl Decoy {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, requests) = mpsc::channel(256);
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = tokio::select! {
                    _ = worker_shutdown.cancelled() => break,
                    accepted = listener.accept() => accepted.unwrap(),
                };
                let sender = sender.clone();
                let worker_shutdown = worker_shutdown.clone();
                tokio::spawn(async move {
                    let request = read_request(&mut stream, &worker_shutdown).await;
                    if sender.send(request).await.is_err() {
                        return;
                    }
                    let response = b"HTTP/1.1 418 I'm a teapot\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nX-Decoy: present\r\nSet-Cookie: first=1; Path=/\r\nSet-Cookie: second=2; Path=/\r\nConnection: X-Hop\r\nX-Hop: remove\r\n\r\ndecoy-ok";
                    let _ = stream.write_all(response).await;
                });
            }
        });
        Self {
            url: Url::parse(&format!("http://{address}/")).unwrap(),
            requests,
            shutdown,
            task,
        }
    }

    pub async fn stop(self) {
        self.shutdown.cancel();
        timeout(TEST_TIMEOUT, self.task)
            .await
            .expect("decoy shutdown exceeded its bound")
            .unwrap();
    }
}

async fn read_request(stream: &mut TcpStream, shutdown: &CancellationToken) -> String {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let length = tokio::select! {
            _ = shutdown.cancelled() => break,
            length = stream.read(&mut buffer) => length.unwrap(),
        };
        if length == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..length]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(request).unwrap()
}

pub struct RawResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

pub async fn request_raw(address: SocketAddr, request: &[u8]) -> RawResponse {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    let mut buffer = [0_u8; 1024];
    let expected_length = loop {
        let length = timeout(TEST_TIMEOUT, stream.read(&mut buffer))
            .await
            .expect("HTTP response timed out")
            .unwrap();
        assert_ne!(length, 0, "response ended before its headers");
        response.extend_from_slice(&buffer[..length]);
        if let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            let header_end = end + 4;
            let headers = String::from_utf8(response[..end].to_vec()).unwrap();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            break header_end + content_length;
        }
    };
    while response.len() < expected_length {
        let length = timeout(TEST_TIMEOUT, stream.read(&mut buffer))
            .await
            .expect("HTTP response body timed out")
            .unwrap();
        assert_ne!(length, 0, "response ended before its body");
        response.extend_from_slice(&buffer[..length]);
    }
    parse_response(&response[..expected_length])
}

fn parse_response(response: &[u8]) -> RawResponse {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let head = String::from_utf8(response[..header_end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        headers.append(
            name.parse::<http::header::HeaderName>().unwrap(),
            value.trim().parse().unwrap(),
        );
    }
    RawResponse {
        status,
        headers,
        body: response[header_end + 4..].to_vec(),
    }
}

pub fn websocket_request(
    address: SocketAddr,
    token: Option<&str>,
    protocol: &str,
) -> http::Request<()> {
    let mut request = http::Request::builder()
        .method(Method::GET)
        .uri(format!("ws://{address}{WEBSOCKET_PATH}"))
        .header("Host", address.to_string())
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Protocol", protocol);
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    request.body(()).unwrap()
}

pub async fn connect(address: SocketAddr) -> ClientSocket {
    let mut config = WebSocketConfig::default();
    config.max_message_size = None;
    config.max_frame_size = None;
    let (socket, response) = timeout(
        TEST_TIMEOUT,
        connect_async_with_config(
            websocket_request(address, Some(TOKEN), "bearnet.v1"),
            Some(config),
            false,
        ),
    )
    .await
    .expect("WebSocket upgrade timed out")
    .expect("WebSocket upgrade failed");
    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        response.headers().get("Sec-WebSocket-Protocol").unwrap(),
        "bearnet.v1"
    );
    socket
}

pub fn is_closed(result: Option<Result<Message, WebSocketError>>) -> bool {
    match result {
        None | Some(Ok(Message::Close(_))) => true,
        Some(Err(WebSocketError::ConnectionClosed | WebSocketError::AlreadyClosed)) => true,
        Some(Ok(_)) => false,
        Some(Err(WebSocketError::Protocol(_))) => true,
        Some(Err(error)) => panic!("unexpected WebSocket error: {error}"),
    }
}

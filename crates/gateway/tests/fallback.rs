mod common;

use common::{Decoy, RawResponse, UdpUpstream, TOKEN, WEBSOCKET_PATH};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use url::Url;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_invalid_upgrade_and_non_upgrade_request_uses_the_decoy() {
    let mut decoy = Decoy::start().await;
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let cases = [
        "GET /ordinary-page?from=browser HTTP/1.1\r\nHost: example.test\r\n\r\n".to_owned(),
        format!("GET {WEBSOCKET_PATH} HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"),
        format!("POST {WEBSOCKET_PATH} HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer {TOKEN}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: bearnet.v1\r\nContent-Length: 0\r\n\r\n"),
        websocket_request(gateway.address, Some(TOKEN), "wrong.protocol", "13", "websocket"),
        websocket_request(gateway.address, Some(TOKEN), "bearnet.v1", "12", "websocket"),
        websocket_request(gateway.address, Some(TOKEN), "bearnet.v1", "13", "not-websocket"),
    ];
    let direct = common::request_raw(
        decoy.url.socket_addrs(|| None).unwrap()[0],
        b"GET /ordinary-page?from=browser HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .await;
    decoy.requests.recv().await.unwrap();

    for request in cases {
        let response = common::request_raw(gateway.address, request.as_bytes()).await;
        assert_decoy_equivalent(&response, &direct);
        let forwarded = decoy.requests.recv().await.unwrap();
        assert!(!forwarded.to_ascii_lowercase().contains("authorization:"));
    }

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_preserves_the_request_target_and_safe_response_headers() {
    let mut decoy = Decoy::start().await;
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;

    let response = common::request_raw(
        gateway.address,
        b"GET /assets/site.css?v=1 HTTP/1.1\r\nHost: public.example\r\nX-Browser-Test: preserved\r\n\r\n",
    )
    .await;

    assert_eq!(response.status, 418);
    assert_eq!(response.headers.get("Content-Type").unwrap(), "text/plain");
    assert_eq!(response.headers.get("X-Decoy").unwrap(), "present");
    assert_eq!(response.headers.get_all("Set-Cookie").iter().count(), 2);
    assert!(!response.headers.contains_key("Connection"));
    assert!(!response.headers.contains_key("X-Hop"));
    assert_eq!(response.body, b"decoy-ok");
    let forwarded = decoy.requests.recv().await.unwrap();
    assert!(forwarded.starts_with("GET /assets/site.css?v=1 HTTP/1.1\r\n"));
    assert!(forwarded.contains("x-browser-test: preserved\r\n"));

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

fn assert_decoy_equivalent(actual: &RawResponse, direct: &RawResponse) {
    let mut expected_headers = direct.headers.clone();
    expected_headers.remove("connection");
    expected_headers.remove("x-hop");
    assert_eq!(actual.status, direct.status);
    assert!(!actual.headers.contains_key("connection"));
    assert!(!actual.headers.contains_key("x-hop"));
    assert_eq!(actual.headers, expected_headers);
    assert_eq!(actual.body, direct.body);
}

fn websocket_request(
    address: SocketAddr,
    token: Option<&str>,
    protocol: &str,
    version: &str,
    upgrade: &str,
) -> String {
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    format!(
        "GET {WEBSOCKET_PATH} HTTP/1.1\r\nHost: {address}\r\nUpgrade: {upgrade}\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: {version}\r\nSec-WebSocket-Protocol: {protocol}\r\n{authorization}\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_websocket_keys_use_decoy_fallback() {
    let mut decoy = Decoy::start().await;
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let valid = "dGhlIHNhbXBsZSBub25jZQ==";
    let cases = [
        websocket_request_with_keys(gateway.address, &[""]),
        websocket_request_with_keys(gateway.address, &["c2hvcnQ="]),
        websocket_request_with_keys(gateway.address, &["not-base64!!!"]),
        websocket_request_with_keys(gateway.address, &[valid, valid]),
    ];

    for request in cases {
        let response = common::request_raw(gateway.address, request.as_bytes()).await;
        assert_eq!(response.status, 418);
        assert_eq!(response.body, b"decoy-ok");
        assert!(decoy.requests.recv().await.is_some());
    }

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_decoy_reader_is_closed_at_the_ordinary_http_deadline() {
    tokio::time::resume();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_address = listener.local_addr().unwrap();
    let decoy_shutdown = CancellationToken::new();
    let worker_shutdown = decoy_shutdown.clone();
    let decoy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\nContent-Type: application/octet-stream\r\n\r\n",
            )
            .await
            .unwrap();
        let chunk = [0x5a; 16 * 1024];
        loop {
            tokio::select! {
                _ = worker_shutdown.cancelled() => break,
                written = stream.write(&chunk) => {
                    if written.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(
        upstream.address,
        Url::parse(&format!("http://{decoy_address}/")).unwrap(),
    )
    .await;
    let mut client = TcpStream::connect(gateway.address).await.unwrap();
    client
        .write_all(b"GET /ordinary HTTP/1.1\r\nHost: public.example\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        let length = timeout(common::TEST_TIMEOUT, client.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(length, 0, "decoy response ended before its headers");
        response.extend_from_slice(&buffer[..length]);
    }
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));

    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(
        !reached_eof(&mut client).await,
        "ordinary response ended before the downstream deadline"
    );
    tokio::time::sleep(Duration::from_secs(41)).await;
    assert!(
        reached_eof(&mut client).await,
        "ordinary response remained open beyond 60 seconds"
    );

    gateway.stop().await;
    decoy_shutdown.cancel();
    timeout(common::TEST_TIMEOUT, decoy).await.unwrap().unwrap();
    upstream.stop().await;
}

async fn reached_eof(stream: &mut TcpStream) -> bool {
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match timeout(Duration::from_millis(1), stream.read(&mut buffer)).await {
            Ok(Ok(0)) => return true,
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("decoy read failed: {error}"),
            Err(_) => return false,
        }
    }
}

fn websocket_request_with_keys(address: SocketAddr, keys: &[&str]) -> String {
    let keys = keys
        .iter()
        .map(|key| format!("Sec-WebSocket-Key: {key}\r\n"))
        .collect::<String>();
    format!(
        "GET {WEBSOCKET_PATH} HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{keys}Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: bearnet.v1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
    )
}

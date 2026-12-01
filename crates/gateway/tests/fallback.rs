mod common;

use common::{Decoy, RawResponse, UdpUpstream, TOKEN, WEBSOCKET_PATH};
use std::net::SocketAddr;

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

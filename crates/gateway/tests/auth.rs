mod common;

use bearnet_gateway::{CredentialVerifier, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::ProfileId;
use common::{Decoy, UdpUpstream, TOKEN, WEBSOCKET_PATH};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::SocketAddr};
use url::Url;
use uuid::Uuid;

#[test]
fn credential_verification_accepts_only_the_registered_hash() {
    let profile = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
    let other = ProfileId(Uuid::from_u128(0xffeeddccbbaa99887766554433221100));
    let verifier = CredentialVerifier::new(HashMap::from([
        (Sha256::digest(b"first random token").into(), profile),
        (Sha256::digest(b"second random token").into(), other),
    ]));

    assert_eq!(verifier.verify("first random token"), Some(profile));
    assert_eq!(verifier.verify("second random token"), Some(other));
    assert_eq!(verifier.verify("First random token"), None);
    assert_eq!(verifier.verify(""), None);
    assert_eq!(verifier.verify("unknown"), None);
}

#[test]
fn configuration_debug_output_redacts_secret_material_and_private_path() {
    let config = GatewayConfig {
        listen: "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
        websocket_path: WEBSOCKET_PATH.to_owned(),
        credential_hashes: HashMap::from([(
            Sha256::digest(TOKEN.as_bytes()).into(),
            ProfileId(Uuid::nil()),
        )]),
        decoy_upstream: Url::parse("https://decoy.example/").unwrap(),
        tunnel_upstream: "127.0.0.1:51820".parse().unwrap(),
        max_frame_bytes: MAX_FRAME_BYTES,
    };

    let debug = format!("{config:?}");
    assert!(!debug.contains(TOKEN));
    assert!(!debug.contains(WEBSOCKET_PATH));
    assert!(!debug.contains(&hex_digest(TOKEN)));
    assert!(debug.contains("[redacted]"));
}

fn hex_digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_result_does_not_change_the_decoy_response() {
    let mut decoy = Decoy::start().await;
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;

    let missing = common::request_raw(
        gateway.address,
        websocket_bytes(gateway.address, None).as_bytes(),
    )
    .await;
    let unknown = common::request_raw(
        gateway.address,
        websocket_bytes(gateway.address, Some("definitely-not-a-profile")).as_bytes(),
    )
    .await;

    assert_eq!(missing.status, 418);
    assert_eq!(unknown.status, 418);
    assert_eq!(missing.body, b"decoy-ok");
    assert_eq!(unknown.body, b"decoy-ok");
    assert_eq!(missing.headers, unknown.headers);
    let missing_forwarded = normalized_request(&decoy.requests.recv().await.unwrap());
    let unknown_forwarded = normalized_request(&decoy.requests.recv().await.unwrap());
    assert_eq!(missing_forwarded, unknown_forwarded);

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

fn normalized_request(request: &str) -> String {
    let mut lines = request.split("\r\n").collect::<Vec<_>>();
    let request_line = lines.remove(0).to_owned();
    lines.sort_unstable();
    format!("{request_line}\n{}", lines.join("\n"))
}

fn websocket_bytes(address: SocketAddr, token: Option<&str>) -> String {
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    format!(
        "GET {WEBSOCKET_PATH} HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: bearnet.v1\r\n{authorization}\r\n"
    )
}

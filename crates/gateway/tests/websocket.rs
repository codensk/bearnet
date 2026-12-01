mod common;

use bearnet_protocol::{ClientHandshake, IdentityKeyPair};
use common::{Decoy, UdpUpstream, TEST_TIMEOUT};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        protocol::{
            frame::{coding::Data, coding::OpCode, Frame},
            Message,
        },
        Error as WebSocketError,
    },
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_upgrade_relays_binary_messages_unchanged_in_both_directions() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::echo().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;
    let message = b"opaque BearNet wire message".to_vec();

    client
        .send(Message::Binary(message.clone().into()))
        .await
        .unwrap();
    let echoed = timeout(TEST_TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(echoed.into_data(), message);
    assert_eq!(upstream.received.recv().await.unwrap(), message);
    client.close(None).await.unwrap();

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_legal_client_hello_is_reassembled_without_modification() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::echo().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;
    let server = IdentityKeyPair::generate().unwrap();
    let client_identity = IdentityKeyPair::generate().unwrap();
    let (_handshake, hello) = ClientHandshake::start(server.public_key(), client_identity).unwrap();
    assert_eq!(hello.len(), 143);

    client
        .send(Message::Frame(Frame::message(
            hello[..70].to_vec(),
            OpCode::Data(Data::Binary),
            false,
        )))
        .await
        .unwrap();
    client
        .send(Message::Frame(Frame::message(
            hello[70..].to_vec(),
            OpCode::Data(Data::Continue),
            true,
        )))
        .await
        .unwrap();
    let echoed = timeout(TEST_TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(echoed.into_data(), hello);
    assert_eq!(upstream.received.recv().await.unwrap(), hello);

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_messages_are_closed_and_never_relayed() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;

    client
        .send(Message::Text("not BearNet".into()))
        .await
        .unwrap();
    assert!(common::is_closed(
        timeout(TEST_TIMEOUT, client.next()).await.unwrap()
    ));
    assert!(
        timeout(Duration::from_millis(150), upstream.received.recv())
            .await
            .is_err()
    );

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_messages_are_closed_and_never_relayed() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::silent().await;
    let gateway =
        common::RunningGateway::start_with_frame_limit(upstream.address, decoy.url.clone(), 64)
            .await;
    let mut client = common::connect(gateway.address).await;

    client
        .send(Message::Binary(vec![0x5a; 65].into()))
        .await
        .unwrap();
    assert!(common::is_closed(
        timeout(TEST_TIMEOUT, client.next()).await.unwrap()
    ));
    assert!(
        timeout(Duration::from_millis(150), upstream.received.recv())
            .await
            .is_err()
    );

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_noise_is_passed_to_the_udp_owner_without_a_gateway_response() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;
    let truncated = vec![0x01, 0x01, 0x01];

    client
        .send(Message::Binary(truncated.clone().into()))
        .await
        .unwrap();

    assert_eq!(upstream.received.recv().await.unwrap(), truncated);
    assert!(timeout(Duration::from_millis(150), client.next())
        .await
        .is_err());

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abrupt_disconnect_does_not_block_later_connections_or_shutdown() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::echo().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut first = common::connect(gateway.address).await;
    first
        .send(Message::Binary(b"first".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(upstream.received.recv().await.unwrap(), b"first");
    drop(first);

    let mut second = common::connect(gateway.address).await;
    second
        .send(Message::Binary(b"second".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(upstream.received.recv().await.unwrap(), b"second");

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_reader_backpressure_has_bounded_shutdown() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::flooding().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;

    client
        .send(Message::Binary(vec![0x42; 1_024].into()))
        .await
        .unwrap();
    upstream.received.recv().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    gateway.stop().await;
    drop(client);
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_capacity_prevents_additional_upgrades_and_stays_cancellable() {
    let mut decoy = Decoy::start().await;
    let upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut clients = Vec::new();
    for _ in 0..64 {
        clients.push(common::connect(gateway.address).await);
        if clients.len() == 32 {
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
    }

    let error = timeout(
        TEST_TIMEOUT,
        connect_async(common::websocket_request(
            gateway.address,
            Some(common::TOKEN),
            "bearnet.v1",
        )),
    )
    .await
    .unwrap()
    .unwrap_err();
    match error {
        WebSocketError::Http(response) => assert_eq!(response.status(), 418),
        error => panic!("unexpected over-capacity upgrade result: {error}"),
    }
    assert!(decoy.requests.recv().await.is_some());

    gateway.stop().await;
    drop(clients);
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_udp_response_is_dropped_instead_of_truncated() {
    let decoy = Decoy::start().await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = socket.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut request = [0_u8; 16];
        let (_, peer) = socket.recv_from(&mut request).await.unwrap();
        socket.send_to(&[0x5a; 65], peer).await.unwrap();
    });
    let gateway =
        common::RunningGateway::start_with_frame_limit(upstream_address, decoy.url.clone(), 64)
            .await;
    let mut client = common::connect(gateway.address).await;

    client
        .send(Message::Binary(b"trigger".to_vec().into()))
        .await
        .unwrap();

    assert!(timeout(Duration::from_millis(150), client.next())
        .await
        .is_err());
    gateway.stop().await;
    timeout(TEST_TIMEOUT, upstream).await.unwrap().unwrap();
    decoy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_ping_gets_one_transport_pong_and_no_udp_datagram() {
    let decoy = Decoy::start().await;
    let mut upstream = UdpUpstream::silent().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;

    client
        .send(Message::Ping(b"transport-only".to_vec().into()))
        .await
        .unwrap();
    let response = timeout(TEST_TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response, Message::Pong(b"transport-only".to_vec().into()));
    assert!(timeout(Duration::from_millis(150), client.next())
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(1), upstream.received.recv())
        .await
        .is_err());

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn upgraded_websocket_outlives_the_ordinary_http_deadline() {
    tokio::time::resume();
    let decoy = Decoy::start().await;
    let upstream = UdpUpstream::echo().await;
    let gateway = common::RunningGateway::start(upstream.address, decoy.url.clone()).await;
    let mut client = common::connect(gateway.address).await;

    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(61)).await;
    client
        .send(Message::Binary(b"still active".to_vec().into()))
        .await
        .unwrap();
    let echoed = timeout(TEST_TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed.into_data(), b"still active".as_slice());

    gateway.stop().await;
    upstream.stop().await;
    decoy.stop().await;
}

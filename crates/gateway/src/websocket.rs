use crate::MAX_FRAME_BYTES;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{stream::SplitSink, stream::SplitStream, SinkExt, StreamExt};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

const RELAY_QUEUE_CAPACITY: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) async fn relay(
    socket: WebSocket,
    tunnel_upstream: SocketAddr,
    max_frame_bytes: usize,
    shutdown: CancellationToken,
) {
    let bind_address = if tunnel_upstream.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let udp = match UdpSocket::bind(bind_address).await {
        Ok(udp) => udp,
        Err(_) => return,
    };
    if udp.connect(tunnel_upstream).await.is_err() {
        return;
    }
    let udp = Arc::new(udp);
    let (websocket_sender, websocket_receiver) = socket.split();
    let (to_tunnel, tunnel_messages) = mpsc::channel(RELAY_QUEUE_CAPACITY);
    let (to_websocket, websocket_messages) = mpsc::channel(RELAY_QUEUE_CAPACITY);
    let connection_shutdown = CancellationToken::new();
    let mut tasks = JoinSet::new();
    tasks.spawn(read_websocket(
        websocket_receiver,
        to_tunnel,
        connection_shutdown.clone(),
    ));
    tasks.spawn(write_tunnel(
        Arc::clone(&udp),
        tunnel_messages,
        connection_shutdown.clone(),
    ));
    tasks.spawn(read_tunnel(
        udp,
        to_websocket,
        max_frame_bytes,
        connection_shutdown.clone(),
    ));
    tasks.spawn(write_websocket(
        websocket_sender,
        websocket_messages,
        connection_shutdown.clone(),
    ));

    tokio::select! {
        _ = shutdown.cancelled() => {}
        _ = tasks.join_next() => {}
    }
    connection_shutdown.cancel();
    if timeout(RELAY_SHUTDOWN_TIMEOUT, tasks.shutdown())
        .await
        .is_err()
    {
        tasks.abort_all();
    }
}

async fn read_websocket(
    mut socket: SplitStream<WebSocket>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
    shutdown: CancellationToken,
) {
    loop {
        let message = tokio::select! {
            _ = shutdown.cancelled() => break,
            message = socket.next() => message,
        };
        match message {
            Some(Ok(Message::Binary(bytes))) => {
                let _ = to_tunnel.try_send(bytes.to_vec());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Text(_) | Message::Close(_))) | Some(Err(_)) | None => break,
        }
    }
}

async fn write_tunnel(
    socket: Arc<UdpSocket>,
    mut messages: mpsc::Receiver<Vec<u8>>,
    shutdown: CancellationToken,
) {
    loop {
        let message = tokio::select! {
            _ = shutdown.cancelled() => break,
            message = messages.recv() => message,
        };
        let Some(message) = message else {
            break;
        };
        let sent = tokio::select! {
            _ = shutdown.cancelled() => break,
            sent = timeout(IO_TIMEOUT, socket.send(&message)) => sent,
        };
        match sent {
            Ok(Ok(length)) if length == message.len() => {}
            _ => break,
        }
    }
}

async fn read_tunnel(
    socket: Arc<UdpSocket>,
    to_websocket: mpsc::Sender<Vec<u8>>,
    max_frame_bytes: usize,
    shutdown: CancellationToken,
) {
    let mut buffer = vec![0_u8; MAX_FRAME_BYTES + 1];
    loop {
        let received = tokio::select! {
            _ = shutdown.cancelled() => break,
            received = socket.recv(&mut buffer) => received,
        };
        let Ok(length) = received else {
            break;
        };
        if length > max_frame_bytes {
            continue;
        }
        if to_websocket.try_send(buffer[..length].to_vec()).is_err() {
            continue;
        }
    }
}

async fn write_websocket(
    mut socket: SplitSink<WebSocket, Message>,
    mut messages: mpsc::Receiver<Vec<u8>>,
    shutdown: CancellationToken,
) {
    loop {
        let message = tokio::select! {
            _ = shutdown.cancelled() => break,
            message = messages.recv() => message,
        };
        let Some(message) = message else {
            break;
        };
        let message = Message::Binary(message.into());
        let sent = tokio::select! {
            _ = shutdown.cancelled() => break,
            sent = timeout(IO_TIMEOUT, socket.send(message)) => sent,
        };
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
}

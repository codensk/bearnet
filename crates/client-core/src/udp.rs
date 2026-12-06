use crate::{
    metrics::SharedMetrics,
    transport::{perform_handshake, SessionIo, TransportHandle, TransportKind},
    ClientConfig, ClientError, ClientMetrics, Result, Transport,
};
use async_trait::async_trait;
use bearnet_protocol::Session;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;

pub struct UdpTransport {
    handle: TransportHandle,
}

pub type UdpClient = UdpTransport;

impl UdpTransport {
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        let bind_address = if config.server_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_address).await?;
        let metrics = Arc::new(SharedMetrics::new(config.mode));
        let mut io = UdpIo { socket };
        let output = perform_handshake(
            &mut io,
            config.server_addr,
            &config.profile,
            &metrics,
            TransportKind::Udp,
        )
        .await?;
        let session = Session::with_limits(output, config.limits, crate::transport::now())?;
        let handle = TransportHandle::new(config, session, io, metrics);
        Ok(Self { handle })
    }

    pub async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        self.handle.send_ip(packet).await
    }

    pub async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        self.handle.recv_ip().await
    }

    pub fn metrics(&self) -> ClientMetrics {
        self.handle.metrics()
    }

    pub async fn close(self) {
        self.handle.close().await;
    }
}

#[async_trait]
impl Transport for UdpTransport {
    async fn connect(config: ClientConfig) -> Result<Self> {
        UdpTransport::connect(config).await
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Udp
    }

    async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        UdpTransport::send_ip(self, packet).await
    }

    async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        UdpTransport::recv_ip(self).await
    }

    fn metrics(&self) -> ClientMetrics {
        UdpTransport::metrics(self)
    }

    fn take_fatal_error(&mut self) -> Option<ClientError> {
        self.handle.take_fatal_error()
    }

    async fn close(self: Box<Self>) {
        UdpTransport::close(*self).await;
    }
}

struct UdpIo {
    socket: UdpSocket,
}

#[async_trait]
impl SessionIo for UdpIo {
    async fn send_to(&mut self, packet: &[u8], target: SocketAddr) -> Result<usize> {
        self.socket
            .send_to(packet, target)
            .await
            .map_err(Into::into)
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.socket.recv_from(buffer).await.map_err(Into::into)
    }
}

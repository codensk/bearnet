use crate::{
    auto::{AutoClient, NetworkFactory, TransportFactory},
    ClientConfig, ClientMetrics, Result,
};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    Connecting,
    UdpActive,
    HttpsActive,
    Reconnecting,
    Blocked,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientEvent {
    StateChanged(ConnectionState),
}

pub struct BearNetClient {
    inner: AutoClient,
}

impl BearNetClient {
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        Self::connect_with_factory(config, Arc::new(NetworkFactory)).await
    }

    #[doc(hidden)]
    pub async fn connect_with_factory(
        config: ClientConfig,
        factory: Arc<dyn TransportFactory>,
    ) -> Result<Self> {
        Ok(Self {
            inner: AutoClient::connect(config, factory).await?,
        })
    }

    pub fn state(&self) -> ConnectionState {
        self.inner.state()
    }

    pub fn subscribe(&self) -> watch::Receiver<ClientEvent> {
        self.inner.subscribe()
    }

    pub async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        self.inner.send_ip(packet).await
    }

    pub async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        self.inner.recv_ip().await
    }

    pub fn metrics(&self) -> ClientMetrics {
        self.inner.metrics()
    }

    pub async fn close(self) {
        self.inner.close().await;
    }
}

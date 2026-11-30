use bearnet_client_core::{ClientError, UdpClient};
use std::{future::Future, io, time::Duration};
use tokio::time::{sleep, Instant};

const MAX_IP_PACKET_LEN: usize = 65_535;
const BACKPRESSURE_RETRY: Duration = Duration::from_millis(1);

pub trait TunnelDevice: Send + Sync + 'static {
    fn read_packet<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;

    fn write_packet<'a>(
        &'a self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

pub trait TunnelClient: Send + 'static {
    fn send_ip<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<(), ClientError>> + Send + 'a;

    fn recv_ip(&mut self) -> impl Future<Output = Result<Vec<u8>, ClientError>> + Send + '_;
}

impl TunnelClient for UdpClient {
    fn send_ip<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = Result<(), ClientError>> + Send + 'a {
        UdpClient::send_ip(self, packet)
    }

    fn recv_ip(&mut self) -> impl Future<Output = Result<Vec<u8>, ClientError>> + Send + '_ {
        UdpClient::recv_ip(self)
    }
}

#[derive(Debug)]
pub enum DriveError {
    Io(io::Error),
    Client(ClientError),
}

impl From<io::Error> for DriveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ClientError> for DriveError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

pub async fn drive_tunnel<D, C, F>(
    device: &D,
    client: &mut C,
    shutdown: F,
) -> Result<(), DriveError>
where
    D: TunnelDevice,
    C: TunnelClient,
    F: Future<Output = ()> + Send,
{
    let mut shutdown = Box::pin(shutdown);
    let mut outbound = None;
    let mut inbound: Option<Vec<u8>> = None;
    let mut buffer = vec![0; MAX_IP_PACKET_LEN];
    let retry = sleep(Duration::ZERO);
    tokio::pin!(retry);
    let mut retry_armed = false;

    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            received = device.read_packet(&mut buffer), if outbound.is_none() => {
                let length = received?;
                outbound = Some(buffer[..length].to_vec());
                retry.as_mut().reset(Instant::now());
                retry_armed = true;
            }
            received = client.recv_ip(), if inbound.is_none() => {
                inbound = Some(received?);
            }
            written = device.write_packet(inbound.as_deref().unwrap_or(&[])), if inbound.is_some() => {
                let expected = inbound.as_ref().expect("inbound packet exists").len();
                if written? != expected {
                    return Err(DriveError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short TUN write",
                    )));
                }
                inbound = None;
            }
            _ = &mut retry, if retry_armed => {
                retry_armed = false;
                match client.send_ip(outbound.as_deref().expect("outbound packet exists")).await {
                    Ok(()) => outbound = None,
                    Err(ClientError::Backpressure) => {
                        retry.as_mut().reset(Instant::now() + BACKPRESSURE_RETRY);
                        retry_armed = true;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
}

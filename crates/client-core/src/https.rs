use crate::{
    metrics::SharedMetrics,
    transport::{perform_handshake, SessionIo, TransportHandle, TransportKind, MAX_DATAGRAM_LEN},
    ClientConfig, ClientError, ClientMetrics, Result, Transport,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bearnet_protocol::Session;
use futures_util::{SinkExt, StreamExt};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, ClientConfig as RustlsClientConfig, DigitallySignedStruct, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    fmt, io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpStream,
    time::{timeout, Instant as TokioInstant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        error::{Error as WebSocketError, ProtocolError as WebSocketProtocolError},
        protocol::{Message, WebSocketConfig},
    },
    WebSocketStream,
};
use url::Url;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const WEBSOCKET_PING_INTERVAL: Duration = Duration::from_secs(10);
const WEBSOCKET_PONG_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

type ClientSocket = WebSocketStream<TlsStream<TcpStream>>;

#[derive(Clone)]
pub struct HttpsConfig {
    pub endpoint: Url,
    pub websocket_path: String,
    pub credential: Zeroizing<String>,
    pub certificate_sha256: Option<[u8; 32]>,
}

impl HttpsConfig {
    pub fn new(
        endpoint: &str,
        websocket_path: &str,
        credential: &str,
        certificate_sha256: Option<&str>,
    ) -> std::result::Result<Self, HttpsConfigError> {
        let endpoint = Url::parse(endpoint).map_err(|_| HttpsConfigError::InvalidEndpoint)?;
        if endpoint.scheme() != "https" {
            return Err(HttpsConfigError::InvalidEndpointScheme);
        }
        if !websocket_path.starts_with('/')
            || websocket_path.contains('?')
            || websocket_path.contains('#')
        {
            return Err(HttpsConfigError::InvalidWebSocketPath);
        }
        let decoded_credential = Zeroizing::new(
            STANDARD
                .decode(credential)
                .map_err(|_| HttpsConfigError::InvalidCredential)?,
        );
        if decoded_credential.len() < 32 {
            return Err(HttpsConfigError::InvalidCredential);
        }
        let certificate_sha256 = certificate_sha256
            .map(|pin| {
                hex::decode(pin)
                    .map_err(|_| HttpsConfigError::InvalidCertificateSha256)?
                    .try_into()
                    .map_err(|_| HttpsConfigError::InvalidCertificateSha256)
            })
            .transpose()?;

        Ok(Self {
            endpoint,
            websocket_path: websocket_path.to_owned(),
            credential: Zeroizing::new(credential.to_owned()),
            certificate_sha256,
        })
    }
}

impl fmt::Debug for HttpsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsConfig")
            .field("endpoint", &self.endpoint.origin().ascii_serialization())
            .field("websocket_path", &"[redacted]")
            .field("credential", &"[redacted]")
            .field("certificate_sha256", &self.certificate_sha256)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpsConfigError {
    InvalidEndpoint,
    InvalidEndpointScheme,
    InvalidWebSocketPath,
    InvalidCredential,
    InvalidCertificateSha256,
}

impl fmt::Display for HttpsConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEndpoint => "invalid HTTPS endpoint",
            Self::InvalidEndpointScheme => "HTTPS endpoint must use the https scheme",
            Self::InvalidWebSocketPath => {
                "WebSocket path must start with '/' and contain no query or fragment"
            }
            Self::InvalidCredential => {
                "HTTPS credential must be base64 and decode to at least 32 bytes"
            }
            Self::InvalidCertificateSha256 => {
                "certificate SHA-256 pin must be exactly 32 hex-encoded bytes"
            }
        })
    }
}

impl std::error::Error for HttpsConfigError {}

#[derive(Debug)]
struct CertificatePinVerifier {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
    mismatch: Arc<AtomicBool>,
}

impl ServerCertVerifier for CertificatePinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        if bool::from(actual.as_slice().ct_eq(self.pin.as_slice())) {
            Ok(ServerCertVerified::assertion())
        } else {
            self.mismatch.store(true, Ordering::Relaxed);
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn system_roots() -> Result<RootCertStore> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        return Err(ClientError::TlsHandshake);
    }
    Ok(roots)
}

fn tls_config(
    roots: RootCertStore,
    pin: Option<[u8; 32]>,
) -> (RustlsClientConfig, Arc<AtomicBool>) {
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let mismatch = Arc::new(AtomicBool::new(false));
    let mut config = RustlsClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 is supported by the ring provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(pin) = pin {
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(CertificatePinVerifier {
                pin,
                algorithms,
                mismatch: Arc::clone(&mismatch),
            }));
    }
    (config, mismatch)
}

fn tls_handshake_error(error: io::Error) -> ClientError {
    if error
        .get_ref()
        .is_some_and(|source| source.is::<rustls::Error>())
    {
        ClientError::TlsHandshake
    } else {
        ClientError::Io(error)
    }
}

fn websocket_handshake_error(error: WebSocketError) -> ClientError {
    match error {
        WebSocketError::Io(error) => ClientError::Io(error),
        WebSocketError::Protocol(WebSocketProtocolError::HandshakeIncomplete) => {
            ClientError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WebSocket upgrade ended before the HTTP response",
            ))
        }
        WebSocketError::ConnectionClosed | WebSocketError::AlreadyClosed => ClientError::Closed,
        _ => ClientError::WebSocketHandshake,
    }
}

async fn open_websocket_with_roots(
    config: &HttpsConfig,
    metrics: &SharedMetrics,
    roots: Option<RootCertStore>,
) -> Result<ClientSocket> {
    let host = config
        .endpoint
        .host_str()
        .ok_or(ClientError::TlsHandshake)?;
    let port = config
        .endpoint
        .port_or_known_default()
        .ok_or(ClientError::TlsHandshake)?;
    let roots = match (config.certificate_sha256, roots) {
        (Some(_), _) => RootCertStore::empty(),
        (None, Some(roots)) => roots,
        (None, None) => system_roots()?,
    };
    let (tls, mismatch) = tls_config(roots, config.certificate_sha256);
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| ClientError::ConnectTimeout)??;
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| ClientError::TlsHandshake)?;
    let tls_started = TokioInstant::now();
    let tls_stream = match timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(Arc::new(tls)).connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) if mismatch.load(Ordering::Relaxed) => {
            metrics.add_certificate_pin_failure();
            return Err(ClientError::CertificatePinMismatch);
        }
        Ok(Err(error)) => return Err(tls_handshake_error(error)),
        Err(_) => return Err(ClientError::ConnectTimeout),
    };
    metrics.record_tls_handshake_rtt(tls_started.elapsed());

    let origin = config.endpoint.origin().ascii_serialization();
    let authority = origin
        .strip_prefix("https://")
        .ok_or(ClientError::WebSocketHandshake)?;
    let target = format!("wss://{authority}{}", config.websocket_path);
    let mut request = target
        .into_client_request()
        .map_err(|_| ClientError::WebSocketHandshake)?;
    let authorization = Zeroizing::new(format!("Bearer {}", config.credential.as_str()));
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(authorization.as_str())
            .map_err(|_| ClientError::WebSocketHandshake)?,
    );
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        http::HeaderValue::from_static("bearnet.v1"),
    );
    let websocket_config = WebSocketConfig::default()
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_DATAGRAM_LEN)
        .max_message_size(Some(MAX_DATAGRAM_LEN))
        .max_frame_size(Some(MAX_DATAGRAM_LEN));
    let (socket, response) = timeout(
        CONNECT_TIMEOUT,
        client_async_with_config(request, tls_stream, Some(websocket_config)),
    )
    .await
    .map_err(|_| ClientError::ConnectTimeout)?
    .map_err(websocket_handshake_error)?;
    if response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok())
        != Some("bearnet.v1")
    {
        return Err(ClientError::WebSocketHandshake);
    }
    Ok(socket)
}

pub struct HttpsTransport {
    handle: TransportHandle,
}

impl fmt::Debug for HttpsTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HttpsTransport")
    }
}

impl HttpsTransport {
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        let https = config
            .https
            .clone()
            .ok_or(ClientError::MissingHttpsConfig)?;
        let metrics = Arc::new(SharedMetrics::new_https(config.mode));
        let socket = open_websocket_with_roots(&https, &metrics, None).await?;
        let mut io = HttpsIo::new(socket, https, config.server_addr);
        let output = perform_handshake(
            &mut io,
            config.server_addr,
            &config.profile,
            &metrics,
            TransportKind::Https,
        )
        .await?;
        Self::from_session(config, metrics, io, output)
    }

    pub(crate) fn from_session(
        config: ClientConfig,
        metrics: Arc<SharedMetrics>,
        io: impl SessionIo,
        handshake: bearnet_protocol::HandshakeOutput,
    ) -> Result<Self> {
        let session = Session::with_limits(handshake, config.limits, crate::transport::now())?;
        let handle = TransportHandle::new(config, session, io, metrics);
        Ok(Self { handle })
    }

    pub async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        self.handle.send_ip(packet).await
    }

    pub async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        self.handle.recv_ip().await
    }

    pub fn kind(&self) -> TransportKind {
        TransportKind::Https
    }

    pub fn metrics(&self) -> ClientMetrics {
        self.handle.metrics()
    }

    pub async fn close(self) {
        self.handle.close().await;
    }
}

#[async_trait]
impl Transport for HttpsTransport {
    async fn connect(config: ClientConfig) -> Result<Self> {
        HttpsTransport::connect(config).await
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Https
    }

    async fn send_ip(&mut self, packet: &[u8]) -> Result<()> {
        HttpsTransport::send_ip(self, packet).await
    }

    async fn recv_ip(&mut self) -> Result<Vec<u8>> {
        HttpsTransport::recv_ip(self).await
    }

    fn metrics(&self) -> ClientMetrics {
        HttpsTransport::metrics(self)
    }

    fn take_fatal_error(&mut self) -> Option<ClientError> {
        self.handle.take_fatal_error()
    }

    async fn close(self: Box<Self>) {
        HttpsTransport::close(*self).await;
    }
}

struct HttpsIo {
    socket: ClientSocket,
    config: HttpsConfig,
    path: SocketAddr,
    disconnected: bool,
    last_received: TokioInstant,
    awaiting_pong: Option<([u8; 8], TokioInstant)>,
    next_ping: u64,
}

impl HttpsIo {
    fn new(socket: ClientSocket, config: HttpsConfig, path: SocketAddr) -> Self {
        Self {
            socket,
            config,
            path,
            disconnected: false,
            last_received: TokioInstant::now(),
            awaiting_pong: None,
            next_ping: 0,
        }
    }

    async fn send_message(&mut self, message: Message) -> Result<()> {
        if self.disconnected {
            return Err(ClientError::Closed);
        }
        timeout(IO_TIMEOUT, self.socket.send(message))
            .await
            .map_err(|_| websocket_timeout("WebSocket write timed out"))?
            .map_err(|_| websocket_failure("WebSocket write failed"))?;
        Ok(())
    }

    async fn maintain(&mut self) -> Result<()> {
        if self.disconnected {
            return Ok(());
        }
        let now = TokioInstant::now();
        if let Some((_, deadline)) = self.awaiting_pong {
            if now >= deadline {
                return Err(websocket_timeout("WebSocket pong timed out"));
            }
            return Ok(());
        }
        if now.duration_since(self.last_received) < WEBSOCKET_PING_INTERVAL {
            return Ok(());
        }
        let payload = self.next_ping.to_be_bytes();
        self.next_ping = self.next_ping.wrapping_add(1);
        self.send_message(Message::Ping(payload.to_vec().into()))
            .await?;
        self.awaiting_pong = Some((payload, now + WEBSOCKET_PONG_TIMEOUT));
        Ok(())
    }
}

fn websocket_timeout(message: &'static str) -> ClientError {
    ClientError::Io(io::Error::new(io::ErrorKind::TimedOut, message))
}

fn websocket_failure(message: &'static str) -> ClientError {
    ClientError::Io(io::Error::new(io::ErrorKind::ConnectionAborted, message))
}

#[async_trait]
impl SessionIo for HttpsIo {
    async fn send_to(&mut self, packet: &[u8], _target: SocketAddr) -> Result<usize> {
        if packet.len() > MAX_DATAGRAM_LEN {
            return Err(ClientError::Protocol(bearnet_protocol::Error::Oversized));
        }
        self.send_message(Message::Binary(packet.to_vec().into()))
            .await?;
        Ok(packet.len())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        if self.disconnected {
            return Err(ClientError::Closed);
        }
        loop {
            let Some(message) = self.socket.next().await else {
                return Err(ClientError::Closed);
            };
            if message.is_ok() {
                self.last_received = TokioInstant::now();
            }
            match message {
                Ok(Message::Binary(bytes)) => {
                    if bytes.len() > buffer.len() {
                        return Err(websocket_failure("WebSocket message exceeds BearNet bound"));
                    }
                    buffer[..bytes.len()].copy_from_slice(&bytes);
                    return Ok((bytes.len(), self.path));
                }
                Ok(Message::Ping(_)) => {
                    timeout(IO_TIMEOUT, self.socket.flush())
                        .await
                        .map_err(|_| websocket_timeout("WebSocket pong write timed out"))?
                        .map_err(|_| websocket_failure("WebSocket pong write failed"))?;
                }
                Ok(Message::Pong(payload)) => {
                    if self
                        .awaiting_pong
                        .is_some_and(|(expected, _)| payload.as_ref() == expected)
                    {
                        self.awaiting_pong = None;
                    }
                }
                Ok(Message::Text(_)) => {
                    return Err(websocket_failure("text WebSocket message is not BearNet"));
                }
                Ok(Message::Close(_)) | Err(_) => return Err(ClientError::Closed),
                _ => {}
            }
        }
    }

    async fn tick(&mut self) -> Result<()> {
        self.maintain().await
    }

    fn disconnect(&mut self) -> bool {
        self.disconnected = true;
        self.awaiting_pong = None;
        true
    }

    fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    async fn reconnect(&mut self, _config: &ClientConfig, metrics: &SharedMetrics) -> Result<()> {
        let socket = open_websocket_with_roots(&self.config, metrics, None).await?;
        self.socket = socket;
        self.disconnected = false;
        self.last_received = TokioInstant::now();
        self.awaiting_pong = None;
        Ok(())
    }

    async fn close(&mut self) {
        if !self.disconnected {
            let _ = timeout(CLOSE_TIMEOUT, self.socket.close(None)).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use crate::{metrics::SharedMetrics, ClientError, TransportMode};
    use futures_util::StreamExt;
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        RootCertStore, ServerConfig,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::handshake::server::{Request, Response},
    };

    fn ca_fixture(expired: bool) -> (RootCertStore, ServerConfig) {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();

        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        (roots, server)
    }

    async fn tls_gateway(server: ServerConfig) -> (std::net::SocketAddr, JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return false;
            };
            let Ok(stream) = acceptor.accept(stream).await else {
                return false;
            };
            let callback = |_request: &Request, mut response: Response| {
                response.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    http::HeaderValue::from_static("bearnet.v1"),
                );
                Ok(response)
            };
            let Ok(mut socket) = accept_hdr_async(stream, callback).await else {
                return false;
            };
            let _ = socket.next().await;
            true
        });
        (address, task)
    }

    async fn finish_gateway(task: JoinHandle<bool>) -> bool {
        timeout(Duration::from_secs(2), task)
            .await
            .expect("TLS gateway shutdown timed out")
            .unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn valid_ca_certificate_uses_normal_tls_verification() {
        let (roots, server) = ca_fixture(false);
        let (address, gateway) = tls_gateway(server).await;
        let config = HttpsConfig::new(
            &format!("https://localhost:{}", address.port()),
            "/_bearnet",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            None,
        )
        .unwrap();
        let metrics = SharedMetrics::new(TransportMode::HttpsOnly);

        let socket = open_websocket_with_roots(&config, &metrics, Some(roots))
            .await
            .unwrap();
        drop(socket);
        assert!(metrics.snapshot().tls_handshake_rtt.is_some());
        assert!(finish_gateway(gateway).await);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_ca_certificate_is_rejected_by_normal_tls_verification() {
        let (roots, server) = ca_fixture(true);
        let (address, gateway) = tls_gateway(server).await;
        let config = HttpsConfig::new(
            &format!("https://localhost:{}", address.port()),
            "/_bearnet",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            None,
        )
        .unwrap();
        let metrics = SharedMetrics::new(TransportMode::HttpsOnly);

        let error = match open_websocket_with_roots(&config, &metrics, Some(roots)).await {
            Ok(_) => panic!("expired certificate unexpectedly connected"),
            Err(error) => error,
        };
        assert!(matches!(error, ClientError::TlsHandshake));
        assert!(!finish_gateway(gateway).await);
    }
}

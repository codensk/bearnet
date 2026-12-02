mod auth;
mod config;
mod decoy;
mod runtime;
mod websocket;

pub use auth::CredentialVerifier;
pub use config::{GatewayConfig, MAX_FRAME_BYTES};
pub use runtime::{GatewayRuntimeReloader, RuntimeReloadError};

use auth::AttemptLimiter;
use axum::{
    extract::{ws::WebSocketUpgrade, FromRequestParts},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use decoy::DecoyClient;
use http::{
    header::{self, HeaderMap},
    Method, Request, Version,
};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible, fmt, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const SUBPROTOCOL: &str = "bearnet.v1";
const MAX_CONNECTIONS: usize = 64;
const MAX_HTTP_CONNECTIONS: usize = 256;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HTTP_BUFFER_BYTES: usize = 32 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const ORDINARY_HTTP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum GatewayError {
    Io(io::Error),
    Config(config::ConfigError),
    DecoyClient,
    ShutdownTimeout,
}

impl fmt::Display for GatewayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "gateway I/O failed: {error}"),
            Self::Config(error) => write!(formatter, "gateway configuration is invalid: {error}"),
            Self::DecoyClient => formatter.write_str("decoy HTTP client initialization failed"),
            Self::ShutdownTimeout => formatter.write_str("gateway shutdown exceeded its bound"),
        }
    }
}

impl std::error::Error for GatewayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::DecoyClient | Self::ShutdownTimeout => None,
        }
    }
}

impl From<io::Error> for GatewayError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<config::ConfigError> for GatewayError {
    fn from(error: config::ConfigError) -> Self {
        Self::Config(error)
    }
}

pub type Result<T> = std::result::Result<T, GatewayError>;

struct GatewayState {
    config: GatewayConfig,
    verifier: CredentialVerifier,
    attempts: AttemptLimiter,
    decoy: DecoyClient,
    connections: Arc<Semaphore>,
    shutdown: CancellationToken,
}

pub async fn run_gateway(config: GatewayConfig, shutdown: CancellationToken) -> Result<()> {
    run_gateway_inner(config, None, shutdown).await
}

pub async fn run_gateway_with_runtime(
    config: GatewayConfig,
    runtime_path: PathBuf,
    initial_revision: u64,
    shutdown: CancellationToken,
) -> Result<()> {
    run_gateway_inner(config, Some((runtime_path, initial_revision)), shutdown).await
}

async fn run_gateway_inner(
    config: GatewayConfig,
    runtime: Option<(PathBuf, u64)>,
    shutdown: CancellationToken,
) -> Result<()> {
    config.validate()?;
    let listener = TcpListener::bind(config.listen).await?;
    let verifier = CredentialVerifier::new(config.credential_hashes.clone());
    let decoy =
        DecoyClient::new(config.decoy_upstream.clone()).map_err(|_| GatewayError::DecoyClient)?;
    let worker_shutdown = shutdown.child_token();
    let runtime_task = runtime.map(|(path, revision)| {
        let reloader = GatewayRuntimeReloader::new(path, verifier.clone(), revision);
        tokio::spawn(reloader.run(worker_shutdown.clone()))
    });
    let state = Arc::new(GatewayState {
        config,
        verifier,
        attempts: AttemptLimiter::new(),
        decoy,
        connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        shutdown: worker_shutdown.clone(),
    });
    let mut connections = JoinSet::new();

    let accept_result = loop {
        if connections.len() >= MAX_HTTP_CONNECTIONS {
            tokio::select! {
                _ = shutdown.cancelled() => break Ok(()),
                _ = connections.join_next() => continue,
            }
        }
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => break Ok(()),
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, peer)) => {
                connections.spawn(serve_http(stream, peer, Arc::clone(&state)));
            }
            Err(error) => break Err(GatewayError::Io(error)),
        }
    };

    worker_shutdown.cancel();
    if let Some(task) = runtime_task {
        let _ = task.await;
    }
    let drain = async { while connections.join_next().await.is_some() {} };
    if timeout(HTTP_SHUTDOWN_TIMEOUT, drain).await.is_err() {
        connections.abort_all();
        return Err(GatewayError::ShutdownTimeout);
    }
    accept_result
}

async fn serve_http(stream: TcpStream, peer: SocketAddr, state: Arc<GatewayState>) {
    let service_state = Arc::clone(&state);
    let service = service_fn(move |request| {
        let state = Arc::clone(&service_state);
        async move { Ok::<_, Infallible>(handle_request(state, peer, request).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_headers(MAX_HTTP_HEADERS)
        .max_buf_size(MAX_HTTP_BUFFER_BYTES)
        .auto_date_header(false);
    let connection = builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(connection);
    tokio::select! {
        _ = state.shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = timeout(HTTP_SHUTDOWN_TIMEOUT, &mut connection).await;
        }
        _ = timeout(ORDINARY_HTTP_TIMEOUT, &mut connection) => {}
    }
}

async fn handle_request(
    state: Arc<GatewayState>,
    peer: SocketAddr,
    request: Request<Incoming>,
) -> Response {
    if !is_upgrade_target(&state, &request) || !state.attempts.allow(peer.ip()) {
        return proxy_decoy(state, request).await;
    }
    if !valid_websocket_headers(request.headers())
        || bearer_credential(request.headers())
            .and_then(|credential| state.verifier.verify(credential))
            .is_none()
    {
        return proxy_decoy(state, request).await;
    }
    let Ok(permit) = Arc::clone(&state.connections).try_acquire_owned() else {
        return proxy_decoy(state, request).await;
    };

    let (mut parts, body) = request.into_parts();
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(upgrade) => upgrade,
        Err(_) => {
            return state
                .decoy
                .proxy(Request::from_parts(parts, body), state.shutdown.clone())
                .await;
        }
    };
    let tunnel_upstream = state.config.tunnel_upstream;
    let max_frame_bytes = state.config.max_frame_bytes;
    let shutdown = state.shutdown.clone();
    upgrade
        .max_frame_size(max_frame_bytes)
        .max_message_size(max_frame_bytes)
        .write_buffer_size(max_frame_bytes)
        .max_write_buffer_size(max_frame_bytes.saturating_mul(2))
        .protocols([SUBPROTOCOL])
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            websocket::relay(socket, tunnel_upstream, max_frame_bytes, shutdown).await;
        })
}

fn is_upgrade_target(state: &GatewayState, request: &Request<Incoming>) -> bool {
    request.version() == Version::HTTP_11
        && request.method() == Method::GET
        && request.uri().query().is_none()
        && request.uri().path() == state.config.websocket_path
}

fn valid_websocket_headers(headers: &HeaderMap) -> bool {
    header_contains_token(headers, header::CONNECTION, "upgrade")
        && single_header(headers, header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && single_header(headers, header::SEC_WEBSOCKET_VERSION).is_some_and(|value| value == "13")
        && single_header(headers, header::SEC_WEBSOCKET_KEY)
            .and_then(|value| STANDARD.decode(value.as_bytes()).ok())
            .is_some_and(|nonce| nonce.len() == 16)
        && single_header(headers, header::SEC_WEBSOCKET_PROTOCOL)
            .is_some_and(|value| value == SUBPROTOCOL)
}

fn bearer_credential(headers: &HeaderMap) -> Option<&str> {
    single_header(headers, header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&header::HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

fn header_contains_token(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .any(|value| trim_ascii(value).eq_ignore_ascii_case(expected.as_bytes()))
    })
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

async fn proxy_decoy(state: Arc<GatewayState>, request: Request<Incoming>) -> Response {
    state.decoy.proxy(request, state.shutdown.clone()).await
}

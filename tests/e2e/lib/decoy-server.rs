use bearnet_gateway::{run_gateway, GatewayConfig, MAX_FRAME_BYTES};
use bearnet_protocol::ProfileId;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, fs, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

const RESPONSE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Content-Length: 8\r\n",
    "Content-Type: text/plain\r\n",
    "X-Decoy: present\r\n",
    "Cache-Control: public, max-age=60\r\n",
    "Pragma: public\r\n",
    "Expires: Wed, 01 Jan 2031 00:00:00 GMT\r\n",
    "Connection: close\r\n\r\n",
    "decoy-ok"
)
.as_bytes();
const MAX_REQUEST_HEADERS: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn address(name: &str) -> SocketAddr {
    env::var(name).unwrap().parse().unwrap()
}

async fn respond<S>(mut stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = Vec::with_capacity(1024);
    let mut buffer = [0_u8; 1024];
    loop {
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if request.len() >= MAX_REQUEST_HEADERS {
            return;
        }
        let read = match timeout(IO_TIMEOUT, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => return,
            Ok(Ok(read)) => read,
            _ => return,
        };
        request.extend_from_slice(&buffer[..read]);
    }
    let _ = timeout(IO_TIMEOUT, stream.write_all(RESPONSE)).await;
    let _ = timeout(IO_TIMEOUT, stream.shutdown()).await;
}

async fn serve_plain(listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(respond(stream));
    }
}

async fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(Ok(stream)) = timeout(IO_TIMEOUT, acceptor.accept(stream)).await else {
                return;
            };
            respond(stream).await;
        });
    }
}

fn tls_config(certificate_output: &str) -> TlsAcceptor {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = generated.cert.der().clone();
    fs::write(certificate_output, generated.cert.pem()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key)
    .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

#[tokio::main]
async fn main() {
    let decoy_listen = address("BEARNET_FIXTURE_DECOY_LISTEN");
    let plain_listen = address("BEARNET_FIXTURE_PLAIN_LISTEN");
    let gateway_listen = address("BEARNET_FIXTURE_GATEWAY_LISTEN");
    let tunnel_upstream = address("BEARNET_FIXTURE_TUNNEL_UPSTREAM");
    let websocket_path = env::var("BEARNET_FIXTURE_PATH").unwrap();
    let credential = env::var("BEARNET_FIXTURE_CREDENTIAL").unwrap();
    let certificate_output = env::var("BEARNET_FIXTURE_CERTIFICATE_OUTPUT").unwrap();

    let acceptor = tls_config(&certificate_output);
    let decoy_listener = TcpListener::bind(decoy_listen).await.unwrap();
    let plain_listener = TcpListener::bind(plain_listen).await.unwrap();
    tokio::spawn(serve_tls(decoy_listener, acceptor));
    tokio::spawn(serve_plain(plain_listener));

    let decoy_upstream = Url::parse(&format!("http://{plain_listen}")).unwrap();
    let credentials = HashMap::from([(
        Sha256::digest(credential.as_bytes()).into(),
        ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff)),
    )]);
    run_gateway(
        GatewayConfig {
            listen: gateway_listen,
            websocket_path,
            credential_hashes: credentials,
            decoy_upstream,
            tunnel_upstream,
            max_frame_bytes: MAX_FRAME_BYTES,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
}

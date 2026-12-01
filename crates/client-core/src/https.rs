use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::fmt;
use url::Url;
use zeroize::Zeroizing;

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
    ) -> Result<Self, HttpsConfigError> {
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
            .field("websocket_path", &self.websocket_path)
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

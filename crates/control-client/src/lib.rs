use bearnet_protocol::ProfileId;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_ATTEMPTS: usize = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: u64 = 4 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserId(pub Uuid);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ControlSessionId(pub Uuid);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionTransport {
    Udp,
    Https,
}

impl SessionTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Https => "https",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "udp" => Some(Self::Udp),
            "https" => Some(Self::Https),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSession {
    pub profile_id: ProfileId,
    pub request_id: Uuid,
    pub transport: SessionTransport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneEventCounters {
    pub source_id: Uuid,
    pub transport: SessionTransport,
    pub reconnects: u64,
    pub handshake_errors: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Heartbeat {
    pub control_session_id: ControlSessionId,
    pub request_id: Uuid,
    pub ip_bytes_in_delta: u64,
    pub ip_bytes_out_delta: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    Disabled,
    Expired,
    QuotaExceeded,
    SessionLimit,
    Revoked,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Expired => "expired",
            Self::QuotaExceeded => "quota_exceeded",
            Self::SessionLimit => "session_limit",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AuthorizationDecision {
    Allowed {
        control_session_id: ControlSessionId,
        user_id: UserId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quota: Option<SessionQuota>,
    },
    Denied {
        reason: DenyReason,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionQuota {
    pub limit_bytes: Option<u64>,
    pub used_bytes: u64,
}

impl AuthorizationDecision {
    pub fn control_session_id(&self) -> Option<ControlSessionId> {
        match self {
            Self::Allowed {
                control_session_id, ..
            } => Some(*control_session_id),
            Self::Denied { .. } => None,
        }
    }

    pub fn user_id(&self) -> Option<UserId> {
        match self {
            Self::Allowed { user_id, .. } => Some(*user_id),
            Self::Denied { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlClientError {
    InvalidEndpoint,
    InvalidServiceToken,
    Unavailable,
    InvalidResponse,
}

impl fmt::Display for ControlClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEndpoint => {
                "control endpoint must be plain HTTP on a numeric loopback address"
            }
            Self::InvalidServiceToken => "control service token must not be empty",
            Self::Unavailable => "control plane is temporarily unavailable",
            Self::InvalidResponse => "control plane returned an invalid response",
        })
    }
}

impl std::error::Error for ControlClientError {}

#[derive(Clone)]
pub struct ControlClient {
    endpoint: Url,
    service_token: Zeroizing<String>,
    http: reqwest::Client,
}

impl fmt::Debug for ControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlClient")
            .field("endpoint", &self.endpoint)
            .field("service_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ControlClient {
    pub fn new(
        endpoint: impl AsRef<str>,
        service_token: String,
    ) -> Result<Self, ControlClientError> {
        let endpoint =
            Url::parse(endpoint.as_ref()).map_err(|_| ControlClientError::InvalidEndpoint)?;
        if endpoint.scheme() != "http"
            || !endpoint
                .host_str()
                .and_then(|host| host.parse::<IpAddr>().ok())
                .is_some_and(|address| address.is_loopback())
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !matches!(endpoint.path(), "" | "/")
            || endpoint.port().is_none()
        {
            return Err(ControlClientError::InvalidEndpoint);
        }
        if service_token.is_empty() {
            return Err(ControlClientError::InvalidServiceToken);
        }
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ControlClientError::InvalidEndpoint)?;
        Ok(Self {
            endpoint,
            service_token: Zeroizing::new(service_token),
            http,
        })
    }

    pub async fn open(
        &self,
        request: OpenSession,
    ) -> Result<AuthorizationDecision, ControlClientError> {
        #[derive(Serialize)]
        struct WireOpen {
            profile_id: Uuid,
            request_id: Uuid,
            transport: SessionTransport,
        }
        let body = WireOpen {
            profile_id: request.profile_id.0,
            request_id: request.request_id,
            transport: request.transport,
        };
        let response = self.post("internal/v1/sessions/open", &body).await?;
        decode_decision(response).await
    }

    pub async fn report_events(
        &self,
        counters: DataPlaneEventCounters,
    ) -> Result<(), ControlClientError> {
        let response = self.post("internal/v1/metrics/events", &counters).await?;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(ControlClientError::InvalidResponse)
        }
    }

    pub async fn heartbeat(
        &self,
        request: Heartbeat,
    ) -> Result<AuthorizationDecision, ControlClientError> {
        let path = format!(
            "internal/v1/sessions/{}/heartbeat",
            request.control_session_id.0
        );
        self.post_decision(path, &request).await
    }

    pub async fn close(&self, request: Heartbeat) -> Result<(), ControlClientError> {
        let path = format!(
            "internal/v1/sessions/{}/close",
            request.control_session_id.0
        );
        let response = self.post(&path, &HeartbeatBody::from(&request)).await?;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(ControlClientError::InvalidResponse)
        }
    }

    async fn post_decision(
        &self,
        path: String,
        request: &Heartbeat,
    ) -> Result<AuthorizationDecision, ControlClientError> {
        let response = self.post(&path, &HeartbeatBody::from(request)).await?;
        decode_decision(response).await
    }

    async fn post(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<reqwest::Response, ControlClientError> {
        let url = self
            .endpoint
            .join(path)
            .map_err(|_| ControlClientError::InvalidEndpoint)?;
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50 * attempt as u64)).await;
            }
            let result = self
                .http
                .post(url.clone())
                .bearer_auth(self.service_token.as_str())
                .json(body)
                .send()
                .await;
            match result {
                Ok(response)
                    if response.status().is_server_error()
                        || response.status() == StatusCode::TOO_MANY_REQUESTS => {}
                Ok(response) if response.status().is_success() => return Ok(response),
                Ok(_) => return Err(ControlClientError::InvalidResponse),
                Err(_) => {}
            }
        }
        Err(ControlClientError::Unavailable)
    }
}

#[derive(Serialize)]
struct HeartbeatBody {
    request_id: Uuid,
    ip_bytes_in_delta: u64,
    ip_bytes_out_delta: u64,
}

impl From<&Heartbeat> for HeartbeatBody {
    fn from(request: &Heartbeat) -> Self {
        Self {
            request_id: request.request_id,
            ip_bytes_in_delta: request.ip_bytes_in_delta,
            ip_bytes_out_delta: request.ip_bytes_out_delta,
        }
    }
}

async fn decode_decision(
    response: reqwest::Response,
) -> Result<AuthorizationDecision, ControlClientError> {
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES)
    {
        return Err(ControlClientError::InvalidResponse);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| ControlClientError::InvalidResponse)?;
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(ControlClientError::InvalidResponse);
    }
    serde_json::from_slice(&bytes).map_err(|_| ControlClientError::InvalidResponse)
}

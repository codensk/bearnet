use bearnet_protocol::{ProfileId, PublicKey};
use chrono::{DateTime, Utc};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UserId(pub Uuid);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ControlSessionId(pub Uuid);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewUser {
    pub name: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub quota_bytes: Option<u64>,
    pub max_sessions: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User {
    pub id: UserId,
    pub name: String,
    pub enabled: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub quota_bytes: Option<u64>,
    pub used_bytes: u64,
    pub max_sessions: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileTransportMode {
    Auto,
    UdpOnly,
    HttpsOnly,
}

impl ProfileTransportMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::UdpOnly => "udp-only",
            Self::HttpsOnly => "https-only",
        }
    }

    pub(crate) fn parse(value: &str, column: usize) -> rusqlite::Result<Self> {
        match value {
            "auto" => Ok(Self::Auto),
            "udp-only" => Ok(Self::UdpOnly),
            "https-only" => Ok(Self::HttpsOnly),
            _ => Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(InvalidTransportMode),
            )),
        }
    }
}

#[derive(Debug)]
struct InvalidTransportMode;

impl std::fmt::Display for InvalidTransportMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid stored profile transport mode")
    }
}

impl std::error::Error for InvalidTransportMode {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Profile {
    pub id: ProfileId,
    pub user_id: UserId,
    pub public_key: PublicKey,
    pub tunnel_ips: Vec<IpAddr>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

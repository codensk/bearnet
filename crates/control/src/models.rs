use chrono::{DateTime, Utc};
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

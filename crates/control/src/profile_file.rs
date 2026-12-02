use crate::error::{Error, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::{fmt, net::IpAddr};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct ProfileDownload {
    pub filename: String,
    pub contents: Zeroizing<String>,
}

impl fmt::Debug for ProfileDownload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileDownload")
            .field("filename", &self.filename)
            .field("contents", &"[redacted]")
            .finish()
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileFile<'a> {
    pub format_version: u32,
    pub profile_id: Uuid,
    pub identity_private_key: &'a str,
    pub server_public_key: &'a str,
    pub udp_endpoint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_endpoint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub websocket_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_credential: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    pub tunnel_ips: &'a [IpAddr],
    pub mtu: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl ProfileFile<'_> {
    pub(crate) fn render(&self) -> Result<ProfileDownload> {
        let contents = serde_json::to_string(self).map_err(|_| Error::ProfileSerialization)?;
        Ok(ProfileDownload {
            filename: format!("{}.bearnet", self.profile_id),
            contents: Zeroizing::new(contents),
        })
    }
}

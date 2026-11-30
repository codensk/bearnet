use crate::{Error, Result, SessionId, CLIENT_NONCE_LEN, COOKIE_LEN, PROTOCOL_VERSION};
use blake2::{
    digest::{consts::U24, KeyInit, Mac},
    Blake2sMac,
};
use rand::{rngs::OsRng, TryRngCore};
use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const EXPIRY_LEN: usize = 8;
const MAX_MAC_INPUT_LEN: usize = 1 + EXPIRY_LEN + 8 + CLIENT_NONCE_LEN + 1 + 16 + 2;

type CookieMac = Blake2sMac<U24>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cookie([u8; COOKIE_LEN]);

impl Cookie {
    pub fn as_bytes(&self) -> &[u8; COOKIE_LEN] {
        &self.0
    }
}

pub struct CookieIssuer {
    current: Zeroizing<[u8; 32]>,
    previous: Option<Zeroizing<[u8; 32]>>,
    lifetime: Duration,
}

impl CookieIssuer {
    pub fn new(lifetime: Duration) -> Self {
        Self::from_secret(random_secret(), lifetime)
    }

    pub fn from_secret(secret: [u8; 32], lifetime: Duration) -> Self {
        Self {
            current: Zeroizing::new(secret),
            previous: None,
            lifetime,
        }
    }

    pub fn rotate(&mut self) {
        self.previous = Some(std::mem::replace(
            &mut self.current,
            Zeroizing::new(random_secret()),
        ));
    }

    pub fn issue(
        &self,
        source: SocketAddr,
        session_id: SessionId,
        client_nonce: &[u8; CLIENT_NONCE_LEN],
        now: SystemTime,
    ) -> Result<Cookie> {
        let expires_at = unix_seconds(now)?
            .checked_add(self.lifetime.as_secs())
            .ok_or(Error::InvalidField)?;
        let (input, input_len) = mac_input(expires_at, source, session_id, client_nonce);
        let mac = mac(&self.current, &input[..input_len])?;
        let tag = mac.finalize().into_bytes();

        let mut cookie = [0; COOKIE_LEN];
        cookie[..EXPIRY_LEN].copy_from_slice(&expires_at.to_be_bytes());
        cookie[EXPIRY_LEN..].copy_from_slice(&tag);
        Ok(Cookie(cookie))
    }

    pub fn verify(
        &self,
        source: SocketAddr,
        session_id: SessionId,
        client_nonce: &[u8; CLIENT_NONCE_LEN],
        cookie: &[u8; COOKIE_LEN],
        now: SystemTime,
    ) -> Result<Cookie> {
        let mut expires_at = [0; EXPIRY_LEN];
        expires_at.copy_from_slice(&cookie[..EXPIRY_LEN]);
        let expires_at = u64::from_be_bytes(expires_at);
        let (input, input_len) = mac_input(expires_at, source, session_id, client_nonce);

        let valid = std::iter::once(&self.current)
            .chain(self.previous.iter())
            .try_fold(false, |valid, secret| {
                let mac = mac(secret, &input[..input_len])?;
                Ok::<bool, Error>(valid | mac.verify_slice(&cookie[EXPIRY_LEN..]).is_ok())
            })?;
        if !valid {
            return Err(Error::InvalidCookie);
        }

        let now = unix_seconds(now)?;
        if now >= expires_at {
            return Err(Error::CookieExpired);
        }
        let latest_expiry = now
            .checked_add(self.lifetime.as_secs())
            .ok_or(Error::InvalidCookie)?;
        if expires_at > latest_expiry {
            return Err(Error::InvalidCookie);
        }

        Ok(Cookie(*cookie))
    }
}

fn random_secret() -> [u8; 32] {
    let mut secret = [0; 32];
    OsRng
        .try_fill_bytes(&mut secret)
        .expect("operating system randomness is unavailable");
    secret
}

fn unix_seconds(time: SystemTime) -> Result<u64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidField)?
        .as_secs())
}

fn mac(secret: &[u8; 32], input: &[u8]) -> Result<CookieMac> {
    let mut mac =
        <CookieMac as KeyInit>::new_from_slice(secret).map_err(|_| Error::InvalidField)?;
    Mac::update(&mut mac, input);
    Ok(mac)
}

fn mac_input(
    expires_at: u64,
    source: SocketAddr,
    session_id: SessionId,
    client_nonce: &[u8; CLIENT_NONCE_LEN],
) -> ([u8; MAX_MAC_INPUT_LEN], usize) {
    let mut input = [0; MAX_MAC_INPUT_LEN];
    let mut position = 0;

    input[position] = PROTOCOL_VERSION;
    position += 1;
    input[position..position + EXPIRY_LEN].copy_from_slice(&expires_at.to_be_bytes());
    position += EXPIRY_LEN;
    input[position..position + 8].copy_from_slice(&session_id.0.to_be_bytes());
    position += 8;
    input[position..position + CLIENT_NONCE_LEN].copy_from_slice(client_nonce);
    position += CLIENT_NONCE_LEN;

    match source.ip() {
        std::net::IpAddr::V4(ip) => {
            input[position] = 4;
            position += 1;
            input[position..position + 4].copy_from_slice(&ip.octets());
            position += 4;
        }
        std::net::IpAddr::V6(ip) => {
            input[position] = 6;
            position += 1;
            input[position..position + 16].copy_from_slice(&ip.octets());
            position += 16;
        }
    }
    input[position..position + 2].copy_from_slice(&source.port().to_be_bytes());
    position += 2;

    (input, position)
}

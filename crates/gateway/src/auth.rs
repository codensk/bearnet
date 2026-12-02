use bearnet_protocol::ProfileId;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use uuid::Uuid;

const ATTEMPT_WINDOW: Duration = Duration::from_secs(1);
const MAX_ATTEMPTS_PER_IP: usize = 32;
const MAX_TRACKED_IPS: usize = 4_096;
const MAX_CREDENTIAL_BYTES: usize = 4_096;

type CredentialProfiles = Arc<Vec<([u8; 32], ProfileId)>>;

#[derive(Clone)]
pub struct CredentialVerifier {
    profiles: Arc<RwLock<CredentialProfiles>>,
}

impl CredentialVerifier {
    pub fn new(credential_hashes: HashMap<[u8; 32], ProfileId>) -> Self {
        Self {
            profiles: Arc::new(RwLock::new(Arc::new(
                credential_hashes.into_iter().collect(),
            ))),
        }
    }

    pub(crate) fn replace(&self, credential_hashes: HashMap<[u8; 32], ProfileId>) {
        *self
            .profiles
            .write()
            .expect("credential verifier lock poisoned") =
            Arc::new(credential_hashes.into_iter().collect());
    }

    pub fn verify(&self, credential: &str) -> Option<ProfileId> {
        if credential.len() > MAX_CREDENTIAL_BYTES {
            return None;
        }
        let candidate = Sha256::digest(credential.as_bytes());
        let profiles = Arc::clone(
            &self
                .profiles
                .read()
                .expect("credential verifier lock poisoned"),
        );
        let mut selected = [0_u8; 16];
        let mut found = Choice::from(0);
        for (expected, profile) in profiles.iter() {
            let matches = candidate.as_slice().ct_eq(expected);
            found |= matches;
            selected = <[u8; 16]>::conditional_select(&selected, profile.0.as_bytes(), matches);
        }
        if found.into() {
            Some(ProfileId(Uuid::from_bytes(selected)))
        } else {
            None
        }
    }
}

pub(crate) struct AttemptLimiter {
    windows: Mutex<HashMap<IpAddr, AttemptWindow>>,
}

struct AttemptWindow {
    started_at: Instant,
    count: usize,
}

impl AttemptLimiter {
    pub(crate) fn new() -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn allow(&self, source: IpAddr) -> bool {
        self.allow_at(source, Instant::now())
    }

    fn allow_at(&self, source: IpAddr, now: Instant) -> bool {
        let mut windows = self.windows.lock().expect("attempt limiter lock poisoned");
        if windows.len() >= MAX_TRACKED_IPS && !windows.contains_key(&source) {
            windows.retain(|_, window| {
                now.checked_duration_since(window.started_at)
                    .is_none_or(|elapsed| elapsed < ATTEMPT_WINDOW)
            });
            if windows.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }
        let window = windows.entry(source).or_insert(AttemptWindow {
            started_at: now,
            count: 0,
        });
        if now
            .checked_duration_since(window.started_at)
            .is_some_and(|elapsed| elapsed >= ATTEMPT_WINDOW)
        {
            window.started_at = now;
            window.count = 0;
        }
        if window.count >= MAX_ATTEMPTS_PER_IP {
            return false;
        }
        window.count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ip_attempts_are_bounded_and_reset_only_after_the_window() {
        let limiter = AttemptLimiter::new();
        let source = "192.0.2.1".parse().unwrap();
        let now = Instant::now();

        for _ in 0..MAX_ATTEMPTS_PER_IP {
            assert!(limiter.allow_at(source, now));
        }
        assert!(!limiter.allow_at(source, now));
        assert!(!limiter.allow_at(source, now + Duration::from_millis(999)));
        assert!(limiter.allow_at(source, now + ATTEMPT_WINDOW));
    }
}

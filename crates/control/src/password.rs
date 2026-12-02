use crate::error::{Error, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use subtle::ConstantTimeEq;

const MIN_PASSWORD_BYTES: usize = 12;
const MAX_PASSWORD_BYTES: usize = 128;

#[cfg(test)]
pub(crate) static PASSWORD_VERIFICATIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static VERIFICATION_GATE: std::sync::Mutex<Option<std::sync::Arc<VerificationGate>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) struct VerificationGate {
    entered: std::sync::atomic::AtomicUsize,
    released: std::sync::atomic::AtomicBool,
    mutex: std::sync::Mutex<()>,
    condvar: std::sync::Condvar,
}

#[cfg(test)]
impl VerificationGate {
    pub(crate) fn new() -> Self {
        Self {
            entered: std::sync::atomic::AtomicUsize::new(0),
            released: std::sync::atomic::AtomicBool::new(false),
            mutex: std::sync::Mutex::new(()),
            condvar: std::sync::Condvar::new(),
        }
    }

    pub(crate) fn entered(&self) -> usize {
        self.entered.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn release(&self) {
        self.released
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.condvar.notify_all();
    }

    fn wait(&self) {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut guard = self.mutex.lock().unwrap();
        while !self.released.load(std::sync::atomic::Ordering::SeqCst) {
            guard = self.condvar.wait(guard).unwrap();
        }
    }
}

pub(crate) fn hash(password: &str) -> Result<String> {
    let argon2 = Argon2::default();
    let mut salt_bytes = [0_u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|_| Error::AuthenticationCryptography)?;
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|_| Error::AuthenticationCryptography)?;
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| Error::AuthenticationCryptography)
}

pub(crate) fn verify(hash: &str, password: &str) -> bool {
    #[cfg(test)]
    {
        use std::sync::atomic::Ordering;
        PASSWORD_VERIFICATIONS.fetch_add(1, Ordering::SeqCst);
        let gate = VERIFICATION_GATE.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.wait();
        }
    }
    let Ok(hash) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}

pub(crate) fn validate_new(password: &str, current: &str) -> Result<()> {
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len())
        || bool::from(password.as_bytes().ct_eq(current.as_bytes()))
    {
        return Err(Error::InvalidPassword);
    }
    Ok(())
}

use crate::error::{Error, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use subtle::ConstantTimeEq;

const MIN_PASSWORD_BYTES: usize = 12;
const MAX_PASSWORD_BYTES: usize = 128;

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

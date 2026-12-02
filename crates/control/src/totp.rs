use crate::error::{Error, Result};
use chrono::{DateTime, Utc};
use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

const SECRET_BYTES: usize = 20;
const STEP_SECONDS: i64 = 30;

pub(crate) fn generate_secret() -> Result<[u8; SECRET_BYTES]> {
    let mut secret = [0_u8; SECRET_BYTES];
    getrandom::fill(&mut secret).map_err(|_| Error::AuthenticationCryptography)?;
    Ok(secret)
}

pub(crate) fn encode_secret(secret: &[u8]) -> String {
    BASE32.encode(secret)
}

pub(crate) fn provisioning_uri(username: &str, encoded_secret: &str) -> String {
    format!(
        "otpauth://totp/BearNet:{username}?secret={encoded_secret}&issuer=BearNet&algorithm=SHA1&digits=6&period={STEP_SECONDS}"
    )
}

pub(crate) fn verify(
    secret: &[u8],
    code: &str,
    now: DateTime<Utc>,
    last_step: Option<i64>,
) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let current_step = now.timestamp().checked_div(STEP_SECONDS)?;
    let mut matched_step = None;
    for step in [current_step - 1, current_step, current_step + 1] {
        if step < 0 {
            continue;
        }
        let expected = code_at(secret, step as u64)?;
        if bool::from(code.as_bytes().ct_eq(expected.as_bytes())) {
            matched_step = Some(step);
        }
    }
    matched_step.filter(|step| last_step.is_none_or(|last| *step > last))
}

fn code_at(secret: &[u8], step: u64) -> Option<String> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Some(format!("{:06}", binary % 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::{code_at, encode_secret};

    #[test]
    fn rfc_6238_sha1_vector_uses_six_digit_totp() {
        let secret = b"12345678901234567890";
        assert_eq!(encode_secret(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(code_at(secret, 1).as_deref(), Some("287082"));
    }
}

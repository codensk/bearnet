use age::secrecy::SecretString;
use bearnet_control::ControlConfig;
use bearnet_protocol::IdentityKeyPair;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::iter;
use std::path::Path;

const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
const MAX_PLAINTEXT: u64 = 193 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"BEARNET\0";

fn take<'a>(
    payload: &'a [u8],
    offset: &mut usize,
    length: usize,
) -> Result<&'a [u8], Box<dyn Error>> {
    let end = offset
        .checked_add(length)
        .ok_or("archive offset overflow")?;
    let value = payload.get(*offset..end).ok_or("truncated archive entry")?;
    *offset = end;
    Ok(value)
}

fn number(payload: &[u8], offset: &mut usize, width: usize) -> Result<u64, Box<dyn Error>> {
    let bytes = take(payload, offset, width)?;
    let mut value = 0_u64;
    for (shift, byte) in bytes.iter().enumerate() {
        value |= u64::from(*byte) << (shift * 8);
    }
    Ok(value)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: verify-age-archive <archive>")?;
    if std::env::args_os().len() != 2 {
        return Err("usage: verify-age-archive <archive>".into());
    }
    let passphrase = std::env::var("BEARNET_VERIFY_PASSPHRASE")?;
    let mut encrypted = Vec::new();
    File::open(Path::new(&path))?
        .take(MAX_ARCHIVE + 1)
        .read_to_end(&mut encrypted)?;
    if encrypted.len() as u64 > MAX_ARCHIVE {
        return Err("archive exceeds its bound".into());
    }
    let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase));
    identity.set_max_work_factor(18);
    let decryptor = age::Decryptor::new_buffered(encrypted.as_slice())?;
    let reader = decryptor.decrypt(iter::once(&identity as &dyn age::Identity))?;
    let mut payload = Vec::new();
    reader.take(MAX_PLAINTEXT + 1).read_to_end(&mut payload)?;
    if payload.len() as u64 > MAX_PLAINTEXT {
        return Err("plaintext exceeds its bound".into());
    }
    for variable in ["BEARNET_VERIFY_PRIVATE", "BEARNET_VERIFY_CREDENTIAL"] {
        if let Ok(secret) = std::env::var(variable) {
            if contains(&payload, &secret) {
                return Err(
                    "profile-private or bearer material appears in plaintext archive".into(),
                );
            }
        }
    }

    let mut offset = 0;
    if take(&payload, &mut offset, 8)? != MAGIC || number(&payload, &mut offset, 4)? != 1 {
        return Err("unknown archive magic or version".into());
    }
    if number(&payload, &mut offset, 4)? != 3 {
        return Err("archive must contain exactly three entries".into());
    }
    let mut database = None;
    let mut config = None;
    let mut identity_key = None;
    for _ in 0..3 {
        let name_length = number(&payload, &mut offset, 2)? as usize;
        let name = std::str::from_utf8(take(&payload, &mut offset, name_length)?)?.to_owned();
        let length = number(&payload, &mut offset, 8)? as usize;
        let contents = take(&payload, &mut offset, length)?.to_vec();
        match name.as_str() {
            "control.db" if database.is_none() => database = Some(contents),
            "control.toml" if config.is_none() => config = Some(contents),
            "server_identity.key" if identity_key.is_none() => identity_key = Some(contents),
            _ => return Err("duplicate or unknown archive entry".into()),
        }
    }
    if offset != payload.len() {
        return Err("trailing archive data".into());
    }
    let database = database.ok_or("missing control.db")?;
    let config = config.ok_or("missing control.toml")?;
    let identity_key = identity_key.ok_or("missing server_identity.key")?;
    if database.get(..16) != Some(b"SQLite format 3\0") {
        return Err("invalid SQLite header".into());
    }
    let config_text = std::str::from_utf8(&config)?;
    let parsed = ControlConfig::parse(config_text)?;
    let configured_key = hex::decode(&parsed.server_identity_private_key)?;
    if configured_key != identity_key {
        return Err("configuration and separate server identity differ".into());
    }
    IdentityKeyPair::from_private(identity_key)?;
    println!(
        "BEARNET_AGE_ARCHIVE_OK version=1 entries=3 database_bytes={}",
        database.len()
    );
    Ok(())
}

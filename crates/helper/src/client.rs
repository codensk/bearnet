use crate::protocol::{decode_request, validate_root_socket, ProtocolError, MAX_RESPONSE_BYTES};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SOCKET_PATH: &str = "/run/bearnet/helper.sock";
const CLIENT_TIMEOUT: Duration = Duration::from_secs(180);

pub fn execute(request: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    decode_request(request)?;
    if unsafe { libc::setresuid(0, 0, 0) } != 0 {
        return Err(ProtocolError::Permission);
    }
    let mut uid = 0;
    let mut effective_uid = 0;
    let mut saved_uid = 0;
    if unsafe { libc::getresuid(&mut uid, &mut effective_uid, &mut saved_uid) } != 0
        || uid != 0
        || effective_uid != 0
        || saved_uid != 0
    {
        return Err(ProtocolError::Permission);
    }
    validate_root_socket(std::path::Path::new(SOCKET_PATH))?;
    let mut stream = UnixStream::connect(SOCKET_PATH)?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    stream.write_all(request)?;
    let mut response = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).map_err(|error| {
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                ProtocolError::Timeout
            } else {
                ProtocolError::Io(error)
            }
        })?;
        if read == 0 {
            return Err(ProtocolError::Invalid);
        }
        response.extend_from_slice(&buffer[..read]);
        if response.len() > MAX_RESPONSE_BYTES {
            return Err(ProtocolError::ResponseTooLarge);
        }
        if response.contains(&b'\n') {
            break;
        }
    }
    let newline = response
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(ProtocolError::Invalid)?;
    if response[newline + 1..]
        .iter()
        .any(|byte| !byte.is_ascii_whitespace())
    {
        return Err(ProtocolError::Invalid);
    }
    serde_json::from_slice::<crate::protocol::MaintenanceStatus>(&response[..newline])
        .map_err(|_| ProtocolError::Invalid)?;
    Ok(response[..=newline].to_vec())
}

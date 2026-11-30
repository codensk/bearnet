use crate::{
    Error, Result, SessionId, CIPHER_SUITE, CLIENT_NONCE_LEN, COOKIE_LEN, HELLO_FIXED_LEN,
    MAX_HANDSHAKE_SIZE, MAX_NOISE_MESSAGE_LEN, PROTOCOL_VERSION,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientHello {
    pub session_id: SessionId,
    pub client_nonce: [u8; CLIENT_NONCE_LEN],
    pub cookie: Option<[u8; COOKIE_LEN]>,
    pub noise_message: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerHello {
    pub session_id: SessionId,
    pub client_nonce: [u8; CLIENT_NONCE_LEN],
    pub cookie: Option<[u8; COOKIE_LEN]>,
    pub noise_message: Vec<u8>,
}

impl ClientHello {
    pub const MESSAGE_TYPE: u8 = 0x01;

    pub fn decode(input: &[u8]) -> Result<Self> {
        let hello = Self::from(decode_hello(Self::MESSAGE_TYPE, input)?);
        hello.validate()?;
        Ok(hello)
    }

    pub fn encode(&self, output: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        encode_hello(Self::MESSAGE_TYPE, HelloRef::from(self), output)
    }

    fn validate(&self) -> Result<()> {
        if self.noise_message.is_empty() {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
}

impl ServerHello {
    pub const MESSAGE_TYPE: u8 = 0x02;

    pub fn decode(input: &[u8]) -> Result<Self> {
        let hello = Self::from(decode_hello(Self::MESSAGE_TYPE, input)?);
        hello.validate()?;
        Ok(hello)
    }

    pub fn encode(&self, output: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        encode_hello(Self::MESSAGE_TYPE, HelloRef::from(self), output)
    }

    fn validate(&self) -> Result<()> {
        if self.noise_message.is_empty() && self.cookie.is_none() {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
}

struct HelloParts {
    session_id: SessionId,
    client_nonce: [u8; CLIENT_NONCE_LEN],
    cookie: Option<[u8; COOKIE_LEN]>,
    noise_message: Vec<u8>,
}

struct HelloRef<'a> {
    session_id: SessionId,
    client_nonce: &'a [u8; CLIENT_NONCE_LEN],
    cookie: Option<&'a [u8; COOKIE_LEN]>,
    noise_message: &'a [u8],
}

impl From<HelloParts> for ClientHello {
    fn from(parts: HelloParts) -> Self {
        Self {
            session_id: parts.session_id,
            client_nonce: parts.client_nonce,
            cookie: parts.cookie,
            noise_message: parts.noise_message,
        }
    }
}

impl From<HelloParts> for ServerHello {
    fn from(parts: HelloParts) -> Self {
        Self {
            session_id: parts.session_id,
            client_nonce: parts.client_nonce,
            cookie: parts.cookie,
            noise_message: parts.noise_message,
        }
    }
}

impl<'a> From<&'a ClientHello> for HelloRef<'a> {
    fn from(hello: &'a ClientHello) -> Self {
        Self {
            session_id: hello.session_id,
            client_nonce: &hello.client_nonce,
            cookie: hello.cookie.as_ref(),
            noise_message: &hello.noise_message,
        }
    }
}

impl<'a> From<&'a ServerHello> for HelloRef<'a> {
    fn from(hello: &'a ServerHello) -> Self {
        Self {
            session_id: hello.session_id,
            client_nonce: &hello.client_nonce,
            cookie: hello.cookie.as_ref(),
            noise_message: &hello.noise_message,
        }
    }
}

fn encode_hello(message_type: u8, hello: HelloRef<'_>, output: &mut Vec<u8>) -> Result<()> {
    let cookie_len = hello.cookie.map_or(0, |_| COOKIE_LEN);
    let message_len = HELLO_FIXED_LEN + cookie_len + hello.noise_message.len();
    if hello.noise_message.len() > MAX_NOISE_MESSAGE_LEN || message_len > MAX_HANDSHAKE_SIZE {
        return Err(Error::Oversized);
    }

    output.reserve(message_len);
    output.extend_from_slice(&[message_type, PROTOCOL_VERSION, CIPHER_SUITE]);
    output.extend_from_slice(&hello.session_id.0.to_be_bytes());
    output.extend_from_slice(hello.client_nonce);
    output.extend_from_slice(&(cookie_len as u16).to_be_bytes());
    if let Some(cookie) = hello.cookie {
        output.extend_from_slice(cookie);
    }
    output.extend_from_slice(&(hello.noise_message.len() as u16).to_be_bytes());
    output.extend_from_slice(hello.noise_message);
    Ok(())
}

fn decode_hello(expected_type: u8, input: &[u8]) -> Result<HelloParts> {
    if input.len() > MAX_HANDSHAKE_SIZE {
        return Err(Error::Oversized);
    }

    let mut reader = Reader::new(input);
    if reader.read_u8()? != expected_type {
        return Err(Error::InvalidField);
    }
    if reader.read_u8()? != PROTOCOL_VERSION {
        return Err(Error::UnknownVersion);
    }
    if reader.read_u8()? != CIPHER_SUITE {
        return Err(Error::InvalidField);
    }

    let session_id = SessionId(reader.read_u64()?);
    let client_nonce = reader.read_array()?;
    let cookie_len = usize::from(reader.read_u16()?);
    let cookie = match cookie_len {
        0 => None,
        COOKIE_LEN => Some(reader.read_array()?),
        len if len > COOKIE_LEN => return Err(Error::Oversized),
        _ => return Err(Error::InvalidField),
    };
    let noise_len = usize::from(reader.read_u16()?);
    let declared_len = HELLO_FIXED_LEN + cookie_len + noise_len;
    if noise_len > MAX_NOISE_MESSAGE_LEN || declared_len > MAX_HANDSHAKE_SIZE {
        return Err(Error::Oversized);
    }
    if reader.remaining() < noise_len {
        return Err(Error::Truncated);
    }
    if reader.remaining() > noise_len {
        return Err(Error::InvalidField);
    }
    let noise_message = reader.read_slice(noise_len)?.to_vec();

    Ok(HelloParts {
        session_id,
        client_nonce,
        cookie,
        noise_message,
    })
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(len).ok_or(Error::Oversized)?;
        if end > self.input.len() {
            return Err(Error::Truncated);
        }
        let bytes = &self.input[self.position..end];
        self.position = end;
        Ok(bytes)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut array = [0; N];
        array.copy_from_slice(self.read_slice(N)?);
        Ok(array)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.read_array()?))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.read_array()?))
    }
}

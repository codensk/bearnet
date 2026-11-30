use crate::{Error, Result, SessionId};

const HEADER_LEN: usize = 16;
const MAX_CIPHERTEXT_LEN: usize = 65_535;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataFrame {
    pub session_id: SessionId,
    pub counter: u64,
    pub ciphertext: Vec<u8>,
}

impl DataFrame {
    pub fn encode(&self, output: &mut Vec<u8>) -> Result<()> {
        if self.ciphertext.len() > MAX_CIPHERTEXT_LEN {
            return Err(Error::Oversized);
        }

        output.reserve(HEADER_LEN + self.ciphertext.len());
        output.extend_from_slice(&self.session_id.0.to_be_bytes());
        output.extend_from_slice(&self.counter.to_be_bytes());
        output.extend_from_slice(&self.ciphertext);
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if input.len() > HEADER_LEN + MAX_CIPHERTEXT_LEN {
            return Err(Error::Oversized);
        }

        let mut session_id = [0; 8];
        session_id.copy_from_slice(&input[..8]);
        let mut counter = [0; 8];
        counter.copy_from_slice(&input[8..HEADER_LEN]);

        Ok(Self {
            session_id: SessionId(u64::from_be_bytes(session_id)),
            counter: u64::from_be_bytes(counter),
            ciphertext: input[HEADER_LEN..].to_vec(),
        })
    }
}

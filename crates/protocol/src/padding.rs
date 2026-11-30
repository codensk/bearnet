use rand::Rng;

pub(crate) const MAX_PADDING_LEN: u16 = 1_024;
const LENGTH_LEN: usize = 2;
const AEAD_TAG_LEN: usize = 16;
const MAX_CIPHERTEXT_LEN: usize = 65_535;
const MAX_PLAINTEXT_LEN: usize = MAX_CIPHERTEXT_LEN - AEAD_TAG_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingPolicy {
    Disabled,
    Randomized { max_padding: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PaddingError {
    Oversized,
    Invalid,
}

pub(crate) fn seal(packet: &[u8], policy: PaddingPolicy) -> Result<Vec<u8>, PaddingError> {
    let base_len = LENGTH_LEN
        .checked_add(packet.len())
        .ok_or(PaddingError::Oversized)?;
    if base_len > MAX_PLAINTEXT_LEN {
        return Err(PaddingError::Oversized);
    }

    let max_padding = match policy {
        PaddingPolicy::Disabled => 0,
        PaddingPolicy::Randomized { max_padding } => {
            usize::from(max_padding).min(MAX_PLAINTEXT_LEN - base_len)
        }
    };
    let padding_len = if max_padding == 0 {
        0
    } else {
        rand::rng().random_range(0..=max_padding)
    };
    let padding_len_u16 = u16::try_from(padding_len).map_err(|_| PaddingError::Oversized)?;
    let mut plaintext = Vec::with_capacity(base_len + padding_len);
    plaintext.extend_from_slice(&padding_len_u16.to_be_bytes());
    plaintext.extend_from_slice(packet);
    plaintext.resize(base_len + padding_len, 0);
    if padding_len != 0 {
        rand::rng().fill(&mut plaintext[base_len..]);
    }
    Ok(plaintext)
}

pub(crate) fn open(plaintext: &[u8], policy: PaddingPolicy) -> Result<Vec<u8>, PaddingError> {
    if plaintext.len() < LENGTH_LEN {
        return Err(PaddingError::Invalid);
    }
    let padding_len = usize::from(u16::from_be_bytes([plaintext[0], plaintext[1]]));
    let max_padding = match policy {
        PaddingPolicy::Disabled => 0,
        PaddingPolicy::Randomized { max_padding } => usize::from(max_padding),
    };
    if padding_len > max_padding {
        return Err(PaddingError::Invalid);
    }
    let packet_end = plaintext
        .len()
        .checked_sub(padding_len)
        .ok_or(PaddingError::Invalid)?;
    if packet_end < LENGTH_LEN {
        return Err(PaddingError::Invalid);
    }
    Ok(plaintext[LENGTH_LEN..packet_end].to_vec())
}

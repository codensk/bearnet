mod codec;
mod error;
mod ids;

pub use codec::{ClientHello, ServerHello};
pub use error::{Error, Result};
pub use ids::{ProfileId, SessionId};

pub const PROTOCOL_VERSION: u8 = 1;
pub const CIPHER_SUITE: u8 = 1;
pub const CLIENT_NONCE_LEN: usize = 32;
pub const COOKIE_LEN: usize = 32;
pub const MAX_HANDSHAKE_SIZE: usize = 1_480;

const HELLO_FIXED_LEN: usize = 3 + 8 + CLIENT_NONCE_LEN + 2 + 2;
pub const MAX_NOISE_MESSAGE_LEN: usize = MAX_HANDSHAKE_SIZE - HELLO_FIXED_LEN;

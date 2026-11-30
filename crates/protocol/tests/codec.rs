use bearnet_protocol::{
    ClientHello, Error, ProfileId, ServerHello, SessionId, CIPHER_SUITE, COOKIE_LEN,
    MAX_HANDSHAKE_SIZE, MAX_NOISE_MESSAGE_LEN, PROTOCOL_VERSION,
};
use serde_json::Value;
use uuid::Uuid;

fn client_vector() -> Value {
    serde_json::from_str(include_str!("vectors/client-hello.json")).unwrap()
}

fn server_vector() -> Value {
    serde_json::from_str(include_str!("vectors/server-hello.json")).unwrap()
}

fn hex_bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn hex_array<const N: usize>(value: &Value) -> [u8; N] {
    hex_bytes(value).try_into().unwrap()
}

fn session_id(value: &Value) -> SessionId {
    SessionId(u64::from_str_radix(value.as_str().unwrap(), 16).unwrap())
}

fn cookie(value: &Value) -> Option<[u8; COOKIE_LEN]> {
    if value.is_null() {
        None
    } else {
        Some(hex_array(value))
    }
}

fn client_hello(vector: &Value) -> ClientHello {
    ClientHello {
        session_id: session_id(&vector["session_id"]),
        client_nonce: hex_array(&vector["client_nonce"]),
        cookie: cookie(&vector["cookie"]),
        noise_message: hex_bytes(&vector["noise_message"]),
    }
}

fn server_hello(vector: &Value) -> ServerHello {
    ServerHello {
        session_id: session_id(&vector["session_id"]),
        client_nonce: hex_array(&vector["client_nonce"]),
        cookie: cookie(&vector["cookie"]),
        noise_message: hex_bytes(&vector["noise_message"]),
    }
}

#[test]
fn exposes_v1_protocol_identifiers() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(CIPHER_SUITE, 1);
    assert_eq!(MAX_HANDSHAKE_SIZE, 1_480);
    assert_eq!(MAX_NOISE_MESSAGE_LEN, 1_433);

    let id = Uuid::from_u128(0x00112233445566778899aabbccddeeff);
    assert_eq!(ProfileId(id).0, id);
    assert_eq!(SessionId(42).0, 42);
}

#[test]
fn client_hello_matches_independent_golden_vector() {
    let vector = client_vector();
    assert_eq!(vector["message_type"].as_u64(), Some(1));
    assert_eq!(vector["version"].as_u64(), Some(PROTOCOL_VERSION.into()));
    assert_eq!(vector["cipher_suite"].as_u64(), Some(CIPHER_SUITE.into()));

    let hello = client_hello(&vector);
    let expected = hex_bytes(&vector["wire"]);
    let mut encoded = Vec::new();
    hello.encode(&mut encoded).unwrap();

    assert_eq!(encoded, expected);
    assert_eq!(ClientHello::decode(&expected).unwrap(), hello);
}

#[test]
fn server_hello_matches_independent_golden_vector() {
    let vector = server_vector();
    assert_eq!(vector["message_type"].as_u64(), Some(2));
    assert_eq!(vector["version"].as_u64(), Some(PROTOCOL_VERSION.into()));
    assert_eq!(vector["cipher_suite"].as_u64(), Some(CIPHER_SUITE.into()));

    let hello = server_hello(&vector);
    let expected = hex_bytes(&vector["wire"]);
    let mut encoded = Vec::new();
    hello.encode(&mut encoded).unwrap();

    assert_eq!(encoded, expected);
    assert_eq!(ServerHello::decode(&expected).unwrap(), hello);
}

#[test]
fn rejects_truncated_client_hello_without_panicking() {
    let valid = hex_bytes(&client_vector()["wire"]);

    for cut in 0..valid.len() {
        let result = ClientHello::decode(&valid[..cut]);
        assert!(
            matches!(result, Err(Error::Truncated)),
            "cut {cut}: {result:?}"
        );
    }
}

#[test]
fn rejects_truncated_server_hello_without_panicking() {
    let valid = hex_bytes(&server_vector()["wire"]);

    for cut in 0..valid.len() {
        let result = ServerHello::decode(&valid[..cut]);
        assert!(
            matches!(result, Err(Error::Truncated)),
            "cut {cut}: {result:?}"
        );
    }
}

#[test]
fn rejects_oversized_declared_field_before_allocating() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet.truncate(47);
    packet[45..47].copy_from_slice(&u16::MAX.to_be_bytes());
    packet.resize(MAX_HANDSHAKE_SIZE, 0);

    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::Oversized)
    ));
}

#[test]
fn rejects_input_above_the_global_cap() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet.resize(MAX_HANDSHAKE_SIZE + 1, 0);

    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::Oversized)
    ));
    assert!(matches!(
        ServerHello::decode(&packet),
        Err(Error::Oversized)
    ));
}

#[test]
fn rejects_unknown_version() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet[1] = PROTOCOL_VERSION + 1;

    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::UnknownVersion)
    ));
}

#[test]
fn rejects_unsupported_cipher_suite() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet[2] = CIPHER_SUITE + 1;

    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::InvalidField)
    ));
}

#[test]
fn rejects_trailing_bytes() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet.push(0);

    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::InvalidField)
    ));
}

#[test]
fn rejects_zero_length_client_noise_message() {
    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet.truncate(47);
    packet[45..47].copy_from_slice(&0_u16.to_be_bytes());
    assert!(matches!(
        ClientHello::decode(&packet),
        Err(Error::InvalidField)
    ));

    let mut hello = client_hello(&client_vector());
    hello.noise_message.clear();
    let mut encoded = Vec::new();
    assert!(matches!(
        hello.encode(&mut encoded),
        Err(Error::InvalidField)
    ));
    assert!(encoded.is_empty());
}

#[test]
fn accepts_cookie_only_server_challenge() {
    let mut hello = server_hello(&server_vector());
    hello.noise_message.clear();

    let mut encoded = Vec::new();
    hello.encode(&mut encoded).unwrap();

    assert_eq!(encoded.len(), 47 + COOKIE_LEN);
    assert_eq!(ServerHello::decode(&encoded).unwrap(), hello);
}

#[test]
fn rejects_zero_length_server_noise_without_a_cookie() {
    let hello = ServerHello {
        cookie: None,
        noise_message: Vec::new(),
        ..server_hello(&server_vector())
    };

    let mut encoded = Vec::new();
    assert!(matches!(
        hello.encode(&mut encoded),
        Err(Error::InvalidField)
    ));

    let mut packet = hex_bytes(&client_vector()["wire"]);
    packet[0] = 2;
    packet.truncate(47);
    packet[45..47].copy_from_slice(&0_u16.to_be_bytes());
    assert!(matches!(
        ServerHello::decode(&packet),
        Err(Error::InvalidField)
    ));
}

#[test]
fn accepts_maximum_legal_input() {
    let client = ClientHello {
        noise_message: vec![0xa5; MAX_NOISE_MESSAGE_LEN],
        ..client_hello(&client_vector())
    };
    let mut encoded_client = Vec::new();
    client.encode(&mut encoded_client).unwrap();
    assert_eq!(encoded_client.len(), MAX_HANDSHAKE_SIZE);
    assert_eq!(ClientHello::decode(&encoded_client).unwrap(), client);

    let server = ServerHello {
        noise_message: vec![0x5a; MAX_NOISE_MESSAGE_LEN - COOKIE_LEN],
        ..server_hello(&server_vector())
    };
    let mut encoded_server = Vec::new();
    server.encode(&mut encoded_server).unwrap();
    assert_eq!(encoded_server.len(), MAX_HANDSHAKE_SIZE);
    assert_eq!(ServerHello::decode(&encoded_server).unwrap(), server);
}

#[test]
fn rejects_invalid_cookie_lengths() {
    let mut short_cookie = hex_bytes(&client_vector()["wire"]);
    short_cookie[43..45].copy_from_slice(&1_u16.to_be_bytes());
    assert!(matches!(
        ClientHello::decode(&short_cookie),
        Err(Error::InvalidField)
    ));

    let mut long_cookie = hex_bytes(&client_vector()["wire"]);
    long_cookie[43..45].copy_from_slice(&33_u16.to_be_bytes());
    assert!(matches!(
        ClientHello::decode(&long_cookie),
        Err(Error::Oversized)
    ));
}

#[test]
fn encode_rejects_oversized_noise_without_mutating_output() {
    let hello = ClientHello {
        noise_message: vec![0; MAX_NOISE_MESSAGE_LEN + 1],
        ..client_hello(&client_vector())
    };
    let mut encoded = vec![0xaa];

    assert!(matches!(hello.encode(&mut encoded), Err(Error::Oversized)));
    assert_eq!(encoded, [0xaa]);
}

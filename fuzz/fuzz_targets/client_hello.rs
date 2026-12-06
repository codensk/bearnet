#![no_main]

use bearnet_protocol::ClientHello;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(message) = ClientHello::decode(input) {
        let mut encoded = Vec::new();
        message.encode(&mut encoded).unwrap();
        assert_eq!(encoded, input);
    }
});

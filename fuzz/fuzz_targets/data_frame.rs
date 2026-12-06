#![no_main]

use bearnet_protocol::DataFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(message) = DataFrame::decode(input) {
        let mut encoded = Vec::new();
        message.encode(&mut encoded).unwrap();
        assert_eq!(encoded, input);
    }
});

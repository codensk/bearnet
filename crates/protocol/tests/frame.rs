use bearnet_protocol::{DataFrame, Error, SessionId};

fn frame(ciphertext: Vec<u8>) -> DataFrame {
    DataFrame {
        session_id: SessionId(0x0102030405060708),
        counter: 0x1112131415161718,
        ciphertext,
    }
}

#[test]
fn data_frame_uses_fixed_big_endian_header() {
    let frame = frame(vec![0xaa, 0xbb]);
    let expected = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0xaa, 0xbb,
    ];
    let mut encoded = Vec::new();

    frame.encode(&mut encoded).unwrap();

    assert_eq!(encoded, expected);
    assert_eq!(DataFrame::decode(&expected).unwrap(), frame);
}

#[test]
fn data_frame_accepts_empty_ciphertext() {
    let frame = frame(Vec::new());
    let mut encoded = Vec::new();

    frame.encode(&mut encoded).unwrap();

    assert_eq!(encoded.len(), 16);
    assert_eq!(DataFrame::decode(&encoded).unwrap(), frame);
}

#[test]
fn data_frame_accepts_maximum_ciphertext() {
    let frame = frame(vec![0xa5; 65_535]);
    let mut encoded = Vec::new();

    frame.encode(&mut encoded).unwrap();

    assert_eq!(encoded.len(), 16 + 65_535);
    assert_eq!(DataFrame::decode(&encoded).unwrap(), frame);
}

#[test]
fn data_frame_rejects_ciphertext_over_65_535_and_truncation() {
    let oversized = frame(vec![0; 65_536]);
    let mut output = vec![0xaa];
    assert_eq!(oversized.encode(&mut output), Err(Error::Oversized));
    assert_eq!(output, [0xaa]);

    let mut encoded = Vec::new();
    encoded.extend_from_slice(&oversized.session_id.0.to_be_bytes());
    encoded.extend_from_slice(&oversized.counter.to_be_bytes());
    encoded.extend_from_slice(&oversized.ciphertext);
    assert_eq!(DataFrame::decode(&encoded), Err(Error::Oversized));

    let valid = frame(vec![0x5a]);
    let mut encoded = Vec::new();
    valid.encode(&mut encoded).unwrap();
    for cut in 0..16 {
        assert_eq!(
            DataFrame::decode(&encoded[..cut]),
            Err(Error::Truncated),
            "cut {cut}"
        );
    }
}

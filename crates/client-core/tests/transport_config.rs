use bearnet_client_core::{HttpsConfig, Transport, TransportKind, TransportMode, UdpTransport};
use std::str::FromStr;

const VALID_CREDENTIAL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const VALID_PIN: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn config() -> HttpsConfig {
    HttpsConfig::new(
        "https://vpn.example:443",
        "/_bearnet",
        VALID_CREDENTIAL,
        Some(VALID_PIN),
    )
    .unwrap()
}

#[test]
fn all_transport_modes_parse_from_profile_values() {
    for (value, expected) in [
        ("auto", TransportMode::Auto),
        ("udp-only", TransportMode::UdpOnly),
        ("https-only", TransportMode::HttpsOnly),
    ] {
        assert_eq!(TransportMode::from_str(value).unwrap(), expected);
    }
    assert!(TransportMode::from_str("http-only").is_err());
}

#[test]
fn transport_supports_dyn_compatibility_for_single_active_failover() {
    fn assert_transport<T: Transport>() {}
    fn assert_dyn_compatibility(_: &mut dyn Transport) {}

    assert_transport::<UdpTransport>();
    let _: fn(&mut dyn Transport) = assert_dyn_compatibility;
    let _ = (TransportKind::Udp, TransportKind::Https);
}

#[test]
fn https_configuration_decodes_credentials_and_certificate_pins() {
    let config = config();
    assert_eq!(config.endpoint.as_str(), "https://vpn.example/");
    assert_eq!(config.websocket_path, "/_bearnet");
    assert_eq!(config.credential.as_str(), VALID_CREDENTIAL);
    assert_eq!(
        config.certificate_sha256.unwrap(),
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ]
    );
}

#[test]
fn websocket_path_rejects_missing_slash_query_and_fragment() {
    for path in ["_bearnet", "/_bearnet?token=secret", "/_bearnet#fragment"] {
        assert!(
            HttpsConfig::new("https://vpn.example", path, VALID_CREDENTIAL, None).is_err(),
            "accepted invalid WebSocket path {path:?}"
        );
    }
}

#[test]
fn credential_must_be_base64_and_decode_to_at_least_32_bytes() {
    assert!(HttpsConfig::new("https://vpn.example", "/_bearnet", "not base64!", None).is_err());
    assert!(HttpsConfig::new(
        "https://vpn.example",
        "/_bearnet",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==",
        None,
    )
    .is_err());
}

#[test]
fn https_scheme_is_mandatory() {
    for endpoint in ["http://vpn.example", "ws://vpn.example"] {
        assert!(HttpsConfig::new(endpoint, "/_bearnet", VALID_CREDENTIAL, None).is_err());
    }
}

#[test]
fn certificate_pin_must_be_exactly_32_hex_encoded_bytes() {
    for pin in ["00", "not hex"] {
        assert!(HttpsConfig::new(
            "https://vpn.example",
            "/_bearnet",
            VALID_CREDENTIAL,
            Some(pin),
        )
        .is_err());
    }
}

#[test]
fn debug_and_errors_never_expose_secret_material() {
    let config = HttpsConfig::new(
        "https://endpoint-userinfo-marker@vpn.example/endpoint-path-marker",
        "/profiles/websocket-path-marker",
        VALID_CREDENTIAL,
        None,
    )
    .unwrap();
    let debug = format!("{config:?}");
    for marker in [
        VALID_CREDENTIAL,
        "endpoint-userinfo-marker",
        "endpoint-path-marker",
        "websocket-path-marker",
    ] {
        assert!(!debug.contains(marker), "Debug exposed marker {marker:?}");
    }

    let invalid_credential = "credential-material-that-must-not-be-logged";
    let error =
        HttpsConfig::new("https://vpn.example", "/_bearnet", invalid_credential, None).unwrap_err();
    let rendered = format!("{error:?}: {error}");
    assert!(!rendered.contains(invalid_credential));
}

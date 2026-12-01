use bearnet_protocol::{CookieIssuer, Error, SessionId};
use std::{
    net::SocketAddr,
    time::{Duration, Instant, UNIX_EPOCH},
};

const SECRET: [u8; 32] = [0x11; 32];
const NONCE: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const SESSION_ID: SessionId = SessionId(0x0102030405060708);

fn source() -> SocketAddr {
    "192.0.2.10:51820".parse().unwrap()
}

fn now() -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

#[test]
fn cookie_matches_independent_golden_vector() {
    let issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let cookie = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("vectors/cookie.json")).unwrap();
    assert_eq!(vector["source"].as_str(), Some("192.0.2.10:51820"));
    assert_eq!(vector["session_id"].as_str(), Some("0102030405060708"));
    assert_eq!(vector["expires_at"].as_u64(), Some(1_700_000_030));
    let expected: [u8; 32] = hex::decode(vector["cookie"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    assert_eq!(cookie.as_bytes(), &expected);
    issuer
        .verify(source(), SESSION_ID, &NONCE, &expected, now())
        .unwrap();
}

#[test]
fn verification_rejects_changed_source_ip_and_port() {
    let issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let cookie = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();

    for changed in [
        "192.0.2.11:51820".parse().unwrap(),
        "192.0.2.10:51821".parse().unwrap(),
        "[2001:db8::1]:51820".parse().unwrap(),
    ] {
        assert!(matches!(
            issuer.verify(changed, SESSION_ID, &NONCE, cookie.as_bytes(), now()),
            Err(Error::InvalidCookie)
        ));
    }
}

#[test]
fn verification_rejects_changed_session_and_client_nonce() {
    let issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let cookie = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();
    let mut changed_nonce = NONCE;
    changed_nonce[0] ^= 1;

    assert!(matches!(
        issuer.verify(
            source(),
            SessionId(SESSION_ID.0 ^ 1),
            &NONCE,
            cookie.as_bytes(),
            now()
        ),
        Err(Error::InvalidCookie)
    ));
    assert!(matches!(
        issuer.verify(
            source(),
            SESSION_ID,
            &changed_nonce,
            cookie.as_bytes(),
            now()
        ),
        Err(Error::InvalidCookie)
    ));
}

#[test]
fn expired_cookie_is_rejected_at_its_expiry_boundary() {
    let issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let cookie = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();

    issuer
        .verify(
            source(),
            SESSION_ID,
            &NONCE,
            cookie.as_bytes(),
            now() + Duration::from_secs(29),
        )
        .unwrap();
    assert!(matches!(
        issuer.verify(
            source(),
            SESSION_ID,
            &NONCE,
            cookie.as_bytes(),
            now() + Duration::from_secs(30),
        ),
        Err(Error::CookieExpired)
    ));
}

#[test]
fn modified_cookie_is_rejected_before_expiry_processing() {
    let issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let mut bytes = *issuer
        .issue(source(), SESSION_ID, &NONCE, now())
        .unwrap()
        .as_bytes();
    bytes[0] ^= 1;

    assert!(matches!(
        issuer.verify(
            source(),
            SESSION_ID,
            &NONCE,
            &bytes,
            now() + Duration::from_secs(31),
        ),
        Err(Error::InvalidCookie)
    ));
}

#[test]
fn rotation_accepts_only_current_and_previous_secrets() {
    let mut issuer = CookieIssuer::from_secret(SECRET, Duration::from_secs(30));
    let first = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();

    issuer.rotate().unwrap();
    issuer
        .verify(source(), SESSION_ID, &NONCE, first.as_bytes(), now())
        .unwrap();
    let second = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();
    assert_ne!(first, second);

    issuer.rotate().unwrap();
    assert!(matches!(
        issuer.verify(source(), SESSION_ID, &NONCE, first.as_bytes(), now()),
        Err(Error::InvalidCookie)
    ));
    issuer
        .verify(source(), SESSION_ID, &NONCE, second.as_bytes(), now())
        .unwrap();
}

#[test]
fn automatic_rotation_is_every_fifteen_seconds_and_retains_one_previous() {
    let started = Instant::now();
    let mut issuer = CookieIssuer::from_secret_at(SECRET, Duration::from_secs(30), started);
    let first = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();
    assert!(!issuer
        .rotate_if_due(started + Duration::from_secs(14))
        .unwrap());
    assert!(issuer
        .rotate_if_due(started + Duration::from_secs(15))
        .unwrap());
    issuer
        .verify(source(), SESSION_ID, &NONCE, first.as_bytes(), now())
        .unwrap();
    let second = issuer.issue(source(), SESSION_ID, &NONCE, now()).unwrap();
    assert_ne!(first, second);

    assert!(issuer
        .rotate_if_due(started + Duration::from_secs(30))
        .unwrap());
    assert!(matches!(
        issuer.verify(source(), SESSION_ID, &NONCE, first.as_bytes(), now()),
        Err(Error::InvalidCookie)
    ));
    issuer
        .verify(source(), SESSION_ID, &NONCE, second.as_bytes(), now())
        .unwrap();
}

use bearnet_protocol::{
    ClientHandshake, ClientHello, CookieIssuer, CookiePolicy, Error, HandshakeRateLimiter,
    HandshakeStep, IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey, ServerHandshake,
    ServerHello, SessionId,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    time::{Duration, Instant, UNIX_EPOCH},
};
use uuid::Uuid;

struct Registry {
    server: IdentityKeyPair,
    profiles: HashMap<PublicKey, ProfileId>,
}

impl ProfileRegistry for Registry {
    fn server_identity(&self) -> &IdentityKeyPair {
        &self.server
    }

    fn profile_by_public_key(&self, public_key: &PublicKey) -> Option<ProfileId> {
        self.profiles.get(public_key).copied()
    }

    fn registry_generation(&self) -> u64 {
        1
    }
}

fn registry() -> (Registry, IdentityKeyPair) {
    let server = IdentityKeyPair::generate().unwrap();
    let client = IdentityKeyPair::generate().unwrap();
    let profile = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
    let profiles = HashMap::from([(client.public_key(), profile)]);
    (Registry { server, profiles }, client)
}

fn source(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 10], port))
}

fn limited_server(
    policy: CookiePolicy,
    challenge_limit: u32,
    noise_limit: u32,
    source_capacity: usize,
) -> ServerHandshake {
    ServerHandshake::with_rate_limiter(
        policy,
        NonZeroUsize::new(8).unwrap(),
        HandshakeRateLimiter::new(
            NonZeroU32::new(challenge_limit).unwrap(),
            NonZeroU32::new(noise_limit).unwrap(),
            Duration::from_secs(60),
            NonZeroUsize::new(source_capacity).unwrap(),
        ),
    )
}

fn limited_server_with_global(
    policy: CookiePolicy,
    challenge_limit: u32,
    global_noise_limit: u32,
    noise_limit: u32,
    source_capacity: usize,
) -> ServerHandshake {
    ServerHandshake::with_rate_limiter(
        policy,
        NonZeroUsize::new(8).unwrap(),
        HandshakeRateLimiter::with_global_noise_limit(
            NonZeroU32::new(challenge_limit).unwrap(),
            NonZeroU32::new(global_noise_limit).unwrap(),
            NonZeroU32::new(noise_limit).unwrap(),
            Duration::from_secs(60),
            NonZeroUsize::new(source_capacity).unwrap(),
        ),
    )
}

fn request(registry: &Registry, client: &IdentityKeyPair) -> Vec<u8> {
    ClientHandshake::start(registry.server.public_key(), client.clone())
        .unwrap()
        .1
}

fn challenge(step: HandshakeStep) -> (SessionId, [u8; 32]) {
    match step {
        HandshakeStep::CookieRequired {
            session_id,
            client_nonce,
        } => (session_id, client_nonce),
        HandshakeStep::Complete { .. } => panic!("expected a cookie challenge"),
        HandshakeStep::CachedResponse { .. } => panic!("unexpected cached response"),
    }
}

#[test]
fn global_challenge_overload_uses_deterministic_time_without_source_entries() {
    let (registry, client) = registry();
    let mut server = limited_server(CookiePolicy::RequireCookie, 2, 10, 2);
    let now = Instant::now();
    let first = request(&registry, &client);
    let second = request(&registry, &client);
    let third = request(&registry, &client);

    challenge(
        server
            .accept_from_at(source(1), &first, &registry, None, now)
            .unwrap(),
    );
    challenge(
        server
            .accept_from_at(source(2), &second, &registry, None, now)
            .unwrap(),
    );
    assert!(matches!(
        server.accept_from_at(source(3), &third, &registry, None, now),
        Err(Error::RateLimited)
    ));
    assert_eq!(server.source_state_len(), 0);

    challenge(
        server
            .accept_from_at(
                source(3),
                &third,
                &registry,
                None,
                now + Duration::from_secs(60),
            )
            .unwrap(),
    );
    assert_eq!(server.source_state_len(), 0);
}

#[test]
fn unverified_spoofed_sources_never_allocate_noise_entries() {
    let (registry, client) = registry();
    let mut server = limited_server(CookiePolicy::RequireCookie, 10, 2, 2);
    let now = Instant::now();
    let mut hello = ClientHello::decode(&request(&registry, &client)).unwrap();
    hello.cookie = Some([7; 32]);
    let mut packet = Vec::new();
    hello.encode(&mut packet).unwrap();

    for port in 1..10 {
        assert!(matches!(
            server.accept_from_at(source(port), &packet, &registry, None, now),
            Err(Error::InvalidCookie)
        ));
    }
    assert_eq!(server.source_state_len(), 0);
}

#[test]
fn verified_source_noise_overload_is_limited_before_snow_and_refills() {
    let (registry, client) = registry();
    let mut server = limited_server(CookiePolicy::RequireCookie, 1, 2, 2);
    let now = Instant::now();
    let source = source(20);
    let (client_handshake, initial) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let (session_id, client_nonce) = challenge(
        server
            .accept_from_at(source, &initial, &registry, None, now)
            .unwrap(),
    );
    let issuer = CookieIssuer::from_secret([0x11; 32], Duration::from_secs(30));
    let wall_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let cookie = issuer
        .issue(source, session_id, &client_nonce, wall_time)
        .unwrap();
    let challenge = ServerHello {
        session_id,
        client_nonce,
        cookie: Some(*cookie.as_bytes()),
        noise_message: Vec::new(),
    };
    let mut encoded_challenge = Vec::new();
    challenge.encode(&mut encoded_challenge).unwrap();
    let retry = client_handshake.retry(&encoded_challenge).unwrap();
    let mut hello = ClientHello::decode(&retry).unwrap();
    let verified = issuer
        .verify(
            source,
            hello.session_id,
            &hello.client_nonce,
            hello.cookie.as_ref().unwrap(),
            wall_time,
        )
        .unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();

    for _ in 0..2 {
        assert!(matches!(
            server.accept_from_at(source, &modified, &registry, Some(verified), now),
            Err(Error::Handshake)
        ));
    }
    assert!(matches!(
        server.accept_from_at(source, &modified, &registry, Some(verified), now),
        Err(Error::RateLimited)
    ));
    assert_eq!(server.source_state_len(), 1);

    assert!(matches!(
        server.accept_from_at(
            source,
            &modified,
            &registry,
            Some(verified),
            now + Duration::from_secs(60),
        ),
        Err(Error::Handshake)
    ));
}

#[test]
fn per_source_noise_table_has_a_fixed_capacity() {
    let (registry, client) = registry();
    let mut server = limited_server(CookiePolicy::AllowCookieless, 10, 10, 2);
    let now = Instant::now();
    let mut hello = ClientHello::decode(&request(&registry, &client)).unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();

    for port in 1..=2 {
        assert!(matches!(
            server.accept_from_at(source(port), &modified, &registry, None, now),
            Err(Error::Handshake)
        ));
    }
    assert!(matches!(
        server.accept_from_at(source(3), &modified, &registry, None, now),
        Err(Error::RateLimited)
    ));
    assert_eq!(server.source_state_len(), 2);

    assert!(matches!(
        server.accept_from_at(
            source(3),
            &modified,
            &registry,
            None,
            now + Duration::from_secs(60),
        ),
        Err(Error::Handshake)
    ));
    assert_eq!(server.source_state_len(), 2);
}

#[test]
fn global_noise_overload_is_independent_of_per_source_allowances() {
    let (registry, client) = registry();
    let mut server = limited_server_with_global(CookiePolicy::AllowCookieless, 10, 2, 10, 4);
    let now = Instant::now();
    let mut hello = ClientHello::decode(&request(&registry, &client)).unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();

    for port in 1..=2 {
        assert!(matches!(
            server.accept_from_at(source(port), &modified, &registry, None, now),
            Err(Error::Handshake)
        ));
    }
    assert!(matches!(
        server.accept_from_at(source(3), &modified, &registry, None, now),
        Err(Error::RateLimited)
    ));
    assert_eq!(server.source_state_len(), 2);

    assert!(matches!(
        server.accept_from_at(
            source(3),
            &modified,
            &registry,
            None,
            now + Duration::from_secs(60),
        ),
        Err(Error::Handshake)
    ));
}

#[test]
fn source_churn_cannot_evict_a_limited_source_or_reset_its_allowance() {
    let (registry, client) = registry();
    let mut server = limited_server_with_global(CookiePolicy::AllowCookieless, 10, 20, 1, 2);
    let now = Instant::now();
    let mut hello = ClientHello::decode(&request(&registry, &client)).unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();

    assert!(matches!(
        server.accept_from_at(source(1), &modified, &registry, None, now),
        Err(Error::Handshake)
    ));
    assert!(matches!(
        server.accept_from_at(source(1), &modified, &registry, None, now),
        Err(Error::RateLimited)
    ));
    assert!(matches!(
        server.accept_from_at(source(2), &modified, &registry, None, now),
        Err(Error::Handshake)
    ));

    assert!(matches!(
        server.accept_from_at(source(3), &modified, &registry, None, now),
        Err(Error::RateLimited)
    ));
    assert_eq!(server.source_state_len(), 2);
    assert!(matches!(
        server.accept_from_at(source(1), &modified, &registry, None, now),
        Err(Error::RateLimited)
    ));

    assert!(matches!(
        server.accept_from_at(
            source(1),
            &modified,
            &registry,
            None,
            now + Duration::from_secs(60),
        ),
        Err(Error::Handshake)
    ));
}

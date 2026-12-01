use bearnet_protocol::{
    ClientHandshake, ClientHello, Cookie, CookieIssuer, CookiePolicy, Error, HandshakeActivation,
    HandshakeOutput, HandshakeStep, IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey,
    ServerHandshake, ServerHello, Session, SessionEvent, SessionId,
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroUsize,
    time::{Duration, Instant, UNIX_EPOCH},
};
use uuid::Uuid;

fn test_source() -> SocketAddr {
    "192.0.2.10:51820".parse().unwrap()
}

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

fn registry_with_two_profiles() -> (
    Registry,
    IdentityKeyPair,
    IdentityKeyPair,
    ProfileId,
    ProfileId,
) {
    let server = IdentityKeyPair::generate().unwrap();
    let client_a = IdentityKeyPair::generate().unwrap();
    let client_b = IdentityKeyPair::generate().unwrap();
    let profile_a = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
    let profile_b = ProfileId(Uuid::from_u128(0xffeeddccbbaa99887766554433221100));
    let profiles = HashMap::from([
        (client_a.public_key(), profile_a),
        (client_b.public_key(), profile_b),
    ]);
    (
        Registry { server, profiles },
        client_a,
        client_b,
        profile_a,
        profile_b,
    )
}

fn complete(step: HandshakeStep) -> (Vec<u8>, HandshakeOutput) {
    match step {
        HandshakeStep::Complete { response, output } => (response, output),
        HandshakeStep::CookieRequired { .. } => panic!("expected a completed handshake"),
        HandshakeStep::CachedResponse { .. } => panic!("expected a new completed handshake"),
    }
}

fn exchange_for_replay(
    server: &mut ServerHandshake,
    registry: &Registry,
    client: IdentityKeyPair,
    policy: CookiePolicy,
    now: Instant,
    wall: std::time::SystemTime,
) -> (Vec<u8>, HandshakeOutput, HandshakeOutput, CookieIssuer) {
    let (handshake, initial) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let issuer = CookieIssuer::from_secret([0x51; 32], Duration::from_secs(30));
    let mut request = initial;
    let mut verified = None;
    if policy == CookiePolicy::RequireCookie {
        let (session_id, client_nonce) = match server
            .accept_from_at(test_source(), &request, registry, None, now)
            .unwrap()
        {
            HandshakeStep::CookieRequired {
                session_id,
                client_nonce,
            } => (session_id, client_nonce),
            HandshakeStep::Complete { .. } => panic!("cookie-free handshake was not challenged"),
            HandshakeStep::CachedResponse { .. } => panic!("unexpected cached response"),
        };
        let cookie = issuer
            .issue(test_source(), session_id, &client_nonce, wall)
            .unwrap();
        let challenge = ServerHello {
            session_id,
            client_nonce,
            cookie: Some(*cookie.as_bytes()),
            noise_message: Vec::new(),
        };
        let mut encoded = Vec::new();
        challenge.encode(&mut encoded).unwrap();
        request = handshake.retry(&encoded).unwrap();
        let decoded = ClientHello::decode(&request).unwrap();
        verified = Some(
            issuer
                .verify(
                    test_source(),
                    decoded.session_id,
                    &decoded.client_nonce,
                    decoded.cookie.as_ref().unwrap(),
                    wall,
                )
                .unwrap(),
        );
    }
    let (response, server_output) = complete(
        server
            .accept_from_at(test_source(), &request, registry, verified, now)
            .unwrap(),
    );
    let client_output = handshake.finish(&response).unwrap();
    (request, client_output, server_output, issuer)
}

fn begin_exchange_for_replay(
    server: &mut ServerHandshake,
    registry: &Registry,
    client: IdentityKeyPair,
    policy: CookiePolicy,
    now: Instant,
    wall: std::time::SystemTime,
) -> (ClientHandshake, Vec<u8>, CookieIssuer) {
    let (handshake, mut request) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let issuer = CookieIssuer::from_secret([0x51; 32], Duration::from_secs(30));
    if policy == CookiePolicy::RequireCookie {
        let (session_id, client_nonce) = match server
            .accept_from_at(test_source(), &request, registry, None, now)
            .unwrap()
        {
            HandshakeStep::CookieRequired {
                session_id,
                client_nonce,
            } => (session_id, client_nonce),
            HandshakeStep::Complete { .. } => panic!("cookie-free handshake was not challenged"),
            HandshakeStep::CachedResponse { .. } => panic!("unexpected cached response"),
        };
        let cookie = issuer
            .issue(test_source(), session_id, &client_nonce, wall)
            .unwrap();
        let challenge = ServerHello {
            session_id,
            client_nonce,
            cookie: Some(*cookie.as_bytes()),
            noise_message: Vec::new(),
        };
        let mut encoded = Vec::new();
        challenge.encode(&mut encoded).unwrap();
        request = handshake.retry(&encoded).unwrap();
    }
    (handshake, request, issuer)
}

fn verified_request_cookie(
    issuer: &CookieIssuer,
    request: &[u8],
    wall: std::time::SystemTime,
) -> Option<Cookie> {
    let decoded = ClientHello::decode(request).unwrap();
    decoded.cookie.as_ref().map(|cookie| {
        issuer
            .verify(
                test_source(),
                decoded.session_id,
                &decoded.client_nonce,
                cookie,
                wall,
            )
            .unwrap()
    })
}

#[test]
fn handshake_authenticates_two_profiles_and_splits_directional_keys() {
    let (registry, client_a, client_b, profile_a, profile_b) = registry_with_two_profiles();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);

    for (client, profile_id) in [(client_a, profile_a), (client_b, profile_b)] {
        let client_public = client.public_key();
        let (client_handshake, request) =
            ClientHandshake::start(registry.server.public_key(), client).unwrap();
        assert!(!request
            .windows(16)
            .any(|window| window == profile_id.0.as_bytes()));
        assert!(!request
            .windows(32)
            .any(|window| window == client_public.as_bytes()));
        assert_eq!(
            ClientHello::decode(&request).unwrap().noise_message.len(),
            96
        );

        let (response, server_output) = complete(
            server
                .accept_from(test_source(), &request, &registry, None)
                .unwrap(),
        );
        assert!(response.len() <= request.len());
        assert_eq!(
            ServerHello::decode(&response).unwrap().noise_message.len(),
            64
        );
        let client_output = client_handshake.finish(&response).unwrap();

        assert_eq!(client_output.session_id, server_output.session_id);
        assert_eq!(client_output.profile_id, profile_id);
        assert_eq!(server_output.profile_id, profile_id);
        assert_eq!(client_output.activation, HandshakeActivation::ClientReady);
        assert_eq!(
            server_output.activation,
            HandshakeActivation::ServerPendingTransportProof
        );
        assert!(client_output.send_key == server_output.receive_key);
        assert!(client_output.receive_key == server_output.send_key);
        assert!(client_output.send_key != client_output.receive_key);
    }
}

#[test]
fn cookie_challenge_retry_is_bounded_and_preserves_the_handshake() {
    let (registry, client, _, profile_id, _) = registry_with_two_profiles();
    let mut server = ServerHandshake::new(CookiePolicy::RequireCookie);
    let (client_handshake, request) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();

    let (session_id, client_nonce) = match server
        .accept_from(test_source(), &request, &registry, None)
        .unwrap()
    {
        HandshakeStep::CookieRequired {
            session_id,
            client_nonce,
        } => (session_id, client_nonce),
        HandshakeStep::Complete { .. } => panic!("cookie-free handshake was not challenged"),
        HandshakeStep::CachedResponse { .. } => panic!("unexpected cached response"),
    };
    assert_eq!(server.state_len(), 0);

    let source: SocketAddr = "192.0.2.10:51820".parse().unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let issuer = CookieIssuer::from_secret([0x11; 32], Duration::from_secs(30));
    let cookie = issuer
        .issue(source, session_id, &client_nonce, now)
        .unwrap();
    let challenge = ServerHello {
        session_id,
        client_nonce,
        cookie: Some(*cookie.as_bytes()),
        noise_message: Vec::new(),
    };
    let mut challenge_bytes = Vec::new();
    challenge.encode(&mut challenge_bytes).unwrap();
    assert!(challenge_bytes.len() <= request.len());

    let retry = client_handshake.retry(&challenge_bytes).unwrap();
    let decoded_retry = ClientHello::decode(&retry).unwrap();
    let verified = issuer
        .verify(
            source,
            decoded_retry.session_id,
            &decoded_retry.client_nonce,
            decoded_retry.cookie.as_ref().unwrap(),
            now,
        )
        .unwrap();
    let (response, server_output) = complete(
        server
            .accept_from(test_source(), &retry, &registry, Some(verified))
            .unwrap(),
    );
    assert!(response.len() <= retry.len());

    let client_output = client_handshake.finish(&response).unwrap();
    assert_eq!(client_output.profile_id, profile_id);
    assert!(client_output.send_key == server_output.receive_key);
    assert!(client_output.receive_key == server_output.send_key);
    assert_eq!(server.state_len(), 1);
}

#[test]
fn unknown_client_key_is_silent() {
    let (registry, _, _, _, _) = registry_with_two_profiles();
    let unknown_client = IdentityKeyPair::generate().unwrap();
    let (_, request) =
        ClientHandshake::start(registry.server.public_key(), unknown_client).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);

    assert!(matches!(
        server.accept_from(test_source(), &request, &registry, None),
        Err(Error::UnknownProfile)
    ));
    assert_eq!(server.state_len(), 0);
}

#[test]
fn wrong_server_key_is_silent() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let wrong_server = IdentityKeyPair::generate().unwrap();
    let (_, request) = ClientHandshake::start(wrong_server.public_key(), client).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);

    assert!(matches!(
        server.accept_from(test_source(), &request, &registry, None),
        Err(Error::Handshake)
    ));
    assert_eq!(server.state_len(), 0);
}

#[test]
fn replayed_client_hello_within_cache_window_returns_only_cached_response() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let (_, request) = ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);

    let (response, _) = complete(
        server
            .accept_from(test_source(), &request, &registry, None)
            .unwrap(),
    );
    match server
        .accept_from(test_source(), &request, &registry, None)
        .unwrap()
    {
        HandshakeStep::CachedResponse { response: cached } => assert_eq!(cached, response),
        HandshakeStep::Complete { .. } => panic!("replayed hello created a new generation"),
        HandshakeStep::CookieRequired { .. } => panic!("replayed hello was challenged"),
    }
    assert_eq!(server.state_len(), 1);
}

#[test]
fn lost_final_response_uses_cache_then_allows_a_fresh_handshake() {
    for policy in [CookiePolicy::AllowCookieless, CookiePolicy::RequireCookie] {
        let (registry, client, _, _, _) = registry_with_two_profiles();
        let mut server = ServerHandshake::new(policy);
        let now = Instant::now();
        let wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let (client_handshake, request, issuer) =
            begin_exchange_for_replay(&mut server, &registry, client.clone(), policy, now, wall);
        let verified = verified_request_cookie(&issuer, &request, wall);
        let (response, original) = complete(
            server
                .accept_from_at(test_source(), &request, &registry, verified, now)
                .unwrap(),
        );

        let duplicate_at = now + Duration::from_secs(14);
        let duplicate_wall = wall + Duration::from_secs(14);
        let verified = verified_request_cookie(&issuer, &request, duplicate_wall);
        let cached = match server
            .accept_from_at(test_source(), &request, &registry, verified, duplicate_at)
            .unwrap()
        {
            HandshakeStep::CachedResponse { response } => response,
            HandshakeStep::Complete { .. } => panic!("duplicate created a second generation"),
            HandshakeStep::CookieRequired { .. } => panic!("duplicate was challenged again"),
        };
        assert_eq!(cached, response);
        client_handshake.finish(&cached).unwrap();
        assert_eq!(server.state_len(), 1);

        let expired_at = now + Duration::from_secs(15);
        let expired_wall = wall + Duration::from_secs(15);
        let verified = verified_request_cookie(&issuer, &request, expired_wall);
        assert!(matches!(
            server.accept_from_at(test_source(), &request, &registry, verified, expired_at),
            Err(Error::Replay)
        ));
        let (_, _, fresh, _) = exchange_for_replay(
            &mut server,
            &registry,
            client,
            policy,
            expired_at,
            expired_wall,
        );
        assert_ne!(fresh.session_id, original.session_id);
        assert_eq!(server.state_len(), 2);
    }
}

#[test]
fn modified_client_ciphertext_is_silent() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let (_, request) = ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let mut hello = ClientHello::decode(&request).unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);

    assert!(matches!(
        server.accept_from(test_source(), &modified, &registry, None),
        Err(Error::Handshake)
    ));
    assert_eq!(server.state_len(), 0);
}

#[test]
fn modified_server_ciphertext_is_rejected() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let (client_handshake, request) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);
    let (response, _) = complete(
        server
            .accept_from(test_source(), &request, &registry, None)
            .unwrap(),
    );
    let mut hello = ServerHello::decode(&response).unwrap();
    let last = hello.noise_message.last_mut().unwrap();
    *last ^= 1;
    let mut modified = Vec::new();
    hello.encode(&mut modified).unwrap();

    assert!(matches!(
        client_handshake.finish(&modified),
        Err(Error::Handshake)
    ));
}

#[test]
fn cookie_free_acceptance_follows_server_policy() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let (client_handshake, request) =
        ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let mut restricted = ServerHandshake::new(CookiePolicy::RequireCookie);
    assert!(matches!(
        restricted.accept_from(test_source(), &request, &registry, None),
        Ok(HandshakeStep::CookieRequired { .. })
    ));

    let mut permitted = ServerHandshake::new(CookiePolicy::AllowCookieless);
    let (response, _) = complete(
        permitted
            .accept_from(test_source(), &request, &registry, None)
            .unwrap(),
    );
    client_handshake.finish(&response).unwrap();
}

#[test]
fn short_noise_message_never_receives_an_amplifying_cookie_challenge() {
    let (registry, _, _, _, _) = registry_with_two_profiles();
    let hello = ClientHello {
        session_id: SessionId(1),
        client_nonce: [0; 32],
        cookie: None,
        noise_message: vec![0],
    };
    let mut request = Vec::new();
    hello.encode(&mut request).unwrap();
    let mut server = ServerHandshake::new(CookiePolicy::RequireCookie);

    assert!(request.len() < 79);
    assert!(matches!(
        server.accept_from(test_source(), &request, &registry, None),
        Err(Error::Handshake)
    ));
    assert_eq!(server.state_len(), 0);
}

#[test]
fn server_handshake_state_has_a_fixed_cap() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let mut server = ServerHandshake::with_state_capacity(
        CookiePolicy::AllowCookieless,
        NonZeroUsize::new(2).unwrap(),
    );

    for _ in 0..3 {
        let (_, request) =
            ClientHandshake::start(registry.server.public_key(), client.clone()).unwrap();
        complete(
            server
                .accept_from(test_source(), &request, &registry, None)
                .unwrap(),
        );
    }

    assert_eq!(server.state_capacity(), 2);
    assert_eq!(server.state_len(), 2);
}

#[test]
fn replay_after_capacity_eviction_is_only_pending_transport_proof() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let mut server = ServerHandshake::with_state_capacity(
        CookiePolicy::AllowCookieless,
        NonZeroUsize::new(1).unwrap(),
    );
    let now = Instant::now();
    let (_, oldest_request) =
        ClientHandshake::start(registry.server.public_key(), client.clone()).unwrap();
    let (_, original) = complete(
        server
            .accept_from_at(test_source(), &oldest_request, &registry, None, now)
            .unwrap(),
    );
    let (_, newer_request) = ClientHandshake::start(registry.server.public_key(), client).unwrap();
    complete(
        server
            .accept_from_at(test_source(), &newer_request, &registry, None, now)
            .unwrap(),
    );
    assert_eq!(server.state_len(), 1);

    let (_, replayed) = complete(
        server
            .accept_from_at(test_source(), &oldest_request, &registry, None, now)
            .unwrap(),
    );
    assert_eq!(replayed.session_id, original.session_id);
    assert_eq!(
        original.activation,
        HandshakeActivation::ServerPendingTransportProof
    );
    assert_eq!(
        replayed.activation,
        HandshakeActivation::ServerPendingTransportProof
    );
}

#[test]
fn replay_after_ttl_expiry_is_only_pending_transport_proof() {
    let (registry, client, _, _, _) = registry_with_two_profiles();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);
    let now = Instant::now();
    let (_, request) = ClientHandshake::start(registry.server.public_key(), client).unwrap();
    let (_, original) = complete(
        server
            .accept_from_at(test_source(), &request, &registry, None, now)
            .unwrap(),
    );

    let (_, replayed) = complete(
        server
            .accept_from_at(
                test_source(),
                &request,
                &registry,
                None,
                now + Duration::from_secs(300),
            )
            .unwrap(),
    );
    assert_eq!(replayed.session_id, original.session_id);
    assert_eq!(
        original.activation,
        HandshakeActivation::ServerPendingTransportProof
    );
    assert_eq!(
        replayed.activation,
        HandshakeActivation::ServerPendingTransportProof
    );
}

#[test]
fn retired_generation_replay_cannot_activate_captured_data_with_real_aead() {
    for policy in [CookiePolicy::AllowCookieless, CookiePolicy::RequireCookie] {
        for eviction in [true, false] {
            let (registry, client, _, _, _) = registry_with_two_profiles();
            let mut handshake =
                ServerHandshake::with_state_capacity(policy, NonZeroUsize::new(1).unwrap());
            let now = Instant::now();
            let wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            let (old_request, old_client, old_server, issuer) =
                exchange_for_replay(&mut handshake, &registry, client.clone(), policy, now, wall);
            let old_receive_key = old_server.receive_key;
            let old_session_id = old_server.session_id;
            let mut client_session = Session::new(old_client, now);
            let mut server_session = Session::new(old_server, now);
            let captured = client_session.seal_ip(b"captured old IP", now).unwrap();
            assert!(matches!(
                server_session.open_data(&captured, now),
                Ok(SessionEvent::IpPacket(_))
            ));

            let (_, new_client, new_server, _) = exchange_for_replay(
                &mut handshake,
                &registry,
                client.clone(),
                policy,
                now + Duration::from_secs(1),
                wall + Duration::from_secs(1),
            );
            let current_session_id = new_server.session_id;
            assert_ne!(current_session_id, old_session_id);
            client_session
                .rotate(new_client, now + Duration::from_secs(1))
                .unwrap();
            server_session
                .rotate(new_server, now + Duration::from_secs(1))
                .unwrap();
            let current_proof = client_session
                .seal_ip(b"current proof", now + Duration::from_secs(1))
                .unwrap();
            assert!(matches!(
                server_session.open_data(&current_proof, now + Duration::from_secs(1)),
                Ok(SessionEvent::IpPacket(_))
            ));
            assert_eq!(server_session.session_id(), current_session_id);

            let expired = now + Duration::from_secs(7);
            assert!(server_session.open_data(&captured, expired).is_err());
            let replayed_at = if eviction {
                expired
            } else {
                now + Duration::from_secs(301)
            };
            let replayed_wall = if eviction {
                wall + Duration::from_secs(7)
            } else {
                wall + Duration::from_secs(301)
            };
            let replay_hello = ClientHello::decode(&old_request).unwrap();
            let verified = replay_hello.cookie.as_ref().and_then(|cookie| {
                issuer
                    .verify(
                        test_source(),
                        replay_hello.session_id,
                        &replay_hello.client_nonce,
                        cookie,
                        replayed_wall,
                    )
                    .ok()
            });
            match handshake.accept_from_at(
                test_source(),
                &old_request,
                &registry,
                verified,
                replayed_at,
            ) {
                Ok(step) => {
                    let (_, replayed) = complete(step);
                    assert_ne!(replayed.receive_key, old_receive_key);
                    assert_eq!(replayed.session_id, old_session_id);
                    server_session.rotate(replayed, replayed_at).unwrap();
                }
                Err(Error::InvalidCookie) if policy == CookiePolicy::RequireCookie && !eviction => {
                }
                Err(error) => panic!("replay failed unexpectedly: {error}"),
            }

            assert!(server_session
                .open_data(&captured, replayed_at + Duration::from_secs(1))
                .is_err());
            assert_eq!(server_session.session_id(), current_session_id);
            let current = client_session
                .seal_ip(
                    b"current keys remain active",
                    replayed_at + Duration::from_secs(1),
                )
                .unwrap();
            match server_session
                .open_data(&current, replayed_at + Duration::from_secs(1))
                .unwrap()
            {
                SessionEvent::IpPacket(packet) => {
                    assert_eq!(packet, b"current keys remain active")
                }
                event => panic!("expected current IP traffic, got {event:?}"),
            }
        }
    }
}

#[test]
fn deterministic_random_invalid_packets_are_silent() {
    let (registry, _, _, _, _) = registry_with_two_profiles();
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);
    let mut state = 0x4d595df4d0f33173_u64;

    for _ in 0..256 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let len = (state as usize) % 200;
        let mut packet = vec![0; len];
        for byte in &mut packet {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 32) as u8;
        }

        assert!(server
            .accept_from(test_source(), &packet, &registry, None)
            .is_err());
    }
    assert_eq!(server.state_len(), 0);
}

#[test]
fn imported_static_identities_complete_a_noise_handshake() {
    let server_identity = IdentityKeyPair::from_private(vec![0x11; 32]).unwrap();
    let client_identity = IdentityKeyPair::from_private(vec![0x22; 32]).unwrap();
    let client_public = client_identity.public_key();
    let decoded_public = PublicKey::from_bytes(*client_public.as_bytes());
    assert_eq!(decoded_public, client_public);
    let profile_id = ProfileId(Uuid::from_u128(0x00112233445566778899aabbccddeeff));
    let registry = Registry {
        server: server_identity,
        profiles: HashMap::from([(decoded_public, profile_id)]),
    };
    let mut server = ServerHandshake::new(CookiePolicy::AllowCookieless);
    let (client_handshake, request) =
        ClientHandshake::start(registry.server.public_key(), client_identity).unwrap();

    let (response, server_output) = complete(
        server
            .accept_from(test_source(), &request, &registry, None)
            .unwrap(),
    );
    let client_output = client_handshake.finish(&response).unwrap();

    assert_eq!(client_output.profile_id, profile_id);
    assert!(client_output.send_key == server_output.receive_key);
    assert!(client_output.receive_key == server_output.send_key);
}

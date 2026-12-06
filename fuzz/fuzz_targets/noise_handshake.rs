#![no_main]

use bearnet_protocol::{
    CookiePolicy, IdentityKeyPair, ProfileId, ProfileRegistry, PublicKey, ServerHandshake,
};
use libfuzzer_sys::fuzz_target;
use std::{net::SocketAddr, num::NonZeroUsize, sync::LazyLock};

struct SyntheticRegistry(IdentityKeyPair);

impl ProfileRegistry for SyntheticRegistry {
    fn server_identity(&self) -> &IdentityKeyPair {
        &self.0
    }

    fn profile_by_public_key(&self, _: &PublicKey) -> Option<ProfileId> {
        None
    }

    fn registry_generation(&self) -> u64 {
        1
    }
}

static REGISTRY: LazyLock<SyntheticRegistry> =
    LazyLock::new(|| SyntheticRegistry(IdentityKeyPair::from_private(vec![1; 32]).unwrap()));

fuzz_target!(|input: &[u8]| {
    let mut server =
        ServerHandshake::with_state_capacity(CookiePolicy::AllowCookieless, NonZeroUsize::MIN);
    let source = SocketAddr::from(([127, 0, 0, 1], 12345));
    assert!(server.accept_from(source, input, &*REGISTRY, None).is_err());
    assert_eq!(server.state_len(), 0);
    assert!(server.source_state_len() <= 1);
});

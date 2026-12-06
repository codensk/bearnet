mod auto;
mod client;
mod config;
#[cfg(feature = "ffi")]
pub mod ffi;
mod https;
mod metrics;
mod profile;
mod transport;
mod udp;

pub use auto::{TransportFactory, TransportFuture};
pub use client::{BearNetClient, ClientEvent, ConnectionState};
pub use config::{ClientConfig, ClientProfile, ParseTransportModeError, TransportMode};
pub use https::{HttpsConfig, HttpsConfigError, HttpsTransport};
pub use metrics::ClientMetrics;
pub use profile::{parse_profile, ProfileError, MAX_PROFILE_SIZE};
pub use transport::{ClientError, Result, Transport, TransportKind};
pub use udp::{UdpClient, UdpTransport};

#[derive(Clone, Copy)]
enum ClientCookieTransition {
    ChallengeReceived,
    ProofSent,
}

impl ClientCookieTransition {
    fn as_str(self) -> &'static str {
        match self {
            Self::ChallengeReceived => "cookie-challenge-received",
            Self::ProofSent => "cookie-proof-sent",
        }
    }
}

fn client_transport_label(transport: TransportKind) -> &'static str {
    match transport {
        TransportKind::Udp => "udp",
        TransportKind::Https => "https",
    }
}

pub(crate) fn report_client_cookie_transition(
    transition: ClientCookieTransition,
    transport: TransportKind,
) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static EVENTS: OnceLock<Mutex<HashSet<(&'static str, &'static str)>>> = OnceLock::new();
    let event = (transition.as_str(), client_transport_label(transport));
    let Ok(mut events) = EVENTS.get_or_init(|| Mutex::new(HashSet::new())).lock() else {
        return;
    };
    if events.insert(event) {
        tracing::info!(
            transition = event.0,
            transport = event.1,
            "client cookie transition"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_cookie_transitions_use_only_fixed_names_and_transport() {
        for (event, expected) in [
            (
                ClientCookieTransition::ChallengeReceived,
                "cookie-challenge-received",
            ),
            (ClientCookieTransition::ProofSent, "cookie-proof-sent"),
        ] {
            assert_eq!(event.as_str(), expected);
        }
        assert_eq!(client_transport_label(TransportKind::Udp), "udp");
        assert_eq!(client_transport_label(TransportKind::Https), "https");
    }
}

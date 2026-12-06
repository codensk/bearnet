pub mod config;
pub mod forwarder;
pub mod metrics;
pub mod runtime;
pub mod session_table;
pub mod tun;
pub mod udp;

pub use config::{ConfigError, PublicConfig, ServerConfig, StaticProfile};
pub use forwarder::{Forwarder, OutboundDatagram};
pub use metrics::ServerMetrics;
pub use runtime::{RuntimeReloadError, ServerRuntimeReloader};
pub use session_table::{SessionTable, SessionTableError};
pub use tun::{IpDevice, TunDevice};
pub use udp::{
    run, run_relay_with_socket, run_with_device, run_with_socket, run_with_socket_and_sender,
    run_with_sockets, DatagramSender, Result, ServerError,
};

#[derive(Clone, Copy)]
pub(crate) enum HandshakeTransition {
    ClientHelloReceived,
    HandshakeAccepted,
    ControlSessionOpened,
    HandshakeResponseQueued,
    HandshakeResponseSent,
    CookieChallengeSent,
    CookieProofReceived,
}

impl HandshakeTransition {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientHelloReceived => "client-hello-received",
            Self::HandshakeAccepted => "handshake-accepted",
            Self::ControlSessionOpened => "control-session-opened",
            Self::HandshakeResponseQueued => "handshake-response-queued",
            Self::HandshakeResponseSent => "handshake-response-sent",
            Self::CookieChallengeSent => "cookie-challenge-sent",
            Self::CookieProofReceived => "cookie-proof-received",
        }
    }
}

pub(crate) fn report_handshake_transition(
    transition: HandshakeTransition,
    transport: bearnet_control_client::SessionTransport,
) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static EVENTS: OnceLock<Mutex<HashSet<(&'static str, &'static str)>>> = OnceLock::new();
    let event = (transition.as_str(), transport.as_str());
    let Ok(mut events) = EVENTS.get_or_init(|| Mutex::new(HashSet::new())).lock() else {
        return;
    };
    if events.insert(event) {
        tracing::info!(
            transition = event.0,
            transport = event.1,
            "handshake transition"
        );
    }
}

pub(crate) fn report_handshake_rejection(class: &'static str) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static CLASSES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let Ok(mut classes) = CLASSES.get_or_init(|| Mutex::new(HashSet::new())).lock() else {
        return;
    };
    if classes.insert(class) {
        tracing::warn!(rejection_class = class, "handshake rejected");
    }
}

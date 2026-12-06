use bearnet_protocol::{
    HandshakeActivation, HandshakeOutput, ProfileId, PublicKey, ReplayError, ReplayWindow, Session,
    SessionError, SessionEvent, SessionId, SessionLimits,
};
use std::{collections::BTreeSet, num::NonZeroU32, time::Instant};
use uuid::Uuid;

#[test]
fn replay_window_matches_reference_model_across_wraps_and_reordering() {
    for size in [1, 63, 64, 65, 127, 256] {
        let mut window = ReplayWindow::new(NonZeroU32::new(size).unwrap());
        let mut seen = BTreeSet::new();
        let mut highest = 0_u64;
        let mut sequence = 1_u64;

        for _ in 0..4096 {
            sequence = sequence.wrapping_mul(6364136223846793005).wrapping_add(1);
            let distance = (sequence >> 32) % (u64::from(size) * 2);
            let counter = match sequence >> 61 {
                0 => u64::MAX,
                1 => highest + distance,
                _ => highest.saturating_sub(distance),
            };
            let expected = if counter == u64::MAX {
                Err(ReplayError::CounterExhausted)
            } else if highest.saturating_sub(counter) >= u64::from(size) {
                Err(ReplayError::TooOld)
            } else if seen.contains(&counter) {
                Err(ReplayError::Duplicate)
            } else {
                highest = highest.max(counter);
                seen.insert(counter);
                seen.retain(|value| highest - value < u64::from(size));
                Ok(())
            };
            assert_eq!(
                window.check(counter),
                expected,
                "counter {counter}, window {size}"
            );
            assert_eq!(window.check_and_mark(counter), expected);
            assert!(seen.len() <= size as usize);
        }
    }
}

fn output(epoch: u8, server: bool) -> HandshakeOutput {
    let client_key = [epoch; 32];
    let server_key = [epoch + 1; 32];
    HandshakeOutput {
        session_id: SessionId(u64::from(epoch)),
        profile_id: ProfileId(Uuid::from_u128(1)),
        send_key: if server { server_key } else { client_key },
        receive_key: if server { client_key } else { server_key },
        client_public_key: PublicKey::from_bytes([1; 32]),
        registry_generation: 0,
        activation: if server {
            HandshakeActivation::ServerPendingTransportProof
        } else {
            HandshakeActivation::ClientReady
        },
    }
}

#[test]
fn only_authenticated_packets_advance_the_session_across_rekeys() {
    let now = Instant::now();
    let limits = SessionLimits {
        rekey_bytes: 16,
        ..SessionLimits::default()
    };
    let mut sender = Session::with_limits(output(1, false), limits, now).unwrap();
    let mut receiver = Session::with_limits(output(1, true), limits, now).unwrap();
    let mut previous = None;

    for epoch in 1..=16 {
        if epoch > 1 {
            sender.rotate(output(epoch, false), now).unwrap();
            receiver.rotate(output(epoch, true), now).unwrap();
        }
        assert!(!sender.rekey_due(now));
        let packet = [0x45; 16];
        let frame = sender.seal_ip(&packet, now).unwrap();
        assert_eq!(frame.counter, 0);
        let mut damaged = frame.clone();
        damaged.ciphertext[0] ^= 1;
        assert_eq!(
            receiver.open_data(&damaged, now),
            Err(SessionError::Authentication)
        );
        if epoch == 1 {
            assert!(!receiver.is_active());
        }
        if let Some(previous) = &previous {
            assert!(receiver.open_data(previous, now).is_err());
        }
        assert_eq!(
            receiver.open_data(&frame, now),
            Ok(SessionEvent::IpPacket(packet.to_vec()))
        );
        assert!(receiver.is_active());
        assert!(receiver.open_data(&frame, now).is_err());
        assert!(sender.rekey_due(now));
        previous = Some(frame);
    }
}

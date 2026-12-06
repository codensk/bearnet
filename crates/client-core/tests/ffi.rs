#![cfg(feature = "ffi")]

use bearnet_client_core::{ffi::*, MAX_PROFILE_SIZE};
use std::ptr::{null, null_mut};

fn profile() -> Vec<u8> {
    serde_json::json!({
        "format_version": 1,
        "profile_id": "00112233-4455-6677-8899-aabbccddeeff",
        "identity_private_key": "11".repeat(32),
        "server_public_key": "22".repeat(32),
        "udp_endpoint": "127.0.0.1:9",
        "tunnel_ips": ["10.88.0.2"],
        "mtu": 1280
    })
    .to_string()
    .into_bytes()
}

#[test]
fn invalid_buffers_and_profile_errors_are_bounded_and_numeric() {
    let mut handle = 99;
    let fixture = profile();
    unsafe {
        assert_eq!(
            bearnet_client_new(null(), 1, 0, &mut handle),
            INVALID_ARGUMENT
        );
        assert_eq!(handle, 0);
        assert_eq!(
            bearnet_client_new(fixture.as_ptr(), 0, 0, &mut handle),
            INVALID_ARGUMENT
        );
        assert_eq!(
            bearnet_client_new(fixture.as_ptr(), MAX_PROFILE_SIZE + 1, 0, &mut handle),
            INVALID_ARGUMENT
        );
        assert_eq!(
            bearnet_client_new(fixture.as_ptr(), fixture.len(), 0, null_mut()),
            INVALID_ARGUMENT
        );
        for invalid in [
            b"{\"identity_private_key\":\"test-private-key-canary\"}".as_slice(),
            &[0xff],
        ] {
            assert_eq!(
                bearnet_client_new(invalid.as_ptr(), invalid.len(), 0, &mut handle),
                INVALID_PROFILE
            );
            assert_eq!(handle, 0);
        }
        let mut expired: serde_json::Value = serde_json::from_slice(&fixture).unwrap();
        expired["expires_at"] = "2000-01-01T00:00:00Z".into();
        let expired = serde_json::to_vec(&expired).unwrap();
        assert_eq!(
            bearnet_client_new(expired.as_ptr(), expired.len(), 0, &mut handle),
            PROFILE_EXPIRED
        );
        assert_eq!(handle, 0);
    }
}

#[test]
fn stopped_and_freed_handles_cannot_be_used_again() {
    let fixture = profile();
    let mut handle = 0;
    let mut event = BearnetEvent::default();
    unsafe {
        assert_eq!(
            bearnet_client_new(fixture.as_ptr(), fixture.len(), 0, &mut handle),
            OK
        );
        assert_eq!(
            bearnet_client_write_ip(handle, fixture.as_ptr(), 1),
            INVALID_STATE
        );
        assert_eq!(
            bearnet_client_read_event(handle, &mut event, null_mut(), 1),
            INVALID_ARGUMENT
        );
    }
    assert_eq!(bearnet_client_start(handle), OK);
    assert_eq!(bearnet_client_start(handle), INVALID_STATE);
    assert_eq!(bearnet_client_stop(handle), OK);
    assert_eq!(bearnet_client_stop(handle), OK);
    assert_eq!(bearnet_client_network_changed(handle), INVALID_STATE);
    unsafe {
        assert_eq!(
            bearnet_client_read_event(handle, &mut event, null_mut(), 0),
            OK
        );
        assert_eq!((event.kind, event.state), (EVENT_STATE, CONNECTING));
        assert_eq!(
            bearnet_client_read_event(handle, &mut event, null_mut(), 0),
            OK
        );
        assert_eq!((event.kind, event.state), (EVENT_STATE, CLOSED));
    }
    assert_eq!(bearnet_client_free(handle), OK);
    assert_eq!(bearnet_client_free(handle), INVALID_HANDLE);
    assert_eq!(bearnet_client_start(handle), INVALID_HANDLE);
}

#[test]
fn concurrent_path_notifications_and_free_do_not_reuse_a_handle() {
    let fixture = profile();
    let mut handle = 0;
    assert_eq!(
        unsafe { bearnet_client_new(fixture.as_ptr(), fixture.len(), 0, &mut handle) },
        OK
    );
    assert_eq!(bearnet_client_start(handle), OK);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..256 {
                assert!(matches!(
                    bearnet_client_network_changed(handle),
                    OK | INVALID_HANDLE | INVALID_STATE
                ));
            }
        });
        assert_eq!(bearnet_client_free(handle), OK);
    });
    let mut new = 0;
    assert_eq!(
        unsafe { bearnet_client_new(fixture.as_ptr(), fixture.len(), 0, &mut new) },
        OK
    );
    assert_ne!(handle, new);
    assert_eq!(bearnet_client_free(new), OK);
}

#[test]
fn repeated_lifecycle_releases_handles_and_pending_connections() {
    let fixture = profile();
    let count = std::env::var("BEARNET_FFI_STRESS_COUNT")
        .map_or(64, |count| count.parse::<usize>().unwrap());
    for _ in 0..count {
        let mut handle = 0;
        assert_eq!(
            unsafe { bearnet_client_new(fixture.as_ptr(), fixture.len(), 0, &mut handle) },
            OK
        );
        assert_eq!(bearnet_client_start(handle), OK);
        assert_eq!(bearnet_client_stop(handle), OK);
        assert_eq!(bearnet_client_free(handle), OK);
    }
}

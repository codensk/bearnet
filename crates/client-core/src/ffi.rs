//! Polling C API for the macOS packet provider. See `include/bearnet_core.h`.

mod native_https;
mod worker;

use crate::{parse_profile, ProfileError, TransportMode, MAX_PROFILE_SIZE};
use std::{
    collections::HashMap,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use worker::{Client, Event};

const MAX_CLIENTS: usize = 16;
const MAX_PACKET: usize = 65_535;

pub type BearnetClient = u64;
pub const OK: u32 = 0;
pub const NO_EVENT: u32 = 1;
pub const INVALID_ARGUMENT: u32 = 2;
pub const INVALID_PROFILE: u32 = 3;
pub const PROFILE_EXPIRED: u32 = 4;
pub const UNSUPPORTED_MODE: u32 = 5;
pub const INVALID_HANDLE: u32 = 6;
pub const INVALID_STATE: u32 = 7;
pub const QUEUE_FULL: u32 = 8;
pub const BUFFER_TOO_SMALL: u32 = 9;
pub const INTERNAL_ERROR: u32 = 10;
pub const CONNECTION_FAILED: u32 = 11;

pub const EVENT_STATE: u32 = 1;
pub const EVENT_METRICS: u32 = 2;
pub const EVENT_PACKET: u32 = 3;

pub const CONNECTING: u32 = 1;
pub const UDP_ACTIVE: u32 = 2;
pub const HTTPS_ACTIVE: u32 = 3;
pub const RECONNECTING: u32 = 4;
pub const BLOCKED: u32 = 5;
pub const CLOSED: u32 = 6;
const NATIVE_HTTPS: u32 = 256;

#[derive(Default)]
#[repr(C)]
pub struct BearnetEvent {
    pub kind: u32,
    pub state: u32,
    pub status: u32,
    pub packet_length: u32,
    pub handshake_rtt_ns: u64,
    pub path_rtt_ns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_lost: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct BearnetQuota {
    pub available: u32,
    pub limited: u32,
    pub limit_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct BearnetWireEvent {
    pub id: u64,
    pub kind: u32,
    pub length: u32,
}

struct Registry {
    next: BearnetClient,
    clients: HashMap<BearnetClient, Arc<Client>>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            next: 1,
            clients: HashMap::new(),
        })
    })
}

fn with_client(handle: BearnetClient, action: impl FnOnce(&Client) -> u32) -> u32 {
    status(|| {
        let client = registry().lock().unwrap().clients.get(&handle).cloned();
        client.map_or(INVALID_HANDLE, |client| action(&client))
    })
}

fn status(action: impl FnOnce() -> u32) -> u32 {
    catch_unwind(AssertUnwindSafe(action)).unwrap_or(INTERNAL_ERROR)
}

fn profile_status(error: ProfileError) -> u32 {
    match error {
        ProfileError::ProfileExpired => PROFILE_EXPIRED,
        _ => INVALID_PROFILE,
    }
}

/// # Safety
/// `profile` must point to `length` readable bytes. The caller owns the buffer.
#[no_mangle]
pub unsafe extern "C" fn bearnet_profile_validate(profile: *const u8, length: usize) -> u32 {
    status(|| {
        if profile.is_null() || !(1..=MAX_PROFILE_SIZE).contains(&length) {
            return INVALID_ARGUMENT;
        }
        let bytes = unsafe { slice::from_raw_parts(profile, length) };
        parse_profile(bytes, None).map_or_else(profile_status, |_| OK)
    })
}

/// # Safety
/// `profile` must point to `length` readable bytes and `out` to one writable,
/// aligned handle, with no overlap. The caller owns both buffers.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_new(
    profile: *const u8,
    length: usize,
    mode: u32,
    out: *mut BearnetClient,
) -> u32 {
    status(|| {
        if out.is_null() || !out.is_aligned() {
            return INVALID_ARGUMENT;
        }
        unsafe { out.write(0) };
        if profile.is_null() || !(1..=MAX_PROFILE_SIZE).contains(&length) {
            return INVALID_ARGUMENT;
        }
        let mode_override = match mode & !NATIVE_HTTPS {
            0 => None,
            1 => Some(TransportMode::UdpOnly),
            2 => Some(TransportMode::HttpsOnly),
            3 => Some(TransportMode::Auto),
            _ => return INVALID_ARGUMENT,
        };
        let bytes = unsafe { slice::from_raw_parts(profile, length) };
        let (mut config, mtu) = match parse_profile(bytes, mode_override) {
            Ok(result) => result,
            Err(error) => return profile_status(error),
        };
        // Authenticated path probes run once a second. Give Auto a chance to switch
        // promptly when the active path stops returning probes and data.
        if config.mode == TransportMode::Auto {
            config.limits.idle_timeout = Duration::from_secs(10);
        }
        let mut registry = registry().lock().unwrap();
        if registry.clients.len() >= MAX_CLIENTS {
            return QUEUE_FULL;
        }
        let handle = registry.next;
        let Some(next) = handle.checked_add(1) else {
            return INTERNAL_ERROR;
        };
        registry.next = next;
        registry.clients.insert(
            handle,
            Arc::new(Client::new(config, mtu, mode & NATIVE_HTTPS != 0)),
        );
        unsafe { out.write(handle) };
        OK
    })
}

#[no_mangle]
pub extern "C" fn bearnet_client_start(handle: BearnetClient) -> u32 {
    with_client(handle, Client::start)
}

#[no_mangle]
pub extern "C" fn bearnet_client_stop(handle: BearnetClient) -> u32 {
    with_client(handle, Client::stop)
}

#[no_mangle]
pub extern "C" fn bearnet_client_network_changed(handle: BearnetClient) -> u32 {
    with_client(handle, Client::network_changed)
}

/// # Safety
/// `packet` must point to `length` readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_write_ip(
    handle: BearnetClient,
    packet: *const u8,
    length: usize,
) -> u32 {
    with_client(handle, |client| {
        if packet.is_null() || !(1..=MAX_PACKET).contains(&length) {
            return INVALID_ARGUMENT;
        }
        client.write_packet(unsafe { slice::from_raw_parts(packet, length) })
    })
}

/// # Safety
/// `out` must point to one writable, aligned event. A non-zero capacity requires
/// that `packet` point to that many writable bytes. The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_read_event(
    handle: BearnetClient,
    out: *mut BearnetEvent,
    packet: *mut u8,
    capacity: usize,
) -> u32 {
    unsafe {
        bearnet_client_read_event_with_quota(handle, out, packet, capacity, std::ptr::null_mut())
    }
}

/// # Safety
/// Same requirements as `bearnet_client_read_event`. A non-null `quota` must
/// point to one separate writable, aligned `BearnetQuota`.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_read_event_with_quota(
    handle: BearnetClient,
    out: *mut BearnetEvent,
    packet: *mut u8,
    capacity: usize,
    quota: *mut BearnetQuota,
) -> u32 {
    with_client(handle, |client| {
        if out.is_null()
            || !out.is_aligned()
            || !quota.is_aligned()
            || (packet.is_null() && capacity != 0)
        {
            return INVALID_ARGUMENT;
        }
        unsafe { out.write(BearnetEvent::default()) };
        if !quota.is_null() {
            unsafe { quota.write(BearnetQuota::default()) };
        }
        let (event, payload, result) = match client.read_event(capacity) {
            Event::None => return NO_EVENT,
            Event::State(state, code) => (
                BearnetEvent {
                    kind: EVENT_STATE,
                    state,
                    status: code,
                    ..Default::default()
                },
                None,
                OK,
            ),
            Event::Metrics(metrics) => {
                if let Some(usage) = metrics.quota.filter(|_| !quota.is_null()) {
                    unsafe {
                        quota.write(BearnetQuota {
                            available: 1,
                            limited: u32::from(usage.limit_bytes.is_some()),
                            limit_bytes: usage.limit_bytes.unwrap_or(0),
                            used_bytes: usage.used_bytes,
                        })
                    };
                }
                (
                    BearnetEvent {
                        kind: EVENT_METRICS,
                        handshake_rtt_ns: metrics
                            .handshake_rtt
                            .map_or(0, |rtt| rtt.as_nanos().try_into().unwrap_or(u64::MAX)),
                        path_rtt_ns: metrics
                            .path_rtt
                            .map_or(0, |rtt| rtt.as_nanos().try_into().unwrap_or(u64::MAX)),
                        bytes_in: metrics.bytes_in,
                        bytes_out: metrics.bytes_out,
                        packets_lost: metrics.packets_lost,
                        ..Default::default()
                    },
                    None,
                    OK,
                )
            }
            Event::Packet(bytes) => (
                BearnetEvent {
                    kind: EVENT_PACKET,
                    packet_length: bytes.len() as u32,
                    ..Default::default()
                },
                Some(bytes),
                OK,
            ),
            Event::BufferRequired(length) => (
                BearnetEvent {
                    kind: EVENT_PACKET,
                    packet_length: length as u32,
                    ..Default::default()
                },
                None,
                BUFFER_TOO_SMALL,
            ),
        };
        if let Some(bytes) = payload {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), packet, bytes.len()) };
        }
        unsafe { out.write(event) };
        result
    })
}

#[no_mangle]
pub extern "C" fn bearnet_client_free(handle: BearnetClient) -> u32 {
    status(|| {
        let client = registry().lock().unwrap().clients.remove(&handle);
        client.map_or(INVALID_HANDLE, |client| client.stop())
    })
}

/// # Safety
/// `out` must be aligned and writable. A nonzero capacity requires `frame` to
/// point to that many writable bytes. The buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_read_wire_event(
    handle: BearnetClient,
    out: *mut BearnetWireEvent,
    frame: *mut u8,
    capacity: usize,
) -> u32 {
    with_client(handle, |client| {
        if out.is_null() || !out.is_aligned() || (frame.is_null() && capacity != 0) {
            return INVALID_ARGUMENT;
        }
        unsafe { out.write(BearnetWireEvent::default()) };
        let Some(bridge) = &client.bridge else {
            return INVALID_STATE;
        };
        let event = match bridge.read(capacity) {
            Ok(Some(event)) => event,
            Ok(None) => return NO_EVENT,
            Err(status) => return status,
        };
        if !event.frame.is_empty() {
            unsafe { ptr::copy_nonoverlapping(event.frame.as_ptr(), frame, event.frame.len()) };
        }
        unsafe {
            out.write(BearnetWireEvent {
                id: event.id,
                kind: event.kind,
                length: event.frame.len() as u32,
            })
        };
        OK
    })
}

#[no_mangle]
pub extern "C" fn bearnet_client_wire_status(handle: BearnetClient, id: u64, status: u32) -> u32 {
    with_client(handle, |client| {
        client
            .bridge
            .as_ref()
            .map_or(INVALID_STATE, |bridge| bridge.update(id, status))
    })
}

/// # Safety
/// `frame` must point to `length` readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bearnet_client_receive_wire_frame(
    handle: BearnetClient,
    id: u64,
    frame: *const u8,
    length: usize,
) -> u32 {
    with_client(handle, |client| {
        if frame.is_null() || !(1..=crate::transport::MAX_DATAGRAM_LEN).contains(&length) {
            return INVALID_ARGUMENT;
        }
        let frame = unsafe { slice::from_raw_parts(frame, length) };
        client
            .bridge
            .as_ref()
            .map_or(INVALID_STATE, |bridge| bridge.receive(id, frame))
    })
}

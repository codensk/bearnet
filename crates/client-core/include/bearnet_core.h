#ifndef BEARNET_CORE_H
#define BEARNET_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t BearnetClient;

#define BEARNET_OK 0u
#define BEARNET_NO_EVENT 1u
#define BEARNET_INVALID_ARGUMENT 2u
#define BEARNET_INVALID_PROFILE 3u
#define BEARNET_PROFILE_EXPIRED 4u
#define BEARNET_UNSUPPORTED_MODE 5u
#define BEARNET_INVALID_HANDLE 6u
#define BEARNET_INVALID_STATE 7u
#define BEARNET_QUEUE_FULL 8u
#define BEARNET_BUFFER_TOO_SMALL 9u
#define BEARNET_INTERNAL_ERROR 10u
#define BEARNET_CONNECTION_FAILED 11u

#define BEARNET_MODE_PROFILE 0u
#define BEARNET_MODE_UDP_ONLY 1u
#define BEARNET_MODE_HTTPS_ONLY 2u
#define BEARNET_MODE_AUTO 3u
#define BEARNET_NATIVE_HTTPS 256u
#define BEARNET_MAX_PACKET_SIZE 65535u
#define BEARNET_MAX_WIRE_SIZE 65551u

#define BEARNET_WIRE_OPEN 1u
#define BEARNET_WIRE_SEND 2u
#define BEARNET_WIRE_CLOSE 3u
#define BEARNET_WIRE_READY 1u
#define BEARNET_WIRE_DISCONNECTED 2u
#define BEARNET_WIRE_BAD_PIN 3u
#define BEARNET_WIRE_BAD_UPGRADE 4u
#define BEARNET_WIRE_BAD_TLS 5u

typedef struct BearnetWireEvent {
    uint64_t id;
    uint32_t kind;
    uint32_t length;
} BearnetWireEvent;

uint32_t bearnet_client_read_wire_event(BearnetClient, BearnetWireEvent *, uint8_t *, size_t);
uint32_t bearnet_client_wire_status(BearnetClient, uint64_t id, uint32_t status);
uint32_t bearnet_client_receive_wire_frame(BearnetClient, uint64_t id, const uint8_t *, size_t);

#define BEARNET_EVENT_STATE 1u
#define BEARNET_EVENT_METRICS 2u
#define BEARNET_EVENT_PACKET 3u

#define BEARNET_STATE_CONNECTING 1u
#define BEARNET_STATE_UDP_ACTIVE 2u
#define BEARNET_STATE_HTTPS_ACTIVE 3u
#define BEARNET_STATE_RECONNECTING 4u
#define BEARNET_STATE_BLOCKED 5u
#define BEARNET_STATE_CLOSED 6u

typedef struct {
    uint32_t kind;
    uint32_t state;
    uint32_t status;
    uint32_t packet_length;
    uint64_t handshake_rtt_ns;
    uint64_t path_rtt_ns;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t packets_lost;
} BearnetEvent;

/* All functions are thread-safe. A handle can be started once. Releasing an
 * unknown, zero, or previously released handle returns BEARNET_INVALID_HANDLE.
 * Errors are numeric and contain no profile, endpoint, or credential data. */

/* Validates UTF-8 .bearnet JSON for any supported profile mode without
 * opening a connection. Borrows up to 1 MiB for this call only. */
uint32_t bearnet_profile_validate(const uint8_t *profile, size_t length);

/* Borrows profile (UTF-8 .bearnet JSON, 1 byte to 1 MiB) for this call only.
 * The caller supplies a separate writable, aligned out handle. Zero means no
 * handle. The profile's transport must be UDP unless explicitly overridden with
 * BEARNET_MODE_UDP_ONLY. HTTPS modes are reserved for the native adapter. */
uint32_t bearnet_client_new(const uint8_t *profile, size_t length, uint32_t mode, BearnetClient *out);
uint32_t bearnet_client_start(BearnetClient client);

/* Copies a packet of at most the configured MTU. BEARNET_QUEUE_FULL means it
 * was dropped locally. Packets are accepted after the UDP handshake completes. */
uint32_t bearnet_client_write_ip(BearnetClient client, const uint8_t *packet, size_t length);

/* The caller provides all storage. A nonzero capacity requires a packet
 * buffer of at least that many writable bytes, separate from the aligned out
 * event. Use NULL/0 to poll without receiving packets. BUFFER_TOO_SMALL sets
 * packet_length and leaves the packet queued. A zero RTT means unavailable.
 * Pending states precede metrics and packets. Historical states are bounded,
 * metrics are coalesced, and packets are cleared on disconnect or path change. */
uint32_t bearnet_client_read_event(BearnetClient client, BearnetEvent *out, uint8_t *packet, size_t capacity);

typedef struct {
    uint32_t available;
    uint32_t limited;
    uint64_t limit_bytes;
    uint64_t used_bytes;
} BearnetQuota;

/* The optional quota output is available on metrics events from servers
 * that report quota. The caller supplies separate aligned storage. */
uint32_t bearnet_client_read_event_with_quota(BearnetClient client, BearnetEvent *out, uint8_t *packet, size_t capacity, BearnetQuota *quota);

uint32_t bearnet_client_network_changed(BearnetClient client);

/* Stops the worker before returning. Stop is idempotent; free also stops the
 * worker and consumes the handle. Call on a queue that can wait for shutdown. */
uint32_t bearnet_client_stop(BearnetClient client);
uint32_t bearnet_client_free(BearnetClient client);

#ifdef __cplusplus
}
#endif
#endif

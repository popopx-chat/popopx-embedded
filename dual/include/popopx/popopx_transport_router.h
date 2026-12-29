/*
 * popopx_transport_router: dual-mode SMP/BLE Mesh router with a persistent
 * shared_msg_id outbox, automatic BLE downgrade, offline backlog replay and
 * shared_msg_id receive deduplication.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_TRANSPORT_ROUTER_H
#define POPOPX_TRANSPORT_ROUTER_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/hal.h"
#include "popopx/popopx_deduplicator.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/smp_bridge_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_ROUTER_OUTBOX_CAPACITY 32u
#define POPOPX_ROUTER_ACK_HISTORY_CAPACITY 32u
#define POPOPX_ROUTER_MAX_PAYLOAD_BYTES 512u
#define POPOPX_ROUTER_MAX_RECIPIENT_FP 64u
#define POPOPX_ROUTER_MAX_MTU 1024u
#define POPOPX_ROUTER_REASSEMBLY_MAX 2048u
#define POPOPX_ROUTER_MAX_RELAY_ADDRESS 512u
#define POPOPX_ROUTER_MAX_QUEUE_ID 512u
#define POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY 8u
#define POPOPX_ROUTER_STORAGE_KEY "popopx.outbox"
/* Worst case: 32 records (37 + 64 + 512 + 1061 route bytes each = 1674) +
 * 8 contact routes (6 + 64 + 512 + 32 + 512 = 1126 each) + 12 header/CRC =
 * 62588; rounded up to a 512-byte boundary. */
#define POPOPX_ROUTER_STORAGE_MAX 62976u

#define POPOPX_ROUTER_OK 0
#define POPOPX_ROUTER_ERR_ARG (-1)
#define POPOPX_ROUTER_ERR_FULL (-2)
#define POPOPX_ROUTER_ERR_NOT_FOUND (-3)
#define POPOPX_ROUTER_ERR_STORAGE (-4)
#define POPOPX_ROUTER_ERR_FORMAT (-5)

/* PENDING = queued, no link accepted it yet.
 * BLE_SENT = sent over BLE Mesh fallback (single check).
 * BRIDGED  = accepted by SMP (single check).
 * DELIVERED = acknowledged by BRIDGED_ACK, legacy BLE_ACK or SMP ack
 * (double check). */
typedef enum popopx_outbox_status {
    POPOPX_OUTBOX_PENDING = 0,
    POPOPX_OUTBOX_BLE_SENT = 1,
    POPOPX_OUTBOX_BRIDGED = 2,
    POPOPX_OUTBOX_DELIVERED = 3
} popopx_outbox_status;

#define POPOPX_OUTBOX_FLAG_BLE_SENT 0x01u
#define POPOPX_OUTBOX_FLAG_SMP_SENT 0x02u
#define POPOPX_OUTBOX_FLAG_SMP_ROUTE 0x04u
#define POPOPX_OUTBOX_FLAG_LORA_SENT 0x08u

/* Offline fallback transport selection bits (0 defaults to BLE only). */
#define POPOPX_OFFLINE_FALLBACK_BLE 0x01u
#define POPOPX_OFFLINE_FALLBACK_LORA 0x02u

typedef enum popopx_smp_route_mode {
    POPOPX_SMP_MODE_GATEWAY_V1 = 0x01,
    POPOPX_SMP_MODE_PUBLIC_BRIDGE_V2 = 0x02,
    POPOPX_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1 = 0x03
} popopx_smp_route_mode;

#define POPOPX_SMP_ROUTE_GATEWAY_V1 POPOPX_SMP_MODE_GATEWAY_V1
#define POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2 POPOPX_SMP_MODE_PUBLIC_BRIDGE_V2
#define POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_NATIVE_V1 \
    POPOPX_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1
#define POPOPX_ROUTER_SMP_MODE_GATEWAY_V1 0x01u
#define POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2 0x02u
#define POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1 0x03u

typedef struct popopx_router_smp_route {
    uint8_t mode; /* popopx_smp_route_mode; PUBLIC_BRIDGE_V2 uses direct relay */
    const char *relay_address;
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    const char *queue_id; /* optional */
} popopx_router_smp_route;
typedef popopx_router_smp_route popopx_router_smp_route_t;

typedef struct popopx_contact_route {
    uint8_t used;
    uint8_t smp_mode;
    char recipient_fp[POPOPX_ROUTER_MAX_RECIPIENT_FP + 1];
    size_t recipient_fp_len;
    char relay_address[POPOPX_ROUTER_MAX_RELAY_ADDRESS + 1];
    size_t relay_address_len;
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    char queue_id[POPOPX_ROUTER_MAX_QUEUE_ID + 1];
    size_t queue_id_len;
} popopx_contact_route;

typedef struct popopx_outbox_record {
    uint8_t used;
    uint8_t status; /* popopx_outbox_status */
    uint8_t flags;  /* POPOPX_OUTBOX_FLAG_* */
    uint8_t id[16];
    char id_hex[33];
    uint8_t has_recipient;
    uint8_t smp_mode; /* popopx_smp_route_mode captured for this record */
    uint8_t has_public_route;
    char relay_address[POPOPX_ROUTER_MAX_RELAY_ADDRESS + 1];
    size_t relay_address_len;
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    char queue_id[POPOPX_ROUTER_MAX_QUEUE_ID + 1];
    size_t queue_id_len;
    uint8_t recipient_id[8];
    char recipient_fp[POPOPX_ROUTER_MAX_RECIPIENT_FP + 1];
    size_t recipient_fp_len;
    uint8_t payload[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    size_t payload_len;
    uint64_t sent_at_wall_ms;
    uint32_t smp_tx_count;
    uint32_t ble_tx_count;
    /* Runtime-only scheduling state (not persisted). */
    uint64_t last_smp_attempt_ms;
    uint64_t last_smp_ms;
    uint64_t last_ble_attempt_ms;
    uint64_t last_ble_ms;
    uint8_t has_smp_attempt;
    uint8_t has_smp_sent;
    uint8_t has_ble_attempt;
    uint8_t has_ble_sent;
    uint64_t last_lora_attempt_ms;
    uint64_t last_lora_ms;
    uint8_t has_lora_attempt;
    uint8_t has_lora_sent;
    uint32_t lora_tx_count;
    uint64_t enqueue_seq; /* runtime eviction order, not persisted */
} popopx_outbox_record;

typedef struct popopx_transport_router_config {
    uint64_t smp_ack_timeout_ms;    /* 0 -> 3000 */
    uint64_t ble_ack_timeout_ms;    /* 0 -> 5000 (reserved for ack tracking) */
    uint64_t smp_retry_interval_ms; /* 0 -> 3000 */
    uint64_t ble_retry_interval_ms; /* 0 -> 5000 */
    uint64_t dedup_max_age_ms;      /* 0 -> 7 days */
    uint32_t ble_max_retries;       /* additional BLE transmits after first */
    uint8_t hop_ttl;                /* 0 -> 5; clamped 1..7 */
    uint16_t mtu;                   /* 0 -> 512; clamped 44..1024 */
    /* Max payload bytes of a fragment packet (13-byte fragment header +
     * chunk). 0 selects mtu - 30, so a full fragment packet with sender and
     * recipient is at most mtu bytes (headered like PopopxMeshKit). */
    uint16_t fragment_payload_bytes;
    /* Local 8-byte Mesh peer ID. All zero selects "POPOPX01". */
    uint8_t sender_id[8];
    /* Static X25519 private key used to open inbound phone-native 61-byte
     * MESH_BRIDGE carriers (0x42). All zero disables native inbound
     * unsealing; legacy JSON MESSAGE envelopes remain supported. */
    uint8_t node_private_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    /* Offline fallback transports (POPOPX_OFFLINE_FALLBACK_*). 0 keeps the
     * legacy BLE-only downgrade behavior. */
    uint8_t offline_fallback;
} popopx_transport_router_config;

typedef enum popopx_transport_router_source {
    POPOPX_ROUTER_SOURCE_BLE = 0,
    POPOPX_ROUTER_SOURCE_SMP = 1,
    POPOPX_ROUTER_SOURCE_LORA = 2
} popopx_transport_router_source;

typedef struct popopx_transport_router_message {
    char id[POPOPX_MESH_ENVELOPE_ID_MAX + 1];
    size_t id_len;
    uint8_t id_bytes[16];
    uint8_t has_128bit_id;
    uint8_t sender_id[8];
    uint8_t recipient_id[8];
    uint8_t has_recipient;
    popopx_transport_router_source source;
    const uint8_t *payload;
    size_t payload_len;
    uint64_t sent_at;
} popopx_transport_router_message;

typedef struct popopx_transport_router_callbacks {
    void (*on_message)(void *ctx, const popopx_transport_router_message *msg);
    void (*on_status)(void *ctx, const popopx_outbox_record *rec,
                      uint8_t old_status);
} popopx_transport_router_callbacks;

typedef struct popopx_transport_router {
    popopx_hal hal;
    popopx_transport_router_config cfg;
    popopx_transport_router_callbacks cb;
    void *cb_ctx;
    popopx_dedup dedup;
    popopx_outbox_record outbox[POPOPX_ROUTER_OUTBOX_CAPACITY];
    /* Runtime-only IDs of records already delivered; keeps late duplicate
     * SMP ACKs idempotent after clear_delivered() or slot reuse. */
    uint8_t delivered_history[POPOPX_ROUTER_ACK_HISTORY_CAPACITY][16];
    uint8_t delivered_history_count;
    uint8_t delivered_history_next;
    popopx_contact_route contact_routes[POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY];
    popopx_mesh_assembler assembler;
    uint32_t fallback_counter;
    uint64_t outbox_seq;
    int last_persist_error;
    uint8_t reassembly_buf[POPOPX_ROUTER_REASSEMBLY_MAX];
    uint8_t io_scratch[POPOPX_ROUTER_STORAGE_MAX];
    uint8_t env_scratch[POPOPX_MESH_ENVELOPE_JSON_MAX + 256u];
    uint8_t frame_scratch[POPOPX_MESH_ENVELOPE_JSON_MAX + 256u];
    /* Large decode/encode workspaces live in the router object (normally
     * heap-allocated) instead of on the caller's task stack. Callers must
     * serialize access to a router instance and must not re-enter inbound
     * ingest from within a callback. */
    popopx_mesh_envelope env_work_in;
    popopx_mesh_envelope env_work_out;
    popopx_mesh_packet packet_work;
    popopx_mesh_packet fragment_work;
    uint8_t fragment_payload[POPOPX_ROUTER_MAX_MTU + 4u];
    /* Workspaces for phone-native 61-byte MESH_BRIDGE inbound carriers. */
    uint8_t bridge_cipher[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT];
    uint8_t bridge_plain[POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT + 1u];
    uint8_t bridge_sender_pub[POPOPX_SMP_BRIDGE_KEY_LEN];
} popopx_transport_router;

void popopx_transport_router_config_default(popopx_transport_router_config *cfg);

/*
 * Loads the persistent outbox (if storage is present) and initializes the
 * deduplicator and fragment assembler. Returns POPOPX_ROUTER_OK,
 * POPOPX_ROUTER_ERR_ARG, POPOPX_ROUTER_ERR_STORAGE or
 * POPOPX_ROUTER_ERR_FORMAT when the stored blob fails CRC/format validation.
 */
int popopx_transport_router_init(popopx_transport_router *router, const popopx_hal *hal,
                       const popopx_transport_router_config *cfg,
                       const popopx_transport_router_callbacks *callbacks, void *cb_ctx);
void popopx_transport_router_deinit(popopx_transport_router *router);

/*
 * Unified send entry point. Generates a globally unique 128-bit shared_msg_id,
 * appends a PENDING record to the persistent outbox and immediately routes:
 *   online + recipient or valid public route -> SMP (BRIDGED), preferring
 *       MsgType 0x02 when PUBLIC_BRIDGE_V2 is configured (legacy carrier) or
 *       PUBLIC_BRIDGE_NATIVE_V1 (phone-native 61-byte carrier); on failure ->
 *       BLE fallback with no delay
 *   offline / broadcast -> BLE Mesh frame(s) (BLE_SENT)
 * Returns POPOPX_ROUTER_OK when queued (even if immediate transmission failed
 * and popopx_transport_router_tick() must retry), or a negative error.
 */
int popopx_send_message(popopx_transport_router *router, const char *recipient_fp,
                        const uint8_t *payload, size_t len,
                        uint8_t out_shared_msg_id[16]);

/*
 * Same as popopx_send_message() but with an explicit route for this send.
 * When route is NULL the contact route registered with set_route() (if any)
 * is used; otherwise GATEWAY_V1 is used. A public bridge route (V2 or
 * native V1) is captured
 * into the outbox record and persisted, so restarts/retries keep the target
 * relay address, recipient key and optional queue id.
 */
int popopx_send_message_with_route(popopx_transport_router *router,
                                   const char *recipient_fp,
                                   const popopx_router_smp_route *route,
                                   const uint8_t *payload, size_t len,
                                   uint8_t out_shared_msg_id[16]);

/* Registers/updates or removes a persistent per-contact SMP route. */
int popopx_transport_router_set_route(popopx_transport_router *router,
                                      const char *recipient_fp,
                                      const popopx_router_smp_route *route);
int popopx_transport_router_clear_route(popopx_transport_router *router,
                                        const char *recipient_fp);
const popopx_contact_route *popopx_transport_router_find_route(
    const popopx_transport_router *router, const char *recipient_fp);

/* Ingest one BLE Mesh wire frame (unpadded or padded, raw or fragment). */
int popopx_transport_router_on_ble_frame(popopx_transport_router *router, const uint8_t *frame,
                               size_t len);
/* Ingest one decrypted SMP envelope JSON payload. */
int popopx_transport_router_on_smp_data(popopx_transport_router *router, const uint8_t *data,
                              size_t len);
/* Ingest one popopx_lora_bridge frame (MESSAGE envelope or ACK) received from
 * the external LoRa bridge. Inbound messages are acknowledged over LoRa and,
 * when a BLE link is available, with a 0x33 BRIDGED_ACK as well. */
int popopx_transport_router_on_lora_frame(popopx_transport_router *router,
                                          const uint8_t *frame, size_t len);
/* SMP acknowledgement for a queued shared_msg_id (hex string). A late
 * duplicate ACK for an already delivered id (including one whose outbox
 * record was cleared or reclaimed) is idempotent and returns OK. */
int popopx_transport_router_on_smp_ack(popopx_transport_router *router, const char *shared_msg_id);
/* Periodic pump: SMP replay of the backlog, BLE downgrade/retransmission. */
void popopx_transport_router_tick(popopx_transport_router *router);

size_t popopx_transport_router_outbox_count(const popopx_transport_router *router);
size_t popopx_transport_router_in_flight_fragments(const popopx_transport_router *router);
const popopx_outbox_record *popopx_transport_router_find_id(const popopx_transport_router *router,
                                                  const uint8_t id[16]);
const popopx_outbox_record *popopx_transport_router_find_hex(const popopx_transport_router *router,
                                                   const char *id_hex);
int popopx_transport_router_clear_delivered(popopx_transport_router *router);
const char *popopx_transport_router_status_name(uint8_t status);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_TRANSPORT_ROUTER_H */

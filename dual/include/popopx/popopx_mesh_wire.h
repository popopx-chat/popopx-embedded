/*
 * PopopxMeshKit wire-compatible codec: packets, padding, fragments, control
 * frames, sorted-key JSON envelopes, and a bounded fragment assembler.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_MESH_WIRE_H
#define POPOPX_MESH_WIRE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Status codes ------------------------------------------------------ */

#define POPOPX_MESH_OK 0
#define POPOPX_MESH_ERR_ARG (-1)
#define POPOPX_MESH_ERR_BUFFER (-2)
#define POPOPX_MESH_ERR_FORMAT (-3)
#define POPOPX_MESH_ERR_RANGE (-4)
#define POPOPX_MESH_ERR_STATE (-5)
#define POPOPX_MESH_ERR_NOT_FOUND (-6)
#define POPOPX_MESH_ERR_NOMEM (-7)

/* ---- Packet constants -------------------------------------------------- */

#define POPOPX_MESH_PACKET_VERSION 1u
#define POPOPX_MESH_HEADER_BYTES 14u
#define POPOPX_MESH_SENDER_BYTES 8u
#define POPOPX_MESH_RECIPIENT_BYTES 8u
#define POPOPX_MESH_SIGNATURE_BYTES 64u
#define POPOPX_MESH_PACKET_ID_BYTES 16u
#define POPOPX_MESH_MAX_PAYLOAD 65535u
#define POPOPX_MESH_FLAG_RECIPIENT 0x01u
#define POPOPX_MESH_FLAG_SIGNATURE 0x02u

#define POPOPX_MESH_HOP_TTL_MIN 1u
#define POPOPX_MESH_HOP_TTL_MAX 7u
#define POPOPX_MESH_HOP_TTL_DEFAULT 5u

#define POPOPX_MESH_DEFAULT_MTU 512u
#define POPOPX_MESH_DEFAULT_FRAGMENT_SIZE 469u
#define POPOPX_MESH_FRAGMENT_HEADER_BYTES 13u
#define POPOPX_MESH_FRAGMENT_MAX_TOTAL 10000u
#define POPOPX_MESH_DEFAULT_FRAGMENT_LIFETIME_MS 30000u
#define POPOPX_MESH_DEFAULT_MAX_IN_FLIGHT 128u
#define POPOPX_MESH_DEFAULT_MAX_REASSEMBLED_BYTES 2048u

typedef enum popopx_mesh_type {
    POPOPX_MESH_TYPE_ANNOUNCE = 0x01,
    POPOPX_MESH_TYPE_MESSAGE = 0x02,
    POPOPX_MESH_TYPE_LEAVE = 0x03,
    POPOPX_MESH_TYPE_NOISE_HANDSHAKE = 0x10,
    POPOPX_MESH_TYPE_NOISE_ENCRYPTED = 0x11,
    POPOPX_MESH_TYPE_FRAGMENT = 0x20,
    POPOPX_MESH_TYPE_PING = 0x26,
    POPOPX_MESH_TYPE_PONG = 0x27,
    POPOPX_MESH_TYPE_PAIRING_REQUEST = 0x30,
    POPOPX_MESH_TYPE_PAIRING_ACK = 0x31,
    POPOPX_MESH_TYPE_DELIVERY_ACK = 0x32,
    POPOPX_MESH_TYPE_BRIDGED_ACK = 0x33,
    POPOPX_MESH_TYPE_REVERSE_BEACON_REGISTRATION = 0x34,
    POPOPX_MESH_TYPE_REVERSE_BEACON_GRANT = 0x35,
    POPOPX_MESH_TYPE_REVERSE_BEACON_NACK = 0x36,
    POPOPX_MESH_TYPE_MESH_IDENTITY = 0x37,
    POPOPX_MESH_TYPE_GROUP_STATE = 0x40,
    POPOPX_MESH_TYPE_GROUP_MESSAGE = 0x41,
    POPOPX_MESH_TYPE_MESH_BRIDGE = 0x42
} popopx_mesh_type;

typedef struct popopx_mesh_packet {
    uint8_t version;
    uint8_t type;
    uint8_t ttl;
    uint64_t timestamp;
    uint8_t flags;
    uint8_t sender_id[POPOPX_MESH_SENDER_BYTES];
    uint8_t has_recipient;
    uint8_t recipient_id[POPOPX_MESH_RECIPIENT_BYTES];
    uint8_t has_signature;
    uint8_t signature[POPOPX_MESH_SIGNATURE_BYTES];
    const uint8_t *payload;
    size_t payload_length;
} popopx_mesh_packet;

size_t popopx_mesh_optimal_block_size(size_t size);
int popopx_mesh_pad(const uint8_t *in, size_t in_len, size_t target_size,
                    uint8_t *out, size_t out_cap, size_t *out_len);
size_t popopx_mesh_unpad_len(const uint8_t *in, size_t in_len);

int popopx_mesh_packet_encode(const popopx_mesh_packet *pkt, int padded,
                              uint8_t *out, size_t out_cap, size_t *out_len);
int popopx_mesh_packet_decode_exact(const uint8_t *data, size_t len,
                                    popopx_mesh_packet *out);
int popopx_mesh_packet_decode(const uint8_t *data, size_t len,
                              popopx_mesh_packet *out);
int popopx_mesh_packet_id(const popopx_mesh_packet *pkt,
                          uint8_t out[POPOPX_MESH_PACKET_ID_BYTES]);
int popopx_mesh_packet_is_broadcast(const popopx_mesh_packet *pkt);

/* ---- Fragments --------------------------------------------------------- */

typedef struct popopx_mesh_fragment_header {
    uint64_t sender;
    uint64_t fragment_id;
    uint16_t index;
    uint16_t total;
    uint8_t original_type;
    const uint8_t *data;
    size_t data_len;
    int is_broadcast;
} popopx_mesh_fragment_header;

int popopx_mesh_fragment_header_parse(const popopx_mesh_packet *pkt,
                                      popopx_mesh_fragment_header *out);

int popopx_mesh_fragmenter_count(const popopx_mesh_packet *src,
                                 size_t max_payload_bytes,
                                 size_t *out_count);
int popopx_mesh_fragmenter_make(const popopx_mesh_packet *src,
                                const uint8_t fragment_id[8],
                                size_t max_payload_bytes, size_t index,
                                uint8_t *payload_buf, size_t payload_cap,
                                popopx_mesh_packet *out_pkt,
                                size_t *out_payload_len);

typedef struct popopx_mesh_chunk popopx_mesh_chunk;

typedef struct popopx_mesh_assembly {
    int in_use;
    uint64_t sender;
    uint64_t fragment_id;
    uint16_t total;
    uint8_t original_type;
    uint64_t started_ms;
    size_t held_bytes;
    size_t chunk_count;
    popopx_mesh_chunk *chunks;
} popopx_mesh_assembly;

#define POPOPX_MESH_ASSEMBLER_MAX_STREAMS 128u

typedef struct popopx_mesh_assembler {
    popopx_mesh_assembly streams[POPOPX_MESH_ASSEMBLER_MAX_STREAMS];
    size_t in_flight;
    size_t max_in_flight;
    size_t max_reassembled_bytes;
    uint64_t lifetime_ms;
} popopx_mesh_assembler;

typedef enum popopx_mesh_append_kind {
    POPOPX_MESH_APPEND_NOT_FRAGMENT = 0,
    POPOPX_MESH_APPEND_STORED = 1,
    POPOPX_MESH_APPEND_COMPLETE = 2,
    POPOPX_MESH_APPEND_REJECTED = 3
} popopx_mesh_append_kind;

typedef enum popopx_mesh_rejection {
    POPOPX_MESH_REJECT_NONE = 0,
    POPOPX_MESH_REJECT_MALFORMED_HEADER = 1,
    POPOPX_MESH_REJECT_TOO_MANY_IN_FLIGHT = 2,
    POPOPX_MESH_REJECT_OVERSIZED = 3,
    POPOPX_MESH_REJECT_EXPIRED = 4
} popopx_mesh_rejection;

typedef struct popopx_mesh_assembler_outcome {
    popopx_mesh_append_kind kind;
    popopx_mesh_rejection rejection;
    size_t projected_bytes;
    size_t limit_bytes;
    uint64_t sender;
    uint64_t fragment_id;
    uint8_t original_type;
    size_t data_len;
} popopx_mesh_assembler_outcome;

/* Zero lifetime_ms / max_in_flight / max_reassembled_bytes select defaults. */
void popopx_mesh_assembler_init(popopx_mesh_assembler *a, uint64_t lifetime_ms,
                                size_t max_in_flight,
                                size_t max_reassembled_bytes);
void popopx_mesh_assembler_destroy(popopx_mesh_assembler *a);
/*
 * On completion the ordered payload is copied into complete_out (which must
 * hold at least max_reassembled_bytes bytes). If it does not fit,
 * POPOPX_MESH_ERR_BUFFER is returned and the stream stays intact so a caller
 * can retry with a larger buffer. The function returns POPOPX_MESH_OK when
 * the outcome was computed, or an argument/allocator error.
 */
int popopx_mesh_assembler_append(popopx_mesh_assembler *a,
                                 const popopx_mesh_packet *pkt,
                                 uint64_t now_ms, uint8_t *complete_out,
                                 size_t complete_cap, size_t *complete_len,
                                 popopx_mesh_assembler_outcome *out);
size_t popopx_mesh_assembler_prune(popopx_mesh_assembler *a, uint64_t now_ms);
size_t popopx_mesh_assembler_in_flight(const popopx_mesh_assembler *a);

/* ---- Control frames ---------------------------------------------------- */

#define POPOPX_MESH_CONTROL_MAX_ACK_ARG 128u
#define POPOPX_MESH_CONTROL_MAX_REG_ARG 8192u
#define POPOPX_MESH_CONTROL_MAX_GRANT_ARG 4096u
#define POPOPX_MESH_CONTROL_MAX_NACK_ARG 1024u

typedef enum popopx_mesh_control_kind {
    POPOPX_MESH_CONTROL_NONE = 0,
    POPOPX_MESH_CONTROL_PAIRING_REQUEST = 1,
    POPOPX_MESH_CONTROL_PAIRING_ACK = 2,
    POPOPX_MESH_CONTROL_DELIVERY_ACK = 3,
    POPOPX_MESH_CONTROL_BRIDGED_ACK = 4,
    POPOPX_MESH_CONTROL_REVERSE_BEACON_REGISTRATION = 5,
    POPOPX_MESH_CONTROL_REVERSE_BEACON_GRANT = 6,
    POPOPX_MESH_CONTROL_REVERSE_BEACON_NACK = 7,
    POPOPX_MESH_CONTROL_MESH_IDENTITY = 8
} popopx_mesh_control_kind;

typedef struct popopx_mesh_control_frame {
    popopx_mesh_control_kind kind;
    uint8_t message_type;
    const uint8_t *argument;
    size_t argument_len;
    /* PairingAck keeps the original 64-hex case; MeshIdentity is lowercased. */
    char canonical[65];
    size_t canonical_len;
} popopx_mesh_control_frame;

int popopx_mesh_control_parse(const uint8_t *text, size_t len,
                              popopx_mesh_control_frame *out);

/* ---- Sorted-key JSON envelope ------------------------------------------ */

#define POPOPX_MESH_ENVELOPE_ID_MAX 256u
#define POPOPX_MESH_ENVELOPE_BODY_MAX 2048u
#define POPOPX_MESH_ENVELOPE_FIELD_MAX 512u
#define POPOPX_MESH_ENVELOPE_CIPHERTEXT_MAX 4096u
#define POPOPX_MESH_ENVELOPE_JSON_MAX 8192u

typedef enum popopx_mesh_envelope_kind {
    POPOPX_MESH_ENVELOPE_TEXT = 0,
    POPOPX_MESH_ENVELOPE_CONTROL = 1
} popopx_mesh_envelope_kind;

typedef enum popopx_mesh_payload_kind {
    POPOPX_MESH_PAYLOAD_TEXT = 0,
    POPOPX_MESH_PAYLOAD_CONTROL = 1,
    POPOPX_MESH_PAYLOAD_BINARY = 2,
    POPOPX_MESH_PAYLOAD_FILE = 3,
    POPOPX_MESH_PAYLOAD_MEDIA = 4
} popopx_mesh_payload_kind;

typedef struct popopx_mesh_smp_header {
    int has_queue_id;
    char queue_id[POPOPX_MESH_ENVELOPE_FIELD_MAX + 1];
    size_t queue_id_len;
    char recipient_key[POPOPX_MESH_ENVELOPE_FIELD_MAX + 1];
    size_t recipient_key_len;
    char relay_address[POPOPX_MESH_ENVELOPE_FIELD_MAX + 1];
    size_t relay_address_len;
} popopx_mesh_smp_header;

typedef struct popopx_mesh_smp_bridge {
    uint8_t ciphertext[POPOPX_MESH_ENVELOPE_CIPHERTEXT_MAX];
    size_t ciphertext_len;
    uint8_t payload_kind;
    int has_recipient_mesh_fp;
    char recipient_mesh_fp[POPOPX_MESH_ENVELOPE_FIELD_MAX + 1];
    size_t recipient_mesh_fp_len;
    int has_shared_msg_id;
    char shared_msg_id[POPOPX_MESH_ENVELOPE_FIELD_MAX + 1];
    size_t shared_msg_id_len;
    popopx_mesh_smp_header smp_header;
} popopx_mesh_smp_bridge;

typedef struct popopx_mesh_envelope {
    char id[POPOPX_MESH_ENVELOPE_ID_MAX + 1];
    size_t id_len;
    uint64_t sent_at;
    uint8_t kind;
    uint8_t body[POPOPX_MESH_ENVELOPE_BODY_MAX];
    size_t body_len;
    int32_t hop_ttl;
    char packet_id[POPOPX_MESH_ENVELOPE_ID_MAX + 1];
    size_t packet_id_len;
    int local_mesh_only;
    int has_smp_bridge;
    popopx_mesh_smp_bridge smp_bridge;
} popopx_mesh_envelope;

void popopx_mesh_envelope_init(popopx_mesh_envelope *env);
int popopx_mesh_envelope_encode(const popopx_mesh_envelope *env, uint8_t *out,
                                size_t out_cap, size_t *out_len);
int popopx_mesh_envelope_decode(const uint8_t *json, size_t len,
                                popopx_mesh_envelope *out);

/* Standard Base64 helpers (with '+', '/', '='), exposed for tests/callers. */
int popopx_mesh_base64_encode(const uint8_t *in, size_t in_len, char *out,
                              size_t out_cap, size_t *out_len);
int popopx_mesh_base64_decode(const char *in, size_t in_len, uint8_t *out,
                              size_t out_cap, size_t *out_len);

/* ---- Reverse beacon wire prefixes (opaque blind relay contract) -------- */

#define POPOPX_MESH_REVERSE_WIRE_PREFIX "PPXREV1:"
#define POPOPX_MESH_REVERSE_REG_PREFIX "PPXREV1_REG:"
#define POPOPX_MESH_REVERSE_REG_ACK_PREFIX "PPXREV1_REG_ACK:"
#define POPOPX_MESH_REVERSE_REG_NACK_PREFIX "PPXREV1_REG_NACK:"
#define POPOPX_MESH_REVERSE_ACK_PREFIX "PPXREV1_ACK:"

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_MESH_WIRE_H */

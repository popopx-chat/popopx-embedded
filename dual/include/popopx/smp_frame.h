/*
 * Pure C SMP frame codec shared by the ESP32 HAL and host tests.
 *
 * This is a custom SMP framing layer ("PXSM"), not the native SimpleX SMP
 * wire protocol. Every integer field on the wire is big-endian.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_SMP_FRAME_H
#define POPOPX_SMP_FRAME_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/smp_bridge_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_SMP_MAGIC "PXSM"
#define POPOPX_SMP_MAGIC_LEN 4u
#define POPOPX_SMP_VERSION 0x01u
#define POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE 0x01u
#define POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE 0x02u
#define POPOPX_SMP_MSG_TYPE_ACK 0x81u

#define SMP_FRAME_SEND_PUBLIC_BRIDGE POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE

#define POPOPX_SMP_MAX_RECIPIENT_LEN 256u
#define POPOPX_SMP_MAX_PAYLOAD_LEN 16384u
#define POPOPX_SMP_MAX_SHARED_MSG_ID_LEN 256u
#define POPOPX_SMP_MAX_RELAY_ADDRESS_LEN 512u
#define POPOPX_SMP_MAX_QUEUE_ID_LEN 512u
#define POPOPX_SMP_FLAG_NATIVE_BRIDGE 0x0001u
#define POPOPX_SMP_MAX_PUBLIC_BRIDGE_NATIVE_BLOB_LEN \
    POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT
#define POPOPX_SMP_MAX_PUBLIC_BRIDGE_NATIVE_MESSAGE_ID \
    POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID

#define POPOPX_SMP_HEADER_LEN 16u
#define POPOPX_SMP_CRC_LEN 4u
#define POPOPX_SMP_FRAME_OVERHEAD \
    (POPOPX_SMP_HEADER_LEN + POPOPX_SMP_CRC_LEN)

#define POPOPX_SMP_MAX_SEND_BODY_LEN                                   \
    (2u + POPOPX_SMP_MAX_RECIPIENT_LEN + POPOPX_SMP_MAX_PAYLOAD_LEN)
#define POPOPX_SMP_MAX_SEND_FRAME_LEN \
    (POPOPX_SMP_FRAME_OVERHEAD + POPOPX_SMP_MAX_SEND_BODY_LEN)
#define POPOPX_SMP_MIN_SEND_BODY_LEN (2u + 1u + 1u)

#define POPOPX_SMP_MAX_ACK_BODY_LEN \
    (2u + POPOPX_SMP_MAX_SHARED_MSG_ID_LEN)
#define POPOPX_SMP_MAX_ACK_FRAME_LEN \
    (POPOPX_SMP_FRAME_OVERHEAD + POPOPX_SMP_MAX_ACK_BODY_LEN)
#define POPOPX_SMP_MIN_ACK_BODY_LEN (2u + 1u)

#define POPOPX_SMP_MAX_PUBLIC_BRIDGE_BLOB_LEN                        \
    (POPOPX_SMP_BRIDGE_OVERHEAD + POPOPX_SMP_MAX_PAYLOAD_LEN)
#define POPOPX_SMP_MAX_PUBLIC_BRIDGE_BODY_LEN                              \
    (2u + POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + POPOPX_SMP_BRIDGE_KEY_LEN +   \
     2u + POPOPX_SMP_MAX_QUEUE_ID_LEN + POPOPX_SMP_MAX_PUBLIC_BRIDGE_BLOB_LEN)
#define POPOPX_SMP_MIN_PUBLIC_BRIDGE_BODY_LEN                              \
    (2u + 1u + POPOPX_SMP_BRIDGE_KEY_LEN + 2u + 0u +                       \
     POPOPX_SMP_BRIDGE_OVERHEAD + 1u)
#define POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN \
    (POPOPX_SMP_FRAME_OVERHEAD + POPOPX_SMP_MAX_PUBLIC_BRIDGE_BODY_LEN)

#define POPOPX_SMP_OK 0
#define POPOPX_SMP_ERR_ARG (-1)
#define POPOPX_SMP_ERR_BUFFER (-2)
#define POPOPX_SMP_ERR_FORMAT (-3)
#define POPOPX_SMP_ERR_CRC (-4)
#define POPOPX_SMP_ERR_TOO_LARGE (-5)
#define POPOPX_SMP_ERR_CRYPTO (-6)

#define POPOPX_SMP_ACK_STATUS_OK 0u

/*
 * Fixed 16-byte header layout shared by every message type:
 *   0..3   magic "PXSM"
 *   4      version (0x01)
 *   5      msg_type (0x01 SEND_ENVELOPE, 0x02 SEND_PUBLIC_BRIDGE, 0x81 ACK)
 *   6..7   flags (u16 BE; 0, or 0x0001 on SEND_PUBLIC_BRIDGE for the
 *          phone-native 61-byte carrier extension)
 *   8..11  payload_len (u32 BE; body length, excludes header and trailer)
 *   12..15 header_crc32 (u32 BE over header bytes 0..11)
 *
 * Bodies:
 *   SEND_ENVELOPE (0x01):
 *     recipient_len (u16 BE, 1..256) || recipient_fp || envelope_json
 *   SEND_PUBLIC_BRIDGE (0x02), flags = 0 (legacy carrier):
 *     relay_len (u16 BE, 1..512) || relay_address ||
 *     recipient_key[32] || queue_len (u16 BE, 0..512) || queue_id ||
 *     encrypted_blob[payload_len - fields]
 *   SEND_PUBLIC_BRIDGE (0x02), flags = 0x0001 (phone-native carrier):
 *     relay_len (u16 BE, 1..512) || relay_address ||
 *     recipient_key[32] || queue_len (u16 BE, 0..512) || queue_id ||
 *     message_id_len (u16 BE, 1..128) || message_id ||
 *     encrypted_blob[61..2048]
 *   ACK (0x81):
 *     status (u16 BE) || shared_msg_id (1..256)
 *
 * Legacy encrypted_blob is the 60-byte-overhead carrier produced by
 * popopx_smp_bridge_seal():
 *   ephemeral_pk[32] || nonce[12] || ciphertext[N] || tag[16]
 * Native encrypted_blob is the 61-byte-overhead phone-compatible carrier
 * produced by popopx_smp_bridge_native_seal():
 *   version(0x01) || sender_pub[32] || nonce[12] || ciphertext[N] || tag[16]
 *
 * Trailer:
 *   frame_crc32 (u32 BE over header + body)
 */
typedef struct popopx_smp_header {
    uint8_t version;
    uint8_t msg_type;
    uint16_t flags;
    uint32_t payload_len;
    uint32_t header_crc32;
} popopx_smp_header;

typedef struct popopx_smp_ack_frame {
    uint16_t status;
    size_t shared_msg_id_len;
    char shared_msg_id[POPOPX_SMP_MAX_SHARED_MSG_ID_LEN + 1u];
} popopx_smp_ack_frame;

typedef enum popopx_smp_public_bridge_carrier {
    POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_LEGACY = 0,
    POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1 = 1
} popopx_smp_public_bridge_carrier;

typedef struct popopx_smp_public_bridge_target {
    const char *relay_address;
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    const char *queue_id;
    /* Zero/default selects the legacy 60-byte carrier; NATIVE_V1 selects the
     * phone-compatible 61-byte carrier and requires sender_private_key plus
     * message_id (trimmed 1..128 bytes). */
    uint8_t carrier;
    const uint8_t *sender_private_key;
    const char *message_id;
} popopx_smp_public_bridge_target_t;

typedef struct popopx_smp_public_bridge_frame {
    size_t relay_address_len;
    char relay_address[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 1u];
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    size_t queue_id_len;
    char queue_id[POPOPX_SMP_MAX_QUEUE_ID_LEN + 1u];
    uint8_t carrier;
    size_t message_id_len;
    char message_id[POPOPX_SMP_MAX_PUBLIC_BRIDGE_NATIVE_MESSAGE_ID + 1u];
    const uint8_t *encrypted_blob;
    size_t encrypted_blob_len;
} popopx_smp_public_bridge_frame;

/* CRC-32/IEEE (same polynomial as zlib/PECS persisted-record CRC). */
uint32_t popopx_smp_crc32(const void *data, size_t len);

/*
 * Parses and validates the 16-byte header: magic, version, known msg_type,
 * zero flags, header CRC32, and type-specific payload_len bounds. header_len
 * is the number of available bytes; it must be at least HEADER_LEN.
 */
int popopx_smp_header_decode(const uint8_t *header, size_t header_len,
                             popopx_smp_header *out);

/* Total wire length for a decoded header, or 0 if the header is invalid. */
size_t popopx_smp_header_frame_len(const popopx_smp_header *header);

/*
 * Encodes a SEND_ENVELOPE frame. recipient_fp must be a non-empty C string of
 * 1..256 bytes; envelope_json must be 1..16384 bytes. The output buffer must
 * hold POPOPX_SMP_FRAME_OVERHEAD + 2 + recipient_len + envelope_json_len
 * bytes. Returns POPOPX_SMP_ERR_BUFFER without writing when out_cap is too
 * small.
 */
int popopx_smp_encode_send_frame(const char *recipient_fp,
                                 const uint8_t *envelope_json,
                                 size_t envelope_json_len,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len);

/* Encodes an ACK frame carrying status, shared_msg_id and both CRC32s. */
int popopx_smp_encode_ack_frame(uint16_t status, const char *shared_msg_id,
                                uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Validates and decodes an ACK frame. Rejects truncated/oversized frames,
 * bad magic/version/type, header/frame CRC32 mismatches, and a shared_msg_id
 * outside 1..256 bytes. shared_msg_id is always NUL-terminated on success.
 */
int popopx_smp_decode_ack_frame(const uint8_t *frame, size_t frame_len,
                                popopx_smp_ack_frame *out);

/*
 * Encodes a SEND_PUBLIC_BRIDGE frame: seals envelope_json with
 * popopx_smp_bridge_seal() (legacy carrier, default) or
 * popopx_smp_bridge_native_seal() (phone-native carrier when
 * target->carrier == POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1), then writes
 * the target fields and sealed blob into a single MsgType 0x02 frame.
 *
 * target->relay_address is required (1..512 bytes). target->recipient_key is
 * required and must be non-zero. target->queue_id is optional (NULL or empty
 * means length 0; max 512 bytes). envelope_json must be 1..16384 bytes for
 * the legacy carrier and 1..1987 bytes for the native carrier. Native mode
 * also requires target->sender_private_key (non-zero) and target->message_id
 * (non-empty after trimming whitespace, max 128 bytes).
 */
int popopx_smp_encode_public_bridge_frame(
    const popopx_smp_public_bridge_target_t *target,
    const uint8_t *envelope_json, size_t envelope_json_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Validates a SEND_PUBLIC_BRIDGE frame (header, flags, lengths, CRC32) and
 * returns views of its target fields, optional native message_id, carrier
 * mode and sealed blob. The encrypted_blob pointer aliases frame.
 */
int popopx_smp_decode_public_bridge_frame(const uint8_t *frame,
                                          size_t frame_len,
                                          popopx_smp_public_bridge_frame *out);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_SMP_FRAME_H */

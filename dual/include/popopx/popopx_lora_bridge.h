/*
 * popopx_lora_bridge: framed transport for an external LoRa (Meshtastic)
 * UART/SPI bridge node used as an offline fallback when Wi-Fi/SMP is down.
 *
 * Frame layout (big-endian length/CRC):
 *   magic "PLB1"[4] || type[1] || payload_len[2] || payload[N] ||
 *   crc32[4] (over magic..payload)
 * Maximum frame is 233 bytes to match a Meshtastic text payload budget.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_LORA_BRIDGE_H
#define POPOPX_LORA_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_LORA_HEADER_LEN 7u
#define POPOPX_LORA_CRC_LEN 4u
#define POPOPX_LORA_OVERHEAD (POPOPX_LORA_HEADER_LEN + POPOPX_LORA_CRC_LEN)
#define POPOPX_LORA_MAX_FRAME 233u
#define POPOPX_LORA_MAX_PAYLOAD (POPOPX_LORA_MAX_FRAME - POPOPX_LORA_OVERHEAD)
#define POPOPX_LORA_MAX_ID 128u

#define POPOPX_LORA_TYPE_MESSAGE 0x01u
#define POPOPX_LORA_TYPE_ACK 0x02u
#define POPOPX_LORA_TYPE_PING 0x03u
#define POPOPX_LORA_TYPE_PONG 0x04u

#define POPOPX_LORA_OK 0
#define POPOPX_LORA_ERR_ARG (-1)
#define POPOPX_LORA_ERR_BUFFER (-2)
#define POPOPX_LORA_ERR_FORMAT (-3)
#define POPOPX_LORA_ERR_CRC (-4)
#define POPOPX_LORA_ERR_TOO_LARGE (-5)

int popopx_lora_frame_encode(uint8_t type, const uint8_t *payload,
                             size_t payload_len, uint8_t *out, size_t out_cap,
                             size_t *out_len);
int popopx_lora_frame_decode(const uint8_t *frame, size_t frame_len,
                             uint8_t *out_type, const uint8_t **out_payload,
                             size_t *out_payload_len);
/* Convenience helpers: ACK payload is the raw shared_msg_id ASCII (<=128). */
int popopx_lora_encode_ack(const char *shared_msg_id, uint8_t *out,
                           size_t out_cap, size_t *out_len);
int popopx_lora_decode_ack(const uint8_t *payload, size_t payload_len,
                           char out_id[POPOPX_LORA_MAX_ID + 1u],
                           size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_LORA_BRIDGE_H */

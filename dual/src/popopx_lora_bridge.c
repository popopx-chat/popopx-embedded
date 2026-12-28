/*
 * popopx_lora_bridge implementation.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_lora_bridge.h"

#include <string.h>

static uint32_t lora_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int b;

    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static void lora_st32be(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

static uint32_t lora_ld32be(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

int popopx_lora_frame_encode(uint8_t type, const uint8_t *payload,
                             size_t payload_len, uint8_t *out, size_t out_cap,
                             size_t *out_len)
{
    size_t total;
    uint32_t crc;

    if (!out || !out_len || (payload_len > 0u && !payload))
        return POPOPX_LORA_ERR_ARG;
    if (payload_len > POPOPX_LORA_MAX_PAYLOAD)
        return POPOPX_LORA_ERR_TOO_LARGE;
    total = POPOPX_LORA_OVERHEAD + payload_len;
    if (out_cap < total)
        return POPOPX_LORA_ERR_BUFFER;
    out[0] = 'P';
    out[1] = 'L';
    out[2] = 'B';
    out[3] = '1';
    out[4] = type;
    out[5] = (uint8_t)(payload_len >> 8);
    out[6] = (uint8_t)(payload_len & 0xFFu);
    if (payload_len > 0u)
        memcpy(out + POPOPX_LORA_HEADER_LEN, payload, payload_len);
    crc = lora_crc32(out, POPOPX_LORA_HEADER_LEN + payload_len);
    lora_st32be(out + POPOPX_LORA_HEADER_LEN + payload_len, crc);
    *out_len = total;
    return POPOPX_LORA_OK;
}

int popopx_lora_frame_decode(const uint8_t *frame, size_t frame_len,
                             uint8_t *out_type, const uint8_t **out_payload,
                             size_t *out_payload_len)
{
    size_t payload_len;
    uint32_t stored;
    uint32_t calc;

    if (!frame || !out_type || !out_payload || !out_payload_len)
        return POPOPX_LORA_ERR_ARG;
    *out_payload = NULL;
    *out_payload_len = 0;
    if (frame_len < POPOPX_LORA_OVERHEAD)
        return POPOPX_LORA_ERR_FORMAT;
    if (frame[0] != 'P' || frame[1] != 'L' || frame[2] != 'B' ||
        frame[3] != '1')
        return POPOPX_LORA_ERR_FORMAT;
    payload_len = ((size_t)frame[5] << 8) | (size_t)frame[6];
    if (payload_len > POPOPX_LORA_MAX_PAYLOAD ||
        frame_len != POPOPX_LORA_OVERHEAD + payload_len)
        return POPOPX_LORA_ERR_FORMAT;
    stored = lora_ld32be(frame + POPOPX_LORA_HEADER_LEN + payload_len);
    calc = lora_crc32(frame, POPOPX_LORA_HEADER_LEN + payload_len);
    if (stored != calc)
        return POPOPX_LORA_ERR_CRC;
    *out_type = frame[4];
    *out_payload = frame + POPOPX_LORA_HEADER_LEN;
    *out_payload_len = payload_len;
    return POPOPX_LORA_OK;
}

int popopx_lora_encode_ack(const char *shared_msg_id, uint8_t *out,
                           size_t out_cap, size_t *out_len)
{
    size_t id_len;

    if (!shared_msg_id || !out || !out_len)
        return POPOPX_LORA_ERR_ARG;
    id_len = strlen(shared_msg_id);
    if (id_len == 0u || id_len > POPOPX_LORA_MAX_ID)
        return POPOPX_LORA_ERR_ARG;
    return popopx_lora_frame_encode(POPOPX_LORA_TYPE_ACK,
                                    (const uint8_t *)shared_msg_id, id_len,
                                    out, out_cap, out_len);
}

int popopx_lora_decode_ack(const uint8_t *payload, size_t payload_len,
                           char out_id[POPOPX_LORA_MAX_ID + 1u],
                           size_t *out_len)
{
    size_t i;

    if (!payload || !out_id || !out_len)
        return POPOPX_LORA_ERR_ARG;
    if (payload_len == 0u || payload_len > POPOPX_LORA_MAX_ID)
        return POPOPX_LORA_ERR_FORMAT;
    for (i = 0; i < payload_len; i++) {
        if (payload[i] < 0x21u || payload[i] > 0x7Eu)
            return POPOPX_LORA_ERR_FORMAT;
    }
    memcpy(out_id, payload, payload_len);
    out_id[payload_len] = '\0';
    *out_len = payload_len;
    return POPOPX_LORA_OK;
}

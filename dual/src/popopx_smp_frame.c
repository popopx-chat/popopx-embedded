/*
 * Pure C SMP frame codec ("PXSM", unified 16-byte header).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/smp_frame.h"

#include <string.h>

static uint16_t smp_ld16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t smp_ld32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void smp_st16be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void smp_st32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int smp_bounded_strlen(const char *s, size_t max_len, size_t *out_len)
{
    const char *nul;

    if (!s || !out_len)
        return POPOPX_SMP_ERR_ARG;
    nul = (const char *)memchr(s, '\0', max_len + 1u);
    if (!nul)
        return POPOPX_SMP_ERR_ARG;
    *out_len = (size_t)(nul - s);
    return POPOPX_SMP_OK;
}

static int smp_is_zero_key(const uint8_t *key, size_t len)
{
    uint8_t acc = 0u;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= key[i];
    return acc == 0u;
}

static int smp_payload_len_valid(uint8_t msg_type, uint32_t payload_len)
{
    switch (msg_type) {
    case POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE:
        return payload_len >= POPOPX_SMP_MIN_SEND_BODY_LEN &&
               payload_len <= POPOPX_SMP_MAX_SEND_BODY_LEN;
    case POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE:
        return payload_len >= POPOPX_SMP_MIN_PUBLIC_BRIDGE_BODY_LEN &&
               payload_len <= POPOPX_SMP_MAX_PUBLIC_BRIDGE_BODY_LEN;
    case POPOPX_SMP_MSG_TYPE_ACK:
        return payload_len >= POPOPX_SMP_MIN_ACK_BODY_LEN &&
               payload_len <= POPOPX_SMP_MAX_ACK_BODY_LEN;
    default:
        return 0;
    }
}

uint32_t popopx_smp_crc32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int k;

    for (i = 0; i < len; i++) {
        crc ^= p[i];
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^
                  (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
    return crc ^ 0xFFFFFFFFu;
}

static void smp_write_header(uint8_t *out, uint8_t msg_type,
                             uint32_t payload_len)
{
    memcpy(out, POPOPX_SMP_MAGIC, POPOPX_SMP_MAGIC_LEN);
    out[4] = POPOPX_SMP_VERSION;
    out[5] = msg_type;
    out[6] = 0u;
    out[7] = 0u;
    smp_st32be(out + 8, payload_len);
    smp_st32be(out + 12, popopx_smp_crc32(out, 12u));
}

int popopx_smp_header_decode(const uint8_t *header, size_t header_len,
                             popopx_smp_header *out)
{
    popopx_smp_header h;
    uint32_t stored_crc;

    if (!header || !out)
        return POPOPX_SMP_ERR_ARG;
    if (header_len < POPOPX_SMP_HEADER_LEN)
        return POPOPX_SMP_ERR_FORMAT;
    if (memcmp(header, POPOPX_SMP_MAGIC, POPOPX_SMP_MAGIC_LEN) != 0)
        return POPOPX_SMP_ERR_FORMAT;
    if (header[4] != POPOPX_SMP_VERSION)
        return POPOPX_SMP_ERR_FORMAT;
    if (header[5] != POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE &&
        header[5] != POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE &&
        header[5] != POPOPX_SMP_MSG_TYPE_ACK)
        return POPOPX_SMP_ERR_FORMAT;
    {
        uint16_t flags = smp_ld16be(header + 6);
        if (flags != 0u &&
            !(header[5] == POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE &&
              flags == POPOPX_SMP_FLAG_NATIVE_BRIDGE))
            return POPOPX_SMP_ERR_FORMAT;
    }
    stored_crc = smp_ld32be(header + 12);
    if (stored_crc != popopx_smp_crc32(header, 12u))
        return POPOPX_SMP_ERR_CRC;

    memset(&h, 0, sizeof(h));
    h.version = header[4];
    h.msg_type = header[5];
    h.flags = smp_ld16be(header + 6);
    h.payload_len = smp_ld32be(header + 8);
    h.header_crc32 = stored_crc;
    if (!smp_payload_len_valid(h.msg_type, h.payload_len))
        return POPOPX_SMP_ERR_FORMAT;
    *out = h;
    return POPOPX_SMP_OK;
}

size_t popopx_smp_header_frame_len(const popopx_smp_header *header)
{
    size_t total;

    if (!header)
        return 0;
    if (!smp_payload_len_valid(header->msg_type, header->payload_len))
        return 0;
    total = (size_t)POPOPX_SMP_HEADER_LEN + (size_t)header->payload_len +
            (size_t)POPOPX_SMP_CRC_LEN;
    if (total > POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN)
        return 0;
    return total;
}

static int smp_verify_frame(const uint8_t *frame, size_t frame_len,
                            const popopx_smp_header *header)
{
    size_t expected;
    uint32_t stored_crc;

    expected = popopx_smp_header_frame_len(header);
    if (expected == 0 || frame_len != expected)
        return POPOPX_SMP_ERR_FORMAT;
    stored_crc = smp_ld32be(frame + expected - POPOPX_SMP_CRC_LEN);
    if (stored_crc != popopx_smp_crc32(frame, expected - POPOPX_SMP_CRC_LEN))
        return POPOPX_SMP_ERR_CRC;
    return POPOPX_SMP_OK;
}

int popopx_smp_encode_send_frame(const char *recipient_fp,
                                 const uint8_t *envelope_json,
                                 size_t envelope_json_len,
                                 uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t recipient_len = 0;
    size_t body_len;
    size_t total;
    uint8_t *p;
    int rc;

    if (!out_len)
        return POPOPX_SMP_ERR_ARG;
    *out_len = 0;
    if (!recipient_fp || !envelope_json || !out)
        return POPOPX_SMP_ERR_ARG;
    rc = smp_bounded_strlen(recipient_fp, POPOPX_SMP_MAX_RECIPIENT_LEN,
                            &recipient_len);
    if (rc != POPOPX_SMP_OK)
        return POPOPX_SMP_ERR_ARG;
    if (recipient_len == 0 ||
        recipient_len > POPOPX_SMP_MAX_RECIPIENT_LEN)
        return POPOPX_SMP_ERR_ARG;
    if (envelope_json_len == 0)
        return POPOPX_SMP_ERR_ARG;
    if (envelope_json_len > POPOPX_SMP_MAX_PAYLOAD_LEN)
        return POPOPX_SMP_ERR_TOO_LARGE;
    body_len = 2u + recipient_len + envelope_json_len;
    total = (size_t)POPOPX_SMP_FRAME_OVERHEAD + body_len;
    if (out_cap < total)
        return POPOPX_SMP_ERR_BUFFER;

    smp_write_header(out, POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE,
                     (uint32_t)body_len);
    p = out + POPOPX_SMP_HEADER_LEN;
    smp_st16be(p, (uint16_t)recipient_len);
    p += 2u;
    memcpy(p, recipient_fp, recipient_len);
    p += recipient_len;
    memcpy(p, envelope_json, envelope_json_len);
    smp_st32be(out + POPOPX_SMP_HEADER_LEN + body_len,
               popopx_smp_crc32(out,
                                POPOPX_SMP_HEADER_LEN + body_len));
    *out_len = total;
    return POPOPX_SMP_OK;
}

int popopx_smp_encode_ack_frame(uint16_t status, const char *shared_msg_id,
                                uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t id_len = 0;
    size_t body_len;
    size_t total;
    int rc;

    if (!out_len)
        return POPOPX_SMP_ERR_ARG;
    *out_len = 0;
    if (!shared_msg_id || !out)
        return POPOPX_SMP_ERR_ARG;
    rc = smp_bounded_strlen(shared_msg_id,
                            POPOPX_SMP_MAX_SHARED_MSG_ID_LEN, &id_len);
    if (rc != POPOPX_SMP_OK)
        return POPOPX_SMP_ERR_ARG;
    if (id_len == 0 || id_len > POPOPX_SMP_MAX_SHARED_MSG_ID_LEN)
        return POPOPX_SMP_ERR_ARG;
    body_len = 2u + id_len;
    total = (size_t)POPOPX_SMP_FRAME_OVERHEAD + body_len;
    if (out_cap < total)
        return POPOPX_SMP_ERR_BUFFER;

    smp_write_header(out, POPOPX_SMP_MSG_TYPE_ACK, (uint32_t)body_len);
    smp_st16be(out + POPOPX_SMP_HEADER_LEN, status);
    memcpy(out + POPOPX_SMP_HEADER_LEN + 2u, shared_msg_id, id_len);
    smp_st32be(out + POPOPX_SMP_HEADER_LEN + body_len,
               popopx_smp_crc32(out,
                                POPOPX_SMP_HEADER_LEN + body_len));
    *out_len = total;
    return POPOPX_SMP_OK;
}

int popopx_smp_decode_ack_frame(const uint8_t *frame, size_t frame_len,
                                popopx_smp_ack_frame *out)
{
    popopx_smp_header h;
    size_t expected;
    size_t id_len;
    int rc;

    if (!frame || !out)
        return POPOPX_SMP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (frame_len <
        POPOPX_SMP_FRAME_OVERHEAD + POPOPX_SMP_MIN_ACK_BODY_LEN)
        return POPOPX_SMP_ERR_FORMAT;
    rc = popopx_smp_header_decode(frame, frame_len, &h);
    if (rc != POPOPX_SMP_OK)
        return rc;
    if (h.msg_type != POPOPX_SMP_MSG_TYPE_ACK)
        return POPOPX_SMP_ERR_FORMAT;
    expected = popopx_smp_header_frame_len(&h);
    if (expected == 0 || frame_len != expected)
        return POPOPX_SMP_ERR_FORMAT;
    rc = smp_verify_frame(frame, frame_len, &h);
    if (rc != POPOPX_SMP_OK)
        return rc;
    id_len = (size_t)h.payload_len - 2u;
    out->status = smp_ld16be(frame + POPOPX_SMP_HEADER_LEN);
    out->shared_msg_id_len = id_len;
    memcpy(out->shared_msg_id, frame + POPOPX_SMP_HEADER_LEN + 2u, id_len);
    out->shared_msg_id[id_len] = '\0';
    return POPOPX_SMP_OK;
}

int popopx_smp_encode_public_bridge_frame(
    const popopx_smp_public_bridge_target_t *target,
    const uint8_t *envelope_json, size_t envelope_json_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t relay_len = 0;
    size_t queue_len = 0;
    size_t blob_len = 0;
    size_t expected_blob_len;
    size_t body_len;
    size_t total;
    size_t blob_offset;
    uint8_t *p;
    int rc;
    int native_mode = 0;
    char message_id[POPOPX_SMP_MAX_PUBLIC_BRIDGE_NATIVE_MESSAGE_ID + 1u];
    size_t message_id_len = 0;
    uint16_t flags = 0u;

    if (!out_len)
        return POPOPX_SMP_ERR_ARG;
    *out_len = 0;
    if (!target || !envelope_json || !out)
        return POPOPX_SMP_ERR_ARG;
    if (target->carrier != POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_LEGACY &&
        target->carrier != POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1)
        return POPOPX_SMP_ERR_ARG;
    native_mode =
        target->carrier == POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1;
    rc = smp_bounded_strlen(target->relay_address,
                            POPOPX_SMP_MAX_RELAY_ADDRESS_LEN, &relay_len);
    if (rc != POPOPX_SMP_OK)
        return POPOPX_SMP_ERR_ARG;
    if (relay_len == 0 ||
        relay_len > POPOPX_SMP_MAX_RELAY_ADDRESS_LEN)
        return POPOPX_SMP_ERR_ARG;
    if (smp_is_zero_key(target->recipient_key,
                        POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_ERR_ARG;
    if (target->queue_id) {
        rc = smp_bounded_strlen(target->queue_id,
                                POPOPX_SMP_MAX_QUEUE_ID_LEN, &queue_len);
        if (rc != POPOPX_SMP_OK)
            return POPOPX_SMP_ERR_ARG;
    }
    if (envelope_json_len == 0)
        return POPOPX_SMP_ERR_ARG;
    if (native_mode) {
        if (!target->sender_private_key || !target->message_id ||
            smp_is_zero_key(target->sender_private_key,
                            POPOPX_SMP_BRIDGE_KEY_LEN))
            return POPOPX_SMP_ERR_ARG;
        rc = popopx_smp_bridge_native_normalize_message_id(
            target->message_id, message_id, &message_id_len);
        if (rc != POPOPX_SMP_BRIDGE_OK)
            return POPOPX_SMP_ERR_ARG;
        if (envelope_json_len >
            POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT)
            return POPOPX_SMP_ERR_TOO_LARGE;
        expected_blob_len =
            POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + envelope_json_len;
        body_len = 2u + relay_len + (size_t)POPOPX_SMP_BRIDGE_KEY_LEN +
                   2u + queue_len + 2u + message_id_len +
                   expected_blob_len;
        flags = (uint16_t)POPOPX_SMP_FLAG_NATIVE_BRIDGE;
    } else {
        if (envelope_json_len > POPOPX_SMP_MAX_PAYLOAD_LEN)
            return POPOPX_SMP_ERR_TOO_LARGE;
        expected_blob_len =
            (size_t)POPOPX_SMP_BRIDGE_OVERHEAD + envelope_json_len;
        body_len = 2u + relay_len + (size_t)POPOPX_SMP_BRIDGE_KEY_LEN +
                   2u + queue_len + expected_blob_len;
    }
    total = (size_t)POPOPX_SMP_FRAME_OVERHEAD + body_len;
    if (out_cap < total)
        return POPOPX_SMP_ERR_BUFFER;

    smp_write_header(out, POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE,
                     (uint32_t)body_len);
    smp_st16be(out + 6u, flags);
    smp_st32be(out + 12u, popopx_smp_crc32(out, 12u));
    p = out + POPOPX_SMP_HEADER_LEN;
    smp_st16be(p, (uint16_t)relay_len);
    p += 2u;
    memcpy(p, target->relay_address, relay_len);
    p += relay_len;
    memcpy(p, target->recipient_key, POPOPX_SMP_BRIDGE_KEY_LEN);
    p += POPOPX_SMP_BRIDGE_KEY_LEN;
    smp_st16be(p, (uint16_t)queue_len);
    p += 2u;
    if (queue_len > 0) {
        memcpy(p, target->queue_id, queue_len);
        p += queue_len;
    }
    if (native_mode) {
        smp_st16be(p, (uint16_t)message_id_len);
        p += 2u;
        memcpy(p, message_id, message_id_len);
        p += message_id_len;
    }
    blob_offset = (size_t)(p - out);
    if (native_mode) {
        rc = popopx_smp_bridge_native_seal(
            target->sender_private_key, target->recipient_key, message_id,
            envelope_json, envelope_json_len, p, out_cap - blob_offset,
            &blob_len);
    } else {
        rc = popopx_smp_bridge_seal(target->recipient_key, envelope_json,
                                    envelope_json_len, p,
                                    out_cap - blob_offset, &blob_len);
    }
    if (rc == POPOPX_SMP_BRIDGE_ERR_TOO_LARGE)
        return POPOPX_SMP_ERR_TOO_LARGE;
    if (rc == POPOPX_SMP_BRIDGE_ERR_BUFFER)
        return POPOPX_SMP_ERR_BUFFER;
    if (rc == POPOPX_SMP_BRIDGE_ERR_ARG)
        return POPOPX_SMP_ERR_ARG;
    if (rc != POPOPX_SMP_BRIDGE_OK || blob_len != expected_blob_len)
        return POPOPX_SMP_ERR_CRYPTO;
    smp_st32be(out + POPOPX_SMP_HEADER_LEN + body_len,
               popopx_smp_crc32(out,
                                POPOPX_SMP_HEADER_LEN + body_len));
    *out_len = total;
    return POPOPX_SMP_OK;
}

int popopx_smp_decode_public_bridge_frame(
    const uint8_t *frame, size_t frame_len,
    popopx_smp_public_bridge_frame *out)
{
    popopx_smp_header h;
    size_t pos;
    size_t end;
    size_t relay_len;
    size_t queue_len;
    size_t blob_len;
    int rc;
    int native_mode;

    if (!frame || !out)
        return POPOPX_SMP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (frame_len <
        POPOPX_SMP_FRAME_OVERHEAD + POPOPX_SMP_MIN_PUBLIC_BRIDGE_BODY_LEN)
        return POPOPX_SMP_ERR_FORMAT;
    rc = popopx_smp_header_decode(frame, frame_len, &h);
    if (rc != POPOPX_SMP_OK)
        return rc;
    if (h.msg_type != POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE)
        return POPOPX_SMP_ERR_FORMAT;
    if (h.flags != 0u && h.flags != POPOPX_SMP_FLAG_NATIVE_BRIDGE)
        return POPOPX_SMP_ERR_FORMAT;
    native_mode = h.flags == POPOPX_SMP_FLAG_NATIVE_BRIDGE;
    rc = smp_verify_frame(frame, frame_len, &h);
    if (rc != POPOPX_SMP_OK)
        return rc;

    pos = POPOPX_SMP_HEADER_LEN;
    end = frame_len - POPOPX_SMP_CRC_LEN;
    if (end - pos < 2u)
        return POPOPX_SMP_ERR_FORMAT;
    relay_len = smp_ld16be(frame + pos);
    pos += 2u;
    if (relay_len == 0 ||
        relay_len > POPOPX_SMP_MAX_RELAY_ADDRESS_LEN ||
        end - pos < relay_len)
        return POPOPX_SMP_ERR_FORMAT;
    if (memchr(frame + pos, '\0', relay_len) != NULL)
        return POPOPX_SMP_ERR_FORMAT;
    memcpy(out->relay_address, frame + pos, relay_len);
    out->relay_address[relay_len] = '\0';
    out->relay_address_len = relay_len;
    pos += relay_len;

    if (end - pos < POPOPX_SMP_BRIDGE_KEY_LEN)
        return POPOPX_SMP_ERR_FORMAT;
    memcpy(out->recipient_key, frame + pos,
           POPOPX_SMP_BRIDGE_KEY_LEN);
    if (smp_is_zero_key(out->recipient_key,
                        POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_ERR_FORMAT;
    pos += POPOPX_SMP_BRIDGE_KEY_LEN;

    if (end - pos < 2u)
        return POPOPX_SMP_ERR_FORMAT;
    queue_len = smp_ld16be(frame + pos);
    pos += 2u;
    if (queue_len > POPOPX_SMP_MAX_QUEUE_ID_LEN ||
        end - pos < queue_len)
        return POPOPX_SMP_ERR_FORMAT;
    if (queue_len > 0 &&
        memchr(frame + pos, '\0', queue_len) != NULL)
        return POPOPX_SMP_ERR_FORMAT;
    if (queue_len > 0) {
        memcpy(out->queue_id, frame + pos, queue_len);
        pos += queue_len;
    }
    out->queue_id[queue_len] = '\0';
    out->queue_id_len = queue_len;

    if (native_mode) {
        size_t id_len;
        if (end - pos < 2u)
            return POPOPX_SMP_ERR_FORMAT;
        id_len = smp_ld16be(frame + pos);
        pos += 2u;
        if (id_len == 0 ||
            id_len > POPOPX_SMP_MAX_PUBLIC_BRIDGE_NATIVE_MESSAGE_ID ||
            end - pos < id_len)
            return POPOPX_SMP_ERR_FORMAT;
        if (memchr(frame + pos, '\0', id_len) != NULL)
            return POPOPX_SMP_ERR_FORMAT;
        memcpy(out->message_id, frame + pos, id_len);
        out->message_id[id_len] = '\0';
        out->message_id_len = id_len;
        pos += id_len;
        out->carrier = POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1;
    } else {
        out->carrier = POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_LEGACY;
    }

    blob_len = end - pos;
    if (native_mode) {
        if (blob_len < POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + 1u ||
            blob_len > POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT)
            return POPOPX_SMP_ERR_FORMAT;
    } else {
        if (blob_len < POPOPX_SMP_BRIDGE_OVERHEAD + 1u ||
            blob_len > POPOPX_SMP_MAX_PUBLIC_BRIDGE_BLOB_LEN)
            return POPOPX_SMP_ERR_FORMAT;
    }
    out->encrypted_blob = frame + pos;
    out->encrypted_blob_len = blob_len;
    return POPOPX_SMP_OK;
}

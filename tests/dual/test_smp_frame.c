/*
 * Host tests for the 16-byte-header SMP frame codec (SEND 0x01, ACK 0x81,
 * SEND_PUBLIC_BRIDGE 0x02) and X25519/HKDF/ChaCha20-Poly1305 bridge crypto.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "popopx/smp_bridge_crypto.h"
#include "popopx/smp_frame.h"

static void put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int build_raw_frame(uint8_t type, const uint8_t *body, size_t body_len,
                           uint8_t *out, size_t cap, size_t *out_len)
{
    size_t total = POPOPX_SMP_FRAME_OVERHEAD + body_len;
    if (!out || !out_len || cap < total)
        return -1;
    memcpy(out, POPOPX_SMP_MAGIC, POPOPX_SMP_MAGIC_LEN);
    out[4] = POPOPX_SMP_VERSION;
    out[5] = type;
    out[6] = 0;
    out[7] = 0;
    put32be(out + 8, (uint32_t)body_len);
    put32be(out + 12, popopx_smp_crc32(out, 12u));
    if (body_len > 0)
        memcpy(out + POPOPX_SMP_HEADER_LEN, body, body_len);
    put32be(out + POPOPX_SMP_HEADER_LEN + body_len,
            popopx_smp_crc32(out, POPOPX_SMP_HEADER_LEN + body_len));
    *out_len = total;
    return 0;
}

static void test_crc_and_header(void)
{
    const uint8_t *vec = (const uint8_t *)"123456789";
    uint8_t frame[256];
    size_t flen = 0;
    popopx_smp_header h;
    const uint8_t env[] = "{\"id\":\"00112233445566778899aabbccddeeff\"}";

    CHECK_EQ_U64(popopx_smp_crc32(vec, 9), 0xCBF43926u);
    CHECK_EQ_U64(popopx_smp_crc32("", 0), 0u);

    CHECK_EQ_INT(popopx_smp_encode_send_frame("peer-fp", env,
                                              sizeof(env) - 1u, frame,
                                              sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(flen, 16u + 2u + 7u + (sizeof(env) - 1u) + 4u);
    CHECK_BYTES(frame, "PXSM", 4);
    CHECK_EQ_INT(frame[4], POPOPX_SMP_VERSION);
    CHECK_EQ_INT(frame[5], POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE);
    CHECK_EQ_INT(frame[6], 0);
    CHECK_EQ_INT(frame[7], 0);
    CHECK_EQ_U64(get32be(frame + 8), 2u + 7u + (sizeof(env) - 1u));
    CHECK_EQ_U64(get32be(frame + 12), popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT((frame[16] << 8) | frame[17], 7);
    CHECK_BYTES(frame + 18, "peer-fp", 7);
    CHECK_BYTES(frame + 25, env, sizeof(env) - 1u);
    CHECK_EQ_U64(get32be(frame + flen - 4u),
                 popopx_smp_crc32(frame, flen - 4u));

    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h), POPOPX_SMP_OK);
    CHECK_EQ_INT(h.version, POPOPX_SMP_VERSION);
    CHECK_EQ_INT(h.msg_type, POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE);
    CHECK_EQ_INT(h.flags, 0);
    CHECK_EQ_U64(h.payload_len, 2u + 7u + (sizeof(env) - 1u));
    CHECK_EQ_U64(h.header_crc32, get32be(frame + 12));
    CHECK_EQ_U64(popopx_smp_header_frame_len(&h), flen);
    CHECK_EQ_U64(popopx_smp_header_frame_len(NULL), 0);
    CHECK_EQ_U64(POPOPX_SMP_HEADER_LEN, 16);
    CHECK_EQ_U64(POPOPX_SMP_MAX_SEND_FRAME_LEN, 16u + 2u + 256u + 16384u + 4u);

    /* Header validation errors. */
    CHECK_EQ_INT(popopx_smp_header_decode(NULL, flen, &h),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_header_decode(frame, 15, &h),
                 POPOPX_SMP_ERR_FORMAT);
    frame[0] = 'X';
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_FORMAT);
    frame[0] = 'P';
    frame[4] = 2;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_FORMAT);
    frame[4] = POPOPX_SMP_VERSION;
    frame[5] = 0x7f;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_FORMAT);
    frame[5] = POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE;
    frame[7] = 1;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_FORMAT);
    frame[7] = 0;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    frame[12] ^= 1u;
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_CRC);
    frame[12] ^= 1u;
    /* Valid header CRC but out-of-range payload length. */
    put32be(frame + 8, 0);
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT(popopx_smp_header_decode(frame, flen, &h),
                 POPOPX_SMP_ERR_FORMAT);
}

static void test_send_bounds(void)
{
    uint8_t out[POPOPX_SMP_MAX_SEND_FRAME_LEN + 8u];
    size_t out_len = 0;
    char recipient[260];
    static uint8_t big[POPOPX_SMP_MAX_PAYLOAD_LEN + 1u];
    const uint8_t env[] = "{\"k\":1}";

    memset(big, 'x', sizeof(big));
    CHECK_EQ_INT(popopx_smp_encode_send_frame(NULL, env, sizeof(env) - 1u,
                                              out, sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", NULL, 1, out,
                                              sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", env, sizeof(env) - 1u,
                                              NULL, sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", env, sizeof(env) - 1u,
                                              out, sizeof(out), NULL),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("", env, sizeof(env) - 1u,
                                              out, sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", env, 0, out,
                                              sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", big,
                                              POPOPX_SMP_MAX_PAYLOAD_LEN + 1u,
                                              out, sizeof(out), &out_len),
                 POPOPX_SMP_ERR_TOO_LARGE);

    memset(recipient, 'r', 256);
    recipient[256] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_send_frame(recipient, env,
                                              sizeof(env) - 1u, out,
                                              sizeof(out), &out_len),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(out_len, 16u + 2u + 256u + (sizeof(env) - 1u) + 4u);
    recipient[256] = 'r';
    recipient[257] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_send_frame(recipient, env,
                                              sizeof(env) - 1u, out,
                                              sizeof(out), &out_len),
                 POPOPX_SMP_ERR_ARG);

    /* Exact payload max fits and buffer-too-small does not write/advance. */
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", big,
                                              POPOPX_SMP_MAX_PAYLOAD_LEN,
                                              out, sizeof(out), &out_len),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(out_len, 16u + 2u + 2u + POPOPX_SMP_MAX_PAYLOAD_LEN + 4u);
    out_len = 123;
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", env,
                                              sizeof(env) - 1u, out,
                                              16u + 2u + 2u + 3u,
                                              &out_len),
                 POPOPX_SMP_ERR_BUFFER);
    CHECK_EQ_U64(out_len, 0);
    CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", env,
                                              sizeof(env) - 1u, out,
                                              16u + 2u + 2u +
                                                  (sizeof(env) - 1u) + 4u,
                                              &out_len),
                 POPOPX_SMP_OK);
}

static void test_ack_codec(void)
{
    uint8_t frame[512];
    size_t flen = 0;
    size_t out_len = 0;
    popopx_smp_ack_frame ack;
    char id[300];
    uint8_t small[8];

    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, "deadbeef", frame,
                                             sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(flen, 16u + 2u + 8u + 4u);
    CHECK_BYTES(frame, "PXSM", 4);
    CHECK_EQ_INT(frame[4], 1);
    CHECK_EQ_INT(frame[5], POPOPX_SMP_MSG_TYPE_ACK);
    CHECK_EQ_INT(frame[6], 0);
    CHECK_EQ_INT(frame[7], 0);
    CHECK_EQ_U64(get32be(frame + 8), 10u);
    CHECK_EQ_U64(get32be(frame + 12), popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT((frame[16] << 8) | frame[17], 0);
    CHECK_BYTES(frame + 18, "deadbeef", 8);
    CHECK_EQ_U64(get32be(frame + flen - 4u),
                 popopx_smp_crc32(frame, flen - 4u));

    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(ack.status, POPOPX_SMP_ACK_STATUS_OK);
    CHECK_EQ_U64(ack.shared_msg_id_len, 8);
    CHECK_TRUE(strcmp(ack.shared_msg_id, "deadbeef") == 0);

    /* Non-zero status propagation and NUL-safe max id. */
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(42, "shared-id", frame,
                                             sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(ack.status, 42);
    CHECK_TRUE(strcmp(ack.shared_msg_id, "shared-id") == 0);

    memset(id, 'z', 256);
    id[256] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0xffff, id, frame,
                                             sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(flen, POPOPX_SMP_MAX_ACK_FRAME_LEN);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(ack.status, 0xffff);
    CHECK_EQ_U64(ack.shared_msg_id_len, 256);
    CHECK_EQ_INT(ack.shared_msg_id[256], '\0');
    CHECK_BYTES(ack.shared_msg_id, id, 256);
    id[256] = 'z';
    id[257] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, id, frame, sizeof(frame),
                                             &flen),
                 POPOPX_SMP_ERR_ARG);

    /* Encode argument/buffer bounds. */
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, "", frame, sizeof(frame),
                                             &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, NULL, frame, sizeof(frame),
                                             &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, "abc", NULL, 100, &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, "abc", frame, sizeof(frame),
                                             NULL),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(0, "abc", small, sizeof(small),
                                             &out_len),
                 POPOPX_SMP_ERR_BUFFER);
    CHECK_EQ_U64(out_len, 0);

    /* Decode validation: CRC (header + body), magic/version/type/length. */
    CHECK_EQ_INT(popopx_smp_encode_ack_frame(7, "cafebabe", frame,
                                             sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(NULL, flen, &ack),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, NULL),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen - 1u, &ack),
                 POPOPX_SMP_ERR_FORMAT);
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen - 2u, &ack),
                 POPOPX_SMP_ERR_FORMAT);
    frame[20] ^= 0x01u; /* body byte */
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_ERR_CRC);
    frame[20] ^= 0x01u;
    frame[13] ^= 0x01u; /* header CRC byte */
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_ERR_CRC);
    frame[13] ^= 0x01u;
    frame[0] = 'Z';
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_ERR_FORMAT);
    frame[0] = 'P';
    frame[5] = POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen, &ack),
                 POPOPX_SMP_ERR_FORMAT);
    frame[5] = POPOPX_SMP_MSG_TYPE_ACK;
    /* Append an extra byte: frame length mismatch. */
    frame[flen] = 0;
    put32be(frame + 12, popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT(popopx_smp_decode_ack_frame(frame, flen + 1u, &ack),
                 POPOPX_SMP_ERR_FORMAT);
}

static void test_crypto_primitives(void)
{
    static const uint8_t alice_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t alice_pub[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    uint8_t derived[32];
    uint8_t priv[32];
    uint8_t pub[32];
    uint8_t zero[32] = {0};
    uint8_t blob[128];
    uint8_t opened[128];
    static const uint8_t msg[] = "popopx public bridge envelope";
    size_t blob_len = 0;
    size_t opened_len = 0;
    uint8_t tampered[128];
    int rc;

    CHECK_EQ_INT(popopx_smp_bridge_public_from_private(alice_priv, derived),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_BYTES(derived, alice_pub, 32);
    CHECK_EQ_INT(popopx_smp_bridge_public_from_private(zero, derived),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_public_from_private(NULL, derived),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_public_from_private(alice_priv, NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(priv, pub),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_INT(popopx_smp_bridge_public_from_private(priv, derived),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_BYTES(derived, pub, 32);
    CHECK_TRUE(memcmp(priv, zero, 32) != 0);
    CHECK_TRUE(memcmp(pub, zero, 32) != 0);
    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(NULL, pub),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(priv, NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    CHECK_EQ_INT(popopx_smp_bridge_seal(alice_pub, msg, sizeof(msg) - 1u,
                                        blob, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(blob_len, POPOPX_SMP_BRIDGE_OVERHEAD + sizeof(msg) - 1u);
    CHECK_EQ_U64(POPOPX_SMP_BRIDGE_OVERHEAD, 60);
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, blob, blob_len, opened,
                                        sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(opened_len, sizeof(msg) - 1u);
    CHECK_BYTES(opened, msg, sizeof(msg) - 1u);

    /* Tampering ciphertext or tag must fail Poly1305 verification. */
    memcpy(tampered, blob, blob_len);
    tampered[44] ^= 0x01u;
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, tampered, blob_len,
                                        opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    CHECK_EQ_U64(opened_len, 0);
    memcpy(tampered, blob, blob_len);
    tampered[blob_len - 1u] ^= 0x80u;
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, tampered, blob_len,
                                        opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    memcpy(tampered, blob, blob_len);
    tampered[35] ^= 0x01u;
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, tampered, blob_len,
                                        opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);

    /* Ephemeral key tampering / wrong key / zero key must fail. */
    memcpy(tampered, blob, blob_len);
    tampered[0] ^= 0x40u;
    rc = popopx_smp_bridge_open(alice_priv, tampered, blob_len, opened,
                                sizeof(opened), &opened_len);
    CHECK_TRUE(rc != POPOPX_SMP_BRIDGE_OK);
    memcpy(tampered, blob, blob_len);
    memset(tampered, 0, 32);
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, tampered, blob_len,
                                        opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_FORMAT);
    CHECK_EQ_INT(popopx_smp_bridge_open(priv, blob, blob_len, opened,
                                        sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    CHECK_EQ_INT(popopx_smp_bridge_open(zero, blob, blob_len, opened,
                                        sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    /* Argument, capacity and size bounds. */
    CHECK_EQ_INT(popopx_smp_bridge_seal(zero, msg, sizeof(msg) - 1u, blob,
                                        sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_seal(alice_pub, msg, 0, blob,
                                        sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_seal(alice_pub, msg, sizeof(msg) - 1u,
                                        blob, 32, &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_BUFFER);
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, blob, 59, opened,
                                        sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_FORMAT);
    CHECK_EQ_INT(popopx_smp_bridge_seal(alice_pub, msg, sizeof(msg) - 1u,
                                        blob, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, blob, blob_len, opened,
                                        4, &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_BUFFER);
    CHECK_EQ_INT(popopx_smp_bridge_open(alice_priv, blob, blob_len, opened,
                                        sizeof(opened), NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_seal(alice_pub, msg, sizeof(msg) - 1u,
                                        blob, sizeof(blob), NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
}

static void test_public_bridge_frame(void)
{
    static const uint8_t recipient_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t recipient_pub[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    static const uint8_t envelope[] =
        "{\"v\":1,\"id\":\"00112233445566778899aabbccddeeff\","
        "\"kind\":\"text\",\"body\":\"hello public smp bridge\"}";
    static uint8_t frame[POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN + 8u];
    static uint8_t big_env[POPOPX_SMP_MAX_PAYLOAD_LEN + 1u];
    static uint8_t decrypted[POPOPX_SMP_MAX_PAYLOAD_LEN + 8u];
    static char relay_max[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 2u];
    static char queue_max[POPOPX_SMP_MAX_QUEUE_ID_LEN + 2u];
    popopx_smp_public_bridge_target_t target;
    popopx_smp_public_bridge_frame view;
    uint8_t keypair_priv[32];
    uint8_t keypair_pub[32];
    size_t flen = 0;
    size_t dec_len = 0;
    size_t relay_len = strlen("smp://relay.example.com:5223");
    size_t queue_len = strlen("queue-42");
    size_t env_len = sizeof(envelope) - 1u;
    size_t key_off;
    size_t queue_len_off;
    size_t queue_off;
    size_t blob_off;
    size_t expected_len;
    int rc;

    memset(&target, 0, sizeof(target));
    target.relay_address = "smp://relay.example.com:5223";
    memcpy(target.recipient_key, recipient_pub, 32);
    target.queue_id = "queue-42";

    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    expected_len = 16u + 2u + relay_len + 32u + 2u + queue_len +
                   POPOPX_SMP_BRIDGE_OVERHEAD + env_len + 4u;
    CHECK_EQ_U64(flen, expected_len);
    CHECK_BYTES(frame, "PXSM", 4);
    CHECK_EQ_INT(frame[4], POPOPX_SMP_VERSION);
    CHECK_EQ_INT(frame[5], SMP_FRAME_SEND_PUBLIC_BRIDGE);
    CHECK_EQ_INT(frame[5], 0x02);
    CHECK_EQ_INT(frame[6], 0);
    CHECK_EQ_INT(frame[7], 0);
    CHECK_EQ_U64(get32be(frame + 8),
                 flen - POPOPX_SMP_FRAME_OVERHEAD);
    CHECK_EQ_U64(get32be(frame + 12), popopx_smp_crc32(frame, 12u));
    CHECK_EQ_INT((frame[16] << 8) | frame[17], (int)relay_len);
    CHECK_BYTES(frame + 18, target.relay_address, relay_len);
    key_off = 18u + relay_len;
    CHECK_BYTES(frame + key_off, recipient_pub, 32);
    queue_len_off = key_off + 32u;
    CHECK_EQ_INT((frame[queue_len_off] << 8) | frame[queue_len_off + 1u],
                 (int)queue_len);
    queue_off = queue_len_off + 2u;
    CHECK_BYTES(frame + queue_off, target.queue_id, queue_len);
    blob_off = queue_off + queue_len;
    CHECK_EQ_U64(flen - 4u - blob_off,
                 POPOPX_SMP_BRIDGE_OVERHEAD + env_len);
    CHECK_EQ_U64(get32be(frame + flen - 4u),
                 popopx_smp_crc32(frame, flen - 4u));

    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(view.relay_address_len, relay_len);
    CHECK_TRUE(strcmp(view.relay_address, target.relay_address) == 0);
    CHECK_BYTES(view.recipient_key, recipient_pub, 32);
    CHECK_EQ_U64(view.queue_id_len, queue_len);
    CHECK_TRUE(strcmp(view.queue_id, target.queue_id) == 0);
    CHECK_EQ_U64(view.encrypted_blob_len,
                 POPOPX_SMP_BRIDGE_OVERHEAD + env_len);
    CHECK_TRUE(view.encrypted_blob == frame + blob_off);

    /* Cross-end decrypt with the simulated phone recipient private key. */
    CHECK_EQ_INT(popopx_smp_bridge_open(recipient_priv, view.encrypted_blob,
                                        view.encrypted_blob_len, decrypted,
                                        sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(dec_len, env_len);
    CHECK_BYTES(decrypted, envelope, env_len);

    /* Tampered ciphertext/tag inside an otherwise valid frame fails auth. */
    frame[blob_off + POPOPX_SMP_BRIDGE_OVERHEAD] ^= 0x01u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_bridge_open(recipient_priv,
                                        view.encrypted_blob,
                                        view.encrypted_blob_len, decrypted,
                                        sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    frame[blob_off + POPOPX_SMP_BRIDGE_OVERHEAD] ^= 0x01u;
    frame[flen - 5u] ^= 0x20u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_bridge_open(recipient_priv,
                                        view.encrypted_blob,
                                        view.encrypted_blob_len, decrypted,
                                        sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    frame[flen - 5u] ^= 0x20u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    frame[20] ^= 0x01u; /* corrupt frame without updating CRC */
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_ERR_CRC);
    frame[20] ^= 0x01u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    frame[0] = 'X';
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_ERR_FORMAT);
    frame[0] = 'P';
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen - 1u,
                                                       &view),
                 POPOPX_SMP_ERR_FORMAT);

    /* Optional queue id: NULL and empty both encode queue_len=0. */
    target.queue_id = NULL;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(view.queue_id_len, 0);
    CHECK_TRUE(view.queue_id[0] == '\0');
    CHECK_EQ_INT(popopx_smp_bridge_open(recipient_priv,
                                        view.encrypted_blob,
                                        view.encrypted_blob_len, decrypted,
                                        sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_BYTES(decrypted, envelope, env_len);
    target.queue_id = "";
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(view.queue_id_len, 0);

    /* Boundary validation. */
    target.queue_id = "queue-42";
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     NULL, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, NULL, 1, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, NULL, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), NULL),
                 POPOPX_SMP_ERR_ARG);
    target.relay_address = NULL;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.relay_address = "";
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    memset(relay_max, 'r', POPOPX_SMP_MAX_RELAY_ADDRESS_LEN);
    relay_max[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN] = '\0';
    target.relay_address = relay_max;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(view.relay_address_len, POPOPX_SMP_MAX_RELAY_ADDRESS_LEN);
    relay_max[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN] = 'r';
    relay_max[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 1u] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.relay_address = "smp://relay.example.com:5223";

    memset(queue_max, 'q', POPOPX_SMP_MAX_QUEUE_ID_LEN);
    queue_max[POPOPX_SMP_MAX_QUEUE_ID_LEN] = '\0';
    target.queue_id = queue_max;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    queue_max[POPOPX_SMP_MAX_QUEUE_ID_LEN] = 'q';
    queue_max[POPOPX_SMP_MAX_QUEUE_ID_LEN + 1u] = '\0';
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.queue_id = "queue-42";

    memset(target.recipient_key, 0, 32);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    memcpy(target.recipient_key, recipient_pub, 32);

    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, 0, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    memset(big_env, 'e', sizeof(big_env));
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, big_env, POPOPX_SMP_MAX_PAYLOAD_LEN + 1u,
                     frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_TOO_LARGE);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, 20, &flen),
                 POPOPX_SMP_ERR_BUFFER);
    CHECK_EQ_U64(flen, 0);

    /* Max-size public bridge frame fits exactly. */
    relay_max[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN] = '\0';
    queue_max[POPOPX_SMP_MAX_QUEUE_ID_LEN] = '\0';
    target.relay_address = relay_max;
    target.queue_id = queue_max;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, big_env, POPOPX_SMP_MAX_PAYLOAD_LEN, frame,
                     POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN, &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(flen, POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN);
    CHECK_EQ_U64(flen, 16u + 2u + POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 32u +
                            2u + POPOPX_SMP_MAX_QUEUE_ID_LEN + 60u +
                            POPOPX_SMP_MAX_PAYLOAD_LEN + 4u);
    target.relay_address = "smp://relay.example.com:5223";
    target.queue_id = "queue-42";

    /* Malformed public frames with valid CRCs. */
    {
        static uint8_t body[300];
        static uint8_t raw[400];
        size_t raw_len = 0;
        /* relay_len = 0 */
        body[0] = 0;
        body[1] = 0;
        memset(body + 2, 1, 96);
        CHECK_EQ_INT(build_raw_frame(SMP_FRAME_SEND_PUBLIC_BRIDGE, body,
                                     98, raw, sizeof(raw), &raw_len),
                     0);
        CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(raw, raw_len,
                                                           &view),
                     POPOPX_SMP_ERR_FORMAT);
        /* zero recipient key */
        body[0] = 0;
        body[1] = 1;
        body[2] = 'r';
        memset(body + 3, 0, 32);
        body[35] = 0;
        body[36] = 0;
        memset(body + 37, 9, 61);
        CHECK_EQ_INT(build_raw_frame(SMP_FRAME_SEND_PUBLIC_BRIDGE, body,
                                     98, raw, sizeof(raw), &raw_len),
                     0);
        CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(raw, raw_len,
                                                           &view),
                     POPOPX_SMP_ERR_FORMAT);
        /* relay_len larger than body */
        body[0] = 0x7f;
        body[1] = 0xff;
        CHECK_EQ_INT(build_raw_frame(SMP_FRAME_SEND_PUBLIC_BRIDGE, body,
                                     98, raw, sizeof(raw), &raw_len),
                     0);
        CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(raw, raw_len,
                                                           &view),
                     POPOPX_SMP_ERR_FORMAT);
        /* Wrong frame type passed to public decoder. */
        CHECK_EQ_INT(popopx_smp_encode_send_frame("fp", envelope, env_len,
                                                  raw, sizeof(raw), &raw_len),
                     POPOPX_SMP_OK);
        CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(raw, raw_len,
                                                           &view),
                     POPOPX_SMP_ERR_FORMAT);
    }

    /* Generated keypair can seal/open through a public frame too. */
    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(keypair_priv,
                                                    keypair_pub),
                 POPOPX_SMP_BRIDGE_OK);
    target.relay_address = "smp://relay2.example:443";
    target.queue_id = NULL;
    memcpy(target.recipient_key, keypair_pub, 32);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    rc = popopx_smp_bridge_open(keypair_priv, view.encrypted_blob,
                                view.encrypted_blob_len, decrypted,
                                sizeof(decrypted), &dec_len);
    CHECK_EQ_INT(rc, POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(dec_len, env_len);
    CHECK_BYTES(decrypted, envelope, env_len);
}

static void test_native_carrier(void)
{
    static const uint8_t expected_sender_pub[POPOPX_SMP_BRIDGE_KEY_LEN] = {
        0x7b, 0x4e, 0x90, 0x9b, 0xbe, 0x7f, 0xfe, 0x44,
        0xc4, 0x65, 0xa2, 0x20, 0x03, 0x7d, 0x60, 0x8e,
        0xe3, 0x58, 0x97, 0xd3, 0x1e, 0xf9, 0x72, 0xf0,
        0x7f, 0x74, 0x89, 0x2c, 0xb0, 0xf7, 0x3f, 0x13};
    static const uint8_t expected_recipient_pub[POPOPX_SMP_BRIDGE_KEY_LEN] = {
        0x0f, 0xaa, 0x68, 0x4e, 0xd2, 0x88, 0x67, 0xb9,
        0x7f, 0x4a, 0x6a, 0x2d, 0xee, 0x5d, 0xf8, 0xce,
        0x97, 0x4e, 0x76, 0xb7, 0x01, 0x8e, 0x3f, 0x22,
        0xa1, 0xc4, 0xcf, 0x26, 0x78, 0x57, 0x0f, 0x20};
    static const char *vector_hex =
        "017b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f"
        "13000102030405060708090a0bcab43700b6aecfc27e3a76930cba18ee3cd296f"
        "1dcaac086bc35fb56e8c2444bdd94f35f20330b3acc";
    static const char expected_text[] = "phone-native-bridge-hello";
    static const char expected_id[] = "00112233445566778899aabbccddeeff";
    static uint8_t big_plain[POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT + 1u];
    static uint8_t big_out[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT + 8u];
    static uint8_t big_open[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT + 8u];
    uint8_t sender_priv[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t recipient_priv[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t recipient_pub[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t zero_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t sender_pub_out[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t vector[256];
    uint8_t blob[4096];
    uint8_t opened[4096];
    char normalized[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u];
    char long_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 2u];
    size_t normalized_len = 0;
    size_t vector_len;
    size_t blob_len = 0;
    size_t opened_len = 0;
    int rc;

    memset(sender_priv, 0x11, sizeof(sender_priv));
    memset(recipient_priv, 0x22, sizeof(recipient_priv));
    memset(zero_key, 0, sizeof(zero_key));
    memcpy(recipient_pub, expected_recipient_pub, sizeof(recipient_pub));

    /* Message-id normalization mirrors Swift trimming. */
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     " \t\nbridge-id\r\n", normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(normalized_len, 9);
    CHECK_TRUE(strcmp(normalized, "bridge-id") == 0);
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     "", normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     "   \n", normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    memset(long_id, 'a', POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID);
    long_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID] = '\0';
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     long_id, normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(normalized_len, POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID);
    long_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID] = 'a';
    long_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u] = '\0';
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     long_id, normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     NULL, normalized, &normalized_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     "x", NULL, &normalized_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_normalize_message_id(
                     "x", normalized, NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    /* Deterministic phone-side vector: version || sender_pub || nonce || ct || tag. */
    vector_len = dual_unhex(vector_hex, vector, sizeof(vector));
    CHECK_EQ_U64(vector_len, POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD +
                                 sizeof(expected_text) - 1u);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, vector_len,
                     " \n00112233445566778899aabbccddeeff\t", sender_pub_out,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(opened_len, sizeof(expected_text) - 1u);
    CHECK_BYTES(opened, expected_text, sizeof(expected_text) - 1u);
    CHECK_BYTES(sender_pub_out, expected_sender_pub,
                POPOPX_SMP_BRIDGE_KEY_LEN);

    /* Wrong message id, tampered version/header/ciphertext/tag are rejected. */
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, vector_len, "wrong-id",
                     sender_pub_out, opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    CHECK_EQ_U64(opened_len, 0);
    memcpy(blob, vector, vector_len);
    blob[0] = 2;
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, vector_len, expected_id, NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_FORMAT);
    memcpy(blob, vector, vector_len);
    blob[vector_len - 1u] ^= 0x01u;
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, vector_len, expected_id, NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    memcpy(blob, vector, vector_len);
    blob[45] ^= 0x01u;
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, vector_len, expected_id, NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    memcpy(blob, vector, vector_len);
    blob[1] ^= 0x01u;
    rc = popopx_smp_bridge_native_open(
        recipient_priv, blob, vector_len, expected_id, NULL, opened,
        sizeof(opened), &opened_len);
    CHECK_TRUE(rc != POPOPX_SMP_BRIDGE_OK);
    memcpy(blob, vector, vector_len);
    memset(blob + 1u, 0, POPOPX_SMP_BRIDGE_KEY_LEN);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, vector_len, expected_id, NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_FORMAT);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, 60, expected_id, NULL, opened,
                     sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_FORMAT);
    {
        static uint8_t oversize[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT + 1u];
        memset(oversize, 0x5a, sizeof(oversize));
        oversize[0] = POPOPX_SMP_BRIDGE_NATIVE_VERSION;
        CHECK_EQ_INT(popopx_smp_bridge_native_open(
                         recipient_priv, oversize, sizeof(oversize),
                         expected_id, NULL, opened, sizeof(opened),
                         &opened_len),
                     POPOPX_SMP_BRIDGE_ERR_FORMAT);
    }
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, vector_len, expected_id, NULL,
                     opened, 8, &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_BUFFER);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     zero_key, vector, vector_len, expected_id, NULL, opened,
                     sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, NULL, vector_len, expected_id, NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, vector_len, NULL, NULL, opened,
                     sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, vector, vector_len, expected_id, NULL,
                     opened, sizeof(opened), NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    /* C seal produces the 61-byte layout and round-trips through open. */
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, "  vector-id \n",
                     (const uint8_t *)"native-seal-check", 17, blob,
                     sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD, 61);
    CHECK_EQ_U64(POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT, 1987);
    CHECK_EQ_U64(blob_len, 17u + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD);
    CHECK_EQ_INT(blob[0], POPOPX_SMP_BRIDGE_NATIVE_VERSION);
    CHECK_BYTES(blob + 1u, expected_sender_pub, POPOPX_SMP_BRIDGE_KEY_LEN);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, blob_len, "vector-id",
                     sender_pub_out, opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(opened_len, 17);
    CHECK_BYTES(opened, "native-seal-check", 17);
    CHECK_BYTES(sender_pub_out, expected_sender_pub,
                POPOPX_SMP_BRIDGE_KEY_LEN);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, blob_len, "vector-id2", NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    blob[blob_len - 1u] ^= 0x80u;
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, blob_len, "vector-id", NULL,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, blob_len, "vector-id", NULL,
                     opened, sizeof(opened), NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);

    /* Empty plaintext is legal in the native carrier (61-byte blob). */
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, "empty", NULL, 0, blob,
                     sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(blob_len, POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, blob, blob_len, "empty", sender_pub_out,
                     opened, sizeof(opened), &opened_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(opened_len, 0);

    /* Size limits and argument validation. */
    memset(big_plain, 'p', sizeof(big_plain));
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id, big_plain,
                     POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT, big_out,
                     sizeof(big_out), &blob_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(blob_len, POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, big_out, blob_len, expected_id, NULL,
                     big_open, sizeof(big_open), &opened_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(opened_len, POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT);
    CHECK_BYTES(big_open, big_plain, POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id, big_plain,
                     POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT + 1u, big_out,
                     sizeof(big_out), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_TOO_LARGE);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id,
                     (const uint8_t *)"x", 1, blob, 61, &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_BUFFER);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     zero_key, recipient_pub, expected_id,
                     (const uint8_t *)"x", 1, blob, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, zero_key, expected_id,
                     (const uint8_t *)"x", 1, blob, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, "", (const uint8_t *)"x", 1,
                     blob, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id, NULL, 1, blob,
                     sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id,
                     (const uint8_t *)"x", 1, NULL, sizeof(blob), &blob_len),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     sender_priv, recipient_pub, expected_id,
                     (const uint8_t *)"x", 1, blob, sizeof(blob), NULL),
                 POPOPX_SMP_BRIDGE_ERR_ARG);
}

static void test_native_bridge_frame(void)
{
    static const uint8_t recipient_pub[POPOPX_SMP_BRIDGE_KEY_LEN] = {
        0x0f, 0xaa, 0x68, 0x4e, 0xd2, 0x88, 0x67, 0xb9,
        0x7f, 0x4a, 0x6a, 0x2d, 0xee, 0x5d, 0xf8, 0xce,
        0x97, 0x4e, 0x76, 0xb7, 0x01, 0x8e, 0x3f, 0x22,
        0xa1, 0xc4, 0xcf, 0x26, 0x78, 0x57, 0x0f, 0x20};
    static const uint8_t expected_sender_pub[POPOPX_SMP_BRIDGE_KEY_LEN] = {
        0x7b, 0x4e, 0x90, 0x9b, 0xbe, 0x7f, 0xfe, 0x44,
        0xc4, 0x65, 0xa2, 0x20, 0x03, 0x7d, 0x60, 0x8e,
        0xe3, 0x58, 0x97, 0xd3, 0x1e, 0xf9, 0x72, 0xf0,
        0x7f, 0x74, 0x89, 0x2c, 0xb0, 0xf7, 0x3f, 0x13};
    static const uint8_t envelope[] =
        "{\"v\":1,\"id\":\"00112233445566778899aabbccddeeff\","
        "\"kind\":\"text\",\"body\":\"hello native smp bridge\"}";
    static uint8_t frame[POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN + 8u];
    static uint8_t max_env[POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT + 1u];
    static uint8_t decrypted[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT + 8u];
    uint8_t sender_priv[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t recipient_priv[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t zero_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t sender_pub_out[POPOPX_SMP_BRIDGE_KEY_LEN];
    popopx_smp_public_bridge_target_t target;
    popopx_smp_public_bridge_frame view;
    size_t flen = 0;
    size_t dec_len = 0;
    size_t relay_len = strlen("smp://relay.example.com:5223");
    size_t queue_len = strlen("queue-42");
    size_t env_len = sizeof(envelope) - 1u;
    size_t id_len = strlen("bridge-msg-42");
    size_t key_off;
    size_t queue_len_off;
    size_t queue_off;
    size_t msg_id_len_off;
    size_t msg_id_off;
    size_t blob_off;
    size_t expected_len;
    char overlong_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 2u];
    int rc;

    memset(sender_priv, 0x11, sizeof(sender_priv));
    memset(recipient_priv, 0x22, sizeof(recipient_priv));
    memset(zero_key, 0, sizeof(zero_key));
    memset(&target, 0, sizeof(target));
    target.relay_address = "smp://relay.example.com:5223";
    memcpy(target.recipient_key, recipient_pub, 32);
    target.queue_id = "queue-42";
    target.carrier = POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1;
    target.sender_private_key = sender_priv;
    target.message_id = "  bridge-msg-42 \n";

    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    expected_len = 16u + 2u + relay_len + 32u + 2u + queue_len + 2u +
                   id_len + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + env_len + 4u;
    CHECK_EQ_U64(flen, expected_len);
    CHECK_EQ_INT(frame[5], POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE);
    CHECK_EQ_INT(frame[6], 0x00);
    CHECK_EQ_INT(frame[7], 0x01);
    CHECK_EQ_U64(get32be(frame + 12), popopx_smp_crc32(frame, 12u));
    key_off = 18u + relay_len;
    CHECK_BYTES(frame + key_off, recipient_pub, 32);
    queue_len_off = key_off + 32u;
    CHECK_EQ_INT((frame[queue_len_off] << 8) | frame[queue_len_off + 1u],
                 (int)queue_len);
    queue_off = queue_len_off + 2u;
    CHECK_BYTES(frame + queue_off, target.queue_id, queue_len);
    msg_id_len_off = queue_off + queue_len;
    CHECK_EQ_INT((frame[msg_id_len_off] << 8) | frame[msg_id_len_off + 1u],
                 (int)id_len);
    msg_id_off = msg_id_len_off + 2u;
    CHECK_BYTES(frame + msg_id_off, "bridge-msg-42", id_len);
    blob_off = msg_id_off + id_len;
    CHECK_EQ_U64(flen - 4u - blob_off,
                 POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + env_len);
    CHECK_EQ_U64(get32be(frame + flen - 4u),
                 popopx_smp_crc32(frame, flen - 4u));

    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(view.carrier, POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1);
    CHECK_EQ_U64(view.message_id_len, id_len);
    CHECK_TRUE(strcmp(view.message_id, "bridge-msg-42") == 0);
    CHECK_BYTES(view.recipient_key, recipient_pub, 32);
    CHECK_EQ_U64(view.encrypted_blob_len,
                 POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + env_len);
    CHECK_TRUE(view.encrypted_blob == frame + blob_off);
    rc = popopx_smp_bridge_native_open(
        recipient_priv, view.encrypted_blob, view.encrypted_blob_len,
        view.message_id, sender_pub_out, decrypted, sizeof(decrypted),
        &dec_len);
    CHECK_EQ_INT(rc, POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(dec_len, env_len);
    CHECK_BYTES(decrypted, envelope, env_len);
    CHECK_BYTES(sender_pub_out, expected_sender_pub,
                POPOPX_SMP_BRIDGE_KEY_LEN);

    /* Tampered blob or message id fails authentication. */
    frame[blob_off + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD] ^= 0x01u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, view.encrypted_blob,
                     view.encrypted_blob_len, view.message_id, NULL, decrypted,
                     sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    frame[blob_off + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD] ^= 0x01u;
    frame[msg_id_off] ^= 0x01u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_TRUE(strcmp(view.message_id, "bridge-msg-42") != 0);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, view.encrypted_blob,
                     view.encrypted_blob_len, view.message_id, NULL,
                     decrypted, sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_ERR_AUTH);
    frame[msg_id_off] ^= 0x01u;
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));

    /* Header flags: only 0x0001 on 0x02 is valid. */
    frame[6] = 0x00;
    frame[7] = 0x02;
    put32be(frame + 12u, popopx_smp_crc32(frame, 12u));
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_ERR_FORMAT);
    frame[6] = 0x00;
    frame[7] = 0x01;
    put32be(frame + 12u, popopx_smp_crc32(frame, 12u));
    put32be(frame + flen - 4u, popopx_smp_crc32(frame, flen - 4u));
    {
        uint8_t raw[256];
        size_t raw_len = 0;
        const uint8_t env_small[] = "{\"k\":1}";
        CHECK_EQ_INT(popopx_smp_encode_send_frame(
                         "fp", env_small, sizeof(env_small) - 1u, raw,
                         sizeof(raw), &raw_len),
                     POPOPX_SMP_OK);
        raw[6] = 0x00;
        raw[7] = 0x01;
        put32be(raw + 12u, popopx_smp_crc32(raw, 12u));
        put32be(raw + raw_len - 4u, popopx_smp_crc32(raw, raw_len - 4u));
        CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(raw, raw_len,
                                                           &view),
                     POPOPX_SMP_ERR_FORMAT);
    }

    /* Native size limit: 1987 bytes plaintext -> 2048-byte blob; +1 rejected. */
    memset(max_env, 'e', sizeof(max_env));
    target.message_id = "bridge-msg-42";
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, max_env,
                     POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT, frame,
                     sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_U64(view.encrypted_blob_len,
                 POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT);
    CHECK_EQ_INT(popopx_smp_bridge_native_open(
                     recipient_priv, view.encrypted_blob,
                     view.encrypted_blob_len, view.message_id, NULL, decrypted,
                     sizeof(decrypted), &dec_len),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(dec_len, POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT);
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, max_env,
                     POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT + 1u, frame,
                     sizeof(frame), &flen),
                 POPOPX_SMP_ERR_TOO_LARGE);

    /* Native target validation and legacy carrier default preservation. */
    target.message_id = "bridge-msg-42";
    target.sender_private_key = NULL;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.sender_private_key = zero_key;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.sender_private_key = sender_priv;
    target.message_id = NULL;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.message_id = "  \n";
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    memset(overlong_id, 'm', POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u);
    overlong_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u] = '\0';
    target.message_id = overlong_id;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.message_id = "bridge-msg-42";
    target.carrier = 2;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_ERR_ARG);
    target.carrier = POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_LEGACY;
    target.sender_private_key = NULL;
    target.message_id = NULL;
    CHECK_EQ_INT(popopx_smp_encode_public_bridge_frame(
                     &target, envelope, env_len, frame, sizeof(frame), &flen),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(popopx_smp_decode_public_bridge_frame(frame, flen, &view),
                 POPOPX_SMP_OK);
    CHECK_EQ_INT(view.carrier, POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_LEGACY);
    CHECK_EQ_U64(view.message_id_len, 0);
    CHECK_TRUE(view.message_id[0] == '\0');
}

int main(void)
{
    test_crc_and_header();
    test_send_bounds();
    test_ack_codec();
    test_crypto_primitives();
    test_public_bridge_frame();
    test_native_carrier();
    test_native_bridge_frame();
    DUAL_TEST_SUMMARY();
}

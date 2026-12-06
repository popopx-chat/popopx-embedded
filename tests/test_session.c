/*
 * PECS v1.0 - Noise_XX_25519_ChaChaPoly_SHA256 session tests.
 *
 * The handshake and identity-proof bytes are pinned against an independent
 * Python reference implementation (scripts/gen_constants.py) so any wire
 * change is caught here.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

#define M1_HEX \
    "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a"
#define M2_HEX \
    "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f" \
    "ccede1248f6ef0d862f3a5028b6587f1d54814401e345a7a732c192b6d8c26ec" \
    "ad98cf9836698193f8ad153245512f3b"
#define M3_HEX \
    "f926aeae328fce7068bce767ffe250f3e03cd745a73f97e4e7fea90f7e574b90" \
    "e0ac34bd40b7c0bfbda27b58fe8bab99"
#define H_FINAL_HEX \
    "5502591eaa31d35e1f4166bbd4419bbefe077b71c5117ed0f0b570f3c9d8b06c"
#define BIND_I_HEX \
    "b703a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8" \
    "1f7d11601144d6793665fedb78e92444f6a0b34dc865acc4beff4841c34bb7f5" \
    "9eed8afa13d58d162e0ceaa614cc52196d0a3caefb92dd651ee7a1e2858c600d"
#define BIND_R_HEX \
    "b729acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966d" \
    "d7bdd931d2544c4a7b37ac7865b41785ece8929469c4390f04ea86941ef1a9d7" \
    "12d2be9032105027afadaabaea37184056cc550cb0004bfd61a9f3ec6403222505"
#define I_ED_HEX \
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
#define R_ED_HEX \
    "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

static void make_bytes(uint8_t out[32], uint8_t base)
{
    int i;

    for (i = 0; i < 32; i++)
        out[i] = (uint8_t)(base + i);
}

static void test_transcript(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    uint8_t eph_i[32], eph_r[32];
    uint8_t m1[300], m2[300], m3[300], bind[128], payload[300];
    uint8_t aad[3] = {0xa1, 0xb2, 0xc3};
    uint8_t ct[128], back[128];
    size_t l1, l2, l3, lb, pl, cl, bl;
    uint8_t remote[32];

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_bytes(eph_i, 0x40);
    make_bytes(eph_r, 0x60);

    CHECK_INT(popopx_session_init_ex(&ini, POPOPX_ROLE_INITIATOR, &idi,
                                     eph_i),
              0);
    CHECK_INT(popopx_session_init_ex(&res, POPOPX_ROLE_RESPONDER, &idr,
                                     eph_r),
              0);
    CHECK_INT(popopx_session_remote_identity(&ini, remote), POPOPX_ERR_STATE);

    CHECK_INT(popopx_session_write(&res, m2, sizeof(m2), NULL, 0, &l2),
              POPOPX_ERR_WAIT);

    CHECK_INT(popopx_session_write(&ini, m1, sizeof(m1), NULL, 0, &l1), 0);
    CHECK_INT((int)l1, 32);
    CHECK_HEX("noise m1", m1, l1, M1_HEX);
    CHECK_INT(popopx_session_write(&ini, m2, sizeof(m2), NULL, 0, &l2),
              POPOPX_ERR_WAIT);
    CHECK_INT(popopx_session_established(&ini), 0);

    CHECK_INT(popopx_session_read(&res, m1, l1, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT((int)pl, 0);
    CHECK_INT(popopx_session_write(&res, m2, sizeof(m2), NULL, 0, &l2), 0);
    CHECK_INT((int)l2, 80);
    CHECK_HEX("noise m2", m2, l2, M2_HEX);

    CHECK_INT(popopx_session_read(&ini, m2, l2, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT(popopx_session_write(&ini, m3, sizeof(m3), NULL, 0, &l3), 0);
    CHECK_INT((int)l3, 48);
    CHECK_HEX("noise m3", m3, l3, M3_HEX);
    CHECK_INT(popopx_session_read(&res, m3, l3, payload, sizeof(payload),
                                  &pl),
              0);

    {
        uint8_t h1[32], h2[32];

        CHECK_INT(popopx_session_handshake_hash(&ini, h1), 0);
        CHECK_INT(popopx_session_handshake_hash(&res, h2), 0);
        CHECK_HEX("noise h_final", h1, 32, H_FINAL_HEX);
        CHECK(memcmp(h1, h2, 32) == 0);
    }
    CHECK_INT(popopx_session_established(&ini), 0);
    CHECK_INT(popopx_session_established(&res), 0);

    CHECK_INT(popopx_session_write(&ini, bind, sizeof(bind), NULL, 0, &lb),
              0);
    CHECK_INT((int)lb, 97);
    CHECK_HEX("bind_i", bind, lb, BIND_I_HEX);
    CHECK_INT(popopx_session_write(&ini, bind, sizeof(bind), NULL, 0, &lb),
              POPOPX_ERR_WAIT);
    CHECK_INT(popopx_session_read(&res, bind, 97, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT(popopx_session_established(&res), 1);
    CHECK_INT(popopx_session_remote_identity(&res, remote), 0);
    CHECK_HEX("res sees idi", remote, 32, I_ED_HEX);

    CHECK_INT(popopx_session_write(&res, bind, sizeof(bind), NULL, 0, &lb),
              0);
    CHECK_INT((int)lb, 97);
    CHECK_HEX("bind_r", bind, lb, BIND_R_HEX);
    CHECK_INT(popopx_session_read(&ini, bind, 97, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT(popopx_session_established(&ini), 1);
    CHECK_INT(popopx_session_remote_identity(&ini, remote), 0);
    CHECK_HEX("ini sees idr", remote, 32, R_ED_HEX);

    /* Handshake is over: write/read must refuse further handshake traffic. */
    CHECK_INT(popopx_session_write(&ini, bind, sizeof(bind), NULL, 0, &lb),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_session_read(&ini, bind, 97, payload, sizeof(payload),
                                  &pl),
              POPOPX_ERR_STATE);

    /* ---- transport --------------------------------------------------- */
    CHECK_INT((int)popopx_session_next_tx_seq(&ini), 0);
    CHECK_INT(popopx_session_seal(&ini, aad, sizeof(aad),
                                  (const uint8_t *)"hello world", 11, ct,
                                  sizeof(ct), &cl),
              0);
    CHECK_INT((int)cl, 11 + PECS_AEAD_TAG_LEN);
    CHECK_INT((int)popopx_session_next_tx_seq(&ini), 1);
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              0);
    CHECK_INT((int)bl, 11);
    CHECK(memcmp(back, "hello world", 11) == 0);

    /* Replay of a valid record is rejected and does not kill the session. */
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              POPOPX_ERR_REPLAY);
    CHECK_INT(popopx_session_established(&res), 1);

    /* Bidirectional traffic uses independent sequence spaces. */
    CHECK_INT(popopx_session_seal(&res, aad, sizeof(aad),
                                  (const uint8_t *)"ack", 3, ct, sizeof(ct),
                                  &cl),
              0);
    CHECK_INT(popopx_session_open(&ini, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              0);
    CHECK_INT((int)bl, 3);
    CHECK(memcmp(back, "ack", 3) == 0);

    /* Out-of-order delivery inside the window. */
    {
        uint8_t f1[64], f2[64], f3[64];
        size_t c1, c2, c3;
        uint64_t s1 = popopx_session_next_tx_seq(&ini);

        CHECK_INT(popopx_session_seal(&ini, aad, 3, (const uint8_t *)"A", 1,
                                      f1, sizeof(f1), &c1),
                  0);
        CHECK_INT(popopx_session_seal(&ini, aad, 3, (const uint8_t *)"B", 1,
                                      f2, sizeof(f2), &c2),
                  0);
        CHECK_INT(popopx_session_seal(&ini, aad, 3, (const uint8_t *)"C", 1,
                                      f3, sizeof(f3), &c3),
                  0);
        CHECK_INT(popopx_session_open(&res, s1 + 2, aad, 3, f3, c3, back,
                                      sizeof(back), &bl),
                  0);
        CHECK(memcmp(back, "C", 1) == 0);
        CHECK_INT(popopx_session_open(&res, s1, aad, 3, f1, c1, back,
                                      sizeof(back), &bl),
                  0);
        CHECK_INT(popopx_session_open(&res, s1 + 1, aad, 3, f2, c2, back,
                                      sizeof(back), &bl),
                  0);
        CHECK_INT(popopx_session_open(&res, s1, aad, 3, f1, c1, back,
                                      sizeof(back), &bl),
                  POPOPX_ERR_REPLAY);
    }

    /* A record 64+ behind the window is rejected. */
    {
        uint8_t frames[66][PECS_AEAD_TAG_LEN + 1];
        size_t lens[66];
        uint64_t base = popopx_session_next_tx_seq(&ini);
        int i;

        for (i = 0; i < 66; i++) {
            CHECK_INT(popopx_session_seal(&ini, aad, 3,
                                          (const uint8_t *)"x", 1, frames[i],
                                          sizeof(frames[i]), &lens[i]),
                      0);
        }
        CHECK_INT(popopx_session_open(&res, base + 65, aad, 3, frames[65],
                                      lens[65], back, sizeof(back), &bl),
                  0);
        CHECK_INT(popopx_session_open(&res, base, aad, 3, frames[0],
                                      lens[0], back, sizeof(back), &bl),
                  POPOPX_ERR_REPLAY);
    }

    /* A record sealed by this side cannot be opened by this side. */
    CHECK_INT(popopx_session_seal(&ini, aad, 3, (const uint8_t *)"q", 1, ct,
                                  sizeof(ct), &cl),
              0);
    CHECK_INT(popopx_session_open(&ini, popopx_session_next_tx_seq(&ini) - 1,
                                  aad, 3, ct, cl, back, sizeof(back), &bl),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_session_established(&ini), 0);
}

static void test_handshake_payloads(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    uint8_t eph_i[32], eph_r[32];
    uint8_t m[300], p[300];
    size_t l, pl;

    make_identity(&idi, 0x11);
    make_identity(&idr, 0x55);
    make_bytes(eph_i, 0x99);
    make_bytes(eph_r, 0xbb);

    CHECK_INT(popopx_session_init_ex(&ini, POPOPX_ROLE_INITIATOR, &idi,
                                     eph_i),
              0);
    CHECK_INT(popopx_session_init_ex(&res, POPOPX_ROLE_RESPONDER, &idr,
                                     eph_r),
              0);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), (const uint8_t *)"early",
                                   5, &l),
              0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT((int)pl, 5);
    CHECK(memcmp(p, "early", 5) == 0);

    CHECK_INT(popopx_session_write(&res, m, sizeof(m), (const uint8_t *)"mid",
                                   3, &l),
              0);
    CHECK_INT(popopx_session_read(&ini, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT((int)pl, 3);
    CHECK(memcmp(p, "mid", 3) == 0);

    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), (const uint8_t *)"late",
                                   4, &l),
              0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT((int)pl, 4);
    CHECK(memcmp(p, "late", 4) == 0);

    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(&ini, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_established(&ini), 1);
    CHECK_INT(popopx_session_established(&res), 1);
}

static void test_tampered_handshake(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    uint8_t eph_i[32], eph_r[32];
    uint8_t m[300], p[300];
    size_t l, pl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_bytes(eph_i, 0x40);
    make_bytes(eph_r, 0x60);
    CHECK_INT(popopx_session_init_ex(&ini, POPOPX_ROLE_INITIATOR, &idi,
                                     eph_i),
              0);
    CHECK_INT(popopx_session_init_ex(&res, POPOPX_ROLE_RESPONDER, &idr,
                                     eph_r),
              0);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l), 0);

    m[40] ^= 0x01; /* encrypted static key */
    CHECK_INT(popopx_session_read(&ini, m, l, p, sizeof(p), &pl),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_session_established(&ini), 0);

    /* A truncated message must be refused before any state change. */
    {
        popopx_session tmp_ini;

        CHECK_INT(popopx_session_init_ex(&tmp_ini, POPOPX_ROLE_INITIATOR,
                                         &idi, eph_i),
                  0);
        CHECK_INT(popopx_session_write(&tmp_ini, m, sizeof(m), NULL, 0, &l),
                  0);
        m[0] ^= 0x01;
        CHECK_INT(popopx_session_read(&res, m, 3, p, sizeof(p), &pl),
                  POPOPX_ERR_AUTH);
    }
}

static void test_identity_binding(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr, mallory;
    uint8_t h[32], msg[96], label[32] = {0};
    uint8_t packet[97];
    uint8_t p[8];
    size_t pl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_identity(&mallory, 0x70);

    /* Handshake only, then attempt to bind a foreign identity. */
    {
        uint8_t eph_i[32], eph_r[32], m[300];
        size_t l;

        make_bytes(eph_i, 0x40);
        make_bytes(eph_r, 0x60);
        CHECK_INT(popopx_session_init_ex(&ini, POPOPX_ROLE_INITIATOR, &idi,
                                         eph_i),
                  0);
        CHECK_INT(popopx_session_init_ex(&res, POPOPX_ROLE_RESPONDER, &idr,
                                         eph_r),
                  0);
        CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
        CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
        CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l), 0);
        CHECK_INT(popopx_session_read(&ini, m, l, p, sizeof(p), &pl), 0);
        CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
        CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
    }
    CHECK_INT(popopx_session_handshake_hash(&res, h), 0);
    memcpy(label, "POPOPX-PECS-BIND-v1", 19);
    memcpy(msg, label, 32);
    memcpy(msg + 32, h, 32);
    memcpy(msg + 64, mallory.pub, 32);
    packet[0] = 0xb7;
    memcpy(packet + 1, mallory.pub, 32);
    CHECK_INT(popopx_ed25519_sign(packet + 33, mallory.seed, msg, 96), 0);
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
    CHECK_INT(popopx_session_established(&res), 0);

    /* A bind packet with the right length but wrong magic is refused. */
    packet[0] = 0xb8;
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
    packet[0] = 0xb7;
    CHECK_INT(popopx_session_read(&res, packet, 96, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
    /* Correct-size garbage with a valid magic but bogus signature. */
    packet[1 + 32] ^= 0x01;
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
}

static void test_zero_ephemeral(void)
{
    popopx_session res;
    popopx_identity idr;
    uint8_t eph_r[32];
    uint8_t zero_m1[32] = {0};
    uint8_t m[300], p[8];
    size_t l, pl;

    make_identity(&idr, 0x20);
    make_bytes(eph_r, 0x60);
    CHECK_INT(popopx_session_init_ex(&res, POPOPX_ROLE_RESPONDER, &idr,
                                     eph_r),
              0);
    CHECK_INT(popopx_session_read(&res, zero_m1, 32, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l),
              POPOPX_ERR_CRYPTO);
    CHECK_INT(popopx_session_established(&res), 0);
}

int main(void)
{
    test_pal_install();
    test_transcript();
    test_handshake_payloads();
    test_tampered_handshake();
    test_identity_binding();
    test_zero_ephemeral();
    return test_report("test_session");
}

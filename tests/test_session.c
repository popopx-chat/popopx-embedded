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

/* Drive an initiator/responder pair through the noise handshake so both sit
 * in BIND with an outstanding identity proof. */
static void hs_to_bind(popopx_session *ini, popopx_session *res,
                       const popopx_identity *idi, const popopx_identity *idr)
{
    uint8_t eph_i[32], eph_r[32], m[300], p[8];
    size_t l, pl;

    make_bytes(eph_i, 0x40);
    make_bytes(eph_r, 0x60);
    CHECK_INT(popopx_session_init_ex(ini, POPOPX_ROLE_INITIATOR, idi, eph_i),
              0);
    CHECK_INT(popopx_session_init_ex(res, POPOPX_ROLE_RESPONDER, idr, eph_r),
              0);
    CHECK_INT(popopx_session_write(ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(ini, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(res, m, l, p, sizeof(p), &pl), 0);
}

static void make_bind_packet(uint8_t packet[97], const popopx_session *res,
                             const popopx_identity *signer, uint8_t magic)
{
    uint8_t h[32], msg[96], label[32] = {0};

    CHECK_INT(popopx_session_handshake_hash(res, h), 0);
    memcpy(label, "POPOPX-PECS-BIND-v1", 19);
    memcpy(msg, label, 32);
    memcpy(msg + 32, h, 32);
    memcpy(msg + 64, signer->pub, 32);
    packet[0] = magic;
    memcpy(packet + 1, signer->pub, 32);
    CHECK_INT(popopx_ed25519_sign(packet + 33, signer->seed, msg, 96), 0);
}

static void test_identity_binding(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr, mallory;
    uint8_t packet[97];
    uint8_t p[8];
    size_t pl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_identity(&mallory, 0x70);

    /* A foreign identity proof poisons the session: binding failure is
     * terminal and every further read is refused. */
    hs_to_bind(&ini, &res, &idi, &idr);
    make_bind_packet(packet, &res, &mallory, 0xb7);
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
    CHECK_INT(popopx_session_established(&res), 0);
    CHECK_INT(popopx_session_poisoned(&res), 1);
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_STATE);

    /* Wrong magic is refused on a fresh session. */
    hs_to_bind(&ini, &res, &idi, &idr);
    make_bind_packet(packet, &res, &mallory, 0xb8);
    CHECK_INT(popopx_session_read(&res, packet, 97, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);

    /* Short packet is refused on a fresh session. */
    hs_to_bind(&ini, &res, &idi, &idr);
    make_bind_packet(packet, &res, &mallory, 0xb7);
    CHECK_INT(popopx_session_read(&res, packet, 96, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);

    /* Correct-size garbage with a valid magic but bogus signature. */
    hs_to_bind(&ini, &res, &idi, &idr);
    make_bind_packet(packet, &res, &mallory, 0xb7);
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

/* Drive a pair all the way to mutual ESTABLISHED via the identity proofs. */
static void establish_pair(popopx_session *ini, popopx_session *res,
                           const popopx_identity *idi,
                           const popopx_identity *idr)
{
    uint8_t m[300], p[8];
    size_t l, pl;

    hs_to_bind(ini, res, idi, idr);
    CHECK_INT(popopx_session_write(ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(ini, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_established(ini), 1);
    CHECK_INT(popopx_session_established(res), 1);
}

static void test_timeout_watchdog(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    popopx_session_stats st;
    uint8_t m[300], p[8];
    size_t l, pl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);

    /* No progress: the deadline fires exactly when it is reached. */
    hs_to_bind(&ini, &res, &idi, &idr);
    popopx_session_set_timeout(&res, 1000, 5000);
    CHECK_INT(popopx_session_tick(&res, 5999), POPOPX_OK);
    CHECK_INT(popopx_session_tick(&res, 6000), POPOPX_ERR_TIMEOUT);
    CHECK_INT(popopx_session_poisoned(&res), 1);
    CHECK_INT(popopx_session_established(&res), 0);
    popopx_session_get_stats(&res, &st);
    CHECK_INT(st.timeouts, 1);
    CHECK_INT(st.poisons, 1);
    CHECK_INT(popopx_session_read(&res, m, 10, p, sizeof(p), &pl),
              POPOPX_ERR_STATE);
    /* A failed session is never ticked into a second timeout. */
    CHECK_INT(popopx_session_tick(&res, 7000), POPOPX_OK);

    /* Successful I/O marks progress; the next tick slides the deadline. */
    hs_to_bind(&ini, &res, &idi, &idr);
    popopx_session_set_timeout(&res, 1000, 5000);
    CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_tick(&res, 6500), POPOPX_OK); /* extended */
    CHECK_INT(popopx_session_tick(&res, 7499), POPOPX_OK);
    CHECK_INT(popopx_session_tick(&res, 7500), POPOPX_ERR_TIMEOUT);
    CHECK_INT(popopx_session_poisoned(&res), 1);

    /* Once the peer proof is verified the watchdog stands down. */
    establish_pair(&ini, &res, &idi, &idr);
    popopx_session_set_timeout(&res, 10, 0);
    CHECK_INT(popopx_session_tick(&res, 1000000), POPOPX_OK);
    CHECK_INT(popopx_session_poisoned(&res), 0);
}

static void test_stats_counters(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    popopx_session_stats st;
    uint8_t aad[4] = {1, 2, 3, 4};
    uint8_t ct[64], back[64];
    size_t cl, bl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    establish_pair(&ini, &res, &idi, &idr);

    CHECK_INT(popopx_session_seal(&ini, aad, sizeof(aad),
                                  (const uint8_t *)"x", 1, ct, sizeof(ct),
                                  &cl),
              0);
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              0);
    /* Replay is counted but tolerated. */
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              POPOPX_ERR_REPLAY);
    CHECK_INT(popopx_session_poisoned(&res), 0);
    /* A forged tag kills the session and is counted once. */
    ct[0] ^= 0x01;
    CHECK_INT(popopx_session_open(&res, 1, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_session_poisoned(&res), 1);
    popopx_session_poison(&res); /* idempotent */
    popopx_session_get_stats(&res, &st);
    CHECK_INT(st.tx_frames, 0);
    CHECK_INT(st.rx_frames, 1);
    CHECK_INT(st.replay_rejects, 1);
    CHECK_INT(st.auth_rejects, 1);
    CHECK_INT(st.poisons, 1);
    CHECK_INT(st.timeouts, 0);
    popopx_session_get_stats(&ini, &st);
    CHECK_INT(st.tx_frames, 1);
    CHECK_INT(st.rx_frames, 0);
    popopx_session_get_stats(NULL, &st);
    CHECK_INT(st.auth_rejects, 0);
}

static void test_rekey_roundtrip(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    popopx_session_stats st;
    uint8_t aad_a[4] = {'A', 'A', 'D', '1'};
    uint8_t aad_b[4] = {'A', 'A', 'D', '2'};
    uint8_t ct[128], back[128];
    uint8_t start[64], reply[96];
    size_t cl, bl, sl, rl;
    uint64_t seq1, seq2;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    establish_pair(&ini, &res, &idi, &idr);

    /* One frame each way so both sequence spaces advance past zero. */
    CHECK_INT(popopx_session_seal(&ini, aad_a, 4, (const uint8_t *)"a", 1,
                                  ct, sizeof(ct), &cl),
              0);
    CHECK_INT(popopx_session_open(&res, 0, aad_a, 4, ct, cl, back,
                                  sizeof(back), &bl),
              0);
    CHECK_INT(popopx_session_seal(&res, aad_b, 4, (const uint8_t *)"b", 1,
                                  ct, sizeof(ct), &cl),
              0);
    CHECK_INT(popopx_session_open(&ini, 0, aad_b, 4, ct, cl, back,
                                  sizeof(back), &bl),
              0);

    /* Initiator starts; the responder replies with salt_B || H(salt_A). */
    CHECK_INT(popopx_session_rekey_seal_start(&ini, aad_a, 4, start,
                                              sizeof(start), &sl, &seq1),
              0);
    CHECK_INT((int)sl, 32 + PECS_AEAD_TAG_LEN);
    CHECK_INT((int)seq1, 1);
    CHECK_INT(popopx_session_rekey_respond(&res, seq1, aad_a, 4, aad_b, 4,
                                           start, sl, reply, sizeof(reply),
                                           &rl, &seq2),
              0);
    CHECK_INT((int)rl, 64 + PECS_AEAD_TAG_LEN);
    CHECK_INT((int)seq2, 1);

    /* One round at a time. */
    CHECK_INT(popopx_session_rekey_seal_start(&ini, aad_a, 4, start,
                                              sizeof(start), &sl, &seq1),
              POPOPX_ERR_STATE);

    CHECK_INT(popopx_session_rekey_finish(&ini, seq2, aad_b, 4, reply, rl), 0);
    CHECK_INT(popopx_session_rekey_commit(&res), 0);

    /* New keys, sequence numbers restart at zero, traffic flows both ways. */
    CHECK_INT((int)popopx_session_next_tx_seq(&ini), 0);
    CHECK_INT((int)popopx_session_next_tx_seq(&res), 0);
    CHECK_INT(popopx_session_seal(&ini, aad_a, 4, (const uint8_t *)"n1", 2,
                                  ct, sizeof(ct), &cl),
              0);
    CHECK_INT((int)cl, 2 + PECS_AEAD_TAG_LEN);
    CHECK_INT(popopx_session_open(&res, 0, aad_a, 4, ct, cl, back,
                                  sizeof(back), &bl),
              0);
    CHECK(bl == 2 && memcmp(back, "n1", 2) == 0);
    CHECK_INT(popopx_session_seal(&res, aad_b, 4, (const uint8_t *)"n2", 2,
                                  ct, sizeof(ct), &cl),
              0);
    CHECK_INT(popopx_session_open(&ini, 0, aad_b, 4, ct, cl, back,
                                  sizeof(back), &bl),
              0);
    CHECK(bl == 2 && memcmp(back, "n2", 2) == 0);

    popopx_session_get_stats(&ini, &st);
    CHECK_INT(st.rekeys, 1);
    popopx_session_get_stats(&res, &st);
    CHECK_INT(st.rekeys, 1);

    /* Abort leaves the session on its current keys and usable. */
    CHECK_INT(popopx_session_rekey_seal_start(&ini, aad_a, 4, start,
                                              sizeof(start), &sl, &seq1),
              0);
    CHECK_INT(popopx_session_rekey_abort(&ini), 0);
    CHECK_INT(popopx_session_established(&ini), 1);
    CHECK_INT(popopx_session_poisoned(&ini), 0);
    CHECK_INT(popopx_session_seal(&ini, aad_a, 4, (const uint8_t *)"ok", 2,
                                  ct, sizeof(ct), &cl),
              0);
    /* The aborted round still consumed sequence 1, so this is seq 2. */
    CHECK_INT(popopx_session_open(&res, 2, aad_a, 4, ct, cl, back,
                                  sizeof(back), &bl),
              0);

    /* Role lock: only the Noise initiator may start a round. */
    CHECK_INT(popopx_session_rekey_seal_start(&res, aad_b, 4, start,
                                              sizeof(start), &sl, &seq1),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_session_rekey_respond(&ini, 0, aad_a, 4, aad_b, 4,
                                           start, 32 + PECS_AEAD_TAG_LEN,
                                           reply, sizeof(reply), &rl, &seq2),
              POPOPX_ERR_STATE);
}

static void test_rekey_stragglers(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    popopx_session_stats st;
    uint8_t aad_a[4] = {'S', 'T', 'R', 'A'};
    uint8_t aad_b[4] = {'S', 'T', 'R', 'B'};
    uint8_t old_frames[PECS_REKEY_TOMBSTONE_FRAMES + 1][64];
    size_t old_len[PECS_REKEY_TOMBSTONE_FRAMES + 1];
    uint8_t start[64], reply[96], back[64];
    size_t sl, rl, bl;
    uint64_t seq1, seq2;
    int i;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    establish_pair(&ini, &res, &idi, &idr);

    /* Seal one more old-key frame than the tombstone accepts; they travel
     * slowly and arrive only after the switch. */
    for (i = 0; i < PECS_REKEY_TOMBSTONE_FRAMES + 1; i++)
        CHECK_INT(popopx_session_seal(&res, aad_b, 4,
                                      (const uint8_t *)"s", 1, old_frames[i],
                                      sizeof(old_frames[i]), &old_len[i]),
                  0);

    CHECK_INT(popopx_session_rekey_seal_start(&ini, aad_a, 4, start,
                                              sizeof(start), &sl, &seq1),
              0);
    CHECK_INT(popopx_session_rekey_respond(&res, seq1, aad_a, 4, aad_b, 4,
                                           start, sl, reply, sizeof(reply),
                                           &rl, &seq2),
              0);
    CHECK_INT(popopx_session_rekey_finish(&ini, seq2, aad_b, 4, reply, rl), 0);
    CHECK_INT(popopx_session_rekey_commit(&res), 0);

    /* The tombstone accepts exactly PECS_REKEY_TOMBSTONE_FRAMES stragglers
     * sealed under the old rx key... */
    for (i = 0; i < PECS_REKEY_TOMBSTONE_FRAMES; i++)
        CHECK_INT(popopx_session_open(&ini, (uint64_t)i, aad_b, 4,
                                      old_frames[i], old_len[i], back,
                                      sizeof(back), &bl),
                  0);
    /* ...then fails closed: the old key is gone for good. */
    CHECK_INT(popopx_session_open(&ini, (uint64_t)PECS_REKEY_TOMBSTONE_FRAMES,
                                  aad_b, 4,
                                  old_frames[PECS_REKEY_TOMBSTONE_FRAMES],
                                  old_len[PECS_REKEY_TOMBSTONE_FRAMES], back,
                                  sizeof(back), &bl),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_session_poisoned(&ini), 1);
    popopx_session_get_stats(&ini, &st);
    CHECK_INT(st.rekey_stragglers, PECS_REKEY_TOMBSTONE_FRAMES);
}

/* ---- ABI 2 identity-provider boundary --------------------------------- */

typedef struct fake_hsm {
    const popopx_identity *id;      /* reported public key and default key  */
    const popopx_identity *dh_id;   /* NULL = id; scalar actually used      */
    const popopx_identity *sign_id; /* NULL = id; seed actually used        */
    int zero_dh;
} fake_hsm;

static int test_all_zero(const uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        if (p[i])
            return 0;
    return 1;
}

static int hsm_public_key(void *ctx, uint8_t ed_pub[32])
{
    const fake_hsm *hsm = (const fake_hsm *)ctx;

    memcpy(ed_pub, hsm->id->pub, 32);
    return POPOPX_OK;
}

static void hsm_scalar(uint8_t sk[32], const uint8_t seed[32])
{
    uint8_t az[64];

    popopx_sha512(az, seed, 32);
    memcpy(sk, az, 32);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    popopx_wipe(az, sizeof(az));
}

static int hsm_dh(void *ctx, uint8_t out[32], const uint8_t peer[32])
{
    const fake_hsm *hsm = (const fake_hsm *)ctx;
    uint8_t sk[32];
    int rc;

    if (hsm->zero_dh) {
        memset(out, 0, 32);
        return POPOPX_OK;
    }
    hsm_scalar(sk, (hsm->dh_id ? hsm->dh_id : hsm->id)->seed);
    rc = popopx_x25519(out, sk, peer);
    popopx_wipe(sk, sizeof(sk));
    return rc == POPOPX_OK ? POPOPX_OK : POPOPX_ERR_CRYPTO;
}

static int hsm_sign(void *ctx, const void *msg, size_t len,
                    uint8_t sig[PECS_ED25519_SIG_LEN])
{
    const fake_hsm *hsm = (const fake_hsm *)ctx;

    return popopx_ed25519_sign(
        sig, (hsm->sign_id ? hsm->sign_id : hsm->id)->seed, msg, len);
}

static void hsm_provider(popopx_identity_provider *p, fake_hsm *hsm)
{
    p->abi_version = POPOPX_IDENTITY_PROVIDER_ABI;
    p->public_key = hsm_public_key;
    p->sign = hsm_sign;
    p->dh = hsm_dh;
    p->ctx = hsm;
}

static void hs_to_bind_provider(popopx_session *ini, popopx_session *res,
                                const popopx_identity_provider *pini,
                                const popopx_identity *idr)
{
    uint8_t eph_i[32], eph_r[32], m[300], p[8];
    size_t l, pl;

    make_bytes(eph_i, 0x40);
    make_bytes(eph_r, 0x60);
    CHECK_INT(popopx_session_init_provider(ini, POPOPX_ROLE_INITIATOR, pini,
                                           eph_i),
              0);
    CHECK_INT(popopx_session_init_ex(res, POPOPX_ROLE_RESPONDER, idr, eph_r),
              0);
    CHECK_INT(popopx_session_write(ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(res, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(ini, m, l, p, sizeof(p), &pl), 0);
    CHECK_INT(popopx_session_write(ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(res, m, l, p, sizeof(p), &pl), 0);
}

/* The provider path must produce the byte-identical transcript pinned above
 * and keep the identity secret out of the session state. */
static void test_provider_transcript(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr;
    fake_hsm hi, hr;
    popopx_identity_provider pi, pr;
    uint8_t eph_i[32], eph_r[32];
    uint8_t m[300], bind[128], payload[300];
    size_t l, lb, pl;
    uint8_t h1[32], h2[32], remote[32];

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_bytes(eph_i, 0x40);
    make_bytes(eph_r, 0x60);
    memset(&hi, 0, sizeof(hi));
    memset(&hr, 0, sizeof(hr));
    hi.id = &idi;
    hr.id = &idr;
    hsm_provider(&pi, &hi);
    hsm_provider(&pr, &hr);

    CHECK_INT(popopx_session_init_provider(&ini, POPOPX_ROLE_INITIATOR, &pi,
                                           eph_i),
              0);
    CHECK_INT(popopx_session_init_provider(&res, POPOPX_ROLE_RESPONDER, &pr,
                                           eph_r),
              0);
    CHECK(ini.px_provider == &pi);
    CHECK(memcmp(ini.px_local_ed, idi.pub, 32) == 0);
    CHECK(test_all_zero(ini.px_local_seed, 32));
    CHECK(test_all_zero(ini.px_s_priv, 32));

    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_HEX("provider m1", m, l, M1_HEX);
    CHECK_INT(popopx_session_read(&res, m, l, payload, sizeof(payload), &pl),
              0);
    CHECK_INT(popopx_session_write(&res, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_HEX("provider m2", m, l, M2_HEX);
    CHECK_INT(popopx_session_read(&ini, m, l, payload, sizeof(payload), &pl),
              0);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_HEX("provider m3", m, l, M3_HEX);
    CHECK_INT(popopx_session_read(&res, m, l, payload, sizeof(payload), &pl),
              0);
    CHECK_INT(popopx_session_handshake_hash(&ini, h1), 0);
    CHECK_INT(popopx_session_handshake_hash(&res, h2), 0);
    CHECK_HEX("provider h_final", h1, 32, H_FINAL_HEX);
    CHECK(memcmp(h1, h2, 32) == 0);

    CHECK_INT(popopx_session_write(&ini, bind, sizeof(bind), NULL, 0, &lb),
              0);
    CHECK_HEX("provider bind_i", bind, lb, BIND_I_HEX);
    CHECK_INT(popopx_session_read(&res, bind, 97, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT(popopx_session_established(&res), 1);
    CHECK_INT(popopx_session_remote_identity(&res, remote), 0);
    CHECK_HEX("provider res sees idi", remote, 32, I_ED_HEX);

    CHECK_INT(popopx_session_write(&res, bind, sizeof(bind), NULL, 0, &lb),
              0);
    CHECK_HEX("provider bind_r", bind, lb, BIND_R_HEX);
    CHECK_INT(popopx_session_read(&ini, bind, 97, payload, sizeof(payload),
                                  &pl),
              0);
    CHECK_INT(popopx_session_established(&ini), 1);
    CHECK_INT(popopx_session_remote_identity(&ini, remote), 0);
    CHECK_HEX("provider ini sees idr", remote, 32, R_ED_HEX);
}

static void test_provider_dh_contract(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr, liar;
    fake_hsm hi;
    popopx_identity_provider pi;
    uint8_t eph_i[32], m[300], p[8];
    size_t l, pl;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_identity(&liar, 0x70);
    make_bytes(eph_i, 0x40);

    /* An all-zero shared secret is refused at init: the boundary must
     * surface low-order points instead of keying the session on zero. */
    memset(&hi, 0, sizeof(hi));
    hi.id = &idi;
    hi.zero_dh = 1;
    hsm_provider(&pi, &hi);
    CHECK_INT(popopx_session_init_provider(&ini, POPOPX_ROLE_INITIATOR, &pi,
                                           eph_i),
              POPOPX_ERR_CRYPTO);

    /* A dh() backed by a scalar that does not belong to the advertised
     * Ed25519 key still yields matching Noise secrets (the published static
     * matches the scalar actually used), so only the identity-proof binding
     * can catch it — and it must. */
    memset(&hi, 0, sizeof(hi));
    hi.id = &idi;
    hi.dh_id = &liar;
    hsm_provider(&pi, &hi);
    hs_to_bind_provider(&ini, &res, &pi, &idr);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl),
              POPOPX_ERR_BINDING);
    CHECK_INT(popopx_session_established(&res), 0);
    CHECK_INT(popopx_session_poisoned(&res), 1);

    /* The honest wrapper agrees with the seed path. */
    memset(&hi, 0, sizeof(hi));
    hi.id = &idi;
    hsm_provider(&pi, &hi);
    hs_to_bind_provider(&ini, &res, &pi, &idr);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l), 0);
    CHECK_INT(popopx_session_read(&res, m, l, p, sizeof(p), &pl), 0);
}

static void test_provider_sign_contract(void)
{
    popopx_session ini, res;
    popopx_identity idi, idr, mallory;
    fake_hsm hi;
    popopx_identity_provider pi;
    uint8_t m[300];
    size_t l;

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_identity(&mallory, 0x70);

    /* A signer that signs with a different key than it advertises must be
     * rejected locally, before the proof leaves the device. */
    memset(&hi, 0, sizeof(hi));
    hi.id = &idi;
    hi.sign_id = &mallory;
    hsm_provider(&pi, &hi);
    hs_to_bind_provider(&ini, &res, &pi, &idr);
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l),
              POPOPX_ERR_CREDENTIAL);
    CHECK_INT(popopx_session_established(&ini), 0);
}

static void test_provider_zeroization(void)
{
    popopx_session ini;
    popopx_identity idi;
    popopx_identity_provider pi;
    uint8_t eph[32], m[64];
    size_t l;

    make_identity(&idi, 0x00);
    make_bytes(eph, 0x40);
    memset(&pi, 0, sizeof(pi));
    popopx_identity_provider_software(&pi, &idi);
    CHECK_INT(popopx_session_init_provider(&ini, POPOPX_ROLE_INITIATOR, &pi,
                                           eph),
              0);
    CHECK(ini.px_provider == &pi);
    CHECK(test_all_zero(ini.px_local_seed, 32));
    CHECK(test_all_zero(ini.px_s_priv, 32));
    CHECK_INT((int)popopx_session_next_tx_seq(&ini), 0);

    /* Poison wipes the whole session, including the provider reference. */
    popopx_session_poison(&ini);
    CHECK(ini.px_provider == NULL);
    CHECK(test_all_zero(ini.px_s_priv, 32));
    CHECK_INT(popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l),
              POPOPX_ERR_STATE);
}

static int guard_fail_pub(void *ctx, uint8_t ed_pub[32])
{
    (void)ctx;
    (void)ed_pub;
    return POPOPX_ERR_IO;
}

/* Entry-point guards and the replay gate on an established pair. */
static void test_session_guards(void)
{
    popopx_session ini, res, fresh, poisoned;
    popopx_session_stats st;
    popopx_identity idi, idr;
    popopx_identity_provider prov;
    fake_hsm hsm;
    uint8_t eph[32], m[300], p[8], ct[64], back[64];
    uint8_t aad[4] = {1, 2, 3, 4};
    size_t l = 0, cl = 0, bl = 0;
    uint64_t seq = 0;

    memset(m, 0, sizeof(m));

    make_identity(&idi, 0x00);
    make_identity(&idr, 0x20);
    make_bytes(eph, 0x40);

    /* Constructor guards: NULL handles, roles and providers. */
    CHECK_INT(popopx_session_init_ex(NULL, POPOPX_ROLE_INITIATOR, &idi, eph),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_init_ex(&fresh, POPOPX_ROLE_INITIATOR, NULL, eph),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_init_ex(&fresh, (popopx_role)9, &idi, eph),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_init_provider(NULL, POPOPX_ROLE_RESPONDER, NULL,
                                           NULL),
              POPOPX_ERR_ARG);
    memset(&prov, 0, sizeof(prov));
    prov.abi_version = POPOPX_IDENTITY_PROVIDER_ABI;
    prov.public_key = guard_fail_pub;
    prov.sign = hsm_sign;
    prov.dh = hsm_dh;
    CHECK_INT(popopx_session_init_provider(&fresh, POPOPX_ROLE_INITIATOR, &prov,
                                           NULL),
              POPOPX_ERR_IO);
    /* A provider that agrees on a shared point reports an unusable key. */
    memset(&hsm, 0, sizeof(hsm));
    hsm.id = &idi;
    hsm.zero_dh = 1;
    hsm_provider(&prov, &hsm);
    CHECK_INT(popopx_session_init_provider(&fresh, POPOPX_ROLE_INITIATOR, &prov,
                                           NULL),
              POPOPX_ERR_CRYPTO);

    /* Introspection and watchdog guards. */
    CHECK_INT(popopx_session_tick(NULL, 0), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_remote_identity(NULL, back), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_handshake_hash(NULL, back), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_init_ex(&fresh, POPOPX_ROLE_INITIATOR, &idi, eph),
              0);
    CHECK_INT(popopx_session_remote_identity(&fresh, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_handshake_hash(&fresh, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_handshake_hash(&fresh, back), POPOPX_ERR_STATE);

    /* Handshake I/O guards: buffer limits, wrong phase, poison. */
    CHECK_INT(popopx_session_write(NULL, m, sizeof(m), NULL, 0, &l),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_write(&fresh, m, sizeof(m), m,
                                   PECS_NOISE_MAX_HS_PAYLOAD + 1, &l),
              POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_session_read(NULL, m, 10, p, sizeof(p), &l),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_read(&fresh, m, 10, p, sizeof(p), &l),
              POPOPX_ERR_WAIT);
    CHECK_INT(popopx_session_init_ex(&poisoned, POPOPX_ROLE_RESPONDER, &idr,
                                     eph),
              0);
    popopx_session_set_timeout(&poisoned, 10, 0);
    CHECK_INT(popopx_session_tick(&poisoned, 11), POPOPX_ERR_TIMEOUT);
    CHECK_INT(popopx_session_write(&poisoned, m, sizeof(m), NULL, 0, &l),
              POPOPX_ERR_STATE);

    /* Data-path guards: seal before establishment, small output, NULLs. */
    CHECK_INT(popopx_session_seal(NULL, aad, sizeof(aad), NULL, 0, ct,
                                  sizeof(ct), &cl),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_seal(&fresh, aad, sizeof(aad), NULL, 0, ct,
                                  sizeof(ct), &cl),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_session_open(NULL, 0, aad, sizeof(aad), ct, sizeof(ct),
                                  back, sizeof(back), &bl),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_open(&fresh, 0, aad, sizeof(aad), ct, sizeof(ct),
                                  back, sizeof(back), &bl),
              POPOPX_ERR_STATE);

    establish_pair(&ini, &res, &idi, &idr);
    CHECK_INT(popopx_session_seal(&ini, aad, sizeof(aad),
                                  (const uint8_t *)"g", 1, ct, 4, &cl),
              POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_session_seal(&ini, aad, sizeof(aad),
                                  (const uint8_t *)"g", 1, ct, sizeof(ct), &cl),
              0);
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              0);
    /* The same record twice is a replay, counted and refused. */
    CHECK_INT(popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                                  sizeof(back), &bl),
              POPOPX_ERR_REPLAY);
    popopx_session_get_stats(&res, &st);
    CHECK_INT(st.replay_rejects, 1);

    /* Rekey entry guards. */
    CHECK_INT(popopx_session_rekey_seal_start(NULL, aad, sizeof(aad), ct,
                                              sizeof(ct), &cl, &seq),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_rekey_respond(NULL, 0, aad, sizeof(aad), aad,
                                           sizeof(aad), ct, sizeof(ct), back,
                                           sizeof(back), &bl, &seq),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_rekey_commit(NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_rekey_finish(NULL, 0, aad, sizeof(aad), ct,
                                          sizeof(ct)),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_session_rekey_abort(NULL), POPOPX_ERR_ARG);
}

int main(void)
{
    test_pal_install();
    test_transcript();
    test_handshake_payloads();
    test_tampered_handshake();
    test_identity_binding();
    test_zero_ephemeral();
    test_timeout_watchdog();
    test_stats_counters();
    test_rekey_roundtrip();
    test_rekey_stragglers();
    test_provider_transcript();
    test_provider_dh_contract();
    test_provider_sign_contract();
    test_provider_zeroization();
    test_session_guards();
    return test_report("test_session");
}

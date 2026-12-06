/*
 * PECS thermostat reference - on-device session proof.
 *
 * The bench link (link_uart.c) carries opaque D2D frames. This loopback
 * proves the crypto path on the target without a second device: both
 * roles run with the device identity, perform m1..m3, exchange the 97-byte
 * bind packets and seal a record in each direction.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include "session_demo.h"

int pecs_bench_session(const popopx_identity *id)
{
    popopx_session ini, res;
    uint8_t m[320], p[128], ct[64], pt[64], back[64];
    uint8_t aad[4] = {0xa1, 0xb2, 0xc3, 0xd4};
    uint8_t remote[32];
    size_t l, pl, cl, bl;

    if (popopx_session_init(&ini, POPOPX_ROLE_INITIATOR, id) != POPOPX_OK ||
        popopx_session_init(&res, POPOPX_ROLE_RESPONDER, id) != POPOPX_OK)
        return -1;

    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -2;
    if (popopx_session_write(&res, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&ini, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -3;
    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -4;

    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -5;
    if (popopx_session_write(&res, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&ini, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -6;
    if (popopx_session_remote_identity(&ini, remote) != POPOPX_OK ||
        memcmp(remote, id->pub, 32) != 0)
        return -7;

    if (popopx_session_seal(&ini, aad, sizeof(aad),
                            (const uint8_t *)"temp", 4, ct, sizeof(ct),
                            &cl) != POPOPX_OK ||
        popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                            sizeof(back), &bl) != POPOPX_OK ||
        bl != 4 || memcmp(back, "temp", 4) != 0)
        return -8;
    if (popopx_session_seal(&res, aad, sizeof(aad), (const uint8_t *)"ok", 2,
                            ct, sizeof(ct), &cl) != POPOPX_OK ||
        popopx_session_open(&ini, 0, aad, sizeof(aad), ct, cl, pt, sizeof(pt),
                            &bl) != POPOPX_OK ||
        bl != 2 || memcmp(pt, "ok", 2) != 0)
        return -9;
    popopx_session_wipe(&ini);
    popopx_session_wipe(&res);
    return 0;
}

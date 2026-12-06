/*
 * PECS v1.0 - ESP32 reference sample (ESP-IDF).
 *
 * Bring-up demo: wires the bare-metal PAL to the ESP32 hardware RNG and the
 * high-resolution timer, generates a self-sovereign identity, issues a
 * self-issued credential and proves the full Noise XX + transport path in a
 * loopback session. Replace the loopback with your radio transport
 * (ESP-NOW, BLE L2CAP, lwIP) - the frame path is identical.
 *
 * Build: see README.md in this directory.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <string.h>

#include "esp_random.h"
#include "esp_timer.h"

#include "popopx/pecs.h"

static int esp_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    while (len) {
        uint32_t v = esp_random();
        size_t n = len < sizeof(v) ? len : sizeof(v);

        memcpy(buf, &v, n);
        buf += n;
        len -= n;
    }
    return 0;
}

static uint64_t esp_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static int loopback_session(const popopx_identity *id)
{
    popopx_session ini, res;
    uint8_t m[300], p[64], ct[64], pt[64], back[64];
    uint8_t aad[4] = {0xa1, 0xb2, 0xc3, 0xd4};
    size_t l, pl, cl, bl;
    uint8_t remote[32];

    if (popopx_session_init(&ini, POPOPX_ROLE_INITIATOR, id) != POPOPX_OK ||
        popopx_session_init(&res, POPOPX_ROLE_RESPONDER, id) != POPOPX_OK)
        return -1;

    /* m1, m2, m3 */
    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -2;
    if (popopx_session_write(&res, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&ini, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -3;
    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -4;

    /* Identity binding, both directions. */
    if (popopx_session_write(&ini, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&res, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -5;
    if (popopx_session_write(&res, m, sizeof(m), NULL, 0, &l) != POPOPX_OK ||
        popopx_session_read(&ini, m, l, p, sizeof(p), &pl) != POPOPX_OK)
        return -6;
    if (popopx_session_remote_identity(&ini, remote) != POPOPX_OK ||
        memcmp(remote, id->pub, 32) != 0)
        return -7;

    /* One encrypted record each way. */
    if (popopx_session_seal(&ini, aad, sizeof(aad), (const uint8_t *)"esp32",
                            5, ct, sizeof(ct), &cl) != POPOPX_OK ||
        popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                            sizeof(back), &bl) != POPOPX_OK ||
        bl != 5 || memcmp(back, "esp32", 5) != 0)
        return -8;
    if (popopx_session_seal(&res, aad, sizeof(aad), (const uint8_t *)"ok", 2,
                            ct, sizeof(ct), &cl) != POPOPX_OK ||
        popopx_session_open(&ini, 0, aad, sizeof(aad), ct, cl, pt, sizeof(pt),
                            &pl) != POPOPX_OK ||
        pl != 2 || memcmp(pt, "ok", 2) != 0)
        return -9;
    return 0;
}

void app_main(void)
{
    popopx_identity id;
    popopx_credential cred;
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    size_t cred_len;
    int rc;

    popopx_pal_baremetal_set_entropy(esp_entropy, NULL);
    popopx_pal_baremetal_set_time(esp_time_ms, NULL);
    popopx_pal_set(popopx_pal_baremetal());

    rc = popopx_identity_generate(&id);
    if (rc != POPOPX_OK) {
        printf("identity: entropy failure (%d)\n", rc);
        return;
    }
    printf("node_id: %016llx\n",
           (unsigned long long)popopx_node_id(id.pub));
    printf("public:  ");
    for (rc = 0; rc < 32; rc++)
        printf("%02x", id.pub[rc]);
    printf("\n");

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, id.pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE | PECS_CAP_PAIR;
    cred.serial = 1; /* self-issued bootstrap credential */
    rc = popopx_credential_issue(&id, &cred, cred_buf, sizeof(cred_buf),
                                 &cred_len);
    printf("self-credential: %s (%u bytes)\n", rc == POPOPX_OK ? "ok" : "FAIL",
           (unsigned)cred_len);

    rc = loopback_session(&id);
    printf("session loopback: %s (%d)\n", rc == 0 ? "ok" : "FAIL", rc);

    /* Next steps: pair with a peer out of band (see examples/pair), then
     * exchange D2D frames - popopx_d2d_header_write + popopx_session_seal
     * with the 34-byte header (TTL zeroed) as AAD - over ESP-NOW. */
}

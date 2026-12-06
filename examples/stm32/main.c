/*
 * PECS v1.0 - STM32 commercial reference - standalone CMSIS demo.
 *
 * No CubeMX project, no ST HAL: the board layer (ports/stm32) clocks the
 * part at its reset default, brings up a 115200 console UART, the hardware
 * RNG and a 1 kHz SysTick, then this file runs the full PECS self-test:
 *
 *   identity generate -> self-issued credential (issue + verify) ->
 *   Noise XX m1..m3 with identity binding -> one sealed record each way.
 *
 * Output goes to the UART; the LED blinks while waiting. The application
 * never allocates: everything lives in fixed caller-owned structures.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdint.h>
#include <string.h>

#include "popopx/pecs.h"
#include "popopx_stm32.h"

static void out_str(const char *s)
{
    popopx_stm32_uart_write(s, strlen(s));
}

static void out_hex(const uint8_t *b, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    char line[65];
    size_t i;

    if (n > sizeof(line) / 2)
        n = sizeof(line) / 2;
    for (i = 0; i < n; i++) {
        line[2 * i] = digits[b[i] >> 4];
        line[2 * i + 1] = digits[b[i] & 0x0f];
    }
    line[2 * n] = '\0';
    out_str(line);
}

static void out_hex_u64(uint64_t v)
{
    char line[17];
    int i;

    for (i = 15; i >= 0; i--) {
        line[i] = "0123456789abcdef"[v & 0x0fu];
        v >>= 4;
    }
    line[16] = '\0';
    out_str(line);
}

static void out_dec(int v)
{
    char line[12];
    int i = 11;
    unsigned u = v < 0 ? (unsigned)(-v) : (unsigned)v;

    line[i] = '\0';
    do {
        line[--i] = (char)('0' + u % 10u);
        u /= 10u;
    } while (u);
    if (v < 0)
        line[--i] = '-';
    out_str(&line[i]);
}

static void delay_ms(uint32_t ms)
{
    uint64_t start = popopx_stm32_millis();

    while (popopx_stm32_millis() - start < ms)
        ;
}

static void fail_loop(void)
{
    for (;;) {
        popopx_stm32_led(1);
        delay_ms(100);
        popopx_stm32_led(0);
        delay_ms(100);
    }
}

static int bench_session(const popopx_identity *id)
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
    if (popopx_session_seal(&ini, aad, sizeof(aad), (const uint8_t *)"temp", 4,
                            ct, sizeof(ct), &cl) != POPOPX_OK ||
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

int main(void)
{
    popopx_identity id;
    popopx_credential cred, checked;
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    size_t cred_len = 0;
    int rc;

    if (popopx_stm32_init() != 0)
        fail_loop();
    popopx_pal_set(popopx_pal_stm32());

    out_str("\r\nPECS v1.0 on ");
    out_str(popopx_stm32_name());
    out_str("\r\n");

    rc = popopx_identity_generate(&id);
    if (rc != POPOPX_OK) {
        out_str("identity: entropy failure\r\n");
        fail_loop();
    }
    out_str("node_id=");
    out_hex_u64(popopx_node_id(id.pub));
    out_str("\r\npublic=");
    out_hex(id.pub, 32);
    out_str("\r\n");

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, id.pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
    cred.serial = 1;
    cred.not_before = 0;
    cred.not_after = 0; /* no wall clock on this board */
    cred.label_len = 9;
    memcpy(cred.label, "stm32demo", 9);
    rc = popopx_credential_issue(&id, &cred, cred_buf, sizeof(cred_buf),
                                 &cred_len);
    if (rc == POPOPX_OK)
        rc = popopx_credential_verify(&checked, cred_buf, cred_len, id.pub,
                                      0);
    out_str("self-credential: ");
    out_str(rc == POPOPX_OK ? "ok" : "FAIL");
    if (rc == POPOPX_OK) {
        out_str(" (");
        out_dec((int)cred_len);
        out_str(" bytes)");
    }
    out_str("\r\n");

    rc = bench_session(&id);
    out_str("session loopback: ");
    out_str(rc == 0 ? "ok" : "FAIL");
    if (rc != 0) {
        out_str(" (");
        out_dec(rc);
        out_str(")");
    }
    out_str("\r\n");

    out_str("self-test done; heartbeat on\r\n");
    for (;;) {
        popopx_stm32_led(1);
        delay_ms(500);
        popopx_stm32_led(0);
        delay_ms(500);
    }
}

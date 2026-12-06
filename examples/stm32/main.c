/*
 * PECS v1.0 - STM32 reference sample (CubeHAL, e.g. STM32F4).
 *
 * Bring-up demo for a Cortex-M target: bare-metal PAL wired to the hardware
 * RNG peripheral and the HAL tick, identity generation, a self-issued
 * credential and a Noise XX + transport loopback proof. Integrate with
 * STM32CubeIDE as described in README.md.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <string.h>

#include "stm32f4xx_hal.h"

#include "popopx/pecs.h"

/* Provided by the CubeMX-generated project. */
extern RNG_HandleTypeDef hrng;
extern UART_HandleTypeDef huart2;

static int hw_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    while (len) {
        uint32_t v;
        size_t n;

        if (HAL_RNG_GenerateRandomNumber(&hrng, &v) != HAL_OK)
            return -1;
        n = len < sizeof(v) ? len : sizeof(v);
        memcpy(buf, &v, n);
        buf += n;
        len -= n;
    }
    return 0;
}

static uint64_t hal_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)HAL_GetTick();
}

/* newlib retarget: printf -> USART2. */
int _write(int fd, char *ptr, int len)
{
    (void)fd;
    HAL_UART_Transmit(&huart2, (uint8_t *)ptr, (uint16_t)len, HAL_MAX_DELAY);
    return len;
}

static int loopback_session(const popopx_identity *id)
{
    popopx_session ini, res;
    uint8_t m[300], p[64], ct[64], back[64];
    uint8_t aad[4] = {0x01, 0x02, 0x03, 0x04};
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

    if (popopx_session_seal(&ini, aad, sizeof(aad), (const uint8_t *)"stm32",
                            5, ct, sizeof(ct), &cl) != POPOPX_OK ||
        popopx_session_open(&res, 0, aad, sizeof(aad), ct, cl, back,
                            sizeof(back), &bl) != POPOPX_OK ||
        bl != 5 || memcmp(back, "stm32", 5) != 0)
        return -7;
    return 0;
}

int main(void)
{
    popopx_identity id;
    popopx_credential cred;
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    size_t cred_len;
    int i, rc;

    HAL_Init();
    SystemClock_Config(); /* CubeMX-generated */
    MX_GPIO_Init();
    MX_RNG_Init();
    MX_USART2_UART_Init();

    popopx_pal_baremetal_set_entropy(hw_entropy, NULL);
    popopx_pal_baremetal_set_time(hal_time_ms, NULL);
    popopx_pal_set(popopx_pal_baremetal());

    rc = popopx_identity_generate(&id);
    if (rc != POPOPX_OK) {
        printf("identity: entropy failure (%d)\r\n", rc);
        while (1)
            ;
    }
    printf("node_id: %016llx\r\n", (unsigned long long)popopx_node_id(id.pub));

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, id.pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
    cred.serial = 1;
    rc = popopx_credential_issue(&id, &cred, cred_buf, sizeof(cred_buf),
                                 &cred_len);
    printf("self-credential: %s (%u bytes)\r\n",
           rc == POPOPX_OK ? "ok" : "FAIL", (unsigned)cred_len);

    rc = loopback_session(&id);
    printf("session loopback: %s (%d)\r\n", rc == 0 ? "ok" : "FAIL", rc);

    for (i = 0; i < 8; i++)
        HAL_GPIO_TogglePin(GPIOA, GPIO_PIN_5); /* heartbeat LED */
    while (1) {
        HAL_Delay(500);
        HAL_GPIO_TogglePin(GPIOA, GPIO_PIN_5);
    }
}

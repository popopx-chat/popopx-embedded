/*
 * PECS v1.0 - STM32 board support interface (CMSIS, no ST HAL required).
 *
 * One implementation is built per family: STM32F407 (Cortex-M4) or
 * STM32H563 (Cortex-M33, secure-world build). The demo application only
 * talks to this interface plus the PECS core.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_STM32_H
#define POPOPX_STM32_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs.h"

/* Clocks, console UART (115200 8N1), hardware RNG and SysTick (1 kHz tied
 * to SystemCoreClock). UART: F407 = USART2 PA2/PA3, H563 = USART3 PD8/PD9.
 * LED: F407 = PD12, H563 = PB0. Returns 0 on success. */
int popopx_stm32_init(void);

/* Hardware entropy (RNG peripheral). 0 and a full buffer on success. */
int popopx_stm32_entropy(void *ctx, uint8_t *buf, size_t len);

/* Monotonic milliseconds (SysTick, wrap-extended to 64 bits). */
uint64_t popopx_stm32_millis(void);

/* Blocking console write. */
void popopx_stm32_uart_write(const char *s, size_t len);

/* Poll one console byte. Returns 1 and stores it when one is available,
 * 0 when the RX side is empty. Used by the dual-node interop mode. */
int popopx_stm32_uart_getc(uint8_t *out);

void popopx_stm32_led(int on);

const char *popopx_stm32_name(void);

/* PAL vtable wired to the functions above. */
const popopx_pal *popopx_pal_stm32(void);

#endif /* POPOPX_STM32_H */

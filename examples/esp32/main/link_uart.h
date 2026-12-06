/*
 * PECS thermostat reference - D2D bench link over UART1.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef LINK_UART_H
#define LINK_UART_H

#include "esp_err.h"
#include "popopx/pecs.h"

/* Register link 0 of `router` on UART1 (115200 8N1) and start the RX task.
 * Wire GPIO17/18 to a bench host that speaks length-prefixed D2D frames. */
esp_err_t link_uart_start(popopx_router *router);

#endif /* LINK_UART_H */

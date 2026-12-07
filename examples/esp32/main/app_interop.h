/*
 * PECS dual-node interop task (ESP32-S3). Role comes from Kconfig
 * APP_INTEROP_ROLE: 0 = off, 1 = initiator, 2 = responder. The UART bench
 * link (link 0) carries the handshake, adverts and the sealed ping/pong.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_INTEROP_H
#define APP_INTEROP_H

#include "popopx/pecs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Start the interop engine on an already initialised router. No-op unless
 * CONFIG_APP_INTEROP_ROLE selects a role at build time. */
int app_interop_start(popopx_router *router, const popopx_identity *id);

#ifdef __cplusplus
}
#endif

#endif /* APP_INTEROP_H */

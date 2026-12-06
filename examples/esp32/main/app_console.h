/*
 * PECS thermostat reference - UART0 line console.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_CONSOLE_H
#define APP_CONSOLE_H

#include "popopx/pecs.h"
#include "thermostat.h"

/* Install UART0 and start the line-console task. Commands:
 * help, status, setpoint <c>, mode off|auto, identity, credential,
 * session, ota-status. */
void app_console_start(const popopx_identity *id, thermostat *t);

#endif /* APP_CONSOLE_H */

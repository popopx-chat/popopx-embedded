/*
 * PECS thermostat reference - control loop.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef THERMOSTAT_H
#define THERMOSTAT_H

#include <stdint.h>

typedef enum {
    THERMOSTAT_MODE_OFF = 0,
    THERMOSTAT_MODE_AUTO = 1
} thermostat_mode;

typedef struct thermostat thermostat;

/* Allocates the control block, creates its lock, configures relay + LED
 * GPIOs and seeds the simulated sensor. NULL on failure. */
thermostat *thermostat_create(void);

/* Called periodically (500 ms in app_main): samples the sensor, applies
 * 0.25 C hysteresis and drives the relay. */
void thermostat_tick(thermostat *t);

float thermostat_current(const thermostat *t);
float thermostat_setpoint(const thermostat *t);
void thermostat_set_setpoint(thermostat *t, float celsius);
thermostat_mode thermostat_mode_get(const thermostat *t);
void thermostat_set_mode(thermostat *t, thermostat_mode mode);
int thermostat_relay_on(const thermostat *t);
const char *thermostat_mode_name(thermostat_mode mode);

#endif /* THERMOSTAT_H */

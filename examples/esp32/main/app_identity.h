/*
 * PECS thermostat reference - identity provisioning (NVS).
 *
 * The 32-byte Ed25519 seed is generated once from the hardware RNG and kept
 * in NVS. A factory provisioning station can pre-flash the same NVS keys
 * (`seed`, `cred`, `issuer`) with esptool / nvs_partition_gen.py.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_IDENTITY_H
#define APP_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "popopx/pecs.h"

/* Load the device identity from NVS, generating and persisting a fresh seed
 * on first boot. Requires an installed PAL (entropy). */
esp_err_t app_identity_init(popopx_identity *id);

/* Load a factory-provisioned credential and its pinned issuer key. Returns
 * ESP_ERR_NOT_FOUND when the device is unprovisioned. */
esp_err_t app_identity_load_credential(uint8_t *buf, size_t cap,
                                       size_t *out_len, uint8_t issuer[32]);

/* Structural + signature + subject + capability check of the stored
 * credential (no wall-clock window check: RTC-less fleets use not_before 0).
 * Logs a one-line report. */
void app_identity_report_credential(const popopx_identity *id);

#endif /* APP_IDENTITY_H */

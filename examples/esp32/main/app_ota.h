/*
 * PECS thermostat reference - signed OTA integration.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_OTA_H
#define APP_OTA_H

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

/* Parse CONFIG_APP_OTA_PUBLISHER_PUB_HEX and report the policy. */
esp_err_t app_ota_init(void);

int app_ota_enabled(void);

/* Verify a PXFW envelope while writing the image into the next OTA slot.
 * The boot partition is switched only after hash + signature verification
 * succeeds; on any failure the target slot is aborted. */
esp_err_t app_ota_install(const uint8_t *header, size_t header_len,
                          const uint8_t *image, size_t image_len);

/* Log the running slot, the next update slot and the anti-rollback floor. */
void app_ota_status(void);

#endif /* APP_OTA_H */

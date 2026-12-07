/*
 * PECS BLE Mobile Profile bridge (ESP32-S3). Gated by CONFIG_APP_BLE_MOBILE.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_BLE_MOBILE_H
#define APP_BLE_MOBILE_H

#include "popopx/pecs.h"
#include "popopx/secure_storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Init the GATT server, print the pairing offer URI and start advertising.
 * `signer` signs the pairing offer (hardware or software, application
 * supplied); it and `id` must outlive the bridge. No-op unless
 * CONFIG_APP_BLE_MOBILE is set. */
int app_ble_mobile_start(const popopx_identity *id,
                         const popopx_signer *signer);

#ifdef __cplusplus
}
#endif

#endif /* APP_BLE_MOBILE_H */

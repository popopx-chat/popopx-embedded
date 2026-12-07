/*
 * PECS BLE Mobile Profile bridge (nRF52840, Zephyr GATT).
 *
 * Service 5ec50001-... with RX/TX/OFFER/AUTHORIZATION/CRL characteristics
 * as defined in docs/en/mobile-profile.md. The phone is the Noise
 * initiator; a high-level popopx handle answers on link 1.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef APP_BLE_MOBILE_H
#define APP_BLE_MOBILE_H

#include "popopx/pecs.h"
#include "popopx/secure_storage.h"
#include "popopx/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Enable the Bluetooth stack, register the GATT service, print the pairing
 * offer URI and start advertising. `signer` signs the pairing offer
 * (hardware or software, application supplied); it and `id` must outlive
 * the bridge. */
int app_ble_mobile_start(const popopx_identity *id, popopx_storage *storage,
                         const popopx_signer *signer);

/* Drive handshakes / commands and apply queued Authorization or CRL
 * writes. Call from the main loop. */
void app_ble_mobile_service(void);

#ifdef __cplusplus
}
#endif

#endif /* APP_BLE_MOBILE_H */

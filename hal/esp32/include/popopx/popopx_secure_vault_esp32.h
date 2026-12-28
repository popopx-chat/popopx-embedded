/*
 * ESP32 backend for popopx_secure_vault.
 * Uses an NVS partition protected by CONFIG_NVS_ENCRYPTION (HMAC eFuse
 * derived AES-XTS keys) when available, and falls back to a software
 * ChaCha20-Poly1305 encrypted record with a device-bound key derived from
 * the factory MAC and a random per-device salt when the board has not been
 * provisioned with an eFuse HMAC key.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_SECURE_VAULT_ESP32_H
#define POPOPX_SECURE_VAULT_ESP32_H

#include "popopx/popopx_secure_vault.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_VAULT_ESP32_PARTITION "vault"
#define POPOPX_VAULT_ESP32_NAMESPACE "popopx_vault"

typedef struct popopx_vault_esp32_backend {
    char partition[16];
    char namespace[16];
    uint8_t key[POPOPX_VAULT_KEY_LEN];
    int initialized;
    int encrypted_partition;
} popopx_vault_esp32_backend;

int popopx_vault_esp32_backend_init(popopx_vault_esp32_backend *backend,
                                    popopx_vault_backend *ops,
                                    const char *partition,
                                    const char *namespace_name);
void popopx_vault_esp32_backend_deinit(popopx_vault_esp32_backend *backend);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_SECURE_VAULT_ESP32_H */

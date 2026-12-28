/*
 * ESP32 NVS backend for the encrypted configuration vault.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_secure_vault_esp32.h"

#include <string.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include "popopx/pecs_crypto.h"

#if defined(CONFIG_NVS_ENCRYPTION) && defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
#include "esp_efuse.h"
#include "nvs_sec_provider.h"
#define POPOPX_ESP32_NVS_HMAC 1
#else
#define POPOPX_ESP32_NVS_HMAC 0
#endif

#define VAULT_NVS_KEY "vault"
#define VAULT_NVS_KEY_BLOB "vk"
#define VAULT_NVS_SALT "salt"

static const char *TAG = "popopx-vault";

static int vault_nvs_rc(esp_err_t err)
{
    if (err == ESP_OK)
        return POPOPX_VAULT_OK;
    if (err == ESP_ERR_NVS_NOT_FOUND)
        return POPOPX_VAULT_ERR_NOT_FOUND;
    if (err == ESP_ERR_NVS_INVALID_LENGTH)
        return POPOPX_VAULT_ERR_BUFFER;
    return POPOPX_VAULT_ERR_IO;
}

static int vault_esp32_load(void *ctx, uint8_t *buf, size_t cap,
                            size_t *out_len)
{
    popopx_vault_esp32_backend *b = (popopx_vault_esp32_backend *)ctx;
    nvs_handle_t nh;
    esp_err_t err;
    size_t len = cap;

    if (!b || !buf || !out_len)
        return POPOPX_VAULT_ERR_ARG;
    *out_len = 0;
    err = nvs_open_from_partition(b->partition, b->namespace,
                                  NVS_READONLY, &nh);
    if (err != ESP_OK)
        return vault_nvs_rc(err);
    err = nvs_get_blob(nh, VAULT_NVS_KEY, buf, &len);
    nvs_close(nh);
    if (err != ESP_OK)
        return vault_nvs_rc(err);
    *out_len = len;
    return POPOPX_VAULT_OK;
}

static int vault_esp32_store(void *ctx, const uint8_t *data, size_t len)
{
    popopx_vault_esp32_backend *b = (popopx_vault_esp32_backend *)ctx;
    nvs_handle_t nh;
    esp_err_t err;

    if (!b || (!data && len > 0))
        return POPOPX_VAULT_ERR_ARG;
    err = nvs_open_from_partition(b->partition, b->namespace,
                                  NVS_READWRITE, &nh);
    if (err != ESP_OK)
        return vault_nvs_rc(err);
    err = nvs_set_blob(nh, VAULT_NVS_KEY, data, len);
    if (err == ESP_OK)
        err = nvs_commit(nh);
    nvs_close(nh);
    return vault_nvs_rc(err);
}

static int vault_esp32_erase(void *ctx)
{
    popopx_vault_esp32_backend *b = (popopx_vault_esp32_backend *)ctx;
    nvs_handle_t nh;
    esp_err_t err;

    if (!b)
        return POPOPX_VAULT_ERR_ARG;
    err = nvs_open_from_partition(b->partition, b->namespace,
                                  NVS_READWRITE, &nh);
    if (err != ESP_OK)
        return vault_nvs_rc(err);
    err = nvs_erase_key(nh, VAULT_NVS_KEY);
    if (err == ESP_ERR_NVS_NOT_FOUND)
        err = ESP_OK;
    if (err == ESP_OK)
        err = nvs_commit(nh);
    nvs_close(nh);
    return vault_nvs_rc(err);
}

static int vault_esp32_device_key(void *ctx, uint8_t key[POPOPX_VAULT_KEY_LEN])
{
    popopx_vault_esp32_backend *b = (popopx_vault_esp32_backend *)ctx;
    if (!b || !key || !b->initialized)
        return POPOPX_VAULT_ERR_UNAVAILABLE;
    memcpy(key, b->key, POPOPX_VAULT_KEY_LEN);
    return POPOPX_VAULT_OK;
}

#if POPOPX_ESP32_NVS_HMAC
static int vault_hmac_key_ready(void)
{
    unsigned key_id = (unsigned)CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID;
    esp_efuse_block_t block;

    if (key_id >= (unsigned)(EFUSE_BLK_KEY_MAX - EFUSE_BLK_KEY0))
        return 0;
    block = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + (esp_efuse_block_t)key_id);
    return esp_efuse_get_key_purpose(block) == ESP_EFUSE_KEY_PURPOSE_HMAC_UP;
}
#endif

static int vault_try_secure_init(const char *partition)
{
#if POPOPX_ESP32_NVS_HMAC
    nvs_sec_scheme_t *scheme = NULL;
    nvs_sec_config_hmac_t scheme_cfg = NVS_SEC_PROVIDER_CFG_HMAC_DEFAULT();
    nvs_sec_cfg_t cfg;
    esp_err_t err;

    if (!vault_hmac_key_ready()) {
        ESP_LOGW(TAG,
                 "hardware NVS unavailable (HMAC eFuse key ID %d not "
                 "provisioned with HMAC_UP purpose); hw_nvs_enc=0 "
                 "vault_sw_enc=1 (configuration remains ChaCha20-Poly1305 "
                 "encrypted)",
                 (int)CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID);
        return 0;
    }
    memset(&cfg, 0, sizeof(cfg));
    err = nvs_sec_provider_register_hmac(&scheme_cfg, &scheme);
    if (err != ESP_OK) {
        ESP_LOGW(TAG,
                 "hardware NVS unavailable (provider register: %s); "
                 "hw_nvs_enc=0 vault_sw_enc=1 (configuration remains "
                 "ChaCha20-Poly1305 encrypted)",
                 esp_err_to_name(err));
        return 0;
    }
    /* Only use the encrypted NVS path when the HMAC eFuse key is already
     * provisioned. Never call nvs_flash_generate_keys_v2() here: on HMAC
     * devices it irreversibly burns an eFuse key, which is a manufacturing
     * decision rather than a runtime fallback. */
    err = nvs_flash_read_security_cfg_v2(scheme, &cfg);
    if (err == ESP_OK)
        err = nvs_flash_secure_init_partition(partition, &cfg);
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        if (nvs_flash_erase_partition(partition) == ESP_OK)
            err = nvs_flash_secure_init_partition(partition, &cfg);
    }
    mbedtls_platform_zeroize(&cfg, sizeof(cfg));
    if (scheme)
        (void)nvs_sec_provider_deregister(scheme);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "hardware NVS ready; hw_nvs_enc=1 vault_sw_enc=0");
        return 1;
    }
    ESP_LOGW(TAG,
             "hardware NVS init failed (%s); hw_nvs_enc=0 vault_sw_enc=1 "
             "(configuration remains ChaCha20-Poly1305 encrypted)",
             esp_err_to_name(err));
    return 0;
#else
    (void)partition;
    ESP_LOGW(TAG,
             "hardware NVS unavailable (HMAC scheme not enabled); "
             "hw_nvs_enc=0 vault_sw_enc=1 (configuration remains "
             "ChaCha20-Poly1305 encrypted)");
    return 0;
#endif
}

static esp_err_t vault_plain_init(const char *partition)
{
    esp_err_t err = nvs_flash_init_partition(partition);
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        if (nvs_flash_erase_partition(partition) == ESP_OK)
            err = nvs_flash_init_partition(partition);
    }
    return err;
}

static int vault_prepare_key(popopx_vault_esp32_backend *b)
{
    nvs_handle_t nh;
    esp_err_t err;
    size_t len;

    err = nvs_open_from_partition(b->partition, b->namespace,
                                  NVS_READWRITE, &nh);
    if (err != ESP_OK)
        return vault_nvs_rc(err);
    if (b->encrypted_partition) {
        len = POPOPX_VAULT_KEY_LEN;
        err = nvs_get_blob(nh, VAULT_NVS_KEY_BLOB, b->key, &len);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            esp_fill_random(b->key, POPOPX_VAULT_KEY_LEN);
            err = nvs_set_blob(nh, VAULT_NVS_KEY_BLOB, b->key,
                               POPOPX_VAULT_KEY_LEN);
            if (err == ESP_OK)
                err = nvs_commit(nh);
            if (err != ESP_OK) {
                nvs_close(nh);
                mbedtls_platform_zeroize(b->key, sizeof(b->key));
                return vault_nvs_rc(err);
            }
        } else if (err != ESP_OK || len != POPOPX_VAULT_KEY_LEN) {
            nvs_close(nh);
            mbedtls_platform_zeroize(b->key, sizeof(b->key));
            return err == ESP_OK ? POPOPX_VAULT_ERR_FORMAT : vault_nvs_rc(err);
        }
    } else {
        uint8_t salt[16];
        uint8_t mac[6];
        static const uint8_t domain[] = "popopx.vault.sw.v1";
        uint8_t material[sizeof(domain) - 1u + sizeof(salt)];

        len = sizeof(salt);
        err = nvs_get_blob(nh, VAULT_NVS_SALT, salt, &len);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            esp_fill_random(salt, sizeof(salt));
            err = nvs_set_blob(nh, VAULT_NVS_SALT, salt, sizeof(salt));
            if (err == ESP_OK)
                err = nvs_commit(nh);
            if (err != ESP_OK) {
                nvs_close(nh);
                mbedtls_platform_zeroize(salt, sizeof(salt));
                return vault_nvs_rc(err);
            }
        } else if (err != ESP_OK || len != sizeof(salt)) {
            nvs_close(nh);
            mbedtls_platform_zeroize(salt, sizeof(salt));
            return err == ESP_OK ? POPOPX_VAULT_ERR_FORMAT : vault_nvs_rc(err);
        }
        err = esp_efuse_mac_get_default(mac);
        if (err != ESP_OK) {
            nvs_close(nh);
            mbedtls_platform_zeroize(salt, sizeof(salt));
            return POPOPX_VAULT_ERR_IO;
        }
        memcpy(material, domain, sizeof(domain) - 1u);
        memcpy(material + sizeof(domain) - 1u, salt, sizeof(salt));
        popopx_hmac_sha256(b->key, mac, sizeof(mac), material,
                           sizeof(material));
        mbedtls_platform_zeroize(salt, sizeof(salt));
        mbedtls_platform_zeroize(material, sizeof(material));
    }
    nvs_close(nh);
    return POPOPX_VAULT_OK;
}

int popopx_vault_esp32_backend_init(popopx_vault_esp32_backend *backend,
                                    popopx_vault_backend *ops,
                                    const char *partition,
                                    const char *namespace_name)
{
    const char *part = partition && partition[0] ? partition
                                                 : POPOPX_VAULT_ESP32_PARTITION;
    const char *ns = namespace_name && namespace_name[0]
                         ? namespace_name
                         : POPOPX_VAULT_ESP32_NAMESPACE;
    esp_err_t err;
    int rc;

    if (!backend || !ops)
        return POPOPX_VAULT_ERR_ARG;
    memset(backend, 0, sizeof(*backend));
    memset(ops, 0, sizeof(*ops));
    if (strlen(part) >= sizeof(backend->partition) ||
        strlen(ns) >= sizeof(backend->namespace))
        return POPOPX_VAULT_ERR_ARG;
    memcpy(backend->partition, part, strlen(part) + 1u);
    memcpy(backend->namespace, ns, strlen(ns) + 1u);
    backend->encrypted_partition = vault_try_secure_init(backend->partition);
    if (!backend->encrypted_partition) {
        err = vault_plain_init(backend->partition);
        if (err != ESP_OK)
            return vault_nvs_rc(err);
    }
    rc = vault_prepare_key(backend);
    if (rc != POPOPX_VAULT_OK) {
        mbedtls_platform_zeroize(backend->key, sizeof(backend->key));
        return rc;
    }
    backend->initialized = 1;
    ops->ctx = backend;
    ops->load = vault_esp32_load;
    ops->store = vault_esp32_store;
    ops->erase = vault_esp32_erase;
    ops->device_key = vault_esp32_device_key;
    return POPOPX_VAULT_OK;
}

void popopx_vault_esp32_backend_deinit(popopx_vault_esp32_backend *backend)
{
    if (!backend)
        return;
    mbedtls_platform_zeroize(backend->key, sizeof(backend->key));
    backend->initialized = 0;
}

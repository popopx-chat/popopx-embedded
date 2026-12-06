/*
 * PECS thermostat reference - identity provisioning (NVS).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "app_identity.h"

static const char *TAG = "pecs-identity";
#define PECS_NVS_NAMESPACE "pecs"

esp_err_t app_identity_init(popopx_identity *id)
{
    nvs_handle_t h;
    uint8_t seed[32];
    size_t len = sizeof(seed);
    esp_err_t err;

    if (!id)
        return ESP_ERR_INVALID_ARG;
    err = nvs_open(PECS_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK)
        return err;
    err = nvs_get_blob(h, "seed", seed, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        if (popopx_identity_generate(id) != POPOPX_OK) {
            nvs_close(h);
            return ESP_FAIL;
        }
        err = nvs_set_blob(h, "seed", id->seed, sizeof(id->seed));
        if (err == ESP_OK)
            err = nvs_commit(h);
        if (err == ESP_OK)
            ESP_LOGW(TAG, "generated a fresh identity; device is not "
                          "factory-provisioned");
    } else if (err == ESP_OK && len == sizeof(seed)) {
        if (popopx_identity_from_seed(id, seed) != POPOPX_OK)
            err = ESP_FAIL;
    } else {
        err = ESP_ERR_INVALID_SIZE;
    }
    popopx_wipe(seed, sizeof(seed));
    nvs_close(h);
    return err;
}

esp_err_t app_identity_load_credential(uint8_t *buf, size_t cap,
                                       size_t *out_len, uint8_t issuer[32])
{
    nvs_handle_t h;
    size_t len = cap;
    size_t issuer_len = 32;
    esp_err_t err;

    if (!buf || !out_len || !issuer)
        return ESP_ERR_INVALID_ARG;
    err = nvs_open(PECS_NVS_NAMESPACE, NVS_READONLY, &h);
    if (err != ESP_OK)
        return err;
    err = nvs_get_blob(h, "cred", buf, &len);
    if (err == ESP_OK)
        err = nvs_get_blob(h, "issuer", issuer, &issuer_len);
    nvs_close(h);
    if (err == ESP_OK && issuer_len != 32)
        err = ESP_ERR_INVALID_SIZE;
    if (err == ESP_OK)
        *out_len = len;
    return err;
}

void app_identity_report_credential(const popopx_identity *id)
{
    uint8_t buf[PECS_CRED_MAX_SIZE];
    uint8_t issuer[32];
    size_t len = 0;
    popopx_credential cred;
    int rc;

    if (app_identity_load_credential(buf, sizeof(buf), &len, issuer) !=
        ESP_OK) {
        ESP_LOGW(TAG, "no factory credential in NVS - running with the "
                      "self-sovereign bootstrap identity only");
        return;
    }
    rc = popopx_credential_decode(&cred, buf, len);
    if (rc != POPOPX_OK) {
        ESP_LOGE(TAG, "stored credential is malformed (%d)", rc);
        return;
    }
    if (memcmp(cred.subject, id->pub, 32) != 0) {
        ESP_LOGE(TAG, "stored credential belongs to another subject");
        return;
    }
    if (popopx_identity_verify(issuer, buf, len - PECS_ED25519_SIG_LEN,
                               cred.signature) != POPOPX_OK) {
        ESP_LOGE(TAG, "stored credential signature does not verify against "
                      "the pinned issuer");
        return;
    }
    ESP_LOGI(TAG, "credential ok: caps=0x%04x window=%lld..%lld label=%.*s",
             (unsigned)cred.capabilities, (long long)cred.not_before,
             (long long)cred.not_after, (int)cred.label_len,
             (const char *)cred.label);
    if (!popopx_credential_has_cap(&cred, PECS_CAP_MESSAGE))
        ESP_LOGW(TAG, "credential does not grant MESSAGE");
}

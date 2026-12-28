/*
 * ESP-IDF HAL implementation for popopx_transport_router.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/hal_esp32.h"

#include "popopx/smp_frame.h"

#include "sdkconfig.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_random.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "nvs.h"

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "lwip/sockets.h"
#include "lwip/netdb.h"

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#if defined(CONFIG_ESP_WIFI_ENABLED)
#include "esp_event.h"
#include "esp_wifi.h"
#endif

#if defined(CONFIG_BT_ENABLED) && defined(CONFIG_BT_NIMBLE_ENABLED)
#define POPOPX_ESP32_NIMBLE 1
#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "store/config/ble_store_config.h"
void ble_store_config_init(void);
#else
#define POPOPX_ESP32_NIMBLE 0
#endif

#define ESP32_SMP_TLS_CHUNK 4096u
#define ESP32_SMP_DEFAULT_PORT 443u
#define ESP32_SMP_WORKER_POLL_MS 50u
#define ESP32_SMP_FRAME_MAX POPOPX_SMP_MAX_PUBLIC_BRIDGE_FRAME_LEN
#define ESP32_BLE_RX_WORKER_POLL_MS 20u
#define ESP32_SNTP_RETRY_MS 5000u
#define ESP32_SNTP_SERVER "pool.ntp.org"

static const char *TAG = "popopx-hal";

typedef struct esp32_smp_job {
    uint8_t *frame;
    size_t len;
} esp32_smp_job;

#if defined(CONFIG_BT_ENABLED) && defined(CONFIG_BT_NIMBLE_ENABLED)
typedef struct esp32_ble_rx_slot {
    uint8_t data[POPOPX_HAL_ESP32_MAX_BLE_FRAME];
    size_t len;
} esp32_ble_rx_slot;
#endif

struct popopx_hal_esp32 {
    popopx_hal_esp32_config cfg;
    char *ca_pem_copy;
    size_t ca_pem_len;
    int started_ble;
    SemaphoreHandle_t lock;
#if defined(CONFIG_ESP_WIFI_ENABLED)
    esp_netif_t *sta_netif;
    int wifi_inited;
#endif
    int sntp_inited;
    int sntp_started;
    int sntp_synced_logged;
    uint64_t sntp_last_start_ms;
    popopx_hal_esp32_rx_cb rx_cb;
    void *rx_ctx;
    popopx_hal_esp32_smp_ack_cb smp_ack_cb;
    void *smp_ack_ctx;
    QueueHandle_t smp_queue;
    TaskHandle_t smp_worker;
    SemaphoreHandle_t smp_done_sem;
    volatile int smp_stopping;
#if POPOPX_ESP32_NIMBLE
    uint16_t notify_val;
    uint16_t conn_handle;
    volatile int connected;
    SemaphoreHandle_t ble_tx_lock;
    SemaphoreHandle_t ble_rx_done_sem;
    QueueHandle_t ble_rx_free_q;
    QueueHandle_t ble_rx_ready_q;
    TaskHandle_t ble_rx_worker;
    esp32_ble_rx_slot *ble_rx_slots;
    volatile int ble_rx_stopping;
    volatile uint32_t ble_rx_drops;
#endif
};

static void esp32_lock(popopx_hal_esp32 *h)
{
    if (h && h->lock)
        (void)xSemaphoreTake(h->lock, portMAX_DELAY);
}

static void esp32_unlock(popopx_hal_esp32 *h)
{
    if (h && h->lock)
        (void)xSemaphoreGive(h->lock);
}

#if POPOPX_ESP32_NIMBLE
static popopx_hal_esp32 *g_ble_instance;

#define ESP32_UUID_SVC_BYTES                                                 \
    0x60, 0x59, 0x4a, 0x3b, 0x2c, 0x1e, 0x7d, 0x8f, 0x9a, 0x4b, 0x4e, 0x2c,  \
        0xa1, 0xf5, 0xa6, 0xd3
/* Phone-compatible single duplex characteristic B7C1D4E2 (Write,
 * Write-Without-Response and Notify on the same value handle). */
#define ESP32_UUID_CHR_BYTES                                                 \
    0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x0f, 0x8e, 0x9d, 0x3c, 0x4b, 0x6f, 0x5a,  \
        0xe2, 0xd4, 0xc1, 0xb7

static const ble_uuid128_t g_svc_uuid =
    BLE_UUID128_INIT(ESP32_UUID_SVC_BYTES);
static const ble_uuid128_t g_chr_uuid =
    BLE_UUID128_INIT(ESP32_UUID_CHR_BYTES);

static int gatt_access(uint16_t conn, uint16_t attr,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    popopx_hal_esp32 *h = g_ble_instance;
    uint16_t got;
    esp32_ble_rx_slot *slot = NULL;

    (void)conn;
    (void)attr;
    (void)arg;
    if (!h || !ctxt)
        return BLE_ATT_ERR_UNLIKELY;
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR)
        return 0;
    got = OS_MBUF_PKTLEN(ctxt->om);
    if (got == 0 || got > POPOPX_HAL_ESP32_MAX_BLE_FRAME)
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    if (!h->ble_rx_free_q || !h->ble_rx_ready_q || h->ble_rx_stopping)
        return BLE_ATT_ERR_UNLIKELY;
    if (xQueueReceive(h->ble_rx_free_q, &slot, 0) != pdTRUE || !slot) {
        h->ble_rx_drops++;
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (ble_hs_mbuf_to_flat(ctxt->om, slot->data, sizeof(slot->data),
                            &got) != 0) {
        (void)xQueueSend(h->ble_rx_free_q, &slot, 0);
        return BLE_ATT_ERR_UNLIKELY;
    }
    slot->len = got;
    if (xQueueSend(h->ble_rx_ready_q, &slot, 0) != pdTRUE) {
        h->ble_rx_drops++;
        (void)xQueueSend(h->ble_rx_free_q, &slot, 0);
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    return 0;
}

static struct ble_gatt_chr_def g_chrs[] = {
    {.uuid = &g_chr_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP |
              BLE_GATT_CHR_F_NOTIFY},
    {0},
};

static const struct ble_gatt_svc_def g_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &g_svc_uuid.u,
        .characteristics = g_chrs,
    },
    {0},
};

static struct ble_gap_adv_params g_adv_params = {
    .conn_mode = BLE_GAP_CONN_MODE_UND,
    .disc_mode = BLE_GAP_DISC_MODE_GEN,
};

static void gatt_register_cb(struct ble_gatt_register_ctxt *ctxt, void *arg)
{
    (void)arg;
    if (ctxt->op == BLE_GATT_REGISTER_OP_CHR && g_ble_instance &&
        ble_uuid_cmp(ctxt->chr.chr_def->uuid, &g_chr_uuid.u) == 0) {
        esp32_lock(g_ble_instance);
        g_ble_instance->notify_val = ctxt->chr.val_handle;
        esp32_unlock(g_ble_instance);
    }
}

static int gap_event(struct ble_gap_event *event, void *arg);

static void start_advertising(popopx_hal_esp32 *h)
{
    struct ble_hs_adv_fields fields;
    struct ble_hs_adv_fields rsp;
    static const char *full_name = "POPOPX-RELAY";
    static const char *short_name = "POPOPX";

    (void)h;
    ble_svc_gap_device_name_set(full_name);
    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &g_svc_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;
    /* Primary ADV carries service UUID + short name within 31 bytes so a
     * named central can match immediately; scan response carries the full
     * POPOPX-RELAY node identifier. */
    fields.name = (uint8_t *)short_name;
    fields.name_len = (uint8_t)strlen(short_name);
    fields.name_is_complete = 1;
    (void)ble_gap_adv_set_fields(&fields);
    memset(&rsp, 0, sizeof(rsp));
    rsp.name = (uint8_t *)full_name;
    rsp.name_len = (uint8_t)strlen(full_name);
    rsp.name_is_complete = 1;
    (void)ble_gap_adv_rsp_set_fields(&rsp);
    (void)ble_gap_adv_start(BLE_GAP_CONN_MODE_UND, NULL, BLE_HS_FOREVER,
                            &g_adv_params, gap_event, h);
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)arg;
    int disconnected = 0;

    if (!h || !event)
        return 0;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT: {
        int reject = 0;
        if (event->connect.status != 0) {
            start_advertising(h);
            return 0;
        }
        esp32_lock(h);
        if (h->connected) {
            reject = 1;
        } else {
            h->conn_handle = event->connect.conn_handle;
            h->connected = 1;
        }
        esp32_unlock(h);
        if (reject) {
            ESP_LOGW(TAG, "ble reject second connection conn=%u",
                     (unsigned)event->connect.conn_handle);
            (void)ble_gap_terminate(event->connect.conn_handle,
                                    BLE_ERR_CONN_LIMIT);
        } else {
            struct ble_gap_conn_desc desc;
            if (ble_gap_conn_find(event->connect.conn_handle, &desc) == 0)
                ESP_LOGI(TAG,
                         "ble connected conn=%u peer=%02x:%02x:%02x:%02x:%02x:%02x",
                         (unsigned)event->connect.conn_handle,
                         desc.peer_ota_addr.val[5], desc.peer_ota_addr.val[4],
                         desc.peer_ota_addr.val[3], desc.peer_ota_addr.val[2],
                         desc.peer_ota_addr.val[1], desc.peer_ota_addr.val[0]);
            else
                ESP_LOGI(TAG, "ble connected conn=%u",
                         (unsigned)event->connect.conn_handle);
        }
        return 0;
    }
    case BLE_GAP_EVENT_DISCONNECT:
        esp32_lock(h);
        if (h->connected &&
            event->disconnect.conn.conn_handle == h->conn_handle) {
            h->connected = 0;
            h->conn_handle = 0;
            disconnected = 1;
        }
        esp32_unlock(h);
        if (disconnected) {
            ESP_LOGW(TAG, "ble disconnected conn=%u reason=%u",
                     (unsigned)event->disconnect.conn.conn_handle,
                     (unsigned)event->disconnect.reason);
            start_advertising(h);
        }
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        start_advertising(h);
        return 0;
    default:
        return 0;
    }
}

static void on_sync(void)
{
    uint8_t addr_type;

    (void)ble_hs_util_ensure_addr(0);
    (void)ble_hs_id_infer_auto(0, &addr_type);
    if (g_ble_instance) {
        ESP_LOGI(TAG,
                 "ble adv name=POPOPX-RELAY service=d3a6f5a1-2c4e-4b9a-8f7d-"
                 "1e2c3b4a5960 chr=b7c1d4e2-5a6f-4b3c-9d8e-0f1a2b3c4d5e "
                 "props=write|write_no_rsp|notify");
        start_advertising(g_ble_instance);
    }
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "nimble reset: %d", reason);
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void esp32_ble_rx_worker_task(void *arg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)arg;

    for (;;) {
        esp32_ble_rx_slot *slot = NULL;

        if (xQueueReceive(h->ble_rx_ready_q, &slot,
                          pdMS_TO_TICKS(ESP32_BLE_RX_WORKER_POLL_MS)) ==
                pdTRUE &&
            slot) {
            popopx_hal_esp32_rx_cb cb;
            void *ctx;
            size_t len = slot->len;

            esp32_lock(h);
            cb = h->rx_cb;
            ctx = h->rx_ctx;
            esp32_unlock(h);
            if (cb && !h->ble_rx_stopping)
                cb(ctx, slot->data, len);
            if (h->ble_rx_free_q)
                (void)xQueueSend(h->ble_rx_free_q, &slot, 0);
        }
        if (h->ble_rx_stopping)
            break;
    }
    if (h->ble_rx_done_sem)
        (void)xSemaphoreGive(h->ble_rx_done_sem);
    vTaskDelete(NULL);
}

static int esp32_ble_rx_init(popopx_hal_esp32 *h)
{
    unsigned i;

    if (!h)
        return POPOPX_HAL_ERR_ARG;
    if (h->ble_rx_worker)
        return POPOPX_HAL_OK;
    h->ble_rx_stopping = 0;
    h->ble_rx_slots = (esp32_ble_rx_slot *)calloc(
        POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH, sizeof(*h->ble_rx_slots));
    h->ble_rx_free_q =
        xQueueCreate(POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH,
                     sizeof(esp32_ble_rx_slot *));
    h->ble_rx_ready_q =
        xQueueCreate(POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH,
                     sizeof(esp32_ble_rx_slot *));
    h->ble_rx_done_sem = xSemaphoreCreateBinary();
    if (!h->ble_tx_lock)
        h->ble_tx_lock = xSemaphoreCreateMutex();
    if (!h->ble_rx_slots || !h->ble_rx_free_q || !h->ble_rx_ready_q ||
        !h->ble_rx_done_sem || !h->ble_tx_lock)
        goto fail;
    for (i = 0; i < POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH; i++) {
        esp32_ble_rx_slot *slot = &h->ble_rx_slots[i];
        if (xQueueSend(h->ble_rx_free_q, &slot, 0) != pdTRUE)
            goto fail;
    }
    if (xTaskCreate(esp32_ble_rx_worker_task, "popopx_ble_rx",
                    POPOPX_HAL_ESP32_BLE_RX_WORKER_STACK, h, 6,
                    &h->ble_rx_worker) != pdPASS) {
        h->ble_rx_worker = NULL;
        goto fail;
    }
    return POPOPX_HAL_OK;

fail:
    if (h->ble_rx_done_sem) {
        vSemaphoreDelete(h->ble_rx_done_sem);
        h->ble_rx_done_sem = NULL;
    }
    if (h->ble_rx_free_q) {
        vQueueDelete(h->ble_rx_free_q);
        h->ble_rx_free_q = NULL;
    }
    if (h->ble_rx_ready_q) {
        vQueueDelete(h->ble_rx_ready_q);
        h->ble_rx_ready_q = NULL;
    }
    if (h->ble_tx_lock) {
        vSemaphoreDelete(h->ble_tx_lock);
        h->ble_tx_lock = NULL;
    }
    free(h->ble_rx_slots);
    h->ble_rx_slots = NULL;
    return POPOPX_HAL_ERR_IO;
}

static void esp32_ble_rx_deinit(popopx_hal_esp32 *h)
{
    if (!h)
        return;
    h->ble_rx_stopping = 1;
    if (h->ble_rx_worker && h->ble_rx_done_sem) {
        if (xSemaphoreTake(h->ble_rx_done_sem, pdMS_TO_TICKS(6000)) !=
            pdTRUE)
            vTaskDelete(h->ble_rx_worker);
        h->ble_rx_worker = NULL;
    }
    if (h->ble_rx_done_sem) {
        vSemaphoreDelete(h->ble_rx_done_sem);
        h->ble_rx_done_sem = NULL;
    }
    if (h->ble_rx_free_q) {
        vQueueDelete(h->ble_rx_free_q);
        h->ble_rx_free_q = NULL;
    }
    if (h->ble_rx_ready_q) {
        vQueueDelete(h->ble_rx_ready_q);
        h->ble_rx_ready_q = NULL;
    }
    if (h->ble_tx_lock) {
        vSemaphoreDelete(h->ble_tx_lock);
        h->ble_tx_lock = NULL;
    }
    free(h->ble_rx_slots);
    h->ble_rx_slots = NULL;
}
#endif /* POPOPX_ESP32_NIMBLE */

static void esp32_smp_worker_task(void *arg);

static int esp32_bounded_strlen(const char *s, size_t max_len,
                                size_t *out_len)
{
    const void *nul;

    if (!s || !out_len)
        return -1;
    nul = memchr(s, '\0', max_len + 1u);
    if (!nul)
        return -1;
    *out_len = (size_t)((const char *)nul - s);
    return 0;
}

void popopx_hal_esp32_config_default(popopx_hal_esp32_config *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    memcpy(cfg->nvs_namespace, "popopx_hal", 11);
    cfg->smp_port = 443;
    cfg->enable_ble = 1;
    cfg->smp_connect_timeout_ms =
        POPOPX_HAL_ESP32_DEFAULT_SMP_CONNECT_TIMEOUT_MS;
    cfg->smp_read_timeout_ms = POPOPX_HAL_ESP32_DEFAULT_SMP_READ_TIMEOUT_MS;
    cfg->smp_write_timeout_ms =
        POPOPX_HAL_ESP32_DEFAULT_SMP_WRITE_TIMEOUT_MS;
}

popopx_hal_esp32 *popopx_hal_esp32_new(const popopx_hal_esp32_config *cfg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)calloc(1, sizeof(*h));
    const char *in_ca = cfg ? cfg->smp_ca_pem : NULL;
    size_t ca_len = 0;

    if (!h)
        return NULL;
    popopx_hal_esp32_config_default(&h->cfg);
    if (cfg) {
        h->cfg = *cfg;
        /* Fixed-width arrays may arrive without a trailing NUL. */
        h->cfg.nvs_namespace[POPOPX_HAL_ESP32_NVS_NAMESPACE_MAX - 1u] = '\0';
        h->cfg.smp_host[POPOPX_HAL_ESP32_SMP_HOST_MAX - 1u] = '\0';
        if (h->cfg.nvs_namespace[0] == '\0')
            memcpy(h->cfg.nvs_namespace, "popopx_hal", 11);
        if (!h->cfg.smp_port)
            h->cfg.smp_port = 443;
        if (!h->cfg.smp_connect_timeout_ms)
            h->cfg.smp_connect_timeout_ms =
                POPOPX_HAL_ESP32_DEFAULT_SMP_CONNECT_TIMEOUT_MS;
        if (!h->cfg.smp_read_timeout_ms)
            h->cfg.smp_read_timeout_ms =
                POPOPX_HAL_ESP32_DEFAULT_SMP_READ_TIMEOUT_MS;
        if (!h->cfg.smp_write_timeout_ms)
            h->cfg.smp_write_timeout_ms =
                POPOPX_HAL_ESP32_DEFAULT_SMP_WRITE_TIMEOUT_MS;
    }
    h->cfg.smp_ca_pem = NULL;
    if (in_ca && in_ca[0] != '\0') {
        if (esp32_bounded_strlen(in_ca, POPOPX_HAL_ESP32_CA_PEM_MAX,
                                 &ca_len) != 0 ||
            ca_len == 0) {
            free(h);
            return NULL;
        }
        h->ca_pem_copy = (char *)malloc(ca_len + 1u);
        if (!h->ca_pem_copy) {
            free(h);
            return NULL;
        }
        memcpy(h->ca_pem_copy, in_ca, ca_len);
        h->ca_pem_copy[ca_len] = '\0';
        h->ca_pem_len = ca_len;
        h->cfg.smp_ca_pem = h->ca_pem_copy;
    }

    h->lock = xSemaphoreCreateMutex();
    if (!h->lock) {
        free(h->ca_pem_copy);
        free(h);
        return NULL;
    }
    h->smp_done_sem = xSemaphoreCreateBinary();
    if (!h->smp_done_sem)
        goto fail;
    h->smp_queue = xQueueCreate(POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH,
                                sizeof(esp32_smp_job));
    if (!h->smp_queue)
        goto fail;
#if POPOPX_ESP32_NIMBLE
    if (h->cfg.enable_ble && esp32_ble_rx_init(h) != POPOPX_HAL_OK)
        goto fail;
#endif
    if (xTaskCreate(esp32_smp_worker_task, "popopx_smp",
                    POPOPX_HAL_ESP32_SMP_WORKER_STACK, h, 5,
                    &h->smp_worker) != pdPASS) {
        h->smp_worker = NULL;
        goto fail;
    }
    return h;

fail:
#if POPOPX_ESP32_NIMBLE
    esp32_ble_rx_deinit(h);
#endif
    if (h->smp_queue) {
        esp32_smp_job job;
        while (xQueueReceive(h->smp_queue, &job, 0) == pdTRUE)
            free(job.frame);
        vQueueDelete(h->smp_queue);
    }
    if (h->smp_done_sem)
        vSemaphoreDelete(h->smp_done_sem);
    if (h->lock)
        vSemaphoreDelete(h->lock);
    free(h->ca_pem_copy);
    free(h);
    return NULL;
}

void popopx_hal_esp32_delete(popopx_hal_esp32 *handle)
{
    if (!handle)
        return;
#if POPOPX_ESP32_NIMBLE
    if (g_ble_instance == handle)
        g_ble_instance = NULL;
#endif
    handle->smp_stopping = 1;
    if (handle->smp_done_sem) {
        if (xSemaphoreTake(handle->smp_done_sem,
                           pdMS_TO_TICKS(6000)) != pdTRUE &&
            handle->smp_worker) {
            vTaskDelete(handle->smp_worker);
            handle->smp_worker = NULL;
        }
        vSemaphoreDelete(handle->smp_done_sem);
    }
    if (handle->smp_queue) {
        esp32_smp_job job;
        while (xQueueReceive(handle->smp_queue, &job, 0) == pdTRUE)
            free(job.frame);
        vQueueDelete(handle->smp_queue);
    }
#if POPOPX_ESP32_NIMBLE
    esp32_ble_rx_deinit(handle);
#endif
    if (handle->sntp_inited) {
        esp_netif_sntp_deinit();
        handle->sntp_inited = 0;
    }
    if (handle->lock)
        vSemaphoreDelete(handle->lock);
    free(handle->ca_pem_copy);
    free(handle);
}

void popopx_hal_esp32_set_rx_callback(popopx_hal_esp32 *handle,
                                      popopx_hal_esp32_rx_cb cb, void *ctx)
{
    if (!handle)
        return;
    esp32_lock(handle);
    handle->rx_cb = cb;
    handle->rx_ctx = ctx;
    esp32_unlock(handle);
}

void popopx_hal_esp32_set_smp_ack_cb(popopx_hal_esp32 *handle,
                                     popopx_hal_esp32_smp_ack_cb cb,
                                     void *ctx)
{
    if (!handle)
        return;
    esp32_lock(handle);
    handle->smp_ack_cb = cb;
    handle->smp_ack_ctx = ctx;
    esp32_unlock(handle);
}

uint32_t popopx_hal_esp32_ble_rx_drops(const popopx_hal_esp32 *handle)
{
#if POPOPX_ESP32_NIMBLE
    return handle ? handle->ble_rx_drops : 0u;
#else
    (void)handle;
    return 0u;
#endif
}

int popopx_hal_esp32_start_ble(popopx_hal_esp32 *handle)
{
#if POPOPX_ESP32_NIMBLE
    if (!handle)
        return POPOPX_HAL_ERR_ARG;
    if (handle->started_ble)
        return POPOPX_HAL_OK;
    if (esp32_ble_rx_init(handle) != POPOPX_HAL_OK)
        return POPOPX_HAL_ERR_IO;
    g_ble_instance = handle;
    if (nimble_port_init() != ESP_OK) {
        g_ble_instance = NULL;
        return POPOPX_HAL_ERR_IO;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.gatts_register_cb = gatt_register_cb;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_store_config_init();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    if (ble_gatts_count_cfg(g_svcs) != 0 ||
        ble_gatts_add_svcs(g_svcs) != 0) {
        g_ble_instance = NULL;
        return POPOPX_HAL_ERR_IO;
    }
    nimble_port_freertos_init(host_task);
    handle->started_ble = 1;
    return POPOPX_HAL_OK;
#else
    (void)handle;
    return POPOPX_HAL_ERR_UNSUPPORTED;
#endif
}

int popopx_hal_esp32_start(popopx_hal_esp32 *handle)
{
    if (!handle)
        return POPOPX_HAL_ERR_ARG;
    if (handle->cfg.enable_ble)
        return popopx_hal_esp32_start_ble(handle);
    return POPOPX_HAL_OK;
}

/* ---- HAL ops ----------------------------------------------------------- */

static uint64_t esp32_mono_ms(void);
static int esp32_smp_is_online(void *ctx);
static void esp32_sntp_kick(popopx_hal_esp32 *h);

static uint64_t esp32_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static uint64_t esp32_wall_time_ms(void *ctx)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    struct timeval tv;
    uint64_t ms;

    if (!h || !esp32_smp_is_online(h))
        return 0;
    esp32_sntp_kick(h);
    if (gettimeofday(&tv, NULL) != 0)
        return 0;
    if (tv.tv_sec < 0)
        return 0;
    ms = (uint64_t)tv.tv_sec * 1000u + (uint64_t)(tv.tv_usec / 1000);
    /* Reject the unsynchronized 1970/RTC epoch until SNTP has synced. */
    if (ms < 1577836800000ULL)
        return 0;
    if (!h->sntp_synced_logged) {
        h->sntp_synced_logged = 1;
        ESP_LOGI(TAG, "sntp synced epoch_ms=%" PRIu64, ms);
    }
    return ms;
}

static int esp32_random_bytes(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (len > 0 && !out)
        return POPOPX_HAL_ERR_ARG;
    if (len > 0)
        esp_fill_random(out, len);
    return POPOPX_HAL_OK;
}

static int esp32_smp_is_online(void *ctx)
{
    esp_netif_t *sta;
    esp_netif_t *eth;
    (void)ctx;
    sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (sta && esp_netif_is_netif_up(sta))
        return 1;
    eth = esp_netif_get_handle_from_ifkey("ETH_DEF");
    if (eth && esp_netif_is_netif_up(eth))
        return 1;
    return 0;
}

static void esp32_sntp_kick(popopx_hal_esp32 *h)
{
    uint64_t now;

    if (!h || !esp32_smp_is_online(h))
        return;
    if (esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED)
        return;
    now = esp32_mono_ms();
    if (!h->sntp_inited) {
        esp_sntp_config_t cfg =
            ESP_NETIF_SNTP_DEFAULT_CONFIG(ESP32_SNTP_SERVER);
        if (h->sntp_last_start_ms != 0u &&
            now - h->sntp_last_start_ms < ESP32_SNTP_RETRY_MS)
            return;
        h->sntp_last_start_ms = now;
        cfg.wait_for_sync = false;
        cfg.start = false;
        if (esp_netif_sntp_init(&cfg) != ESP_OK) {
            ESP_LOGW(TAG, "sntp init failed server=%s", ESP32_SNTP_SERVER);
            return;
        }
        h->sntp_inited = 1;
        ESP_LOGI(TAG, "sntp init server=%s", ESP32_SNTP_SERVER);
    }
    if (h->sntp_started != 0 &&
        now - h->sntp_last_start_ms < ESP32_SNTP_RETRY_MS)
        return;
    if (esp_netif_sntp_start() == ESP_OK) {
        h->sntp_started = 1;
        h->sntp_last_start_ms = now;
        ESP_LOGI(TAG, "sntp start");
    } else {
        h->sntp_last_start_ms = now;
    }
}

typedef struct esp32_smp_tls {
    int fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt cacert;
    int ssl_ready;
} esp32_smp_tls;

static uint64_t esp32_mono_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static uint32_t esp32_remaining_ms(uint64_t deadline)
{
    uint64_t now = esp32_mono_ms();
    uint64_t rem;

    if (now >= deadline)
        return 0;
    rem = deadline - now;
    if (rem > 0xFFFFFFFFu)
        return 0xFFFFFFFFu;
    return (uint32_t)rem;
}

static int esp32_wait_fd(int fd, int want_read, uint64_t deadline,
                         uint32_t phase_timeout_ms)
{
    for (;;) {
        uint32_t wait_ms = esp32_remaining_ms(deadline);
        fd_set rfds;
        fd_set wfds;
        struct timeval tv;
        int ready;

        if (phase_timeout_ms > 0u && wait_ms > phase_timeout_ms)
            wait_ms = phase_timeout_ms;
        if (wait_ms == 0u)
            return 0;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        if (want_read)
            FD_SET(fd, &rfds);
        else
            FD_SET(fd, &wfds);
        tv.tv_sec = (long)(wait_ms / 1000u);
        tv.tv_usec = (long)((wait_ms % 1000u) * 1000u);
        ready = select(fd + 1, want_read ? &rfds : NULL,
                       want_read ? NULL : &wfds, NULL, &tv);
        if (ready > 0)
            return 1;
        if (ready == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static int esp32_set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int esp32_tcp_connect(const char *host, uint16_t port,
                             uint64_t deadline, int *out_fd)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    char port_buf[8];
    int rc = -1;

    if (!host || host[0] == '\0' || !out_fd)
        return -1;
    *out_fd = -1;
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (getaddrinfo(host, port_buf, &hints, &res) != 0 || !res)
        return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        int fd;
        int cr;

        if (esp32_remaining_ms(deadline) == 0u)
            break;
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (esp32_set_nonblock(fd) != 0) {
            close(fd);
            continue;
        }
        cr = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (cr == 0) {
            *out_fd = fd;
            rc = 0;
            break;
        }
        if (errno == EINPROGRESS || errno == EINTR) {
            int ready = esp32_wait_fd(fd, 0, deadline, 0);
            if (ready == 1) {
                int soerr = 0;
                socklen_t slen = (socklen_t)sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 &&
                    soerr == 0) {
                    *out_fd = fd;
                    rc = 0;
                    break;
                }
            }
        }
        close(fd);
    }
    freeaddrinfo(res);
    return rc;
}

static int esp32_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    esp32_smp_tls *t = (esp32_smp_tls *)ctx;

    if (!t || t->fd < 0)
        return MBEDTLS_ERR_NET_SEND_FAILED;
    for (;;) {
        int n = (int)send(t->fd, buf, len, 0);
        if (n >= 0)
            return n;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
}

static int esp32_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    esp32_smp_tls *t = (esp32_smp_tls *)ctx;

    if (!t || t->fd < 0)
        return MBEDTLS_ERR_NET_RECV_FAILED;
    for (;;) {
        int n = (int)recv(t->fd, buf, len, 0);
        if (n > 0)
            return n;
        if (n == 0)
            return MBEDTLS_ERR_NET_CONN_RESET;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

static int esp32_tls_handshake(esp32_smp_tls *t, uint64_t deadline,
                               uint32_t read_ms, uint32_t write_ms)
{
    for (;;) {
        int ret = mbedtls_ssl_handshake(&t->ssl);
        if (ret == 0)
            return 0;
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            if (esp32_wait_fd(t->fd, 1, deadline, read_ms) != 1)
                return -1;
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (esp32_wait_fd(t->fd, 0, deadline, write_ms) != 1)
                return -1;
            continue;
        }
        ESP_LOGW(TAG, "smp tls handshake failed: %d", ret);
        return -1;
    }
}

static int esp32_tls_write_all(esp32_smp_tls *t, const uint8_t *data,
                               size_t len, uint64_t deadline,
                               uint32_t read_ms, uint32_t write_ms)
{
    size_t off = 0;

    while (off < len) {
        size_t chunk = len - off;
        int ret;

        if (chunk > ESP32_SMP_TLS_CHUNK)
            chunk = ESP32_SMP_TLS_CHUNK;
        ret = mbedtls_ssl_write(&t->ssl, data + off, chunk);
        if (ret > 0) {
            off += (size_t)ret;
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            if (esp32_wait_fd(t->fd, 1, deadline, read_ms) != 1) {
                ESP_LOGW(TAG, "smp tls write wait-read timed out");
                return -1;
            }
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (esp32_wait_fd(t->fd, 0, deadline, write_ms) != 1) {
                ESP_LOGW(TAG, "smp tls write wait-write timed out");
                return -1;
            }
            continue;
        }
        ESP_LOGW(TAG, "smp tls write failed: %d", ret);
        return -1;
    }
    return 0;
}

static int esp32_tls_read_exact(esp32_smp_tls *t, uint8_t *buf, size_t len,
                                uint64_t deadline, uint32_t read_ms,
                                uint32_t write_ms)
{
    size_t off = 0;

    while (off < len) {
        int ret = mbedtls_ssl_read(&t->ssl, buf + off, len - off);
        if (ret > 0) {
            off += (size_t)ret;
            continue;
        }
        if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            ESP_LOGW(TAG, "smp tls peer closed before response");
            return -1;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            if (esp32_wait_fd(t->fd, 1, deadline, read_ms) != 1) {
                ESP_LOGW(TAG, "smp tls read wait-read timed out");
                return -1;
            }
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (esp32_wait_fd(t->fd, 0, deadline, write_ms) != 1) {
                ESP_LOGW(TAG, "smp tls read wait-write timed out");
                return -1;
            }
            continue;
        }
        ESP_LOGW(TAG, "smp tls read failed: %d", ret);
        return -1;
    }
    return 0;
}

static void esp32_tls_close_notify(esp32_smp_tls *t, uint64_t deadline,
                                   uint32_t read_ms, uint32_t write_ms)
{
    if (!t || !t->ssl_ready)
        return;
    for (;;) {
        int ret = mbedtls_ssl_close_notify(&t->ssl);
        if (ret == 0)
            return;
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (esp32_wait_fd(t->fd, 0, deadline, write_ms) != 1)
                return;
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            if (esp32_wait_fd(t->fd, 1, deadline, read_ms) != 1)
                return;
            continue;
        }
        return;
    }
}

static void esp32_smp_tls_destroy(esp32_smp_tls *t)
{
    if (!t)
        return;
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->cacert);
    mbedtls_ctr_drbg_free(&t->drbg);
    mbedtls_entropy_free(&t->entropy);
    free(t);
}

static int esp32_parse_relay_address(const char *relay, uint16_t default_port,
                                     char *host, size_t host_cap,
                                     uint16_t *out_port)
{
    const char *p;
    const char *host_start;
    const char *host_end;
    size_t host_len;
    unsigned long port_val = 0;
    int have_port = 0;

    if (!relay || !host || host_cap == 0u || !out_port)
        return -1;
    p = relay;
    if (strncmp(p, "smp://", 6) == 0) {
        p += 6;
    } else if (strstr(p, "://") != NULL) {
        return -1;
    }
    host_start = p;
    while (*p && *p != ':' && *p != '/')
        p++;
    host_end = p;
    host_len = (size_t)(host_end - host_start);
    if (host_len == 0u || host_len >= host_cap)
        return -1;
    if (*p == ':') {
        p++;
        if (*p < '0' || *p > '9')
            return -1;
        while (*p >= '0' && *p <= '9') {
            port_val = port_val * 10u + (unsigned long)(*p - '0');
            if (port_val > 65535u)
                return -1;
            p++;
            have_port = 1;
        }
        if (!have_port || port_val == 0u)
            return -1;
    }
    if (*p != '\0' && *p != '/')
        return -1;
    memcpy(host, host_start, host_len);
    host[host_len] = '\0';
    *out_port = have_port ? (uint16_t)port_val : default_port;
    return 0;
}

static uint32_t esp32_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void esp32_smp_tls_exchange(popopx_hal_esp32 *h, const char *host,
                                   uint16_t port, const uint8_t *frame,
                                   size_t frame_len)
{
    esp32_smp_tls *t = NULL;
    uint32_t connect_ms = h->cfg.smp_connect_timeout_ms;
    uint32_t read_ms = h->cfg.smp_read_timeout_ms;
    uint32_t write_ms = h->cfg.smp_write_timeout_ms;
    uint64_t start = esp32_mono_ms();
    uint64_t deadline;
    uint64_t connect_deadline;
    uint8_t ack_buf[POPOPX_SMP_MAX_ACK_FRAME_LEN];
    popopx_smp_header hdr;
    popopx_smp_ack_frame ack;
    size_t total;
    int fd = -1;
    int ret;

    if (!connect_ms)
        connect_ms = POPOPX_HAL_ESP32_DEFAULT_SMP_CONNECT_TIMEOUT_MS;
    if (!read_ms)
        read_ms = POPOPX_HAL_ESP32_DEFAULT_SMP_READ_TIMEOUT_MS;
    if (!write_ms)
        write_ms = POPOPX_HAL_ESP32_DEFAULT_SMP_WRITE_TIMEOUT_MS;
    deadline = start + (uint64_t)connect_ms + (uint64_t)read_ms +
               (uint64_t)write_ms;
    connect_deadline = start + (uint64_t)connect_ms;
    if (esp32_tcp_connect(host, port, connect_deadline, &fd) != 0) {
        ESP_LOGW(TAG, "smp tcp connect failed: host=%s port=%u", host,
                 (unsigned)port);
        return;
    }
    t = (esp32_smp_tls *)calloc(1, sizeof(*t));
    if (!t) {
        ESP_LOGW(TAG, "smp tls allocation failed");
        close(fd);
        return;
    }
    t->fd = fd;
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_entropy_init(&t->entropy);
    mbedtls_ctr_drbg_init(&t->drbg);
    mbedtls_x509_crt_init(&t->cacert);

    ret = mbedtls_ctr_drbg_seed(&t->drbg, mbedtls_entropy_func, &t->entropy,
                                (const unsigned char *)"popopx-esp32", 12);
    if (ret != 0) {
        ESP_LOGW(TAG, "smp rng seed failed: %d", ret);
        goto cleanup;
    }
    ret = mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT,
                                      MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        ESP_LOGW(TAG, "smp ssl config failed: %d", ret);
        goto cleanup;
    }
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_ctr_drbg_random, &t->drbg);
    if (h->cfg.smp_allow_insecure) {
        mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        if (!h->ca_pem_copy) {
            ESP_LOGW(TAG, "smp tls ca missing");
            goto cleanup;
        }
        ret = mbedtls_x509_crt_parse(&t->cacert,
                                     (const unsigned char *)h->ca_pem_copy,
                                     h->ca_pem_len + 1u);
        if (ret != 0) {
            ESP_LOGW(TAG, "smp ca parse failed: %d", ret);
            goto cleanup;
        }
        mbedtls_ssl_conf_ca_chain(&t->conf, &t->cacert, NULL);
        mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    ret = mbedtls_ssl_setup(&t->ssl, &t->conf);
    if (ret != 0) {
        ESP_LOGW(TAG, "smp ssl setup failed: %d", ret);
        goto cleanup;
    }
    ret = mbedtls_ssl_set_hostname(&t->ssl, host);
    if (ret != 0) {
        ESP_LOGW(TAG, "smp sni hostname failed: %d", ret);
        goto cleanup;
    }
    mbedtls_ssl_set_bio(&t->ssl, t, esp32_bio_send, esp32_bio_recv, NULL);
    if (esp32_tls_handshake(t, deadline, read_ms, write_ms) != 0)
        goto cleanup;
    t->ssl_ready = 1;
    if (!h->cfg.smp_allow_insecure &&
        mbedtls_ssl_get_verify_result(&t->ssl) != 0) {
        ESP_LOGW(TAG, "smp tls certificate verification failed");
        goto cleanup;
    }
    if (esp32_tls_write_all(t, frame, frame_len, deadline, read_ms,
                            write_ms) != 0)
        goto cleanup;
    if (esp32_tls_read_exact(t, ack_buf, POPOPX_SMP_HEADER_LEN, deadline,
                             read_ms, write_ms) != 0)
        goto cleanup;
    ret = popopx_smp_header_decode(ack_buf, POPOPX_SMP_HEADER_LEN, &hdr);
    if (ret != POPOPX_SMP_OK) {
        ESP_LOGW(TAG, "smp response header invalid: %d", ret);
        goto cleanup;
    }
    if (hdr.msg_type != POPOPX_SMP_MSG_TYPE_ACK) {
        ESP_LOGW(TAG, "smp response unexpected type=0x%02x",
                 (unsigned)hdr.msg_type);
        goto cleanup;
    }
    total = popopx_smp_header_frame_len(&hdr);
    if (total < POPOPX_SMP_HEADER_LEN + POPOPX_SMP_CRC_LEN ||
        total > sizeof(ack_buf)) {
        ESP_LOGW(TAG, "smp response frame length invalid: %u",
                 (unsigned)total);
        goto cleanup;
    }
    if (esp32_tls_read_exact(t, ack_buf + POPOPX_SMP_HEADER_LEN,
                             total - POPOPX_SMP_HEADER_LEN, deadline, read_ms,
                             write_ms) != 0)
        goto cleanup;
    ret = popopx_smp_decode_ack_frame(ack_buf, total, &ack);
    if (ret != POPOPX_SMP_OK) {
        ESP_LOGW(TAG, "smp ack frame invalid: %d", ret);
        goto cleanup;
    }
    ESP_LOGI(TAG, "smp ack status=%u", (unsigned)ack.status);
    if (h->smp_ack_cb)
        h->smp_ack_cb(h->smp_ack_ctx, ack.status, ack.shared_msg_id);

cleanup:
    if (t->ssl_ready)
        esp32_tls_close_notify(t, deadline, read_ms, write_ms);
    if (t->fd >= 0)
        close(t->fd);
    esp32_smp_tls_destroy(t);
}

static void esp32_smp_process_frame(popopx_hal_esp32 *h, const uint8_t *frame,
                                    size_t len)
{
    popopx_smp_header hdr;
    char host[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 1u];
    uint16_t default_port;
    uint16_t port;
    size_t expected_len;
    uint32_t stored_crc;
    int ret;

    if (!h || !frame)
        return;
    ret = popopx_smp_header_decode(frame, len, &hdr);
    if (ret != POPOPX_SMP_OK) {
        ESP_LOGW(TAG, "smp frame header invalid: %d", ret);
        return;
    }
    expected_len = popopx_smp_header_frame_len(&hdr);
    if (expected_len != len) {
        ESP_LOGW(TAG, "smp frame length mismatch: %u != %u",
                 (unsigned)expected_len, (unsigned)len);
        return;
    }
    stored_crc = esp32_read_be32(frame + len - POPOPX_SMP_CRC_LEN);
    if (stored_crc != popopx_smp_crc32(frame, len - POPOPX_SMP_CRC_LEN)) {
        ESP_LOGW(TAG, "smp frame crc mismatch");
        return;
    }
    default_port = h->cfg.smp_port ? h->cfg.smp_port : ESP32_SMP_DEFAULT_PORT;
    if (hdr.msg_type == POPOPX_SMP_MSG_TYPE_SEND_ENVELOPE) {
        if (h->cfg.smp_host[0] == '\0') {
            ESP_LOGW(TAG, "smp gateway host not configured");
            return;
        }
        snprintf(host, sizeof(host), "%s", h->cfg.smp_host);
        port = default_port;
    } else if (hdr.msg_type == POPOPX_SMP_MSG_TYPE_SEND_PUBLIC_BRIDGE) {
        popopx_smp_public_bridge_frame *pub =
            (popopx_smp_public_bridge_frame *)calloc(1, sizeof(*pub));
        if (!pub) {
            ESP_LOGW(TAG, "smp public frame allocation failed");
            return;
        }
        ret = popopx_smp_decode_public_bridge_frame(frame, len, pub);
        if (ret != POPOPX_SMP_OK) {
            ESP_LOGW(TAG, "smp public frame decode failed: %d", ret);
            free(pub);
            return;
        }
        ret = esp32_parse_relay_address(pub->relay_address, default_port,
                                        host, sizeof(host), &port);
        free(pub);
        if (ret != 0) {
            ESP_LOGW(TAG, "smp public relay address invalid");
            return;
        }
    } else {
        ESP_LOGW(TAG, "smp unsupported msg_type=0x%02x",
                 (unsigned)hdr.msg_type);
        return;
    }
    esp32_smp_tls_exchange(h, host, port, frame, len);
}

static void esp32_smp_worker_task(void *arg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)arg;

    for (;;) {
        esp32_smp_job job;

        if (xQueueReceive(h->smp_queue, &job,
                          pdMS_TO_TICKS(ESP32_SMP_WORKER_POLL_MS)) == pdTRUE) {
            if (job.frame) {
                esp32_smp_process_frame(h, job.frame, job.len);
                free(job.frame);
            }
        }
        if (h->smp_stopping) {
            while (xQueueReceive(h->smp_queue, &job, 0) == pdTRUE)
                free(job.frame);
            break;
        }
    }
    xSemaphoreGive(h->smp_done_sem);
    vTaskDelete(NULL);
}

static int esp32_smp_enqueue_owned(popopx_hal_esp32 *h, uint8_t *frame,
                                   size_t len)
{
    esp32_smp_job job;

    if (!h || !frame)
        return POPOPX_HAL_ERR_ARG;
    if (h->smp_stopping || !h->smp_queue) {
        free(frame);
        return POPOPX_HAL_ERR_UNSUPPORTED;
    }
    job.frame = frame;
    job.len = len;
    if (xQueueSend(h->smp_queue, &job, 0) != pdTRUE) {
        free(frame);
        return POPOPX_HAL_ERR_BUFFER;
    }
    return POPOPX_HAL_OK;
}

static int esp32_smp_rc_to_hal(int rc)
{
    switch (rc) {
    case POPOPX_SMP_OK:
        return POPOPX_HAL_OK;
    case POPOPX_SMP_ERR_ARG:
        return POPOPX_HAL_ERR_ARG;
    case POPOPX_SMP_ERR_BUFFER:
    case POPOPX_SMP_ERR_TOO_LARGE:
        return POPOPX_HAL_ERR_BUFFER;
    default:
        return POPOPX_HAL_ERR_IO;
    }
}

static int esp32_smp_send(void *ctx, const char *recipient_fp,
                          const uint8_t *data, size_t len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    uint8_t *frame;
    size_t frame_len = 0;
    int rc;

    if (!h)
        return POPOPX_HAL_ERR_ARG;
    if (!h->cfg.smp_host[0])
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (!h->cfg.smp_allow_insecure && !h->ca_pem_copy)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (h->smp_stopping)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    frame = (uint8_t *)malloc(ESP32_SMP_FRAME_MAX);
    if (!frame)
        return POPOPX_HAL_ERR_IO;
    rc = popopx_smp_encode_send_frame(recipient_fp, data, len, frame,
                                      ESP32_SMP_FRAME_MAX, &frame_len);
    if (rc != POPOPX_SMP_OK) {
        free(frame);
        return esp32_smp_rc_to_hal(rc);
    }
    return esp32_smp_enqueue_owned(h, frame, frame_len);
}

static int esp32_smp_send_public(void *ctx, const char *recipient_fp,
                                 const char *relay_address,
                                 const uint8_t recipient_key[32],
                                 const char *queue_id,
                                 const uint8_t *data, size_t len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    popopx_smp_public_bridge_target_t target;
    uint8_t *frame;
    size_t frame_len = 0;
    int rc;

    (void)recipient_fp;
    if (!h)
        return POPOPX_HAL_ERR_ARG;
    if (!h->cfg.smp_allow_insecure && !h->ca_pem_copy)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (h->smp_stopping)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (!relay_address || !recipient_key)
        return POPOPX_HAL_ERR_ARG;
    {
        char host_check[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 1u];
        uint16_t port_check;
        uint16_t default_port = h->cfg.smp_port ? h->cfg.smp_port
                                                : ESP32_SMP_DEFAULT_PORT;
        if (esp32_parse_relay_address(relay_address, default_port, host_check,
                                      sizeof(host_check),
                                      &port_check) != 0)
            return POPOPX_HAL_ERR_ARG;
    }
    target.relay_address = relay_address;
    memcpy(target.recipient_key, recipient_key, sizeof(target.recipient_key));
    target.queue_id = queue_id;
    frame = (uint8_t *)malloc(ESP32_SMP_FRAME_MAX);
    if (!frame)
        return POPOPX_HAL_ERR_IO;
    rc = popopx_smp_encode_public_bridge_frame(&target, data, len, frame,
                                               ESP32_SMP_FRAME_MAX,
                                               &frame_len);
    if (rc != POPOPX_SMP_OK) {
        free(frame);
        return esp32_smp_rc_to_hal(rc);
    }
    return esp32_smp_enqueue_owned(h, frame, frame_len);
}

static int esp32_smp_send_public_native(void *ctx, const char *recipient_fp,
                                        const char *relay_address,
                                        const uint8_t recipient_key[32],
                                        const char *queue_id,
                                        const char *message_id,
                                        const uint8_t *data, size_t len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    popopx_smp_public_bridge_target_t target;
    uint8_t *frame;
    size_t frame_len = 0;
    int rc;

    (void)recipient_fp;
    if (!h)
        return POPOPX_HAL_ERR_ARG;
    if (!h->cfg.smp_allow_insecure && !h->ca_pem_copy)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (h->smp_stopping)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (!relay_address || !recipient_key || !message_id)
        return POPOPX_HAL_ERR_ARG;
    {
        int key_nonzero = 0;
        size_t i;
        for (i = 0; i < POPOPX_HAL_ESP32_BRIDGE_KEY_LEN; i++) {
            if (h->cfg.bridge_sender_private_key[i] != 0u) {
                key_nonzero = 1;
                break;
            }
        }
        if (!key_nonzero)
            return POPOPX_HAL_ERR_UNSUPPORTED;
    }
    {
        char host_check[POPOPX_SMP_MAX_RELAY_ADDRESS_LEN + 1u];
        uint16_t port_check;
        uint16_t default_port = h->cfg.smp_port ? h->cfg.smp_port
                                                : ESP32_SMP_DEFAULT_PORT;
        if (esp32_parse_relay_address(relay_address, default_port, host_check,
                                      sizeof(host_check),
                                      &port_check) != 0)
            return POPOPX_HAL_ERR_ARG;
    }
    memset(&target, 0, sizeof(target));
    target.relay_address = relay_address;
    memcpy(target.recipient_key, recipient_key, sizeof(target.recipient_key));
    target.queue_id = queue_id;
    target.carrier = POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1;
    target.sender_private_key = h->cfg.bridge_sender_private_key;
    target.message_id = message_id;
    frame = (uint8_t *)malloc(ESP32_SMP_FRAME_MAX);
    if (!frame)
        return POPOPX_HAL_ERR_IO;
    rc = popopx_smp_encode_public_bridge_frame(&target, data, len, frame,
                                               ESP32_SMP_FRAME_MAX,
                                               &frame_len);
    if (rc != POPOPX_SMP_OK) {
        free(frame);
        return esp32_smp_rc_to_hal(rc);
    }
    return esp32_smp_enqueue_owned(h, frame, frame_len);
}

static int esp32_ble_ready(void *ctx)
{
#if POPOPX_ESP32_NIMBLE
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    int ready;
    if (!h)
        return 0;
    esp32_lock(h);
    ready = h->connected && h->notify_val != 0;
    esp32_unlock(h);
    return ready;
#else
    (void)ctx;
    return 0;
#endif
}

static int esp32_ble_send(void *ctx, const uint8_t *data, size_t len)
{
#if POPOPX_ESP32_NIMBLE
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    struct os_mbuf *om;
    uint16_t conn_handle = 0;
    uint16_t notify_val = 0;
    uint16_t mtu;
    int active = 0;
    int rc;

    if (!h || !data || len == 0)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    esp32_lock(h);
    if (h->connected && h->notify_val != 0) {
        conn_handle = h->conn_handle;
        notify_val = h->notify_val;
        active = 1;
    }
    esp32_unlock(h);
    if (!active)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (!h->ble_tx_lock)
        return POPOPX_HAL_ERR_IO;
    mtu = ble_att_mtu(conn_handle);
    if (mtu <= 3 || len > (size_t)(mtu - 3))
        return POPOPX_HAL_ERR_BUFFER;
    if (len > 0xFFFFu)
        return POPOPX_HAL_ERR_BUFFER;
    (void)xSemaphoreTake(h->ble_tx_lock, portMAX_DELAY);
    om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
    if (!om) {
        (void)xSemaphoreGive(h->ble_tx_lock);
        return POPOPX_HAL_ERR_IO;
    }
    rc = ble_gatts_notify_custom(conn_handle, notify_val, om);
    (void)xSemaphoreGive(h->ble_tx_lock);
    if (rc != 0)
        return POPOPX_HAL_ERR_IO;
    return POPOPX_HAL_OK;
#else
    (void)ctx;
    (void)data;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
#endif
}

static int esp32_storage_read(void *ctx, const char *key, uint8_t *buf,
                              size_t cap, size_t *out_len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    nvs_handle_t nh;
    esp_err_t err;
    size_t vlen = cap;

    if (!h || !key || !buf || !out_len)
        return POPOPX_HAL_ERR_ARG;
    err = nvs_open(h->cfg.nvs_namespace, NVS_READONLY, &nh);
    if (err == ESP_ERR_NVS_NOT_FOUND)
        return POPOPX_HAL_ERR_NOT_FOUND;
    if (err != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    err = nvs_get_blob(nh, key, buf, &vlen);
    nvs_close(nh);
    if (err == ESP_ERR_NVS_NOT_FOUND)
        return POPOPX_HAL_ERR_NOT_FOUND;
    if (err == ESP_ERR_NVS_INVALID_LENGTH)
        return POPOPX_HAL_ERR_BUFFER;
    if (err != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    if (vlen > cap)
        return POPOPX_HAL_ERR_BUFFER;
    *out_len = vlen;
    return POPOPX_HAL_OK;
}

static int esp32_storage_write(void *ctx, const char *key, const uint8_t *data,
                               size_t len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    nvs_handle_t nh;
    esp_err_t err;

    if (!h || !key || (len > 0 && !data))
        return POPOPX_HAL_ERR_ARG;
    err = nvs_open(h->cfg.nvs_namespace, NVS_READWRITE, &nh);
    if (err != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    err = nvs_set_blob(nh, key, data, len);
    if (err == ESP_OK)
        err = nvs_commit(nh);
    nvs_close(nh);
    if (err == ESP_ERR_NVS_NOT_ENOUGH_SPACE)
        return POPOPX_HAL_ERR_BUFFER;
    return err == ESP_OK ? POPOPX_HAL_OK : POPOPX_HAL_ERR_IO;
}

static void esp32_log(void *ctx, int level, const char *msg)
{
    esp_log_level_t lvl = ESP_LOG_INFO;
    (void)ctx;
    if (!msg)
        return;
    switch (level) {
    case POPOPX_HAL_LOG_ERROR:
        lvl = ESP_LOG_ERROR;
        break;
    case POPOPX_HAL_LOG_WARN:
        lvl = ESP_LOG_WARN;
        break;
    case POPOPX_HAL_LOG_INFO:
        lvl = ESP_LOG_INFO;
        break;
    default:
        lvl = ESP_LOG_DEBUG;
        break;
    }
    esp_log_write(lvl, TAG, "%s\n", msg);
}

int popopx_hal_esp32_wifi_connect(popopx_hal_esp32 *handle, const char *ssid,
                                  const char *password)
{
#if defined(CONFIG_ESP_WIFI_ENABLED)
    esp_err_t err;
    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    wifi_config_t wc;
    size_t sl;
    size_t pl;

    if (!handle || !ssid)
        return POPOPX_HAL_ERR_ARG;
    sl = strlen(ssid);
    pl = password ? strlen(password) : 0;
    if (sl == 0 || sl > sizeof(wc.sta.ssid) ||
        pl > sizeof(wc.sta.password))
        return POPOPX_HAL_ERR_ARG;
    err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
        return POPOPX_HAL_ERR_IO;
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
        return POPOPX_HAL_ERR_IO;
    if (!handle->sta_netif) {
        handle->sta_netif = esp_netif_create_default_wifi_sta();
        if (!handle->sta_netif)
            return POPOPX_HAL_ERR_IO;
    }
    err = esp_wifi_init(&init_cfg);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
        return POPOPX_HAL_ERR_IO;
    handle->wifi_inited = 1;
    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    memset(&wc, 0, sizeof(wc));
    memcpy(wc.sta.ssid, ssid, sl);
    if (pl > 0)
        memcpy(wc.sta.password, password, pl);
    wc.sta.threshold.authmode = pl > 0 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    err = esp_wifi_set_config(WIFI_IF_STA, &wc);
    if (err != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    err = esp_wifi_start();
    if (err != ESP_OK && err != ESP_ERR_WIFI_STATE)
        return POPOPX_HAL_ERR_IO;
    err = esp_wifi_connect();
    if (err != ESP_OK && err != ESP_ERR_WIFI_STATE &&
        err != ESP_ERR_WIFI_CONN)
        return POPOPX_HAL_ERR_IO;
    return POPOPX_HAL_OK;
#else
    (void)handle;
    (void)ssid;
    (void)password;
    return POPOPX_HAL_ERR_UNSUPPORTED;
#endif
}

static const popopx_hal_ops g_esp32_ops = {
    esp32_time_ms,
    esp32_wall_time_ms,
    esp32_random_bytes,
    esp32_smp_is_online,
    esp32_smp_send,
    esp32_ble_ready,
    esp32_ble_send,
    esp32_storage_read,
    esp32_storage_write,
    esp32_log,
    esp32_smp_send_public,
    esp32_smp_send_public_native,
};

int popopx_hal_esp32_bind(popopx_hal *hal, popopx_hal_esp32 *handle)
{
    if (!hal || !handle)
        return POPOPX_HAL_ERR_ARG;
    hal->ops = &g_esp32_ops;
    hal->ctx = handle;
    return POPOPX_HAL_OK;
}

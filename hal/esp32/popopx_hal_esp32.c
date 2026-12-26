/*
 * ESP-IDF HAL implementation for popopx_transport_router.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/hal_esp32.h"

#include "sdkconfig.h"

#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"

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
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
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

static const char *TAG = "popopx-hal";

struct popopx_hal_esp32 {
    popopx_hal_esp32_config cfg;
    char *ca_pem_copy;
    int started_ble;
#if defined(CONFIG_ESP_WIFI_ENABLED)
    esp_netif_t *sta_netif;
    int wifi_inited;
#endif
    popopx_hal_esp32_rx_cb rx_cb;
    void *rx_ctx;
#if POPOPX_ESP32_NIMBLE
    uint16_t tx_val;
    uint16_t conn_handle;
    volatile int connected;
    uint8_t ble_rx_buf[POPOPX_HAL_ESP32_MAX_BLE_FRAME];
#endif
};

#if POPOPX_ESP32_NIMBLE
static popopx_hal_esp32 *g_ble_instance;

#define ESP32_UUID_SVC_BYTES                                                 \
    0x60, 0x59, 0x4a, 0x3b, 0x2c, 0x1e, 0x7d, 0x8f, 0x9a, 0x4b, 0x4e, 0x2c,  \
        0xa1, 0xf5, 0xa6, 0xd3
#define ESP32_UUID_RX_BYTES                                                  \
    0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x0f, 0x8e, 0x9d, 0x3c, 0x4b, 0x6f, 0x5a,  \
        0xe2, 0xd4, 0xc1, 0xb7
#define ESP32_UUID_TX_BYTES                                                  \
    0x6f, 0x5e, 0x4d, 0x3c, 0x2b, 0x1f, 0x8f, 0x9e, 0x4d, 0x4c, 0x70, 0x6b,  \
        0xb4, 0xf6, 0xe3, 0xc8

static const ble_uuid128_t g_svc_uuid =
    BLE_UUID128_INIT(ESP32_UUID_SVC_BYTES);
static const ble_uuid128_t g_rx_uuid =
    BLE_UUID128_INIT(ESP32_UUID_RX_BYTES);
static const ble_uuid128_t g_tx_uuid =
    BLE_UUID128_INIT(ESP32_UUID_TX_BYTES);

static int gatt_access(uint16_t conn, uint16_t attr,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    popopx_hal_esp32 *h = g_ble_instance;

    (void)conn;
    (void)attr;
    (void)arg;
    if (!h)
        return BLE_ATT_ERR_UNLIKELY;
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t got = OS_MBUF_PKTLEN(ctxt->om);
        if (got == 0 || got > sizeof(h->ble_rx_buf))
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        if (ble_hs_mbuf_to_flat(ctxt->om, h->ble_rx_buf,
                                sizeof(h->ble_rx_buf), &got) != 0)
            return BLE_ATT_ERR_UNLIKELY;
        if (h->rx_cb)
            h->rx_cb(h->rx_ctx, h->ble_rx_buf, got);
        return 0;
    }
    return 0;
}

static struct ble_gatt_chr_def g_chrs[] = {
    {.uuid = &g_rx_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP},
    {.uuid = &g_tx_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_NOTIFY},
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
        ble_uuid_cmp(ctxt->chr.chr_def->uuid, &g_tx_uuid.u) == 0)
        g_ble_instance->tx_val = ctxt->chr.val_handle;
}

static int gap_event(struct ble_gap_event *event, void *arg);

static void start_advertising(popopx_hal_esp32 *h)
{
    struct ble_hs_adv_fields fields;
    struct ble_hs_adv_fields rsp;
    const char *name = "POPOPX-RELAY";

    (void)h;
    ble_svc_gap_device_name_set(name);
    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &g_svc_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;
    (void)ble_gap_adv_set_fields(&fields);
    memset(&rsp, 0, sizeof(rsp));
    rsp.name = (uint8_t *)name;
    rsp.name_len = (uint8_t)strlen(name);
    rsp.name_is_complete = 1;
    (void)ble_gap_adv_rsp_set_fields(&rsp);
    (void)ble_gap_adv_start(BLE_GAP_CONN_MODE_UND, NULL, BLE_HS_FOREVER,
                            &g_adv_params, gap_event, h);
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)arg;

    if (!h)
        return 0;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            start_advertising(h);
            return 0;
        }
        if (h->connected) {
            (void)ble_gap_terminate(event->connect.conn_handle,
                                    BLE_ERR_CONN_LIMIT);
            return 0;
        }
        h->conn_handle = event->connect.conn_handle;
        h->connected = 1;
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        if (h->connected &&
            event->disconnect.conn.conn_handle == h->conn_handle) {
            h->connected = 0;
            h->conn_handle = 0;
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
    if (g_ble_instance)
        start_advertising(g_ble_instance);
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
#endif /* POPOPX_ESP32_NIMBLE */

void popopx_hal_esp32_config_default(popopx_hal_esp32_config *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    memcpy(cfg->nvs_namespace, "popopx_hal", 11);
    cfg->smp_port = 443;
    cfg->enable_ble = 1;
}

popopx_hal_esp32 *popopx_hal_esp32_new(const popopx_hal_esp32_config *cfg)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)calloc(1, sizeof(*h));
    if (!h)
        return NULL;
    popopx_hal_esp32_config_default(&h->cfg);
    if (cfg) {
        h->cfg = *cfg;
        if (h->cfg.nvs_namespace[0] == '\0' ||
            strlen(h->cfg.nvs_namespace) >=
                POPOPX_HAL_ESP32_NVS_NAMESPACE_MAX) {
            memcpy(h->cfg.nvs_namespace, "popopx_hal", 11);
        }
        if (!h->cfg.smp_port)
            h->cfg.smp_port = 443;
    }
    if (h->cfg.smp_ca_pem) {
        size_t n = strlen(h->cfg.smp_ca_pem) + 1u;
        h->ca_pem_copy = (char *)malloc(n);
        if (!h->ca_pem_copy) {
            free(h);
            return NULL;
        }
        memcpy(h->ca_pem_copy, h->cfg.smp_ca_pem, n);
    }
    return h;
}

void popopx_hal_esp32_delete(popopx_hal_esp32 *handle)
{
    if (!handle)
        return;
    free(handle->ca_pem_copy);
    free(handle);
}

void popopx_hal_esp32_set_rx_callback(popopx_hal_esp32 *handle,
                                      popopx_hal_esp32_rx_cb cb, void *ctx)
{
    if (!handle)
        return;
    handle->rx_cb = cb;
    handle->rx_ctx = ctx;
}

int popopx_hal_esp32_start_ble(popopx_hal_esp32 *handle)
{
#if POPOPX_ESP32_NIMBLE
    if (!handle)
        return POPOPX_HAL_ERR_ARG;
    if (handle->started_ble)
        return POPOPX_HAL_OK;
    g_ble_instance = handle;
    if (nimble_port_init() != ESP_OK)
        return POPOPX_HAL_ERR_IO;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.gatts_register_cb = gatt_register_cb;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_store_config_init();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    if (ble_gatts_count_cfg(g_svcs) != 0 ||
        ble_gatts_add_svcs(g_svcs) != 0)
        return POPOPX_HAL_ERR_IO;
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

static uint64_t esp32_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static uint64_t esp32_wall_time_ms(void *ctx)
{
    struct timeval tv;
    (void)ctx;
    if (gettimeofday(&tv, NULL) != 0)
        return 0;
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)(tv.tv_usec / 1000);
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

static int tls_write_all(mbedtls_ssl_context *ssl, const uint8_t *data,
                         size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = mbedtls_ssl_write(ssl, data + off, len - off);
        if (n == MBEDTLS_ERR_SSL_WANT_READ ||
            n == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

static int esp32_smp_send(void *ctx, const char *recipient_fp,
                          const uint8_t *data, size_t len)
{
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt cacert;
    char port[8];
    uint8_t hdr[6];
    size_t fp_len = 0;
    int rc = POPOPX_HAL_ERR_IO;
    int ret = 0;
    int ssl_inited = 0;
    int conf_inited = 0;
    int entropy_inited = 0;
    int drbg_inited = 0;
    int ca_inited = 0;
    int net_inited = 0;

    if (!h || (!data && len > 0) || len > 0xFFFFFFFFu)
        return POPOPX_HAL_ERR_ARG;
    if (!h->cfg.smp_host[0])
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (!h->cfg.smp_allow_insecure && !h->ca_pem_copy)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    if (recipient_fp) {
        fp_len = strlen(recipient_fp);
        if (fp_len > 0xFFFFu)
            return POPOPX_HAL_ERR_ARG;
    }
    memset(&net, 0, sizeof(net));
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509_crt_init(&cacert);
    ssl_inited = 1;
    conf_inited = 1;
    entropy_inited = 1;
    drbg_inited = 1;
    ca_inited = 1;
    mbedtls_net_init(&net);
    net_inited = 1;

    ret = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                (const unsigned char *)"popopx-esp32", 12);
    if (ret != 0)
        goto done;
    ret = mbedtls_ssl_config_defaults(
        &conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0)
        goto done;
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    if (h->cfg.smp_allow_insecure) {
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        ret = mbedtls_x509_crt_parse(
            &cacert, (const unsigned char *)h->ca_pem_copy,
            strlen(h->ca_pem_copy) + 1u);
        if (ret != 0)
            goto done;
        mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    ret = mbedtls_ssl_setup(&ssl, &conf);
    if (ret != 0)
        goto done;
    if (!h->cfg.smp_allow_insecure) {
        ret = mbedtls_ssl_set_hostname(&ssl, h->cfg.smp_host);
        if (ret != 0)
            goto done;
    }
    snprintf(port, sizeof(port), "%u", (unsigned)h->cfg.smp_port);
    ret = mbedtls_net_connect(&net, h->cfg.smp_host, port,
                              MBEDTLS_NET_PROTO_TCP);
    if (ret != 0)
        goto done;
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
    while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
            ret == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        goto done;
    }
    if (!h->cfg.smp_allow_insecure &&
        mbedtls_ssl_get_verify_result(&ssl) != 0) {
        ret = -1;
        goto done;
    }
    /* SMP gateway request frame: u16 BE recipient_len | recipient_fp |
     * u32 BE envelope_len | envelope JSON. */
    hdr[0] = (uint8_t)(fp_len >> 8);
    hdr[1] = (uint8_t)fp_len;
    hdr[2] = (uint8_t)(len >> 24);
    hdr[3] = (uint8_t)(len >> 16);
    hdr[4] = (uint8_t)(len >> 8);
    hdr[5] = (uint8_t)len;
    if (tls_write_all(&ssl, hdr, sizeof(hdr)) != 0)
        goto done;
    if (fp_len > 0 &&
        tls_write_all(&ssl, (const uint8_t *)recipient_fp, fp_len) != 0)
        goto done;
    if (len > 0 && tls_write_all(&ssl, data, len) != 0)
        goto done;
    rc = POPOPX_HAL_OK;
done:
    if (ret != 0 && rc != POPOPX_HAL_OK)
        ESP_LOGW(TAG, "smp tls send failed: %d", ret);
    if (ssl_inited)
        mbedtls_ssl_free(&ssl);
    if (conf_inited)
        mbedtls_ssl_config_free(&conf);
    if (ca_inited)
        mbedtls_x509_crt_free(&cacert);
    if (drbg_inited)
        mbedtls_ctr_drbg_free(&drbg);
    if (entropy_inited)
        mbedtls_entropy_free(&entropy);
    if (net_inited)
        mbedtls_net_free(&net);
    return rc;
}

static int esp32_ble_ready(void *ctx)
{
#if POPOPX_ESP32_NIMBLE
    popopx_hal_esp32 *h = (popopx_hal_esp32 *)ctx;
    return h && h->connected && h->tx_val != 0;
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
    uint16_t mtu;
    if (!h || !data || len == 0 || !h->connected || !h->tx_val)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    mtu = ble_att_mtu(h->conn_handle);
    if (mtu <= 3 || len > (size_t)(mtu - 3))
        return POPOPX_HAL_ERR_BUFFER;
    om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
    if (!om)
        return POPOPX_HAL_ERR_IO;
    if (ble_gatts_notify_custom(h->conn_handle, h->tx_val, om) != 0)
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
    if (err != ESP_OK && err != ESP_ERR_WIFI_STATE)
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
};

int popopx_hal_esp32_bind(popopx_hal *hal, popopx_hal_esp32 *handle)
{
    if (!hal || !handle)
        return POPOPX_HAL_ERR_ARG;
    hal->ops = &g_esp32_ops;
    hal->ctx = handle;
    return POPOPX_HAL_OK;
}

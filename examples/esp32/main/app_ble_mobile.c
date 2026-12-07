/*
 * PECS BLE Mobile Profile bridge (ESP32-S3, NimBLE).
 *
 * Implements docs/en/mobile-profile.md: service 5ec50001-... with
 *   0002 RX          write  - length-prefixed D2D frames from the phone
 *   0003 TX          notify - D2D frames addressed to the phone
 *   0004 Offer       read   - popopx://pair?v=1&d=... pairing offer URI
 *   0005 Authorization write/read - signed device credential + status
 *   0006 CRL         write  - signed revocation list pushed by the phone
 *
 * The phone is the Noise initiator; the high-level popopx handle answers on
 * link 1 through the transport hooks below. Gated by CONFIG_APP_BLE_MOBILE.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "sdkconfig.h"

#include "app_ble_mobile.h"

#if CONFIG_APP_BLE_MOBILE

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "nvs.h"

#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "store/config/ble_store_config.h"

/* The pinned esp-nimble tree ships no prototype for the store init
 * (ble_hs_pvcy.c and IDF's NimBLE examples declare it at file scope). */
void ble_store_config_init(void);

#include "popopx/pecs.h"
#include "popopx/popopx.h"
#include "popopx/transport.h"

static const char *TAG = "pecs-ble";

#define PECS_NVS_NAMESPACE "pecs"
#define PECS_BLE_LINK 1
#define PECS_CRL_BUF_MAX 1024
#define PECS_BLE_RX_SLOTS 4

/* The GATT access callback runs on the NimBLE host task; complete frames
 * are queued and injected by the event task, the only owner of the
 * popopx handle (mobile-profile.md concurrency contract). */
struct ble_rx_msg {
    uint16_t len;
    uint8_t data[PECS_MAX_FRAME_SIZE];
};

/* 5ec500NN-706f-4f70-8a2b-706f706f7821 (little-endian byte order). */
#define PECS_UUID_BYTES(n)                                                   \
    0x21, 0x78, 0x6f, 0x70, 0x6f, 0x70, 0x2b, 0x8a, 0x70, 0x4f, 0x6f,      \
        0x70, (n), 0x00, 0xc5, 0x5e

static const ble_uuid128_t g_svc_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x01));
static const ble_uuid128_t g_rx_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x02));
static const ble_uuid128_t g_tx_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x03));
static const ble_uuid128_t g_offer_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x04));
static const ble_uuid128_t g_auth_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x05));
static const ble_uuid128_t g_crl_uuid = BLE_UUID128_INIT(PECS_UUID_BYTES(0x06));

static struct {
    char offer_uri[PECS_PAIR_URI_MAX];
    char status[48];
    uint16_t tx_val;
    uint16_t conn;
    int ready;
} g_ble;

static const popopx_identity *g_id;
static uint8_t g_anchor[32];
static int g_anchor_ok;

static popopx g_h;
static popopx_storage g_store;
static popopx_transport g_tx;
static QueueHandle_t g_rx_q;

static uint8_t g_auth_pending[PECS_CRED_MAX_SIZE];
static size_t g_auth_pending_len;
static uint8_t g_crl_pending[PECS_CRL_BUF_MAX];
static size_t g_crl_pending_len;
static volatile int g_reinit_pending;

/* ---- NVS key/value storage adapter ------------------------------------ */

static int nvs_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                    size_t *len)
{
    nvs_handle_t h;
    size_t vlen = cap;

    (void)ctx;
    if (nvs_open(PECS_NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK)
        return POPOPX_ERR_NOTFOUND;
    if (nvs_get_blob(h, key, buf, &vlen) != ESP_OK) {
        nvs_close(h);
        return POPOPX_ERR_NOTFOUND;
    }
    nvs_close(h);
    if (vlen > cap)
        return POPOPX_ERR_BUFFER;
    *len = vlen;
    return POPOPX_OK;
}

static int nvs_write(void *ctx, const char *key, const uint8_t *buf,
                     size_t len)
{
    nvs_handle_t h;
    int rc = POPOPX_ERR_IO;

    (void)ctx;
    if (nvs_open(PECS_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK)
        return POPOPX_ERR_IO;
    if (nvs_set_blob(h, key, buf, len) == ESP_OK && nvs_commit(h) == ESP_OK)
        rc = POPOPX_OK;
    nvs_close(h);
    return rc;
}

static int nvs_erase(void *ctx, const char *key)
{
    nvs_handle_t h;
    esp_err_t err;

    (void)ctx;
    if (nvs_open(PECS_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK)
        return POPOPX_ERR_IO;
    err = nvs_erase_key(h, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return POPOPX_ERR_NOTFOUND;
    }
    if (err == ESP_OK)
        (void)nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK ? POPOPX_OK : POPOPX_ERR_IO;
}

/* ---- mobile profile helpers ------------------------------------------- */

static int hex_byte(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_anchor(const char *hex, uint8_t out[32])
{
    size_t i;

    if (!hex || strlen(hex) != 64)
        return -1;
    for (i = 0; i < 32; i++) {
        int hi = hex_byte(hex[2 * i]);
        int lo = hex_byte(hex[2 * i + 1]);

        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void generate_offer(void)
{
    popopx_signer signer;
    popopx_pair_offer offer;
    uint8_t raw[PECS_PAIR_OFFER_LEN];

    popopx_signer_software(&signer, g_id);
    if (popopx_pair_offer_create(&offer, &signer, NULL, 0, raw) !=
            POPOPX_OK ||
        popopx_pair_offer_uri(&offer, g_ble.offer_uri,
                              sizeof(g_ble.offer_uri)) != POPOPX_OK) {
        g_ble.offer_uri[0] = '\0';
        return;
    }
    /* The QR content. Grep for this prefix on the serial console. */
    ESP_LOGI(TAG, "%s", g_ble.offer_uri);
}

static int cred_verify(const uint8_t *buf, size_t len)
{
    popopx_credential cred;
    int rc;

    if (!g_anchor_ok)
        return POPOPX_ERR_CREDENTIAL;
    rc = popopx_credential_decode(&cred, buf, len);
    if (rc != POPOPX_OK)
        return rc;
    if (memcmp(cred.subject, g_id->pub, 32) != 0)
        return POPOPX_ERR_BINDING;
    if (popopx_identity_verify(g_anchor, buf, len - PECS_ED25519_SIG_LEN,
                               cred.signature) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (!popopx_credential_has_cap(&cred, PECS_CAP_MESSAGE))
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}

static int handle_init(void)
{
    popopx_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = g_id;
    cfg.transport = &g_tx;
    cfg.storage = &g_store;
    cfg.trust_anchor = g_anchor_ok ? g_anchor : NULL;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.link = PECS_BLE_LINK;
    if (popopx_init(&g_h, &cfg) != POPOPX_OK)
        return -1;
    (void)popopx_subscribe(&g_h, "cmd");
    g_ble.ready = 1;
    return 0;
}

/* ---- GATT ------------------------------------------------------------- */

static int gatt_access(uint16_t conn, uint16_t attr,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn;
    (void)attr;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        const char *text = NULL;

        if (ble_uuid_cmp(ctxt->chr->uuid, &g_offer_uuid.u) == 0)
            text = g_ble.offer_uri;
        else if (ble_uuid_cmp(ctxt->chr->uuid, &g_auth_uuid.u) == 0)
            text = g_ble.status;
        if (!text)
            return 0;
        return os_mbuf_append(ctxt->om, text, strlen(text)) == 0
                   ? 0
                   : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t len = OS_MBUF_PKTLEN(ctxt->om);

        if (ble_uuid_cmp(ctxt->chr->uuid, &g_rx_uuid.u) == 0) {
            static uint8_t hdr[2];
            static size_t hdr_len;
            static size_t need;
            static uint8_t frame[PECS_MAX_FRAME_SIZE];
            static size_t fill;
            uint8_t buf[512];
            uint16_t got = len;

            if (got > sizeof(buf))
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            for (uint16_t i = 0; i < got; i++) {
                uint8_t b = buf[i];

                if (hdr_len < 2) {
                    hdr[hdr_len++] = b;
                    if (hdr_len == 2) {
                        need = (size_t)hdr[0] | ((size_t)hdr[1] << 8);
                        fill = 0;
                        if (need < PECS_D2D_HEADER_SIZE ||
                            need > PECS_MAX_FRAME_SIZE)
                            hdr_len = 0;
                    }
                } else {
                    frame[fill++] = b;
                    if (fill == need) {
                        struct ble_rx_msg m;

                        m.len = (uint16_t)fill;
                        memcpy(m.data, frame, fill);
                        (void)xQueueSend(g_rx_q, &m, 0);
                        hdr_len = 0;
                    }
                }
            }
            return 0;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &g_auth_uuid.u) == 0) {
            uint16_t got = len;

            if (got > sizeof(g_auth_pending))
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (ble_hs_mbuf_to_flat(ctxt->om, g_auth_pending,
                                    sizeof(g_auth_pending), &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            g_auth_pending_len = got;
            g_reinit_pending = 1;
            return 0;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &g_crl_uuid.u) == 0) {
            uint16_t got = len;

            if (got > sizeof(g_crl_pending))
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (ble_hs_mbuf_to_flat(ctxt->om, g_crl_pending,
                                    sizeof(g_crl_pending), &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            g_crl_pending_len = got;
            g_reinit_pending = 2;
            return 0;
        }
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
    {.uuid = &g_offer_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_READ},
    {.uuid = &g_auth_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE},
    {.uuid = &g_crl_uuid.u,
     .access_cb = gatt_access,
     .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP},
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
    if (ctxt->op == BLE_GATT_REGISTER_OP_CHR &&
        ble_uuid_cmp(ctxt->chr.chr_def->uuid, &g_tx_uuid.u) == 0)
        g_ble.tx_val = ctxt->chr.val_handle;
}

/* ---- transport -------------------------------------------------------- */

static int ble_tx(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    uint8_t hdr[2];
    uint16_t mtu;
    size_t chunk;
    size_t off = 0;

    (void)ctx;
    (void)link;
    if (g_ble.conn == BLE_HS_CONN_HANDLE_NONE || !g_ble.tx_val ||
        len > PECS_MAX_FRAME_SIZE)
        return -1;
    mtu = ble_att_mtu(g_ble.conn);
    chunk = mtu > 3 ? (size_t)mtu - 3 : 20;
    /* Every notification carries the length-prefixed unit: the 2-byte
     * prefix opens the first notification, frame chunks follow. */
    hdr[0] = (uint8_t)(len & 0xff);
    hdr[1] = (uint8_t)(len >> 8);
    {
        struct os_mbuf *om = ble_hs_mbuf_from_flat(hdr, 2);

        if (!om || ble_gatts_notify_custom(g_ble.conn, g_ble.tx_val, om) != 0)
            return -1;
    }
    while (off < len) {
        size_t n = len - off < chunk ? len - off : chunk;
        struct os_mbuf *om = ble_hs_mbuf_from_flat(frame + off, (uint16_t)n);

        if (!om)
            return -1;
        if (ble_gatts_notify_custom(g_ble.conn, g_ble.tx_val, om) != 0)
            return -1;
        off += n;
    }
    return 0;
}

/* ---- GAP -------------------------------------------------------------- */

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            g_ble.conn = event->connect.conn_handle;
            generate_offer();
        }
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        g_ble.conn = BLE_HS_CONN_HANDLE_NONE;
        ble_gap_adv_start(BLE_GAP_CONN_MODE_UND, NULL, BLE_HS_FOREVER,
                          &g_adv_params, gap_event, NULL);
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        ble_gap_adv_start(BLE_GAP_CONN_MODE_UND, NULL, BLE_HS_FOREVER,
                          &g_adv_params, gap_event, NULL);
        return 0;
    default:
        return 0;
    }
}

static void start_advertising(void)
{
    struct ble_hs_adv_fields fields;
    struct ble_hs_adv_fields rsp;
    char name[16];

    snprintf(name, sizeof(name), "PECS-%04x",
             (unsigned)(popopx_node_id(g_id->pub) & 0xffffu));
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
                            &g_adv_params, gap_event, NULL);
}

static void on_sync(void)
{
    uint8_t addr_type;

    ble_hs_util_ensure_addr(0);
    ble_hs_id_infer_auto(0, &addr_type);
    start_advertising();
    ESP_LOGI(TAG, "advertising Mobile Profile service");
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "host reset, reason %d", reason);
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

/* ---- service loop ----------------------------------------------------- */

static void service_pending(void)
{
    int kind = g_reinit_pending;

    g_reinit_pending = 0;
    if (kind == 1) {
        int rc = cred_verify(g_auth_pending, g_auth_pending_len);

        if (rc == POPOPX_OK &&
            g_store.write(g_store.ctx, PECS_STORE_KEY_PAIR, g_auth_pending,
                          g_auth_pending_len) == POPOPX_OK) {
            snprintf(g_ble.status, sizeof(g_ble.status), "credential stored");
            g_ble.ready = 0;
            popopx_deinit(&g_h);
            (void)handle_init();
        } else {
            snprintf(g_ble.status, sizeof(g_ble.status),
                     "credential rejected (%d)", rc);
        }
        ESP_LOGI(TAG, "%s", g_ble.status);
    } else if (kind == 2) {
        int rc = g_anchor_ok ? popopx_crl_store(&g_store, g_anchor,
                                                g_crl_pending,
                                                g_crl_pending_len, 0)
                             : POPOPX_ERR_CREDENTIAL;

        ESP_LOGI(TAG, "crl push: %d", rc);
    }
}

static void event_task(void *arg)
{
    (void)arg;
    for (;;) {
        popopx_event ev;
        struct ble_rx_msg m;

        while (g_ble.ready && xQueueReceive(g_rx_q, &m, 0) == pdTRUE)
            (void)popopx_transport_receive(&g_h, PECS_BLE_LINK, m.data,
                                           m.len);
        if (g_reinit_pending)
            service_pending();
        while (g_ble.ready && popopx_poll(&g_h, &ev) == POPOPX_OK &&
               ev.type != POPOPX_EVENT_NONE) {
            if (ev.type == POPOPX_EVENT_PEER_UP)
                ESP_LOGI(TAG, "phone up: %016llx",
                         (unsigned long long)ev.peer);
            else if (ev.type == POPOPX_EVENT_PEER_DOWN)
                ESP_LOGI(TAG, "phone down: %016llx",
                         (unsigned long long)ev.peer);
            else if (ev.type == POPOPX_EVENT_MESSAGE) {
                ESP_LOGI(TAG, "cmd [%.*s] %u bytes", (int)ev.topic_len,
                         ev.topic, (unsigned)ev.payload_len);
                if (strcmp(ev.topic, "cmd") == 0)
                    (void)popopx_publish(&g_h, "ack", ev.payload,
                                         ev.payload_len);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

int app_ble_mobile_start(const popopx_identity *id)
{
    if (!id)
        return POPOPX_ERR_ARG;
    g_id = id;
    g_ble.conn = BLE_HS_CONN_HANDLE_NONE;
    snprintf(g_ble.status, sizeof(g_ble.status), "awaiting credential");
    g_anchor_ok =
        parse_anchor(CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX, g_anchor) == 0;
    if (!g_anchor_ok)
        ESP_LOGW(TAG, "no mobile authority pinned; pushes will be rejected");
    g_store.read = nvs_read;
    g_store.write = nvs_write;
    g_store.erase = nvs_erase;
    g_tx.send = ble_tx;
    g_rx_q = xQueueCreate(PECS_BLE_RX_SLOTS, sizeof(struct ble_rx_msg));
    if (!g_rx_q)
        return POPOPX_ERR_FULL;
    if (handle_init() != 0)
        return POPOPX_ERR_STATE;
    generate_offer();
    if (nimble_port_init() != ESP_OK)
        return POPOPX_ERR_STATE;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.gatts_register_cb = gatt_register_cb;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_store_config_init();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    if (ble_gatts_count_cfg(g_svcs) != 0 ||
        ble_gatts_add_svcs(g_svcs) != 0)
        return POPOPX_ERR_STATE;
    if (xTaskCreate(event_task, "pecs-ble", 4096, NULL, 4, NULL) != pdPASS)
        return POPOPX_ERR_FULL;
    nimble_port_freertos_init(host_task);
    return POPOPX_OK;
}

#else /* !CONFIG_APP_BLE_MOBILE */

int app_ble_mobile_start(const popopx_identity *id)
{
    (void)id;
    return POPOPX_OK;
}

#endif

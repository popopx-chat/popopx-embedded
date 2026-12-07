/*
 * PECS BLE Mobile Profile bridge (ESP32-S3, NimBLE).
 *
 * Implements docs/en/mobile-profile.md v0.3: service 5ec50001-... with
 *   0002 RX          write  - length-prefixed D2D frames from the phone
 *   0003 TX          notify - D2D frames addressed to the phone
 *   0004 Offer       read   - popopx://pair?v=1&d=... pairing offer URI
 *   0005 Authorization write/read - signed device credential + state byte
 *   0006 CRL         write  - signed revocation list, one write or the
 *                             v0.3 BEGIN/CHUNK/COMPLETE fragments
 *
 * The phone is the Noise initiator; the high-level popopx handle answers on
 * link 1. One phone at a time: a second concurrent connection is terminated
 * with the Connection Limit Exceeded error, and every connect/disconnect
 * clears the RX, TX and provisioning state through the shared
 * pecs_ble_profile core (examples/interop/pecs_ble_profile.h). Gated by
 * CONFIG_APP_BLE_MOBILE.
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
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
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

#include "pecs_ble_profile.h"
#include "popopx/pecs.h"
#include "popopx/popopx.h"
#include "popopx/transport.h"

static const char *TAG = "pecs-ble";

#define PECS_NVS_NAMESPACE "pecs"
#define PECS_BLE_LINK 1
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
    int ready;
    /* Set by gap_event on a tracked disconnect; consumed by the event task,
     * the only thread that may deinit/reinit the popopx handle. A fresh
     * phone session starts with a new handshake, so the device must not
     * keep an ACTIVE or FAILED slot for it (mobile-profile.md recovery). */
    volatile int reset_pending;
} g_ble;

static const popopx_identity *g_id;
static const popopx_signer *g_signer;
static uint8_t g_anchor[32];
static int g_anchor_ok;

static popopx g_h;
static popopx_storage g_store;
static popopx_transport g_tx;
static QueueHandle_t g_rx_q;
static uint8_t g_stage[PECS_CRL_MAX_SIZE]; /* largest write: CRL 760 */

static pecs_ble_profile g_prof;
static SemaphoreHandle_t g_lock;

static void prof_lock(void *ctx)
{
    (void)ctx;
    (void)xSemaphoreTake(g_lock, portMAX_DELAY);
}

static void prof_unlock(void *ctx)
{
    (void)ctx;
    (void)xSemaphoreGive(g_lock);
}

/* ---- NVS key/value storage adapter ------------------------------------ */

static int nvs_err(esp_err_t err)
{
    switch (err) {
    case ESP_ERR_NVS_NOT_FOUND:
        return POPOPX_ERR_NOTFOUND;
    case ESP_ERR_NVS_INVALID_LENGTH:
        return POPOPX_ERR_BUFFER;
    case ESP_ERR_NVS_CORRUPT_KEY_PART:
        return POPOPX_ERR_CORRUPT;
    case ESP_ERR_NVS_NOT_ENOUGH_SPACE:
        return POPOPX_ERR_FULL;
    default:
        return POPOPX_ERR_IO;
    }
}

static int nvs_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                    size_t *len)
{
    nvs_handle_t h;
    size_t vlen = cap;
    esp_err_t err;

    (void)ctx;
    err = nvs_open(PECS_NVS_NAMESPACE, NVS_READONLY, &h);
    if (err != ESP_OK)
        return nvs_err(err);
    err = nvs_get_blob(h, key, buf, &vlen);
    nvs_close(h);
    if (err != ESP_OK)
        return nvs_err(err);
    if (vlen > cap)
        return POPOPX_ERR_BUFFER;
    *len = vlen;
    return POPOPX_OK;
}

static int nvs_write(void *ctx, const char *key, const uint8_t *buf,
                     size_t len)
{
    nvs_handle_t h;
    esp_err_t err;

    (void)ctx;
    err = nvs_open(PECS_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK)
        return nvs_err(err);
    err = nvs_set_blob(h, key, buf, len);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK ? POPOPX_OK : nvs_err(err);
}

static int nvs_erase(void *ctx, const char *key)
{
    nvs_handle_t h;
    esp_err_t err;

    (void)ctx;
    err = nvs_open(PECS_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK)
        return nvs_err(err);
    err = nvs_erase_key(h, key);
    if (err == ESP_OK)
        err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK ? POPOPX_OK : nvs_err(err);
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
    popopx_pair_offer offer;
    uint8_t raw[PECS_PAIR_OFFER_LEN];

    if (!g_signer) {
        g_ble.offer_uri[0] = '\0';
        return;
    }
    if (popopx_pair_offer_create(&offer, g_signer, NULL, 0, raw) !=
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

static uint32_t ble_now_ms(void *ctx)
{
    (void)ctx;
    return (uint32_t)(esp_timer_get_time() / 1000);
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
    /* mobile-profile.md: the 30 s handshake/bind deadline is mandatory for
     * the phone-initiated session. */
    cfg.session_timeout_ms = 30000;
    cfg.time_ms = ble_now_ms;
    if (popopx_init(&g_h, &cfg) != POPOPX_OK)
        return -1;
    (void)popopx_subscribe(&g_h, "cmd");
    g_ble.ready = 1;
    return 0;
}

/* ---- provisioning apply (event task only) ----------------------------- */

/* A push is applied only after verification AND persistence succeed; any
 * failure leaves the previous credential and the live handle untouched.
 * The profile status tells the phone how far the application got. */
static void apply_auth(const uint8_t *buf, size_t len)
{
    int rc;

    pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_VERIFYING, 0);
    rc = cred_verify(buf, len);
    if (rc == POPOPX_OK)
        rc = g_store.write(g_store.ctx, PECS_STORE_KEY_PAIR, buf, len);
    if (rc == POPOPX_OK) {
        pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_STORED, 0);
        snprintf(g_ble.status, sizeof(g_ble.status), "credential stored");
        g_ble.ready = 0;
        popopx_deinit(&g_h);
        if (handle_init() != 0) {
            pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_FAILED,
                              POPOPX_ERR_STATE);
            snprintf(g_ble.status, sizeof(g_ble.status),
                     "credential stored; init failed");
        } else {
            pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_APPLIED, 0);
        }
    } else {
        pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_FAILED, rc);
        snprintf(g_ble.status, sizeof(g_ble.status),
                 "credential rejected (%d)", rc);
    }
    ESP_LOGI(TAG, "%s", g_ble.status);
}

static void apply_crl(const uint8_t *buf, size_t len)
{
    int rc = g_anchor_ok ? popopx_crl_store(&g_store, g_anchor, buf, len, 0)
                         : POPOPX_ERR_CREDENTIAL;

    ESP_LOGI(TAG, "crl push: %d", rc);
}

/* ---- GATT ------------------------------------------------------------- */

static int rx_frame_sink(void *ctx, const uint8_t *frame, size_t len)
{
    struct ble_rx_msg m;

    (void)ctx;
    if (len > PECS_MAX_FRAME_SIZE)
        return -1;
    m.len = (uint16_t)len;
    memcpy(m.data, frame, len);
    return xQueueSend(g_rx_q, &m, 0) == pdTRUE ? 0 : -1;
}

static int gatt_access(uint16_t conn, uint16_t attr,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn;
    (void)attr;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        if (ble_uuid_cmp(ctxt->chr->uuid, &g_offer_uuid.u) == 0)
            return os_mbuf_append(ctxt->om, g_ble.offer_uri,
                                  strlen(g_ble.offer_uri)) == 0
                       ? 0
                       : BLE_ATT_ERR_INSUFFICIENT_RES;
        if (ble_uuid_cmp(ctxt->chr->uuid, &g_auth_uuid.u) == 0) {
            /* v0.3 payload: state byte | reason byte | UTF-8 text. */
            uint8_t payload[2 + sizeof(g_ble.status)];
            uint8_t st;
            int reason;
            size_t n;

            pecs_ble_auth_get(&g_prof, &st, &reason);
            payload[0] = st;
            payload[1] = (uint8_t)reason;
            n = strlen(g_ble.status);
            memcpy(payload + 2, g_ble.status, n);
            return os_mbuf_append(ctxt->om, payload, (uint16_t)(2 + n)) == 0
                       ? 0
                       : BLE_ATT_ERR_INSUFFICIENT_RES;
        }
        return 0;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t got = OS_MBUF_PKTLEN(ctxt->om);
        uint8_t kind = 0;

        if (ble_uuid_cmp(ctxt->chr->uuid, &g_rx_uuid.u) == 0) {
            if (got > sizeof(g_stage))
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (ble_hs_mbuf_to_flat(ctxt->om, g_stage, sizeof(g_stage),
                                    &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            pecs_ble_rx_feed(&g_prof, g_stage, got, rx_frame_sink, NULL);
            return 0;
        }
        if (ble_uuid_cmp(ctxt->chr->uuid, &g_auth_uuid.u) == 0) {
            if (got > PECS_CRED_MAX_SIZE)
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            kind = PECS_BLE_MSG_AUTH;
        } else if (ble_uuid_cmp(ctxt->chr->uuid, &g_crl_uuid.u) == 0) {
            int rc;

            if (got > sizeof(g_stage))
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            if (ble_hs_mbuf_to_flat(ctxt->om, g_stage, sizeof(g_stage),
                                    &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            /* One legacy whole-CRL write or a v0.3 fragment; the core
             * classifies, reassembles and validates the digest. */
            rc = pecs_ble_crl_write(&g_prof, g_stage, got,
                                    (uint32_t)(esp_timer_get_time() / 1000));
            if (rc == POPOPX_ERR_FULL)
                return BLE_ATT_ERR_INSUFFICIENT_RES;
            if (rc != POPOPX_OK)
                return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
            return 0;
        }
        if (kind != 0) {
            if (ble_hs_mbuf_to_flat(ctxt->om, g_stage, sizeof(g_stage),
                                    &got) != 0)
                return BLE_ATT_ERR_UNLIKELY;
            if (pecs_ble_mailbox_push(&g_prof, kind, g_stage, got) !=
                POPOPX_OK)
                return BLE_ATT_ERR_INSUFFICIENT_RES;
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

static size_t ble_chunk_max(void)
{
    uint16_t conn;
    uint16_t mtu;

    if (!pecs_ble_link_active(&g_prof, &conn))
        return 20;
    mtu = ble_att_mtu(conn);
    return mtu > 3 ? (size_t)mtu - 3 : 20;
}

static int ble_notify_chunk(void *ctx, const uint8_t *data, size_t len)
{
    uint16_t conn;
    struct os_mbuf *om;

    (void)ctx;
    if (!pecs_ble_link_active(&g_prof, &conn) || !g_ble.tx_val)
        return -1;
    om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
    if (!om)
        return -1;
    return ble_gatts_notify_custom(conn, g_ble.tx_val, om) == 0 ? 0 : -1;
}

static int ble_tx(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    (void)ctx;
    (void)link;
    if (pecs_ble_tx_queue(&g_prof, frame, len) != POPOPX_OK)
        return -1; /* bounded queue full: drop, the session layer retries */
    pecs_ble_tx_pump(&g_prof, ble_chunk_max(), ble_notify_chunk, NULL);
    return 0;
}

/* ---- GAP -------------------------------------------------------------- */

static int gap_event(struct ble_gap_event *event, void *arg);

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

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status != 0) {
            start_advertising();
            return 0;
        }
        if (!pecs_ble_link_connect(&g_prof, event->connect.conn_handle)) {
            ESP_LOGW(TAG, "second phone rejected");
            (void)ble_gap_terminate(event->connect.conn_handle,
                                    BLE_ERR_CONN_LIMIT);
            return 0;
        }
        pecs_ble_profile_reset(&g_prof);
        generate_offer();
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        /* A rejected second connection also ends here; only the tracked
         * link clears state and restarts advertising. */
        if (pecs_ble_link_disconnect(&g_prof,
                                     event->disconnect.conn.conn_handle)) {
            pecs_ble_profile_reset(&g_prof);
            g_ble.reset_pending = 1;
            start_advertising();
        }
        return 0;
    case BLE_GAP_EVENT_NOTIFY_TX:
        /* The stack reports every notification; on an error the link is
         * dying and the disconnect event resets TX state. */
        pecs_ble_tx_complete(&g_prof);
        if (event->notify_tx.status == 0)
            pecs_ble_tx_pump(&g_prof, ble_chunk_max(), ble_notify_chunk,
                             NULL);
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        start_advertising();
        return 0;
    default:
        return 0;
    }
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

static void event_task(void *arg)
{
    (void)arg;
    for (;;) {
        popopx_event ev;
        struct ble_rx_msg m;
        pecs_ble_mailbox_msg pm;

        pecs_ble_tick(&g_prof, (uint32_t)(esp_timer_get_time() / 1000));
        if (g_ble.reset_pending) {
            /* A new BLE connection always starts a fresh Noise session;
             * drop the previous session state (and any frame queued for
             * it) so the new handshake is not answered from a stale slot. */
            g_ble.reset_pending = 0;
            xQueueReset(g_rx_q);
            g_ble.ready = 0;
            popopx_deinit(&g_h);
            if (handle_init() != 0)
                ESP_LOGE(TAG, "session reset init failed");
        }
        while (g_ble.ready && xQueueReceive(g_rx_q, &m, 0) == pdTRUE)
            (void)popopx_transport_receive(&g_h, PECS_BLE_LINK, m.data,
                                           m.len);
        while (pecs_ble_mailbox_pop(&g_prof, &pm) == POPOPX_OK) {
            if (pm.kind == PECS_BLE_MSG_AUTH)
                apply_auth(pm.data.auth, pm.len);
            else if (pm.kind == PECS_BLE_MSG_CRL)
                apply_crl(pm.data.crl, pm.len);
        }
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

int app_ble_mobile_start(const popopx_identity *id,
                         const popopx_signer *signer)
{
    if (!id || !signer)
        return POPOPX_ERR_ARG;
    g_id = id;
    g_signer = signer;
    g_lock = xSemaphoreCreateMutex();
    if (!g_lock)
        return POPOPX_ERR_FULL;
    pecs_ble_profile_init(&g_prof, prof_lock, prof_unlock, NULL);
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

int app_ble_mobile_start(const popopx_identity *id,
                         const popopx_signer *signer)
{
    (void)id;
    (void)signer;
    return POPOPX_OK;
}

#endif

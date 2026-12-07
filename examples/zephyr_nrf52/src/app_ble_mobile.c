/*
 * PECS BLE Mobile Profile bridge (nRF52840, Zephyr GATT).
 *
 * One phone at a time: a second concurrent connection is disconnected with
 * Connection Limit Exceeded, and every connect/disconnect clears RX, TX and
 * provisioning state through the shared pecs_ble_profile core
 * (examples/interop/pecs_ble_profile.h). Auth pushes land in a bounded
 * mailbox and the phone reads back a state byte plus text; CRL pushes are
 * one whole-CRL write or the v0.3 BEGIN/CHUNK/COMPLETE fragments, with the
 * digest checked before anything reaches the application thread. The
 * application thread applies pushes only after verification and
 * persistence succeed.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <zephyr/kernel.h>

#include "app_ble_mobile.h"

#if defined(CONFIG_APP_BLE_MOBILE)

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>

#include "pecs_ble_profile.h"
#include "popopx/pecs.h"
#include "popopx/popopx.h"
#include "popopx/transport.h"

#define PECS_BLE_LINK 1
#define PECS_BLE_RX_SLOTS 4

/* The GATT write handler runs on the Bluetooth thread; complete frames
 * are queued and injected by the application thread, the only owner of
 * the popopx handle (mobile-profile.md concurrency contract). */
struct ble_rx_msg {
    uint16_t len;
    uint8_t data[PECS_MAX_FRAME_SIZE];
};

K_MSGQ_DEFINE(g_ble_rx_q, sizeof(struct ble_rx_msg), PECS_BLE_RX_SLOTS, 4);
K_MUTEX_DEFINE(g_prof_mutex);

#define PECS_UUID_SVC \
    BT_UUID_128_ENCODE(0x5ec50001, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)
#define PECS_UUID_RX \
    BT_UUID_128_ENCODE(0x5ec50002, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)
#define PECS_UUID_TX \
    BT_UUID_128_ENCODE(0x5ec50003, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)
#define PECS_UUID_OFFER \
    BT_UUID_128_ENCODE(0x5ec50004, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)
#define PECS_UUID_AUTH \
    BT_UUID_128_ENCODE(0x5ec50005, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)
#define PECS_UUID_CRL \
    BT_UUID_128_ENCODE(0x5ec50006, 0x706f, 0x4f70, 0x8a2b, 0x706f706f7821)

static struct bt_uuid_128 uuid_svc =
    BT_UUID_INIT_128(PECS_UUID_SVC);
static struct bt_uuid_128 uuid_rx = BT_UUID_INIT_128(PECS_UUID_RX);
static struct bt_uuid_128 uuid_tx = BT_UUID_INIT_128(PECS_UUID_TX);
static struct bt_uuid_128 uuid_offer = BT_UUID_INIT_128(PECS_UUID_OFFER);
static struct bt_uuid_128 uuid_auth = BT_UUID_INIT_128(PECS_UUID_AUTH);
static struct bt_uuid_128 uuid_crl = BT_UUID_INIT_128(PECS_UUID_CRL);

static const popopx_identity *g_id;
static const popopx_signer *g_signer;
static popopx_storage *g_storage;
static popopx g_h;
static popopx_transport g_tx;
static int g_ready;
/* Set by disconnected() on the BT thread; consumed by the application
 * thread, the only owner of the popopx handle. A fresh phone session
 * starts a new handshake, so the device must drop the old session state
 * (mobile-profile.md recovery). */
static volatile int g_reset_pending;

static char g_offer_uri[PECS_PAIR_URI_MAX];
static char g_status[48] = "awaiting credential";

static uint8_t g_anchor[32];
static int g_anchor_ok;

static pecs_ble_profile g_prof;

static void prof_lock(void *ctx)
{
    (void)k_mutex_lock((struct k_mutex *)ctx, K_FOREVER);
}

static void prof_unlock(void *ctx)
{
    (void)k_mutex_unlock((struct k_mutex *)ctx);
}

static int rx_frame_sink(void *ctx, const uint8_t *frame, size_t len)
{
    struct ble_rx_msg msg;

    (void)ctx;
    if (len > PECS_MAX_FRAME_SIZE)
        return -1;
    msg.len = (uint16_t)len;
    memcpy(msg.data, frame, len);
    return k_msgq_put(&g_ble_rx_q, &msg, K_NO_WAIT) == 0 ? 0 : -1;
}

static ssize_t offer_read(struct bt_conn *conn,
                          const struct bt_gatt_attr *attr, void *buf,
                          uint16_t len, uint16_t offset)
{
    (void)attr;
    return bt_gatt_attr_read(conn, attr, buf, len, offset, g_offer_uri,
                             strlen(g_offer_uri));
}

static ssize_t auth_read(struct bt_conn *conn,
                         const struct bt_gatt_attr *attr, void *buf,
                         uint16_t len, uint16_t offset)
{
    /* v0.3 payload: state byte | reason byte | UTF-8 text. */
    uint8_t payload[2 + sizeof(g_status)];
    uint8_t st;
    int reason;
    size_t n;

    (void)attr;
    pecs_ble_auth_get(&g_prof, &st, &reason);
    payload[0] = st;
    payload[1] = (uint8_t)reason;
    n = strlen(g_status);
    memcpy(payload + 2, g_status, n);
    return bt_gatt_attr_read(conn, attr, buf, len, offset, payload,
                             2 + n);
}

static ssize_t rx_write(struct bt_conn *conn,
                        const struct bt_gatt_attr *attr, const void *buf,
                        uint16_t len, uint16_t offset, uint8_t flags)
{
    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    pecs_ble_rx_feed(&g_prof, (const uint8_t *)buf, len, rx_frame_sink, NULL);
    return (ssize_t)len;
}

static ssize_t auth_write(struct bt_conn *conn,
                          const struct bt_gatt_attr *attr, const void *buf,
                          uint16_t len, uint16_t offset, uint8_t flags)
{
    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0 || len > PECS_CRED_MAX_SIZE)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    if (pecs_ble_mailbox_push(&g_prof, PECS_BLE_MSG_AUTH, buf, len) !=
        POPOPX_OK)
        return BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
    return (ssize_t)len;
}

static ssize_t crl_write(struct bt_conn *conn,
                         const struct bt_gatt_attr *attr, const void *buf,
                         uint16_t len, uint16_t offset, uint8_t flags)
{
    int rc;

    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    /* One legacy whole-CRL write or a v0.3 fragment; the core classifies,
     * reassembles and validates the digest before the mailbox. */
    rc = pecs_ble_crl_write(&g_prof, (const uint8_t *)buf, len,
                            (uint32_t)k_uptime_get());
    if (rc == POPOPX_ERR_FULL)
        return BT_GATT_ERR(BT_ATT_ERR_INSUFFICIENT_RESOURCES);
    if (rc != POPOPX_OK)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    return (ssize_t)len;
}

static void tx_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
    (void)attr;
    (void)value;
}

BT_GATT_SERVICE_DEFINE(pecs_svc,
    BT_GATT_PRIMARY_SERVICE(&uuid_svc.uuid),
    BT_GATT_CHARACTERISTIC(&uuid_rx.uuid,
                           BT_GATT_CHRC_WRITE |
                               BT_GATT_CHRC_WRITE_WITHOUT_RESP,
                           BT_GATT_PERM_WRITE, NULL, rx_write, NULL),
    BT_GATT_CHARACTERISTIC(&uuid_tx.uuid, BT_GATT_CHRC_NOTIFY,
                           BT_GATT_PERM_NONE, NULL, NULL, NULL),
    BT_GATT_CCC(tx_ccc_changed, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE),
    BT_GATT_CHARACTERISTIC(&uuid_offer.uuid, BT_GATT_CHRC_READ,
                           BT_GATT_PERM_READ, offer_read, NULL, NULL),
    BT_GATT_CHARACTERISTIC(&uuid_auth.uuid,
                           BT_GATT_CHRC_READ | BT_GATT_CHRC_WRITE,
                           BT_GATT_PERM_READ | BT_GATT_PERM_WRITE,
                           auth_read, auth_write, NULL),
    BT_GATT_CHARACTERISTIC(&uuid_crl.uuid,
                           BT_GATT_CHRC_WRITE |
                               BT_GATT_CHRC_WRITE_WITHOUT_RESP,
                           BT_GATT_PERM_WRITE, NULL, crl_write, NULL));

/* Layout: 0 svc, 1 rx decl, 2 rx val, 3 tx decl, 4 tx val, 5 ccc,
 * 6 offer decl, 7 offer val, 8 auth decl, 9 auth val, 10 crl decl,
 * 11 crl val. */
#define PECS_SVC_TX_VAL_ATTR 4

static struct bt_conn *g_conn;

static void tx_pump(void);
static void tx_complete(struct bt_conn *conn, void *user_data);

static size_t ble_chunk_max(void)
{
    uint16_t mtu;

    if (!g_conn)
        return 20;
    mtu = bt_gatt_get_mtu(g_conn);
    return mtu > 3 ? (size_t)mtu - 3 : 20;
}

static int ble_notify_chunk(void *ctx, const uint8_t *data, size_t len)
{
    struct bt_gatt_notify_params params = {
        .attr = &pecs_svc.attrs[PECS_SVC_TX_VAL_ATTR],
        .data = data,
        .len = (uint16_t)len,
        .func = tx_complete,
    };

    (void)ctx;
    if (!pecs_ble_link_active(&g_prof, NULL) || !g_conn)
        return -1;
    /* Zephyr copies the value into the ATT PDU before returning; only
     * func/user_data are retained, so a per-call params struct is safe. */
    return bt_gatt_notify_cb(g_conn, &params) == 0 ? 0 : -1;
}

static void tx_pump(void)
{
    pecs_ble_tx_pump(&g_prof, ble_chunk_max(), ble_notify_chunk, NULL);
}

static void tx_complete(struct bt_conn *conn, void *user_data)
{
    (void)conn;
    (void)user_data;
    pecs_ble_tx_complete(&g_prof);
    tx_pump();
}

static int ble_tx(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    (void)ctx;
    (void)link;
    if (pecs_ble_tx_queue(&g_prof, frame, len) != POPOPX_OK)
        return -1; /* bounded queue full: drop, the session layer retries */
    tx_pump();
    return 0;
}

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

static void generate_offer(void)
{
    popopx_pair_offer offer;
    uint8_t raw[PECS_PAIR_OFFER_LEN];

    if (!g_signer) {
        g_offer_uri[0] = '\0';
        return;
    }
    if (popopx_pair_offer_create(&offer, g_signer, NULL, 0, raw) !=
            POPOPX_OK ||
        popopx_pair_offer_uri(&offer, g_offer_uri,
                              sizeof(g_offer_uri)) != POPOPX_OK) {
        g_offer_uri[0] = '\0';
        return;
    }
    /* QR content; grep for this prefix on the console. */
    printk("%s\n", g_offer_uri);
}

static uint32_t ble_now_ms(void *ctx)
{
    (void)ctx;
    return (uint32_t)k_uptime_get();
}

static int handle_init(void)
{
    popopx_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = g_id;
    cfg.transport = &g_tx;
    cfg.storage = g_storage;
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
    g_ready = 1;
    return 0;
}

static const struct bt_data g_ad[] = {
    BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
    BT_DATA_BYTES(BT_DATA_UUID128_ALL, PECS_UUID_SVC),
};
static const struct bt_data g_sd[] = {
    BT_DATA(BT_DATA_NAME_COMPLETE, "PECS-nRF52", 10),
};

static void connected(struct bt_conn *conn, uint8_t err)
{
    if (err) {
        printk("ble connect failed (%u)\n", err);
        return;
    }
    if (!pecs_ble_link_connect(&g_prof, 1)) {
        printk("[PECS-MOBILE] second connection rejected\n");
        (void)bt_conn_disconnect(conn, BT_HCI_ERR_CONN_LIMIT_EXCEEDED);
        return;
    }
    g_conn = bt_conn_ref(conn);
    pecs_ble_profile_reset(&g_prof);
    generate_offer();
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
    (void)reason;
    if (conn != g_conn)
        return; /* rejected second connection going away */
    if (g_conn) {
        bt_conn_unref(g_conn);
        g_conn = NULL;
    }
    (void)pecs_ble_link_disconnect(&g_prof, 1);
    pecs_ble_profile_reset(&g_prof);
    g_reset_pending = 1;
    (void)bt_le_adv_start(BT_LE_ADV_CONN_ONE_TIME, g_ad, ARRAY_SIZE(g_ad),
                          g_sd, ARRAY_SIZE(g_sd));
}

BT_CONN_CB_DEFINE(pecs_conn_cb) = {
    .connected = connected,
    .disconnected = disconnected,
};

/* ---- provisioning apply (application thread) -------------------------- */

/* A push is applied only after verification AND persistence succeed; any
 * failure leaves the previous credential and the live handle untouched.
 * The profile status tells the phone how far the application got. */
static void apply_auth(const uint8_t *buf, size_t len)
{
    int rc;

    pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_VERIFYING, 0);
    rc = cred_verify(buf, len);
    if (rc == POPOPX_OK)
        rc = g_storage->write(g_storage->ctx, PECS_STORE_KEY_PAIR, buf, len);
    if (rc == POPOPX_OK) {
        pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_STORED, 0);
        snprintf(g_status, sizeof(g_status), "credential stored");
        g_ready = 0;
        popopx_deinit(&g_h);
        if (handle_init() != 0) {
            pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_FAILED,
                              POPOPX_ERR_STATE);
            snprintf(g_status, sizeof(g_status),
                     "credential stored; init failed");
        } else {
            pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_APPLIED, 0);
        }
    } else {
        pecs_ble_auth_set(&g_prof, PECS_BLE_AUTH_FAILED, rc);
        snprintf(g_status, sizeof(g_status), "credential rejected (%d)", rc);
    }
    printk("[PECS-MOBILE] %s\n", g_status);
}

static void apply_crl(const uint8_t *buf, size_t len)
{
    int rc = g_anchor_ok
                 ? popopx_crl_store(g_storage, g_anchor, buf, len, 0)
                 : POPOPX_ERR_CREDENTIAL;

    printk("[PECS-MOBILE] crl push: %d\n", rc);
}

int app_ble_mobile_start(const popopx_identity *id, popopx_storage *storage,
                         const popopx_signer *signer)
{
    int err;

    if (!id || !storage || !signer)
        return POPOPX_ERR_ARG;
    g_id = id;
    g_storage = storage;
    g_signer = signer;
    pecs_ble_profile_init(&g_prof, prof_lock, prof_unlock, &g_prof_mutex);
    g_anchor_ok =
        parse_anchor(CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX, g_anchor) == 0;
    if (!g_anchor_ok)
        printk("[PECS-MOBILE] no mobile authority pinned; pushes rejected\n");
    g_tx.send = ble_tx;
    if (handle_init() != 0)
        return POPOPX_ERR_STATE;
    generate_offer();
    err = bt_enable(NULL);
    if (err) {
        printk("bt_enable failed (%d)\n", err);
        return POPOPX_ERR_STATE;
    }
    err = bt_le_adv_start(BT_LE_ADV_CONN_ONE_TIME, g_ad, ARRAY_SIZE(g_ad),
                          g_sd, ARRAY_SIZE(g_sd));
    if (err) {
        printk("ble advertising failed (%d)\n", err);
        return POPOPX_ERR_STATE;
    }
    printk("[PECS-MOBILE] advertising Mobile Profile service\n");
    return POPOPX_OK;
}

void app_ble_mobile_service(void)
{
    popopx_event ev;
    struct ble_rx_msg msg;
    pecs_ble_mailbox_msg pm;

    pecs_ble_tick(&g_prof, (uint32_t)k_uptime_get());
    if (g_reset_pending) {
        /* Drop the previous session and any frame queued for it so the
         * new phone handshake is not answered from a stale slot. */
        g_reset_pending = 0;
        while (k_msgq_get(&g_ble_rx_q, &msg, K_NO_WAIT) == 0) {
        }
        g_ready = 0;
        popopx_deinit(&g_h);
        if (handle_init() != 0)
            printk("[PECS-MOBILE] session reset init failed\n");
    }
    while (g_ready && k_msgq_get(&g_ble_rx_q, &msg, K_NO_WAIT) == 0)
        (void)popopx_transport_receive(&g_h, PECS_BLE_LINK, msg.data,
                                       msg.len);
    while (pecs_ble_mailbox_pop(&g_prof, &pm) == POPOPX_OK) {
        if (pm.kind == PECS_BLE_MSG_AUTH)
            apply_auth(pm.data.auth, pm.len);
        else if (pm.kind == PECS_BLE_MSG_CRL)
            apply_crl(pm.data.crl, pm.len);
    }
    while (g_ready && popopx_poll(&g_h, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        if (ev.type == POPOPX_EVENT_PEER_UP)
            printk("phone up: %016llx\n",
                   (unsigned long long)ev.peer);
        else if (ev.type == POPOPX_EVENT_PEER_DOWN)
            printk("phone down: %016llx\n",
                   (unsigned long long)ev.peer);
        else if (ev.type == POPOPX_EVENT_MESSAGE) {
            printk("cmd [%.*s] %u bytes\n", (int)ev.topic_len, ev.topic,
                   (unsigned)ev.payload_len);
            if (strcmp(ev.topic, "cmd") == 0)
                (void)popopx_publish(&g_h, "ack", ev.payload,
                                     ev.payload_len);
        }
    }
}

#endif /* CONFIG_APP_BLE_MOBILE */

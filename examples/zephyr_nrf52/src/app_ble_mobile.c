/*
 * PECS BLE Mobile Profile bridge (nRF52840, Zephyr GATT).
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

#include "popopx/pecs.h"
#include "popopx/popopx.h"
#include "popopx/transport.h"

#define PECS_BLE_LINK 1
#define PECS_CRL_BUF_MAX 1024
#define PECS_BLE_RX_SLOTS 4

/* The GATT write handler runs on the Bluetooth thread; complete frames
 * are queued and injected by the application thread, the only owner of
 * the popopx handle (mobile-profile.md concurrency contract). */
struct ble_rx_msg {
    uint16_t len;
    uint8_t data[PECS_MAX_FRAME_SIZE];
};

K_MSGQ_DEFINE(g_ble_rx_q, sizeof(struct ble_rx_msg), PECS_BLE_RX_SLOTS, 4);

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
static popopx_storage *g_storage;
static popopx g_h;
static popopx_transport g_tx;
static int g_ready;

static char g_offer_uri[PECS_PAIR_URI_MAX];
static char g_status[48] = "awaiting credential";

static uint8_t g_anchor[32];
static int g_anchor_ok;

static uint8_t g_auth_pending[PECS_CRED_MAX_SIZE];
static size_t g_auth_pending_len;
static uint8_t g_crl_pending[PECS_CRL_BUF_MAX];
static size_t g_crl_pending_len;

enum { PENDING_NONE = 0, PENDING_AUTH = 1, PENDING_CRL = 2 };
static int g_pending;

static uint8_t g_rx_hdr[2];
static size_t g_rx_hdr_len;
static size_t g_rx_need;
static uint8_t g_rx_frame[PECS_MAX_FRAME_SIZE];
static size_t g_rx_fill;

static ssize_t offer_read(struct bt_conn *conn,
                          const struct bt_gatt_attr *attr, void *buf,
                          uint16_t len, uint16_t offset)
{
    (void)conn;
    (void)attr;
    return bt_gatt_attr_read(conn, attr, buf, len, offset, g_offer_uri,
                             strlen(g_offer_uri));
}

static ssize_t auth_read(struct bt_conn *conn,
                         const struct bt_gatt_attr *attr, void *buf,
                         uint16_t len, uint16_t offset)
{
    (void)attr;
    return bt_gatt_attr_read(conn, attr, buf, len, offset, g_status,
                             strlen(g_status));
}

static ssize_t rx_write(struct bt_conn *conn,
                        const struct bt_gatt_attr *attr, const void *buf,
                        uint16_t len, uint16_t offset, uint8_t flags)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint16_t i;

    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    for (i = 0; i < len; i++) {
        uint8_t b = p[i];

        if (g_rx_hdr_len < 2) {
            g_rx_hdr[g_rx_hdr_len++] = b;
            if (g_rx_hdr_len == 2) {
                g_rx_need = (size_t)g_rx_hdr[0] |
                            ((size_t)g_rx_hdr[1] << 8);
                g_rx_fill = 0;
                if (g_rx_need < PECS_D2D_HEADER_SIZE ||
                    g_rx_need > PECS_MAX_FRAME_SIZE)
                    g_rx_hdr_len = 0;
            }
        } else {
            g_rx_frame[g_rx_fill++] = b;
            if (g_rx_fill == g_rx_need) {
                struct ble_rx_msg msg;

                msg.len = (uint16_t)g_rx_fill;
                memcpy(msg.data, g_rx_frame, g_rx_fill);
                (void)k_msgq_put(&g_ble_rx_q, &msg, K_NO_WAIT);
                g_rx_hdr_len = 0;
            }
        }
    }
    return (ssize_t)len;
}

static ssize_t auth_write(struct bt_conn *conn,
                          const struct bt_gatt_attr *attr, const void *buf,
                          uint16_t len, uint16_t offset, uint8_t flags)
{
    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0 || len > sizeof(g_auth_pending))
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    memcpy(g_auth_pending, buf, len);
    g_auth_pending_len = len;
    g_pending = PENDING_AUTH;
    return (ssize_t)len;
}

static ssize_t crl_write(struct bt_conn *conn,
                         const struct bt_gatt_attr *attr, const void *buf,
                         uint16_t len, uint16_t offset, uint8_t flags)
{
    (void)conn;
    (void)attr;
    (void)flags;
    if (offset != 0 || len > sizeof(g_crl_pending))
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    memcpy(g_crl_pending, buf, len);
    g_crl_pending_len = len;
    g_pending = PENDING_CRL;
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

static int ble_tx_raw(const uint8_t *frame, size_t len)
{
    uint8_t hdr[2];
    uint16_t mtu;
    size_t chunk;
    size_t off = 0;

    if (!g_conn || len > PECS_MAX_FRAME_SIZE)
        return -1;
    mtu = bt_gatt_get_mtu(g_conn);
    chunk = mtu > 3 ? (size_t)mtu - 3 : 20;
    /* Every notification carries the length-prefixed unit: the 2-byte
     * prefix opens the first notification, frame chunks follow. */
    hdr[0] = (uint8_t)(len & 0xff);
    hdr[1] = (uint8_t)(len >> 8);
    if (bt_gatt_notify(g_conn, &pecs_svc.attrs[PECS_SVC_TX_VAL_ATTR], hdr,
                       2) != 0)
        return -1;
    while (off < len) {
        size_t n = len - off < chunk ? len - off : chunk;

        if (bt_gatt_notify(g_conn, &pecs_svc.attrs[PECS_SVC_TX_VAL_ATTR],
                           frame + off, n) != 0)
            return -1;
        off += n;
    }
    return 0;
}

static int ble_tx(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    (void)ctx;
    (void)link;
    return ble_tx_raw(frame, len);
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
    popopx_signer signer;
    popopx_pair_offer offer;
    uint8_t raw[PECS_PAIR_OFFER_LEN];

    popopx_signer_software(&signer, g_id);
    if (popopx_pair_offer_create(&offer, &signer, NULL, 0, raw) !=
            POPOPX_OK ||
        popopx_pair_offer_uri(&offer, g_offer_uri,
                              sizeof(g_offer_uri)) != POPOPX_OK) {
        g_offer_uri[0] = '\0';
        return;
    }
    /* QR content; grep for this prefix on the console. */
    printk("%s\n", g_offer_uri);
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
    g_conn = bt_conn_ref(conn);
    generate_offer();
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
    (void)reason;
    if (g_conn) {
        bt_conn_unref(g_conn);
        g_conn = NULL;
    }
    (void)bt_le_adv_start(BT_LE_ADV_CONN_ONE_TIME, g_ad, ARRAY_SIZE(g_ad),
                          g_sd, ARRAY_SIZE(g_sd));
}

BT_CONN_CB_DEFINE(pecs_conn_cb) = {
    .connected = connected,
    .disconnected = disconnected,
};

int app_ble_mobile_start(const popopx_identity *id, popopx_storage *storage)
{
    int err;

    if (!id || !storage)
        return POPOPX_ERR_ARG;
    g_id = id;
    g_storage = storage;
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
    int pending = g_pending;

    while (g_ready && k_msgq_get(&g_ble_rx_q, &msg, K_NO_WAIT) == 0)
        (void)popopx_transport_receive(&g_h, PECS_BLE_LINK, msg.data,
                                       msg.len);
    if (pending) {
        g_pending = PENDING_NONE;
        if (pending == PENDING_AUTH) {
            int rc = cred_verify(g_auth_pending, g_auth_pending_len);

            if (rc == POPOPX_OK &&
                g_storage->write(g_storage->ctx, PECS_STORE_KEY_PAIR,
                                 g_auth_pending, g_auth_pending_len) ==
                    POPOPX_OK) {
                snprintf(g_status, sizeof(g_status), "credential stored");
                g_ready = 0;
                popopx_deinit(&g_h);
                (void)handle_init();
            } else {
                snprintf(g_status, sizeof(g_status),
                         "credential rejected (%d)", rc);
            }
            printk("[PECS-MOBILE] %s\n", g_status);
        } else {
            int rc = g_anchor_ok
                         ? popopx_crl_store(g_storage, g_anchor,
                                            g_crl_pending, g_crl_pending_len,
                                            0)
                         : POPOPX_ERR_CREDENTIAL;

            printk("[PECS-MOBILE] crl push: %d\n", rc);
        }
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

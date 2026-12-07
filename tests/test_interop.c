/*
 * PECS Mobile Profile v0.3 - deterministic two-sided interop tests.
 *
 * One in-process link model carries the BLE profile wire the way the
 * shipped bridges do: phone -> device is u16-LE length-prefixed units
 * written to RX (a unit larger than the ATT write window is refused, as
 * it is by the shipped clients), device -> phone is MTU-chunked
 * notifications reassembled on the length prefix. Provisioning uses the
 * per-platform client dialects recorded in
 * docs/{en,zh-Hans}/interop-evidence.md:
 *
 *   - Android: one binary "PC" credential write to 0005 and one binary
 *     "PR" CRL write to 0006, no fragmentation;
 *   - iOS: the 14-key canonical JSON grant chunked at min(mtu,512)-3 and
 *     a JSON CRL. Current firmware rejects both; the tests assert that
 *     rejection instead of faking acceptance.
 *
 * The v0.3 BEGIN/CHUNK/COMPLETE CRL fragments run as the target client
 * dialect: no shipped client sends them yet.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pecs_ble_profile.h"
#include "popopx/pecs.h"
#include "popopx/pecs_crypto.h"
#include "popopx/pecs_pairing.h"
#include "popopx/popopx.h"
#include "test_util.h"

#define ITP_QCAP 8
#define ITP_DEADLINE_MS 30000u

typedef struct itp {
    /* device: a responder popopx handle behind the BLE profile */
    popopx dev;
    popopx_identity dev_id;
    popopx_memstore dev_store;
    popopx_storage dev_storage;
    popopx_transport dev_tx;
    popopx_signer dev_signer;
    pecs_ble_profile prof;
    int dev_ready;
    uint8_t dq[ITP_QCAP][PECS_MAX_FRAME_SIZE];
    size_t dq_len[ITP_QCAP];
    size_t dq_head;
    size_t dq_count;

    /* phone: the Noise initiator (Android's PecsBleSession shape) */
    popopx ph;
    popopx_identity ph_id;
    popopx_memstore ph_store;
    popopx_storage ph_storage;
    popopx_transport ph_tx;
    popopx_signer ph_signer;
    int ph_ready;
    uint8_t ph_hdr[2];
    size_t ph_hdr_len;
    size_t ph_need;
    size_t ph_fill;
    uint8_t ph_frame[PECS_MAX_FRAME_SIZE];

    uint32_t now_ms;
    int mtu;

    /* accounting */
    int dev_units;     /* complete frames the device put on TX */
    int ph_refused;    /* phone TX units the stack could not deliver */
    int ph_frames;     /* complete frames the phone received */
    int dev_up_events;
    int ph_up_events;
    int dev_msgs;
    int ph_msgs;
    char dev_topic[PECS_TOPIC_MAX + 1];
    uint8_t dev_payload[64];
    size_t dev_payload_len;
    char ph_topic[PECS_TOPIC_MAX + 1];
    uint8_t ph_payload[64];
    size_t ph_payload_len;

    /* provisioning (0005 / 0006) */
    int auth_refused;
    int auth_pushes;
    int auth_applied;
    int crl_refused;
    int crl_applied_rc;
    int ios_parts;
} itp;

/* ---- identity, credentials -------------------------------------------- */

static uint32_t itp_clock(void *ctx)
{
    return *(const uint32_t *)ctx;
}

static void itp_make_id(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

static void itp_make_cred(const popopx_identity *issuer,
                          const popopx_identity *subject, uint64_t serial,
                          uint8_t *buf, size_t cap, size_t *len)
{
    popopx_credential cred;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject->pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE;
    cred.serial = serial;
    cred.label_len = 4;
    memcpy(cred.label, "node", 4);
    CHECK_INT(popopx_credential_issue(issuer, &cred, buf, cap, len),
              POPOPX_OK);
}

/* ---- link model -------------------------------------------------------- */

static size_t itp_write_cap(const itp *T)
{
    int mtu = T->mtu < 23 ? 23 : T->mtu;
    size_t cap = (size_t)mtu - 3;

    return cap > 512 ? 512 : cap;
}

static size_t itp_chunk_max(const itp *T)
{
    int mtu = T->mtu < 23 ? 23 : T->mtu;
    size_t chunk = (size_t)mtu - 3;

    return chunk > 512 ? 512 : chunk;
}

static size_t itp_ios_chunk(const itp *T)
{
    int mtu = T->mtu;

    /* PopopxPECSBluetooth.maxMTU = 512, attOverhead = 3. */
    if (mtu < 20)
        mtu = 20;
    if (mtu > 512)
        mtu = 512;
    return (size_t)mtu - 3;
}

static void itp_dq_clear(itp *T)
{
    T->dq_head = 0;
    T->dq_count = 0;
}

static int itp_rx_sink(void *ctx, const uint8_t *frame, size_t len)
{
    itp *T = (itp *)ctx;
    size_t tail;

    if (T->dq_count == ITP_QCAP)
        return -1;
    tail = (T->dq_head + T->dq_count) % ITP_QCAP;
    memcpy(T->dq[tail], frame, len);
    T->dq_len[tail] = len;
    T->dq_count++;
    return 0;
}

/* Phone-side reassembly of TX notifications, on the length prefix. */
static int itp_notify(void *ctx, const uint8_t *data, size_t len)
{
    itp *T = (itp *)ctx;
    size_t i;

    for (i = 0; i < len; i++) {
        uint8_t b = data[i];

        if (T->ph_hdr_len < 2) {
            T->ph_hdr[T->ph_hdr_len++] = b;
            if (T->ph_hdr_len == 2) {
                T->ph_need =
                    (size_t)T->ph_hdr[0] | ((size_t)T->ph_hdr[1] << 8);
                T->ph_fill = 0;
                if (T->ph_need < PECS_D2D_HEADER_SIZE ||
                    T->ph_need > PECS_MAX_FRAME_SIZE)
                    T->ph_hdr_len = 0;
            }
        } else {
            T->ph_frame[T->ph_fill++] = b;
            if (T->ph_fill == T->ph_need) {
                T->ph_frames++;
                if (T->ph_ready)
                    (void)popopx_transport_receive(&T->ph, 1,
                                                   T->ph_frame, T->ph_fill);
                T->ph_hdr_len = 0;
            }
        }
    }
    return 0;
}

static void itp_pump(itp *T)
{
    int guard = 512;

    /* Notify completion is synchronous and successful in this model, so
     * one unit drains fully before the next queue operation. */
    while (guard-- > 0 && T->prof.tx.count > 0) {
        pecs_ble_tx_pump(&T->prof, itp_chunk_max(T), itp_notify, T);
        if (!T->prof.tx.in_flight)
            break;
        pecs_ble_tx_complete(&T->prof);
    }
}

static int itp_dev_send(void *ctx, uint8_t link, const uint8_t *frame,
                        size_t len)
{
    itp *T = (itp *)ctx;

    (void)link;
    if (pecs_ble_tx_queue(&T->prof, frame, len) != POPOPX_OK)
        return -1;
    T->dev_units++;
    itp_pump(T);
    return 0;
}

static int itp_phone_send(void *ctx, uint8_t link, const uint8_t *frame,
                          size_t len)
{
    itp *T = (itp *)ctx;
    uint8_t unit[2 + PECS_MAX_FRAME_SIZE];
    size_t u;

    (void)link;
    if (len == 0 || len > PECS_MAX_FRAME_SIZE)
        return -1;
    u = 2 + len;
    if (u > itp_write_cap(T)) {
        /* Android writes one framed unit per GATT write and the stack
         * cannot deliver more than ATT MTU - 3 (iOS has no D2D lane). */
        T->ph_refused++;
        return -1;
    }
    unit[0] = (uint8_t)(len & 0xff);
    unit[1] = (uint8_t)(len >> 8);
    memcpy(unit + 2, frame, len);
    pecs_ble_rx_feed(&T->prof, unit, u, itp_rx_sink, T);
    return 0;
}

/* ---- device core: init, provisioning apply, poll, service ------------- */

static void itp_setup(itp *T, int mtu, uint8_t ph_base, uint8_t dev_base)
{
    memset(T, 0, sizeof(*T));
    T->mtu = mtu;
    T->now_ms = 100000u;
    T->crl_applied_rc = 12345;
    itp_make_id(&T->ph_id, ph_base);
    itp_make_id(&T->dev_id, dev_base);
    popopx_memstore_init(&T->ph_store, &T->ph_storage);
    popopx_memstore_init(&T->dev_store, &T->dev_storage);
    popopx_signer_software(&T->dev_signer, &T->dev_id);
    popopx_signer_software(&T->ph_signer, &T->ph_id);
    pecs_ble_profile_init(&T->prof, NULL, NULL, NULL);
    T->dev_tx.send = itp_dev_send;
    T->dev_tx.ctx = T;
    T->ph_tx.send = itp_phone_send;
    T->ph_tx.ctx = T;
}

static int itp_dev_start(itp *T)
{
    popopx_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &T->dev_id;
    cfg.transport = &T->dev_tx;
    cfg.storage = &T->dev_storage;
    cfg.trust_anchor = T->ph_id.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.link = 1;
    /* mobile-profile.md: mandatory 30 s handshake/bind deadline. */
    cfg.session_timeout_ms = ITP_DEADLINE_MS;
    cfg.time_ms = itp_clock;
    cfg.time_ms_ctx = &T->now_ms;
    if (popopx_init(&T->dev, &cfg) != POPOPX_OK)
        return -1;
    (void)popopx_subscribe(&T->dev, "cmd");
    T->dev_ready = 1;
    return 0;
}

static int itp_phone_up(itp *T)
{
    popopx_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &T->ph_id;
    cfg.transport = &T->ph_tx;
    cfg.storage = &T->ph_storage;
    cfg.trust_anchor = T->ph_id.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.link = 1;
    cfg.session_timeout_ms = ITP_DEADLINE_MS;
    cfg.time_ms = itp_clock;
    cfg.time_ms_ctx = &T->now_ms;
    if (popopx_init(&T->ph, &cfg) != POPOPX_OK)
        return -1;
    (void)popopx_subscribe(&T->ph, "ack");
    T->ph_ready = 1;
    return 0;
}

static void itp_phone_drop(itp *T)
{
    if (T->ph_ready) {
        popopx_deinit(&T->ph);
        T->ph_ready = 0;
    }
}

static int itp_cred_verify(itp *T, const uint8_t *buf, size_t len)
{
    popopx_credential cred;

    if (popopx_credential_decode(&cred, buf, len) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (memcmp(cred.subject, T->dev_id.pub, 32) != 0)
        return POPOPX_ERR_BINDING;
    if (popopx_credential_verify(&cred, buf, len, T->ph_id.pub, 0) !=
        POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (!popopx_credential_has_cap(&cred, PECS_CAP_MESSAGE))
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}

/* Same sequence as the bridges' apply_auth: verify, persist, re-init. */
static void itp_apply_auth(itp *T, const uint8_t *buf, size_t len)
{
    int rc;

    pecs_ble_auth_set(&T->prof, PECS_BLE_AUTH_VERIFYING, 0);
    rc = itp_cred_verify(T, buf, len);
    if (rc == POPOPX_OK)
        rc = T->dev_storage.write(T->dev_storage.ctx, PECS_STORE_KEY_PAIR,
                                  buf, len);
    if (rc == POPOPX_OK) {
        pecs_ble_auth_set(&T->prof, PECS_BLE_AUTH_STORED, 0);
        T->dev_ready = 0;
        popopx_deinit(&T->dev);
        if (itp_dev_start(T) != 0) {
            pecs_ble_auth_set(&T->prof, PECS_BLE_AUTH_FAILED,
                              POPOPX_ERR_STATE);
        } else {
            T->auth_applied++;
            pecs_ble_auth_set(&T->prof, PECS_BLE_AUTH_APPLIED, 0);
        }
    } else {
        pecs_ble_auth_set(&T->prof, PECS_BLE_AUTH_FAILED, rc);
    }
}

static void itp_dev_service(itp *T)
{
    pecs_ble_mailbox_msg m;

    while (pecs_ble_mailbox_pop(&T->prof, &m) == POPOPX_OK) {
        if (m.kind == PECS_BLE_MSG_AUTH)
            itp_apply_auth(T, m.data.auth, m.len);
        else if (m.kind == PECS_BLE_MSG_CRL)
            T->crl_applied_rc = popopx_crl_store(
                &T->dev_storage, T->ph_id.pub, m.data.crl, m.len, 0);
    }
}

/* Mirror of the bridge service loop: poll events, echo "cmd" on "ack". */
static void itp_dev_poll(itp *T)
{
    popopx_event ev;

    if (!T->dev_ready)
        return;
    while (popopx_poll(&T->dev, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        if (ev.type == POPOPX_EVENT_PEER_UP) {
            T->dev_up_events++;
        } else if (ev.type == POPOPX_EVENT_MESSAGE) {
            T->dev_msgs++;
            snprintf(T->dev_topic, sizeof(T->dev_topic), "%s", ev.topic);
            T->dev_payload_len = ev.payload_len < sizeof(T->dev_payload)
                                     ? ev.payload_len
                                     : sizeof(T->dev_payload);
            if (T->dev_payload_len && ev.payload)
                memcpy(T->dev_payload, ev.payload, T->dev_payload_len);
            if (strcmp(T->dev_topic, "cmd") == 0)
                (void)popopx_publish(&T->dev, "ack", ev.payload,
                                     ev.payload_len);
        }
    }
}

static void itp_ph_poll(itp *T)
{
    popopx_event ev;

    if (!T->ph_ready)
        return;
    while (popopx_poll(&T->ph, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        if (ev.type == POPOPX_EVENT_PEER_UP) {
            T->ph_up_events++;
        } else if (ev.type == POPOPX_EVENT_MESSAGE) {
            T->ph_msgs++;
            snprintf(T->ph_topic, sizeof(T->ph_topic), "%s", ev.topic);
            T->ph_payload_len = ev.payload_len < sizeof(T->ph_payload)
                                    ? ev.payload_len
                                    : sizeof(T->ph_payload);
            if (T->ph_payload_len && ev.payload)
                memcpy(T->ph_payload, ev.payload, T->ph_payload_len);
        }
    }
}

static int itp_deliver_one(itp *T)
{
    uint8_t f[PECS_MAX_FRAME_SIZE];
    size_t n;

    if (T->dq_count == 0)
        return 0;
    memcpy(f, T->dq[T->dq_head], T->dq_len[T->dq_head]);
    n = T->dq_len[T->dq_head];
    T->dq_head = (T->dq_head + 1) % ITP_QCAP;
    T->dq_count--;
    if (T->dev_ready)
        (void)popopx_transport_receive(&T->dev, 1, f, n);
    return 1;
}

static void itp_settle(itp *T, int rounds)
{
    int r;

    for (r = 0; r < rounds; r++) {
        int guard = 64;

        itp_dev_service(T);
        while (guard-- > 0 && itp_deliver_one(T))
            ;
        itp_dev_poll(T);
        itp_ph_poll(T);
    }
}

/* Bridge disconnect behaviour: profile state goes, phone-side link state
 * goes, and the popopx handle is reinitialised on the owner thread. */
static void itp_link_drop(itp *T)
{
    pecs_ble_profile_reset(&T->prof);
    itp_dq_clear(T);
    T->ph_hdr_len = 0;
    T->ph_need = 0;
    T->ph_fill = 0;
    itp_phone_drop(T);
}

static void itp_device_reset(itp *T)
{
    itp_link_drop(T);
    T->dev_ready = 0;
    popopx_deinit(&T->dev);
    CHECK_INT(itp_dev_start(T), 0);
}

/* ---- provisioning characteristic writes ------------------------------- */

/* One 0005 write: offset 0, at most one attribute value. Both bridges
 * refuse values above the credential ceiling; values above the ATT
 * window never leave the phone stack. */
static int itp_write_auth_raw(itp *T, const uint8_t *buf, size_t len)
{
    if (len == 0 || len > itp_write_cap(T) || len > PECS_CRED_MAX_SIZE) {
        T->auth_refused++;
        return -1;
    }
    if (pecs_ble_mailbox_push(&T->prof, PECS_BLE_MSG_AUTH, buf, len) !=
        POPOPX_OK) {
        T->auth_refused++;
        return -1;
    }
    T->auth_pushes++;
    return 0;
}

/* Android: one whole binary PC credential in a single write. */
static int itp_provision_android(itp *T, const uint8_t *cred, size_t len)
{
    return itp_write_auth_raw(T, cred, len);
}

/* iOS: the compact grant, raw-sliced at min(mtu,512)-3, offset 0 each. */
static void itp_provision_ios(itp *T, const uint8_t *grant, size_t len)
{
    size_t chunk = itp_ios_chunk(T);
    size_t off = 0;

    T->ios_parts = 0;
    while (off < len) {
        size_t n = len - off;

        if (n > chunk)
            n = chunk;
        (void)itp_write_auth_raw(T, grant + off, n);
        off += n;
        T->ios_parts++;
    }
}

static int itp_write_crl_raw(itp *T, const uint8_t *buf, size_t len)
{
    int rc;

    if (len == 0 || len > itp_write_cap(T)) {
        T->crl_refused++;
        return -1;
    }
    rc = pecs_ble_crl_write(&T->prof, buf, len, T->now_ms);
    if (rc != POPOPX_OK) {
        T->crl_refused++;
        return -1;
    }
    return 0;
}

/* Target dialect: BEGIN sliced to the write window, CHUNKs, COMPLETE. */
static int itp_send_crl_fragments(itp *T, uint8_t tx_id,
                                  const uint8_t *crl, size_t total,
                                  uint32_t epoch)
{
    uint8_t begin[PECS_BLE_CRL_BEGIN_LEN];
    uint8_t f[PECS_BLE_CRL_CHUNK_HDR + PECS_CRL_MAX_SIZE];
    size_t cap = itp_write_cap(T);
    size_t begin_cap =
        cap > PECS_BLE_CRL_BEGIN_HDR ? cap - PECS_BLE_CRL_BEGIN_HDR : 1;
    size_t chunk_cap =
        cap > PECS_BLE_CRL_CHUNK_HDR ? cap - PECS_BLE_CRL_CHUNK_HDR : 1;
    uint8_t digest[32];
    size_t off = 0;
    uint8_t part = 0;
    uint16_t seq = 0;

    if (begin_cap > sizeof(begin))
        begin_cap = sizeof(begin);
    if (chunk_cap > sizeof(f) - PECS_BLE_CRL_CHUNK_HDR)
        chunk_cap = sizeof(f) - PECS_BLE_CRL_CHUNK_HDR;
    popopx_sha256(digest, crl, total);
    begin[0] = (uint8_t)(total & 0xff);
    begin[1] = (uint8_t)(total >> 8);
    begin[2] = (uint8_t)(epoch & 0xff);
    begin[3] = (uint8_t)((epoch >> 8) & 0xff);
    begin[4] = (uint8_t)((epoch >> 16) & 0xff);
    begin[5] = (uint8_t)((epoch >> 24) & 0xff);
    memcpy(begin + 6, digest, 32);
    while (off < sizeof(begin)) {
        size_t n = sizeof(begin) - off;

        if (n > begin_cap)
            n = begin_cap;
        f[0] = PECS_BLE_CRL_OP_BEGIN;
        f[1] = tx_id;
        f[2] = part;
        memcpy(f + PECS_BLE_CRL_BEGIN_HDR, begin + off, n);
        if (itp_write_crl_raw(T, f, PECS_BLE_CRL_BEGIN_HDR + n) != 0)
            return -1;
        off += n;
        part++;
    }
    off = 0;
    while (off < total) {
        size_t n = total - off;

        if (n > chunk_cap)
            n = chunk_cap;
        f[0] = PECS_BLE_CRL_OP_CHUNK;
        f[1] = tx_id;
        f[2] = (uint8_t)(seq & 0xff);
        f[3] = (uint8_t)(seq >> 8);
        f[4] = (uint8_t)(off & 0xff);
        f[5] = (uint8_t)(off >> 8);
        memcpy(f + PECS_BLE_CRL_CHUNK_HDR, crl + off, n);
        if (itp_write_crl_raw(T, f, PECS_BLE_CRL_CHUNK_HDR + n) != 0)
            return -1;
        off += n;
        seq++;
    }
    f[0] = PECS_BLE_CRL_OP_COMPLETE;
    f[1] = tx_id;
    return itp_write_crl_raw(T, f, PECS_BLE_CRL_COMPLETE_LEN);
}

/* ---- client artifacts -------------------------------------------------- */

/* base64url without padding, as PopopxPECSJSON emits key material. */
static size_t itp_b64url(char *out, size_t cap, const uint8_t *in,
                         size_t len)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i, o = 0;

    if (cap < (len + 2) / 3 * 4 + 1)
        return 0;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1] << 8) | in[i + 2];

        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;

        if (i + 1 < len) {
            v |= (uint32_t)in[i + 1] << 8;
            out[o++] = tbl[(v >> 18) & 63];
            out[o++] = tbl[(v >> 12) & 63];
            out[o++] = tbl[(v >> 6) & 63];
        } else {
            out[o++] = tbl[(v >> 18) & 63];
            out[o++] = tbl[(v >> 12) & 63];
        }
    }
    out[o] = '\0';
    return o;
}

/* The iOS LAN grant: 13 body fields plus signature, canonical (sorted
 * keys, no whitespace) - PopopxPECSGrant.compactToken(). */
static size_t itp_ios_grant(itp *T, const popopx_pair_offer *offer,
                            char *out, size_t cap)
{
    popopx_pair_binding b;
    uint8_t h[32];
    uint8_t sig[64];
    char subject[64];
    char nonce_hex[2 * PECS_PAIR_NONCE_LEN + 1];
    char pair_hex[65];
    char hash_hex[65];
    char sig_b64[96];
    size_t i;
    int n;

    memset(&b, 0, sizeof(b));
    CHECK_INT(popopx_pair_binding_init(&b, offer), POPOPX_OK);
    popopx_sha256(h, T->ph_id.pub, 32);
    if (itp_b64url(subject, sizeof(subject), T->dev_id.pub, 32) == 0)
        return 0;
    hexstr(nonce_hex, sizeof(nonce_hex), offer->nonce,
           PECS_PAIR_NONCE_LEN);
    hexstr(pair_hex, sizeof(pair_hex), b.pairing_id, 32);
    hexstr(hash_hex, sizeof(hash_hex), b.offer_nonce_hash, 32);
    for (i = 0; i < sizeof(sig); i++)
        sig[i] = (uint8_t)(0x5a + 3 * i);
    if (itp_b64url(sig_b64, sizeof(sig_b64), sig, sizeof(sig)) == 0)
        return 0;
    n = snprintf(
        out, cap,
        "{\"crl_epoch\":7,\"device_public_key\":\"%s\","
        "\"expires_at\":null,\"issued_at\":\"2026-12-07T00:00:00Z\","
        "\"issuer\":\"popx:owner:%02x%02x%02x%02x\",\"nonce\":\"%s\","
        "\"offer_nonce_hash\":\"%s\",\"pairing_id\":\"%s\","
        "\"scopes\":[\"d2d.message\"],\"signature\":\"%s\","
        "\"subject\":\"%s\",\"transports\":[\"ble\"],"
        "\"type\":\"POPOPX_AUTHORIZATION\",\"v\":1}",
        subject, h[0], h[1], h[2], h[3], nonce_hex, hash_hex, pair_hex,
        sig_b64, subject);
    return n > 0 ? (size_t)n : 0;
}

/* A signed CRL with `count` entries revoking strangers; never the peers
 * under test. Signed by the pairing authority (the phone identity). */
static size_t itp_make_crl(itp *T, uint32_t epoch, uint32_t count,
                           uint8_t *out, size_t cap)
{
    popopx_crl crl;
    size_t len = 0;
    uint32_t i;

    memset(&crl, 0, sizeof(crl));
    crl.epoch = epoch;
    crl.count = count;
    for (i = 0; i < count; i++) {
        uint8_t base = (uint8_t)(0xa0 + i);
        int k;

        for (k = 0; k < 32; k++)
            crl.entries[i].subject[k] = (uint8_t)(base + k);
        crl.entries[i].serial = 1000 + i;
    }
    CHECK_INT(popopx_crl_sign(&crl, &T->ph_signer, out, cap, &len),
              POPOPX_OK);
    return len;
}

/* ---- shared setup ------------------------------------------------------ */

static void itp_peer_creds(itp *T, uint8_t *cred_ph, size_t *cred_ph_len,
                           uint8_t *cred_dev, size_t *cred_dev_len)
{
    itp_make_cred(&T->ph_id, &T->ph_id, 1, cred_ph, PECS_CRED_MAX_SIZE,
                  cred_ph_len);
    itp_make_cred(&T->ph_id, &T->dev_id, 2, cred_dev,
                  PECS_CRED_MAX_SIZE, cred_dev_len);
}

static void itp_device_with_cred(itp *T, const uint8_t *cred_dev,
                                 size_t cred_dev_len)
{
    CHECK_INT(T->dev_storage.write(T->dev_storage.ctx,
                                   PECS_STORE_KEY_PAIR, cred_dev,
                                   cred_dev_len),
              POPOPX_OK);
    T->dev_ready = 0;
    popopx_deinit(&T->dev);
    CHECK_INT(itp_dev_start(T), 0);
}

static void itp_establish(itp *T, const uint8_t *cred_ph,
                          size_t cred_ph_len)
{
    CHECK_INT(itp_phone_up(T), 0);
    CHECK_INT(popopx_connect(&T->ph, T->dev_id.pub, cred_ph, cred_ph_len),
              POPOPX_OK);
    itp_settle(T, 12);
    CHECK_INT(popopx_peer_state(&T->ph, T->dev_id.pub),
              POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_peer_state(&T->dev, T->ph_id.pub),
              POPOPX_PEER_ACTIVE);
}

/* ---- P0: disconnect / recovery ---------------------------------------- */

/* Cut the exchange after 0, 1 or 2 delivered frames; the bridge reset
 * then lets a fresh phone handshake complete. */
static void test_mid_handshake_recovery(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;
    int stage;

    for (stage = 0; stage <= 2; stage++) {
        int k, delivered = 0;

        itp_setup(&T, 247, 0x00, 0x40);
        CHECK_INT(itp_dev_start(&T), 0);
        itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev,
                       &cred_dev_len);
        itp_device_with_cred(&T, cred_dev, cred_dev_len);

        CHECK_INT(itp_phone_up(&T), 0);
        CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph,
                                 cred_ph_len),
                  POPOPX_OK);
        for (k = 0; k < stage; k++) {
            itp_dev_poll(&T);
            delivered += itp_deliver_one(&T);
        }
        CHECK_INT(delivered, stage > 0 ? 1 : 0); /* M1 went first */
        CHECK(popopx_peer_state(&T.ph, T.dev_id.pub) !=
              POPOPX_PEER_ACTIVE);

        /* The link dies mid-exchange; the phone starts over on a new
         * connection and the device reinitialises on disconnect. */
        itp_link_drop(&T);
        T.dev_ready = 0;
        popopx_deinit(&T.dev);
        CHECK_INT(itp_dev_start(&T), 0);
        CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub),
                  POPOPX_PEER_FREE);

        itp_establish(&T, cred_ph, cred_ph_len);
        itp_phone_drop(&T);
    }
}

/* Credential exchange torn by a disconnect: after M3 the device sits in
 * WAIT_CRED; the recovery path re-establishes from scratch. */
static void test_mid_credential_recovery(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;

    itp_setup(&T, 247, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);
    itp_device_with_cred(&T, cred_dev, cred_dev_len);

    CHECK_INT(itp_phone_up(&T), 0);
    CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph, cred_ph_len),
              POPOPX_OK);
    /* Walk the exchange by hand: M1 -> M2 -> M3 + BIND -> BIND -> CRED. */
    CHECK_INT(itp_deliver_one(&T), 1);            /* M1 */
    itp_dev_poll(&T);                             /* device answers M2 */
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_HANDSHAKE);
    itp_ph_poll(&T);                              /* phone: M3 + its BIND */
    CHECK_INT(itp_deliver_one(&T), 1);            /* M3 */
    itp_dev_poll(&T);                             /* device answers BIND */
    itp_ph_poll(&T);                              /* phone: BIND in, CRED out */
    CHECK_INT(itp_deliver_one(&T), 1);            /* phone BIND */
    itp_dev_poll(&T);                             /* device: BIND in, CRED out */

    /* The device verified the session and sent its credential, but the
     * phone's credential is still undelivered on the dead link. */
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub),
              POPOPX_PEER_WAIT_CRED);
    CHECK_INT(T.dq_count, 1);

    /* The credential frame is dropped with the link. */
    itp_link_drop(&T);
    T.dev_ready = 0;
    popopx_deinit(&T.dev);
    CHECK_INT(itp_dev_start(&T), 0);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FREE);

    itp_establish(&T, cred_ph, cred_ph_len);
    itp_phone_drop(&T);
}

/* The documented core asymmetry, used as the negative control for the
 * bridge fix: without the reconnect reset a fresh handshake against an
 * ACTIVE slot is silently dropped (phone stuck in HANDSHAKE). */
static void test_stale_slot_negative_control(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;

    itp_setup(&T, 247, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);
    itp_device_with_cred(&T, cred_dev, cred_dev_len);
    itp_establish(&T, cred_ph, cred_ph_len);

    /* Link-scoped reset only: the popopx handle keeps the ACTIVE slot. */
    itp_phone_drop(&T);
    pecs_ble_profile_reset(&T.prof);
    itp_dq_clear(&T);
    T.ph_hdr_len = 0;
    T.ph_need = 0;
    T.ph_fill = 0;

    CHECK_INT(itp_phone_up(&T), 0);
    CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph, cred_ph_len),
              POPOPX_OK);
    itp_settle(&T, 8);
    CHECK_INT(popopx_peer_state(&T.ph, T.dev_id.pub),
              POPOPX_PEER_HANDSHAKE);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_ACTIVE);

    /* With the bridge's owner-thread reset the same sequence works. */
    itp_device_reset(&T);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FREE);
    itp_establish(&T, cred_ph, cred_ph_len);
    itp_phone_drop(&T);
}

/* A device slot that hit its handshake deadline is FAILED; inbound
 * handshakes do not revive it until the reconnect reset re-arms. */
static void test_failed_slot_reentry(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;

    itp_setup(&T, 247, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);
    itp_device_with_cred(&T, cred_dev, cred_dev_len);

    CHECK_INT(itp_phone_up(&T), 0);
    CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph, cred_ph_len),
              POPOPX_OK);
    CHECK_INT(itp_deliver_one(&T), 1); /* M1 in, device answers M2 */
    itp_dev_poll(&T);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub),
              POPOPX_PEER_HANDSHAKE);

    /* Handshake progress restamps the deadline on the next tick; consume
     * that, then let a full deadline pass. */
    T.now_ms += 1;
    itp_dev_poll(&T);
    T.now_ms += ITP_DEADLINE_MS + 1000u;
    itp_dev_poll(&T);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FAILED);
    itp_phone_drop(&T);
    pecs_ble_profile_reset(&T.prof);
    itp_dq_clear(&T);
    T.ph_hdr_len = 0;
    T.ph_need = 0;
    T.ph_fill = 0;

    /* No reset: the fresh handshake is dropped. */
    CHECK_INT(itp_phone_up(&T), 0);
    CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph, cred_ph_len),
              POPOPX_OK);
    itp_settle(&T, 8);
    CHECK_INT(popopx_peer_state(&T.ph, T.dev_id.pub),
              POPOPX_PEER_HANDSHAKE);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FAILED);

    /* Reset and re-enter. */
    itp_device_reset(&T);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FREE);
    itp_establish(&T, cred_ph, cred_ph_len);
    itp_phone_drop(&T);
}

/* Rapid connect/disconnect cycles leave no stale state behind, and the
 * final connection completes with a working session. */
static void test_rapid_reconnect_flap(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;
    int cycle;

    itp_setup(&T, 247, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);
    itp_device_with_cred(&T, cred_dev, cred_dev_len);

    for (cycle = 0; cycle < 8; cycle++) {
        int k;

        CHECK_INT(itp_phone_up(&T), 0);
        CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph,
                                 cred_ph_len),
                  POPOPX_OK);
        for (k = 0; k < cycle % 3; k++)
            (void)itp_deliver_one(&T);
        itp_phone_drop(&T);
        itp_device_reset(&T);
        CHECK_INT(T.prof.rx.hdr_len, 0);
        CHECK_INT(T.prof.rx.need, 0);
        CHECK_INT(T.prof.tx.count, 0);
        CHECK_INT(T.prof.mb.count, 0);
        CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub),
                  POPOPX_PEER_FREE);
    }

    itp_establish(&T, cred_ph, cred_ph_len);
    CHECK_INT(popopx_publish(&T.ph, "cmd", "final", 5), POPOPX_OK);
    itp_settle(&T, 6);
    CHECK_INT(T.dev_msgs, 1);
    CHECK_INT(T.ph_msgs, 1);
    CHECK(strcmp(T.ph_topic, "ack") == 0);
    itp_phone_drop(&T);
}

/* A rekey round cut by a disconnect recovers through a fresh session. */
static void test_rekey_interrupted(void)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;

    itp_setup(&T, 247, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);
    itp_device_with_cred(&T, cred_dev, cred_dev_len);
    itp_establish(&T, cred_ph, cred_ph_len);

    CHECK_INT(popopx_rekey(&T.ph), POPOPX_OK);
    itp_settle(&T, 1); /* part of the round is on the wire */
    itp_link_drop(&T);
    T.dev_ready = 0;
    popopx_deinit(&T.dev);
    CHECK_INT(itp_dev_start(&T), 0);
    CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FREE);

    itp_establish(&T, cred_ph, cred_ph_len);
    CHECK_INT(popopx_publish(&T.ph, "cmd", "after", 5), POPOPX_OK);
    itp_settle(&T, 6);
    CHECK_INT(T.dev_msgs, 1);
    CHECK_INT(T.ph_msgs, 1);
    itp_phone_drop(&T);
}

/* Re-pairing the same phone against the same device: a replayed offer is
 * rejected across a reboot, a fresh challenge pairs. */
static void test_duplicate_pairing(void)
{
    static itp T;
    popopx_pairing p1, p2, p3;
    popopx_pair_offer o1, o1_replayed, o2;
    uint8_t n1[PECS_PAIR_NONCE_LEN], n2[PECS_PAIR_NONCE_LEN];
    uint8_t raw1[PECS_PAIR_OFFER_LEN], raw2[PECS_PAIR_OFFER_LEN];
    char uri[PECS_PAIR_URI_MAX];
    int i;

    itp_setup(&T, 247, 0x00, 0x40);
    for (i = 0; i < PECS_PAIR_NONCE_LEN; i++) {
        n1[i] = (uint8_t)(0x10 + i);
        n2[i] = (uint8_t)(0x60 + i);
    }
    CHECK_INT(popopx_pair_offer_create(&o1, &T.dev_signer, n1, 0, raw1),
              POPOPX_OK);
    CHECK_INT(popopx_pair_offer_create(&o2, &T.dev_signer, n2, 0, raw2),
              POPOPX_OK);
    CHECK_INT(raw1[0], PECS_PAIR_MAGIC);

    CHECK_INT(popopx_pairing_init_store(&p1, &T.dev_storage), POPOPX_OK);
    CHECK_INT(popopx_pairing_accept(&p1, &o1, 0), POPOPX_OK);

    /* "Reboot": a new context, same store, the captured old offer. */
    CHECK_INT(popopx_pair_offer_decode(&o1_replayed, raw1, sizeof(raw1),
                                       0),
              POPOPX_OK);
    CHECK_INT(popopx_pairing_init_store(&p2, &T.dev_storage), POPOPX_OK);
    CHECK_INT(popopx_pairing_accept(&p2, &o1_replayed, 0),
              POPOPX_ERR_REPLAY);

    /* A fresh nonce challenge pairs normally. */
    CHECK_INT(popopx_pairing_init_store(&p3, &T.dev_storage), POPOPX_OK);
    CHECK_INT(popopx_pairing_accept(&p3, &o2, 0), POPOPX_OK);

    CHECK_INT(popopx_pair_offer_uri(&o1, uri, sizeof(uri)), POPOPX_OK);
    CHECK(strncmp(uri, PECS_PAIR_URI_PREFIX,
                  strlen(PECS_PAIR_URI_PREFIX)) == 0);
}

/* ---- P1: four-client matrix at MTU 23 / 247 / 517 ---------------------- */

/* One full chain: offer, provisioning dialect, session + encrypted D2D
 * (MTU permitting), CRL lanes. `ios` selects the provisioning dialect;
 * `mtu 23` also proves the shipped clients' link-level limits by
 * asserting the honest refusal instead of a fake success. */
static void itp_run_combo(int mtu, int ios)
{
    static itp T;
    uint8_t cred_ph[PECS_CRED_MAX_SIZE], cred_dev[PECS_CRED_MAX_SIZE];
    size_t cred_ph_len = 0, cred_dev_len = 0;
    uint8_t offer_raw[PECS_PAIR_OFFER_LEN];
    popopx_pair_offer offer;
    uint8_t nonce[PECS_PAIR_NONCE_LEN];
    char grant[2048];
    char json_crl[512];
    size_t grant_len, json_crl_len, crl_len;
    uint8_t auth_state = 0;
    int auth_reason = 0;
    uint8_t crl[PECS_CRL_MAX_SIZE];
    int i;

    itp_setup(&T, mtu, 0x00, 0x40);
    CHECK_INT(itp_dev_start(&T), 0);
    itp_peer_creds(&T, cred_ph, &cred_ph_len, cred_dev, &cred_dev_len);

    /* ---- offer lane: both clients read + verify 121 bytes ---- */
    for (i = 0; i < PECS_PAIR_NONCE_LEN; i++)
        nonce[i] = (uint8_t)(0x30 + i + mtu + ios);
    CHECK_INT(popopx_pair_offer_create(&offer, &T.dev_signer, nonce, 0,
                                       offer_raw),
              POPOPX_OK);
    CHECK_INT(offer_raw[0], PECS_PAIR_MAGIC);
    CHECK_INT(popopx_pair_offer_decode(&offer, offer_raw, sizeof(offer_raw),
                                       0),
              POPOPX_OK);
    CHECK_INT(memcmp(offer.peer_pub, T.dev_id.pub, 32), 0);

    /* ---- provisioning lane: the client dialects ---- */
    if (!ios) {
        int rc = itp_provision_android(&T, cred_dev, cred_dev_len);

        if (mtu >= 196) {
            CHECK_INT(rc, 0);
            itp_dev_service(&T);
            CHECK_INT(T.auth_applied, 1);
        } else {
            /* The whole credential cannot leave the stack below the
             * 196-byte ATT window; provisioning stops at the link. */
            CHECK_INT(rc, -1);
            CHECK(T.auth_refused > 0);
            CHECK_INT(T.auth_applied, 0);
        }
    } else {
        grant_len = itp_ios_grant(&T, &offer, grant, sizeof(grant));
        CHECK(grant_len > 512);
        itp_provision_ios(&T, (const uint8_t *)grant, grant_len);
        CHECK(T.ios_parts > 1);
        CHECK(T.auth_pushes >= 1);   /* some slices fit the 193 B ceiling */
        CHECK_INT(T.auth_applied, 0);
        itp_dev_service(&T);
        pecs_ble_auth_get(&T.prof, &auth_state, &auth_reason);
        CHECK_INT(auth_state, PECS_BLE_AUTH_FAILED);
        CHECK(auth_reason != 0);
        CHECK_INT(T.dev_units, 0);   /* firmware sends no JSON receipts */

        /* JSON CRL: every write is refused as an unknown artifact. */
        json_crl_len = (size_t)snprintf(
            json_crl, sizeof(json_crl),
            "{\"entries\":[],\"epoch\":3,\"issued_at\":"
            "\"2026-12-07T00:00:00Z\",\"owner_public_key\":"
            "\"ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
            "\"signature\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"type\":"
            "\"POPOPX_CRL\",\"v\":1}");
        {
            size_t off = 0, chunk = itp_ios_chunk(&T);

            while (off < json_crl_len) {
                size_t n = json_crl_len - off;

                if (n > chunk)
                    n = chunk;
                (void)itp_write_crl_raw(
                    &T, (const uint8_t *)json_crl + off, n);
                off += n;
            }
        }
        CHECK(T.crl_refused > 0);
        CHECK_INT(T.crl_applied_rc, 12345);
    }

    /* ---- session + encrypted D2D lane ---- */
    if (mtu >= 247) {
        if (ios) {
            /* Target client dialect: the binary credential an iOS build
             * must eventually send. Everything below is the same wire
             * either client dialect uses. */
            CHECK_INT(itp_provision_android(&T, cred_dev, cred_dev_len),
                      0);
            itp_dev_service(&T);
            CHECK_INT(T.auth_applied, 1);
        }
        itp_establish(&T, cred_ph, cred_ph_len);
        CHECK_INT(T.dev_up_events, 1);
        CHECK_INT(T.ph_up_events, 1);

        CHECK_INT(popopx_publish(&T.ph, "cmd", "ping", 4), POPOPX_OK);
        itp_settle(&T, 6);
        CHECK_INT(T.dev_msgs, 1);
        CHECK(strcmp(T.dev_topic, "cmd") == 0);
        CHECK_INT(T.dev_payload_len, 4);
        CHECK(memcmp(T.dev_payload, "ping", 4) == 0);
        CHECK_INT(T.ph_msgs, 1);
        CHECK(strcmp(T.ph_topic, "ack") == 0);
        CHECK(memcmp(T.ph_payload, "ping", 4) == 0);

        CHECK_INT(popopx_rekey(&T.ph), POPOPX_OK);
        itp_settle(&T, 8);
        CHECK_INT(popopx_publish(&T.ph, "cmd", "pong", 4), POPOPX_OK);
        itp_settle(&T, 6);
        CHECK_INT(T.dev_msgs, 2);
        CHECK_INT(T.ph_msgs, 2);
        itp_phone_drop(&T);
    } else {
        /* MTU 23: the first handshake unit exceeds one ATT write, so the
         * shipped clients cannot open a session; the send failure latches
         * the phone slot FAILED. Assert the refusal. */
        CHECK_INT(itp_phone_up(&T), 0);
        CHECK_INT(popopx_connect(&T.ph, T.dev_id.pub, cred_ph,
                                 cred_ph_len),
                  POPOPX_ERR_STATE);
        CHECK(T.ph_refused > 0);
        CHECK_INT(popopx_peer_state(&T.ph, T.dev_id.pub),
                  POPOPX_PEER_FAILED);
        CHECK_INT(popopx_peer_state(&T.dev, T.ph_id.pub), POPOPX_PEER_FREE);
        itp_phone_drop(&T);
    }

    /* ---- CRL lanes ---- */
    crl_len = itp_make_crl(&T, 3, 0, crl, sizeof(crl));
    CHECK_INT(crl_len, PECS_CRL_HEADER_SIZE + PECS_ED25519_SIG_LEN);
    if (itp_write_crl_raw(&T, crl, crl_len) == 0) {
        itp_dev_service(&T);
        CHECK_INT(T.crl_applied_rc, POPOPX_OK);
    } else {
        /* One whole write needs ATT MTU >= 123. */
        CHECK(mtu < 123);
        CHECK(T.crl_refused > 0);
    }

    crl_len = itp_make_crl(&T, 4, PECS_CRL_MAX_ENTRIES, crl, sizeof(crl));
    CHECK_INT(crl_len, PECS_CRL_MAX_SIZE);
    CHECK_INT(itp_send_crl_fragments(&T, 7, crl, crl_len, 4), 0);
    itp_dev_service(&T);
    CHECK_INT(T.crl_applied_rc, POPOPX_OK);
    if (ios || mtu < 123)
        CHECK(T.crl_refused > 0); /* the refused writes are counted */
    else
        CHECK_INT(T.crl_refused, 0); /* every binary write was accepted */
}

static void test_combo_matrix(void)
{
    static const int mtus[3] = {23, 247, 517};
    int mi, ios;

    for (mi = 0; mi < 3; mi++) {
        for (ios = 0; ios <= 1; ios++)
            itp_run_combo(mtus[mi], ios);
    }
}

int main(void)
{
    test_pal_install();

    test_mid_handshake_recovery();
    test_mid_credential_recovery();
    test_stale_slot_negative_control();
    test_failed_slot_reentry();
    test_rapid_reconnect_flap();
    test_rekey_interrupted();
    test_duplicate_pairing();
    test_combo_matrix();
    return test_report("test_interop");
}

/*
 * PECS v1.1 - dynamic pairing.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>

#include "internal.h"

#include "popopx/pecs_crypto.h"
#include "popopx/pecs_pairing.h"

static const char pair_label[] = "POPOPX-PECS-PAIR-v1";
static const char b64url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#define PAIR_USED_BODY_LEN \
    (PECS_PAIR_USED_HEADER_LEN + \
     PECS_PAIR_USED_ENTRY_LEN * PECS_PAIR_REPLAY_SLOTS)

static int b64url_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '-')
        return 62;
    if (c == '_')
        return 63;
    return -1;
}

static size_t b64url_encoded_len(size_t len)
{
    return (len / 3) * 4 + (len % 3 == 0 ? 0 : (len % 3) + 1);
}

static int b64url_encode(const uint8_t *in, size_t len, char *out, size_t cap,
                         size_t *out_len)
{
    size_t i = 0, o = 0, need = b64url_encoded_len(len);

    if (!in || !out || !out_len)
        return POPOPX_ERR_ARG;
    if (cap < need + 1)
        return POPOPX_ERR_BUFFER;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];

        out[o++] = b64url_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64url_alphabet[(v >> 12) & 0x3f];
        out[o++] = b64url_alphabet[(v >> 6) & 0x3f];
        out[o++] = b64url_alphabet[v & 0x3f];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;

        out[o++] = b64url_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64url_alphabet[(v >> 12) & 0x3f];
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);

        out[o++] = b64url_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64url_alphabet[(v >> 12) & 0x3f];
        out[o++] = b64url_alphabet[(v >> 6) & 0x3f];
    }
    out[o] = '\0';
    *out_len = o;
    return POPOPX_OK;
}

static int b64url_decode(const char *in, size_t in_len, uint8_t *out,
                         size_t cap, size_t *out_len)
{
    size_t i, o = 0;
    size_t need;

    if (!in || !out || !out_len || in_len % 4 == 1)
        return POPOPX_ERR_ARG;
    need = (in_len / 4) * 3;
    if (in_len % 4 == 2)
        need += 1;
    else if (in_len % 4 == 3)
        need += 2;
    if (cap < need)
        return POPOPX_ERR_BUFFER;
    for (i = 0; i + 4 <= in_len; i += 4) {
        int a = b64url_value(in[i]);
        int b = b64url_value(in[i + 1]);
        int c = b64url_value(in[i + 2]);
        int d = b64url_value(in[i + 3]);

        if (a < 0 || b < 0 || c < 0 || d < 0)
            return POPOPX_ERR_ARG;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)((b << 4) | (c >> 2));
        out[o++] = (uint8_t)((c << 6) | d);
    }
    switch (in_len - i) {
    case 2: {
        int a = b64url_value(in[i]);
        int b = b64url_value(in[i + 1]);

        if (a < 0 || b < 0)
            return POPOPX_ERR_ARG;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        break;
    }
    case 3: {
        int a = b64url_value(in[i]);
        int b = b64url_value(in[i + 1]);
        int c = b64url_value(in[i + 2]);

        if (a < 0 || b < 0 || c < 0)
            return POPOPX_ERR_ARG;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)((b << 4) | (c >> 2));
        break;
    }
    default:
        break;
    }
    *out_len = o;
    return POPOPX_OK;
}

static void offer_payload(const popopx_pair_offer *offer, uint8_t *payload)
{
    payload[0] = PECS_PAIR_MAGIC;
    memcpy(payload + 1, offer->peer_pub, PECS_ED25519_PUB_LEN);
    memcpy(payload + 33, offer->nonce, PECS_PAIR_NONCE_LEN);
    px_st64le(payload + 49, (uint64_t)offer->not_after);
}

static void offer_signature_msg(const popopx_pair_offer *offer,
                                uint8_t msg[32 + PECS_PAIR_SIGNED_LEN])
{
    memset(msg, 0, 32);
    memcpy(msg, pair_label, sizeof(pair_label) - 1);
    offer_payload(offer, msg + 32);
}

int popopx_pair_binding_init(popopx_pair_binding *out,
                             const popopx_pair_offer *offer)
{
    uint8_t msg[32 + PECS_PAIR_SIGNED_LEN];
    uint8_t nh[32 + PECS_PAIR_NONCE_LEN];

    if (!out || !offer)
        return POPOPX_ERR_ARG;
    offer_signature_msg(offer, msg);
    popopx_sha256(out->pairing_id, msg, sizeof(msg));
    memset(nh, 0, 32);
    memcpy(nh, PECS_PAIR_NONCE_LABEL, sizeof(PECS_PAIR_NONCE_LABEL) - 1);
    memcpy(nh + 32, offer->nonce, PECS_PAIR_NONCE_LEN);
    popopx_sha256(out->offer_nonce_hash, nh, sizeof(nh));
    popopx_wipe(nh, sizeof(nh));
    return POPOPX_OK;
}

static void pair_used_empty(uint8_t rec[PECS_PAIR_USED_RECORD_LEN])
{
    memset(rec, 0, PECS_PAIR_USED_RECORD_LEN);
    memcpy(rec, "PBR1", 4);
    rec[4] = PECS_PAIR_USED_VERSION;
    px_st32le(rec + PAIR_USED_BODY_LEN, px_crc32(rec, PAIR_USED_BODY_LEN));
}

static int pair_used_load(const popopx_storage *store,
                          uint8_t rec[PECS_PAIR_USED_RECORD_LEN])
{
    size_t len = 0;
    int rc = store->read(store->ctx, PECS_STORE_KEY_PAIR_USED, rec,
                         PECS_PAIR_USED_RECORD_LEN, &len);

    if (rc == POPOPX_ERR_NOTFOUND) {
        pair_used_empty(rec);
        return POPOPX_OK;
    }
    if (rc == POPOPX_ERR_BUFFER)
        return POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;
    if (len != PECS_PAIR_USED_RECORD_LEN || memcmp(rec, "PBR1", 4) != 0 ||
        rec[4] != PECS_PAIR_USED_VERSION ||
        rec[5] > PECS_PAIR_REPLAY_SLOTS ||
        rec[6] >= PECS_PAIR_REPLAY_SLOTS)
        return POPOPX_ERR_CORRUPT;
    if (px_ld32le(rec + PAIR_USED_BODY_LEN) !=
        px_crc32(rec, PAIR_USED_BODY_LEN))
        return POPOPX_ERR_CORRUPT;
    return POPOPX_OK;
}

static int pair_used_contains(const uint8_t rec[PECS_PAIR_USED_RECORD_LEN],
                              const popopx_pair_binding *b)
{
    uint8_t count = rec[5];
    uint8_t head = rec[6];
    uint8_t i;

    for (i = 0; i < count; i++) {
        uint8_t idx =
            (uint8_t)((head + PECS_PAIR_REPLAY_SLOTS - 1u - i) %
                      PECS_PAIR_REPLAY_SLOTS);
        const uint8_t *e =
            rec + PECS_PAIR_USED_HEADER_LEN + PECS_PAIR_USED_ENTRY_LEN * idx;

        if (popopx_ct_compare(e, b->pairing_id, 32) ||
            popopx_ct_compare(e + 32, b->offer_nonce_hash, 32))
            return 1;
    }
    return 0;
}

static void pair_used_append(uint8_t rec[PECS_PAIR_USED_RECORD_LEN],
                             const popopx_pair_binding *b)
{
    uint8_t head = rec[6];
    uint8_t *e = rec + PECS_PAIR_USED_HEADER_LEN +
                 PECS_PAIR_USED_ENTRY_LEN * head;

    memcpy(e, b->pairing_id, 32);
    memcpy(e + 32, b->offer_nonce_hash, 32);
    rec[6] = (uint8_t)((head + 1u) % PECS_PAIR_REPLAY_SLOTS);
    if (rec[5] < PECS_PAIR_REPLAY_SLOTS)
        rec[5]++;
    px_st32le(rec + PAIR_USED_BODY_LEN, px_crc32(rec, PAIR_USED_BODY_LEN));
}

int popopx_pair_used_check(const popopx_storage *store,
                           const popopx_pair_offer *offer)
{
    popopx_pair_binding b;
    uint8_t rec[PECS_PAIR_USED_RECORD_LEN];
    int rc;

    if (!store || !store->read || !offer)
        return POPOPX_ERR_ARG;
    rc = popopx_pair_binding_init(&b, offer);
    if (rc != POPOPX_OK)
        return rc;
    rc = pair_used_load(store, rec);
    if (rc != POPOPX_OK)
        return rc;
    return pair_used_contains(rec, &b) ? POPOPX_ERR_REPLAY : POPOPX_OK;
}

int popopx_pair_used_consume(const popopx_storage *store,
                             const popopx_pair_offer *offer)
{
    popopx_pair_binding b;
    uint8_t rec[PECS_PAIR_USED_RECORD_LEN];
    int rc;

    if (!store || !store->read || !store->write || !offer)
        return POPOPX_ERR_ARG;
    rc = popopx_pair_binding_init(&b, offer);
    if (rc != POPOPX_OK)
        return rc;
    rc = pair_used_load(store, rec);
    if (rc != POPOPX_OK)
        return rc;
    if (pair_used_contains(rec, &b))
        return POPOPX_ERR_REPLAY;
    pair_used_append(rec, &b);
    rc = store->write(store->ctx, PECS_STORE_KEY_PAIR_USED, rec, sizeof(rec));
    if (rc == POPOPX_OK)
        return POPOPX_OK;
    if (rc == POPOPX_ERR_FULL || rc == POPOPX_ERR_IO)
        return rc;
    return POPOPX_ERR_IO;
}

int popopx_pair_used_reset(const popopx_storage *store)
{
    int rc;

    if (!store || !store->erase)
        return POPOPX_ERR_ARG;
    rc = store->erase(store->ctx, PECS_STORE_KEY_PAIR_USED);
    if (rc == POPOPX_OK || rc == POPOPX_ERR_NOTFOUND)
        return POPOPX_OK;
    return POPOPX_ERR_IO;
}

int popopx_pair_offer_create(popopx_pair_offer *offer,
                             const popopx_signer *signer,
                             const uint8_t nonce[PECS_PAIR_NONCE_LEN],
                             int64_t not_after,
                             uint8_t out[PECS_PAIR_OFFER_LEN])
{
    uint8_t msg[32 + PECS_PAIR_SIGNED_LEN];
    int rc;

    if (!offer || !signer || !signer->pubkey || !signer->sign || !out)
        return POPOPX_ERR_ARG;
    memset(offer, 0, sizeof(*offer));
    offer->version = PECS_PAIR_VERSION;
    offer->not_after = not_after;
    rc = signer->pubkey(signer->ctx, offer->peer_pub);
    if (rc != POPOPX_OK)
        return rc;
    if (nonce)
        memcpy(offer->nonce, nonce, PECS_PAIR_NONCE_LEN);
    else if ((rc = popopx_random(offer->nonce, PECS_PAIR_NONCE_LEN)) !=
             POPOPX_OK)
        return rc;

    offer_signature_msg(offer, msg);
    rc = popopx_signer_sign_checked(signer, msg, sizeof(msg),
                                    offer->signature);
    if (rc != POPOPX_OK)
        return rc;
    offer_payload(offer, out);
    memcpy(out + PECS_PAIR_SIGNED_LEN, offer->signature,
           PECS_ED25519_SIG_LEN);
    return POPOPX_OK;
}

int popopx_pair_offer_decode(popopx_pair_offer *offer, const uint8_t *buf,
                             size_t len, int64_t now_s)
{
    uint8_t msg[32 + PECS_PAIR_SIGNED_LEN];

    if (!offer || !buf)
        return POPOPX_ERR_ARG;
    if (len != PECS_PAIR_OFFER_LEN || buf[0] != PECS_PAIR_MAGIC)
        return POPOPX_ERR_CREDENTIAL;
    memset(offer, 0, sizeof(*offer));
    offer->version = PECS_PAIR_VERSION;
    memcpy(offer->peer_pub, buf + 1, PECS_ED25519_PUB_LEN);
    memcpy(offer->nonce, buf + 33, PECS_PAIR_NONCE_LEN);
    offer->not_after = (int64_t)px_ld64le(buf + 49);
    memcpy(offer->signature, buf + PECS_PAIR_SIGNED_LEN,
           PECS_ED25519_SIG_LEN);

    /* Strategy 2: a device identity must be a canonical, non-identity,
     * prime-order-subgroup key before its signature is even considered. */
    if (popopx_ed25519_public_key_eligible(offer->peer_pub,
                                           PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    offer_signature_msg(offer, msg);
    if (popopx_ed25519_verify(offer->peer_pub, msg, sizeof(msg),
                              offer->signature) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (now_s != 0 && offer->not_after != 0 && now_s > offer->not_after)
        return POPOPX_ERR_TIME;
    return POPOPX_OK;
}

int popopx_pair_offer_uri(const popopx_pair_offer *offer, char *uri,
                          size_t cap)
{
    uint8_t buf[PECS_PAIR_OFFER_LEN];
    char enc[256];
    size_t enc_len = 0;
    size_t prefix_len = sizeof(PECS_PAIR_URI_PREFIX) - 1;
    int rc;

    if (!offer || !uri)
        return POPOPX_ERR_ARG;
    offer_payload(offer, buf);
    memcpy(buf + PECS_PAIR_SIGNED_LEN, offer->signature,
           PECS_ED25519_SIG_LEN);
    rc = b64url_encode(buf, sizeof(buf), enc, sizeof(enc), &enc_len);
    if (rc != POPOPX_OK)
        return rc;
    if (cap < prefix_len + enc_len + 1)
        return POPOPX_ERR_BUFFER;
    memcpy(uri, PECS_PAIR_URI_PREFIX, prefix_len);
    memcpy(uri + prefix_len, enc, enc_len + 1);
    return POPOPX_OK;
}

int popopx_pair_offer_from_uri(popopx_pair_offer *offer, const char *uri,
                               int64_t now_s)
{
    uint8_t buf[PECS_PAIR_OFFER_LEN];
    size_t prefix_len = sizeof(PECS_PAIR_URI_PREFIX) - 1;
    size_t len = 0;
    int rc;

    if (!offer || !uri)
        return POPOPX_ERR_ARG;
    if (strncmp(uri, PECS_PAIR_URI_PREFIX, prefix_len) != 0)
        return POPOPX_ERR_ARG;
    rc = b64url_decode(uri + prefix_len, strlen(uri + prefix_len), buf,
                       sizeof(buf), &len);
    if (rc != POPOPX_OK)
        return rc;
    if (len != PECS_PAIR_OFFER_LEN)
        return POPOPX_ERR_CREDENTIAL;
    return popopx_pair_offer_decode(offer, buf, len, now_s);
}

int popopx_pair_respond(const popopx_signer *signer,
                        const popopx_pair_offer *offer,
                        popopx_credential *cred, uint8_t *out, size_t cap,
                        size_t *out_len)
{
    if (!signer || !offer || !cred || !out || !out_len)
        return POPOPX_ERR_ARG;
    if (!popopx_ct_compare(cred->subject, offer->peer_pub,
                           PECS_ED25519_PUB_LEN))
        return POPOPX_ERR_CREDENTIAL;
    return popopx_credential_issue_signed(signer, cred, out, cap, out_len);
}

int popopx_pair_cred_uri(const uint8_t *cred, size_t cred_len, char *uri,
                         size_t cap)
{
    char enc[PECS_PAIR_URI_MAX];
    size_t enc_len = 0;
    size_t prefix_len = sizeof(PECS_PAIR_CRED_PREFIX) - 1;
    int rc;

    if (!cred || !uri || cred_len > PECS_CRED_MAX_SIZE)
        return POPOPX_ERR_ARG;
    rc = b64url_encode(cred, cred_len, enc, sizeof(enc), &enc_len);
    if (rc != POPOPX_OK)
        return rc;
    if (cap < prefix_len + enc_len + 1)
        return POPOPX_ERR_BUFFER;
    memcpy(uri, PECS_PAIR_CRED_PREFIX, prefix_len);
    memcpy(uri + prefix_len, enc, enc_len + 1);
    return POPOPX_OK;
}

int popopx_pair_cred_from_uri(popopx_credential *cred, const char *uri)
{
    uint8_t buf[PECS_CRED_MAX_SIZE];
    size_t prefix_len = sizeof(PECS_PAIR_CRED_PREFIX) - 1;
    size_t len = 0;
    int rc;

    if (!cred || !uri)
        return POPOPX_ERR_ARG;
    if (strncmp(uri, PECS_PAIR_CRED_PREFIX, prefix_len) != 0)
        return POPOPX_ERR_ARG;
    rc = b64url_decode(uri + prefix_len, strlen(uri + prefix_len), buf,
                       sizeof(buf), &len);
    if (rc != POPOPX_OK)
        return rc;
    return popopx_credential_decode(cred, buf, len);
}

void popopx_pairing_init(popopx_pairing *pairing)
{
    (void)popopx_pairing_init_store(pairing, NULL);
}

int popopx_pairing_init_store(popopx_pairing *pairing,
                              const popopx_storage *store)
{
    if (!pairing)
        return POPOPX_ERR_ARG;
    memset(pairing, 0, sizeof(*pairing));
    pairing->state = POPOPX_PAIR_IDLE;
    pairing->store = store;
    return POPOPX_OK;
}

int popopx_pairing_attach_store(popopx_pairing *pairing,
                                const popopx_storage *store)
{
    if (!pairing)
        return POPOPX_ERR_ARG;
    pairing->store = store;
    return POPOPX_OK;
}

int popopx_pairing_begin(popopx_pairing *pairing, const popopx_signer *signer,
                         const uint8_t nonce[PECS_PAIR_NONCE_LEN],
                         int64_t now_s, int64_t not_after, char *uri,
                         size_t cap)
{
    popopx_pair_offer offer;
    int rc;

    if (!pairing || !signer || !uri)
        return POPOPX_ERR_ARG;
    if (pairing->state != POPOPX_PAIR_IDLE &&
        pairing->state != POPOPX_PAIR_FAILED)
        return POPOPX_ERR_STATE;
    {
        uint8_t buf[PECS_PAIR_OFFER_LEN];

        rc = popopx_pair_offer_create(&offer, signer, nonce, not_after, buf);
        if (rc == POPOPX_OK)
            rc = popopx_pair_offer_uri(&offer, uri, cap);
    }
    if (rc != POPOPX_OK) {
        pairing->state = POPOPX_PAIR_FAILED;
        return rc;
    }
    pairing->offer = offer;
    pairing->started_at = now_s;
    pairing->state = POPOPX_PAIR_OFFERED;
    return POPOPX_OK;
}

int popopx_pairing_accept(popopx_pairing *pairing,
                          const popopx_pair_offer *offer, int64_t now_s)
{
    uint8_t msg[32 + PECS_PAIR_SIGNED_LEN];

    if (!pairing || !offer)
        return POPOPX_ERR_ARG;
    if (pairing->state != POPOPX_PAIR_IDLE &&
        pairing->state != POPOPX_PAIR_FAILED)
        return POPOPX_ERR_STATE;
    if (popopx_ed25519_public_key_eligible(offer->peer_pub,
                                           PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK) {
        pairing->state = POPOPX_PAIR_FAILED;
        return POPOPX_ERR_CREDENTIAL;
    }
    offer_signature_msg(offer, msg);
    if (popopx_ed25519_verify(offer->peer_pub, msg, sizeof(msg),
                              offer->signature) != POPOPX_OK) {
        pairing->state = POPOPX_PAIR_FAILED;
        return POPOPX_ERR_CREDENTIAL;
    }
    if (now_s != 0 && offer->not_after != 0 && now_s > offer->not_after) {
        pairing->state = POPOPX_PAIR_FAILED;
        return POPOPX_ERR_TIME;
    }
    /* One-time challenge: the record must be durable before the offer is
     * adopted, or a power loss would launder a replayed offer. */
    if (pairing->store) {
        int rc = popopx_pair_used_consume(pairing->store, offer);

        if (rc != POPOPX_OK) {
            pairing->state = POPOPX_PAIR_FAILED;
            return rc;
        }
    }
    pairing->offer = *offer;
    pairing->started_at = now_s;
    pairing->state = POPOPX_PAIR_OFFERED;
    return POPOPX_OK;
}

int popopx_pairing_respond(popopx_pairing *pairing,
                           const popopx_signer *signer,
                           popopx_credential *cred, char *uri, size_t cap)
{
    uint8_t buf[PECS_CRED_MAX_SIZE];
    size_t len = 0;
    int rc;

    if (!pairing || !signer || !cred || !uri)
        return POPOPX_ERR_ARG;
    if (pairing->state != POPOPX_PAIR_OFFERED)
        return POPOPX_ERR_STATE;
    rc = popopx_pair_respond(signer, &pairing->offer, cred, buf, sizeof(buf),
                             &len);
    if (rc == POPOPX_OK)
        rc = popopx_pair_cred_uri(buf, len, uri, cap);
    if (rc != POPOPX_OK) {
        pairing->state = POPOPX_PAIR_FAILED;
        return rc;
    }
    pairing->credential = *cred;
    pairing->state = POPOPX_PAIR_RESPONDED;
    return POPOPX_OK;
}

int popopx_pairing_complete(popopx_pairing *pairing,
                            const uint8_t trust_anchor[32],
                            const uint8_t *cred_buf, size_t cred_len,
                            int64_t now_s)
{
    popopx_credential cred;
    int rc;

    if (!pairing || !trust_anchor || !cred_buf)
        return POPOPX_ERR_ARG;
    if (pairing->state != POPOPX_PAIR_OFFERED &&
        pairing->state != POPOPX_PAIR_RESPONDED)
        return POPOPX_ERR_STATE;
    rc = popopx_credential_verify(&cred, cred_buf, cred_len, trust_anchor,
                                  now_s);
    if (rc != POPOPX_OK) {
        pairing->state = POPOPX_PAIR_FAILED;
        return rc;
    }
    if (!popopx_ct_compare(cred.subject, pairing->offer.peer_pub,
                           PECS_ED25519_PUB_LEN)) {
        pairing->state = POPOPX_PAIR_FAILED;
        return POPOPX_ERR_CREDENTIAL;
    }
    pairing->credential = cred;
    pairing->state = POPOPX_PAIR_ACTIVE;
    return POPOPX_OK;
}

void popopx_pairing_fail(popopx_pairing *pairing)
{
    if (pairing)
        pairing->state = POPOPX_PAIR_FAILED;
}

/*
 * PECS v1.1 - signed certificate revocation lists.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#include "popopx/pecs_crypto.h"
#include "popopx/pecs_revocation.h"

static size_t crl_prefix_len(uint32_t count)
{
    return PECS_CRL_HEADER_SIZE + (size_t)count * PECS_CRL_ENTRY_SIZE;
}

static size_t crl_total_len(uint32_t count)
{
    return crl_prefix_len(count) + PECS_ED25519_SIG_LEN;
}

static void crl_write_header(const popopx_crl *crl, uint8_t *p)
{
    p[0] = PECS_CRL_MAGIC0;
    p[1] = PECS_CRL_MAGIC1;
    p[2] = crl->version;
    p[3] = crl->flags;
    px_st32le(p + 4, crl->epoch);
    px_st64le(p + 8, (uint64_t)crl->issued_at);
    px_st32le(p + 16, crl->ttl_s);
    px_st32le(p + 20, crl->count);
    memcpy(p + 24, crl->issuer, PECS_ED25519_PUB_LEN);
}

int popopx_crl_decode(popopx_crl *crl, const uint8_t *buf, size_t len)
{
    uint32_t count, i;
    size_t off;

    if (!crl || !buf)
        return POPOPX_ERR_ARG;
    if (len < PECS_CRL_HEADER_SIZE + PECS_ED25519_SIG_LEN)
        return POPOPX_ERR_CREDENTIAL;
    if (buf[0] != PECS_CRL_MAGIC0 || buf[1] != PECS_CRL_MAGIC1 ||
        buf[2] != PECS_CRL_VERSION)
        return POPOPX_ERR_CREDENTIAL;
    count = px_ld32le(buf + 20);
    if (count > PECS_CRL_MAX_ENTRIES)
        return POPOPX_ERR_CREDENTIAL;
    if (len != crl_total_len(count))
        return POPOPX_ERR_CREDENTIAL;

    memset(crl, 0, sizeof(*crl));
    crl->version = buf[2];
    crl->flags = buf[3];
    crl->epoch = px_ld32le(buf + 4);
    crl->issued_at = (int64_t)px_ld64le(buf + 8);
    crl->ttl_s = px_ld32le(buf + 16);
    crl->count = count;
    memcpy(crl->issuer, buf + 24, PECS_ED25519_PUB_LEN);
    off = PECS_CRL_HEADER_SIZE;
    for (i = 0; i < count; i++) {
        memcpy(crl->entries[i].subject, buf + off, PECS_ED25519_PUB_LEN);
        crl->entries[i].serial = px_ld64le(buf + off + 32);
        off += PECS_CRL_ENTRY_SIZE;
    }
    memcpy(crl->signature, buf + off, PECS_ED25519_SIG_LEN);
    return POPOPX_OK;
}

int popopx_crl_encode(const popopx_crl *crl, uint8_t *out, size_t cap,
                      size_t *out_len)
{
    size_t need, off;
    uint32_t i;

    if (!crl || !out || !out_len || crl->count > PECS_CRL_MAX_ENTRIES)
        return POPOPX_ERR_ARG;
    need = crl_total_len(crl->count);
    if (cap < need)
        return POPOPX_ERR_BUFFER;
    crl_write_header(crl, out);
    off = PECS_CRL_HEADER_SIZE;
    for (i = 0; i < crl->count; i++) {
        memcpy(out + off, crl->entries[i].subject, PECS_ED25519_PUB_LEN);
        px_st64le(out + off + 32, crl->entries[i].serial);
        off += PECS_CRL_ENTRY_SIZE;
    }
    memcpy(out + off, crl->signature, PECS_ED25519_SIG_LEN);
    *out_len = need;
    return POPOPX_OK;
}

int popopx_crl_sign(popopx_crl *crl, const popopx_signer *issuer, uint8_t *out,
                    size_t cap, size_t *out_len)
{
    size_t prefix, total;
    int rc;

    if (!crl || !issuer || !issuer->pubkey || !issuer->sign || !out ||
        !out_len || crl->count > PECS_CRL_MAX_ENTRIES)
        return POPOPX_ERR_ARG;
    crl->version = PECS_CRL_VERSION;
    crl->flags = 0;
    rc = issuer->pubkey(issuer->ctx, crl->issuer);
    if (rc != POPOPX_OK)
        return rc;

    prefix = crl_prefix_len(crl->count);
    total = prefix + PECS_ED25519_SIG_LEN;
    if (cap < total)
        return POPOPX_ERR_BUFFER;
    crl_write_header(crl, out);
    {
        uint32_t i;
        size_t off = PECS_CRL_HEADER_SIZE;

        for (i = 0; i < crl->count; i++) {
            memcpy(out + off, crl->entries[i].subject, PECS_ED25519_PUB_LEN);
            px_st64le(out + off + 32, crl->entries[i].serial);
            off += PECS_CRL_ENTRY_SIZE;
        }
    }
    rc = popopx_signer_sign_checked(issuer, out, prefix, crl->signature);
    if (rc != POPOPX_OK)
        return rc;
    memcpy(out + prefix, crl->signature, PECS_ED25519_SIG_LEN);
    *out_len = total;
    return POPOPX_OK;
}

int popopx_crl_verify(popopx_crl *crl, const uint8_t *buf, size_t len,
                      const uint8_t trust_anchor[32], int64_t now_s,
                      uint32_t max_age_s)
{
    size_t prefix;
    int rc;

    if (!trust_anchor)
        return POPOPX_ERR_ARG;
    rc = popopx_crl_decode(crl, buf, len);
    if (rc != POPOPX_OK)
        return rc;
    if (!popopx_ct_compare(crl->issuer, trust_anchor, PECS_ED25519_PUB_LEN))
        return POPOPX_ERR_CREDENTIAL;
    prefix = crl_prefix_len(crl->count);
    rc = popopx_ed25519_verify(trust_anchor, buf, prefix, crl->signature);
    if (rc != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (now_s != 0) {
        if (now_s < crl->issued_at)
            return POPOPX_ERR_TIME;
        if (crl->ttl_s != 0 && now_s - crl->issued_at > (int64_t)crl->ttl_s)
            return POPOPX_ERR_TIME;
        if (max_age_s != 0 &&
            now_s - crl->issued_at > (int64_t)max_age_s)
            return POPOPX_ERR_TIME;
    }
    return POPOPX_OK;
}

int popopx_crl_contains(const popopx_crl *crl, const popopx_credential *cred)
{
    uint32_t i;

    if (!crl || !cred)
        return 0;
    for (i = 0; i < crl->count; i++) {
        if (!popopx_ct_compare(crl->entries[i].subject, cred->subject,
                               PECS_ED25519_PUB_LEN))
            continue;
        if (crl->entries[i].serial == 0 ||
            crl->entries[i].serial == cred->serial)
            return 1;
    }
    return 0;
}

/* Strict epoch read: distinguishes absent, malformed and backend failure so
 * callers can map them to NOTFOUND / CORRUPT / IO instead of collapsing to
 * epoch 0 (which would silently accept a rolled-back list). */
static int read_stored_epoch(const popopx_storage *storage, uint32_t *out,
                             int *present)
{
    uint8_t buf[4];
    size_t len = 0;
    int rc;

    *out = 0;
    *present = 0;
    rc = storage->read(storage->ctx, PECS_STORE_KEY_CRL_EPOCH, buf,
                       sizeof(buf), &len);
    if (rc == POPOPX_ERR_NOTFOUND)
        return POPOPX_OK;
    if (rc == POPOPX_ERR_BUFFER)
        return POPOPX_ERR_CORRUPT; /* stored value is not a 4-byte epoch */
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;
    if (len != 4)
        return POPOPX_ERR_CORRUPT;
    *out = px_ld32le(buf);
    *present = 1;
    return POPOPX_OK;
}

int popopx_crl_store(const popopx_storage *storage,
                     const uint8_t trust_anchor[32], const uint8_t *buf,
                     size_t len, int64_t now_s)
{
    popopx_crl crl;
    uint8_t epoch_buf[4];
    uint32_t stored = 0;
    int present = 0;
    int rc;

    if (!storage || !storage->read || !storage->write || !trust_anchor || !buf)
        return POPOPX_ERR_ARG;
    rc = popopx_crl_verify(&crl, buf, len, trust_anchor, now_s, 0);
    if (rc != POPOPX_OK)
        return rc;
    rc = read_stored_epoch(storage, &stored, &present);
    if (rc != POPOPX_OK)
        return rc;
    /* A replayed list must never overwrite a newer one. */
    if (crl.epoch <= stored)
        return POPOPX_ERR_VERSION;

    rc = storage->write(storage->ctx, PECS_STORE_KEY_CRL, buf, len);
    if (rc != POPOPX_OK)
        return rc == POPOPX_ERR_FULL ? rc : POPOPX_ERR_IO;
    px_st32le(epoch_buf, crl.epoch);
    rc = storage->write(storage->ctx, PECS_STORE_KEY_CRL_EPOCH, epoch_buf,
                        sizeof(epoch_buf));
    if (rc != POPOPX_OK) {
        /* Keep the pair consistent: without a durable epoch the list must
         * not stay behind. Erase failures are reported as IO. */
        if (storage->erase(storage->ctx, PECS_STORE_KEY_CRL) != POPOPX_OK)
            return POPOPX_ERR_IO;
        return rc == POPOPX_ERR_FULL ? rc : POPOPX_ERR_IO;
    }
    return POPOPX_OK;
}

int popopx_crl_load(const popopx_storage *storage,
                    const uint8_t trust_anchor[32], uint32_t max_age_s,
                    int64_t now_s, int fail_closed, popopx_crl *crl,
                    int *valid)
{
    uint8_t buf[PECS_CRL_MAX_SIZE];
    size_t len = 0;
    uint32_t stored = 0;
    int present = 0;
    int rc;

    if (!storage || !storage->read || !trust_anchor || !crl || !valid)
        return POPOPX_ERR_ARG;
    *valid = 0;
    rc = storage->read(storage->ctx, PECS_STORE_KEY_CRL, buf, sizeof(buf),
                       &len);
    if (rc == POPOPX_ERR_NOTFOUND)
        return fail_closed ? POPOPX_ERR_NOTFOUND : POPOPX_OK;
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;

    /* Load-time anti-rollback: a flash image whose CRL blob was restored to
     * an older epoch while crl_epoch stayed current must not be trusted. */
    rc = read_stored_epoch(storage, &stored, &present);
    if (rc == POPOPX_ERR_IO)
        return POPOPX_ERR_IO;
    if (rc != POPOPX_OK)
        return fail_closed ? rc : POPOPX_OK;

    rc = popopx_crl_verify(crl, buf, len, trust_anchor, now_s, max_age_s);
    if (rc == POPOPX_ERR_CREDENTIAL || rc == POPOPX_ERR_ARG)
        rc = POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK)
        return fail_closed ? rc : POPOPX_OK;
    if (present && crl->epoch < stored) {
        memset(crl, 0, sizeof(*crl));
        return fail_closed ? POPOPX_ERR_CORRUPT : POPOPX_OK;
    }
    *valid = 1;
    return POPOPX_OK;
}

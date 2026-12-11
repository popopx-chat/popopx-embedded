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
    /* Strategy 2: the CRL issuer is a device identity. */
    if (popopx_ed25519_public_key_eligible(trust_anchor,
                                           PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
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

/* ---- Two-slot persistence with a commit marker ------------------------- */

typedef struct crl_marker {
    int present;
    int slot;
    uint32_t epoch;
} crl_marker;

static int crl_rc_map_write(int rc)
{
    return rc == POPOPX_OK ? POPOPX_OK
                           : (rc == POPOPX_ERR_FULL ? rc : POPOPX_ERR_IO);
}

static int crl_slot_write(const popopx_storage *storage, int slot,
                          uint32_t epoch, const uint8_t *payload,
                          size_t payload_len)
{
    uint8_t rec[PECS_CRL_SLOT_MAX_SIZE];
    size_t body = PECS_CRL_SLOT_HEADER_SIZE + payload_len;
    int rc;

    rec[0] = PECS_CRL_SLOT_MAGIC0;
    rec[1] = PECS_CRL_SLOT_MAGIC1;
    rec[2] = PECS_CRL_SLOT_VERSION;
    rec[3] = (uint8_t)slot;
    px_st32le(rec + 4, epoch);
    px_st16le(rec + 8, (uint16_t)payload_len);
    px_st16le(rec + 10, 0);
    memcpy(rec + PECS_CRL_SLOT_HEADER_SIZE, payload, payload_len);
    px_st32le(rec + body, px_crc32(rec, body));
    rc = storage->write(storage->ctx,
                        slot == PECS_CRL_SLOT_B ? PECS_STORE_KEY_CRL_B
                                                : PECS_STORE_KEY_CRL_A,
                        rec, body + PECS_CRL_SLOT_CRC_LEN);
    return crl_rc_map_write(rc);
}

static int crl_slot_read(const popopx_storage *storage, int slot,
                         uint8_t *payload, uint32_t *epoch, size_t *payload_len)
{
    uint8_t rec[PECS_CRL_SLOT_MAX_SIZE];
    size_t len = 0;
    uint16_t plen;
    int rc = storage->read(storage->ctx,
                           slot == PECS_CRL_SLOT_B ? PECS_STORE_KEY_CRL_B
                                                   : PECS_STORE_KEY_CRL_A,
                           rec, sizeof(rec), &len);

    if (rc == POPOPX_ERR_NOTFOUND)
        return POPOPX_ERR_NOTFOUND;
    if (rc == POPOPX_ERR_BUFFER)
        return POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;
    if (len < PECS_CRL_SLOT_HEADER_SIZE + PECS_CRL_SLOT_CRC_LEN ||
        rec[0] != PECS_CRL_SLOT_MAGIC0 || rec[1] != PECS_CRL_SLOT_MAGIC1 ||
        rec[2] != PECS_CRL_SLOT_VERSION || rec[3] != (uint8_t)slot)
        return POPOPX_ERR_CORRUPT;
    plen = px_ld16le(rec + 8);
    if (plen > PECS_CRL_MAX_SIZE ||
        len != (size_t)plen + PECS_CRL_SLOT_HEADER_SIZE +
                   PECS_CRL_SLOT_CRC_LEN)
        return POPOPX_ERR_CORRUPT;
    if (px_ld32le(rec + PECS_CRL_SLOT_HEADER_SIZE + plen) !=
        px_crc32(rec, PECS_CRL_SLOT_HEADER_SIZE + plen))
        return POPOPX_ERR_CORRUPT;
    *epoch = px_ld32le(rec + 4);
    *payload_len = plen;
    memcpy(payload, rec + PECS_CRL_SLOT_HEADER_SIZE, plen);
    return POPOPX_OK;
}

static int crl_marker_write(const popopx_storage *storage, int slot,
                            uint32_t epoch)
{
    uint8_t m[PECS_CRL_COMMIT_SIZE];
    int rc;

    m[0] = PECS_CRL_COMMIT_MAGIC0;
    m[1] = PECS_CRL_COMMIT_MAGIC1;
    m[2] = PECS_CRL_COMMIT_VERSION;
    m[3] = (uint8_t)slot;
    px_st32le(m + 4, epoch);
    px_st32le(m + 8, px_crc32(m, 8));
    rc = storage->write(storage->ctx, PECS_STORE_KEY_CRL_COMMIT, m,
                        sizeof(m));
    return crl_rc_map_write(rc);
}

static int crl_marker_read(const popopx_storage *storage, crl_marker *m)
{
    uint8_t buf[PECS_CRL_COMMIT_SIZE];
    size_t len = 0;
    int rc = storage->read(storage->ctx, PECS_STORE_KEY_CRL_COMMIT, buf,
                           sizeof(buf), &len);

    m->present = 0;
    m->slot = PECS_CRL_SLOT_A;
    m->epoch = 0;
    if (rc == POPOPX_ERR_NOTFOUND)
        return POPOPX_OK;
    if (rc == POPOPX_ERR_BUFFER)
        return POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;
    if (len != PECS_CRL_COMMIT_SIZE || buf[0] != PECS_CRL_COMMIT_MAGIC0 ||
        buf[1] != PECS_CRL_COMMIT_MAGIC1 ||
        buf[2] != PECS_CRL_COMMIT_VERSION ||
        (buf[3] != PECS_CRL_SLOT_A && buf[3] != PECS_CRL_SLOT_B))
        return POPOPX_ERR_CORRUPT;
    if (px_ld32le(buf + 8) != px_crc32(buf, 8))
        return POPOPX_ERR_CORRUPT;
    m->present = 1;
    m->slot = buf[3];
    m->epoch = px_ld32le(buf + 4);
    return POPOPX_OK;
}

/* Marker present means the legacy keys are unreachable; clean them up when
 * the backend can erase at all. Best effort by design. */
static void crl_legacy_clear(const popopx_storage *storage)
{
    if (!storage->erase)
        return;
    (void)storage->erase(storage->ctx, PECS_STORE_KEY_CRL);
    (void)storage->erase(storage->ctx, PECS_STORE_KEY_CRL_EPOCH);
}

static int crl_fail_integrity(int fail_closed, popopx_crl *crl)
{
    memset(crl, 0, sizeof(*crl));
    return fail_closed ? POPOPX_ERR_CORRUPT : POPOPX_OK;
}

/* One-time migration of the v1.1 single-slot layout: verify the legacy blob
 * and its epoch, then write slot A and the marker. Any failure keeps the
 * legacy keys untouched so the next boot retries. */
static int crl_migrate(const popopx_storage *storage,
                       const uint8_t trust_anchor[32], uint32_t max_age_s,
                       int64_t now_s, int fail_closed, popopx_crl *crl,
                       int *valid)
{
    uint8_t buf[PECS_CRL_MAX_SIZE];
    size_t len = 0;
    uint32_t legacy_epoch = 0;
    int present = 0;
    int rc;

    rc = storage->read(storage->ctx, PECS_STORE_KEY_CRL, buf, sizeof(buf),
                       &len);
    if (rc == POPOPX_ERR_NOTFOUND)
        return fail_closed ? POPOPX_ERR_NOTFOUND : POPOPX_OK;
    if (rc == POPOPX_ERR_BUFFER)
        return crl_fail_integrity(fail_closed, crl);
    if (rc != POPOPX_OK)
        return POPOPX_ERR_IO;
    rc = read_stored_epoch(storage, &legacy_epoch, &present);
    if (rc == POPOPX_ERR_IO)
        return POPOPX_ERR_IO;
    if (rc != POPOPX_OK)
        return crl_fail_integrity(fail_closed, crl);
    rc = popopx_crl_verify(crl, buf, len, trust_anchor, now_s, max_age_s);
    if (rc == POPOPX_ERR_CREDENTIAL || rc == POPOPX_ERR_ARG)
        rc = POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK) {
        memset(crl, 0, sizeof(*crl));
        return fail_closed ? rc : POPOPX_OK;
    }
    if (present && crl->epoch < legacy_epoch) {
        memset(crl, 0, sizeof(*crl));
        return fail_closed ? POPOPX_ERR_CORRUPT : POPOPX_OK;
    }
    if (storage->erase) {
        rc = storage->erase(storage->ctx, PECS_STORE_KEY_CRL_A);
        if (rc != POPOPX_OK && rc != POPOPX_ERR_NOTFOUND)
            return POPOPX_ERR_IO;
    }
    rc = crl_slot_write(storage, PECS_CRL_SLOT_A, crl->epoch, buf, len);
    if (rc != POPOPX_OK)
        goto fail_erase_a;
    rc = crl_marker_write(storage, PECS_CRL_SLOT_A, crl->epoch);
    if (rc != POPOPX_OK)
        goto fail_erase_a;
    crl_legacy_clear(storage);
    *valid = 1;
    return POPOPX_OK;

fail_erase_a:
    if (storage->erase)
        (void)storage->erase(storage->ctx, PECS_STORE_KEY_CRL_A);
    return rc;
}

int popopx_crl_store(const popopx_storage *storage,
                     const uint8_t trust_anchor[32], const uint8_t *buf,
                     size_t len, int64_t now_s)
{
    popopx_crl crl;
    crl_marker marker;
    int rc, target;

    if (!storage || !storage->read || !storage->write || !storage->erase ||
        !trust_anchor || !buf)
        return POPOPX_ERR_ARG;
    rc = popopx_crl_verify(&crl, buf, len, trust_anchor, now_s, 0);
    if (rc != POPOPX_OK)
        return rc;
    rc = crl_marker_read(storage, &marker);
    if (rc != POPOPX_OK)
        return rc;
    if (!marker.present) {
        /* Bridge for devices that have not migrated yet: the legacy epoch
         * still bounds what may be written. */
        int present = 0;

        rc = read_stored_epoch(storage, &marker.epoch, &present);
        if (rc != POPOPX_OK)
            return rc;
    }
    /* A replayed list must never overwrite a newer one. */
    if (crl.epoch <= marker.epoch)
        return POPOPX_ERR_VERSION;
    target = marker.present
                 ? (marker.slot == PECS_CRL_SLOT_A ? PECS_CRL_SLOT_B
                                                   : PECS_CRL_SLOT_A)
                 : PECS_CRL_SLOT_A;
    rc = storage->erase(storage->ctx,
                        target == PECS_CRL_SLOT_B ? PECS_STORE_KEY_CRL_B
                                                  : PECS_STORE_KEY_CRL_A);
    if (rc != POPOPX_OK && rc != POPOPX_ERR_NOTFOUND)
        return POPOPX_ERR_IO;
    rc = crl_slot_write(storage, target, crl.epoch, buf, len);
    if (rc != POPOPX_OK)
        return rc;
    /* Commit point. A failure leaves the old marker pointing at the old
     * slot, so the previous list stays readable; the half-written target
     * slot is erased again by the next attempt. */
    rc = crl_marker_write(storage, target, crl.epoch);
    if (rc != POPOPX_OK)
        return rc;
    crl_legacy_clear(storage);
    return POPOPX_OK;
}

int popopx_crl_store_clear(const popopx_storage *storage)
{
    static const char *const keys[] = {
        PECS_STORE_KEY_CRL_A,      PECS_STORE_KEY_CRL_B,
        PECS_STORE_KEY_CRL_COMMIT, PECS_STORE_KEY_CRL,
        PECS_STORE_KEY_CRL_EPOCH,
    };
    size_t i;

    if (!storage || !storage->erase)
        return POPOPX_ERR_ARG;
    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        int rc = storage->erase(storage->ctx, keys[i]);

        if (rc != POPOPX_OK && rc != POPOPX_ERR_NOTFOUND)
            return POPOPX_ERR_IO;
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
    uint32_t slot_epoch = 0;
    crl_marker marker;
    int rc;

    if (!storage || !storage->read || !trust_anchor || !crl || !valid)
        return POPOPX_ERR_ARG;
    *valid = 0;
    rc = crl_marker_read(storage, &marker);
    if (rc == POPOPX_ERR_IO)
        return POPOPX_ERR_IO;
    if (rc != POPOPX_OK)
        return crl_fail_integrity(fail_closed, crl);
    if (!marker.present)
        return crl_migrate(storage, trust_anchor, max_age_s, now_s,
                           fail_closed, crl, valid);

    /* The marker is the commit point: only the slot it names is readable.
     * Falling back to the inactive slot would resurrect a list the issuer
     * already superseded. */
    rc = crl_slot_read(storage, marker.slot, buf, &slot_epoch, &len);
    if (rc == POPOPX_ERR_IO)
        return POPOPX_ERR_IO;
    if (rc != POPOPX_OK)
        return crl_fail_integrity(fail_closed, crl);
    if (slot_epoch != marker.epoch)
        return crl_fail_integrity(fail_closed, crl);

    rc = popopx_crl_verify(crl, buf, len, trust_anchor, now_s, max_age_s);
    if (rc == POPOPX_ERR_CREDENTIAL || rc == POPOPX_ERR_ARG)
        rc = POPOPX_ERR_CORRUPT;
    if (rc != POPOPX_OK) {
        memset(crl, 0, sizeof(*crl));
        return fail_closed ? rc : POPOPX_OK;
    }
    *valid = 1;
    return POPOPX_OK;
}

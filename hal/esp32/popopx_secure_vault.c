/*
 * popopx_secure_vault: compact AEAD-protected configuration record.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_secure_vault.h"

#include <stdlib.h>
#include <string.h>

#include "popopx/pecs_crypto.h"

typedef struct vault_writer {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int err;
} vault_writer;

typedef struct vault_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int err;
} vault_reader;

static void vw_u8(vault_writer *w, uint8_t v)
{
    if (w->err)
        return;
    if (w->len >= w->cap) {
        w->err = 1;
        return;
    }
    w->buf[w->len++] = v;
}

static void vw_u16(vault_writer *w, uint16_t v)
{
    vw_u8(w, (uint8_t)(v >> 8));
    vw_u8(w, (uint8_t)(v & 0xFFu));
}

static void vw_bytes(vault_writer *w, const uint8_t *p, size_t n)
{
    if (w->err)
        return;
    if (n > w->cap - w->len) {
        w->err = 1;
        return;
    }
    if (n > 0u)
        memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void vw_str(vault_writer *w, const char *s, size_t max_len)
{
    size_t n = s ? strlen(s) : 0u;
    if (n > max_len) {
        w->err = 1;
        return;
    }
    vw_u16(w, (uint16_t)n);
    if (n > 0u)
        vw_bytes(w, (const uint8_t *)s, n);
}

static uint8_t vr_u8(vault_reader *r)
{
    if (r->err || r->pos >= r->len) {
        r->err = 1;
        return 0;
    }
    return r->buf[r->pos++];
}

static uint16_t vr_u16(vault_reader *r)
{
    uint16_t hi = vr_u8(r);
    uint16_t lo = vr_u8(r);
    return (uint16_t)((hi << 8) | lo);
}

static void vr_bytes(vault_reader *r, uint8_t *out, size_t n)
{
    if (r->err)
        return;
    if (n > r->len - r->pos) {
        r->err = 1;
        return;
    }
    if (n > 0u)
        memcpy(out, r->buf + r->pos, n);
    r->pos += n;
}

static void vr_str(vault_reader *r, char *out, size_t max_len)
{
    uint16_t n = vr_u16(r);
    if (r->err)
        return;
    if (n > max_len || n > r->len - r->pos) {
        r->err = 1;
        return;
    }
    if (n > 0u) {
        if (memchr(r->buf + r->pos, '\0', n) != NULL) {
            r->err = 1;
            return;
        }
        vr_bytes(r, (uint8_t *)out, n);
    }
    out[n] = '\0';
}

void popopx_vault_record_init(popopx_vault_record *rec)
{
    if (rec)
        memset(rec, 0, sizeof(*rec));
}

void popopx_vault_record_wipe(popopx_vault_record *rec)
{
    if (rec)
        popopx_wipe(rec, sizeof(*rec));
}

int popopx_vault_set_smp(popopx_vault_record *rec,
                         const popopx_vault_smp_config *smp)
{
    if (!rec || !smp)
        return POPOPX_VAULT_ERR_ARG;
    if (smp->host[POPOPX_VAULT_SMP_HOST_MAX] != '\0' ||
        smp->relay_address[POPOPX_VAULT_RELAY_MAX] != '\0' ||
        smp->queue_id[POPOPX_VAULT_QUEUE_MAX] != '\0' ||
        smp->recipient_fp[POPOPX_VAULT_RECIPIENT_FP_MAX] != '\0')
        return POPOPX_VAULT_ERR_FORMAT;
    rec->smp = *smp;
    rec->smp.present = smp->present ? 1u : 0u;
    rec->has_smp = rec->smp.present;
    return POPOPX_VAULT_OK;
}

int popopx_vault_set_xftp(popopx_vault_record *rec,
                          const popopx_vault_xftp_config *xftp)
{
    if (!rec || !xftp)
        return POPOPX_VAULT_ERR_ARG;
    if (xftp->relay_address[POPOPX_VAULT_RELAY_MAX] != '\0' ||
        xftp->queue_id[POPOPX_VAULT_QUEUE_MAX] != '\0')
        return POPOPX_VAULT_ERR_FORMAT;
    rec->xftp = *xftp;
    rec->xftp.present = xftp->present ? 1u : 0u;
    rec->has_xftp = rec->xftp.present;
    return POPOPX_VAULT_OK;
}

int popopx_vault_set_node_key(popopx_vault_record *rec,
                              const uint8_t private_key[32])
{
    if (!rec || !private_key)
        return POPOPX_VAULT_ERR_ARG;
    memcpy(rec->node_private_key, private_key, 32u);
    rec->has_node_key = 1u;
    return POPOPX_VAULT_OK;
}

static int vault_plain_encode(const popopx_vault_record *rec, uint8_t *out,
                              size_t cap, size_t *out_len)
{
    vault_writer w;
    uint8_t flags = 0;

    memset(&w, 0, sizeof(w));
    w.buf = out;
    w.cap = cap;
    if (rec->has_smp && rec->smp.present)
        flags |= 0x01u;
    if (rec->has_xftp && rec->xftp.present)
        flags |= 0x02u;
    if (rec->has_node_key)
        flags |= 0x04u;
    vw_u8(&w, flags);
    if (flags & 0x01u) {
        vw_u16(&w, rec->smp.port);
        vw_str(&w, rec->smp.host, POPOPX_VAULT_SMP_HOST_MAX);
        vw_str(&w, rec->smp.relay_address, POPOPX_VAULT_RELAY_MAX);
        vw_str(&w, rec->smp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        vw_str(&w, rec->smp.recipient_fp, POPOPX_VAULT_RECIPIENT_FP_MAX);
        vw_bytes(&w, rec->smp.recipient_key, 32u);
    }
    if (flags & 0x02u) {
        vw_str(&w, rec->xftp.relay_address, POPOPX_VAULT_RELAY_MAX);
        vw_str(&w, rec->xftp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        vw_bytes(&w, rec->xftp.recipient_key, 32u);
    }
    if (flags & 0x04u)
        vw_bytes(&w, rec->node_private_key, 32u);
    if (w.err || out_len == NULL)
        return POPOPX_VAULT_ERR_BUFFER;
    *out_len = w.len;
    return POPOPX_VAULT_OK;
}

static int vault_plain_decode(const uint8_t *in, size_t len,
                              popopx_vault_record *rec)
{
    vault_reader r;
    uint8_t flags;

    memset(&r, 0, sizeof(r));
    r.buf = in;
    r.len = len;
    popopx_vault_record_init(rec);
    flags = vr_u8(&r);
    if (r.err || (flags & (uint8_t)~0x07u) != 0u)
        return POPOPX_VAULT_ERR_FORMAT;
    if (flags & 0x01u) {
        rec->smp.present = 1u;
        rec->has_smp = 1u;
        rec->smp.port = vr_u16(&r);
        vr_str(&r, rec->smp.host, POPOPX_VAULT_SMP_HOST_MAX);
        vr_str(&r, rec->smp.relay_address, POPOPX_VAULT_RELAY_MAX);
        vr_str(&r, rec->smp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        vr_str(&r, rec->smp.recipient_fp, POPOPX_VAULT_RECIPIENT_FP_MAX);
        vr_bytes(&r, rec->smp.recipient_key, 32u);
    }
    if (flags & 0x02u) {
        rec->xftp.present = 1u;
        rec->has_xftp = 1u;
        vr_str(&r, rec->xftp.relay_address, POPOPX_VAULT_RELAY_MAX);
        vr_str(&r, rec->xftp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        vr_bytes(&r, rec->xftp.recipient_key, 32u);
    }
    if (flags & 0x04u) {
        rec->has_node_key = 1u;
        vr_bytes(&r, rec->node_private_key, 32u);
    }
    if (r.err || r.pos != r.len) {
        popopx_vault_record_wipe(rec);
        return POPOPX_VAULT_ERR_FORMAT;
    }
    return POPOPX_VAULT_OK;
}

static void vault_derive_key(const uint8_t master_key[POPOPX_VAULT_KEY_LEN],
                             const uint8_t nonce[POPOPX_VAULT_NONCE_LEN],
                             uint8_t out[POPOPX_VAULT_KEY_LEN])
{
    static const uint8_t domain[] = "popopx.vault.v1";
    uint8_t material[sizeof(domain) - 1u + POPOPX_VAULT_NONCE_LEN];
    memcpy(material, domain, sizeof(domain) - 1u);
    memcpy(material + sizeof(domain) - 1u, nonce, POPOPX_VAULT_NONCE_LEN);
    popopx_hmac_sha256(out, master_key, POPOPX_VAULT_KEY_LEN, material,
                       sizeof(material));
    popopx_wipe(material, sizeof(material));
}

int popopx_vault_encode_record(const popopx_vault_record *rec,
                               const uint8_t master_key[POPOPX_VAULT_KEY_LEN],
                               uint8_t *blob, size_t cap, size_t *out_len)
{
    uint8_t *plain;
    uint8_t key[POPOPX_VAULT_KEY_LEN];
    uint8_t nonce[POPOPX_VAULT_NONCE_LEN];
    size_t plain_len = 0;
    size_t need;
    int rc;

    if (!rec || !master_key || !blob || !out_len)
        return POPOPX_VAULT_ERR_ARG;
    plain = (uint8_t *)calloc(1u, POPOPX_VAULT_PLAIN_MAX);
    if (!plain)
        return POPOPX_VAULT_ERR_BUFFER;
    rc = vault_plain_encode(rec, plain, POPOPX_VAULT_PLAIN_MAX, &plain_len);
    if (rc != POPOPX_VAULT_OK) {
        popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
        free(plain);
        return rc;
    }
    if (popopx_random(nonce, sizeof(nonce)) != 0) {
        popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
        free(plain);
        return POPOPX_VAULT_ERR_CRYPTO;
    }
    need = POPOPX_VAULT_HEADER_LEN + POPOPX_VAULT_NONCE_LEN + plain_len +
           POPOPX_VAULT_TAG_LEN;
    if (cap < need) {
        popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
        free(plain);
        return POPOPX_VAULT_ERR_BUFFER;
    }
    blob[0] = POPOPX_VAULT_MAGIC0;
    blob[1] = POPOPX_VAULT_MAGIC1;
    blob[2] = POPOPX_VAULT_MAGIC2;
    blob[3] = POPOPX_VAULT_MAGIC3;
    blob[4] = POPOPX_VAULT_VERSION;
    blob[5] = 0u;
    blob[6] = 0u;
    blob[7] = 0u;
    memcpy(blob + POPOPX_VAULT_HEADER_LEN, nonce, sizeof(nonce));
    vault_derive_key(master_key, nonce, key);
    rc = popopx_aead_encrypt(key, nonce, blob, POPOPX_VAULT_HEADER_LEN, plain,
                             plain_len,
                             blob + POPOPX_VAULT_HEADER_LEN +
                                 POPOPX_VAULT_NONCE_LEN,
                             blob + need - POPOPX_VAULT_TAG_LEN);
    popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
    free(plain);
    popopx_wipe(key, sizeof(key));
    if (rc != 0)
        return POPOPX_VAULT_ERR_CRYPTO;
    *out_len = need;
    return POPOPX_VAULT_OK;
}

int popopx_vault_decode_record(const uint8_t master_key[POPOPX_VAULT_KEY_LEN],
                               const uint8_t *blob, size_t len,
                               popopx_vault_record *rec)
{
    uint8_t *plain;
    uint8_t key[POPOPX_VAULT_KEY_LEN];
    const uint8_t *nonce;
    const uint8_t *ct;
    const uint8_t *tag;
    size_t ct_len;
    int rc;

    if (!master_key || !blob || !rec)
        return POPOPX_VAULT_ERR_ARG;
    popopx_vault_record_init(rec);
    if (len < POPOPX_VAULT_HEADER_LEN + POPOPX_VAULT_NONCE_LEN +
                  POPOPX_VAULT_TAG_LEN)
        return POPOPX_VAULT_ERR_FORMAT;
    if (blob[0] != POPOPX_VAULT_MAGIC0 || blob[1] != POPOPX_VAULT_MAGIC1 ||
        blob[2] != POPOPX_VAULT_MAGIC2 || blob[3] != POPOPX_VAULT_MAGIC3 ||
        blob[4] != POPOPX_VAULT_VERSION || blob[5] != 0u || blob[6] != 0u ||
        blob[7] != 0u)
        return POPOPX_VAULT_ERR_FORMAT;
    ct_len = len - POPOPX_VAULT_HEADER_LEN - POPOPX_VAULT_NONCE_LEN -
             POPOPX_VAULT_TAG_LEN;
    if (ct_len > POPOPX_VAULT_PLAIN_MAX)
        return POPOPX_VAULT_ERR_FORMAT;
    plain = (uint8_t *)calloc(1u, POPOPX_VAULT_PLAIN_MAX);
    if (!plain)
        return POPOPX_VAULT_ERR_BUFFER;
    nonce = blob + POPOPX_VAULT_HEADER_LEN;
    ct = blob + POPOPX_VAULT_HEADER_LEN + POPOPX_VAULT_NONCE_LEN;
    tag = blob + len - POPOPX_VAULT_TAG_LEN;
    vault_derive_key(master_key, nonce, key);
    rc = popopx_aead_decrypt(key, nonce, blob, POPOPX_VAULT_HEADER_LEN, ct,
                             ct_len, tag, plain);
    popopx_wipe(key, sizeof(key));
    if (rc != 0) {
        popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
        free(plain);
        return POPOPX_VAULT_ERR_AUTH;
    }
    rc = vault_plain_decode(plain, ct_len, rec);
    popopx_wipe(plain, POPOPX_VAULT_PLAIN_MAX);
    free(plain);
    return rc;
}

int popopx_vault_init(popopx_vault *vault,
                      const popopx_vault_backend *backend)
{
    if (!vault || !backend || !backend->load || !backend->store ||
        !backend->device_key)
        return POPOPX_VAULT_ERR_ARG;
    memset(vault, 0, sizeof(*vault));
    vault->backend = *backend;
    popopx_vault_record_init(&vault->record);
    return POPOPX_VAULT_OK;
}

int popopx_vault_load(popopx_vault *vault)
{
    uint8_t *blob;
    uint8_t key[POPOPX_VAULT_KEY_LEN];
    size_t len = 0;
    int rc;

    if (!vault || !vault->backend.load || !vault->backend.device_key)
        return POPOPX_VAULT_ERR_ARG;
    blob = (uint8_t *)calloc(1u, POPOPX_VAULT_BLOB_MAX);
    if (!blob)
        return POPOPX_VAULT_ERR_BUFFER;
    popopx_vault_record_wipe(&vault->record);
    vault->has_record = 0;
    rc = vault->backend.load(vault->backend.ctx, blob, POPOPX_VAULT_BLOB_MAX,
                             &len);
    if (rc == POPOPX_VAULT_ERR_NOT_FOUND) {
        popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
        free(blob);
        return POPOPX_VAULT_ERR_NOT_FOUND;
    }
    if (rc != POPOPX_VAULT_OK) {
        popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
        free(blob);
        return rc;
    }
    rc = vault->backend.device_key(vault->backend.ctx, key);
    if (rc != POPOPX_VAULT_OK) {
        popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
        free(blob);
        return rc;
    }
    rc = popopx_vault_decode_record(key, blob, len, &vault->record);
    popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
    free(blob);
    popopx_wipe(key, sizeof(key));
    if (rc != POPOPX_VAULT_OK)
        return rc;
    vault->has_record = 1;
    return POPOPX_VAULT_OK;
}

int popopx_vault_save(popopx_vault *vault)
{
    uint8_t *blob;
    uint8_t key[POPOPX_VAULT_KEY_LEN];
    size_t len = 0;
    int rc;

    if (!vault || !vault->backend.store || !vault->backend.device_key)
        return POPOPX_VAULT_ERR_ARG;
    blob = (uint8_t *)calloc(1u, POPOPX_VAULT_BLOB_MAX);
    if (!blob)
        return POPOPX_VAULT_ERR_BUFFER;
    rc = vault->backend.device_key(vault->backend.ctx, key);
    if (rc != POPOPX_VAULT_OK) {
        popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
        free(blob);
        return rc;
    }
    rc = popopx_vault_encode_record(&vault->record, key, blob,
                                    POPOPX_VAULT_BLOB_MAX, &len);
    popopx_wipe(key, sizeof(key));
    if (rc != POPOPX_VAULT_OK) {
        popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
        free(blob);
        return rc;
    }
    rc = vault->backend.store(vault->backend.ctx, blob, len);
    popopx_wipe(blob, POPOPX_VAULT_BLOB_MAX);
    free(blob);
    if (rc != POPOPX_VAULT_OK)
        return POPOPX_VAULT_ERR_IO;
    vault->has_record = 1;
    return POPOPX_VAULT_OK;
}

int popopx_vault_erase(popopx_vault *vault)
{
    int rc;
    if (!vault)
        return POPOPX_VAULT_ERR_ARG;
    popopx_vault_record_wipe(&vault->record);
    vault->has_record = 0;
    if (!vault->backend.erase)
        return POPOPX_VAULT_OK;
    rc = vault->backend.erase(vault->backend.ctx);
    return rc == POPOPX_VAULT_OK ? POPOPX_VAULT_OK : POPOPX_VAULT_ERR_IO;
}

void popopx_vault_deinit(popopx_vault *vault)
{
    if (!vault)
        return;
    popopx_vault_record_wipe(&vault->record);
    vault->has_record = 0;
}

static int vault_commit_update(popopx_vault *vault,
                               const popopx_vault_record *old_record)
{
    int rc = popopx_vault_save(vault);
    if (rc != POPOPX_VAULT_OK) {
        popopx_vault_record_wipe(&vault->record);
        vault->record = *old_record;
        return rc;
    }
    return POPOPX_VAULT_OK;
}

int popopx_vault_update_smp(popopx_vault *vault,
                            const popopx_vault_smp_config *smp)
{
    popopx_vault_record *old_record;
    int rc;
    if (!vault || !smp)
        return POPOPX_VAULT_ERR_ARG;
    old_record = (popopx_vault_record *)malloc(sizeof(*old_record));
    if (!old_record)
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(old_record, &vault->record, sizeof(*old_record));
    rc = popopx_vault_set_smp(&vault->record, smp);
    if (rc != POPOPX_VAULT_OK) {
        popopx_vault_record_wipe(old_record);
        free(old_record);
        return rc;
    }
    rc = vault_commit_update(vault, old_record);
    popopx_vault_record_wipe(old_record);
    free(old_record);
    return rc;
}

int popopx_vault_update_xftp(popopx_vault *vault,
                             const popopx_vault_xftp_config *xftp)
{
    popopx_vault_record *old_record;
    int rc;
    if (!vault || !xftp)
        return POPOPX_VAULT_ERR_ARG;
    old_record = (popopx_vault_record *)malloc(sizeof(*old_record));
    if (!old_record)
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(old_record, &vault->record, sizeof(*old_record));
    rc = popopx_vault_set_xftp(&vault->record, xftp);
    if (rc != POPOPX_VAULT_OK) {
        popopx_vault_record_wipe(old_record);
        free(old_record);
        return rc;
    }
    rc = vault_commit_update(vault, old_record);
    popopx_vault_record_wipe(old_record);
    free(old_record);
    return rc;
}

int popopx_vault_update_node_key(popopx_vault *vault,
                                 const uint8_t private_key[32])
{
    popopx_vault_record *old_record;
    int rc;
    if (!vault || !private_key)
        return POPOPX_VAULT_ERR_ARG;
    old_record = (popopx_vault_record *)malloc(sizeof(*old_record));
    if (!old_record)
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(old_record, &vault->record, sizeof(*old_record));
    rc = popopx_vault_set_node_key(&vault->record, private_key);
    if (rc != POPOPX_VAULT_OK) {
        popopx_vault_record_wipe(old_record);
        free(old_record);
        return rc;
    }
    rc = vault_commit_update(vault, old_record);
    popopx_vault_record_wipe(old_record);
    free(old_record);
    return rc;
}

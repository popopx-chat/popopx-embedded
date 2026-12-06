/*
 * PECS v1.1 - signed revocation list tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "popopx/pecs_revocation.h"
#include "test_util.h"

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

static void make_cred(popopx_identity *issuer, const popopx_identity *subject,
                      uint64_t serial, uint8_t *buf, size_t cap,
                      size_t *len)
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

static void build_crl(popopx_crl *crl, uint32_t epoch, int64_t issued_at,
                      uint32_t ttl, const popopx_identity *victim,
                      uint64_t victim_serial, const popopx_identity *banned)
{
    popopx_crl_entry *entries = crl->entries;

    memset(crl, 0, sizeof(*crl));
    crl->epoch = epoch;
    crl->issued_at = issued_at;
    crl->ttl_s = ttl;
    crl->count = 2;
    memcpy(entries[0].subject, victim->pub, 32);
    entries[0].serial = victim_serial;
    memcpy(entries[1].subject, banned->pub, 32);
    entries[1].serial = 0; /* every serial of `banned` */
}

/* Storage shim that can inject CORRUPT/IO on individual keys. */
typedef struct fault_store {
    popopx_memstore mem;
    popopx_storage base;
    popopx_storage storage;
    int crl_read_status;
    int epoch_read_status;
    int epoch_write_fail;
} fault_store;

static int fault_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                      size_t *len)
{
    fault_store *fs = (fault_store *)ctx;

    if (strcmp(key, PECS_STORE_KEY_CRL) == 0 && fs->crl_read_status)
        return fs->crl_read_status;
    if (strcmp(key, PECS_STORE_KEY_CRL_EPOCH) == 0 && fs->epoch_read_status)
        return fs->epoch_read_status;
    return fs->base.read(fs->base.ctx, key, buf, cap, len);
}

static int fault_write(void *ctx, const char *key, const uint8_t *buf,
                       size_t len)
{
    fault_store *fs = (fault_store *)ctx;

    if (strcmp(key, PECS_STORE_KEY_CRL_EPOCH) == 0 && fs->epoch_write_fail)
        return POPOPX_ERR_IO;
    return fs->base.write(fs->base.ctx, key, buf, len);
}

static void fault_store_init(fault_store *fs)
{
    memset(fs, 0, sizeof(*fs));
    popopx_memstore_init(&fs->mem, &fs->base);
    fs->storage.read = fault_read;
    fs->storage.write = fault_write;
    fs->storage.erase = fs->base.erase;
    fs->storage.ctx = fs;
}

int main(void)
{
    popopx_identity authority, victim, other, mallory;
    popopx_signer signer;
    popopx_crl crl, parsed;
    popopx_credential cred;
    uint8_t crl_buf[PECS_CRL_MAX_SIZE];
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    uint8_t cred2_buf[PECS_CRED_MAX_SIZE];
    uint8_t cred3_buf[PECS_CRED_MAX_SIZE];
    size_t crl_len = 0, cred_len = 0, cred2_len = 0, cred3_len = 0;
    popopx_memstore store_a, store_b;
    popopx_storage storage_a, storage_b;
    int valid = 0;
    int rc;

    test_pal_install();
    make_identity(&authority, 0x00);
    make_identity(&victim, 0x40);
    make_identity(&other, 0x80);
    make_identity(&mallory, 0xc0);
    popopx_signer_software(&signer, &authority);

    make_cred(&authority, &victim, 5, cred_buf, sizeof(cred_buf), &cred_len);
    make_cred(&authority, &victim, 6, cred2_buf, sizeof(cred2_buf),
              &cred2_len);
    make_cred(&authority, &other, 5, cred3_buf, sizeof(cred3_buf),
              &cred3_len);
    CHECK_INT(popopx_credential_verify(&cred, cred_buf, cred_len,
                                       authority.pub, 0),
              POPOPX_OK);

    build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
    CHECK_INT(popopx_crl_sign(&crl, &signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT((int)crl_len,
              PECS_CRL_HEADER_SIZE + 2 * PECS_CRL_ENTRY_SIZE + 64);

    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1500, 0),
              POPOPX_OK);
    CHECK_INT(parsed.epoch, 10);
    CHECK_INT(parsed.count, 2);
    CHECK(memcmp(parsed.issuer, authority.pub, 32) == 0);

    /* The victim serial 5 credential is revoked; serial 6 is not; any
     * credential of `other` is revoked via the wildcard entry. */
    CHECK_INT(popopx_credential_decode(&cred, cred_buf, cred_len), POPOPX_OK);
    CHECK_INT(popopx_crl_contains(&parsed, &cred), 1);
    CHECK_INT(popopx_credential_decode(&cred, cred2_buf, cred2_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_contains(&parsed, &cred), 0);
    CHECK_INT(popopx_credential_decode(&cred, cred3_buf, cred3_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_contains(&parsed, &cred), 1);
    CHECK_INT(popopx_crl_contains(NULL, &cred), 0);

    /* Anchor and tamper rejection. */
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, mallory.pub, 1500,
                                0),
              POPOPX_ERR_CREDENTIAL);
    crl_buf[PECS_CRL_HEADER_SIZE + 32] ^= 0x01; /* victim serial byte */
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1500, 0),
              POPOPX_ERR_CREDENTIAL);
    crl_buf[PECS_CRL_HEADER_SIZE + 32] ^= 0x01;
    crl_buf[4] ^= 0x02; /* epoch byte */
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1500, 0),
              POPOPX_ERR_CREDENTIAL);
    crl_buf[4] ^= 0x02;

    /* Encode roundtrip is byte-exact. */
    {
        uint8_t re[PECS_CRL_MAX_SIZE];
        size_t re_len = 0;

        CHECK_INT(popopx_crl_decode(&parsed, crl_buf, crl_len), POPOPX_OK);
        CHECK_INT(popopx_crl_encode(&parsed, re, sizeof(re), &re_len),
                  POPOPX_OK);
        CHECK_INT((int)re_len, (int)crl_len);
        CHECK(memcmp(re, crl_buf, crl_len) == 0);
    }

    /* Time policy. */
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                999, 0),
              POPOPX_ERR_TIME);
    build_crl(&crl, 10, 1000, 100, &victim, 5, &other);
    CHECK_INT(popopx_crl_sign(&crl, &signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1100, 0),
              POPOPX_OK);
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1101, 0),
              POPOPX_ERR_TIME);
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub, 0,
                                0),
              POPOPX_OK); /* now_s == 0 disables time policy */
    CHECK_INT(popopx_crl_verify(&parsed, crl_buf, crl_len, authority.pub,
                                1050, 25),
              POPOPX_ERR_TIME); /* local max_age */

    /* Persistence: strict monotonic epoch. */
    popopx_memstore_init(&store_a, &storage_a);
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_ERR_VERSION);
    build_crl(&crl, 11, 1000, 0, &victim, 5, &other);
    CHECK_INT(popopx_crl_sign(&crl, &signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_OK);
    CHECK_INT(popopx_crl_load(&storage_a, authority.pub, 0, 1100, 1,
                              &parsed, &valid),
              POPOPX_OK);
    CHECK_INT(valid, 1);
    CHECK_INT(parsed.epoch, 11);

    /* A stale list is accepted fail-open but rejected fail-closed. */
    popopx_memstore_init(&store_b, &storage_b);
    CHECK_INT(popopx_crl_store(&storage_b, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_OK);
    valid = 7;
    rc = popopx_crl_load(&storage_b, authority.pub, 10, 1200, 0, &parsed,
                         &valid);
    CHECK_INT(rc, POPOPX_OK);
    CHECK_INT(valid, 0);
    valid = 7;
    rc = popopx_crl_load(&storage_b, authority.pub, 10, 1200, 1, &parsed,
                         &valid);
    CHECK_INT(rc, POPOPX_ERR_TIME);
    CHECK_INT(valid, 0);

    /* Missing list. */
    {
        popopx_memstore empty_store;
        popopx_storage empty;

        popopx_memstore_init(&empty_store, &empty);
        valid = 7;
        CHECK_INT(popopx_crl_load(&empty, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(popopx_crl_load(&empty, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_NOTFOUND);
    }

    /* v1.1.1: status-aware persistence and epoch rollback. */
    {
        fault_store fs;
        uint8_t old_buf[PECS_CRL_MAX_SIZE];
        size_t old_len = 0;

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, old_buf, sizeof(old_buf),
                                  &old_len),
                  POPOPX_OK);

        fault_store_init(&fs);
        CHECK_INT(popopx_crl_store(&fs.storage, authority.pub, crl_buf,
                                   crl_len, 1100),
                  POPOPX_OK);

        /* An attacker-supplied older list must not displace the newer
         * one, even though it verifies: the epoch gate catches it. */
        CHECK_INT(fs.base.write(fs.base.ctx, PECS_STORE_KEY_CRL, old_buf,
                                old_len),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 0,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_VERSION);
        CHECK_INT(valid, 0);

        /* Restoring the newer list is accepted again. */
        CHECK_INT(fs.base.write(fs.base.ctx, PECS_STORE_KEY_CRL, crl_buf,
                                crl_len),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 11);

        /* Corrupt persisted CRL: fail-open skips, fail-closed reports. */
        fs.crl_read_status = POPOPX_ERR_CORRUPT;
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 0,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);

        /* I/O faults are fatal in both modes. */
        fs.crl_read_status = POPOPX_ERR_IO;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 0,
                                  &parsed, &valid),
                  POPOPX_ERR_IO);
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_IO);
        fs.crl_read_status = 0;

        /* A corrupt epoch record poisons the load (fail-open skips). */
        fs.epoch_read_status = POPOPX_ERR_CORRUPT;
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 0,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        fs.epoch_read_status = POPOPX_ERR_IO;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 0,
                                  &parsed, &valid),
                  POPOPX_ERR_IO);
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_IO);
        fs.epoch_read_status = 0;

        /* Store propagates a corrupt epoch instead of overwriting it. */
        fs.epoch_read_status = POPOPX_ERR_CORRUPT;
        CHECK_INT(popopx_crl_store(&fs.storage, authority.pub, old_buf,
                                   old_len, 1100),
                  POPOPX_ERR_CORRUPT);
        fs.epoch_read_status = POPOPX_ERR_IO;
        CHECK_INT(popopx_crl_store(&fs.storage, authority.pub, old_buf,
                                   old_len, 1100),
                  POPOPX_ERR_IO);
        fs.epoch_read_status = 0;

        /* A short epoch record is corruption, not absence. */
        CHECK_INT(fs.base.write(fs.base.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                (const uint8_t *)"\x01", 1),
                  POPOPX_OK);
        CHECK_INT(popopx_crl_store(&fs.storage, authority.pub, old_buf,
                                   old_len, 1100),
                  POPOPX_ERR_CORRUPT);
    }

    /* NULL erase callback: a failed epoch write must not crash and must
     * report the original error. */
    {
        fault_store fs;
        uint8_t newer_buf[PECS_CRL_MAX_SIZE];
        size_t newer_len = 0;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, newer_buf,
                                  sizeof(newer_buf), &newer_len),
                  POPOPX_OK);
        fault_store_init(&fs);
        fs.storage.erase = NULL;
        fs.epoch_write_fail = 1;
        CHECK_INT(popopx_crl_store(&fs.storage, authority.pub, newer_buf,
                                   newer_len, 1100),
                  POPOPX_ERR_IO);
        /* The CRL bytes landed but the epoch did not; recovery still
         * validates the list itself. */
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.storage, authority.pub, 0, 1100, 1,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 12);
    }

    (void)mallory;
    return test_report("test_revocation");
}

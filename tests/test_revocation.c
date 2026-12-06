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

typedef struct fault_store {
    popopx_memstore mem;
    popopx_storage base;
    popopx_storage api; /* wrapped view handed to the SDK */
    int epoch_read_rc;  /* injected rc for crl_epoch reads, 0 = pass */
    int epoch_write_rc; /* injected rc for crl_epoch writes, 0 = pass */
} fault_store;

static int fs_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                   size_t *len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs->epoch_read_rc && strcmp(key, PECS_STORE_KEY_CRL_EPOCH) == 0)
        return fs->epoch_read_rc;
    return fs->base.read(fs->base.ctx, key, buf, cap, len);
}

static int fs_write(void *ctx, const char *key, const uint8_t *buf, size_t len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs->epoch_write_rc && strcmp(key, PECS_STORE_KEY_CRL_EPOCH) == 0)
        return fs->epoch_write_rc;
    return fs->base.write(fs->base.ctx, key, buf, len);
}

static int fs_erase(void *ctx, const char *key)
{
    fault_store *fs = (fault_store *)ctx;

    return fs->base.erase(fs->base.ctx, key);
}

static void fault_store_init(fault_store *fs)
{
    memset(fs, 0, sizeof(*fs));
    popopx_memstore_init(&fs->mem, &fs->base);
    fs->api.read = fs_read;
    fs->api.write = fs_write;
    fs->api.erase = fs_erase;
    fs->api.ctx = fs;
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

    /* Load-time anti-rollback: an older blob restored under the newer epoch
     * key must not be trusted. storage_a holds epoch 11 and crl_buf is the
     * matching signed list. */
    {
        uint8_t crl10[PECS_CRL_MAX_SIZE];
        size_t crl10_len = 0;

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl10, sizeof(crl10),
                                  &crl10_len),
                  POPOPX_OK);
        CHECK_INT(storage_a.write(storage_a.ctx, PECS_STORE_KEY_CRL, crl10,
                                  crl10_len),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&storage_a, authority.pub, 0, 0, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&storage_a, authority.pub, 0, 0, 0,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);

        /* Control: the current blob passes the same gate. */
        CHECK_INT(storage_a.write(storage_a.ctx, PECS_STORE_KEY_CRL, crl_buf,
                                  crl_len),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&storage_a, authority.pub, 0, 0, 1,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 11);
    }

    /* A malformed epoch value is CORRUPT, not a silent epoch 0. */
    {
        uint8_t bad3[3] = {0x01, 0x02, 0x03};
        uint8_t bad8[8] = {0};

        CHECK_INT(storage_b.write(storage_b.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                  bad3, sizeof(bad3)),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&storage_b, authority.pub, 0, 0, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&storage_b, authority.pub, 0, 0, 0,
                                  &parsed, &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        /* A value longer than the epoch slot maps through ERR_BUFFER. */
        CHECK_INT(storage_b.write(storage_b.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                  bad8, sizeof(bad8)),
                  POPOPX_OK);
        CHECK_INT(popopx_crl_load(&storage_b, authority.pub, 0, 0, 1,
                                  &parsed, &valid),
                  POPOPX_ERR_CORRUPT);
    }

    /* An absent epoch key means epoch 0: a verified list loads. */
    {
        popopx_memstore bare_store;
        popopx_storage bare;

        popopx_memstore_init(&bare_store, &bare);
        CHECK_INT(bare.write(bare.ctx, PECS_STORE_KEY_CRL, crl_buf, crl_len),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&bare, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
    }

    /* Backend faults: IO is reported regardless of fail_closed. */
    {
        fault_store fs;
        uint8_t crl12[PECS_CRL_MAX_SIZE];
        size_t crl12_len = 0;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl12, sizeof(crl12),
                                  &crl12_len),
                  POPOPX_OK);
        fault_store_init(&fs);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf, crl_len,
                                   0),
                  POPOPX_OK);
        fs.epoch_read_rc = POPOPX_ERR_IO;
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        /* Backend bugs (anything outside the documented set) map to IO too. */
        fs.epoch_read_rc = POPOPX_ERR_CRYPTO;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        fs.epoch_read_rc = 0;

        /* A failed epoch write must not leave the newer list behind. */
        fs.epoch_write_rc = POPOPX_ERR_IO;
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_ERR_IO);
        {
            uint8_t probe[PECS_CRL_MAX_SIZE];
            size_t probe_len = 0;

            CHECK_INT(fs.api.read(fs.api.ctx, PECS_STORE_KEY_CRL, probe,
                                  sizeof(probe), &probe_len),
                      POPOPX_ERR_NOTFOUND);
        }
        /* Control: with the backend healthy the same write succeeds. */
        fs.epoch_write_rc = 0;
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 12);
    }

    (void)mallory;
    return test_report("test_revocation");
}

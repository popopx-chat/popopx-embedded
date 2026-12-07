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

/* Adapter that can fail its pubkey/sign hooks or sign the wrong message;
 * the last case proves popopx_crl_sign's self-check rejects a lying HSM. */
typedef struct bad_crl_signer {
    popopx_identity id;
    int pubkey_fail;
    int sign_fail;
    int lie;
} bad_crl_signer;

static int bs_pub(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN])
{
    bad_crl_signer *b = (bad_crl_signer *)ctx;

    if (b->pubkey_fail)
        return POPOPX_ERR_IO;
    memcpy(ed_pub, b->id.pub, PECS_ED25519_PUB_LEN);
    return POPOPX_OK;
}

static int bs_sign(void *ctx, const void *msg, size_t len,
                   uint8_t sig[PECS_ED25519_SIG_LEN])
{
    bad_crl_signer *b = (bad_crl_signer *)ctx;
    static const uint8_t wrong[] = "not-the-list";

    if (b->sign_fail)
        return POPOPX_ERR_CRYPTO;
    if (b->lie)
        return popopx_ed25519_sign(sig, b->id.seed, wrong, sizeof(wrong));
    return popopx_ed25519_sign(sig, b->id.seed, msg, len);
}

/* Fault injection ordered by (key, operation, occurrence). A NULL key or an
 * op of -1 matches everything; at -1 fails every match, at N fails only the
 * N-th matching call (0-based). */
typedef struct fault_store {
    popopx_memstore mem;
    popopx_storage base;
    popopx_storage api; /* wrapped view handed to the SDK */
    const char *key;
    int op; /* 0 read, 1 write, 2 erase, -1 any */
    int at;
    int seen;
    int rc;
} fault_store;

enum { FS_OP_READ = 0, FS_OP_WRITE = 1, FS_OP_ERASE = 2 };

static int fs_fault(fault_store *fs, const char *key, int op)
{
    if (!fs->rc)
        return 0;
    if (fs->key && strcmp(fs->key, key) != 0)
        return 0;
    if (fs->op >= 0 && fs->op != op)
        return 0;
    if (fs->at < 0)
        return 1;
    return fs->seen++ == fs->at;
}

static int fs_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                   size_t *len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs_fault(fs, key, FS_OP_READ))
        return fs->rc;
    return fs->base.read(fs->base.ctx, key, buf, cap, len);
}

static int fs_write(void *ctx, const char *key, const uint8_t *buf, size_t len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs_fault(fs, key, FS_OP_WRITE))
        return fs->rc;
    return fs->base.write(fs->base.ctx, key, buf, len);
}

static int fs_erase(void *ctx, const char *key)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs_fault(fs, key, FS_OP_ERASE))
        return fs->rc;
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
    fs->op = -1;
    fs->at = -1;
}

static void fs_arm(fault_store *fs, const char *key, int op, int at, int rc)
{
    fs->key = key;
    fs->op = op;
    fs->at = at;
    fs->seen = 0;
    fs->rc = rc;
}

/* Persisted-record checksum. Tests forge torn/rollback records with the
 * same function the loader uses; the standard check value below pins it to
 * CRC-32/IEEE so a broken implementation cannot agree with itself. */
extern uint32_t px_crc32(const void *data, size_t len);

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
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

    /* The record checksum matches the standard CRC-32/IEEE check value. */
    CHECK((long long)px_crc32("123456789", 9) == 0xCBF43926LL);

    /* Persistence: A/B slot rotation with a commit marker. */
    popopx_memstore_init(&store_a, &storage_a);
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_OK); /* epoch 10 -> slot A */
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_ERR_VERSION);
    build_crl(&crl, 11, 1000, 0, &victim, 5, &other);
    CHECK_INT(popopx_crl_sign(&crl, &signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&storage_a, authority.pub, crl_buf, crl_len,
                               1100),
              POPOPX_OK); /* epoch 11 -> slot B */
    CHECK_INT(popopx_crl_load(&storage_a, authority.pub, 0, 1100, 1,
                              &parsed, &valid),
              POPOPX_OK);
    CHECK_INT(valid, 1);
    CHECK_INT(parsed.epoch, 11);

    /* Physical layout: A holds epoch 10, B epoch 11, marker names B. */
    {
        uint8_t rec[PECS_CRL_SLOT_MAX_SIZE];
        uint8_t mark[PECS_CRL_COMMIT_SIZE];
        size_t rlen = 0, mlen = 0;

        CHECK_INT(storage_a.read(storage_a.ctx, PECS_STORE_KEY_CRL_A, rec,
                                 sizeof(rec), &rlen),
                  POPOPX_OK);
        CHECK_INT(rec[0], PECS_CRL_SLOT_MAGIC0);
        CHECK_INT(rec[1], PECS_CRL_SLOT_MAGIC1);
        CHECK_INT(rec[2], PECS_CRL_SLOT_VERSION);
        CHECK_INT(rec[3], PECS_CRL_SLOT_A);
        CHECK_INT((int)le32(rec + 4), 10);
        CHECK_INT(storage_a.read(storage_a.ctx, PECS_STORE_KEY_CRL_B, rec,
                                 sizeof(rec), &rlen),
                  POPOPX_OK);
        CHECK_INT(rec[3], PECS_CRL_SLOT_B);
        CHECK_INT((int)le32(rec + 4), 11);
        CHECK_INT(storage_a.read(storage_a.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                 mark, sizeof(mark), &mlen),
                  POPOPX_OK);
        CHECK_INT((int)mlen, PECS_CRL_COMMIT_SIZE);
        CHECK_INT(mark[0], PECS_CRL_COMMIT_MAGIC0);
        CHECK_INT(mark[1], PECS_CRL_COMMIT_MAGIC1);
        CHECK_INT(mark[2], PECS_CRL_COMMIT_VERSION);
        CHECK_INT(mark[3], PECS_CRL_SLOT_B);
        CHECK_INT((int)le32(mark + 4), 11);
    }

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

    /* Legacy migration: the v1.1 single-slot layout is verified, moved to
     * slot A and the legacy keys are removed. */
    {
        static fault_store fm;
        uint8_t crl10[PECS_CRL_MAX_SIZE];
        size_t crl10_len = 0;
        uint8_t epoch4[4];
        uint8_t probe[PECS_CRL_SLOT_MAX_SIZE];
        size_t plen = 0;

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl10, sizeof(crl10),
                                  &crl10_len),
                  POPOPX_OK);
        st32le(epoch4, 10);
        fault_store_init(&fm);
        CHECK_INT(fm.api.write(fm.api.ctx, PECS_STORE_KEY_CRL, crl10,
                               crl10_len),
                  POPOPX_OK);
        CHECK_INT(fm.api.write(fm.api.ctx, PECS_STORE_KEY_CRL_EPOCH, epoch4,
                               sizeof(epoch4)),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&fm.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 10);
        CHECK_INT(fm.api.read(fm.api.ctx, PECS_STORE_KEY_CRL_A, probe,
                              sizeof(probe), &plen),
                  POPOPX_OK);
        CHECK_INT(fm.api.read(fm.api.ctx, PECS_STORE_KEY_CRL, probe,
                              sizeof(probe), &plen),
                  POPOPX_ERR_NOTFOUND);
        CHECK_INT(fm.api.read(fm.api.ctx, PECS_STORE_KEY_CRL_EPOCH, probe,
                              sizeof(probe), &plen),
                  POPOPX_ERR_NOTFOUND);

        /* After the migration the legacy keys are never read again: an IO
         * fault on them does not disturb the load. */
        fs_arm(&fm, PECS_STORE_KEY_CRL, -1, -1, POPOPX_ERR_IO);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fm.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 10);
        fs_arm(&fm, NULL, -1, -1, 0);
    }

    /* Legacy rollback: an old blob under a newer epoch key is refused and
     * nothing migrates; the matching blob then migrates as the control. */
    {
        popopx_memstore store_m;
        popopx_storage sm;
        uint8_t crl10[PECS_CRL_MAX_SIZE];
        size_t crl10_len = 0;
        uint8_t epoch[4];
        uint8_t probe[PECS_CRL_SLOT_MAX_SIZE];
        size_t plen = 0;

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl10, sizeof(crl10),
                                  &crl10_len),
                  POPOPX_OK);
        popopx_memstore_init(&store_m, &sm);
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL, crl10, crl10_len),
                  POPOPX_OK);
        st32le(epoch, 11);
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL_EPOCH, epoch,
                           sizeof(epoch)),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(sm.read(sm.ctx, PECS_STORE_KEY_CRL_COMMIT, probe,
                          sizeof(probe), &plen),
                  POPOPX_ERR_NOTFOUND);
        /* Control: the current blob (crl_buf holds epoch 11) migrates. */
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL, crl_buf, crl_len),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 11);
    }

    /* A malformed legacy epoch value is CORRUPT, not a silent epoch 0. */
    {
        popopx_memstore store_m;
        popopx_storage sm;
        uint8_t crl10[PECS_CRL_MAX_SIZE];
        size_t crl10_len = 0;
        uint8_t bad3[3] = {0x01, 0x02, 0x03};
        uint8_t bad8[8] = {0};

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl10, sizeof(crl10),
                                  &crl10_len),
                  POPOPX_OK);
        popopx_memstore_init(&store_m, &sm);
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL, crl10, crl10_len),
                  POPOPX_OK);
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL_EPOCH, bad3,
                           sizeof(bad3)),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        /* A value longer than the epoch slot maps through ERR_BUFFER. */
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL_EPOCH, bad8,
                           sizeof(bad8)),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
    }

    /* An absent legacy epoch key means epoch 0: a verified list migrates. */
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

    /* A torn marker or a corrupt/missing active slot fails closed: the
     * inactive slot is never consulted. */
    {
        uint8_t mark[PECS_CRL_COMMIT_SIZE];
        size_t mlen = 0;

        CHECK_INT(storage_a.read(storage_a.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                 mark, sizeof(mark), &mlen),
                  POPOPX_OK);
        mark[8] ^= 0x01; /* marker CRC byte */
        CHECK_INT(storage_a.write(storage_a.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                  mark, mlen),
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
        CHECK_INT(parsed.epoch, 0);
        mark[8] ^= 0x01;
        CHECK_INT(storage_a.write(storage_a.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                  mark, mlen),
                  POPOPX_OK);
    }
    {
        popopx_memstore store_m;
        popopx_storage sm;
        uint8_t rec[PECS_CRL_SLOT_MAX_SIZE];
        size_t rlen = 0;
        uint8_t crl12[PECS_CRL_MAX_SIZE];
        size_t crl12_len = 0;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl12, sizeof(crl12),
                                  &crl12_len),
                  POPOPX_OK);
        popopx_memstore_init(&store_m, &sm);
        CHECK_INT(popopx_crl_store(&sm, authority.pub, crl_buf, crl_len, 0),
                  POPOPX_OK); /* epoch 11 -> A */
        CHECK_INT(popopx_crl_store(&sm, authority.pub, crl12, crl12_len, 0),
                  POPOPX_OK); /* epoch 12 -> B */

        /* Corrupt the active (B) slot payload. */
        CHECK_INT(sm.read(sm.ctx, PECS_STORE_KEY_CRL_B, rec, sizeof(rec),
                          &rlen),
                  POPOPX_OK);
        rec[PECS_CRL_SLOT_HEADER_SIZE + 10] ^= 0x01;
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL_B, rec, rlen),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);

        /* Missing active slot: same answer, the older slot is not
         * resurrected. */
        CHECK_INT(sm.erase(sm.ctx, PECS_STORE_KEY_CRL_B), POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(parsed.epoch, 0);
    }

    /* An older list re-sealed into the active slot is rejected by the epoch
     * rule itself: relabel the A record as a B record and re-seal its CRC
     * so only the epoch can catch it. */
    {
        popopx_memstore store_m;
        popopx_storage sm;
        uint8_t rec[PECS_CRL_SLOT_MAX_SIZE];
        size_t rlen = 0;
        uint16_t plen;
        uint8_t crl12[PECS_CRL_MAX_SIZE];
        size_t crl12_len = 0;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl12, sizeof(crl12),
                                  &crl12_len),
                  POPOPX_OK);
        popopx_memstore_init(&store_m, &sm);
        CHECK_INT(popopx_crl_store(&sm, authority.pub, crl_buf, crl_len, 0),
                  POPOPX_OK); /* epoch 11 -> A */
        CHECK_INT(popopx_crl_store(&sm, authority.pub, crl12, crl12_len, 0),
                  POPOPX_OK); /* epoch 12 -> B */
        CHECK_INT(sm.read(sm.ctx, PECS_STORE_KEY_CRL_A, rec, sizeof(rec),
                          &rlen),
                  POPOPX_OK);
        CHECK_INT((int)le32(rec + 4), 11);
        plen = (uint16_t)(rec[8] | (rec[9] << 8));
        CHECK_INT((int)plen + PECS_CRL_SLOT_HEADER_SIZE +
                      PECS_CRL_SLOT_CRC_LEN,
                  (int)rlen);
        rec[3] = PECS_CRL_SLOT_B;
        st32le(rec + PECS_CRL_SLOT_HEADER_SIZE + plen,
               px_crc32(rec, PECS_CRL_SLOT_HEADER_SIZE + plen));
        CHECK_INT(sm.write(sm.ctx, PECS_STORE_KEY_CRL_B, rec, rlen),
                  POPOPX_OK);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_CORRUPT);
        CHECK_INT(valid, 0);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
    }

    /* Backend faults: IO is reported regardless of fail_closed; a failed
     * update never destroys the previously committed list. */
    {
        static fault_store fs;
        uint8_t crl12[PECS_CRL_MAX_SIZE];
        size_t crl12_len = 0;
        uint8_t crl13[PECS_CRL_MAX_SIZE];
        size_t crl13_len = 0;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl12, sizeof(crl12),
                                  &crl12_len),
                  POPOPX_OK);
        build_crl(&crl, 13, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl13, sizeof(crl13),
                                  &crl13_len),
                  POPOPX_OK);
        fault_store_init(&fs);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf, crl_len,
                                   0),
                  POPOPX_OK); /* epoch 11 -> A */

        /* Read faults on the marker or the active slot are IO, not
         * integrity failures; backend bugs map to IO as well. */
        fs_arm(&fs, PECS_STORE_KEY_CRL_COMMIT, FS_OP_READ, 0, POPOPX_ERR_IO);
        valid = 7;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        CHECK_INT(valid, 0);
        fs_arm(&fs, PECS_STORE_KEY_CRL_COMMIT, FS_OP_READ, 0,
               POPOPX_ERR_CRYPTO);
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        fs_arm(&fs, PECS_STORE_KEY_CRL_A, FS_OP_READ, 0, POPOPX_ERR_IO);
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_ERR_IO);
        fs_arm(&fs, NULL, -1, -1, 0);

        /* A FULL slot write leaves the previous list committed. */
        fs_arm(&fs, PECS_STORE_KEY_CRL_B, FS_OP_WRITE, 0, POPOPX_ERR_FULL);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_ERR_FULL);
        fs_arm(&fs, NULL, -1, -1, 0);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 11);

        /* A failed commit write leaves the old marker in force... */
        fs_arm(&fs, PECS_STORE_KEY_CRL_COMMIT, FS_OP_WRITE, 0, POPOPX_ERR_IO);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_ERR_IO);
        fs_arm(&fs, NULL, -1, -1, 0);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 11);

        /* ...and a healthy retry commits the new list. */
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_OK);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 12);

        /* An erase fault on the target slot aborts before any write. */
        fs_arm(&fs, PECS_STORE_KEY_CRL_A, FS_OP_ERASE, 0, POPOPX_ERR_IO);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl13, crl13_len,
                                   0),
                  POPOPX_ERR_IO);
        fs_arm(&fs, NULL, -1, -1, 0);
        valid = 0;
        CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 1);
        CHECK_INT(parsed.epoch, 12);
    }

    /* Mandatory callbacks are enforced at the API boundary. */
    {
        popopx_storage broken = storage_a;

        broken.erase = NULL;
        CHECK_INT(popopx_crl_store(&broken, authority.pub, crl_buf, crl_len,
                                   0),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_store_clear(&broken), POPOPX_ERR_ARG);
        broken = storage_a;
        broken.read = NULL;
        CHECK_INT(popopx_crl_load(&broken, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_ERR_ARG);
        broken = storage_a;
        broken.write = NULL;
        CHECK_INT(popopx_crl_store(&broken, authority.pub, crl_buf, crl_len,
                                   0),
                  POPOPX_ERR_ARG);
    }

    /* store_clear erases every CRL key and is idempotent. */
    {
        popopx_memstore store_m;
        popopx_storage sm;
        uint8_t probe[PECS_CRL_SLOT_MAX_SIZE];
        size_t plen = 0;

        popopx_memstore_init(&store_m, &sm);
        CHECK_INT(popopx_crl_store(&sm, authority.pub, crl_buf, crl_len, 0),
                  POPOPX_OK);
        CHECK_INT(popopx_crl_store_clear(&sm), POPOPX_OK);
        CHECK_INT(popopx_crl_store_clear(&sm), POPOPX_OK);
        CHECK_INT(sm.read(sm.ctx, PECS_STORE_KEY_CRL_A, probe, sizeof(probe),
                          &plen),
                  POPOPX_ERR_NOTFOUND);
        CHECK_INT(sm.read(sm.ctx, PECS_STORE_KEY_CRL_COMMIT, probe,
                          sizeof(probe), &plen),
                  POPOPX_ERR_NOTFOUND);
        valid = 7;
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 0, &parsed,
                                  &valid),
                  POPOPX_OK);
        CHECK_INT(valid, 0);
        CHECK_INT(popopx_crl_load(&sm, authority.pub, 0, 0, 1, &parsed,
                                  &valid),
                  POPOPX_ERR_NOTFOUND);
    }

    /* Ordered power-loss matrix for an update: fail exactly one backend
     * operation, reboot, and prove a verified list stays readable - either
     * the old or the new epoch, never a corrupt or empty state. */
    {
        static fault_store fs;
        popopx_memstore snap;
        uint8_t crl12[PECS_CRL_MAX_SIZE];
        size_t crl12_len = 0;
        int n, nops;

        build_crl(&crl, 12, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl12, sizeof(crl12),
                                  &crl12_len),
                  POPOPX_OK);
        fault_store_init(&fs);
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf, crl_len,
                                   0),
                  POPOPX_OK); /* epoch 11 -> A */
        snap = fs.mem;
        fs_arm(&fs, NULL, -1, 1000000, POPOPX_ERR_IO); /* count, never fail */
        CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl12, crl12_len,
                                   0),
                  POPOPX_OK);
        nops = fs.seen;
        CHECK(nops >= 6); /* marker read, erase+write slot, commit, clears */
        fs_arm(&fs, NULL, -1, -1, 0);

        for (n = 0; n < nops; n++) {
            fault_store fs2;

            fault_store_init(&fs2);
            fs2.mem = snap;
            fs_arm(&fs2, NULL, -1, n, POPOPX_ERR_IO);
            rc = popopx_crl_store(&fs2.api, authority.pub, crl12, crl12_len,
                                  0);
            /* The best-effort legacy cleanup ignores its own failures, so
             * only a fault before the commit point is visible here. */
            CHECK(rc == POPOPX_OK || rc == POPOPX_ERR_IO);
            if (rc == POPOPX_OK) {
                CHECK_INT(popopx_crl_load(&fs2.api, authority.pub, 0, 0, 1,
                                          &parsed, &valid),
                          POPOPX_OK);
                CHECK_INT(valid, 1);
                CHECK_INT(parsed.epoch, 12);
            } else {
                fs_arm(&fs2, NULL, -1, -1, 0);
                valid = 7;
                CHECK_INT(popopx_crl_load(&fs2.api, authority.pub, 0, 0, 1,
                                          &parsed, &valid),
                          POPOPX_OK);
                CHECK_INT(valid, 1);
                CHECK_INT(parsed.epoch, 11);
            }
        }
    }

    /* Ordered power-loss matrix for the one-time migration: after any
     * single failed operation a retry always completes the migration. */
    {
        uint8_t crl10[PECS_CRL_MAX_SIZE];
        size_t crl10_len = 0;
        uint8_t epoch4[4];
        fault_store fs2;
        int n;

        build_crl(&crl, 10, 1000, 0, &victim, 5, &other);
        CHECK_INT(popopx_crl_sign(&crl, &signer, crl10, sizeof(crl10),
                                  &crl10_len),
                  POPOPX_OK);
        st32le(epoch4, 10);
        for (n = 0; n < 8; n++) {
            fault_store_init(&fs2);
            CHECK_INT(fs2.api.write(fs2.api.ctx, PECS_STORE_KEY_CRL, crl10,
                                    crl10_len),
                      POPOPX_OK);
            CHECK_INT(fs2.api.write(fs2.api.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                    epoch4, sizeof(epoch4)),
                      POPOPX_OK);
            fs_arm(&fs2, NULL, -1, n, POPOPX_ERR_IO);
            valid = 7;
            rc = popopx_crl_load(&fs2.api, authority.pub, 0, 0, 1, &parsed,
                                 &valid);
            CHECK(rc == POPOPX_OK || rc == POPOPX_ERR_IO);
            fs_arm(&fs2, NULL, -1, -1, 0);
            valid = 0;
            CHECK_INT(popopx_crl_load(&fs2.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_OK);
            CHECK_INT(valid, 1);
            CHECK_INT(parsed.epoch, 10);
        }
    }

    /* v1.2.2 - revocation API guards, signer fault tails and storage record
     * shapes that the power-loss matrices above never reach. */
    {
        popopx_crl c2;
        uint8_t small[PECS_CRL_MAX_SIZE];
        size_t out_len = 0;
        bad_crl_signer bs;
        popopx_signer hsigner;
        popopx_signer mallory_signer;

        /* Decode guards: NULL, short, bad magic, count over the cap and a
         * length that disagrees with the encoded count. */
        CHECK_INT(popopx_crl_decode(NULL, crl_buf, crl_len), POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_decode(&c2, NULL, crl_len), POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_decode(&c2, crl_buf, 8), POPOPX_ERR_CREDENTIAL);
        memcpy(small, crl_buf, crl_len);
        small[0] = 'X';
        CHECK_INT(popopx_crl_decode(&c2, small, crl_len), POPOPX_ERR_CREDENTIAL);
        memcpy(small, crl_buf, crl_len);
        st32le(small + 20, (uint32_t)(PECS_CRL_MAX_ENTRIES + 1u));
        CHECK_INT(popopx_crl_decode(&c2, small, crl_len), POPOPX_ERR_CREDENTIAL);
        memcpy(small, crl_buf, crl_len);
        CHECK_INT(popopx_crl_decode(&c2, small, crl_len - 1),
                  POPOPX_ERR_CREDENTIAL);

        /* Encode guards. */
        CHECK_INT(popopx_crl_encode(NULL, small, sizeof(small), &out_len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_decode(&c2, crl_buf, crl_len), POPOPX_OK);
        CHECK_INT(popopx_crl_encode(&c2, NULL, sizeof(small), &out_len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_encode(&c2, small, 16, &out_len),
                  POPOPX_ERR_BUFFER);

        /* Sign guards: NULL hooks, backend failure pass-through, an
         * undersized buffer, and adapters that fail or lie. */
        memset(&bs, 0, sizeof(bs));
        bs.id = authority;
        hsigner.pubkey = bs_pub;
        hsigner.sign = bs_sign;
        hsigner.ctx = &bs;
        CHECK_INT(popopx_crl_sign(NULL, &hsigner, small, sizeof(small),
                                  &out_len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_sign(&c2, NULL, small, sizeof(small), &out_len),
                  POPOPX_ERR_ARG);
        {
            popopx_signer empty = {0};

            CHECK_INT(popopx_crl_sign(&c2, &empty, small, sizeof(small),
                                      &out_len),
                      POPOPX_ERR_ARG);
        }
        CHECK_INT(popopx_crl_sign(&c2, &hsigner, small, 16, &out_len),
                  POPOPX_ERR_BUFFER);
        bs.pubkey_fail = 1;
        CHECK_INT(popopx_crl_sign(&c2, &hsigner, small, sizeof(small),
                                  &out_len),
                  POPOPX_ERR_IO);
        bs.pubkey_fail = 0;
        bs.sign_fail = 1;
        CHECK_INT(popopx_crl_sign(&c2, &hsigner, small, sizeof(small),
                                  &out_len),
                  POPOPX_ERR_CRYPTO);
        bs.sign_fail = 0;
        bs.lie = 1;
        CHECK_INT(popopx_crl_sign(&c2, &hsigner, small, sizeof(small),
                                  &out_len),
                  POPOPX_ERR_CREDENTIAL);
        bs.lie = 0;
        CHECK_INT(popopx_crl_sign(&c2, &hsigner, small, sizeof(small),
                                  &out_len),
                  POPOPX_OK);
        CHECK_INT(popopx_crl_verify(&c2, small, out_len, authority.pub, 0, 0),
                  POPOPX_OK);

        /* Verify guards: NULL anchor and decode-failure pass-through. */
        CHECK_INT(popopx_crl_verify(&c2, crl_buf, crl_len, NULL, 0, 0),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_crl_verify(&c2, crl_buf, 8, authority.pub, 0, 0),
                  POPOPX_ERR_CREDENTIAL);

        /* A torn slot record can be longer than the slot buffer, carry a
         * wrong slot tag or disagree with its own length field. All three
         * fail closed as CORRUPT; the inactive slot is never consulted. */
        {
            static fault_store fs;
            uint8_t junk[PECS_CRL_SLOT_MAX_SIZE + 24];

            fault_store_init(&fs);
            CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf,
                                       crl_len, 0),
                      POPOPX_OK);
            memset(junk, 0, sizeof(junk));
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_A, junk,
                                   sizeof(junk)),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);

            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_A, crl_buf,
                                   crl_len),
                      POPOPX_OK); /* repair, then lay a valid record */
            {
                uint8_t rec8[PECS_CRL_SLOT_MAX_SIZE];
                size_t rec8_len = 0;

                fault_store_init(&fs);
                CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf,
                                           crl_len, 0),
                          POPOPX_OK);
                CHECK_INT(fs.api.read(fs.api.ctx, PECS_STORE_KEY_CRL_A, rec8,
                                      sizeof(rec8), &rec8_len),
                          POPOPX_OK);
                rec8[3] = PECS_CRL_SLOT_B; /* slot tag mismatch */
                CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_A, rec8,
                                       rec8_len),
                          POPOPX_OK);
                valid = 7;
                CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                          &parsed, &valid),
                          POPOPX_ERR_CORRUPT);
                CHECK_INT(valid, 0);
                rec8[3] = PECS_CRL_SLOT_A;
                rec8[8] = (uint8_t)(rec8[8] + 1); /* length disagreement */
                CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_A, rec8,
                                       rec8_len),
                          POPOPX_OK);
                valid = 7;
                CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                          &parsed, &valid),
                          POPOPX_ERR_CORRUPT);
                CHECK_INT(valid, 0);
            }
        }

        /* A commit marker that is oversized or names an impossible slot is a
         * torn write, not a pointer to the other slot. */
        {
            static fault_store fs;
            uint8_t junk[PECS_CRL_COMMIT_SIZE + 4];
            uint8_t mark[PECS_CRL_COMMIT_SIZE];

            fault_store_init(&fs);
            CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf,
                                       crl_len, 0),
                      POPOPX_OK);
            memset(junk, 0, sizeof(junk));
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                   junk, sizeof(junk)),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);
            memset(mark, 0, sizeof(mark));
            mark[0] = PECS_CRL_COMMIT_MAGIC0;
            mark[1] = PECS_CRL_COMMIT_MAGIC1;
            mark[2] = PECS_CRL_COMMIT_VERSION;
            mark[3] = 9; /* neither slot A nor B */
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                   mark, sizeof(mark)),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);
        }

        /* Migration with a backend that cannot erase: the cleared legacy
         * keys are best effort, the migrated list still becomes active. */
        {
            static fault_store fs;
            popopx_storage noerase;
            uint8_t epoch4[4];

            fault_store_init(&fs);
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL, crl_buf,
                                   crl_len),
                      POPOPX_OK);
            st32le(epoch4, 11);
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                   epoch4, sizeof(epoch4)),
                      POPOPX_OK);
            noerase = fs.api;
            noerase.erase = NULL;
            valid = 0;
            CHECK_INT(popopx_crl_load(&noerase, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_OK);
            CHECK_INT(valid, 1);
            CHECK_INT(parsed.epoch, 11);
        }

        /* Legacy blob shapes: oversized maps through BUFFER; a correctly
         * encoded list from the wrong issuer is an integrity failure that
         * maps through the anchor check. */
        {
            static fault_store fs;
            popopx_crl badcrl;
            uint8_t junk[PECS_CRL_MAX_SIZE + 40];
            uint8_t bad[PECS_CRL_MAX_SIZE];
            size_t bad_len = 0;

            memset(junk, 0, sizeof(junk));
            fault_store_init(&fs);
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL, junk,
                                   sizeof(junk)),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0,
                                      &parsed, &valid),
                      POPOPX_OK);
            CHECK_INT(valid, 0);

            build_crl(&badcrl, 11, 1000, 0, &victim, 5, &other);
            popopx_signer_software(&mallory_signer, &mallory);
            CHECK_INT(popopx_crl_sign(&badcrl, &mallory_signer, bad,
                                      sizeof(bad), &bad_len),
                      POPOPX_OK);
            fault_store_init(&fs);
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL, bad,
                                   bad_len),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 1,
                                      &parsed, &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);
            valid = 7;
            CHECK_INT(popopx_crl_load(&fs.api, authority.pub, 0, 0, 0,
                                      &parsed, &valid),
                      POPOPX_OK);
            CHECK_INT(valid, 0);
        }

        /* Store-side guards: a bad list never reaches the backend, a
         * malformed legacy epoch is CORRUPT, and a failing erase in
         * store_clear is IO. */
        {
            static fault_store fs;
            uint8_t epoch8[8];
            size_t probe_len = 0;

            fault_store_init(&fs);
            CHECK_INT(popopx_crl_store(&fs.api, mallory.pub, crl_buf, crl_len,
                                       0),
                      POPOPX_ERR_CREDENTIAL);
            CHECK_INT(fs.api.read(fs.api.ctx, PECS_STORE_KEY_CRL_COMMIT,
                                  epoch8, sizeof(epoch8), &probe_len),
                      POPOPX_ERR_NOTFOUND);
            memset(epoch8, 0, sizeof(epoch8));
            CHECK_INT(fs.api.write(fs.api.ctx, PECS_STORE_KEY_CRL_EPOCH,
                                   epoch8, sizeof(epoch8)),
                      POPOPX_OK);
            CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf,
                                       crl_len, 0),
                      POPOPX_ERR_CORRUPT);

            fault_store_init(&fs);
            CHECK_INT(popopx_crl_store(&fs.api, authority.pub, crl_buf,
                                       crl_len, 0),
                      POPOPX_OK);
            fs_arm(&fs, PECS_STORE_KEY_CRL_A, FS_OP_ERASE, 0, POPOPX_ERR_IO);
            CHECK_INT(popopx_crl_store_clear(&fs.api), POPOPX_ERR_IO);
            fs_arm(&fs, NULL, -1, -1, 0);
        }

        /* A committed list verified under the wrong anchor is CORRUPT at
         * load time, not a silent success or a NOTFOUND. */
        {
            popopx_memstore store_m;
            popopx_storage sm;

            popopx_memstore_init(&store_m, &sm);
            CHECK_INT(popopx_crl_store(&sm, authority.pub, crl_buf, crl_len,
                                       0),
                      POPOPX_OK);
            valid = 7;
            CHECK_INT(popopx_crl_load(&sm, mallory.pub, 0, 0, 1, &parsed,
                                      &valid),
                      POPOPX_ERR_CORRUPT);
            CHECK_INT(valid, 0);
            valid = 7;
            CHECK_INT(popopx_crl_load(&sm, mallory.pub, 0, 0, 0, &parsed,
                                      &valid),
                      POPOPX_OK);
            CHECK_INT(valid, 0);
        }
    }

    (void)mallory;
    return test_report("test_revocation");
}

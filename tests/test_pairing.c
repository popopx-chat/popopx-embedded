/*
 * PECS v1.1 - dynamic pairing tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "popopx/pecs_pairing.h"
#include "test_util.h"

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

static void make_offer(popopx_pair_offer *offer, const popopx_signer *signer,
                       uint8_t tag, int64_t not_after)
{
    uint8_t nonce[PECS_PAIR_NONCE_LEN];
    uint8_t buf[PECS_PAIR_OFFER_LEN];
    int i;

    for (i = 0; i < PECS_PAIR_NONCE_LEN; i++)
        nonce[i] = (uint8_t)(tag + i);
    CHECK_INT(popopx_pair_offer_create(offer, signer, nonce, not_after, buf),
              POPOPX_OK);
}

typedef struct fault_store {
    popopx_memstore mem;
    popopx_storage inner;
    popopx_storage outer;
    int fail_read;
    int fail_write;
} fault_store;

static int fs_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                   size_t *len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs->fail_read)
        return fs->fail_read;
    return fs->inner.read(fs->inner.ctx, key, buf, cap, len);
}

static int fs_write(void *ctx, const char *key, const uint8_t *buf, size_t len)
{
    fault_store *fs = (fault_store *)ctx;

    if (fs->fail_write)
        return fs->fail_write;
    return fs->inner.write(fs->inner.ctx, key, buf, len);
}

static int fs_erase(void *ctx, const char *key)
{
    fault_store *fs = (fault_store *)ctx;

    return fs->inner.erase(fs->inner.ctx, key);
}

static void fault_store_init(fault_store *fs)
{
    memset(fs, 0, sizeof(*fs));
    popopx_memstore_init(&fs->mem, &fs->inner);
    fs->outer.read = fs_read;
    fs->outer.write = fs_write;
    fs->outer.erase = fs_erase;
    fs->outer.ctx = fs;
}

static void run_flow(popopx_pairing *device_pair, popopx_signer *device_signer,
                     popopx_signer *phone_signer, const popopx_identity *phone,
                     char *offer_uri, size_t offer_cap, char *cred_uri,
                     size_t cred_cap, popopx_credential *cred,
                     uint8_t *cred_buf, size_t *cred_len)
{
    popopx_pair_offer offer;
    popopx_pairing phone_pair;

    popopx_pairing_init(device_pair);
    popopx_pairing_init(&phone_pair);

    CHECK_INT(popopx_pairing_begin(device_pair, device_signer, NULL, 0, 0,
                                   offer_uri, offer_cap),
              POPOPX_OK);
    CHECK(strncmp(offer_uri, PECS_PAIR_URI_PREFIX,
                  strlen(PECS_PAIR_URI_PREFIX)) == 0);
    CHECK_INT(popopx_pair_offer_from_uri(&offer, offer_uri, 0), POPOPX_OK);
    CHECK_INT(popopx_pairing_accept(&phone_pair, &offer, 0), POPOPX_OK);

    memset(cred, 0, sizeof(*cred));
    memcpy(cred->subject, offer.peer_pub, 32);
    cred->capabilities = PECS_CAP_MESSAGE | PECS_CAP_PAIR;
    cred->serial = 1;
    cred->label_len = 5;
    memcpy(cred->label, "phone", 5);

    CHECK_INT(popopx_pairing_respond(&phone_pair, phone_signer, cred,
                                     cred_uri, cred_cap),
              POPOPX_OK);
    CHECK(strncmp(cred_uri, PECS_PAIR_CRED_PREFIX,
                  strlen(PECS_PAIR_CRED_PREFIX)) == 0);
    CHECK_INT(popopx_pair_cred_from_uri(cred, cred_uri), POPOPX_OK);
    CHECK_INT(popopx_credential_encode(cred, cred_buf, PECS_CRED_MAX_SIZE,
                                       cred_len),
              POPOPX_OK);
    CHECK(memcmp(cred->issuer, phone->pub, 32) == 0);
}

int main(void)
{
    popopx_identity device, phone, mallory, stranger;
    popopx_signer device_signer, phone_signer;
    popopx_pair_offer offer;
    popopx_pairing device_pair;
    popopx_credential cred;
    uint8_t offer_buf[PECS_PAIR_OFFER_LEN];
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    uint8_t nonce[PECS_PAIR_NONCE_LEN];
    size_t cred_len = 0;
    char offer_uri[PECS_PAIR_URI_MAX];
    char cred_uri[PECS_PAIR_URI_MAX];
    int i;

    test_pal_install();
    make_identity(&device, 0x00);
    make_identity(&phone, 0x40);
    make_identity(&mallory, 0x80);
    make_identity(&stranger, 0xc0);
    popopx_signer_software(&device_signer, &device);
    popopx_signer_software(&phone_signer, &phone);

    for (i = 0; i < PECS_PAIR_NONCE_LEN; i++)
        nonce[i] = (uint8_t)(0xa0 + i);
    CHECK_INT(popopx_pair_offer_create(&offer, &device_signer, nonce, 2000,
                                       offer_buf),
              POPOPX_OK);
    CHECK_INT(offer_buf[0], PECS_PAIR_MAGIC);
    CHECK(memcmp(offer_buf + 1, device.pub, 32) == 0);
    CHECK_INT(popopx_pair_offer_decode(&offer, offer_buf, sizeof(offer_buf),
                                       1500),
              POPOPX_OK);
    CHECK(memcmp(offer.nonce, nonce, sizeof(nonce)) == 0);
    CHECK_INT(offer.not_after, 2000);
    CHECK_INT(popopx_pair_offer_decode(&offer, offer_buf, sizeof(offer_buf),
                                       2001),
              POPOPX_ERR_TIME);
    CHECK_INT(popopx_pair_offer_decode(&offer, offer_buf, sizeof(offer_buf),
                                       0),
              POPOPX_OK);

    {
        popopx_pair_offer tampered;

        offer_buf[PECS_PAIR_SIGNED_LEN] ^= 0x01;
        CHECK_INT(popopx_pair_offer_decode(&tampered, offer_buf,
                                           sizeof(offer_buf), 1500),
                  POPOPX_ERR_CREDENTIAL);
        offer_buf[PECS_PAIR_SIGNED_LEN] ^= 0x01;
        CHECK_INT(popopx_pair_offer_decode(&tampered, offer_buf,
                                           sizeof(offer_buf) - 1, 0),
                  POPOPX_ERR_CREDENTIAL);
    }

    CHECK_INT(popopx_pair_offer_uri(&offer, offer_uri, sizeof(offer_uri)),
              POPOPX_OK);
    CHECK(strlen(offer_uri) > strlen(PECS_PAIR_URI_PREFIX));
    CHECK_INT(popopx_pair_offer_from_uri(&offer, offer_uri, 1500),
              POPOPX_OK);
    offer_uri[strlen(offer_uri) - 2] = '!';
    CHECK_INT(popopx_pair_offer_from_uri(&offer, offer_uri, 0),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_pair_offer_from_uri(&offer, "popopx://nope", 0),
              POPOPX_ERR_ARG);

    /* Full three-message exchange. */
    run_flow(&device_pair, &device_signer, &phone_signer, &phone, offer_uri,
             sizeof(offer_uri), cred_uri, sizeof(cred_uri), &cred, cred_buf,
             &cred_len);
    CHECK_INT(popopx_pairing_complete(&device_pair, phone.pub, cred_buf,
                                      cred_len, 0),
              POPOPX_OK);
    CHECK_INT(device_pair.state, POPOPX_PAIR_ACTIVE);
    CHECK(memcmp(device_pair.credential.subject, device.pub, 32) == 0);

    /* Same credential must not complete against a different anchor. */
    {
        popopx_pairing again;

        run_flow(&again, &device_signer, &phone_signer, &phone, offer_uri,
                 sizeof(offer_uri), cred_uri, sizeof(cred_uri), &cred,
                 cred_buf, &cred_len);
        CHECK_INT(popopx_pairing_complete(&again, mallory.pub, cred_buf,
                                          cred_len, 0),
                  POPOPX_ERR_CREDENTIAL);
        CHECK_INT(again.state, POPOPX_PAIR_FAILED);
    }

    /* Responding for the wrong subject is refused before signing. */
    {
        popopx_pairing phone_pair;

        popopx_pairing_init(&phone_pair);
        CHECK_INT(popopx_pair_offer_create(&offer, &device_signer, nonce, 0,
                                           offer_buf),
                  POPOPX_OK);
        CHECK_INT(popopx_pairing_accept(&phone_pair, &offer, 0), POPOPX_OK);
        memset(&cred, 0, sizeof(cred));
        memcpy(cred.subject, stranger.pub, 32);
        CHECK_INT(popopx_pairing_respond(&phone_pair, &phone_signer, &cred,
                                         cred_uri, sizeof(cred_uri)),
                  POPOPX_ERR_CREDENTIAL);
        CHECK_INT(phone_pair.state, POPOPX_PAIR_FAILED);
    }

    /* State machine guards. */
    CHECK_INT(popopx_pairing_begin(&device_pair, &device_signer, NULL, 0, 0,
                                   offer_uri, sizeof(offer_uri)),
              POPOPX_ERR_STATE);
    {
        popopx_pairing idle;

        popopx_pairing_init(&idle);
        CHECK_INT(popopx_pairing_respond(&idle, &phone_signer, &cred, cred_uri,
                                         sizeof(cred_uri)),
                  POPOPX_ERR_STATE);
    }

    /* Credential URI rejects a foreign prefix and trailing garbage. */
    CHECK_INT(popopx_pair_cred_from_uri(&cred, "popopx://pair?v=1&d=AAAA"),
              POPOPX_ERR_ARG);

    /* Replay matrix. */
    {
        popopx_pairing stale;
        popopx_pairing p1, p2;
        popopx_pair_offer o1, o2;
        char uri_a[PECS_PAIR_URI_MAX], uri_b[PECS_PAIR_URI_MAX];

        /* A stale offer is refused at accept time. */
        popopx_pairing_init(&stale);
        CHECK_INT(popopx_pair_offer_create(&offer, &device_signer, nonce,
                                           2000, offer_buf),
                  POPOPX_OK);
        CHECK_INT(popopx_pairing_accept(&stale, &offer, 2001),
                  POPOPX_ERR_TIME);
        CHECK_INT(stale.state, POPOPX_PAIR_FAILED);

        /* A credential issued for another device must not complete this
         * pairing even though the anchor signature is valid. */
        {
            popopx_pairing other;
            popopx_signer stranger_signer;

            popopx_signer_software(&stranger_signer, &stranger);
            popopx_pairing_init(&other);
            CHECK_INT(popopx_pairing_begin(&other, &stranger_signer, NULL, 0,
                                           0, uri_a, sizeof(uri_a)),
                      POPOPX_OK);
            /* cred_buf holds the credential issued to `device` above. */
            CHECK_INT(popopx_pairing_complete(&other, phone.pub, cred_buf,
                                              cred_len, 0),
                      POPOPX_ERR_CREDENTIAL);
            CHECK_INT(other.state, POPOPX_PAIR_FAILED);
        }

        /* A completed pairing is terminal: replaying the same credential
         * is a state error, not a second success. */
        CHECK_INT(popopx_pairing_complete(&device_pair, phone.pub, cred_buf,
                                          cred_len, 0),
                  POPOPX_ERR_STATE);

        /* Fresh offers use fresh nonces. */
        popopx_pairing_init(&p1);
        popopx_pairing_init(&p2);
        CHECK_INT(popopx_pairing_begin(&p1, &device_signer, NULL, 0, 0, uri_a,
                                       sizeof(uri_a)),
                  POPOPX_OK);
        CHECK_INT(popopx_pairing_begin(&p2, &device_signer, NULL, 0, 0, uri_b,
                                       sizeof(uri_b)),
                  POPOPX_OK);
        CHECK_INT(popopx_pair_offer_from_uri(&o1, uri_a, 0), POPOPX_OK);
        CHECK_INT(popopx_pair_offer_from_uri(&o2, uri_b, 0), POPOPX_OK);
        CHECK(memcmp(o1.nonce, o2.nonce, PECS_PAIR_NONCE_LEN) != 0);
    }

    /* ---- v1.2.1 consumed-challenge persistence ------------------------- */
    {
        popopx_memstore mem;
        popopx_storage st;
        popopx_pairing phone_pair;
        popopx_pair_offer o1, o2, o3;
        popopx_pair_binding b1, b2, b3;
        int i;

        popopx_memstore_init(&mem, &st);
        make_offer(&o1, &device_signer, 0x10, 0);
        make_offer(&o2, &device_signer, 0x10, 5000); /* same nonce, new tag */
        make_offer(&o3, &device_signer, 0x50, 0);

        /* Binding derivation is deterministic and field-sensitive. */
        CHECK_INT(popopx_pair_binding_init(&b1, &o1), POPOPX_OK);
        CHECK_INT(popopx_pair_binding_init(&b2, &o2), POPOPX_OK);
        CHECK_INT(popopx_pair_binding_init(&b3, &o3), POPOPX_OK);
        {
            popopx_pair_binding again;

            CHECK_INT(popopx_pair_binding_init(&again, &o1), POPOPX_OK);
            CHECK(memcmp(again.pairing_id, b1.pairing_id, 32) == 0);
            CHECK(memcmp(again.offer_nonce_hash, b1.offer_nonce_hash, 32) ==
                  0);
        }
        CHECK(memcmp(b1.pairing_id, b2.pairing_id, 32) != 0);
        CHECK(memcmp(b1.offer_nonce_hash, b2.offer_nonce_hash, 32) == 0);
        CHECK(memcmp(b1.pairing_id, b3.pairing_id, 32) != 0);
        CHECK(memcmp(b1.offer_nonce_hash, b3.offer_nonce_hash, 32) != 0);

        /* Replay across a simulated reboot: a fresh context over the same
         * backend still refuses the consumed offer. */
        CHECK_INT(popopx_pairing_init_store(&phone_pair, &st), POPOPX_OK);
        CHECK_INT(popopx_pair_used_check(&st, &o1), POPOPX_OK);
        CHECK_INT(popopx_pairing_accept(&phone_pair, &o1, 0), POPOPX_OK);
        CHECK_INT(phone_pair.state, POPOPX_PAIR_OFFERED);
        CHECK_INT(popopx_pair_used_check(&st, &o1), POPOPX_ERR_REPLAY);
        {
            popopx_pairing rebooted;

            CHECK_INT(popopx_pairing_init_store(&rebooted, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&rebooted, &o1, 0),
                      POPOPX_ERR_REPLAY);
            CHECK_INT(rebooted.state, POPOPX_PAIR_FAILED);
        }

        /* The same nonce re-signed with a new window is refused too: the
         * nonce is the one-time challenge, not the exact byte blob. */
        {
            popopx_pairing p;

            CHECK_INT(popopx_pairing_init_store(&p, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o2, 0), POPOPX_ERR_REPLAY);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);
        }

        /* attach_store after a plain init behaves the same. */
        {
            popopx_pairing p;

            popopx_pairing_init(&p);
            CHECK_INT(popopx_pairing_attach_store(&p, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o3, 0), POPOPX_OK);
        }

        /* reset empties the ring and is idempotent. */
        CHECK_INT(popopx_pair_used_reset(&st), POPOPX_OK);
        CHECK_INT(popopx_pair_used_reset(&st), POPOPX_OK);
        CHECK_INT(popopx_pair_used_check(&st, &o1), POPOPX_OK);
        {
            popopx_pairing p;

            CHECK_INT(popopx_pairing_init_store(&p, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_OK);
        }

        /* Ring eviction: only the last PECS_PAIR_REPLAY_SLOTS challenges
         * are remembered. */
        {
            popopx_pair_offer first, probe;

            CHECK_INT(popopx_pair_used_reset(&st), POPOPX_OK);
            make_offer(&first, &device_signer, 0x20, 0);
            CHECK_INT(popopx_pair_used_consume(&st, &first), POPOPX_OK);
            for (i = 1; i <= PECS_PAIR_REPLAY_SLOTS; i++) {
                make_offer(&probe, &device_signer, (uint8_t)(0x20 + 4 * i),
                           0);
                CHECK_INT(popopx_pair_used_consume(&st, &probe), POPOPX_OK);
            }
            CHECK_INT(popopx_pair_used_check(&st, &first), POPOPX_OK);
            CHECK_INT(popopx_pair_used_check(&st, &probe), POPOPX_ERR_REPLAY);
            CHECK_INT(popopx_pair_used_consume(&st, &probe),
                      POPOPX_ERR_REPLAY);
        }

        /* A corrupt record fails closed: no offer is adopted on top of it. */
        {
            popopx_pairing p;
            uint8_t junk[7] = {0};
            uint8_t rec[PECS_PAIR_USED_RECORD_LEN];
            size_t rec_len = 0;

            CHECK_INT(st.write(st.ctx, PECS_STORE_KEY_PAIR_USED, junk,
                               sizeof(junk)),
                      POPOPX_OK);
            CHECK_INT(popopx_pairing_init_store(&p, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o3, 0), POPOPX_ERR_CORRUPT);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);

            /* CRC corruption of a well-formed record is corrupt as well. */
            CHECK_INT(popopx_pair_used_reset(&st), POPOPX_OK);
            CHECK_INT(popopx_pair_used_consume(&st, &o1), POPOPX_OK);
            CHECK_INT(st.read(st.ctx, PECS_STORE_KEY_PAIR_USED, rec,
                              sizeof(rec), &rec_len),
                      POPOPX_OK);
            CHECK_INT((int)rec_len, PECS_PAIR_USED_RECORD_LEN);
            rec[PECS_PAIR_USED_HEADER_LEN] ^= 0x01;
            CHECK_INT(st.write(st.ctx, PECS_STORE_KEY_PAIR_USED, rec,
                               sizeof(rec)),
                      POPOPX_OK);
            CHECK_INT(popopx_pair_used_check(&st, &o2), POPOPX_ERR_CORRUPT);
            CHECK_INT(popopx_pairing_init_store(&p, &st), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o2, 0), POPOPX_ERR_CORRUPT);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);
        }

        /* Persist-before-OK: a backend that cannot write must never report
         * an adopted offer. */
        {
            static fault_store fs;
            popopx_pairing p;

            fault_store_init(&fs);
            fs.fail_write = POPOPX_ERR_IO;
            CHECK_INT(popopx_pairing_init_store(&p, &fs.outer), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_ERR_IO);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);

            fs.fail_write = POPOPX_ERR_FULL;
            CHECK_INT(popopx_pairing_init_store(&p, &fs.outer), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_ERR_FULL);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);

            /* Read failures surface as IO, not as replay success. */
            fs.fail_write = 0;
            fs.fail_read = POPOPX_ERR_IO;
            CHECK_INT(popopx_pairing_init_store(&p, &fs.outer), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_ERR_IO);
            CHECK_INT(p.state, POPOPX_PAIR_FAILED);

            /* Recovery: once the backend works, the same offer is accepted
             * and remembered. */
            fs.fail_read = 0;
            CHECK_INT(popopx_pairing_init_store(&p, &fs.outer), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_OK);
            CHECK_INT(popopx_pairing_init_store(&p, &fs.outer), POPOPX_OK);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_ERR_REPLAY);
        }

        /* NULL store keeps the v1 behaviour: no persistence, no refusal. */
        {
            popopx_pairing p;

            popopx_pairing_init(&p);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_OK);
            popopx_pairing_init(&p);
            CHECK_INT(popopx_pairing_accept(&p, &o1, 0), POPOPX_OK);
        }

        /* Argument guards. */
        CHECK_INT(popopx_pair_used_check(NULL, &o1), POPOPX_ERR_ARG);
        CHECK_INT(popopx_pair_used_consume(NULL, &o1), POPOPX_ERR_ARG);
        CHECK_INT(popopx_pair_used_reset(NULL), POPOPX_ERR_ARG);
        CHECK_INT(popopx_pair_binding_init(NULL, &o1), POPOPX_ERR_ARG);
    }

    return test_report("test_pairing");
}

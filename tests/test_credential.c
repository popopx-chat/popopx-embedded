/*
 * PECS v1.0 - credential issue/verify/tamper tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

/* Signer adapter that can fail its pubkey hook or sign the wrong bytes. */
typedef struct cred_bad_signer {
    popopx_identity id;
    int pub_fail;
    int lie;
} cred_bad_signer;

static int cbs_pub(void *ctx, uint8_t ed_pub[32])
{
    cred_bad_signer *b = (cred_bad_signer *)ctx;

    if (b->pub_fail)
        return POPOPX_ERR_CRYPTO;
    memcpy(ed_pub, b->id.pub, 32);
    return POPOPX_OK;
}

static int cbs_sign(void *ctx, const void *msg, size_t len, uint8_t sig[64])
{
    cred_bad_signer *b = (cred_bad_signer *)ctx;
    static const uint8_t wrong[] = "other-bytes";

    if (b->lie)
        return popopx_ed25519_sign(sig, b->id.seed, wrong, sizeof(wrong));
    return popopx_ed25519_sign(sig, b->id.seed, msg, len);
}

int main(void)
{
    popopx_identity alice, bob, mallory;
    popopx_credential cred, dec;
    uint8_t buf[PECS_CRED_MAX_SIZE];
    uint8_t big[PECS_CRED_MAX_SIZE + 8];
    size_t len = 0;
    int i;

    test_pal_install();
    make_identity(&alice, 0x00);
    make_identity(&bob, 0x40);
    make_identity(&mallory, 0x80);

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, alice.pub, 32);
    cred.capabilities = (uint16_t)(PECS_CAP_MESSAGE | PECS_CAP_PAIR);
    cred.serial = 42;
    cred.not_before = 1000;
    cred.not_after = 2000;
    cred.label_len = 8;
    memcpy(cred.label, "home-hub", 8);

    CHECK_INT(popopx_credential_issue(&alice, &cred, buf, sizeof(buf), &len),
              0);
    CHECK_INT((int)len, PECS_CRED_HEADER_SIZE + 8 + 64);
    CHECK_INT(cred.flags & PECS_CRED_FLAG_SELF_ISSUED,
              PECS_CRED_FLAG_SELF_ISSUED);

    CHECK_INT(popopx_credential_decode(&dec, buf, len), 0);
    CHECK_INT(dec.serial, 42);
    CHECK_INT(dec.not_before, 1000);
    CHECK_INT(dec.not_after, 2000);
    CHECK_INT(dec.label_len, 8);
    CHECK(memcmp(dec.label, "home-hub", 8) == 0);
    CHECK(memcmp(dec.issuer, alice.pub, 32) == 0);

    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 1500), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 1000), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 2000), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 999), POPOPX_ERR_TIME);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 2001), POPOPX_ERR_TIME);

    CHECK_INT(popopx_credential_has_cap(&dec, PECS_CAP_MESSAGE), 1);
    CHECK_INT(popopx_credential_has_cap(&dec,
                                        PECS_CAP_MESSAGE | PECS_CAP_PAIR),
              1);
    CHECK_INT(popopx_credential_has_cap(&dec, PECS_CAP_ROUTE), 0);
    CHECK_INT(popopx_credential_has_cap(&dec,
                                        PECS_CAP_MESSAGE | PECS_CAP_ROUTE),
              0);

    /* Tampering with capabilities or label must invalidate the signature. */
    memcpy(big, buf, len);
    big[4] ^= 0x02;
    CHECK_INT(popopx_credential_verify(&dec, big, len, alice.pub, 1500),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[PECS_CRED_HEADER_SIZE] ^= 0x01;
    CHECK_INT(popopx_credential_verify(&dec, big, len, alice.pub, 1500),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[len - 1] ^= 0x80;
    CHECK_INT(popopx_credential_verify(&dec, big, len, alice.pub, 1500),
              POPOPX_ERR_CREDENTIAL);

    /* Structural rejections. */
    CHECK_INT(popopx_credential_decode(&dec, buf, len - 1),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[0] = 'X';
    CHECK_INT(popopx_credential_decode(&dec, big, len),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[2] = 2;
    CHECK_INT(popopx_credential_decode(&dec, big, len),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[96] = PECS_CRED_MAX_LABEL + 1;
    CHECK_INT(popopx_credential_decode(&dec, big, len),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[len] = 0;
    CHECK_INT(popopx_credential_decode(&dec, big, len + 1),
              POPOPX_ERR_CREDENTIAL);

    CHECK_INT(popopx_credential_issue(&alice, &cred, buf, 10, &len),
              POPOPX_ERR_BUFFER);

    /* Delegation: alice grants bob ROUTE; SELF_ISSUED must be cleared. */
    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, bob.pub, 32);
    cred.capabilities = PECS_CAP_ROUTE | PECS_CAP_RELAY;
    cred.serial = 7;
    cred.not_before = 0;
    cred.not_after = 0; /* no expiry */
    cred.label_len = 4;
    memcpy(cred.label, "relay", 4);
    cred.flags = PECS_CRED_FLAG_SELF_ISSUED; /* must be cleared by issue */
    CHECK_INT(popopx_credential_issue(&alice, &cred, buf, sizeof(buf), &len),
              0);
    CHECK_INT(cred.flags & PECS_CRED_FLAG_SELF_ISSUED, 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 123456789), 0);
    CHECK(memcmp(dec.issuer, alice.pub, 32) == 0);
    CHECK(memcmp(dec.subject, bob.pub, 32) == 0);
    CHECK_INT(popopx_credential_has_cap(&dec, PECS_CAP_RELAY), 1);
    CHECK_INT(popopx_credential_has_cap(&dec, PECS_CAP_PAIR), 0);

    /* A credential signed by the wrong key must fail verification. */
    CHECK_INT(popopx_credential_issue(&mallory, &cred, buf, sizeof(buf),
                                      &len),
              0);
    CHECK_INT(popopx_ed25519_verify(dec.issuer, buf, PECS_CRED_HEADER_SIZE + 4,
                                    buf + PECS_CRED_HEADER_SIZE + 4),
              POPOPX_ERR_AUTH);

    /* Encoding roundtrip reproduces the original bytes. */
    CHECK_INT(popopx_credential_decode(&dec, buf, len), 0);
    {
        uint8_t re[PECS_CRED_MAX_SIZE];
        size_t re_len = 0;

        CHECK_INT(popopx_credential_encode(&dec, re, sizeof(re), &re_len), 0);
        CHECK_INT((int)re_len, (int)len);
        CHECK(memcmp(re, buf, len) == 0);
    }

    /* v1.1: verification is anchored. */
    {
        popopx_signer bob_signer, alice_signer;
        popopx_identity carol;
        popopx_credential parent, child;
        uint8_t pbuf[PECS_CRED_MAX_SIZE], cbuf[PECS_CRED_MAX_SIZE];
        size_t plen = 0, clen = 0;

        make_identity(&carol, 0xc0);
        popopx_signer_software(&bob_signer, &bob);
        popopx_signer_software(&alice_signer, &alice);

        memset(&cred, 0, sizeof(cred));
        memcpy(cred.subject, bob.pub, 32);
        cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        cred.serial = 9;
        cred.label_len = 3;
        memcpy(cred.label, "kid", 3);
        CHECK_INT(popopx_credential_issue(&alice, &cred, buf, sizeof(buf),
                                          &len),
                  0);
        CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 0), 0);
        CHECK_INT(popopx_credential_verify(&dec, buf, len, bob.pub, 0),
                  POPOPX_ERR_CREDENTIAL);
        CHECK_INT(popopx_credential_verify(&dec, buf, len, NULL, 0),
                  POPOPX_ERR_ARG);

        /* issuer == subject is only legal with the SELF_ISSUED flag. */
        memset(&cred, 0, sizeof(cred));
        memcpy(cred.subject, alice.pub, 32);
        cred.capabilities = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_credential_issue(&alice, &cred, buf, sizeof(buf),
                                          &len),
                  0);
        CHECK_INT(buf[3] & PECS_CRED_FLAG_SELF_ISSUED, 1);
        CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 0), 0);
        buf[3] &= (uint8_t)~PECS_CRED_FLAG_SELF_ISSUED;
        CHECK_INT(popopx_ed25519_sign(dec.signature, alice.seed, buf,
                                      PECS_CRED_HEADER_SIZE),
                  0);
        memcpy(buf + PECS_CRED_HEADER_SIZE, dec.signature, 64);
        CHECK_INT(popopx_credential_verify(&dec, buf, len, alice.pub, 0),
                  POPOPX_ERR_CREDENTIAL);

        /* Delegated issuance: bob signs for alice's namespace with
         * attenuation enforced by the SDK. */
        memset(&parent, 0, sizeof(parent));
        memcpy(parent.subject, bob.pub, 32);
        parent.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        parent.serial = 50;
        parent.label_len = 6;
        memcpy(parent.label, "parent", 6);
        CHECK_INT(popopx_credential_issue(&alice, &parent, pbuf, sizeof(pbuf),
                                          &plen),
                  0);

        memset(&child, 0, sizeof(child));
        memcpy(child.subject, carol.pub, 32);
        child.capabilities = PECS_CAP_MESSAGE;
        child.serial = 51;
        child.label_len = 5;
        memcpy(child.label, "child", 5);
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  0);
        CHECK_INT(popopx_credential_verify(&dec, cbuf, clen, bob.pub, 0), 0);
        CHECK(memcmp(dec.issuer, bob.pub, 32) == 0);
        CHECK(memcmp(dec.subject, carol.pub, 32) == 0);
        CHECK_INT(popopx_credential_has_cap(&dec, PECS_CAP_ROUTE), 0);
        CHECK_INT(popopx_credential_permits(&dec, PECS_CAP_MESSAGE,
                                            PECS_CAP_MESSAGE),
                  1);
        CHECK_INT(popopx_credential_permits(&dec, PECS_CAP_ROUTE,
                                            PECS_CAP_MESSAGE | PECS_CAP_ROUTE),
                  0);
        CHECK_INT(popopx_credential_effective_caps(&dec, PECS_CAP_ROUTE),
                  0);

        child.capabilities = PECS_CAP_RELAY;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_CREDENTIAL);
        child.capabilities = PECS_CAP_MESSAGE;
        child.not_before = parent.not_before - 1;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_TIME);
        child.not_before = 0;
        CHECK_INT(popopx_credential_issue_delegated(&alice_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_CREDENTIAL);

        /* Two-layer authorization: the local policy can only narrow. */
        memset(&cred, 0, sizeof(cred));
        memcpy(cred.subject, carol.pub, 32);
        cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        CHECK_INT(popopx_credential_issue(&alice, &cred, buf, sizeof(buf),
                                          &len),
                  0);
        CHECK_INT(popopx_credential_effective_caps(&cred, PECS_CAP_MESSAGE),
                  PECS_CAP_MESSAGE);
        CHECK_INT(popopx_credential_permits(&cred, PECS_CAP_MESSAGE,
                                            PECS_CAP_MESSAGE),
                  1);
        CHECK_INT(popopx_credential_permits(&cred, PECS_CAP_ROUTE,
                                            PECS_CAP_MESSAGE),
                  0);
    }

    /* v1.2: full delegation-chain verification. */
    {
        popopx_signer alice_signer, bob_signer;
        popopx_identity dave;
        popopx_credential parent, child, evil, leaf;
        popopx_time_info info;
        uint8_t pbuf[PECS_CRED_MAX_SIZE], cbuf[PECS_CRED_MAX_SIZE];
        uint8_t ebuf[PECS_CRED_MAX_SIZE];
        size_t plen = 0, clen = 0, elen = 0;
        const uint8_t *chain[PECS_CRED_MAX_CHAIN];
        size_t lens[PECS_CRED_MAX_CHAIN];

        make_identity(&dave, 0xd0);
        popopx_signer_software(&alice_signer, &alice);
        popopx_signer_software(&bob_signer, &bob);

        memset(&parent, 0, sizeof(parent));
        memcpy(parent.subject, bob.pub, 32);
        parent.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        parent.serial = 60;
        parent.not_before = 1024;
        parent.not_after = 2048;
        parent.label_len = 4;
        memcpy(parent.label, "boss", 4);
        CHECK_INT(popopx_credential_issue(&alice, &parent, pbuf,
                                          sizeof(pbuf), &plen),
                  POPOPX_OK);

        memset(&child, 0, sizeof(child));
        memcpy(child.subject, dave.pub, 32);
        child.capabilities = PECS_CAP_MESSAGE;
        child.serial = 61;
        child.not_before = 1100;
        child.not_after = 2000;
        child.label_len = 4;
        memcpy(child.label, "leaf", 4);
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_OK);

        info.now_s = 1500;
        info.trust = POPOPX_TIME_WALL;
        chain[0] = pbuf;
        lens[0] = plen;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                 alice.pub, &info),
                  POPOPX_OK);
        CHECK(memcmp(leaf.subject, bob.pub, 32) == 0);
        chain[1] = cbuf;
        lens[1] = clen;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_OK);
        CHECK(memcmp(leaf.subject, dave.pub, 32) == 0);
        CHECK_INT(leaf.serial, 61);
        CHECK_INT(popopx_credential_verify_chain(NULL, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_OK);

        /* No wall clock: windowed chain links are refused, not extended. */
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, NULL),
                  POPOPX_ERR_TIME);
        info.trust = POPOPX_TIME_UNTRUSTED;
        info.now_s = 1500;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                 alice.pub, &info),
                  POPOPX_ERR_TIME);
        info.trust = POPOPX_TIME_WALL;
        info.now_s = 2100;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_TIME);
        info.now_s = 1500;

        /* Structure and anchoring errors. */
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 0,
                                                 alice.pub, &info),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 5,
                                                 alice.pub, &info),
                  POPOPX_ERR_ARG);
        chain[1] = NULL;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_ARG);
        chain[0] = NULL;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                 alice.pub, &info),
                  POPOPX_ERR_ARG);
        chain[0] = cbuf; /* child first: issuer bob != anchor alice */
        lens[0] = clen;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                 alice.pub, &info),
                  POPOPX_ERR_CREDENTIAL);

        /* A self-issued root is legal only at the root. */
        {
            popopx_credential root;
            uint8_t rbuf[PECS_CRED_MAX_SIZE];
            size_t rlen = 0;

            memset(&root, 0, sizeof(root));
            memcpy(root.subject, alice.pub, 32);
            root.capabilities = PECS_CAP_MESSAGE;
            root.label_len = 4;
            memcpy(root.label, "root", 4);
            CHECK_INT(popopx_credential_issue(&alice, &root, rbuf,
                                              sizeof(rbuf), &rlen),
                      POPOPX_OK);
            chain[0] = rbuf;
            lens[0] = rlen;
            CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                     alice.pub, &info),
                      POPOPX_OK);
        }

        /* Attenuation is re-enforced at verify time: a validly signed child
         * that escalates capabilities, drops the parent's expiry, or starts
         * before the parent is refused. */
        memset(&evil, 0, sizeof(evil));
        memcpy(evil.subject, dave.pub, 32);
        evil.capabilities = PECS_CAP_RELAY; /* parent has no RELAY */
        evil.serial = 62;
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &evil, ebuf,
                                                 sizeof(ebuf), &elen),
                  POPOPX_OK);
        chain[0] = pbuf;
        lens[0] = plen;
        chain[1] = ebuf;
        lens[1] = elen;
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_CREDENTIAL);

        evil.capabilities = PECS_CAP_MESSAGE;
        evil.not_after = 0; /* parent expires; the child would not */
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &evil, ebuf,
                                                 sizeof(ebuf), &elen),
                  POPOPX_OK);
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_TIME);

        evil.not_after = 2000;
        evil.not_before = 1000; /* parent starts at 1024 */
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &evil, ebuf,
                                                 sizeof(ebuf), &elen),
                  POPOPX_OK);
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_TIME);

        /* A self-issued link below the root is refused even when the
         * signature checks out. */
        evil.not_before = 0;
        memcpy(evil.subject, bob.pub, 32);
        CHECK_INT(popopx_credential_issue(&bob, &evil, ebuf, sizeof(ebuf),
                                          &elen),
                  POPOPX_OK);
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 2,
                                                 alice.pub, &info),
                  POPOPX_ERR_CREDENTIAL);
    }

    /* v1.2.2 - encode/decode/issue guards, signer faults, windowed
     * delegation and the verifier's self-issued consistency check. */
    {
        popopx_credential cr, parent, child, leaf;
        popopx_signer alice_signer, bob_signer;
        cred_bad_signer bad;
        popopx_signer bad_signer;
        popopx_identity carol;
        popopx_time_info ti;
        const uint8_t *chain[1];
        size_t lens[1];
        uint8_t pbuf[PECS_CRED_MAX_SIZE], cbuf[PECS_CRED_MAX_SIZE];
        uint8_t sbuf[PECS_CRED_MAX_SIZE];
        uint8_t junk[16];
        size_t plen = 0, clen = 0, slen = 0;

        make_identity(&carol, 0x30);
        popopx_signer_software(&alice_signer, &alice);
        popopx_signer_software(&bob_signer, &bob);

        /* Encode/decode structural guards. */
        memset(&cr, 0, sizeof(cr));
        CHECK_INT(popopx_credential_encode(NULL, buf, sizeof(buf), &len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_encode(&cr, NULL, sizeof(buf), &len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_encode(&cr, buf, 8, &len),
                  POPOPX_ERR_BUFFER);
        cr.label_len = PECS_CRED_MAX_LABEL + 1;
        CHECK_INT(popopx_credential_encode(&cr, buf, sizeof(buf), &len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_decode(NULL, buf, len), POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_decode(&dec, NULL, len), POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_decode(&dec, buf, 10),
                  POPOPX_ERR_CREDENTIAL);
        CHECK_INT(popopx_credential_verify(&dec, buf, 10, alice.pub, 0),
                  POPOPX_ERR_CREDENTIAL);

        /* Issue guards. */
        memset(&cr, 0, sizeof(cr));
        CHECK_INT(popopx_credential_issue(NULL, &cr, buf, sizeof(buf), &len),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_issue(&alice, &cr, NULL, sizeof(buf),
                                          &len),
                  POPOPX_ERR_ARG);
        cr.label_len = PECS_CRED_MAX_LABEL + 1;
        CHECK_INT(popopx_credential_issue(&alice, &cr, buf, sizeof(buf),
                                          &len),
                  POPOPX_ERR_ARG);

        /* issue_signed: guards, a failing pubkey hook, the self-issued flag,
         * an undersized buffer and a lying adapter caught by the self-check. */
        memset(&bad, 0, sizeof(bad));
        bad.id = bob;
        bad_signer.pubkey = cbs_pub;
        bad_signer.sign = cbs_sign;
        bad_signer.ctx = &bad;
        memset(&cr, 0, sizeof(cr));
        memcpy(cr.subject, carol.pub, 32);
        cr.capabilities = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_credential_issue_signed(NULL, &cr, buf, sizeof(buf),
                                                 &len),
                  POPOPX_ERR_ARG);
        {
            popopx_signer empty = {0};

            CHECK_INT(popopx_credential_issue_signed(&empty, &cr, buf,
                                                     sizeof(buf), &len),
                      POPOPX_ERR_ARG);
        }
        bad.pub_fail = 1;
        CHECK_INT(popopx_credential_issue_signed(&bad_signer, &cr, buf,
                                                 sizeof(buf), &len),
                  POPOPX_ERR_CRYPTO);
        bad.pub_fail = 0;
        bad.lie = 1;
        CHECK_INT(popopx_credential_issue_signed(&bad_signer, &cr, buf,
                                                 sizeof(buf), &len),
                  POPOPX_ERR_CREDENTIAL);
        bad.lie = 0;
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &cr, buf, 8,
                                                 &len),
                  POPOPX_ERR_BUFFER);
        memset(&cr, 0, sizeof(cr));
        memcpy(cr.subject, alice.pub, 32);
        cr.capabilities = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_credential_issue_signed(&alice_signer, &cr, buf,
                                                 sizeof(buf), &len),
                  POPOPX_OK);
        CHECK_INT(buf[3] & PECS_CRED_FLAG_SELF_ISSUED, 1);
        CHECK_INT(cr.flags & PECS_CRED_FLAG_SELF_ISSUED, 1);

        /* A SELF_ISSUED claim with issuer != subject is refused even when
         * the signature over that header is genuine. */
        memset(&cr, 0, sizeof(cr));
        cr.version = PECS_CRED_VERSION;
        cr.flags = PECS_CRED_FLAG_SELF_ISSUED;
        cr.capabilities = PECS_CAP_MESSAGE;
        memcpy(cr.issuer, alice.pub, 32);
        memcpy(cr.subject, bob.pub, 32);
        CHECK_INT(popopx_credential_encode(&cr, sbuf, sizeof(sbuf), &slen),
                  POPOPX_OK);
        CHECK_INT(popopx_ed25519_sign(cr.signature, alice.seed, sbuf,
                                      PECS_CRED_HEADER_SIZE),
                  POPOPX_OK);
        memcpy(sbuf + PECS_CRED_HEADER_SIZE, cr.signature, 64);
        CHECK_INT(popopx_credential_verify(&dec, sbuf, slen, alice.pub, 0),
                  POPOPX_ERR_CREDENTIAL);

        /* Delegated issuance: guards, a failing pubkey hook and a child
         * window that would outlive its parent. */
        memset(&parent, 0, sizeof(parent));
        memcpy(parent.subject, bob.pub, 32);
        parent.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        parent.not_after = 1000;
        CHECK_INT(popopx_credential_issue(&alice, &parent, pbuf,
                                          sizeof(pbuf), &plen),
                  POPOPX_OK);
        memset(&child, 0, sizeof(child));
        memcpy(child.subject, carol.pub, 32);
        child.capabilities = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_credential_issue_delegated(NULL, &parent, &child,
                                                    cbuf, sizeof(cbuf),
                                                    &clen),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, NULL,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_ARG);
        child.label_len = PECS_CRED_MAX_LABEL + 1;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_ARG);
        child.label_len = 0;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_TIME); /* child would never expire */
        child.not_after = 1001;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_TIME);
        child.not_after = 1000;
        bad.pub_fail = 1;
        CHECK_INT(popopx_credential_issue_delegated(&bad_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_ERR_CRYPTO);
        bad.pub_fail = 0;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &parent,
                                                    &child, cbuf,
                                                    sizeof(cbuf), &clen),
                  POPOPX_OK);

        /* Chain verification: a chain link that does not decode is a
         * structural error, and the capability predicates are NULL-safe. */
        memset(junk, 0xee, sizeof(junk));
        memset(&ti, 0, sizeof(ti));
        ti.now_s = 500;
        ti.trust = POPOPX_TIME_WALL;
        chain[0] = junk;
        lens[0] = sizeof(junk);
        CHECK_INT(popopx_credential_verify_chain(&leaf, chain, lens, 1,
                                                 alice.pub, &ti),
                  POPOPX_ERR_CREDENTIAL);
        CHECK_INT(popopx_credential_has_cap(NULL, PECS_CAP_MESSAGE), 0);
        CHECK_INT(popopx_credential_effective_caps(NULL, PECS_CAP_MESSAGE),
                  0);
    }

    (void)i;
    return test_report("test_credential");
}

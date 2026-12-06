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

    /* v1.1.1: full delegation-chain verification with attenuation. */
    {
        popopx_identity carol, dave;
        popopx_signer bob_signer, carol_signer, mallory_signer;
        popopx_credential root, mid, leaf;
        popopx_credential_ref chain[3];
        popopx_credential got;
        uint8_t rbuf[PECS_CRED_MAX_SIZE], mbuf[PECS_CRED_MAX_SIZE];
        uint8_t lbuf[PECS_CRED_MAX_SIZE];
        size_t rlen = 0, mlen = 0, llen = 0;

        make_identity(&carol, 0xc0);
        make_identity(&dave, 0xd0);
        popopx_signer_software(&bob_signer, &bob);
        popopx_signer_software(&carol_signer, &carol);
        popopx_signer_software(&mallory_signer, &mallory);

        memset(&root, 0, sizeof(root));
        memcpy(root.subject, bob.pub, 32);
        root.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
        root.serial = 100;
        root.not_before = 1000;
        root.not_after = 2000;
        CHECK_INT(popopx_credential_issue(&alice, &root, rbuf, sizeof(rbuf),
                                          &rlen),
                  0);

        memset(&mid, 0, sizeof(mid));
        memcpy(mid.subject, carol.pub, 32);
        mid.capabilities = PECS_CAP_MESSAGE;
        mid.serial = 101;
        mid.not_before = 1100;
        mid.not_after = 1900;
        CHECK_INT(popopx_credential_issue_delegated(&bob_signer, &root, &mid,
                                                    mbuf, sizeof(mbuf), &mlen),
                  0);

        memset(&leaf, 0, sizeof(leaf));
        memcpy(leaf.subject, dave.pub, 32);
        leaf.capabilities = PECS_CAP_MESSAGE;
        leaf.serial = 102;
        leaf.not_before = 1200;
        leaf.not_after = 1800;
        CHECK_INT(popopx_credential_issue_delegated(&carol_signer, &mid,
                                                    &leaf, lbuf,
                                                    sizeof(lbuf), &llen),
                  0);

        chain[0].buf = rbuf;
        chain[0].len = rlen;
        chain[1].buf = mbuf;
        chain[1].len = mlen;
        chain[2].buf = lbuf;
        chain[2].len = llen;
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 3, alice.pub,
                                                 1500),
                  0);
        CHECK(memcmp(got.subject, dave.pub, 32) == 0);
        CHECK_INT(got.capabilities, PECS_CAP_MESSAGE);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 3, alice.pub,
                                                 1150),
                  POPOPX_ERR_TIME);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 3, alice.pub,
                                                 1850),
                  POPOPX_ERR_TIME);

        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1500),
                  0);
        CHECK(memcmp(got.subject, carol.pub, 32) == 0);
        CHECK_INT(got.capabilities, PECS_CAP_MESSAGE);

        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 900),
                  POPOPX_ERR_TIME);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1950),
                  POPOPX_ERR_TIME);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, mallory.pub,
                                                 1500),
                  POPOPX_ERR_CREDENTIAL);

        /* A compromised delegate cannot widen capabilities. */
        memset(&leaf, 0, sizeof(leaf));
        memcpy(leaf.subject, carol.pub, 32);
        leaf.capabilities = PECS_CAP_MESSAGE | PECS_CAP_RELAY;
        leaf.serial = 103;
        leaf.not_before = 1100;
        leaf.not_after = 1900;
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &leaf, lbuf,
                                                 sizeof(lbuf), &llen),
                  0);
        chain[1].buf = lbuf;
        chain[1].len = llen;
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1500),
                  POPOPX_ERR_CREDENTIAL);

        /* ... nor outlive its parent, even with a valid signature. */
        leaf.capabilities = PECS_CAP_MESSAGE;
        leaf.not_after = 2100;
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &leaf, lbuf,
                                                 sizeof(lbuf), &llen),
                  0);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1500),
                  POPOPX_ERR_TIME);
        leaf.not_after = 1900;
        leaf.not_before = 999;
        CHECK_INT(popopx_credential_issue_signed(&bob_signer, &leaf, lbuf,
                                                 sizeof(lbuf), &llen),
                  0);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1500),
                  POPOPX_ERR_TIME);

        /* A hop signed by anyone but the previous subject is rejected. */
        leaf.not_before = 1100;
        CHECK_INT(popopx_credential_issue_signed(&mallory_signer, &leaf, lbuf,
                                                 sizeof(lbuf), &llen),
                  0);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, alice.pub,
                                                 1500),
                  POPOPX_ERR_CREDENTIAL);

        /* Root-only chain and structural arguments. */
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 1, alice.pub,
                                                 1500),
                  0);
        CHECK(memcmp(got.subject, bob.pub, 32) == 0);
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 2, NULL, 1500),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_credential_verify_chain(NULL, chain, 1, alice.pub,
                                                 1500),
                  POPOPX_ERR_ARG);
        chain[0].buf = NULL;
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 1, alice.pub,
                                                 1500),
                  POPOPX_ERR_ARG);
        chain[0].buf = rbuf;
        CHECK_INT(popopx_credential_verify_chain(&got, chain, 0, alice.pub,
                                                 1500),
                  POPOPX_ERR_ARG);
    }

    (void)i;
    return test_report("test_credential");
}

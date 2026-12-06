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

    CHECK_INT(popopx_credential_verify(&dec, buf, len, 1500), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, 1000), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, 2000), 0);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, 999), POPOPX_ERR_TIME);
    CHECK_INT(popopx_credential_verify(&dec, buf, len, 2001), POPOPX_ERR_TIME);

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
    CHECK_INT(popopx_credential_verify(&dec, big, len, 1500),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[PECS_CRED_HEADER_SIZE] ^= 0x01;
    CHECK_INT(popopx_credential_verify(&dec, big, len, 1500),
              POPOPX_ERR_CREDENTIAL);
    memcpy(big, buf, len);
    big[len - 1] ^= 0x80;
    CHECK_INT(popopx_credential_verify(&dec, big, len, 1500),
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
    CHECK_INT(popopx_credential_verify(&dec, buf, len, 123456789), 0);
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

    (void)i;
    return test_report("test_credential");
}

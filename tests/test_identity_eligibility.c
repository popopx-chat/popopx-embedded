/*
 * Round I-B1 - Ed25519 identity eligibility (Strategy 2) vector suite.
 *
 * Drives the shared C core predicate against the committed corpus in
 * tests/interop/ed25519-identity-eligibility/vectors.tsv. ELIGIBILITY is
 * asserted separately from SIGNATURE VERIFICATION: mixed-torsion ground
 * signatures verify mathematically yet must fail identity acceptance.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "popopx/pecs.h"
#include "test_util.h"

#ifndef PECS_IDENTITY_VECTORS
#define PECS_IDENTITY_VECTORS "vectors.tsv"
#endif

#define MAX_FIELDS 11
#define MAX_TOKEN 1024

typedef struct {
    const char *name;
    int value;
} reason_name;

static const reason_name k_reasons[] = {
    {"OK", POPOPX_ED25519_KEY_OK},
    {"INVALID_ARGUMENT", POPOPX_ED25519_KEY_INVALID_ARGUMENT},
    {"INVALID_LENGTH", POPOPX_ED25519_KEY_INVALID_LENGTH},
    {"NON_CANONICAL", POPOPX_ED25519_KEY_NON_CANONICAL},
    {"INVALID_POINT", POPOPX_ED25519_KEY_INVALID_POINT},
    {"IDENTITY", POPOPX_ED25519_KEY_IDENTITY},
    {"SMALL_ORDER", POPOPX_ED25519_KEY_SMALL_ORDER},
    {"NOT_PRIME_ORDER", POPOPX_ED25519_KEY_NOT_PRIME_ORDER},
    {"INTERNAL", POPOPX_ED25519_KEY_INTERNAL},
};

static int reason_from_name(const char *name)
{
    size_t i;

    for (i = 0; i < sizeof(k_reasons) / sizeof(k_reasons[0]); i++) {
        if (strcmp(name, k_reasons[i].name) == 0)
            return k_reasons[i].value;
    }
    return -1;
}

static int split_tabs(char *line, char *fields[MAX_FIELDS])
{
    int n = 0;
    char *p = line;

    while (n < MAX_FIELDS) {
        fields[n++] = p;
        p = strchr(p, '\t');
        if (!p)
            break;
        *p++ = '\0';
    }
    if (n)
        fields[n - 1][strcspn(fields[n - 1], "\r\n")] = '\0';
    return n;
}

int main(void)
{
    FILE *f;
    char line[MAX_TOKEN * MAX_FIELDS];
    char *fields[MAX_FIELDS];
    int rows = 0, reasons_seen = 0, refusal_seen = 0;
    int seen_mask = 0;
    int i;

    test_pal_install();

    f = fopen(PECS_IDENTITY_VECTORS, "r");
    CHECK(f != NULL);
    if (!f) {
        fprintf(stderr, "cannot open %s\n", PECS_IDENTITY_VECTORS);
        return test_report("test_identity_eligibility");
    }

    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        CHECK(0);
        return test_report("test_identity_eligibility");
    }

    while (fgets(line, sizeof(line), f)) {
        uint8_t pk[64], sig[64], msg[512], digest[32];
        int pk_len, sig_len = 0, msg_len = 0, want_reason, want_elig;
        int rc, rc2, n;
        popopx_ed25519_key_reason_t reason = POPOPX_ED25519_KEY_INTERNAL;
        popopx_ed25519_key_reason_t reason2 = POPOPX_ED25519_KEY_INTERNAL;

        n = split_tabs(line, fields);
        if (n == 1 && fields[0][0] == '\0')
            continue;
        CHECK(n == MAX_FIELDS);
        if (n != MAX_FIELDS)
            continue;
        rows++;

        pk_len = atoi(fields[2]);
        want_elig = strcmp(fields[5], "eligible") == 0;
        CHECK(want_elig || strcmp(fields[5], "reject") == 0);
        want_reason = reason_from_name(fields[6]);
        CHECK(want_reason >= 0);

        if (pk_len > 0) {
            CHECK_INT(hex2bin(pk, sizeof(pk), fields[3]), pk_len);
        }
        if (strcmp(fields[7], "-") != 0) {
            sig_len = hex2bin(sig, sizeof(sig), fields[7]);
            CHECK(sig_len > 0);
        }
        if (strcmp(fields[8], "-") != 0) {
            msg_len = hex2bin(msg, sizeof(msg), fields[8]);
            CHECK(msg_len > 0);
        }

        /* Data integrity: the recorded pk_sha256 must match the key bytes. */
        if (pk_len > 0) {
            char hex[65];
            popopx_sha256(digest, pk, (size_t)pk_len);
            hexstr(hex, sizeof(hex), digest, 32);
            CHECK(strcmp(hex, fields[4]) == 0);
        }

        /* Zero-length rows pass a non-NULL buffer: NULL is a distinct
         * INVALID_ARGUMENT case, exercised in the boundary block below. */
        rc = popopx_ed25519_public_key_eligible(pk, (size_t)pk_len, &reason);
        {
            /* Error taxonomy: argument/length faults map to ERR_ARG,
             * eligibility refusals map to ERR_AUTH. */
            int want_rc =
                want_elig ? POPOPX_OK
                          : (want_reason == POPOPX_ED25519_KEY_INVALID_ARGUMENT ||
                             want_reason == POPOPX_ED25519_KEY_INVALID_LENGTH)
                                ? POPOPX_ERR_ARG
                                : POPOPX_ERR_AUTH;
            CHECK_INT(rc, want_rc);
        }
        CHECK_INT((int)reason, want_reason);
        if (!want_elig) {
            refusal_seen++;
            for (i = 1; i < (int)(sizeof(k_reasons) / sizeof(k_reasons[0]));
                 i++) {
                if (k_reasons[i].value == want_reason)
                    seen_mask |= 1 << i;
            }
        }

        /* Signature verification is a separate claim, recorded per vector.
         * length_layer rows cannot reach the fixed-width verify API. */
        if (strcmp(fields[9], "verifies") == 0) {
            CHECK_INT(sig_len, 64);
            CHECK_INT(popopx_ed25519_verify(pk, msg, (size_t)msg_len, sig),
                      POPOPX_OK);
        } else if (strcmp(fields[9], "rejects") == 0) {
            CHECK_INT(sig_len, 64);
            CHECK(popopx_ed25519_verify(pk, msg, (size_t)msg_len, sig) !=
                  POPOPX_OK);
        } else {
            CHECK(strcmp(fields[9], "length_layer") == 0);
        }

        /* Separation invariant: ineligible-but-mathematically-verifying
         * vectors must not leak acceptance through either channel. */
        if (!want_elig && strcmp(fields[9], "verifies") == 0 &&
            reason != POPOPX_ED25519_KEY_OK) {
            /* deterministic on a second call */
            rc2 = popopx_ed25519_public_key_eligible(pk, (size_t)pk_len,
                                                     &reason2);
            CHECK_INT(rc2, POPOPX_ERR_AUTH);
            CHECK_INT((int)reason2, (int)reason);
        }

        if (rows > 0 && rows % 1000 == 0)
            fprintf(stderr, "  ... %d vectors\n", rows);
    }
    fclose(f);

    /* 21 I-B0.1 cases + 1 API-boundary row. */
    CHECK_INT(rows, 22);
    /* Rejections covered: every rejection reason in the taxonomy appears. */
    reasons_seen = 0;
    for (i = 1; i < (int)(sizeof(k_reasons) / sizeof(k_reasons[0])); i++)
        if (seen_mask & (1 << i))
            reasons_seen++;
    CHECK_INT(reasons_seen, 6);
    CHECK(refusal_seen >= 12);

    /* Argument-boundary behaviour of the predicate itself. */
    {
        uint8_t pk[32];
        popopx_ed25519_key_reason_t reason = POPOPX_ED25519_KEY_OK;
        int rc;

        memset(pk, 0, sizeof(pk));
        pk[0] = 1; /* identity encoding */
        rc = popopx_ed25519_public_key_eligible(NULL, 32, &reason);
        CHECK_INT(rc, POPOPX_ERR_ARG);
        CHECK_INT((int)reason, POPOPX_ED25519_KEY_INVALID_ARGUMENT);

        rc = popopx_ed25519_public_key_eligible(pk, 0, &reason);
        CHECK_INT(rc, POPOPX_ERR_ARG);
        CHECK_INT((int)reason, POPOPX_ED25519_KEY_INVALID_LENGTH);

        rc = popopx_ed25519_public_key_eligible(pk, 31, &reason);
        CHECK_INT(rc, POPOPX_ERR_ARG);
        CHECK_INT((int)reason, POPOPX_ED25519_KEY_INVALID_LENGTH);

        /* The reason out-parameter is optional on both paths. */
        rc = popopx_ed25519_public_key_eligible(pk, 32, NULL);
        CHECK_INT(rc, POPOPX_ERR_AUTH);
    }

    /* Eligible key with NULL reason: OK must be reachable without a slot. */
    {
        uint8_t seed[32], pub[32];
        int i, rc;

        for (i = 0; i < 32; i++)
            seed[i] = (uint8_t)(0x40 + i);
        popopx_ed25519_public_key(pub, seed);
        rc = popopx_ed25519_public_key_eligible(pub, 32, NULL);
        CHECK_INT(rc, POPOPX_OK);
    }

    return test_report("test_identity_eligibility");
}

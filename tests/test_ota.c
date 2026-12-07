/*
 * PECS v1.0 - signed OTA envelope tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include "popopx/pecs.h"
#include "test_util.h"

static const uint8_t k_publisher_seed[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

static const uint8_t k_publisher_pub[32] = {
    0x03, 0xa1, 0x07, 0xbf, 0xf3, 0xce, 0x10, 0xbe,
    0x1d, 0x70, 0xdd, 0x18, 0xe7, 0x4b, 0xc0, 0x99,
    0x67, 0xe4, 0xd6, 0x30, 0x9b, 0xa5, 0x0d, 0x5f,
    0x1d, 0xdc, 0x86, 0x64, 0x12, 0x55, 0x31, 0xb8,
};

#define IMAGE_TEXT "PECS-OTA-TEST-IMAGE"
static const uint8_t k_image[] = IMAGE_TEXT;

/* Frozen envelope produced by the independent Python reference signer. */
static const char *k_frozen_header =
    "5058465701009400070000000100000013000000851f78387a3c3d7ba978"
    "de5f09ed0565e613fea0dfd0615a44737e82eb003f1703a107bff3ce10be"
    "1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b84cc685298fa4"
    "d00074178ff17904441ee338ac2ee0de2180bee1e7cdc4bebf1dc086445d"
    "2043f0dc808d73510d6e2e19a8282d5cdd89467933fac367146b330e";

static void test_sign_vector(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    popopx_ota_header parsed;

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7,
                              PECS_OTA_FLAG_MANDATORY, k_image,
                              sizeof(k_image) - 1),
              POPOPX_OK);
    CHECK_HEX("ota_frozen_header", hdr, sizeof(hdr), k_frozen_header);

    CHECK_INT(popopx_ota_header_parse(&parsed, hdr, sizeof(hdr)), POPOPX_OK);
    CHECK_INT(parsed.format_version, 1);
    CHECK_INT(parsed.header_len, PECS_OTA_HEADER_SIZE);
    CHECK_INT(parsed.image_version, 7);
    CHECK_INT(parsed.flags, PECS_OTA_FLAG_MANDATORY);
    CHECK_INT(parsed.image_len, sizeof(k_image) - 1);
    CHECK(memcmp(parsed.publisher_pub, k_publisher_pub, 32) == 0);

    /* Serialize/parse round trip. */
    {
        uint8_t again[PECS_OTA_HEADER_SIZE];
        CHECK_INT(popopx_ota_header_write(again, sizeof(again), &parsed),
                  POPOPX_OK);
        CHECK(memcmp(again, hdr, sizeof(hdr)) == 0);
    }
}

static void test_verify_paths(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    uint8_t other_pub[32];
    popopx_identity other;

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7,
                              PECS_OTA_FLAG_MANDATORY, k_image,
                              sizeof(k_image) - 1),
              POPOPX_OK);

    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 1, 3, k_publisher_pub),
              POPOPX_OK);
    /* Re-install of the running version is refused by default. */
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 1, 7, k_publisher_pub),
              POPOPX_ERR_VERSION);
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 1, 8, k_publisher_pub),
              POPOPX_ERR_VERSION);

    /* Trust is pinned out of band: another publisher is rejected even with
     * a structurally valid envelope. */
    CHECK_INT(popopx_identity_from_seed(&other,
                                        (const uint8_t[32]){
                                            0x20, 0x21, 0x22, 0x23, 0x24,
                                            0x25, 0x26, 0x27, 0x28, 0x29,
                                            0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
                                            0x2f, 0x30, 0x31, 0x32, 0x33,
                                            0x34, 0x35, 0x36, 0x37, 0x38,
                                            0x39, 0x3a, 0x3b, 0x3c, 0x3d,
                                            0x3e, 0x3f}),
              POPOPX_OK);
    memcpy(other_pub, other.pub, sizeof(other_pub));
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 1, 3, other_pub),
              POPOPX_ERR_AUTH);

    /* Any image modification fails the hash gate; the verifier is destroyed
     * and the distinct ERASED code tells the caller to restart the transfer. */
    {
        uint8_t bad[sizeof(k_image)];
        memcpy(bad, k_image, sizeof(bad));
        bad[3] ^= 0x01;
        CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), bad, sizeof(k_image) - 1,
                                    3, k_publisher_pub),
                  POPOPX_ERR_ERASED);
    }
    /* A truncated stream fails at finish. */
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 2, 3, k_publisher_pub),
              POPOPX_ERR_ERASED);
    /* More bytes than declared are refused. */
    {
        uint8_t big[sizeof(k_image) + 4];
        memcpy(big, k_image, sizeof(k_image) - 1);
        memset(big + sizeof(k_image) - 1, 0, 5);
        CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), big, sizeof(big), 3,
                                    k_publisher_pub),
                  POPOPX_ERR_BUFFER);
    }
    /* Signature byte flip. */
    {
        uint8_t bad[PECS_OTA_HEADER_SIZE];
        memcpy(bad, hdr, sizeof(bad));
        bad[PECS_OTA_HEADER_SIZE - 1] ^= 0x80;
        CHECK_INT(popopx_ota_verify(bad, sizeof(bad), k_image,
                                    sizeof(k_image) - 1, 3, k_publisher_pub),
                  POPOPX_ERR_ERASED);
    }
    /* Publisher field flip is caught by the pin before the signature. */
    {
        uint8_t bad[PECS_OTA_HEADER_SIZE];
        memcpy(bad, hdr, sizeof(bad));
        bad[52] ^= 0x01;
        CHECK_INT(popopx_ota_verify(bad, sizeof(bad), k_image,
                                    sizeof(k_image) - 1, 3, k_publisher_pub),
                  POPOPX_ERR_AUTH);
    }
    /* Hash field swapped for another image's digest: the hash matches the
     * supplied image but the signature no longer covers the header. */
    {
        uint8_t bad[PECS_OTA_HEADER_SIZE];
        uint8_t digest[32];
        const char *alt = "A DIFFERENT IMAGE!!"; /* same 19-byte length */
        memcpy(bad, hdr, sizeof(bad));
        popopx_sha256(digest, alt, strlen(alt));
        memcpy(bad + 20, digest, 32);
        CHECK_INT(popopx_ota_verify(bad, sizeof(bad), alt, strlen(alt), 3,
                                    k_publisher_pub),
                  POPOPX_ERR_ERASED);
    }
}

static void test_downgrade_flag(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7,
                              PECS_OTA_FLAG_ALLOW_DOWNGRADE, k_image,
                              sizeof(k_image) - 1),
              POPOPX_OK);
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image,
                                sizeof(k_image) - 1, 100, k_publisher_pub),
              POPOPX_OK);
}

static void test_streaming(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    popopx_ota_verifier v;
    size_t total = sizeof(k_image) - 1;
    size_t off = 0;
    size_t step = 1;

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 9, 0,
                              k_image, total),
              POPOPX_OK);
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 1, k_publisher_pub),
              POPOPX_OK);
    while (off < total) {
        size_t n = step < total - off ? step : total - off;
        CHECK_INT(popopx_ota_update(&v, k_image + off, n), POPOPX_OK);
        off += n;
        step = step * 3 + 1;
    }
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK);
    /* State is wiped; a second finish is rejected. */
    CHECK_INT(popopx_ota_finish(&v), POPOPX_ERR_STATE);
    CHECK_INT(popopx_ota_update(&v, k_image, 1), POPOPX_ERR_STATE);

    /* Overflow is refused and leaves the stream incomplete. */
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 1, k_publisher_pub),
              POPOPX_OK);
    CHECK_INT(popopx_ota_update(&v, k_image, total), POPOPX_OK);
    CHECK_INT(popopx_ota_update(&v, k_image, 1), POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK); /* received == total still */

    /* Finishing early destroys the verifier: ERASED, not a resumable state. */
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 1, k_publisher_pub),
              POPOPX_OK);
    CHECK_INT(popopx_ota_update(&v, k_image, 4), POPOPX_OK);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_ERR_ERASED);

    /* A zero-length image is legal. */
    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 10, 0, NULL,
                              0),
              POPOPX_OK);
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), NULL, 0, 9,
                                k_publisher_pub),
              POPOPX_OK);
}

static void test_parse_rejects(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    uint8_t bad[PECS_OTA_HEADER_SIZE + 1];
    popopx_ota_header parsed;

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7, 0,
                              k_image, sizeof(k_image) - 1),
              POPOPX_OK);

    CHECK_INT(popopx_ota_header_parse(&parsed, hdr, sizeof(hdr) - 1),
              POPOPX_ERR_ARG);
    memcpy(bad, hdr, sizeof(hdr));
    bad[sizeof(hdr)] = 0;
    CHECK_INT(popopx_ota_header_parse(&parsed, bad, sizeof(bad)),
              POPOPX_ERR_ARG);

    memcpy(bad, hdr, sizeof(hdr));
    bad[0] = 'Q';
    CHECK_INT(popopx_ota_header_parse(&parsed, bad, sizeof(hdr)),
              POPOPX_ERR_ARG);
    memcpy(bad, hdr, sizeof(hdr));
    bad[4] = 2; /* format version */
    CHECK_INT(popopx_ota_header_parse(&parsed, bad, sizeof(hdr)),
              POPOPX_ERR_ARG);
    memcpy(bad, hdr, sizeof(hdr));
    bad[6] = 147; /* header_len */
    CHECK_INT(popopx_ota_header_parse(&parsed, bad, sizeof(hdr)),
              POPOPX_ERR_ARG);
}

static void test_argument_guards(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    uint8_t small[16];
    popopx_ota_verifier v;
    popopx_ota_header raw;

    memset(&raw, 0, sizeof(raw));
    CHECK_INT(popopx_ota_header_write(NULL, sizeof(hdr), &raw),
              POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_ota_header_write(hdr, sizeof(hdr), NULL),
              POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_ota_header_write(hdr, sizeof(hdr) - 1, &raw),
              POPOPX_ERR_BUFFER);
    popopx_ota_set_progress(NULL, NULL, NULL);
    if (sizeof(size_t) > 4)
        CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7, 0,
                                  k_image, (size_t)0x100000000ULL),
                  POPOPX_ERR_ARG);

    CHECK_INT(popopx_ota_sign(small, sizeof(small), k_publisher_seed, 7, 0,
                              k_image, 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), NULL, 7, 0, k_image, 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 7, 0, NULL,
                              1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_header_parse(NULL, hdr, sizeof(hdr)),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_verify(NULL, sizeof(hdr), k_image, 1, 0,
                                k_publisher_pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_verify(hdr, sizeof(hdr), k_image, 1, 0, NULL),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 0, NULL),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_update(NULL, k_image, 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_finish(NULL), POPOPX_ERR_ARG);
}

static void test_multi_publisher(void)
{
    static const uint8_t seed_b[32] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    };
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    uint8_t pins[2][32];
    uint8_t pins_rev[2][32];
    uint8_t one[1][32];
    popopx_identity pub_b;
    popopx_ota_verifier v;
    size_t total = sizeof(k_image) - 1;

    CHECK_INT(popopx_identity_from_seed(&pub_b, seed_b), POPOPX_OK);
    memcpy(pins[0], k_publisher_pub, 32);
    memcpy(pins[1], pub_b.pub, 32);
    memcpy(pins_rev[0], pub_b.pub, 32);
    memcpy(pins_rev[1], k_publisher_pub, 32);

    /* The envelope is signed by the new publisher (rotation window). */
    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), seed_b, 7, 0, k_image, total),
              POPOPX_OK);

    /* A rolling key set {old, new} accepts the new signature in any order. */
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])pins, 2),
              POPOPX_OK);
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])pins_rev, 2),
              POPOPX_OK);

    /* Old-only pins still refuse the new publisher; new-only accepts it. */
    memcpy(one[0], k_publisher_pub, 32);
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])one, 1),
              POPOPX_ERR_AUTH);
    memcpy(one[0], pub_b.pub, 32);
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])one, 1),
              POPOPX_OK);

    /* Count bounds and NULL guards. */
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])pins, 0),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])pins,
                                      PECS_OTA_MAX_PUBLISHERS + 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_verify_multi(NULL, sizeof(hdr), k_image, total, 3,
                                      (const uint8_t(*)[32])pins, 2),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_ota_verify_multi(hdr, sizeof(hdr), k_image, total, 3,
                                      NULL, 2),
              POPOPX_ERR_ARG);

    /* A failed multi begin leaves a wiped (inactive) verifier. */
    memcpy(one[0], k_publisher_pub, 32);
    CHECK_INT(popopx_ota_begin_multi(&v, hdr, sizeof(hdr), 3,
                                     (const uint8_t(*)[32])one, 1),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_ERR_STATE);

    /* The streaming path works through the multi entry as well. */
    CHECK_INT(popopx_ota_begin_multi(&v, hdr, sizeof(hdr), 3,
                                     (const uint8_t(*)[32])pins, 2),
              POPOPX_OK);
    CHECK_INT(popopx_ota_update(&v, k_image, total), POPOPX_OK);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK);
}

typedef struct progress_probe {
    int calls;
    int monotonic;
    uint32_t prev;
    uint32_t last_done;
    uint32_t last_total;
} progress_probe;

static void probe_cb(void *ctx, uint32_t done, uint32_t total)
{
    progress_probe *p = ctx;

    if (p->calls > 0 && done < p->prev)
        p->monotonic = 0;
    p->prev = done;
    p->calls++;
    p->last_done = done;
    p->last_total = total;
}

static void test_streaming_progress(void)
{
    uint8_t hdr[PECS_OTA_HEADER_SIZE];
    popopx_ota_verifier v;
    progress_probe p;
    size_t total = sizeof(k_image) - 1;
    size_t off = 0;
    int chunks = 0;

    CHECK_INT(popopx_ota_sign(hdr, sizeof(hdr), k_publisher_seed, 11, 0,
                              k_image, total),
              POPOPX_OK);

    memset(&p, 0, sizeof(p));
    p.monotonic = 1;
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 10, k_publisher_pub),
              POPOPX_OK);
    popopx_ota_set_progress(&v, probe_cb, &p);
    while (off < total) {
        size_t n = (total - off) < 5 ? (total - off) : 5;

        CHECK_INT(popopx_ota_update(&v, k_image + off, n), POPOPX_OK);
        off += n;
        chunks++;
        CHECK_INT(p.calls, chunks);
        CHECK_INT((int)p.last_done, (int)off);
        CHECK_INT((int)p.last_total, (int)total);
    }
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK);
    CHECK_INT(p.calls, chunks + 1); /* final (total, total) delivery */
    CHECK_INT((int)p.last_done, (int)total);
    CHECK_INT(p.monotonic, 1);

    /* A rejected update never fires the callback. */
    memset(&p, 0, sizeof(p));
    p.monotonic = 1;
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 10, k_publisher_pub),
              POPOPX_OK);
    popopx_ota_set_progress(&v, probe_cb, &p);
    CHECK_INT(popopx_ota_update(&v, k_image, total), POPOPX_OK);
    CHECK_INT(popopx_ota_update(&v, k_image, 1), POPOPX_ERR_BUFFER);
    CHECK_INT(p.calls, 1);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK);
    CHECK_INT(p.calls, 2);

    /* Clearing the callback silences the final notification. */
    CHECK_INT(popopx_ota_begin(&v, hdr, sizeof(hdr), 10, k_publisher_pub),
              POPOPX_OK);
    popopx_ota_set_progress(&v, NULL, NULL);
    CHECK_INT(popopx_ota_update(&v, k_image, total), POPOPX_OK);
    CHECK_INT(popopx_ota_finish(&v), POPOPX_OK);
}

int main(void)
{
    test_sign_vector();
    test_verify_paths();
    test_downgrade_flag();
    test_streaming();
    test_parse_rejects();
    test_argument_guards();
    test_multi_publisher();
    test_streaming_progress();
    return test_report("test_ota");
}

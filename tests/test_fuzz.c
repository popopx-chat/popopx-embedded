/*
 * PECS v1.2 - deterministic mutation fuzz smoke for the wire parsers and
 * the streaming OTA verifier. Iteration count comes from
 * -DPECS_FUZZ_ITERATIONS (CI raises it); the emphasis is memory safety
 * under ASan/UBSan plus a few structural invariants.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

#ifndef PECS_FUZZ_ITERATIONS
#define PECS_FUZZ_ITERATIONS 5000
#endif

#define SELF 0x1000000000000001ULL
#define PEER 0x2000000000000002ULL

#if PECS_ADVERT_V2_ENABLED
#define FUZZ_CORPUS_N 6
#else
#define FUZZ_CORPUS_N 4
#endif

#if PECS_ADVERT_V2_ENABLED
static void put64le(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

typedef struct fuzz_cap {
    uint8_t frames[2][PECS_MAX_FRAME_SIZE];
    size_t lens[2];
    int calls;
} fuzz_cap;

static int fuzz_cap_send(void *ctx, const uint8_t *frame, size_t len)
{
    fuzz_cap *c = ctx;

    if (c->calls >= 2 || len > sizeof(c->frames[0]))
        return -1;
    memcpy(c->frames[c->calls], frame, len);
    c->lens[c->calls] = len;
    c->calls++;
    return 0;
}
#endif /* PECS_ADVERT_V2_ENABLED */

/* xorshift64*, independent of the PAL so the sequence never changes. */
static uint64_t g_state = 0x9e3779b97f4a7c15ULL;

static uint32_t fuzz_next(void)
{
    g_state ^= g_state << 13;
    g_state ^= g_state >> 7;
    g_state ^= g_state << 17;
    return (uint32_t)(g_state >> 32);
}

static int link_count_send(void *ctx, const uint8_t *frame, size_t len)
{
    (void)frame;
    (void)len;
    (*(int *)ctx)++;
    return 0;
}

static size_t seed_frame(uint8_t *buf, uint8_t type, uint8_t ttl, uint64_t src,
                         uint64_t dst, uint64_t seq, const uint8_t *payload,
                         size_t plen)
{
    popopx_d2d_frame f;
    size_t h;

    memset(&f, 0, sizeof(f));
    f.type = type;
    f.ttl = ttl;
    f.src = src;
    f.dst = dst;
    f.seq = seq;
    f.payload_len = (uint16_t)plen;
    h = popopx_d2d_header_write(buf, &f);
    if (h == 0)
        return 0;
    if (plen)
        memcpy(buf + h, payload, plen);
    return h + plen;
}

static int router_rc_known(int rc)
{
    switch (rc) {
    case POPOPX_OK:
    case POPOPX_ERR_ARG:
    case POPOPX_ERR_FULL:
    case POPOPX_ERR_TTL:
    case POPOPX_ERR_NOTFOUND:
    case POPOPX_ERR_BUFFER:
    case POPOPX_ERR_WAIT:       /* advert rate limited                   */
    case POPOPX_ERR_CREDENTIAL: /* advert source/signature rejected      */
        return 1;
    default:
        return 0;
    }
}

static void test_fuzz_d2d(void)
{
    static popopx_router r;
    static uint8_t corpus[FUZZ_CORPUS_N][PECS_MAX_FRAME_SIZE];
    static size_t corpus_len[FUZZ_CORPUS_N];
    uint8_t payload[16];
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    size_t out_len;
    int sent = 0;
    int accepted = 0;
    int i;
    uint32_t n;

    memset(payload, 0x5a, sizeof(payload));
    corpus_len[0] = seed_frame(corpus[0], PECS_FRAME_DATA, 4, SELF, PEER, 1,
                               payload, sizeof(payload));
    corpus_len[1] = seed_frame(corpus[1], PECS_FRAME_CONTROL, 4, PEER,
                               PECS_NODE_BROADCAST, 2, payload, 4);
    {
        /* Valid-shaped route advert: header + 'R' + version + one entry. */
        uint8_t adv[PECS_ADVERT_HEADER_SIZE + PECS_ADVERT_ENTRY_SIZE];

        adv[0] = (uint8_t)PECS_CTRL_ROUTE_ADVERTISE;
        adv[1] = (uint8_t)PECS_ADVERT_VERSION;
        adv[2] = 1;
        memset(adv + PECS_ADVERT_HEADER_SIZE, 0, PECS_ADVERT_ENTRY_SIZE);
        adv[PECS_ADVERT_HEADER_SIZE] = 0x11;
        corpus_len[2] = seed_frame(corpus[2], PECS_FRAME_CONTROL, 4, PEER,
                                   PECS_NODE_BROADCAST, 3, adv, sizeof(adv));
    }
    corpus_len[3] = seed_frame(corpus[3], PECS_FRAME_DATA, 4, PEER, SELF, 4,
                               payload, 2);

#if PECS_ADVERT_V2_ENABLED
    {
        /* A genuinely signed v2 advert seeds the corpus so mutations cover
         * the verify-then-learn path, not just structural rejects. */
        static fuzz_cap cap;
        static popopx_router seed_r;
        popopx_identity id;
        popopx_signer sg;
        uint8_t seed[32];

        memset(seed, 0x33, sizeof(seed));
        CHECK_INT(popopx_identity_from_seed(&id, seed), POPOPX_OK);
        popopx_signer_software(&sg, &id);
        memset(&cap, 0, sizeof(cap));
        popopx_router_init(&seed_r, popopx_node_id(id.pub));
        CHECK_INT(popopx_router_set_advert_signer(&seed_r, &sg), 0);
        CHECK_INT(popopx_router_link_set(&seed_r, 0, fuzz_cap_send, &cap),
                  0);
        CHECK_INT(popopx_router_advertise(&seed_r, 1), POPOPX_OK);
        CHECK_INT(cap.calls, 2); /* signed v2 first, then the v1 copy */
        CHECK(cap.lens[0] <= sizeof(corpus[4]));
        memcpy(corpus[4], cap.frames[0], cap.lens[0]);
        corpus_len[4] = cap.lens[0];

        /* Max-entry v2 boundary: PECS_ADVERT_MAX_ENTRIES entries at the
         * exact trailer boundary with an unknown signature. */
        {
            uint8_t adv[PECS_ADVERT_MAX_PAYLOAD_V2];

            memset(adv, 0, sizeof(adv));
            adv[0] = (uint8_t)PECS_CTRL_ROUTE_ADVERTISE;
            adv[1] = (uint8_t)PECS_ADVERT_VERSION_SIGNED;
            adv[2] = (uint8_t)PECS_ADVERT_MAX_ENTRIES;
            put64le(adv + PECS_ADVERT_HEADER_SIZE,
                    popopx_node_id(id.pub));
            corpus_len[5] = seed_frame(corpus[5], PECS_FRAME_CONTROL, 4,
                                       popopx_node_id(id.pub),
                                       PECS_NODE_BROADCAST, 5, adv,
                                       sizeof(adv));
        }
    }
#endif /* PECS_ADVERT_V2_ENABLED */

    popopx_router_init(&r, SELF);
    (void)popopx_router_link_set(&r, 0, link_count_send, &sent);
    (void)popopx_router_link_set(&r, 1, link_count_send, &sent);
    (void)popopx_router_route_add(&r, PEER, 0, 1);

    /* Positive control: a stock frame is accepted and delivered. */
    CHECK_INT(popopx_router_handle(&r, -1, corpus[3], corpus_len[3]),
              POPOPX_OK);
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len), POPOPX_OK);

    for (n = 0; n < (uint32_t)PECS_FUZZ_ITERATIONS; n++) {
        size_t len;
        int rc;
        int in_link;

        i = (int)(fuzz_next() % FUZZ_CORPUS_N);
        len = corpus_len[i];
        memcpy(buf, corpus[i], len);
        switch (fuzz_next() % 4) {
        case 0: /* truncate */
            len = fuzz_next() % (len + 1);
            break;
        case 1: /* flip 1-3 bytes */
            {
                uint32_t flips = 1 + fuzz_next() % 3;
                uint32_t k;

                for (k = 0; k < flips && len > 0; k++)
                    buf[fuzz_next() % len] ^=
                        (uint8_t)(1u << (fuzz_next() % 8));
            }
            break;
        case 2: /* overwrite a random window with noise */
            {
                size_t off = len ? fuzz_next() % len : 0;
                size_t span = len - off;

                if (span > 8)
                    span = 8;
                while (span--)
                    buf[off + span] = (uint8_t)fuzz_next();
            }
            break;
        default: /* append junk */
            if (len < sizeof(buf))
                buf[len++] = (uint8_t)fuzz_next();
            break;
        }

        in_link = (int)(fuzz_next() % (PECS_MAX_LINKS + 1)) - 1;
        rc = popopx_router_handle(&r, in_link, buf, len);
        CHECK(router_rc_known(rc));

        /* Whatever got queued must be a structurally valid frame. */
        while (popopx_router_poll(&r, out, sizeof(out), &out_len) ==
               POPOPX_OK) {
            popopx_d2d_frame f;

            CHECK_INT(popopx_d2d_parse(&f, out, out_len), POPOPX_OK);
            accepted++;
        }
        if (n % 97 == 0) {
            (void)popopx_router_advertise(&r, (uint64_t)fuzz_next());
            popopx_router_init(&r, SELF);
            (void)popopx_router_link_set(&r, 0, link_count_send, &sent);
            (void)popopx_router_link_set(&r, 1, link_count_send, &sent);
            (void)popopx_router_route_add(&r, PEER, 0, 1);
        }
    }
    CHECK(accepted > 0);
}

static int ota_rc_known(int rc)
{
    return rc == POPOPX_OK || rc == POPOPX_ERR_ARG ||
           rc == POPOPX_ERR_AUTH || rc == POPOPX_ERR_VERSION ||
           rc == POPOPX_ERR_STATE || rc == POPOPX_ERR_BUFFER ||
           rc == POPOPX_ERR_ERASED || rc == POPOPX_ERR_CRYPTO;
}

static void test_fuzz_ota(void)
{
    static popopx_ota_verifier v;
    static uint8_t envelope[256];
    static uint8_t publisher[32];
    static uint8_t publishers[1][32];
    popopx_identity pub_id;
    uint8_t seed[32];
    uint8_t image[64];
    uint8_t mutated[256];
    uint32_t n;
    int ok_seen = 0;

    memset(seed, 0x42, sizeof(seed));
    CHECK_INT(popopx_identity_from_seed(&pub_id, seed), POPOPX_OK);
    memcpy(publisher, pub_id.pub, sizeof(publisher));
    memcpy(publishers[0], pub_id.pub, sizeof(publishers[0]));
    memset(image, 0xa5, sizeof(image));
    memset(envelope, 0, sizeof(envelope));
    CHECK_INT(popopx_ota_sign(envelope, sizeof(envelope), seed, 2, 0,
                              image, sizeof(image)),
              POPOPX_OK);

    /* Positive control: the untouched envelope verifies end to end. */
    CHECK_INT(popopx_ota_verify(envelope, PECS_OTA_HEADER_SIZE, image,
                                sizeof(image), 1, publisher),
              POPOPX_OK);

    for (n = 0; n < (uint32_t)PECS_FUZZ_ITERATIONS; n++) {
        size_t hdr_len;
        int rc;
        size_t off;
        uint32_t flips;

        memcpy(mutated, envelope, PECS_OTA_HEADER_SIZE);
        hdr_len = PECS_OTA_HEADER_SIZE;
        switch (fuzz_next() % 4) {
        case 0:
            hdr_len = fuzz_next() % (PECS_OTA_HEADER_SIZE + 1);
            break;
        case 1:
            flips = 1 + fuzz_next() % 4;
            while (flips--)
                mutated[fuzz_next() % hdr_len] ^=
                    (uint8_t)(1u << (fuzz_next() % 8));
            break;
        case 2:
            off = fuzz_next() % hdr_len;
            mutated[off] = (uint8_t)fuzz_next();
            mutated[(off + 17) % hdr_len] = (uint8_t)fuzz_next();
            break;
        default:
            if (hdr_len < sizeof(mutated))
                mutated[hdr_len++] = (uint8_t)fuzz_next();
            break;
        }

        rc = popopx_ota_begin_multi(&v, mutated, hdr_len, 1,
                                    (const uint8_t(*)[32])publishers, 1);
        CHECK(ota_rc_known(rc));
        if (rc != POPOPX_OK)
            continue;

        /* Feed a possibly-wrong-length stream; the verifier must stay
         * within bounds and classify the outcome. */
        off = fuzz_next() % (sizeof(mutated) + 1);
        if (off)
            (void)popopx_ota_update(&v, mutated, off);
        if ((fuzz_next() & 1) == 0) {
            /* Optional final progress hookup to exercise the callback. */
            popopx_ota_set_progress(&v, NULL, NULL);
        }
        rc = popopx_ota_finish(&v);
        CHECK(ota_rc_known(rc));
        if (rc == POPOPX_OK)
            ok_seen++;
    }
    /* Untouched header with the full image can still pass a mutated run
     * only through the positive control above; requiring an OK here would
     * be luck. The real assertion is that the loop ran and the API never
     * misbehaved (memory safety is enforced by the sanitizer build). */
    (void)ok_seen;
}

int main(void)
{
    test_pal_install();
    test_fuzz_d2d();
    test_fuzz_ota();
    return test_report("test_fuzz");
}

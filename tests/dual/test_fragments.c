/*
 * Fragmenter/assembler byte-compatibility tests against PopopxMeshKit vectors.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mesh_fixtures.h"
#include "popopx/popopx_mesh_wire.h"

static uint64_t parse_u64(const char *s)
{
    return (uint64_t)strtoull(s, NULL, 10);
}

static void make_source_payload(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)(i % 251u);
}

static void init_source_packet(popopx_mesh_packet *pkt, uint8_t *payload,
                               size_t payload_len)
{
    size_t i;
    make_source_payload(payload, payload_len);
    memset(pkt, 0, sizeof(*pkt));
    pkt->version = 1;
    pkt->type = POPOPX_MESH_TYPE_MESSAGE;
    pkt->ttl = 7;
    pkt->timestamp = 1795614944000ULL;
    for (i = 0; i < 8; i++)
        pkt->sender_id[i] = (uint8_t)(i + 1);
    pkt->payload = payload;
    pkt->payload_length = payload_len;
}

static uint64_t be64(const uint8_t b[8])
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < 8; i++)
        v = (v << 8) | b[i];
    return v;
}

typedef struct fragment_driver {
    size_t payload_len;
    size_t budget;
    const char *fid_hex;
    const char *suffix0;
    const char *suffix1;
} fragment_driver;

static void check_fixture_len(const char *label, size_t actual)
{
    const char *v = fx_find("fragment", label);
    CHECK_TRUE(v != NULL);
    if (v)
        CHECK_EQ_U64(actual, parse_u64(v));
}

static void test_fragment_vectors(void)
{
    static const fragment_driver drivers[] = {
        {1000, 469, "0102030405060708", "", ""},
        {100, 469, "0a0b0c0d0e0f1011", "#2", ""},
        {456, 469, "0a0b0c0d0e0f1011", "#3", ""},
        {457, 469, "0a0b0c0d0e0f1011", "#4", "#2"},
    };
    size_t di;
    for (di = 0; di < sizeof(drivers) / sizeof(drivers[0]); di++) {
        uint8_t payload[1000];
        popopx_mesh_packet src;
        uint8_t fid[8];
        size_t count = 0;
        char label[96];
        size_t idx;
        size_t held = 0;

        dual_unhex(drivers[di].fid_hex, fid, sizeof(fid));
        init_source_packet(&src, payload, drivers[di].payload_len);
        CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, drivers[di].budget,
                                                  &count),
                     POPOPX_MESH_OK);
        snprintf(label, sizeof(label), "fragment.count%s",
                 drivers[di].suffix0);
        check_fixture_len(label, count);

        for (idx = 0; idx < count; idx++) {
            uint8_t frag_buf[1024];
            uint8_t encoded[2048];
            size_t flen = 0, enc_len = 0;
            popopx_mesh_packet frag;
            popopx_mesh_fragment_header hdr;
            char parsed[192];
            const char *row;
            const char *suffix = idx == 0 ? drivers[di].suffix0
                                          : (idx == 1 ? drivers[di].suffix1
                                                      : "");
            uint8_t head[35];
            size_t hlen;

            CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                             &src, fid, drivers[di].budget, idx, frag_buf,
                             sizeof(frag_buf), &frag, &flen),
                         POPOPX_MESH_OK);
            CHECK_EQ_INT(popopx_mesh_packet_encode(&frag, 0, encoded,
                                                   sizeof(encoded), &enc_len),
                         POPOPX_MESH_OK);
            snprintf(label, sizeof(label), "fragment.%zu.len%s", idx,
                     suffix);
            check_fixture_len(label, enc_len);
            snprintf(label, sizeof(label), "fragment.%zu.head13%s", idx,
                     suffix);
            row = fx_find("fragment", label);
            CHECK_TRUE(row != NULL);
            if (row) {
                hlen = dual_unhex(row, head, sizeof(head));
                CHECK_EQ_U64(hlen, 35);
                CHECK_BYTES(encoded, head, 35);
            }
            CHECK_EQ_INT(popopx_mesh_fragment_header_parse(&frag, &hdr),
                         POPOPX_MESH_OK);
            CHECK_EQ_U64(hdr.sender, 72623859790382856ULL);
            CHECK_EQ_U64(hdr.fragment_id, be64(fid));
            CHECK_EQ_U64(hdr.index, idx);
            CHECK_EQ_U64(hdr.total, count);
            CHECK_EQ_INT(hdr.original_type, POPOPX_MESH_TYPE_MESSAGE);
            held += hdr.data_len;
            snprintf(parsed, sizeof(parsed),
                     "key=%llu/%llu index=%u total=%u type=%u dataLen=%zu",
                     (unsigned long long)hdr.sender,
                     (unsigned long long)hdr.fragment_id, hdr.index,
                     hdr.total, hdr.original_type, hdr.data_len);
            snprintf(label, sizeof(label), "fragment.%zu.parsed%s", idx,
                     suffix);
            row = fx_find("fragment", label);
            CHECK_TRUE(row != NULL);
            if (row)
                CHECK_TRUE(strcmp(row, parsed) == 0);
        }
        CHECK_EQ_U64(held, drivers[di].payload_len);
    }

    /* Fixture nil rows. */
    CHECK_TRUE(strcmp(fx_find("fragment", "fragment.nil"),
                      "payload=0 budget=469") == 0);
    CHECK_TRUE(strcmp(fx_find("fragment", "fragment.nil#2"),
                      "payload=100 budget=13") == 0);
    CHECK_TRUE(strcmp(fx_find("fragment", "fragment.nil#3"),
                      "payload=100 budget=469") == 0);
    {
        uint8_t payload[100];
        popopx_mesh_packet src;
        uint8_t fid[8] = {10, 11, 12, 13, 14, 15, 16, 17};
        size_t count = 0;
        init_source_packet(&src, payload, 0);
        CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 469, &count) !=
                   POPOPX_MESH_OK);
        init_source_packet(&src, payload, 100);
        CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 13, &count) !=
                   POPOPX_MESH_OK);
        /* The 7-byte-id nil case is excluded at compile time by the fixed
         * uint8_t[8] C API parameter; a valid id yields one fragment. */
        CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 469, &count),
                     POPOPX_MESH_OK);
        CHECK_EQ_U64(count, 1);
        CHECK_TRUE(popopx_mesh_fragmenter_make(&src, fid, 469, 1, payload,
                                               sizeof(payload), &src,
                                               &count) != POPOPX_MESH_OK);
    }
}

static void test_fragment_refusals(void)
{
    uint8_t payload[1000];
    popopx_mesh_packet src;
    popopx_mesh_fragment_header hdr;
    size_t count = 0;
    popopx_mesh_packet bad;

    init_source_packet(&src, payload, 100);
    memset(&bad, 0, sizeof(bad));
    bad.version = 1;
    bad.type = POPOPX_MESH_TYPE_FRAGMENT;
    bad.payload = payload;
    bad.payload_length = 12;
    CHECK_TRUE(popopx_mesh_fragment_header_parse(&bad, &hdr) !=
               POPOPX_MESH_OK);
    /* total=0 */
    payload[0] = 1; payload[7] = 2; payload[8] = 0; payload[9] = 0;
    payload[10] = 0; payload[11] = 0; payload[12] = 2;
    bad.payload_length = 17;
    CHECK_TRUE(popopx_mesh_fragment_header_parse(&bad, &hdr) !=
               POPOPX_MESH_OK);
    /* total=10001 exceeds MAX_TOTAL */
    payload[10] = 0x27; payload[11] = 0x11;
    CHECK_TRUE(popopx_mesh_fragment_header_parse(&bad, &hdr) !=
               POPOPX_MESH_OK);
    /* index == total */
    payload[10] = 0; payload[11] = 3; payload[8] = 0; payload[9] = 3;
    CHECK_TRUE(popopx_mesh_fragment_header_parse(&bad, &hdr) !=
               POPOPX_MESH_OK);
    /* Valid header with empty data parses. */
    payload[8] = 0; payload[9] = 0; payload[10] = 0; payload[11] = 1;
    payload[12] = 2;
    bad.payload_length = 13;
    CHECK_EQ_INT(popopx_mesh_fragment_header_parse(&bad, &hdr),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(hdr.data_len, 0);
    bad.payload_length = 12;
    CHECK_TRUE(popopx_mesh_fragment_header_parse(&bad, &hdr) !=
               POPOPX_MESH_OK);

    init_source_packet(&src, payload, 100);
    CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 13, &count) !=
               POPOPX_MESH_OK);
    init_source_packet(&src, payload, 0);
    CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 469, &count) !=
               POPOPX_MESH_OK);
    init_source_packet(&src, payload, 100);
    src.type = POPOPX_MESH_TYPE_FRAGMENT;
    CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 469, &count) !=
               POPOPX_MESH_OK);
    {
        static uint8_t huge[10001];
        init_source_packet(&src, huge, 10001);
        CHECK_TRUE(popopx_mesh_fragmenter_count(&src, 14, &count) !=
                   POPOPX_MESH_OK);
    }
    init_source_packet(&src, payload, 1);
    CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 469, &count),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(count, 1);
}

static void append_expect(popopx_mesh_assembler *as,
                          const popopx_mesh_packet *pkt, uint64_t now,
                          uint8_t *complete, size_t complete_cap,
                          size_t *clen, popopx_mesh_assembler_outcome *out,
                          int expect_rc, popopx_mesh_append_kind expect_kind)
{
    int rc = popopx_mesh_assembler_append(as, pkt, now, complete,
                                          complete_cap, clen, out);
    CHECK_EQ_INT(rc, expect_rc);
    if (rc == POPOPX_MESH_OK)
        CHECK_EQ_INT(out->kind, expect_kind);
}

static void test_assembler(void)
{
    static uint8_t p1000[1000], p457[457], p10[10];
    static uint8_t fp0[1024], fp1[1024], fp2[1024], fp3[1024], fp4[1024],
        fp5[1024];
    popopx_mesh_packet s, frag[3], frag457[2], other;
    uint8_t fid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t fid2[8] = {10, 11, 12, 13, 14, 15, 16, 17};
    uint8_t complete[2048];
    size_t flen = 0, clen = 0;
    popopx_mesh_fragment_header h;
    popopx_mesh_assembler as;
    popopx_mesh_assembler_outcome out;

    init_source_packet(&s, p1000, 1000);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid, 469, 0, fp0, 1024,
                                             &frag[0], &flen),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid, 469, 1, fp1, 1024,
                                             &frag[1], &flen),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid, 469, 2, fp2, 1024,
                                             &frag[2], &flen),
                 POPOPX_MESH_OK);
    init_source_packet(&s, p457, 457);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid, 469, 0, fp3, 1024,
                                             &frag457[0], &flen),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid, 469, 1, fp4, 1024,
                                             &frag457[1], &flen),
                 POPOPX_MESH_OK);
    init_source_packet(&s, p10, 10);
    CHECK_EQ_INT(popopx_mesh_fragmenter_make(&s, fid2, 469, 0, fp5, 1024,
                                             &other, &flen),
                 POPOPX_MESH_OK);

    popopx_mesh_assembler_init(&as, 0, 0, 0);
    CHECK_EQ_U64(as.max_in_flight, 128);
    CHECK_EQ_U64(as.max_reassembled_bytes, 2048);
    CHECK_EQ_U64(as.lifetime_ms, 30000);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);

    append_expect(&as, &s, 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_NOT_FRAGMENT);

    append_expect(&as, &frag[2], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    CHECK_EQ_INT(popopx_mesh_fragment_header_parse(&frag[2], &h),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(out.sender, h.sender);
    CHECK_EQ_U64(out.fragment_id, h.fragment_id);
    CHECK_EQ_U64(out.original_type, POPOPX_MESH_TYPE_MESSAGE);
    append_expect(&as, &frag[0], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &frag[0], 1, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 1);
    append_expect(&as, &frag[1], 2, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_COMPLETE);
    CHECK_EQ_INT(out.original_type, POPOPX_MESH_TYPE_MESSAGE);
    CHECK_EQ_U64(out.data_len, 1000);
    CHECK_EQ_U64(clen, 1000);
    CHECK_BYTES(complete, p1000, 1000);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    popopx_mesh_assembler_destroy(&as);

    /* Contradicting stream total drops the held stream. */
    popopx_mesh_assembler_init(&as, 0, 0, 0);
    append_expect(&as, &frag[0], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &frag457[0], 1, complete, sizeof(complete), &clen,
                  &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
    CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_MALFORMED_HEADER);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    popopx_mesh_assembler_destroy(&as);

    /* Byte ceiling counts replaced chunks, not duplicate additions. */
    popopx_mesh_assembler_init(&as, 30000, 2, 500);
    append_expect(&as, &frag[0], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &frag[0], 1, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &frag[1], 2, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
    CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_OVERSIZED);
    CHECK_EQ_U64(out.projected_bytes, 912);
    CHECK_EQ_U64(out.limit_bytes, 500);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    popopx_mesh_assembler_destroy(&as);

    /* Lifetime expiry drops rather than resumes. */
    popopx_mesh_assembler_init(&as, 30000, 2, 2048);
    append_expect(&as, &frag[0], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &frag[1], 30001, complete, sizeof(complete), &clen,
                  &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
    CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_EXPIRED);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    append_expect(&as, &frag[1], 30002, complete, sizeof(complete), &clen,
                  &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    CHECK_EQ_U64(popopx_mesh_assembler_prune(&as, 90000), 1);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    CHECK_EQ_U64(popopx_mesh_assembler_prune(&as, 90000), 0);
    popopx_mesh_assembler_destroy(&as);

    /* maxInFlight refuses strangers without evicting. */
    popopx_mesh_assembler_init(&as, 30000, 1, 2048);
    append_expect(&as, &frag[0], 0, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    append_expect(&as, &other, 1, complete, sizeof(complete), &clen, &out,
                  POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
    CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_TOO_MANY_IN_FLIGHT);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 1);
    popopx_mesh_assembler_destroy(&as);

    /* Malformed fragment header. */
    popopx_mesh_assembler_init(&as, 0, 0, 0);
    {
        popopx_mesh_packet shortf;
        memset(&shortf, 0, sizeof(shortf));
        shortf.version = 1;
        shortf.type = POPOPX_MESH_TYPE_FRAGMENT;
        shortf.ttl = 7;
        shortf.sender_id[0] = 1;
        shortf.payload = p10;
        shortf.payload_length = 12;
        append_expect(&as, &shortf, 0, complete, sizeof(complete), &clen,
                      &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
        CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_MALFORMED_HEADER);
    }
    popopx_mesh_assembler_destroy(&as);
}

static void test_assembler_2048_boundary(void)
{
    static uint8_t p2048[2048], p2049[2049];
    static uint8_t buf0[1024], buf1[1024], buf2[1024], buf3[1024],
        buf4[1024];
    popopx_mesh_packet src, frags[5];
    uint8_t fid[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t *bufs[5] = {buf0, buf1, buf2, buf3, buf4};
    size_t count = 0, flen, clen;
    uint8_t complete[2048];
    popopx_mesh_assembler as;
    popopx_mesh_assembler_outcome out;
    size_t i;
    int order[5] = {3, 0, 4, 1, 2};

    init_source_packet(&src, p2048, 2048);
    CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 469, &count),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(count, 5);
    for (i = 0; i < count; i++) {
        CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                         &src, fid, 469, i, bufs[i], 1024, &frags[i], &flen),
                     POPOPX_MESH_OK);
    }
    popopx_mesh_assembler_init(&as, 0, 0, 0);
    for (i = 0; i < 5; i++) {
        int idx = order[i];
        popopx_mesh_packet copy = frags[idx];
        popopx_mesh_append_kind expected_kind =
            (i == 4) ? POPOPX_MESH_APPEND_COMPLETE
                     : POPOPX_MESH_APPEND_STORED;
        append_expect(&as, &copy, i, complete, sizeof(complete), &clen, &out,
                      POPOPX_MESH_OK, expected_kind);
        if (i == 2) {
            popopx_mesh_packet dup = copy;
            append_expect(&as, &dup, i, complete, sizeof(complete), &clen,
                          &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
        }
    }
    CHECK_EQ_U64(clen, 2048);
    CHECK_BYTES(complete, p2048, 2048);
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    popopx_mesh_assembler_destroy(&as);

    /* 2049 bytes would exceed the 2048-byte ceiling on completion. */
    init_source_packet(&src, p2049, 2049);
    CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 469, &count),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(count, 5);
    for (i = 0; i < count; i++) {
        CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                         &src, fid, 469, i, bufs[i], 1024, &frags[i], &flen),
                     POPOPX_MESH_OK);
    }
    popopx_mesh_assembler_init(&as, 0, 0, 0);
    for (i = 0; i < 4; i++) {
        append_expect(&as, &frags[i], i, complete, sizeof(complete), &clen,
                      &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_STORED);
    }
    append_expect(&as, &frags[4], 4, complete, sizeof(complete), &clen,
                  &out, POPOPX_MESH_OK, POPOPX_MESH_APPEND_REJECTED);
    CHECK_EQ_INT(out.rejection, POPOPX_MESH_REJECT_OVERSIZED);
    CHECK_EQ_U64(out.projected_bytes, 2049);
    CHECK_EQ_U64(out.limit_bytes, 2048);
    popopx_mesh_assembler_destroy(&as);
}

int main(void)
{
    test_fragment_vectors();
    test_fragment_refusals();
    test_assembler();
    test_assembler_2048_boundary();
    DUAL_TEST_SUMMARY();
}

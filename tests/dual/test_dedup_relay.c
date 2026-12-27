/*
 * Host tests for the 256-entry shared_msg_id deduplicator and blind relay.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "popopx/popopx_deduplicator.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/popopx_relay.h"

static void test_dedup_normalize(void)
{
    char out[256];
    char big[200];
    size_t i;

    CHECK_EQ_INT(popopx_dedup_normalize("  AbC-123\t\n", out, sizeof(out)),
                 1);
    CHECK_TRUE(strcmp(out, "abc-123") == 0);
    CHECK_EQ_INT(popopx_dedup_normalize("   \t\r\n\v\f", out, sizeof(out)),
                 0);
    CHECK_EQ_INT(popopx_dedup_normalize("", out, sizeof(out)), 0);
    CHECK_EQ_INT(popopx_dedup_normalize(NULL, out, sizeof(out)), 0);

    memset(big, 'A', 128);
    big[128] = '\0';
    CHECK_EQ_INT(popopx_dedup_normalize(big, out, sizeof(out)), 1);
    for (i = 0; i < 128; i++)
        CHECK_EQ_INT((unsigned char)out[i], (unsigned char)'a');
    CHECK_EQ_INT(out[128], '\0');

    big[128] = 'A';
    big[129] = '\0';
    CHECK_EQ_INT(popopx_dedup_normalize(big, out, sizeof(out)), 0);
    CHECK_EQ_INT(popopx_dedup_normalize("abc", out, 3), 0);
    CHECK_EQ_INT(popopx_dedup_normalize("abc", out, 4), 1);
    CHECK_TRUE(strcmp(out, "abc") == 0);
}

static void test_dedup_claim(void)
{
    popopx_dedup d;
    size_t i;
    char id[160];

    popopx_dedup_init(&d, 0);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(&d),
                 (uint64_t)7 * 24 * 3600 * 1000);
    CHECK_EQ_U64(popopx_dedup_size(&d), 0);
    CHECK_EQ_U64(popopx_dedup_hits(&d), 0);

    CHECK_EQ_INT(popopx_dedup_claim(&d, "  Msg-ONE  ", 100), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "msg-one", 200), 0);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "MSG-ONE", 300), 0);
    CHECK_EQ_U64(popopx_dedup_hits(&d), 2);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "msg-One", 400), 1);
    CHECK_EQ_U64(popopx_dedup_hits(&d), 2);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "missing", 400), 0);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "", 400), 0);

    CHECK_EQ_INT(popopx_dedup_claim(&d, "msg-two", 400), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 2);
    CHECK_EQ_INT(popopx_dedup_release(&d, "MSG-TWO"), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 1);
    CHECK_EQ_INT(popopx_dedup_release(&d, "msg-two"), 0);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "msg-two", 500), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 2);

    /* Invalid ids fail open: claim returns 1 without recording. */
    CHECK_EQ_INT(popopx_dedup_claim(&d, "", 500), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "   ", 500), 1);
    memset(id, 'x', 129);
    id[129] = '\0';
    CHECK_EQ_INT(popopx_dedup_claim(&d, id, 500), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 2);

    /* Capacity is a strict ring of 256 with oldest-seq eviction. */
    popopx_dedup_init(&d, 0);
    for (i = 0; i < POPOPX_DEDUP_CAPACITY; i++) {
        snprintf(id, sizeof(id), "id-%03zu", i);
        CHECK_EQ_INT(popopx_dedup_claim(&d, id, 1000), 1);
    }
    CHECK_EQ_U64(popopx_dedup_size(&d), 256);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "id-000", 1000), 0);
    CHECK_EQ_U64(popopx_dedup_hits(&d), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "id-256", 1000), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 256);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "id-000", 1000), 0);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "id-001", 1000), 1);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "id-256", 1000), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "id-257", 1000), 1);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "id-001", 1000), 0);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "id-002", 1000), 1);
}

static void test_dedup_prune(void)
{
    popopx_dedup d;
    popopx_dedup_init(&d, 1000);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(&d), 1000);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "a", 100), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "b", 200), 1);
    CHECK_EQ_U64(popopx_dedup_prune(&d, 1099), 0);
    CHECK_EQ_U64(popopx_dedup_prune(&d, 1100), 0);
    CHECK_EQ_U64(popopx_dedup_prune(&d, 1101), 1);
    CHECK_EQ_U64(popopx_dedup_size(&d), 1);
    CHECK_EQ_U64(popopx_dedup_count(&d, 1101), 1);
    CHECK_EQ_U64(popopx_dedup_count(&d, 1201), 0);
    CHECK_EQ_U64(popopx_dedup_size(&d), 0);
    /* Expired ids can be claimed again. */
    CHECK_EQ_INT(popopx_dedup_claim(&d, "a", 1201), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "a", 1202), 0);

    /* contains() prunes expired entries as a side effect. */
    CHECK_EQ_INT(popopx_dedup_claim(&d, "c", 5000), 1);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "c", 6000), 1);
    CHECK_EQ_INT(popopx_dedup_contains(&d, "c", 6001), 0);
    CHECK_EQ_U64(popopx_dedup_size(&d), 0);

    /* max_age=0 selects the 7-day default; reset preserves max_age. */
    popopx_dedup_init(&d, 0);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(&d), POPOPX_DEDUP_DEFAULT_MAX_AGE_MS);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "x", 10), 1);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "x", 11), 0);
    popopx_dedup_reset(&d);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(&d), POPOPX_DEDUP_DEFAULT_MAX_AGE_MS);
    CHECK_EQ_U64(popopx_dedup_size(&d), 0);
    CHECK_EQ_U64(popopx_dedup_hits(&d), 0);
    CHECK_EQ_INT(popopx_dedup_claim(&d, "x", 12), 1);
    popopx_dedup_reset(NULL);
    popopx_dedup_init(NULL, 100);
    CHECK_EQ_U64(popopx_dedup_prune(NULL, 0), 0);
    CHECK_EQ_U64(popopx_dedup_count(NULL, 0), 0);
    CHECK_EQ_U64(popopx_dedup_size(NULL), 0);
    CHECK_EQ_U64(popopx_dedup_hits(NULL), 0);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(NULL), 0);
    CHECK_EQ_INT(popopx_dedup_claim(NULL, "x", 0), 1);
    CHECK_EQ_INT(popopx_dedup_contains(NULL, "x", 0), 0);
    CHECK_EQ_INT(popopx_dedup_release(NULL, "x"), 0);
}

typedef struct forward_sink {
    int calls;
    int fail;
    uint8_t last[4096];
    size_t last_len;
    uint8_t all[4][4096];
    size_t all_len[4];
} forward_sink;

static int sink_forward(void *ctx, const uint8_t *frame, size_t len)
{
    forward_sink *sink = (forward_sink *)ctx;
    if (sink->fail)
        return -1;
    sink->calls++;
    if (len <= sizeof(sink->last)) {
        memcpy(sink->last, frame, len);
        sink->last_len = len;
    }
    if (sink->calls <= 4 && len <= sizeof(sink->all[0])) {
        memcpy(sink->all[sink->calls - 1], frame, len);
        sink->all_len[sink->calls - 1] = len;
    }
    return 0;
}

static void build_relay_frame(popopx_mesh_packet *pkt, uint8_t type,
                              uint8_t ttl, const uint8_t *payload,
                              size_t payload_len, uint8_t out[2048],
                              size_t *out_len)
{
    size_t i;
    memset(pkt, 0, sizeof(*pkt));
    pkt->version = 1;
    pkt->type = type;
    pkt->ttl = ttl;
    pkt->timestamp = 1795614944000ULL;
    for (i = 0; i < 8; i++)
        pkt->sender_id[i] = (uint8_t)(i + 1);
    pkt->payload = payload;
    pkt->payload_length = payload_len;
    CHECK_EQ_INT(popopx_mesh_packet_encode(pkt, 0, out, 2048, out_len),
                 POPOPX_MESH_OK);
}

static void test_relay(void)
{
    popopx_relay relay;
    popopx_relay_config cfg;
    const popopx_relay_stats *stats;
    forward_sink sink;
    popopx_mesh_packet pkt, decoded;
    uint8_t payload[300];
    uint8_t frame[2048], frame2[2048];
    size_t flen = 0, flen2 = 0, i;
    popopx_relay_result r;

    popopx_relay_config_default(&cfg);
    CHECK_EQ_U64(cfg.dedup_window_ms, 30000);
    CHECK_EQ_INT(cfg.max_ttl, 7);
    memset(&relay, 0xAA, sizeof(relay));
    popopx_relay_init(&relay, NULL);
    CHECK_EQ_U64(relay.cfg.dedup_window_ms, 30000);
    CHECK_EQ_INT(relay.cfg.max_ttl, 7);
    stats = popopx_relay_get_stats(&relay);
    CHECK_TRUE(stats != NULL);
    CHECK_EQ_U64(stats->forwarded, 0);
    CHECK_EQ_U64(stats->dropped_ttl, 0);
    CHECK_EQ_U64(stats->dropped_duplicate, 0);
    CHECK_EQ_U64(stats->dropped_malformed, 0);

    /* Opaque binary payload that happens to look like JSON/envelope bytes. */
    for (i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(i * 37u + 0x80u);
    memcpy(payload, "{\"id\":\"deadbeef\"}\x00\xff", 19);
    memset(&sink, 0, sizeof(sink));
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_NOISE_ENCRYPTED, 5, payload,
                      sizeof(payload), frame, &flen);
    r = popopx_relay_ingest(&relay, frame, flen, 1000, sink_forward, &sink);
    CHECK_EQ_INT(r, POPOPX_RELAY_FORWARDED);
    CHECK_EQ_INT(sink.calls, 1);
    CHECK_EQ_U64(sink.last_len, flen);
    CHECK_EQ_INT(popopx_mesh_packet_decode(sink.last, sink.last_len, &decoded),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(decoded.ttl, 4);
    CHECK_EQ_INT(decoded.type, POPOPX_MESH_TYPE_NOISE_ENCRYPTED);
    CHECK_EQ_U64(decoded.payload_length, sizeof(payload));
    CHECK_BYTES(decoded.payload, payload, sizeof(payload));
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->forwarded, 1);

    /* Replay inside the 30 s window drops without forwarding. */
    r = popopx_relay_ingest(&relay, frame, flen, 1000, sink_forward, &sink);
    CHECK_EQ_INT(r, POPOPX_RELAY_DROPPED_DUPLICATE);
    r = popopx_relay_ingest(&relay, frame, flen, 30999, sink_forward, &sink);
    CHECK_EQ_INT(r, POPOPX_RELAY_DROPPED_DUPLICATE);
    CHECK_EQ_INT(sink.calls, 1);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->dropped_duplicate, 2);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->forwarded, 1);

    /* Exactly at window expiry the original frame is forwarded again. */
    r = popopx_relay_ingest(&relay, frame, flen, 31000, sink_forward, &sink);
    CHECK_EQ_INT(r, POPOPX_RELAY_FORWARDED);
    CHECK_EQ_INT(sink.calls, 2);
    CHECK_EQ_INT(popopx_mesh_packet_decode(sink.last, sink.last_len, &decoded),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(decoded.ttl, 4);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->forwarded, 2);

    /* TTL exhaustion: ttl<=1 drops, ttl>max_ttl is malformed. */
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 1, payload, 10, frame2,
                      &flen2);
    r = popopx_relay_ingest(&relay, frame2, flen2, 32000, sink_forward,
                            &sink);
    CHECK_EQ_INT(r, POPOPX_RELAY_DROPPED_TTL);
    CHECK_EQ_INT(sink.calls, 2);
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 0, payload, 10, frame2,
                      &flen2);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame2, flen2, 32000,
                                     sink_forward, &sink),
                 POPOPX_RELAY_DROPPED_TTL);
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 8, payload, 10, frame2,
                      &flen2);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame2, flen2, 32000,
                                     sink_forward, &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->dropped_ttl, 2);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->dropped_malformed, 1);

    /* Custom max_ttl rejects above the cap and forwards at the cap. */
    popopx_relay_init(&relay, &(popopx_relay_config){0, 3});
    CHECK_EQ_U64(relay.cfg.dedup_window_ms, 30000);
    CHECK_EQ_INT(relay.cfg.max_ttl, 3);
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 4, payload, 10, frame2,
                      &flen2);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame2, flen2, 10, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 3, payload, 10, frame2,
                      &flen2);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame2, flen2, 10, sink_forward,
                                     &sink),
                 POPOPX_RELAY_FORWARDED);
    CHECK_EQ_INT(popopx_mesh_packet_decode(sink.last, sink.last_len, &decoded),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(decoded.ttl, 2);

    /* max_ttl above 7 is clamped; zero window selects default. */
    popopx_relay_init(&relay, &(popopx_relay_config){0, 99});
    CHECK_EQ_U64(relay.cfg.dedup_window_ms, 30000);
    CHECK_EQ_INT(relay.cfg.max_ttl, 7);

    /* Forward callback failure counts malformed and does not burn packet_id. */
    memset(&sink, 0, sizeof(sink));
    sink.fail = 1;
    popopx_relay_init(&relay, NULL);
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 20, frame,
                      &flen);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 100, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->dropped_malformed, 1);
    sink.fail = 0;
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 100, sink_forward,
                                     &sink),
                 POPOPX_RELAY_FORWARDED);
    CHECK_EQ_INT(sink.calls, 1);

    /* Blind relay preserves flags/recipient/signature and unknown types. */
    memset(&sink, 0, sizeof(sink));
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = 1;
    pkt.type = 0x77;
    pkt.ttl = 6;
    pkt.timestamp = 42;
    for (i = 0; i < 8; i++) {
        pkt.sender_id[i] = (uint8_t)(0x10 + i);
        pkt.recipient_id[i] = (uint8_t)(0xA0 + i);
        pkt.signature[i] = (uint8_t)i;
    }
    pkt.has_recipient = 1;
    pkt.has_signature = 1;
    pkt.payload = payload;
    pkt.payload_length = 7;
    CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 0, frame, sizeof(frame),
                                           &flen),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 200, sink_forward,
                                     &sink),
                 POPOPX_RELAY_FORWARDED);
    CHECK_EQ_INT(popopx_mesh_packet_decode(sink.last, sink.last_len, &decoded),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(decoded.type, 0x77);
    CHECK_EQ_INT(decoded.ttl, 5);
    CHECK_EQ_INT(decoded.has_recipient, 1);
    CHECK_EQ_INT(decoded.has_signature, 1);
    CHECK_BYTES(decoded.recipient_id, pkt.recipient_id, 8);
    CHECK_BYTES(decoded.signature, pkt.signature, 8);
    CHECK_EQ_U64(decoded.timestamp, 42);
    CHECK_BYTES(decoded.payload, payload, 7);

    /* Malformed frames and argument guards. */
    CHECK_EQ_INT(popopx_relay_ingest(&relay, (const uint8_t *)"junk", 4, 300,
                                     sink_forward, &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, NULL, 0, 300, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 300, NULL, NULL),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(popopx_relay_ingest(NULL, frame, flen, 300, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_U64(stats->dropped_malformed, 4);

    /* Prune and reset. */
    popopx_relay_init(&relay, NULL);
    for (i = 0; i < 4; i++) {
        payload[0] = (uint8_t)i;
        build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 10,
                          frame, &flen);
        CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 100 + i,
                                         sink_forward, &sink),
                     POPOPX_RELAY_FORWARDED);
    }
    CHECK_EQ_U64(popopx_relay_prune(&relay, 100 + 29999), 0);
    CHECK_EQ_U64(popopx_relay_prune(&relay, 100 + 30000), 1);
    CHECK_EQ_U64(popopx_relay_prune(&relay, 30104), 3);
    CHECK_EQ_U64(popopx_relay_prune(NULL, 0), 0);
    popopx_relay_reset(&relay);
    CHECK_EQ_U64(relay.stats.forwarded, 0);
    CHECK_EQ_U64(relay.cfg.dedup_window_ms, 30000);
    CHECK_TRUE(popopx_relay_get_stats(NULL) == NULL);

    /* Full ring eviction: 257 distinct packets evict the oldest packet id. */
    popopx_relay_init(&relay, NULL);
    memset(&sink, 0, sizeof(sink));
    sink.calls = 1000; /* disable all[] capture */
    for (i = 0; i < 257; i++) {
        payload[0] = (uint8_t)i;
        payload[1] = (uint8_t)(i >> 8);
        build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 10,
                          frame, &flen);
        CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 500,
                                         sink_forward, &sink),
                     POPOPX_RELAY_FORWARDED);
    }
    CHECK_EQ_U64(popopx_relay_get_stats(&relay)->forwarded, 257);
    payload[0] = 1;
    payload[1] = 0;
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 10, frame,
                      &flen);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 500, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_DUPLICATE);
    payload[0] = 0;
    payload[1] = 0;
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 10, frame,
                      &flen);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 500, sink_forward,
                                     &sink),
                 POPOPX_RELAY_FORWARDED);
    payload[0] = 2;
    payload[1] = 0;
    build_relay_frame(&pkt, POPOPX_MESH_TYPE_MESSAGE, 5, payload, 10, frame,
                      &flen);
    CHECK_EQ_INT(popopx_relay_ingest(&relay, frame, flen, 500, sink_forward,
                                     &sink),
                 POPOPX_RELAY_DROPPED_DUPLICATE);
}

int main(void)
{
    test_dedup_normalize();
    test_dedup_claim();
    test_dedup_prune();
    test_relay();
    DUAL_TEST_SUMMARY();
}

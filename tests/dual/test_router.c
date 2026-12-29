/*
 * Host state-machine tests for popopx_transport_router:
 * 1) online send goes straight to SMP and reaches BRIDGED/DELIVERED;
 * 2) offline or SMP failure downgrades zero-delay to BLE Mesh and advances
 *    the single-check state;
 * 3) BLE receive fires the callback + ACK once and the SMP copy with the same
 *    shared_msg_id is silently deduplicated;
 * 4) offline backlog persists across restart and replays over SMP on return.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mock_hal.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/popopx_transport_router.h"
#include "popopx/pecs_crypto.h"

static const uint8_t k_phone_id[8] = {0xAA, 0xBB, 0xCC, 0xDD,
                                      0xEE, 0xFF, 0x01, 0x02};

typedef struct test_ctx {
    int messages;
    char last_id[POPOPX_MESH_ENVELOPE_ID_MAX + 1];
    size_t last_id_len;
    uint8_t last_id_bytes[16];
    int last_has_128bit;
    uint8_t last_sender[8];
    uint8_t last_recipient[8];
    int last_has_recipient;
    int last_source;
    uint8_t last_body[POPOPX_MESH_ENVELOPE_BODY_MAX];
    size_t last_body_len;
    uint64_t last_sent_at;
    int status_events;
    uint8_t last_old_status;
    uint8_t last_new_status;
    char last_status_id[33];
} test_ctx;

static void on_message_cb(void *ctx, const popopx_transport_router_message *msg)
{
    test_ctx *t = (test_ctx *)ctx;
    t->messages++;
    memset(t->last_id, 0, sizeof(t->last_id));
    if (msg->id_len <= POPOPX_MESH_ENVELOPE_ID_MAX) {
        memcpy(t->last_id, msg->id, msg->id_len);
        t->last_id[msg->id_len] = '\0';
        t->last_id_len = msg->id_len;
    }
    memcpy(t->last_id_bytes, msg->id_bytes, 16);
    t->last_has_128bit = msg->has_128bit_id;
    memcpy(t->last_sender, msg->sender_id, 8);
    memcpy(t->last_recipient, msg->recipient_id, 8);
    t->last_has_recipient = msg->has_recipient;
    t->last_source = (int)msg->source;
    if (msg->payload_len <= sizeof(t->last_body)) {
        memcpy(t->last_body, msg->payload, msg->payload_len);
        t->last_body_len = msg->payload_len;
    }
    t->last_sent_at = msg->sent_at;
}

static void on_status_cb(void *ctx, const popopx_outbox_record *rec,
                         uint8_t old_status)
{
    test_ctx *t = (test_ctx *)ctx;
    t->status_events++;
    t->last_old_status = old_status;
    t->last_new_status = rec->status;
    memcpy(t->last_status_id, rec->id_hex, 33);
}

static popopx_transport_router_callbacks g_cbs = {on_message_cb, on_status_cb};

static size_t build_env_json(uint8_t *out, size_t out_cap, const char *id,
                             const char *kind, const uint8_t *body,
                             size_t body_len, uint64_t sent_at)
{
    popopx_mesh_envelope env;
    size_t out_len = 0;
    popopx_mesh_envelope_init(&env);
    snprintf(env.id, sizeof(env.id), "%s", id);
    env.id_len = strlen(env.id);
    env.kind = strcmp(kind, "control") == 0 ? POPOPX_MESH_ENVELOPE_CONTROL
                                            : POPOPX_MESH_ENVELOPE_TEXT;
    if (body_len > sizeof(env.body))
        body_len = sizeof(env.body);
    if (body_len > 0)
        memcpy(env.body, body, body_len);
    env.body_len = body_len;
    env.sent_at = sent_at;
    CHECK_EQ_INT(popopx_mesh_envelope_encode(&env, out, out_cap, &out_len),
                 POPOPX_MESH_OK);
    return out_len;
}

static size_t build_packet(uint8_t *out, size_t out_cap, uint8_t type,
                           uint8_t ttl, const uint8_t sender[8],
                           const uint8_t *recipient, uint64_t timestamp,
                           const uint8_t *payload, size_t payload_len,
                           int padded)
{
    popopx_mesh_packet pkt;
    size_t out_len = 0;
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = POPOPX_MESH_PACKET_VERSION;
    pkt.type = type;
    pkt.ttl = ttl;
    pkt.timestamp = timestamp;
    memcpy(pkt.sender_id, sender, 8);
    if (recipient) {
        pkt.has_recipient = 1;
        pkt.flags |= POPOPX_MESH_FLAG_RECIPIENT;
        memcpy(pkt.recipient_id, recipient, 8);
    }
    pkt.payload = payload;
    pkt.payload_length = payload_len;
    CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, padded, out, out_cap,
                                           &out_len),
                 POPOPX_MESH_OK);
    return out_len;
}

static void check_envelope_matches(const uint8_t *json, size_t len,
                                   const char *expect_id,
                                   const uint8_t *expect_body,
                                   size_t expect_body_len,
                                   uint64_t expect_sent_at,
                                   const char *what)
{
    popopx_mesh_envelope env;
    g_dual_checks++;
    if (popopx_mesh_envelope_decode(json, len, &env) != POPOPX_MESH_OK) {
        fprintf(stderr, "FAIL %s: envelope decode failed\n", what);
        g_dual_failures++;
        return;
    }
    if (env.id_len != strlen(expect_id) ||
        memcmp(env.id, expect_id, env.id_len) != 0 ||
        env.kind != POPOPX_MESH_ENVELOPE_TEXT ||
        env.body_len != expect_body_len ||
        (expect_body_len > 0 &&
         memcmp(env.body, expect_body, expect_body_len) != 0) ||
        env.sent_at != expect_sent_at || env.hop_ttl != 5) {
        fprintf(stderr, "FAIL %s: envelope field mismatch\n", what);
        g_dual_failures++;
    }
}

static void test_online_smp(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t id[16];
    const uint8_t body[] = "hello over smp";
    const popopx_outbox_record *rec;
    char hex[33];
    size_t env_len;
    uint8_t env_json[1024];
    popopx_mesh_envelope env;

    mock_hal_init(&m, &hal);
    m.online = 1;
    m.ble_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.smp_ack_timeout_ms, 3000);
    CHECK_EQ_U64(r.cfg.ble_ack_timeout_ms, 5000);
    CHECK_EQ_U64(r.cfg.smp_retry_interval_ms, 3000);
    CHECK_EQ_U64(r.cfg.ble_retry_interval_ms, 5000);
    CHECK_EQ_U64(r.cfg.ble_max_retries, 2);
    CHECK_EQ_U64(r.cfg.hop_ttl, 5);
    CHECK_EQ_U64(r.cfg.mtu, 512);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 482);
    CHECK_BYTES(r.cfg.sender_id, "POPOPX01", 8);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 0);
    CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 0);
    CHECK_TRUE(strcmp(popopx_transport_router_status_name(
                          POPOPX_OUTBOX_PENDING), "pending") == 0);
    CHECK_TRUE(strcmp(popopx_transport_router_status_name(
                          POPOPX_OUTBOX_BLE_SENT), "ble_sent") == 0);
    CHECK_TRUE(strcmp(popopx_transport_router_status_name(
                          POPOPX_OUTBOX_BRIDGED), "bridged") == 0);
    CHECK_TRUE(strcmp(popopx_transport_router_status_name(
                          POPOPX_OUTBOX_DELIVERED), "delivered") == 0);
    CHECK_TRUE(strcmp(popopx_transport_router_status_name(9), "unknown") == 0);

    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_SMP_SENT);
    CHECK_EQ_U64(rec->smp_tx_count, 1);
    CHECK_EQ_U64(rec->ble_tx_count, 0);
    CHECK_EQ_U64(rec->recipient_fp_len, 16);
    CHECK_TRUE(strcmp(rec->recipient_fp, "aabbccddeeff0011") == 0);
    CHECK_BYTES(rec->recipient_id,
                ((const uint8_t[]){0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                                   0x11}),
                8);
    CHECK_EQ_U64(rec->sent_at_wall_ms, m.wall_ms);
    CHECK_EQ_U64(rec->payload_len, sizeof(body) - 1);
    CHECK_BYTES(rec->payload, body, sizeof(body) - 1);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 1);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_U64(m.smp_frame_count, 1);
    CHECK_TRUE(strcmp(m.smp_frames[0].recipient, "aabbccddeeff0011") == 0);
    env_len = m.smp_frames[0].len;
    check_envelope_matches(m.smp_frames[0].data, env_len, rec->id_hex, body,
                           sizeof(body) - 1, rec->sent_at_wall_ms,
                           "online smp envelope");
    memcpy(env_json, m.smp_frames[0].data, env_len);
    CHECK_EQ_INT(popopx_mesh_envelope_decode(env_json, env_len, &env),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(env.id_len, 32);
    CHECK_EQ_U64(env.body_len, sizeof(body) - 1);
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_BYTES(ctx.last_status_id, rec->id_hex, 33);
    CHECK_TRUE(m.storage_present);
    CHECK_TRUE(m.storage_writes >= 2);
    CHECK_BYTES(m.storage, "PPXQ", 4);
    CHECK_EQ_INT(m.storage[4], 1);
    CHECK_EQ_INT(m.storage[5], 1);

    /* SMP ack moves the record to the double-check state and persists. */
    snprintf(hex, sizeof(hex), "%s", rec->id_hex);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(
                     &r, "ffffffffffffffffffffffffffffffff"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, "short"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, NULL),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_TRUE(popopx_transport_router_find_hex(&r, hex) == rec);
    {
        char upper[33];
        size_t i;
        for (i = 0; i < 32; i++) {
            char c = hex[i];
            upper[i] = (c >= 'a' && c <= 'f') ? (char)(c - 'a' + 'A') : c;
        }
        upper[32] = '\0';
        CHECK_TRUE(popopx_transport_router_find_hex(&r, upper) == rec);
    }
    CHECK_TRUE(popopx_transport_router_find_hex(&r, "bad") == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, id) == rec);
    CHECK_TRUE(popopx_transport_router_find_id(&r, NULL) == NULL);
    CHECK_EQ_INT(popopx_transport_router_clear_delivered(&r), 1);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 0);
    CHECK_EQ_INT(popopx_transport_router_clear_delivered(&r), 0);
    popopx_transport_router_deinit(&r);
}

static void test_offline_ble(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t id[16];
    const uint8_t body[] = "hello over ble";
    const popopx_outbox_record *rec;
    popopx_mesh_packet pkt;
    popopx_mesh_envelope env;
    size_t i;

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_U64(rec->smp_tx_count, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(m.ble_frame_count, 1);
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BLE_SENT);

    CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[0].data,
                                           m.ble_frames[0].len, &pkt),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(pkt.version, 1);
    CHECK_EQ_INT(pkt.type, POPOPX_MESH_TYPE_MESSAGE);
    CHECK_EQ_INT(pkt.ttl, 5);
    CHECK_EQ_U64(pkt.timestamp, rec->sent_at_wall_ms);
    CHECK_BYTES(pkt.sender_id, "POPOPX01", 8);
    CHECK_EQ_INT(pkt.has_recipient, 1);
    CHECK_BYTES(pkt.recipient_id, rec->recipient_id, 8);
    CHECK_EQ_INT(pkt.has_signature, 0);
    CHECK_EQ_INT(popopx_mesh_envelope_decode(pkt.payload, pkt.payload_length,
                                             &env),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(env.kind, POPOPX_MESH_ENVELOPE_TEXT);
    CHECK_EQ_U64(env.id_len, 32);
    CHECK_BYTES(env.id, rec->id_hex, 32);
    CHECK_EQ_U64(env.body_len, sizeof(body) - 1);
    CHECK_BYTES(env.body, body, sizeof(body) - 1);

    /* Peer BLE_ACK raw control frame moves BLE_SENT -> DELIVERED. */
    {
        char ack[64];
        uint8_t payload[64];
        uint8_t frame[256];
        size_t payload_len;
        size_t frame_len;
        snprintf(ack, sizeof(ack), "BLE_ACK:%s", rec->id_hex);
        payload_len = strlen(ack);
        memcpy(payload, ack, payload_len);
        frame_len = build_packet(frame, sizeof(frame),
                                 POPOPX_MESH_TYPE_DELIVERY_ACK, 5, k_phone_id,
                                 NULL, m.wall_ms, payload, payload_len, 0);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame,
                                                          frame_len),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
        CHECK_EQ_INT(ctx.status_events, 2);
        CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_DELIVERED);
    }
    popopx_transport_router_deinit(&r);

    /* Online with SMP send failure downgrades immediately to BLE. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.smp_fail = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->smp_tx_count, 0);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_BLE_SENT);
    popopx_transport_router_deinit(&r);

    /* BLE not ready: stays PENDING, tick retries only after interval. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_ready = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(ctx.status_events, 0);
    m.ble_ready = 1;
    mock_hal_advance(&m, 4999);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    mock_hal_advance(&m, 1);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    popopx_transport_router_deinit(&r);

    /* BLE send failures keep PENDING and count only successful transmits. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_fail = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_U64(rec->ble_tx_count, 0);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(m.ble_calls, 2);
    m.ble_fail = 0;
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_ok_count, 1);
    {
        uint32_t max_tx = 1u + r.cfg.ble_max_retries;
        mock_hal_advance(&m, 5000);
        popopx_transport_router_tick(&r);
        CHECK_EQ_U64(rec->ble_tx_count, 2);
        mock_hal_advance(&m, 5000);
        popopx_transport_router_tick(&r);
        CHECK_EQ_U64(rec->ble_tx_count, max_tx);
        mock_hal_advance(&m, 5000);
        popopx_transport_router_tick(&r);
        CHECK_EQ_U64(rec->ble_tx_count, max_tx);
        CHECK_EQ_U64(rec->ble_tx_count, 3);
    }
    popopx_transport_router_deinit(&r);

    /* Online broadcast skips SMP and goes directly to BLE. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, NULL, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->has_recipient, 0);
    CHECK_EQ_U64(rec->recipient_fp_len, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[0].data,
                                           m.ble_frames[0].len, &pkt),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(pkt.has_recipient, 0);
    CHECK_EQ_INT(pkt.flags, 0);
    popopx_transport_router_deinit(&r);

    /* Non-hex recipient fingerprint is hashed to 8-byte recipient id. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "bob@example", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    {
        uint8_t hash[32];
        popopx_sha256(hash, (const uint8_t *)"bob@example", 11);
        CHECK_BYTES(rec->recipient_id, hash, 8);
    }
    CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[0].data,
                                           m.ble_frames[0].len, &pkt),
                 POPOPX_MESH_OK);
    CHECK_BYTES(pkt.sender_id, r.cfg.sender_id, 8);
    for (i = 0; i < 8; i++)
        CHECK_EQ_INT(pkt.sender_id[i], r.cfg.sender_id[i]);
    popopx_transport_router_deinit(&r);
}

static void test_dedup_and_ack(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    const char *id_hex = "0123456789abcdef0123456789abcdef";
    uint8_t id_bytes[16];
    uint8_t body[32];
    uint8_t json[1024];
    uint8_t frame[2048];
    size_t body_len = 15, json_len, frame_len;
    popopx_mesh_packet ack_pkt;
    popopx_mesh_control_frame cf;

    CHECK_EQ_INT(dual_unhex(id_hex, id_bytes, sizeof(id_bytes)),
                 sizeof(id_bytes));
    memcpy(body, "hello from ble", 15);

    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    json_len = build_env_json(json, sizeof(json), id_hex, "text", body,
                              body_len, 1700000000000ULL);
    frame_len = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESSAGE,
                             5, k_phone_id, r.cfg.sender_id, 1700000000000ULL,
                             json, json_len, 1 /* padded frame */);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_U64(ctx.last_id_len, 32);
    CHECK_TRUE(strcmp(ctx.last_id, id_hex) == 0);
    CHECK_BYTES(ctx.last_id_bytes, id_bytes, 16);
    CHECK_EQ_INT(ctx.last_has_128bit, 1);
    CHECK_BYTES(ctx.last_sender, k_phone_id, 8);
    CHECK_EQ_INT(ctx.last_has_recipient, 1);
    CHECK_BYTES(ctx.last_recipient, r.cfg.sender_id, 8);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_BLE);
    CHECK_EQ_U64(ctx.last_body_len, body_len);
    CHECK_BYTES(ctx.last_body, body, body_len);
    CHECK_EQ_U64(ctx.last_sent_at, 1700000000000ULL);

    /* Receiving over BLE sends exactly one BRIDGED_ACK back to the sender. */
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(m.ble_frame_count, 1);
    CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[0].data,
                                           m.ble_frames[0].len, &ack_pkt),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(ack_pkt.type, POPOPX_MESH_TYPE_BRIDGED_ACK);
    CHECK_EQ_INT(ack_pkt.ttl, 5);
    CHECK_EQ_INT(ack_pkt.has_recipient, 1);
    CHECK_BYTES(ack_pkt.recipient_id, k_phone_id, 8);
    CHECK_BYTES(ack_pkt.sender_id, r.cfg.sender_id, 8);
    CHECK_EQ_INT(popopx_mesh_control_parse(ack_pkt.payload,
                                           ack_pkt.payload_length, &cf),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(cf.kind, POPOPX_MESH_CONTROL_BRIDGED_ACK);
    CHECK_EQ_INT(cf.message_type, POPOPX_MESH_TYPE_BRIDGED_ACK);
    CHECK_EQ_U64(cf.argument_len, 32);
    CHECK_BYTES(cf.argument, id_hex, 32);
    CHECK_EQ_U64(popopx_dedup_size(&r.dedup), 1);
    CHECK_EQ_U64(popopx_dedup_hits(&r.dedup), 0);

    /* Duplicate BLE copy: silent, no callback, no second ACK. */
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(popopx_dedup_hits(&r.dedup), 1);

    /* Same id with different case also deduplicates (normalized id). */
    json_len = build_env_json(json, sizeof(json),
                              "0123456789ABCDEF0123456789ABCDEF", "text",
                              body, body_len, 1700000000001ULL);
    frame_len = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESSAGE,
                             5, k_phone_id, NULL, 1700000000001ULL, json,
                             json_len, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(popopx_dedup_hits(&r.dedup), 2);

    /* Returning online: SMP copy with same shared_msg_id is swallowed. */
    m.online = 1;
    m.wall_ms = 1700000005000ULL;
    CHECK_EQ_INT(popopx_transport_router_on_smp_data(&r, json, json_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(popopx_dedup_hits(&r.dedup), 3);
    CHECK_EQ_U64(popopx_dedup_size(&r.dedup), 1);

    /* A fresh SMP-only message triggers the callback once; no BLE ACK. */
    json_len = build_env_json(json, sizeof(json),
                              "fedcba9876543210fedcba9876543210", "text",
                              body, body_len, 1700000006000ULL);
    CHECK_EQ_INT(popopx_transport_router_on_smp_data(&r, json, json_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 2);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_SMP);
    CHECK_TRUE(strcmp(ctx.last_id,
                      "fedcba9876543210fedcba9876543210") == 0);
    CHECK_EQ_INT(ctx.last_has_recipient, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(popopx_dedup_size(&r.dedup), 2);
    CHECK_EQ_U64(popopx_dedup_hits(&r.dedup), 3);

    /* Control frames do not invoke the message callback or dedup. */
    {
        const char *ctrl = "SYS_POPOPX_REQ:popopx:/invite";
        json_len = build_env_json(json, sizeof(json),
                                  "11111111111111111111111111111111",
                                  "control", (const uint8_t *)ctrl,
                                  strlen(ctrl), 1700000007000ULL);
        CHECK_EQ_INT(popopx_transport_router_on_smp_data(&r, json, json_len),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(ctx.messages, 2);
        CHECK_EQ_U64(popopx_dedup_size(&r.dedup), 2);
        CHECK_EQ_INT(popopx_transport_router_on_smp_data(
                         &r, (const uint8_t *)"not json", 8),
                     POPOPX_ROUTER_ERR_FORMAT);
        CHECK_EQ_INT(popopx_transport_router_on_smp_data(&r, NULL, 0),
                     POPOPX_ROUTER_ERR_ARG);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(
                         &r, (const uint8_t *)"junk", 4),
                     POPOPX_ROUTER_ERR_FORMAT);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, NULL, 0),
                     POPOPX_ROUTER_ERR_ARG);
    }
    popopx_transport_router_deinit(&r);

    /* BLE received without BLE ready still calls back but sends no ACK. */
    mock_hal_init(&m, &hal);
    m.ble_ready = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    json_len = build_env_json(json, sizeof(json), id_hex, "text", body,
                              body_len, 1700000000000ULL);
    frame_len = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESSAGE,
                             5, k_phone_id, NULL, 1700000000000ULL, json,
                             json_len, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    popopx_transport_router_deinit(&r);

    /* Outbox ACK via envelope-wrapped BRIDGED_ACK control message. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    {
        uint8_t sent_id[16];
        const uint8_t msg[] = "ack me";
        const popopx_outbox_record *rec;
        char ctrl[64];
        uint8_t ctrl_env[1024];
        size_t ctrl_env_len;
        CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", msg,
                                         sizeof(msg) - 1, sent_id),
                     POPOPX_ROUTER_OK);
        rec = popopx_transport_router_find_id(&r, sent_id);
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        snprintf(ctrl, sizeof(ctrl), "BRIDGED_ACK:%s", rec->id_hex);
        ctrl_env_len = build_env_json(ctrl_env, sizeof(ctrl_env),
                                      "22222222222222222222222222222222",
                                      "control", (const uint8_t *)ctrl,
                                      strlen(ctrl), 1700000008000ULL);
        frame_len = build_packet(frame, sizeof(frame),
                                 POPOPX_MESH_TYPE_MESSAGE, 5, k_phone_id,
                                 NULL, 1700000008000ULL, ctrl_env,
                                 ctrl_env_len, 0);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame,
                                                          frame_len),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
        CHECK_EQ_INT(ctx.status_events, 2);
        CHECK_EQ_INT(ctx.messages, 0);
    }
    popopx_transport_router_deinit(&r);
}

static void test_persistence_and_backlog(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r1, r2;
    test_ctx ctx;
    uint8_t id[16];
    uint8_t saved_id[16];
    const uint8_t body[] = "offline backlog message";
    const popopx_outbox_record *rec;
    char saved_hex[33];

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r1, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r1, "1122334455667788", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r1, id);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    memcpy(saved_id, id, 16);
    memcpy(saved_hex, rec->id_hex, 33);
    CHECK_EQ_U64(m.storage_writes, 2); /* PENDING enqueue + BLE_SENT */
    popopx_transport_router_deinit(&r1);

    /* Reboot from the same NVS/flash blob: queue and status survive. */
    mock_hal_clear_transmissions(&m);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r2), 1);
    rec = popopx_transport_router_find_id(&r2, saved_id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r2);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_TRUE((rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT) != 0);
    CHECK_TRUE((rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) == 0);
    CHECK_TRUE(strcmp(rec->id_hex, saved_hex) == 0);
    CHECK_TRUE(strcmp(rec->recipient_fp, "1122334455667788") == 0);
    CHECK_BYTES(rec->recipient_id,
                ((const uint8_t[]){0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88}),
                8);
    CHECK_EQ_U64(rec->payload_len, sizeof(body) - 1);
    CHECK_BYTES(rec->payload, body, sizeof(body) - 1);
    CHECK_EQ_U64(rec->sent_at_wall_ms, 1795614944000ULL);
    CHECK_EQ_U64(rec->smp_tx_count, 0);
    CHECK_EQ_U64(rec->ble_tx_count, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 0);

    /* Network returns: tick replays the backlog over SMP without BLE. */
    m.online = 1;
    popopx_transport_router_tick(&r2);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_U64(m.smp_frame_count, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_U64(rec->smp_tx_count, 1);
    CHECK_TRUE((rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) != 0);
    check_envelope_matches(m.smp_frames[0].data, m.smp_frames[0].len,
                           saved_hex, body, sizeof(body) - 1,
                           rec->sent_at_wall_ms, "replayed smp envelope");
    CHECK_TRUE(strcmp(m.smp_frames[0].recipient, "1122334455667788") == 0);
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);

    /* Subsequent tick while waiting for ack neither resends nor downgrades. */
    popopx_transport_router_tick(&r2);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);

    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r2, saved_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(ctx.status_events, 2);
    popopx_transport_router_deinit(&r2);

    /* DELIVERED state and clear_delivered persist across another restart. */
    memset(&ctx, 0, sizeof(ctx));
    {
        popopx_transport_router r3;
        CHECK_EQ_INT(popopx_transport_router_init(&r3, &hal, NULL, &g_cbs,
                                                  &ctx),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_U64(popopx_transport_router_outbox_count(&r3), 1);
        rec = popopx_transport_router_find_id(&r3, saved_id);
        CHECK_TRUE(rec != NULL);
        if (rec) {
            CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
            CHECK_EQ_U64(rec->payload_len, sizeof(body) - 1);
            CHECK_BYTES(rec->payload, body, sizeof(body) - 1);
        }
        CHECK_EQ_INT(popopx_transport_router_clear_delivered(&r3), 1);
        CHECK_EQ_U64(popopx_transport_router_outbox_count(&r3), 0);
        popopx_transport_router_deinit(&r3);
    }
    {
        popopx_transport_router r4;
        mock_hal_clear_transmissions(&m);
        memset(&ctx, 0, sizeof(ctx));
        CHECK_EQ_INT(popopx_transport_router_init(&r4, &hal, NULL, &g_cbs,
                                                  &ctx),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_U64(popopx_transport_router_outbox_count(&r4), 0);
        popopx_transport_router_deinit(&r4);
    }
}

static void test_smp_timeout_and_storage_errors(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r, r2;
    popopx_transport_router_config cfg;
    test_ctx ctx;
    uint8_t id[16];
    const uint8_t body[] = "timeout fallback";
    const popopx_outbox_record *rec;

    /* Ack timeout downgrades a BRIDGED message to BLE. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    mock_hal_clear_storage(&m);
    popopx_transport_router_config_default(&cfg);
    cfg.smp_ack_timeout_ms = 3000;
    cfg.smp_retry_interval_ms = 10000;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    mock_hal_advance(&m, 2999);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    mock_hal_advance(&m, 1);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, rec->id_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r);

    /* Periodic SMP retry resends while inside a long ack timeout. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    popopx_transport_router_config_default(&cfg);
    cfg.smp_ack_timeout_ms = 10000;
    cfg.smp_retry_interval_ms = 3000;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    mock_hal_advance(&m, 2999);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.smp_calls, 1);
    mock_hal_advance(&m, 1);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.smp_calls, 2);
    CHECK_EQ_U64(rec->smp_tx_count, 2);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(m.ble_calls, 0);
    mock_hal_advance(&m, 3000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.smp_calls, 3);
    mock_hal_advance(&m, 4000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    popopx_transport_router_deinit(&r);

    /* Corrupt CRC, bad magic and storage I/O errors on reload. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    popopx_transport_router_deinit(&r);
    CHECK_TRUE(m.storage_len > 12);
    m.storage[m.storage_len - 1] ^= 0x01u;
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r2), 0);
    popopx_transport_router_deinit(&r2);
    m.storage[m.storage_len - 1] ^= 0x01u;
    m.storage[0] = 'X';
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_ERR_FORMAT);
    popopx_transport_router_deinit(&r2);
    m.storage_fail_read = 1;
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_ERR_STORAGE);
    popopx_transport_router_deinit(&r2);
    m.storage_fail_read = 0;
    mock_hal_clear_storage(&m);
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    popopx_transport_router_deinit(&r2);

    /* Write failure is recorded but queuing/BLE still works. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.storage_fail_write = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(r.last_persist_error, POPOPX_HAL_ERR_IO);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(m.ble_calls, 1);
    m.storage_fail_write = 0;
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, rec->id_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(r.last_persist_error, POPOPX_HAL_OK);
    CHECK_TRUE(m.storage_present);
    popopx_transport_router_deinit(&r);

    CHECK_EQ_INT(popopx_transport_router_init(NULL, NULL, NULL, NULL, NULL),
                 POPOPX_ROUTER_ERR_ARG);
}

static void test_outbox_full_and_eviction(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t ids[POPOPX_ROUTER_OUTBOX_CAPACITY][16];
    uint8_t extra_id[16];
    uint8_t extra2_id[16];
    int i;
    const popopx_outbox_record *rec;

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    for (i = 0; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        char payload[32];
        snprintf(payload, sizeof(payload), "msg-%d", i);
        CHECK_EQ_INT(popopx_send_message(&r, NULL, (const uint8_t *)payload,
                                         strlen(payload), ids[i]),
                     POPOPX_ROUTER_OK);
    }
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) != NULL);

    /* A full outbox never rejects a valid new message. With no DELIVERED
     * record it evicts the oldest undelivered slot; equal timestamps fall back
     * to runtime enqueue order, so repeated overflow stays FIFO. */
    CHECK_EQ_INT(popopx_send_message(&r, NULL, (const uint8_t *)"overflow", 8,
                                     extra_id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, extra_id) != NULL);
    for (i = 1; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++)
        CHECK_TRUE(popopx_transport_router_find_id(&r, ids[i]) != NULL);

    CHECK_EQ_INT(popopx_send_message(&r, NULL, (const uint8_t *)"overflow2", 9,
                                     extra2_id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[1]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, extra_id) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, extra2_id) != NULL);
    for (i = 2; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++)
        CHECK_TRUE(popopx_transport_router_find_id(&r, ids[i]) != NULL);
    CHECK_EQ_INT(popopx_send_message(&r, NULL, NULL, 513, extra_id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_send_message(NULL, NULL, NULL, 0, extra_id),
                 POPOPX_ROUTER_ERR_ARG);

    /* The 32-slot queue persists across restart without the evicted IDs. */
    popopx_transport_router_deinit(&r);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[1]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, extra2_id) != NULL);
    rec = popopx_transport_router_find_id(&r, extra2_id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_U64(rec->payload_len, 9);
        CHECK_BYTES(rec->payload, "overflow2", 9);
    }
    for (i = 2; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++)
        CHECK_TRUE(popopx_transport_router_find_id(&r, ids[i]) != NULL);
    popopx_transport_router_deinit(&r);
}

static void test_outbox_eviction_policy(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t ids[POPOPX_ROUTER_OUTBOX_CAPACITY][16];
    uint8_t new_delivered[16];
    uint8_t new_oldest[16];
    uint8_t new_after_restart[16];
    char delivered_hex[33];
    int i;
    int events_before;
    uint8_t status_before;
    const popopx_outbox_record *rec;

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    for (i = 0; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        char payload[32];
        mock_hal_advance(&m, 1000);
        snprintf(payload, sizeof(payload), "aged-%d", i);
        CHECK_EQ_INT(popopx_send_message(&r, NULL, (const uint8_t *)payload,
                                         strlen(payload), ids[i]),
                     POPOPX_ROUTER_OK);
    }
    rec = popopx_transport_router_find_id(&r, ids[10]);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    memcpy(delivered_hex, rec->id_hex, 33);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);

    /* DELIVERED slots are reclaimed before evicting older live records. */
    mock_hal_advance(&m, 1000);
    CHECK_EQ_INT(popopx_send_message(&r, NULL,
                                     (const uint8_t *)"reclaim", 7,
                                     new_delivered),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[10]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_delivered) != NULL);
    for (i = 0; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (i != 10)
            CHECK_TRUE(popopx_transport_router_find_id(&r, ids[i]) != NULL);
    }

    /* A late ACK for the reclaimed delivered ID must not touch the new slot. */
    rec = popopx_transport_router_find_id(&r, new_delivered);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        status_before = rec->status;
        events_before = ctx.status_events;
        CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(rec->status, status_before);
        CHECK_EQ_INT(ctx.status_events, events_before);
    }

    /* With no DELIVERED records left, the oldest timestamped slot is evicted. */
    mock_hal_advance(&m, 1000);
    CHECK_EQ_INT(popopx_send_message(&r, NULL, (const uint8_t *)"evict-oldest",
                                     12, new_oldest),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[1]) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_delivered) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_oldest) != NULL);

    /* Restart preserves the 32 surviving records and timestamp ordering. */
    popopx_transport_router_deinit(&r);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[0]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[1]) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_delivered) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_oldest) != NULL);
    mock_hal_advance(&m, 1000);
    CHECK_EQ_INT(popopx_send_message(&r, NULL,
                                     (const uint8_t *)"after-restart", 13,
                                     new_after_restart),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[1]) == NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, ids[2]) != NULL);
    CHECK_TRUE(popopx_transport_router_find_id(&r, new_after_restart) != NULL);
    popopx_transport_router_deinit(&r);
}

static void test_outbox_max_storage(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t ids[POPOPX_ROUTER_OUTBOX_CAPACITY][16];
    uint8_t big[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    char fp[POPOPX_ROUTER_MAX_RECIPIENT_FP + 1];
    char relay[POPOPX_ROUTER_MAX_RELAY_ADDRESS + 1];
    char queue[POPOPX_ROUTER_MAX_QUEUE_ID + 1];
    char route_fp[POPOPX_ROUTER_MAX_RECIPIENT_FP + 1];
    popopx_router_smp_route route;
    int i;
    const popopx_outbox_record *rec;

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    memset(big, 'Z', sizeof(big));
    memset(fp, 'f', POPOPX_ROUTER_MAX_RECIPIENT_FP);
    fp[POPOPX_ROUTER_MAX_RECIPIENT_FP] = '\0';
    memset(relay, 'r', POPOPX_ROUTER_MAX_RELAY_ADDRESS);
    relay[POPOPX_ROUTER_MAX_RELAY_ADDRESS] = '\0';
    memset(queue, 'q', POPOPX_ROUTER_MAX_QUEUE_ID);
    queue[POPOPX_ROUTER_MAX_QUEUE_ID] = '\0';
    memset(&route, 0, sizeof(route));
    route.mode = POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2;
    route.relay_address = relay;
    memset(route.recipient_key, 0x42, sizeof(route.recipient_key));
    route.queue_id = queue;
    for (i = 0; i < (int)POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        big[0] = (uint8_t)(0x10 + i);
        CHECK_EQ_INT(popopx_send_message_with_route(
                         &r, fp, &route, big, sizeof(big), ids[i]),
                     POPOPX_ROUTER_OK);
    }
    for (i = 0; i < (int)POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++) {
        memset(route_fp, 'p', POPOPX_ROUTER_MAX_RECIPIENT_FP);
        route_fp[0] = (char)('a' + i);
        route_fp[POPOPX_ROUTER_MAX_RECIPIENT_FP] = '\0';
        CHECK_EQ_INT(popopx_transport_router_set_route(&r, route_fp, &route),
                     POPOPX_ROUTER_OK);
    }
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_TRUE(m.storage_len <= POPOPX_ROUTER_STORAGE_MAX);
    CHECK_EQ_U64(m.storage_len, 32u * 1674u + 8u * 1126u + 12u);

    /* The worst-case 32-record + 8-contact-route blob reloads intact. */
    popopx_transport_router_deinit(&r);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    rec = popopx_transport_router_find_id(
        &r, ids[POPOPX_ROUTER_OUTBOX_CAPACITY - 1u]);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_U64(rec->payload_len, POPOPX_ROUTER_MAX_PAYLOAD_BYTES);
        CHECK_EQ_INT(rec->payload[0], 0x10 + (int)POPOPX_ROUTER_OUTBOX_CAPACITY - 1);
        CHECK_EQ_U64(rec->recipient_fp_len, POPOPX_ROUTER_MAX_RECIPIENT_FP);
        CHECK_EQ_INT(rec->has_public_route, 1);
        CHECK_EQ_U64(rec->relay_address_len,
                     POPOPX_ROUTER_MAX_RELAY_ADDRESS);
        CHECK_EQ_U64(rec->queue_id_len, POPOPX_ROUTER_MAX_QUEUE_ID);
    }
    for (i = 0; i < (int)POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++)
        CHECK_TRUE(r.contact_routes[i].used != 0u);
    popopx_transport_router_deinit(&r);
}


static void test_config_normalization(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    popopx_transport_router_config cfg;
    uint8_t custom_sender[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t id[16];
    uint8_t zero_payload_unused = 0;
    char long_fp[66];
    const popopx_outbox_record *rec;

    mock_hal_init(&m, &hal);
    popopx_transport_router_config_default(&cfg);
    CHECK_EQ_U64(cfg.smp_ack_timeout_ms, 3000);
    CHECK_EQ_U64(cfg.ble_ack_timeout_ms, 5000);
    CHECK_EQ_U64(cfg.smp_retry_interval_ms, 3000);
    CHECK_EQ_U64(cfg.ble_retry_interval_ms, 5000);
    CHECK_EQ_U64(cfg.ble_max_retries, 2);
    CHECK_EQ_U64(cfg.hop_ttl, 5);
    CHECK_EQ_U64(cfg.mtu, 512);
    CHECK_EQ_U64(cfg.fragment_payload_bytes, 0);

    /* A zeroed config gets defaults and clamps on init. */
    memset(&cfg, 0, sizeof(cfg));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.smp_ack_timeout_ms, 3000);
    CHECK_EQ_U64(r.cfg.ble_ack_timeout_ms, 5000);
    CHECK_EQ_U64(r.cfg.smp_retry_interval_ms, 3000);
    CHECK_EQ_U64(r.cfg.ble_retry_interval_ms, 5000);
    CHECK_EQ_U64(r.cfg.ble_max_retries, 0);
    CHECK_EQ_U64(r.cfg.hop_ttl, 5);
    CHECK_EQ_U64(r.cfg.mtu, 512);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 482);
    CHECK_BYTES(r.cfg.sender_id, "POPOPX01", 8);
    popopx_transport_router_deinit(&r);

    memset(&cfg, 0, sizeof(cfg));
    cfg.hop_ttl = 9;
    cfg.mtu = 2000;
    cfg.dedup_max_age_ms = 1234;
    cfg.ble_max_retries = 5;
    memcpy(cfg.sender_id, custom_sender, 8);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.hop_ttl, 7);
    CHECK_EQ_U64(r.cfg.mtu, 1024);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 994);
    CHECK_EQ_U64(r.cfg.ble_max_retries, 5);
    CHECK_EQ_U64(popopx_dedup_max_age_ms(&r.dedup), 1234);
    CHECK_BYTES(r.cfg.sender_id, custom_sender, 8);
    popopx_transport_router_deinit(&r);

    memset(&cfg, 0, sizeof(cfg));
    cfg.hop_ttl = 1;
    cfg.mtu = 100;
    cfg.fragment_payload_bytes = 10; /* <=13 selects mtu-30 */
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.hop_ttl, 1);
    CHECK_EQ_U64(r.cfg.mtu, 100);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 70);
    CHECK_BYTES(r.cfg.sender_id, "POPOPX01", 8);
    popopx_transport_router_deinit(&r);

    cfg.fragment_payload_bytes = 60;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 60);
    popopx_transport_router_deinit(&r);

    cfg.fragment_payload_bytes = 500;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.fragment_payload_bytes, 70);
    popopx_transport_router_deinit(&r);

    /* Argument validation on the unified send entry point. */
    mock_hal_clear_storage(&m);
    m.online = 0;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    memset(long_fp, 'a', 65);
    long_fp[65] = '\0';
    CHECK_EQ_INT(popopx_send_message(&r, long_fp, &zero_payload_unused, 1,
                                     id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_send_message(&r, NULL, NULL, 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_send_message(&r, NULL, NULL, 0, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 1);
    rec = popopx_transport_router_find_hex(&r, r.outbox[0].id_hex);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_U64(rec->payload_len, 0);
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_INT(rec->has_recipient, 0);
    }
    popopx_transport_router_deinit(&r);

    /* Random source failure uses the fallback id generator. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.random_fail = 1;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    {
        uint8_t ids[3][16];
        size_t i, j;
        const uint8_t v[] = "fallback";
        for (i = 0; i < 3; i++) {
            CHECK_EQ_INT(popopx_send_message(&r, NULL, v, sizeof(v) - 1,
                                             ids[i]),
                         POPOPX_ROUTER_OK);
            for (j = 0; j < i; j++)
                CHECK_TRUE(memcmp(ids[i], ids[j], 16) != 0);
            CHECK_TRUE(popopx_transport_router_find_id(&r, ids[i]) != NULL);
        }
        CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 3);
    }
    popopx_transport_router_deinit(&r);
}

static void init_public_route(popopx_router_smp_route *route,
                              const uint8_t key[32], const char *relay,
                              const char *queue)
{
    memset(route, 0, sizeof(*route));
    route->mode = POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2;
    route->relay_address = relay;
    route->queue_id = queue;
    memcpy(route->recipient_key, key, 32);
}

static void test_public_bridge_routes(void)
{
    uint8_t key[32];
    uint8_t id[16];
    uint8_t saved_id[16];
    char saved_hex[33];
    const uint8_t body[] = "hello direct public smp relay";
    popopx_router_smp_route route;
    popopx_transport_router_config cfg;
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r, r2, r3;
    test_ctx ctx;
    const popopx_outbox_record *rec;
    const popopx_contact_route *cr;
    uint64_t before;
    size_t i;

    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x31u + i);
    init_public_route(&route, key, "smp://relay.example:5223", "queue-42");

    /* Contact route: persisted, used by send_message, public success -> ACK. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "peer-public", &route),
                 POPOPX_ROUTER_OK);
    cr = popopx_transport_router_find_route(&r, "peer-public");
    CHECK_TRUE(cr != NULL);
    if (!cr) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(cr->smp_mode, POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2);
    CHECK_EQ_U64(cr->relay_address_len, strlen(route.relay_address));
    CHECK_TRUE(strcmp(cr->relay_address, route.relay_address) == 0);
    CHECK_BYTES(cr->recipient_key, key, 32);
    CHECK_EQ_U64(cr->queue_id_len, strlen(route.queue_id));
    CHECK_TRUE(strcmp(cr->queue_id, route.queue_id) == 0);

    CHECK_EQ_INT(popopx_send_message(&r, "peer-public", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags,
                 POPOPX_OUTBOX_FLAG_SMP_SENT | POPOPX_OUTBOX_FLAG_SMP_ROUTE);
    CHECK_EQ_INT(rec->smp_mode, POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2);
    CHECK_EQ_INT(rec->has_public_route, 1);
    CHECK_EQ_U64(rec->relay_address_len, strlen(route.relay_address));
    CHECK_TRUE(strcmp(rec->relay_address, route.relay_address) == 0);
    CHECK_BYTES(rec->recipient_key, key, 32);
    CHECK_EQ_U64(rec->queue_id_len, strlen(route.queue_id));
    CHECK_TRUE(strcmp(rec->queue_id, route.queue_id) == 0);
    CHECK_EQ_U64(rec->smp_tx_count, 1);
    CHECK_EQ_U64(rec->ble_tx_count, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_INT(m.smp_public_ok_count, 1);
    CHECK_EQ_U64(m.public_frame_count, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_TRUE(m.public_frame_count == 1);
    if (m.public_frame_count == 1) {
        CHECK_TRUE(strcmp(m.public_frames[0].recipient,
                          "peer-public") == 0);
        CHECK_TRUE(strcmp(m.public_frames[0].relay_address,
                          route.relay_address) == 0);
        CHECK_BYTES(m.public_frames[0].recipient_key, key, 32);
        CHECK_TRUE(strcmp(m.public_frames[0].queue_id,
                          route.queue_id) == 0);
        check_envelope_matches(m.public_frames[0].data,
                               m.public_frames[0].len, rec->id_hex, body,
                               sizeof(body) - 1, rec->sent_at_wall_ms,
                               "public smp envelope");
    }
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);
    memcpy(saved_id, id, 16);
    memcpy(saved_hex, rec->id_hex, 33);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, saved_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r);

    /* Contact route and delivered record survive a reboot. */
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    cr = popopx_transport_router_find_route(&r2, "peer-public");
    CHECK_TRUE(cr != NULL);
    if (cr) {
        CHECK_TRUE(strcmp(cr->relay_address, route.relay_address) == 0);
        CHECK_BYTES(cr->recipient_key, key, 32);
        CHECK_TRUE(strcmp(cr->queue_id, route.queue_id) == 0);
    }
    rec = popopx_transport_router_find_id(&r2, saved_id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
        CHECK_EQ_INT(rec->has_public_route, 1);
        CHECK_TRUE(strcmp(rec->relay_address, route.relay_address) == 0);
        CHECK_BYTES(rec->recipient_key, key, 32);
        CHECK_TRUE(strcmp(rec->queue_id, route.queue_id) == 0);
    }
    CHECK_EQ_INT(popopx_transport_router_clear_route(&r2, "peer-public"),
                 POPOPX_ROUTER_OK);
    CHECK_TRUE(popopx_transport_router_find_route(&r2, "peer-public") ==
               NULL);
    CHECK_EQ_INT(popopx_transport_router_clear_route(&r2, "peer-public"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    popopx_transport_router_deinit(&r2);
    CHECK_EQ_INT(popopx_transport_router_init(&r3, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_TRUE(popopx_transport_router_find_route(&r3, "peer-public") ==
               NULL);
    rec = popopx_transport_router_find_id(&r3, saved_id);
    CHECK_TRUE(rec != NULL);
    if (rec)
        CHECK_EQ_INT(rec->has_public_route, 1);
    popopx_transport_router_deinit(&r3);

    /* Explicit route captured in the outbox survives offline restart. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    before = m.mono_ms;
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-offline", &route, body, sizeof(body) - 1,
                     id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(m.mono_ms, before);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->flags,
                 POPOPX_OUTBOX_FLAG_BLE_SENT | POPOPX_OUTBOX_FLAG_SMP_ROUTE);
    CHECK_EQ_INT(rec->smp_mode, POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2);
    CHECK_EQ_INT(rec->has_public_route, 1);
    CHECK_TRUE(strcmp(rec->relay_address, route.relay_address) == 0);
    CHECK_BYTES(rec->recipient_key, key, 32);
    CHECK_TRUE(strcmp(rec->queue_id, route.queue_id) == 0);
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    memcpy(saved_id, id, 16);
    memcpy(saved_hex, rec->id_hex, 33);
    popopx_transport_router_deinit(&r);

    mock_hal_clear_transmissions(&m);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r2, saved_id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r2);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->has_public_route, 1);
    CHECK_TRUE(strcmp(rec->relay_address, route.relay_address) == 0);
    CHECK_BYTES(rec->recipient_key, key, 32);
    CHECK_TRUE(strcmp(rec->queue_id, route.queue_id) == 0);
    popopx_transport_router_tick(&r2);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_TRUE((rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) != 0);
    CHECK_TRUE((rec->flags & POPOPX_OUTBOX_FLAG_SMP_ROUTE) != 0);
    CHECK_EQ_U64(rec->smp_tx_count, 1);
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_U64(m.public_frame_count, 1);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 0);
    if (m.public_frame_count == 1) {
        CHECK_TRUE(strcmp(m.public_frames[0].relay_address,
                          route.relay_address) == 0);
        CHECK_BYTES(m.public_frames[0].recipient_key, key, 32);
        CHECK_TRUE(strcmp(m.public_frames[0].queue_id,
                          route.queue_id) == 0);
        check_envelope_matches(m.public_frames[0].data,
                               m.public_frames[0].len, saved_hex, body,
                               sizeof(body) - 1, rec->sent_at_wall_ms,
                               "replayed public smp envelope");
    }
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r2, saved_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r2);

    /* Unreachable relay: immediate zero-delay BLE fallback. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.smp_public_fail = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    before = m.mono_ms;
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-public", &route, body, sizeof(body) - 1,
                     id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(m.mono_ms, before);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->flags,
                 POPOPX_OUTBOX_FLAG_BLE_SENT | POPOPX_OUTBOX_FLAG_SMP_ROUTE);
    CHECK_EQ_U64(rec->smp_tx_count, 0);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_INT(m.smp_public_ok_count, 0);
    CHECK_EQ_U64(m.public_frame_count, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BLE_SENT);
    popopx_transport_router_deinit(&r);

    /* Queue full: immediate zero-delay BLE fallback, no retry tick needed. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.smp_public_queue_full = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    before = m.mono_ms;
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-public", &route, body, sizeof(body) - 1,
                     id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(m.mono_ms, before);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_U64(rec->smp_tx_count, 0);
        CHECK_EQ_U64(rec->ble_tx_count, 1);
    }
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_INT(m.smp_public_ok_count, 0);
    CHECK_EQ_U64(m.public_frame_count, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    popopx_transport_router_deinit(&r);

    /* Offline with a valid public route never calls public SMP. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-public", &route, body, sizeof(body) - 1,
                     id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_BLE_SENT |
                                     POPOPX_OUTBOX_FLAG_SMP_ROUTE);
    }
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    popopx_transport_router_deinit(&r);

    /* Public ACK timeout (3000 ms) triggers BLE fallback. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    mock_hal_clear_storage(&m);
    popopx_transport_router_config_default(&cfg);
    cfg.smp_retry_interval_ms = 10000;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-public", &route, body, sizeof(body) - 1,
                     id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    mock_hal_advance(&m, 2999);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(m.ble_calls, 0);
    mock_hal_advance(&m, 1);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, rec->id_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r);
}

static void test_public_route_validation(void)
{
    uint8_t key[32];
    uint8_t id[16];
    char long_str[514];
    char fp[66];
    popopx_router_smp_route route;
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    const uint8_t body[] = "route validation";
    const popopx_outbox_record *rec;
    size_t i;

    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x71u + i);
    init_public_route(&route, key, "smp://relay.example:5223", "q");

    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);

    /* Invalid explicit routes are rejected before touching the outbox. */
    route.mode = 0;
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    route.mode = 4;
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 0);
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 0);

    init_public_route(&route, key, "smp://relay.example:5223", "q");
    route.relay_address = NULL;
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    route.relay_address = "";
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    memset(long_str, 'r', sizeof(long_str));
    long_str[513] = '\0';
    route.relay_address = long_str;
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    long_str[512] = '\0';
    route.relay_address = long_str;
    route.queue_id = "q";
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 1);
    init_public_route(&route, key, "smp://relay.example:5223", "q");
    memset(long_str, 'q', sizeof(long_str));
    long_str[513] = '\0';
    route.queue_id = long_str;
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 1);
    init_public_route(&route, key, "smp://relay.example:5223", "q");
    memset(route.recipient_key, 0, 32);
    CHECK_EQ_INT(popopx_send_message_with_route(&r, "peer", &route, body,
                                                sizeof(body) - 1, id),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 1);
    init_public_route(&route, key, "smp://relay.example:5223", "q");

    /* set_route / clear_route / find_route argument and capacity bounds. */
    CHECK_EQ_INT(popopx_transport_router_set_route(NULL, "peer", &route),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, NULL, &route),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "peer", NULL),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "", &route),
                 POPOPX_ROUTER_ERR_ARG);
    memset(fp, 'f', 65);
    fp[65] = '\0';
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, fp, &route),
                 POPOPX_ROUTER_ERR_ARG);
    route.mode = 0;
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "peer", &route),
                 POPOPX_ROUTER_ERR_ARG);
    init_public_route(&route, key, "smp://r", NULL);
    for (i = 0; i < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++) {
        snprintf(fp, sizeof(fp), "contact-%u", (unsigned)i);
        CHECK_EQ_INT(popopx_transport_router_set_route(&r, fp, &route),
                     POPOPX_ROUTER_OK);
        CHECK_TRUE(popopx_transport_router_find_route(&r, fp) != NULL);
    }
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "contact-8", &route),
                 POPOPX_ROUTER_ERR_FULL);
    CHECK_EQ_INT(popopx_transport_router_clear_route(&r, "contact-0"),
                 POPOPX_ROUTER_OK);
    CHECK_TRUE(popopx_transport_router_find_route(&r, "contact-0") == NULL);
    CHECK_EQ_INT(popopx_transport_router_clear_route(&r, "contact-0"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    CHECK_EQ_INT(popopx_transport_router_clear_route(&r, NULL),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_transport_router_clear_route(NULL, "x"),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_TRUE(popopx_transport_router_find_route(NULL, "x") == NULL);
    CHECK_TRUE(popopx_transport_router_find_route(&r, NULL) == NULL);
    CHECK_TRUE(popopx_transport_router_find_route(&r, "nope") == NULL);
    popopx_transport_router_deinit(&r);

    /* Explicit GATEWAY_V1 ignores route fields and calls gateway SMP. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    memset(&route, 0, sizeof(route));
    route.mode = POPOPX_SMP_ROUTE_GATEWAY_V1;
    route.relay_address = "ignored-relay";
    route.queue_id = "ignored-queue";
    memcpy(route.recipient_key, key, 32);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-gw", &route, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
        CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_SMP_SENT);
        CHECK_EQ_INT(rec->smp_mode, POPOPX_ROUTER_SMP_MODE_GATEWAY_V1);
        CHECK_EQ_INT(rec->has_public_route, 0);
        CHECK_EQ_U64(rec->relay_address_len, 0);
        CHECK_EQ_U64(rec->queue_id_len, 0);
        CHECK_TRUE(rec->recipient_key[0] == 0);
    }
    CHECK_EQ_INT(m.smp_calls, 1);
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_U64(m.smp_frame_count, 1);
    popopx_transport_router_deinit(&r);

    /* Public route works without recipient_fp (key is the only target). */
    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    init_public_route(&route, key, "smp://relay-null.example:5223", NULL);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, NULL, &route, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
        CHECK_EQ_INT(rec->has_recipient, 0);
        CHECK_EQ_INT(rec->has_public_route, 1);
        CHECK_EQ_U64(rec->recipient_fp_len, 0);
        CHECK_EQ_U64(rec->queue_id_len, 0);
        CHECK_EQ_INT(rec->flags,
                     POPOPX_OUTBOX_FLAG_SMP_SENT |
                         POPOPX_OUTBOX_FLAG_SMP_ROUTE);
        CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, rec->id_hex),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    }
    CHECK_EQ_INT(m.smp_public_calls, 1);
    CHECK_EQ_U64(m.public_frame_count, 1);
    if (m.public_frame_count == 1) {
        CHECK_TRUE(m.public_frames[0].recipient[0] == '\0');
        CHECK_TRUE(m.public_frames[0].queue_id[0] == '\0');
        CHECK_TRUE(strcmp(m.public_frames[0].relay_address,
                          "smp://relay-null.example:5223") == 0);
    }
    popopx_transport_router_deinit(&r);
}

static void test_outbound_fragmentation(void)
{
    static uint8_t payload[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t id[16];
    const popopx_outbox_record *rec;
    popopx_mesh_assembler as;
    popopx_mesh_assembler_outcome out;
    popopx_mesh_packet decoded;
    popopx_mesh_envelope env;
    uint8_t complete[POPOPX_ROUTER_REASSEMBLY_MAX];
    size_t complete_len = 0;
    size_t i;
    size_t frame_count;
    uint64_t sender_be;
    uint64_t first_fid = 0;
    int have_fid = 0;

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    for (i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(33u + (i % 90u));
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", payload,
                                     sizeof(payload), id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    frame_count = m.ble_frame_count;
    CHECK_EQ_U64(frame_count, 2);
    CHECK_EQ_INT(m.ble_calls, 2);
    CHECK_EQ_INT(m.ble_ok_count, 2);

    sender_be = 0;
    for (i = 0; i < 8; i++)
        sender_be = (sender_be << 8) | r.cfg.sender_id[i];

    popopx_mesh_assembler_init(&as, 0, 0, 0);
    for (i = 0; i < frame_count; i++) {
        popopx_mesh_fragment_header fh;
        CHECK_TRUE(m.ble_frames[i].len <= r.cfg.mtu);
        CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[i].data,
                                               m.ble_frames[i].len, &decoded),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(decoded.type, POPOPX_MESH_TYPE_FRAGMENT);
        CHECK_EQ_INT(decoded.ttl, 5);
        CHECK_BYTES(decoded.sender_id, r.cfg.sender_id, 8);
        CHECK_EQ_INT(decoded.has_recipient, 1);
        CHECK_BYTES(decoded.recipient_id, rec->recipient_id, 8);
        CHECK_EQ_INT(popopx_mesh_fragment_header_parse(&decoded, &fh),
                     POPOPX_MESH_OK);
        CHECK_EQ_U64(fh.sender, sender_be);
        CHECK_EQ_U64(fh.index, i);
        CHECK_EQ_U64(fh.total, frame_count);
        CHECK_EQ_INT(fh.original_type, POPOPX_MESH_TYPE_MESSAGE);
        if (!have_fid) {
            first_fid = fh.fragment_id;
            have_fid = 1;
        } else {
            CHECK_EQ_U64(fh.fragment_id, first_fid);
        }
    }
    /* First full fragment packet is exactly 512 bytes on the wire. */
    CHECK_EQ_U64(m.ble_frames[0].len, 512);

    /* Feed fragments out of order into the PopopxMeshKit-compatible
     * assembler and recover the exact envelope JSON. */
    for (i = frame_count; i > 0; i--) {
        popopx_mesh_append_kind want =
            (i == 1) ? POPOPX_MESH_APPEND_COMPLETE
                     : POPOPX_MESH_APPEND_STORED;
        CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[i - 1].data,
                                               m.ble_frames[i - 1].len,
                                               &decoded),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_assembler_append(&as, &decoded, i,
                                                  complete, sizeof(complete),
                                                  &complete_len, &out),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(out.kind, want);
    }
    CHECK_EQ_U64(popopx_mesh_assembler_in_flight(&as), 0);
    CHECK_EQ_U64(out.fragment_id, first_fid);
    CHECK_EQ_INT(popopx_mesh_envelope_decode(complete, complete_len, &env),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(env.body_len, sizeof(payload));
    CHECK_BYTES(env.body, payload, sizeof(payload));
    CHECK_EQ_U64(env.id_len, 32);
    CHECK_BYTES(env.id, rec->id_hex, 32);
    CHECK_EQ_U64(env.sent_at, rec->sent_at_wall_ms);
    popopx_mesh_assembler_destroy(&as);
    popopx_transport_router_deinit(&r);
}

static void test_inbound_fragmentation(void)
{
    static uint8_t body[1850];
    static uint8_t json[4096];
    static uint8_t frames[8][MOCK_BLE_FRAME_MAX];
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    popopx_mesh_packet src, frag, decoded;
    popopx_mesh_control_frame cf;
    const char *id_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    size_t json_len, count = 0, i, frame_len;
    size_t lens[8];
    uint8_t fid[8] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28};
    char ack_expect[64];
    uint8_t idx;

    for (i = 0; i < sizeof(body); i++)
        body[i] = (uint8_t)('a' + (i % 26u));
    mock_hal_init(&m, &hal);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    json_len = build_env_json(json, sizeof(json), id_hex, "text", body,
                              sizeof(body), 1700000010000ULL);
    CHECK_TRUE(json_len <= POPOPX_ROUTER_REASSEMBLY_MAX);
    CHECK_TRUE(json_len > 1024);

    memset(&src, 0, sizeof(src));
    src.version = POPOPX_MESH_PACKET_VERSION;
    src.type = POPOPX_MESH_TYPE_MESSAGE;
    src.ttl = 5;
    src.timestamp = 1700000010000ULL;
    memcpy(src.sender_id, k_phone_id, 8);
    src.has_recipient = 1;
    src.flags |= POPOPX_MESH_FLAG_RECIPIENT;
    memcpy(src.recipient_id, r.cfg.sender_id, 8);
    src.payload = json;
    src.payload_length = json_len;
    CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 482, &count),
                 POPOPX_MESH_OK);
    CHECK_TRUE(count >= 3 && count <= 8);
    for (i = 0; i < count; i++) {
        static uint8_t frag_payload[1024];
        size_t payload_len = 0;
        CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                         &src, fid, 482, i, frag_payload,
                         sizeof(frag_payload), &frag, &payload_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_encode(
                         &frag, i == count - 1 ? 1 : 0, frames[i],
                         sizeof(frames[i]), &frame_len),
                     POPOPX_MESH_OK);
        lens[i] = frame_len;
    }

    /* Out-of-order delivery with a padded fragment and one duplicate. */
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[count - 1],
                                                      lens[count - 1]),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 1);
    CHECK_EQ_INT(ctx.messages, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[0],
                                                      lens[0]),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 0);
    if (count > 2) {
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[0],
                                                          lens[0]),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 1);
        for (idx = 1; idx < (uint8_t)(count - 1); idx++) {
            int last = (size_t)idx + 2u == count;
            CHECK_EQ_INT(popopx_transport_router_on_ble_frame(
                             &r, frames[idx], lens[idx]),
                         POPOPX_ROUTER_OK);
            if (!last)
                CHECK_EQ_INT(ctx.messages, 0);
        }
    }
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_BYTES(ctx.last_body, body, sizeof(body));
    CHECK_EQ_U64(ctx.last_body_len, sizeof(body));
    CHECK_TRUE(strcmp(ctx.last_id, id_hex) == 0);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_BLE);
    CHECK_BYTES(ctx.last_sender, k_phone_id, 8);
    CHECK_EQ_INT(ctx.last_has_recipient, 1);
    CHECK_BYTES(ctx.last_recipient, r.cfg.sender_id, 8);
    CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 0);

    CHECK_EQ_U64(m.ble_frame_count, 1);
    CHECK_EQ_INT(popopx_mesh_packet_decode(m.ble_frames[0].data,
                                           m.ble_frames[0].len, &decoded),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(decoded.type, POPOPX_MESH_TYPE_BRIDGED_ACK);
    CHECK_BYTES(decoded.recipient_id, k_phone_id, 8);
    CHECK_EQ_INT(popopx_mesh_control_parse(decoded.payload,
                                           decoded.payload_length, &cf),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(cf.kind, POPOPX_MESH_CONTROL_BRIDGED_ACK);
    snprintf(ack_expect, sizeof(ack_expect), "BRIDGED_ACK:%s", id_hex);
    (void)ack_expect;
    CHECK_EQ_U64(cf.argument_len, 32);
    CHECK_BYTES(cf.argument, id_hex, 32);
    popopx_transport_router_deinit(&r);
}

static void test_inbound_fragment_edges(void)
{
    static uint8_t raw[2049];
    static uint8_t frames[8][MOCK_BLE_FRAME_MAX];
    static uint8_t json[4096];
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    popopx_mesh_packet src, frag;
    size_t count = 0, i, frame_len;
    uint8_t fid[8] = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38};
    uint8_t small[5] = {1, 2, 3, 4, 5};

    memset(&ctx, 0, sizeof(ctx));
    mock_hal_init(&m, &hal);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);

    /* Reassembled bytes above 2048 are rejected without a callback. */
    for (i = 0; i < sizeof(raw); i++)
        raw[i] = (uint8_t)(i & 0xFFu);
    memset(&src, 0, sizeof(src));
    src.version = POPOPX_MESH_PACKET_VERSION;
    src.type = POPOPX_MESH_TYPE_MESSAGE;
    src.ttl = 5;
    src.timestamp = 123;
    memcpy(src.sender_id, k_phone_id, 8);
    src.payload = raw;
    src.payload_length = sizeof(raw);
    CHECK_EQ_INT(popopx_mesh_fragmenter_count(&src, 469, &count),
                 POPOPX_MESH_OK);
    for (i = 0; i < count; i++) {
        static uint8_t frag_payload[1024];
        size_t payload_len = 0;
        CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                         &src, fid, 469, i, frag_payload,
                         sizeof(frag_payload), &frag, &payload_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_encode(&frag, 0, frames[i],
                                               sizeof(frames[i]),
                                               &frame_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[i],
                                                          frame_len),
                     POPOPX_ROUTER_OK);
    }
    CHECK_EQ_INT(ctx.messages, 0);
    CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 0);
    CHECK_EQ_U64(m.ble_frame_count, 0);

    /* Short fragment header is ignored, not fatal. */
    memset(&frag, 0, sizeof(frag));
    frag.version = 1;
    frag.type = POPOPX_MESH_TYPE_FRAGMENT;
    frag.ttl = 5;
    memcpy(frag.sender_id, k_phone_id, 8);
    frag.payload = small;
    frag.payload_length = sizeof(small);
    /* 14 header + 8 sender + 5 payload = 27 bytes. */
    {
        uint8_t shortbuf[64];
        CHECK_EQ_INT(popopx_mesh_packet_encode(&frag, 0, shortbuf,
                                               sizeof(shortbuf), &frame_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, shortbuf,
                                                          frame_len),
                     POPOPX_ROUTER_OK);
    }
    CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 0);
    CHECK_EQ_INT(ctx.messages, 0);

    /* Frames claiming our own sender_id are loopback-ignored. */
    json[0] = 0;
    {
        size_t json_len = build_env_json(json, sizeof(json),
                                         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                         "text", (const uint8_t *)"self",
                                         4, 1700000020000ULL);
        memset(&src, 0, sizeof(src));
        src.version = POPOPX_MESH_PACKET_VERSION;
        src.type = POPOPX_MESH_TYPE_MESSAGE;
        src.ttl = 5;
        src.timestamp = 1700000020000ULL;
        memcpy(src.sender_id, r.cfg.sender_id, 8);
        src.payload = json;
        src.payload_length = json_len;
        CHECK_EQ_INT(popopx_mesh_packet_encode(&src, 0, frames[0],
                                               sizeof(frames[0]),
                                               &frame_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[0],
                                                          frame_len),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(ctx.messages, 0);
        CHECK_EQ_U64(m.ble_frame_count, 0);
        /* Own-sender fragments never reach the assembler even if incomplete. */
        src.payload = raw;
        src.payload_length = 469;
        CHECK_EQ_INT(popopx_mesh_fragmenter_make(
                         &src, fid, 482, 0, json, sizeof(json), &frag,
                         &frame_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_mesh_packet_encode(&frag, 0, frames[0],
                                               sizeof(frames[0]),
                                               &frame_len),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frames[0],
                                                          frame_len),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_U64(popopx_transport_router_in_flight_fragments(&r), 0);
    }

    /* Corrupt wire frames are rejected. */
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, small, 0),
                 POPOPX_ROUTER_ERR_ARG);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, small, 5),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, NULL, 1),
                 POPOPX_ROUTER_ERR_ARG);
    popopx_transport_router_deinit(&r);
}

static void test_native_public_route(void)
{
    uint8_t key[32];
    uint8_t id[16];
    uint8_t saved_id[16];
    char saved_hex[33];
    const uint8_t body[] = "hello native public route";
    popopx_router_smp_route route;
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r, r2;
    test_ctx ctx;
    const popopx_outbox_record *rec;
    const popopx_contact_route *cr;
    uint64_t before;
    size_t i;

    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x51u + i);
    memset(&route, 0, sizeof(route));
    route.mode = POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_NATIVE_V1;
    route.relay_address = "smp://native-relay.example:443";
    route.queue_id = "native-queue";
    memcpy(route.recipient_key, key, 32);

    mock_hal_init(&m, &hal);
    m.online = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_transport_router_set_route(&r, "peer-native",
                                                   &route),
                 POPOPX_ROUTER_OK);
    cr = popopx_transport_router_find_route(&r, "peer-native");
    CHECK_TRUE(cr != NULL);
    if (cr)
        CHECK_EQ_INT(cr->smp_mode,
                     POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-native", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags,
                 POPOPX_OUTBOX_FLAG_SMP_SENT | POPOPX_OUTBOX_FLAG_SMP_ROUTE);
    CHECK_EQ_INT(rec->smp_mode,
                 POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
    CHECK_EQ_INT(rec->has_public_route, 1);
    CHECK_EQ_INT(rec->smp_tx_count, 1);
    CHECK_EQ_INT(rec->ble_tx_count, 0);
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_INT(m.smp_public_native_calls, 1);
    CHECK_EQ_INT(m.smp_public_native_ok_count, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_U64(m.public_frame_count, 0);
    CHECK_EQ_U64(m.native_frame_count, 1);
    if (m.native_frame_count == 1) {
        CHECK_TRUE(strcmp(m.native_frames[0].recipient,
                          "peer-native") == 0);
        CHECK_TRUE(strcmp(m.native_frames[0].relay_address,
                          route.relay_address) == 0);
        CHECK_BYTES(m.native_frames[0].recipient_key, key, 32);
        CHECK_TRUE(strcmp(m.native_frames[0].queue_id,
                          route.queue_id) == 0);
        CHECK_TRUE(strcmp(m.native_frames[0].message_id,
                          rec->id_hex) == 0);
        check_envelope_matches(m.native_frames[0].data,
                               m.native_frames[0].len, rec->id_hex, body,
                               sizeof(body) - 1, rec->sent_at_wall_ms,
                               "native smp envelope");
    }
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, rec->id_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r);

    /* Contact route and outbox snapshot survive reboot with mode 0x03. */
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    cr = popopx_transport_router_find_route(&r2, "peer-native");
    CHECK_TRUE(cr != NULL);
    if (cr) {
        CHECK_EQ_INT(cr->smp_mode,
                     POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
        CHECK_TRUE(strcmp(cr->relay_address, route.relay_address) == 0);
        CHECK_BYTES(cr->recipient_key, key, 32);
        CHECK_TRUE(strcmp(cr->queue_id, route.queue_id) == 0);
    }
    rec = popopx_transport_router_find_id(&r2, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
        CHECK_EQ_INT(rec->smp_mode,
                     POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
        CHECK_EQ_INT(rec->has_public_route, 1);
    }
    popopx_transport_router_deinit(&r2);

    /* Offline native route captures mode and replays via native op. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-native", &route, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->smp_mode,
                 POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
    CHECK_EQ_INT(rec->has_public_route, 1);
    CHECK_EQ_INT(m.smp_public_native_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    memcpy(saved_id, id, 16);
    memcpy(saved_hex, rec->id_hex, 33);
    popopx_transport_router_deinit(&r);
    m.online = 1;
    mock_hal_clear_transmissions(&m);
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r2, saved_id);
    CHECK_EQ_INT(rec != NULL, 1);
    popopx_transport_router_tick(&r2);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
        CHECK_EQ_INT(rec->smp_mode,
                     POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1);
    }
    CHECK_EQ_INT(m.smp_public_native_calls, 1);
    CHECK_EQ_INT(m.smp_public_calls, 0);
    CHECK_EQ_U64(m.native_frame_count, 1);
    if (m.native_frame_count == 1) {
        CHECK_TRUE(strcmp(m.native_frames[0].message_id, saved_hex) == 0);
        CHECK_TRUE(strcmp(m.native_frames[0].relay_address,
                          route.relay_address) == 0);
        CHECK_TRUE(strcmp(m.native_frames[0].queue_id,
                          route.queue_id) == 0);
        check_envelope_matches(m.native_frames[0].data,
                               m.native_frames[0].len, saved_hex, body,
                               sizeof(body) - 1, rec->sent_at_wall_ms,
                               "replayed native smp envelope");
    }
    popopx_transport_router_deinit(&r2);

    /* Native send failure and missing HAL op both fall back immediately. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.smp_public_native_fail = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    before = m.mono_ms;
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-native", &route, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(m.mono_ms, before);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_INT(rec->smp_tx_count, 0);
        CHECK_EQ_INT(rec->ble_tx_count, 1);
    }
    CHECK_EQ_INT(m.smp_public_native_calls, 1);
    CHECK_EQ_INT(m.smp_public_native_ok_count, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    popopx_transport_router_deinit(&r);

    mock_hal_init(&m, &hal);
    m.online = 1;
    m.ops.smp_send_public_native = NULL;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message_with_route(
                     &r, "peer-native", &route, body, sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
        CHECK_EQ_INT(rec->smp_tx_count, 0);
    }
    CHECK_EQ_INT(m.smp_public_native_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 1);
    popopx_transport_router_deinit(&r);
}

static void test_ble_ack_resend_stop(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t id[16];
    const uint8_t body[] = "ble retry until ack";
    const popopx_outbox_record *rec;
    char ack[64];
    uint8_t payload[64];
    uint8_t frame[256];
    size_t payload_len;
    size_t frame_len;

    /* Without an ACK: retry at 5 s, cap at 1 + ble_max_retries (3 tx). */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(r.cfg.ble_retry_interval_ms, 5000);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    mock_hal_advance(&m, 4999);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    mock_hal_advance(&m, 1);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 2);
    CHECK_EQ_INT(m.ble_calls, 2);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 3);
    CHECK_EQ_INT(m.ble_calls, 3);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 3);
    CHECK_EQ_INT(m.ble_calls, 3);
    popopx_transport_router_deinit(&r);

    /* Raw phone BRIDGED_ACK (0x33) marks DELIVERED and stops retries. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(m.ble_calls, 1);
    snprintf(ack, sizeof(ack), "BRIDGED_ACK:%s", rec->id_hex);
    payload_len = strlen(ack);
    memcpy(payload, ack, payload_len);
    frame_len = build_packet(frame, sizeof(frame),
                             POPOPX_MESH_TYPE_BRIDGED_ACK, 5, k_phone_id,
                             r.cfg.sender_id, m.wall_ms, payload,
                             payload_len, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(ctx.messages, 0);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(m.ble_calls, 1);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    mock_hal_advance(&m, 20000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    /* A second ACK for the same id is idempotent. */
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.messages, 0);
    popopx_transport_router_deinit(&r);

    /* Wrong-id BRIDGED_ACK does not stop retries; legacy BLE_ACK does. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011", body,
                                     sizeof(body) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    memcpy(payload, "BRIDGED_ACK:00000000000000000000000000000000", 44);
    payload_len = 44;
    frame_len = build_packet(frame, sizeof(frame),
                             POPOPX_MESH_TYPE_BRIDGED_ACK, 5, k_phone_id,
                             r.cfg.sender_id, m.wall_ms, payload,
                             payload_len, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 2);
    CHECK_EQ_INT(m.ble_calls, 2);
    snprintf(ack, sizeof(ack), "BLE_ACK:%s", rec->id_hex);
    payload_len = strlen(ack);
    memcpy(payload, ack, payload_len);
    frame_len = build_packet(frame, sizeof(frame),
                             POPOPX_MESH_TYPE_DELIVERY_ACK, 5, k_phone_id,
                             r.cfg.sender_id, m.wall_ms, payload,
                             payload_len, 0);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, frame_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    mock_hal_advance(&m, 5000);
    popopx_transport_router_tick(&r);
    CHECK_EQ_U64(rec->ble_tx_count, 2);
    CHECK_EQ_INT(m.ble_calls, 2);
    popopx_transport_router_deinit(&r);
}

static void test_late_smp_ack_idempotent(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    test_ctx ctx;
    uint8_t first_id[16];
    uint8_t extra_id[16];
    char delivered_hex[33];
    char upper_hex[33];
    char payload[32];
    const popopx_outbox_record *rec;
    int events_before;
    uint8_t status_before;
    size_t i;

    /* Clear-delivered: late status=0 ACK for a reclaimed record is OK. */
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.ble_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011",
                                     (const uint8_t *)"deliver-me", 10,
                                     first_id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, first_id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    memcpy(delivered_hex, rec->id_hex, 33);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(popopx_transport_router_clear_delivered(&r), 1);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 0);
    CHECK_TRUE(popopx_transport_router_find_hex(&r, delivered_hex) == NULL);

    events_before = ctx.status_events;
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.status_events, events_before);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r), 0);
    for (i = 0; i < 32u; i++) {
        char c = delivered_hex[i];
        upper_hex[i] = (c >= 'a' && c <= 'f') ? (char)(c - 'a' + 'A') : c;
    }
    upper_hex[32] = '\0';
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, upper_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.status_events, events_before);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(
                     &r, "ffffffffffffffffffffffffffffffff"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, "short"),
                 POPOPX_ROUTER_ERR_NOT_FOUND);

    /* Slot-reuse: late ACK for an evicted DELIVERED record is OK and must
     * not touch the new record occupying that slot. */
    popopx_transport_router_deinit(&r);
    mock_hal_init(&m, &hal);
    m.online = 1;
    m.ble_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, NULL, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011",
                                     (const uint8_t *)"reclaim-me", 10,
                                     first_id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, first_id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r);
        return;
    }
    memcpy(delivered_hex, rec->id_hex, 33);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    for (i = 1; i < (size_t)POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        uint8_t id[16];
        snprintf(payload, sizeof(payload), "fill-%u", (unsigned)i);
        CHECK_EQ_INT(popopx_send_message(
                         &r, "aabbccddeeff0011", (const uint8_t *)payload,
                         strlen(payload), id),
                     POPOPX_ROUTER_OK);
    }
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r),
                 POPOPX_ROUTER_OUTBOX_CAPACITY);
    CHECK_EQ_INT(popopx_send_message(&r, "aabbccddeeff0011",
                                     (const uint8_t *)"new-slot", 8,
                                     extra_id),
                 POPOPX_ROUTER_OK);
    CHECK_TRUE(popopx_transport_router_find_id(&r, first_id) == NULL);
    rec = popopx_transport_router_find_id(&r, extra_id);
    CHECK_TRUE(rec != NULL);
    if (rec) {
        status_before = rec->status;
        events_before = ctx.status_events;
        CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r, delivered_hex),
                     POPOPX_ROUTER_OK);
        CHECK_EQ_INT(rec->status, status_before);
        CHECK_EQ_INT(ctx.status_events, events_before);
    }
    popopx_transport_router_deinit(&r);
}

int main(void)
{
    test_online_smp();
    test_offline_ble();
    test_dedup_and_ack();
    test_persistence_and_backlog();
    test_smp_timeout_and_storage_errors();
    test_outbox_full_and_eviction();
    test_outbox_eviction_policy();
    test_outbox_max_storage();
    test_config_normalization();
    test_public_bridge_routes();
    test_public_route_validation();
    test_outbound_fragmentation();
    test_inbound_fragmentation();
    test_inbound_fragment_edges();
    test_native_public_route();
    test_ble_ack_resend_stop();
    test_late_smp_ack_idempotent();
    DUAL_TEST_SUMMARY();
}

/*
 * Host tests for multi-link BLE blind relay, LoRa bridge framing and the
 * router's native 61-byte inbound carrier + offline BLE/LoRa fallback:
 * - popopx_lora_bridge frame/ACK encode/decode, CRC and bounds;
 * - popopx_ble_relay bidirectional forwarding, local-first delivery, TTL,
 *   dedup, no-target and send-failure accounting;
 * - router MESH_BRIDGE (0x42) 61-byte phone-native unseal, BRIDGED_ACK,
 *   legacy JSON TEXT compatibility and rejection of tampered carriers;
 * - offline fallback selection, LoRa ACK delivery, inbound LoRa MESSAGE
 *   acknowledgement (LoRa ACK + 0x33 BLE ACK) and retry timers.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mock_hal.h"
#include "popopx/pecs_crypto.h"
#include "popopx/popopx_ble_relay.h"
#include "popopx/popopx_lora_bridge.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/popopx_transport_router.h"

static const uint8_t k_phone_id[8] = {0xAA, 0xBB, 0xCC, 0xDD,
                                      0xEE, 0xFF, 0x01, 0x02};

typedef struct router_ctx {
    int messages;
    char last_id[POPOPX_MESH_ENVELOPE_ID_MAX + 1];
    size_t last_id_len;
    uint8_t last_sender[8];
    uint8_t last_recipient[8];
    int last_has_recipient;
    int last_source;
    uint8_t last_body[POPOPX_MESH_ENVELOPE_BODY_MAX];
    size_t last_body_len;
    int status_events;
    uint8_t last_old_status;
    uint8_t last_new_status;
} router_ctx;

static void on_message_cb(void *ctx, const popopx_transport_router_message *msg)
{
    router_ctx *t = (router_ctx *)ctx;
    t->messages++;
    memset(t->last_id, 0, sizeof(t->last_id));
    if (msg->id_len <= POPOPX_MESH_ENVELOPE_ID_MAX) {
        memcpy(t->last_id, msg->id, msg->id_len);
        t->last_id[msg->id_len] = '\0';
        t->last_id_len = msg->id_len;
    }
    memcpy(t->last_sender, msg->sender_id, 8);
    memcpy(t->last_recipient, msg->recipient_id, 8);
    t->last_has_recipient = msg->has_recipient;
    t->last_source = (int)msg->source;
    if (msg->payload_len <= sizeof(t->last_body)) {
        memcpy(t->last_body, msg->payload, msg->payload_len);
        t->last_body_len = msg->payload_len;
    }
}

static void on_status_cb(void *ctx, const popopx_outbox_record *rec,
                         uint8_t old_status)
{
    router_ctx *t = (router_ctx *)ctx;
    t->status_events++;
    t->last_old_status = old_status;
    t->last_new_status = rec->status;
}

static popopx_transport_router_callbacks g_cbs = {on_message_cb, on_status_cb};

static size_t b64_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0;
    size_t o = 0;

    CHECK_TRUE(cap > ((len + 2u) / 3u) * 4u);
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8) |
                     (uint32_t)in[i + 2u];
        out[o++] = tbl[(v >> 18) & 0x3Fu];
        out[o++] = tbl[(v >> 12) & 0x3Fu];
        out[o++] = tbl[(v >> 6) & 0x3Fu];
        out[o++] = tbl[v & 0x3Fu];
        i += 3u;
    }
    if (len - i == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 0x3Fu];
        out[o++] = tbl[(v >> 12) & 0x3Fu];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = tbl[(v >> 18) & 0x3Fu];
        out[o++] = tbl[(v >> 12) & 0x3Fu];
        out[o++] = tbl[(v >> 6) & 0x3Fu];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static size_t build_env_json(uint8_t *out, size_t out_cap, const char *id,
                             const uint8_t *body, size_t body_len,
                             uint64_t sent_at)
{
    popopx_mesh_envelope env;
    size_t out_len = 0;

    popopx_mesh_envelope_init(&env);
    snprintf(env.id, sizeof(env.id), "%s", id);
    env.id_len = strlen(env.id);
    env.kind = POPOPX_MESH_ENVELOPE_TEXT;
    if (body_len > sizeof(env.body))
        body_len = sizeof(env.body);
    if (body_len > 0u)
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
                           const uint8_t *payload, size_t payload_len)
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
    CHECK_EQ_INT(popopx_mesh_packet_encode(&pkt, 0, out, out_cap, &out_len),
                 POPOPX_MESH_OK);
    return out_len;
}

static size_t build_bridge_json(uint8_t *out, size_t out_cap,
                                const char *message_id, const uint8_t *carrier,
                                size_t carrier_len)
{
    char b64[4096];
    int n;

    CHECK_TRUE(sizeof(b64) > ((carrier_len + 2u) / 3u) * 4u + 1u);
    (void)b64_encode(carrier, carrier_len, b64, sizeof(b64));
    n = snprintf((char *)out, out_cap,
                 "{\"ciphertext\":\"%s\",\"hop_ttl\":5,"
                 "\"local_mesh_only\":false,\"message_id\":\"%s\","
                 "\"packet_id\":\"pkt-1\",\"payload_kind\":\"TEXT\"}",
                 b64, message_id);
    CHECK_TRUE(n > 0 && (size_t)n < out_cap);
    return (size_t)n;
}

static void check_bridged_ack(const mock_ble_frame *f, const uint8_t sender[8],
                              const uint8_t recipient[8], const char *arg)
{
    popopx_mesh_packet pkt;
    popopx_mesh_control_frame cf;

    CHECK_EQ_INT(popopx_mesh_packet_decode(f->data, f->len, &pkt),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(pkt.type, POPOPX_MESH_TYPE_BRIDGED_ACK);
    CHECK_EQ_INT(pkt.has_recipient, 1);
    CHECK_BYTES(pkt.sender_id, sender, 8);
    CHECK_BYTES(pkt.recipient_id, recipient, 8);
    CHECK_EQ_INT(popopx_mesh_control_parse(pkt.payload, pkt.payload_length,
                                           &cf),
                 POPOPX_MESH_OK);
    CHECK_EQ_INT(cf.kind, POPOPX_MESH_CONTROL_BRIDGED_ACK);
    CHECK_EQ_U64(cf.argument_len, strlen(arg));
    CHECK_BYTES(cf.argument, arg, strlen(arg));
}

/* ---- LoRa bridge frame codec ------------------------------------------- */

static void test_lora_bridge_codec(void)
{
    uint8_t frame[POPOPX_LORA_MAX_FRAME + 16u];
    uint8_t payload[POPOPX_LORA_MAX_PAYLOAD + 8u];
    uint8_t big[POPOPX_LORA_MAX_FRAME + 16u];
    const uint8_t *out_payload = NULL;
    size_t frame_len = 0;
    size_t payload_len = 0;
    uint8_t type = 0;
    char id[POPOPX_LORA_MAX_ID + 1u];
    size_t id_len = 0;
    size_t i;

    for (i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(i * 3u + 1u);

    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, payload,
                                          37u, frame, sizeof(frame),
                                          &frame_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_U64(frame_len, POPOPX_LORA_OVERHEAD + 37u);
    CHECK_BYTES(frame, "PLB1", 4);
    CHECK_EQ_INT(frame[4], POPOPX_LORA_TYPE_MESSAGE);
    CHECK_EQ_INT(frame[5], 0);
    CHECK_EQ_INT(frame[6], 37);

    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(type, POPOPX_LORA_TYPE_MESSAGE);
    CHECK_EQ_U64(payload_len, 37u);
    CHECK_BYTES(out_payload, payload, 37);
    CHECK_TRUE(out_payload == frame + POPOPX_LORA_HEADER_LEN);

    /* Argument and capacity validation. */
    CHECK_EQ_INT(popopx_lora_frame_encode(1u, NULL, 1u, frame, sizeof(frame),
                                          &frame_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_encode(1u, payload, 1u, NULL,
                                          sizeof(frame), &frame_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_encode(1u, payload, 1u, frame,
                                          sizeof(frame), NULL),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, payload,
                                          POPOPX_LORA_MAX_PAYLOAD + 1u, frame,
                                          sizeof(frame), &frame_len),
                 POPOPX_LORA_ERR_TOO_LARGE);
    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, payload,
                                          10u, frame, 16u, &frame_len),
                 POPOPX_LORA_ERR_BUFFER);

    /* Maximum payload fits exactly in 233 bytes. */
    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, payload,
                                          POPOPX_LORA_MAX_PAYLOAD, frame,
                                          sizeof(frame), &frame_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_U64(frame_len, POPOPX_LORA_MAX_FRAME);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_U64(payload_len, POPOPX_LORA_MAX_PAYLOAD);

    /* Truncation, magic, length/CRC corruption. */
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len - 1u, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_FORMAT);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, 3u, &type, &out_payload,
                                          &payload_len),
                 POPOPX_LORA_ERR_FORMAT);
    memcpy(big, frame, frame_len);
    big[0] = 'X';
    CHECK_EQ_INT(popopx_lora_frame_decode(big, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_FORMAT);
    memcpy(big, frame, frame_len);
    big[POPOPX_LORA_HEADER_LEN + 4u] ^= 0x01u;
    CHECK_EQ_INT(popopx_lora_frame_decode(big, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_CRC);
    memcpy(big, frame, frame_len);
    big[frame_len - 1u] ^= 0x01u;
    CHECK_EQ_INT(popopx_lora_frame_decode(big, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_CRC);
    memcpy(big, frame, frame_len);
    big[5] = 0x01u;
    big[6] = 0x00u; /* claims 256 payload bytes > max */
    CHECK_EQ_INT(popopx_lora_frame_decode(big, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_FORMAT);
    CHECK_EQ_INT(popopx_lora_frame_decode(NULL, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, NULL,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, &type, NULL,
                                          &payload_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, &type,
                                          &out_payload, NULL),
                 POPOPX_LORA_ERR_ARG);

    /* ACK helpers. */
    CHECK_EQ_INT(popopx_lora_encode_ack("0123456789abcdef", frame,
                                        sizeof(frame), &frame_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_lora_frame_decode(frame, frame_len, &type,
                                          &out_payload, &payload_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(type, POPOPX_LORA_TYPE_ACK);
    CHECK_EQ_INT(popopx_lora_decode_ack(out_payload, payload_len, id,
                                        &id_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_U64(id_len, 16u);
    CHECK_TRUE(strcmp(id, "0123456789abcdef") == 0);
    CHECK_EQ_INT(popopx_lora_encode_ack("", frame, sizeof(frame),
                                        &frame_len),
                 POPOPX_LORA_ERR_ARG);
    CHECK_EQ_INT(popopx_lora_encode_ack(NULL, frame, sizeof(frame),
                                        &frame_len),
                 POPOPX_LORA_ERR_ARG);
    {
        char longid[POPOPX_LORA_MAX_ID + 2u];
        memset(longid, 'a', sizeof(longid) - 1u);
        longid[sizeof(longid) - 1u] = '\0';
        CHECK_EQ_INT(popopx_lora_encode_ack(longid, frame, sizeof(frame),
                                            &frame_len),
                     POPOPX_LORA_ERR_ARG);
    }
    CHECK_EQ_INT(popopx_lora_decode_ack((const uint8_t *)"", 0u, id, &id_len),
                 POPOPX_LORA_ERR_FORMAT);
    CHECK_EQ_INT(popopx_lora_decode_ack((const uint8_t *)"bad id", 6u, id,
                                        &id_len),
                 POPOPX_LORA_ERR_FORMAT);
    CHECK_EQ_INT(popopx_lora_decode_ack((const uint8_t *)"ok", 2u, id,
                                        &id_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_lora_decode_ack(NULL, 2u, id, &id_len),
                 POPOPX_LORA_ERR_ARG);
}

/* ---- Multi-link BLE blind relay ---------------------------------------- */

typedef struct relay_obs {
    int local_calls;
    uint8_t local_source;
    uint8_t local_frame[POPOPX_RELAY_MAX_FRAME_BYTES];
    size_t local_len;
    int send_calls;
    int sent_count;
    int send_fail_target;
    int fail_all;
    uint8_t sent_targets[8];
    uint8_t sent_frames[8][POPOPX_RELAY_MAX_FRAME_BYTES];
    size_t sent_lens[8];
} relay_obs;

static int relay_local_cb(void *ctx, uint8_t source_link,
                          const uint8_t *frame, size_t len)
{
    relay_obs *o = (relay_obs *)ctx;
    o->local_calls++;
    o->local_source = source_link;
    if (len <= sizeof(o->local_frame)) {
        memcpy(o->local_frame, frame, len);
        o->local_len = len;
    }
    return 0;
}

static int relay_send_cb(void *ctx, uint8_t target_link,
                         const uint8_t *frame, size_t len)
{
    relay_obs *o = (relay_obs *)ctx;
    o->send_calls++;
    if (o->fail_all || (int)target_link == o->send_fail_target)
        return -1;
    if (o->sent_count < 8 && len <= POPOPX_RELAY_MAX_FRAME_BYTES) {
        int idx = o->sent_count;
        o->sent_targets[idx] = target_link;
        memcpy(o->sent_frames[idx], frame, len);
        o->sent_lens[idx] = len;
    }
    o->sent_count++;
    return 0;
}

static void test_ble_relay_multi_link(void)
{
    popopx_ble_relay br;
    popopx_relay_config cfg;
    relay_obs obs;
    uint8_t frame[256];
    uint8_t ttl1[256];
    uint8_t ttl8[256];
    uint8_t malformed[3] = {1u, 2u, 3u};
    uint8_t payload[] = "opaque-relay-payload";
    size_t flen;
    size_t ttl1_len;
    size_t ttl8_len;
    size_t i;

    popopx_ble_relay_config_default(&cfg);
    CHECK_EQ_U64(cfg.dedup_window_ms, POPOPX_RELAY_DEFAULT_DEDUP_WINDOW_MS);
    CHECK_EQ_INT(cfg.max_ttl, 7);
    popopx_ble_relay_init(&br, &cfg);
    CHECK_EQ_U64(popopx_ble_relay_active_links(&br), 0u);
    CHECK_EQ_U64(popopx_ble_relay_link_count(&br), 0u);
    popopx_ble_relay_set_link(&br, 0, 1);
    popopx_ble_relay_set_link(&br, 1, 1);
    CHECK_EQ_U64(popopx_ble_relay_active_links(&br), 0x03u);
    CHECK_EQ_U64(popopx_ble_relay_link_count(&br), 2u);
    popopx_ble_relay_set_link(&br, POPOPX_BLE_RELAY_MAX_LINKS, 1);
    CHECK_EQ_U64(popopx_ble_relay_active_links(&br), 0x03u);
    popopx_ble_relay_set_link(&br, 0, 0);
    CHECK_EQ_U64(popopx_ble_relay_link_count(&br), 1u);
    popopx_ble_relay_set_link(&br, 0, 1);

    memset(&obs, 0, sizeof(obs));
    obs.send_fail_target = -1;
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESSAGE, 5u,
                        k_phone_id, NULL, 1700000001000ULL, payload,
                        sizeof(payload) - 1u);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, frame, flen, 1000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_FORWARDED);
    CHECK_EQ_INT(obs.local_calls, 1);
    CHECK_EQ_INT(obs.local_source, 0);
    CHECK_EQ_U64(obs.local_len, flen);
    CHECK_BYTES(obs.local_frame, frame, flen);
    CHECK_EQ_INT(obs.send_calls, 1);
    CHECK_EQ_INT(obs.sent_targets[0], 1);
    {
        popopx_mesh_packet pkt;
        CHECK_EQ_INT(popopx_mesh_packet_decode(obs.sent_frames[0],
                                               obs.sent_lens[0], &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.ttl, 4);
        CHECK_EQ_U64(pkt.payload_length, sizeof(payload) - 1u);
        CHECK_BYTES(pkt.payload, payload, sizeof(payload) - 1u);
    }
    CHECK_EQ_U64(br.stats.local_delivered, 1u);
    CHECK_EQ_U64(br.stats.forwarded, 1u);
    CHECK_EQ_U64(br.stats.send_attempts, 1u);
    CHECK_EQ_U64(br.stats.send_failures, 0u);

    /* Same packet_id inside the replay window: local sees it, relay drops. */
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 1, frame, flen, 2000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_DUPLICATE);
    CHECK_EQ_INT(obs.local_calls, 2);
    CHECK_EQ_INT(obs.local_source, 1);
    CHECK_EQ_INT(obs.send_calls, 1);
    CHECK_EQ_U64(br.stats.dropped_duplicate, 1u);

    /* After the dedup window the same frame is forwarded in reverse. */
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 1, frame, flen, 32000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_FORWARDED);
    CHECK_EQ_INT(obs.local_calls, 3);
    CHECK_EQ_INT(obs.send_calls, 2);
    CHECK_EQ_INT(obs.sent_targets[1], 0);
    {
        popopx_mesh_packet pkt;
        CHECK_EQ_INT(popopx_mesh_packet_decode(obs.sent_frames[1],
                                               obs.sent_lens[1], &pkt),
                     POPOPX_MESH_OK);
        CHECK_EQ_INT(pkt.ttl, 4);
    }

    /* TTL=1 and TTL>max_ttl: local callback still sees them first. */
    ttl1_len = build_packet(ttl1, sizeof(ttl1), POPOPX_MESH_TYPE_MESSAGE, 1u,
                            k_phone_id, NULL, 1700000002000ULL,
                            (const uint8_t *)"ttl-one", 7u);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, ttl1, ttl1_len, 33000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_TTL);
    CHECK_EQ_INT(obs.local_calls, 4);
    CHECK_EQ_INT(obs.send_calls, 2);
    CHECK_EQ_U64(br.stats.dropped_ttl, 1u);

    ttl8_len = build_packet(ttl8, sizeof(ttl8), POPOPX_MESH_TYPE_MESSAGE, 8u,
                            k_phone_id, NULL, 1700000003000ULL,
                            (const uint8_t *)"ttl-eight", 9u);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, ttl8, ttl8_len, 34000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(obs.local_calls, 5);
    CHECK_EQ_INT(obs.send_calls, 2);
    CHECK_EQ_U64(br.stats.dropped_malformed, 1u);

    /* Fresh malformed frame: local first, then dropped. */
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, malformed,
                                         sizeof(malformed), 35000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(obs.local_calls, 6);
    CHECK_EQ_INT(obs.send_calls, 2);
    CHECK_EQ_U64(br.stats.dropped_malformed, 2u);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, NULL, 4u, 36000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, frame, 0u, 36000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 9u, frame, flen, 36000ULL,
                                         relay_local_cb, &obs, relay_send_cb,
                                         &obs),
                 POPOPX_BLE_RELAY_DROPPED_MALFORMED);
    CHECK_EQ_INT(obs.local_calls, 6);

    /* NO_TARGET: only the source link is up; local still gets the frame. */
    popopx_ble_relay_set_link(&br, 1, 0);
    {
        uint8_t solo[256];
        size_t solo_len = build_packet(solo, sizeof(solo),
                                       POPOPX_MESH_TYPE_MESSAGE, 4u, k_phone_id,
                                       NULL, 1700000004000ULL,
                                       (const uint8_t *)"solo", 4u);
        CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, solo, solo_len, 37000ULL,
                                             relay_local_cb, &obs,
                                             relay_send_cb, &obs),
                     POPOPX_BLE_RELAY_NO_TARGET);
        CHECK_EQ_INT(obs.local_calls, 7);
        CHECK_EQ_INT(obs.send_calls, 2);
        CHECK_EQ_U64(br.stats.no_target, 1u);
    }

    /* Partial send failure: attempt both targets, count the failure. */
    popopx_ble_relay_reset_stats(&br);
    popopx_ble_relay_set_link(&br, 1, 1);
    popopx_ble_relay_set_link(&br, 2, 1);
    memset(&obs, 0, sizeof(obs));
    obs.send_fail_target = 1;
    {
        uint8_t multi[256];
        size_t multi_len = build_packet(multi, sizeof(multi),
                                        POPOPX_MESH_TYPE_MESSAGE, 4u, k_phone_id,
                                        NULL, 1700000005000ULL,
                                        (const uint8_t *)"multi", 5u);
        CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, multi, multi_len, 40000ULL,
                                             relay_local_cb, &obs,
                                             relay_send_cb, &obs),
                     POPOPX_BLE_RELAY_FORWARDED);
        CHECK_EQ_INT(obs.send_calls, 2);
        CHECK_EQ_INT(obs.sent_targets[0], 2);
        CHECK_EQ_U64(br.stats.send_attempts, 2u);
        CHECK_EQ_U64(br.stats.send_failures, 1u);
        CHECK_EQ_U64(br.stats.forwarded, 1u);
    }
    /* All targets failing: nothing forwarded and failure is recorded. */
    memset(&obs, 0, sizeof(obs));
    obs.fail_all = 1;
    {
        uint8_t allfail[256];
        size_t allfail_len = build_packet(allfail, sizeof(allfail),
                                          POPOPX_MESH_TYPE_MESSAGE, 4u,
                                          k_phone_id, NULL, 1700000006000ULL,
                                          (const uint8_t *)"allfail", 7u);
        CHECK_EQ_INT(popopx_ble_relay_ingest(&br, 0, allfail, allfail_len,
                                             41000ULL, relay_local_cb, &obs,
                                             relay_send_cb, &obs),
                     POPOPX_BLE_RELAY_DROPPED_MALFORMED);
        CHECK_EQ_INT(obs.send_calls, 2);
        CHECK_EQ_U64(br.stats.send_attempts, 4u);
        CHECK_EQ_U64(br.stats.send_failures, 3u);
        CHECK_EQ_U64(br.stats.forwarded, 1u);
    }
    popopx_ble_relay_set_link(&br, 1, 0);
    popopx_ble_relay_set_link(&br, 2, 0);
    CHECK_EQ_U64(popopx_ble_relay_link_count(&br), 1u);
    for (i = 0; i < POPOPX_BLE_RELAY_MAX_LINKS; i++)
        CHECK_TRUE((popopx_ble_relay_active_links(&br) & (1u << i)) ==
                   (i == 0 ? 1u : 0u));
}

/* ---- Router native 61-byte inbound carrier + legacy JSON --------------- */

static void test_router_native_inbound(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    popopx_transport_router_config cfg;
    router_ctx ctx;
    uint8_t node_priv[32];
    uint8_t node_pub[32];
    uint8_t phone_priv[32];
    uint8_t phone_pub[32];
    uint8_t other_priv[32];
    uint8_t other_pub[32];
    uint8_t carrier[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT];
    uint8_t json[4096];
    uint8_t frame[4096];
    uint8_t env_json[1024];
    uint8_t tampered[POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT];
    size_t clen = 0;
    size_t json_len;
    size_t flen;
    size_t env_len;

    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(node_priv, node_pub),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(phone_priv, phone_pub),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_INT(popopx_smp_bridge_generate_keypair(other_priv, other_pub),
                 POPOPX_SMP_BRIDGE_OK);

    mock_hal_init(&m, &hal);
    m.online = 0;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    memcpy(cfg.node_private_key, node_priv, 32u);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    mock_hal_clear_transmissions(&m);

    /* Raw plaintext in a 61-byte native carrier; message_id is trimmed and
     * the 0x33 BRIDGED_ACK uses the normalized id. */
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     phone_priv, node_pub, "  native-raw-1  ",
                     (const uint8_t *)"hello from phone", 16u, carrier,
                     sizeof(carrier), &clen),
                 POPOPX_SMP_BRIDGE_OK);
    CHECK_EQ_U64(clen, POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + 16u);
    json_len = build_bridge_json(json, sizeof(json), "  native-raw-1  ",
                                 carrier, clen);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                        5u, k_phone_id, r.cfg.sender_id, m.wall_ms, json,
                        json_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_TRUE(strcmp(ctx.last_id, "native-raw-1") == 0);
    CHECK_EQ_U64(ctx.last_id_len, strlen("native-raw-1"));
    CHECK_EQ_U64(ctx.last_body_len, 16u);
    CHECK_BYTES(ctx.last_body, "hello from phone", 16);
    CHECK_BYTES(ctx.last_sender, k_phone_id, 8);
    CHECK_EQ_INT(ctx.last_has_recipient, 1);
    CHECK_BYTES(ctx.last_recipient, r.cfg.sender_id, 8);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_BLE);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(m.ble_frame_count, 1u);
    check_bridged_ack(&m.ble_frames[0], r.cfg.sender_id, k_phone_id,
                      "native-raw-1");

    /* Duplicate carrier: silent, no second callback or ACK. */
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(m.ble_frame_count, 1u);

    /* Encrypted mesh envelope inside the carrier; the ACK id follows the
     * bridge message_id rather than the inner envelope id. */
    env_len = build_env_json(env_json, sizeof(env_json), "native-env-2",
                             (const uint8_t *)"sealed body", 11u,
                             1700000009000ULL);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     phone_priv, node_pub, "carrier-msg-2", env_json, env_len,
                     carrier, sizeof(carrier), &clen),
                 POPOPX_SMP_BRIDGE_OK);
    json_len = build_bridge_json(json, sizeof(json), "carrier-msg-2", carrier,
                                 clen);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                        5u, k_phone_id, r.cfg.sender_id, m.wall_ms, json,
                        json_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 2);
    CHECK_TRUE(strcmp(ctx.last_id, "native-env-2") == 0);
    CHECK_EQ_U64(ctx.last_body_len, 11u);
    CHECK_BYTES(ctx.last_body, "sealed body", 11);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_BLE);
    CHECK_EQ_INT(m.ble_calls, 2);
    CHECK_EQ_U64(m.ble_frame_count, 2u);
    check_bridged_ack(&m.ble_frames[1], r.cfg.sender_id, k_phone_id,
                      "carrier-msg-2");

    /* Tampered tag in the native carrier is rejected before any callback. */
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     phone_priv, node_pub, "carrier-bad-3",
                     (const uint8_t *)"bad", 3u, carrier, sizeof(carrier),
                     &clen),
                 POPOPX_SMP_BRIDGE_OK);
    memcpy(tampered, carrier, clen);
    tampered[clen - 1u] ^= 0x01u;
    json_len = build_bridge_json(json, sizeof(json), "carrier-bad-3",
                                 tampered, clen);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                        5u, k_phone_id, r.cfg.sender_id, m.wall_ms, json,
                        json_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_INT(ctx.messages, 2);
    CHECK_EQ_INT(m.ble_calls, 2);

    /* Carrier sealed to a different node public key fails authentication. */
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     phone_priv, other_pub, "carrier-wrong-4",
                     (const uint8_t *)"wrong", 5u, carrier, sizeof(carrier),
                     &clen),
                 POPOPX_SMP_BRIDGE_OK);
    json_len = build_bridge_json(json, sizeof(json), "carrier-wrong-4",
                                 carrier, clen);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                        5u, k_phone_id, r.cfg.sender_id, m.wall_ms, json,
                        json_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_INT(ctx.messages, 2);
    CHECK_EQ_INT(m.ble_calls, 2);

    /* Malformed bridge JSON and short carrier are rejected. */
    {
        static const char *no_id = "{\"ciphertext\":\"AAAA\"}";
        static const char *no_ct = "{\"message_id\":\"x\"}";
        static const char *bad_b64 =
            "{\"ciphertext\":\"!!!\",\"message_id\":\"x\"}";
        flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                            5u, k_phone_id, r.cfg.sender_id, m.wall_ms,
                            (const uint8_t *)no_id, strlen(no_id));
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                     POPOPX_ROUTER_ERR_FORMAT);
        flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                            5u, k_phone_id, r.cfg.sender_id, m.wall_ms,
                            (const uint8_t *)no_ct, strlen(no_ct));
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                     POPOPX_ROUTER_ERR_FORMAT);
        flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE,
                            5u, k_phone_id, r.cfg.sender_id, m.wall_ms,
                            (const uint8_t *)bad_b64, strlen(bad_b64));
        CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                     POPOPX_ROUTER_ERR_FORMAT);
        {
            uint8_t tiny[4] = {1u, 2u, 3u, 4u};
            json_len = build_bridge_json(json, sizeof(json), "carrier-tiny-5",
                                         tiny, sizeof(tiny));
            flen = build_packet(frame, sizeof(frame),
                                POPOPX_MESH_TYPE_MESH_BRIDGE, 5u, k_phone_id,
                                r.cfg.sender_id, m.wall_ms, json, json_len);
            CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                         POPOPX_ROUTER_ERR_FORMAT);
        }
        CHECK_EQ_INT(ctx.messages, 2);
        CHECK_EQ_INT(m.ble_calls, 2);
    }

    /* Legacy JSON TEXT envelope over BLE still works and ACKs its id. */
    env_len = build_env_json(env_json, sizeof(env_json), "legacy-env-3",
                             (const uint8_t *)"legacy json", 11u,
                             1700000010000ULL);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESSAGE, 5u,
                        k_phone_id, r.cfg.sender_id, m.wall_ms, env_json,
                        env_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 3);
    CHECK_TRUE(strcmp(ctx.last_id, "legacy-env-3") == 0);
    CHECK_EQ_U64(ctx.last_body_len, 11u);
    CHECK_BYTES(ctx.last_body, "legacy json", 11);
    CHECK_EQ_INT(m.ble_calls, 3);
    CHECK_EQ_U64(m.ble_frame_count, 3u);
    check_bridged_ack(&m.ble_frames[2], r.cfg.sender_id, k_phone_id,
                      "legacy-env-3");
    popopx_transport_router_deinit(&r);

    /* Zero node_private_key disables native unsealing. */
    mock_hal_init(&m, &hal);
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_smp_bridge_native_seal(
                     phone_priv, node_pub, "carrier-zero-6",
                     (const uint8_t *)"zero", 4u, carrier, sizeof(carrier),
                     &clen),
                 POPOPX_SMP_BRIDGE_OK);
    json_len = build_bridge_json(json, sizeof(json), "carrier-zero-6", carrier,
                                 clen);
    flen = build_packet(frame, sizeof(frame), POPOPX_MESH_TYPE_MESH_BRIDGE, 5u,
                        k_phone_id, r.cfg.sender_id, m.wall_ms, json,
                        json_len);
    CHECK_EQ_INT(popopx_transport_router_on_ble_frame(&r, frame, flen),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_INT(ctx.messages, 0);
    popopx_transport_router_deinit(&r);
    CHECK_TRUE(popopx_ct_is_zero(node_priv, 32u) == 0);
    CHECK_TRUE(popopx_ct_is_zero(phone_priv, 32u) == 0);
}

/* ---- Offline fallback: BLE phone bridge vs LoRa ------------------------ */

static void test_router_offline_lora(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_transport_router r;
    popopx_transport_router_config cfg;
    router_ctx ctx;
    uint8_t id[16];
    const popopx_outbox_record *rec;
    const uint8_t body[] = "lora hello";
    popopx_mesh_envelope env;
    uint8_t ack_frame[POPOPX_LORA_MAX_FRAME];
    size_t ack_len = 0;
    uint8_t lora_frame[POPOPX_LORA_MAX_FRAME];
    size_t lora_len = 0;
    uint8_t env_json[512];
    size_t env_json_len;

    /* LoRa-only immediate send, persisted state and ACK -> DELIVERED. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.lora_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    cfg.offline_fallback = POPOPX_OFFLINE_FALLBACK_LORA;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-lora-1", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_LORA_SENT);
    CHECK_EQ_U64(rec->lora_tx_count, 1u);
    CHECK_EQ_U64(rec->ble_tx_count, 0u);
    CHECK_EQ_INT(m.lora_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(m.smp_calls, 0);
    CHECK_EQ_U64(m.lora_frame_count, 1u);
    CHECK_EQ_INT(ctx.status_events, 1);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_BRIDGED);
    {
        uint8_t type = 0;
        const uint8_t *payload = NULL;
        size_t payload_len = 0;
        CHECK_EQ_INT(popopx_lora_frame_decode(m.lora_frames[0].data,
                                              m.lora_frames[0].len, &type,
                                              &payload, &payload_len),
                     POPOPX_LORA_OK);
        CHECK_EQ_INT(type, POPOPX_LORA_TYPE_MESSAGE);
        CHECK_EQ_INT(popopx_mesh_envelope_decode(payload, payload_len, &env),
                     POPOPX_MESH_OK);
        CHECK_TRUE(strcmp(env.id, rec->id_hex) == 0);
        CHECK_EQ_U64(env.body_len, sizeof(body) - 1u);
        CHECK_BYTES(env.body, body, sizeof(body) - 1u);
        CHECK_EQ_U64(env.sent_at, rec->sent_at_wall_ms);
        CHECK_EQ_INT(env.kind, POPOPX_MESH_ENVELOPE_TEXT);
    }
    CHECK_EQ_INT(popopx_lora_encode_ack(rec->id_hex, ack_frame,
                                        sizeof(ack_frame), &ack_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, ack_frame,
                                                       ack_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(ctx.last_old_status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(ctx.last_new_status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, ack_frame,
                                                       ack_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.status_events, 2);
    CHECK_EQ_INT(popopx_lora_encode_ack("0123456789abcdef0123456789abcdef",
                                        ack_frame, sizeof(ack_frame),
                                        &ack_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, ack_frame,
                                                       ack_len),
                 POPOPX_ROUTER_ERR_NOT_FOUND);
    lora_frame[0] = 'P';
    lora_frame[1] = 'L';
    lora_frame[2] = 'B';
    lora_frame[3] = '1';
    memset(lora_frame + 4, 0, 12u);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, lora_frame, 16u),
                 POPOPX_ROUTER_ERR_FORMAT);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, NULL, 16u),
                 POPOPX_ROUTER_ERR_ARG);
    popopx_transport_router_deinit(&r);

    /* LORA-only while not ready stays PENDING until the retry interval. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.lora_ready = 0;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    cfg.offline_fallback = POPOPX_OFFLINE_FALLBACK_LORA;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-lora-2", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(rec->flags, 0);
    CHECK_EQ_INT(rec->has_lora_attempt, 1);
    CHECK_EQ_U64(rec->lora_tx_count, 0u);
    CHECK_EQ_INT(m.lora_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(ctx.status_events, 0);
    mock_hal_advance(&m, 4999u);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.lora_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    m.lora_ready = 1;
    mock_hal_advance(&m, 1u);
    popopx_transport_router_tick(&r);
    CHECK_EQ_INT(m.lora_calls, 1);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_LORA_SENT);
    CHECK_EQ_U64(rec->lora_tx_count, 1u);
    CHECK_EQ_INT(ctx.status_events, 1);
    popopx_transport_router_deinit(&r);

    /* Both transports enabled: BLE wins when ready; LoRa is the fallback
     * when BLE is absent or the BLE send fails. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_ready = 1;
    m.lora_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    cfg.offline_fallback = POPOPX_OFFLINE_FALLBACK_BLE | POPOPX_OFFLINE_FALLBACK_LORA;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-both-1", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_BLE_SENT);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(m.lora_calls, 0);
    popopx_transport_router_deinit(&r);

    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_ready = 1;
    m.ble_fail = 1;
    m.lora_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    cfg.offline_fallback = POPOPX_OFFLINE_FALLBACK_BLE | POPOPX_OFFLINE_FALLBACK_LORA;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-both-2", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_LORA_SENT);
    CHECK_EQ_U64(rec->ble_tx_count, 0u);
    CHECK_EQ_U64(rec->lora_tx_count, 1u);
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_INT(m.lora_calls, 1);
    popopx_transport_router_deinit(&r);

    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_ready = 0;
    m.lora_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    cfg.offline_fallback = POPOPX_OFFLINE_FALLBACK_BLE | POPOPX_OFFLINE_FALLBACK_LORA;
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-both-3", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(rec->flags, POPOPX_OUTBOX_FLAG_LORA_SENT);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_INT(m.lora_calls, 1);
    popopx_transport_router_deinit(&r);

    /* Default config (0) keeps legacy BLE-only behavior; LoRa is unused. */
    mock_hal_init(&m, &hal);
    m.online = 0;
    m.ble_ready = 0;
    m.lora_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r, "peer-legacy", body,
                                     sizeof(body) - 1u, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r, id);
    CHECK_TRUE(rec != NULL);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_PENDING);
    CHECK_EQ_INT(m.lora_calls, 0);
    CHECK_EQ_INT(m.ble_calls, 0);
    popopx_transport_router_deinit(&r);

    /* Inbound LoRa MESSAGE: local callback + LoRa ACK + 0x33 BLE ACK. */
    mock_hal_init(&m, &hal);
    m.lora_ready = 1;
    m.ble_ready = 1;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    mock_hal_clear_transmissions(&m);
    env_json_len = build_env_json(env_json, sizeof(env_json), "lora-in-1",
                                  (const uint8_t *)"from lora", 9u,
                                  1700000020000ULL);
    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, env_json,
                                          env_json_len, lora_frame,
                                          sizeof(lora_frame), &lora_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, lora_frame,
                                                       lora_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_TRUE(strcmp(ctx.last_id, "lora-in-1") == 0);
    CHECK_EQ_U64(ctx.last_body_len, 9u);
    CHECK_BYTES(ctx.last_body, "from lora", 9);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_LORA);
    CHECK_EQ_INT(m.lora_calls, 1);
    CHECK_EQ_U64(m.lora_frame_count, 1u);
    {
        uint8_t type = 0;
        const uint8_t *payload = NULL;
        size_t payload_len = 0;
        char ack_id[POPOPX_LORA_MAX_ID + 1u];
        size_t ack_id_len = 0;
        CHECK_EQ_INT(popopx_lora_frame_decode(m.lora_frames[0].data,
                                              m.lora_frames[0].len, &type,
                                              &payload, &payload_len),
                     POPOPX_LORA_OK);
        CHECK_EQ_INT(type, POPOPX_LORA_TYPE_ACK);
        CHECK_EQ_INT(popopx_lora_decode_ack(payload, payload_len, ack_id,
                                            &ack_id_len),
                     POPOPX_LORA_OK);
        CHECK_EQ_U64(ack_id_len, strlen("lora-in-1"));
        CHECK_TRUE(strcmp(ack_id, "lora-in-1") == 0);
    }
    CHECK_EQ_INT(m.ble_calls, 1);
    CHECK_EQ_U64(m.ble_frame_count, 1u);
    {
        uint8_t zero[8] = {0};
        check_bridged_ack(&m.ble_frames[0], r.cfg.sender_id, zero,
                          "lora-in-1");
    }
    /* Duplicate LoRa envelope is deduplicated without extra ACKs. */
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, lora_frame,
                                                       lora_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(m.lora_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 1);
    /* Unsupported LoRa frame types are rejected. */
    {
        uint8_t ping[POPOPX_LORA_MAX_FRAME];
        size_t ping_len = 0;
        CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_PING,
                                              (const uint8_t *)"p", 1u, ping,
                                              sizeof(ping), &ping_len),
                     POPOPX_LORA_OK);
        CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, ping,
                                                           ping_len),
                     POPOPX_ROUTER_ERR_FORMAT);
    }
    popopx_transport_router_deinit(&r);

    /* No BLE link: inbound LoRa MESSAGE is only ACKed over LoRa. */
    mock_hal_init(&m, &hal);
    m.lora_ready = 1;
    m.ble_ready = 0;
    memset(&ctx, 0, sizeof(ctx));
    popopx_transport_router_config_default(&cfg);
    CHECK_EQ_INT(popopx_transport_router_init(&r, &hal, &cfg, &g_cbs, &ctx),
                 POPOPX_ROUTER_OK);
    mock_hal_clear_transmissions(&m);
    env_json_len = build_env_json(env_json, sizeof(env_json), "lora-in-2",
                                  (const uint8_t *)"lora only", 9u,
                                  1700000030000ULL);
    CHECK_EQ_INT(popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, env_json,
                                          env_json_len, lora_frame,
                                          sizeof(lora_frame), &lora_len),
                 POPOPX_LORA_OK);
    CHECK_EQ_INT(popopx_transport_router_on_lora_frame(&r, lora_frame,
                                                       lora_len),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(ctx.messages, 1);
    CHECK_EQ_INT(ctx.last_source, POPOPX_ROUTER_SOURCE_LORA);
    CHECK_EQ_INT(m.lora_calls, 1);
    CHECK_EQ_INT(m.ble_calls, 0);
    CHECK_EQ_U64(m.ble_frame_count, 0u);
    popopx_transport_router_deinit(&r);
}

int main(void)
{
    mock_hal_install_pal();
    test_lora_bridge_codec();
    test_ble_relay_multi_link();
    test_router_native_inbound();
    test_router_offline_lora();
    DUAL_TEST_SUMMARY();
}

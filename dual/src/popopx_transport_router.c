/*
 * popopx_transport_router implementation.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_transport_router.h"

#include <string.h>

#include "internal.h"
#include "popopx/pecs_crypto.h"

static const uint8_t k_magic[4] = {'P', 'P', 'X', 'Q'};

static int ascii_hex_val(uint8_t c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i * 2u] = hex[in[i] >> 4];
        out[i * 2u + 1u] = hex[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

static int parse_hex_8(const char *s, size_t len, uint8_t out[8])
{
    size_t i;
    if (len != 16u)
        return 0;
    for (i = 0; i < 8u; i++) {
        int hi = ascii_hex_val((uint8_t)s[i * 2u]);
        int lo = ascii_hex_val((uint8_t)s[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int parse_hex_16(const char *s, size_t len, uint8_t out[16])
{
    size_t i;
    if (len != 32u)
        return 0;
    for (i = 0; i < 16u; i++) {
        int hi = ascii_hex_val((uint8_t)s[i * 2u]);
        int lo = ascii_hex_val((uint8_t)s[i * 2u + 1u]);
        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int hex_equal_ci(const char *a, const char *b, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        int va = ascii_hex_val((uint8_t)a[i]);
        int vb = ascii_hex_val((uint8_t)b[i]);
        if (va < 0 || vb < 0) {
            if (a[i] != b[i])
                return 0;
        } else if (va != vb) {
            return 0;
        }
    }
    return 1;
}

void popopx_transport_router_config_default(popopx_transport_router_config *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->smp_ack_timeout_ms = 3000u;
    cfg->ble_ack_timeout_ms = 5000u;
    cfg->smp_retry_interval_ms = 3000u;
    cfg->ble_retry_interval_ms = 5000u;
    cfg->dedup_max_age_ms = 0;
    cfg->ble_max_retries = 2u;
    cfg->hop_ttl = 5u;
    cfg->mtu = 512u;
    cfg->fragment_payload_bytes = 0;
}

static void normalize_config(const popopx_transport_router_config *in,
                             popopx_transport_router_config *out)
{
    popopx_transport_router_config d;
    static const uint8_t default_sender[8] = {'P', 'O', 'P', 'O',
                                              'P', 'X', '0', '1'};
    int nonzero = 0;
    size_t i;

    popopx_transport_router_config_default(&d);
    *out = in ? *in : d;
    if (!out->smp_ack_timeout_ms)
        out->smp_ack_timeout_ms = d.smp_ack_timeout_ms;
    if (!out->ble_ack_timeout_ms)
        out->ble_ack_timeout_ms = d.ble_ack_timeout_ms;
    if (!out->smp_retry_interval_ms)
        out->smp_retry_interval_ms = d.smp_retry_interval_ms;
    if (!out->ble_retry_interval_ms)
        out->ble_retry_interval_ms = d.ble_retry_interval_ms;
    if (!out->hop_ttl)
        out->hop_ttl = 5u;
    if (out->hop_ttl > POPOPX_MESH_HOP_TTL_MAX)
        out->hop_ttl = POPOPX_MESH_HOP_TTL_MAX;
    if (!out->mtu)
        out->mtu = 512u;
    if (out->mtu < 44u)
        out->mtu = 44u;
    if (out->mtu > POPOPX_ROUTER_MAX_MTU)
        out->mtu = POPOPX_ROUTER_MAX_MTU;
    {
        uint16_t max_frag = (uint16_t)(out->mtu - 30u);
        if (!out->fragment_payload_bytes ||
            out->fragment_payload_bytes <=
                POPOPX_MESH_FRAGMENT_HEADER_BYTES)
            out->fragment_payload_bytes = max_frag;
        if (out->fragment_payload_bytes > max_frag)
            out->fragment_payload_bytes = max_frag;
    }
    for (i = 0; i < 8u; i++) {
        if (out->sender_id[i] != 0) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero)
        memcpy(out->sender_id, default_sender, 8);
}

/* ---- Persistence ------------------------------------------------------- */

static size_t serialize_outbox(const popopx_transport_router *r, uint8_t *out,
                               size_t cap)
{
    size_t pos = 0;
    uint8_t count = 0;
    size_t i;
    uint32_t crc;

    if (cap < 12u)
        return 0;
    memcpy(out, k_magic, 4);
    pos = 4;
    out[pos++] = 1; /* version */
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (r->outbox[i].used)
            count++;
    }
    out[pos++] = count;
    out[pos++] = 0;
    out[pos++] = 0;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        const popopx_outbox_record *rec = &r->outbox[i];
        size_t fp_len;
        if (!rec->used)
            continue;
        fp_len = rec->recipient_fp_len;
        if (fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            rec->payload_len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
            return 0;
        if (pos + 37u + fp_len + rec->payload_len + 4u > cap)
            return 0;
        out[pos++] = rec->status;
        out[pos++] = (uint8_t)(rec->flags & 0x03u);
        out[pos++] = (uint8_t)fp_len;
        out[pos++] = (uint8_t)(rec->payload_len >> 8);
        out[pos++] = (uint8_t)(rec->payload_len & 0xFFu);
        memcpy(out + pos, rec->id, 16);
        pos += 16u;
        memcpy(out + pos, rec->recipient_id, 8);
        pos += 8u;
        px_st64be(out + pos, rec->sent_at_wall_ms);
        pos += 8u;
        if (fp_len > 0) {
            memcpy(out + pos, rec->recipient_fp, fp_len);
            pos += fp_len;
        }
        if (rec->payload_len > 0) {
            memcpy(out + pos, rec->payload, rec->payload_len);
            pos += rec->payload_len;
        }
    }
    crc = px_crc32(out, pos);
    px_st32be(out + pos, crc);
    pos += 4u;
    return pos;
}

static void log_msg(const popopx_transport_router *r, int level, const char *msg)
{
    popopx_hal_log(&r->hal, level, msg);
}

static int persist_outbox(popopx_transport_router *r)
{
    size_t len;
    int rc;

    len = serialize_outbox(r, r->io_scratch, sizeof(r->io_scratch));
    if (len == 0) {
        r->last_persist_error = POPOPX_ROUTER_ERR_FORMAT;
        return r->last_persist_error;
    }
    rc = popopx_hal_storage_write(&r->hal, POPOPX_ROUTER_STORAGE_KEY,
                                  r->io_scratch, len);
    r->last_persist_error = rc;
    if (rc != POPOPX_HAL_OK && rc != POPOPX_HAL_ERR_UNSUPPORTED)
        log_msg(r, POPOPX_HAL_LOG_ERROR, "outbox persist failed");
    return rc;
}

static int load_outbox(popopx_transport_router *r)
{
    size_t len = 0;
    int rc;
    size_t pos;
    uint8_t count;
    size_t i;
    uint32_t stored_crc;
    uint32_t calc_crc;

    rc = popopx_hal_storage_read(&r->hal, POPOPX_ROUTER_STORAGE_KEY,
                                 r->io_scratch, sizeof(r->io_scratch), &len);
    if (rc == POPOPX_HAL_ERR_NOT_FOUND ||
        rc == POPOPX_HAL_ERR_UNSUPPORTED)
        return POPOPX_ROUTER_OK;
    if (rc != POPOPX_HAL_OK)
        return POPOPX_ROUTER_ERR_STORAGE;
    if (len < 12u || len > sizeof(r->io_scratch))
        return POPOPX_ROUTER_ERR_FORMAT;
    if (memcmp(r->io_scratch, k_magic, 4) != 0 || r->io_scratch[4] != 1)
        return POPOPX_ROUTER_ERR_FORMAT;
    count = r->io_scratch[5];
    if (count > POPOPX_ROUTER_OUTBOX_CAPACITY)
        return POPOPX_ROUTER_ERR_FORMAT;
    stored_crc = px_ld32be(r->io_scratch + len - 4u);
    calc_crc = px_crc32(r->io_scratch, len - 4u);
    if (stored_crc != calc_crc)
        return POPOPX_ROUTER_ERR_FORMAT;
    pos = 8u;
    for (i = 0; i < (size_t)count; i++) {
        popopx_outbox_record *rec = &r->outbox[i];
        size_t rec_end;
        uint8_t fp_len;
        size_t payload_len;
        if (pos + 37u > len - 4u)
            return POPOPX_ROUTER_ERR_FORMAT;
        memset(rec, 0, sizeof(*rec));
        rec->used = 1;
        rec->status = r->io_scratch[pos++];
        rec->flags = r->io_scratch[pos++];
        fp_len = r->io_scratch[pos++];
        payload_len = ((size_t)r->io_scratch[pos] << 8) |
                      (size_t)r->io_scratch[pos + 1u];
        pos += 2u;
        if (rec->status > POPOPX_OUTBOX_DELIVERED ||
            (rec->flags & (uint8_t)~0x03u) != 0 ||
            fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            payload_len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
            return POPOPX_ROUTER_ERR_FORMAT;
        memcpy(rec->id, r->io_scratch + pos, 16);
        pos += 16u;
        memcpy(rec->recipient_id, r->io_scratch + pos, 8);
        pos += 8u;
        rec->sent_at_wall_ms = px_ld64be(r->io_scratch + pos);
        pos += 8u;
        rec_end = pos + (size_t)fp_len + payload_len;
        if (rec_end > len - 4u)
            return POPOPX_ROUTER_ERR_FORMAT;
        if (fp_len > 0) {
            memcpy(rec->recipient_fp, r->io_scratch + pos, fp_len);
            rec->recipient_fp[fp_len] = '\0';
        }
        rec->recipient_fp_len = fp_len;
        rec->has_recipient = fp_len > 0 ? 1u : 0u;
        pos += fp_len;
        if (payload_len > 0) {
            memcpy(rec->payload, r->io_scratch + pos, payload_len);
            pos += payload_len;
        }
        rec->payload_len = payload_len;
        bytes_to_hex(rec->id, 16, rec->id_hex);
        if (rec->status == POPOPX_OUTBOX_BLE_SENT)
            rec->flags |= POPOPX_OUTBOX_FLAG_BLE_SENT;
        if (rec->status == POPOPX_OUTBOX_BRIDGED)
            rec->flags |= POPOPX_OUTBOX_FLAG_SMP_SENT;
    }
    if (pos != len - 4u)
        return POPOPX_ROUTER_ERR_FORMAT;
    return POPOPX_ROUTER_OK;
}

/* ---- Initialization ---------------------------------------------------- */

int popopx_transport_router_init(popopx_transport_router *router, const popopx_hal *hal,
                       const popopx_transport_router_config *cfg,
                       const popopx_transport_router_callbacks *callbacks, void *cb_ctx)
{
    int rc;

    if (!router || !hal || !hal->ops)
        return POPOPX_ROUTER_ERR_ARG;
    memset(router, 0, sizeof(*router));
    router->hal = *hal;
    normalize_config(cfg, &router->cfg);
    if (callbacks)
        router->cb = *callbacks;
    router->cb_ctx = cb_ctx;
    popopx_dedup_init(&router->dedup, router->cfg.dedup_max_age_ms);
    popopx_mesh_assembler_init(&router->assembler, 0, 0, 0);
    rc = load_outbox(router);
    if (rc != POPOPX_ROUTER_OK) {
        memset(router->outbox, 0, sizeof(router->outbox));
        return rc;
    }
    router->last_persist_error = POPOPX_HAL_OK;
    return POPOPX_ROUTER_OK;
}

void popopx_transport_router_deinit(popopx_transport_router *router)
{
    if (!router)
        return;
    popopx_mesh_assembler_destroy(&router->assembler);
    memset(router->outbox, 0, sizeof(router->outbox));
    memset(&router->dedup, 0, sizeof(router->dedup));
}

/* ---- Outbox helpers ---------------------------------------------------- */

static int id_is_unique(const popopx_transport_router *r, const uint8_t id[16])
{
    size_t i;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (r->outbox[i].used && memcmp(r->outbox[i].id, id, 16) == 0)
            return 0;
    }
    return 1;
}

static void fallback_shared_id(popopx_transport_router *r, uint8_t out[16],
                               uint64_t wall, uint64_t mono, int attempt)
{
    uint8_t material[32];
    uint8_t hash[32];
    uint32_t c = ++r->fallback_counter;

    px_st64be(material, wall);
    px_st64be(material + 8, mono);
    px_st32be(material + 16, c);
    px_st32be(material + 20, (uint32_t)attempt);
    px_st32be(material + 24, 0x50505Fu);
    px_st32be(material + 28, (uint32_t)(wall ^ mono));
    popopx_sha256(hash, material, sizeof(material));
    memcpy(out, hash, 16);
}

static int generate_shared_id(popopx_transport_router *r, uint8_t out[16])
{
    int attempt;
    uint64_t wall = popopx_hal_wall_time_ms(&r->hal);
    uint64_t mono = popopx_hal_time_ms(&r->hal);

    for (attempt = 0; attempt < 16; attempt++) {
        if (attempt < 4) {
            int rc = popopx_hal_random_bytes(&r->hal, out, 16);
            if (rc == POPOPX_HAL_OK && id_is_unique(r, out))
                return 1;
            if (rc == POPOPX_HAL_OK)
                continue;
        }
        fallback_shared_id(r, out, wall, mono, attempt);
        if (id_is_unique(r, out))
            return 1;
    }
    return 0;
}

static popopx_outbox_record *find_free_or_delivered(popopx_transport_router *r)
{
    size_t i;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (!r->outbox[i].used)
            return &r->outbox[i];
    }
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (r->outbox[i].status == POPOPX_OUTBOX_DELIVERED) {
            memset(&r->outbox[i], 0, sizeof(r->outbox[i]));
            return &r->outbox[i];
        }
    }
    return NULL;
}

static void notify_status(popopx_transport_router *r, const popopx_outbox_record *rec,
                          uint8_t old_status)
{
    if (old_status != rec->status && r->cb.on_status)
        r->cb.on_status(r->cb_ctx, rec, old_status);
}

static int build_envelope(popopx_transport_router *r, const popopx_outbox_record *rec,
                          uint8_t *out, size_t cap, size_t *out_len)
{
    popopx_mesh_envelope env;
    int rc;

    popopx_mesh_envelope_init(&env);
    memcpy(env.id, rec->id_hex, 33);
    env.id_len = 32u;
    env.sent_at = rec->sent_at_wall_ms;
    env.kind = POPOPX_MESH_ENVELOPE_TEXT;
    if (rec->payload_len > sizeof(env.body))
        return POPOPX_ROUTER_ERR_ARG;
    memcpy(env.body, rec->payload, rec->payload_len);
    env.body_len = rec->payload_len;
    env.hop_ttl = (int32_t)r->cfg.hop_ttl;
    env.local_mesh_only = 0;
    env.has_smp_bridge = 0;
    rc = popopx_mesh_envelope_encode(&env, out, cap, out_len);
    if (rc != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    return POPOPX_ROUTER_OK;
}

static int router_ble_available(const popopx_transport_router *r)
{
    if (!r->hal.ops || !r->hal.ops->ble_send)
        return 0;
    if (r->hal.ops->ble_ready)
        return r->hal.ops->ble_ready(r->hal.ctx) != 0;
    return 1;
}

static int send_envelope_over_ble(popopx_transport_router *r,
                                  const popopx_outbox_record *rec,
                                  uint64_t now_mono)
{
    popopx_mesh_packet pkt;
    size_t json_len = 0;
    size_t raw_len = 0;
    int rc;
    uint8_t fragment_id[8];

    (void)now_mono;
    if (!router_ble_available(r))
        return 0;
    rc = build_envelope(r, rec, r->env_scratch, sizeof(r->env_scratch),
                        &json_len);
    if (rc != POPOPX_ROUTER_OK)
        return 0;
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = POPOPX_MESH_PACKET_VERSION;
    pkt.type = POPOPX_MESH_TYPE_MESSAGE;
    pkt.ttl = r->cfg.hop_ttl;
    pkt.timestamp = rec->sent_at_wall_ms;
    memcpy(pkt.sender_id, r->cfg.sender_id, 8);
    if (rec->has_recipient) {
        pkt.flags |= POPOPX_MESH_FLAG_RECIPIENT;
        pkt.has_recipient = 1;
        memcpy(pkt.recipient_id, rec->recipient_id, 8);
    }
    pkt.payload = r->env_scratch;
    pkt.payload_length = json_len;
    rc = popopx_mesh_packet_encode(&pkt, 0, r->frame_scratch,
                                   sizeof(r->frame_scratch), &raw_len);
    if (rc != POPOPX_MESH_OK)
        return 0;
    if (raw_len <= r->cfg.mtu) {
        rc = popopx_hal_ble_send(&r->hal, r->frame_scratch, raw_len);
        return rc == POPOPX_HAL_OK;
    }
    {
        size_t count = 0;
        size_t i;
        uint16_t budget = r->cfg.fragment_payload_bytes;
        if (budget <= POPOPX_MESH_FRAGMENT_HEADER_BYTES)
            return 0;
        if (popopx_mesh_fragmenter_count(&pkt, budget, &count) !=
                POPOPX_MESH_OK ||
            count == 0)
            return 0;
        if (popopx_hal_random_bytes(&r->hal, fragment_id, 8) !=
            POPOPX_HAL_OK) {
            uint8_t material[24];
            uint8_t hash[32];
            px_st64be(material, rec->sent_at_wall_ms);
            px_st64be(material + 8, rec->sent_at_wall_ms ^ 0x9E3779B97F4A7C15ULL);
            px_st64be(material + 16, (uint64_t)r->fallback_counter++);
            popopx_sha256(hash, material, sizeof(material));
            memcpy(fragment_id, hash, 8);
        }
        for (i = 0; i < count; i++) {
            uint8_t frag_payload[POPOPX_ROUTER_MAX_MTU + 4u];
            popopx_mesh_packet frag;
            size_t frag_payload_len = 0;
            size_t frag_encoded_len = 0;
            rc = popopx_mesh_fragmenter_make(
                &pkt, fragment_id, budget, i, frag_payload,
                sizeof(frag_payload), &frag, &frag_payload_len);
            if (rc != POPOPX_MESH_OK)
                return 0;
            (void)frag_payload_len;
            rc = popopx_mesh_packet_encode(&frag, 0, r->frame_scratch,
                                           sizeof(r->frame_scratch),
                                           &frag_encoded_len);
            if (rc != POPOPX_MESH_OK || frag_encoded_len > r->cfg.mtu)
                return 0;
            rc = popopx_hal_ble_send(&r->hal, r->frame_scratch,
                                     frag_encoded_len);
            if (rc != POPOPX_HAL_OK)
                return 0;
        }
    }
    return 1;
}

static int route_try_smp(popopx_transport_router *r, popopx_outbox_record *rec,
                         uint64_t now_mono)
{
    size_t json_len = 0;
    uint8_t old_status;
    uint8_t old_flags;
    int rc;

    rec->has_smp_attempt = 1;
    rec->last_smp_attempt_ms = now_mono;
    if (rec->recipient_fp_len == 0)
        return 0;
    rc = build_envelope(r, rec, r->env_scratch, sizeof(r->env_scratch),
                        &json_len);
    if (rc != POPOPX_ROUTER_OK)
        return 0;
    rc = popopx_hal_smp_send(&r->hal, rec->recipient_fp, r->env_scratch,
                             json_len);
    if (rc != POPOPX_HAL_OK)
        return 0;
    old_status = rec->status;
    old_flags = rec->flags;
    rec->flags |= POPOPX_OUTBOX_FLAG_SMP_SENT;
    rec->smp_tx_count++;
    if (!rec->has_smp_sent) {
        rec->has_smp_sent = 1;
        rec->last_smp_ms = now_mono;
    }
    rec->status = POPOPX_OUTBOX_BRIDGED;
    if (old_status != rec->status || old_flags != rec->flags)
        persist_outbox(r);
    notify_status(r, rec, old_status);
    return 1;
}

static int route_try_ble(popopx_transport_router *r, popopx_outbox_record *rec,
                         uint64_t now_mono)
{
    uint8_t old_status;
    uint8_t old_flags;

    rec->has_ble_attempt = 1;
    rec->last_ble_attempt_ms = now_mono;
    if (!send_envelope_over_ble(r, rec, now_mono))
        return 0;
    old_status = rec->status;
    old_flags = rec->flags;
    rec->flags |= POPOPX_OUTBOX_FLAG_BLE_SENT;
    rec->has_ble_sent = 1;
    rec->last_ble_ms = now_mono;
    rec->ble_tx_count++;
    rec->status = POPOPX_OUTBOX_BLE_SENT;
    if (old_status != rec->status || old_flags != rec->flags)
        persist_outbox(r);
    notify_status(r, rec, old_status);
    return 1;
}

/* ---- Incoming ACK/message handling ------------------------------------- */

static int ack_by_argument(popopx_transport_router *r, const char *arg, size_t arg_len)
{
    size_t i;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        popopx_outbox_record *rec = &r->outbox[i];
        uint8_t old_status;
        if (!rec->used || arg_len != 32u)
            continue;
        if (!hex_equal_ci(rec->id_hex, arg, 32u))
            continue;
        if (rec->status == POPOPX_OUTBOX_DELIVERED)
            return 1;
        old_status = rec->status;
        rec->status = POPOPX_OUTBOX_DELIVERED;
        persist_outbox(r);
        notify_status(r, rec, old_status);
        return 1;
    }
    return 0;
}

static int send_ble_ack(popopx_transport_router *r, const uint8_t sender_id[8],
                        const char *id, size_t id_len, uint64_t now_wall)
{
    char ack[POPOPX_MESH_CONTROL_MAX_ACK_ARG + 16u];
    size_t prefix_len = 8u; /* "BLE_ACK:" */
    size_t ack_len;
    popopx_mesh_packet pkt;
    size_t out_len = 0;
    int rc;

    if (id_len == 0 || id_len > POPOPX_MESH_CONTROL_MAX_ACK_ARG)
        return 0;
    memcpy(ack, "BLE_ACK:", prefix_len);
    memcpy(ack + prefix_len, id, id_len);
    ack_len = prefix_len + id_len;
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = POPOPX_MESH_PACKET_VERSION;
    pkt.type = POPOPX_MESH_TYPE_DELIVERY_ACK;
    pkt.ttl = r->cfg.hop_ttl;
    pkt.timestamp = now_wall;
    pkt.flags = POPOPX_MESH_FLAG_RECIPIENT;
    pkt.has_recipient = 1;
    memcpy(pkt.sender_id, r->cfg.sender_id, 8);
    memcpy(pkt.recipient_id, sender_id, 8);
    pkt.payload = (const uint8_t *)ack;
    pkt.payload_length = ack_len;
    if (!router_ble_available(r))
        return 0;
    rc = popopx_mesh_packet_encode(&pkt, 0, r->frame_scratch,
                                   sizeof(r->frame_scratch), &out_len);
    if (rc != POPOPX_MESH_OK)
        return 0;
    rc = popopx_hal_ble_send(&r->hal, r->frame_scratch, out_len);
    return rc == POPOPX_HAL_OK;
}

static int handle_envelope(popopx_transport_router *r, const popopx_mesh_envelope *env,
                           const uint8_t sender_id[8], int has_recipient,
                           const uint8_t recipient_id[8],
                           popopx_transport_router_source source, uint64_t now_mono)
{
    uint64_t now_wall = popopx_hal_wall_time_ms(&r->hal);
    if (now_wall == 0)
        now_wall = now_mono;

    if (env->kind == POPOPX_MESH_ENVELOPE_CONTROL) {
        popopx_mesh_control_frame cf;
        if (popopx_mesh_control_parse(env->body, env->body_len, &cf) ==
            POPOPX_MESH_OK) {
            if (cf.kind == POPOPX_MESH_CONTROL_DELIVERY_ACK ||
                cf.kind == POPOPX_MESH_CONTROL_BRIDGED_ACK) {
                (void)ack_by_argument(r, (const char *)cf.argument,
                                      cf.argument_len);
            }
        }
        return POPOPX_ROUTER_OK;
    }
    if (env->kind != POPOPX_MESH_ENVELOPE_TEXT)
        return POPOPX_ROUTER_ERR_FORMAT;

    if (!popopx_dedup_claim(&r->dedup, env->id, now_wall))
        return POPOPX_ROUTER_OK; /* duplicate: silent */

    if (r->cb.on_message) {
        popopx_transport_router_message msg;
        memset(&msg, 0, sizeof(msg));
        if (env->id_len <= POPOPX_MESH_ENVELOPE_ID_MAX) {
            memcpy(msg.id, env->id, env->id_len);
            msg.id[env->id_len] = '\0';
            msg.id_len = env->id_len;
        }
        if (parse_hex_16(env->id, env->id_len, msg.id_bytes))
            msg.has_128bit_id = 1;
        memcpy(msg.sender_id, sender_id, 8);
        msg.has_recipient = has_recipient ? 1u : 0u;
        if (has_recipient)
            memcpy(msg.recipient_id, recipient_id, 8);
        msg.source = source;
        msg.payload = env->body;
        msg.payload_len = env->body_len;
        msg.sent_at = env->sent_at;
        r->cb.on_message(r->cb_ctx, &msg);
    }
    if (source == POPOPX_ROUTER_SOURCE_BLE)
        (void)send_ble_ack(r, sender_id, env->id, env->id_len, now_wall);
    return POPOPX_ROUTER_OK;
}

static int dispatch_packet(popopx_transport_router *r, const popopx_mesh_packet *pkt,
                           uint64_t now_mono)
{
    popopx_mesh_envelope env;

    if (memcmp(pkt->sender_id, r->cfg.sender_id, 8) == 0)
        return POPOPX_ROUTER_OK;
    if (pkt->type == POPOPX_MESH_TYPE_MESSAGE) {
        if (popopx_mesh_envelope_decode(pkt->payload, pkt->payload_length,
                                        &env) != POPOPX_MESH_OK)
            return POPOPX_ROUTER_ERR_FORMAT;
        return handle_envelope(r, &env, pkt->sender_id, pkt->has_recipient,
                               pkt->recipient_id,
                               POPOPX_ROUTER_SOURCE_BLE, now_mono);
    }
    if (pkt->type == POPOPX_MESH_TYPE_DELIVERY_ACK ||
        pkt->type == POPOPX_MESH_TYPE_BRIDGED_ACK) {
        popopx_mesh_control_frame cf;
        if (popopx_mesh_control_parse(pkt->payload, pkt->payload_length,
                                      &cf) == POPOPX_MESH_OK) {
            if (cf.kind == POPOPX_MESH_CONTROL_DELIVERY_ACK ||
                cf.kind == POPOPX_MESH_CONTROL_BRIDGED_ACK) {
                (void)ack_by_argument(r, (const char *)cf.argument,
                                      cf.argument_len);
            }
        }
    }
    return POPOPX_ROUTER_OK;
}

/* ---- Public API -------------------------------------------------------- */

int popopx_send_message(popopx_transport_router *router, const char *recipient_fp,
                        const uint8_t *payload, size_t len,
                        uint8_t out_shared_msg_id[16])
{
    popopx_outbox_record *rec;
    size_t fp_len = 0;
    uint64_t now_mono;
    uint64_t now_wall;
    uint32_t old_fallback;
    int online;

    if (!router || (len > 0 && !payload) ||
        len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
        return POPOPX_ROUTER_ERR_ARG;
    if (recipient_fp) {
        fp_len = strlen(recipient_fp);
        if (fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP)
            return POPOPX_ROUTER_ERR_ARG;
    }
    rec = find_free_or_delivered(router);
    if (!rec)
        return POPOPX_ROUTER_ERR_FULL;
    old_fallback = router->fallback_counter;
    if (!generate_shared_id(router, rec->id)) {
        memset(rec, 0, sizeof(*rec));
        router->fallback_counter = old_fallback;
        return POPOPX_ROUTER_ERR_FORMAT;
    }
    now_mono = popopx_hal_time_ms(&router->hal);
    now_wall = popopx_hal_wall_time_ms(&router->hal);
    if (now_wall == 0)
        now_wall = now_mono;
    rec->used = 1;
    rec->status = POPOPX_OUTBOX_PENDING;
    rec->flags = 0;
    bytes_to_hex(rec->id, 16, rec->id_hex);
    rec->recipient_fp_len = fp_len;
    if (fp_len > 0) {
        memcpy(rec->recipient_fp, recipient_fp, fp_len);
        rec->recipient_fp[fp_len] = '\0';
        rec->has_recipient = 1;
        if (parse_hex_8(recipient_fp, fp_len, rec->recipient_id)) {
            /* already decoded */
        } else {
            uint8_t hash[32];
            popopx_sha256(hash, recipient_fp, fp_len);
            memcpy(rec->recipient_id, hash, 8);
        }
    } else {
        rec->has_recipient = 0;
        memset(rec->recipient_id, 0, 8);
    }
    rec->payload_len = len;
    if (len > 0)
        memcpy(rec->payload, payload, len);
    rec->sent_at_wall_ms = now_wall;
    if (out_shared_msg_id)
        memcpy(out_shared_msg_id, rec->id, 16);
    /* Persist the PENDING enqueue before attempting any radio I/O so a
     * reset between enqueue and transmission still retains the message. */
    (void)persist_outbox(router);
    online = popopx_hal_smp_online(&router->hal);
    if (online && rec->has_recipient) {
        if (!route_try_smp(router, rec, now_mono))
            (void)route_try_ble(router, rec, now_mono);
    } else {
        (void)route_try_ble(router, rec, now_mono);
    }
    return POPOPX_ROUTER_OK;
}

int popopx_transport_router_on_ble_frame(popopx_transport_router *router, const uint8_t *frame,
                               size_t len)
{
    popopx_mesh_packet pkt;
    uint64_t now_mono;
    int rc;

    if (!router || !frame || len == 0)
        return POPOPX_ROUTER_ERR_ARG;
    rc = popopx_mesh_packet_decode(frame, len, &pkt);
    if (rc != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    now_mono = popopx_hal_time_ms(&router->hal);
    if (memcmp(pkt.sender_id, router->cfg.sender_id, 8) == 0)
        return POPOPX_ROUTER_OK;
    if (pkt.type == POPOPX_MESH_TYPE_FRAGMENT) {
        popopx_mesh_assembler_outcome outcome;
        size_t complete_len = 0;
        memset(&outcome, 0, sizeof(outcome));
        rc = popopx_mesh_assembler_append(
            &router->assembler, &pkt, now_mono, router->reassembly_buf,
            sizeof(router->reassembly_buf), &complete_len, &outcome);
        if (rc == POPOPX_MESH_OK &&
            outcome.kind == POPOPX_MESH_APPEND_COMPLETE) {
            popopx_mesh_packet assembled = pkt;
            if (outcome.original_type == POPOPX_MESH_TYPE_FRAGMENT)
                return POPOPX_ROUTER_OK;
            assembled.type = outcome.original_type;
            assembled.payload = router->reassembly_buf;
            assembled.payload_length = complete_len;
            return dispatch_packet(router, &assembled, now_mono);
        }
        if (rc != POPOPX_MESH_OK && rc != POPOPX_MESH_ERR_BUFFER)
            return POPOPX_ROUTER_ERR_FORMAT;
        return POPOPX_ROUTER_OK;
    }
    return dispatch_packet(router, &pkt, now_mono);
}

int popopx_transport_router_on_smp_data(popopx_transport_router *router, const uint8_t *data,
                              size_t len)
{
    popopx_mesh_envelope env;
    uint64_t now_mono;
    uint8_t zero_id[8] = {0};

    if (!router || !data || len == 0)
        return POPOPX_ROUTER_ERR_ARG;
    if (popopx_mesh_envelope_decode(data, len, &env) != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    now_mono = popopx_hal_time_ms(&router->hal);
    return handle_envelope(router, &env, zero_id, 0, zero_id,
                           POPOPX_ROUTER_SOURCE_SMP, now_mono);
}

int popopx_transport_router_on_smp_ack(popopx_transport_router *router, const char *shared_msg_id)
{
    size_t len;
    if (!router || !shared_msg_id)
        return POPOPX_ROUTER_ERR_ARG;
    len = strlen(shared_msg_id);
    if (ack_by_argument(router, shared_msg_id, len))
        return POPOPX_ROUTER_OK;
    return POPOPX_ROUTER_ERR_NOT_FOUND;
}

void popopx_transport_router_tick(popopx_transport_router *router)
{
    uint64_t now;
    int online;
    size_t i;

    if (!router)
        return;
    now = popopx_hal_time_ms(&router->hal);
    online = popopx_hal_smp_online(&router->hal);
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        popopx_outbox_record *rec = &router->outbox[i];
        int want_ble = 0;
        int smp_due;
        int ble_attempt_due;

        if (!rec->used || rec->status == POPOPX_OUTBOX_DELIVERED)
            continue;
        if (online && rec->has_recipient) {
            int smp_timed_out =
                (rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) != 0 &&
                rec->has_smp_sent &&
                !(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT) &&
                now - rec->last_smp_ms >=
                    router->cfg.smp_ack_timeout_ms;
            if (smp_timed_out)
                want_ble = 1;
            smp_due = !rec->has_smp_attempt ||
                      now - rec->last_smp_attempt_ms >=
                          router->cfg.smp_retry_interval_ms;
            if (smp_due) {
                if (route_try_smp(router, rec, now)) {
                    if (!want_ble)
                        continue;
                } else {
                    want_ble = 1;
                }
            }
            if (!(rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) &&
                !(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT) &&
                rec->has_smp_attempt)
                want_ble = 1;
            if ((rec->flags & POPOPX_OUTBOX_FLAG_SMP_SENT) &&
                rec->has_smp_sent &&
                !(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT) &&
                now - rec->last_smp_ms >=
                    router->cfg.smp_ack_timeout_ms)
                want_ble = 1;
        } else if (online) {
            if (!(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT))
                want_ble = 1;
        } else {
            if (!(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT))
                want_ble = 1;
        }
        ble_attempt_due = !rec->has_ble_attempt ||
                          now - rec->last_ble_attempt_ms >=
                              router->cfg.ble_retry_interval_ms;
        if (!(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT)) {
            if (want_ble && ble_attempt_due)
                (void)route_try_ble(router, rec, now);
        } else {
            uint32_t max_tx = 1u + router->cfg.ble_max_retries;
            if (now - rec->last_ble_ms >=
                    router->cfg.ble_retry_interval_ms &&
                rec->ble_tx_count < max_tx && ble_attempt_due)
                (void)route_try_ble(router, rec, now);
        }
    }
}

size_t popopx_transport_router_outbox_count(const popopx_transport_router *router)
{
    size_t i;
    size_t n = 0;
    if (!router)
        return 0;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (router->outbox[i].used)
            n++;
    }
    return n;
}

size_t popopx_transport_router_in_flight_fragments(const popopx_transport_router *router)
{
    if (!router)
        return 0;
    return popopx_mesh_assembler_in_flight(&router->assembler);
}

const popopx_outbox_record *popopx_transport_router_find_id(const popopx_transport_router *router,
                                                  const uint8_t id[16])
{
    size_t i;
    if (!router || !id)
        return NULL;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (router->outbox[i].used &&
            memcmp(router->outbox[i].id, id, 16) == 0)
            return &router->outbox[i];
    }
    return NULL;
}

const popopx_outbox_record *popopx_transport_router_find_hex(const popopx_transport_router *router,
                                                   const char *id_hex)
{
    size_t i;
    size_t len;
    if (!router || !id_hex)
        return NULL;
    len = strlen(id_hex);
    if (len != 32u)
        return NULL;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (router->outbox[i].used &&
            hex_equal_ci(router->outbox[i].id_hex, id_hex, 32u))
            return &router->outbox[i];
    }
    return NULL;
}

int popopx_transport_router_clear_delivered(popopx_transport_router *router)
{
    size_t i;
    int cleared = 0;
    if (!router)
        return POPOPX_ROUTER_ERR_ARG;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (router->outbox[i].used &&
            router->outbox[i].status == POPOPX_OUTBOX_DELIVERED) {
            memset(&router->outbox[i], 0, sizeof(router->outbox[i]));
            cleared = 1;
        }
    }
    if (cleared)
        (void)persist_outbox(router);
    return cleared;
}

const char *popopx_transport_router_status_name(uint8_t status)
{
    switch (status) {
    case POPOPX_OUTBOX_PENDING:
        return "pending";
    case POPOPX_OUTBOX_BLE_SENT:
        return "ble_sent";
    case POPOPX_OUTBOX_BRIDGED:
        return "bridged";
    case POPOPX_OUTBOX_DELIVERED:
        return "delivered";
    default:
        return "unknown";
    }
}

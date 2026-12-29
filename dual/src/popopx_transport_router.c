/*
 * popopx_transport_router implementation.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_transport_router.h"

#include <string.h>

#include "internal.h"
#include "popopx/pecs_crypto.h"
#include "popopx/popopx_lora_bridge.h"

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
    cfg->offline_fallback = 0u;
}

static int router_offline_ble_enabled(const popopx_transport_router *r)
{
    return r->cfg.offline_fallback == 0u ||
           (r->cfg.offline_fallback & POPOPX_OFFLINE_FALLBACK_BLE) != 0u;
}

static int router_offline_lora_enabled(const popopx_transport_router *r)
{
    return (r->cfg.offline_fallback & POPOPX_OFFLINE_FALLBACK_LORA) != 0u;
}

static int router_lora_available(const popopx_transport_router *r)
{
    if (!r->hal.ops || !r->hal.ops->lora_send || !r->hal.ops->lora_ready)
        return 0;
    return r->hal.ops->lora_ready(r->hal.ctx) != 0;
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
    out->offline_fallback &=
        (uint8_t)(POPOPX_OFFLINE_FALLBACK_BLE | POPOPX_OFFLINE_FALLBACK_LORA);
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

/* ---- Route helpers ----------------------------------------------------- */

static int router_bounded_strlen(const char *s, size_t max_len,
                                 size_t *out_len)
{
    const char *nul;

    if (!s || !out_len)
        return POPOPX_ROUTER_ERR_ARG;
    nul = (const char *)memchr(s, '\0', max_len + 1u);
    if (!nul)
        return POPOPX_ROUTER_ERR_ARG;
    *out_len = (size_t)(nul - s);
    return POPOPX_ROUTER_OK;
}

static int router_key_is_zero(const uint8_t *key)
{
    uint8_t acc = 0u;
    size_t i;

    for (i = 0; i < POPOPX_SMP_BRIDGE_KEY_LEN; i++)
        acc |= key[i];
    return acc == 0u;
}

static int is_public_bridge_mode(uint8_t mode)
{
    return mode == POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2 ||
           mode == POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1;
}

static int normalize_smp_route(const popopx_router_smp_route *in,
                               popopx_contact_route *out)
{
    size_t len = 0;
    int rc;

    if (!out)
        return POPOPX_ROUTER_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!in) {
        out->smp_mode = POPOPX_ROUTER_SMP_MODE_GATEWAY_V1;
        return POPOPX_ROUTER_OK;
    }
    if (in->mode != POPOPX_ROUTER_SMP_MODE_GATEWAY_V1 &&
        !is_public_bridge_mode(in->mode))
        return POPOPX_ROUTER_ERR_ARG;
    if (in->mode == POPOPX_ROUTER_SMP_MODE_GATEWAY_V1) {
        out->smp_mode = POPOPX_ROUTER_SMP_MODE_GATEWAY_V1;
        return POPOPX_ROUTER_OK;
    }
    if (!in->relay_address)
        return POPOPX_ROUTER_ERR_ARG;
    rc = router_bounded_strlen(in->relay_address,
                               POPOPX_ROUTER_MAX_RELAY_ADDRESS, &len);
    if (rc != POPOPX_ROUTER_OK || len == 0u)
        return POPOPX_ROUTER_ERR_ARG;
    if (router_key_is_zero(in->recipient_key))
        return POPOPX_ROUTER_ERR_ARG;
    out->smp_mode = in->mode;
    out->relay_address_len = len;
    memcpy(out->relay_address, in->relay_address, len);
    out->relay_address[len] = '\0';
    memcpy(out->recipient_key, in->recipient_key,
           POPOPX_SMP_BRIDGE_KEY_LEN);
    if (in->queue_id) {
        rc = router_bounded_strlen(in->queue_id,
                                   POPOPX_ROUTER_MAX_QUEUE_ID, &len);
        if (rc != POPOPX_ROUTER_OK)
            return POPOPX_ROUTER_ERR_ARG;
        out->queue_id_len = len;
        if (len > 0u)
            memcpy(out->queue_id, in->queue_id, len);
        out->queue_id[len] = '\0';
    }
    return POPOPX_ROUTER_OK;
}

static void record_apply_route(popopx_outbox_record *rec,
                               const popopx_contact_route *route)
{
    rec->smp_mode = route->smp_mode;
    rec->has_public_route = 0;
    rec->relay_address_len = 0;
    rec->relay_address[0] = '\0';
    memset(rec->recipient_key, 0, sizeof(rec->recipient_key));
    rec->queue_id_len = 0;
    rec->queue_id[0] = '\0';
    if (!is_public_bridge_mode(route->smp_mode))
        return;
    rec->has_public_route = 1;
    rec->relay_address_len = route->relay_address_len;
    memcpy(rec->relay_address, route->relay_address,
           route->relay_address_len);
    rec->relay_address[route->relay_address_len] = '\0';
    memcpy(rec->recipient_key, route->recipient_key,
           POPOPX_SMP_BRIDGE_KEY_LEN);
    rec->queue_id_len = route->queue_id_len;
    if (route->queue_id_len > 0u)
        memcpy(rec->queue_id, route->queue_id, route->queue_id_len);
    rec->queue_id[route->queue_id_len] = '\0';
    rec->flags |= POPOPX_OUTBOX_FLAG_SMP_ROUTE;
}

static size_t find_contact_route_index(const popopx_transport_router *r,
                                       const char *fp, size_t fp_len)
{
    size_t i;

    for (i = 0; i < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++) {
        const popopx_contact_route *route = &r->contact_routes[i];
        if (route->used && route->recipient_fp_len == fp_len &&
            memcmp(route->recipient_fp, fp, fp_len) == 0)
            return i;
    }
    return POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY;
}

/* ---- Persistence ------------------------------------------------------- */

static size_t serialize_outbox(const popopx_transport_router *r, uint8_t *out,
                               size_t cap)
{
    size_t pos = 0;
    uint8_t count = 0;
    uint8_t route_count = 0;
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
    for (i = 0; i < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++) {
        if (r->contact_routes[i].used)
            route_count++;
    }
    out[pos++] = count;
    out[pos++] = route_count;
    out[pos++] = 0;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        const popopx_outbox_record *rec = &r->outbox[i];
        size_t fp_len;
        size_t payload_len;
        size_t route_ext_len = 0;
        uint8_t rec_flags;
        if (!rec->used)
            continue;
        fp_len = rec->recipient_fp_len;
        payload_len = rec->payload_len;
        if (fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            payload_len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
            return 0;
        rec_flags = (uint8_t)(rec->flags & (0x03u | POPOPX_OUTBOX_FLAG_LORA_SENT));
        if (rec->has_public_route) {
            if (!is_public_bridge_mode(rec->smp_mode) ||
                rec->relay_address_len == 0u ||
                rec->relay_address_len > POPOPX_ROUTER_MAX_RELAY_ADDRESS ||
                rec->queue_id_len > POPOPX_ROUTER_MAX_QUEUE_ID ||
                router_key_is_zero(rec->recipient_key))
                return 0;
            rec_flags |= POPOPX_OUTBOX_FLAG_SMP_ROUTE;
            route_ext_len = 1u + 2u + rec->relay_address_len +
                            POPOPX_SMP_BRIDGE_KEY_LEN + 2u +
                            rec->queue_id_len;
        }
        if (pos + 37u + fp_len + payload_len + route_ext_len + 4u > cap)
            return 0;
        out[pos++] = rec->status;
        out[pos++] = rec_flags;
        out[pos++] = (uint8_t)fp_len;
        out[pos++] = (uint8_t)(payload_len >> 8);
        out[pos++] = (uint8_t)(payload_len & 0xFFu);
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
        if (payload_len > 0) {
            memcpy(out + pos, rec->payload, payload_len);
            pos += payload_len;
        }
        if (rec->has_public_route) {
            size_t relay_len = rec->relay_address_len;
            size_t queue_len = rec->queue_id_len;
            out[pos++] = rec->smp_mode;
            out[pos++] = (uint8_t)(relay_len >> 8);
            out[pos++] = (uint8_t)(relay_len & 0xFFu);
            memcpy(out + pos, rec->relay_address, relay_len);
            pos += relay_len;
            memcpy(out + pos, rec->recipient_key,
                   POPOPX_SMP_BRIDGE_KEY_LEN);
            pos += POPOPX_SMP_BRIDGE_KEY_LEN;
            out[pos++] = (uint8_t)(queue_len >> 8);
            out[pos++] = (uint8_t)(queue_len & 0xFFu);
            if (queue_len > 0u) {
                memcpy(out + pos, rec->queue_id, queue_len);
                pos += queue_len;
            }
        }
    }
    for (i = 0; i < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++) {
        const popopx_contact_route *route = &r->contact_routes[i];
        size_t fp_len;
        size_t relay_len;
        size_t queue_len;
        size_t needed;
        if (!route->used)
            continue;
        fp_len = route->recipient_fp_len;
        relay_len = route->relay_address_len;
        queue_len = route->queue_id_len;
        if (fp_len == 0u || fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            relay_len > POPOPX_ROUTER_MAX_RELAY_ADDRESS ||
            queue_len > POPOPX_ROUTER_MAX_QUEUE_ID)
            return 0;
        if (is_public_bridge_mode(route->smp_mode)) {
            if (relay_len == 0u ||
                router_key_is_zero(route->recipient_key))
                return 0;
        } else if (route->smp_mode ==
                   POPOPX_ROUTER_SMP_MODE_GATEWAY_V1) {
            if (relay_len != 0u || queue_len != 0u)
                return 0;
        } else {
            return 0;
        }
        needed = 6u + fp_len + relay_len + POPOPX_SMP_BRIDGE_KEY_LEN +
                 queue_len;
        if (pos + needed + 4u > cap)
            return 0;
        out[pos++] = (uint8_t)fp_len;
        out[pos++] = route->smp_mode;
        out[pos++] = (uint8_t)(relay_len >> 8);
        out[pos++] = (uint8_t)(relay_len & 0xFFu);
        out[pos++] = (uint8_t)(queue_len >> 8);
        out[pos++] = (uint8_t)(queue_len & 0xFFu);
        memcpy(out + pos, route->recipient_fp, fp_len);
        pos += fp_len;
        if (relay_len > 0u) {
            memcpy(out + pos, route->relay_address, relay_len);
            pos += relay_len;
        }
        memcpy(out + pos, route->recipient_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        pos += POPOPX_SMP_BRIDGE_KEY_LEN;
        if (queue_len > 0u) {
            memcpy(out + pos, route->queue_id, queue_len);
            pos += queue_len;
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
    size_t body_end;
    uint8_t count;
    uint8_t route_count;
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
    route_count = r->io_scratch[6];
    if (count > POPOPX_ROUTER_OUTBOX_CAPACITY ||
        route_count > POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY ||
        r->io_scratch[7] != 0u)
        return POPOPX_ROUTER_ERR_FORMAT;
    stored_crc = px_ld32be(r->io_scratch + len - 4u);
    calc_crc = px_crc32(r->io_scratch, len - 4u);
    if (stored_crc != calc_crc)
        return POPOPX_ROUTER_ERR_FORMAT;
    pos = 8u;
    body_end = len - 4u;
    for (i = 0; i < (size_t)count; i++) {
        popopx_outbox_record *rec = &r->outbox[i];
        size_t rec_end;
        uint8_t fp_len;
        uint8_t flags;
        size_t payload_len;
        if (pos + 37u > body_end)
            return POPOPX_ROUTER_ERR_FORMAT;
        memset(rec, 0, sizeof(*rec));
        rec->used = 1;
        rec->status = r->io_scratch[pos++];
        flags = r->io_scratch[pos++];
        fp_len = r->io_scratch[pos++];
        payload_len = ((size_t)r->io_scratch[pos] << 8) |
                      (size_t)r->io_scratch[pos + 1u];
        pos += 2u;
        if (rec->status > POPOPX_OUTBOX_DELIVERED ||
            (flags & (uint8_t)~(0x07u | POPOPX_OUTBOX_FLAG_LORA_SENT)) != 0 ||
            fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            payload_len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
            return POPOPX_ROUTER_ERR_FORMAT;
        rec->flags = flags;
        rec->smp_mode = POPOPX_ROUTER_SMP_MODE_GATEWAY_V1;
        memcpy(rec->id, r->io_scratch + pos, 16);
        pos += 16u;
        memcpy(rec->recipient_id, r->io_scratch + pos, 8);
        pos += 8u;
        rec->sent_at_wall_ms = px_ld64be(r->io_scratch + pos);
        pos += 8u;
        rec->enqueue_seq = ++r->outbox_seq;
        rec_end = pos + (size_t)fp_len + payload_len;
        if (rec_end > body_end)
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
        if ((flags & POPOPX_OUTBOX_FLAG_SMP_ROUTE) != 0) {
            uint8_t mode;
            size_t relay_len;
            size_t queue_len;
            if (body_end - pos < 1u)
                return POPOPX_ROUTER_ERR_FORMAT;
            mode = r->io_scratch[pos++];
            if (!is_public_bridge_mode(mode))
                return POPOPX_ROUTER_ERR_FORMAT;
            if (body_end - pos < 2u)
                return POPOPX_ROUTER_ERR_FORMAT;
            relay_len = ((size_t)r->io_scratch[pos] << 8) |
                        (size_t)r->io_scratch[pos + 1u];
            pos += 2u;
            if (relay_len == 0u ||
                relay_len > POPOPX_ROUTER_MAX_RELAY_ADDRESS ||
                body_end - pos < relay_len)
                return POPOPX_ROUTER_ERR_FORMAT;
            if (memchr(r->io_scratch + pos, '\0', relay_len) != NULL)
                return POPOPX_ROUTER_ERR_FORMAT;
            memcpy(rec->relay_address, r->io_scratch + pos, relay_len);
            rec->relay_address[relay_len] = '\0';
            rec->relay_address_len = relay_len;
            pos += relay_len;
            if (body_end - pos < POPOPX_SMP_BRIDGE_KEY_LEN)
                return POPOPX_ROUTER_ERR_FORMAT;
            memcpy(rec->recipient_key, r->io_scratch + pos,
                   POPOPX_SMP_BRIDGE_KEY_LEN);
            if (router_key_is_zero(rec->recipient_key))
                return POPOPX_ROUTER_ERR_FORMAT;
            pos += POPOPX_SMP_BRIDGE_KEY_LEN;
            if (body_end - pos < 2u)
                return POPOPX_ROUTER_ERR_FORMAT;
            queue_len = ((size_t)r->io_scratch[pos] << 8) |
                        (size_t)r->io_scratch[pos + 1u];
            pos += 2u;
            if (queue_len > POPOPX_ROUTER_MAX_QUEUE_ID ||
                body_end - pos < queue_len)
                return POPOPX_ROUTER_ERR_FORMAT;
            if (queue_len > 0u &&
                memchr(r->io_scratch + pos, '\0', queue_len) != NULL)
                return POPOPX_ROUTER_ERR_FORMAT;
            if (queue_len > 0u) {
                memcpy(rec->queue_id, r->io_scratch + pos, queue_len);
                pos += queue_len;
            }
            rec->queue_id[queue_len] = '\0';
            rec->queue_id_len = queue_len;
            rec->has_public_route = 1;
            rec->smp_mode = mode;
        }
        bytes_to_hex(rec->id, 16, rec->id_hex);
        if (rec->status == POPOPX_OUTBOX_BLE_SENT)
            rec->flags |= POPOPX_OUTBOX_FLAG_BLE_SENT;
        if (rec->status == POPOPX_OUTBOX_BRIDGED &&
            (rec->flags & POPOPX_OUTBOX_FLAG_LORA_SENT) == 0u)
            rec->flags |= POPOPX_OUTBOX_FLAG_SMP_SENT;
        if ((rec->flags & POPOPX_OUTBOX_FLAG_LORA_SENT) != 0u) {
            rec->has_lora_sent = 1;
            rec->has_lora_attempt = 1;
            rec->lora_tx_count = 1u;
        }
    }
    for (i = 0; i < (size_t)route_count; i++) {
        popopx_contact_route *route = &r->contact_routes[i];
        size_t fp_len;
        size_t relay_len;
        size_t queue_len;
        size_t needed;
        uint8_t mode;
        if (body_end - pos < 6u)
            return POPOPX_ROUTER_ERR_FORMAT;
        fp_len = r->io_scratch[pos++];
        mode = r->io_scratch[pos++];
        relay_len = ((size_t)r->io_scratch[pos] << 8) |
                    (size_t)r->io_scratch[pos + 1u];
        pos += 2u;
        queue_len = ((size_t)r->io_scratch[pos] << 8) |
                    (size_t)r->io_scratch[pos + 1u];
        pos += 2u;
        if (fp_len == 0u || fp_len > POPOPX_ROUTER_MAX_RECIPIENT_FP ||
            (mode != POPOPX_ROUTER_SMP_MODE_GATEWAY_V1 &&
             !is_public_bridge_mode(mode)) ||
            relay_len > POPOPX_ROUTER_MAX_RELAY_ADDRESS ||
            queue_len > POPOPX_ROUTER_MAX_QUEUE_ID)
            return POPOPX_ROUTER_ERR_FORMAT;
        if (mode == POPOPX_ROUTER_SMP_MODE_GATEWAY_V1) {
            if (relay_len != 0u || queue_len != 0u)
                return POPOPX_ROUTER_ERR_FORMAT;
        } else if (relay_len == 0u) {
            return POPOPX_ROUTER_ERR_FORMAT;
        }
        needed = fp_len + relay_len + POPOPX_SMP_BRIDGE_KEY_LEN +
                 queue_len;
        if (body_end - pos < needed)
            return POPOPX_ROUTER_ERR_FORMAT;
        memset(route, 0, sizeof(*route));
        route->used = 1;
        route->smp_mode = mode;
        if (memchr(r->io_scratch + pos, '\0', fp_len) != NULL)
            return POPOPX_ROUTER_ERR_FORMAT;
        memcpy(route->recipient_fp, r->io_scratch + pos, fp_len);
        route->recipient_fp[fp_len] = '\0';
        route->recipient_fp_len = fp_len;
        pos += fp_len;
        if (relay_len > 0u) {
            if (memchr(r->io_scratch + pos, '\0', relay_len) != NULL)
                return POPOPX_ROUTER_ERR_FORMAT;
            memcpy(route->relay_address, r->io_scratch + pos, relay_len);
            route->relay_address[relay_len] = '\0';
            route->relay_address_len = relay_len;
            pos += relay_len;
        }
        memcpy(route->recipient_key, r->io_scratch + pos,
               POPOPX_SMP_BRIDGE_KEY_LEN);
        if (is_public_bridge_mode(mode) &&
            router_key_is_zero(route->recipient_key))
            return POPOPX_ROUTER_ERR_FORMAT;
        pos += POPOPX_SMP_BRIDGE_KEY_LEN;
        if (queue_len > 0u) {
            if (memchr(r->io_scratch + pos, '\0', queue_len) != NULL)
                return POPOPX_ROUTER_ERR_FORMAT;
            memcpy(route->queue_id, r->io_scratch + pos, queue_len);
            route->queue_id[queue_len] = '\0';
            route->queue_id_len = queue_len;
            pos += queue_len;
        }
    }
    if (pos != body_end)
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
        memset(router->contact_routes, 0, sizeof(router->contact_routes));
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
    memset(router->contact_routes, 0, sizeof(router->contact_routes));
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

static void remember_delivered_id(popopx_transport_router *r,
                                  const uint8_t id[16])
{
    size_t i;

    for (i = 0; i < (size_t)r->delivered_history_count; i++) {
        if (memcmp(r->delivered_history[i], id, 16u) == 0)
            return;
    }
    memcpy(r->delivered_history[r->delivered_history_next], id, 16u);
    r->delivered_history_next = (uint8_t)(
        ((size_t)r->delivered_history_next + 1u) %
        (size_t)POPOPX_ROUTER_ACK_HISTORY_CAPACITY);
    if (r->delivered_history_count < POPOPX_ROUTER_ACK_HISTORY_CAPACITY)
        r->delivered_history_count++;
}

static int delivered_id_is_recent(const popopx_transport_router *r,
                                  const uint8_t id[16])
{
    size_t i;

    for (i = 0; i < (size_t)r->delivered_history_count; i++) {
        if (memcmp(r->delivered_history[i], id, 16u) == 0)
            return 1;
    }
    return 0;
}

static popopx_outbox_record *find_free_or_delivered(popopx_transport_router *r)
{
    size_t i;
    size_t oldest = POPOPX_ROUTER_OUTBOX_CAPACITY;

    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (!r->outbox[i].used)
            return &r->outbox[i];
    }
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        if (r->outbox[i].status == POPOPX_OUTBOX_DELIVERED) {
            remember_delivered_id(r, r->outbox[i].id);
            memset(&r->outbox[i], 0, sizeof(r->outbox[i]));
            return &r->outbox[i];
        }
    }
    /* Still full: evict the oldest undelivered / timing-out retry record so
     * new traffic is never blocked by an unreachable network backlog. */
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        const popopx_outbox_record *rec = &r->outbox[i];
        const popopx_outbox_record *old;
        if (!rec->used || rec->status == POPOPX_OUTBOX_DELIVERED)
            continue;
        if (oldest == POPOPX_ROUTER_OUTBOX_CAPACITY) {
            oldest = i;
            continue;
        }
        old = &r->outbox[oldest];
        if (rec->sent_at_wall_ms < old->sent_at_wall_ms ||
            (rec->sent_at_wall_ms == old->sent_at_wall_ms &&
             rec->enqueue_seq < old->enqueue_seq))
            oldest = i;
    }
    if (oldest < POPOPX_ROUTER_OUTBOX_CAPACITY) {
        memset(&r->outbox[oldest], 0, sizeof(r->outbox[oldest]));
        return &r->outbox[oldest];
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
    popopx_mesh_envelope *env = &r->env_work_out;
    int rc;

    popopx_mesh_envelope_init(env);
    memcpy(env->id, rec->id_hex, 33);
    env->id_len = 32u;
    env->sent_at = rec->sent_at_wall_ms;
    env->kind = POPOPX_MESH_ENVELOPE_TEXT;
    if (rec->payload_len > sizeof(env->body))
        return POPOPX_ROUTER_ERR_ARG;
    memcpy(env->body, rec->payload, rec->payload_len);
    env->body_len = rec->payload_len;
    env->hop_ttl = (int32_t)r->cfg.hop_ttl;
    env->local_mesh_only = 0;
    env->has_smp_bridge = 0;
    rc = popopx_mesh_envelope_encode(env, out, cap, out_len);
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
    popopx_mesh_packet *pkt = &r->packet_work;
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
    memset(pkt, 0, sizeof(*pkt));
    pkt->version = POPOPX_MESH_PACKET_VERSION;
    pkt->type = POPOPX_MESH_TYPE_MESSAGE;
    pkt->ttl = r->cfg.hop_ttl;
    pkt->timestamp = rec->sent_at_wall_ms;
    memcpy(pkt->sender_id, r->cfg.sender_id, 8);
    if (rec->has_recipient) {
        pkt->flags |= POPOPX_MESH_FLAG_RECIPIENT;
        pkt->has_recipient = 1;
        memcpy(pkt->recipient_id, rec->recipient_id, 8);
    }
    pkt->payload = r->env_scratch;
    pkt->payload_length = json_len;
    rc = popopx_mesh_packet_encode(pkt, 0, r->frame_scratch,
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
        if (popopx_mesh_fragmenter_count(pkt, budget, &count) !=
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
            popopx_mesh_packet *frag = &r->fragment_work;
            size_t frag_payload_len = 0;
            size_t frag_encoded_len = 0;
            rc = popopx_mesh_fragmenter_make(
                pkt, fragment_id, budget, i, r->fragment_payload,
                sizeof(r->fragment_payload), frag, &frag_payload_len);
            if (rc != POPOPX_MESH_OK)
                return 0;
            (void)frag_payload_len;
            rc = popopx_mesh_packet_encode(frag, 0, r->frame_scratch,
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
    if (rec->has_public_route) {
        const char *queue_id =
            rec->queue_id_len > 0u ? rec->queue_id : NULL;
        rc = build_envelope(r, rec, r->env_scratch, sizeof(r->env_scratch),
                            &json_len);
        if (rc != POPOPX_ROUTER_OK)
            return 0;
        if (rec->smp_mode ==
            POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_NATIVE_V1) {
            rc = popopx_hal_smp_send_public_native(
                &r->hal, rec->recipient_fp_len > 0u ? rec->recipient_fp : "",
                rec->relay_address, rec->recipient_key, queue_id, rec->id_hex,
                r->env_scratch, json_len);
        } else {
            rc = popopx_hal_smp_send_public(
                &r->hal, rec->recipient_fp_len > 0u ? rec->recipient_fp : "",
                rec->relay_address, rec->recipient_key, queue_id,
                r->env_scratch, json_len);
        }
    } else {
        if (rec->recipient_fp_len == 0u)
            return 0;
        rc = build_envelope(r, rec, r->env_scratch, sizeof(r->env_scratch),
                            &json_len);
        if (rc != POPOPX_ROUTER_OK)
            return 0;
        rc = popopx_hal_smp_send(&r->hal, rec->recipient_fp,
                                 r->env_scratch, json_len);
    }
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

static int route_try_lora(popopx_transport_router *r,
                          popopx_outbox_record *rec, uint64_t now_mono)
{
    size_t json_len = 0;
    size_t frame_len = 0;
    uint8_t old_status;
    uint8_t old_flags;
    int rc;

    rec->has_lora_attempt = 1;
    rec->last_lora_attempt_ms = now_mono;
    if (!router_lora_available(r))
        return 0;
    rc = build_envelope(r, rec, r->env_scratch, sizeof(r->env_scratch),
                        &json_len);
    if (rc != POPOPX_ROUTER_OK)
        return 0;
    rc = popopx_lora_frame_encode(POPOPX_LORA_TYPE_MESSAGE, r->env_scratch,
                                  json_len, r->frame_scratch,
                                  sizeof(r->frame_scratch), &frame_len);
    if (rc != POPOPX_LORA_OK)
        return 0;
    rc = popopx_hal_lora_send(&r->hal, r->frame_scratch, frame_len);
    if (rc != POPOPX_HAL_OK)
        return 0;
    old_status = rec->status;
    old_flags = rec->flags;
    rec->flags |= POPOPX_OUTBOX_FLAG_LORA_SENT;
    rec->has_lora_sent = 1;
    rec->last_lora_ms = now_mono;
    rec->lora_tx_count++;
    rec->status = POPOPX_OUTBOX_BRIDGED;
    if (old_status != rec->status || old_flags != rec->flags)
        persist_outbox(r);
    notify_status(r, rec, old_status);
    return 1;
}

/* ---- Incoming ACK/message handling ------------------------------------- */

static int ack_by_argument(popopx_transport_router *r, const char *arg, size_t arg_len)
{
    uint8_t ack_id[16];
    size_t i;
    if (!arg || arg_len != 32u || !parse_hex_16(arg, arg_len, ack_id))
        return 0;
    for (i = 0; i < POPOPX_ROUTER_OUTBOX_CAPACITY; i++) {
        popopx_outbox_record *rec = &r->outbox[i];
        uint8_t old_status;
        if (!rec->used || memcmp(rec->id, ack_id, 16u) != 0)
            continue;
        if (rec->status == POPOPX_OUTBOX_DELIVERED)
            return 1;
        old_status = rec->status;
        rec->status = POPOPX_OUTBOX_DELIVERED;
        remember_delivered_id(r, rec->id);
        persist_outbox(r);
        notify_status(r, rec, old_status);
        return 1;
    }
    /* Late duplicate ACK after the delivered record was cleared/reclaimed. */
    if (delivered_id_is_recent(r, ack_id))
        return 1;
    return 0;
}

static int send_ble_ack(popopx_transport_router *r, const uint8_t sender_id[8],
                        const char *id, size_t id_len, uint64_t now_wall)
{
    char ack[POPOPX_MESH_CONTROL_MAX_ACK_ARG + 16u];
    size_t prefix_len = 12u; /* "BRIDGED_ACK:" */
    size_t ack_len;
    popopx_mesh_packet *pkt = &r->packet_work;
    size_t out_len = 0;
    int rc;

    if (id_len == 0 || id_len > POPOPX_MESH_CONTROL_MAX_ACK_ARG)
        return 0;
    memcpy(ack, "BRIDGED_ACK:", prefix_len);
    memcpy(ack + prefix_len, id, id_len);
    ack_len = prefix_len + id_len;
    memset(pkt, 0, sizeof(*pkt));
    pkt->version = POPOPX_MESH_PACKET_VERSION;
    pkt->type = POPOPX_MESH_TYPE_BRIDGED_ACK;
    pkt->ttl = r->cfg.hop_ttl;
    pkt->timestamp = now_wall;
    pkt->flags = POPOPX_MESH_FLAG_RECIPIENT;
    pkt->has_recipient = 1;
    memcpy(pkt->sender_id, r->cfg.sender_id, 8);
    memcpy(pkt->recipient_id, sender_id, 8);
    pkt->payload = (const uint8_t *)ack;
    pkt->payload_length = ack_len;
    if (!router_ble_available(r))
        return 0;
    rc = popopx_mesh_packet_encode(pkt, 0, r->frame_scratch,
                                   sizeof(r->frame_scratch), &out_len);
    if (rc != POPOPX_MESH_OK)
        return 0;
    rc = popopx_hal_ble_send(&r->hal, r->frame_scratch, out_len);
    return rc == POPOPX_HAL_OK;
}

static int send_lora_ack(popopx_transport_router *r, const char *id,
                         size_t id_len)
{
    char ack_id[POPOPX_LORA_MAX_ID + 1u];
    uint8_t frame[POPOPX_LORA_MAX_FRAME];
    size_t frame_len = 0;
    int rc;

    if (!id || id_len == 0u || id_len > POPOPX_LORA_MAX_ID)
        return 0;
    if (!router_lora_available(r))
        return 0;
    memcpy(ack_id, id, id_len);
    ack_id[id_len] = '\0';
    rc = popopx_lora_encode_ack(ack_id, frame, sizeof(frame), &frame_len);
    if (rc != POPOPX_LORA_OK)
        return 0;
    rc = popopx_hal_lora_send(&r->hal, frame, frame_len);
    return rc == POPOPX_HAL_OK;
}

static int handle_envelope_ex(popopx_transport_router *r,
                              const popopx_mesh_envelope *env,
                              const uint8_t sender_id[8], int has_recipient,
                              const uint8_t recipient_id[8],
                              popopx_transport_router_source source,
                              uint64_t now_mono,
                              const char *bridge_ack_id, size_t bridge_ack_len)
{
    uint64_t now_wall = popopx_hal_wall_time_ms(&r->hal);
    uint8_t sender_copy[8];
    char id_copy[POPOPX_MESH_ENVELOPE_ID_MAX + 1u];
    size_t id_copy_len = 0;

    if (now_wall == 0)
        now_wall = now_mono;
    memcpy(sender_copy, sender_id, 8);
    if (env->id_len <= POPOPX_MESH_ENVELOPE_ID_MAX) {
        id_copy_len = env->id_len;
        memcpy(id_copy, env->id, id_copy_len);
        id_copy[id_copy_len] = '\0';
    }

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
        memcpy(msg.sender_id, sender_copy, 8);
        msg.has_recipient = has_recipient ? 1u : 0u;
        if (has_recipient)
            memcpy(msg.recipient_id, recipient_id, 8);
        msg.source = source;
        msg.payload = env->body;
        msg.payload_len = env->body_len;
        msg.sent_at = env->sent_at;
        r->cb.on_message(r->cb_ctx, &msg);
    }
    if (source == POPOPX_ROUTER_SOURCE_BLE) {
        if (bridge_ack_id && bridge_ack_len > 0u)
            (void)send_ble_ack(r, sender_copy, bridge_ack_id, bridge_ack_len,
                               now_wall);
        else
            (void)send_ble_ack(r, sender_copy, id_copy, id_copy_len,
                               now_wall);
    } else if (source == POPOPX_ROUTER_SOURCE_LORA) {
        const char *ack_id = id_copy;
        size_t ack_len = id_copy_len;
        if (bridge_ack_id && bridge_ack_len > 0u) {
            ack_id = bridge_ack_id;
            ack_len = bridge_ack_len;
        }
        (void)send_lora_ack(r, ack_id, ack_len);
        if (router_ble_available(r))
            (void)send_ble_ack(r, sender_copy, ack_id, ack_len, now_wall);
    }
    return POPOPX_ROUTER_OK;
}

static int handle_envelope(popopx_transport_router *r,
                           const popopx_mesh_envelope *env,
                           const uint8_t sender_id[8], int has_recipient,
                           const uint8_t recipient_id[8],
                           popopx_transport_router_source source,
                           uint64_t now_mono)
{
    return handle_envelope_ex(r, env, sender_id, has_recipient, recipient_id,
                              source, now_mono, NULL, 0u);
}

/* ---- Phone-native MESH_BRIDGE (0x42) inbound --------------------------- */

static int rjson_is_ws(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static void rjson_skip_ws(const uint8_t *j, size_t len, size_t *pos)
{
    while (*pos < len && rjson_is_ws(j[*pos]))
        (*pos)++;
}

static int rjson_hex4(const uint8_t *j, size_t len, size_t pos,
                      uint32_t *out)
{
    size_t i;
    uint32_t v = 0;
    if (pos + 4u > len)
        return -1;
    for (i = 0; i < 4u; i++) {
        int h = ascii_hex_val(j[pos + i]);
        if (h < 0)
            return -1;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return 0;
}

/* Parses and unescapes one JSON string starting at *pos (which must point at
 * the opening quote). Output is capped at cap-1 bytes plus NUL. */
static int rjson_string(const uint8_t *j, size_t len, size_t *pos,
                        char *out, size_t cap, size_t *out_len)
{
    size_t p = *pos;
    size_t o = 0;
    if (p >= len || j[p] != '"')
        return -1;
    p++;
    while (p < len) {
        uint8_t c = j[p++];
        if (c == '"') {
            if (out) {
                if (o >= cap)
                    return -1;
                out[o] = '\0';
            }
            if (out_len)
                *out_len = o;
            *pos = p;
            return 0;
        }
        if (c < 0x20u)
            return -1;
        if (c == '\\') {
            uint8_t e;
            if (p >= len)
                return -1;
            e = j[p++];
            switch (e) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                uint32_t cp = 0;
                if (rjson_hex4(j, len, p, &cp) != 0)
                    return -1;
                p += 4u;
                /* Bridge fields are ASCII; reject non-ASCII/surrogates. */
                if (cp == 0u || cp > 0x7Fu)
                    return -1;
                c = (uint8_t)cp;
                break;
            }
            default:
                return -1;
            }
        }
        if (out) {
            if (o + 1u >= cap)
                return -1;
            out[o] = (char)c;
        }
        o++;
    }
    return -1;
}

static int rjson_skip_value(const uint8_t *j, size_t len, size_t *pos,
                            int depth)
{
    size_t p;
    uint8_t c;
    if (depth > 16)
        return -1;
    rjson_skip_ws(j, len, pos);
    p = *pos;
    if (p >= len)
        return -1;
    c = j[p];
    if (c == '"') {
        return rjson_string(j, len, pos, NULL, 0u, NULL);
    }
    if (c == '{' || c == '[') {
        uint8_t close = c == '{' ? '}' : ']';
        p++;
        *pos = p;
        rjson_skip_ws(j, len, pos);
        if (*pos < len && j[*pos] == close) {
            (*pos)++;
            return 0;
        }
        for (;;) {
            if (c == '{') {
                rjson_skip_ws(j, len, pos);
                if (rjson_string(j, len, pos, NULL, 0u, NULL) != 0)
                    return -1;
                rjson_skip_ws(j, len, pos);
                if (*pos >= len || j[*pos] != ':')
                    return -1;
                (*pos)++;
            }
            if (rjson_skip_value(j, len, pos, depth + 1) != 0)
                return -1;
            rjson_skip_ws(j, len, pos);
            if (*pos >= len)
                return -1;
            if (j[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (j[*pos] == close) {
                (*pos)++;
                return 0;
            }
            return -1;
        }
    }
    /* number / true / false / null: scan until delimiter */
    while (p < len && j[p] != ',' && j[p] != '}' && j[p] != ']' &&
           !rjson_is_ws(j[p]))
        p++;
    if (p == *pos)
        return -1;
    *pos = p;
    return 0;
}

/* Returns 1 when the top-level string field was found, 0 when absent, and a
 * negative value when the JSON object is malformed or the value overflows. */
static int rjson_top_string(const uint8_t *j, size_t len, const char *key,
                            char *out, size_t cap, size_t *out_len)
{
    size_t pos = 0;
    size_t key_len = strlen(key);

    if (out && cap > 0u)
        out[0] = '\0';
    rjson_skip_ws(j, len, &pos);
    if (pos >= len || j[pos] != '{')
        return -1;
    pos++;
    rjson_skip_ws(j, len, &pos);
    if (pos < len && j[pos] == '}')
        return 0;
    for (;;) {
        char kbuf[48];
        size_t klen = 0;
        rjson_skip_ws(j, len, &pos);
        if (rjson_string(j, len, &pos, kbuf, sizeof(kbuf), &klen) != 0)
            return -1;
        rjson_skip_ws(j, len, &pos);
        if (pos >= len || j[pos] != ':')
            return -1;
        pos++;
        rjson_skip_ws(j, len, &pos);
        if (klen == key_len && memcmp(kbuf, key, key_len) == 0) {
            if (rjson_string(j, len, &pos, out, cap, out_len) != 0)
                return -1;
            return 1;
        }
        if (rjson_skip_value(j, len, &pos, 1) != 0)
            return -1;
        rjson_skip_ws(j, len, &pos);
        if (pos >= len)
            return -1;
        if (j[pos] == ',') {
            pos++;
            continue;
        }
        if (j[pos] == '}')
            return 0;
        return -1;
    }
}

static int handle_mesh_bridge(popopx_transport_router *r,
                              const popopx_mesh_packet *pkt,
                              uint64_t now_mono)
{
    popopx_mesh_envelope *env = &r->env_work_in;
    char raw_id[POPOPX_MESH_ENVELOPE_ID_MAX + 1u];
    char norm_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u];
    size_t raw_id_len = 0;
    size_t norm_id_len = 0;
    size_t b64_len = 0;
    size_t cipher_len = 0;
    size_t plain_len = 0;
    uint64_t now_wall;
    int rc;

    if (router_key_is_zero(r->cfg.node_private_key))
        return POPOPX_ROUTER_ERR_FORMAT;
    if (rjson_top_string(pkt->payload, pkt->payload_length, "message_id",
                         raw_id, sizeof(raw_id), &raw_id_len) != 1)
        return POPOPX_ROUTER_ERR_FORMAT;
    if (raw_id_len == 0u || raw_id_len > POPOPX_MESH_ENVELOPE_ID_MAX)
        return POPOPX_ROUTER_ERR_FORMAT;
    raw_id[raw_id_len] = '\0';
    if (rjson_top_string(pkt->payload, pkt->payload_length, "ciphertext",
                         (char *)r->env_scratch, sizeof(r->env_scratch),
                         &b64_len) != 1)
        return POPOPX_ROUTER_ERR_FORMAT;
    if (popopx_mesh_base64_decode((const char *)r->env_scratch, b64_len,
                                  r->bridge_cipher, sizeof(r->bridge_cipher),
                                  &cipher_len) != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    if (popopx_smp_bridge_native_normalize_message_id(raw_id, norm_id,
                                                       &norm_id_len) !=
        POPOPX_SMP_BRIDGE_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    rc = popopx_smp_bridge_native_open(r->cfg.node_private_key,
                                       r->bridge_cipher, cipher_len, norm_id,
                                       r->bridge_sender_pub, r->bridge_plain,
                                       sizeof(r->bridge_plain) - 1u,
                                       &plain_len);
    if (rc != POPOPX_SMP_BRIDGE_OK) {
        popopx_wipe(r->bridge_plain, sizeof(r->bridge_plain));
        return POPOPX_ROUTER_ERR_FORMAT;
    }
    r->bridge_plain[plain_len] = '\0';
    now_wall = popopx_hal_wall_time_ms(&r->hal);
    if (now_wall == 0u)
        now_wall = now_mono;
    if (popopx_mesh_envelope_decode(r->bridge_plain, plain_len, env) ==
        POPOPX_MESH_OK) {
        rc = handle_envelope_ex(r, env, pkt->sender_id, pkt->has_recipient,
                                pkt->recipient_id, POPOPX_ROUTER_SOURCE_BLE,
                                now_mono, norm_id, norm_id_len);
    } else {
        if (plain_len > sizeof(env->body)) {
            popopx_wipe(r->bridge_plain, sizeof(r->bridge_plain));
            return POPOPX_ROUTER_ERR_FORMAT;
        }
        popopx_mesh_envelope_init(env);
        memcpy(env->id, norm_id, norm_id_len);
        env->id[norm_id_len] = '\0';
        env->id_len = norm_id_len;
        env->sent_at = now_wall;
        env->kind = POPOPX_MESH_ENVELOPE_TEXT;
        env->hop_ttl = (int32_t)r->cfg.hop_ttl;
        if (plain_len > 0u)
            memcpy(env->body, r->bridge_plain, plain_len);
        env->body_len = plain_len;
        rc = handle_envelope_ex(r, env, pkt->sender_id, pkt->has_recipient,
                                pkt->recipient_id, POPOPX_ROUTER_SOURCE_BLE,
                                now_mono, norm_id, norm_id_len);
    }
    popopx_wipe(r->bridge_plain, sizeof(r->bridge_plain));
    popopx_wipe(r->bridge_cipher, sizeof(r->bridge_cipher));
    return rc;
}

static int dispatch_packet(popopx_transport_router *r, const popopx_mesh_packet *pkt,
                           uint64_t now_mono)
{
    popopx_mesh_envelope *env = &r->env_work_in;

    if (memcmp(pkt->sender_id, r->cfg.sender_id, 8) == 0)
        return POPOPX_ROUTER_OK;
    if (pkt->type == POPOPX_MESH_TYPE_MESSAGE) {
        if (popopx_mesh_envelope_decode(pkt->payload, pkt->payload_length,
                                        env) != POPOPX_MESH_OK)
            return POPOPX_ROUTER_ERR_FORMAT;
        return handle_envelope(r, env, pkt->sender_id, pkt->has_recipient,
                               pkt->recipient_id,
                               POPOPX_ROUTER_SOURCE_BLE, now_mono);
    }
    if (pkt->type == POPOPX_MESH_TYPE_MESH_BRIDGE)
        return handle_mesh_bridge(r, pkt, now_mono);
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

static int send_message_internal(popopx_transport_router *router,
                                 const char *recipient_fp,
                                 const popopx_router_smp_route *route,
                                 const uint8_t *payload, size_t len,
                                 uint8_t out_shared_msg_id[16])
{
    popopx_outbox_record *rec;
    popopx_contact_route effective;
    uint8_t new_id[16];
    size_t fp_len = 0;
    uint64_t now_mono;
    uint64_t now_wall;
    uint32_t old_fallback;
    int online;
    int rc;

    if (!router || (len > 0 && !payload) ||
        len > POPOPX_ROUTER_MAX_PAYLOAD_BYTES)
        return POPOPX_ROUTER_ERR_ARG;
    if (recipient_fp) {
        rc = router_bounded_strlen(recipient_fp,
                                   POPOPX_ROUTER_MAX_RECIPIENT_FP, &fp_len);
        if (rc != POPOPX_ROUTER_OK)
            return POPOPX_ROUTER_ERR_ARG;
    }
    if (route) {
        rc = normalize_smp_route(route, &effective);
        if (rc != POPOPX_ROUTER_OK)
            return rc;
    } else {
        memset(&effective, 0, sizeof(effective));
        effective.smp_mode = POPOPX_ROUTER_SMP_MODE_GATEWAY_V1;
        if (fp_len > 0u) {
            size_t idx =
                find_contact_route_index(router, recipient_fp, fp_len);
            if (idx < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY)
                effective = router->contact_routes[idx];
        }
    }
    old_fallback = router->fallback_counter;
    if (!generate_shared_id(router, new_id)) {
        router->fallback_counter = old_fallback;
        return POPOPX_ROUTER_ERR_FORMAT;
    }
    rec = find_free_or_delivered(router);
    if (!rec) {
        router->fallback_counter = old_fallback;
        return POPOPX_ROUTER_ERR_FULL;
    }
    memcpy(rec->id, new_id, 16);
    rec->enqueue_seq = ++router->outbox_seq;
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
    record_apply_route(rec, &effective);
    if (out_shared_msg_id)
        memcpy(out_shared_msg_id, rec->id, 16);
    /* Persist the PENDING enqueue before attempting any radio I/O so a
     * reset between enqueue and transmission still retains the message. */
    (void)persist_outbox(router);
    online = popopx_hal_smp_online(&router->hal);
    if (online && (rec->has_recipient || rec->has_public_route)) {
        if (!route_try_smp(router, rec, now_mono)) {
            if (!route_try_ble(router, rec, now_mono) &&
                router_offline_lora_enabled(router))
                (void)route_try_lora(router, rec, now_mono);
        }
    } else {
        int sent = 0;
        if (router_offline_ble_enabled(router))
            sent = route_try_ble(router, rec, now_mono);
        if (!sent && router_offline_lora_enabled(router))
            sent = route_try_lora(router, rec, now_mono);
        (void)sent;
    }
    return POPOPX_ROUTER_OK;
}

int popopx_send_message(popopx_transport_router *router, const char *recipient_fp,
                        const uint8_t *payload, size_t len,
                        uint8_t out_shared_msg_id[16])
{
    return send_message_internal(router, recipient_fp, NULL, payload, len,
                                 out_shared_msg_id);
}

int popopx_send_message_with_route(popopx_transport_router *router,
                                   const char *recipient_fp,
                                   const popopx_router_smp_route *route,
                                   const uint8_t *payload, size_t len,
                                   uint8_t out_shared_msg_id[16])
{
    return send_message_internal(router, recipient_fp, route, payload, len,
                                 out_shared_msg_id);
}

int popopx_transport_router_set_route(popopx_transport_router *router,
                                      const char *recipient_fp,
                                      const popopx_router_smp_route *route)
{
    popopx_contact_route merged;
    size_t fp_len = 0;
    size_t idx;
    int rc;

    if (!router || !recipient_fp || !route)
        return POPOPX_ROUTER_ERR_ARG;
    rc = router_bounded_strlen(recipient_fp,
                               POPOPX_ROUTER_MAX_RECIPIENT_FP, &fp_len);
    if (rc != POPOPX_ROUTER_OK || fp_len == 0u)
        return POPOPX_ROUTER_ERR_ARG;
    memset(&merged, 0, sizeof(merged));
    rc = normalize_smp_route(route, &merged);
    if (rc != POPOPX_ROUTER_OK)
        return rc;
    merged.used = 1;
    merged.recipient_fp_len = fp_len;
    memcpy(merged.recipient_fp, recipient_fp, fp_len);
    merged.recipient_fp[fp_len] = '\0';
    idx = find_contact_route_index(router, recipient_fp, fp_len);
    if (idx == POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY) {
        for (idx = 0; idx < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; idx++) {
            if (!router->contact_routes[idx].used)
                break;
        }
        if (idx == POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY)
            return POPOPX_ROUTER_ERR_FULL;
    }
    router->contact_routes[idx] = merged;
    (void)persist_outbox(router);
    return POPOPX_ROUTER_OK;
}

int popopx_transport_router_clear_route(popopx_transport_router *router,
                                        const char *recipient_fp)
{
    size_t fp_len = 0;
    size_t idx;
    size_t i;
    int rc;

    if (!router || !recipient_fp)
        return POPOPX_ROUTER_ERR_ARG;
    rc = router_bounded_strlen(recipient_fp,
                               POPOPX_ROUTER_MAX_RECIPIENT_FP, &fp_len);
    if (rc != POPOPX_ROUTER_OK || fp_len == 0u)
        return POPOPX_ROUTER_ERR_ARG;
    idx = find_contact_route_index(router, recipient_fp, fp_len);
    if (idx == POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY)
        return POPOPX_ROUTER_ERR_NOT_FOUND;
    for (i = idx; i + 1u < POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY; i++)
        router->contact_routes[i] = router->contact_routes[i + 1u];
    memset(&router->contact_routes[POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY - 1u],
           0, sizeof(router->contact_routes[0]));
    (void)persist_outbox(router);
    return POPOPX_ROUTER_OK;
}

const popopx_contact_route *popopx_transport_router_find_route(
    const popopx_transport_router *router, const char *recipient_fp)
{
    size_t fp_len = 0;
    size_t idx;
    int rc;

    if (!router || !recipient_fp)
        return NULL;
    rc = router_bounded_strlen(recipient_fp,
                               POPOPX_ROUTER_MAX_RECIPIENT_FP, &fp_len);
    if (rc != POPOPX_ROUTER_OK || fp_len == 0u)
        return NULL;
    idx = find_contact_route_index(router, recipient_fp, fp_len);
    if (idx == POPOPX_ROUTER_CONTACT_ROUTE_CAPACITY)
        return NULL;
    return &router->contact_routes[idx];
}

int popopx_transport_router_on_ble_frame(popopx_transport_router *router, const uint8_t *frame,
                               size_t len)
{
    popopx_mesh_packet *pkt = &router->packet_work;
    uint64_t now_mono;
    int rc;

    if (!router || !frame || len == 0)
        return POPOPX_ROUTER_ERR_ARG;
    rc = popopx_mesh_packet_decode(frame, len, pkt);
    if (rc != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    now_mono = popopx_hal_time_ms(&router->hal);
    if (memcmp(pkt->sender_id, router->cfg.sender_id, 8) == 0)
        return POPOPX_ROUTER_OK;
    if (pkt->type == POPOPX_MESH_TYPE_FRAGMENT) {
        popopx_mesh_assembler_outcome outcome;
        size_t complete_len = 0;
        memset(&outcome, 0, sizeof(outcome));
        rc = popopx_mesh_assembler_append(
            &router->assembler, pkt, now_mono, router->reassembly_buf,
            sizeof(router->reassembly_buf), &complete_len, &outcome);
        if (rc == POPOPX_MESH_OK &&
            outcome.kind == POPOPX_MESH_APPEND_COMPLETE) {
            popopx_mesh_packet assembled = *pkt;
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
    return dispatch_packet(router, pkt, now_mono);
}

int popopx_transport_router_on_smp_data(popopx_transport_router *router, const uint8_t *data,
                              size_t len)
{
    popopx_mesh_envelope *env = &router->env_work_in;
    uint64_t now_mono;
    uint8_t zero_id[8] = {0};

    if (!router || !data || len == 0)
        return POPOPX_ROUTER_ERR_ARG;
    if (popopx_mesh_envelope_decode(data, len, env) != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    now_mono = popopx_hal_time_ms(&router->hal);
    return handle_envelope(router, env, zero_id, 0, zero_id,
                           POPOPX_ROUTER_SOURCE_SMP, now_mono);
}

int popopx_transport_router_on_lora_frame(popopx_transport_router *router,
                                          const uint8_t *frame, size_t len)
{
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint64_t now_mono;
    uint8_t zero_id[8] = {0};
    int rc;

    if (!router || !frame || len == 0)
        return POPOPX_ROUTER_ERR_ARG;
    rc = popopx_lora_frame_decode(frame, len, &type, &payload, &payload_len);
    if (rc != POPOPX_LORA_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    now_mono = popopx_hal_time_ms(&router->hal);
    if (type == POPOPX_LORA_TYPE_ACK) {
        char id[POPOPX_LORA_MAX_ID + 1u];
        size_t id_len = 0;
        if (popopx_lora_decode_ack(payload, payload_len, id, &id_len) !=
            POPOPX_LORA_OK)
            return POPOPX_ROUTER_ERR_FORMAT;
        if (ack_by_argument(router, id, id_len))
            return POPOPX_ROUTER_OK;
        return POPOPX_ROUTER_ERR_NOT_FOUND;
    }
    if (type != POPOPX_LORA_TYPE_MESSAGE)
        return POPOPX_ROUTER_ERR_FORMAT;
    if (popopx_mesh_envelope_decode(payload, payload_len,
                                    &router->env_work_in) != POPOPX_MESH_OK)
        return POPOPX_ROUTER_ERR_FORMAT;
    return handle_envelope(router, &router->env_work_in, zero_id, 0, zero_id,
                           POPOPX_ROUTER_SOURCE_LORA, now_mono);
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
        if (online && (rec->has_recipient || rec->has_public_route)) {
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
            int lora_preferred = router_offline_lora_enabled(router) &&
                                 router_lora_available(router) &&
                                 !(router_offline_ble_enabled(router) &&
                                   router_ble_available(router));
            if (lora_preferred) {
                if (!(rec->flags & POPOPX_OUTBOX_FLAG_LORA_SENT) &&
                    (!rec->has_lora_attempt ||
                     now - rec->last_lora_attempt_ms >=
                         router->cfg.ble_retry_interval_ms))
                    (void)route_try_lora(router, rec, now);
                continue;
            }
            if (router_offline_ble_enabled(router) &&
                !(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT) &&
                !(rec->flags & POPOPX_OUTBOX_FLAG_LORA_SENT))
                want_ble = 1;
        }
        ble_attempt_due = !rec->has_ble_attempt ||
                          now - rec->last_ble_attempt_ms >=
                              router->cfg.ble_retry_interval_ms;
        if (!(rec->flags & POPOPX_OUTBOX_FLAG_BLE_SENT)) {
            if (router_offline_lora_enabled(router) &&
                (rec->flags & POPOPX_OUTBOX_FLAG_LORA_SENT) != 0u) {
                if (router_offline_ble_enabled(router) &&
                    router_ble_available(router) && ble_attempt_due &&
                    !online)
                    (void)route_try_ble(router, rec, now);
                continue;
            }
            if (want_ble && ble_attempt_due) {
                if (!route_try_ble(router, rec, now) &&
                    router_offline_lora_enabled(router) &&
                    !online && router_lora_available(router) &&
                    (!rec->has_lora_attempt ||
                     now - rec->last_lora_attempt_ms >=
                         router->cfg.ble_retry_interval_ms))
                    (void)route_try_lora(router, rec, now);
            }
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
            remember_delivered_id(router, router->outbox[i].id);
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

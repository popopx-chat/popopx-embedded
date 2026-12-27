/*
 * PopopxMeshKit wire-compatible packet, padding, fragment, control codecs.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_mesh_wire.h"

#include "internal.h"

#include <stdlib.h>
#include <string.h>

/* ---- Padding ----------------------------------------------------------- */

size_t popopx_mesh_optimal_block_size(size_t size)
{
    static const size_t blocks[4] = {256u, 512u, 1024u, 2048u};
    size_t i;

    for (i = 0; i < 4; i++) {
        if (size <= blocks[i])
            return blocks[i];
    }
    return size;
}

int popopx_mesh_pad(const uint8_t *in, size_t in_len, size_t target_size,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t pad_len = 0;
    size_t total;

    if (!out_len || (!in && in_len > 0) || (!out && in_len > 0))
        return POPOPX_MESH_ERR_ARG;
    if (in_len < target_size) {
        size_t need = target_size - in_len;
        if (need <= 255u)
            pad_len = need;
    }
    if (in_len > SIZE_MAX - pad_len)
        return POPOPX_MESH_ERR_RANGE;
    total = in_len + pad_len;
    if (total > out_cap)
        return POPOPX_MESH_ERR_BUFFER;
    if (in_len > 0)
        memcpy(out, in, in_len);
    if (pad_len > 0)
        memset(out + in_len, (int)pad_len, pad_len);
    *out_len = total;
    return POPOPX_MESH_OK;
}

size_t popopx_mesh_unpad_len(const uint8_t *in, size_t in_len)
{
    size_t pad_len;
    size_t i;

    if (!in || in_len == 0)
        return in_len;
    pad_len = in[in_len - 1];
    if (pad_len == 0 || pad_len > in_len)
        return in_len;
    for (i = in_len - pad_len; i < in_len; i++) {
        if (in[i] != (uint8_t)pad_len)
            return in_len;
    }
    return in_len - pad_len;
}

/* ---- Packet codec ------------------------------------------------------ */

int popopx_mesh_packet_encode(const popopx_mesh_packet *pkt, int padded,
                              uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t raw_len;
    size_t total;
    size_t pad_len = 0;
    uint8_t flags = 0;
    size_t off = 0;
    size_t i;

    if (!pkt || !out || !out_len)
        return POPOPX_MESH_ERR_ARG;
    if (pkt->version != POPOPX_MESH_PACKET_VERSION)
        return POPOPX_MESH_ERR_FORMAT;
    if (pkt->payload_length > POPOPX_MESH_MAX_PAYLOAD)
        return POPOPX_MESH_ERR_RANGE;
    if (pkt->payload_length > 0 && !pkt->payload)
        return POPOPX_MESH_ERR_ARG;
    if (pkt->has_recipient)
        flags |= POPOPX_MESH_FLAG_RECIPIENT;
    if (pkt->has_signature)
        flags |= POPOPX_MESH_FLAG_SIGNATURE;
    raw_len = POPOPX_MESH_HEADER_BYTES + POPOPX_MESH_SENDER_BYTES +
              pkt->payload_length;
    if (pkt->has_recipient)
        raw_len += POPOPX_MESH_RECIPIENT_BYTES;
    if (pkt->has_signature)
        raw_len += POPOPX_MESH_SIGNATURE_BYTES;
    if (padded) {
        size_t target = popopx_mesh_optimal_block_size(raw_len);
        if (raw_len < target && target - raw_len <= 255u)
            pad_len = target - raw_len;
    }
    total = raw_len + pad_len;
    if (total > out_cap)
        return POPOPX_MESH_ERR_BUFFER;

    out[off++] = pkt->version;
    out[off++] = pkt->type;
    out[off++] = pkt->ttl;
    px_st64be(out + off, pkt->timestamp);
    off += 8;
    out[off++] = flags;
    out[off++] = (uint8_t)((pkt->payload_length >> 8) & 0xFFu);
    out[off++] = (uint8_t)(pkt->payload_length & 0xFFu);
    memcpy(out + off, pkt->sender_id, POPOPX_MESH_SENDER_BYTES);
    off += POPOPX_MESH_SENDER_BYTES;
    if (pkt->has_recipient) {
        memcpy(out + off, pkt->recipient_id, POPOPX_MESH_RECIPIENT_BYTES);
        off += POPOPX_MESH_RECIPIENT_BYTES;
    }
    if (pkt->payload_length > 0) {
        memcpy(out + off, pkt->payload, pkt->payload_length);
        off += pkt->payload_length;
    }
    if (pkt->has_signature) {
        memcpy(out + off, pkt->signature, POPOPX_MESH_SIGNATURE_BYTES);
        off += POPOPX_MESH_SIGNATURE_BYTES;
    }
    if (pad_len > 0) {
        for (i = 0; i < pad_len; i++)
            out[off + i] = (uint8_t)pad_len;
        off += pad_len;
    }
    *out_len = off;
    return POPOPX_MESH_OK;
}

int popopx_mesh_packet_decode_exact(const uint8_t *data, size_t len,
                                    popopx_mesh_packet *out)
{
    uint8_t flags;
    size_t payload_len;
    size_t off;
    size_t i;

    if (!data || !out)
        return POPOPX_MESH_ERR_ARG;
    if (len < POPOPX_MESH_HEADER_BYTES + POPOPX_MESH_SENDER_BYTES)
        return POPOPX_MESH_ERR_FORMAT;
    if (data[0] != POPOPX_MESH_PACKET_VERSION)
        return POPOPX_MESH_ERR_FORMAT;
    memset(out, 0, sizeof(*out));
    out->version = data[0];
    out->type = data[1];
    out->ttl = data[2];
    out->timestamp = px_ld64be(data + 3);
    flags = data[11];
    payload_len = ((size_t)data[12] << 8) | (size_t)data[13];
    off = POPOPX_MESH_HEADER_BYTES;
    if (len < off + POPOPX_MESH_SENDER_BYTES)
        return POPOPX_MESH_ERR_FORMAT;
    memcpy(out->sender_id, data + off, POPOPX_MESH_SENDER_BYTES);
    off += POPOPX_MESH_SENDER_BYTES;
    out->flags = flags;
    if (flags & POPOPX_MESH_FLAG_RECIPIENT) {
        if (len < off + POPOPX_MESH_RECIPIENT_BYTES)
            return POPOPX_MESH_ERR_FORMAT;
        memcpy(out->recipient_id, data + off, POPOPX_MESH_RECIPIENT_BYTES);
        out->has_recipient = 1;
        off += POPOPX_MESH_RECIPIENT_BYTES;
    }
    if (len < off + payload_len)
        return POPOPX_MESH_ERR_FORMAT;
    out->payload = data + off;
    out->payload_length = payload_len;
    off += payload_len;
    if (flags & POPOPX_MESH_FLAG_SIGNATURE) {
        if (len < off + POPOPX_MESH_SIGNATURE_BYTES)
            return POPOPX_MESH_ERR_FORMAT;
        memcpy(out->signature, data + off, POPOPX_MESH_SIGNATURE_BYTES);
        out->has_signature = 1;
        off += POPOPX_MESH_SIGNATURE_BYTES;
    }
    /* Bytes after the declared fields are padding and intentionally ignored. */
    (void)off;
    (void)i;
    return POPOPX_MESH_OK;
}

int popopx_mesh_packet_decode(const uint8_t *data, size_t len,
                              popopx_mesh_packet *out)
{
    int rc;

    if (!data || !out)
        return POPOPX_MESH_ERR_ARG;
    rc = popopx_mesh_packet_decode_exact(data, len, out);
    if (rc == POPOPX_MESH_OK)
        return rc;
    return popopx_mesh_packet_decode_exact(
        data, popopx_mesh_unpad_len(data, len), out);
}

int popopx_mesh_packet_id(const popopx_mesh_packet *pkt,
                          uint8_t out[POPOPX_MESH_PACKET_ID_BYTES])
{
    px_sha256_ctx ctx;
    uint8_t digest[32];
    uint8_t stamp[8];

    if (!pkt || !out)
        return POPOPX_MESH_ERR_ARG;
    if (pkt->payload_length > 0 && !pkt->payload)
        return POPOPX_MESH_ERR_ARG;
    px_sha256_init(&ctx);
    px_sha256_update(&ctx, &pkt->type, 1);
    px_sha256_update(&ctx, pkt->sender_id, POPOPX_MESH_SENDER_BYTES);
    px_st64be(stamp, pkt->timestamp);
    px_sha256_update(&ctx, stamp, sizeof(stamp));
    if (pkt->payload_length > 0)
        px_sha256_update(&ctx, pkt->payload, pkt->payload_length);
    px_sha256_final(&ctx, digest);
    memcpy(out, digest, POPOPX_MESH_PACKET_ID_BYTES);
    return POPOPX_MESH_OK;
}

int popopx_mesh_packet_is_broadcast(const popopx_mesh_packet *pkt)
{
    size_t i;

    if (!pkt)
        return 1;
    if (!pkt->has_recipient)
        return 1;
    for (i = 0; i < POPOPX_MESH_RECIPIENT_BYTES; i++) {
        if (pkt->recipient_id[i] != 0xFFu)
            return 0;
    }
    return 1;
}

/* ---- Fragments --------------------------------------------------------- */

int popopx_mesh_fragment_header_parse(const popopx_mesh_packet *pkt,
                                      popopx_mesh_fragment_header *out)
{
    uint16_t index;
    uint16_t total;

    if (!pkt || !out)
        return POPOPX_MESH_ERR_ARG;
    if (!pkt->payload || pkt->payload_length < POPOPX_MESH_FRAGMENT_HEADER_BYTES)
        return POPOPX_MESH_ERR_FORMAT;
    index = (uint16_t)(((uint16_t)pkt->payload[8] << 8) | pkt->payload[9]);
    total = (uint16_t)(((uint16_t)pkt->payload[10] << 8) | pkt->payload[11]);
    if (total == 0 || total > POPOPX_MESH_FRAGMENT_MAX_TOTAL || index >= total)
        return POPOPX_MESH_ERR_FORMAT;
    memset(out, 0, sizeof(*out));
    out->sender = px_ld64be(pkt->sender_id);
    out->fragment_id = px_ld64be(pkt->payload);
    out->index = index;
    out->total = total;
    out->original_type = pkt->payload[12];
    out->data = pkt->payload + POPOPX_MESH_FRAGMENT_HEADER_BYTES;
    out->data_len = pkt->payload_length - POPOPX_MESH_FRAGMENT_HEADER_BYTES;
    out->is_broadcast = popopx_mesh_packet_is_broadcast(pkt);
    return POPOPX_MESH_OK;
}

int popopx_mesh_fragmenter_count(const popopx_mesh_packet *src,
                                 size_t max_payload_bytes, size_t *out_count)
{
    size_t chunk_size;
    size_t count;

    if (!src || !out_count)
        return POPOPX_MESH_ERR_ARG;
    if (src->type == POPOPX_MESH_TYPE_FRAGMENT)
        return POPOPX_MESH_ERR_ARG;
    if (!src->payload || src->payload_length == 0)
        return POPOPX_MESH_ERR_ARG;
    if (max_payload_bytes <= POPOPX_MESH_FRAGMENT_HEADER_BYTES)
        return POPOPX_MESH_ERR_ARG;
    chunk_size = max_payload_bytes - POPOPX_MESH_FRAGMENT_HEADER_BYTES;
    count = (src->payload_length + chunk_size - 1) / chunk_size;
    if (count > POPOPX_MESH_FRAGMENT_MAX_TOTAL)
        return POPOPX_MESH_ERR_RANGE;
    *out_count = count;
    return POPOPX_MESH_OK;
}

int popopx_mesh_fragmenter_make(const popopx_mesh_packet *src,
                                const uint8_t fragment_id[8],
                                size_t max_payload_bytes, size_t index,
                                uint8_t *payload_buf, size_t payload_cap,
                                popopx_mesh_packet *out_pkt,
                                size_t *out_payload_len)
{
    size_t count = 0;
    size_t chunk_size;
    size_t offset;
    size_t chunk_len;
    int rc;

    if (!src || !fragment_id || !payload_buf || !out_pkt || !out_payload_len)
        return POPOPX_MESH_ERR_ARG;
    rc = popopx_mesh_fragmenter_count(src, max_payload_bytes, &count);
    if (rc != POPOPX_MESH_OK)
        return rc;
    if (index >= count)
        return POPOPX_MESH_ERR_RANGE;
    chunk_size = max_payload_bytes - POPOPX_MESH_FRAGMENT_HEADER_BYTES;
    offset = index * chunk_size;
    chunk_len = src->payload_length - offset;
    if (chunk_len > chunk_size)
        chunk_len = chunk_size;
    if (POPOPX_MESH_FRAGMENT_HEADER_BYTES + chunk_len > payload_cap)
        return POPOPX_MESH_ERR_BUFFER;
    memcpy(payload_buf, fragment_id, 8);
    payload_buf[8] = (uint8_t)((index >> 8) & 0xFFu);
    payload_buf[9] = (uint8_t)(index & 0xFFu);
    payload_buf[10] = (uint8_t)((count >> 8) & 0xFFu);
    payload_buf[11] = (uint8_t)(count & 0xFFu);
    payload_buf[12] = src->type;
    memcpy(payload_buf + POPOPX_MESH_FRAGMENT_HEADER_BYTES,
           src->payload + offset, chunk_len);
    memset(out_pkt, 0, sizeof(*out_pkt));
    out_pkt->version = src->version;
    out_pkt->type = (uint8_t)POPOPX_MESH_TYPE_FRAGMENT;
    out_pkt->ttl = src->ttl;
    out_pkt->timestamp = src->timestamp;
    memcpy(out_pkt->sender_id, src->sender_id, POPOPX_MESH_SENDER_BYTES);
    out_pkt->has_recipient = src->has_recipient;
    if (src->has_recipient)
        memcpy(out_pkt->recipient_id, src->recipient_id,
               POPOPX_MESH_RECIPIENT_BYTES);
    out_pkt->has_signature = src->has_signature;
    if (src->has_signature)
        memcpy(out_pkt->signature, src->signature, POPOPX_MESH_SIGNATURE_BYTES);
    out_pkt->payload = payload_buf;
    out_pkt->payload_length = POPOPX_MESH_FRAGMENT_HEADER_BYTES + chunk_len;
    *out_payload_len = out_pkt->payload_length;
    return POPOPX_MESH_OK;
}

/* ---- Assembler --------------------------------------------------------- */

struct popopx_mesh_chunk {
    struct popopx_mesh_chunk *next;
    uint16_t index;
    uint32_t len;
    uint8_t data[];
};

static uint64_t elapsed_ms(uint64_t started, uint64_t now)
{
    if (now >= started)
        return now - started;
    return 0;
}

static void free_stream_chunks(popopx_mesh_assembly *s)
{
    popopx_mesh_chunk *c = s->chunks;

    while (c) {
        popopx_mesh_chunk *next = c->next;
        free(c);
        c = next;
    }
    s->chunks = NULL;
}

static void remove_stream(popopx_mesh_assembler *a, popopx_mesh_assembly *s)
{
    if (!s->in_use)
        return;
    free_stream_chunks(s);
    memset(s, 0, sizeof(*s));
    if (a->in_flight > 0)
        a->in_flight--;
}

void popopx_mesh_assembler_init(popopx_mesh_assembler *a, uint64_t lifetime_ms,
                                size_t max_in_flight,
                                size_t max_reassembled_bytes)
{
    if (!a)
        return;
    memset(a, 0, sizeof(*a));
    a->lifetime_ms = lifetime_ms ? lifetime_ms
                                 : POPOPX_MESH_DEFAULT_FRAGMENT_LIFETIME_MS;
    if (max_in_flight == 0)
        max_in_flight = POPOPX_MESH_DEFAULT_MAX_IN_FLIGHT;
    if (max_in_flight > POPOPX_MESH_ASSEMBLER_MAX_STREAMS)
        max_in_flight = POPOPX_MESH_ASSEMBLER_MAX_STREAMS;
    a->max_in_flight = max_in_flight;
    a->max_reassembled_bytes =
        max_reassembled_bytes ? max_reassembled_bytes
                              : POPOPX_MESH_DEFAULT_MAX_REASSEMBLED_BYTES;
}

void popopx_mesh_assembler_destroy(popopx_mesh_assembler *a)
{
    size_t i;

    if (!a)
        return;
    for (i = 0; i < POPOPX_MESH_ASSEMBLER_MAX_STREAMS; i++)
        remove_stream(a, &a->streams[i]);
    a->in_flight = 0;
}

size_t popopx_mesh_assembler_prune(popopx_mesh_assembler *a, uint64_t now_ms)
{
    size_t removed = 0;
    size_t i;

    if (!a)
        return 0;
    for (i = 0; i < POPOPX_MESH_ASSEMBLER_MAX_STREAMS; i++) {
        popopx_mesh_assembly *s = &a->streams[i];
        if (s->in_use &&
            elapsed_ms(s->started_ms, now_ms) > a->lifetime_ms) {
            remove_stream(a, s);
            removed++;
        }
    }
    return removed;
}

size_t popopx_mesh_assembler_in_flight(const popopx_mesh_assembler *a)
{
    return a ? a->in_flight : 0;
}

static popopx_mesh_assembly *find_stream(popopx_mesh_assembler *a,
                                         uint64_t sender, uint64_t fragment_id)
{
    size_t i;

    for (i = 0; i < POPOPX_MESH_ASSEMBLER_MAX_STREAMS; i++) {
        popopx_mesh_assembly *s = &a->streams[i];
        if (s->in_use && s->sender == sender &&
            s->fragment_id == fragment_id)
            return s;
    }
    return NULL;
}

static popopx_mesh_assembly *alloc_stream(popopx_mesh_assembler *a)
{
    size_t i;

    for (i = 0; i < POPOPX_MESH_ASSEMBLER_MAX_STREAMS; i++) {
        if (!a->streams[i].in_use)
            return &a->streams[i];
    }
    return NULL;
}

static popopx_mesh_chunk **find_chunk_link(popopx_mesh_assembly *s,
                                           uint16_t index)
{
    popopx_mesh_chunk **pp = &s->chunks;

    while (*pp) {
        if ((*pp)->index == index)
            return pp;
        pp = &(*pp)->next;
    }
    return NULL;
}

int popopx_mesh_assembler_append(popopx_mesh_assembler *a,
                                 const popopx_mesh_packet *pkt,
                                 uint64_t now_ms, uint8_t *complete_out,
                                 size_t complete_cap, size_t *complete_len,
                                 popopx_mesh_assembler_outcome *out)
{
    popopx_mesh_fragment_header h;
    popopx_mesh_assembly *s;
    popopx_mesh_chunk **chunk_link = NULL;
    popopx_mesh_chunk *nc;
    size_t replaced = 0;
    size_t projected;
    int is_new_stream = 0;
    int rc;

    if (!a || !pkt || !out)
        return POPOPX_MESH_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (complete_len)
        *complete_len = 0;
    if (pkt->type != POPOPX_MESH_TYPE_FRAGMENT) {
        out->kind = POPOPX_MESH_APPEND_NOT_FRAGMENT;
        return POPOPX_MESH_OK;
    }
    rc = popopx_mesh_fragment_header_parse(pkt, &h);
    if (rc != POPOPX_MESH_OK) {
        out->kind = POPOPX_MESH_APPEND_REJECTED;
        out->rejection = POPOPX_MESH_REJECT_MALFORMED_HEADER;
        return POPOPX_MESH_OK;
    }
    out->sender = h.sender;
    out->fragment_id = h.fragment_id;
    out->original_type = h.original_type;
    out->limit_bytes = a->max_reassembled_bytes;

    s = find_stream(a, h.sender, h.fragment_id);
    if (s) {
        if (elapsed_ms(s->started_ms, now_ms) > a->lifetime_ms) {
            remove_stream(a, s);
            out->kind = POPOPX_MESH_APPEND_REJECTED;
            out->rejection = POPOPX_MESH_REJECT_EXPIRED;
            return POPOPX_MESH_OK;
        }
        if (s->total != h.total || s->original_type != h.original_type) {
            remove_stream(a, s);
            out->kind = POPOPX_MESH_APPEND_REJECTED;
            out->rejection = POPOPX_MESH_REJECT_MALFORMED_HEADER;
            return POPOPX_MESH_OK;
        }
        chunk_link = find_chunk_link(s, h.index);
        if (chunk_link)
            replaced = (*chunk_link)->len;
    }
    projected = (s ? s->held_bytes : 0) - replaced + h.data_len;
    out->projected_bytes = projected;
    if (projected > a->max_reassembled_bytes) {
        if (s)
            remove_stream(a, s);
        out->kind = POPOPX_MESH_APPEND_REJECTED;
        out->rejection = POPOPX_MESH_REJECT_OVERSIZED;
        out->projected_bytes = projected;
        out->limit_bytes = a->max_reassembled_bytes;
        return POPOPX_MESH_OK;
    }
    if (!s) {
        if (a->in_flight >= a->max_in_flight) {
            out->kind = POPOPX_MESH_APPEND_REJECTED;
            out->rejection = POPOPX_MESH_REJECT_TOO_MANY_IN_FLIGHT;
            return POPOPX_MESH_OK;
        }
        s = alloc_stream(a);
        if (!s) {
            out->kind = POPOPX_MESH_APPEND_REJECTED;
            out->rejection = POPOPX_MESH_REJECT_TOO_MANY_IN_FLIGHT;
            return POPOPX_MESH_OK;
        }
        memset(s, 0, sizeof(*s));
        s->in_use = 1;
        s->sender = h.sender;
        s->fragment_id = h.fragment_id;
        s->total = h.total;
        s->original_type = h.original_type;
        s->started_ms = now_ms;
        a->in_flight++;
        is_new_stream = 1;
    }
    {
        size_t after_chunks = s->chunk_count + (chunk_link ? 0u : 1u);
        if (after_chunks == h.total && projected > complete_cap) {
            if (is_new_stream)
                remove_stream(a, s);
            return POPOPX_MESH_ERR_BUFFER;
        }
    }
    nc = (popopx_mesh_chunk *)malloc(sizeof(*nc) + h.data_len);
    if (!nc) {
        if (is_new_stream)
            remove_stream(a, s);
        return POPOPX_MESH_ERR_NOMEM;
    }
    nc->next = NULL;
    nc->index = h.index;
    nc->len = (uint32_t)h.data_len;
    if (h.data_len > 0)
        memcpy(nc->data, h.data, h.data_len);
    if (chunk_link) {
        nc->next = (*chunk_link)->next;
        free(*chunk_link);
        *chunk_link = nc;
    } else {
        nc->next = s->chunks;
        s->chunks = nc;
        s->chunk_count++;
    }
    s->held_bytes = projected;
    if (s->chunk_count < h.total) {
        out->kind = POPOPX_MESH_APPEND_STORED;
        return POPOPX_MESH_OK;
    }
    {
        size_t offset = 0;
        uint32_t idx;
        for (idx = 0; idx < h.total; idx++) {
            chunk_link = find_chunk_link(s, (uint16_t)idx);
            if (!chunk_link)
                break;
            if ((*chunk_link)->len > 0) {
                memcpy(complete_out + offset, (*chunk_link)->data,
                       (*chunk_link)->len);
                offset += (*chunk_link)->len;
            }
        }
        out->kind = POPOPX_MESH_APPEND_COMPLETE;
        out->data_len = offset;
        if (complete_len)
            *complete_len = offset;
        remove_stream(a, s);
        return POPOPX_MESH_OK;
    }
}

/* ---- Control frames ---------------------------------------------------- */

static int starts_with(const uint8_t *text, size_t len, const char *prefix)
{
    size_t plen = strlen(prefix);

    return len >= plen && memcmp(text, prefix, plen) == 0;
}

static int is_hex_digit(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int is_hex64(const uint8_t *p, size_t len)
{
    size_t i;

    if (len != 64)
        return 0;
    for (i = 0; i < len; i++) {
        if (!is_hex_digit(p[i]))
            return 0;
    }
    return 1;
}

int popopx_mesh_control_parse(const uint8_t *text, size_t len,
                              popopx_mesh_control_frame *out)
{
    if (!text || !out)
        return POPOPX_MESH_ERR_ARG;
    memset(out, 0, sizeof(*out));
    out->kind = POPOPX_MESH_CONTROL_NONE;
    if (starts_with(text, len, "SYS_POPOPX_REQ:")) {
        size_t plen = strlen("SYS_POPOPX_REQ:");
        if (len <= plen)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_PAIRING_REQUEST;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_PAIRING_REQUEST;
        out->argument = text + plen;
        out->argument_len = len - plen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "SYS_POPOPX_ACK:")) {
        size_t plen = strlen("SYS_POPOPX_ACK:");
        size_t alen = len - plen;
        if (!is_hex64(text + plen, alen))
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_PAIRING_ACK;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_PAIRING_ACK;
        out->argument = text + plen;
        out->argument_len = alen;
        memcpy(out->canonical, text + plen, 64);
        out->canonical[64] = '\0';
        out->canonical_len = 64;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "BLE_ACK:")) {
        size_t plen = strlen("BLE_ACK:");
        size_t alen = len - plen;
        if (alen == 0 || alen > POPOPX_MESH_CONTROL_MAX_ACK_ARG)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_DELIVERY_ACK;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_DELIVERY_ACK;
        out->argument = text + plen;
        out->argument_len = alen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "BRIDGED_ACK:")) {
        size_t plen = strlen("BRIDGED_ACK:");
        size_t alen = len - plen;
        if (alen == 0 || alen > POPOPX_MESH_CONTROL_MAX_ACK_ARG)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_BRIDGED_ACK;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_BRIDGED_ACK;
        out->argument = text + plen;
        out->argument_len = alen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "PPXREV1_REG:")) {
        size_t plen = strlen("PPXREV1_REG:");
        size_t alen = len - plen;
        if (alen == 0 || alen > POPOPX_MESH_CONTROL_MAX_REG_ARG)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_REVERSE_BEACON_REGISTRATION;
        out->message_type =
            (uint8_t)POPOPX_MESH_TYPE_REVERSE_BEACON_REGISTRATION;
        out->argument = text + plen;
        out->argument_len = alen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "PPXREV1_REG_ACK:")) {
        size_t plen = strlen("PPXREV1_REG_ACK:");
        size_t alen = len - plen;
        if (alen == 0 || alen > POPOPX_MESH_CONTROL_MAX_GRANT_ARG)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_REVERSE_BEACON_GRANT;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_REVERSE_BEACON_GRANT;
        out->argument = text + plen;
        out->argument_len = alen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "PPXREV1_REG_NACK:")) {
        size_t plen = strlen("PPXREV1_REG_NACK:");
        size_t alen = len - plen;
        if (alen == 0 || alen > POPOPX_MESH_CONTROL_MAX_NACK_ARG)
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_REVERSE_BEACON_NACK;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_REVERSE_BEACON_NACK;
        out->argument = text + plen;
        out->argument_len = alen;
        return POPOPX_MESH_OK;
    }
    if (starts_with(text, len, "PPXID1:")) {
        size_t plen = strlen("PPXID1:");
        size_t alen = len - plen;
        size_t i;
        if (!is_hex64(text + plen, alen))
            return POPOPX_MESH_ERR_FORMAT;
        out->kind = POPOPX_MESH_CONTROL_MESH_IDENTITY;
        out->message_type = (uint8_t)POPOPX_MESH_TYPE_MESH_IDENTITY;
        out->argument = text + plen;
        out->argument_len = alen;
        for (i = 0; i < 64; i++) {
            uint8_t c = text[plen + i];
            if (c >= 'A' && c <= 'F')
                c = (uint8_t)(c - 'A' + 'a');
            out->canonical[i] = (char)c;
        }
        out->canonical[64] = '\0';
        out->canonical_len = 64;
        return POPOPX_MESH_OK;
    }
    return POPOPX_MESH_ERR_FORMAT;
}

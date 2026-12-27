/*
 * PopopxMeshKit sorted-key JSON envelope codec (iOS JSONEncoder/Android
 * PopopxMeshEnvelope wire-compatible).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_mesh_wire.h"

#include <limits.h>
#include <string.h>

/* ---- Small helpers ----------------------------------------------------- */

static int write_u64_dec(char *out, size_t cap, uint64_t v)
{
    char tmp[24];
    size_t n = 0;
    size_t i;

    if (cap == 0)
        return -1;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0 && n < sizeof(tmp));
    if (n + 1 > cap)
        return -1;
    for (i = 0; i < n; i++)
        out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    return (int)n;
}

static int write_i32_dec(char *out, size_t cap, int32_t v)
{
    uint64_t mag;
    int n = 0;

    if (v < 0) {
        if (cap < 2)
            return -1;
        out[0] = '-';
        mag = (uint64_t)(-(int64_t)v);
        n = write_u64_dec(out + 1, cap - 1, mag);
        if (n < 0)
            return -1;
        return n + 1;
    }
    mag = (uint64_t)v;
    return write_u64_dec(out, cap, mag);
}

int popopx_mesh_base64_encode(const uint8_t *in, size_t in_len, char *out,
                              size_t out_cap, size_t *out_len)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = ((in_len + 2u) / 3u) * 4u;
    size_t i = 0;
    size_t o = 0;

    if (!out_len || (!in && in_len > 0) || !out)
        return POPOPX_MESH_ERR_ARG;
    if (need + 1u > out_cap)
        return POPOPX_MESH_ERR_BUFFER;
    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = alphabet[(v >> 18) & 0x3Fu];
        out[o++] = alphabet[(v >> 12) & 0x3Fu];
        out[o++] = alphabet[(v >> 6) & 0x3Fu];
        out[o++] = alphabet[v & 0x3Fu];
        i += 3u;
    }
    if (i < in_len) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t rem = in_len - i;
        if (rem == 2u)
            v |= (uint32_t)in[i + 1] << 8;
        out[o++] = alphabet[(v >> 18) & 0x3Fu];
        out[o++] = alphabet[(v >> 12) & 0x3Fu];
        out[o++] = rem == 2u ? alphabet[(v >> 6) & 0x3Fu] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    *out_len = o;
    return POPOPX_MESH_OK;
}

static int b64_val(uint8_t c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

int popopx_mesh_base64_decode(const char *in, size_t in_len, uint8_t *out,
                              size_t out_cap, size_t *out_len)
{
    size_t i = 0;
    size_t o = 0;
    size_t pad = 0;

    if (!in || !out_len || (!out && out_cap > 0))
        return POPOPX_MESH_ERR_ARG;
    if (in_len == 0) {
        *out_len = 0;
        return POPOPX_MESH_OK;
    }
    if (in_len % 4u == 1u)
        return POPOPX_MESH_ERR_FORMAT;
    while (i < in_len) {
        int v0, v1, v2 = 0, v3 = 0;
        size_t chunk = in_len - i;
        if (chunk >= 4u)
            chunk = 4u;
        if (in[i] == '=')
            return POPOPX_MESH_ERR_FORMAT;
        v0 = b64_val((uint8_t)in[i]);
        if (v0 < 0)
            return POPOPX_MESH_ERR_FORMAT;
        if (i + 1 >= in_len)
            return POPOPX_MESH_ERR_FORMAT;
        v1 = b64_val((uint8_t)in[i + 1]);
        if (v1 < 0)
            return POPOPX_MESH_ERR_FORMAT;
        if (chunk == 2u) {
            if ((v1 & 0x0F) != 0)
                return POPOPX_MESH_ERR_FORMAT;
            if (o >= out_cap)
                return POPOPX_MESH_ERR_BUFFER;
            out[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            i += 2u;
            break;
        }
        if (in[i + 2] == '=') {
            if (chunk != 4u || in[i + 3] != '=')
                return POPOPX_MESH_ERR_FORMAT;
            if (o >= out_cap)
                return POPOPX_MESH_ERR_BUFFER;
            out[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            pad = 2u;
            i += 4u;
            break;
        }
        v2 = b64_val((uint8_t)in[i + 2]);
        if (v2 < 0)
            return POPOPX_MESH_ERR_FORMAT;
        if (chunk == 3u) {
            if ((v2 & 0x03) != 0)
                return POPOPX_MESH_ERR_FORMAT;
            if (o + 2u > out_cap)
                return POPOPX_MESH_ERR_BUFFER;
            out[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            out[o++] = (uint8_t)(((v1 & 0x0F) << 4) | (v2 >> 2));
            i += 3u;
            break;
        }
        if (in[i + 3] == '=') {
            if ((v2 & 0x03) != 0)
                return POPOPX_MESH_ERR_FORMAT;
            if (o + 2u > out_cap)
                return POPOPX_MESH_ERR_BUFFER;
            out[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            out[o++] = (uint8_t)(((v1 & 0x0F) << 4) | (v2 >> 2));
            pad = 1u;
            i += 4u;
            break;
        }
        v3 = b64_val((uint8_t)in[i + 3]);
        if (v3 < 0)
            return POPOPX_MESH_ERR_FORMAT;
        if (o + 3u > out_cap)
            return POPOPX_MESH_ERR_BUFFER;
        out[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
        out[o++] = (uint8_t)(((v1 & 0x0F) << 4) | (v2 >> 2));
        out[o++] = (uint8_t)(((v2 & 0x03) << 6) | v3);
        i += 4u;
    }
    (void)pad;
    if (i < in_len)
        return POPOPX_MESH_ERR_FORMAT;
    *out_len = o;
    return POPOPX_MESH_OK;
}

/* ---- Envelope encoder -------------------------------------------------- */

typedef struct jw {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int err;
} jw;

static void jw_putc(jw *w, uint8_t c)
{
    if (w->err)
        return;
    if (w->len >= w->cap) {
        w->err = 1;
        return;
    }
    w->buf[w->len++] = c;
}

static void jw_put(jw *w, const void *data, size_t len)
{
    if (w->err)
        return;
    if (len > w->cap - w->len) {
        w->err = 1;
        return;
    }
    if (len > 0)
        memcpy(w->buf + w->len, data, len);
    w->len += len;
}

static void jw_puts(jw *w, const char *s)
{
    jw_put(w, s, strlen(s));
}

static void jw_json_string(jw *w, const uint8_t *data, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    jw_putc(w, '"');
    for (i = 0; i < len; i++) {
        uint8_t c = data[i];
        switch (c) {
        case '"':
            jw_puts(w, "\\\"");
            break;
        case '\\':
            jw_puts(w, "\\\\");
            break;
        case '/':
            jw_puts(w, "\\/");
            break;
        case '\b':
            jw_puts(w, "\\b");
            break;
        case '\f':
            jw_puts(w, "\\f");
            break;
        case '\n':
            jw_puts(w, "\\n");
            break;
        case '\r':
            jw_puts(w, "\\r");
            break;
        case '\t':
            jw_puts(w, "\\t");
            break;
        default:
            if (c < 0x20u) {
                char esc[6];
                esc[0] = '\\';
                esc[1] = 'u';
                esc[2] = '0';
                esc[3] = '0';
                esc[4] = hex[(c >> 4) & 0x0Fu];
                esc[5] = hex[c & 0x0Fu];
                jw_put(w, esc, sizeof(esc));
            } else {
                jw_putc(w, c);
            }
            break;
        }
    }
    jw_putc(w, '"');
}

static int kind_is_valid(uint8_t kind)
{
    return kind == POPOPX_MESH_ENVELOPE_TEXT ||
           kind == POPOPX_MESH_ENVELOPE_CONTROL;
}

static const char *payload_kind_wire(uint8_t k)
{
    switch (k) {
    case POPOPX_MESH_PAYLOAD_TEXT:
        return "text";
    case POPOPX_MESH_PAYLOAD_CONTROL:
        return "control";
    case POPOPX_MESH_PAYLOAD_BINARY:
        return "binary";
    case POPOPX_MESH_PAYLOAD_FILE:
        return "file";
    case POPOPX_MESH_PAYLOAD_MEDIA:
        return "media";
    default:
        return NULL;
    }
}

void popopx_mesh_envelope_init(popopx_mesh_envelope *env)
{
    if (!env)
        return;
    memset(env, 0, sizeof(*env));
    env->hop_ttl = POPOPX_MESH_HOP_TTL_DEFAULT;
    env->kind = POPOPX_MESH_ENVELOPE_TEXT;
    env->smp_bridge.payload_kind = POPOPX_MESH_PAYLOAD_TEXT;
}

static int jw_base64(jw *w, const uint8_t *in, size_t in_len)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0;

    jw_putc(w, '"');
    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];
        jw_putc(w, (uint8_t)alphabet[(v >> 18) & 0x3Fu]);
        jw_putc(w, (uint8_t)alphabet[(v >> 12) & 0x3Fu]);
        jw_putc(w, (uint8_t)alphabet[(v >> 6) & 0x3Fu]);
        jw_putc(w, (uint8_t)alphabet[v & 0x3Fu]);
        i += 3u;
    }
    if (i < in_len) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t rem = in_len - i;
        if (rem == 2u)
            v |= (uint32_t)in[i + 1] << 8;
        jw_putc(w, (uint8_t)alphabet[(v >> 18) & 0x3Fu]);
        jw_putc(w, (uint8_t)alphabet[(v >> 12) & 0x3Fu]);
        jw_putc(w, (uint8_t)(rem == 2u ? alphabet[(v >> 6) & 0x3Fu] : '='));
        jw_putc(w, '=');
    }
    jw_putc(w, '"');
    return w->err ? POPOPX_MESH_ERR_BUFFER : POPOPX_MESH_OK;
}

int popopx_mesh_envelope_encode(const popopx_mesh_envelope *env, uint8_t *out,
                                size_t out_cap, size_t *out_len)
{
    jw w;
    char num[24];
    const char *pk;
    int n;

    if (!env || !out || !out_len)
        return POPOPX_MESH_ERR_ARG;
    if (env->id_len > POPOPX_MESH_ENVELOPE_ID_MAX ||
        env->body_len > POPOPX_MESH_ENVELOPE_BODY_MAX ||
        env->packet_id_len > POPOPX_MESH_ENVELOPE_ID_MAX)
        return POPOPX_MESH_ERR_RANGE;
    if (!kind_is_valid(env->kind))
        return POPOPX_MESH_ERR_ARG;
    w.buf = out;
    w.cap = out_cap;
    w.len = 0;
    w.err = 0;

    jw_puts(&w, "{\"body\":");
    jw_json_string(&w, env->body, env->body_len);
    if (env->hop_ttl != (int32_t)POPOPX_MESH_HOP_TTL_DEFAULT) {
        jw_puts(&w, ",\"hop_ttl\":");
        n = write_i32_dec(num, sizeof(num), env->hop_ttl);
        if (n < 0)
            return POPOPX_MESH_ERR_BUFFER;
        jw_put(&w, num, (size_t)n);
    }
    jw_puts(&w, ",\"id\":");
    jw_json_string(&w, (const uint8_t *)env->id, env->id_len);
    jw_puts(&w, ",\"kind\":\"");
    jw_puts(&w, env->kind == POPOPX_MESH_ENVELOPE_TEXT ? "text" : "control");
    jw_putc(&w, '"');
    if (env->local_mesh_only)
        jw_puts(&w, ",\"local_mesh_only\":true");
    if (env->packet_id_len > 0 &&
        !(env->packet_id_len == env->id_len &&
          memcmp(env->packet_id, env->id, env->id_len) == 0)) {
        jw_puts(&w, ",\"packet_id\":");
        jw_json_string(&w, (const uint8_t *)env->packet_id,
                       env->packet_id_len);
    }
    jw_puts(&w, ",\"sentAt\":");
    n = write_u64_dec(num, sizeof(num), env->sent_at);
    if (n < 0)
        return POPOPX_MESH_ERR_BUFFER;
    jw_put(&w, num, (size_t)n);
    if (env->has_smp_bridge) {
        const popopx_mesh_smp_bridge *b = &env->smp_bridge;
        pk = payload_kind_wire(b->payload_kind);
        if (!pk)
            return POPOPX_MESH_ERR_ARG;
        if (b->ciphertext_len > POPOPX_MESH_ENVELOPE_CIPHERTEXT_MAX)
            return POPOPX_MESH_ERR_RANGE;
        jw_puts(&w, ",\"smp_bridge\":{\"ciphertext\":");
        jw_base64(&w, b->ciphertext, b->ciphertext_len);
        jw_puts(&w, ",\"payload_kind\":");
        jw_json_string(&w, (const uint8_t *)pk, strlen(pk));
        if (b->has_recipient_mesh_fp) {
            if (b->recipient_mesh_fp_len > POPOPX_MESH_ENVELOPE_FIELD_MAX)
                return POPOPX_MESH_ERR_RANGE;
            jw_puts(&w, ",\"recipient_mesh_fp\":");
            jw_json_string(&w, (const uint8_t *)b->recipient_mesh_fp,
                           b->recipient_mesh_fp_len);
        }
        if (b->has_shared_msg_id) {
            if (b->shared_msg_id_len > POPOPX_MESH_ENVELOPE_FIELD_MAX)
                return POPOPX_MESH_ERR_RANGE;
            jw_puts(&w, ",\"shared_msg_id\":");
            jw_json_string(&w, (const uint8_t *)b->shared_msg_id,
                           b->shared_msg_id_len);
        }
        jw_puts(&w, ",\"smp_header\":{");
        if (b->smp_header.has_queue_id) {
            if (b->smp_header.queue_id_len >
                POPOPX_MESH_ENVELOPE_FIELD_MAX)
                return POPOPX_MESH_ERR_RANGE;
            jw_puts(&w, "\"queue_id\":");
            jw_json_string(&w, (const uint8_t *)b->smp_header.queue_id,
                           b->smp_header.queue_id_len);
            jw_putc(&w, ',');
        }
        if (b->smp_header.recipient_key_len >
                POPOPX_MESH_ENVELOPE_FIELD_MAX ||
            b->smp_header.relay_address_len >
                POPOPX_MESH_ENVELOPE_FIELD_MAX)
            return POPOPX_MESH_ERR_RANGE;
        jw_puts(&w, "\"recipient_key\":");
        jw_json_string(&w, (const uint8_t *)b->smp_header.recipient_key,
                       b->smp_header.recipient_key_len);
        jw_puts(&w, ",\"relay_address\":");
        jw_json_string(&w, (const uint8_t *)b->smp_header.relay_address,
                       b->smp_header.relay_address_len);
        jw_puts(&w, "}}");
    }
    jw_putc(&w, '}');
    if (w.err)
        return POPOPX_MESH_ERR_BUFFER;
    *out_len = w.len;
    return POPOPX_MESH_OK;
}

/* ---- Envelope decoder -------------------------------------------------- */

typedef struct jp {
    const uint8_t *s;
    size_t len;
    size_t pos;
} jp;

typedef struct jbuf {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int overflow;
} jbuf;

static int jp_peek(const jp *p, uint8_t *c)
{
    if (p->pos >= p->len)
        return 0;
    *c = p->s[p->pos];
    return 1;
}

static void jp_ws(jp *p)
{
    while (p->pos < p->len) {
        uint8_t c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            p->pos++;
        else
            break;
    }
}

static void jb_put(jbuf *b, uint8_t c)
{
    if (!b || !b->buf)
        return;
    if (b->len >= b->cap) {
        b->overflow = 1;
        return;
    }
    b->buf[b->len++] = c;
}

static int jb_put_utf8(jbuf *b, uint32_t cp)
{
    if (cp <= 0x7Fu) {
        jb_put(b, (uint8_t)cp);
    } else if (cp <= 0x7FFu) {
        jb_put(b, (uint8_t)(0xC0u | (cp >> 6)));
        jb_put(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        jb_put(b, (uint8_t)(0xE0u | (cp >> 12)));
        jb_put(b, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)));
        jb_put(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        jb_put(b, (uint8_t)(0xF0u | (cp >> 18)));
        jb_put(b, (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu)));
        jb_put(b, (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)));
        jb_put(b, (uint8_t)(0x80u | (cp & 0x3Fu)));
    } else {
        return 0;
    }
    return !b || !b->overflow;
}

static int hex_nibble(uint8_t c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int read_hex4(const jp *p, size_t at, uint16_t *out)
{
    uint16_t v = 0;
    int i;

    if (at + 4u > p->len)
        return 0;
    for (i = 0; i < 4; i++) {
        int d = hex_nibble(p->s[at + (size_t)i]);
        if (d < 0)
            return 0;
        v = (uint16_t)((v << 4) | (uint16_t)d);
    }
    *out = v;
    return 1;
}

static int jp_string(jp *p, jbuf *out)
{
    if (p->pos >= p->len || p->s[p->pos] != '"')
        return 0;
    p->pos++;
    while (p->pos < p->len) {
        uint8_t c = p->s[p->pos++];
        if (c == '"')
            return out ? !out->overflow : 1;
        if (c == '\\') {
            uint8_t esc;
            if (p->pos >= p->len)
                return 0;
            esc = p->s[p->pos++];
            switch (esc) {
            case '"':
                jb_put(out, '"');
                break;
            case '\\':
                jb_put(out, '\\');
                break;
            case '/':
                jb_put(out, '/');
                break;
            case 'b':
                jb_put(out, '\b');
                break;
            case 'f':
                jb_put(out, '\f');
                break;
            case 'n':
                jb_put(out, '\n');
                break;
            case 'r':
                jb_put(out, '\r');
                break;
            case 't':
                jb_put(out, '\t');
                break;
            case 'u': {
                uint16_t u = 0;
                uint32_t cp;
                if (!read_hex4(p, p->pos, &u))
                    return 0;
                p->pos += 4u;
                if (u >= 0xD800u && u <= 0xDBFFu) {
                    uint16_t lo = 0;
                    if (p->pos + 2u > p->len || p->s[p->pos] != '\\' ||
                        p->s[p->pos + 1] != 'u')
                        return 0;
                    if (!read_hex4(p, p->pos + 2u, &lo))
                        return 0;
                    if (lo < 0xDC00u || lo > 0xDFFFu)
                        return 0;
                    p->pos += 6u;
                    cp = 0x10000u +
                         (((uint32_t)(u - 0xD800u) << 10) |
                          (uint32_t)(lo - 0xDC00u));
                } else if (u >= 0xDC00u && u <= 0xDFFFu) {
                    return 0;
                } else {
                    cp = u;
                }
                if (!jb_put_utf8(out, cp))
                    return 0;
                break;
            }
            default:
                return 0;
            }
        } else if (c < 0x20u) {
            return 0;
        } else {
            jb_put(out, c);
        }
        if (out && out->overflow)
            return 0;
    }
    return 0;
}

static int jp_number_token(jp *p, const uint8_t **tok, size_t *tok_len)
{
    size_t start = p->pos;
    size_t i = 0;
    size_t n;

    while (p->pos < p->len) {
        uint8_t c = p->s[p->pos];
        if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' ||
            c == 'e' || c == 'E')
            p->pos++;
        else
            break;
    }
    n = p->pos - start;
    if (n == 0)
        return 0;
    /* JSON number grammar: -?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)? */
    if (i < n && p->s[start + i] == '-')
        i++;
    if (i >= n)
        return 0;
    if (p->s[start + i] == '0') {
        i++;
    } else if (p->s[start + i] >= '1' && p->s[start + i] <= '9') {
        i++;
        while (i < n && p->s[start + i] >= '0' && p->s[start + i] <= '9')
            i++;
    } else {
        return 0;
    }
    if (i < n && p->s[start + i] == '.') {
        i++;
        if (i >= n || p->s[start + i] < '0' || p->s[start + i] > '9')
            return 0;
        while (i < n && p->s[start + i] >= '0' && p->s[start + i] <= '9')
            i++;
    }
    if (i < n && (p->s[start + i] == 'e' || p->s[start + i] == 'E')) {
        i++;
        if (i < n && (p->s[start + i] == '+' || p->s[start + i] == '-'))
            i++;
        if (i >= n || p->s[start + i] < '0' || p->s[start + i] > '9')
            return 0;
        while (i < n && p->s[start + i] >= '0' && p->s[start + i] <= '9')
            i++;
    }
    if (i != n)
        return 0;
    *tok = p->s + start;
    *tok_len = n;
    return 1;
}

/*
 * Converts a validated JSON number literal to an exact non-negative integer
 * magnitude, rejecting non-integral values and overflow. Returns:
 * 1 = valid integral value (zero flag tells sign was irrelevant),
 * 0 = syntax/integrality/overflow failure.
 */
static int number_to_u64(const uint8_t *tok, size_t n, uint64_t limit,
                         uint64_t *out, int *negative)
{
    size_t i = 0;
    int neg = 0;
    const uint8_t *digits_base;
    size_t ndigits = 0;
    size_t frac_len = 0;
    long exp = 0;
    size_t first_nz;
    size_t sig_len;
    uint64_t val = 0;
    long shift;
    long total_digits;

    if (n > 0 && tok[0] == '-') {
        neg = 1;
        i = 1;
    }
    digits_base = tok + i;
    while (i < n && tok[i] >= '0' && tok[i] <= '9') {
        i++;
        ndigits++;
    }
    if (i < n && tok[i] == '.') {
        size_t fstart;
        i++;
        fstart = i;
        while (i < n && tok[i] >= '0' && tok[i] <= '9') {
            i++;
            frac_len++;
        }
        (void)fstart;
    }
    if (i < n && (tok[i] == 'e' || tok[i] == 'E')) {
        int eneg = 0;
        long e = 0;
        size_t edigits = 0;
        i++;
        if (i < n && (tok[i] == '+' || tok[i] == '-')) {
            eneg = tok[i] == '-';
            i++;
        }
        while (i < n && tok[i] >= '0' && tok[i] <= '9') {
            if (e < 1000000L)
                e = e * 10L + (long)(tok[i] - '0');
            i++;
            edigits++;
        }
        if (edigits == 0)
            return 0;
        exp = eneg ? -e : e;
    }
    if (i != n)
        return 0;
    /* All significant digits, concatenated (fraction digits follow int). */
    {
        uint8_t digits[64];
        size_t di = 0;
        size_t k;
        for (k = 0; k < ndigits + frac_len; k++) {
            uint8_t c;
            if (k < ndigits)
                c = digits_base[k];
            else
                c = digits_base[ndigits + 1u + (k - ndigits)];
            if (di < sizeof(digits))
                digits[di++] = c;
            else if (c != '0')
                return 0; /* way beyond uint64 unless trailing zeros */
        }
        first_nz = 0;
        while (first_nz < di && digits[first_nz] == '0')
            first_nz++;
        if (first_nz == di) {
            /* Zero regardless of exponent/fraction/sign. */
            *out = 0;
            if (negative)
                *negative = neg;
            return 1;
        }
        sig_len = di - first_nz;
        shift = exp - (long)frac_len;
        /* Cancel required trailing integer zeros against negative shift. */
        while (shift < 0) {
            if (sig_len == 0 || digits[first_nz + sig_len - 1] != '0')
                return 0;
            sig_len--;
            shift++;
        }
        if (sig_len == 0) {
            *out = 0;
            if (negative)
                *negative = neg;
            return 1;
        }
        total_digits = (long)sig_len + shift;
        if (total_digits > 20)
            return 0;
        for (k = 0; k < sig_len; k++) {
            uint64_t d = (uint64_t)(digits[first_nz + k] - '0');
            if (val > (limit - d) / 10u)
                return 0;
            val = val * 10u + d;
        }
        while (shift > 0) {
            if (val > limit / 10u)
                return 0;
            val *= 10u;
            shift--;
        }
        if (val > limit)
            return 0;
        if (negative)
            *negative = neg;
    }
    *out = val;
    return 1;
}

static int jp_skip_value(jp *p, int depth);

static int jp_skip_members(jp *p, int depth)
{
    uint8_t c;

    for (;;) {
        jp_ws(p);
        if (!jp_string(p, NULL))
            return 0;
        jp_ws(p);
        if (!jp_peek(p, &c) || c != ':')
            return 0;
        p->pos++;
        if (!jp_skip_value(p, depth + 1))
            return 0;
        jp_ws(p);
        if (!jp_peek(p, &c))
            return 0;
        if (c == ',') {
            p->pos++;
            continue;
        }
        if (c == '}') {
            p->pos++;
            return 1;
        }
        return 0;
    }
}

static int jp_skip_value(jp *p, int depth)
{
    uint8_t c;

    if (depth > 64)
        return 0;
    jp_ws(p);
    if (!jp_peek(p, &c))
        return 0;
    if (c == '"')
        return jp_string(p, NULL);
    if (c == '{') {
        p->pos++;
        jp_ws(p);
        if (jp_peek(p, &c) && c == '}') {
            p->pos++;
            return 1;
        }
        return jp_skip_members(p, depth);
    }
    if (c == '[') {
        p->pos++;
        jp_ws(p);
        if (jp_peek(p, &c) && c == ']') {
            p->pos++;
            return 1;
        }
        for (;;) {
            if (!jp_skip_value(p, depth + 1))
                return 0;
            jp_ws(p);
            if (!jp_peek(p, &c))
                return 0;
            if (c == ',') {
                p->pos++;
                continue;
            }
            if (c == ']') {
                p->pos++;
                return 1;
            }
            return 0;
        }
    }
    if (c == 't') {
        if (p->pos + 4u > p->len ||
            memcmp(p->s + p->pos, "true", 4) != 0)
            return 0;
        p->pos += 4u;
        return 1;
    }
    if (c == 'f') {
        if (p->pos + 5u > p->len ||
            memcmp(p->s + p->pos, "false", 5) != 0)
            return 0;
        p->pos += 5u;
        return 1;
    }
    if (c == 'n') {
        if (p->pos + 4u > p->len ||
            memcmp(p->s + p->pos, "null", 4) != 0)
            return 0;
        p->pos += 4u;
        return 1;
    }
    {
        const uint8_t *tok;
        size_t tok_len;
        return jp_number_token(p, &tok, &tok_len);
    }
}

static int jp_null(jp *p)
{
    jp_ws(p);
    if (p->pos + 4u <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) {
        p->pos += 4u;
        return 1;
    }
    return 0;
}

static int jp_bool(jp *p, int *out)
{
    jp_ws(p);
    if (p->pos + 4u <= p->len && memcmp(p->s + p->pos, "true", 4) == 0) {
        p->pos += 4u;
        *out = 1;
        return 1;
    }
    if (p->pos + 5u <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) {
        p->pos += 5u;
        *out = 0;
        return 1;
    }
    return 0;
}

/* Reads a JSON string into a fixed char buffer (rejecting embedded NUL). */
static int jp_string_into(jp *p, char *dst, size_t cap, size_t *out_len)
{
    jbuf b;
    size_t i;

    b.buf = (uint8_t *)dst;
    b.cap = cap;
    b.len = 0;
    b.overflow = 0;
    if (!jp_string(p, &b))
        return 0;
    if (b.overflow)
        return 0;
    for (i = 0; i < b.len; i++) {
        if (dst[i] == '\0')
            return 0;
    }
    if (b.len < cap)
        dst[b.len] = '\0';
    if (out_len)
        *out_len = b.len;
    return 1;
}

static int jp_string_bytes(jp *p, uint8_t *dst, size_t cap, size_t *out_len)
{
    jbuf b;

    b.buf = dst;
    b.cap = cap;
    b.len = 0;
    b.overflow = 0;
    if (!jp_string(p, &b))
        return 0;
    if (b.overflow)
        return 0;
    if (out_len)
        *out_len = b.len;
    return 1;
}

static int parse_u64_value(jp *p, uint64_t *out)
{
    const uint8_t *tok;
    size_t tok_len;
    int neg = 0;
    uint64_t v = 0;

    jp_ws(p);
    if (!jp_number_token(p, &tok, &tok_len))
        return 0;
    if (!number_to_u64(tok, tok_len, UINT64_MAX, &v, &neg))
        return 0;
    if (neg && v != 0)
        return 0;
    *out = v;
    return 1;
}

static int parse_i32_or_null(jp *p, int32_t *out)
{
    const uint8_t *tok;
    size_t tok_len;
    int neg = 0;
    uint64_t v = 0;
    uint64_t limit;

    jp_ws(p);
    if (p->pos + 4u <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) {
        p->pos += 4u;
        *out = (int32_t)POPOPX_MESH_HOP_TTL_DEFAULT;
        return 1;
    }
    if (!jp_number_token(p, &tok, &tok_len))
        return 0;
    limit = INT32_MAX;
    if (!number_to_u64(tok, tok_len, (uint64_t)INT32_MAX + 1u, &v, &neg))
        return 0;
    if (neg) {
        if (v > limit + 1u)
            return 0;
        if (v == limit + 1u) {
            *out = INT32_MIN;
        } else {
            *out = -(int32_t)v;
        }
    } else {
        if (v > limit)
            return 0;
        *out = (int32_t)v;
    }
    return 1;
}

static int payload_kind_from_wire(const char *s, size_t len, uint8_t *out)
{
    if (len == 4 && memcmp(s, "text", 4) == 0)
        *out = POPOPX_MESH_PAYLOAD_TEXT;
    else if (len == 7 && memcmp(s, "control", 7) == 0)
        *out = POPOPX_MESH_PAYLOAD_CONTROL;
    else if (len == 6 && memcmp(s, "binary", 6) == 0)
        *out = POPOPX_MESH_PAYLOAD_BINARY;
    else if (len == 4 && memcmp(s, "file", 4) == 0)
        *out = POPOPX_MESH_PAYLOAD_FILE;
    else if (len == 5 && memcmp(s, "media", 5) == 0)
        *out = POPOPX_MESH_PAYLOAD_MEDIA;
    else
        return 0;
    return 1;
}

static int parse_smp_header(jp *p, popopx_mesh_smp_header *hdr)
{
    uint8_t c;
    unsigned seen = 0;
    enum { F_QUEUE = 1u, F_RECIP = 2u, F_RELAY = 4u };

    jp_ws(p);
    if (!jp_peek(p, &c) || c != '{')
        return 0;
    p->pos++;
    jp_ws(p);
    if (jp_peek(p, &c) && c == '}') {
        p->pos++;
    } else {
        for (;;) {
            char key[32];
            size_t klen = 0;
            unsigned bit = 0;
            jp_ws(p);
            if (!jp_string_into(p, key, sizeof(key), &klen))
                return 0;
            if (klen == 8 && memcmp(key, "queue_id", 8) == 0)
                bit = F_QUEUE;
            else if (klen == 13 && memcmp(key, "recipient_key", 13) == 0)
                bit = F_RECIP;
            else if (klen == 13 && memcmp(key, "relay_address", 13) == 0)
                bit = F_RELAY;
            jp_ws(p);
            if (!jp_peek(p, &c) || c != ':')
                return 0;
            p->pos++;
            jp_ws(p);
            if (bit != 0 && !(seen & bit)) {
                seen |= bit;
                if (bit == F_QUEUE) {
                    if (!jp_peek(p, &c))
                        return 0;
                    if (c == 'n') {
                        if (!jp_null(p))
                            return 0;
                        hdr->has_queue_id = 0;
                    } else {
                        if (!jp_string_into(p, hdr->queue_id,
                                            sizeof(hdr->queue_id),
                                            &hdr->queue_id_len))
                            return 0;
                        hdr->has_queue_id = 1;
                    }
                } else if (bit == F_RECIP) {
                    if (!jp_string_into(p, hdr->recipient_key,
                                        sizeof(hdr->recipient_key),
                                        &hdr->recipient_key_len))
                        return 0;
                } else {
                    if (!jp_string_into(p, hdr->relay_address,
                                        sizeof(hdr->relay_address),
                                        &hdr->relay_address_len))
                        return 0;
                }
            } else {
                if (!jp_skip_value(p, 0))
                    return 0;
            }
            jp_ws(p);
            if (!jp_peek(p, &c))
                return 0;
            if (c == ',') {
                p->pos++;
                continue;
            }
            if (c == '}') {
                p->pos++;
                break;
            }
            return 0;
        }
    }
    if (!(seen & F_RECIP) || !(seen & F_RELAY))
        return 0;
    return 1;
}

static int parse_smp_bridge(jp *p, popopx_mesh_smp_bridge *bridge)
{
    uint8_t c;
    unsigned seen = 0;
    enum {
        F_CIPHER = 1u,
        F_KIND = 2u,
        F_FP = 4u,
        F_SHARED = 8u,
        F_HEADER = 16u
    };
    uint8_t b64tmp[((POPOPX_MESH_ENVELOPE_CIPHERTEXT_MAX + 2u) / 3u) * 4u + 4u];

    jp_ws(p);
    if (!jp_peek(p, &c) || c != '{')
        return 0;
    p->pos++;
    jp_ws(p);
    if (jp_peek(p, &c) && c == '}') {
        p->pos++;
    } else {
        for (;;) {
            char key[32];
            size_t klen = 0;
            unsigned bit = 0;
            jp_ws(p);
            if (!jp_string_into(p, key, sizeof(key), &klen))
                return 0;
            if (klen == 10 && memcmp(key, "ciphertext", 10) == 0)
                bit = F_CIPHER;
            else if (klen == 12 && memcmp(key, "payload_kind", 12) == 0)
                bit = F_KIND;
            else if (klen == 17 &&
                     memcmp(key, "recipient_mesh_fp", 17) == 0)
                bit = F_FP;
            else if (klen == 13 && memcmp(key, "shared_msg_id", 13) == 0)
                bit = F_SHARED;
            else if (klen == 10 && memcmp(key, "smp_header", 10) == 0)
                bit = F_HEADER;
            jp_ws(p);
            if (!jp_peek(p, &c) || c != ':')
                return 0;
            p->pos++;
            jp_ws(p);
            if (bit != 0 && !(seen & bit)) {
                seen |= bit;
                if (bit == F_CIPHER) {
                    size_t blen = 0;
                    if (!jp_string_into(p, (char *)b64tmp, sizeof(b64tmp),
                                        &blen))
                        return 0;
                    if (popopx_mesh_base64_decode((const char *)b64tmp,
                                                  blen, bridge->ciphertext,
                                                  sizeof(bridge->ciphertext),
                                                  &bridge->ciphertext_len) !=
                        POPOPX_MESH_OK)
                        return 0;
                } else if (bit == F_KIND) {
                    if (!jp_peek(p, &c))
                        return 0;
                    if (c == 'n') {
                        if (!jp_null(p))
                            return 0;
                        bridge->payload_kind = POPOPX_MESH_PAYLOAD_TEXT;
                    } else {
                        char kbuf[16];
                        size_t kl = 0;
                        if (!jp_string_into(p, kbuf, sizeof(kbuf), &kl))
                            return 0;
                        if (!payload_kind_from_wire(kbuf, kl,
                                                    &bridge->payload_kind))
                            return 0;
                    }
                } else if (bit == F_FP) {
                    if (!jp_peek(p, &c))
                        return 0;
                    if (c == 'n') {
                        if (!jp_null(p))
                            return 0;
                        bridge->has_recipient_mesh_fp = 0;
                    } else {
                        if (!jp_string_into(
                                p, bridge->recipient_mesh_fp,
                                sizeof(bridge->recipient_mesh_fp),
                                &bridge->recipient_mesh_fp_len))
                            return 0;
                        bridge->has_recipient_mesh_fp = 1;
                    }
                } else if (bit == F_SHARED) {
                    if (!jp_peek(p, &c))
                        return 0;
                    if (c == 'n') {
                        if (!jp_null(p))
                            return 0;
                        bridge->has_shared_msg_id = 0;
                    } else {
                        if (!jp_string_into(p, bridge->shared_msg_id,
                                            sizeof(bridge->shared_msg_id),
                                            &bridge->shared_msg_id_len))
                            return 0;
                        bridge->has_shared_msg_id = 1;
                    }
                } else { /* F_HEADER */
                    if (!parse_smp_header(p, &bridge->smp_header))
                        return 0;
                }
            } else {
                if (!jp_skip_value(p, 0))
                    return 0;
            }
            jp_ws(p);
            if (!jp_peek(p, &c))
                return 0;
            if (c == ',') {
                p->pos++;
                continue;
            }
            if (c == '}') {
                p->pos++;
                break;
            }
            return 0;
        }
    }
    if (!(seen & F_CIPHER) || !(seen & F_HEADER))
        return 0;
    return 1;
}

int popopx_mesh_envelope_decode(const uint8_t *json, size_t len,
                                popopx_mesh_envelope *out)
{
    jp p;
    uint8_t c;
    unsigned seen = 0;
    enum {
        F_BODY = 1u,
        F_ID = 2u,
        F_KIND = 4u,
        F_SENT = 8u,
        F_HOP = 16u,
        F_PACKET = 32u,
        F_LOCAL = 64u,
        F_BRIDGE = 128u
    };
    int packet_default = 1;

    if (!json || !out)
        return POPOPX_MESH_ERR_ARG;
    popopx_mesh_envelope_init(out);
    p.s = json;
    p.len = len;
    p.pos = 0;
    jp_ws(&p);
    if (!jp_peek(&p, &c))
        return POPOPX_MESH_ERR_FORMAT;
    if (c == 0xEFu) {
        if (p.pos + 3u > p.len || p.s[p.pos + 1] != 0xBBu ||
            p.s[p.pos + 2] != 0xBFu)
            return POPOPX_MESH_ERR_FORMAT;
        p.pos += 3u;
        jp_ws(&p);
    }
    if (!jp_peek(&p, &c) || c != '{')
        return POPOPX_MESH_ERR_FORMAT;
    p.pos++;
    jp_ws(&p);
    if (jp_peek(&p, &c) && c == '}') {
        p.pos++;
    } else {
        for (;;) {
            char key[32];
            size_t klen = 0;
            unsigned bit = 0;
            jp_ws(&p);
            if (!jp_string_into(&p, key, sizeof(key), &klen))
                return POPOPX_MESH_ERR_FORMAT;
            if (klen == 4 && memcmp(key, "body", 4) == 0)
                bit = F_BODY;
            else if (klen == 2 && memcmp(key, "id", 2) == 0)
                bit = F_ID;
            else if (klen == 4 && memcmp(key, "kind", 4) == 0)
                bit = F_KIND;
            else if (klen == 6 && memcmp(key, "sentAt", 6) == 0)
                bit = F_SENT;
            else if (klen == 7 && memcmp(key, "hop_ttl", 7) == 0)
                bit = F_HOP;
            else if (klen == 9 && memcmp(key, "packet_id", 9) == 0)
                bit = F_PACKET;
            else if (klen == 14 && memcmp(key, "local_mesh_only", 14) == 0)
                bit = F_LOCAL;
            else if (klen == 10 && memcmp(key, "smp_bridge", 10) == 0)
                bit = F_BRIDGE;
            jp_ws(&p);
            if (!jp_peek(&p, &c) || c != ':')
                return POPOPX_MESH_ERR_FORMAT;
            p.pos++;
            jp_ws(&p);
            if (bit != 0 && !(seen & bit)) {
                seen |= bit;
                if (bit == F_BODY) {
                    if (!jp_string_bytes(&p, out->body, sizeof(out->body),
                                         &out->body_len))
                        return POPOPX_MESH_ERR_FORMAT;
                } else if (bit == F_ID) {
                    if (!jp_string_into(&p, out->id, sizeof(out->id),
                                        &out->id_len))
                        return POPOPX_MESH_ERR_FORMAT;
                } else if (bit == F_KIND) {
                    char kbuf[16];
                    size_t kl = 0;
                    if (!jp_string_into(&p, kbuf, sizeof(kbuf), &kl))
                        return POPOPX_MESH_ERR_FORMAT;
                    if (kl == 4 && memcmp(kbuf, "text", 4) == 0)
                        out->kind = POPOPX_MESH_ENVELOPE_TEXT;
                    else if (kl == 7 && memcmp(kbuf, "control", 7) == 0)
                        out->kind = POPOPX_MESH_ENVELOPE_CONTROL;
                    else
                        return POPOPX_MESH_ERR_FORMAT;
                } else if (bit == F_SENT) {
                    if (!parse_u64_value(&p, &out->sent_at))
                        return POPOPX_MESH_ERR_FORMAT;
                } else if (bit == F_HOP) {
                    if (!parse_i32_or_null(&p, &out->hop_ttl))
                        return POPOPX_MESH_ERR_FORMAT;
                } else if (bit == F_PACKET) {
                    if (!jp_peek(&p, &c))
                        return POPOPX_MESH_ERR_FORMAT;
                    if (c == 'n') {
                        if (!jp_null(&p))
                            return POPOPX_MESH_ERR_FORMAT;
                        packet_default = 1;
                    } else {
                        if (!jp_string_into(&p, out->packet_id,
                                            sizeof(out->packet_id),
                                            &out->packet_id_len))
                            return POPOPX_MESH_ERR_FORMAT;
                        packet_default = 0;
                    }
                } else if (bit == F_LOCAL) {
                    if (!jp_peek(&p, &c))
                        return POPOPX_MESH_ERR_FORMAT;
                    if (c == 'n') {
                        if (!jp_null(&p))
                            return POPOPX_MESH_ERR_FORMAT;
                        out->local_mesh_only = 0;
                    } else {
                        int v = 0;
                        if (!jp_bool(&p, &v))
                            return POPOPX_MESH_ERR_FORMAT;
                        out->local_mesh_only = v;
                    }
                } else { /* F_BRIDGE */
                    if (!jp_peek(&p, &c))
                        return POPOPX_MESH_ERR_FORMAT;
                    if (c == 'n') {
                        if (!jp_null(&p))
                            return POPOPX_MESH_ERR_FORMAT;
                        out->has_smp_bridge = 0;
                    } else {
                        if (!parse_smp_bridge(&p, &out->smp_bridge))
                            return POPOPX_MESH_ERR_FORMAT;
                        out->has_smp_bridge = 1;
                    }
                }
            } else {
                if (!jp_skip_value(&p, 0))
                    return POPOPX_MESH_ERR_FORMAT;
            }
            jp_ws(&p);
            if (!jp_peek(&p, &c))
                return POPOPX_MESH_ERR_FORMAT;
            if (c == ',') {
                p.pos++;
                continue;
            }
            if (c == '}') {
                p.pos++;
                break;
            }
            return POPOPX_MESH_ERR_FORMAT;
        }
    }
    jp_ws(&p);
    if (p.pos != p.len)
        return POPOPX_MESH_ERR_FORMAT;
    if ((seen & (F_BODY | F_ID | F_KIND | F_SENT)) !=
        (F_BODY | F_ID | F_KIND | F_SENT))
        return POPOPX_MESH_ERR_FORMAT;
    if (packet_default || !(seen & F_PACKET)) {
        memcpy(out->packet_id, out->id, out->id_len + 1u);
        out->packet_id_len = out->id_len;
    }
    return POPOPX_MESH_OK;
}

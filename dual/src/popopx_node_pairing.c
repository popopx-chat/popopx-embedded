/*
 * popopx_node_pairing implementation.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_node_pairing.h"

#include <stdlib.h>
#include <string.h>

#include "popopx/pecs.h"
#include "popopx/pecs_crypto.h"

static const char k_qr_domain[] = "popopx.pair.qr.v1";
static const char k_hello_domain[] = "popopx.pair.hello.v1";
static const char k_ack_domain[] = "popopx.pair.ack.v1";
static const char k_channel_domain[] = "popopx.pair.channel.v1";
static const char k_ed_seed_domain[] = "popopx.pair.ed25519.seed.v1";
static const uint8_t k_x25519_basepoint[32] = {9u};
static const char k_b64url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#define PAIR_QR_MAGIC "PXQ1"
#define PAIR_HELLO_MAGIC "PXH1"
#define PAIR_ACK_MAGIC "PXA1"
#define PAIR_STORE_MAGIC "PPFS"
#define PAIR_PROVISION_MAGIC "PPV1"
#define PAIR_STORE_VERSION 1u
#define PAIR_SIGN_BUF_MAX 512u
#define PAIR_QR_BODY_MAX (109u + POPOPX_PAIR_MAX_ID)
#define PAIR_HELLO_BODY_MAX (114u + POPOPX_PAIR_MAX_ID)
#define PAIR_ACK_BODY_MAX (111u + POPOPX_PAIR_MAX_ID)
#define PAIR_STORE_RECORD_MAX (1u + POPOPX_PAIR_MAX_ID + 32u + 32u + 1u + 8u)

typedef struct pair_writer {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    int err;
} pair_writer;

typedef struct pair_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    int err;
} pair_reader;

static void pw_u8(pair_writer *w, uint8_t v)
{
    if (w->err)
        return;
    if (w->pos >= w->cap) {
        w->err = 1;
        return;
    }
    w->buf[w->pos++] = v;
}

static void pw_u16(pair_writer *w, uint16_t v)
{
    pw_u8(w, (uint8_t)(v >> 8));
    pw_u8(w, (uint8_t)(v & 0xFFu));
}

static void pw_u32(pair_writer *w, uint32_t v)
{
    pw_u8(w, (uint8_t)(v >> 24));
    pw_u8(w, (uint8_t)((v >> 16) & 0xFFu));
    pw_u8(w, (uint8_t)((v >> 8) & 0xFFu));
    pw_u8(w, (uint8_t)(v & 0xFFu));
}

static void pw_u64(pair_writer *w, uint64_t v)
{
    pw_u32(w, (uint32_t)(v >> 32));
    pw_u32(w, (uint32_t)(v & 0xFFFFFFFFu));
}

static void pw_bytes(pair_writer *w, const uint8_t *p, size_t n)
{
    if (w->err)
        return;
    if (n > w->cap - w->pos) {
        w->err = 1;
        return;
    }
    if (n > 0u)
        memcpy(w->buf + w->pos, p, n);
    w->pos += n;
}

static uint8_t pr_u8(pair_reader *r)
{
    if (r->err || r->pos >= r->len) {
        r->err = 1;
        return 0;
    }
    return r->buf[r->pos++];
}

static uint16_t pr_u16(pair_reader *r)
{
    uint16_t hi = pr_u8(r);
    uint16_t lo = pr_u8(r);
    return (uint16_t)((hi << 8) | lo);
}

static uint32_t pr_u32(pair_reader *r)
{
    uint32_t a = pr_u8(r);
    uint32_t b = pr_u8(r);
    uint32_t c = pr_u8(r);
    uint32_t d = pr_u8(r);
    return (a << 24) | (b << 16) | (c << 8) | d;
}

static uint64_t pr_u64(pair_reader *r)
{
    uint64_t hi = pr_u32(r);
    uint64_t lo = pr_u32(r);
    return (hi << 32) | lo;
}

static void pr_bytes(pair_reader *r, uint8_t *out, size_t n)
{
    if (r->err)
        return;
    if (n > r->len - r->pos) {
        r->err = 1;
        return;
    }
    if (n > 0u)
        memcpy(out, r->buf + r->pos, n);
    r->pos += n;
}

static int pair_cstr_len(const char *s, size_t max_len, size_t *out_len)
{
    size_t i;
    if (!s || !out_len)
        return 0;
    for (i = 0; i <= max_len; i++) {
        if (s[i] == '\0') {
            *out_len = i;
            return 1;
        }
    }
    return 0;
}

static void pw_cstr(pair_writer *w, const char *s, size_t max_len)
{
    size_t len = 0;
    if (!pair_cstr_len(s, max_len, &len)) {
        w->err = 1;
        return;
    }
    pw_u16(w, (uint16_t)len);
    pw_bytes(w, (const uint8_t *)s, len);
}

static void pr_cstr(pair_reader *r, char *dst, size_t max_len)
{
    uint16_t n = pr_u16(r);
    size_t len = (size_t)n;
    size_t i;
    if (r->err)
        return;
    if (len > max_len || len > r->len - r->pos ||
        memchr(r->buf + r->pos, '\0', len) != NULL) {
        r->err = 1;
        return;
    }
    for (i = 0; i < len; i++)
        dst[i] = (char)r->buf[r->pos + i];
    dst[len] = '\0';
    r->pos += len;
}

static int pair_id_valid(const char *id, size_t len)
{
    size_t i;
    if (!id || len == 0u || len > POPOPX_PAIR_MAX_ID)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (c < 0x21u || c > 0x7Eu)
            return 0;
    }
    return 1;
}

static int pair_id_valid_str(const char *id, size_t *out_len)
{
    size_t n;
    if (!id || !out_len)
        return 0;
    for (n = 0; n <= POPOPX_PAIR_MAX_ID; n++) {
        unsigned char c = (unsigned char)id[n];
        if (c == 0u) {
            if (n == 0u)
                return 0;
            *out_len = n;
            return 1;
        }
        if (c < 0x21u || c > 0x7Eu)
            return 0;
    }
    return 0;
}

static int pair_caps_valid(uint8_t caps)
{
    return caps != 0u && (caps & (uint8_t)~POPOPX_PAIR_CAP_ALL) == 0u;
}

static uint32_t pair_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int bit;

    for (i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (bit = 0; bit < 8; bit++) {
            if ((crc & 1u) != 0u)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static int pair_sign(const popopx_pair_identity *identity,
                     const char *domain, const uint8_t *body, size_t body_len,
                     uint8_t sig[64])
{
    uint8_t msg[PAIR_SIGN_BUF_MAX];
    size_t dom_len = strlen(domain);
    size_t total;
    int rc;

    if (!identity || !body || !sig)
        return POPOPX_PAIR_ERR_ARG;
    total = dom_len + 1u + body_len;
    if (total > sizeof(msg))
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(msg, domain, dom_len);
    msg[dom_len] = 0u;
    memcpy(msg + dom_len + 1u, body, body_len);
    rc = popopx_ed25519_sign(sig, identity->ed25519_seed, msg, total);
    popopx_wipe(msg, sizeof(msg));
    return rc == POPOPX_OK ? POPOPX_PAIR_OK : POPOPX_PAIR_ERR_CRYPTO;
}

static int pair_verify_sig(const uint8_t pub[32], const char *domain,
                           const uint8_t *body, size_t body_len,
                           const uint8_t sig[64])
{
    uint8_t msg[PAIR_SIGN_BUF_MAX];
    size_t dom_len = strlen(domain);
    size_t total;
    popopx_ed25519_key_reason_t reason = POPOPX_ED25519_KEY_OK;
    int rc;

    if (!pub || !body || !sig)
        return POPOPX_PAIR_ERR_ARG;
    if (popopx_ct_is_zero(pub, 32u) != 0)
        return POPOPX_PAIR_ERR_AUTH;
    if (popopx_ed25519_public_key_eligible(pub, 32u, &reason) != POPOPX_OK)
        return POPOPX_PAIR_ERR_AUTH;
    total = dom_len + 1u + body_len;
    if (total > sizeof(msg))
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(msg, domain, dom_len);
    msg[dom_len] = 0u;
    memcpy(msg + dom_len + 1u, body, body_len);
    rc = popopx_ed25519_verify(pub, msg, total, sig);
    popopx_wipe(msg, sizeof(msg));
    return rc == POPOPX_OK ? POPOPX_PAIR_OK : POPOPX_PAIR_ERR_AUTH;
}

static int pair_identity_valid(const popopx_pair_identity *identity)
{
    size_t id_len = 0;
    if (!identity)
        return 0;
    if (!pair_id_valid_str(identity->id, &id_len) ||
        identity->id_len != id_len)
        return 0;
    if (popopx_ct_is_zero(identity->x25519_private, 32u) != 0 ||
        popopx_ct_is_zero(identity->x25519_public, 32u) != 0 ||
        popopx_ct_is_zero(identity->ed25519_seed, 32u) != 0 ||
        popopx_ct_is_zero(identity->ed25519_public, 32u) != 0)
        return 0;
    return 1;
}

/* ---- Identities and codes ---------------------------------------------- */

int popopx_pair_identity_init(popopx_pair_identity *identity, const char *id,
                              const uint8_t x25519_private[32])
{
    size_t id_len = 0;
    popopx_ed25519_key_reason_t reason = POPOPX_ED25519_KEY_OK;

    if (!identity || !id || !x25519_private)
        return POPOPX_PAIR_ERR_ARG;
    memset(identity, 0, sizeof(*identity));
    if (!pair_id_valid_str(id, &id_len))
        return POPOPX_PAIR_ERR_FORMAT;
    if (popopx_ct_is_zero(x25519_private, 32u) != 0)
        return POPOPX_PAIR_ERR_FORMAT;
    memcpy(identity->id, id, id_len);
    identity->id[id_len] = '\0';
    identity->id_len = id_len;
    memcpy(identity->x25519_private, x25519_private, 32u);
    if (popopx_x25519(identity->x25519_public, identity->x25519_private,
                      k_x25519_basepoint) != POPOPX_OK) {
        popopx_wipe(identity, sizeof(*identity));
        return POPOPX_PAIR_ERR_CRYPTO;
    }
    popopx_hmac_sha256(identity->ed25519_seed, identity->x25519_private, 32u,
                       k_ed_seed_domain, sizeof(k_ed_seed_domain) - 1u);
    popopx_ed25519_public_key(identity->ed25519_public,
                              identity->ed25519_seed);
    if (popopx_ed25519_public_key_eligible(identity->ed25519_public, 32u,
                                           &reason) != POPOPX_OK ||
        popopx_ct_is_zero(identity->x25519_public, 32u) != 0) {
        popopx_wipe(identity, sizeof(*identity));
        return POPOPX_PAIR_ERR_CRYPTO;
    }
    return POPOPX_PAIR_OK;
}

int popopx_pair_identity_generate(popopx_pair_identity *identity,
                                  const char *id)
{
    uint8_t priv[32];
    int attempt;
    int rc;

    if (!identity || !id)
        return POPOPX_PAIR_ERR_ARG;
    memset(priv, 0, sizeof(priv));
    for (attempt = 0; attempt < 4; attempt++) {
        if (popopx_random(priv, sizeof(priv)) != POPOPX_OK) {
            popopx_wipe(priv, sizeof(priv));
            return POPOPX_PAIR_ERR_CRYPTO;
        }
        if (popopx_ct_is_zero(priv, sizeof(priv)) != 0)
            continue;
        rc = popopx_pair_identity_init(identity, id, priv);
        popopx_wipe(priv, sizeof(priv));
        return rc;
    }
    popopx_wipe(priv, sizeof(priv));
    return POPOPX_PAIR_ERR_CRYPTO;
}

void popopx_pair_identity_wipe(popopx_pair_identity *identity)
{
    if (identity)
        popopx_wipe(identity, sizeof(*identity));
}

int popopx_pair_code_generate(uint32_t *out_code)
{
    uint32_t v = 0;
    uint8_t rnd[4];
    int attempt;

    if (!out_code)
        return POPOPX_PAIR_ERR_ARG;
    for (attempt = 0; attempt < 8; attempt++) {
        if (popopx_random(rnd, sizeof(rnd)) != POPOPX_OK) {
            popopx_wipe(rnd, sizeof(rnd));
            return POPOPX_PAIR_ERR_CRYPTO;
        }
        v = ((uint32_t)rnd[0] << 24) | ((uint32_t)rnd[1] << 16) |
            ((uint32_t)rnd[2] << 8) | (uint32_t)rnd[3];
        if (v < 4294000000u) {
            *out_code = v % POPOPX_PAIR_CODE_MOD;
            popopx_wipe(rnd, sizeof(rnd));
            return POPOPX_PAIR_OK;
        }
    }
    popopx_wipe(rnd, sizeof(rnd));
    *out_code = v % POPOPX_PAIR_CODE_MOD;
    return POPOPX_PAIR_OK;
}

int popopx_pair_format_code(uint32_t code,
                            char out[POPOPX_PAIR_CODE_LEN + 1u])
{
    uint32_t div = 100000u;
    size_t i;

    if (!out)
        return POPOPX_PAIR_ERR_ARG;
    if (code >= POPOPX_PAIR_CODE_MOD)
        return POPOPX_PAIR_ERR_FORMAT;
    for (i = 0; i < POPOPX_PAIR_CODE_LEN; i++) {
        uint32_t digit = code / div;
        out[i] = (char)('0' + (char)digit);
        code %= div;
        div /= 10u;
    }
    out[POPOPX_PAIR_CODE_LEN] = '\0';
    return POPOPX_PAIR_OK;
}

/* ---- Base64url --------------------------------------------------------- */

static size_t pair_b64url_encoded_len(size_t len)
{
    return (len / 3u) * 4u + (len % 3u == 0u ? 0u : (len % 3u) + 1u);
}

static int pair_b64url_encode(const uint8_t *in, size_t len, char *out,
                              size_t cap, size_t *out_len)
{
    size_t i = 0;
    size_t o = 0;
    size_t need = pair_b64url_encoded_len(len);

    if (!in || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    if (cap < need + 1u)
        return POPOPX_PAIR_ERR_BUFFER;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8) |
                     (uint32_t)in[i + 2u];
        out[o++] = k_b64url_alphabet[(v >> 18) & 0x3Fu];
        out[o++] = k_b64url_alphabet[(v >> 12) & 0x3Fu];
        out[o++] = k_b64url_alphabet[(v >> 6) & 0x3Fu];
        out[o++] = k_b64url_alphabet[v & 0x3Fu];
        i += 3u;
    }
    if (len - i == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = k_b64url_alphabet[(v >> 18) & 0x3Fu];
        out[o++] = k_b64url_alphabet[(v >> 12) & 0x3Fu];
    } else if (len - i == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = k_b64url_alphabet[(v >> 18) & 0x3Fu];
        out[o++] = k_b64url_alphabet[(v >> 12) & 0x3Fu];
        out[o++] = k_b64url_alphabet[(v >> 6) & 0x3Fu];
    }
    out[o] = '\0';
    *out_len = o;
    return POPOPX_PAIR_OK;
}

static int pair_b64url_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '-')
        return 62;
    if (c == '_')
        return 63;
    return -1;
}

static int pair_b64url_decode(const char *in, size_t len, uint8_t *out,
                              size_t cap, size_t *out_len)
{
    size_t i = 0;
    size_t o = 0;

    if (!in || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    if (len == 0u || (len % 4u) == 1u)
        return POPOPX_PAIR_ERR_FORMAT;
    while (i + 4u <= len) {
        int a = pair_b64url_value(in[i]);
        int b = pair_b64url_value(in[i + 1u]);
        int c = pair_b64url_value(in[i + 2u]);
        int d = pair_b64url_value(in[i + 3u]);
        uint32_t v;
        if (a < 0 || b < 0 || c < 0 || d < 0)
            return POPOPX_PAIR_ERR_FORMAT;
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c << 6) | (uint32_t)d;
        if (o + 3u > cap)
            return POPOPX_PAIR_ERR_BUFFER;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)((v >> 8) & 0xFFu);
        out[o++] = (uint8_t)(v & 0xFFu);
        i += 4u;
    }
    if (i < len) {
        size_t rem = len - i;
        int a = pair_b64url_value(in[i]);
        int b = pair_b64url_value(in[i + 1u]);
        if (a < 0 || b < 0)
            return POPOPX_PAIR_ERR_FORMAT;
        if (rem == 2u) {
            uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12);
            if ((v & 0xFFFFu) != 0u)
                return POPOPX_PAIR_ERR_FORMAT;
            if (o + 1u > cap)
                return POPOPX_PAIR_ERR_BUFFER;
            out[o++] = (uint8_t)(v >> 16);
        } else if (rem == 3u) {
            int c = pair_b64url_value(in[i + 2u]);
            uint32_t v;
            if (c < 0)
                return POPOPX_PAIR_ERR_FORMAT;
            v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                ((uint32_t)c << 6);
            if ((v & 0xFFu) != 0u)
                return POPOPX_PAIR_ERR_FORMAT;
            if (o + 2u > cap)
                return POPOPX_PAIR_ERR_BUFFER;
            out[o++] = (uint8_t)(v >> 16);
            out[o++] = (uint8_t)((v >> 8) & 0xFFu);
        } else {
            return POPOPX_PAIR_ERR_FORMAT;
        }
    }
    *out_len = o;
    return POPOPX_PAIR_OK;
}

/* ---- QR payload -------------------------------------------------------- */

static int pair_qr_body(const popopx_pair_qr *qr, uint8_t *buf, size_t cap,
                        size_t *out_len)
{
    pair_writer w;

    if (!qr || !buf || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    if (qr->version != 1u || !pair_caps_valid(qr->caps) ||
        qr->code >= POPOPX_PAIR_CODE_MOD ||
        !pair_id_valid(qr->node_id, qr->node_id_len) ||
        qr->node_id[qr->node_id_len] != '\0')
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&w, 0, sizeof(w));
    w.buf = buf;
    w.cap = cap;
    pw_bytes(&w, (const uint8_t *)PAIR_QR_MAGIC, 4u);
    pw_u8(&w, qr->version);
    pw_u8(&w, qr->caps);
    pw_u16(&w, 0u);
    pw_u8(&w, (uint8_t)qr->node_id_len);
    pw_u32(&w, qr->code);
    pw_u64(&w, qr->issued_ms);
    pw_u64(&w, qr->expires_ms);
    pw_bytes(&w, qr->node_x25519, 32u);
    pw_bytes(&w, qr->node_ed25519, 32u);
    pw_bytes(&w, qr->nonce, POPOPX_PAIR_NONCE_LEN);
    pw_bytes(&w, (const uint8_t *)qr->node_id, qr->node_id_len);
    if (w.err)
        return POPOPX_PAIR_ERR_BUFFER;
    *out_len = w.pos;
    return POPOPX_PAIR_OK;
}

static int pair_qr_unpack(const uint8_t *packet, size_t len,
                          popopx_pair_qr *out)
{
    pair_reader r;
    uint8_t magic[4];
    uint8_t node_id[POPOPX_PAIR_MAX_ID];
    uint8_t version;
    uint8_t caps;
    uint16_t reserved;
    uint8_t node_id_len;

    if (!packet || !out)
        return POPOPX_PAIR_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (len < 109u + 1u + 64u || len > POPOPX_PAIR_PACKET_MAX)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&r, 0, sizeof(r));
    r.buf = packet;
    r.len = len;
    pr_bytes(&r, magic, 4u);
    version = pr_u8(&r);
    caps = pr_u8(&r);
    reserved = pr_u16(&r);
    node_id_len = pr_u8(&r);
    out->code = pr_u32(&r);
    out->issued_ms = pr_u64(&r);
    out->expires_ms = pr_u64(&r);
    pr_bytes(&r, out->node_x25519, 32u);
    pr_bytes(&r, out->node_ed25519, 32u);
    pr_bytes(&r, out->nonce, POPOPX_PAIR_NONCE_LEN);
    if (r.err || node_id_len == 0u || node_id_len > POPOPX_PAIR_MAX_ID)
        return POPOPX_PAIR_ERR_FORMAT;
    pr_bytes(&r, node_id, (size_t)node_id_len);
    if (r.err || len != (size_t)r.pos + 64u)
        return POPOPX_PAIR_ERR_FORMAT;
    pr_bytes(&r, out->signature, 64u);
    if (r.err || r.pos != len)
        return POPOPX_PAIR_ERR_FORMAT;
    if (memcmp(magic, PAIR_QR_MAGIC, 4u) != 0 || version != 1u ||
        reserved != 0u || !pair_caps_valid(caps) ||
        out->code >= POPOPX_PAIR_CODE_MOD ||
        !pair_id_valid((const char *)node_id, (size_t)node_id_len) ||
        (node_id_len > 0u && node_id[0] == '\0'))
        return POPOPX_PAIR_ERR_FORMAT;
    out->version = version;
    out->caps = caps;
    out->node_id_len = (size_t)node_id_len;
    memcpy(out->node_id, node_id, (size_t)node_id_len);
    out->node_id[out->node_id_len] = '\0';
    return POPOPX_PAIR_OK;
}

int popopx_pair_qr_create(const popopx_pair_identity *node_identity,
                          uint8_t caps, uint32_t code, uint64_t issued_ms,
                          uint64_t ttl_ms, popopx_pair_qr *out)
{
    uint8_t body[PAIR_QR_BODY_MAX];
    size_t body_len = 0;
    int rc;

    if (!node_identity || !out)
        return POPOPX_PAIR_ERR_ARG;
    if (!pair_identity_valid(node_identity) || !pair_caps_valid(caps) ||
        code >= POPOPX_PAIR_CODE_MOD || ttl_ms == 0u ||
        issued_ms > UINT64_MAX - ttl_ms)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(out, 0, sizeof(*out));
    out->version = 1u;
    out->caps = caps;
    out->code = code;
    out->issued_ms = issued_ms;
    out->expires_ms = issued_ms + ttl_ms;
    memcpy(out->node_id, node_identity->id, node_identity->id_len);
    out->node_id[node_identity->id_len] = '\0';
    out->node_id_len = node_identity->id_len;
    memcpy(out->node_x25519, node_identity->x25519_public, 32u);
    memcpy(out->node_ed25519, node_identity->ed25519_public, 32u);
    if (popopx_random(out->nonce, sizeof(out->nonce)) != POPOPX_OK) {
        memset(out, 0, sizeof(*out));
        return POPOPX_PAIR_ERR_CRYPTO;
    }
    rc = pair_qr_body(out, body, sizeof(body), &body_len);
    if (rc == POPOPX_PAIR_OK)
        rc = pair_sign(node_identity, k_qr_domain, body, body_len,
                       out->signature);
    popopx_wipe(body, sizeof(body));
    if (rc != POPOPX_PAIR_OK) {
        memset(out, 0, sizeof(*out));
        return rc;
    }
    return POPOPX_PAIR_OK;
}

int popopx_pair_qr_uri(const popopx_pair_qr *qr, char *out, size_t cap,
                       size_t *out_len)
{
    uint8_t body[PAIR_QR_BODY_MAX];
    uint8_t packet[POPOPX_PAIR_PACKET_MAX];
    size_t body_len = 0;
    size_t packet_len = 0;
    size_t prefix_len = sizeof(POPOPX_PAIR_URI_PREFIX) - 1u;
    size_t b64_len = 0;
    int rc;

    if (!qr || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    if (cap == 0u)
        return POPOPX_PAIR_ERR_BUFFER;
    out[0] = '\0';
    rc = pair_qr_body(qr, body, sizeof(body), &body_len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    packet_len = body_len + 64u;
    if (packet_len > sizeof(packet))
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(packet, body, body_len);
    memcpy(packet + body_len, qr->signature, 64u);
    if (cap <= prefix_len)
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(out, POPOPX_PAIR_URI_PREFIX, prefix_len);
    rc = pair_b64url_encode(packet, packet_len, out + prefix_len,
                            cap - prefix_len, &b64_len);
    if (rc != POPOPX_PAIR_OK) {
        out[0] = '\0';
        return rc;
    }
    *out_len = prefix_len + b64_len;
    return POPOPX_PAIR_OK;
}

int popopx_pair_qr_parse(const char *uri, popopx_pair_qr *out)
{
    size_t prefix_len = sizeof(POPOPX_PAIR_URI_PREFIX) - 1u;
    const char *payload;
    size_t payload_len;
    uint8_t packet[POPOPX_PAIR_PACKET_MAX];
    size_t packet_len = 0;
    int rc;

    if (!uri || !out)
        return POPOPX_PAIR_ERR_ARG;
    if (strncmp(uri, POPOPX_PAIR_URI_PREFIX, prefix_len) != 0)
        return POPOPX_PAIR_ERR_FORMAT;
    payload = uri + prefix_len;
    payload_len = strlen(payload);
    if (payload_len == 0u)
        return POPOPX_PAIR_ERR_FORMAT;
    rc = pair_b64url_decode(payload, payload_len, packet, sizeof(packet),
                            &packet_len);
    if (rc != POPOPX_PAIR_OK)
        return POPOPX_PAIR_ERR_FORMAT;
    return pair_qr_unpack(packet, packet_len, out);
}

int popopx_pair_qr_verify(const popopx_pair_qr *qr, uint64_t now_ms)
{
    uint8_t body[PAIR_QR_BODY_MAX];
    size_t body_len = 0;
    int rc;

    if (!qr)
        return POPOPX_PAIR_ERR_ARG;
    rc = pair_qr_body(qr, body, sizeof(body), &body_len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (qr->expires_ms <= qr->issued_ms || now_ms < qr->issued_ms ||
        now_ms > qr->expires_ms) {
        popopx_wipe(body, sizeof(body));
        return POPOPX_PAIR_ERR_EXPIRED;
    }
    rc = pair_verify_sig(qr->node_ed25519, k_qr_domain, body, body_len,
                         qr->signature);
    popopx_wipe(body, sizeof(body));
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (popopx_ct_is_zero(qr->node_x25519, 32u) != 0)
        return POPOPX_PAIR_ERR_AUTH;
    return POPOPX_PAIR_OK;
}

/* ---- Hello / ack ------------------------------------------------------- */

static int pair_hello_body(const popopx_pair_hello *hello, uint8_t *buf,
                           size_t cap, size_t *out_len)
{
    pair_writer w;

    if (!hello || !buf || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    if (hello->version != 1u || hello->code >= POPOPX_PAIR_CODE_MOD ||
        !pair_id_valid(hello->phone_id, hello->phone_id_len) ||
        hello->phone_id[hello->phone_id_len] != '\0')
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&w, 0, sizeof(w));
    w.buf = buf;
    w.cap = cap;
    pw_bytes(&w, (const uint8_t *)PAIR_HELLO_MAGIC, 4u);
    pw_u8(&w, hello->version);
    pw_u8(&w, (uint8_t)hello->phone_id_len);
    pw_u32(&w, hello->code);
    pw_u64(&w, hello->timestamp_ms);
    pw_bytes(&w, hello->node_nonce, POPOPX_PAIR_NONCE_LEN);
    pw_bytes(&w, hello->phone_nonce, POPOPX_PAIR_NONCE_LEN);
    pw_bytes(&w, hello->phone_x25519, 32u);
    pw_bytes(&w, hello->phone_ed25519, 32u);
    pw_bytes(&w, (const uint8_t *)hello->phone_id, hello->phone_id_len);
    if (w.err)
        return POPOPX_PAIR_ERR_BUFFER;
    *out_len = w.pos;
    return POPOPX_PAIR_OK;
}

int popopx_pair_hello_create(const popopx_pair_identity *phone_identity,
                             const popopx_pair_qr *qr, uint32_t code,
                             uint64_t timestamp_ms, uint8_t *packet,
                             size_t cap, size_t *out_len)
{
    popopx_pair_hello h;
    uint8_t body[PAIR_HELLO_BODY_MAX];
    size_t body_len = 0;
    int rc;

    if (!phone_identity || !qr || !packet || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    if (!pair_identity_valid(phone_identity) ||
        code >= POPOPX_PAIR_CODE_MOD)
        return POPOPX_PAIR_ERR_FORMAT;
    rc = popopx_pair_qr_verify(qr, timestamp_ms);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    memset(&h, 0, sizeof(h));
    h.version = 1u;
    memcpy(h.phone_id, phone_identity->id, phone_identity->id_len);
    h.phone_id[phone_identity->id_len] = '\0';
    h.phone_id_len = phone_identity->id_len;
    h.code = code;
    h.timestamp_ms = timestamp_ms;
    memcpy(h.node_nonce, qr->nonce, POPOPX_PAIR_NONCE_LEN);
    memcpy(h.phone_x25519, phone_identity->x25519_public, 32u);
    memcpy(h.phone_ed25519, phone_identity->ed25519_public, 32u);
    rc = popopx_random(h.phone_nonce, sizeof(h.phone_nonce));
    if (rc != POPOPX_OK) {
        memset(&h, 0, sizeof(h));
        return POPOPX_PAIR_ERR_CRYPTO;
    }
    rc = pair_hello_body(&h, body, sizeof(body), &body_len);
    if (rc != POPOPX_PAIR_OK) {
        memset(&h, 0, sizeof(h));
        return rc;
    }
    if (cap < body_len + 64u) {
        popopx_wipe(body, sizeof(body));
        memset(&h, 0, sizeof(h));
        return POPOPX_PAIR_ERR_BUFFER;
    }
    rc = pair_sign(phone_identity, k_hello_domain, body, body_len,
                   h.signature);
    if (rc == POPOPX_PAIR_OK) {
        memcpy(packet, body, body_len);
        memcpy(packet + body_len, h.signature, 64u);
        *out_len = body_len + 64u;
    }
    popopx_wipe(body, sizeof(body));
    memset(&h, 0, sizeof(h));
    return rc;
}

int popopx_pair_hello_parse(const uint8_t *packet, size_t len,
                            popopx_pair_hello *out)
{
    pair_reader r;
    uint8_t magic[4];
    uint8_t version;
    uint8_t phone_id_len;
    uint8_t phone_id[POPOPX_PAIR_MAX_ID];

    if (!packet || !out)
        return POPOPX_PAIR_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (len < 114u + 1u + 64u || len > POPOPX_PAIR_PACKET_MAX)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&r, 0, sizeof(r));
    r.buf = packet;
    r.len = len;
    pr_bytes(&r, magic, 4u);
    version = pr_u8(&r);
    phone_id_len = pr_u8(&r);
    out->code = pr_u32(&r);
    out->timestamp_ms = pr_u64(&r);
    pr_bytes(&r, out->node_nonce, POPOPX_PAIR_NONCE_LEN);
    pr_bytes(&r, out->phone_nonce, POPOPX_PAIR_NONCE_LEN);
    pr_bytes(&r, out->phone_x25519, 32u);
    pr_bytes(&r, out->phone_ed25519, 32u);
    if (r.err || phone_id_len == 0u || phone_id_len > POPOPX_PAIR_MAX_ID)
        return POPOPX_PAIR_ERR_FORMAT;
    pr_bytes(&r, phone_id, phone_id_len);
    if (r.err || len != (size_t)r.pos + 64u)
        return POPOPX_PAIR_ERR_FORMAT;
    pr_bytes(&r, out->signature, 64u);
    if (r.err || r.pos != len || memcmp(magic, PAIR_HELLO_MAGIC, 4u) != 0 ||
        version != 1u || out->code >= POPOPX_PAIR_CODE_MOD ||
        !pair_id_valid((const char *)phone_id, phone_id_len))
        return POPOPX_PAIR_ERR_FORMAT;
    out->version = version;
    out->phone_id_len = phone_id_len;
    memcpy(out->phone_id, phone_id, phone_id_len);
    out->phone_id[out->phone_id_len] = '\0';
    return POPOPX_PAIR_OK;
}

int popopx_pair_hello_verify(const popopx_pair_hello *hello,
                             const popopx_pair_qr *qr, uint64_t now_ms)
{
    uint8_t body[PAIR_HELLO_BODY_MAX];
    size_t body_len = 0;
    int rc;

    if (!hello || !qr)
        return POPOPX_PAIR_ERR_ARG;
    rc = pair_hello_body(hello, body, sizeof(body), &body_len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (popopx_ct_is_zero(hello->phone_x25519, 32u) != 0 ||
        popopx_ct_is_zero(hello->phone_ed25519, 32u) != 0) {
        popopx_wipe(body, sizeof(body));
        return POPOPX_PAIR_ERR_AUTH;
    }
    rc = pair_verify_sig(hello->phone_ed25519, k_hello_domain, body, body_len,
                         hello->signature);
    popopx_wipe(body, sizeof(body));
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (!popopx_ct_compare(hello->node_nonce, qr->nonce,
                           POPOPX_PAIR_NONCE_LEN))
        return POPOPX_PAIR_ERR_AUTH;
    if (hello->code != qr->code)
        return POPOPX_PAIR_ERR_CODE;
    if (now_ms < qr->issued_ms || now_ms > qr->expires_ms ||
        hello->timestamp_ms < qr->issued_ms ||
        hello->timestamp_ms > qr->expires_ms)
        return POPOPX_PAIR_ERR_EXPIRED;
    return POPOPX_PAIR_OK;
}

static int pair_ack_build(const popopx_pair_identity *identity, uint8_t caps,
                          const uint8_t node_nonce[POPOPX_PAIR_NONCE_LEN],
                          const uint8_t phone_nonce[POPOPX_PAIR_NONCE_LEN],
                          uint64_t timestamp_ms, uint8_t *out, size_t cap,
                          size_t *out_len)
{
    uint8_t body[PAIR_ACK_BODY_MAX];
    size_t body_len = 0;
    pair_writer w;
    uint8_t sig[64];
    int rc;

    if (!identity || !node_nonce || !phone_nonce || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    if (!pair_identity_valid(identity) || !pair_caps_valid(caps))
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&w, 0, sizeof(w));
    w.buf = body;
    w.cap = sizeof(body);
    pw_bytes(&w, (const uint8_t *)PAIR_ACK_MAGIC, 4u);
    pw_u8(&w, 1u);
    pw_u8(&w, caps);
    pw_u8(&w, (uint8_t)identity->id_len);
    pw_u64(&w, timestamp_ms);
    pw_bytes(&w, node_nonce, POPOPX_PAIR_NONCE_LEN);
    pw_bytes(&w, phone_nonce, POPOPX_PAIR_NONCE_LEN);
    pw_bytes(&w, identity->x25519_public, 32u);
    pw_bytes(&w, identity->ed25519_public, 32u);
    pw_bytes(&w, (const uint8_t *)identity->id, identity->id_len);
    if (w.err) {
        popopx_wipe(body, sizeof(body));
        return POPOPX_PAIR_ERR_BUFFER;
    }
    body_len = w.pos;
    rc = pair_sign(identity, k_ack_domain, body, body_len, sig);
    if (rc != POPOPX_PAIR_OK) {
        popopx_wipe(body, sizeof(body));
        memset(sig, 0, sizeof(sig));
        return rc;
    }
    if (cap < body_len + 64u) {
        popopx_wipe(body, sizeof(body));
        memset(sig, 0, sizeof(sig));
        return POPOPX_PAIR_ERR_BUFFER;
    }
    memcpy(out, body, body_len);
    memcpy(out + body_len, sig, 64u);
    *out_len = body_len + 64u;
    popopx_wipe(body, sizeof(body));
    memset(sig, 0, sizeof(sig));
    return POPOPX_PAIR_OK;
}

int popopx_pair_ack_verify(const uint8_t *packet, size_t len,
                           const popopx_pair_qr *qr,
                           const popopx_pair_hello *hello, uint64_t now_ms)
{
    pair_reader r;
    uint8_t magic[4];
    uint8_t version;
    uint8_t caps;
    uint8_t node_id_len;
    uint64_t timestamp_ms;
    uint8_t node_nonce[POPOPX_PAIR_NONCE_LEN];
    uint8_t phone_nonce[POPOPX_PAIR_NONCE_LEN];
    uint8_t node_x25519[32];
    uint8_t node_ed25519[32];
    uint8_t node_id[POPOPX_PAIR_MAX_ID];
    const uint8_t *sig;
    size_t body_len;
    int rc;

    if (!packet || !qr || !hello)
        return POPOPX_PAIR_ERR_ARG;
    if (len < 111u + 1u + 64u || len > POPOPX_PAIR_PACKET_MAX)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&r, 0, sizeof(r));
    r.buf = packet;
    r.len = len - 64u;
    pr_bytes(&r, magic, 4u);
    version = pr_u8(&r);
    caps = pr_u8(&r);
    node_id_len = pr_u8(&r);
    timestamp_ms = pr_u64(&r);
    pr_bytes(&r, node_nonce, POPOPX_PAIR_NONCE_LEN);
    pr_bytes(&r, phone_nonce, POPOPX_PAIR_NONCE_LEN);
    pr_bytes(&r, node_x25519, 32u);
    pr_bytes(&r, node_ed25519, 32u);
    if (r.err || node_id_len == 0u || node_id_len > POPOPX_PAIR_MAX_ID)
        return POPOPX_PAIR_ERR_FORMAT;
    pr_bytes(&r, node_id, node_id_len);
    if (r.err || r.pos != len - 64u ||
        memcmp(magic, PAIR_ACK_MAGIC, 4u) != 0 || version != 1u ||
        !pair_id_valid((const char *)node_id, node_id_len))
        return POPOPX_PAIR_ERR_FORMAT;
    body_len = len - 64u;
    sig = packet + body_len;
    rc = pair_verify_sig(qr->node_ed25519, k_ack_domain, packet, body_len, sig);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (caps != qr->caps || node_id_len != qr->node_id_len ||
        memcmp(node_id, qr->node_id, qr->node_id_len) != 0 ||
        !popopx_ct_compare(node_x25519, qr->node_x25519, 32u) ||
        !popopx_ct_compare(node_ed25519, qr->node_ed25519, 32u))
        return POPOPX_PAIR_ERR_AUTH;
    if (!popopx_ct_compare(node_nonce, qr->nonce, POPOPX_PAIR_NONCE_LEN) ||
        !popopx_ct_compare(phone_nonce, hello->phone_nonce,
                           POPOPX_PAIR_NONCE_LEN))
        return POPOPX_PAIR_ERR_AUTH;
    if (now_ms < qr->issued_ms || now_ms > qr->expires_ms ||
        timestamp_ms < qr->issued_ms || timestamp_ms > qr->expires_ms)
        return POPOPX_PAIR_ERR_EXPIRED;
    return POPOPX_PAIR_OK;
}

/* ---- Persistent friend store ------------------------------------------- */

static int pair_store_encode(const popopx_pair_store *store, uint8_t *buf,
                             size_t cap, size_t *out_len)
{
    pair_writer w;
    uint8_t tmp[5u + POPOPX_PAIR_MAX_FRIENDS * PAIR_STORE_RECORD_MAX + 4u];
    size_t i;
    uint8_t count = 0;
    uint32_t crc;

    if (!store || !buf || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        const popopx_pair_friend *f = &store->friends[i];
        size_t id_len = 0;
        if (!f->used)
            continue;
        if (!pair_id_valid_str(f->friend_id, &id_len) ||
            id_len != f->friend_id_len ||
            !pair_caps_valid(f->caps) ||
            popopx_ct_is_zero(f->x25519_pub, 32u) != 0 ||
            popopx_ct_is_zero(f->ed25519_pub, 32u) != 0)
            return POPOPX_PAIR_ERR_FORMAT;
        count++;
    }
    memset(&w, 0, sizeof(w));
    w.buf = tmp;
    w.cap = sizeof(tmp);
    pw_bytes(&w, (const uint8_t *)PAIR_STORE_MAGIC, 4u);
    pw_u8(&w, PAIR_STORE_VERSION);
    pw_u8(&w, count);
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        const popopx_pair_friend *f = &store->friends[i];
        size_t id_len = 0;
        if (!f->used)
            continue;
        (void)pair_id_valid_str(f->friend_id, &id_len);
        pw_u8(&w, (uint8_t)id_len);
        pw_bytes(&w, (const uint8_t *)f->friend_id, id_len);
        pw_bytes(&w, f->x25519_pub, 32u);
        pw_bytes(&w, f->ed25519_pub, 32u);
        pw_u8(&w, f->caps);
        pw_u64(&w, f->paired_at_ms);
    }
    if (w.err)
        return POPOPX_PAIR_ERR_BUFFER;
    crc = pair_crc32(tmp, w.pos);
    pw_u32(&w, crc);
    if (w.err)
        return POPOPX_PAIR_ERR_BUFFER;
    if (cap < w.pos)
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(buf, tmp, w.pos);
    *out_len = w.pos;
    return POPOPX_PAIR_OK;
}

static int pair_store_decode(const uint8_t *buf, size_t len,
                             popopx_pair_friend out[POPOPX_PAIR_MAX_FRIENDS])
{
    pair_reader r;
    uint8_t magic[4];
    uint8_t version;
    uint8_t count;
    uint32_t crc_stored;
    uint32_t crc_calc;
    size_t i;
    popopx_pair_friend tmp[POPOPX_PAIR_MAX_FRIENDS];

    if (!buf || !out)
        return POPOPX_PAIR_ERR_ARG;
    memset(out, 0, sizeof(popopx_pair_friend) *
                        POPOPX_PAIR_MAX_FRIENDS);
    if (len < 4u + 1u + 1u + 4u ||
        len > 5u + POPOPX_PAIR_MAX_FRIENDS * PAIR_STORE_RECORD_MAX + 4u)
        return POPOPX_PAIR_ERR_FORMAT;
    crc_stored = ((uint32_t)buf[len - 4u] << 24) |
                 ((uint32_t)buf[len - 3u] << 16) |
                 ((uint32_t)buf[len - 2u] << 8) | (uint32_t)buf[len - 1u];
    crc_calc = pair_crc32(buf, len - 4u);
    if (crc_stored != crc_calc)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&r, 0, sizeof(r));
    r.buf = buf;
    r.len = len - 4u;
    pr_bytes(&r, magic, 4u);
    version = pr_u8(&r);
    count = pr_u8(&r);
    if (r.err || memcmp(magic, PAIR_STORE_MAGIC, 4u) != 0 ||
        version != PAIR_STORE_VERSION ||
        count > (uint8_t)POPOPX_PAIR_MAX_FRIENDS)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(tmp, 0, sizeof(tmp));
    for (i = 0; i < (size_t)count; i++) {
        uint8_t id_len = pr_u8(&r);
        uint8_t id_buf[POPOPX_PAIR_MAX_ID];
        popopx_pair_friend *f = &tmp[i];
        const popopx_pair_friend *dup = NULL;
        size_t j;
        if (r.err || id_len == 0u || id_len > POPOPX_PAIR_MAX_ID) {
            popopx_wipe(tmp, sizeof(tmp));
            return POPOPX_PAIR_ERR_FORMAT;
        }
        pr_bytes(&r, id_buf, (size_t)id_len);
        pr_bytes(&r, f->x25519_pub, 32u);
        pr_bytes(&r, f->ed25519_pub, 32u);
        f->caps = pr_u8(&r);
        f->paired_at_ms = pr_u64(&r);
        if (r.err || !pair_id_valid((const char *)id_buf, (size_t)id_len) ||
            !pair_caps_valid(f->caps) ||
            popopx_ct_is_zero(f->x25519_pub, 32u) != 0 ||
            popopx_ct_is_zero(f->ed25519_pub, 32u) != 0) {
            popopx_wipe(tmp, sizeof(tmp));
            return POPOPX_PAIR_ERR_FORMAT;
        }
        for (j = 0; j < i; j++) {
            if (tmp[j].friend_id_len == (size_t)id_len &&
                memcmp(tmp[j].friend_id, id_buf, (size_t)id_len) == 0) {
                dup = &tmp[j];
                break;
            }
        }
        if (dup) {
            popopx_wipe(tmp, sizeof(tmp));
            return POPOPX_PAIR_ERR_FORMAT;
        }
        f->used = 1u;
        f->friend_id_len = (size_t)id_len;
        memcpy(f->friend_id, id_buf, (size_t)id_len);
        f->friend_id[f->friend_id_len] = '\0';
    }
    if (r.err || r.pos != len - 4u) {
        popopx_wipe(tmp, sizeof(tmp));
        return POPOPX_PAIR_ERR_FORMAT;
    }
    memcpy(out, tmp, sizeof(tmp));
    popopx_wipe(tmp, sizeof(tmp));
    return POPOPX_PAIR_OK;
}

void popopx_pair_store_init(popopx_pair_store *store,
                            const popopx_pair_identity *identity)
{
    if (!store)
        return;
    memset(store, 0, sizeof(*store));
    if (identity)
        memcpy(&store->identity, identity, sizeof(store->identity));
}

int popopx_pair_store_load(popopx_pair_store *store, const popopx_hal *hal)
{
    uint8_t buf[5u + POPOPX_PAIR_MAX_FRIENDS * PAIR_STORE_RECORD_MAX + 4u];
    size_t len = 0;
    popopx_pair_friend friends[POPOPX_PAIR_MAX_FRIENDS];
    int rc;

    if (!store || !hal)
        return POPOPX_PAIR_ERR_ARG;
    rc = popopx_hal_storage_read(hal, POPOPX_PAIR_STORE_KEY, buf,
                                 sizeof(buf), &len);
    if (rc == POPOPX_HAL_ERR_NOT_FOUND) {
        memset(store->friends, 0, sizeof(store->friends));
        store->has_pending = 0;
        memset(&store->pending_qr, 0, sizeof(store->pending_qr));
        return POPOPX_PAIR_ERR_NOT_FOUND;
    }
    if (rc != POPOPX_HAL_OK)
        return POPOPX_PAIR_ERR_STORAGE;
    if (len > sizeof(buf))
        return POPOPX_PAIR_ERR_FORMAT;
    rc = pair_store_decode(buf, len, friends);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    memcpy(store->friends, friends, sizeof(store->friends));
    memset(&store->pending_qr, 0, sizeof(store->pending_qr));
    store->has_pending = 0;
    popopx_wipe(friends, sizeof(friends));
    return POPOPX_PAIR_OK;
}

int popopx_pair_store_save(const popopx_pair_store *store,
                           const popopx_hal *hal)
{
    uint8_t buf[5u + POPOPX_PAIR_MAX_FRIENDS * PAIR_STORE_RECORD_MAX + 4u];
    size_t len = 0;
    int rc;

    if (!store || !hal)
        return POPOPX_PAIR_ERR_ARG;
    rc = pair_store_encode(store, buf, sizeof(buf), &len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    rc = popopx_hal_storage_write(hal, POPOPX_PAIR_STORE_KEY, buf, len);
    return rc == POPOPX_HAL_OK ? POPOPX_PAIR_OK : POPOPX_PAIR_ERR_STORAGE;
}

int popopx_pair_store_begin(popopx_pair_store *store, uint8_t caps,
                            uint32_t code, uint64_t now_ms, uint64_t ttl_ms,
                            popopx_pair_qr *out_qr, char *out_uri,
                            size_t uri_cap, size_t *out_uri_len)
{
    int rc;

    if (!store)
        return POPOPX_PAIR_ERR_ARG;
    if (out_uri_len)
        *out_uri_len = 0;
    rc = popopx_pair_qr_create(&store->identity, caps, code, now_ms, ttl_ms,
                               &store->pending_qr);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    store->has_pending = 1;
    if (out_qr)
        *out_qr = store->pending_qr;
    if (out_uri) {
        rc = popopx_pair_qr_uri(&store->pending_qr, out_uri, uri_cap,
                                out_uri_len);
        if (rc != POPOPX_PAIR_OK) {
            store->has_pending = 0;
            memset(&store->pending_qr, 0, sizeof(store->pending_qr));
            return rc;
        }
    }
    return POPOPX_PAIR_OK;
}

const popopx_pair_friend *popopx_pair_store_find_friend(
    const popopx_pair_store *store, const char *friend_id)
{
    size_t id_len = 0;
    size_t i;

    if (!store || !pair_id_valid_str(friend_id, &id_len))
        return NULL;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        const popopx_pair_friend *f = &store->friends[i];
        if (f->used && f->friend_id_len == id_len &&
            memcmp(f->friend_id, friend_id, id_len) == 0)
            return f;
    }
    return NULL;
}

const popopx_pair_friend *popopx_pair_store_find_friend_by_x25519(
    const popopx_pair_store *store, const uint8_t x25519_pub[32])
{
    size_t i;

    if (!store || !x25519_pub)
        return NULL;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        const popopx_pair_friend *f = &store->friends[i];
        if (f->used &&
            popopx_ct_compare(f->x25519_pub, x25519_pub, 32u))
            return f;
    }
    return NULL;
}

int popopx_pair_store_accept_hello(
    popopx_pair_store *store, const popopx_hal *hal, const uint8_t *packet,
    size_t packet_len, uint64_t now_ms, uint8_t *out_ack, size_t ack_cap,
    size_t *out_ack_len, char out_friend_id[POPOPX_PAIR_MAX_ID + 1u])
{
    popopx_pair_hello hello;
    popopx_pair_qr qr_backup;
    popopx_pair_friend friend_backup;
    size_t slot = POPOPX_PAIR_MAX_FRIENDS;
    size_t i;
    size_t ack_len = 0;
    int was_pending;
    int rc;

    if (!store || !hal || !packet || !out_ack || !out_ack_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_ack_len = 0;
    if (!store->has_pending)
        return POPOPX_PAIR_ERR_STATE;
    rc = popopx_pair_hello_parse(packet, packet_len, &hello);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    rc = popopx_pair_hello_verify(&hello, &store->pending_qr, now_ms);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        popopx_pair_friend *f = &store->friends[i];
        if (f->used && f->friend_id_len == hello.phone_id_len &&
            memcmp(f->friend_id, hello.phone_id, hello.phone_id_len) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == POPOPX_PAIR_MAX_FRIENDS) {
        for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
            if (!store->friends[i].used) {
                slot = i;
                break;
            }
        }
    }
    if (slot == POPOPX_PAIR_MAX_FRIENDS)
        return POPOPX_PAIR_ERR_FULL;
    memset(&friend_backup, 0, sizeof(friend_backup));
    memcpy(&friend_backup, &store->friends[slot], sizeof(friend_backup));
    rc = pair_ack_build(&store->identity, store->pending_qr.caps,
                        store->pending_qr.nonce, hello.phone_nonce, now_ms,
                        out_ack, ack_cap, &ack_len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    was_pending = store->has_pending;
    qr_backup = store->pending_qr;
    memset(&store->friends[slot], 0, sizeof(store->friends[slot]));
    store->friends[slot].used = 1u;
    store->friends[slot].friend_id_len = hello.phone_id_len;
    memcpy(store->friends[slot].friend_id, hello.phone_id,
           hello.phone_id_len);
    store->friends[slot].friend_id[hello.phone_id_len] = '\0';
    memcpy(store->friends[slot].x25519_pub, hello.phone_x25519, 32u);
    memcpy(store->friends[slot].ed25519_pub, hello.phone_ed25519, 32u);
    store->friends[slot].caps = store->pending_qr.caps;
    store->friends[slot].paired_at_ms = now_ms;
    store->has_pending = 0;
    memset(&store->pending_qr, 0, sizeof(store->pending_qr));
    rc = popopx_pair_store_save(store, hal);
    if (rc != POPOPX_PAIR_OK) {
        memset(&store->friends[slot], 0, sizeof(store->friends[slot]));
        memcpy(&store->friends[slot], &friend_backup, sizeof(friend_backup));
        store->has_pending = was_pending;
        store->pending_qr = qr_backup;
        memset(out_ack, 0, ack_len);
        return rc;
    }
    memset(&store->pending_qr, 0, sizeof(store->pending_qr));
    if (out_friend_id) {
        memcpy(out_friend_id, hello.phone_id, hello.phone_id_len);
        out_friend_id[hello.phone_id_len] = '\0';
    }
    *out_ack_len = ack_len;
    memset(&hello, 0, sizeof(hello));
    memset(&friend_backup, 0, sizeof(friend_backup));
    memset(&qr_backup, 0, sizeof(qr_backup));
    return POPOPX_PAIR_OK;
}

int popopx_pair_store_remove_friend(popopx_pair_store *store,
                                    const popopx_hal *hal,
                                    const char *friend_id)
{
    size_t id_len = 0;
    size_t i;
    popopx_pair_friend backup;
    int rc;

    if (!store || !hal || !pair_id_valid_str(friend_id, &id_len))
        return POPOPX_PAIR_ERR_ARG;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        popopx_pair_friend *f = &store->friends[i];
        if (f->used && f->friend_id_len == id_len &&
            memcmp(f->friend_id, friend_id, id_len) == 0)
            break;
    }
    if (i == POPOPX_PAIR_MAX_FRIENDS)
        return POPOPX_PAIR_ERR_NOT_FOUND;
    memcpy(&backup, &store->friends[i], sizeof(backup));
    memset(&store->friends[i], 0, sizeof(store->friends[i]));
    rc = popopx_pair_store_save(store, hal);
    if (rc != POPOPX_PAIR_OK) {
        memcpy(&store->friends[i], &backup, sizeof(backup));
        memset(&backup, 0, sizeof(backup));
        return rc;
    }
    memset(&backup, 0, sizeof(backup));
    return POPOPX_PAIR_OK;
}

/* ---- Encrypted friend channel ----------------------------------------- */

static int pair_hkdf(uint8_t out[32], const uint8_t shared[32],
                     const uint8_t *info, size_t info_len)
{
    uint8_t zero[32];
    uint8_t prk[32];
    uint8_t msg[160];

    if (!out || !shared || !info || info_len + 1u > sizeof(msg))
        return POPOPX_PAIR_ERR_ARG;
    memset(zero, 0, sizeof(zero));
    popopx_hmac_sha256(prk, zero, sizeof(zero), shared, 32u);
    memcpy(msg, info, info_len);
    msg[info_len] = 0x01u;
    popopx_hmac_sha256(out, prk, sizeof(prk), msg, info_len + 1u);
    popopx_wipe(zero, sizeof(zero));
    popopx_wipe(prk, sizeof(prk));
    popopx_wipe(msg, sizeof(msg));
    return POPOPX_PAIR_OK;
}

static size_t pair_channel_aad(uint8_t kind, const uint8_t sender_pub[32],
                               const uint8_t recipient_pub[32],
                               uint8_t out[128])
{
    size_t dom_len = sizeof(k_channel_domain) - 1u;
    memcpy(out, k_channel_domain, dom_len);
    out[dom_len] = 0x00u;
    out[dom_len + 1u] = kind;
    memcpy(out + dom_len + 2u, sender_pub, 32u);
    memcpy(out + dom_len + 2u + 32u, recipient_pub, 32u);
    return dom_len + 2u + 64u;
}

int popopx_pair_channel_seal(const uint8_t sender_private[32],
                             const uint8_t recipient_public[32],
                             uint8_t kind, const uint8_t *plaintext,
                             size_t plaintext_len, uint8_t *out, size_t cap,
                             size_t *out_len)
{
    uint8_t sender_pub[32];
    uint8_t shared[32];
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[128];
    size_t aad_len;
    size_t cipher_off = 1u + 32u + 12u;
    size_t total;
    int rc = POPOPX_PAIR_ERR_CRYPTO;

    if (!sender_private || !recipient_public || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    if (kind == 0u || (plaintext_len > 0u && !plaintext))
        return POPOPX_PAIR_ERR_FORMAT;
    if (plaintext_len > POPOPX_PAIR_CHANNEL_MAX_PLAINTEXT)
        return POPOPX_PAIR_ERR_BUFFER;
    total = POPOPX_PAIR_CHANNEL_OVERHEAD + plaintext_len;
    if (cap < total)
        return POPOPX_PAIR_ERR_BUFFER;
    memset(sender_pub, 0, sizeof(sender_pub));
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(nonce, 0, sizeof(nonce));
    memset(aad, 0, sizeof(aad));
    if (popopx_ct_is_zero(sender_private, 32u) != 0 ||
        popopx_ct_is_zero(recipient_public, 32u) != 0)
        return POPOPX_PAIR_ERR_ARG;
    if (popopx_x25519(sender_pub, sender_private, k_x25519_basepoint) !=
        POPOPX_OK)
        goto out;
    if (popopx_x25519(shared, sender_private, recipient_public) != POPOPX_OK) {
        rc = POPOPX_PAIR_ERR_AUTH;
        goto out;
    }
    aad_len = pair_channel_aad(kind, sender_pub, recipient_public, aad);
    if (pair_hkdf(key, shared, aad, aad_len) != POPOPX_PAIR_OK)
        goto out;
    if (popopx_random(nonce, sizeof(nonce)) != POPOPX_OK)
        goto out;
    out[0] = POPOPX_PAIR_CHANNEL_VERSION;
    memcpy(out + 1u, sender_pub, 32u);
    memcpy(out + 33u, nonce, 12u);
    if (popopx_aead_encrypt(key, nonce, aad, aad_len, plaintext,
                            plaintext_len, out + cipher_off,
                            out + cipher_off + plaintext_len) != POPOPX_OK)
        goto out;
    *out_len = total;
    rc = POPOPX_PAIR_OK;

out:
    popopx_wipe(sender_pub, sizeof(sender_pub));
    popopx_wipe(shared, sizeof(shared));
    popopx_wipe(key, sizeof(key));
    popopx_wipe(nonce, sizeof(nonce));
    popopx_wipe(aad, sizeof(aad));
    if (rc != POPOPX_PAIR_OK)
        memset(out, 0, total);
    return rc;
}

int popopx_pair_channel_open(const uint8_t recipient_private[32], uint8_t kind,
                             const uint8_t *blob, size_t blob_len,
                             uint8_t sender_public_out[32], uint8_t *out,
                             size_t cap, size_t *out_len)
{
    uint8_t recipient_pub[32];
    uint8_t shared[32];
    uint8_t key[32];
    uint8_t aad[128];
    uint8_t nonce[12];
    const uint8_t *sender_pub;
    const uint8_t *cipher;
    const uint8_t *tag;
    size_t aad_len;
    size_t cipher_len;
    size_t cipher_off = 45u;
    int rc = POPOPX_PAIR_ERR_CRYPTO;

    if (!recipient_private || !blob || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    if (kind == 0u || blob_len < POPOPX_PAIR_CHANNEL_OVERHEAD ||
        blob_len > POPOPX_PAIR_CHANNEL_OVERHEAD +
                       POPOPX_PAIR_CHANNEL_MAX_PLAINTEXT)
        return POPOPX_PAIR_ERR_FORMAT;
    if (blob[0] != POPOPX_PAIR_CHANNEL_VERSION ||
        popopx_ct_is_zero(recipient_private, 32u) != 0)
        return POPOPX_PAIR_ERR_FORMAT;
    sender_pub = blob + 1u;
    if (popopx_ct_is_zero(sender_pub, 32u) != 0)
        return POPOPX_PAIR_ERR_FORMAT;
    cipher_len = blob_len - POPOPX_PAIR_CHANNEL_OVERHEAD;
    if (cap < cipher_len)
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(nonce, blob + 33u, 12u);
    cipher = blob + cipher_off;
    tag = cipher + cipher_len;
    memset(recipient_pub, 0, sizeof(recipient_pub));
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(aad, 0, sizeof(aad));
    if (popopx_x25519(recipient_pub, recipient_private, k_x25519_basepoint) !=
        POPOPX_OK)
        goto out;
    if (popopx_x25519(shared, recipient_private, sender_pub) != POPOPX_OK) {
        rc = POPOPX_PAIR_ERR_AUTH;
        goto out;
    }
    aad_len = pair_channel_aad(kind, sender_pub, recipient_pub, aad);
    if (pair_hkdf(key, shared, aad, aad_len) != POPOPX_PAIR_OK)
        goto out;
    if (popopx_aead_decrypt(key, nonce, aad, aad_len, cipher, cipher_len, tag,
                            out) != POPOPX_OK) {
        rc = POPOPX_PAIR_ERR_AUTH;
        goto out;
    }
    if (sender_public_out)
        memcpy(sender_public_out, sender_pub, 32u);
    *out_len = cipher_len;
    rc = POPOPX_PAIR_OK;

out:
    popopx_wipe(recipient_pub, sizeof(recipient_pub));
    popopx_wipe(shared, sizeof(shared));
    popopx_wipe(key, sizeof(key));
    popopx_wipe(aad, sizeof(aad));
    popopx_wipe(nonce, sizeof(nonce));
    if (rc != POPOPX_PAIR_OK) {
        *out_len = 0;
        if (cap >= cipher_len)
            popopx_wipe(out, cipher_len);
    }
    return rc;
}

int popopx_pair_channel_open_for_node(
    const popopx_pair_store *store, uint8_t kind, const uint8_t *blob,
    size_t blob_len, char out_friend_id[POPOPX_PAIR_MAX_ID + 1u], uint8_t *out,
    size_t cap, size_t *out_len)
{
    const popopx_pair_friend *friend_entry;
    int rc;

    if (!store || !blob || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    if (blob_len < POPOPX_PAIR_CHANNEL_OVERHEAD ||
        blob_len > POPOPX_PAIR_CHANNEL_OVERHEAD +
                       POPOPX_PAIR_CHANNEL_MAX_PLAINTEXT)
        return POPOPX_PAIR_ERR_FORMAT;
    if (blob[0] != POPOPX_PAIR_CHANNEL_VERSION ||
        popopx_ct_is_zero(blob + 1u, 32u) != 0)
        return POPOPX_PAIR_ERR_FORMAT;
    friend_entry = popopx_pair_store_find_friend_by_x25519(store, blob + 1u);
    if (!friend_entry)
        return POPOPX_PAIR_ERR_UNPAIRED;
    rc = popopx_pair_channel_open(store->identity.x25519_private, kind, blob,
                                  blob_len, NULL, out, cap, out_len);
    if (rc != POPOPX_PAIR_OK)
        return rc;
    if (out_friend_id) {
        memcpy(out_friend_id, friend_entry->friend_id,
               friend_entry->friend_id_len);
        out_friend_id[friend_entry->friend_id_len] = '\0';
    }
    return POPOPX_PAIR_OK;
}

int popopx_pair_channel_seal_node(const popopx_pair_store *store,
                                  const char *friend_id, uint8_t kind,
                                  const uint8_t *plaintext,
                                  size_t plaintext_len, uint8_t *out,
                                  size_t cap, size_t *out_len)
{
    const popopx_pair_friend *friend_entry;

    if (!store || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    friend_entry = popopx_pair_store_find_friend(store, friend_id);
    if (!friend_entry)
        return POPOPX_PAIR_ERR_NOT_FOUND;
    return popopx_pair_channel_seal(store->identity.x25519_private,
                                    friend_entry->x25519_pub, kind, plaintext,
                                    plaintext_len, out, cap, out_len);
}

/* ---- Provisioning ------------------------------------------------------ */

static int pair_map_vault_rc(int rc)
{
    switch (rc) {
    case POPOPX_VAULT_OK:
        return POPOPX_PAIR_OK;
    case POPOPX_VAULT_ERR_ARG:
    case POPOPX_VAULT_ERR_FORMAT:
    case POPOPX_VAULT_ERR_BUFFER:
        return POPOPX_PAIR_ERR_FORMAT;
    case POPOPX_VAULT_ERR_AUTH:
        return POPOPX_PAIR_ERR_AUTH;
    case POPOPX_VAULT_ERR_IO:
    case POPOPX_VAULT_ERR_NOT_FOUND:
        return POPOPX_PAIR_ERR_STORAGE;
    default:
        return POPOPX_PAIR_ERR_CRYPTO;
    }
}

static int pair_cstr_ok(const char *s, size_t max_len)
{
    size_t len = 0;
    return pair_cstr_len(s, max_len, &len) != 0;
}

int popopx_pair_provision_encode(const popopx_pair_provision *prov,
                                 uint8_t *out, size_t cap, size_t *out_len)
{
    pair_writer w;
    uint8_t flags = 0;
    int use_smp;
    int use_xftp;
    size_t host_len = 0;
    size_t relay_len = 0;

    if (!prov || !out || !out_len)
        return POPOPX_PAIR_ERR_ARG;
    *out_len = 0;
    use_smp = prov->has_smp != 0u;
    use_xftp = prov->has_xftp != 0u;
    if (!use_smp && !use_xftp)
        return POPOPX_PAIR_ERR_FORMAT;
    if (use_smp) {
        if (popopx_ct_is_zero(prov->smp.recipient_key, 32u) != 0 ||
            !pair_cstr_len(prov->smp.host, POPOPX_VAULT_SMP_HOST_MAX,
                           &host_len) ||
            host_len == 0u ||
            !pair_cstr_len(prov->smp.relay_address, POPOPX_VAULT_RELAY_MAX,
                           &relay_len) ||
            relay_len == 0u ||
            !pair_cstr_ok(prov->smp.queue_id, POPOPX_VAULT_QUEUE_MAX) ||
            !pair_cstr_ok(prov->smp.recipient_fp,
                          POPOPX_VAULT_RECIPIENT_FP_MAX))
            return POPOPX_PAIR_ERR_FORMAT;
        flags |= 0x01u;
    }
    if (use_xftp) {
        if (popopx_ct_is_zero(prov->xftp.recipient_key, 32u) != 0 ||
            !pair_cstr_len(prov->xftp.relay_address, POPOPX_VAULT_RELAY_MAX,
                           &relay_len) ||
            relay_len == 0u ||
            !pair_cstr_ok(prov->xftp.queue_id, POPOPX_VAULT_QUEUE_MAX))
            return POPOPX_PAIR_ERR_FORMAT;
        flags |= 0x02u;
    }
    memset(&w, 0, sizeof(w));
    w.buf = out;
    w.cap = cap;
    pw_bytes(&w, (const uint8_t *)PAIR_PROVISION_MAGIC, 4u);
    pw_u8(&w, 1u);
    pw_u8(&w, flags);
    if (use_smp) {
        pw_u16(&w, prov->smp.port);
        pw_cstr(&w, prov->smp.host, POPOPX_VAULT_SMP_HOST_MAX);
        pw_cstr(&w, prov->smp.relay_address, POPOPX_VAULT_RELAY_MAX);
        pw_cstr(&w, prov->smp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        pw_cstr(&w, prov->smp.recipient_fp, POPOPX_VAULT_RECIPIENT_FP_MAX);
        pw_bytes(&w, prov->smp.recipient_key, 32u);
    }
    if (use_xftp) {
        pw_cstr(&w, prov->xftp.relay_address, POPOPX_VAULT_RELAY_MAX);
        pw_cstr(&w, prov->xftp.queue_id, POPOPX_VAULT_QUEUE_MAX);
        pw_bytes(&w, prov->xftp.recipient_key, 32u);
    }
    if (w.err || w.pos > POPOPX_PAIR_PROVISION_MAX)
        return POPOPX_PAIR_ERR_BUFFER;
    *out_len = w.pos;
    return POPOPX_PAIR_OK;
}

int popopx_pair_provision_decode(const uint8_t *in, size_t len,
                                 popopx_pair_provision *out)
{
    pair_reader r;
    uint8_t magic[4];
    uint8_t version;
    uint8_t flags;
    int rc = POPOPX_PAIR_ERR_FORMAT;

    if (!in || !out)
        return POPOPX_PAIR_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (len < 6u || len > POPOPX_PAIR_PROVISION_MAX)
        return POPOPX_PAIR_ERR_FORMAT;
    memset(&r, 0, sizeof(r));
    r.buf = in;
    r.len = len;
    pr_bytes(&r, magic, 4u);
    version = pr_u8(&r);
    flags = pr_u8(&r);
    if (r.err || memcmp(magic, PAIR_PROVISION_MAGIC, 4u) != 0 ||
        version != 1u || flags == 0u || (flags & (uint8_t)~0x03u) != 0u)
        goto fail;
    if ((flags & 0x01u) != 0u) {
        popopx_vault_smp_config *smp = &out->smp;
        smp->present = 1u;
        out->has_smp = 1u;
        smp->port = pr_u16(&r);
        pr_cstr(&r, smp->host, POPOPX_VAULT_SMP_HOST_MAX);
        pr_cstr(&r, smp->relay_address, POPOPX_VAULT_RELAY_MAX);
        pr_cstr(&r, smp->queue_id, POPOPX_VAULT_QUEUE_MAX);
        pr_cstr(&r, smp->recipient_fp, POPOPX_VAULT_RECIPIENT_FP_MAX);
        pr_bytes(&r, smp->recipient_key, 32u);
        if (r.err || smp->host[0] == '\0' ||
            smp->relay_address[0] == '\0' ||
            popopx_ct_is_zero(smp->recipient_key, 32u) != 0)
            goto fail;
    }
    if ((flags & 0x02u) != 0u) {
        popopx_vault_xftp_config *xftp = &out->xftp;
        xftp->present = 1u;
        out->has_xftp = 1u;
        pr_cstr(&r, xftp->relay_address, POPOPX_VAULT_RELAY_MAX);
        pr_cstr(&r, xftp->queue_id, POPOPX_VAULT_QUEUE_MAX);
        pr_bytes(&r, xftp->recipient_key, 32u);
        if (r.err || xftp->relay_address[0] == '\0' ||
            popopx_ct_is_zero(xftp->recipient_key, 32u) != 0)
            goto fail;
    }
    if (r.err || r.pos != len)
        goto fail;
    return POPOPX_PAIR_OK;

fail:
    popopx_pair_provision_wipe(out);
    return rc;
}

void popopx_pair_provision_wipe(popopx_pair_provision *prov)
{
    if (prov)
        popopx_wipe(prov, sizeof(*prov));
}

int popopx_pair_provision_apply(const popopx_pair_provision *prov,
                                popopx_vault *vault)
{
    popopx_vault_record *old_record;
    int rc;
    int map_rc;

    if (!prov || !vault)
        return POPOPX_PAIR_ERR_ARG;
    if (!prov->has_smp && !prov->has_xftp)
        return POPOPX_PAIR_ERR_FORMAT;
    old_record = (popopx_vault_record *)malloc(sizeof(*old_record));
    if (!old_record)
        return POPOPX_PAIR_ERR_BUFFER;
    memcpy(old_record, &vault->record, sizeof(*old_record));
    if (prov->has_smp) {
        popopx_vault_smp_config smp = prov->smp;
        smp.present = 1u;
        rc = popopx_vault_set_smp(&vault->record, &smp);
        popopx_wipe(&smp, sizeof(smp));
        if (rc != POPOPX_VAULT_OK) {
            map_rc = pair_map_vault_rc(rc);
            vault->record = *old_record;
            popopx_vault_record_wipe(old_record);
            free(old_record);
            return map_rc;
        }
    }
    if (prov->has_xftp) {
        popopx_vault_xftp_config xftp = prov->xftp;
        xftp.present = 1u;
        rc = popopx_vault_set_xftp(&vault->record, &xftp);
        popopx_wipe(&xftp, sizeof(xftp));
        if (rc != POPOPX_VAULT_OK) {
            map_rc = pair_map_vault_rc(rc);
            vault->record = *old_record;
            popopx_vault_record_wipe(old_record);
            free(old_record);
            return map_rc;
        }
    }
    rc = popopx_vault_save(vault);
    if (rc != POPOPX_VAULT_OK) {
        map_rc = pair_map_vault_rc(rc);
        vault->record = *old_record;
        popopx_vault_record_wipe(old_record);
        free(old_record);
        return map_rc;
    }
    popopx_vault_record_wipe(old_record);
    free(old_record);
    return POPOPX_PAIR_OK;
}

int popopx_pair_receive_provision(const popopx_pair_store *store,
                                  const uint8_t *blob, size_t blob_len,
                                  popopx_vault *vault,
                                  char out_friend_id[POPOPX_PAIR_MAX_ID + 1u])
{
    uint8_t *plain;
    popopx_pair_provision *prov;
    size_t plain_len = 0;
    char friend_id[POPOPX_PAIR_MAX_ID + 1u];
    int rc;

    if (!store || !blob || !vault)
        return POPOPX_PAIR_ERR_ARG;
    plain = (uint8_t *)calloc(1u, POPOPX_PAIR_PROVISION_MAX);
    if (!plain)
        return POPOPX_PAIR_ERR_BUFFER;
    prov = (popopx_pair_provision *)calloc(1u, sizeof(*prov));
    if (!prov) {
        popopx_wipe(plain, POPOPX_PAIR_PROVISION_MAX);
        free(plain);
        return POPOPX_PAIR_ERR_BUFFER;
    }
    memset(friend_id, 0, sizeof(friend_id));
    rc = popopx_pair_channel_open_for_node(
        store, POPOPX_PAIR_CHANNEL_PROVISION, blob, blob_len, friend_id, plain,
        POPOPX_PAIR_PROVISION_MAX, &plain_len);
    if (rc != POPOPX_PAIR_OK) {
        popopx_wipe(plain, POPOPX_PAIR_PROVISION_MAX);
        popopx_wipe(prov, sizeof(*prov));
        free(prov);
        free(plain);
        popopx_wipe(friend_id, sizeof(friend_id));
        return rc;
    }
    rc = popopx_pair_provision_decode(plain, plain_len, prov);
    popopx_wipe(plain, POPOPX_PAIR_PROVISION_MAX);
    free(plain);
    if (rc != POPOPX_PAIR_OK) {
        popopx_pair_provision_wipe(prov);
        free(prov);
        popopx_wipe(friend_id, sizeof(friend_id));
        return rc;
    }
    rc = popopx_pair_provision_apply(prov, vault);
    popopx_pair_provision_wipe(prov);
    free(prov);
    if (rc == POPOPX_PAIR_OK && out_friend_id) {
        memcpy(out_friend_id, friend_id, sizeof(friend_id));
    }
    popopx_wipe(friend_id, sizeof(friend_id));
    return rc;
}

/*
 * Offer interoperability vector corpus generator.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 *
 * Builds the Mobile Profile v0.3 Offer corpus from the production core:
 * every positive vector is produced by popopx_pair_offer_create() +
 * popopx_pair_offer_uri(), and every executable vector's expected core
 * return code is asserted against a live core execution before anything
 * is written. Writes offer-vectors.json and manifest.json next to this
 * source. Output is byte-identical across runs (deterministic keys).
 *
 * Usage: offer_vector_gen <out_dir> <embedded_commit_sha>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx/pecs_crypto.h"
#include "popopx/pecs_identity.h"
#include "popopx/pecs_pairing.h"
#include "popopx/secure_storage.h"

#define GEN_NAME "embedded-offer-vector-generator"
#define GEN_VERSION "1.0.0"
#define MAX_VECTORS 64
#define MAX_RAW 1024

typedef struct {
    const char *id;
    const char *category;
    const char *layer;
    int executable;
    int64_t now_s;
    uint8_t raw[MAX_RAW];
    size_t raw_len;
    int expect_rc;
    const char *expect_parse;
    const char *expect_decode;
    const char *expect_signature;
    const char *expect_expiry;
    const char *expect_binding;
    const char *expect_final;
    const char *expect_error;
    const char *desc;
    int has_identity;
    uint8_t peer_pub[PECS_ED25519_PUB_LEN];
    uint8_t pairing_id[32];
    uint8_t nonce_hash[32];
} vector_t;

static vector_t g_vec[MAX_VECTORS];
static size_t g_count;
static char g_commit[41];
static uint8_t g_trusted_pub[PECS_ED25519_PUB_LEN];

static void die(const char *msg)
{
    fprintf(stderr, "offer_vector_gen: %s\n", msg);
    exit(1);
}

static void check_rc(int rc, const char *what)
{
    if (rc != POPOPX_OK) {
        fprintf(stderr, "offer_vector_gen: %s rc=%d\n", what, rc);
        exit(1);
    }
}

static const char *rc_name(int rc)
{
    switch (rc) {
    case POPOPX_OK: return "POPOPX_OK";
    case POPOPX_ERR_ARG: return "POPOPX_ERR_ARG";
    case POPOPX_ERR_STATE: return "POPOPX_ERR_STATE";
    case POPOPX_ERR_AUTH: return "POPOPX_ERR_AUTH";
    case POPOPX_ERR_REPLAY: return "POPOPX_ERR_REPLAY";
    case POPOPX_ERR_BUFFER: return "POPOPX_ERR_BUFFER";
    case POPOPX_ERR_CRYPTO: return "POPOPX_ERR_CRYPTO";
    case POPOPX_ERR_TIME: return "POPOPX_ERR_TIME";
    case POPOPX_ERR_NOTFOUND: return "POPOPX_ERR_NOTFOUND";
    case POPOPX_ERR_TTL: return "POPOPX_ERR_TTL";
    case POPOPX_ERR_FULL: return "POPOPX_ERR_FULL";
    case POPOPX_ERR_EMPTY: return "POPOPX_ERR_EMPTY";
    case POPOPX_ERR_CREDENTIAL: return "POPOPX_ERR_CREDENTIAL";
    case POPOPX_ERR_BINDING: return "POPOPX_ERR_BINDING";
    case POPOPX_ERR_WAIT: return "POPOPX_ERR_WAIT";
    case POPOPX_ERR_VERSION: return "POPOPX_ERR_VERSION";
    case POPOPX_ERR_ERASED: return "POPOPX_ERR_ERASED";
    case POPOPX_ERR_TIMEOUT: return "POPOPX_ERR_TIMEOUT";
    case POPOPX_ERR_CORRUPT: return "POPOPX_ERR_CORRUPT";
    case POPOPX_ERR_IO: return "POPOPX_ERR_IO";
    default: return "UNKNOWN";
    }
}

static void hex_str(const uint8_t *b, size_t n, char *out)
{
    size_t i;
    static const char digits[] = "0123456789abcdef";

    for (i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static void sha_hex(const void *buf, size_t len, char out[65])
{
    uint8_t digest[32];

    popopx_sha256(digest, (const uint8_t *)buf, len);
    hex_str(digest, sizeof(digest), out);
}

/* ---- generator-side base64url encoding for crafted payloads ---------- */
static const char gen_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static size_t gen_b64url(const uint8_t *in, size_t len, char *out)
{
    size_t i = 0, o = 0;

    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];

        out[o++] = gen_b64[(v >> 18) & 0x3f];
        out[o++] = gen_b64[(v >> 12) & 0x3f];
        out[o++] = gen_b64[(v >> 6) & 0x3f];
        out[o++] = gen_b64[v & 0x3f];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;

        out[o++] = gen_b64[(v >> 18) & 0x3f];
        out[o++] = gen_b64[(v >> 12) & 0x3f];
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);

        out[o++] = gen_b64[(v >> 18) & 0x3f];
        out[o++] = gen_b64[(v >> 12) & 0x3f];
        out[o++] = gen_b64[(v >> 6) & 0x3f];
    }
    out[o] = '\0';
    return o;
}

static void build_uri_from_bytes(const uint8_t *buf, size_t len, char *uri,
                                 size_t cap)
{
    char enc[MAX_RAW];
    size_t prefix_len = sizeof(PECS_PAIR_URI_PREFIX) - 1;

    gen_b64url(buf, len, enc);
    if (prefix_len + strlen(enc) + 1 > cap)
        die("crafted uri exceeds buffer");
    memcpy(uri, PECS_PAIR_URI_PREFIX, prefix_len);
    memcpy(uri + prefix_len, enc, strlen(enc) + 1);
}

static void build_canonical(const popopx_signer *signer,
                            const uint8_t nonce[PECS_PAIR_NONCE_LEN],
                            int64_t not_after,
                            uint8_t offer[PECS_PAIR_OFFER_LEN],
                            char uri[PECS_PAIR_URI_MAX])
{
    popopx_pair_offer o;

    check_rc(popopx_pair_offer_create(&o, signer, nonce, not_after, offer),
             "offer create");
    check_rc(popopx_pair_offer_uri(&o, uri, PECS_PAIR_URI_MAX), "offer uri");
}

static vector_t *vec_new(const char *id, const char *category,
                         const char *layer, int executable, int64_t now_s)
{
    vector_t *v;

    if (g_count >= MAX_VECTORS)
        die("vector table full");
    v = &g_vec[g_count++];
    memset(v, 0, sizeof(*v));
    v->id = id;
    v->category = category;
    v->layer = layer;
    v->executable = executable;
    v->now_s = now_s;
    v->expect_parse = "N/A";
    v->expect_decode = "N/A";
    v->expect_signature = "N/A";
    v->expect_expiry = "N/A";
    v->expect_binding = "N/A";
    return v;
}

static void vec_raw(vector_t *v, const void *buf, size_t len)
{
    if (len > MAX_RAW)
        die("raw input exceeds buffer");
    memcpy(v->raw, buf, len);
    v->raw_len = len;
}

static void vec_expect(vector_t *v, int rc, const char *parse,
                       const char *decode, const char *signature,
                       const char *expiry, const char *binding,
                       const char *final, const char *error)
{
    v->expect_rc = rc;
    v->expect_parse = parse;
    v->expect_decode = decode;
    v->expect_signature = signature;
    v->expect_expiry = expiry;
    v->expect_binding = binding;
    v->expect_final = final;
    v->expect_error = error;
}

/* Search a deterministic nonce whose canonical URI carries the wanted
 * base64url alphabet-boundary character. */
static void search_alphabet_offer(const popopx_signer *signer, char needle,
                                  uint8_t offer[PECS_PAIR_OFFER_LEN],
                                  char uri[PECS_PAIR_URI_MAX])
{
    unsigned i;

    for (i = 0; i < 100000u; i++) {
        uint8_t nonce[PECS_PAIR_NONCE_LEN];
        int j;

        nonce[0] = (uint8_t)i;
        nonce[1] = (uint8_t)(i >> 8);
        nonce[2] = (uint8_t)(i >> 16);
        nonce[3] = 0x5a;
        nonce[4] = 0xc3;
        nonce[5] = 0x27;
        nonce[6] = 0x9e;
        for (j = 7; j < PECS_PAIR_NONCE_LEN; j++)
            nonce[j] = (uint8_t)(0xa0 + j + i);
        build_canonical(signer, nonce, 0, offer, uri);
        if (strchr(uri, needle))
            return;
    }
    die("alphabet nonce search exhausted");
}

static void build_vectors(const popopx_signer *signer_a,
                          const popopx_signer *signer_c)
{
    uint8_t nonce0[PECS_PAIR_NONCE_LEN];
    uint8_t offer0[PECS_PAIR_OFFER_LEN];
    char uri0[PECS_PAIR_URI_MAX];
    char buf[MAX_RAW];
    char tmp[PECS_PAIR_URI_MAX];
    char enc[MAX_RAW];
    const char *dpart;
    vector_t *v;
    uint8_t mut[PECS_PAIR_OFFER_LEN];
    uint8_t big[PECS_PAIR_OFFER_LEN + 2];
    size_t prefix_len = sizeof(PECS_PAIR_URI_PREFIX) - 1;

    memset(nonce0, 0x42, sizeof(nonce0));
    build_canonical(signer_a, nonce0, 0, offer0, uri0);
    dpart = uri0 + prefix_len;

    /* ---- positives --------------------------------------------------- */
    v = vec_new("positive_canonical_uri", "positive", "URI_BYTES", 1, 0);
    vec_raw(v, uri0, strlen(uri0));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "Canonical offer URI exactly as the bridge serves it on 5ec50004";

    v = vec_new("positive_canonical_offer", "positive", "SIGNED_OFFER_BYTES",
                1, 0);
    vec_raw(v, offer0, PECS_PAIR_OFFER_LEN);
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "Canonical 121-byte signed offer decoded at a zero clock";

    build_canonical(signer_a, nonce0, 2000000000,
                    mut, tmp);
    v = vec_new("positive_expiry_future_uri", "positive", "URI_BYTES", 1,
                1999999999);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "One second before not_after is still live";

    v = vec_new("positive_expiry_boundary_equal_uri", "positive", "URI_BYTES",
                1, 2000000000);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "now equal to not_after is accepted; expiry fires only on now > not_after";

    v = vec_new("positive_clockless_zero_now_uri", "positive", "URI_BYTES", 1,
                0);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "now_s zero disables the expiry check even with not_after set";

    build_canonical(signer_a, nonce0, INT64_MAX, mut, tmp);
    v = vec_new("positive_not_after_int64_max_offer", "positive",
                "SIGNED_OFFER_BYTES", 1, INT64_MAX);
    vec_raw(v, mut, PECS_PAIR_OFFER_LEN);
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "maximal not_after stays live at a maximal clock";

    search_alphabet_offer(signer_a, '-', mut, tmp);
    v = vec_new("positive_alphabet_dash_uri", "positive", "URI_BYTES", 1, 0);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "Payload exercising '-' of the unpadded base64url alphabet";

    search_alphabet_offer(signer_a, '_', mut, tmp);
    v = vec_new("positive_alphabet_underscore_uri", "positive", "URI_BYTES",
                1, 0);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "OK", "ACCEPT",
               "OFFER_OK");
    v->desc = "Payload exercising '_' of the unpadded base64url alphabet";

    /* ---- GATT framing negatives -------------------------------------- */
    v = vec_new("negative_empty_value", "negative", "GATT_CHARACTERISTIC_BYTES",
                1, 0);
    vec_raw(v, "", 0);
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Zero-length characteristic value from an uninitialised bridge";

    snprintf(buf, sizeof(buf), "%s\n", uri0);
    v = vec_new("negative_newline_terminated", "negative",
                "GATT_CHARACTERISTIC_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "Terminator-appended value overruns the payload bound before any alphabet check";

    snprintf(buf, sizeof(buf), " %s", uri0);
    v = vec_new("negative_leading_space", "negative",
                "GATT_CHARACTERISTIC_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Leading space is never trimmed by either side of the contract";

    memcpy(buf, "\xef\xbb\xbf", 3);
    memcpy(buf + 3, uri0, strlen(uri0) + 1);
    v = vec_new("negative_bom_prefix", "negative", "GATT_CHARACTERISTIC_BYTES",
                1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "UTF-8 BOM prefix is rejected, not stripped";

    memcpy(buf, "\xe2\x80\x8b", 3);
    memcpy(buf + 3, uri0, strlen(uri0) + 1);
    v = vec_new("negative_zero_width_prefix", "negative",
                "GATT_CHARACTERISTIC_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Zero-width space prefix is rejected, not stripped";

    snprintf(buf, sizeof(buf), "https://pair?v=1&d=%s", dpart);
    v = vec_new("negative_scheme_wrong", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Wrong scheme fails the exact prefix comparison";

    snprintf(buf, sizeof(buf), "POPOPX://pair?v=1&d=%s", dpart);
    v = vec_new("negative_scheme_case", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Scheme comparison is case-sensitive";

    snprintf(buf, sizeof(buf), "popopx://device-pair?v=1&d=%s", dpart);
    v = vec_new("negative_host_alias", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Host is exactly 'pair'; the app-level device-pair alias is not the wire form";

    snprintf(buf, sizeof(buf), "popopx://pair?d=%s&v=1", dpart);
    v = vec_new("negative_param_order", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "The query is a fixed literal prefix, not a parsed parameter set";

    snprintf(buf, sizeof(buf), "%s&x=1", uri0);
    v = vec_new("negative_unknown_param", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "Any suffix after the payload overruns the bound; bounds fire before the alphabet";

    snprintf(buf, sizeof(buf), "popopx://pair?v=1&v=1&d=%s", dpart);
    v = vec_new("negative_duplicate_v", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Duplicate v parameter breaks the literal prefix";

    snprintf(buf, sizeof(buf), "popopx://pair?v=1&d=%s&d=%s", dpart, dpart);
    v = vec_new("negative_duplicate_d", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "Second d parameter lands in the payload, overrunning the bound first";

    snprintf(buf, sizeof(buf), "popopx://pair?v=0&d=%s", dpart);
    v = vec_new("negative_version_zero", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "v is the only serialised version marker and must equal 1";

    snprintf(buf, sizeof(buf), "popopx://pair?v=2&d=%s", dpart);
    v = vec_new("negative_version_two", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Unknown URI version is rejected, not downgraded";

    memcpy(buf, uri0, strlen(uri0) + 1);
    buf[prefix_len + 40] = '%';
    v = vec_new("negative_percent_encoding", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Percent signs are never decoded; the payload alphabet excludes '%'";

    memcpy(buf, uri0, strlen(uri0) + 1);
    buf[prefix_len + 41] = '+';
    v = vec_new("negative_plus_sign", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "'+' is not read as space and is not in the alphabet";

    memcpy(buf, uri0, strlen(uri0) + 1);
    buf[strlen(uri0)] = '=';
    buf[strlen(uri0) + 1] = '\0';
    v = vec_new("negative_equals_padding", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "Padding '=' pushes the payload past the bound; the wire encoding is unpadded";

    memcpy(buf, uri0, strlen(uri0) + 1);
    buf[prefix_len + 44] = '!';
    v = vec_new("negative_nonb64url_char", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Character outside the base64url alphabet";

    memcpy(buf, uri0, strlen(uri0) - 1);
    buf[strlen(uri0) - 1] = '\0';
    v = vec_new("negative_payload_len_mod4_1", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_ARG, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_URI_INVALID");
    v->desc = "Payload length congruent to 1 mod 4 cannot be base64url";

    snprintf(buf, sizeof(buf), "%s%.80s", PECS_PAIR_URI_PREFIX, dpart);
    v = vec_new("negative_truncated_payload", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "REJECT", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Well-formed base64url that decodes to 60 bytes instead of 121";

    snprintf(buf, sizeof(buf), "%sA", uri0);
    v = vec_new("negative_payload_one_char_extra", "negative", "URI_BYTES", 1,
                0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "One extra payload character would decode past the 121-byte buffer";

    memcpy(big, offer0, sizeof(offer0));
    big[PECS_PAIR_OFFER_LEN] = 0x00;
    build_uri_from_bytes(big, PECS_PAIR_OFFER_LEN + 1, buf, sizeof(buf));
    v = vec_new("negative_payload_122_bytes", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "Payload decodes to 122 bytes, one past the signed length";

    build_uri_from_bytes(offer0, 120, buf, sizeof(buf));
    v = vec_new("negative_payload_120_bytes", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "REJECT", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Payload decodes to 120 bytes, one short of the signed length";

    memcpy(mut, offer0, sizeof(mut));
    mut[0] = 0xb9;
    build_uri_from_bytes(mut, sizeof(mut), buf, sizeof(buf));
    v = vec_new("negative_magic_wrong_uri", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "REJECT", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "First payload byte must be magic 0xB8";

    memcpy(mut, offer0, sizeof(mut));
    mut[PECS_PAIR_SIGNED_LEN] ^= 0x01;
    build_uri_from_bytes(mut, sizeof(mut), buf, sizeof(buf));
    v = vec_new("negative_tampered_signature", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "OK", "REJECT", "N/A", "N/A",
               "REJECT", "OFFER_SIGNATURE_INVALID");
    v->desc = "One flipped signature bit fails Ed25519 verification";

    memcpy(mut, offer0, sizeof(mut));
    mut[1] ^= 0x01;
    build_uri_from_bytes(mut, sizeof(mut), buf, sizeof(buf));
    v = vec_new("negative_tampered_pubkey", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "OK", "REJECT", "N/A", "N/A",
               "REJECT", "OFFER_SIGNATURE_INVALID");
    v->desc = "Peer key is signed material; a flipped bit fails verification";

    memcpy(mut, offer0, sizeof(mut));
    mut[33] ^= 0x01;
    build_uri_from_bytes(mut, sizeof(mut), buf, sizeof(buf));
    v = vec_new("negative_tampered_nonce", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "OK", "REJECT", "N/A", "N/A",
               "REJECT", "OFFER_SIGNATURE_INVALID");
    v->desc = "Nonce is signed material; a flipped bit fails verification";

    memcpy(mut, offer0, sizeof(mut));
    mut[49] ^= 0x01;
    build_uri_from_bytes(mut, sizeof(mut), buf, sizeof(buf));
    v = vec_new("negative_tampered_not_after", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, buf, strlen(buf));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "OK", "REJECT", "N/A", "N/A",
               "REJECT", "OFFER_SIGNATURE_INVALID");
    v->desc = "Expiry is signed material; extending it fails verification";

    build_canonical(signer_a, nonce0, 2000000000, mut, tmp);
    v = vec_new("negative_expired_uri", "negative", "URI_BYTES", 1,
                2000000001);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_ERR_TIME, "OK", "OK", "OK", "REJECT", "N/A",
               "REJECT", "OFFER_EXPIRED");
    v->desc = "Signature valid, one second past not_after";

    /* ---- signed-offer layer negatives -------------------------------- */
    v = vec_new("negative_offer_empty", "negative", "SIGNED_OFFER_BYTES", 1, 0);
    vec_raw(v, "", 0);
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Empty signed-offer buffer";

    v = vec_new("negative_offer_len_120", "negative", "SIGNED_OFFER_BYTES", 1,
                0);
    vec_raw(v, offer0, 120);
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Truncated signed offer";

    memcpy(big, offer0, sizeof(offer0));
    big[PECS_PAIR_OFFER_LEN] = 0x00;
    v = vec_new("negative_offer_len_122", "negative", "SIGNED_OFFER_BYTES", 1,
                0);
    vec_raw(v, big, PECS_PAIR_OFFER_LEN + 1);
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Over-long signed offer";

    memcpy(mut, offer0, sizeof(mut));
    mut[0] = 0xb9;
    v = vec_new("negative_offer_magic_wrong", "negative", "SIGNED_OFFER_BYTES",
                1, 0);
    vec_raw(v, mut, sizeof(mut));
    vec_expect(v, POPOPX_ERR_CREDENTIAL, "OK", "REJECT", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_PAYLOAD_INVALID");
    v->desc = "Wrong magic byte at the decoded layer";

    build_canonical(signer_a, nonce0, 1000000000, mut, tmp);
    v = vec_new("negative_offer_expired", "negative", "SIGNED_OFFER_BYTES", 1,
                1000000001);
    vec_raw(v, mut, PECS_PAIR_OFFER_LEN);
    vec_expect(v, POPOPX_ERR_TIME, "OK", "OK", "OK", "REJECT", "N/A",
               "REJECT", "OFFER_EXPIRED");
    v->desc = "Well-formed offer past its not_after";

    /* ---- identity binding (client-enforced) -------------------------- */
    build_canonical(signer_c, nonce0, 0, mut, tmp);
    v = vec_new("negative_identity_mismatch", "negative", "URI_BYTES", 1, 0);
    vec_raw(v, tmp, strlen(tmp));
    vec_expect(v, POPOPX_OK, "OK", "OK", "OK", "OK", "REJECT", "REJECT",
               "OFFER_IDENTITY_MISMATCH");
    v->desc = "Valid self-signed offer from an untrusted key; pinning rejects it client-side";

    /* ---- client-framing and transport declarations ------------------- */
    memcpy(buf, uri0, strlen(uri0));
    buf[strlen(uri0)] = 0x00;
    memcpy(buf + strlen(uri0) + 1, "trailing", 8);
    v = vec_new("negative_trailing_nul", "negative",
                "GATT_CHARACTERISTIC_BYTES", 0, 0);
    vec_raw(v, buf, strlen(uri0) + 9);
    vec_expect(v, 0, "REJECT", "N/A", "N/A", "N/A", "N/A", "REJECT",
               "OFFER_VALUE_INVALID");
    v->desc = "Embedded NUL and trailing bytes: not representable to the C parser, rejected by the client framing rule";

    v = vec_new("negative_gatt_read_failed", "negative",
                "GATT_CHARACTERISTIC_BYTES", 0, 0);
    vec_expect(v, 0, "N/A", "N/A", "N/A", "N/A", "N/A", "REJECT",
               "OFFER_GATT_READ_FAILED");
    v->desc = "Transport declaration: ATT read returned a non-success status";

    v = vec_new("negative_gatt_disconnected", "negative",
                "GATT_CHARACTERISTIC_BYTES", 0, 0);
    vec_expect(v, 0, "N/A", "N/A", "N/A", "N/A", "N/A", "REJECT",
               "OFFER_GATT_DISCONNECTED");
    v->desc = "Transport declaration: link dropped before the read completed";

    memset(buf, 'A', 280);
    buf[280] = '\0';
    memcpy(enc, PECS_PAIR_URI_PREFIX, prefix_len);
    memcpy(enc + prefix_len, buf, 281);
    v = vec_new("negative_value_300_bytes", "negative",
                "GATT_CHARACTERISTIC_BYTES", 1, 0);
    vec_raw(v, enc, strlen(enc));
    vec_expect(v, POPOPX_ERR_BUFFER, "REJECT", "N/A", "N/A", "N/A", "N/A",
               "REJECT", "OFFER_INPUT_TOO_LONG");
    v->desc = "300-byte characteristic value exceeds any legal Offer URI";
}

/* Execute each core-executable vector against the production core and
 * assert the constructed expectation. Fill identity evidence at rc==0. */
static void run_and_validate(void)
{
    size_t i;

    for (i = 0; i < g_count; i++) {
        vector_t *v = &g_vec[i];
        popopx_pair_offer offer;
        int rc;

        if (!v->executable) {
            if (v->expect_final == NULL || strcmp(v->expect_final, "REJECT") == 0)
                continue;
            die("declared-only vector claims acceptance");
        }
        if (strcmp(v->layer, "SIGNED_OFFER_BYTES") == 0) {
            rc = popopx_pair_offer_decode(&offer, v->raw, v->raw_len, v->now_s);
        } else {
            char text[MAX_RAW + 1];

            if (memchr(v->raw, 0, v->raw_len))
                die("executable text vector contains NUL");
            memcpy(text, v->raw, v->raw_len);
            text[v->raw_len] = '\0';
            rc = popopx_pair_offer_from_uri(&offer, text, v->now_s);
        }
        if (rc != v->expect_rc) {
            fprintf(stderr,
                    "offer_vector_gen: %s produced rc=%d, expected %d\n",
                    v->id, rc, v->expect_rc);
            exit(1);
        }
        if (rc == POPOPX_OK) {
            popopx_pair_binding binding;

            check_rc(popopx_pair_binding_init(&binding, &offer), "binding");
            memcpy(v->peer_pub, offer.peer_pub, sizeof(v->peer_pub));
            memcpy(v->pairing_id, binding.pairing_id, sizeof(v->pairing_id));
            memcpy(v->nonce_hash, binding.offer_nonce_hash,
                   sizeof(v->nonce_hash));
            v->has_identity = 1;
        }
        if (strcmp(v->expect_final, "ACCEPT") == 0 && rc != POPOPX_OK)
            die("ACCEPT vector did not decode");
        if (strcmp(v->expect_final, "REJECT") == 0 && rc == POPOPX_OK &&
            strcmp(v->expect_error, "OFFER_IDENTITY_MISMATCH") != 0)
            die("REJECT vector decodes without an identity rejection");
    }
}

static void write_vectors(FILE *f)
{
    size_t i;

    fprintf(f, "{\n");
    fprintf(f, "  \"schema_version\": 1,\n");
    fprintf(f, "  \"profile\": \"POPOPX_MOBILE_PROFILE_V0_3\",\n");
    fprintf(f, "  \"contract\": \"OFFER\",\n");
    fprintf(f, "  \"embedded_commit\": \"%s\",\n", g_commit);
    fprintf(f, "  \"generator\": {\"name\": \"%s\", \"version\": \"%s\"},\n",
            GEN_NAME, GEN_VERSION);
    fprintf(f, "  \"vector_count\": %zu,\n", g_count);
    fprintf(f, "  \"vectors\": [\n");
    for (i = 0; i < g_count; i++) {
        const vector_t *v = &g_vec[i];
        char hex[2 * MAX_RAW + 1];
        char sha[65];

        hex_str(v->raw, v->raw_len, hex);
        sha_hex(v->raw, v->raw_len, sha);
        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": \"%s\",\n", v->id);
        fprintf(f, "      \"category\": \"%s\",\n", v->category);
        fprintf(f, "      \"input_layer\": \"%s\",\n", v->layer);
        fprintf(f, "      \"executable_in_core\": %s,\n",
                v->executable ? "true" : "false");
        fprintf(f, "      \"now_s\": %lld,\n", (long long)v->now_s);
        fprintf(f, "      \"raw_input_hex\": \"%s\",\n", hex);
        fprintf(f, "      \"raw_input_len\": %zu,\n", v->raw_len);
        fprintf(f, "      \"raw_input_sha256\": \"%s\",\n", sha);
        fprintf(f, "      \"expected_parse\": \"%s\",\n", v->expect_parse);
        fprintf(f, "      \"expected_decode\": \"%s\",\n", v->expect_decode);
        fprintf(f, "      \"expected_signature\": \"%s\",\n",
                v->expect_signature);
        fprintf(f, "      \"expected_expiry\": \"%s\",\n", v->expect_expiry);
        fprintf(f, "      \"expected_identity_binding\": \"%s\",\n",
                v->expect_binding);
        fprintf(f, "      \"expected_final_result\": \"%s\",\n",
                v->expect_final);
        fprintf(f, "      \"expected_error\": \"%s\",\n", v->expect_error);
        if (v->executable) {
            fprintf(f, "      \"expected_core_rc\": %d,\n", v->expect_rc);
            fprintf(f, "      \"expected_core_rc_name\": \"%s\",\n",
                    rc_name(v->expect_rc));
        } else {
            fprintf(f, "      \"expected_core_rc\": null,\n");
            fprintf(f, "      \"expected_core_rc_name\": null,\n");
        }
        if (v->has_identity) {
            char pub[2 * PECS_ED25519_PUB_LEN + 1];
            char pid[65];
            char nh[65];

            hex_str(v->peer_pub, sizeof(v->peer_pub), pub);
            hex_str(v->pairing_id, sizeof(v->pairing_id), pid);
            hex_str(v->nonce_hash, sizeof(v->nonce_hash), nh);
            fprintf(f, "      \"expected_identity\": {\n");
            fprintf(f, "        \"peer_pub_hex\": \"%s\",\n", pub);
            fprintf(f, "        \"pairing_id_hex\": \"%s\",\n", pid);
            fprintf(f, "        \"offer_nonce_hash_hex\": \"%s\"\n", nh);
            fprintf(f, "      },\n");
        }
        fprintf(f, "      \"description\": \"%s\"\n", v->desc);
        fprintf(f, "    }%s\n", i + 1 == g_count ? "" : ",");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
}

static void write_manifest(FILE *f, const char *vectors_sha256,
                           size_t positive, size_t negative,
                           size_t executable, size_t declared)
{
    size_t i;

    fprintf(f, "{\n");
    fprintf(f, "  \"schema_version\": 1,\n");
    fprintf(f, "  \"profile\": \"POPOPX_MOBILE_PROFILE_V0_3\",\n");
    fprintf(f, "  \"contract\": \"OFFER\",\n");
    fprintf(f, "  \"embedded_commit\": \"%s\",\n", g_commit);
    fprintf(f, "  \"generator\": {\"name\": \"%s\", \"version\": \"%s\"},\n",
            GEN_NAME, GEN_VERSION);
    fprintf(f, "  \"digest\": {\n");
    fprintf(f, "    \"algorithm\": \"SHA-256\",\n");
    fprintf(f, "    \"vectors_file\": \"offer-vectors.json\",\n");
    fprintf(f, "    \"vectors_sha256\": \"%s\"\n", vectors_sha256);
    fprintf(f, "  },\n");
    fprintf(f, "  \"vector_count\": %zu,\n", g_count);
    fprintf(f, "  \"positive_count\": %zu,\n", positive);
    fprintf(f, "  \"negative_count\": %zu,\n", negative);
    fprintf(f, "  \"core_executable_count\": %zu,\n", executable);
    fprintf(f, "  \"transport_declared_count\": %zu,\n", declared);
    fprintf(f, "  \"trusted_context\": {\n");
    {
        char pub[2 * PECS_ED25519_PUB_LEN + 1];

        hex_str(g_trusted_pub, sizeof(g_trusted_pub), pub);
        fprintf(f, "    \"device_public_key_hex\": \"%s\"\n", pub);
    }
    fprintf(f, "  },\n");
    fprintf(f, "  \"vectors\": [\n");
    for (i = 0; i < g_count; i++) {
        const vector_t *v = &g_vec[i];
        char hex[2 * MAX_RAW + 1];
        char sha[65];

        hex_str(v->raw, v->raw_len, hex);
        sha_hex(v->raw, v->raw_len, sha);
        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": \"%s\",\n", v->id);
        fprintf(f, "      \"category\": \"%s\",\n", v->category);
        fprintf(f, "      \"input_layer\": \"%s\",\n", v->layer);
        fprintf(f, "      \"executable_in_core\": %s,\n",
                v->executable ? "true" : "false");
        fprintf(f, "      \"now_s\": %lld,\n", (long long)v->now_s);
        fprintf(f, "      \"raw_input_len\": %zu,\n", v->raw_len);
        fprintf(f, "      \"raw_input_sha256\": \"%s\",\n", sha);
        fprintf(f, "      \"expected_parse\": \"%s\",\n", v->expect_parse);
        fprintf(f, "      \"expected_decode\": \"%s\",\n", v->expect_decode);
        fprintf(f, "      \"expected_signature\": \"%s\",\n",
                v->expect_signature);
        fprintf(f, "      \"expected_expiry\": \"%s\",\n", v->expect_expiry);
        fprintf(f, "      \"expected_identity_binding\": \"%s\",\n",
                v->expect_binding);
        fprintf(f, "      \"expected_final_result\": \"%s\",\n",
                v->expect_final);
        fprintf(f, "      \"expected_error\": \"%s\",\n", v->expect_error);
        if (v->executable) {
            fprintf(f, "      \"expected_core_rc\": %d,\n", v->expect_rc);
            fprintf(f, "      \"expected_core_rc_name\": \"%s\"\n",
                    rc_name(v->expect_rc));
        } else {
            fprintf(f, "      \"expected_core_rc\": null,\n");
            fprintf(f, "      \"expected_core_rc_name\": null\n");
        }
        fprintf(f, "    }%s\n", i + 1 == g_count ? "" : ",");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

int main(int argc, char **argv)
{
    popopx_identity id_a, id_c;
    popopx_signer signer_a, signer_c;
    uint8_t seed[32];
    char vectors_path[MAX_RAW];
    char manifest_path[MAX_RAW];
    char *vectors_bytes = NULL;
    long vectors_size;
    char vectors_sha256[65];
    size_t positive = 0, negative = 0, executable = 0, declared = 0;
    size_t i;
    FILE *f;
    int j;

    if (argc != 3) {
        fprintf(stderr,
                "usage: offer_vector_gen <out_dir> <embedded_commit_sha>\n");
        return 2;
    }
    if (strlen(argv[2]) != 40)
        die("embedded commit must be a full 40-hex sha");
    for (j = 0; j < 40; j++) {
        if (hex_nibble(argv[2][j]) < 0)
            die("embedded commit must be a full 40-hex sha");
    }
    memcpy(g_commit, argv[2], 41);

    for (j = 0; j < 32; j++)
        seed[j] = (uint8_t)(0x11 + j);
    check_rc(popopx_identity_from_seed(&id_a, seed), "identity a");
    popopx_signer_software(&signer_a, &id_a);
    for (j = 0; j < 32; j++)
        seed[j] = (uint8_t)(0x71 + j);
    check_rc(popopx_identity_from_seed(&id_c, seed), "identity c");
    popopx_signer_software(&signer_c, &id_c);
    check_rc(signer_a.pubkey(signer_a.ctx, g_trusted_pub), "trusted pub");

    build_vectors(&signer_a, &signer_c);
    run_and_validate();

    for (i = 0; i < g_count; i++) {
        if (strcmp(g_vec[i].category, "positive") == 0)
            positive++;
        else
            negative++;
        if (g_vec[i].executable)
            executable++;
        else
            declared++;
    }

    snprintf(vectors_path, sizeof(vectors_path), "%s/offer-vectors.json",
             argv[1]);
    snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
             argv[1]);
    f = fopen(vectors_path, "wb");
    if (!f)
        die("cannot open offer-vectors.json for writing");
    write_vectors(f);
    if (fclose(f) != 0)
        die("cannot close offer-vectors.json");

    f = fopen(vectors_path, "rb");
    if (!f)
        die("cannot reopen offer-vectors.json");
    if (fseek(f, 0, SEEK_END) != 0)
        die("seek failed");
    vectors_size = ftell(f);
    if (vectors_size < 0)
        die("tell failed");
    rewind(f);
    vectors_bytes = malloc((size_t)vectors_size);
    if (!vectors_bytes)
        die("out of memory");
    if (fread(vectors_bytes, 1, (size_t)vectors_size, f) !=
        (size_t)vectors_size)
        die("short read of offer-vectors.json");
    fclose(f);
    sha_hex(vectors_bytes, (size_t)vectors_size, vectors_sha256);
    free(vectors_bytes);

    f = fopen(manifest_path, "wb");
    if (!f)
        die("cannot open manifest.json for writing");
    write_manifest(f, vectors_sha256, positive, negative, executable,
                   declared);
    if (fclose(f) != 0)
        die("cannot close manifest.json");

    printf("offer vectors: %zu total (%zu positive, %zu negative), "
           "%zu core-executable, %zu transport-declared\n",
           g_count, positive, negative, executable, declared);
    printf("offer vectors: embedded_commit %s generator %s %s\n", g_commit,
           GEN_NAME, GEN_VERSION);
    printf("offer vectors: vectors_sha256 %s\n", vectors_sha256);
    return 0;
}

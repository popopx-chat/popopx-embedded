/*
 * Mobile Profile v0.3 interop vector corpus generator.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 *
 * Builds the golden vector corpus for the lanes the Offer corpus does not
 * cover - the credential URI, the 0005 Auth characteristic, the 0006 CRL
 * characteristic (legacy whole write and v0.3 B/K/E fragments) and the
 * ATT-value 512-byte TX clamp. Credentials and CRLs are real signed
 * objects; every expectation is constructed from the artefact itself and
 * then re-asserted against a live execution through the production core
 * before anything is written. Output is byte-identical across runs
 * (fixed seeds, RFC 8032 signatures, no timestamps).
 *
 * Usage: profile_vector_gen <out_dir> <embedded_commit_sha>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx/pecs_crypto.h"
#include "popopx/pecs_identity.h"
#include "popopx/pecs_credential.h"
#include "popopx/pecs_revocation.h"
#include "popopx/pecs_pairing.h"
#include "pecs_ble_profile.h"

#define GEN_NAME "embedded-mobile-profile-vector-generator"
#define GEN_VERSION "1.0.0"
#define MAX_VECTORS 64
#define MAX_RAW 2048
#define MAX_FRAMES 80
#define MAX_SIZES 8

typedef struct {
    const char *id;
    const char *category;
    const char *lane;
    const char *desc;
    /* Executable input: one raw buffer (credential URI text, Auth write,
     * MTU frame) and, for the mailbox-full case, CRL preload frames. */
    uint8_t raw[MAX_RAW];
    size_t raw_len;
    uint8_t preload[MAX_FRAMES][MAX_RAW];
    size_t preload_len[MAX_FRAMES];
    size_t preload_count;
    /* crl_gatt: an ordered frame sequence and its per-frame rc. */
    uint8_t frames[MAX_FRAMES][MAX_RAW];
    size_t frame_len[MAX_FRAMES];
    int frame_rc[MAX_FRAMES];
    size_t frame_count;
    /* mtu_clamp window (0 selects the 20-byte default). */
    size_t chunk_max;
    /* Expected outcome, constructed from the artefact. */
    int rc;
    int has_mailbox;
    const char *mailbox_kind;
    size_t mailbox_len;
    uint8_t mailbox_sha[32];
    int has_status;
    int status_state;
    int status_reason_byte;
    int has_input_status;
    int input_state;
    int input_reason;
    int has_cred;
    uint8_t cred_sha[32];
    int has_uri_len;
    size_t uri_len;
    int has_sizes;
    size_t sizes[MAX_SIZES];
    size_t size_count;
    uint8_t stream_sha[32];
} vector_t;

static vector_t g_vec[MAX_VECTORS];
static size_t g_count;
static char g_commit[41];
static uint8_t g_device_pub[PECS_ED25519_PUB_LEN];
static uint8_t g_issuer_pub[PECS_ED25519_PUB_LEN];

static void die(const char *msg)
{
    fprintf(stderr, "profile_vector_gen: %s\n", msg);
    exit(1);
}

static void check_rc(int rc, const char *what)
{
    if (rc != POPOPX_OK) {
        fprintf(stderr, "profile_vector_gen: %s rc=%d\n", what, rc);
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
    case POPOPX_ERR_BUFFER: return "POPOPX_ERR_BUFFER";
    case POPOPX_ERR_FULL: return "POPOPX_ERR_FULL";
    case POPOPX_ERR_CREDENTIAL: return "POPOPX_ERR_CREDENTIAL";
    default: return "POPOPX_ERR_OTHER";
    }
}

static const char *error_name(int rc)
{
    switch (rc) {
    case POPOPX_OK: return "NONE";
    case POPOPX_ERR_ARG: return "LANE_INPUT_INVALID";
    case POPOPX_ERR_STATE: return "LANE_STATE_VIOLATION";
    case POPOPX_ERR_AUTH: return "LANE_DIGEST_MISMATCH";
    case POPOPX_ERR_BUFFER: return "LANE_INPUT_TOO_LONG";
    case POPOPX_ERR_FULL: return "LANE_MAILBOX_FULL";
    case POPOPX_ERR_CREDENTIAL: return "LANE_CREDENTIAL_INVALID";
    default: return "LANE_UNKNOWN";
    }
}

static void hex_str(const uint8_t *b, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static void sha256_of(const void *buf, size_t len, uint8_t out[32])
{
    popopx_sha256(out, (const uint8_t *)buf, len);
}

/* ---- generator-side base64url for crafted payloads -------------------- */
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

static void build_cred_uri(const uint8_t *cred, size_t len, char *uri,
                           size_t cap)
{
    char enc[MAX_RAW];
    size_t prefix_len = sizeof(PECS_PAIR_CRED_PREFIX) - 1;
    size_t enc_len = gen_b64url(cred, len, enc);

    if (prefix_len + enc_len + 1 > cap)
        die("crafted cred uri exceeds buffer");
    memcpy(uri, PECS_PAIR_CRED_PREFIX, prefix_len);
    memcpy(uri + prefix_len, enc, enc_len + 1);
}

/* ---- vector table helpers --------------------------------------------- */

static vector_t *vec_new(const char *id, const char *category,
                         const char *lane, const char *desc)
{
    vector_t *v;

    if (g_count >= MAX_VECTORS)
        die("vector table full");
    v = &g_vec[g_count++];
    memset(v, 0, sizeof(*v));
    v->id = id;
    v->category = category;
    v->lane = lane;
    v->desc = desc;
    return v;
}

static void vec_raw(vector_t *v, const void *buf, size_t len)
{
    if (len > MAX_RAW)
        die("raw input exceeds buffer");
    if (len)
        memcpy(v->raw, buf, len);
    v->raw_len = len;
}

static void vec_text(vector_t *v, const char *text)
{
    vec_raw(v, text, strlen(text));
    v->has_uri_len = 1;
    v->uri_len = strlen(text);
}

static void vec_frame(vector_t *v, const void *buf, size_t len, int rc)
{
    if (v->frame_count >= MAX_FRAMES || len > MAX_RAW)
        die("frame table full");
    memcpy(v->frames[v->frame_count], buf, len);
    v->frame_len[v->frame_count] = len;
    v->frame_rc[v->frame_count] = rc;
    v->frame_count++;
}

static void vec_preload(vector_t *v, const void *buf, size_t len)
{
    if (v->preload_count >= MAX_FRAMES || len > MAX_RAW)
        die("preload table full");
    memcpy(v->preload[v->preload_count], buf, len);
    v->preload_len[v->preload_count] = len;
    v->preload_count++;
}

static void vec_mailbox(vector_t *v, const char *kind, const uint8_t *buf,
                        size_t len)
{
    v->has_mailbox = 1;
    v->mailbox_kind = kind;
    v->mailbox_len = len;
    sha256_of(buf, len, v->mailbox_sha);
}

static void vec_status(vector_t *v, int state, int reason_byte)
{
    v->has_status = 1;
    v->status_state = state;
    v->status_reason_byte = reason_byte;
}

/* ---- CRL construction -------------------------------------------------- */

static size_t build_crl(popopx_crl *crl, const popopx_signer *issuer,
                        uint32_t entries, uint32_t epoch, uint8_t *out,
                        size_t cap)
{
    size_t out_len = 0;
    uint32_t i, j;

    memset(crl, 0, sizeof(*crl));
    crl->epoch = epoch;
    crl->issued_at = 1700000000;
    crl->ttl_s = 3600;
    crl->count = entries;
    for (i = 0; i < entries; i++) {
        for (j = 0; j < PECS_ED25519_PUB_LEN; j++)
            crl->entries[i].subject[j] = (uint8_t)(0x90 + i * 7 + j);
        crl->entries[i].serial = 1000 + i;
    }
    check_rc(popopx_crl_sign(crl, issuer, out, cap, &out_len), "crl sign");
    return out_len;
}

/* BEGIN payload: total u16 LE | epoch u32 LE | digest 32. */
static void begin_payload(uint8_t out[PECS_BLE_CRL_BEGIN_LEN],
                          const uint8_t *crl, size_t total, uint32_t epoch)
{
    uint8_t digest[32];

    sha256_of(crl, total, digest);
    out[0] = (uint8_t)(total & 0xff);
    out[1] = (uint8_t)(total >> 8);
    out[2] = (uint8_t)(epoch & 0xff);
    out[3] = (uint8_t)((epoch >> 8) & 0xff);
    out[4] = (uint8_t)((epoch >> 16) & 0xff);
    out[5] = (uint8_t)((epoch >> 24) & 0xff);
    memcpy(out + 6, digest, 32);
}

/* Split the 38-byte BEGIN payload into ordered parts of at most `cap`
 * payload bytes; every part carries op | tx | part index. */
static void append_begin_frames(vector_t *v, uint8_t tx,
                                const uint8_t *payload, size_t cap)
{
    uint8_t f[PECS_BLE_CRL_BEGIN_HDR + PECS_BLE_CRL_BEGIN_LEN];
    size_t off = 0;
    uint8_t part = 0;

    while (off < PECS_BLE_CRL_BEGIN_LEN) {
        size_t n = PECS_BLE_CRL_BEGIN_LEN - off;

        if (n > cap)
            n = cap;
        f[0] = PECS_BLE_CRL_OP_BEGIN;
        f[1] = tx;
        f[2] = part;
        memcpy(f + PECS_BLE_CRL_BEGIN_HDR, payload + off, n);
        vec_frame(v, f, PECS_BLE_CRL_BEGIN_HDR + n, POPOPX_OK);
        off += n;
        part++;
    }
}

/* Chunk the CRL body; the last CHUNK carries `rc_last` (a clean sequence
 * ends with POPOPX_OK). */
static void append_chunk_frames(vector_t *v, uint8_t tx, const uint8_t *crl,
                                size_t total, size_t cap, int rc_last)
{
    uint8_t f[PECS_BLE_CRL_CHUNK_HDR + MAX_RAW];
    size_t off = 0;
    uint16_t seq = 0;

    while (off < total) {
        size_t n = total - off;

        if (n > cap)
            n = cap;
        f[0] = PECS_BLE_CRL_OP_CHUNK;
        f[1] = tx;
        f[2] = (uint8_t)(seq & 0xff);
        f[3] = (uint8_t)(seq >> 8);
        f[4] = (uint8_t)(off & 0xff);
        f[5] = (uint8_t)(off >> 8);
        memcpy(f + PECS_BLE_CRL_CHUNK_HDR, crl + off, n);
        vec_frame(v, f, PECS_BLE_CRL_CHUNK_HDR + n,
                  off + n < total ? POPOPX_OK : rc_last);
        off += n;
        seq++;
    }
}

static void append_complete(vector_t *v, uint8_t tx, int rc)
{
    uint8_t f[PECS_BLE_CRL_COMPLETE_LEN];

    f[0] = PECS_BLE_CRL_OP_COMPLETE;
    f[1] = tx;
    vec_frame(v, f, sizeof(f), rc);
}

/* ---- live execution: every expectation is re-checked here ------------- */

static pecs_ble_profile g_profile;

static void require(int cond, const char *id, const char *what)
{
    if (!cond) {
        fprintf(stderr, "profile_vector_gen: %s: %s\n", id, what);
        exit(1);
    }
}

static void require_mailbox(const vector_t *v, const pecs_ble_mailbox_msg *m)
{
    uint8_t sha[32];
    const uint8_t *payload;

    require(m->kind == (v->mailbox_kind[0] == 'A' ? PECS_BLE_MSG_AUTH
                                                  : PECS_BLE_MSG_CRL),
            v->id, "mailbox kind differs from expectation");
    require(m->len == v->mailbox_len, v->id, "mailbox length differs");
    payload = m->kind == PECS_BLE_MSG_AUTH ? m->data.auth : m->data.crl;
    sha256_of(payload, m->len, sha);
    require(memcmp(sha, v->mailbox_sha, sizeof(sha)) == 0, v->id,
            "mailbox payload digest differs");
}

static void require_status(const vector_t *v, int state, int reason)
{
    require(state == v->status_state, v->id, "status state differs");
    require((int)(uint8_t)reason == v->status_reason_byte, v->id,
            "status reason byte differs");
}

static void validate_cred_uri(const vector_t *v)
{
    popopx_credential cred;
    char text[MAX_RAW + 1];
    int rc;

    require(memchr(v->raw, 0, v->raw_len) == NULL, v->id,
            "executable text vector contains NUL");
    memcpy(text, v->raw, v->raw_len);
    text[v->raw_len] = '\0';
    rc = popopx_pair_cred_from_uri(&cred, text);
    require(rc == v->rc, v->id, "credential URI rc differs");
    if (rc == POPOPX_OK) {
        uint8_t reenc[PECS_CRED_MAX_SIZE];
        size_t reenc_len = 0;
        uint8_t sha[32];
        char uri[PECS_PAIR_URI_MAX];

        check_rc(popopx_credential_encode(&cred, reenc, sizeof(reenc),
                                          &reenc_len),
                 "credential re-encode");
        sha256_of(reenc, reenc_len, sha);
        require(memcmp(sha, v->cred_sha, sizeof(sha)) == 0, v->id,
                "decoded credential bytes differ from the issued bytes");
        check_rc(popopx_pair_cred_uri(reenc, reenc_len, uri, sizeof(uri)),
                 "credential re-encode to URI");
        require(strlen(uri) == v->uri_len, v->id, "URI length differs");
    }
}

static void validate_auth(const vector_t *v)
{
    pecs_ble_mailbox_msg m;
    uint8_t st = 0xff;
    int why = 0xff;
    int rc, pop_rc;
    size_t i;

    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    for (i = 0; i < v->preload_count; i++)
        check_rc(pecs_ble_crl_write(&g_profile, v->preload[i],
                                    v->preload_len[i], 0),
                 "auth preload");
    rc = pecs_ble_mailbox_push(&g_profile, PECS_BLE_MSG_AUTH, v->raw,
                               v->raw_len);
    require(rc == v->rc, v->id, "Auth push rc differs");
    pecs_ble_auth_get(&g_profile, &st, &why);
    require_status(v, st, why);
    pop_rc = pecs_ble_mailbox_pop(&g_profile, &m);
    if (v->has_mailbox) {
        require(pop_rc == POPOPX_OK, v->id, "expected a mailbox push");
        require_mailbox(v, &m);
    } else {
        require(pop_rc == POPOPX_ERR_EMPTY, v->id,
                "mailbox should have stayed empty");
    }
}

static void validate_auth_status(const vector_t *v)
{
    uint8_t st = 0xff;
    int why = 0xff;

    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    pecs_ble_auth_set(&g_profile, (uint8_t)v->input_state, v->input_reason);
    pecs_ble_auth_get(&g_profile, &st, &why);
    require_status(v, st, why);
}

static void validate_crl(const vector_t *v)
{
    pecs_ble_mailbox_msg m;
    size_t i;
    int rc, pop_rc;

    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    for (i = 0; i < v->frame_count; i++) {
        rc = pecs_ble_crl_write(&g_profile, v->frames[i], v->frame_len[i],
                                5000);
        require(rc == v->frame_rc[i], v->id, "frame rc differs");
    }
    pop_rc = pecs_ble_mailbox_pop(&g_profile, &m);
    if (v->has_mailbox) {
        require(pop_rc == POPOPX_OK, v->id, "expected a mailbox push");
        require_mailbox(v, &m);
    } else {
        require(pop_rc == POPOPX_ERR_EMPTY, v->id,
                "mailbox should have stayed empty");
    }
}

typedef struct mtu_capture {
    uint8_t stream[2 + PECS_MAX_FRAME_SIZE];
    size_t off;
    size_t sizes[MAX_SIZES];
    size_t size_count;
} mtu_capture;

static int mtu_notify(void *ctx, const uint8_t *data, size_t len)
{
    mtu_capture *c = (mtu_capture *)ctx;

    if (c->size_count < MAX_SIZES)
        c->sizes[c->size_count] = len;
    c->size_count++;
    if (c->off + len <= sizeof(c->stream)) {
        memcpy(c->stream + c->off, data, len);
        c->off += len;
    }
    return 0;
}

static void validate_mtu(const vector_t *v)
{
    mtu_capture c;
    uint8_t sha[32];
    int i;

    memset(&c, 0, sizeof(c));
    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    require(pecs_ble_tx_queue(&g_profile, v->raw, v->raw_len) == v->rc, v->id,
            "tx_queue rc differs");
    if (v->rc != POPOPX_OK) {
        pecs_ble_tx_pump(&g_profile, v->chunk_max, mtu_notify, &c);
        require(c.size_count == 0, v->id, "rejected frame produced a notify");
        return;
    }
    for (i = 0; i < 16 && (g_profile.tx.count || g_profile.tx.in_flight);
         i++) {
        pecs_ble_tx_pump(&g_profile, v->chunk_max, mtu_notify, &c);
        pecs_ble_tx_complete(&g_profile);
    }
    require(g_profile.tx.count == 0 && !g_profile.tx.in_flight, v->id,
            "MTU vector did not drain");
    require(c.size_count == v->size_count, v->id,
            "notification count differs");
    require(memcmp(c.sizes, v->sizes, v->size_count * sizeof(size_t)) == 0,
            v->id, "notification sizes differ");
    require(c.off == v->raw_len + 2, v->id, "stream lost bytes");
    require(c.stream[0] == (uint8_t)(v->raw_len & 0xff) &&
                c.stream[1] == (uint8_t)(v->raw_len >> 8),
            v->id, "prefix differs");
    require(memcmp(c.stream + 2, v->raw, v->raw_len) == 0, v->id,
            "stream bytes differ");
    sha256_of(c.stream, c.off, sha);
    require(memcmp(sha, v->stream_sha, sizeof(sha)) == 0, v->id,
            "stream digest differs");
}

static void run_and_validate(void)
{
    size_t i;

    for (i = 0; i < g_count; i++) {
        const vector_t *v = &g_vec[i];

        if (strcmp(v->lane, "credential_uri") == 0)
            validate_cred_uri(v);
        else if (strcmp(v->lane, "auth_gatt") == 0)
            validate_auth(v);
        else if (strcmp(v->lane, "auth_status") == 0)
            validate_auth_status(v);
        else if (strcmp(v->lane, "crl_gatt") == 0)
            validate_crl(v);
        else if (strcmp(v->lane, "mtu_clamp") == 0)
            validate_mtu(v);
        else
            die("unknown lane");
    }
}

/* ---- JSON emission ----------------------------------------------------- */

static void put_hex(FILE *f, const uint8_t *buf, size_t len)
{
    static char hex[2 * MAX_RAW + 1];

    hex_str(buf, len, hex);
    fprintf(f, "\"%s\"", hex);
}

static void put_sha(FILE *f, const uint8_t sha[32])
{
    char hex[65];

    hex_str(sha, 32, hex);
    fprintf(f, "\"%s\"", hex);
}

static void put_inputs(FILE *f, const vector_t *v)
{
    if (strcmp(v->lane, "auth_status") == 0) {
        fprintf(f, "      \"input_status\": {\"state\": %d, "
                   "\"reason\": %d},\n",
                v->input_state, v->input_reason);
        return;
    }
    if (strcmp(v->lane, "crl_gatt") == 0) {
        size_t k;

        fprintf(f, "      \"frames_hex\": [");
        for (k = 0; k < v->frame_count; k++) {
            if (k)
                fprintf(f, ", ");
            put_hex(f, v->frames[k], v->frame_len[k]);
        }
        fprintf(f, "],\n");
        fprintf(f, "      \"frame_count\": %zu,\n", v->frame_count);
        return;
    }
    if (v->preload_count) {
        size_t k;

        fprintf(f, "      \"preload_frames_hex\": [");
        for (k = 0; k < v->preload_count; k++) {
            if (k)
                fprintf(f, ", ");
            put_hex(f, v->preload[k], v->preload_len[k]);
        }
        fprintf(f, "],\n");
    }
    fprintf(f, "      \"raw_input_hex\": ");
    put_hex(f, v->raw, v->raw_len);
    fprintf(f, ",\n");
    fprintf(f, "      \"raw_input_len\": %zu,\n", v->raw_len);
    if (strcmp(v->lane, "mtu_clamp") == 0)
        fprintf(f, "      \"chunk_max\": %zu,\n", v->chunk_max);
}

static int terminal_rc(const vector_t *v)
{
    if (strcmp(v->lane, "crl_gatt") == 0 && v->frame_count)
        return v->frame_rc[v->frame_count - 1];
    return v->rc;
}

static void put_expectations(FILE *f, const vector_t *v, int manifest)
{
    int trc = terminal_rc(v);

    fprintf(f, "      \"expected_core_rc\": %d,\n", trc);
    fprintf(f, "      \"expected_core_rc_name\": \"%s\",\n", rc_name(trc));
    fprintf(f, "      \"expected_error\": \"%s\"", error_name(trc));
    if (manifest) {
        fprintf(f, "\n");
        return;
    }
    fprintf(f, ",\n");
    if (v->has_cred) {
        fprintf(f, "      \"expected_cred_sha256\": ");
        put_sha(f, v->cred_sha);
        fprintf(f, ",\n");
    }
    if (v->has_uri_len)
        fprintf(f, "      \"expected_uri_len\": %zu,\n", v->uri_len);
    if (v->has_status) {
        fprintf(f, "      \"expected_status\": {\"state\": %d, "
                   "\"reason_byte\": %d},\n",
                v->status_state, v->status_reason_byte);
    }
    if (v->has_mailbox) {
        fprintf(f, "      \"expected_mailbox\": {\"kind\": \"%s\", "
                   "\"len\": %zu, \"sha256\": ",
                v->mailbox_kind, v->mailbox_len);
        put_sha(f, v->mailbox_sha);
        fprintf(f, "},\n");
    } else if (strcmp(v->lane, "crl_gatt") == 0 ||
               strcmp(v->lane, "auth_gatt") == 0) {
        fprintf(f, "      \"expected_mailbox\": null,\n");
    }
    if (strcmp(v->lane, "crl_gatt") == 0) {
        size_t k;

        fprintf(f, "      \"expected_frame_rcs\": [");
        for (k = 0; k < v->frame_count; k++)
            fprintf(f, "%s%d", k ? ", " : "", v->frame_rc[k]);
        fprintf(f, "],\n");
    }
    if (v->has_sizes) {
        size_t k;

        fprintf(f, "      \"expected_notification_sizes\": [");
        for (k = 0; k < v->size_count; k++)
            fprintf(f, "%s%zu", k ? ", " : "", v->sizes[k]);
        fprintf(f, "],\n");
        fprintf(f, "      \"expected_stream_sha256\": ");
        put_sha(f, v->stream_sha);
        fprintf(f, ",\n");
    }
}

static void write_vectors(FILE *f)
{
    size_t i;

    fprintf(f, "{\n");
    fprintf(f, "  \"schema_version\": 1,\n");
    fprintf(f, "  \"profile\": \"POPOPX_MOBILE_PROFILE_V0_3\",\n");
    fprintf(f, "  \"contract\": \"MOBILE_PROFILE_V0_3_LANES\",\n");
    fprintf(f, "  \"embedded_commit\": \"%s\",\n", g_commit);
    fprintf(f, "  \"generator\": {\"name\": \"%s\", \"version\": \"%s\"},\n",
            GEN_NAME, GEN_VERSION);
    fprintf(f, "  \"vector_count\": %zu,\n", g_count);
    fprintf(f, "  \"vectors\": [\n");
    for (i = 0; i < g_count; i++) {
        const vector_t *v = &g_vec[i];

        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": \"%s\",\n", v->id);
        fprintf(f, "      \"category\": \"%s\",\n", v->category);
        fprintf(f, "      \"lane\": \"%s\",\n", v->lane);
        fprintf(f, "      \"executable_in_core\": true,\n");
        put_inputs(f, v);
        put_expectations(f, v, 0);
        fprintf(f, "      \"description\": \"%s\"\n", v->desc);
        fprintf(f, "    }%s\n", i + 1 == g_count ? "" : ",");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
}

static void write_manifest(FILE *f, const char *vectors_sha256,
                           size_t positive, size_t negative)
{
    size_t i;

    fprintf(f, "{\n");
    fprintf(f, "  \"schema_version\": 1,\n");
    fprintf(f, "  \"profile\": \"POPOPX_MOBILE_PROFILE_V0_3\",\n");
    fprintf(f, "  \"contract\": \"MOBILE_PROFILE_V0_3_LANES\",\n");
    fprintf(f, "  \"embedded_commit\": \"%s\",\n", g_commit);
    fprintf(f, "  \"generator\": {\"name\": \"%s\", \"version\": \"%s\"},\n",
            GEN_NAME, GEN_VERSION);
    fprintf(f, "  \"digest\": {\n");
    fprintf(f, "    \"algorithm\": \"SHA-256\",\n");
    fprintf(f, "    \"vectors_file\": \"profile-vectors.json\",\n");
    fprintf(f, "    \"vectors_sha256\": \"%s\"\n", vectors_sha256);
    fprintf(f, "  },\n");
    fprintf(f, "  \"vector_count\": %zu,\n", g_count);
    fprintf(f, "  \"positive_count\": %zu,\n", positive);
    fprintf(f, "  \"negative_count\": %zu,\n", negative);
    fprintf(f, "  \"trusted_context\": {\n");
    {
        char pub[2 * PECS_ED25519_PUB_LEN + 1];

        hex_str(g_device_pub, sizeof(g_device_pub), pub);
        fprintf(f, "    \"device_public_key_hex\": \"%s\",\n", pub);
        hex_str(g_issuer_pub, sizeof(g_issuer_pub), pub);
        fprintf(f, "    \"issuer_public_key_hex\": \"%s\"\n", pub);
    }
    fprintf(f, "  },\n");
    fprintf(f, "  \"vectors\": [\n");
    for (i = 0; i < g_count; i++) {
        const vector_t *v = &g_vec[i];

        fprintf(f, "    {\n");
        fprintf(f, "      \"id\": \"%s\",\n", v->id);
        fprintf(f, "      \"category\": \"%s\",\n", v->category);
        fprintf(f, "      \"lane\": \"%s\",\n", v->lane);
        fprintf(f, "      \"executable_in_core\": true,\n");
        put_expectations(f, v, 1);
        fprintf(f, "    }%s\n", i + 1 == g_count ? "" : ",");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
}

/* ---- MTU expectation helper ------------------------------------------- */

/* Expected notifications for a queued frame: the prefix alone, then
 * chunks of the effective window (0 -> 20 default, > 512 -> clamped). */
static void mtu_expect(vector_t *v, size_t chunk_max)
{
    size_t eff = chunk_max ? chunk_max : 20;
    uint8_t stream[2 + MAX_RAW];
    size_t off, remain;

    if (eff > PECS_BLE_ATT_VALUE_MAX)
        eff = PECS_BLE_ATT_VALUE_MAX;
    if (v->raw_len > PECS_MAX_FRAME_SIZE)
        die("mtu frame over PECS_MAX_FRAME_SIZE cannot expect success");
    v->has_sizes = 1;
    v->sizes[v->size_count++] = 2;
    for (remain = v->raw_len; remain;) {
        size_t n = remain < eff ? remain : eff;

        v->sizes[v->size_count++] = n;
        remain -= n;
    }
    stream[0] = (uint8_t)(v->raw_len & 0xff);
    stream[1] = (uint8_t)(v->raw_len >> 8);
    memcpy(stream + 2, v->raw, v->raw_len);
    off = v->raw_len + 2;
    sha256_of(stream, off, v->stream_sha);
}

/* ---- corpus ------------------------------------------------------------ */

int main(int argc, char **argv)
{
    popopx_identity id_dev, id_iss;
    popopx_signer signer_dev, signer_iss;
    uint8_t seed[32];
    popopx_credential cred193, cred161;
    uint8_t cred193_bytes[PECS_CRED_MAX_SIZE];
    uint8_t cred161_bytes[PECS_CRED_MAX_SIZE];
    size_t cred193_len = 0, cred161_len = 0;
    uint8_t crl0[PECS_CRL_MAX_SIZE], crl16[PECS_CRL_MAX_SIZE];
    size_t crl0_len, crl16_len;
    popopx_crl crl;
    size_t prefix_len = sizeof(PECS_PAIR_CRED_PREFIX) - 1;
    size_t positive = 0, negative = 0;
    size_t i;
    int j;
    FILE *f;

    if (argc != 3) {
        fprintf(stderr,
                "usage: profile_vector_gen <out_dir> <embedded_commit_sha>\n");
        return 2;
    }
    if (strlen(argv[2]) != 40)
        die("embedded commit must be a 40-hex sha");
    strcpy(g_commit, argv[2]);

    for (j = 0; j < 32; j++)
        seed[j] = (uint8_t)(0x11 + j);
    check_rc(popopx_identity_from_seed(&id_dev, seed), "identity dev");
    popopx_signer_software(&signer_dev, &id_dev);
    memcpy(g_device_pub, id_dev.pub, sizeof(g_device_pub));
    for (j = 0; j < 32; j++)
        seed[j] = (uint8_t)(0x51 + j);
    check_rc(popopx_identity_from_seed(&id_iss, seed), "identity iss");
    popopx_signer_software(&signer_iss, &id_iss);
    memcpy(g_issuer_pub, id_iss.pub, sizeof(g_issuer_pub));

    /* A real signed credential, 193 bytes (32-byte label). */
    memset(&cred193, 0, sizeof(cred193));
    cred193.version = 1;
    cred193.capabilities = 0x001f;
    cred193.serial = 7;
    cred193.not_before = 1700000000;
    memcpy(cred193.subject, g_device_pub, PECS_ED25519_PUB_LEN);
    memcpy(cred193.label, "POPOPX-INTEROP-V03-CRED-LABEL-32", 32);
    cred193.label_len = 32;
    check_rc(popopx_credential_issue_signed(&signer_iss, &cred193,
                                            cred193_bytes,
                                            sizeof(cred193_bytes),
                                            &cred193_len),
             "issue cred193");
    if (cred193_len != PECS_CRED_MAX_SIZE)
        die("cred193 is not 193 bytes");

    /* A real signed credential, 161 bytes (empty label). */
    memset(&cred161, 0, sizeof(cred161));
    cred161.version = 1;
    cred161.capabilities = 0x0003;
    cred161.serial = 8;
    cred161.not_before = 1700000000;
    memcpy(cred161.subject, g_device_pub, PECS_ED25519_PUB_LEN);
    check_rc(popopx_credential_issue_signed(&signer_iss, &cred161,
                                            cred161_bytes,
                                            sizeof(cred161_bytes),
                                            &cred161_len),
             "issue cred161");
    if (cred161_len != PECS_CRED_HEADER_SIZE + PECS_ED25519_SIG_LEN)
        die("cred161 is not 161 bytes");

    /* Real signed CRLs: 0 entries (120 B) and 16 entries (760 B). */
    crl0_len = build_crl(&crl, &signer_iss, 0, 1, crl0, sizeof(crl0));
    crl16_len = build_crl(&crl, &signer_iss, 16, 2, crl16, sizeof(crl16));
    if (crl0_len != PECS_BLE_CRL_LEGACY_MIN)
        die("crl0 is not 120 bytes");
    if (crl16_len != PECS_CRL_MAX_SIZE)
        die("crl16 is not 760 bytes");

    /* ================= credential_uri lane ================= */
    {
        vector_t *v;
        char u[PECS_PAIR_URI_MAX];

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("positive_cred_uri_binary_193", "positive",
                    "credential_uri",
                    "The exact URI a phone emits for the 193-byte binary "
                    "PC credential; decodes to the same 193 bytes.");
        vec_text(v, u);
        v->rc = POPOPX_OK;
        v->has_cred = 1;
        sha256_of(cred193_bytes, cred193_len, v->cred_sha);

        build_cred_uri(cred161_bytes, cred161_len, u, sizeof(u));
        v = vec_new("positive_cred_uri_min_161", "positive",
                    "credential_uri",
                    "Minimal signed credential (empty label, 161 bytes) "
                    "URI round-trip.");
        vec_text(v, u);
        v->rc = POPOPX_OK;
        v->has_cred = 1;
        sha256_of(cred161_bytes, cred161_len, v->cred_sha);

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_scheme_http", "negative",
                    "credential_uri",
                    "An https scheme fails the exact literal prefix.");
        u[0] = 'h'; u[1] = 't'; u[2] = 't'; u[3] = 'p'; u[4] = 's';
        u[5] = ':'; u[6] = '/';
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_scheme_case", "negative",
                    "credential_uri",
                    "POPOPX:// is rejected: the prefix comparison is "
                    "case-sensitive.");
        for (j = 0; j < 6; j++)
            u[j] = (char)(u[j] - 'a' + 'A');
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_version_zero", "negative",
                    "credential_uri",
                    "v=0 never existed; the literal prefix rejects it.");
        u[16] = '0';
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_version_two", "negative",
                    "credential_uri",
                    "v=2 is rejected, never downgraded.");
        u[16] = '2';
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_nonb64url_char", "negative",
                    "credential_uri",
                    "A '!' in the payload is outside the base64url "
                    "alphabet.");
        u[24] = '!';
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_equals_padding", "negative",
                    "credential_uri",
                    "A trailing '=' would decode to 194 bytes, one more "
                    "than PECS_CRED_MAX_SIZE, so the bound fires first.");
        strcat(u, "=");
        vec_text(v, u);
        v->rc = POPOPX_ERR_BUFFER;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_len_mod4_1", "negative",
                    "credential_uri",
                    "A payload length of 1 mod 4 cannot be base64url.");
        u[prefix_len + 257] = '\0';
        vec_text(v, u);
        v->rc = POPOPX_ERR_ARG;

        build_cred_uri(cred193_bytes, cred193_len, u, sizeof(u));
        v = vec_new("negative_cred_truncated_60", "negative",
                    "credential_uri",
                    "Valid alphabet decoding to 60 bytes is below the "
                    "credential minimum (161).");
        u[prefix_len + 80] = '\0';
        vec_text(v, u);
        v->rc = POPOPX_ERR_CREDENTIAL;

        {
            uint8_t mut[PECS_CRED_MAX_SIZE];

            memcpy(mut, cred193_bytes, cred193_len);
            mut[0] = 'Q';
            build_cred_uri(mut, cred193_len, u, sizeof(u));
            v = vec_new("negative_cred_magic_wrong", "negative",
                        "credential_uri",
                        "The right length but the 'PC' magic does not "
                        "match.");
            vec_text(v, u);
            v->rc = POPOPX_ERR_CREDENTIAL;
        }

        {
            uint8_t mut[PECS_CRED_MAX_SIZE];

            memcpy(mut, cred193_bytes, cred193_len);
            mut[2] = 2;
            build_cred_uri(mut, cred193_len, u, sizeof(u));
            v = vec_new("negative_cred_version_byte_two", "negative",
                        "credential_uri",
                        "A serialised version byte of 2 is rejected by the "
                        "credential decoder.");
            vec_text(v, u);
            v->rc = POPOPX_ERR_CREDENTIAL;
        }

        {
            uint8_t mut[PECS_CRED_MAX_SIZE];

            memcpy(mut, cred193_bytes, cred193_len);
            mut[96] = 33;
            build_cred_uri(mut, cred193_len, u, sizeof(u));
            v = vec_new("negative_cred_label_len_33", "negative",
                        "credential_uri",
                        "label_len above PECS_CRED_MAX_LABEL (32) is "
                        "rejected.");
            vec_text(v, u);
            v->rc = POPOPX_ERR_CREDENTIAL;
        }

        {
            uint8_t big[195];

            memset(big, 0x41, sizeof(big));
            build_cred_uri(big, sizeof(big), u, sizeof(u));
            v = vec_new("negative_cred_oversize_195", "negative",
                        "credential_uri",
                        "A payload decoding to 195 bytes exceeds "
                        "PECS_CRED_MAX_SIZE before the credential decoder "
                        "runs.");
            vec_text(v, u);
            v->rc = POPOPX_ERR_BUFFER;
        }
    }

    /* ================= auth_gatt lane ================= */
    {
        vector_t *v;

        v = vec_new("positive_auth_write_193", "positive", "auth_gatt",
                    "193-byte binary PC credential in one 0005 write: "
                    "accepted and queued, status RECEIVED.");
        vec_raw(v, cred193_bytes, cred193_len);
        v->rc = POPOPX_OK;
        vec_mailbox(v, "AUTH", cred193_bytes, cred193_len);
        vec_status(v, PECS_BLE_AUTH_RECEIVED, 0);

        v = vec_new("positive_auth_write_min_161", "positive", "auth_gatt",
                    "Minimum 161-byte signed credential in one write.");
        vec_raw(v, cred161_bytes, cred161_len);
        v->rc = POPOPX_OK;
        vec_mailbox(v, "AUTH", cred161_bytes, cred161_len);
        vec_status(v, PECS_BLE_AUTH_RECEIVED, 0);

        {
            uint8_t over[PECS_CRED_MAX_SIZE + 1];

            memcpy(over, cred193_bytes, cred193_len);
            over[cred193_len] = 0x00;
            v = vec_new("negative_auth_write_194", "negative", "auth_gatt",
                        "One byte over PECS_CRED_MAX_SIZE is refused before "
                        "the mailbox; status stays IDLE, never RECEIVED.");
            vec_raw(v, over, sizeof(over));
            v->rc = POPOPX_ERR_ARG;
            vec_status(v, PECS_BLE_AUTH_IDLE, 0);
        }

        v = vec_new("negative_auth_write_zero", "negative", "auth_gatt",
                    "A zero-length 0005 write is refused.");
        v->rc = POPOPX_ERR_ARG;
        vec_status(v, PECS_BLE_AUTH_IDLE, 0);

        v = vec_new("negative_auth_write_mailbox_full", "negative",
                    "auth_gatt",
                    "With both mailbox slots holding CRLs the Auth write is "
                    "refused (FULL), status stays IDLE, and the first pop "
                    "still returns the CRL - the refused Auth write "
                    "overwrote nothing.");
        vec_preload(v, crl0, crl0_len);
        vec_preload(v, crl0, crl0_len);
        vec_raw(v, cred193_bytes, cred193_len);
        v->rc = POPOPX_ERR_FULL;
        vec_mailbox(v, "CRL", crl0, crl0_len);
        vec_status(v, PECS_BLE_AUTH_IDLE, 0);

        v = vec_new("positive_auth_status_applied", "positive",
                    "auth_status",
                    "APPLIED is state 4 with reason byte 0 on read-back.");
        v->has_input_status = 1;
        v->input_state = PECS_BLE_AUTH_APPLIED;
        v->input_reason = 0;
        v->rc = POPOPX_OK;
        vec_status(v, PECS_BLE_AUTH_APPLIED, 0);

        v = vec_new("positive_auth_status_failed_reason", "positive",
                    "auth_status",
                    "FAILED reports its POPOPX_ERR_* cause: -12 "
                    "(POPOPX_ERR_CREDENTIAL) reads back as state 5 with "
                    "the int8 reason byte 0xF4.");
        v->has_input_status = 1;
        v->input_state = PECS_BLE_AUTH_FAILED;
        v->input_reason = POPOPX_ERR_CREDENTIAL;
        v->rc = POPOPX_OK;
        vec_status(v, PECS_BLE_AUTH_FAILED, (uint8_t)POPOPX_ERR_CREDENTIAL);
    }

    /* ================= crl_gatt lane ================= */
    {
        vector_t *v;
        uint8_t begin[PECS_BLE_CRL_BEGIN_LEN];
        uint8_t broken[PECS_CRL_MAX_SIZE];
        uint8_t f[PECS_BLE_CRL_CHUNK_HDR + 20];

        v = vec_new("positive_crl_legacy_min_120", "positive", "crl_gatt",
                    "The smallest legal legacy CRL (0 entries, 120 bytes) "
                    "in one 'P' write.");
        vec_frame(v, crl0, crl0_len, POPOPX_OK);
        vec_mailbox(v, "CRL", crl0, crl0_len);

        v = vec_new("positive_crl_legacy_max_760", "positive", "crl_gatt",
                    "The largest legal legacy CRL (16 entries, 760 bytes) "
                    "in one 'P' write.");
        vec_frame(v, crl16, crl16_len, POPOPX_OK);
        vec_mailbox(v, "CRL", crl16, crl16_len);

        v = vec_new("negative_crl_legacy_119", "negative", "crl_gatt",
                    "One byte under the legacy minimum is refused early.");
        vec_frame(v, crl0, crl0_len - 1, POPOPX_ERR_ARG);

        {
            uint8_t over[PECS_CRL_MAX_SIZE + 1];

            memcpy(over, crl16, crl16_len);
            over[crl16_len] = 0x00;
            v = vec_new("negative_crl_legacy_761", "negative", "crl_gatt",
                        "One byte over PECS_CRL_MAX_SIZE is refused early.");
            vec_frame(v, over, sizeof(over), POPOPX_ERR_ARG);
        }

        v = vec_new("negative_crl_empty", "negative", "crl_gatt",
                    "A zero-length 0006 write is refused.");
        vec_frame(v, "", 0, POPOPX_ERR_ARG);

        /* v0.3 fragments: complete 760-byte CRL in one BEGIN + 244-byte
         * chunks (the MTU 247 write window). */
        v = vec_new("positive_crl_frag_single_begin_760", "positive",
                    "crl_gatt",
                    "v0.3 BEGIN in one frame, 244-byte CHUNKs (MTU 247 "
                    "window), COMPLETE commits the exact 760 bytes.");
        begin_payload(begin, crl16, crl16_len, 2);
        append_begin_frames(v, 8, begin, PECS_BLE_CRL_BEGIN_LEN);
        append_chunk_frames(v, 8, crl16, crl16_len, 244, POPOPX_OK);
        append_complete(v, 8, POPOPX_OK);
        vec_mailbox(v, "CRL", crl16, crl16_len);

        /* v0.3 fragments at MTU 23: BEGIN parts 17/17/4, 14-byte CHUNKs. */
        v = vec_new("positive_crl_frag_mtu23_760", "positive", "crl_gatt",
                    "The MTU 23 sequence: BEGIN split 17/17/4 and 14-byte "
                    "CHUNKs still reassemble the exact 760 bytes.");
        begin_payload(begin, crl16, crl16_len, 2);
        append_begin_frames(v, 9, begin, 17);
        append_chunk_frames(v, 9, crl16, crl16_len, 14, POPOPX_OK);
        append_complete(v, 9, POPOPX_OK);
        vec_mailbox(v, "CRL", crl16, crl16_len);

        /* A missing sequence number drops the reassembly. */
        v = vec_new("negative_crl_frag_seq_gap", "negative", "crl_gatt",
                    "A missing sequence number drops the reassembly; the "
                    "following COMPLETE then has nothing to commit.");
        begin_payload(begin, crl0, crl0_len, 1);
        append_begin_frames(v, 3, begin, PECS_BLE_CRL_BEGIN_LEN);
        f[0] = PECS_BLE_CRL_OP_CHUNK; f[1] = 3;
        f[2] = 0; f[3] = 0; f[4] = 0; f[5] = 0;
        memcpy(f + 6, crl0, 20);
        vec_frame(v, f, 26, POPOPX_OK);
        f[2] = 2; /* seq 2 while seq 1 is due */
        memcpy(f + 6, crl0 + 20, 20);
        vec_frame(v, f, 26, POPOPX_ERR_STATE);
        append_complete(v, 3, POPOPX_ERR_ARG);

        /* A chunk at the wrong offset is a protocol violation. */
        v = vec_new("negative_crl_frag_offset", "negative", "crl_gatt",
                    "A chunk whose offset does not match the bytes already "
                    "reassembled drops the transaction.");
        begin_payload(begin, crl0, crl0_len, 1);
        append_begin_frames(v, 4, begin, PECS_BLE_CRL_BEGIN_LEN);
        f[0] = PECS_BLE_CRL_OP_CHUNK; f[1] = 4;
        f[2] = 0; f[3] = 0; f[4] = 0; f[5] = 0;
        memcpy(f + 6, crl0, 20);
        vec_frame(v, f, 26, POPOPX_OK);
        f[2] = 1; f[4] = 40; /* offset 40 while 20 bytes are in */
        memcpy(f + 6, crl0 + 20, 20);
        vec_frame(v, f, 26, POPOPX_ERR_STATE);

        /* The declared digest is checked at COMPLETE; mismatch applies
         * nothing. */
        memcpy(broken, crl0, crl0_len);
        broken[100] ^= 0x5a;
        v = vec_new("negative_crl_frag_digest", "negative", "crl_gatt",
                    "Every fragment arrives but the reassembled bytes do "
                    "not match the digest declared in BEGIN; COMPLETE "
                    "refuses and the mailbox stays empty.");
        begin_payload(begin, crl0, crl0_len, 1); /* digest of the good CRL */
        append_begin_frames(v, 5, begin, PECS_BLE_CRL_BEGIN_LEN);
        append_chunk_frames(v, 5, broken, crl0_len, 60, POPOPX_OK);
        append_complete(v, 5, POPOPX_ERR_AUTH);

        /* Declared total out of range: rejected when BEGIN completes. */
        v = vec_new("negative_crl_begin_total_low", "negative", "crl_gatt",
                    "A declared total below header+signature is rejected "
                    "as soon as BEGIN is complete.");
        begin_payload(begin, crl0, crl0_len, 1);
        begin[0] = 100; begin[1] = 0;
        append_begin_frames(v, 1, begin, PECS_BLE_CRL_BEGIN_LEN);
        v->frame_rc[v->frame_count - 1] = POPOPX_ERR_ARG;

        v = vec_new("negative_crl_begin_total_high", "negative", "crl_gatt",
                    "A declared total above PECS_CRL_MAX_SIZE is rejected "
                    "as soon as BEGIN is complete.");
        begin_payload(begin, crl0, crl0_len, 1);
        begin[0] = 0x20; begin[1] = 0x03; /* 800 */
        append_begin_frames(v, 1, begin, PECS_BLE_CRL_BEGIN_LEN);
        v->frame_rc[v->frame_count - 1] = POPOPX_ERR_ARG;

        /* Duplicate BEGIN of the active transaction. */
        v = vec_new("negative_crl_frag_dup_begin", "negative", "crl_gatt",
                    "A repeated BEGIN of the active transaction is a state "
                    "violation and drops the reassembly.");
        begin_payload(begin, crl0, crl0_len, 1);
        {
            uint8_t bf[PECS_BLE_CRL_BEGIN_HDR + 17];

            bf[0] = PECS_BLE_CRL_OP_BEGIN;
            bf[1] = 6;
            bf[2] = 0;
            memcpy(bf + 3, begin, 17);
            vec_frame(v, bf, sizeof(bf), POPOPX_OK);
            vec_frame(v, bf, sizeof(bf), POPOPX_ERR_STATE);
        }
    }

    /* ================= mtu_clamp lane ================= */
    {
        static uint8_t frame[PECS_MAX_FRAME_SIZE + 1];
        vector_t *v;
        struct {
            const char *id;
            size_t len;
            size_t chunk_max;
            const char *desc;
        } cases[] = {
            {"positive_mtu600_window514", 600, 514,
             "A 600-byte frame at the MTU 517 window (514) is served as "
             "[2, 512, 88]: the prefix, one legal 512-byte value, the "
             "rest."},
            {"positive_mtu1024_max_frame", PECS_MAX_FRAME_SIZE, 514,
             "The largest legal frame splits into [2, 512, 512]."},
            {"positive_mtu512_exact", 512, 514,
             "A 512-byte frame plus prefix is served as [2, 512]: the "
             "clamp equals the frame."},
            {"positive_mtu511_below", 511, 514,
             "A 511-byte frame stays under the clamp in one value."},
            {"positive_mtu34_min_window20", PECS_D2D_HEADER_SIZE, 20,
             "The smallest frame (34 bytes) at the MTU 23 window (20) is "
             "served as [2, 20, 14]."},
            {"positive_mtu40_chunk_max_zero", 40, 0,
             "chunk_max 0 selects the 20-byte default window."},
        };
        size_t k, b;

        for (b = 0; b < sizeof(frame); b++)
            frame[b] = (uint8_t)(0x33 + b);
        for (k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
            v = vec_new(cases[k].id, "positive", "mtu_clamp",
                        cases[k].desc);
            vec_raw(v, frame, cases[k].len);
            v->chunk_max = cases[k].chunk_max;
            v->rc = POPOPX_OK;
            mtu_expect(v, cases[k].chunk_max);
        }

        v = vec_new("negative_mtu_frame_33", "negative", "mtu_clamp",
                    "A frame shorter than the 34-byte D2D header is "
                    "refused; nothing is queued or notified.");
        vec_raw(v, frame, PECS_D2D_HEADER_SIZE - 1);
        v->chunk_max = 20;
        v->rc = POPOPX_ERR_ARG;

        v = vec_new("negative_mtu_frame_1025", "negative", "mtu_clamp",
                    "A frame over PECS_MAX_FRAME_SIZE is refused; nothing "
                    "is queued or notified.");
        vec_raw(v, frame, PECS_MAX_FRAME_SIZE + 1);
        v->chunk_max = 20;
        v->rc = POPOPX_ERR_ARG;
    }

    for (i = 0; i < g_count; i++) {
        if (strcmp(g_vec[i].category, "positive") == 0)
            positive++;
        else
            negative++;
    }

    /* Re-run every vector against the production core before writing. */
    run_and_validate();

    {
        static char vectors_path[1024];
        static char manifest_path[1024];
        static uint8_t vectors_bytes[1024 * 1024];
        size_t vectors_size;
        uint8_t vectors_sha[32];
        char vectors_sha_hex[65];

        snprintf(vectors_path, sizeof(vectors_path),
                 "%s/profile-vectors.json", argv[1]);
        snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
                 argv[1]);

        f = fopen(vectors_path, "wb");
        if (!f)
            die("cannot write profile-vectors.json");
        write_vectors(f);
        if (fclose(f) != 0)
            die("cannot close profile-vectors.json");
        f = fopen(vectors_path, "rb");
        if (!f)
            die("cannot reopen profile-vectors.json");
        vectors_size = fread(vectors_bytes, 1, sizeof(vectors_bytes), f);
        if (vectors_size == 0 || !feof(f))
            die("profile-vectors.json read failed");
        fclose(f);
        sha256_of(vectors_bytes, vectors_size, vectors_sha);
        hex_str(vectors_sha, 32, vectors_sha_hex);

        f = fopen(manifest_path, "wb");
        if (!f)
            die("cannot write manifest.json");
        write_manifest(f, vectors_sha_hex, positive, negative);
        if (fclose(f) != 0)
            die("cannot close manifest.json");

        printf("wrote %zu vectors (%zu positive, %zu negative) to %s\n",
               g_count, positive, negative, argv[1]);
    }
    return 0;
}

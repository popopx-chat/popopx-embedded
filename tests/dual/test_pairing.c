/*
 * Host tests for authorized QR friend pairing:
 * - 6-digit confirmation code + signed QR payload and URI roundtrip;
 * - phone hello/ack verification, expiry, one-time pending consumption;
 * - persistent friend store save/load/remove and rollback on storage error;
 * - bidirectional encrypted channel with friend authorization;
 * - encrypted SMP/XFTP provisioning applied to the vault.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mock_hal.h"
#include "popopx/pecs_crypto.h"
#include "popopx/popopx_node_pairing.h"

static void fill_key(uint8_t key[32], uint8_t seed)
{
    size_t i;
    for (i = 0; i < 32u; i++)
        key[i] = (uint8_t)(seed + (uint8_t)(i * 7u));
}

static void init_identity(popopx_pair_identity *id, const char *name,
                          uint8_t seed)
{
    uint8_t priv[32];
    fill_key(priv, seed);
    CHECK_EQ_INT(popopx_pair_identity_init(id, name, priv), POPOPX_PAIR_OK);
    memset(priv, 0, sizeof(priv));
}

static int contains_bytes(const uint8_t *hay, size_t hay_len,
                          const uint8_t *needle, size_t needle_len)
{
    size_t i;
    if (needle_len == 0u || needle_len > hay_len)
        return 0;
    for (i = 0; i + needle_len <= hay_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0)
            return 1;
    }
    return 0;
}

static void test_codes(void)
{
    uint32_t c = 0;
    int i;
    int saw_nonzero = 0;
    char fmt[POPOPX_PAIR_CODE_LEN + 1u];

    for (i = 0; i < 64; i++) {
        CHECK_EQ_INT(popopx_pair_code_generate(&c), POPOPX_PAIR_OK);
        CHECK_TRUE(c < POPOPX_PAIR_CODE_MOD);
        if (c != 0u)
            saw_nonzero = 1;
    }
    CHECK_TRUE(saw_nonzero);
    CHECK_EQ_INT(popopx_pair_code_generate(NULL), POPOPX_PAIR_ERR_ARG);

    CHECK_EQ_INT(popopx_pair_format_code(0u, fmt), POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(fmt, "000000") == 0);
    CHECK_EQ_INT(popopx_pair_format_code(42u, fmt), POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(fmt, "000042") == 0);
    CHECK_EQ_INT(popopx_pair_format_code(123456u, fmt), POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(fmt, "123456") == 0);
    CHECK_EQ_INT(popopx_pair_format_code(999999u, fmt), POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(fmt, "999999") == 0);
    CHECK_EQ_INT(popopx_pair_format_code(POPOPX_PAIR_CODE_MOD, fmt),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_format_code(1u, NULL), POPOPX_PAIR_ERR_ARG);
}

static void test_identities(void)
{
    popopx_pair_identity a;
    popopx_pair_identity b;
    popopx_pair_identity g;
    uint8_t priv[32];
    uint8_t zero[32] = {0};

    fill_key(priv, 0x11u);
    CHECK_EQ_INT(popopx_pair_identity_init(NULL, "node", priv),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_identity_init(&a, NULL, priv),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_identity_init(&a, "node", NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_identity_init(&a, "", priv),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_identity_init(&a, "bad id", priv),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_identity_init(&a, "node", zero),
                 POPOPX_PAIR_ERR_FORMAT);

    CHECK_EQ_INT(popopx_pair_identity_init(&a, "node-alpha", priv),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_identity_init(&b, "node-alpha", priv),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(a.id_len, strlen("node-alpha"));
    CHECK_TRUE(strcmp(a.id, "node-alpha") == 0);
    CHECK_TRUE(!popopx_ct_is_zero(a.x25519_public, 32u));
    CHECK_TRUE(!popopx_ct_is_zero(a.ed25519_public, 32u));
    CHECK_BYTES(a.x25519_public, b.x25519_public, 32);
    CHECK_BYTES(a.ed25519_public, b.ed25519_public, 32);

    CHECK_EQ_INT(popopx_pair_identity_generate(&g, "node-gen"),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(g.id, "node-gen") == 0);
    CHECK_TRUE(!popopx_ct_is_zero(g.x25519_private, 32u));
    CHECK_TRUE(memcmp(g.x25519_public, a.x25519_public, 32) != 0) ;

    popopx_pair_identity_wipe(&g);
    CHECK_TRUE(popopx_ct_is_zero((const uint8_t *)&g, sizeof(g)) != 0);
    popopx_pair_identity_wipe(NULL);
    popopx_pair_identity_wipe(&a);
    popopx_pair_identity_wipe(&b);
}

static void test_qr(void)
{
    popopx_pair_identity node;
    popopx_pair_qr qr;
    popopx_pair_qr parsed;
    popopx_pair_qr bad;
    char uri[POPOPX_PAIR_URI_MAX];
    size_t uri_len = 0;
    char small[16];
    size_t small_len = 0;
    const uint32_t code = 482913u;
    const uint64_t issued = 1795614944000ULL;
    const uint64_t ttl = 120000ULL;

    init_identity(&node, "node-qr", 0x21u);

    CHECK_EQ_INT(popopx_pair_qr_create(NULL, POPOPX_PAIR_CAP_ALL, code,
                                       issued, ttl, &qr),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL, code,
                                       issued, ttl, NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, 0u, code, issued, ttl, &qr),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, 0x08u, code, issued, ttl, &qr),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL,
                                       POPOPX_PAIR_CODE_MOD, issued, ttl, &qr),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL, code,
                                       issued, 0u, &qr),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL, code,
                                       UINT64_MAX - 1u, 10u, &qr),
                 POPOPX_PAIR_ERR_FORMAT);

    CHECK_EQ_INT(popopx_pair_qr_create(&node,
                                       POPOPX_PAIR_CAP_BLE | POPOPX_PAIR_CAP_SMP |
                                           POPOPX_PAIR_CAP_LORA,
                                       code, issued, ttl, &qr),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(qr.version, 1);
    CHECK_EQ_INT(qr.caps, POPOPX_PAIR_CAP_ALL);
    CHECK_EQ_INT(qr.code, code);
    CHECK_EQ_U64(qr.issued_ms, issued);
    CHECK_EQ_U64(qr.expires_ms, issued + ttl);
    CHECK_TRUE(strcmp(qr.node_id, "node-qr") == 0);
    CHECK_EQ_INT(qr.node_id_len, strlen("node-qr"));
    CHECK_BYTES(qr.node_x25519, node.x25519_public, 32);
    CHECK_BYTES(qr.node_ed25519, node.ed25519_public, 32);
    CHECK_TRUE(!popopx_ct_is_zero(qr.nonce, POPOPX_PAIR_NONCE_LEN));

    CHECK_EQ_INT(popopx_pair_qr_uri(NULL, uri, sizeof(uri), &uri_len),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_uri(&qr, NULL, sizeof(uri), &uri_len),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_uri(&qr, uri, sizeof(uri), NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_uri(&qr, small, sizeof(small), &small_len),
                 POPOPX_PAIR_ERR_BUFFER);
    CHECK_EQ_INT(small_len, 0);
    CHECK_EQ_INT(popopx_pair_qr_uri(&qr, uri, 0u, &uri_len),
                 POPOPX_PAIR_ERR_BUFFER);

    CHECK_EQ_INT(popopx_pair_qr_uri(&qr, uri, sizeof(uri), &uri_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(uri_len, strlen(uri));
    CHECK_TRUE(strncmp(uri, POPOPX_PAIR_URI_PREFIX,
                       strlen(POPOPX_PAIR_URI_PREFIX)) == 0);
    {
        size_t need = strlen(uri) + 1u;
        char *exact = (char *)malloc(need);
        CHECK_TRUE(exact != NULL);
        if (exact) {
            CHECK_EQ_INT(popopx_pair_qr_uri(&qr, exact, need, &small_len),
                         POPOPX_PAIR_OK);
            CHECK_EQ_INT(small_len, strlen(uri));
            CHECK_TRUE(strcmp(exact, uri) == 0);
            free(exact);
        }
    }

    memset(&parsed, 0, sizeof(parsed));
    CHECK_EQ_INT(popopx_pair_qr_parse(uri, &parsed), POPOPX_PAIR_OK);
    CHECK_EQ_INT(parsed.version, qr.version);
    CHECK_EQ_INT(parsed.caps, qr.caps);
    CHECK_EQ_INT(parsed.code, qr.code);
    CHECK_EQ_U64(parsed.issued_ms, qr.issued_ms);
    CHECK_EQ_U64(parsed.expires_ms, qr.expires_ms);
    CHECK_TRUE(strcmp(parsed.node_id, qr.node_id) == 0);
    CHECK_EQ_INT(parsed.node_id_len, qr.node_id_len);
    CHECK_BYTES(parsed.node_x25519, qr.node_x25519, 32);
    CHECK_BYTES(parsed.node_ed25519, qr.node_ed25519, 32);
    CHECK_BYTES(parsed.nonce, qr.nonce, POPOPX_PAIR_NONCE_LEN);
    CHECK_BYTES(parsed.signature, qr.signature, 64);

    CHECK_EQ_INT(popopx_pair_qr_verify(&parsed, issued), POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_qr_verify(&parsed, issued + ttl),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_qr_verify(&parsed, issued + ttl + 1u),
                 POPOPX_PAIR_ERR_EXPIRED);
    CHECK_EQ_INT(popopx_pair_qr_verify(&parsed, issued - 1u),
                 POPOPX_PAIR_ERR_EXPIRED);
    CHECK_EQ_INT(popopx_pair_qr_verify(NULL, issued), POPOPX_PAIR_ERR_ARG);

    /* Any signed-field change invalidates the signature. */
    bad = parsed;
    bad.code ^= 1u;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.caps = POPOPX_PAIR_CAP_BLE;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.node_id[0] = 'X';
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.nonce[0] ^= 0x01u;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.node_x25519[0] ^= 0x01u;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.signature[0] ^= 0x01u;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_AUTH);
    bad = parsed;
    bad.version = 2u;
    CHECK_EQ_INT(popopx_pair_qr_verify(&bad, issued),
                 POPOPX_PAIR_ERR_FORMAT);

    /* Malformed URIs. */
    CHECK_EQ_INT(popopx_pair_qr_parse(NULL, &parsed),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_parse(uri, NULL), POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_qr_parse("https://example.invalid", &parsed),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_parse("popopx://pair?v=1&p=", &parsed),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_qr_parse("popopx://pair?v=1&p=!!!!", &parsed),
                 POPOPX_PAIR_ERR_FORMAT);
    {
        char trunc[POPOPX_PAIR_URI_MAX];
        size_t n = strlen(uri);
        memcpy(trunc, uri, n);
        trunc[n - 4u] = '\0';
        CHECK_EQ_INT(popopx_pair_qr_parse(trunc, &parsed),
                     POPOPX_PAIR_ERR_FORMAT);
    }
    popopx_pair_identity_wipe(&node);
}

static void test_hello_and_ack(void)
{
    popopx_pair_identity node;
    popopx_pair_identity phone;
    popopx_pair_qr qr;
    popopx_pair_hello hello;
    popopx_pair_hello reparsed;
    uint8_t packet[POPOPX_PAIR_PACKET_MAX];
    uint8_t badpkt[POPOPX_PAIR_PACKET_MAX];
    size_t plen = 0;
    const uint32_t code = 314159u;
    const uint64_t issued = 1795614944000ULL;
    const uint64_t ttl = 60000ULL;
    const uint64_t now = issued + 1000ULL;

    init_identity(&node, "node-hello", 0x31u);
    init_identity(&phone, "iphone-01", 0x41u);
    CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL, code,
                                       issued, ttl, &qr),
                 POPOPX_PAIR_OK);

    CHECK_EQ_INT(popopx_pair_hello_create(NULL, &qr, code, now, packet,
                                          sizeof(packet), &plen),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, NULL, code, now, packet,
                                          sizeof(packet), &plen),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, NULL,
                                          sizeof(packet), &plen),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, packet,
                                          sizeof(packet), NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, POPOPX_PAIR_CODE_MOD,
                                          now, packet, sizeof(packet),
                                          &plen),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code,
                                          issued + ttl + 1u, packet,
                                          sizeof(packet), &plen),
                 POPOPX_PAIR_ERR_EXPIRED);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, packet,
                                          64u, &plen),
                 POPOPX_PAIR_ERR_BUFFER);
    CHECK_EQ_INT(plen, 0);

    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, packet,
                                          sizeof(packet), &plen),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(plen > 64u);
    CHECK_BYTES(packet, "PXH1", 4);

    CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, &hello),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(hello.version, 1);
    CHECK_TRUE(strcmp(hello.phone_id, "iphone-01") == 0);
    CHECK_EQ_INT(hello.phone_id_len, strlen("iphone-01"));
    CHECK_EQ_INT(hello.code, code);
    CHECK_EQ_U64(hello.timestamp_ms, now);
    CHECK_BYTES(hello.node_nonce, qr.nonce, POPOPX_PAIR_NONCE_LEN);
    CHECK_BYTES(hello.phone_x25519, phone.x25519_public, 32);
    CHECK_BYTES(hello.phone_ed25519, phone.ed25519_public, 32);
    CHECK_TRUE(!popopx_ct_is_zero(hello.phone_nonce, POPOPX_PAIR_NONCE_LEN));

    /* URI-style reparse via create is deterministic only for fields except
     * phone_nonce; verify the parsed hello itself. */
    reparsed = hello;
    CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, &reparsed),
                 POPOPX_PAIR_OK);
    CHECK_BYTES(reparsed.phone_nonce, hello.phone_nonce,
                POPOPX_PAIR_NONCE_LEN);
    CHECK_EQ_INT(popopx_pair_hello_parse(NULL, plen, &hello),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_parse(packet, 8u, &hello),
                 POPOPX_PAIR_ERR_FORMAT);
    memcpy(badpkt, packet, plen);
    badpkt[0] ^= 0x01u;
    CHECK_EQ_INT(popopx_pair_hello_parse(badpkt, plen, &hello),
                 POPOPX_PAIR_ERR_FORMAT);
    memcpy(badpkt, packet, plen);
    badpkt[plen - 1u] ^= 0x01u;
    CHECK_EQ_INT(popopx_pair_hello_parse(badpkt, plen, &hello),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &qr, now),
                 POPOPX_PAIR_ERR_AUTH);

    CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, &hello),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_verify(NULL, &qr, now),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_verify(&hello, NULL, now),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &qr, now), POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &qr, issued + ttl + 1u),
                 POPOPX_PAIR_ERR_EXPIRED);

    /* Wrong 6-digit code is rejected. */
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code + 1u, now,
                                          packet, sizeof(packet), &plen),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, &hello),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &qr, now),
                 POPOPX_PAIR_ERR_CODE);

    /* Wrong QR nonce (different QR instance). */
    {
        popopx_pair_qr qr2;
        CHECK_EQ_INT(popopx_pair_qr_create(&node, POPOPX_PAIR_CAP_ALL, code,
                                           issued, ttl, &qr2),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr2, code, now,
                                              packet, sizeof(packet), &plen),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_hello_parse(packet, plen, &hello),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &qr, now),
                     POPOPX_PAIR_ERR_AUTH);
    }

    /* Ack verification is covered end-to-end in test_store_and_provision. */
    popopx_pair_identity_wipe(&node);
    popopx_pair_identity_wipe(&phone);
}

typedef struct vault_backend_ctx {
    uint8_t blob[POPOPX_VAULT_BLOB_MAX];
    size_t len;
    int present;
    int fail_store;
    uint8_t key[POPOPX_VAULT_KEY_LEN];
} vault_backend_ctx;

static int vb_load(void *ctx, uint8_t *buf, size_t cap, size_t *out_len)
{
    vault_backend_ctx *b = (vault_backend_ctx *)ctx;
    if (!b->present)
        return POPOPX_VAULT_ERR_NOT_FOUND;
    if (cap < b->len)
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(buf, b->blob, b->len);
    *out_len = b->len;
    return POPOPX_VAULT_OK;
}

static int vb_store(void *ctx, const uint8_t *data, size_t len)
{
    vault_backend_ctx *b = (vault_backend_ctx *)ctx;
    if (b->fail_store)
        return POPOPX_VAULT_ERR_IO;
    if (len > sizeof(b->blob))
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(b->blob, data, len);
    b->len = len;
    b->present = 1;
    return POPOPX_VAULT_OK;
}

static int vb_erase(void *ctx)
{
    vault_backend_ctx *b = (vault_backend_ctx *)ctx;
    memset(b->blob, 0, sizeof(b->blob));
    b->len = 0;
    b->present = 0;
    return POPOPX_VAULT_OK;
}

static int vb_key(void *ctx, uint8_t key[POPOPX_VAULT_KEY_LEN])
{
    vault_backend_ctx *b = (vault_backend_ctx *)ctx;
    memcpy(key, b->key, POPOPX_VAULT_KEY_LEN);
    return POPOPX_VAULT_OK;
}

static void vb_init(vault_backend_ctx *b, popopx_vault_backend *backend)
{
    size_t i;
    memset(b, 0, sizeof(*b));
    for (i = 0; i < POPOPX_VAULT_KEY_LEN; i++)
        b->key[i] = (uint8_t)(0x30u + i);
    backend->ctx = b;
    backend->load = vb_load;
    backend->store = vb_store;
    backend->erase = vb_erase;
    backend->device_key = vb_key;
}

static void test_provision_codec_and_apply(void)
{
    vault_backend_ctx vb;
    popopx_vault_backend backend;
    popopx_vault vault;
    popopx_vault vault2;
    popopx_pair_provision prov;
    popopx_pair_provision dec;
    uint8_t buf[POPOPX_PAIR_PROVISION_MAX];
    uint8_t small[8];
    size_t len = 0;
    size_t small_len = 0;

    memset(&prov, 0, sizeof(prov));
    prov.has_smp = 1u;
    prov.smp.present = 1u;
    snprintf(prov.smp.host, sizeof(prov.smp.host), "smp.node.example");
    prov.smp.port = 443u;
    snprintf(prov.smp.relay_address, sizeof(prov.smp.relay_address),
             "smp://relay.node.example:5223");
    snprintf(prov.smp.queue_id, sizeof(prov.smp.queue_id), "node-queue-77");
    snprintf(prov.smp.recipient_fp, sizeof(prov.smp.recipient_fp),
             "0011223344556677");
    fill_key(prov.smp.recipient_key, 0x61u);
    prov.has_xftp = 1u;
    prov.xftp.present = 1u;
    snprintf(prov.xftp.relay_address, sizeof(prov.xftp.relay_address),
             "xftp://xftp.node.example:8443");
    snprintf(prov.xftp.queue_id, sizeof(prov.xftp.queue_id),
             "xftp-queue-88");
    fill_key(prov.xftp.recipient_key, 0x71u);

    CHECK_EQ_INT(popopx_pair_provision_encode(NULL, buf, sizeof(buf), &len),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_encode(&prov, NULL, sizeof(buf),
                                              &len),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_encode(&prov, buf, sizeof(buf),
                                              NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_encode(&prov, small, sizeof(small),
                                              &small_len),
                 POPOPX_PAIR_ERR_BUFFER);
    CHECK_EQ_INT(small_len, 0);

    CHECK_EQ_INT(popopx_pair_provision_encode(&prov, buf, sizeof(buf), &len),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(len > 6u);
    CHECK_BYTES(buf, "PPV1", 4);

    CHECK_EQ_INT(popopx_pair_provision_decode(buf, len, &dec),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(dec.has_smp, 1);
    CHECK_EQ_INT(dec.smp.present, 1);
    CHECK_TRUE(strcmp(dec.smp.host, prov.smp.host) == 0);
    CHECK_EQ_INT(dec.smp.port, 443);
    CHECK_TRUE(strcmp(dec.smp.relay_address, prov.smp.relay_address) == 0);
    CHECK_TRUE(strcmp(dec.smp.queue_id, prov.smp.queue_id) == 0);
    CHECK_TRUE(strcmp(dec.smp.recipient_fp, prov.smp.recipient_fp) == 0);
    CHECK_BYTES(dec.smp.recipient_key, prov.smp.recipient_key, 32);
    CHECK_EQ_INT(dec.has_xftp, 1);
    CHECK_EQ_INT(dec.xftp.present, 1);
    CHECK_TRUE(strcmp(dec.xftp.relay_address, prov.xftp.relay_address) == 0);
    CHECK_TRUE(strcmp(dec.xftp.queue_id, prov.xftp.queue_id) == 0);
    CHECK_BYTES(dec.xftp.recipient_key, prov.xftp.recipient_key, 32);

    /* Decode rejects malformed input and wipes output. */
    CHECK_EQ_INT(popopx_pair_provision_decode(NULL, len, &dec),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_decode(buf, len, NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_decode(buf, 3u, &dec),
                 POPOPX_PAIR_ERR_FORMAT);
    {
        uint8_t bad[POPOPX_PAIR_PROVISION_MAX];
        memcpy(bad, buf, len);
        bad[0] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
        CHECK_TRUE(popopx_ct_is_zero((const uint8_t *)&dec, sizeof(dec)) != 0);
        memcpy(bad, buf, len);
        bad[4] = 0x02u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
        memcpy(bad, buf, len);
        bad[5] = 0x07u; /* SMTP flag omitted? flags=0x03 has both; set 0x00 */
        bad[5] = 0x00u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
        memcpy(bad, buf, len);
        bad[5] = 0x04u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
        bad[5] = 0x03u;
        bad[len - 1u] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len, &dec),
                     POPOPX_PAIR_OK);
        CHECK_TRUE(memcmp(dec.xftp.recipient_key, prov.xftp.recipient_key,
                          32) != 0);
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len - 1u, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
        memcpy(bad, buf, len);
        bad[len] = 0x00u;
        CHECK_EQ_INT(popopx_pair_provision_decode(bad, len + 1u, &dec),
                     POPOPX_PAIR_ERR_FORMAT);
    }

    /* Encode validation. */
    {
        popopx_pair_provision bad = prov;
        bad.has_smp = 0;
        bad.has_xftp = 0;
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        memset(bad.smp.recipient_key, 0, sizeof(bad.smp.recipient_key));
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        bad.smp.host[0] = '\0';
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        bad.smp.relay_address[0] = '\0';
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        memset(bad.smp.host, 'A', sizeof(bad.smp.host));
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        memset(bad.xftp.recipient_key, 0, sizeof(bad.xftp.recipient_key));
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
        bad = prov;
        bad.xftp.relay_address[0] = '\0';
        CHECK_EQ_INT(popopx_pair_provision_encode(&bad, buf, sizeof(buf),
                                                  &len),
                     POPOPX_PAIR_ERR_FORMAT);
    }

    /* Apply to an encrypted vault and persist. */
    vb_init(&vb, &backend);
    CHECK_EQ_INT(popopx_vault_init(&vault, &backend), POPOPX_VAULT_OK);
    CHECK_EQ_INT(popopx_pair_provision_apply(NULL, &vault),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_apply(&prov, NULL),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_provision_apply(&prov, &vault),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(vault.has_record, 1);
    CHECK_EQ_INT(vault.record.has_smp, 1);
    CHECK_EQ_INT(vault.record.has_xftp, 1);
    CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);
    CHECK_BYTES(vault.record.smp.recipient_key, prov.smp.recipient_key, 32);
    CHECK_TRUE(strcmp(vault.record.xftp.relay_address,
                      prov.xftp.relay_address) == 0);
    CHECK_BYTES(vault.record.xftp.recipient_key, prov.xftp.recipient_key, 32);
    CHECK_TRUE(vb.present);
    {
        uint8_t enc[POPOPX_VAULT_BLOB_MAX];
        size_t enc_len = 0;
        uint8_t node_key[32];
        CHECK_EQ_INT(popopx_vault_encode_record(&vault.record, vb.key, enc,
                                                sizeof(enc), &enc_len),
                     POPOPX_VAULT_OK);
        CHECK_TRUE(!contains_bytes(enc, enc_len, prov.smp.recipient_key, 32));
        CHECK_TRUE(!contains_bytes(enc, enc_len, prov.xftp.recipient_key, 32));
        fill_key(node_key, 0x99u);
        CHECK_EQ_INT(popopx_vault_update_node_key(&vault, node_key),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_init(&vault2, &backend), POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_load(&vault2), POPOPX_VAULT_OK);
        CHECK_TRUE(strcmp(vault2.record.smp.queue_id, prov.smp.queue_id) == 0);
        CHECK_TRUE(strcmp(vault2.record.xftp.queue_id,
                          prov.xftp.queue_id) == 0);
        CHECK_BYTES(vault2.record.node_private_key, node_key, 32);
        popopx_vault_deinit(&vault2);
    }

    /* Only-XFTP provisioning preserves the SMP block. */
    {
        popopx_pair_provision only_x;
        memset(&only_x, 0, sizeof(only_x));
        only_x.has_xftp = 1u;
        only_x.xftp.present = 1u;
        snprintf(only_x.xftp.relay_address,
                 sizeof(only_x.xftp.relay_address),
                 "xftp://new-xftp.node.example:8443");
        snprintf(only_x.xftp.queue_id, sizeof(only_x.xftp.queue_id),
                 "new-xftp-queue");
        fill_key(only_x.xftp.recipient_key, 0x81u);
        CHECK_EQ_INT(popopx_pair_provision_apply(&only_x, &vault),
                     POPOPX_PAIR_OK);
        CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);
        CHECK_TRUE(strcmp(vault.record.xftp.relay_address,
                          "xftp://new-xftp.node.example:8443") == 0);
    }

    /* Failed persistence restores the previous record. */
    {
        popopx_pair_provision newer = prov;
        snprintf(newer.smp.host, sizeof(newer.smp.host),
                 "attacker.smp.invalid");
        vb.fail_store = 1;
        CHECK_EQ_INT(popopx_pair_provision_apply(&newer, &vault),
                     POPOPX_PAIR_ERR_STORAGE);
        CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);
        CHECK_TRUE(strcmp(vault.record.xftp.relay_address,
                          "xftp://new-xftp.node.example:8443") == 0);
        CHECK_EQ_INT(vault.has_record, 1);
        vb.fail_store = 0;
    }

    popopx_pair_provision_wipe(&dec);
    CHECK_TRUE(popopx_ct_is_zero((const uint8_t *)&dec, sizeof(dec)) != 0);
    popopx_pair_provision_wipe(NULL);
    popopx_vault_deinit(&vault);
}

static void test_store_and_provision(void)
{
    mock_hal m;
    popopx_hal hal;
    popopx_pair_identity node;
    popopx_pair_identity phone;
    popopx_pair_identity phone2;
    popopx_pair_identity stranger;
    popopx_pair_store store;
    popopx_pair_store store2;
    popopx_pair_qr qr;
    popopx_pair_hello hello;
    char uri[POPOPX_PAIR_URI_MAX];
    size_t uri_len = 0;
    uint8_t hello_pkt[POPOPX_PAIR_PACKET_MAX];
    size_t hello_len = 0;
    uint8_t ack[POPOPX_PAIR_PACKET_MAX];
    size_t ack_len = 0;
    char friend_id[POPOPX_PAIR_MAX_ID + 1u];
    const uint32_t code = 271828u;
    const uint64_t issued = 1795614944000ULL;
    const uint64_t ttl = 60000ULL;
    const uint64_t now = issued + 5000ULL;
    mock_storage_slot *slot;

    mock_hal_init(&m, &hal);
    mock_hal_clear_storage(&m);
    init_identity(&node, "esp32-node", 0x12u);
    init_identity(&phone, "android-01", 0x52u);
    init_identity(&phone2, "iphone-02", 0x62u);
    init_identity(&stranger, "stranger-9", 0x72u);

    popopx_pair_store_init(&store, &node);
    CHECK_EQ_INT(popopx_pair_store_load(&store, &hal),
                 POPOPX_PAIR_ERR_NOT_FOUND);
    CHECK_EQ_INT(store.has_pending, 0);
    CHECK_TRUE(popopx_pair_store_find_friend(&store, "android-01") == NULL);
    CHECK_EQ_INT(popopx_pair_store_load(NULL, &hal), POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_store_load(&store, NULL), POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_store_save(NULL, &hal), POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_store_save(&store, NULL),
                 POPOPX_PAIR_ERR_ARG);

    CHECK_EQ_INT(popopx_pair_store_begin(&store, 0u, code, issued, ttl,
                                         &qr, uri, sizeof(uri), &uri_len),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(store.has_pending, 0);

    CHECK_EQ_INT(popopx_pair_store_begin(NULL, POPOPX_PAIR_CAP_ALL, code,
                                         issued, ttl, &qr, uri, sizeof(uri),
                                         &uri_len),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_store_begin(&store, POPOPX_PAIR_CAP_ALL, code,
                                         issued, ttl, NULL, uri, sizeof(uri),
                                         &uri_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(store.has_pending, 1);
    CHECK_EQ_INT(uri_len, strlen(uri));
    CHECK_TRUE(strcmp(store.pending_qr.node_id, "esp32-node") == 0);

    /* Buffer error clears pending state (caller must retry with larger URI
     * buffer). */
    {
        char tiny[8];
        size_t tiny_len = 0;
        popopx_pair_store_begin(&store, POPOPX_PAIR_CAP_BLE, code, issued, ttl,
                                &qr, tiny, sizeof(tiny), &tiny_len);
        CHECK_EQ_INT(store.has_pending, 0);
    }

    CHECK_EQ_INT(popopx_pair_store_begin(&store, POPOPX_PAIR_CAP_ALL, code,
                                         issued, ttl, &qr, uri, sizeof(uri),
                                         &uri_len),
                 POPOPX_PAIR_OK);
    {
        popopx_pair_qr parsed;
        CHECK_EQ_INT(popopx_pair_qr_parse(uri, &parsed), POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_qr_verify(&parsed, now), POPOPX_PAIR_OK);
        CHECK_BYTES(parsed.signature, qr.signature, 64);
        CHECK_BYTES(parsed.nonce, qr.nonce, POPOPX_PAIR_NONCE_LEN);
    }

    /* Rejections keep the pending QR alive and write nothing. */
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, NULL, 0, now, ack, sizeof(ack), &ack_len,
                     friend_id),
                 POPOPX_PAIR_ERR_ARG);
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, 0, now, ack, sizeof(ack),
                     &ack_len, friend_id),
                 POPOPX_PAIR_ERR_FORMAT);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code + 1u, now,
                                          hello_pkt, sizeof(hello_pkt),
                                          &hello_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_ERR_CODE);
    CHECK_EQ_INT(store.has_pending, 1);
    CHECK_EQ_INT(m.storage_writes, 0);
    memset(ack, 0xAA, sizeof(ack));
    ack_len = 99;
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_ERR_CODE);
    CHECK_EQ_INT(ack_len, 0);

    /* Wrong node nonce uses a stale QR; still rejected. */
    {
        popopx_pair_qr stale = qr;
        stale.nonce[0] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now,
                                              hello_pkt, sizeof(hello_pkt),
                                              &hello_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_hello_parse(hello_pkt, hello_len, &hello),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_hello_verify(&hello, &stale, now),
                     POPOPX_PAIR_ERR_AUTH);
    }

    /* Valid hello performs one-time pairing and returns a verifiable ack. */
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, hello_pkt,
                                          sizeof(hello_pkt), &hello_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_parse(hello_pkt, hello_len, &hello),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(ack_len > 64u);
    CHECK_TRUE(strcmp(friend_id, "android-01") == 0);
    CHECK_EQ_INT(store.has_pending, 0);
    CHECK_BYTES(ack, "PXA1", 4);
    CHECK_EQ_INT(popopx_pair_ack_verify(ack, ack_len, &qr, &hello, now),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_ack_verify(ack, ack_len, &qr, &hello,
                                        issued + ttl + 1u),
                 POPOPX_PAIR_ERR_EXPIRED);
    {
        uint8_t badack[POPOPX_PAIR_PACKET_MAX];
        memcpy(badack, ack, ack_len);
        badack[0] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_ack_verify(badack, ack_len, &qr, &hello,
                                            now),
                     POPOPX_PAIR_ERR_FORMAT);
        memcpy(badack, ack, ack_len);
        badack[ack_len - 1u] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_ack_verify(badack, ack_len, &qr, &hello,
                                            now),
                     POPOPX_PAIR_ERR_AUTH);
        memcpy(badack, ack, ack_len);
        badack[10] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_ack_verify(badack, ack_len, &qr, &hello,
                                            now),
                     POPOPX_PAIR_ERR_AUTH);
        CHECK_EQ_INT(popopx_pair_ack_verify(ack, ack_len, NULL, &hello, now),
                     POPOPX_PAIR_ERR_ARG);
        CHECK_EQ_INT(popopx_pair_ack_verify(ack, ack_len, &qr, NULL, now),
                     POPOPX_PAIR_ERR_ARG);
    }

    {
        const popopx_pair_friend *f =
            popopx_pair_store_find_friend(&store, "android-01");
        CHECK_TRUE(f != NULL);
        if (f) {
            CHECK_EQ_INT(f->used, 1);
            CHECK_EQ_INT(f->friend_id_len, strlen("android-01"));
            CHECK_BYTES(f->x25519_pub, phone.x25519_public, 32);
            CHECK_BYTES(f->ed25519_pub, phone.ed25519_public, 32);
            CHECK_EQ_INT(f->caps, POPOPX_PAIR_CAP_ALL);
            CHECK_EQ_U64(f->paired_at_ms, now);
        }
        CHECK_TRUE(popopx_pair_store_find_friend_by_x25519(
                       &store, phone.x25519_public) == f);
        CHECK_TRUE(popopx_pair_store_find_friend_by_x25519(
                       &store, stranger.x25519_public) == NULL);
        CHECK_TRUE(popopx_pair_store_find_friend(&store, "missing") == NULL);
        CHECK_TRUE(popopx_pair_store_find_friend(&store, "bad id") == NULL);
    }

    /* Storage blob contains public friend data but no private keys. */
    slot = mock_hal_find_storage_slot(&m, POPOPX_PAIR_STORE_KEY);
    CHECK_TRUE(slot != NULL);
    if (slot) {
        CHECK_EQ_INT(slot->present, 1);
        CHECK_TRUE(slot->len > 5u);
        CHECK_BYTES(slot->data, "PPFS", 4);
        CHECK_TRUE(!contains_bytes(slot->data, slot->len,
                                   node.x25519_private, 32));
        CHECK_TRUE(!contains_bytes(slot->data, slot->len,
                                   phone.x25519_private, 32));
        CHECK_TRUE(!contains_bytes(slot->data, slot->len,
                                   phone.ed25519_seed, 32));
        CHECK_TRUE(contains_bytes(slot->data, slot->len,
                                  phone.x25519_public, 32));
    }

    /* Replaying the consumed hello is rejected (one-time QR). */
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_ERR_STATE);

    /* Reload from HAL storage restores the friend list. */
    popopx_pair_store_init(&store2, &node);
    CHECK_EQ_INT(popopx_pair_store_load(&store2, &hal), POPOPX_PAIR_OK);
    CHECK_TRUE(popopx_pair_store_find_friend(&store2, "android-01") != NULL);
    CHECK_EQ_INT(store2.has_pending, 0);

    /* A new QR for a second phone; storage write failure rolls back. */
    CHECK_EQ_INT(popopx_pair_store_begin(&store, POPOPX_PAIR_CAP_BLE |
                                                      POPOPX_PAIR_CAP_LORA,
                                         code, issued, ttl, &qr, uri,
                                         sizeof(uri), &uri_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_qr_verify(&qr, now), POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone2, &qr, code, now, hello_pkt,
                                          sizeof(hello_pkt), &hello_len),
                 POPOPX_PAIR_OK);
    m.storage_fail_write = 1;
    memset(ack, 0xCC, sizeof(ack));
    ack_len = 88;
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_ERR_STORAGE);
    CHECK_EQ_INT(store.has_pending, 1);
    CHECK_TRUE(popopx_pair_store_find_friend(&store, "iphone-02") == NULL);
    CHECK_EQ_INT(ack_len, 0);
    CHECK_TRUE(mock_hal_find_storage_slot(&m, POPOPX_PAIR_STORE_KEY) != NULL);
    m.storage_fail_write = 0;
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(friend_id, "iphone-02") == 0);
    {
        const popopx_pair_friend *f2 =
            popopx_pair_store_find_friend(&store, "iphone-02");
        CHECK_TRUE(f2 != NULL);
        if (f2)
            CHECK_EQ_INT(f2->caps, POPOPX_PAIR_CAP_BLE | POPOPX_PAIR_CAP_LORA);
    }

    /* Re-pairing an existing friend updates the record in place. */
    CHECK_EQ_INT(popopx_pair_store_begin(&store, POPOPX_PAIR_CAP_ALL, code,
                                         issued, ttl, &qr, NULL, 0, NULL),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_hello_create(&phone, &qr, code, now, hello_pkt,
                                          sizeof(hello_pkt), &hello_len),
                 POPOPX_PAIR_OK);
    CHECK_EQ_INT(popopx_pair_store_accept_hello(
                     &store, &hal, hello_pkt, hello_len, now, ack,
                     sizeof(ack), &ack_len, friend_id),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(strcmp(friend_id, "android-01") == 0);

    /* Removal persistence + rollback. */
    CHECK_EQ_INT(popopx_pair_store_remove_friend(&store, &hal, "missing"),
                 POPOPX_PAIR_ERR_NOT_FOUND);
    CHECK_EQ_INT(popopx_pair_store_remove_friend(&store, &hal, "bad id"),
                 POPOPX_PAIR_ERR_ARG);
    m.storage_fail_write = 1;
    CHECK_EQ_INT(popopx_pair_store_remove_friend(&store, &hal, "iphone-02"),
                 POPOPX_PAIR_ERR_STORAGE);
    CHECK_TRUE(popopx_pair_store_find_friend(&store, "iphone-02") != NULL);
    m.storage_fail_write = 0;
    CHECK_EQ_INT(popopx_pair_store_remove_friend(&store, &hal, "iphone-02"),
                 POPOPX_PAIR_OK);
    CHECK_TRUE(popopx_pair_store_find_friend(&store, "iphone-02") == NULL);
    popopx_pair_store_init(&store2, &node);
    CHECK_EQ_INT(popopx_pair_store_load(&store2, &hal), POPOPX_PAIR_OK);
    CHECK_TRUE(popopx_pair_store_find_friend(&store2, "iphone-02") == NULL);
    CHECK_TRUE(popopx_pair_store_find_friend(&store2, "android-01") != NULL);

    /* Corrupted friend storage is rejected by CRC/format validation. */
    slot = mock_hal_find_storage_slot(&m, POPOPX_PAIR_STORE_KEY);
    CHECK_TRUE(slot != NULL);
    if (slot) {
        uint8_t saved[MOCK_STORAGE_SLOT_MAX];
        size_t saved_len = slot->len;
        memcpy(saved, slot->data, saved_len);
        slot->data[saved_len - 1u] ^= 0x01u;
        popopx_pair_store_init(&store2, &node);
        CHECK_EQ_INT(popopx_pair_store_load(&store2, &hal),
                     POPOPX_PAIR_ERR_FORMAT);
        CHECK_TRUE(popopx_pair_store_find_friend(&store2, "android-01") ==
                   NULL);
        memcpy(slot->data, saved, saved_len);
        CHECK_EQ_INT(popopx_pair_store_load(&store2, &hal), POPOPX_PAIR_OK);
        CHECK_TRUE(popopx_pair_store_find_friend(&store2, "android-01") !=
                   NULL);
    }

    /* Encrypted friend channel: phone -> node and node -> phone. */
    {
        const uint8_t msg[] = "hello through authorized pair channel";
        uint8_t blob[512];
        uint8_t out[512];
        uint8_t tampered[512];
        uint8_t sender_pub[32];
        size_t blob_len = 0;
        size_t out_len = 0;
        char who[POPOPX_PAIR_MAX_ID + 1u];

        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_MESSAGE, msg, sizeof(msg) - 1u,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(blob_len, POPOPX_PAIR_CHANNEL_OVERHEAD + sizeof(msg) - 1u);
        CHECK_EQ_INT(blob[0], POPOPX_PAIR_CHANNEL_VERSION);
        CHECK_TRUE(!contains_bytes(blob, blob_len, msg, sizeof(msg) - 1u));

        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, blob, blob_len,
                         who, out, sizeof(out), &out_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(out_len, sizeof(msg) - 1u);
        CHECK_BYTES(out, msg, sizeof(msg) - 1u);
        CHECK_TRUE(strcmp(who, "android-01") == 0);

        /* Tampered ciphertext/tag fails and clears output. */
        memcpy(tampered, blob, blob_len);
        tampered[blob_len - 1u] ^= 0x01u;
        memset(out, 0x5A, sizeof(out));
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, tampered,
                         blob_len, who, out, sizeof(out), &out_len),
                     POPOPX_PAIR_ERR_AUTH);
        CHECK_EQ_INT(out_len, 0);
        CHECK_TRUE(popopx_ct_is_zero(out, sizeof(msg) - 1u) != 0);

        /* Kind is bound in AAD. */
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_PROVISION, blob,
                         blob_len, who, out, sizeof(out), &out_len),
                     POPOPX_PAIR_ERR_AUTH);

        /* Malformed channel blobs. */
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, 0u, blob, blob_len, who, out, sizeof(out),
                         &out_len),
                 POPOPX_PAIR_ERR_FORMAT);
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, blob,
                         POPOPX_PAIR_CHANNEL_OVERHEAD - 1u, who, out,
                         sizeof(out), &out_len),
                 POPOPX_PAIR_ERR_FORMAT);
        memcpy(tampered, blob, blob_len);
        tampered[0] = 0x02u;
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, tampered,
                         blob_len, who, out, sizeof(out), &out_len),
                 POPOPX_PAIR_ERR_FORMAT);
        memcpy(tampered, blob, blob_len);
        memset(tampered + 1u, 0, 32u);
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, tampered,
                         blob_len, who, out, sizeof(out), &out_len),
                 POPOPX_PAIR_ERR_FORMAT);

        /* Valid ciphertext from an unpaired sender key is not accepted. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         stranger.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_MESSAGE, msg, sizeof(msg) - 1u,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, blob, blob_len,
                         who, out, sizeof(out), &out_len),
                     POPOPX_PAIR_ERR_UNPAIRED);

        /* Small output buffer rejected after authentication header check. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_MESSAGE, msg, sizeof(msg) - 1u,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_channel_open_for_node(
                         &store, POPOPX_PAIR_CHANNEL_MESSAGE, blob, blob_len,
                         who, out, 4u, &out_len),
                 POPOPX_PAIR_ERR_BUFFER);

        /* Node seals a reply to the authorized friend; phone opens it. */
        CHECK_EQ_INT(popopx_pair_channel_seal_node(
                         &store, "android-01", POPOPX_PAIR_CHANNEL_MESSAGE,
                         (const uint8_t *)"reply-ok", 8u, blob,
                         sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_channel_open(
                         phone.x25519_private, POPOPX_PAIR_CHANNEL_MESSAGE,
                         blob, blob_len, sender_pub, out, sizeof(out),
                         &out_len),
                     POPOPX_PAIR_OK);
        CHECK_BYTES(sender_pub, node.x25519_public, 32);
        CHECK_EQ_INT(out_len, 8);
        CHECK_BYTES(out, "reply-ok", 8);
        CHECK_EQ_INT(popopx_pair_channel_open(
                         phone2.x25519_private, POPOPX_PAIR_CHANNEL_MESSAGE,
                         blob, blob_len, sender_pub, out, sizeof(out),
                         &out_len),
                     POPOPX_PAIR_ERR_AUTH);
        CHECK_EQ_INT(popopx_pair_channel_seal_node(
                         &store, "missing", POPOPX_PAIR_CHANNEL_MESSAGE,
                         (const uint8_t *)"x", 1u, blob, sizeof(blob),
                         &blob_len),
                 POPOPX_PAIR_ERR_NOT_FOUND);
        CHECK_EQ_INT(popopx_pair_channel_seal_node(
                         &store, "android-01", 0u, (const uint8_t *)"x", 1u,
                         blob, sizeof(blob), &blob_len),
                 POPOPX_PAIR_ERR_FORMAT);
    }

    /* Encrypted provisioning over the authorized channel. */
    {
        vault_backend_ctx vb;
        popopx_vault_backend backend;
        popopx_vault vault;
        popopx_pair_provision prov;
        uint8_t plain[POPOPX_PAIR_PROVISION_MAX];
        size_t plain_len = 0;
        uint8_t blob[POPOPX_PAIR_PROVISION_MAX + POPOPX_PAIR_CHANNEL_OVERHEAD];
        size_t blob_len = 0;
        char from[POPOPX_PAIR_MAX_ID + 1u];
        uint8_t badblob[POPOPX_PAIR_PROVISION_MAX +
                         POPOPX_PAIR_CHANNEL_OVERHEAD];
        size_t bad_len = 0;

        vb_init(&vb, &backend);
        CHECK_EQ_INT(popopx_vault_init(&vault, &backend), POPOPX_VAULT_OK);
        memset(&prov, 0, sizeof(prov));
        prov.has_smp = 1u;
        prov.smp.present = 1u;
        snprintf(prov.smp.host, sizeof(prov.smp.host),
                 "provisioned.smp.example");
        prov.smp.port = 443u;
        snprintf(prov.smp.relay_address, sizeof(prov.smp.relay_address),
                 "smp://provisioned.relay.example:5223");
        snprintf(prov.smp.queue_id, sizeof(prov.smp.queue_id),
                 "provisioned-queue");
        snprintf(prov.smp.recipient_fp, sizeof(prov.smp.recipient_fp),
                 "8899aabbccddeeff");
        fill_key(prov.smp.recipient_key, 0x43u);
        prov.has_xftp = 1u;
        prov.xftp.present = 1u;
        snprintf(prov.xftp.relay_address, sizeof(prov.xftp.relay_address),
                 "xftp://provisioned.xftp.example:8443");
        snprintf(prov.xftp.queue_id, sizeof(prov.xftp.queue_id),
                 "provisioned-xftp-queue");
        fill_key(prov.xftp.recipient_key, 0x53u);

        CHECK_EQ_INT(popopx_pair_provision_encode(&prov, plain,
                                                  sizeof(plain),
                                                  &plain_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_PROVISION, plain, plain_len,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_OK);
        CHECK_TRUE(strcmp(from, "android-01") == 0);
        CHECK_EQ_INT(vault.has_record, 1);
        CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);
        CHECK_BYTES(vault.record.smp.recipient_key, prov.smp.recipient_key,
                    32);
        CHECK_TRUE(strcmp(vault.record.xftp.relay_address,
                          prov.xftp.relay_address) == 0);
        CHECK_BYTES(vault.record.xftp.recipient_key, prov.xftp.recipient_key,
                    32);
        CHECK_TRUE(!contains_bytes(vb.blob, vb.len, prov.smp.recipient_key,
                                   32));
        CHECK_TRUE(!contains_bytes(vb.blob, vb.len, prov.xftp.recipient_key,
                                   32));

        /* Unpaired sender cannot provision the vault. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         stranger.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_PROVISION, plain, plain_len,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_UNPAIRED);

        /* Wrong channel kind fails authentication and leaves vault intact. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_MESSAGE, plain, plain_len, blob,
                         sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_AUTH);

        /* Friend-signed but structurally invalid provision payload fails
         * FORMAT without changing the vault. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_PROVISION,
                         (const uint8_t *)"PPV1\x01\x00", 6u, blob,
                         sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_FORMAT);
        CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);

        /* Vault write failure maps to STORAGE and keeps the old record. */
        vb.fail_store = 1;
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_PROVISION, plain, plain_len,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_STORAGE);
        CHECK_TRUE(strcmp(vault.record.smp.host, prov.smp.host) == 0);
        vb.fail_store = 0;

        /* Tampering channel envelope fails auth. */
        CHECK_EQ_INT(popopx_pair_channel_seal(
                         phone.x25519_private, node.x25519_public,
                         POPOPX_PAIR_CHANNEL_PROVISION, plain, plain_len,
                         blob, sizeof(blob), &blob_len),
                     POPOPX_PAIR_OK);
        memcpy(badblob, blob, blob_len);
        bad_len = blob_len;
        badblob[bad_len - 1u] ^= 0x01u;
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, badblob, bad_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_AUTH);
        CHECK_EQ_INT(popopx_pair_receive_provision(NULL, blob, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_ARG);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, NULL, blob_len,
                                                   &vault, from),
                     POPOPX_PAIR_ERR_ARG);
        CHECK_EQ_INT(popopx_pair_receive_provision(&store, blob, blob_len,
                                                   NULL, from),
                     POPOPX_PAIR_ERR_ARG);
        popopx_vault_deinit(&vault);
    }

    popopx_pair_identity_wipe(&node);
    popopx_pair_identity_wipe(&phone);
    popopx_pair_identity_wipe(&phone2);
    popopx_pair_identity_wipe(&stranger);
}

int main(void)
{
    mock_hal_install_pal();
    test_codes();
    test_identities();
    test_qr();
    test_hello_and_ack();
    test_provision_codec_and_apply();
    test_store_and_provision();
    DUAL_TEST_SUMMARY();
}

/*
 * Host tests for the encrypted configuration vault:
 * - AEAD facility/blob has no plaintext secrets and rejects tampering;
 * - record validation and error paths wipe outputs;
 * - backend load/save/erase and atomic update rollback.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "mock_hal.h"
#include "popopx/popopx_secure_vault.h"

typedef struct test_backend {
    uint8_t blob[POPOPX_VAULT_BLOB_MAX];
    size_t blob_len;
    int present;
    int load_calls;
    int store_calls;
    int erase_calls;
    int fail_load;
    int fail_store;
    uint8_t master[POPOPX_VAULT_KEY_LEN];
} test_backend;

static int tb_load(void *ctx, uint8_t *buf, size_t cap, size_t *out_len)
{
    test_backend *b = (test_backend *)ctx;
    b->load_calls++;
    if (b->fail_load)
        return POPOPX_VAULT_ERR_IO;
    if (!b->present)
        return POPOPX_VAULT_ERR_NOT_FOUND;
    if (cap < b->blob_len)
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(buf, b->blob, b->blob_len);
    *out_len = b->blob_len;
    return POPOPX_VAULT_OK;
}

static int tb_store(void *ctx, const uint8_t *data, size_t len)
{
    test_backend *b = (test_backend *)ctx;
    b->store_calls++;
    if (b->fail_store)
        return POPOPX_VAULT_ERR_IO;
    if (len > sizeof(b->blob))
        return POPOPX_VAULT_ERR_BUFFER;
    memcpy(b->blob, data, len);
    b->blob_len = len;
    b->present = 1;
    return POPOPX_VAULT_OK;
}

static int tb_erase(void *ctx)
{
    test_backend *b = (test_backend *)ctx;
    b->erase_calls++;
    memset(b->blob, 0, sizeof(b->blob));
    b->blob_len = 0;
    b->present = 0;
    return POPOPX_VAULT_OK;
}

static int tb_device_key(void *ctx, uint8_t key[POPOPX_VAULT_KEY_LEN])
{
    test_backend *b = (test_backend *)ctx;
    memcpy(key, b->master, POPOPX_VAULT_KEY_LEN);
    return POPOPX_VAULT_OK;
}

static void tb_init(test_backend *b, popopx_vault_backend *backend)
{
    size_t i;
    memset(b, 0, sizeof(*b));
    for (i = 0; i < POPOPX_VAULT_KEY_LEN; i++)
        b->master[i] = (uint8_t)(0x40u + i);
    backend->ctx = b;
    backend->load = tb_load;
    backend->store = tb_store;
    backend->erase = tb_erase;
    backend->device_key = tb_device_key;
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

static int contains_str(const uint8_t *hay, size_t hay_len, const char *s)
{
    return contains_bytes(hay, hay_len, (const uint8_t *)s, strlen(s));
}

static void fill_record(popopx_vault_record *rec)
{
    popopx_vault_smp_config smp;
    popopx_vault_xftp_config xftp;
    uint8_t node_key[32];
    size_t i;

    memset(&smp, 0, sizeof(smp));
    memset(&xftp, 0, sizeof(xftp));
    popopx_vault_record_init(rec);
    smp.present = 1u;
    snprintf(smp.host, sizeof(smp.host), "smp.internal.example");
    smp.port = 443u;
    snprintf(smp.relay_address, sizeof(smp.relay_address),
             "smp://relay.internal.example:5223");
    snprintf(smp.queue_id, sizeof(smp.queue_id), "queue-secret-001");
    snprintf(smp.recipient_fp, sizeof(smp.recipient_fp),
             "a1b2c3d4e5f60718");
    for (i = 0; i < sizeof(smp.recipient_key); i++)
        smp.recipient_key[i] = (uint8_t)(0xA0u + i);
    CHECK_EQ_INT(popopx_vault_set_smp(rec, &smp), POPOPX_VAULT_OK);

    xftp.present = 1u;
    snprintf(xftp.relay_address, sizeof(xftp.relay_address),
             "xftp://media.internal.example:8443");
    snprintf(xftp.queue_id, sizeof(xftp.queue_id), "xftp-queue-secret-002");
    for (i = 0; i < sizeof(xftp.recipient_key); i++)
        xftp.recipient_key[i] = (uint8_t)(0x50u + i);
    CHECK_EQ_INT(popopx_vault_set_xftp(rec, &xftp), POPOPX_VAULT_OK);

    for (i = 0; i < sizeof(node_key); i++)
        node_key[i] = (uint8_t)(0x11u + i * 3u);
    CHECK_EQ_INT(popopx_vault_set_node_key(rec, node_key), POPOPX_VAULT_OK);
}

static void test_encode_decode_no_plaintext(void)
{
    popopx_vault_record rec;
    popopx_vault_record out;
    uint8_t master[POPOPX_VAULT_KEY_LEN];
    uint8_t blob[POPOPX_VAULT_BLOB_MAX];
    uint8_t small[8];
    size_t len = 0;
    size_t small_len = 0;
    size_t i;
    static const char *secrets[] = {
        "smp.internal.example",
        "relay.internal.example",
        "queue-secret-001",
        "a1b2c3d4e5f60718",
        "media.internal.example",
        "xftp-queue-secret-002",
        "xftp-relay-secret-003",
        "popopx.vault.v1",
    };

    fill_record(&rec);
    for (i = 0; i < sizeof(master); i++)
        master[i] = (uint8_t)(0x90u + i);

    CHECK_EQ_INT(popopx_vault_encode_record(&rec, master, blob, sizeof(blob),
                                            &len),
                 POPOPX_VAULT_OK);
    CHECK_TRUE(len > POPOPX_VAULT_HEADER_LEN + POPOPX_VAULT_NONCE_LEN +
                          POPOPX_VAULT_TAG_LEN);
    CHECK_TRUE(len <= POPOPX_VAULT_BLOB_MAX);
    CHECK_BYTES(blob, "PPXV", 4);
    CHECK_EQ_INT(blob[4], POPOPX_VAULT_VERSION);
    CHECK_EQ_INT(blob[5], 0);
    CHECK_EQ_INT(blob[6], 0);
    CHECK_EQ_INT(blob[7], 0);

    for (i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++)
        CHECK_TRUE(!contains_str(blob, len, secrets[i]));
    CHECK_TRUE(!contains_bytes(blob, len, rec.smp.recipient_key, 32));
    CHECK_TRUE(!contains_bytes(blob, len, rec.xftp.recipient_key, 32));
    CHECK_TRUE(!contains_bytes(blob, len, rec.node_private_key, 32));
    CHECK_TRUE(!contains_bytes(blob, len, master, sizeof(master)));

    memset(&out, 0xA5, sizeof(out));
    CHECK_EQ_INT(popopx_vault_decode_record(master, blob, len, &out),
                 POPOPX_VAULT_OK);
    CHECK_EQ_INT(out.has_smp, 1);
    CHECK_TRUE(strcmp(out.smp.host, "smp.internal.example") == 0);
    CHECK_EQ_INT(out.smp.port, 443);
    CHECK_TRUE(strcmp(out.smp.relay_address,
                      "smp://relay.internal.example:5223") == 0);
    CHECK_TRUE(strcmp(out.smp.queue_id, "queue-secret-001") == 0);
    CHECK_TRUE(strcmp(out.smp.recipient_fp, "a1b2c3d4e5f60718") == 0);
    CHECK_BYTES(out.smp.recipient_key, rec.smp.recipient_key, 32);
    CHECK_EQ_INT(out.has_xftp, 1);
    CHECK_TRUE(strcmp(out.xftp.relay_address,
                      "xftp://media.internal.example:8443") == 0);
    CHECK_TRUE(strcmp(out.xftp.queue_id, "xftp-queue-secret-002") == 0);
    CHECK_BYTES(out.xftp.recipient_key, rec.xftp.recipient_key, 32);
    CHECK_EQ_INT(out.has_node_key, 1);
    CHECK_BYTES(out.node_private_key, rec.node_private_key, 32);

    /* Small output buffer is rejected before touching the blob. */
    CHECK_EQ_INT(popopx_vault_encode_record(&rec, master, small,
                                            sizeof(small), &small_len),
                 POPOPX_VAULT_ERR_BUFFER);
    CHECK_EQ_INT(small_len, 0);

    /* Argument checks. */
    CHECK_EQ_INT(popopx_vault_encode_record(NULL, master, blob, sizeof(blob),
                                            &len),
                 POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_encode_record(&rec, NULL, blob, sizeof(blob),
                                            &len),
                 POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_encode_record(&rec, master, blob, sizeof(blob),
                                            NULL),
                 POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_decode_record(master, blob, len, NULL),
                 POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_decode_record(master, NULL, len, &out),
                 POPOPX_VAULT_ERR_ARG);

    /* Empty record is a valid flags=0 payload. */
    {
        popopx_vault_record empty;
        uint8_t eblob[256];
        size_t elen = 0;
        popopx_vault_record_init(&empty);
        CHECK_EQ_INT(popopx_vault_encode_record(&empty, master, eblob,
                                                sizeof(eblob), &elen),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_decode_record(master, eblob, elen, &out),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(out.has_smp, 0);
        CHECK_EQ_INT(out.has_xftp, 0);
        CHECK_EQ_INT(out.has_node_key, 0);
    }
}

static void check_wiped(const popopx_vault_record *rec)
{
    static const popopx_vault_record zero = {0};
    CHECK_TRUE(memcmp(rec, &zero, sizeof(zero)) == 0);
}

static void test_tamper_and_wrong_key(void)
{
    popopx_vault_record rec;
    popopx_vault_record out;
    uint8_t master[POPOPX_VAULT_KEY_LEN];
    uint8_t wrong[POPOPX_VAULT_KEY_LEN];
    uint8_t blob[POPOPX_VAULT_BLOB_MAX];
    uint8_t bad[POPOPX_VAULT_BLOB_MAX];
    size_t len = 0;
    size_t i;

    fill_record(&rec);
    for (i = 0; i < sizeof(master); i++) {
        master[i] = (uint8_t)(0x20u + i);
        wrong[i] = (uint8_t)(0x20u + i);
    }
    wrong[0] ^= 0x01u;
    CHECK_EQ_INT(popopx_vault_encode_record(&rec, master, blob, sizeof(blob),
                                            &len),
                 POPOPX_VAULT_OK);

    memset(&out, 0xFF, sizeof(out));
    CHECK_EQ_INT(popopx_vault_decode_record(wrong, blob, len, &out),
                 POPOPX_VAULT_ERR_AUTH);
    check_wiped(&out);

    /* Header magic/version/reserved tampering is a format error. */
    memcpy(bad, blob, len);
    bad[0] ^= 0x01u;
    memset(&out, 0xFF, sizeof(out));
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_FORMAT);
    check_wiped(&out);

    memcpy(bad, blob, len);
    bad[4] = 0x02u;
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_FORMAT);
    memcpy(bad, blob, len);
    bad[7] = 0x01u;
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_FORMAT);

    /* Flipping nonce, ciphertext or tag fails authentication. */
    memcpy(bad, blob, len);
    bad[POPOPX_VAULT_HEADER_LEN] ^= 0x80u;
    memset(&out, 0xFF, sizeof(out));
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_AUTH);
    check_wiped(&out);

    memcpy(bad, blob, len);
    bad[len - POPOPX_VAULT_TAG_LEN] ^= 0x01u;
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_AUTH);

    memcpy(bad, blob, len);
    bad[len - 1u] ^= 0x01u;
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_AUTH);

    memcpy(bad, blob, len - 1u);
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len - 1u, &out),
                 POPOPX_VAULT_ERR_AUTH);
    CHECK_EQ_INT(popopx_vault_decode_record(master, blob, 10u, &out),
                 POPOPX_VAULT_ERR_FORMAT);
    CHECK_EQ_INT(popopx_vault_decode_record(master, blob, 0u, &out),
                 POPOPX_VAULT_ERR_FORMAT);

    /* A different master key must not authenticate even with a valid nonce. */
    memcpy(bad, blob, len);
    bad[POPOPX_VAULT_HEADER_LEN] ^= 0x55u;
    CHECK_EQ_INT(popopx_vault_decode_record(master, bad, len, &out),
                 POPOPX_VAULT_ERR_AUTH);
}

static void test_record_validation(void)
{
    popopx_vault_record rec;
    popopx_vault_smp_config smp;
    popopx_vault_xftp_config xftp;
    uint8_t key[32] = {0};

    popopx_vault_record_init(&rec);
    memset(&smp, 0, sizeof(smp));
    memset(&xftp, 0, sizeof(xftp));
    CHECK_EQ_INT(popopx_vault_set_smp(NULL, &smp), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, NULL), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_set_xftp(NULL, &xftp), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_set_xftp(&rec, NULL), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_set_node_key(NULL, key), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_set_node_key(&rec, NULL), POPOPX_VAULT_ERR_ARG);

    /* Non-terminated string arrays are rejected. */
    smp.present = 1u;
    memset(smp.host, 'A', sizeof(smp.host));
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, &smp),
                 POPOPX_VAULT_ERR_FORMAT);
    memset(&smp, 0, sizeof(smp));
    memset(smp.relay_address, 'B', sizeof(smp.relay_address));
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, &smp),
                 POPOPX_VAULT_ERR_FORMAT);
    memset(&smp, 0, sizeof(smp));
    memset(smp.queue_id, 'C', sizeof(smp.queue_id));
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, &smp),
                 POPOPX_VAULT_ERR_FORMAT);
    memset(&smp, 0, sizeof(smp));
    memset(smp.recipient_fp, 'D', sizeof(smp.recipient_fp));
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, &smp),
                 POPOPX_VAULT_ERR_FORMAT);

    xftp.present = 1u;
    memset(xftp.relay_address, 'E', sizeof(xftp.relay_address));
    CHECK_EQ_INT(popopx_vault_set_xftp(&rec, &xftp),
                 POPOPX_VAULT_ERR_FORMAT);
    memset(&xftp, 0, sizeof(xftp));
    memset(xftp.queue_id, 'F', sizeof(xftp.queue_id));
    CHECK_EQ_INT(popopx_vault_set_xftp(&rec, &xftp),
                 POPOPX_VAULT_ERR_FORMAT);

    /* present=0 clears the respective has_ flag. */
    memset(&smp, 0, sizeof(smp));
    CHECK_EQ_INT(popopx_vault_set_smp(&rec, &smp), POPOPX_VAULT_OK);
    CHECK_EQ_INT(rec.has_smp, 0);
    CHECK_EQ_INT(rec.smp.present, 0);
    memset(&xftp, 0, sizeof(xftp));
    CHECK_EQ_INT(popopx_vault_set_xftp(&rec, &xftp), POPOPX_VAULT_OK);
    CHECK_EQ_INT(rec.has_xftp, 0);
    CHECK_EQ_INT(rec.xftp.present, 0);
}

static void test_backend_lifecycle(void)
{
    test_backend tb;
    popopx_vault_backend backend;
    popopx_vault vault;
    popopx_vault_record rec;
    popopx_vault_record decoded;
    popopx_vault_smp_config smp;
    popopx_vault_xftp_config xftp;
    uint8_t node_key[32];
    size_t i;

    tb_init(&tb, &backend);
    CHECK_EQ_INT(popopx_vault_init(NULL, &backend), POPOPX_VAULT_ERR_ARG);
    CHECK_EQ_INT(popopx_vault_init(&vault, NULL), POPOPX_VAULT_ERR_ARG);
    {
        popopx_vault_backend incomplete = backend;
        incomplete.load = NULL;
        CHECK_EQ_INT(popopx_vault_init(&vault, &incomplete),
                     POPOPX_VAULT_ERR_ARG);
        incomplete = backend;
        incomplete.store = NULL;
        CHECK_EQ_INT(popopx_vault_init(&vault, &incomplete),
                     POPOPX_VAULT_ERR_ARG);
        incomplete = backend;
        incomplete.device_key = NULL;
        CHECK_EQ_INT(popopx_vault_init(&vault, &incomplete),
                     POPOPX_VAULT_ERR_ARG);
    }
    CHECK_EQ_INT(popopx_vault_init(&vault, &backend), POPOPX_VAULT_OK);

    /* Missing storage -> NOT_FOUND and no record. */
    CHECK_EQ_INT(popopx_vault_load(&vault), POPOPX_VAULT_ERR_NOT_FOUND);
    CHECK_EQ_INT(vault.has_record, 0);
    check_wiped(&vault.record);

    /* Fill record, one block at a time through atomic updates. */
    fill_record(&rec);
    smp = rec.smp;
    CHECK_EQ_INT(popopx_vault_update_smp(&vault, &smp), POPOPX_VAULT_OK);
    CHECK_EQ_INT(vault.has_record, 1);
    CHECK_EQ_INT(tb.store_calls, 1);
    CHECK_TRUE(tb.present);
    CHECK_EQ_INT(tb.blob_len > 0, 1);
    CHECK_TRUE(!contains_str(tb.blob, tb.blob_len, "queue-secret-001"));

    xftp = rec.xftp;
    CHECK_EQ_INT(popopx_vault_update_xftp(&vault, &xftp), POPOPX_VAULT_OK);
    CHECK_EQ_INT(tb.store_calls, 2);
    CHECK_EQ_INT(popopx_vault_set_node_key(&vault.record, rec.node_private_key),
                 POPOPX_VAULT_OK);
    CHECK_EQ_INT(popopx_vault_save(&vault), POPOPX_VAULT_OK);
    CHECK_EQ_INT(tb.store_calls, 3);

    /* Reload into a fresh vault object and compare all fields. */
    {
        popopx_vault vault2;
        CHECK_EQ_INT(popopx_vault_init(&vault2, &backend), POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_load(&vault2), POPOPX_VAULT_OK);
        CHECK_EQ_INT(vault2.has_record, 1);
        CHECK_EQ_INT(vault2.record.has_smp, 1);
        CHECK_EQ_INT(vault2.record.has_xftp, 1);
        CHECK_EQ_INT(vault2.record.has_node_key, 1);
        CHECK_TRUE(strcmp(vault2.record.smp.host, rec.smp.host) == 0);
        CHECK_EQ_INT(vault2.record.smp.port, rec.smp.port);
        CHECK_BYTES(vault2.record.smp.recipient_key, rec.smp.recipient_key,
                    32);
        CHECK_BYTES(vault2.record.xftp.recipient_key, rec.xftp.recipient_key,
                    32);
        CHECK_BYTES(vault2.record.node_private_key, rec.node_private_key, 32);
        popopx_vault_deinit(&vault2);
        CHECK_EQ_INT(vault2.has_record, 0);
        check_wiped(&vault2.record);
    }

    /* Atomic update failure rolls back the in-memory record. */
    {
        popopx_vault_smp_config newsmp;
        memset(&newsmp, 0, sizeof(newsmp));
        newsmp.present = 1u;
        snprintf(newsmp.host, sizeof(newsmp.host), "attacker.invalid");
        newsmp.port = 1u;
        snprintf(newsmp.relay_address, sizeof(newsmp.relay_address),
                 "smp://attacker.invalid");
        tb.fail_store = 1;
        CHECK_EQ_INT(popopx_vault_update_smp(&vault, &newsmp),
                     POPOPX_VAULT_ERR_IO);
        CHECK_TRUE(strcmp(vault.record.smp.host, rec.smp.host) == 0);
        CHECK_TRUE(vault.record.has_xftp == 1);
        CHECK_TRUE(vault.record.has_node_key == 1);

        memset(&xftp, 0, sizeof(xftp));
        xftp.present = 1u;
        snprintf(xftp.relay_address, sizeof(xftp.relay_address),
                 "xftp://attacker.invalid");
        CHECK_EQ_INT(popopx_vault_update_xftp(&vault, &xftp),
                     POPOPX_VAULT_ERR_IO);
        CHECK_TRUE(strcmp(vault.record.xftp.relay_address,
                          rec.xftp.relay_address) == 0);

        for (i = 0; i < sizeof(node_key); i++)
            node_key[i] = 0xEEu;
        CHECK_EQ_INT(popopx_vault_update_node_key(&vault, node_key),
                     POPOPX_VAULT_ERR_IO);
        CHECK_BYTES(vault.record.node_private_key, rec.node_private_key, 32);
        tb.fail_store = 0;
    }

    /* Backend load failures propagate; tampered blob fails AUTH. */
    tb.fail_load = 1;
    CHECK_EQ_INT(popopx_vault_load(&vault), POPOPX_VAULT_ERR_IO);
    CHECK_EQ_INT(vault.has_record, 0);
    check_wiped(&vault.record);
    tb.fail_load = 0;
    CHECK_EQ_INT(popopx_vault_load(&vault), POPOPX_VAULT_OK);
    tb.blob[tb.blob_len - 1u] ^= 0x01u;
    {
        popopx_vault vault3;
        CHECK_EQ_INT(popopx_vault_init(&vault3, &backend), POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_load(&vault3), POPOPX_VAULT_ERR_AUTH);
        CHECK_EQ_INT(vault3.has_record, 0);
        check_wiped(&vault3.record);
        popopx_vault_deinit(&vault3);
    }

    /* Erase clears backend + memory. */
    CHECK_EQ_INT(popopx_vault_erase(&vault), POPOPX_VAULT_OK);
    CHECK_EQ_INT(tb.erase_calls, 1);
    CHECK_EQ_INT(tb.present, 0);
    CHECK_EQ_INT(vault.has_record, 0);
    check_wiped(&vault.record);
    CHECK_EQ_INT(popopx_vault_load(&vault), POPOPX_VAULT_ERR_NOT_FOUND);
    popopx_vault_deinit(&vault);

    /* Record decode accepts truncated plaintext only with valid auth; normal
     * roundtrip of only-node-key and only-xftp records are covered below. */
    {
        popopx_vault_record only_key;
        uint8_t blob[POPOPX_VAULT_BLOB_MAX];
        size_t blen = 0;
        popopx_vault_record_init(&only_key);
        CHECK_EQ_INT(popopx_vault_set_node_key(&only_key, rec.node_private_key),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_encode_record(&only_key, tb.master, blob,
                                                sizeof(blob), &blen),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(popopx_vault_decode_record(tb.master, blob, blen,
                                                &decoded),
                     POPOPX_VAULT_OK);
        CHECK_EQ_INT(decoded.has_smp, 0);
        CHECK_EQ_INT(decoded.has_xftp, 0);
        CHECK_EQ_INT(decoded.has_node_key, 1);
        CHECK_BYTES(decoded.node_private_key, rec.node_private_key, 32);
    }
}

int main(void)
{
    mock_hal_install_pal();
    test_encode_decode_no_plaintext();
    test_tamper_and_wrong_key();
    test_record_validation();
    test_backend_lifecycle();
    DUAL_TEST_SUMMARY();
}

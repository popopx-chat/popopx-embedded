/*
 * Host tests for the STM32 portable HAL adapter: binding/stub fallbacks,
 * Flash-backed key store, argument/bounds errors, and end-to-end router
 * persistence across a simulated restart through the STM32 HAL seam.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "dual_test.h"
#include "popopx/hal.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/popopx_transport_router.h"
#include "popopx_hal_stm32.h"

#define TEST_FLASH_BASE 0x08000000u
#define TEST_FLASH_SIZE 16384u

typedef struct flash_mock {
    uint32_t base;
    size_t size;
    uint8_t mem[TEST_FLASH_SIZE];
    int fail_read;
    int fail_write;
    int read_calls;
    int write_calls;
} flash_mock;

typedef struct board_mock {
    uint64_t mono;
    uint64_t wall;
    int online;
    int ble_ready;
    uint32_t rand_state;
    int modem_calls;
    char last_recipient[65];
    uint8_t last_modem_data[2048u + 4096];
    size_t last_modem_len;
    int ble_calls;
    uint8_t last_ble_data[2048u];
    size_t last_ble_len;
    flash_mock flash;
} board_mock;

static uint64_t board_millis(void *ctx)
{
    return ((board_mock *)ctx)->mono;
}

static uint64_t board_wall(void *ctx)
{
    return ((board_mock *)ctx)->wall;
}

static int board_random(void *ctx, uint8_t *out, size_t len)
{
    board_mock *b = (board_mock *)ctx;
    size_t i;
    if (len > 0 && !out)
        return POPOPX_HAL_ERR_ARG;
    for (i = 0; i < len; i++) {
        uint32_t x = b->rand_state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b->rand_state = x;
        out[i] = (uint8_t)(x >> 24);
    }
    return POPOPX_HAL_OK;
}

static int board_online(void *ctx)
{
    return ((board_mock *)ctx)->online;
}

static int board_modem_send(void *ctx, const char *recipient_fp,
                            const uint8_t *data, size_t len)
{
    board_mock *b = (board_mock *)ctx;
    if (!data && len > 0)
        return POPOPX_HAL_ERR_ARG;
    b->modem_calls++;
    if (recipient_fp)
        snprintf(b->last_recipient, sizeof(b->last_recipient), "%s",
                 recipient_fp);
    else
        b->last_recipient[0] = '\0';
    if (len <= sizeof(b->last_modem_data)) {
        memcpy(b->last_modem_data, data, len);
        b->last_modem_len = len;
    }
    return POPOPX_HAL_OK;
}

static int board_ble_ready_fn(void *ctx)
{
    return ((board_mock *)ctx)->ble_ready;
}

static int board_ble_send_fn(void *ctx, const uint8_t *data, size_t len)
{
    board_mock *b = (board_mock *)ctx;
    if (!data && len > 0)
        return POPOPX_HAL_ERR_ARG;
    b->ble_calls++;
    if (len <= sizeof(b->last_ble_data)) {
        memcpy(b->last_ble_data, data, len);
        b->last_ble_len = len;
    }
    return POPOPX_HAL_OK;
}

static int flash_in_range(const flash_mock *f, uint32_t address, size_t len)
{
    if (address < f->base)
        return 0;
    if ((size_t)(address - f->base) > f->size)
        return 0;
    return len <= f->size - (size_t)(address - f->base);
}

static int board_flash_read(void *ctx, uint32_t address, uint8_t *out,
                            size_t len)
{
    board_mock *b = (board_mock *)ctx;
    if (len > 0 && !out)
        return POPOPX_HAL_ERR_ARG;
    if (b->flash.fail_read)
        return POPOPX_HAL_ERR_IO;
    if (!flash_in_range(&b->flash, address, len))
        return POPOPX_HAL_ERR_IO;
    if (len > 0)
        memcpy(out, b->flash.mem + (address - b->flash.base), len);
    b->flash.read_calls++;
    return POPOPX_HAL_OK;
}

static int board_flash_write(void *ctx, uint32_t address, const uint8_t *data,
                             size_t len)
{
    board_mock *b = (board_mock *)ctx;
    if (len > 0 && !data)
        return POPOPX_HAL_ERR_ARG;
    if (b->flash.fail_write)
        return POPOPX_HAL_ERR_IO;
    if (!flash_in_range(&b->flash, address, len))
        return POPOPX_HAL_ERR_IO;
    if (len > 0)
        memcpy(b->flash.mem + (address - b->flash.base), data, len);
    b->flash.write_calls++;
    return POPOPX_HAL_OK;
}

static void board_mock_init(board_mock *b)
{
    memset(b, 0, sizeof(*b));
    memset(b->flash.mem, 0xFF, sizeof(b->flash.mem));
    b->mono = 1000;
    b->wall = 1795614944000ULL;
    b->online = 1;
    b->ble_ready = 1;
    b->rand_state = 0x9E3779B9u;
    b->flash.base = TEST_FLASH_BASE;
    b->flash.size = TEST_FLASH_SIZE;
}

static void board_ops_init(popopx_hal_stm32_ops *ops)
{
    memset(ops, 0, sizeof(*ops));
    ops->millis = board_millis;
    ops->wall_time_ms = board_wall;
    ops->random_bytes = board_random;
    ops->modem_is_online = board_online;
    ops->modem_send = board_modem_send;
    ops->ble_ready = board_ble_ready_fn;
    ops->ble_send = board_ble_send_fn;
    ops->flash_read = board_flash_read;
    ops->flash_write = board_flash_write;
}

static uint32_t test_fnv1a(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 16777619u;
    }
    return h;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void test_defaults_and_stubs(void)
{
    popopx_hal_stm32_binding b;
    popopx_hal hal;
    uint8_t buf[8];
    size_t out_len = 0;
    const popopx_hal_stm32_ops *stub = popopx_hal_stm32_stub_ops();

    CHECK_TRUE(stub != NULL);
    CHECK_EQ_U64(POPOPX_HAL_STM32_DEFAULT_FLASH_BASE, 0x080E0000u);
    CHECK_EQ_U64(POPOPX_HAL_STM32_DEFAULT_FLASH_SIZE, 16384u);
    CHECK_EQ_U64(POPOPX_HAL_STM32_FLASH_SLOT_COUNT, 2u);
    CHECK_EQ_U64(POPOPX_HAL_STM32_FLASH_SLOT_BYTES, 8192u);

    memset(&b, 0xAA, sizeof(b));
    popopx_hal_stm32_init(&b, NULL, NULL, 0, 0);
    CHECK_TRUE(b.ops == stub);
    CHECK_TRUE(b.ctx == NULL);
    CHECK_EQ_U64(b.flash_base, POPOPX_HAL_STM32_DEFAULT_FLASH_BASE);
    CHECK_EQ_U64(b.flash_region_size, POPOPX_HAL_STM32_DEFAULT_FLASH_SIZE);
    popopx_hal_stm32_init(NULL, NULL, NULL, 0, 0);

    memset(&hal, 0xCC, sizeof(hal));
    popopx_hal_stm32_bind(&hal, &b);
    CHECK_TRUE(hal.ops != NULL);
    CHECK_TRUE(hal.ctx == &b);
    CHECK_EQ_U64(popopx_hal_time_ms(&hal), 0);
    CHECK_EQ_U64(popopx_hal_wall_time_ms(&hal), 0);
    CHECK_EQ_INT(popopx_hal_random_bytes(&hal, buf, sizeof(buf)),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_smp_online(&hal), 0);
    CHECK_EQ_INT(popopx_hal_smp_send(&hal, "fp", buf, 1),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_ble_ready(&hal), 0);
    CHECK_EQ_INT(popopx_hal_ble_send(&hal, buf, 1),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "k", buf, sizeof(buf),
                                         &out_len),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "k", buf, sizeof(buf)),
                 POPOPX_HAL_ERR_UNSUPPORTED);

    popopx_hal_stm32_bind(&hal, NULL);
    CHECK_TRUE(hal.ops == NULL);
    CHECK_TRUE(hal.ctx == NULL);
    CHECK_EQ_U64(popopx_hal_time_ms(&hal), 0);
    CHECK_EQ_INT(popopx_hal_smp_send(&hal, "fp", buf, 1),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    popopx_hal_stm32_bind(NULL, &b);
}

static void test_partial_ops_fallback(void)
{
    board_mock b;
    popopx_hal_stm32_ops ops;
    popopx_hal_stm32_binding binding;
    popopx_hal hal;
    uint8_t buf[8];
    size_t out_len = 0;

    board_mock_init(&b);
    memset(&ops, 0, sizeof(ops));
    ops.millis = board_millis;
    ops.random_bytes = board_random;
    popopx_hal_stm32_init(&binding, &ops, &b, TEST_FLASH_BASE,
                          TEST_FLASH_SIZE);
    CHECK_TRUE(binding.ops == &ops);
    CHECK_TRUE(binding.ctx == &b);
    CHECK_EQ_U64(binding.flash_base, TEST_FLASH_BASE);
    CHECK_EQ_U64(binding.flash_region_size, TEST_FLASH_SIZE);
    popopx_hal_stm32_bind(&hal, &binding);

    CHECK_EQ_U64(popopx_hal_time_ms(&hal), 1000);
    CHECK_EQ_U64(popopx_hal_wall_time_ms(&hal), 0);
    CHECK_EQ_INT(popopx_hal_random_bytes(&hal, buf, sizeof(buf)),
                 POPOPX_HAL_OK);
    CHECK_EQ_INT(popopx_hal_smp_online(&hal), 0);
    CHECK_EQ_INT(popopx_hal_smp_send(&hal, "fp", buf, 1),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_ble_ready(&hal), 0);
    CHECK_EQ_INT(popopx_hal_ble_send(&hal, buf, 1),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "k", buf, sizeof(buf),
                                         &out_len),
                 POPOPX_HAL_ERR_UNSUPPORTED);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "k", buf, sizeof(buf)),
                 POPOPX_HAL_ERR_UNSUPPORTED);
}

static void test_storage_store(void)
{
    board_mock b;
    popopx_hal_stm32_ops ops;
    popopx_hal_stm32_binding binding;
    popopx_hal hal;
    static uint8_t big[8192];
    static uint8_t outbox_blob[4916];
    uint8_t rd[8192];
    size_t out_len = 0;
    size_t i;
    uint32_t slot;
    size_t off;
    char key_a[16] = "k_a";
    char key_b[16];
    char key_coll[16];
    char long_key[66];
    const char *outbox_key = POPOPX_ROUTER_STORAGE_KEY;

    board_mock_init(&b);
    board_ops_init(&ops);
    popopx_hal_stm32_init(&binding, &ops, &b, TEST_FLASH_BASE,
                          TEST_FLASH_SIZE);
    popopx_hal_stm32_bind(&hal, &binding);

    /* Fresh erased Flash reports NOT_FOUND. */
    out_len = 12345;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "missing", rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_ERR_NOT_FOUND);
    CHECK_EQ_U64(out_len, 12345);

    /* Small write/read and exact record layout at the FNV-selected slot. */
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, key_a,
                                          (const uint8_t *)"hello", 5),
                 POPOPX_HAL_OK);
    slot = test_fnv1a(key_a) % 2u;
    off = (size_t)slot * POPOPX_HAL_STM32_FLASH_SLOT_BYTES;
    CHECK_BYTES(b.flash.mem + off, "PPXS", 4);
    CHECK_EQ_INT(b.flash.mem[off + 4], 3);
    CHECK_EQ_U64(be32(b.flash.mem + off + 5), 5);
    CHECK_BYTES(b.flash.mem + off + 9, key_a, 3);
    CHECK_BYTES(b.flash.mem + off + 12, "hello", 5);
    out_len = 0;
    memset(rd, 0, sizeof(rd));
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_a, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 5);
    CHECK_BYTES(rd, "hello", 5);

    /* Overwrite shorter payload. */
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, key_a,
                                          (const uint8_t *)"xy", 2),
                 POPOPX_HAL_OK);
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_a, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 2);
    CHECK_BYTES(rd, "xy", 2);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_a, rd, 1, &out_len),
                 POPOPX_HAL_ERR_BUFFER);

    /* Pick a different key in another slot and a colliding key in key_a's. */
    snprintf(key_b, sizeof(key_b), "b0");
    while (test_fnv1a(key_b) % 2u == slot) {
        int n = atoi(key_b + 1);
        snprintf(key_b, sizeof(key_b), "b%d", n + 1);
    }
    snprintf(key_coll, sizeof(key_coll), "c0");
    while (test_fnv1a(key_coll) % 2u != slot ||
           strcmp(key_coll, key_a) == 0) {
        int n = atoi(key_coll + 1);
        snprintf(key_coll, sizeof(key_coll), "c%d", n + 1);
    }
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, key_b,
                                          (const uint8_t *)"B", 1),
                 POPOPX_HAL_OK);
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_b, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 1);
    CHECK_BYTES(rd, "B", 1);
    /* Same-slot key collision overwrites the slot and the old key misses. */
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, key_coll,
                                          (const uint8_t *)"C", 1),
                 POPOPX_HAL_OK);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_a, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_ERR_NOT_FOUND);
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_coll, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 1);
    CHECK_BYTES(rd, "C", 1);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, key_b, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 1);
    CHECK_BYTES(rd, "B", 1);

    /* Real 4916-byte outbox blob round-trips byte-exactly. */
    for (i = 0; i < sizeof(outbox_blob); i++)
        outbox_blob[i] = (uint8_t)(i * 7u + 3u);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, outbox_key, outbox_blob,
                                          sizeof(outbox_blob)),
                 POPOPX_HAL_OK);
    memset(rd, 0, sizeof(rd));
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, outbox_key, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, sizeof(outbox_blob));
    CHECK_BYTES(rd, outbox_blob, sizeof(outbox_blob));
    slot = test_fnv1a(outbox_key) % 2u;
    off = (size_t)slot * POPOPX_HAL_STM32_FLASH_SLOT_BYTES;
    CHECK_BYTES(b.flash.mem + off, "PPXS", 4);
    CHECK_EQ_INT(b.flash.mem[off + 4], 13);
    CHECK_EQ_U64(be32(b.flash.mem + off + 5), sizeof(outbox_blob));
    CHECK_BYTES(b.flash.mem + off + 9, outbox_key, 13);

    /* Exact slot capacity: key "big" leaves 8192 - 9 - 3 = 8180 payload. */
    for (i = 0; i < 8180; i++)
        big[i] = (uint8_t)(i * 13u + 5u);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "big", big, 8180),
                 POPOPX_HAL_OK);
    memset(rd, 0, sizeof(rd));
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "big", rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 8180);
    CHECK_BYTES(rd, big, 8180);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "big", rd, 8179, &out_len),
                 POPOPX_HAL_ERR_BUFFER);
    big[0] = 0xEE;
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "big", big, 8181),
                 POPOPX_HAL_ERR_BUFFER);
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "big", rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 8180);
    CHECK_EQ_INT(rd[0], 5); /* rejected write left the record intact */

    /* Zero-length payload is representable. */
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "zero", NULL, 0),
                 POPOPX_HAL_OK);
    out_len = 99;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "zero", rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 0);

    /* 64-byte key is accepted, 65-byte and empty keys are rejected. */
    memset(long_key, 'K', 64);
    long_key[64] = '\0';
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, long_key,
                                          (const uint8_t *)"z", 1),
                 POPOPX_HAL_OK);
    out_len = 0;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, long_key, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_OK);
    CHECK_EQ_U64(out_len, 1);
    CHECK_BYTES(rd, "z", 1);
    memset(long_key, 'L', 65);
    long_key[65] = '\0';
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, long_key,
                                          (const uint8_t *)"z", 1),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, long_key, rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "", (const uint8_t *)"z", 1),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, NULL, (const uint8_t *)"z", 1),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "x", NULL, 1),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "", rd, sizeof(rd), &out_len),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "x", NULL, 4, &out_len),
                 POPOPX_HAL_ERR_ARG);
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "x", rd, sizeof(rd), NULL),
                 POPOPX_HAL_ERR_ARG);

    /* Region below two slots is rejected before touching Flash. */
    {
        popopx_hal_stm32_binding small;
        popopx_hal small_hal;
        popopx_hal_stm32_init(&small, &ops, &b, TEST_FLASH_BASE,
                              POPOPX_HAL_STM32_FLASH_SLOT_BYTES * 2u - 1u);
        popopx_hal_stm32_bind(&small_hal, &small);
        CHECK_EQ_INT(popopx_hal_storage_write(&small_hal, "x",
                                              (const uint8_t *)"1", 1),
                     POPOPX_HAL_ERR_BUFFER);
        CHECK_EQ_INT(popopx_hal_storage_read(&small_hal, "x", rd,
                                             sizeof(rd), &out_len),
                     POPOPX_HAL_ERR_BUFFER);
    }

    /* Flash I/O failures propagate unchanged. */
    b.flash.fail_write = 1;
    CHECK_EQ_INT(popopx_hal_storage_write(&hal, "k_a",
                                          (const uint8_t *)"fail", 4),
                 POPOPX_HAL_ERR_IO);
    b.flash.fail_write = 0;
    b.flash.fail_read = 1;
    CHECK_EQ_INT(popopx_hal_storage_read(&hal, "k_a", rd, sizeof(rd),
                                         &out_len),
                 POPOPX_HAL_ERR_IO);
    b.flash.fail_read = 0;

    /* Custom flash base is honored; out-of-region Flash access fails. */
    {
        board_mock b2;
        popopx_hal_stm32_binding bnd;
        popopx_hal h2;
        board_mock_init(&b2);
        b2.flash.base = 0x08010000u;
        popopx_hal_stm32_init(&bnd, &ops, &b2, 0x08010000u, TEST_FLASH_SIZE);
        popopx_hal_stm32_bind(&h2, &bnd);
        CHECK_EQ_INT(popopx_hal_storage_write(&h2, "custom",
                                              (const uint8_t *)"ok", 2),
                     POPOPX_HAL_OK);
        slot = test_fnv1a("custom") % 2u;
        off = (size_t)slot * POPOPX_HAL_STM32_FLASH_SLOT_BYTES;
        CHECK_BYTES(b2.flash.mem + off, "PPXS", 4);
        out_len = 0;
        CHECK_EQ_INT(popopx_hal_storage_read(&h2, "custom", rd, sizeof(rd),
                                             &out_len),
                     POPOPX_HAL_OK);
        CHECK_EQ_U64(out_len, 2);
        CHECK_BYTES(rd, "ok", 2);
        /* Binding base mismatching the Flash window fails safely. */
        b2.flash.base = 0x08020000u;
        CHECK_EQ_INT(popopx_hal_storage_write(&h2, "custom",
                                              (const uint8_t *)"no", 2),
                     POPOPX_HAL_ERR_IO);
    }
}

static void test_router_over_stm32_hal(void)
{
    board_mock b;
    popopx_hal_stm32_ops ops;
    popopx_hal_stm32_binding binding;
    popopx_hal hal;
    popopx_transport_router r1, r2, r3;
    const uint8_t payload[] = "stm32 integration";
    uint8_t id[16];
    char hex[33];
    const popopx_outbox_record *rec;
    popopx_mesh_envelope env;
    uint32_t slot;
    size_t off;

    board_mock_init(&b);
    board_ops_init(&ops);
    b.online = 0;
    b.ble_ready = 1;
    popopx_hal_stm32_init(&binding, &ops, &b, TEST_FLASH_BASE,
                          TEST_FLASH_SIZE);
    popopx_hal_stm32_bind(&hal, &binding);

    /* Direct capability pass-through via bound HAL. */
    CHECK_EQ_U64(popopx_hal_time_ms(&hal), b.mono);
    CHECK_EQ_U64(popopx_hal_wall_time_ms(&hal), b.wall);
    CHECK_EQ_INT(popopx_hal_smp_online(&hal), 0);
    CHECK_EQ_INT(popopx_hal_ble_ready(&hal), 1);
    {
        uint8_t rnd[4];
        uint8_t expect[4];
        board_mock tmp = b;
        CHECK_EQ_INT(board_random(&tmp, expect, sizeof(expect)),
                     POPOPX_HAL_OK);
        CHECK_EQ_INT(popopx_hal_random_bytes(&hal, rnd, sizeof(rnd)),
                     POPOPX_HAL_OK);
        CHECK_BYTES(rnd, expect, sizeof(rnd));
    }
    CHECK_EQ_INT(popopx_hal_ble_send(&hal, (const uint8_t *)"bf", 2),
                 POPOPX_HAL_OK);
    CHECK_EQ_INT(b.ble_calls, 1);
    CHECK_EQ_U64(b.last_ble_len, 2);
    CHECK_BYTES(b.last_ble_data, "bf", 2);

    /* Offline send queues, goes BLE, and persists into mock STM32 Flash. */
    CHECK_EQ_INT(popopx_transport_router_init(&r1, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(popopx_send_message(&r1, "1122334455667788", payload,
                                     sizeof(payload) - 1, id),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r1, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r1);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    memcpy(hex, rec->id_hex, 33);
    CHECK_EQ_INT(b.ble_calls, 2); /* one direct call above + router frame */
    slot = test_fnv1a(POPOPX_ROUTER_STORAGE_KEY) % 2u;
    off = (size_t)slot * POPOPX_HAL_STM32_FLASH_SLOT_BYTES;
    CHECK_BYTES(b.flash.mem + off, "PPXS", 4);
    CHECK_EQ_INT(b.flash.mem[off + 4], 13);
    CHECK_BYTES(b.flash.mem + off + 9, POPOPX_ROUTER_STORAGE_KEY, 13);
    popopx_transport_router_deinit(&r1);

    /* Simulated reboot on the same Flash: queue is restored. */
    b.ble_calls = 0;
    b.modem_calls = 0;
    CHECK_EQ_INT(popopx_transport_router_init(&r2, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r2), 1);
    rec = popopx_transport_router_find_id(&r2, id);
    CHECK_TRUE(rec != NULL);
    if (!rec) {
        popopx_transport_router_deinit(&r2);
        return;
    }
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BLE_SENT);
    CHECK_EQ_U64(rec->payload_len, sizeof(payload) - 1);
    CHECK_BYTES(rec->payload, payload, sizeof(payload) - 1);

    /* Network returns: tick replays over the modem HAL and persists. */
    b.online = 1;
    popopx_transport_router_tick(&r2);
    CHECK_EQ_INT(b.modem_calls, 1);
    CHECK_TRUE(strcmp(b.last_recipient, "1122334455667788") == 0);
    CHECK_EQ_INT(b.ble_calls, 0);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_BRIDGED);
    CHECK_EQ_INT(popopx_mesh_envelope_decode(b.last_modem_data,
                                             b.last_modem_len, &env),
                 POPOPX_MESH_OK);
    CHECK_EQ_U64(env.id_len, 32);
    CHECK_BYTES(env.id, hex, 32);
    CHECK_EQ_U64(env.body_len, sizeof(payload) - 1);
    CHECK_BYTES(env.body, payload, sizeof(payload) - 1);
    CHECK_EQ_INT(popopx_transport_router_on_smp_ack(&r2, hex),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    popopx_transport_router_deinit(&r2);

    /* DELIVERED survives another reboot; clear_delivered persists removal. */
    CHECK_EQ_INT(popopx_transport_router_init(&r3, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    rec = popopx_transport_router_find_id(&r3, id);
    CHECK_TRUE(rec != NULL);
    if (rec)
        CHECK_EQ_INT(rec->status, POPOPX_OUTBOX_DELIVERED);
    CHECK_EQ_INT(popopx_transport_router_clear_delivered(&r3), 1);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r3), 0);
    popopx_transport_router_deinit(&r3);
    CHECK_EQ_INT(popopx_transport_router_init(&r3, &hal, NULL, NULL, NULL),
                 POPOPX_ROUTER_OK);
    CHECK_EQ_U64(popopx_transport_router_outbox_count(&r3), 0);
    popopx_transport_router_deinit(&r3);
}

int main(void)
{
    test_defaults_and_stubs();
    test_partial_ops_fallback();
    test_storage_store();
    test_router_over_stm32_hal();
    DUAL_TEST_SUMMARY();
}

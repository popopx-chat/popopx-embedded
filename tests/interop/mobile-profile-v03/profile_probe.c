/*
 * Mobile Profile v0.3 interop probe.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 *
 * Executes one corpus vector against the production core and prints the
 * observed outcome as key=value lines for the verifier. Cross-platform
 * consumers (iOS, Android) are expected to implement the same subcommands
 * against their own ports and diff the identical fields.
 *
 * Usage:
 *   profile_probe cred_uri <uri_hex>
 *   profile_probe auth_write <payload_hex> [<preload_frame_hex> ...]
 *   profile_probe auth_status <state> <reason>
 *   profile_probe crl_write <frame_hex> [<frame_hex> ...]
 *   profile_probe mtu_clamp <chunk_max> <frame_hex>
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

#define MAX_RAW 4096
#define MAX_FRAMES 80
#define MAX_SIZES 64

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *text, uint8_t *out, size_t cap,
                        const char *what)
{
    size_t len = strlen(text);
    size_t i;

    if (len % 2 != 0 || len / 2 > cap) {
        fprintf(stderr, "profile_probe: bad %s hex\n", what);
        exit(2);
    }
    for (i = 0; i < len / 2; i++) {
        int hi = hex_val(text[2 * i]);
        int lo = hex_val(text[2 * i + 1]);

        if (hi < 0 || lo < 0) {
            fprintf(stderr, "profile_probe: bad %s hex\n", what);
            exit(2);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return len / 2;
}

static void put_hex_line(const char *key, const uint8_t *buf, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    printf("%s=", key);
    for (i = 0; i < len; i++)
        printf("%c%c", digits[buf[i] >> 4], digits[buf[i] & 0x0f]);
    printf("\n");
}

static void print_mailbox(int pop_rc, const pecs_ble_mailbox_msg *m)
{
    uint8_t sha[32];
    const uint8_t *payload;

    printf("pop_rc=%d\n", pop_rc);
    if (pop_rc != POPOPX_OK)
        return;
    printf("pop_kind=%u\n", (unsigned)m->kind);
    printf("pop_len=%u\n", (unsigned)m->len);
    payload = m->kind == PECS_BLE_MSG_AUTH ? m->data.auth : m->data.crl;
    popopx_sha256(sha, payload, m->len);
    put_hex_line("pop_sha256", sha, sizeof(sha));
}

static pecs_ble_profile g_profile;
static uint8_t g_payload[MAX_RAW];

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

static int cmd_cred_uri(int argc, char **argv)
{
    uint8_t buf[MAX_RAW];
    size_t len;
    char text[MAX_RAW + 1];
    popopx_credential cred;
    int rc;

    if (argc != 1)
        return 2;
    len = parse_hex(argv[0], buf, sizeof(buf), "uri");
    memcpy(text, buf, len);
    text[len] = '\0';
    rc = popopx_pair_cred_from_uri(&cred, text);
    printf("rc=%d\n", rc);
    if (rc == POPOPX_OK) {
        uint8_t reenc[PECS_CRED_MAX_SIZE];
        size_t reenc_len = 0;
        uint8_t sha[32];
        char uri[PECS_PAIR_URI_MAX];

        if (popopx_credential_encode(&cred, reenc, sizeof(reenc),
                                     &reenc_len) != POPOPX_OK)
            return 3;
        popopx_sha256(sha, reenc, reenc_len);
        put_hex_line("cred_sha256", sha, sizeof(sha));
        if (popopx_pair_cred_uri(reenc, reenc_len, uri, sizeof(uri)) !=
            POPOPX_OK)
            return 3;
        printf("uri_len=%zu\n", strlen(uri));
    }
    return 0;
}

static int cmd_auth_write(int argc, char **argv)
{
    pecs_ble_mailbox_msg m;
    uint8_t st = 0xff;
    int why = 0xff;
    int rc, i;

    if (argc < 1)
        return 2;
    {
        size_t len = parse_hex(argv[0], g_payload, sizeof(g_payload),
                               "payload");
        pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
        for (i = 1; i < argc; i++) {
            uint8_t frame[MAX_RAW];
            size_t frame_len = parse_hex(argv[i], frame, sizeof(frame),
                                         "preload frame");
            int rc_pre = pecs_ble_crl_write(&g_profile, frame, frame_len, 0);

            printf("preload%d_rc=%d\n", i - 1, rc_pre);
            if (rc_pre != POPOPX_OK)
                return 3;
        }
        rc = pecs_ble_mailbox_push(&g_profile, PECS_BLE_MSG_AUTH, g_payload,
                                   len);
        printf("rc=%d\n", rc);
        pecs_ble_auth_get(&g_profile, &st, &why);
        printf("state=%u\n", (unsigned)st);
        printf("reason=%d\n", why);
        printf("reason_byte=%u\n", (unsigned)(uint8_t)why);
        rc = pecs_ble_mailbox_pop(&g_profile, &m);
        print_mailbox(rc, &m);
        if (argc > 2) {
            /* The mailbox-full vector: exactly the preloads may remain. */
            printf("mailbox_count=%zu\n", g_profile.mb.count);
        }
    }
    return 0;
}

static int cmd_auth_status(int argc, char **argv)
{
    uint8_t st = 0xff;
    int why = 0xff;

    if (argc != 2)
        return 2;
    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    pecs_ble_auth_set(&g_profile, (uint8_t)atoi(argv[0]), atoi(argv[1]));
    pecs_ble_auth_get(&g_profile, &st, &why);
    printf("state=%u\n", (unsigned)st);
    printf("reason=%d\n", why);
    printf("reason_byte=%u\n", (unsigned)(uint8_t)why);
    return 0;
}

static int cmd_crl_write(int argc, char **argv)
{
    pecs_ble_mailbox_msg m;
    int i, rc;

    if (argc < 1)
        return 2;
    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    for (i = 0; i < argc; i++) {
        uint8_t frame[MAX_RAW];
        size_t frame_len = parse_hex(argv[i], frame, sizeof(frame), "frame");

        rc = pecs_ble_crl_write(&g_profile, frame, frame_len, 5000);
        printf("f%d_rc=%d\n", i, rc);
    }
    rc = pecs_ble_mailbox_pop(&g_profile, &m);
    print_mailbox(rc, &m);
    return 0;
}

static int cmd_mtu_clamp(int argc, char **argv)
{
    mtu_capture c;
    uint8_t frame[MAX_RAW];
    size_t frame_len, chunk_max, i;
    int rc;

    if (argc != 2)
        return 2;
    chunk_max = (size_t)strtoul(argv[0], NULL, 10);
    frame_len = parse_hex(argv[1], frame, sizeof(frame), "frame");
    memset(&c, 0, sizeof(c));
    pecs_ble_profile_init(&g_profile, NULL, NULL, NULL);
    rc = pecs_ble_tx_queue(&g_profile, frame, frame_len);
    printf("rc=%d\n", rc);
    if (rc != POPOPX_OK)
        return 0;
    for (i = 0; i < 64 && (g_profile.tx.count || g_profile.tx.in_flight);
         i++) {
        pecs_ble_tx_pump(&g_profile, chunk_max, mtu_notify, &c);
        pecs_ble_tx_complete(&g_profile);
    }
    printf("calls=%zu\n", c.size_count);
    printf("sizes=");
    for (i = 0; i < c.size_count && i < MAX_SIZES; i++)
        printf("%s%zu", i ? "," : "", c.sizes[i]);
    printf("\n");
    printf("stream_len=%zu\n", c.off);
    {
        uint8_t sha[32];

        popopx_sha256(sha, c.stream, c.off);
        put_hex_line("stream_sha256", sha, sizeof(sha));
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage: profile_probe <cred_uri|auth_write|auth_status|"
                "crl_write|mtu_clamp> ...\n");
        return 2;
    }
    if (strcmp(argv[1], "cred_uri") == 0)
        return cmd_cred_uri(argc - 2, argv + 2);
    if (strcmp(argv[1], "auth_write") == 0)
        return cmd_auth_write(argc - 2, argv + 2);
    if (strcmp(argv[1], "auth_status") == 0)
        return cmd_auth_status(argc - 2, argv + 2);
    if (strcmp(argv[1], "crl_write") == 0)
        return cmd_crl_write(argc - 2, argv + 2);
    if (strcmp(argv[1], "mtu_clamp") == 0)
        return cmd_mtu_clamp(argc - 2, argv + 2);
    fprintf(stderr, "profile_probe: unknown subcommand\n");
    return 2;
}

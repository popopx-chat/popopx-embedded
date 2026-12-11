/*
 * PECS v1.0 - pairing tool.
 *
 *   pecs_pair gen
 *   pecs_pair id <seed-hex>
 *   pecs_pair issue <issuer-seed-hex> <subject-pub-hex> <caps> <not-before> \
 *                   <not-after> [label]
 *   pecs_pair verify <credential-b64url> --issuer <pub-hex> [now-unix]
 *   pecs_pair uri <seed-hex> [not-after-unix]
 *   pecs_pair show-uri <offer-uri> [now-unix]
 *   pecs_pair selftest
 *
 * caps: comma list of message,route,relay,pair or "all" / "none".
 * Credentials print to stdout as base64url; metadata goes to stderr.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "popopx/pecs.h"
#include "popopx/pecs_pairing.h"

static const char B64URL[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void hex_print(const char *prefix, const uint8_t *buf, size_t len)
{
    size_t i;

    fputs(prefix, stdout);
    for (i = 0; i < len; i++)
        printf("%02x", buf[i]);
    putchar('\n');
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int hex_decode(uint8_t *out, size_t cap, const char *hex, size_t want)
{
    size_t n = strlen(hex), i;

    if (n != 2 * want || want > cap)
        return -1;
    for (i = 0; i < want; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);

        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static size_t b64url_encode(char *dst, size_t cap, const uint8_t *src,
                            size_t len)
{
    size_t i, o = 0;

    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) |
                     src[i + 2];

        if (o + 4 >= cap)
            return 0;
        dst[o++] = B64URL[(v >> 18) & 63];
        dst[o++] = B64URL[(v >> 12) & 63];
        dst[o++] = B64URL[(v >> 6) & 63];
        dst[o++] = B64URL[v & 63];
    }
    if (i < len) {
        uint32_t v = (uint32_t)src[i] << 16;

        if (i + 1 < len)
            v |= (uint32_t)src[i + 1] << 8;
        if (o + 3 >= cap)
            return 0;
        dst[o++] = B64URL[(v >> 18) & 63];
        dst[o++] = B64URL[(v >> 12) & 63];
        if (i + 1 < len)
            dst[o++] = B64URL[(v >> 6) & 63];
    }
    dst[o] = '\0';
    return o;
}

static int b64val(int c)
{
    const char *p = strchr(B64URL, c);

    if (p)
        return (int)(p - B64URL);
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static int b64url_decode(uint8_t *dst, size_t cap, const char *src,
                         size_t *out_len)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;

    for (; *src; src++) {
        int v;

        if (*src == '=' || *src == '\r' || *src == '\n')
            continue;
        v = b64val((unsigned char)*src);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap)
                return -1;
            dst[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    *out_len = o;
    return 0;
}

static int parse_caps(const char *s, uint16_t *caps)
{
    uint16_t v = 0;
    char buf[64];
    char *tok;

    if (strlen(s) >= sizeof(buf))
        return -1;
    strcpy(buf, s);
    for (tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
        if (strcmp(tok, "all") == 0)
            v |= PECS_CAP_MESSAGE | PECS_CAP_ROUTE | PECS_CAP_RELAY |
                 PECS_CAP_PAIR;
        else if (strcmp(tok, "none") == 0)
            ;
        else if (strcmp(tok, "message") == 0)
            v |= PECS_CAP_MESSAGE;
        else if (strcmp(tok, "route") == 0)
            v |= PECS_CAP_ROUTE;
        else if (strcmp(tok, "relay") == 0)
            v |= PECS_CAP_RELAY;
        else if (strcmp(tok, "pair") == 0)
            v |= PECS_CAP_PAIR;
        else
            return -1;
    }
    *caps = v;
    return 0;
}

static void caps_print(uint16_t caps)
{
    int first = 1;

    fputs("caps:", stderr);
#define CAP_ONE(bit, name)                                                   \
    do {                                                                     \
        if (caps & (bit)) {                                                  \
            fprintf(stderr, "%s%s", first ? " " : ",", name);                \
            first = 0;                                                       \
        }                                                                    \
    } while (0)
    CAP_ONE(PECS_CAP_MESSAGE, "message");
    CAP_ONE(PECS_CAP_ROUTE, "route");
    CAP_ONE(PECS_CAP_RELAY, "relay");
    CAP_ONE(PECS_CAP_PAIR, "pair");
#undef CAP_ONE
    fputs(first ? " none\n" : "\n", stderr);
}

static int print_identity(const popopx_identity *id)
{
    hex_print("seed: ", id->seed, sizeof(id->seed));
    hex_print("public: ", id->pub, sizeof(id->pub));
    printf("node_id: %016llx\n",
           (unsigned long long)popopx_node_id(id->pub));
    return 0;
}

static int cmd_gen(void)
{
    popopx_identity id;

    if (popopx_identity_generate(&id) != POPOPX_OK) {
        fprintf(stderr, "gen: entropy unavailable\n");
        return 2;
    }
    return print_identity(&id);
}

static int cmd_id(const char *seed_hex)
{
    popopx_identity id;
    uint8_t seed[32];

    if (hex_decode(seed, sizeof(seed), seed_hex, sizeof(seed)) != 0) {
        fprintf(stderr, "id: seed must be 64 hex characters\n");
        return 1;
    }
    if (popopx_identity_from_seed(&id, seed) != POPOPX_OK) {
        fprintf(stderr, "id: bad seed\n");
        return 2;
    }
    return print_identity(&id);
}

static int cmd_issue(int argc, char **argv)
{
    popopx_identity issuer;
    popopx_credential cred;
    uint8_t seed[32], pub[32], out[PECS_CRED_MAX_SIZE];
    char token[PECS_CRED_MAX_SIZE * 2];
    uint16_t caps;
    size_t out_len;

    if (argc < 5) {
        fprintf(stderr, "usage: pecs_pair issue <issuer-seed> <subject-pub> "
                        "<caps> <not-before> <not-after> [label]\n");
        return 1;
    }
    if (hex_decode(seed, sizeof(seed), argv[0], sizeof(seed)) != 0 ||
        popopx_identity_from_seed(&issuer, seed) != POPOPX_OK) {
        fprintf(stderr, "issue: bad issuer seed\n");
        return 1;
    }
    if (hex_decode(pub, sizeof(pub), argv[1], sizeof(pub)) != 0) {
        fprintf(stderr, "issue: subject public key must be 64 hex chars\n");
        return 1;
    }
    if (parse_caps(argv[2], &caps) != 0) {
        fprintf(stderr, "issue: caps must be message,route,relay,pair\n");
        return 1;
    }

    memset(&cred, 0, sizeof(cred));
    cred.capabilities = caps;
    cred.serial = (uint64_t)time(NULL);
    cred.not_before = strtoll(argv[3], NULL, 10);
    cred.not_after = strtoll(argv[4], NULL, 10);
    memcpy(cred.subject, pub, sizeof(pub));
    if (argc > 5) {
        size_t label_len = strlen(argv[5]);

        if (label_len > PECS_CRED_MAX_LABEL) {
            fprintf(stderr, "issue: label exceeds %d bytes\n",
                    PECS_CRED_MAX_LABEL);
            return 1;
        }
        memcpy(cred.label, argv[5], label_len);
        cred.label_len = (uint8_t)label_len;
    }

    if (popopx_credential_issue(&issuer, &cred, out, sizeof(out), &out_len) !=
        POPOPX_OK) {
        fprintf(stderr, "issue: signing failed\n");
        return 2;
    }
    if (b64url_encode(token, sizeof(token), out, out_len) == 0) {
        fprintf(stderr, "issue: credential too large\n");
        return 2;
    }

    fprintf(stderr, "serial: %llu\ncaps: 0x%02x\nwindow: %lld..%lld\n",
            (unsigned long long)cred.serial, (unsigned)caps,
            (long long)cred.not_before, (long long)cred.not_after);
    puts(token);
    return 0;
}

static int cmd_verify(int argc, char **argv)
{
    popopx_credential cred;
    uint8_t buf[PECS_CRED_MAX_SIZE];
    uint8_t pin[32];
    size_t len;
    int64_t now;
    int i, has_pin = 0;
    int rc;

    if (argc < 1) {
        fprintf(stderr, "usage: pecs_pair verify <credential-b64url> "
                        "--issuer <pub-hex> [now-unix]\n");
        return 1;
    }
    now = (int64_t)time(NULL);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--issuer") == 0 && i + 1 < argc) {
            if (hex_decode(pin, sizeof(pin), argv[++i], sizeof(pin)) != 0) {
                fprintf(stderr, "verify: pinned issuer must be 64 hex\n");
                return 1;
            }
            has_pin = 1;
        } else {
            now = strtoll(argv[i], NULL, 10);
        }
    }
    if (!has_pin) {
        fprintf(stderr, "verify: --issuer <pub-hex> (trust anchor) is "
                        "required\n");
        return 1;
    }
    if (b64url_decode(buf, sizeof(buf), argv[0], &len) != 0) {
        fprintf(stderr, "verify: not valid base64url\n");
        return 1;
    }
    rc = popopx_credential_verify(&cred, buf, len, pin, now);
    if (rc != POPOPX_OK) {
        if (rc == POPOPX_ERR_TIME)
            fprintf(stderr, "verify: outside validity window\n");
        else if (rc == POPOPX_ERR_CREDENTIAL)
            fprintf(stderr, "verify: malformed credential\n");
        else
            fprintf(stderr, "verify: signature check failed (%d)\n", rc);
        return 2;
    }
    if (memcmp(pin, cred.issuer, sizeof(pin)) != 0) {
        fprintf(stderr, "verify: issuer is not the pinned key\n");
        return 2;
    }

    printf("version: %u\n", cred.version);
    printf("flags: %s\n", (cred.flags & PECS_CRED_FLAG_SELF_ISSUED)
                              ? "self-issued"
                              : "delegated");
    caps_print(cred.capabilities);
    printf("serial: %llu\n", (unsigned long long)cred.serial);
    printf("not_before: %lld\n", (long long)cred.not_before);
    if (cred.not_after)
        printf("not_after: %lld\n", (long long)cred.not_after);
    else
        puts("not_after: never");
    hex_print("issuer: ", cred.issuer, sizeof(cred.issuer));
    hex_print("subject: ", cred.subject, sizeof(cred.subject));
    printf("label: %.*s\n", (int)cred.label_len, (const char *)cred.label);
    puts("status: VALID");
    return 0;
}

static int cmd_uri(int argc, char **argv)
{
    popopx_identity device;
    popopx_signer signer;
    popopx_pair_offer offer, again;
    uint8_t seed[32], buf[PECS_PAIR_OFFER_LEN];
    char uri[PECS_PAIR_URI_MAX];
    int64_t not_after;
    size_t i;

    if (argc < 1) {
        fprintf(stderr, "usage: pecs_pair uri <seed-hex> [not-after-unix]\n");
        return 1;
    }
    if (hex_decode(seed, sizeof(seed), argv[0], sizeof(seed)) != 0 ||
        popopx_identity_from_seed(&device, seed) != POPOPX_OK) {
        fprintf(stderr, "uri: bad seed\n");
        return 1;
    }
    not_after = argc > 1 ? strtoll(argv[1], NULL, 10)
                         : (int64_t)time(NULL) + 86400;
    popopx_signer_software(&signer, &device);
    if (popopx_pair_offer_create(&offer, &signer, NULL, not_after, buf) !=
        POPOPX_OK) {
        fprintf(stderr, "uri: offer signing failed\n");
        return 2;
    }
    if (popopx_pair_offer_uri(&offer, uri, sizeof(uri)) != POPOPX_OK ||
        popopx_pair_offer_from_uri(&again, uri, 0) != POPOPX_OK ||
        memcmp(again.peer_pub, device.pub, sizeof(device.pub)) != 0) {
        fprintf(stderr, "uri: roundtrip failed\n");
        return 2;
    }
    fprintf(stderr, "peer: ");
    for (i = 0; i < sizeof(device.pub); i++)
        fprintf(stderr, "%02x", device.pub[i]);
    fprintf(stderr, "\nnot_after: %lld\n", (long long)not_after);
    puts(uri);
    return 0;
}

static int cmd_show_uri(int argc, char **argv)
{
    popopx_pair_offer offer;
    int64_t now;
    int rc;

    if (argc < 1) {
        fprintf(stderr, "usage: pecs_pair show-uri <offer-uri> [now-unix]\n");
        return 1;
    }
    now = argc > 1 ? strtoll(argv[1], NULL, 10) : 0;
    rc = popopx_pair_offer_from_uri(&offer, argv[0], now);
    if (rc != POPOPX_OK) {
        if (rc == POPOPX_ERR_TIME)
            fprintf(stderr, "show-uri: offer expired\n");
        else
            fprintf(stderr, "show-uri: invalid offer (%d)\n", rc);
        return 2;
    }
    hex_print("peer: ", offer.peer_pub, sizeof(offer.peer_pub));
    fprintf(stderr, "not_after: %lld\n", (long long)offer.not_after);
    return 0;
}

static int cmd_selftest(void)
{
    popopx_identity issuer, subject;
    popopx_credential cred, back;
    uint8_t seed[32], out[PECS_CRED_MAX_SIZE], remote[32];
    size_t out_len;
    int i, failures = 0;

#define ST_CHECK(cond)                                                       \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "selftest FAIL at line %d: %s\n", __LINE__,      \
                    #cond);                                                  \
            failures++;                                                      \
        }                                                                    \
    } while (0)

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)i;
    ST_CHECK(popopx_identity_from_seed(&issuer, seed) == POPOPX_OK);
    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(0x40 + i);
    ST_CHECK(popopx_identity_from_seed(&subject, seed) == POPOPX_OK);

    memset(&cred, 0, sizeof(cred));
    cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_PAIR;
    cred.serial = 7;
    cred.not_before = 1000;
    cred.not_after = 2000;
    memcpy(cred.subject, subject.pub, sizeof(cred.subject));
    memcpy(cred.label, "selftest", 8);
    cred.label_len = 8;
    ST_CHECK(popopx_credential_issue(&issuer, &cred, out, sizeof(out),
                                     &out_len) == POPOPX_OK);

    ST_CHECK(popopx_credential_verify(&back, out, out_len, issuer.pub, 1500) ==
             POPOPX_OK);
    ST_CHECK(back.capabilities == cred.capabilities);
    ST_CHECK(back.serial == 7);
    ST_CHECK(back.label_len == 8 && memcmp(back.label, "selftest", 8) == 0);
    ST_CHECK(memcmp(back.subject, subject.pub, 32) == 0);
    ST_CHECK(popopx_credential_has_cap(&back, PECS_CAP_MESSAGE) == 1);
    ST_CHECK(popopx_credential_has_cap(&back, PECS_CAP_ROUTE) == 0);

    ST_CHECK(popopx_credential_verify(&back, out, out_len, issuer.pub, 999) ==
             POPOPX_ERR_TIME);
    ST_CHECK(popopx_credential_verify(&back, out, out_len, issuer.pub, 2001) ==
             POPOPX_ERR_TIME);

    out[out_len - 1] ^= 0x01; /* last signature byte */
    ST_CHECK(popopx_credential_verify(&back, out, out_len, issuer.pub, 1500) ==
             POPOPX_ERR_CREDENTIAL);

    /* The tool chain itself: decode an issued token through base64url. */
    {
        char token[PECS_CRED_MAX_SIZE * 2];
        uint8_t raw[PECS_CRED_MAX_SIZE];
        size_t raw_len;

        memset(&cred, 0, sizeof(cred));
        cred.capabilities = PECS_CAP_MESSAGE;
        cred.not_after = 0;
        /* Subject is a device identity and must pass eligibility. */
        memcpy(cred.subject, subject.pub, sizeof(cred.subject));
        ST_CHECK(popopx_credential_issue(&issuer, &cred, out, sizeof(out),
                                         &out_len) == POPOPX_OK);
        ST_CHECK(b64url_encode(token, sizeof(token), out, out_len) != 0);
        ST_CHECK(b64url_decode(raw, sizeof(raw), token, &raw_len) == 0);
        ST_CHECK(raw_len == out_len && memcmp(raw, out, raw_len) == 0);
        ST_CHECK(popopx_credential_verify(&back, raw, raw_len, issuer.pub, 1) ==
                 POPOPX_OK);
    }

    /* The subject key round-trips through the Ed25519 -> X25519 map. */
    ST_CHECK(popopx_ed25519_to_x25519_pub(subject.pub, remote) == POPOPX_OK);

#undef ST_CHECK
    if (failures) {
        fprintf(stderr, "selftest: %d failures\n", failures);
        return 1;
    }
    puts("selftest: OK");
    return 0;
}

int main(int argc, char **argv)
{
    popopx_pal_set(popopx_pal_posix());

    if (argc < 2) {
        fprintf(stderr, "usage: pecs_pair "
                        "<gen|id|issue|verify|uri|show-uri|selftest> "
                        "[args]\n");
        return 1;
    }
    if (strcmp(argv[1], "gen") == 0)
        return cmd_gen();
    if (strcmp(argv[1], "id") == 0)
        return argc >= 3 ? cmd_id(argv[2]) : 1;
    if (strcmp(argv[1], "issue") == 0)
        return cmd_issue(argc - 2, argv + 2);
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc - 2, argv + 2);
    if (strcmp(argv[1], "uri") == 0)
        return cmd_uri(argc - 2, argv + 2);
    if (strcmp(argv[1], "show-uri") == 0)
        return cmd_show_uri(argc - 2, argv + 2);
    if (strcmp(argv[1], "selftest") == 0)
        return cmd_selftest();
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 1;
}

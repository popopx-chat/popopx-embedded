/*
 * popopx-provision - factory provisioning and authorization tool.
 *
 * Produces the two artifacts a production line hands to a device:
 *
 *   1. a signed capability credential (issuer -> device public key), and
 *   2. a PXPR provisioning bundle carrying the device credential, the hub
 *      public key and a factory label.
 *
 * The bundle is signed by the same offline authority that issues the
 * credential; devices and QA stations pin the authority public key.
 * Wi-Fi passphrases are deliberately NOT part of the bundle: signed data is
 * not confidential. Network secrets belong to an in-field, encrypted
 * provisioning flow (see docs).
 *
 *   popopx-provision authority [--out authority.seed]
 *   popopx-provision issue --authority authority.seed --device-pub <hex>
 *       [--caps message,route] [--not-before <unix>] [--not-after <unix>]
 *       [--serial <u64>] [--label <text>] --out device.pxcred
 *   popopx-provision bundle --authority authority.seed --device-pub <hex>
 *       --hub-pub <hex> --cred device.pxcred [--ssid <text>] [--psk <text>]
 *       [--label <text>] --out device.pxprov
 *   popopx-provision verify <bundle> --authority <pub-hex> [--now <unix>]
 *   popopx-provision show <bundle>
 *   popopx-provision selftest
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#define _POSIX_C_SOURCE 200809L /* fchmod: not visible under -std=c11 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "popopx/pecs.h"

#define PROV_MAGIC "PXPR"
#define PROV_FORMAT 1u
#define PROV_HEADER_SIZE 78u
#define PROV_MAX_SSID 32u
#define PROV_MAX_LABEL 32u
#define PROV_MAX_BUNDLE                                                     \
    (PROV_HEADER_SIZE + PECS_CRED_MAX_SIZE + PROV_MAX_SSID + PROV_MAX_LABEL + \
     PECS_ED25519_SIG_LEN)

typedef struct prov_bundle {
    uint8_t device_pub[32];
    uint8_t hub_pub[32];
    uint8_t cred[PECS_CRED_MAX_SIZE];
    uint16_t cred_len;
    uint8_t ssid[PROV_MAX_SSID];
    uint16_t ssid_len;
    uint8_t label[PROV_MAX_LABEL];
    uint16_t label_len;
} prov_bundle;

static void die(const char *msg)
{
    fprintf(stderr, "error: %s\n", msg);
    exit(1);
}

static void hex_print_line(const char *prefix, const uint8_t *buf, size_t len)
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

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *len)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    int extra;

    if (!f)
        return -1;
    n = fread(buf, 1, cap, f);
    extra = (n == cap) ? fgetc(f) : EOF;
    if (ferror(f) || extra != EOF || fclose(f) != 0)
        return -1;
    *len = n;
    return 0;
}

static int write_file(const char *path, const void *buf, size_t len, int secret)
{
    mode_t mode = secret ? 0600 : 0644;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;

    if (fd < 0)
        return -1;
    (void)fchmod(fd, mode);
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);

        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    return close(fd);
}

static void sha256_hex(char out[65], const void *data, size_t len)
{
    uint8_t digest[32];
    size_t i;

    popopx_sha256(digest, data, len);
    for (i = 0; i < sizeof(digest); i++)
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
}

static int load_authority(const char *path, popopx_identity *id)
{
    uint8_t seed[32];
    size_t len = 0;

    if (read_file(path, seed, sizeof(seed), &len) != 0 || len != 32)
        return -1;
    if (popopx_identity_from_seed(id, seed) != POPOPX_OK)
        return -1;
    popopx_wipe(seed, sizeof(seed));
    return 0;
}

static int parse_caps(const char *text)
{
    static const struct {
        const char *name;
        uint16_t bit;
    } caps[] = {
        {"message", PECS_CAP_MESSAGE},
        {"route", PECS_CAP_ROUTE},
        {"relay", PECS_CAP_RELAY},
        {"pair", PECS_CAP_PAIR},
    };
    int mask = 0;
    char buf[128];
    char *p;

    if (strcmp(text, "all") == 0)
        return (int)(PECS_CAP_MESSAGE | PECS_CAP_ROUTE | PECS_CAP_RELAY |
                     PECS_CAP_PAIR);
    if (strcmp(text, "none") == 0)
        return 0;
    if (strlen(text) >= sizeof(buf))
        return -1;
    strcpy(buf, text);
    p = strtok(buf, ",");
    while (p) {
        size_t i;
        int hit = 0;

        for (i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
            if (strcmp(p, caps[i].name) == 0) {
                mask |= caps[i].bit;
                hit = 1;
            }
        }
        if (!hit)
            return -1;
        p = strtok(NULL, ",");
    }
    return mask;
}

static void print_caps(uint16_t caps)
{
    printf("%s%s%s%s", (caps & PECS_CAP_MESSAGE) ? "message" : "",
           (caps & PECS_CAP_ROUTE) ? ",route" : "",
           (caps & PECS_CAP_RELAY) ? ",relay" : "",
           (caps & PECS_CAP_PAIR) ? ",pair" : "");
    if (!(caps & (PECS_CAP_MESSAGE | PECS_CAP_ROUTE | PECS_CAP_RELAY |
                  PECS_CAP_PAIR)))
        printf("none");
}

/* ---- Bundle codec ------------------------------------------------------ */

static int bundle_encode(const prov_bundle *b, const uint8_t seed[32],
                         uint8_t *out, size_t cap, size_t *out_len)
{
    size_t body, total;
    uint8_t *p = out;

    body = PROV_HEADER_SIZE + b->cred_len + b->ssid_len + b->label_len;
    total = body + PECS_ED25519_SIG_LEN;
    if (total > cap)
        return POPOPX_ERR_BUFFER;
    memcpy(p, PROV_MAGIC, 4);
    p[4] = (uint8_t)PROV_FORMAT;
    p[5] = 0;
    p[6] = 0;
    p[7] = 0;
    memcpy(p + 8, b->device_pub, 32);
    memcpy(p + 40, b->hub_pub, 32);
    p[72] = (uint8_t)(b->cred_len & 0xff);
    p[73] = (uint8_t)(b->cred_len >> 8);
    p[74] = (uint8_t)(b->ssid_len & 0xff);
    p[75] = (uint8_t)(b->ssid_len >> 8);
    p[76] = (uint8_t)(b->label_len & 0xff);
    p[77] = (uint8_t)(b->label_len >> 8);
    memcpy(p + PROV_HEADER_SIZE, b->cred, b->cred_len);
    memcpy(p + PROV_HEADER_SIZE + b->cred_len, b->ssid, b->ssid_len);
    memcpy(p + PROV_HEADER_SIZE + b->cred_len + b->ssid_len, b->label,
           b->label_len);
    if (popopx_ed25519_sign(p + body, seed, p, body) != POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    *out_len = total;
    return POPOPX_OK;
}

/* Structural decode; the signature is NOT checked here. */
static int bundle_decode(prov_bundle *b, const uint8_t *buf, size_t len)
{
    const uint8_t *p = buf;
    size_t body;

    if (!b || !buf || len < PROV_HEADER_SIZE + PECS_ED25519_SIG_LEN)
        return POPOPX_ERR_ARG;
    if (memcmp(p, PROV_MAGIC, 4) != 0 || p[4] != PROV_FORMAT)
        return POPOPX_ERR_ARG;
    if (p[5] || p[6] || p[7])
        return POPOPX_ERR_ARG;
    memset(b, 0, sizeof(*b));
    memcpy(b->device_pub, p + 8, 32);
    memcpy(b->hub_pub, p + 40, 32);
    b->cred_len = (uint16_t)(p[72] | ((uint16_t)p[73] << 8));
    b->ssid_len = (uint16_t)(p[74] | ((uint16_t)p[75] << 8));
    b->label_len = (uint16_t)(p[76] | ((uint16_t)p[77] << 8));
    if (b->cred_len < PECS_CRED_HEADER_SIZE + PECS_ED25519_SIG_LEN ||
        b->cred_len > PECS_CRED_MAX_SIZE || b->ssid_len > PROV_MAX_SSID ||
        b->label_len > PROV_MAX_LABEL)
        return POPOPX_ERR_ARG;
    body = PROV_HEADER_SIZE + b->cred_len + b->ssid_len + b->label_len;
    if (len != body + PECS_ED25519_SIG_LEN)
        return POPOPX_ERR_ARG;
    memcpy(b->cred, p + PROV_HEADER_SIZE, b->cred_len);
    memcpy(b->ssid, p + PROV_HEADER_SIZE + b->cred_len, b->ssid_len);
    memcpy(b->label, p + PROV_HEADER_SIZE + b->cred_len + b->ssid_len,
           b->label_len);
    return POPOPX_OK;
}

/* Full verification against a pinned authority public key. */
static int bundle_verify(prov_bundle *b, const uint8_t *buf, size_t len,
                         const uint8_t authority_pub[32])
{
    popopx_credential cred;
    size_t body;
    int rc = bundle_decode(b, buf, len);

    if (rc != POPOPX_OK)
        return rc;
    body = len - PECS_ED25519_SIG_LEN;
    if (popopx_ed25519_verify(authority_pub, buf, body,
                              buf + body) != POPOPX_OK)
        return POPOPX_ERR_AUTH;
    rc = popopx_credential_decode(&cred, b->cred, b->cred_len);
    if (rc != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (memcmp(cred.issuer, authority_pub, 32) != 0)
        return POPOPX_ERR_AUTH;
    if (memcmp(cred.subject, b->device_pub, 32) != 0)
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}

/* ---- Commands ---------------------------------------------------------- */

static int cmd_authority(int argc, char **argv)
{
    const char *out = "authority.seed";
    popopx_identity id;
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
            out = argv[++i];
        else
            die("authority: unknown argument");
    }
    popopx_pal_set(popopx_pal_posix());
    if (popopx_identity_generate(&id) != POPOPX_OK)
        die("entropy failure");
    if (write_file(out, id.seed, sizeof(id.seed), 1) != 0)
        die("cannot write authority seed file");
    hex_print_line("authority-pub: ", id.pub, sizeof(id.pub));
    printf("authority-seed-file: %s (0600)\n", out);
    popopx_identity_wipe(&id);
    return 0;
}

static int cmd_issue(int argc, char **argv)
{
    const char *seed_path = NULL, *device_hex = NULL, *out = NULL;
    const char *caps_text = "message", *label = NULL;
    long long not_before = 0, not_after = 0;
    unsigned long long serial = 0;
    uint8_t device_pub[32];
    uint8_t raw[PECS_CRED_MAX_SIZE];
    size_t raw_len = 0;
    char digest[65];
    popopx_identity authority;
    popopx_credential cred;
    int caps, i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--authority") == 0 && i + 1 < argc)
            seed_path = argv[++i];
        else if (strcmp(argv[i], "--device-pub") == 0 && i + 1 < argc)
            device_hex = argv[++i];
        else if (strcmp(argv[i], "--caps") == 0 && i + 1 < argc)
            caps_text = argv[++i];
        else if (strcmp(argv[i], "--not-before") == 0 && i + 1 < argc)
            not_before = strtoll(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--not-after") == 0 && i + 1 < argc)
            not_after = strtoll(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc)
            serial = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc)
            label = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
            out = argv[++i];
        else
            die("issue: unknown argument");
    }
    if (!seed_path || !device_hex || !out)
        die("issue: --authority, --device-pub and --out are required");
    if (hex_decode(device_pub, sizeof(device_pub), device_hex, 32) != 0)
        die("issue: --device-pub must be 64 hex characters");
    if (load_authority(seed_path, &authority) != 0)
        die("issue: cannot load a 32-byte authority seed file");
    if (label && strlen(label) > PROV_MAX_LABEL)
        die("issue: label longer than 32 bytes");

    memset(&cred, 0, sizeof(cred));
    cred.version = PECS_CRED_VERSION;
    caps = parse_caps(caps_text);
    if (caps < 0)
        die("issue: unknown capability name");
    cred.capabilities = (uint16_t)caps;
    cred.serial = serial ? serial : (uint64_t)time(NULL);
    cred.not_before = (int64_t)not_before;
    cred.not_after = (int64_t)not_after;
    cred.label_len = label ? (uint8_t)strlen(label) : 0;
    if (label)
        memcpy(cred.label, label, cred.label_len);
    memcpy(cred.subject, device_pub, sizeof(cred.subject));
    if (memcmp(authority.pub, device_pub, 32) == 0)
        cred.flags |= PECS_CRED_FLAG_SELF_ISSUED;
    if (popopx_credential_issue(&authority, &cred, raw, sizeof(raw),
                                &raw_len) != POPOPX_OK)
        die("issue: signing failed");
    if (write_file(out, raw, raw_len, 0) != 0)
        die("issue: cannot write credential file");
    sha256_hex(digest, raw, raw_len);
    printf("credential: %s (%zu bytes)\n", out, raw_len);
    printf("sha256: %s\n", digest);
    hex_print_line("issuer: ", authority.pub, sizeof(authority.pub));
    hex_print_line("subject: ", device_pub, sizeof(device_pub));
    printf("capabilities: ");
    print_caps(cred.capabilities);
    printf("\nvalidity: %lld..%lld\n", not_before, not_after);
    popopx_identity_wipe(&authority);
    return 0;
}

static int cmd_bundle(int argc, char **argv)
{
    const char *seed_path = NULL, *device_hex = NULL, *hub_hex = NULL;
    const char *cred_path = NULL, *out = NULL;
    const char *ssid = NULL, *label = NULL;
    uint8_t buf[PROV_MAX_BUNDLE];
    size_t len = 0;
    prov_bundle b;
    popopx_identity authority;
    popopx_credential cred;
    char digest[65];
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--authority") == 0 && i + 1 < argc)
            seed_path = argv[++i];
        else if (strcmp(argv[i], "--device-pub") == 0 && i + 1 < argc)
            device_hex = argv[++i];
        else if (strcmp(argv[i], "--hub-pub") == 0 && i + 1 < argc)
            hub_hex = argv[++i];
        else if (strcmp(argv[i], "--cred") == 0 && i + 1 < argc)
            cred_path = argv[++i];
        else if (strcmp(argv[i], "--ssid") == 0 && i + 1 < argc)
            ssid = argv[++i];
        else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc)
            label = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
            out = argv[++i];
        else
            die("bundle: unknown argument");
    }
    if (!seed_path || !device_hex || !hub_hex || !cred_path || !out)
        die("bundle: --authority, --device-pub, --hub-pub, --cred and --out "
            "are required");
    if (ssid && strlen(ssid) > PROV_MAX_SSID)
        die("bundle: ssid longer than 32 bytes");
    if (label && strlen(label) > PROV_MAX_LABEL)
        die("bundle: label longer than 32 bytes");
    if (load_authority(seed_path, &authority) != 0)
        die("bundle: cannot load authority seed file");
    memset(&b, 0, sizeof(b));
    if (hex_decode(b.device_pub, sizeof(b.device_pub), device_hex, 32) != 0 ||
        hex_decode(b.hub_pub, sizeof(b.hub_pub), hub_hex, 32) != 0)
        die("bundle: public keys must be 64 hex characters");
    if (read_file(cred_path, b.cred, sizeof(b.cred), &len) != 0 || !len)
        die("bundle: cannot read credential file");
    if (popopx_credential_decode(&cred, b.cred, len) != POPOPX_OK)
        die("bundle: credential is malformed");
    if (memcmp(cred.issuer, authority.pub, 32) != 0)
        die("bundle: credential was not issued by this authority");
    if (memcmp(cred.subject, b.device_pub, 32) != 0)
        die("bundle: credential subject does not match --device-pub");
    b.cred_len = (uint16_t)len;
    if (ssid) {
        b.ssid_len = (uint16_t)strlen(ssid);
        memcpy(b.ssid, ssid, b.ssid_len);
    }
    if (label) {
        b.label_len = (uint16_t)strlen(label);
        memcpy(b.label, label, b.label_len);
    }
    if (bundle_encode(&b, authority.seed, buf, sizeof(buf), &len) !=
        POPOPX_OK)
        die("bundle: encoding failed");
    if (write_file(out, buf, len, 0) != 0)
        die("bundle: cannot write bundle file");
    sha256_hex(digest, buf, len);
    printf("bundle: %s (%zu bytes)\n", out, len);
    printf("sha256: %s\n", digest);
    hex_print_line("authority: ", authority.pub, sizeof(authority.pub));
    popopx_identity_wipe(&authority);
    return 0;
}

static int cmd_verify(int argc, char **argv)
{
    const char *path = NULL, *auth_hex = NULL;
    long long now = -1;
    uint8_t buf[PROV_MAX_BUNDLE];
    uint8_t authority_pub[32];
    size_t len = 0;
    prov_bundle b;
    popopx_credential cred;
    int rc, i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--authority") == 0 && i + 1 < argc)
            auth_hex = argv[++i];
        else if (strcmp(argv[i], "--now") == 0 && i + 1 < argc)
            now = strtoll(argv[++i], NULL, 10);
        else if (!path)
            path = argv[i];
        else
            die("verify: unknown argument");
    }
    if (!path || !auth_hex)
        die("verify: <bundle> and --authority are required");
    if (hex_decode(authority_pub, sizeof(authority_pub), auth_hex, 32) != 0)
        die("verify: --authority must be 64 hex characters");
    if (read_file(path, buf, sizeof(buf), &len) != 0)
        die("verify: cannot read bundle");
    rc = bundle_verify(&b, buf, len, authority_pub);
    if (rc != POPOPX_OK) {
        printf("status: INVALID (%d)\n", rc);
        return 1;
    }
    if (popopx_credential_decode(&cred, b.cred, b.cred_len) != POPOPX_OK)
        die("verify: credential decode");
    printf("bundle: %s (%zu bytes)\n", path, len);
    printf("format: %u\n", PROV_FORMAT);
    hex_print_line("device: ", b.device_pub, sizeof(b.device_pub));
    hex_print_line("hub: ", b.hub_pub, sizeof(b.hub_pub));
    hex_print_line("credential-issuer: ", cred.issuer, sizeof(cred.issuer));
    printf("capabilities: ");
    print_caps(cred.capabilities);
    printf("\nvalidity: %lld..%lld\n", (long long)cred.not_before,
           (long long)cred.not_after);
    printf("ssid: %.*s\n", (int)b.ssid_len, (const char *)b.ssid);
    printf("label: %.*s\n", (int)b.label_len, (const char *)b.label);
    printf("signature: valid\n");
    if (now >= 0) {
        uint8_t raw[PECS_CRED_MAX_SIZE];
        size_t raw_len = 0;

        if (popopx_credential_encode(&cred, raw, sizeof(raw), &raw_len) !=
                POPOPX_OK)
            die("verify: credential encode");
        rc = popopx_credential_verify(&cred, raw, raw_len, authority_pub,
                                          (int64_t)now);
        if (rc != POPOPX_OK) {
            printf("credential-window: INVALID (%d)\n", rc);
            printf("status: INVALID\n");
            return 1;
        }
        printf("credential-window: valid at %lld\n", now);
    } else {
        printf("credential-window: not checked (pass --now)\n");
    }
    printf("status: VALID\n");
    return 0;
}

static int cmd_show(int argc, char **argv)
{
    uint8_t buf[PROV_MAX_BUNDLE];
    size_t len = 0;
    prov_bundle b;
    popopx_credential cred;
    char digest[65];
    int i;

    if (argc != 1)
        die("show: exactly one bundle path is required");
    if (read_file(argv[0], buf, sizeof(buf), &len) != 0)
        die("show: cannot read bundle");
    if (bundle_decode(&b, buf, len) != POPOPX_OK)
        die("show: bundle is malformed");
    sha256_hex(digest, buf, len);
    printf("bundle-sha256: %s\n", digest);
    hex_print_line("device: ", b.device_pub, sizeof(b.device_pub));
    hex_print_line("hub: ", b.hub_pub, sizeof(b.hub_pub));
    if (popopx_credential_decode(&cred, b.cred, b.cred_len) == POPOPX_OK) {
        hex_print_line("credential-issuer: ", cred.issuer,
                       sizeof(cred.issuer));
        printf("capabilities: ");
        print_caps(cred.capabilities);
        printf("\n");
    }
    printf("ssid: %.*s\n", (int)b.ssid_len, (const char *)b.ssid);
    printf("label: %.*s\n", (int)b.label_len, (const char *)b.label);
    fputs("credential-hex: ", stdout);
    for (i = 0; i < (int)b.cred_len; i++)
        printf("%02x", b.cred[i]);
    printf("\n");
    return 0;
}

/* ---- Selftest ---------------------------------------------------------- */

static int cmd_selftest(void)
{
    static int checks, failures;
#define ST_CHECK(cond)                                                       \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

    uint8_t auth_seed[32], device_seed[32], hub_seed[32];
    uint8_t buf[PROV_MAX_BUNDLE];
    size_t len = 0;
    popopx_identity auth, device, hub, other;
    popopx_credential cred;
    prov_bundle b;
    int i;

    for (i = 0; i < 32; i++) {
        auth_seed[i] = (uint8_t)i;
        device_seed[i] = (uint8_t)(0x40 + i);
        hub_seed[i] = (uint8_t)(0x60 + i);
    }
    ST_CHECK(popopx_identity_from_seed(&auth, auth_seed) == POPOPX_OK);
    ST_CHECK(popopx_identity_from_seed(&device, device_seed) == POPOPX_OK);
    ST_CHECK(popopx_identity_from_seed(&hub, hub_seed) == POPOPX_OK);
    memset(&cred, 0, sizeof(cred));
    cred.version = PECS_CRED_VERSION;
    cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
    cred.serial = 7;
    cred.not_before = 1000;
    cred.not_after = 2000;
    cred.label_len = 8;
    memcpy(cred.label, "selftest", 8);
    memcpy(cred.subject, device.pub, 32);
    memset(&b, 0, sizeof(b));
    ST_CHECK(popopx_credential_issue(&auth, &cred, b.cred, sizeof(b.cred),
                                     &len) == POPOPX_OK);
    memcpy(b.device_pub, device.pub, 32);
    memcpy(b.hub_pub, hub.pub, 32);
    b.cred_len = (uint16_t)len;
    ST_CHECK(bundle_encode(&b, auth.seed, buf, sizeof(buf), &len) ==
             POPOPX_OK);
    ST_CHECK(bundle_verify(&b, buf, len, auth.pub) == POPOPX_OK);
    ST_CHECK(b.cred_len == cred.label_len + PECS_CRED_HEADER_SIZE +
                                PECS_ED25519_SIG_LEN);
    ST_CHECK(popopx_credential_decode(&cred, b.cred, b.cred_len) == POPOPX_OK);
    ST_CHECK(memcmp(cred.subject, device.pub, 32) == 0);
    ST_CHECK(memcmp(cred.issuer, auth.pub, 32) == 0);

    /* Tampered signature byte. */
    buf[len - 1] ^= 0x01;
    ST_CHECK(bundle_verify(&b, buf, len, auth.pub) == POPOPX_ERR_AUTH);
    buf[len - 1] ^= 0x01;
    /* Wrong pinned authority. */
    popopx_identity_from_seed(&other, device_seed);
    ST_CHECK(bundle_verify(&b, buf, len, other.pub) == POPOPX_ERR_AUTH);
    /* Truncated bundle. */
    ST_CHECK(bundle_verify(&b, buf, len - 1, auth.pub) == POPOPX_ERR_ARG);
    /* Structural corruption. */
    buf[0] = 'Q';
    ST_CHECK(bundle_verify(&b, buf, len, auth.pub) == POPOPX_ERR_ARG);

    fprintf(stderr, "provision selftest: %d checks, %d failures\n", checks,
            failures);
    return failures ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage: popopx-provision authority|issue|bundle|verify|show|"
                "selftest\n");
        return 2;
    }
    popopx_pal_set(popopx_pal_posix());
    if (strcmp(argv[1], "authority") == 0)
        return cmd_authority(argc - 2, argv + 2);
    if (strcmp(argv[1], "issue") == 0)
        return cmd_issue(argc - 2, argv + 2);
    if (strcmp(argv[1], "bundle") == 0)
        return cmd_bundle(argc - 2, argv + 2);
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc - 2, argv + 2);
    if (strcmp(argv[1], "show") == 0)
        return cmd_show(argc - 2, argv + 2);
    if (strcmp(argv[1], "selftest") == 0)
        return cmd_selftest();
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 2;
}

/*
 * popopx-ota-sign - build a signed PXFW firmware envelope.
 *
 * Reads a raw 32-byte publisher seed and a firmware image, signs the
 * 148-byte header (image SHA-256 + version + flags) and writes
 * `header || image` as a single .pxfw file. The publisher public key is
 * derived from the seed and printed; the seed itself never leaves the
 * process. --header writes the bare 148-byte envelope header instead.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "popopx/pecs.h"

#define SEED_SIZE 32u
#define IMAGE_CAP ((size_t)64 * 1024 * 1024)

static void usage(FILE *f)
{
    fprintf(f,
            "usage: popopx-ota-sign --seed <file> --image <file> --out <file>\n"
            "                       --version <n> [--flags <n>]\n"
            "                       [--header <file>] [--no-verify]\n"
            "\n"
            "  --seed     raw 32-byte Ed25519 publisher seed (keep it 0600)\n"
            "  --image    firmware image bytes\n"
            "  --out      output .pxfw = 148-byte header || image\n"
            "  --version  image version (>= 1; must increase across releases)\n"
            "  --flags    envelope flags (default 0; 1=mandatory, 2=allow\n"
            "             downgrade)\n"
            "  --header   additionally write the bare 148-byte header\n"
            "  --no-verify  skip the in-process verification pass\n");
}

static int read_all(const char *path, size_t cap, uint8_t **out,
                    size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    size_t n;

    if (!f) {
        fprintf(stderr, "cannot open %s\n", path);
        return -1;
    }
    buf = malloc(cap ? cap : 1);
    if (!buf) {
        fprintf(stderr, "out of memory reading %s\n", path);
        fclose(f);
        return -1;
    }
    n = fread(buf, 1, cap, f);
    if (ferror(f) || (n == cap && fgetc(f) != EOF)) {
        fprintf(stderr, "%s: read error or file exceeds %zu bytes\n", path,
                cap);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *out = buf;
    *out_len = n;
    return 0;
}

static int write_all(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");

    if (!f) {
        fprintf(stderr, "cannot create %s\n", path);
        return -1;
    }
    if (len && fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "%s: write error\n", path);
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "%s: close error\n", path);
        return -1;
    }
    return 0;
}

static void print_hex(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static int parse_u32(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (!s || !*s)
        return -1;
    v = strtoul(s, &end, 10);
    if (end == s || *end != '\0' || v > 0xffffffffUL)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

int main(int argc, char **argv)
{
    const char *seed_path = NULL, *image_path = NULL, *out_path = NULL;
    const char *header_path = NULL;
    uint32_t version = 0, flags = 0;
    int have_version = 0, verify = 1, i, rc;
    uint8_t *seed = NULL, *image = NULL, *package = NULL;
    size_t seed_len = 0, image_len = 0, total;
    uint8_t header[PECS_OTA_HEADER_SIZE];
    popopx_identity id;
    popopx_ota_header parsed;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage(stdout);
            return 0;
        } else if (!strcmp(a, "--seed") && i + 1 < argc) {
            seed_path = argv[++i];
        } else if (!strcmp(a, "--image") && i + 1 < argc) {
            image_path = argv[++i];
        } else if (!strcmp(a, "--out") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!strcmp(a, "--header") && i + 1 < argc) {
            header_path = argv[++i];
        } else if (!strcmp(a, "--version") && i + 1 < argc) {
            if (parse_u32(argv[++i], &version))
                goto bad_args;
            have_version = 1;
        } else if (!strcmp(a, "--flags") && i + 1 < argc) {
            if (parse_u32(argv[++i], &flags))
                goto bad_args;
        } else if (!strcmp(a, "--no-verify")) {
            verify = 0;
        } else {
            fprintf(stderr, "unknown or incomplete argument: %s\n", a);
            goto bad_args;
        }
    }
    if (!seed_path || !image_path || !out_path || !have_version) {
        fprintf(stderr, "missing required argument\n");
        goto bad_args;
    }
    if (version == 0) {
        fprintf(stderr, "image version must be >= 1 (anti-rollback floor is "
                        "0 on shipped devices)\n");
        return 2;
    }

    if (read_all(seed_path, SEED_SIZE, &seed, &seed_len))
        return 1;
    if (seed_len != SEED_SIZE) {
        fprintf(stderr, "seed file must be exactly %u raw bytes (got %zu)\n",
                SEED_SIZE, seed_len);
        memset(seed, 0, seed_len);
        free(seed);
        return 1;
    }
    if (popopx_identity_from_seed(&id, seed) != POPOPX_OK) {
        fprintf(stderr, "invalid publisher seed\n");
        memset(seed, 0, seed_len);
        free(seed);
        return 1;
    }
    if (read_all(image_path, IMAGE_CAP, &image, &image_len)) {
        memset(seed, 0, seed_len);
        free(seed);
        return 1;
    }

    rc = popopx_ota_sign(header, sizeof(header), seed, version, flags, image,
                         image_len);
    memset(seed, 0, seed_len);
    free(seed);
    if (rc != POPOPX_OK) {
        fprintf(stderr, "signing failed (%d)\n", rc);
        free(image);
        return 1;
    }

    total = PECS_OTA_HEADER_SIZE + image_len;
    package = malloc(total);
    if (!package) {
        fprintf(stderr, "out of memory for %zu-byte envelope\n", total);
        free(image);
        return 1;
    }
    memcpy(package, header, PECS_OTA_HEADER_SIZE);
    if (image_len)
        memcpy(package + PECS_OTA_HEADER_SIZE, image, image_len);
    if (write_all(out_path, package, total)) {
        free(package);
        free(image);
        return 1;
    }
    if (header_path && write_all(header_path, header, sizeof(header))) {
        free(package);
        free(image);
        return 1;
    }

    if (verify) {
        rc = popopx_ota_verify(header, sizeof(header), image, image_len, 0,
                               id.pub);
        if (rc != POPOPX_OK) {
            fprintf(stderr, "self-verification failed (%d)\n", rc);
            popopx_identity_wipe(&id);
            free(package);
            free(image);
            return 1;
        }
    }
    if (popopx_ota_header_parse(&parsed, header, sizeof(header)) != POPOPX_OK) {
        fprintf(stderr, "signed header does not re-parse\n");
        popopx_identity_wipe(&id);
        free(package);
        free(image);
        return 1;
    }

    printf("publisher: ");
    print_hex(parsed.publisher_pub, 32);
    printf("\nimage-sha256: ");
    print_hex(parsed.image_sha256, 32);
    printf("\nimage-bytes: %zu\n", image_len);
    printf("image-version: %lu flags: 0x%08lx\n",
           (unsigned long)parsed.image_version, (unsigned long)parsed.flags);
    printf("envelope: %s (%zu bytes)%s\n", out_path, total,
           verify ? ", verified" : "");
    if (header_path)
        printf("header: %s (%u bytes)\n", header_path, PECS_OTA_HEADER_SIZE);

    popopx_identity_wipe(&id);
    free(package);
    free(image);
    return 0;

bad_args:
    usage(stderr);
    return 2;
}

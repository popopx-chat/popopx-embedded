/*
 * Offer vector probe: execute one corpus vector against the production
 * core and print the outcome in machine-readable form.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 *
 * Usage: offer_probe <layer> <now_s> <hex>
 *   layer = SIGNED_OFFER_BYTES | URI_BYTES | GATT_CHARACTERISTIC_BYTES
 * Prints:
 *   rc=<int>
 * and, when rc == 0:
 *   pairing_id=<hex64>
 *   nonce_hash=<hex64>
 *   peer_pub=<hex64>
 * Exit status is 0 whenever the probe ran; the vector outcome is rc.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx/pecs_pairing.h"

#define PROBE_MAX 4096

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static void print_hex(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
}

int main(int argc, char **argv)
{
    static uint8_t buf[PROBE_MAX];
    size_t len = 0, i;
    const char *hex;
    popopx_pair_offer offer;
    int rc;

    if (argc != 4) {
        fprintf(stderr,
                "usage: offer_probe <layer> <now_s> <hex>\n");
        return 2;
    }
    hex = argv[3];
    if (strlen(hex) % 2 != 0 || strlen(hex) / 2 > PROBE_MAX) {
        fprintf(stderr, "offer_probe: bad hex length\n");
        return 2;
    }
    for (i = 0; i < strlen(hex); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);

        if (hi < 0 || lo < 0) {
            fprintf(stderr, "offer_probe: bad hex digit\n");
            return 2;
        }
        buf[len++] = (uint8_t)((hi << 4) | lo);
    }

    if (strcmp(argv[1], "SIGNED_OFFER_BYTES") == 0) {
        rc = popopx_pair_offer_decode(&offer, buf, len,
                                      (int64_t)atoll(argv[2]));
    } else if (strcmp(argv[1], "URI_BYTES") == 0 ||
               strcmp(argv[1], "GATT_CHARACTERISTIC_BYTES") == 0) {
        char text[PROBE_MAX + 1];

        if (memchr(buf, 0, len)) {
            fprintf(stderr,
                    "offer_probe: NUL byte in a text-layer vector\n");
            return 2;
        }
        memcpy(text, buf, len);
        text[len] = '\0';
        rc = popopx_pair_offer_from_uri(&offer, text, (int64_t)atoll(argv[2]));
    } else {
        fprintf(stderr, "offer_probe: unknown layer %s\n", argv[1]);
        return 2;
    }

    printf("rc=%d\n", rc);
    if (rc == POPOPX_OK) {
        popopx_pair_binding binding;

        if (popopx_pair_binding_init(&binding, &offer) != POPOPX_OK) {
            fprintf(stderr, "offer_probe: binding init failed\n");
            return 2;
        }
        printf("pairing_id=");
        print_hex(binding.pairing_id, sizeof(binding.pairing_id));
        printf("\nnonce_hash=");
        print_hex(binding.offer_nonce_hash, sizeof(binding.offer_nonce_hash));
        printf("\npeer_pub=");
        print_hex(offer.peer_pub, sizeof(offer.peer_pub));
        printf("\n");
    }
    return 0;
}

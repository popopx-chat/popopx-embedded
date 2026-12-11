/*
 * PECS v1.0 - signed OTA image envelope (verification and tooling).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#include "popopx/pecs_ota.h"

_Static_assert(PECS_OTA_HEADER_SIZE == 148u, "OTA header layout drifted");
_Static_assert(PECS_OTA_PREFIX_SIZE + PECS_ED25519_SIG_LEN ==
                   PECS_OTA_HEADER_SIZE,
               "OTA header layout drifted");

static const uint8_t ota_magic[4] = {'P', 'X', 'F', 'W'};
/* Zero padded to 32 bytes by the array initializer. */
static const uint8_t ota_label[32] = "POPOPX-PECS-OTA-v1";

static void ota_prefix(uint8_t out[PECS_OTA_PREFIX_SIZE],
                       const popopx_ota_header *hdr)
{
    memcpy(out, ota_magic, sizeof(ota_magic));
    px_st16le(out + 4, hdr->format_version);
    px_st16le(out + 6, hdr->header_len);
    px_st32le(out + 8, hdr->image_version);
    px_st32le(out + 12, hdr->flags);
    px_st32le(out + 16, hdr->image_len);
    memcpy(out + 20, hdr->image_sha256, sizeof(hdr->image_sha256));
    memcpy(out + 52, hdr->publisher_pub, sizeof(hdr->publisher_pub));
}

/* Message signed by the publisher: label(32) | header[0..84). */
static void ota_signed_message(uint8_t out[32 + PECS_OTA_PREFIX_SIZE],
                               const popopx_ota_header *hdr)
{
    memcpy(out, ota_label, sizeof(ota_label));
    ota_prefix(out + 32, hdr);
}

int popopx_ota_header_parse(popopx_ota_header *hdr, const void *buf,
                            size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;

    if (!hdr || !buf || len != PECS_OTA_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    if (memcmp(p, ota_magic, sizeof(ota_magic)) != 0)
        return POPOPX_ERR_ARG;
    memset(hdr, 0, sizeof(*hdr));
    hdr->format_version = px_ld16le(p + 4);
    hdr->header_len = px_ld16le(p + 6);
    if (hdr->format_version != PECS_OTA_FORMAT_VERSION ||
        hdr->header_len != PECS_OTA_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    hdr->image_version = px_ld32le(p + 8);
    hdr->flags = px_ld32le(p + 12);
    hdr->image_len = px_ld32le(p + 16);
    memcpy(hdr->image_sha256, p + 20, sizeof(hdr->image_sha256));
    memcpy(hdr->publisher_pub, p + 52, sizeof(hdr->publisher_pub));
    memcpy(hdr->signature, p + PECS_OTA_PREFIX_SIZE, sizeof(hdr->signature));
    return POPOPX_OK;
}

int popopx_ota_header_write(void *buf, size_t cap,
                            const popopx_ota_header *hdr)
{
    uint8_t *p = (uint8_t *)buf;

    if (!buf || !hdr || cap < PECS_OTA_HEADER_SIZE)
        return POPOPX_ERR_BUFFER;
    ota_prefix(p, hdr);
    memcpy(p + PECS_OTA_PREFIX_SIZE, hdr->signature, sizeof(hdr->signature));
    return POPOPX_OK;
}

int popopx_ota_sign(void *header_out, size_t cap,
                    const uint8_t publisher_seed[32], uint32_t image_version,
                    uint32_t flags, const void *image, size_t image_len)
{
    popopx_ota_header hdr;
    uint8_t msg[32 + PECS_OTA_PREFIX_SIZE];

    if (!header_out || !publisher_seed || cap < PECS_OTA_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    if (!image && image_len)
        return POPOPX_ERR_ARG;
    if (image_len > 0xFFFFFFFFu)
        return POPOPX_ERR_ARG;

    memset(&hdr, 0, sizeof(hdr));
    hdr.format_version = PECS_OTA_FORMAT_VERSION;
    hdr.header_len = PECS_OTA_HEADER_SIZE;
    hdr.image_version = image_version;
    hdr.flags = flags;
    hdr.image_len = (uint32_t)image_len;
    popopx_sha256(hdr.image_sha256, image, image_len);
    popopx_ed25519_public_key(hdr.publisher_pub, publisher_seed);
    ota_signed_message(msg, &hdr);
    if (popopx_ed25519_sign(hdr.signature, publisher_seed, msg, sizeof(msg)) !=
        POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    return popopx_ota_header_write(header_out, cap, &hdr);
}

int popopx_ota_begin_multi(popopx_ota_verifier *v, const void *header_bytes,
                           size_t header_len, uint32_t current_version,
                           const uint8_t (*publishers)[32], uint8_t count)
{
    int rc, i, pinned = 0;

    if (!v || !publishers || count == 0 || count > PECS_OTA_MAX_PUBLISHERS)
        return POPOPX_ERR_ARG;
    memset(v, 0, sizeof(*v));
    rc = popopx_ota_header_parse(&v->header, header_bytes, header_len);
    if (rc == POPOPX_OK &&
        !(v->header.flags & PECS_OTA_FLAG_ALLOW_DOWNGRADE) &&
        v->header.image_version <= current_version)
        rc = POPOPX_ERR_VERSION;
    if (rc == POPOPX_OK) {
        for (i = 0; i < count; i++) {
            if (popopx_ct_compare(v->header.publisher_pub, publishers[i],
                                  sizeof(v->header.publisher_pub))) {
                pinned = 1;
                break;
            }
        }
        if (!pinned)
            rc = POPOPX_ERR_AUTH;
    }
    if (rc != POPOPX_OK) {
        popopx_wipe(v, sizeof(*v));
        return rc;
    }
    px_sha256_init((px_sha256_ctx *)(void *)v->sha_state.bytes);
    v->received = 0;
    v->active = 1;
    return POPOPX_OK;
}

int popopx_ota_begin(popopx_ota_verifier *v, const void *header_bytes,
                     size_t header_len, uint32_t current_version,
                     const uint8_t trusted_publisher[32])
{
    if (!trusted_publisher)
        return POPOPX_ERR_ARG;
    return popopx_ota_begin_multi(
        v, header_bytes, header_len, current_version,
        (const uint8_t(*)[32])trusted_publisher, 1);
}

void popopx_ota_set_progress(popopx_ota_verifier *v, popopx_ota_progress_cb cb,
                             void *ctx)
{
    if (!v)
        return;
    v->progress = cb;
    v->progress_ctx = ctx;
}

int popopx_ota_update(popopx_ota_verifier *v, const void *chunk, size_t len)
{
    if (!v || (!chunk && len))
        return POPOPX_ERR_ARG;
    if (v->active != 1)
        return POPOPX_ERR_STATE;
    if (len > (size_t)(v->header.image_len - v->received))
        return POPOPX_ERR_BUFFER;
    px_sha256_update((px_sha256_ctx *)(void *)v->sha_state.bytes, chunk, len);
    v->received += (uint32_t)len;
    if (v->progress)
        v->progress(v->progress_ctx, v->received, v->header.image_len);
    return POPOPX_OK;
}

int popopx_ota_finish(popopx_ota_verifier *v)
{
    uint8_t digest[32];
    uint8_t msg[32 + PECS_OTA_PREFIX_SIZE];
    int rc = POPOPX_ERR_ERASED;

    if (!v)
        return POPOPX_ERR_ARG;
    if (v->active != 1)
        return POPOPX_ERR_STATE;
    if (v->received != v->header.image_len) {
        popopx_wipe(v, sizeof(*v));
        return POPOPX_ERR_ERASED;
    }
    px_sha256_final((px_sha256_ctx *)(void *)v->sha_state.bytes, digest);
    if (popopx_ct_compare(digest, v->header.image_sha256,
                          sizeof(v->header.image_sha256))) {
        ota_signed_message(msg, &v->header);
        /* Strategy 2: the publisher is a device identity. */
        if (popopx_ed25519_public_key_eligible(v->header.publisher_pub,
                                               PECS_ED25519_PUB_LEN,
                                               NULL) == POPOPX_OK &&
            popopx_ed25519_verify(v->header.publisher_pub, msg, sizeof(msg),
                                  v->header.signature) == POPOPX_OK) {
            rc = POPOPX_OK;
            if (v->progress)
                v->progress(v->progress_ctx, v->header.image_len,
                            v->header.image_len);
        }
    }
    popopx_wipe(v, sizeof(*v));
    return rc;
}

int popopx_ota_verify_multi(const void *header_bytes, size_t header_len,
                            const void *image, size_t image_len,
                            uint32_t current_version,
                            const uint8_t (*publishers)[32], uint8_t count)
{
    popopx_ota_verifier v;
    int rc;

    if (!header_bytes || !publishers || (!image && image_len))
        return POPOPX_ERR_ARG;
    rc = popopx_ota_begin_multi(&v, header_bytes, header_len, current_version,
                                publishers, count);
    if (rc != POPOPX_OK)
        return rc;
    rc = popopx_ota_update(&v, image, image_len);
    if (rc != POPOPX_OK) {
        popopx_wipe(&v, sizeof(v));
        return rc;
    }
    return popopx_ota_finish(&v);
}

int popopx_ota_verify(const void *header_bytes, size_t header_len,
                      const void *image, size_t image_len,
                      uint32_t current_version,
                      const uint8_t trusted_publisher[32])
{
    if (!trusted_publisher)
        return POPOPX_ERR_ARG;
    return popopx_ota_verify_multi(
        header_bytes, header_len, image, image_len, current_version,
        (const uint8_t(*)[32])trusted_publisher, 1);
}

/*
 * PECS v1.0 - signed OTA image envelopes.
 *
 * A firmware image is shipped inside a fixed 148-byte header carrying the
 * image hash, the publisher Ed25519 public key and a signature over
 * `label(32) || header[0..84)`. The publisher key is never taken from the
 * envelope for trust decisions: callers pin it (factory provisioning).
 *
 * Streaming verifiers consume an image chunk-by-chunk (e.g. while flashing),
 * so full-image buffering is not required.
 *
 *   off  size  field
 *   0    4     magic "PXFW"
 *   4    2     format version (1, u16 LE)
 *   6    2     header length (148, u16 LE)
 *   8    4     image version (u32 LE, strictly increasing unless
 *              ALLOW_DOWNGRADE is set)
 *   12   4     flags (u32 LE)
 *   16   4     image length (u32 LE)
 *   20   32    SHA-256 of the image
 *   52   32    publisher Ed25519 public key
 *   84   64    Ed25519 signature
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_OTA_H
#define POPOPX_PECS_OTA_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_identity.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_OTA_FORMAT_VERSION 1u
#define PECS_OTA_HEADER_SIZE 148u
#define PECS_OTA_PREFIX_SIZE 84u /* bytes covered by the signature prefix */

#define PECS_OTA_FLAG_MANDATORY 0x00000001u
#define PECS_OTA_FLAG_ALLOW_DOWNGRADE 0x00000002u

typedef struct popopx_ota_header {
    uint16_t format_version;
    uint16_t header_len;
    uint32_t image_version;
    uint32_t flags;
    uint32_t image_len;
    uint8_t image_sha256[32];
    uint8_t publisher_pub[32];
    uint8_t signature[64];
} popopx_ota_header;

/* Structural parse of exactly PECS_OTA_HEADER_SIZE bytes. Does NOT verify
 * anything cryptographic. */
int popopx_ota_header_parse(popopx_ota_header *hdr, const void *buf,
                            size_t len);

/* Serialize a header (fields copied verbatim). */
int popopx_ota_header_write(void *buf, size_t cap,
                            const popopx_ota_header *hdr);

/* Build and sign an envelope header for `image`. Host tooling / factory
 * use; devices hold only the public key. */
int popopx_ota_sign(void *header_out, size_t cap,
                    const uint8_t publisher_seed[32], uint32_t image_version,
                    uint32_t flags, const void *image, size_t image_len);

/* One-shot verification: parse, policy check, hash compare and signature
 * check against the pinned publisher key. image may be NULL iff len == 0. */
int popopx_ota_verify(const void *header_bytes, size_t header_len,
                      const void *image, size_t image_len,
                      uint32_t current_version,
                      const uint8_t trusted_publisher[32]);

/* Streaming progress: called after every accepted update() with the running
 * byte count, and once with (image_len, image_len) on a successful finish. */
typedef void (*popopx_ota_progress_cb)(void *ctx, uint32_t done,
                                       uint32_t total);

/* Streaming verification. The state is caller-owned; treat all fields as
 * opaque. */
typedef struct popopx_ota_verifier {
    popopx_ota_header header;
    uint32_t received;
    uint8_t active;
    uint8_t reserved[3];
    union {
        uint64_t align_;
        uint8_t bytes[192];
    } sha_state;
    popopx_ota_progress_cb progress;
    void *progress_ctx;
} popopx_ota_verifier;

/* Parse the header, enforce the anti-rollback policy and pin the publisher.
 * After OK, feed exactly header.image_len bytes with popopx_ota_update(),
 * then popopx_ota_finish(). Any failure returns before state becomes active
 * and leaves the verifier wiped. */
int popopx_ota_begin(popopx_ota_verifier *v, const void *header_bytes,
                     size_t header_len, uint32_t current_version,
                     const uint8_t trusted_publisher[32]);

/* Attach/clear a progress callback between begin and finish. */
void popopx_ota_set_progress(popopx_ota_verifier *v, popopx_ota_progress_cb cb,
                             void *ctx);

/* Multi-publisher variants: the envelope is accepted when its embedded
 * publisher key matches ANY of the up to PECS_OTA_MAX_PUBLISHERS pinned
 * keys, which allows rolling a publisher key without a service window:
 * provision {new, old}, publish under the new key, then drop the old key.
 * count must be 1..PECS_OTA_MAX_PUBLISHERS. */
int popopx_ota_begin_multi(popopx_ota_verifier *v, const void *header_bytes,
                           size_t header_len, uint32_t current_version,
                           const uint8_t (*publishers)[32], uint8_t count);
int popopx_ota_verify_multi(const void *header_bytes, size_t header_len,
                            const void *image, size_t image_len,
                            uint32_t current_version,
                            const uint8_t (*publishers)[32], uint8_t count);

/* Feed image bytes. Returns ERR_BUFFER if the total exceeds the declared
 * image length, ERR_STATE if the verifier is not active. */
int popopx_ota_update(popopx_ota_verifier *v, const void *chunk, size_t len);

/* Finish: requires exactly image_len bytes seen, hash match and a valid
 * signature. The verifier is wiped on every path. Short streams and
 * integrity/signature failures return POPOPX_ERR_ERASED: the context is
 * destroyed and the caller must restart the transfer from the header. */
int popopx_ota_finish(popopx_ota_verifier *v);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_OTA_H */

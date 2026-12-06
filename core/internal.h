/*
 * PECS v1.0 - internal helpers shared by the core translation units.
 * Not part of the public API.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_CORE_INTERNAL_H
#define POPOPX_CORE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "popopx/pecs.h"

/* ---- Endian helpers (explicit, alignment-safe) ------------------------- */
static inline uint16_t px_ld16le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static inline uint32_t px_ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static inline uint64_t px_ld64le(const uint8_t *p)
{
    return (uint64_t)px_ld32le(p) | ((uint64_t)px_ld32le(p + 4) << 32);
}
static inline void px_st16le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static inline void px_st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void px_st64le(uint8_t *p, uint64_t v)
{
    px_st32le(p, (uint32_t)v);
    px_st32le(p + 4, (uint32_t)(v >> 32));
}
static inline uint32_t px_ld32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t px_ld64be(const uint8_t *p)
{
    return ((uint64_t)px_ld32be(p) << 32) | (uint64_t)px_ld32be(p + 4);
}
static inline void px_st32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void px_st64be(uint8_t *p, uint64_t v)
{
    px_st32be(p, (uint32_t)(v >> 32));
    px_st32be(p + 4, (uint32_t)v);
}

static inline uint32_t px_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}
static inline uint64_t px_rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64 - n));
}

/* ---- Streaming hashes (internal, used by HMAC/Ed25519/Noise) ----------- */
typedef struct px_sha256_ctx {
    uint32_t h[8];
    uint64_t bytes; /* whole blocks processed */
    uint8_t block[64];
    size_t fill;
} px_sha256_ctx;

void px_sha256_init(px_sha256_ctx *ctx);
void px_sha256_update(px_sha256_ctx *ctx, const void *data, size_t len);
void px_sha256_final(px_sha256_ctx *ctx, uint8_t out[32]);

typedef struct px_sha512_ctx {
    uint64_t h[8];
    uint64_t bytes;
    uint8_t block[128];
    size_t fill;
} px_sha512_ctx;

void px_sha512_init(px_sha512_ctx *ctx);
void px_sha512_update(px_sha512_ctx *ctx, const void *data, size_t len);
void px_sha512_final(px_sha512_ctx *ctx, uint8_t out[64]);

/* ---- Noise-style HKDF (two outputs) ------------------------------------ */
void px_hkdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t ck[32],
              const void *ikm, size_t ikm_len);

/* ---- CRC-32/IEEE (persisted-record integrity, not cryptographic) -------- */
uint32_t px_crc32(const void *data, size_t len);

/* ---- Curve25519 internals shared by x25519 and ed25519 ----------------- */
typedef int64_t px_gf[16];

void px_x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32],
                          const uint8_t point[32]);
/* Edwards group operations (radix-2^16 limbs, TweetNaCl-style). */
void px_ed_scalarbase(px_gf p[4], const uint8_t scalar[32]);
void px_ed_scalarmult(px_gf p[4], px_gf q[4], const uint8_t scalar[32]);
int px_ed_unpackneg(px_gf r[4], const uint8_t pk[32]);
void px_ed_add(px_gf p[4], px_gf q[4]);
void px_ed_pack(uint8_t out[32], px_gf p[4]);
/* Edwards y-coordinate -> Montgomery u: u = (1+y)/(1-y) mod p.
 * Returns -1 for non-canonical y or the identity point (y == 1). */
int px_ed_to_mont_pub(uint8_t out[32], const uint8_t ed_pk[32]);

#endif /* POPOPX_CORE_INTERNAL_H */

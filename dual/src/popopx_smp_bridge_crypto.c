/*
 * X25519 + HKDF-SHA256 + ChaCha20-Poly1305 public SMP bridge crypto.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/smp_bridge_crypto.h"

#include <string.h>

#if defined(__has_include)
#  if __has_include("mbedtls/private/ecp.h")
#    define POPOPX_MBEDTLS_PRIVATE_LAYOUT 1
#  endif
#endif

#ifdef POPOPX_MBEDTLS_PRIVATE_LAYOUT
#  define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#  include "mbedtls/private/chachapoly.h"
#  include "mbedtls/private/ctr_drbg.h"
#  include "mbedtls/private/ecp.h"
#  include "mbedtls/private/entropy.h"
#  include "mbedtls/md.h"
#else
#  include "mbedtls/chachapoly.h"
#  include "mbedtls/ctr_drbg.h"
#  include "mbedtls/ecp.h"
#  include "mbedtls/entropy.h"
#  include "mbedtls/md.h"
#  if defined(MBEDTLS_HKDF_C)
#    include "mbedtls/hkdf.h"
#  endif
#endif

static const unsigned char k_pers[] = "popopx-smp-bridge";
static const unsigned char k_domain[] = POPOPX_SMP_BRIDGE_DOMAIN;

static int bridge_is_zero(const uint8_t *p, size_t len)
{
    uint8_t acc = 0u;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= p[i];
    return acc == 0u;
}

static void bridge_zeroize(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)p;

    while (len > 0u) {
        *v++ = 0u;
        len--;
    }
}

typedef struct bridge_rng {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    int ready;
} bridge_rng;

static int bridge_rng_init(bridge_rng *r)
{
    int ret;

    memset(r, 0, sizeof(*r));
    mbedtls_entropy_init(&r->entropy);
    mbedtls_ctr_drbg_init(&r->drbg);
    ret = mbedtls_ctr_drbg_seed(&r->drbg, mbedtls_entropy_func, &r->entropy,
                                k_pers, sizeof(k_pers) - 1u);
    if (ret != 0)
        return POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    r->ready = 1;
    return POPOPX_SMP_BRIDGE_OK;
}

static void bridge_rng_free(bridge_rng *r)
{
    if (r->ready)
        mbedtls_ctr_drbg_free(&r->drbg);
    mbedtls_entropy_free(&r->entropy);
    memset(r, 0, sizeof(*r));
}

#if !defined(POPOPX_MBEDTLS_PRIVATE_LAYOUT) && defined(MBEDTLS_HKDF_C)
static int bridge_hkdf(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t out[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    const mbedtls_md_info_t *md;
    uint8_t salt[POPOPX_SMP_BRIDGE_KEY_LEN];
    int ret;

    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md)
        return POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    memset(salt, 0, sizeof(salt));
    ret = mbedtls_hkdf(md, salt, sizeof(salt), ikm, ikm_len, info, info_len,
                       out, POPOPX_SMP_BRIDGE_KEY_LEN);
    bridge_zeroize(salt, sizeof(salt));
    return ret == 0 ? POPOPX_SMP_BRIDGE_OK : POPOPX_SMP_BRIDGE_ERR_CRYPTO;
}
#else
/*
 * mbedTLS 4.x removed the legacy HKDF module; derive the single 32-byte
 * HKDF-SHA256 output block with the still-available HMAC primitive.
 */
static int bridge_hkdf(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t out[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    const mbedtls_md_info_t *md;
    uint8_t salt[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t prk[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t buf[POPOPX_SMP_BRIDGE_MAX_PLAINTEXT > 256u
                    ? 256u
                    : POPOPX_SMP_BRIDGE_MAX_PLAINTEXT];
    int ret;

    if (!ikm || !info || info_len + 1u > sizeof(buf))
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md)
        return POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    memset(salt, 0, sizeof(salt));
    ret = mbedtls_md_hmac(md, salt, sizeof(salt), ikm, ikm_len, prk);
    if (ret == 0) {
        memcpy(buf, info, info_len);
        buf[info_len] = 0x01u;
        ret = mbedtls_md_hmac(md, prk, sizeof(prk), buf, info_len + 1u, out);
    }
    bridge_zeroize(salt, sizeof(salt));
    bridge_zeroize(prk, sizeof(prk));
    bridge_zeroize(buf, sizeof(buf));
    return ret == 0 ? POPOPX_SMP_BRIDGE_OK : POPOPX_SMP_BRIDGE_ERR_CRYPTO;
}
#endif

static int bridge_derive_key(const uint8_t shared[POPOPX_SMP_BRIDGE_KEY_LEN],
                             uint8_t out_key[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    return bridge_hkdf(shared, POPOPX_SMP_BRIDGE_KEY_LEN, k_domain,
                       sizeof(k_domain) - 1u, out_key);
}

static int bridge_x25519_shared(const uint8_t private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                                const uint8_t peer_public[POPOPX_SMP_BRIDGE_KEY_LEN],
                                bridge_rng *rng,
                                uint8_t out_shared[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_keypair key;
    mbedtls_ecp_point peer;
    mbedtls_ecp_point result;
    mbedtls_mpi scalar;
    size_t olen = 0;
    int ret;
    int rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_keypair_init(&key);
    mbedtls_ecp_point_init(&peer);
    mbedtls_ecp_point_init(&result);
    mbedtls_mpi_init(&scalar);

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &key, private_key,
                               POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_export(&key, NULL, &scalar, NULL);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_point_read_binary(&grp, &peer, peer_public,
                                        POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_mul(&grp, &result, &scalar, &peer,
                          mbedtls_ctr_drbg_random, &rng->drbg);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_point_write_binary(&grp, &result,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED, &olen,
                                         out_shared,
                                         POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0 || olen != POPOPX_SMP_BRIDGE_KEY_LEN)
        goto out;
    if (bridge_is_zero(out_shared, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        rc = POPOPX_SMP_BRIDGE_ERR_AUTH;
        goto out;
    }
    rc = POPOPX_SMP_BRIDGE_OK;

out:
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_point_free(&result);
    mbedtls_ecp_point_free(&peer);
    mbedtls_ecp_keypair_free(&key);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

static int bridge_is_ascii_ws(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\v' || c == '\f';
}

int popopx_smp_bridge_native_normalize_message_id(
    const char *message_id,
    char out[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u],
    size_t *out_len)
{
    size_t start = 0;
    size_t end;
    size_t len;

    if (!out_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    *out_len = 0;
    if (!message_id || !out)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    end = strlen(message_id);
    while (start < end &&
           bridge_is_ascii_ws((uint8_t)message_id[start]))
        start++;
    while (end > start &&
           bridge_is_ascii_ws((uint8_t)message_id[end - 1u]))
        end--;
    len = end - start;
    if (len == 0 || len > POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    memcpy(out, message_id + start, len);
    out[len] = '\0';
    *out_len = len;
    return POPOPX_SMP_BRIDGE_OK;
}

static int bridge_native_aad(const uint8_t *message_id, size_t message_id_len,
                             const uint8_t sender_public[POPOPX_SMP_BRIDGE_KEY_LEN],
                             const uint8_t recipient_public[POPOPX_SMP_BRIDGE_KEY_LEN],
                             uint8_t *out_aad, size_t *out_aad_len)
{
    size_t domain_len = sizeof(k_domain) - 1u;
    size_t pos = 0;

    if (!message_id || message_id_len == 0 ||
        message_id_len > POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID ||
        !sender_public || !recipient_public || !out_aad || !out_aad_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    memcpy(out_aad + pos, k_domain, domain_len);
    pos += domain_len;
    out_aad[pos++] = 0x00u;
    memcpy(out_aad + pos, message_id, message_id_len);
    pos += message_id_len;
    out_aad[pos++] = 0x00u;
    memcpy(out_aad + pos, sender_public, POPOPX_SMP_BRIDGE_KEY_LEN);
    pos += POPOPX_SMP_BRIDGE_KEY_LEN;
    memcpy(out_aad + pos, recipient_public, POPOPX_SMP_BRIDGE_KEY_LEN);
    pos += POPOPX_SMP_BRIDGE_KEY_LEN;
    *out_aad_len = pos;
    return POPOPX_SMP_BRIDGE_OK;
}

int popopx_smp_bridge_native_seal(
    const uint8_t sender_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const uint8_t recipient_public_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const char *message_id,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    mbedtls_chachapoly_context chacha;
    bridge_rng rng;
    char normalized_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u];
    uint8_t sender_pub[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t shared[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t key[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t nonce[POPOPX_SMP_BRIDGE_NONCE_LEN];
    uint8_t aad[21u + 1u + POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u +
                2u * POPOPX_SMP_BRIDGE_KEY_LEN];
    size_t id_len = 0;
    size_t aad_len = 0;
    size_t total;
    const uint8_t *in;
    int ret;
    int rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    int chacha_ready = 0;
    int rng_ready = 0;

    if (!out_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    *out_len = 0;
    if (!sender_private_key || !recipient_public_key || !message_id || !out)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (plaintext_len > 0u && !plaintext)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (plaintext_len > POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT)
        return POPOPX_SMP_BRIDGE_ERR_TOO_LARGE;
    rc = popopx_smp_bridge_native_normalize_message_id(message_id,
                                                       normalized_id,
                                                       &id_len);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        return rc;
    if (bridge_is_zero(sender_private_key, POPOPX_SMP_BRIDGE_KEY_LEN) ||
        bridge_is_zero(recipient_public_key, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        bridge_zeroize(normalized_id, sizeof(normalized_id));
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    }
    total = POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + plaintext_len;
    if (out_cap < total) {
        bridge_zeroize(normalized_id, sizeof(normalized_id));
        return POPOPX_SMP_BRIDGE_ERR_BUFFER;
    }
    memset(sender_pub, 0, sizeof(sender_pub));
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(nonce, 0, sizeof(nonce));
    memset(aad, 0, sizeof(aad));
    memset(&rng, 0, sizeof(rng));
    rc = popopx_smp_bridge_public_from_private(sender_private_key, sender_pub);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rng_ready = 1;
    rc = bridge_x25519_shared(sender_private_key, recipient_public_key, &rng,
                              shared);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rc = bridge_native_aad((const uint8_t *)normalized_id, id_len, sender_pub,
                           recipient_public_key, aad, &aad_len);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rc = bridge_hkdf(shared, POPOPX_SMP_BRIDGE_KEY_LEN, aad, aad_len, key);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    ret = mbedtls_ctr_drbg_random(&rng.drbg, nonce,
                                  POPOPX_SMP_BRIDGE_NONCE_LEN);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }

    out[0] = (uint8_t)POPOPX_SMP_BRIDGE_NATIVE_VERSION;
    memcpy(out + 1u, sender_pub, POPOPX_SMP_BRIDGE_KEY_LEN);
    memcpy(out + 1u + POPOPX_SMP_BRIDGE_KEY_LEN, nonce,
           POPOPX_SMP_BRIDGE_NONCE_LEN);
    mbedtls_chachapoly_init(&chacha);
    chacha_ready = 1;
    ret = mbedtls_chachapoly_setkey(&chacha, key);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    in = plaintext ? plaintext : (const uint8_t *)"";
    ret = mbedtls_chachapoly_encrypt_and_tag(
        &chacha, plaintext_len, nonce, aad, aad_len, in,
        out + 1u + POPOPX_SMP_BRIDGE_KEY_LEN + POPOPX_SMP_BRIDGE_NONCE_LEN,
        out + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD - POPOPX_SMP_BRIDGE_TAG_LEN +
            plaintext_len);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    *out_len = total;
    rc = POPOPX_SMP_BRIDGE_OK;

out:
    if (chacha_ready)
        mbedtls_chachapoly_free(&chacha);
    if (rng_ready)
        bridge_rng_free(&rng);
    bridge_zeroize(shared, sizeof(shared));
    bridge_zeroize(key, sizeof(key));
    bridge_zeroize(aad, sizeof(aad));
    bridge_zeroize(normalized_id, sizeof(normalized_id));
    if (rc != POPOPX_SMP_BRIDGE_OK)
        bridge_zeroize(out, total);
    return rc;
}

int popopx_smp_bridge_native_open(
    const uint8_t recipient_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const uint8_t *blob, size_t blob_len,
    const char *message_id,
    uint8_t sender_public_key_out[POPOPX_SMP_BRIDGE_KEY_LEN],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    mbedtls_chachapoly_context chacha;
    bridge_rng rng;
    char normalized_id[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u];
    uint8_t recipient_pub[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t shared[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t key[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t aad[21u + 1u + POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u +
                2u * POPOPX_SMP_BRIDGE_KEY_LEN];
    const uint8_t *sender_pub;
    const uint8_t *nonce;
    const uint8_t *ciphertext;
    const uint8_t *tag;
    size_t ciphertext_len;
    size_t id_len = 0;
    size_t aad_len = 0;
    int ret;
    int rc;
    int chacha_ready = 0;
    int rng_ready = 0;

    if (!out_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    *out_len = 0;
    if (!recipient_private_key || !blob || !message_id || !out)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (bridge_is_zero(recipient_private_key, POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    rc = popopx_smp_bridge_native_normalize_message_id(message_id,
                                                       normalized_id,
                                                       &id_len);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        return rc;
    if (blob_len < POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD ||
        blob_len > POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT ||
        blob[0] != POPOPX_SMP_BRIDGE_NATIVE_VERSION) {
        rc = POPOPX_SMP_BRIDGE_ERR_FORMAT;
        goto fail_no_out;
    }
    ciphertext_len = blob_len - POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD;
    if (out_cap < ciphertext_len) {
        rc = POPOPX_SMP_BRIDGE_ERR_BUFFER;
        goto fail_no_out;
    }
    sender_pub = blob + 1u;
    nonce = sender_pub + POPOPX_SMP_BRIDGE_KEY_LEN;
    ciphertext = nonce + POPOPX_SMP_BRIDGE_NONCE_LEN;
    tag = ciphertext + ciphertext_len;
    if (bridge_is_zero(sender_pub, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        rc = POPOPX_SMP_BRIDGE_ERR_FORMAT;
        goto fail_no_out;
    }
    memset(recipient_pub, 0, sizeof(recipient_pub));
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(aad, 0, sizeof(aad));
    memset(&rng, 0, sizeof(rng));
    rc = popopx_smp_bridge_public_from_private(recipient_private_key,
                                               recipient_pub);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out_fail;
    rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out_fail;
    rng_ready = 1;
    rc = bridge_x25519_shared(recipient_private_key, sender_pub, &rng,
                              shared);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out_fail;
    rc = bridge_native_aad((const uint8_t *)normalized_id, id_len, sender_pub,
                           recipient_pub, aad, &aad_len);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out_fail;
    rc = bridge_hkdf(shared, POPOPX_SMP_BRIDGE_KEY_LEN, aad, aad_len, key);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out_fail;

    mbedtls_chachapoly_init(&chacha);
    chacha_ready = 1;
    ret = mbedtls_chachapoly_setkey(&chacha, key);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out_fail;
    }
    ret = mbedtls_chachapoly_auth_decrypt(&chacha, ciphertext_len, nonce,
                                          aad, aad_len, tag, ciphertext, out);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_AUTH;
        goto out_fail;
    }
    if (sender_public_key_out)
        memcpy(sender_public_key_out, sender_pub, POPOPX_SMP_BRIDGE_KEY_LEN);
    *out_len = ciphertext_len;
    rc = POPOPX_SMP_BRIDGE_OK;
    goto out_cleanup;

fail_no_out:
    bridge_zeroize(normalized_id, sizeof(normalized_id));
    return rc;

out_fail:
    bridge_zeroize(out, ciphertext_len);
out_cleanup:
    if (chacha_ready)
        mbedtls_chachapoly_free(&chacha);
    if (rng_ready)
        bridge_rng_free(&rng);
    bridge_zeroize(recipient_pub, sizeof(recipient_pub));
    bridge_zeroize(shared, sizeof(shared));
    bridge_zeroize(key, sizeof(key));
    bridge_zeroize(aad, sizeof(aad));
    bridge_zeroize(normalized_id, sizeof(normalized_id));
    if (rc != POPOPX_SMP_BRIDGE_OK)
        *out_len = 0;
    return rc;
}

int popopx_smp_bridge_public_from_private(const uint8_t private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                                          uint8_t out_public_key[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    mbedtls_ecp_keypair key;
    bridge_rng rng;
    size_t olen = 0;
    int ret;
    int rc;

    if (!private_key || !out_public_key)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (bridge_is_zero(private_key, POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        return rc;

    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &key, private_key,
                               POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret == 0)
        ret = mbedtls_ecp_keypair_calc_public(&key, mbedtls_ctr_drbg_random,
                                              &rng.drbg);
    if (ret == 0)
        ret = mbedtls_ecp_write_public_key(&key, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &olen, out_public_key,
                                           POPOPX_SMP_BRIDGE_KEY_LEN);
    mbedtls_ecp_keypair_free(&key);
    bridge_rng_free(&rng);
    if (ret != 0 || olen != POPOPX_SMP_BRIDGE_KEY_LEN ||
        bridge_is_zero(out_public_key, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        bridge_zeroize(out_public_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        return POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    }
    return POPOPX_SMP_BRIDGE_OK;
}

int popopx_smp_bridge_generate_keypair(uint8_t out_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                                       uint8_t out_public_key[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    mbedtls_ecp_keypair key;
    bridge_rng rng;
    size_t priv_len = 0;
    size_t pub_len = 0;
    int ret;
    int rc;

    if (!out_private_key || !out_public_key)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        return rc;

    mbedtls_ecp_keypair_init(&key);
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_CURVE25519, &key,
                              mbedtls_ctr_drbg_random, &rng.drbg);
    if (ret == 0)
        ret = mbedtls_ecp_write_key_ext(&key, &priv_len, out_private_key,
                                        POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret == 0)
        ret = mbedtls_ecp_write_public_key(&key, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &pub_len, out_public_key,
                                           POPOPX_SMP_BRIDGE_KEY_LEN);
    mbedtls_ecp_keypair_free(&key);
    bridge_rng_free(&rng);
    if (ret != 0 || priv_len != POPOPX_SMP_BRIDGE_KEY_LEN ||
        pub_len != POPOPX_SMP_BRIDGE_KEY_LEN) {
        bridge_zeroize(out_private_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        bridge_zeroize(out_public_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        return POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    }
    return POPOPX_SMP_BRIDGE_OK;
}

int popopx_smp_bridge_seal(const uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                           const uint8_t *plaintext, size_t plaintext_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_keypair eph;
    mbedtls_ecp_point eph_q;
    mbedtls_ecp_point peer;
    mbedtls_ecp_point shared_pt;
    mbedtls_mpi scalar;
    mbedtls_chachapoly_context chacha;
    bridge_rng rng;
    uint8_t shared[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t key[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t nonce[POPOPX_SMP_BRIDGE_NONCE_LEN];
    uint8_t eph_pub[POPOPX_SMP_BRIDGE_KEY_LEN];
    size_t eph_len = 0;
    size_t shared_len = 0;
    size_t total;
    int ret;
    int rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
    int chacha_ready = 0;

    if (!out_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    *out_len = 0;
    if (!recipient_key || !plaintext || !out)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (plaintext_len == 0)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (plaintext_len > POPOPX_SMP_BRIDGE_MAX_PLAINTEXT)
        return POPOPX_SMP_BRIDGE_ERR_TOO_LARGE;
    if (bridge_is_zero(recipient_key, POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    total = POPOPX_SMP_BRIDGE_OVERHEAD + plaintext_len;
    if (out_cap < total)
        return POPOPX_SMP_BRIDGE_ERR_BUFFER;

    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(nonce, 0, sizeof(nonce));
    memset(eph_pub, 0, sizeof(eph_pub));
    memset(&rng, 0, sizeof(rng));
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_keypair_init(&eph);
    mbedtls_ecp_point_init(&eph_q);
    mbedtls_ecp_point_init(&peer);
    mbedtls_ecp_point_init(&shared_pt);
    mbedtls_mpi_init(&scalar);

    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_CURVE25519, &eph,
                              mbedtls_ctr_drbg_random, &rng.drbg);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_export(&eph, NULL, &scalar, &eph_q);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_point_write_binary(&grp, &eph_q,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED, &eph_len,
                                         eph_pub,
                                         POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0 || eph_len != POPOPX_SMP_BRIDGE_KEY_LEN)
        goto out;
    ret = mbedtls_ecp_point_read_binary(&grp, &peer, recipient_key,
                                        POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_mul(&grp, &shared_pt, &scalar, &peer,
                          mbedtls_ctr_drbg_random, &rng.drbg);
    if (ret != 0)
        goto out;
    ret = mbedtls_ecp_point_write_binary(&grp, &shared_pt,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &shared_len, shared,
                                         POPOPX_SMP_BRIDGE_KEY_LEN);
    if (ret != 0 || shared_len != POPOPX_SMP_BRIDGE_KEY_LEN)
        goto out;
    if (bridge_is_zero(shared, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    rc = bridge_derive_key(shared, key);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    ret = mbedtls_ctr_drbg_random(&rng.drbg, nonce,
                                  POPOPX_SMP_BRIDGE_NONCE_LEN);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }

    memcpy(out, eph_pub, POPOPX_SMP_BRIDGE_EPHEMERAL_LEN);
    memcpy(out + POPOPX_SMP_BRIDGE_EPHEMERAL_LEN, nonce,
           POPOPX_SMP_BRIDGE_NONCE_LEN);
    mbedtls_chachapoly_init(&chacha);
    chacha_ready = 1;
    ret = mbedtls_chachapoly_setkey(&chacha, key);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    ret = mbedtls_chachapoly_encrypt_and_tag(
        &chacha, plaintext_len, nonce, k_domain, sizeof(k_domain) - 1u,
        plaintext,
        out + POPOPX_SMP_BRIDGE_EPHEMERAL_LEN + POPOPX_SMP_BRIDGE_NONCE_LEN,
        out + POPOPX_SMP_BRIDGE_OVERHEAD - POPOPX_SMP_BRIDGE_TAG_LEN +
            plaintext_len);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    *out_len = total;
    rc = POPOPX_SMP_BRIDGE_OK;

out:
    if (chacha_ready)
        mbedtls_chachapoly_free(&chacha);
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_point_free(&shared_pt);
    mbedtls_ecp_point_free(&peer);
    mbedtls_ecp_point_free(&eph_q);
    mbedtls_ecp_keypair_free(&eph);
    mbedtls_ecp_group_free(&grp);
    bridge_rng_free(&rng);
    bridge_zeroize(shared, sizeof(shared));
    bridge_zeroize(key, sizeof(key));
    if (rc != POPOPX_SMP_BRIDGE_OK)
        bridge_zeroize(out, total);
    return rc;
}

int popopx_smp_bridge_open(const uint8_t recipient_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                           const uint8_t *blob, size_t blob_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    mbedtls_chachapoly_context chacha;
    bridge_rng rng;
    const uint8_t *ephemeral_pk;
    const uint8_t *nonce;
    const uint8_t *ciphertext;
    const uint8_t *tag;
    size_t ciphertext_len;
    uint8_t shared[POPOPX_SMP_BRIDGE_KEY_LEN];
    uint8_t key[POPOPX_SMP_BRIDGE_KEY_LEN];
    int ret;
    int rc;
    int chacha_ready = 0;

    if (!out_len)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    *out_len = 0;
    if (!recipient_private_key || !blob || !out)
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (bridge_is_zero(recipient_private_key,
                       POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_BRIDGE_ERR_ARG;
    if (blob_len < POPOPX_SMP_BRIDGE_OVERHEAD)
        return POPOPX_SMP_BRIDGE_ERR_FORMAT;
    ciphertext_len = blob_len - POPOPX_SMP_BRIDGE_OVERHEAD;
    if (ciphertext_len == 0)
        return POPOPX_SMP_BRIDGE_ERR_FORMAT;
    if (ciphertext_len > POPOPX_SMP_BRIDGE_MAX_PLAINTEXT)
        return POPOPX_SMP_BRIDGE_ERR_TOO_LARGE;
    if (out_cap < ciphertext_len)
        return POPOPX_SMP_BRIDGE_ERR_BUFFER;

    ephemeral_pk = blob;
    nonce = blob + POPOPX_SMP_BRIDGE_EPHEMERAL_LEN;
    ciphertext = blob + POPOPX_SMP_BRIDGE_EPHEMERAL_LEN +
                 POPOPX_SMP_BRIDGE_NONCE_LEN;
    tag = ciphertext + ciphertext_len;
    if (bridge_is_zero(ephemeral_pk, POPOPX_SMP_BRIDGE_KEY_LEN))
        return POPOPX_SMP_BRIDGE_ERR_FORMAT;

    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(&rng, 0, sizeof(rng));
    rc = bridge_rng_init(&rng);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        return rc;
    rc = bridge_x25519_shared(recipient_private_key, ephemeral_pk, &rng,
                              shared);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;
    rc = bridge_derive_key(shared, key);
    if (rc != POPOPX_SMP_BRIDGE_OK)
        goto out;

    mbedtls_chachapoly_init(&chacha);
    chacha_ready = 1;
    ret = mbedtls_chachapoly_setkey(&chacha, key);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_CRYPTO;
        goto out;
    }
    ret = mbedtls_chachapoly_auth_decrypt(
        &chacha, ciphertext_len, nonce, k_domain, sizeof(k_domain) - 1u, tag,
        ciphertext, out);
    if (ret != 0) {
        rc = POPOPX_SMP_BRIDGE_ERR_AUTH;
        goto out;
    }
    *out_len = ciphertext_len;
    rc = POPOPX_SMP_BRIDGE_OK;

out:
    if (chacha_ready)
        mbedtls_chachapoly_free(&chacha);
    bridge_rng_free(&rng);
    bridge_zeroize(shared, sizeof(shared));
    bridge_zeroize(key, sizeof(key));
    if (rc != POPOPX_SMP_BRIDGE_OK) {
        *out_len = 0;
        if (out_cap >= ciphertext_len)
            bridge_zeroize(out, ciphertext_len);
    }
    return rc;
}

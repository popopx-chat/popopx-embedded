/*
 * PECS v1.0 - authorization credentials.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

static size_t encoded_prefix_len(const popopx_credential *cred)
{
    return (size_t)PECS_CRED_HEADER_SIZE + cred->label_len;
}

static size_t encoded_len(const popopx_credential *cred)
{
    return encoded_prefix_len(cred) + PECS_ED25519_SIG_LEN;
}

static void write_header(const popopx_credential *cred, uint8_t *p)
{
    p[0] = PECS_CRED_MAGIC0;
    p[1] = PECS_CRED_MAGIC1;
    p[2] = cred->version;
    p[3] = cred->flags;
    px_st16le(p + 4, cred->capabilities);
    p[6] = 0;
    p[7] = 0;
    px_st64le(p + 8, cred->serial);
    px_st64le(p + 16, (uint64_t)cred->not_before);
    px_st64le(p + 24, (uint64_t)cred->not_after);
    memcpy(p + 32, cred->issuer, 32);
    memcpy(p + 64, cred->subject, 32);
    p[96] = cred->label_len;
    memcpy(p + PECS_CRED_HEADER_SIZE, cred->label, cred->label_len);
}

int popopx_credential_encode(const popopx_credential *cred, uint8_t *out,
                             size_t cap, size_t *out_len)
{
    size_t need;

    if (!cred || !out || !out_len || cred->label_len > PECS_CRED_MAX_LABEL)
        return POPOPX_ERR_ARG;
    need = encoded_len(cred);
    if (cap < need)
        return POPOPX_ERR_BUFFER;
    write_header(cred, out);
    memcpy(out + encoded_prefix_len(cred), cred->signature,
           PECS_ED25519_SIG_LEN);
    *out_len = need;
    return POPOPX_OK;
}

int popopx_credential_decode(popopx_credential *cred, const uint8_t *buf,
                             size_t len)
{
    size_t prefix;

    if (!cred || !buf)
        return POPOPX_ERR_ARG;
    if (len < PECS_CRED_HEADER_SIZE + PECS_ED25519_SIG_LEN)
        return POPOPX_ERR_CREDENTIAL;
    if (buf[0] != PECS_CRED_MAGIC0 || buf[1] != PECS_CRED_MAGIC1 ||
        buf[2] != PECS_CRED_VERSION)
        return POPOPX_ERR_CREDENTIAL;
    if (buf[96] > PECS_CRED_MAX_LABEL)
        return POPOPX_ERR_CREDENTIAL;

    memset(cred, 0, sizeof(*cred));
    cred->version = buf[2];
    cred->flags = buf[3];
    cred->capabilities = px_ld16le(buf + 4);
    cred->serial = px_ld64le(buf + 8);
    cred->not_before = (int64_t)px_ld64le(buf + 16);
    cred->not_after = (int64_t)px_ld64le(buf + 24);
    memcpy(cred->issuer, buf + 32, 32);
    memcpy(cred->subject, buf + 64, 32);
    cred->label_len = buf[96];

    prefix = encoded_prefix_len(cred);
    if (len != prefix + PECS_ED25519_SIG_LEN)
        return POPOPX_ERR_CREDENTIAL;
    memcpy(cred->label, buf + PECS_CRED_HEADER_SIZE, cred->label_len);
    memcpy(cred->signature, buf + prefix, PECS_ED25519_SIG_LEN);
    return POPOPX_OK;
}

int popopx_credential_issue(const popopx_identity *issuer,
                            popopx_credential *cred, uint8_t *out, size_t cap,
                            size_t *out_len)
{
    size_t prefix, total;
    int rc;

    if (!issuer || !cred || !out || !out_len ||
        cred->label_len > PECS_CRED_MAX_LABEL)
        return POPOPX_ERR_ARG;
    cred->version = PECS_CRED_VERSION;
    memcpy(cred->issuer, issuer->pub, 32);
    if (popopx_ct_compare(cred->issuer, cred->subject, 32))
        cred->flags |= PECS_CRED_FLAG_SELF_ISSUED;
    else
        cred->flags &= (uint8_t)~PECS_CRED_FLAG_SELF_ISSUED;

    prefix = encoded_prefix_len(cred);
    total = prefix + PECS_ED25519_SIG_LEN;
    if (cap < total)
        return POPOPX_ERR_BUFFER;

    write_header(cred, out);
    rc = popopx_ed25519_sign(cred->signature, issuer->seed, out, prefix);
    if (rc != POPOPX_OK)
        return rc;
    memcpy(out + prefix, cred->signature, PECS_ED25519_SIG_LEN);
    *out_len = total;
    return POPOPX_OK;
}

int popopx_credential_issue_signed(const popopx_signer *signer,
                                   popopx_credential *cred, uint8_t *out,
                                   size_t cap, size_t *out_len)
{
    uint8_t issuer_pub[PECS_ED25519_PUB_LEN];
    size_t prefix, total;
    int rc;

    if (!signer || !signer->pubkey || !signer->sign || !cred || !out ||
        !out_len || cred->label_len > PECS_CRED_MAX_LABEL)
        return POPOPX_ERR_ARG;
    rc = signer->pubkey(signer->ctx, issuer_pub);
    if (rc != POPOPX_OK)
        return rc;
    cred->version = PECS_CRED_VERSION;
    memcpy(cred->issuer, issuer_pub, PECS_ED25519_PUB_LEN);
    if (popopx_ct_compare(cred->issuer, cred->subject, PECS_ED25519_PUB_LEN))
        cred->flags |= PECS_CRED_FLAG_SELF_ISSUED;
    else
        cred->flags &= (uint8_t)~PECS_CRED_FLAG_SELF_ISSUED;

    prefix = encoded_prefix_len(cred);
    total = prefix + PECS_ED25519_SIG_LEN;
    if (cap < total)
        return POPOPX_ERR_BUFFER;

    write_header(cred, out);
    rc = popopx_signer_sign_checked(signer, out, prefix, cred->signature);
    if (rc != POPOPX_OK)
        return rc;
    memcpy(out + prefix, cred->signature, PECS_ED25519_SIG_LEN);
    *out_len = total;
    return POPOPX_OK;
}

int popopx_credential_issue_delegated(const popopx_signer *signer,
                                      const popopx_credential *parent,
                                      popopx_credential *child, uint8_t *out,
                                      size_t cap, size_t *out_len)
{
    uint8_t signer_pub[PECS_ED25519_PUB_LEN];
    int rc;

    if (!signer || !signer->pubkey || !parent || !child || !out || !out_len ||
        child->label_len > PECS_CRED_MAX_LABEL)
        return POPOPX_ERR_ARG;
    if (child->capabilities & (uint16_t)~parent->capabilities)
        return POPOPX_ERR_CREDENTIAL;
    if (child->not_before < parent->not_before)
        return POPOPX_ERR_TIME;
    if (parent->not_after != 0 &&
        (child->not_after == 0 || child->not_after > parent->not_after))
        return POPOPX_ERR_TIME;
    rc = signer->pubkey(signer->ctx, signer_pub);
    if (rc != POPOPX_OK)
        return rc;
    if (!popopx_ct_compare(signer_pub, parent->subject, PECS_ED25519_PUB_LEN))
        return POPOPX_ERR_CREDENTIAL;
    return popopx_credential_issue_signed(signer, child, out, cap, out_len);
}

int popopx_credential_verify(popopx_credential *cred, const uint8_t *buf,
                             size_t len, const uint8_t trust_anchor[32],
                             int64_t now_s)
{
    int rc;

    if (!trust_anchor)
        return POPOPX_ERR_ARG;
    rc = popopx_credential_decode(cred, buf, len);
    if (rc != POPOPX_OK)
        return rc;
    if (!popopx_ct_compare(cred->issuer, trust_anchor, 32))
        return POPOPX_ERR_CREDENTIAL;
    if (cred->flags & PECS_CRED_FLAG_SELF_ISSUED) {
        if (!popopx_ct_compare(cred->issuer, cred->subject, 32))
            return POPOPX_ERR_CREDENTIAL;
    } else if (popopx_ct_compare(cred->issuer, cred->subject, 32)) {
        return POPOPX_ERR_CREDENTIAL;
    }
    rc = popopx_ed25519_verify(trust_anchor, buf, encoded_prefix_len(cred),
                               cred->signature);
    if (rc != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (now_s < cred->not_before)
        return POPOPX_ERR_TIME;
    if (cred->not_after != 0 && now_s > cred->not_after)
        return POPOPX_ERR_TIME;
    return POPOPX_OK;
}

static int verify_child(popopx_credential *cred, const uint8_t *buf,
                        size_t len, const popopx_credential *parent,
                        int64_t now_s)
{
    int rc = popopx_credential_decode(cred, buf, len);

    if (rc != POPOPX_OK)
        return rc;
    if (!popopx_ct_compare(cred->issuer, parent->subject, 32))
        return POPOPX_ERR_CREDENTIAL;
    if (cred->flags & PECS_CRED_FLAG_SELF_ISSUED) {
        if (!popopx_ct_compare(cred->issuer, cred->subject, 32))
            return POPOPX_ERR_CREDENTIAL;
    } else if (popopx_ct_compare(cred->issuer, cred->subject, 32)) {
        return POPOPX_ERR_CREDENTIAL;
    }
    if (popopx_ed25519_verify(parent->subject, buf, encoded_prefix_len(cred),
                              cred->signature) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (cred->capabilities & (uint16_t)~parent->capabilities)
        return POPOPX_ERR_CREDENTIAL;
    if (cred->not_before < parent->not_before)
        return POPOPX_ERR_TIME;
    if (parent->not_after != 0 &&
        (cred->not_after == 0 || cred->not_after > parent->not_after))
        return POPOPX_ERR_TIME;
    if (now_s < cred->not_before)
        return POPOPX_ERR_TIME;
    if (cred->not_after != 0 && now_s > cred->not_after)
        return POPOPX_ERR_TIME;
    return POPOPX_OK;
}

int popopx_credential_verify_chain(popopx_credential *leaf,
                                   const popopx_credential_ref *chain,
                                   size_t chain_len,
                                   const uint8_t trust_anchor[32],
                                   int64_t now_s)
{
    popopx_credential current;
    size_t i;
    int rc;

    if (!leaf || !chain || !trust_anchor || chain_len == 0)
        return POPOPX_ERR_ARG;
    for (i = 0; i < chain_len; i++) {
        if (!chain[i].buf || chain[i].len == 0)
            return POPOPX_ERR_ARG;
    }
    rc = popopx_credential_verify(&current, chain[0].buf, chain[0].len,
                                  trust_anchor, now_s);
    if (rc != POPOPX_OK)
        return rc;
    for (i = 1; i < chain_len; i++) {
        popopx_credential next;

        rc = verify_child(&next, chain[i].buf, chain[i].len, &current, now_s);
        if (rc != POPOPX_OK)
            return rc;
        current = next;
    }
    *leaf = current;
    return POPOPX_OK;
}

int popopx_credential_has_cap(const popopx_credential *cred, uint16_t cap)
{
    if (!cred)
        return 0;
    return (cred->capabilities & cap) == cap;
}

uint16_t popopx_credential_effective_caps(const popopx_credential *cred,
                                          uint16_t local_policy)
{
    if (!cred)
        return 0;
    return (uint16_t)(cred->capabilities & local_policy);
}

int popopx_credential_permits(const popopx_credential *cred,
                              uint16_t required, uint16_t local_policy)
{
    uint16_t effective = popopx_credential_effective_caps(cred, local_policy);

    return (effective & required) == required;
}

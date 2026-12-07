/*
 * PECS v1.0 - Noise_XX_25519_ChaChaPoly_SHA256 sessions (rev. 34) with
 * post-handshake Ed25519 identity binding.
 *
 * Wire format of the three handshake messages (empty handshake payloads):
 *   -> e                        32 bytes
 *   <- e, ee, s, es             80 bytes
 *   -> s, se                    48 bytes
 *
 * A non-empty caller payload is appended with EncryptAndHash semantics
 * (plaintext with hash-mixing before the first MixKey, AEAD afterwards).
 * Identity proof: 0xb7 | ed_pub(32) | sig(64), signed in the clear over
 * label(32) || handshake_hash(32) || ed_pub(32).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#define PX_PROTOCOL_NAME "Noise_XX_25519_ChaChaPoly_SHA256"
#define PX_BIND_LABEL "POPOPX-PECS-BIND-v1"
#define PX_BIND_MAGIC 0xb7u

static void mix_hash_bytes(popopx_session *s, const uint8_t *data, size_t len)
{
    px_sha256_ctx ctx;

    px_sha256_init(&ctx);
    px_sha256_update(&ctx, s->px_h, PECS_HASH_LEN);
    px_sha256_update(&ctx, data, len);
    px_sha256_final(&ctx, s->px_h);
}

static void mix_key_bytes(popopx_session *s, const uint8_t ikm[32])
{
    uint8_t ck[32], k[32];

    px_hkdf2(ck, k, s->px_ck, ikm, 32);
    memcpy(s->px_ck, ck, 32);
    memcpy(s->px_k, k, 32);
    s->px_k_set = 1;
    s->px_n = 0;
    popopx_wipe(ck, sizeof(ck));
    popopx_wipe(k, sizeof(k));
}

static void make_nonce(uint8_t nonce[12], uint64_t seq)
{
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = 0;
    nonce[3] = 0;
    px_st64le(nonce + 4, seq);
}

static int session_dh(popopx_session *s, uint8_t out[32],
                      const uint8_t priv[32], const uint8_t pub[32])
{
    if (popopx_x25519(out, priv, pub) != POPOPX_OK) {
        s->phase = POPOPX_SESSION_PHASE_FAILED;
        return POPOPX_ERR_CRYPTO;
    }
    return POPOPX_OK;
}

/* Static-key DH (es / se). In provider mode the static scalar stays inside
 * the hardware boundary; the session only ever holds the public key. */
static int session_static_dh(popopx_session *s, uint8_t out[32],
                             const uint8_t pub[32])
{
    int rc;

    if (!s->px_provider)
        return session_dh(s, out, s->px_s_priv, pub);
    rc = s->px_provider->dh(s->px_provider->ctx, out, pub);
    if (rc != POPOPX_OK || popopx_ct_is_zero(out, 32)) {
        s->phase = POPOPX_SESSION_PHASE_FAILED;
        return POPOPX_ERR_CRYPTO;
    }
    return POPOPX_OK;
}

/* EncryptAndHash for a non-empty chunk. */
static int hs_encrypt(popopx_session *s, uint8_t *out, const uint8_t *pt,
                      size_t len, size_t *written)
{
    uint8_t nonce[12];
    int rc;

    if (!s->px_k_set) {
        memcpy(out, pt, len);
        mix_hash_bytes(s, out, len);
        *written = len;
        return POPOPX_OK;
    }
    make_nonce(nonce, s->px_n);
    rc = popopx_aead_encrypt(s->px_k, nonce, s->px_h, PECS_HASH_LEN, pt, len,
                             out, out + len);
    if (rc != POPOPX_OK) {
        s->phase = POPOPX_SESSION_PHASE_FAILED;
        return rc;
    }
    s->px_n++;
    mix_hash_bytes(s, out, len + PECS_AEAD_TAG_LEN);
    *written = len + PECS_AEAD_TAG_LEN;
    return POPOPX_OK;
}

/* DecryptAndHash for a non-empty chunk. */
static int hs_decrypt(popopx_session *s, const uint8_t *in, size_t len,
                      uint8_t *pt, size_t *written)
{
    uint8_t nonce[12];
    size_t ct_len;
    int rc;

    if (!s->px_k_set) {
        memcpy(pt, in, len);
        mix_hash_bytes(s, in, len);
        *written = len;
        return POPOPX_OK;
    }
    if (len < PECS_AEAD_TAG_LEN)
        return POPOPX_ERR_AUTH;
    ct_len = len - PECS_AEAD_TAG_LEN;
    make_nonce(nonce, s->px_n);
    rc = popopx_aead_decrypt(s->px_k, nonce, s->px_h, PECS_HASH_LEN, in,
                             ct_len, in + ct_len, pt);
    if (rc != POPOPX_OK) {
        s->phase = POPOPX_SESSION_PHASE_FAILED;
        return POPOPX_ERR_AUTH;
    }
    s->px_n++;
    mix_hash_bytes(s, in, len);
    *written = ct_len;
    return POPOPX_OK;
}

static void split_transport(popopx_session *s)
{
    uint8_t k1[32], k2[32];

    px_hkdf2(k1, k2, s->px_ck, NULL, 0);
    if (s->role == POPOPX_ROLE_INITIATOR) {
        memcpy(s->px_tx_key, k1, 32);
        memcpy(s->px_rx_key, k2, 32);
    } else {
        memcpy(s->px_tx_key, k2, 32);
        memcpy(s->px_rx_key, k1, 32);
    }
    s->px_tx_seq = 0;
    popopx_replay_init(&s->px_rx_window);
    s->phase = POPOPX_SESSION_PHASE_BIND;
    popopx_wipe(k1, sizeof(k1));
    popopx_wipe(k2, sizeof(k2));
}

static int verify_bind(popopx_session *s, const uint8_t *in, size_t len)
{
    uint8_t label[32] = {0};
    uint8_t msg[96];
    uint8_t x[32];

    if (len != PECS_BIND_PACKET_LEN || in[0] != PX_BIND_MAGIC)
        return POPOPX_ERR_BINDING;
    if (!s->px_have_rs)
        return POPOPX_ERR_BINDING;
    /* Strategy 2: the remote bind key is the peer's device identity. */
    if (popopx_ed25519_public_key_eligible(in + 1, PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_BINDING;
    if (popopx_ed25519_to_x25519_pub(in + 1, x) != POPOPX_OK)
        return POPOPX_ERR_BINDING;
    if (!popopx_ct_compare(x, s->px_rs, sizeof(x)))
        return POPOPX_ERR_BINDING;

    memcpy(label, PX_BIND_LABEL, sizeof(PX_BIND_LABEL) - 1);
    memcpy(msg, label, sizeof(label));
    memcpy(msg + 32, s->px_h, PECS_HASH_LEN);
    memcpy(msg + 64, in + 1, PECS_ED25519_PUB_LEN);
    if (popopx_ed25519_verify(in + 1, msg, sizeof(msg),
                              in + 1 + PECS_ED25519_PUB_LEN) != POPOPX_OK)
        return POPOPX_ERR_BINDING;

    memcpy(s->px_remote_ed, in + 1, PECS_ED25519_PUB_LEN);
    s->px_bind_verified = 1;
    s->phase = POPOPX_SESSION_PHASE_ESTABLISHED;
    return POPOPX_OK;
}

static int bind_sign(popopx_session *s, const uint8_t *msg, size_t len,
                     uint8_t sig[PECS_ED25519_SIG_LEN])
{
    int rc;

    /* Strategy 2: never emit a bind proof for an ineligible local identity. */
    if (popopx_ed25519_public_key_eligible(s->px_local_ed,
                                           PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    if (!s->px_provider)
        return popopx_ed25519_sign(sig, s->px_local_seed, msg, len);
    rc = s->px_provider->sign(s->px_provider->ctx, msg, len, sig);
    if (rc != POPOPX_OK)
        return rc;
    /* A provider that signs with a different key than the one it claims is
     * rejected here instead of emitting a proof the peer cannot verify. */
    if (popopx_ed25519_verify(s->px_local_ed, msg, len, sig) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}

static int write_bind(popopx_session *s, uint8_t *out, size_t cap,
                      size_t *out_len)
{
    uint8_t label[32] = {0};
    uint8_t msg[96];
    int rc;

    if (cap < PECS_BIND_PACKET_LEN)
        return POPOPX_ERR_BUFFER;
    memcpy(label, PX_BIND_LABEL, sizeof(PX_BIND_LABEL) - 1);
    memcpy(msg, label, sizeof(label));
    memcpy(msg + 32, s->px_h, PECS_HASH_LEN);
    memcpy(msg + 64, s->px_local_ed, PECS_ED25519_PUB_LEN);
    out[0] = PX_BIND_MAGIC;
    memcpy(out + 1, s->px_local_ed, PECS_ED25519_PUB_LEN);
    rc = bind_sign(s, msg, sizeof(msg),
                   out + 1 + PECS_ED25519_PUB_LEN);
    if (rc != POPOPX_OK)
        return rc;
    s->px_bind_sent = 1;
    *out_len = PECS_BIND_PACKET_LEN;
    return POPOPX_OK;
}

static int session_bootstrap(popopx_session *s, popopx_role role,
                             const uint8_t eph_priv[32])
{
    uint8_t base[32] = {9};

    s->role = role;
    s->phase = POPOPX_SESSION_PHASE_HANDSHAKE;
    popopx_sha256(s->px_h, PX_PROTOCOL_NAME, strlen(PX_PROTOCOL_NAME));
    memcpy(s->px_ck, s->px_h, 32);

    popopx_replay_init(&s->px_rx_window);

    if (eph_priv)
        memcpy(s->px_e_priv, eph_priv, 32);
    else if (popopx_random(s->px_e_priv, 32) != POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    px_x25519_scalarmult(s->px_e_pub, s->px_e_priv, base);
    return POPOPX_OK;
}

int popopx_session_init_ex(popopx_session *s, popopx_role role,
                           const popopx_identity *local,
                           const uint8_t eph_priv[32])
{
    if (!s || !local ||
        (role != POPOPX_ROLE_INITIATOR && role != POPOPX_ROLE_RESPONDER))
        return POPOPX_ERR_ARG;

    memset(s, 0, sizeof(*s));
    memcpy(s->px_local_seed, local->seed, 32);
    memcpy(s->px_local_ed, local->pub, 32);

    if (popopx_identity_to_x25519(local, s->px_s_priv, s->px_s_pub) !=
        POPOPX_OK)
        return POPOPX_ERR_CRYPTO;

    return session_bootstrap(s, role, eph_priv);
}

int popopx_session_init_provider(popopx_session *s, popopx_role role,
                                 const popopx_identity_provider *provider,
                                 const uint8_t eph_priv[32])
{
    uint8_t base[32] = {9};
    uint8_t s_pub[32];
    int rc;

    if (!s || !provider ||
        (role != POPOPX_ROLE_INITIATOR && role != POPOPX_ROLE_RESPONDER) ||
        provider->abi_version != POPOPX_IDENTITY_PROVIDER_ABI)
        return POPOPX_ERR_ARG;
    if (!provider->public_key || !provider->sign || !provider->dh)
        return POPOPX_ERR_ARG;

    memset(s, 0, sizeof(*s));
    s->px_provider = provider;
    rc = provider->public_key(provider->ctx, s->px_local_ed);
    if (rc != POPOPX_OK)
        return rc;
    rc = provider->dh(provider->ctx, s_pub, base);
    if (rc != POPOPX_OK || popopx_ct_is_zero(s_pub, 32)) {
        popopx_wipe(s_pub, sizeof(s_pub));
        return POPOPX_ERR_CRYPTO;
    }
    memcpy(s->px_s_pub, s_pub, 32);
    popopx_wipe(s_pub, sizeof(s_pub));
    return session_bootstrap(s, role, eph_priv);
}

int popopx_session_init(popopx_session *s, popopx_role role,
                        const popopx_identity *local)
{
    return popopx_session_init_ex(s, role, local, NULL);
}

static int write_msg1(popopx_session *s, uint8_t *out, size_t cap,
                      const uint8_t *payload, size_t payload_len,
                      size_t *out_len)
{
    size_t w = 32;

    if (cap < w + payload_len)
        return POPOPX_ERR_BUFFER;
    memcpy(out, s->px_e_pub, 32);
    mix_hash_bytes(s, s->px_e_pub, 32);
    if (payload_len) {
        size_t pw;

        if (hs_encrypt(s, out + w, payload, payload_len, &pw) != POPOPX_OK)
            return POPOPX_ERR_CRYPTO;
        w += pw;
    }
    s->px_step = 1;
    *out_len = w;
    return POPOPX_OK;
}

static int read_msg1(popopx_session *s, const uint8_t *in, size_t len,
                     uint8_t *payload, size_t payload_cap, size_t *payload_len)
{
    size_t rest;

    if (len < 32)
        return POPOPX_ERR_AUTH;
    memcpy(s->px_re, in, 32);
    mix_hash_bytes(s, s->px_re, 32);
    rest = len - 32;
    if (rest && !payload)
        return POPOPX_ERR_ARG;
    if (rest > payload_cap)
        return POPOPX_ERR_BUFFER;
    if (rest) {
        size_t w;
        if (hs_decrypt(s, in + 32, rest, payload, &w) != POPOPX_OK)
            return POPOPX_ERR_AUTH;
        *payload_len = w;
    } else {
        *payload_len = 0;
    }
    s->px_step = 1;
    return POPOPX_OK;
}

static int write_msg2(popopx_session *s, uint8_t *out, size_t cap,
                      const uint8_t *payload, size_t payload_len,
                      size_t *out_len)
{
    uint8_t dh[32];
    size_t w = 32, pw;
    int rc;

    if (cap < 32 + 48 + (payload_len ? payload_len + 16 : 0))
        return POPOPX_ERR_BUFFER;
    memcpy(out, s->px_e_pub, 32);
    mix_hash_bytes(s, s->px_e_pub, 32);
    rc = session_dh(s, dh, s->px_e_priv, s->px_re);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    if (hs_encrypt(s, out + w, s->px_s_pub, 32, &pw) != POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    w += pw;
    rc = session_static_dh(s, dh, s->px_re);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    if (payload_len) {
        if (hs_encrypt(s, out + w, payload, payload_len, &pw) != POPOPX_OK)
            return POPOPX_ERR_CRYPTO;
        w += pw;
    }
    popopx_wipe(dh, sizeof(dh));
    s->px_step = 2;
    *out_len = w;
    return POPOPX_OK;
}

static int read_msg2(popopx_session *s, const uint8_t *in, size_t len,
                     uint8_t *payload, size_t payload_cap, size_t *payload_len)
{
    uint8_t dh[32];
    size_t rest, w;
    int rc;

    if (len < 80)
        return POPOPX_ERR_AUTH;
    memcpy(s->px_re, in, 32);
    mix_hash_bytes(s, s->px_re, 32);
    rc = session_dh(s, dh, s->px_e_priv, s->px_re);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    if (hs_decrypt(s, in + 32, 48, s->px_rs, &w) != POPOPX_OK)
        return POPOPX_ERR_AUTH;
    s->px_have_rs = 1;
    rc = session_dh(s, dh, s->px_e_priv, s->px_rs);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    popopx_wipe(dh, sizeof(dh));

    rest = len - 80;
    if (rest) {
        size_t pt_len;

        if (!payload)
            return POPOPX_ERR_ARG;
        pt_len = rest - PECS_AEAD_TAG_LEN;
        if (pt_len > payload_cap)
            return POPOPX_ERR_BUFFER;
        if (hs_decrypt(s, in + 80, rest, payload, &w) != POPOPX_OK)
            return POPOPX_ERR_AUTH;
        *payload_len = w;
    } else {
        *payload_len = 0;
    }
    s->px_step = 2;
    return POPOPX_OK;
}

static int write_msg3(popopx_session *s, uint8_t *out, size_t cap,
                      const uint8_t *payload, size_t payload_len,
                      size_t *out_len)
{
    uint8_t dh[32];
    size_t w = 0, pw;
    int rc;

    if (cap < 48 + (payload_len ? payload_len + 16 : 0))
        return POPOPX_ERR_BUFFER;
    if (hs_encrypt(s, out, s->px_s_pub, 32, &pw) != POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    w += pw;
    rc = session_static_dh(s, dh, s->px_re);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    popopx_wipe(dh, sizeof(dh));
    if (payload_len) {
        if (hs_encrypt(s, out + w, payload, payload_len, &pw) != POPOPX_OK)
            return POPOPX_ERR_CRYPTO;
        w += pw;
    }
    s->px_step = 3;
    split_transport(s);
    *out_len = w;
    return POPOPX_OK;
}

static int read_msg3(popopx_session *s, const uint8_t *in, size_t len,
                     uint8_t *payload, size_t payload_cap, size_t *payload_len)
{
    uint8_t dh[32];
    size_t rest, w;
    int rc;

    if (len < 48)
        return POPOPX_ERR_AUTH;
    if (hs_decrypt(s, in, 48, s->px_rs, &w) != POPOPX_OK)
        return POPOPX_ERR_AUTH;
    s->px_have_rs = 1;
    /* se: DH(responder ephemeral, initiator static). */
    rc = session_dh(s, dh, s->px_e_priv, s->px_rs);
    if (rc != POPOPX_OK)
        return rc;
    mix_key_bytes(s, dh);
    popopx_wipe(dh, sizeof(dh));

    rest = len - 48;
    if (rest) {
        size_t pt_len;

        if (!payload)
            return POPOPX_ERR_ARG;
        pt_len = rest - PECS_AEAD_TAG_LEN;
        if (pt_len > payload_cap)
            return POPOPX_ERR_BUFFER;
        if (hs_decrypt(s, in + 48, rest, payload, &w) != POPOPX_OK)
            return POPOPX_ERR_AUTH;
        *payload_len = w;
    } else {
        *payload_len = 0;
    }
    s->px_step = 3;
    split_transport(s);
    return POPOPX_OK;
}

/* ---- v1.2: timeout, poison and stats ----------------------------------- */

void popopx_session_set_timeout(popopx_session *s, uint32_t timeout_ms,
                                uint64_t now_ms)
{
    if (!s)
        return;
    s->timeout_ms = timeout_ms;
    s->timeout_progress = 0;
    s->deadline_ms = timeout_ms ? now_ms + timeout_ms : 0;
}

int popopx_session_tick(popopx_session *s, uint64_t now_ms)
{
    if (!s)
        return POPOPX_ERR_ARG;
    if (!s->timeout_ms || s->phase == POPOPX_SESSION_PHASE_FAILED ||
        s->px_bind_verified)
        return POPOPX_OK;
    if (s->timeout_progress) {
        s->timeout_progress = 0;
        s->deadline_ms = now_ms + s->timeout_ms;
        return POPOPX_OK;
    }
    if ((int64_t)(now_ms - s->deadline_ms) >= 0) {
        s->stats.timeouts++;
        popopx_session_poison(s);
        return POPOPX_ERR_TIMEOUT;
    }
    return POPOPX_OK;
}

void popopx_session_poison(popopx_session *s)
{
    popopx_session_stats st;
    int role;
    int already;

    if (!s)
        return;
    already = s->poisoned || s->phase == POPOPX_SESSION_PHASE_FAILED;
    st = s->stats;
    role = s->role;
    if (!already)
        st.poisons++;
    popopx_wipe(s, sizeof(*s));
    s->role = role;
    s->phase = POPOPX_SESSION_PHASE_FAILED;
    s->poisoned = 1;
    s->stats = st;
}

int popopx_session_poisoned(const popopx_session *s)
{
    return s && s->poisoned;
}

void popopx_session_get_stats(const popopx_session *s,
                              popopx_session_stats *out)
{
    if (!out)
        return;
    if (!s) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = s->stats;
}

static int session_write_once(popopx_session *s, uint8_t *out, size_t cap,
                              const uint8_t *payload, size_t payload_len,
                              size_t *out_len)
{
    if (!s || !out || !out_len || (payload_len && !payload))
        return POPOPX_ERR_ARG;
    *out_len = 0;
    if (s->phase == POPOPX_SESSION_PHASE_FAILED)
        return POPOPX_ERR_STATE;
    if (payload_len > PECS_NOISE_MAX_HS_PAYLOAD)
        return POPOPX_ERR_BUFFER;

    /* The identity proof may still be outstanding after the peer's proof has
     * already promoted us to ESTABLISHED, so allow sending it in both phases
     * as long as it has not been sent yet. */
    if (s->phase == POPOPX_SESSION_PHASE_BIND ||
        s->phase == POPOPX_SESSION_PHASE_ESTABLISHED) {
        if (s->px_bind_sent)
            return s->phase == POPOPX_SESSION_PHASE_BIND
                       ? POPOPX_ERR_WAIT
                       : POPOPX_ERR_STATE;
        return write_bind(s, out, cap, out_len);
    }

    if (s->role == POPOPX_ROLE_INITIATOR) {
        if (s->px_step == 0)
            return write_msg1(s, out, cap, payload, payload_len, out_len);
        if (s->px_step == 2)
            return write_msg3(s, out, cap, payload, payload_len, out_len);
    } else {
        if (s->px_step == 1)
            return write_msg2(s, out, cap, payload, payload_len, out_len);
    }
    return POPOPX_ERR_WAIT;
}

static int poisonable(int rc)
{
    return rc == POPOPX_ERR_AUTH || rc == POPOPX_ERR_BINDING ||
           rc == POPOPX_ERR_CRYPTO;
}

int popopx_session_write(popopx_session *s, uint8_t *out, size_t cap,
                         const uint8_t *payload, size_t payload_len,
                         size_t *out_len)
{
    int rc = session_write_once(s, out, cap, payload, payload_len, out_len);

    if (!s)
        return rc;
    if (rc == POPOPX_OK)
        s->timeout_progress = 1;
    else if (poisonable(rc))
        popopx_session_poison(s);
    return rc;
}

static int session_read_once(popopx_session *s, const uint8_t *in, size_t len,
                             uint8_t *payload, size_t payload_cap,
                             size_t *payload_len)
{
    if (!s || !in || !payload_len)
        return POPOPX_ERR_ARG;
    *payload_len = 0;
    if (s->phase == POPOPX_SESSION_PHASE_FAILED ||
        s->phase == POPOPX_SESSION_PHASE_ESTABLISHED)
        return POPOPX_ERR_STATE;

    if (s->phase == POPOPX_SESSION_PHASE_BIND)
        return verify_bind(s, in, len);

    if (s->role == POPOPX_ROLE_INITIATOR) {
        if (s->px_step == 1)
            return read_msg2(s, in, len, payload, payload_cap, payload_len);
    } else {
        if (s->px_step == 0)
            return read_msg1(s, in, len, payload, payload_cap, payload_len);
        if (s->px_step == 2)
            return read_msg3(s, in, len, payload, payload_cap, payload_len);
    }
    return POPOPX_ERR_WAIT;
}

int popopx_session_read(popopx_session *s, const uint8_t *in, size_t len,
                        uint8_t *payload, size_t payload_cap,
                        size_t *payload_len)
{
    int rc = session_read_once(s, in, len, payload, payload_cap, payload_len);

    if (!s)
        return rc;
    if (rc == POPOPX_OK)
        s->timeout_progress = 1;
    else if (poisonable(rc))
        popopx_session_poison(s);
    return rc;
}

int popopx_session_established(const popopx_session *s)
{
    return s && s->phase == POPOPX_SESSION_PHASE_ESTABLISHED;
}

int popopx_session_remote_identity(const popopx_session *s, uint8_t ed_pk[32])
{
    if (!s || !ed_pk)
        return POPOPX_ERR_ARG;
    if (!s->px_bind_verified)
        return POPOPX_ERR_STATE;
    memcpy(ed_pk, s->px_remote_ed, 32);
    return POPOPX_OK;
}

int popopx_session_handshake_hash(const popopx_session *s, uint8_t h[32])
{
    if (!s || !h)
        return POPOPX_ERR_ARG;
    if (s->px_step < 3)
        return POPOPX_ERR_STATE;
    memcpy(h, s->px_h, 32);
    return POPOPX_OK;
}

uint64_t popopx_session_next_tx_seq(const popopx_session *s)
{
    return s ? s->px_tx_seq : 0;
}

int popopx_session_seal(popopx_session *s, const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len, uint8_t *out,
                        size_t cap, size_t *out_len)
{
    uint8_t nonce[12];
    int rc;

    if (!s || !out || !out_len || (pt_len && !pt) || (aad_len && !aad))
        return POPOPX_ERR_ARG;
    if (s->phase != POPOPX_SESSION_PHASE_ESTABLISHED)
        return POPOPX_ERR_STATE;
    if (cap < pt_len + PECS_AEAD_TAG_LEN)
        return POPOPX_ERR_BUFFER;

    make_nonce(nonce, s->px_tx_seq);
    rc = popopx_aead_encrypt(s->px_tx_key, nonce, aad, aad_len, pt, pt_len,
                             out, out + pt_len);
    if (rc != POPOPX_OK)
        return rc;
    s->px_tx_seq++;
    s->stats.tx_frames++;
    s->timeout_progress = 1;
    *out_len = pt_len + PECS_AEAD_TAG_LEN;
    return POPOPX_OK;
}

static int open_record(const uint8_t key[32], popopx_replay_window *win,
                       uint64_t seq, const uint8_t *aad, size_t aad_len,
                       const uint8_t *in, size_t len, uint8_t *pt, size_t cap,
                       size_t *pt_len, int *replay_hit)
{
    uint8_t nonce[12];
    size_t ct_len;
    int rc;

    if (len < PECS_AEAD_TAG_LEN)
        return POPOPX_ERR_AUTH;
    ct_len = len - PECS_AEAD_TAG_LEN;
    if (cap < ct_len)
        return POPOPX_ERR_BUFFER;
    if (!popopx_replay_check(win, seq)) {
        *replay_hit = 1;
        return POPOPX_ERR_REPLAY;
    }

    make_nonce(nonce, seq);
    rc = popopx_aead_decrypt(key, nonce, aad, aad_len, in, ct_len, in + ct_len,
                             pt);
    if (rc != POPOPX_OK)
        return POPOPX_ERR_AUTH;
    popopx_replay_commit(win, seq);
    *pt_len = ct_len;
    return POPOPX_OK;
}

static void rekey_old_wipe(popopx_session *s)
{
    popopx_wipe(s->rekey_old_rx_key, sizeof(s->rekey_old_rx_key));
    memset(&s->rekey_old_window, 0, sizeof(s->rekey_old_window));
    s->rekey_has_old = 0;
    s->rekey_old_budget = 0;
}

int popopx_session_open(popopx_session *s, uint64_t seq, const uint8_t *aad,
                        size_t aad_len, const uint8_t *in, size_t len,
                        uint8_t *pt, size_t cap, size_t *pt_len)
{
    int replay = 0;
    int rc;

    if (!s || !in || !pt || !pt_len || (aad_len && !aad))
        return POPOPX_ERR_ARG;
    *pt_len = 0;
    if (s->phase != POPOPX_SESSION_PHASE_ESTABLISHED)
        return POPOPX_ERR_STATE;

    rc = open_record(s->px_rx_key, &s->px_rx_window, seq, aad, aad_len, in,
                     len, pt, cap, pt_len, &replay);
    if (rc == POPOPX_OK) {
        if (s->rekey_has_old)
            rekey_old_wipe(s);
        s->stats.rx_frames++;
        s->timeout_progress = 1;
        return POPOPX_OK;
    }
    if (rc == POPOPX_ERR_REPLAY) {
        s->stats.replay_rejects++;
        return rc;
    }
    if (rc == POPOPX_ERR_AUTH && s->rekey_has_old) {
        rc = open_record(s->rekey_old_rx_key, &s->rekey_old_window, seq, aad,
                         aad_len, in, len, pt, cap, pt_len, &replay);
        if (rc == POPOPX_OK) {
            s->stats.rx_frames++;
            s->stats.rekey_stragglers++;
            if (s->rekey_old_budget > 0)
                s->rekey_old_budget--;
            if (s->rekey_old_budget == 0)
                rekey_old_wipe(s);
            s->timeout_progress = 1;
            return POPOPX_OK;
        }
        if (rc == POPOPX_ERR_REPLAY) {
            s->stats.replay_rejects++;
            return rc;
        }
    }
    if (rc == POPOPX_ERR_AUTH) {
        s->stats.auth_rejects++;
        popopx_session_poison(s);
    }
    return rc;
}

void popopx_session_wipe(popopx_session *s)
{
    if (s)
        popopx_wipe(s, sizeof(*s));
}

/* ---- v1.2: rekey (role-locked, seal/send/commit-or-abort) -------------- */

static const char px_rekey_label[] = "POPOPX-PECS-REKEY-v1";

static void rekey_derive(popopx_session *s, const uint8_t salt_a[32],
                         const uint8_t salt_b[32])
{
    uint8_t ck[32];
    uint8_t ikm[128];
    uint8_t k1[32];
    uint8_t k2[32];

    popopx_sha256(ck, px_rekey_label, sizeof(px_rekey_label) - 1);
    if (s->role == POPOPX_ROLE_INITIATOR) {
        memcpy(ikm, s->px_tx_key, 32);      /* initiator -> responder */
        memcpy(ikm + 32, s->px_rx_key, 32); /* responder -> initiator */
    } else {
        memcpy(ikm, s->px_rx_key, 32);
        memcpy(ikm + 32, s->px_tx_key, 32);
    }
    memcpy(ikm + 64, salt_a, 32);
    memcpy(ikm + 96, salt_b, 32);
    px_hkdf2(k1, k2, ck, ikm, sizeof(ikm));
    if (s->role == POPOPX_ROLE_INITIATOR) {
        memcpy(s->rekey_new_tx, k1, 32);
        memcpy(s->rekey_new_rx, k2, 32);
    } else {
        memcpy(s->rekey_new_tx, k2, 32);
        memcpy(s->rekey_new_rx, k1, 32);
    }
    popopx_wipe(ck, sizeof(ck));
    popopx_wipe(ikm, sizeof(ikm));
    popopx_wipe(k1, sizeof(k1));
    popopx_wipe(k2, sizeof(k2));
}

static void rekey_wipe_pending(popopx_session *s)
{
    popopx_wipe(s->rekey_salt_own, sizeof(s->rekey_salt_own));
    popopx_wipe(s->rekey_salt_peer, sizeof(s->rekey_salt_peer));
    popopx_wipe(s->rekey_new_tx, sizeof(s->rekey_new_tx));
    popopx_wipe(s->rekey_new_rx, sizeof(s->rekey_new_rx));
    s->rekey_pending = 0;
    s->rekey_is_starter = 0;
}

static void rekey_install(popopx_session *s)
{
    memcpy(s->rekey_old_rx_key, s->px_rx_key, 32);
    s->rekey_old_window = s->px_rx_window;
    s->rekey_has_old = 1;
    s->rekey_old_budget = PECS_REKEY_TOMBSTONE_FRAMES;
    memcpy(s->px_tx_key, s->rekey_new_tx, 32);
    memcpy(s->px_rx_key, s->rekey_new_rx, 32);
    s->px_tx_seq = 0;
    popopx_replay_init(&s->px_rx_window);
    rekey_wipe_pending(s);
    s->stats.rekeys++;
}

int popopx_session_rekey_seal_start(popopx_session *s, const uint8_t *aad,
                                    size_t aad_len, uint8_t *out, size_t cap,
                                    size_t *out_len, uint64_t *seq)
{
    int rc;

    if (!s || !out || !out_len || !seq || (aad_len && !aad))
        return POPOPX_ERR_ARG;
    *out_len = 0;
    if (s->phase != POPOPX_SESSION_PHASE_ESTABLISHED ||
        !s->px_bind_verified || s->role != POPOPX_ROLE_INITIATOR ||
        s->rekey_pending)
        return POPOPX_ERR_STATE;
    if (popopx_random(s->rekey_salt_own, sizeof(s->rekey_salt_own)) !=
        POPOPX_OK) {
        popopx_wipe(s->rekey_salt_own, sizeof(s->rekey_salt_own));
        return POPOPX_ERR_CRYPTO;
    }
    *seq = s->px_tx_seq;
    rc = popopx_session_seal(s, aad, aad_len, s->rekey_salt_own, 32, out, cap,
                             out_len);
    if (rc != POPOPX_OK) {
        popopx_wipe(s->rekey_salt_own, sizeof(s->rekey_salt_own));
        return rc;
    }
    s->rekey_pending = 1;
    s->rekey_is_starter = 1;
    return POPOPX_OK;
}

int popopx_session_rekey_respond(popopx_session *s, uint64_t seq,
                                 const uint8_t *start_aad,
                                 size_t start_aad_len,
                                 const uint8_t *reply_aad,
                                 size_t reply_aad_len, const uint8_t *in,
                                 size_t in_len, uint8_t *out, size_t cap,
                                 size_t *out_len, uint64_t *reply_seq)
{
    uint8_t salt_a[32];
    uint8_t salt_b[32];
    uint8_t reply[64];
    size_t pt_len = 0;
    int replay = 0;
    int rc;

    if (!s || !in || !out || !out_len || !reply_seq ||
        (start_aad_len && !start_aad) || (reply_aad_len && !reply_aad))
        return POPOPX_ERR_ARG;
    *out_len = 0;
    if (s->phase != POPOPX_SESSION_PHASE_ESTABLISHED ||
        !s->px_bind_verified || s->role != POPOPX_ROLE_RESPONDER ||
        s->rekey_pending)
        return POPOPX_ERR_STATE;
    if (in_len != 32 + PECS_AEAD_TAG_LEN)
        return POPOPX_ERR_AUTH;
    rc = open_record(s->px_rx_key, &s->px_rx_window, seq, start_aad,
                     start_aad_len, in, in_len, salt_a, sizeof(salt_a),
                     &pt_len, &replay);
    if (rc == POPOPX_ERR_REPLAY) {
        s->stats.replay_rejects++;
        return rc;
    }
    if (rc != POPOPX_OK) {
        if (rc == POPOPX_ERR_AUTH)
            s->stats.auth_rejects++;
        return rc;
    }
    s->stats.rx_frames++;
    if (popopx_random(salt_b, sizeof(salt_b)) != POPOPX_OK) {
        popopx_wipe(salt_b, sizeof(salt_b));
        return POPOPX_ERR_CRYPTO;
    }
    rekey_derive(s, salt_a, salt_b);
    memcpy(reply, salt_b, 32);
    popopx_sha256(reply + 32, salt_a, 32);
    *reply_seq = s->px_tx_seq;
    rc = popopx_session_seal(s, reply_aad, reply_aad_len, reply, sizeof(reply),
                             out, cap, out_len);
    if (rc != POPOPX_OK) {
        rekey_wipe_pending(s);
        popopx_wipe(salt_a, sizeof(salt_a));
        popopx_wipe(salt_b, sizeof(salt_b));
        return rc;
    }
    memcpy(s->rekey_salt_own, salt_b, 32);
    memcpy(s->rekey_salt_peer, salt_a, 32);
    s->rekey_pending = 1;
    s->rekey_is_starter = 0;
    popopx_wipe(salt_a, sizeof(salt_a));
    popopx_wipe(salt_b, sizeof(salt_b));
    popopx_wipe(reply, sizeof(reply));
    return POPOPX_OK;
}

int popopx_session_rekey_commit(popopx_session *s)
{
    if (!s)
        return POPOPX_ERR_ARG;
    if (!s->rekey_pending || s->rekey_is_starter)
        return POPOPX_ERR_STATE;
    rekey_install(s);
    return POPOPX_OK;
}

int popopx_session_rekey_finish(popopx_session *s, uint64_t seq,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *in, size_t in_len)
{
    uint8_t reply[64];
    uint8_t echo[32];
    size_t pt_len = 0;
    int replay = 0;
    int rc;

    if (!s || !in || (aad_len && !aad))
        return POPOPX_ERR_ARG;
    if (s->phase != POPOPX_SESSION_PHASE_ESTABLISHED ||
        !s->px_bind_verified || s->role != POPOPX_ROLE_INITIATOR ||
        !s->rekey_pending || !s->rekey_is_starter)
        return POPOPX_ERR_STATE;
    if (in_len != 64 + PECS_AEAD_TAG_LEN) {
        rekey_wipe_pending(s);
        return POPOPX_ERR_AUTH;
    }
    rc = open_record(s->px_rx_key, &s->px_rx_window, seq, aad, aad_len, in,
                     in_len, reply, sizeof(reply), &pt_len, &replay);
    if (rc == POPOPX_ERR_REPLAY) {
        s->stats.replay_rejects++;
        rekey_wipe_pending(s);
        return rc;
    }
    if (rc != POPOPX_OK) {
        if (rc == POPOPX_ERR_AUTH)
            s->stats.auth_rejects++;
        rekey_wipe_pending(s);
        return rc;
    }
    s->stats.rx_frames++;
    popopx_sha256(echo, s->rekey_salt_own, 32);
    if (!popopx_ct_compare(echo, reply + 32, sizeof(echo))) {
        rekey_wipe_pending(s);
        popopx_wipe(echo, sizeof(echo));
        popopx_wipe(reply, sizeof(reply));
        return POPOPX_ERR_AUTH;
    }
    rekey_derive(s, s->rekey_salt_own, reply);
    rekey_install(s);
    popopx_wipe(echo, sizeof(echo));
    popopx_wipe(reply, sizeof(reply));
    return POPOPX_OK;
}

int popopx_session_rekey_abort(popopx_session *s)
{
    if (!s)
        return POPOPX_ERR_ARG;
    rekey_wipe_pending(s);
    return POPOPX_OK;
}

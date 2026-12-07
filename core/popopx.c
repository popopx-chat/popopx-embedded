/*
 * PECS v1.1 - high-level developer API.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#include "popopx/pecs_crypto.h"
#include "popopx/pecs_pairing.h"
#include "popopx/popopx.h"

#define SLOT_FREE 0u
#define SLOT_HS 1u
#define SLOT_WAIT_CRED 2u
#define SLOT_ACTIVE 3u
#define SLOT_FAILED 4u

static int64_t now_of(const popopx *h)
{
    return h->time ? h->time(h->time_ctx) : 0;
}

static int hl_link_send(void *ctx, const uint8_t *frame, size_t len)
{
    popopx *h = (popopx *)ctx;

    if (!h->transport || !h->transport->send)
        return -1;
    return h->transport->send(h->transport->ctx, h->link, frame, len);
}

static popopx_peer_slot *slot_by_node(popopx *h, uint64_t node_id)
{
    size_t i;

    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        if (h->peers[i].state != SLOT_FREE &&
            h->peers[i].node_id == node_id)
            return &h->peers[i];
    }
    return NULL;
}

static void push_pending(popopx *h, uint8_t type, size_t slot)
{
    size_t tail;

    if (h->pending_count >= sizeof(h->pending) / sizeof(h->pending[0])) {
        h->stat_dropped++;
        return;
    }
    tail = (h->pending_head + h->pending_count) %
           (sizeof(h->pending) / sizeof(h->pending[0]));
    h->pending[tail].type = type;
    h->pending[tail].slot = (uint8_t)slot;
    h->pending_count++;
    h->stat_posted++;
}

static int send_control_ex(popopx *h, uint64_t dst, uint8_t kind,
                           uint8_t flags, uint64_t seq, const uint8_t *body,
                           size_t body_len)
{
    popopx_d2d_frame f;
    uint8_t hdr[PECS_D2D_HEADER_SIZE];
    size_t plen = body_len + 1;

    if (!h->transport || !h->transport->send)
        return POPOPX_ERR_STATE;
    if (plen > sizeof(h->tx_scratch) - PECS_D2D_HEADER_SIZE)
        return POPOPX_ERR_BUFFER;
    h->rx_plain[0] = kind;
    if (body_len)
        memcpy(h->rx_plain + 1, body, body_len);

    memset(&f, 0, sizeof(f));
    f.type = PECS_FRAME_CONTROL;
    f.flags = flags;
    f.ttl = PECS_MAX_TTL;
    f.src = h->router.self_id;
    f.dst = dst;
    f.seq = seq;
    f.payload_len = (uint16_t)plen;
    if (popopx_d2d_header_write(hdr, &f) != PECS_D2D_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    memcpy(h->tx_scratch, hdr, PECS_D2D_HEADER_SIZE);
    memcpy(h->tx_scratch + PECS_D2D_HEADER_SIZE, h->rx_plain, plen);
    return popopx_router_handle(&h->router, -1, h->tx_scratch,
                                PECS_D2D_HEADER_SIZE + plen);
}

static int send_control(popopx *h, uint64_t dst, uint8_t kind,
                        const uint8_t *body, size_t body_len)
{
    return send_control_ex(h, dst, kind, 0, 0, body, body_len);
}

static void slot_fail(popopx *h, popopx_peer_slot *slot)
{
    int was_active = slot->state == SLOT_ACTIVE;
    size_t index = (size_t)(slot - h->peers);

    popopx_session_wipe(&slot->session);
    slot->state = SLOT_FAILED;
    if (was_active)
        push_pending(h, POPOPX_EVENT_PEER_DOWN, index);
}

static void drive_slot(popopx *h, popopx_peer_slot *slot)
{
    uint8_t msg[PECS_BIND_PACKET_LEN];
    int guard;

    for (guard = 0; guard < 3 && slot->state == SLOT_HS; guard++) {
        size_t len = 0;
        int rc = popopx_session_write(&slot->session, msg, sizeof(msg), NULL,
                                      0, &len);

        if (rc == POPOPX_OK) {
            rc = send_control(h, slot->node_id, POPOPX_CTRL_HANDSHAKE, msg, len);
            if (rc != POPOPX_OK) {
                slot_fail(h, slot);
                return;
            }
            continue;
        }
        if (rc == POPOPX_ERR_WAIT || rc == POPOPX_ERR_STATE)
            return;
        slot_fail(h, slot);
        return;
    }
}

static void send_credential(popopx *h, popopx_peer_slot *slot)
{
    if (slot->own_cred_len == 0)
        return;
    if (send_control(h, slot->node_id, POPOPX_CTRL_CREDENTIAL, slot->own_cred,
                     slot->own_cred_len) != POPOPX_OK)
        slot_fail(h, slot);
}

static void maybe_activate(popopx *h, popopx_peer_slot *slot)
{
    if (slot->state == SLOT_ACTIVE || !slot->cred_verified)
        return;
    if (!popopx_session_established(&slot->session))
        return;
    slot->state = SLOT_ACTIVE;
    push_pending(h, POPOPX_EVENT_PEER_UP, (size_t)(slot - h->peers));
}

static void on_established(popopx *h, popopx_peer_slot *slot)
{
    uint8_t ed[PECS_ED25519_PUB_LEN];

    if (popopx_session_remote_identity(&slot->session, ed) != POPOPX_OK ||
        popopx_node_id(ed) != slot->node_id) {
        slot_fail(h, slot);
        return;
    }
    memcpy(slot->ed_pub, ed, PECS_ED25519_PUB_LEN);
    slot->state = SLOT_WAIT_CRED;
    if (!slot->cred_sent) {
        slot->cred_sent = 1;
        send_credential(h, slot);
    }
    maybe_activate(h, slot);
}

int popopx_authorization_check_chain(popopx *h, const uint8_t *const *creds,
                                     const size_t *lens, size_t count,
                                     const uint8_t expected_subject[32])
{
    popopx_credential leaf, link;
    popopx_time_info ti;
    size_t i;
    int rc;

    if (!h || !creds || !lens || !expected_subject || count == 0 ||
        count > PECS_CRED_MAX_CHAIN)
        return POPOPX_ERR_ARG;
    if (!h->have_anchor) {
        h->stat_authz_denied++;
        return POPOPX_ERR_CREDENTIAL;
    }
    ti.now_s = now_of(h);
    ti.trust = ti.now_s != 0 ? POPOPX_TIME_WALL : POPOPX_TIME_UNTRUSTED;
    rc = popopx_credential_verify_chain(&leaf, creds, lens, count, h->anchor,
                                        &ti);
    if (rc == POPOPX_ERR_ARG)
        return rc;
    if (rc == POPOPX_ERR_TIME) {
        h->stat_authz_denied++;
        return rc;
    }
    if (rc != POPOPX_OK) {
        h->stat_authz_denied++;
        return POPOPX_ERR_CREDENTIAL;
    }
    if (!popopx_ct_compare(leaf.subject, expected_subject,
                           PECS_ED25519_PUB_LEN)) {
        h->stat_authz_denied++;
        return POPOPX_ERR_CREDENTIAL;
    }
    /* Revocation is checked per link: a revoked intermediate key must not
     * be able to vouch for a clean leaf. */
    for (i = 0; i < count; i++) {
        if (popopx_credential_decode(&link, creds[i], lens[i]) != POPOPX_OK ||
            (h->crl_valid && popopx_crl_contains(&h->crl, &link))) {
            h->stat_authz_denied++;
            return POPOPX_ERR_CREDENTIAL;
        }
    }
    if (!h->crl_valid && h->fail_closed) {
        h->stat_authz_denied++;
        return POPOPX_ERR_NOTFOUND;
    }
    return POPOPX_OK;
}

int popopx_authorization_check(popopx *h, const uint8_t *cred_buf,
                               size_t cred_len,
                               const uint8_t expected_subject[32])
{
    const uint8_t *chain[1];

    if (!h || !cred_buf || !expected_subject)
        return POPOPX_ERR_ARG;
    chain[0] = cred_buf;
    return popopx_authorization_check_chain(h, chain, &cred_len, 1,
                                            expected_subject);
}

static int verify_peer_cred(popopx *h, popopx_peer_slot *slot,
                            const uint8_t *buf, size_t len)
{
    popopx_credential cred;
    int rc;

    rc = popopx_authorization_check(h, buf, len, slot->ed_pub);
    if (rc != POPOPX_OK)
        return rc;
    if (popopx_credential_decode(&cred, buf, len) != POPOPX_OK ||
        !popopx_credential_permits(&cred, PECS_CAP_MESSAGE, h->policy_caps))
        return POPOPX_ERR_AUTH;
    memcpy(slot->peer_cred, buf, len);
    slot->peer_cred_len = len;
    slot->cred_verified = 1;
    return POPOPX_OK;
}

static int slot_arm(popopx *h, popopx_peer_slot *slot, uint64_t node_id,
                    int role)
{
    int rc;

    popopx_session_wipe(&slot->session);
    memset(slot, 0, sizeof(*slot));
    slot->node_id = node_id;
    slot->role = (uint8_t)role;
    slot->state = SLOT_HS;
    if (h->own_cred_len) {
        memcpy(slot->own_cred, h->own_cred, h->own_cred_len);
        slot->own_cred_len = h->own_cred_len;
    }
    if (h->identity_provider)
        rc = popopx_session_init_provider(
            &slot->session,
            role == POPOPX_ROLE_INITIATOR ? POPOPX_ROLE_INITIATOR
                                          : POPOPX_ROLE_RESPONDER,
            h->identity_provider, NULL);
    else
        rc = popopx_session_init(&slot->session,
                                 role == POPOPX_ROLE_INITIATOR
                                     ? POPOPX_ROLE_INITIATOR
                                     : POPOPX_ROLE_RESPONDER,
                                 &h->identity);
    if (rc != POPOPX_OK) {
        slot->state = SLOT_FREE;
        return rc;
    }
    if (h->session_timeout_ms && h->time_ms)
        popopx_session_set_timeout(&slot->session, h->session_timeout_ms,
                                   (uint64_t)h->time_ms(h->time_ms_ctx));
    if (popopx_router_route_add(&h->router, node_id, h->link, 1) !=
        POPOPX_OK) {
        popopx_session_wipe(&slot->session);
        slot->state = SLOT_FREE;
        return POPOPX_ERR_FULL;
    }
    return POPOPX_OK;
}

static popopx_peer_slot *slot_alloc(popopx *h, uint64_t node_id, int role)
{
    size_t i;

    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        popopx_peer_slot *slot = &h->peers[i];

        if (slot->state != SLOT_FREE && slot->state != SLOT_FAILED)
            continue;
        if (slot_arm(h, slot, node_id, role) != POPOPX_OK)
            return NULL;
        return slot;
    }
    return NULL;
}

static int subscription_match(const popopx *h, const uint8_t *topic,
                              size_t len)
{
    size_t i;

    for (i = 0; i < POPOPX_MAX_SUBSCRIPTIONS; i++) {
        if (h->subs[i].used && h->subs[i].len == len &&
            memcmp(h->subs[i].topic, topic, len) == 0)
            return 1;
    }
    return 0;
}

static void handle_data(popopx *h, popopx_peer_slot *slot,
                        const popopx_d2d_frame *f, const uint8_t *frame)
{
    uint8_t aad[PECS_D2D_HEADER_SIZE];
    size_t pt_len = 0;
    uint8_t topic_len;
    int rc;

    if (!(f->flags & PECS_FRAME_FLAG_ENCRYPTED))
        return;
    memcpy(aad, frame, PECS_D2D_HEADER_SIZE);
    aad[5] = 0;
    rc = popopx_session_open(&slot->session, f->seq, aad, sizeof(aad),
                             f->payload, f->payload_len, h->rx_plain,
                             sizeof(h->rx_plain), &pt_len);
    if (rc != POPOPX_OK) {
        if (rc == POPOPX_ERR_AUTH || rc == POPOPX_ERR_STATE)
            slot_fail(h, slot);
        return;
    }
    if (pt_len < 1)
        return;
    topic_len = h->rx_plain[0];
    if (topic_len == 0 || topic_len > PECS_TOPIC_MAX ||
        1u + topic_len > pt_len)
        return;
    if (!subscription_match(h, h->rx_plain + 1, topic_len))
        return;
    memcpy(h->msg_buf, h->rx_plain, pt_len);
    h->msg_len = pt_len;
    push_pending(h, POPOPX_EVENT_MESSAGE, (size_t)(slot - h->peers));
}

static void send_rekey_reply(popopx *h, popopx_peer_slot *slot,
                             uint64_t reply_seq, const uint8_t *ct,
                             size_t ct_len)
{
    if (send_control_ex(h, slot->node_id, POPOPX_CTRL_REKEY,
                        PECS_FRAME_FLAG_REKEY, reply_seq, ct,
                        ct_len) != POPOPX_OK) {
        popopx_session_rekey_abort(&slot->session);
        return;
    }
    (void)popopx_session_rekey_commit(&slot->session);
}

static void handle_rekey_frame(popopx *h, popopx_peer_slot *slot,
                               const popopx_d2d_frame *f, const uint8_t *frame)
{
    uint8_t aad[PECS_D2D_HEADER_SIZE];
    size_t body_len;
    int rc;

    if (!slot || slot->state != SLOT_ACTIVE || !f->payload ||
        f->payload_len < 1)
        return;
    body_len = (size_t)f->payload_len - 1;
    memcpy(aad, frame, PECS_D2D_HEADER_SIZE);
    aad[5] = 0;

    if (slot->role == POPOPX_ROLE_RESPONDER &&
        body_len == 32 + PECS_AEAD_TAG_LEN) {
        uint8_t ct[64 + PECS_AEAD_TAG_LEN];
        uint8_t reply_aad[PECS_D2D_HEADER_SIZE];
        popopx_d2d_frame rf;
        uint64_t reply_seq = 0;
        size_t ct_len = 0;

        /* The reply header cannot echo the start header, so build it from
         * the next tx sequence before sealing. */
        memset(&rf, 0, sizeof(rf));
        rf.type = PECS_FRAME_CONTROL;
        rf.flags = PECS_FRAME_FLAG_REKEY;
        rf.ttl = PECS_MAX_TTL;
        rf.src = h->router.self_id;
        rf.dst = slot->node_id;
        rf.seq = popopx_session_next_tx_seq(&slot->session);
        rf.payload_len = (uint16_t)(1 + 64 + PECS_AEAD_TAG_LEN);
        if (popopx_d2d_header_write(reply_aad, &rf) != PECS_D2D_HEADER_SIZE)
            return;
        reply_aad[5] = 0;

        rc = popopx_session_rekey_respond(&slot->session, f->seq, aad,
                                          sizeof(aad), reply_aad,
                                          sizeof(reply_aad), f->payload + 1,
                                          body_len, ct, sizeof(ct), &ct_len,
                                          &reply_seq);
        if (rc != POPOPX_OK) {
            if (rc == POPOPX_ERR_AUTH || rc == POPOPX_ERR_CRYPTO)
                slot_fail(h, slot);
            return;
        }
        send_rekey_reply(h, slot, reply_seq, ct, ct_len);
    } else if (slot->role == POPOPX_ROLE_INITIATOR &&
               body_len == 64 + PECS_AEAD_TAG_LEN) {
        rc = popopx_session_rekey_finish(&slot->session, f->seq, aad,
                                         sizeof(aad), f->payload + 1,
                                         body_len);
        if (rc == POPOPX_ERR_AUTH || rc == POPOPX_ERR_CRYPTO)
            slot_fail(h, slot);
    }
}

static void handle_frame(popopx *h, const uint8_t *frame, size_t len)
{
    popopx_d2d_frame f;
    popopx_peer_slot *slot;

    if (popopx_d2d_parse(&f, frame, len) != POPOPX_OK)
        return;
    slot = slot_by_node(h, f.src);

    if (f.type == PECS_FRAME_CONTROL) {
        if (f.payload_len < 1)
            return;
        if (f.payload[0] == POPOPX_CTRL_REKEY) {
            handle_rekey_frame(h, slot, &f, frame);
            return;
        }
        if (f.payload[0] == POPOPX_CTRL_HANDSHAKE) {
            size_t plen = 0;
            int rc;

            if (!slot)
                slot = slot_alloc(h, f.src, POPOPX_ROLE_RESPONDER);
            if (!slot || slot->state != SLOT_HS)
                return;
            rc = popopx_session_read(&slot->session, f.payload + 1,
                                     f.payload_len - 1, NULL, 0, &plen);
            if (rc != POPOPX_OK) {
                if (rc != POPOPX_ERR_WAIT && rc != POPOPX_ERR_STATE)
                    slot_fail(h, slot);
                return;
            }
            if (popopx_session_established(&slot->session))
                on_established(h, slot);
            else
                drive_slot(h, slot);
        } else if (f.payload[0] == POPOPX_CTRL_CREDENTIAL) {
            if (!slot || !popopx_session_established(&slot->session) ||
                slot->cred_verified)
                return;
            if (verify_peer_cred(h, slot, f.payload + 1,
                                 f.payload_len - 1) != POPOPX_OK) {
                slot_fail(h, slot);
                return;
            }
            maybe_activate(h, slot);
        }
        return;
    }

    if (f.type != PECS_FRAME_DATA || !slot || slot->state != SLOT_ACTIVE)
        return;
    handle_data(h, slot, &f, frame);
}

static void fill_pending_event(popopx *h, popopx_event *ev)
{
    size_t tail = h->pending_head;
    popopx_peer_slot *slot = &h->peers[h->pending[tail].slot];

    ev->type = (popopx_event_type)h->pending[tail].type;
    ev->peer = slot->node_id;
    memcpy(ev->peer_pub, slot->ed_pub, sizeof(ev->peer_pub));
    if (ev->type == POPOPX_EVENT_MESSAGE) {
        size_t topic_len = h->msg_buf[0];

        ev->topic_len = topic_len;
        memcpy(ev->topic, h->msg_buf + 1, topic_len);
        ev->topic[topic_len] = '\0';
        ev->payload = h->msg_buf + 1 + topic_len;
        ev->payload_len = h->msg_len - 1 - topic_len;
    }
    h->pending_head = (h->pending_head + 1) %
                      (sizeof(h->pending) / sizeof(h->pending[0]));
    h->pending_count--;
}

int popopx_init(popopx *h, const popopx_config *cfg)
{
    int rc;

    if (!h || !cfg || !cfg->identity || cfg->link >= PECS_MAX_LINKS)
        return POPOPX_ERR_ARG;
    if (cfg->session_timeout_ms && !cfg->time_ms)
        return POPOPX_ERR_TIME;
    memset(h, 0, sizeof(*h));
    h->identity = *cfg->identity;
    /* Strategy 2: the local device identity must itself be eligible. */
    if (popopx_ed25519_public_key_eligible(h->identity.pub,
                                           PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    h->transport = cfg->transport;
    h->storage = cfg->storage;
    h->policy_caps = cfg->policy_caps;
    h->crl_max_age_s = cfg->crl_max_age_s;
    h->fail_closed = cfg->fail_closed;
    h->link = cfg->link;
    h->time = cfg->time;
    h->time_ctx = cfg->time_ctx;
    h->session_timeout_ms = cfg->session_timeout_ms;
    h->time_ms = cfg->time_ms;
    h->time_ms_ctx = cfg->time_ms_ctx;
    if (cfg->trust_anchor) {
        memcpy(h->anchor, cfg->trust_anchor, sizeof(h->anchor));
        h->have_anchor = 1;
    }
    if (cfg->signer) {
        uint8_t signer_pub[PECS_ED25519_PUB_LEN];

        if (!cfg->signer->pubkey || !cfg->signer->sign)
            return POPOPX_ERR_ARG;
        h->signer = cfg->signer;
        rc = h->signer->pubkey(h->signer->ctx, signer_pub);
        if (rc != POPOPX_OK)
            return rc;
        if (!popopx_ct_compare(signer_pub, h->identity.pub,
                               PECS_ED25519_PUB_LEN))
            return POPOPX_ERR_BINDING;
    } else {
        popopx_signer_software(&h->soft_signer, &h->identity);
        h->signer = &h->soft_signer;
    }
    if (cfg->identity_provider) {
        uint8_t provider_pub[PECS_ED25519_PUB_LEN];

        if (cfg->identity_provider->abi_version !=
                POPOPX_IDENTITY_PROVIDER_ABI ||
            !cfg->identity_provider->public_key ||
            !cfg->identity_provider->sign || !cfg->identity_provider->dh)
            return POPOPX_ERR_ARG;
        h->identity_provider = cfg->identity_provider;
        rc = h->identity_provider->public_key(h->identity_provider->ctx,
                                              provider_pub);
        if (rc != POPOPX_OK)
            return rc;
        if (!popopx_ct_compare(provider_pub, h->identity.pub,
                               PECS_ED25519_PUB_LEN))
            return POPOPX_ERR_BINDING;
    }

    popopx_router_init(&h->router, popopx_node_id(h->identity.pub));
    if (h->transport) {
        rc = popopx_router_link_set(&h->router, h->link, hl_link_send, h);
        if (rc != POPOPX_OK)
            return rc;
    }
    /* Adverts are always signed by the node identity; only an anchor-pinned
     * issuer gets its adverts promoted to TRUSTED routes. */
    if (h->have_anchor)
        (void)popopx_router_set_advert_issuer(&h->router, h->anchor);
    rc = popopx_router_set_advert_signer(&h->router, h->signer);
    if (rc != POPOPX_OK)
        return rc;

    if (h->storage && h->have_anchor) {
        int valid = 0;

        rc = popopx_crl_load(h->storage, h->anchor, h->crl_max_age_s,
                             now_of(h), h->fail_closed, &h->crl, &valid);
        if (rc != POPOPX_OK)
            return rc;
        h->crl_valid = valid;
    } else if (h->fail_closed) {
        return POPOPX_ERR_NOTFOUND;
    }

    /* Adopt the persisted credential only after the CRL is loaded so the
     * unified gate (anchor, subject, window, revocation) vouches for it. */
    if (h->storage && h->storage->read && h->have_anchor) {
        size_t len = 0;

        if (h->storage->read(h->storage->ctx, PECS_STORE_KEY_PAIR,
                             h->own_cred, sizeof(h->own_cred),
                             &len) == POPOPX_OK &&
            len > 0 && len <= sizeof(h->own_cred) &&
            popopx_authorization_check(h, h->own_cred, len,
                                       h->identity.pub) == POPOPX_OK)
            h->own_cred_len = len;
    }

    popopx_pairing_init_store(&h->pairing, h->storage);
    return POPOPX_OK;
}

int popopx_connect(popopx *h, const uint8_t peer_pub[32],
                   const uint8_t *cred_buf, size_t cred_len)
{
    popopx_peer_slot *slot;
    uint64_t node_id;
    int rc;

    if (!h || !peer_pub || (cred_len && !cred_buf))
        return POPOPX_ERR_ARG;
    /* Strategy 2: adopt only eligible peer identities. */
    if (popopx_ed25519_public_key_eligible(peer_pub, PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    node_id = popopx_node_id(peer_pub);
    slot = slot_by_node(h, node_id);
    if (slot && slot->state == SLOT_ACTIVE)
        return POPOPX_OK;
    if (slot && slot->state == SLOT_FAILED) {
        /* Re-arm the failed slot so the application can retry; the peer
         * otherwise stays unusable until the device reboots. */
        rc = slot_arm(h, slot, node_id, POPOPX_ROLE_INITIATOR);
        if (rc != POPOPX_OK)
            return rc;
    }
    if (!slot) {
        slot = slot_alloc(h, node_id, POPOPX_ROLE_INITIATOR);
        if (!slot)
            return POPOPX_ERR_FULL;
    }
    if (slot->state == SLOT_HS && slot->role == POPOPX_ROLE_RESPONDER)
        return POPOPX_ERR_STATE;
    memcpy(slot->ed_pub, peer_pub, PECS_ED25519_PUB_LEN);
    if (cred_buf) {
        rc = popopx_authorization_check(h, cred_buf, cred_len,
                                        h->identity.pub);
        if (rc != POPOPX_OK)
            return rc;
        memcpy(slot->own_cred, cred_buf, cred_len);
        slot->own_cred_len = cred_len;
    } else if (h->own_cred_len) {
        memcpy(slot->own_cred, h->own_cred, h->own_cred_len);
        slot->own_cred_len = h->own_cred_len;
    }
    drive_slot(h, slot);
    if (slot->state == SLOT_FAILED)
        return POPOPX_ERR_STATE;
    return POPOPX_OK;
}

int popopx_publish(popopx *h, const char *topic, const void *payload,
                   size_t payload_len)
{
    size_t topic_len, pt_len, i;
    int first_rc = POPOPX_OK;

    if (!h || !topic || (payload_len && !payload))
        return POPOPX_ERR_ARG;
    topic_len = strlen(topic);
    if (topic_len == 0 || topic_len > PECS_TOPIC_MAX)
        return POPOPX_ERR_ARG;
    pt_len = 1 + topic_len + payload_len;
    if (pt_len > sizeof(h->rx_plain) ||
        pt_len + PECS_AEAD_TAG_LEN > PECS_MAX_PAYLOAD)
        return POPOPX_ERR_BUFFER;
    h->rx_plain[0] = (uint8_t)topic_len;
    memcpy(h->rx_plain + 1, topic, topic_len);
    if (payload_len)
        memcpy(h->rx_plain + 1 + topic_len, payload, payload_len);

    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        popopx_peer_slot *slot = &h->peers[i];
        popopx_d2d_frame f;
        uint8_t aad[PECS_D2D_HEADER_SIZE];
        size_t ct_len = 0;
        int rc;

        if (slot->state != SLOT_ACTIVE)
            continue;
        memset(&f, 0, sizeof(f));
        f.type = PECS_FRAME_DATA;
        f.flags = PECS_FRAME_FLAG_ENCRYPTED;
        f.ttl = PECS_MAX_TTL;
        f.src = h->router.self_id;
        f.dst = slot->node_id;
        f.seq = popopx_session_next_tx_seq(&slot->session);
        f.payload_len = (uint16_t)(pt_len + PECS_AEAD_TAG_LEN);
        if (popopx_d2d_header_write(aad, &f) != PECS_D2D_HEADER_SIZE)
            return POPOPX_ERR_ARG;
        aad[5] = 0;
        rc = popopx_session_seal(&slot->session, aad, sizeof(aad),
                                 h->rx_plain, pt_len,
                                 h->tx_scratch + PECS_D2D_HEADER_SIZE,
                                 sizeof(h->tx_scratch) - PECS_D2D_HEADER_SIZE,
                                 &ct_len);
        if (rc == POPOPX_OK) {
            f.payload_len = (uint16_t)ct_len;
            popopx_d2d_header_write(h->tx_scratch, &f);
            rc = popopx_router_handle(&h->router, -1, h->tx_scratch,
                                      PECS_D2D_HEADER_SIZE + ct_len);
        }
        if (rc != POPOPX_OK && first_rc == POPOPX_OK)
            first_rc = rc;
    }
    return first_rc;
}

int popopx_subscribe(popopx *h, const char *topic)
{
    size_t len, i;

    if (!h || !topic)
        return POPOPX_ERR_ARG;
    len = strlen(topic);
    if (len == 0 || len > PECS_TOPIC_MAX)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MAX_SUBSCRIPTIONS; i++) {
        if (h->subs[i].used && h->subs[i].len == len &&
            memcmp(h->subs[i].topic, topic, len) == 0)
            return POPOPX_OK;
    }
    for (i = 0; i < POPOPX_MAX_SUBSCRIPTIONS; i++) {
        if (h->subs[i].used)
            continue;
        h->subs[i].used = 1;
        h->subs[i].len = (uint8_t)len;
        memcpy(h->subs[i].topic, topic, len);
        return POPOPX_OK;
    }
    return POPOPX_ERR_FULL;
}

/* Slot deadlines and route maintenance must run even when no frame arrives,
 * so they live at poll entry instead of the frame path. */
static void housekeeping(popopx *h)
{
    uint64_t now_ms;
    size_t i;

    if (!h->time_ms)
        return;
    now_ms = (uint64_t)h->time_ms(h->time_ms_ctx);
    (void)popopx_router_tick(&h->router, now_ms);
    if (h->session_timeout_ms) {
        for (i = 0; i < POPOPX_MAX_PEERS; i++) {
            popopx_peer_slot *slot = &h->peers[i];

            if (slot->state == SLOT_FREE || slot->state == SLOT_FAILED)
                continue;
            if (popopx_session_tick(&slot->session, now_ms) != POPOPX_OK)
                slot_fail(h, slot);
        }
    }
    if (h->router.n_links >= 2)
        (void)popopx_router_advertise(&h->router, now_ms);
}

int popopx_poll(popopx *h, popopx_event *ev)
{
    if (!h || !ev)
        return POPOPX_ERR_ARG;
    housekeeping(h);
    memset(ev, 0, sizeof(*ev));
    ev->type = POPOPX_EVENT_NONE;
    for (;;) {
        size_t len = 0;
        int rc;

        if (h->pending_count > 0) {
            fill_pending_event(h, ev);
            return POPOPX_OK;
        }
        rc = popopx_router_poll(&h->router, h->frame_buf,
                                sizeof(h->frame_buf), &len);
        if (rc == POPOPX_ERR_EMPTY)
            return POPOPX_OK;
        if (rc != POPOPX_OK)
            return rc;
        handle_frame(h, h->frame_buf, len);
    }
}

int popopx_transport_receive(popopx *h, uint8_t link, const uint8_t *frame,
                             size_t len)
{
    if (!h || !frame)
        return POPOPX_ERR_ARG;
    return popopx_router_handle(&h->router, (int)link, frame, len);
}

int popopx_pair(popopx *h, const popopx_pair_bearer *bearer,
                uint32_t timeout_ms)
{
    char uri[PECS_PAIR_URI_MAX];
    popopx_credential cred;
    uint8_t cred_buf[PECS_CRED_MAX_SIZE];
    size_t cred_len = 0;
    int64_t now;
    int rc;

    if (!h || !bearer || !bearer->publish || !bearer->receive)
        return POPOPX_ERR_ARG;
    if (!h->have_anchor || !h->signer)
        return POPOPX_ERR_STATE;
    now = now_of(h);
    popopx_pairing_init_store(&h->pairing, h->storage);
    rc = popopx_pairing_begin(&h->pairing, h->signer, NULL, now,
                              now ? now + 86400 : 0, uri, sizeof(uri));
    if (rc != POPOPX_OK)
        return rc;
    rc = bearer->publish(bearer->ctx, uri);
    if (rc != POPOPX_OK) {
        popopx_pairing_fail(&h->pairing);
        return rc;
    }
    rc = bearer->receive(bearer->ctx, uri, sizeof(uri), timeout_ms);
    if (rc != POPOPX_OK) {
        popopx_pairing_fail(&h->pairing);
        return rc;
    }
    rc = popopx_pair_cred_from_uri(&cred, uri);
    if (rc == POPOPX_OK)
        rc = popopx_credential_encode(&cred, cred_buf, sizeof(cred_buf),
                                      &cred_len);
    if (rc == POPOPX_OK)
        rc = popopx_pairing_complete(&h->pairing, h->anchor, cred_buf,
                                     cred_len, now);
    if (rc != POPOPX_OK)
        return rc;
    memcpy(h->own_cred, cred_buf, cred_len);
    h->own_cred_len = cred_len;
    if (h->storage && h->storage->write)
        return h->storage->write(h->storage->ctx, PECS_STORE_KEY_PAIR,
                                 cred_buf, cred_len);
    return POPOPX_OK;
}

int popopx_peer_state(popopx *h, const uint8_t peer_pub[32])
{
    popopx_peer_slot *slot;

    if (!h || !peer_pub)
        return POPOPX_ERR_ARG;
    slot = slot_by_node(h, popopx_node_id(peer_pub));
    if (!slot)
        return POPOPX_PEER_FREE;
    switch (slot->state) {
    case SLOT_HS:
        return POPOPX_PEER_HANDSHAKE;
    case SLOT_WAIT_CRED:
        return POPOPX_PEER_WAIT_CRED;
    case SLOT_ACTIVE:
        return POPOPX_PEER_ACTIVE;
    case SLOT_FAILED:
        return POPOPX_PEER_FAILED;
    default:
        return POPOPX_PEER_FREE;
    }
}

int popopx_rekey(popopx *h)
{
    size_t i;
    int started = 0;
    int first_rc = POPOPX_ERR_NOTFOUND;

    if (!h)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        popopx_peer_slot *slot = &h->peers[i];
        uint8_t aad[PECS_D2D_HEADER_SIZE];
        popopx_d2d_frame f;
        uint8_t ct[32 + PECS_AEAD_TAG_LEN];
        size_t ct_len = 0;
        uint64_t seq = 0;
        int rc;

        if (slot->state != SLOT_ACTIVE || slot->role != POPOPX_ROLE_INITIATOR)
            continue;
        memset(&f, 0, sizeof(f));
        f.type = PECS_FRAME_CONTROL;
        f.flags = PECS_FRAME_FLAG_REKEY;
        f.ttl = PECS_MAX_TTL;
        f.src = h->router.self_id;
        f.dst = slot->node_id;
        f.seq = popopx_session_next_tx_seq(&slot->session);
        f.payload_len = (uint16_t)(1 + 32 + PECS_AEAD_TAG_LEN);
        if (popopx_d2d_header_write(aad, &f) != PECS_D2D_HEADER_SIZE)
            return POPOPX_ERR_ARG;
        aad[5] = 0;
        rc = popopx_session_rekey_seal_start(&slot->session, aad, sizeof(aad),
                                             ct, sizeof(ct), &ct_len, &seq);
        if (rc != POPOPX_OK) {
            if (rc == POPOPX_ERR_CRYPTO)
                slot_fail(h, slot);
            if (first_rc == POPOPX_ERR_NOTFOUND)
                first_rc = rc;
            continue;
        }
        if (send_control_ex(h, slot->node_id, POPOPX_CTRL_REKEY,
                            PECS_FRAME_FLAG_REKEY, seq, ct,
                            ct_len) != POPOPX_OK) {
            popopx_session_rekey_abort(&slot->session);
            if (first_rc == POPOPX_ERR_NOTFOUND)
                first_rc = POPOPX_ERR_STATE;
            continue;
        }
        started++;
    }
    return started ? POPOPX_OK : first_rc;
}

int popopx_stats(const popopx *h, popopx_stats_snapshot *out)
{
    size_t i;
    uint32_t active = 0;

    if (!h || !out)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        if (h->peers[i].state == SLOT_ACTIVE)
            active++;
    }
    out->events_posted = h->stat_posted;
    out->events_dropped = h->stat_dropped;
    out->authz_denied = h->stat_authz_denied;
    out->pending = (uint32_t)h->pending_count;
    out->peers_active = active;
    return POPOPX_OK;
}

void popopx_deinit(popopx *h)
{
    if (h)
        popopx_wipe(h, sizeof(*h));
}

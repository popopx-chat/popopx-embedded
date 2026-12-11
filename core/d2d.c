/*
 * PECS v1.0 - D2D frame format and multi-hop router.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

size_t popopx_d2d_header_write(uint8_t hdr[PECS_D2D_HEADER_SIZE],
                               const popopx_d2d_frame *frame)
{
    if (!hdr || !frame || frame->payload_len > PECS_MAX_PAYLOAD)
        return 0;
    hdr[0] = 'P';
    hdr[1] = 'X';
    hdr[2] = (uint8_t)PECS_VERSION_MAJOR;
    hdr[3] = frame->type;
    hdr[4] = frame->flags;
    hdr[5] = frame->ttl;
    hdr[6] = 0;
    hdr[7] = 0;
    px_st64le(hdr + 8, frame->src);
    px_st64le(hdr + 16, frame->dst);
    px_st64le(hdr + 24, frame->seq);
    px_st16le(hdr + 32, frame->payload_len);
    return PECS_D2D_HEADER_SIZE;
}

int popopx_d2d_parse(popopx_d2d_frame *frame, const uint8_t *buf, size_t len)
{
    uint16_t plen;

    if (!frame || !buf)
        return POPOPX_ERR_ARG;
    if (len < PECS_D2D_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    if (buf[0] != 'P' || buf[1] != 'X' ||
        buf[2] != (uint8_t)PECS_VERSION_MAJOR)
        return POPOPX_ERR_ARG;
    if (buf[3] != PECS_FRAME_DATA && buf[3] != PECS_FRAME_CONTROL)
        return POPOPX_ERR_ARG;
    plen = px_ld16le(buf + 32);
    if ((size_t)plen != len - PECS_D2D_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    if (plen > PECS_MAX_PAYLOAD)
        return POPOPX_ERR_ARG;

    frame->type = buf[3];
    frame->flags = buf[4];
    frame->ttl = buf[5];
    frame->src = px_ld64le(buf + 8);
    frame->dst = px_ld64le(buf + 16);
    frame->seq = px_ld64le(buf + 24);
    frame->payload_len = plen;
    frame->payload = buf + PECS_D2D_HEADER_SIZE;
    return POPOPX_OK;
}

void popopx_router_init(popopx_router *r, uint64_t self_id)
{
    if (!r)
        return;
    memset(r, 0, sizeof(*r));
    r->self_id = self_id;
    r->overflow_policy = (uint8_t)PECS_QUEUE_OVERFLOW_POLICY;
    popopx_pktring_init(&r->rx, r->rx_store, sizeof(r->rx_store));
}

int popopx_router_link_set(popopx_router *r, uint8_t link,
                           popopx_link_send send, void *ctx)
{
    if (!r || link >= PECS_MAX_LINKS)
        return POPOPX_ERR_ARG;
    if (!r->links[link] && send)
        r->n_links++;
    else if (r->links[link] && !send && r->n_links)
        r->n_links--;
    r->links[link] = send;
    r->link_ctx[link] = ctx;
    return POPOPX_OK;
}

int popopx_router_route_add(popopx_router *r, uint64_t dst, uint8_t link,
                            uint8_t metric)
{
    int i, free_slot = -1;

    if (!r || link >= PECS_MAX_LINKS || dst == PECS_NODE_BROADCAST)
        return POPOPX_ERR_ARG;
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        if (!r->routes[i].used) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (r->routes[i].dst == dst) {
            if (metric < r->routes[i].metric) {
                r->routes[i].link = link;
                r->routes[i].metric = metric;
            }
            return POPOPX_OK;
        }
    }
    if (free_slot < 0)
        return POPOPX_ERR_FULL;
    r->routes[free_slot].dst = dst;
    r->routes[free_slot].link = link;
    r->routes[free_slot].metric = metric;
    r->routes[free_slot].kind = PECS_ROUTE_KIND_STATIC;
    r->routes[free_slot].used = 1;
    return POPOPX_OK;
}

int popopx_router_route_del(popopx_router *r, uint64_t dst)
{
    int i;

    if (!r)
        return POPOPX_ERR_ARG;
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        if (r->routes[i].used && r->routes[i].dst == dst) {
            r->routes[i].used = 0;
            return POPOPX_OK;
        }
    }
    return POPOPX_ERR_NOTFOUND;
}

const popopx_route *popopx_router_route_find(const popopx_router *r,
                                             uint64_t dst)
{
    int i;

    if (!r)
        return NULL;
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        if (r->routes[i].used && r->routes[i].dst == dst)
            return &r->routes[i];
    }
    return NULL;
}

/* Sliding (src, seq) duplicate filter for broadcast frames. Check-and-insert;
 * a hit means "already handled". */
static int dedup_seen(popopx_router *r, uint64_t src, uint64_t seq)
{
    int i;

    for (i = 0; i < PECS_BCAST_DEDUP_SLOTS; i++) {
        if (r->dedup[i].used && r->dedup[i].src == src &&
            r->dedup[i].seq == seq)
            return 1;
    }
    r->dedup[r->dedup_next].src = src;
    r->dedup[r->dedup_next].seq = seq;
    r->dedup[r->dedup_next].used = 1;
    r->dedup_next = (uint8_t)((r->dedup_next + 1) % PECS_BCAST_DEDUP_SLOTS);
    return 0;
}

static int router_queue(popopx_router *r, const uint8_t *frame, size_t len)
{
    int rc = popopx_pktring_push(&r->rx, frame, len);

    if (rc == POPOPX_ERR_FULL &&
        r->overflow_policy == PECS_QUEUE_DROP_OLDEST) {
        if (popopx_pktring_drop_oldest(&r->rx)) {
            r->stats.dropped_full++;
            rc = popopx_pktring_push(&r->rx, frame, len);
        }
    }
    if (rc == POPOPX_ERR_FULL)
        r->stats.dropped_full++;
    return rc;
}

#if PECS_ADVERT_V2_ENABLED
/* Canonical message a v2 advert signs: label(32, zero padded) || 0x52 ||
 * 0x02 || count || dst ids (8B LE each) || origin key. Metrics live outside
 * the signed region so every relay can bump them without invalidating the
 * frame for downstream verifiers. */
static size_t advert_signed_message(uint8_t *msg, uint8_t count,
                                    const uint8_t *payload,
                                    const uint8_t *origin)
{
    size_t len = PECS_ADVERT_SIGN_LABEL_SIZE;
    size_t i;

    memset(msg, 0, PECS_ADVERT_SIGN_LABEL_SIZE);
    memcpy(msg, PECS_ADVERT_SIGN_LABEL,
           sizeof(PECS_ADVERT_SIGN_LABEL) - 1);
    msg[len++] = (uint8_t)PECS_CTRL_ROUTE_ADVERTISE;
    msg[len++] = (uint8_t)PECS_ADVERT_VERSION_SIGNED;
    msg[len++] = count;
    for (i = 0; i < count; i++) {
        const uint8_t *e = payload + PECS_ADVERT_HEADER_SIZE +
                           i * PECS_ADVERT_ENTRY_SIZE;

        px_st64le(msg + len + 8 * i, px_ld64le(e));
    }
    len += 8 * (size_t)count;
    memcpy(msg + len, origin, PECS_ED25519_PUB_LEN);
    return len + PECS_ED25519_PUB_LEN;
}
#endif

/* Apply one advert entry. TRUSTED evidence always supersedes notice-level
 * routes; notice-level adverts never downgrade a TRUSTED route; within one
 * tier the lower metric wins. The winning (or tying) advert refreshes
 * seen_ms so live paths survive popopx_router_tick(). Operator-pinned
 * STATIC routes ignore adverts entirely. */
static void advert_upsert(popopx_router *r, uint64_t dst, uint8_t link,
                          uint8_t metric, uint8_t kind, uint64_t now_ms)
{
    int i, free_slot = -1;

    if (link >= PECS_MAX_LINKS)
        return;
    if (dst == r->self_id || dst == PECS_NODE_BROADCAST || metric == 0xFF)
        return;
    metric = (uint8_t)(metric + 1); /* distance from us, not from origin */
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        popopx_route *rt = &r->routes[i];

        if (!rt->used) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (rt->dst != dst)
            continue;
        if (rt->kind == PECS_ROUTE_KIND_STATIC)
            return;
        if (kind < rt->kind)
            return; /* notice-level evidence cannot downgrade TRUSTED */
        if (kind > rt->kind) {
            rt->kind = kind;
            rt->link = link;
            rt->metric = metric;
            rt->seen_ms = now_ms;
            return;
        }
        if (metric < rt->metric) {
            rt->link = link;
            rt->metric = metric;
            rt->seen_ms = now_ms;
        } else if (metric == rt->metric) {
            rt->seen_ms = now_ms; /* tie still proves liveness */
        }
        return;
    }
    if (free_slot < 0)
        return; /* table full: keep the existing mesh knowledge */
    r->routes[free_slot].dst = dst;
    r->routes[free_slot].link = link;
    r->routes[free_slot].metric = metric;
    r->routes[free_slot].kind = kind;
    r->routes[free_slot].seen_ms = now_ms;
    r->routes[free_slot].used = 1;
}

/* Per-ingress-link advert rate window. A zero clock disables the limit
 * (targets without a monotonic reference cannot run a meaningful window). */
static int advert_rate_ok(popopx_router *r, int in_link, uint64_t now_ms)
{
    if (in_link < 0 || in_link >= PECS_MAX_LINKS || now_ms == 0)
        return 1;
    if (r->adv_rate[in_link].win_start == 0 ||
        now_ms - r->adv_rate[in_link].win_start >=
            (uint64_t)PECS_ADVERT_RATE_WINDOW_MS) {
        r->adv_rate[in_link].win_start = now_ms;
        r->adv_rate[in_link].count = 0;
    }
    if (r->adv_rate[in_link].count >= (uint32_t)PECS_ADVERT_RATE_MAX) {
        r->stats.adverts_rate_limited++;
        return 0;
    }
    r->adv_rate[in_link].count++;
    return 1;
}

/* Learn routes from an advert, then relay it with TTL-1 to every other
 * configured link. Adverts are consumed here, never queued for the app. */
static int handle_advert_at(popopx_router *r, int in_link,
                            const popopx_d2d_frame *f, const uint8_t *frame,
                            size_t len, uint64_t now_ms)
{
    const uint8_t *p = f->payload;
    uint8_t count;
    uint8_t kind = PECS_ROUTE_KIND_ADVERT;
#if PECS_ADVERT_V2_ENABLED
    const uint8_t *origin = NULL;
    const uint8_t *sig = NULL;
#endif
    int i;

    r->stats.adverts_recv++;
    if (f->payload_len < PECS_ADVERT_HEADER_SIZE || p[2] == 0 ||
        (p[1] != PECS_ADVERT_VERSION &&
         p[1] != PECS_ADVERT_VERSION_SIGNED)) {
        r->stats.dropped_malformed++;
        return POPOPX_ERR_ARG;
    }
    count = p[2];
    if (p[1] == PECS_ADVERT_VERSION) {
        if ((size_t)f->payload_len !=
            (size_t)PECS_ADVERT_HEADER_SIZE +
                (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count) {
            r->stats.dropped_malformed++;
            return POPOPX_ERR_ARG;
        }
    } else {
#if PECS_ADVERT_V2_ENABLED
        if (count > PECS_ADVERT_MAX_ENTRIES ||
            (size_t)f->payload_len !=
                (size_t)PECS_ADVERT_HEADER_SIZE +
                    (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count +
                    PECS_ADVERT_TRAILER_SIZE) {
            r->stats.dropped_malformed++;
            return POPOPX_ERR_ARG;
        }
        origin = p + PECS_ADVERT_HEADER_SIZE +
                 (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count;
        sig = origin + PECS_ED25519_PUB_LEN;
#else
        r->stats.dropped_malformed++; /* v2 compiled out */
        return POPOPX_ERR_ARG;
#endif
    }
    if (!advert_rate_ok(r, in_link, now_ms))
        return POPOPX_ERR_WAIT;
#if PECS_ADVERT_V2_ENABLED
    if (origin) {
        uint8_t msg[PECS_ADVERT_SIGNED_MSG_MAX];
        size_t msglen;

        /* Anti-forgery: the frame source must be the claimed origin, and
         * the origin must have signed this exact route list. */
        if (f->src != popopx_node_id(origin)) {
            r->stats.adverts_sig_rejected++;
            return POPOPX_ERR_CREDENTIAL;
        }
        /* Strategy 2: a route origin is a device identity. */
        if (popopx_ed25519_public_key_eligible(origin, PECS_ED25519_PUB_LEN,
                                               NULL) != POPOPX_OK) {
            r->stats.adverts_sig_rejected++;
            return POPOPX_ERR_CREDENTIAL;
        }
        msglen = advert_signed_message(msg, count, p, origin);
        if (popopx_ed25519_verify(origin, msg, msglen, sig) != POPOPX_OK) {
            r->stats.adverts_sig_rejected++;
            return POPOPX_ERR_CREDENTIAL;
        }
        if (r->adv_trusted_set &&
            popopx_ct_compare(origin, r->adv_trusted_ed,
                              PECS_ED25519_PUB_LEN)) {
            kind = PECS_ROUTE_KIND_TRUSTED;
            r->stats.adverts_trusted++;
        }
    }
#endif
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + PECS_ADVERT_HEADER_SIZE +
                           (size_t)i * PECS_ADVERT_ENTRY_SIZE;

        advert_upsert(r, px_ld64le(e), (uint8_t)in_link, e[8], kind, now_ms);
    }
    if (f->ttl == 0) {
        r->stats.dropped_ttl++;
        return POPOPX_OK;
    }
    if (len > PECS_MAX_FRAME_SIZE)
        return POPOPX_ERR_BUFFER;
    {
        uint8_t buf[PECS_MAX_FRAME_SIZE];
        uint8_t *entries =
            buf + PECS_D2D_HEADER_SIZE + PECS_ADVERT_HEADER_SIZE;

        memcpy(buf, frame, len);
        buf[5] = (uint8_t)(f->ttl - 1);
        /* Distance-vector relay: every entry costs one more hop from us.
         * The trailer (origin, signature) copied verbatim keeps the frame
         * verifiable downstream. */
        for (i = 0; i < count; i++) {
            uint8_t *metric = entries + (size_t)i * PECS_ADVERT_ENTRY_SIZE + 8;

            if (*metric != 0xFF)
                *metric = (uint8_t)(*metric + 1);
        }
        for (i = 0; i < PECS_MAX_LINKS; i++) {
            if (i == in_link || !r->links[i])
                continue;
            if (r->links[i](r->link_ctx[i], buf, len) == 0)
                r->stats.adverts_relayed++;
            else
                r->stats.dropped_full++;
        }
    }
    return POPOPX_OK;
}

/* Flood a broadcast to every link except the ingress one. The caller has
 * already deduplicated ingress copies; local injection starts the flood. */
static void flood_broadcast(popopx_router *r, int in_link,
                            const popopx_d2d_frame *f, const uint8_t *frame,
                            size_t len)
{
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    int i;

    if (f->ttl == 0) {
        r->stats.dropped_ttl++;
        return;
    }
    if (len > sizeof(buf))
        return;
    memcpy(buf, frame, len);
    if (in_link >= 0)
        buf[5] = (uint8_t)(f->ttl - 1);
    for (i = 0; i < PECS_MAX_LINKS; i++) {
        if (i == in_link || !r->links[i])
            continue;
        if (r->links[i](r->link_ctx[i], buf, len) == 0)
            r->stats.forwarded++;
        else
            r->stats.dropped_full++;
    }
}

int popopx_router_handle_at(popopx_router *r, int in_link,
                            const uint8_t *frame, size_t len,
                            uint64_t now_ms)
{
    popopx_d2d_frame f;
    const popopx_route *route;
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    int rc;

    if (!r || !frame)
        return POPOPX_ERR_ARG;
    rc = popopx_d2d_parse(&f, frame, len);
    if (rc != POPOPX_OK) {
        if (in_link >= 0)
            r->stats.dropped_malformed++;
        return rc;
    }
    if (in_link >= 0)
        r->stats.rx_frames++;

    /* Adverts skip the generic (src, seq) filter: two copies of one advert
     * carry different hop metrics and a later copy can be strictly better.
     * Loop control for adverts is the TTL plus best-metric selection. */
    if (f.type == PECS_FRAME_CONTROL && f.payload_len >= 1 &&
        f.payload[0] == PECS_CTRL_ROUTE_ADVERTISE) {
        if (in_link < 0)
            return POPOPX_ERR_ARG;
        if (f.src == r->self_id)
            return POPOPX_OK; /* our own advert came back */
        return handle_advert_at(r, in_link, &f, frame, len, now_ms);
    }
    if (f.dst == PECS_NODE_BROADCAST &&
        dedup_seen(r, f.src, f.seq)) {
        r->stats.dropped_dup++;
        return POPOPX_OK;
    }

    if (f.dst == r->self_id)
        return router_queue(r, frame, len);

    if (f.dst == PECS_NODE_BROADCAST) {
        int qrc = router_queue(r, frame, len);

        flood_broadcast(r, in_link, &f, frame, len);
        return qrc;
    }

    if (f.ttl == 0) {
        r->stats.dropped_ttl++;
        return POPOPX_ERR_TTL;
    }
    route = popopx_router_route_find(r, f.dst);
    if (!route || (in_link >= 0 && route->link == (uint8_t)in_link)) {
        r->stats.dropped_noroute++;
        return POPOPX_ERR_NOTFOUND;
    }
    if (!r->links[route->link]) {
        r->stats.dropped_noroute++;
        return POPOPX_ERR_NOTFOUND;
    }
    if (len > sizeof(buf))
        return POPOPX_ERR_BUFFER;

    memcpy(buf, frame, len);
    /* Local injection starts the hop count; relaying consumes one. */
    if (in_link >= 0)
        buf[5] = (uint8_t)(f.ttl - 1);
    if (r->links[route->link](r->link_ctx[route->link], buf, len) != 0) {
        r->stats.dropped_full++;
        return POPOPX_ERR_FULL;
    }
    r->stats.forwarded++;
    return POPOPX_OK;
}

int popopx_router_handle(popopx_router *r, int in_link, const uint8_t *frame,
                         size_t len)
{
    if (!r)
        return POPOPX_ERR_ARG;
    return popopx_router_handle_at(r, in_link, frame, len, r->now_ms);
}

int popopx_router_tick(popopx_router *r, uint64_t now_ms)
{
    int i;

    if (!r)
        return POPOPX_ERR_ARG;
    if (now_ms == 0)
        return POPOPX_OK;
    r->now_ms = now_ms;
    if (PECS_ROUTE_ADVERTISE_LIFETIME_MS == 0)
        return POPOPX_OK;
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        popopx_route *rt = &r->routes[i];

        if (!rt->used || rt->kind == PECS_ROUTE_KIND_STATIC)
            continue;
        if (rt->seen_ms == 0) {
            rt->seen_ms = now_ms; /* learned before the first tick */
            continue;
        }
        if (now_ms - rt->seen_ms >=
            (uint64_t)PECS_ROUTE_ADVERTISE_LIFETIME_MS) {
            rt->used = 0;
            r->stats.routes_expired++;
        }
    }
    return POPOPX_OK;
}

int popopx_router_set_advert_signer(popopx_router *r,
                                    const popopx_signer *signer)
{
    uint8_t ed[PECS_ED25519_PUB_LEN];
    int rc;

    if (!r)
        return POPOPX_ERR_ARG;
    if (!signer) {
        r->adv_signer = NULL;
        r->adv_signer_set = 0;
        memset(r->adv_signer_ed, 0, sizeof(r->adv_signer_ed));
        return POPOPX_OK;
    }
    if (!signer->pubkey || !signer->sign)
        return POPOPX_ERR_ARG;
    rc = signer->pubkey(signer->ctx, ed);
    if (rc != POPOPX_OK)
        return rc;
    r->adv_signer = signer;
    memcpy(r->adv_signer_ed, ed, sizeof(ed));
    r->adv_signer_set = 1;
    return POPOPX_OK;
}

int popopx_router_set_advert_issuer(popopx_router *r,
                                    const uint8_t ed_pub[PECS_ED25519_PUB_LEN])
{
    if (!r)
        return POPOPX_ERR_ARG;
    if (!ed_pub) {
        r->adv_trusted_set = 0;
        memset(r->adv_trusted_ed, 0, sizeof(r->adv_trusted_ed));
        return POPOPX_OK;
    }
    memcpy(r->adv_trusted_ed, ed_pub, PECS_ED25519_PUB_LEN);
    r->adv_trusted_set = 1;
    return POPOPX_OK;
}

int popopx_router_advertise(popopx_router *r, uint64_t now_ms)
{
    uint8_t payload[PECS_ADVERT_HEADER_SIZE +
                    PECS_ADVERT_ENTRY_SIZE * PECS_ADVERT_MAX_ENTRIES];
    uint8_t count = 0;
    int i;

    if (!r)
        return POPOPX_ERR_ARG;
    if (PECS_ROUTE_ADVERTISE_MS == 0 || r->n_links == 0)
        return POPOPX_ERR_WAIT;
    if (r->last_advert_ms != 0 && r->adv_seq != 0 &&
        now_ms - r->last_advert_ms < (uint64_t)PECS_ROUTE_ADVERTISE_MS)
        return POPOPX_ERR_WAIT;

    payload[0] = (uint8_t)PECS_CTRL_ROUTE_ADVERTISE;
    payload[1] = (uint8_t)PECS_ADVERT_VERSION;
    /* self first (first-hop learning), then every used route */
    {
        uint8_t *e = payload + PECS_ADVERT_HEADER_SIZE;
        px_st64le(e, r->self_id);
        e[8] = 0;
        count++;
    }
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        uint8_t *e;

        if (!r->routes[i].used || r->routes[i].dst == PECS_NODE_BROADCAST)
            continue;
        if (count >= PECS_ADVERT_MAX_ENTRIES)
            break;
        e = payload + PECS_ADVERT_HEADER_SIZE +
            (size_t)count * PECS_ADVERT_ENTRY_SIZE;
        px_st64le(e, r->routes[i].dst);
        e[8] = r->routes[i].metric;
        count++;
    }
    payload[2] = count;

#if PECS_ADVERT_V2_ENABLED
    if (r->adv_signer && r->adv_signer_set) {
        uint8_t msg[PECS_ADVERT_SIGNED_MSG_MAX];
        uint8_t frame[PECS_D2D_HEADER_SIZE + PECS_ADVERT_MAX_PAYLOAD_V2];
        uint8_t *p = frame + PECS_D2D_HEADER_SIZE;
        uint8_t *origin;
        size_t plen = PECS_ADVERT_HEADER_SIZE +
                      (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count +
                      PECS_ADVERT_TRAILER_SIZE;
        size_t msglen;
        popopx_d2d_frame vf;
        int rc;

        p[0] = payload[0];
        p[1] = (uint8_t)PECS_ADVERT_VERSION_SIGNED;
        p[2] = count;
        memcpy(p + PECS_ADVERT_HEADER_SIZE,
               payload + PECS_ADVERT_HEADER_SIZE,
               (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count);
        origin = p + plen - PECS_ADVERT_TRAILER_SIZE;
        memcpy(origin, r->adv_signer_ed, PECS_ED25519_PUB_LEN);
        msglen = advert_signed_message(msg, count, p, origin);
        rc = popopx_signer_sign_checked(r->adv_signer, msg, msglen,
                                        origin + PECS_ED25519_PUB_LEN);
        if (rc != POPOPX_OK)
            return rc; /* a faulty signer must not leak an unsigned frame */
        memset(&vf, 0, sizeof(vf));
        vf.type = PECS_FRAME_CONTROL;
        vf.ttl = PECS_MAX_TTL;
        vf.src = r->self_id;
        vf.dst = PECS_NODE_BROADCAST;
        vf.seq = r->adv_seq++;
        vf.payload_len = (uint16_t)plen;
        if (popopx_d2d_header_write(frame, &vf) != PECS_D2D_HEADER_SIZE)
            return POPOPX_ERR_ARG;
        for (i = 0; i < PECS_MAX_LINKS; i++) {
            if (r->links[i])
                r->links[i](r->link_ctx[i], frame,
                            PECS_D2D_HEADER_SIZE + plen);
        }
    }
#endif
    /* v1 copy: pre-v1.2.1 nodes still learn the routes at notice level. */
    {
        uint8_t frame[PECS_D2D_HEADER_SIZE + PECS_ADVERT_HEADER_SIZE +
                      PECS_ADVERT_ENTRY_SIZE * PECS_ADVERT_MAX_ENTRIES];
        popopx_d2d_frame f;
        size_t plen = PECS_ADVERT_HEADER_SIZE +
                      (size_t)PECS_ADVERT_ENTRY_SIZE * (size_t)count;

        memcpy(frame + PECS_D2D_HEADER_SIZE, payload, plen);
        memset(&f, 0, sizeof(f));
        f.type = PECS_FRAME_CONTROL;
        f.ttl = PECS_MAX_TTL;
        f.src = r->self_id;
        f.dst = PECS_NODE_BROADCAST;
        f.seq = r->adv_seq++;
        f.payload_len = (uint16_t)plen;
        if (popopx_d2d_header_write(frame, &f) != PECS_D2D_HEADER_SIZE)
            return POPOPX_ERR_ARG;
        for (i = 0; i < PECS_MAX_LINKS; i++) {
            if (!r->links[i])
                continue;
            r->links[i](r->link_ctx[i], frame, PECS_D2D_HEADER_SIZE + plen);
        }
    }
    r->last_advert_ms = now_ms;
    r->stats.adverts_sent++;
    return POPOPX_OK;
}

void popopx_router_set_overflow(popopx_router *r, uint8_t policy)
{
    if (!r)
        return;
    r->overflow_policy = policy == PECS_QUEUE_DROP_OLDEST
                             ? PECS_QUEUE_DROP_OLDEST
                             : PECS_QUEUE_DROP_NEWEST;
}

void popopx_router_get_stats(const popopx_router *r, popopx_router_stats *out)
{
    int i;

    if (!out)
        return;
    if (!r) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = r->stats;
    out->routes_used = 0;
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        if (r->routes[i].used)
            out->routes_used++;
    }
}

int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap, size_t *len)
{
    if (!r)
        return POPOPX_ERR_ARG;
    return popopx_pktring_pop(&r->rx, out, cap, len);
}

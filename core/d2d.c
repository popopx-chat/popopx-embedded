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
    popopx_pktring_init(&r->rx, r->rx_store, sizeof(r->rx_store));
}

int popopx_router_link_set(popopx_router *r, uint8_t link,
                           popopx_link_send send, void *ctx)
{
    if (!r || link >= PECS_MAX_LINKS)
        return POPOPX_ERR_ARG;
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

int popopx_router_handle(popopx_router *r, int in_link, const uint8_t *frame,
                         size_t len)
{
    popopx_d2d_frame f;
    const popopx_route *route;
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    int rc;

    if (!r || !frame)
        return POPOPX_ERR_ARG;
    rc = popopx_d2d_parse(&f, frame, len);
    if (rc != POPOPX_OK)
        return rc;

    if (f.dst == r->self_id || f.dst == PECS_NODE_BROADCAST)
        return popopx_pktring_push(&r->rx, frame, len);

    if (f.ttl == 0)
        return POPOPX_ERR_TTL;
    route = popopx_router_route_find(r, f.dst);
    if (!route || (in_link >= 0 && route->link == (uint8_t)in_link))
        return POPOPX_ERR_NOTFOUND;
    if (!r->links[route->link])
        return POPOPX_ERR_NOTFOUND;
    if (len > sizeof(buf))
        return POPOPX_ERR_BUFFER;

    memcpy(buf, frame, len);
    /* Local injection starts the hop count; relaying consumes one. */
    if (in_link >= 0)
        buf[5] = (uint8_t)(f.ttl - 1);
    if (r->links[route->link](r->link_ctx[route->link], buf, len) != 0)
        return POPOPX_ERR_FULL;
    return POPOPX_OK;
}

int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap, size_t *len)
{
    if (!r)
        return POPOPX_ERR_ARG;
    return popopx_pktring_pop(&r->rx, out, cap, len);
}

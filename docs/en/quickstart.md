# Quickstart

The v1.1 SDK adds a high-level handle on top of the v1.0 protocol core: an
application gets an encrypted, credential-authorized pub/sub link without
touching Noise messages, D2D routing tables or credential wire formats.

```c
#include "popopx/popopx.h"
```

`popopx/popopx.h` pulls in `popopx/pecs.h` plus the new v1.1 headers
(`pecs_pairing.h`, `pecs_revocation.h`, `secure_storage.h`, `storage.h`,
`transport.h`). The v1.0 API remains available and unchanged.

## The five calls

| call | purpose |
|------|---------|
| `popopx_init(h, cfg)` | copy the identity, install the transport link, load the persisted credential and CRL |
| `popopx_pair(h, bearer, timeout_ms)` | first boot only: run the pairing exchange and persist the credential |
| `popopx_connect(h, peer_pub, cred, cred_len)` | start a Noise XX session and credential exchange with one peer |
| `popopx_publish(h, topic, payload, len)` | encrypt one topic message for every active peer |
| `popopx_subscribe(h, topic)` | accept messages on one topic (1..32 bytes) |

Two more calls drive and tear down the handle:

- `popopx_poll(h, &ev)` advances handshakes and returns the next queued
  event; inbound frames are injected by the transport adapter through
  `popopx_transport_receive(h, link, frame, len)`.
- `popopx_deinit(h)` wipes the whole handle.

Everything is heap-free and compile-time bounded: `PECS_MAX_PEERS` (4)
session slots, `POPOPX_MAX_SUBSCRIPTIONS` (8) topic filters and a pending
event ring of `PECS_MAX_PEERS + 2` entries.

## Configuration and defaults

`popopx_config` is designed for `memset(&cfg, 0, sizeof(cfg))` followed by
the required fields. The zero-initialised values are meaningful defaults:

| field | zero value | meaning |
|-------|-----------|---------|
| `identity` | required | local Ed25519 identity; copied into the handle |
| `transport` | none | whole-frame link adapter (`send(ctx, link, frame, len)`), optional |
| `storage` | none | persistence adapter for the credential and the CRL |
| `signer` | `NULL` | `NULL` uses the software signer over `identity`; see [Secure storage](secure-storage.md) |
| `trust_anchor` | `NULL` = off | 32-byte issuer public key; without it no peer credential and no pairing is accepted |
| `policy_caps` | 0 (deny all) | second-layer permission mask; set `PECS_CAP_MESSAGE` for pub/sub |
| `crl_max_age_s` | 0 = no gate | local staleness limit for a persisted CRL |
| `fail_closed` | 0 = fail-open | refuse `popopx_init()` unless a valid CRL is loaded |
| `link` | 0 | D2D link index this node uses; must be `< PECS_MAX_LINKS` (4) |
| `time` | `NULL` | unix-seconds callback; `NULL` leaves every timestamp at 0 |

With `time == NULL` every time value is 0: CRL and pairing-offer expiry
policies are disabled (`now_s == 0`), and a credential with
`not_before > 0` is rejected — issue credentials with `not_before = 0` for
RTC-less fleets, exactly as the v1.0 tooling does.

The handle copies `identity` but only stores pointers to `transport`,
`storage` and `signer`; those objects must outlive the `popopx` handle. A
configured `popopx` is several kilobytes (frame buffers, peer slots, the
router RX ring), so keep it static or global on MCUs.

## Events

| event | when |
|-------|------|
| `POPOPX_EVENT_NONE` | nothing queued; `popopx_poll()` returns `POPOPX_OK` |
| `POPOPX_EVENT_PEER_UP` | the Noise session is established **and** the peer credential verified against the anchor and policy |
| `POPOPX_EVENT_PEER_DOWN` | an active session failed (AEAD failure, handshake error) |
| `POPOPX_EVENT_MESSAGE` | a subscribed topic arrived from an active peer |

`popopx_event` carries `peer` (node id), `peer_pub`, `topic`, `topic_len`,
`payload` and `payload_len`. The payload points into the handle and stays
valid only until the next `popopx_poll()` call.

## Topic framing

Application messages are wrapped in a one-byte topic header *inside* the
Noise session:

```
plaintext = topic_len(1) || topic(1..32 bytes) || payload(0..)
```

Data frames keep the frozen v1 wire format (34-byte D2D header, encrypted
flag, header-bound AEAD), so relays, routing table limits and the 34-byte
header contract are untouched. `popopx_publish()` rejects an empty or
longer-than-32-byte topic with `POPOPX_ERR_ARG`, and returns
`POPOPX_ERR_BUFFER` when `1 + topic_len + payload_len + 16` exceeds
`PECS_MAX_PAYLOAD` (990 bytes at defaults). Sessions handshake and exchange
credentials as D2D control frames; only the message path is application
visible.

## Storage keys

The storage adapter is only written on two occasions, under three fixed
keys:

| key | contents | written by |
|-----|----------|-----------|
| `pair` | the credential learned by `popopx_pair()` | pairing |
| `crl` | the signed revocation list | CRL distribution |
| `crl_epoch` | the list epoch, 4 bytes LE | CRL distribution |

At `popopx_init()` the `pair` credential is read and re-verified against
the anchor; a missing, malformed or untrusted value is ignored and
`popopx_connect(h, peer, NULL, 0)` simply has no credential to present until
`popopx_pair()` runs again. The bundled `popopx_memstore` backend holds 4
slots of up to 1024 bytes — enough for one credential plus the CRL pair —
and is described in [Secure storage](secure-storage.md).

## A complete example

Two in-process nodes, one phone authority that anchors both, and a small
in-process frame queue (8 frames per direction) as the transport. It
compiles against the same libraries as the host tests (`libpecs.a` plus
`libpecs_pal_posix.a`), and running it prints two `peer up` lines followed
by `[lamp] on`.

```c
#include <stdio.h>
#include <string.h>

#include "popopx/popopx.h"

#define PIPE_DEPTH 8

typedef struct pipe {
    uint8_t frame[PIPE_DEPTH][PECS_MAX_FRAME_SIZE];
    size_t len[PIPE_DEPTH];
    unsigned head, count;
} pipe;

static int pipe_send(void *ctx, uint8_t link, const uint8_t *frame,
                     size_t len)
{
    pipe *p = (pipe *)ctx;
    unsigned tail;

    (void)link;
    if (len > PECS_MAX_FRAME_SIZE || p->count == PIPE_DEPTH)
        return -1;                      /* full: the handle retries later */
    tail = (p->head + p->count) % PIPE_DEPTH;
    memcpy(p->frame[tail], frame, len);
    p->len[tail] = len;
    p->count++;
    return 0;
}

static void deliver_all(popopx *h, pipe *p)
{
    while (p->count) {
        popopx_transport_receive(h, 0, p->frame[p->head], p->len[p->head]);
        p->head = (p->head + 1) % PIPE_DEPTH;
        p->count--;
    }
}

static void drain(popopx *h)
{
    popopx_event ev;

    while (popopx_poll(h, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        if (ev.type == POPOPX_EVENT_MESSAGE)
            printf("[%s] %.*s\n", ev.topic, (int)ev.payload_len,
                   (const char *)ev.payload);
        else if (ev.type == POPOPX_EVENT_PEER_UP)
            printf("peer up: %016llx\n", (unsigned long long)ev.peer);
    }
}

static size_t issue(const popopx_identity *issuer,
                    const uint8_t subject[32], uint64_t serial,
                    uint8_t *out, size_t cap)
{
    popopx_credential cred;
    size_t len = 0;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject, 32);
    cred.capabilities = PECS_CAP_MESSAGE;
    cred.serial = serial;
    popopx_credential_issue(issuer, &cred, out, cap, &len);
    return len;
}

int main(void)
{
    static popopx a, b;                 /* keep handles off the stack */
    static pipe to_a, to_b;             /* 8 KB each */
    popopx_identity phone, id_a, id_b;
    popopx_memstore store_a, store_b;
    popopx_storage sa, sb;
    popopx_transport tx_a = {pipe_send, NULL}, tx_b = {pipe_send, NULL};
    popopx_config cfg;
    uint8_t seed[32] = {0};
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len, cred_b_len;
    int i;

    popopx_pal_set(popopx_pal_posix());
    seed[0] = 1;                        /* demo only: fixed seeds */
    popopx_identity_from_seed(&phone, seed);
    seed[0] = 2;
    popopx_identity_from_seed(&id_a, seed);
    seed[0] = 3;
    popopx_identity_from_seed(&id_b, seed);

    cred_a_len = issue(&phone, id_a.pub, 1, cred_a, sizeof(cred_a));
    cred_b_len = issue(&phone, id_b.pub, 2, cred_b, sizeof(cred_b));

    popopx_memstore_init(&store_a, &sa);
    popopx_memstore_init(&store_b, &sb);
    tx_a.ctx = &to_b;
    tx_b.ctx = &to_a;
    /* Node B's credential is loaded from storage by popopx_init(). */
    sb.write(sb.ctx, PECS_STORE_KEY_PAIR, cred_b, cred_b_len);

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &id_a;
    cfg.transport = &tx_a;
    cfg.storage = &sa;
    cfg.trust_anchor = phone.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    if (popopx_init(&a, &cfg) != POPOPX_OK)
        return 1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &id_b;
    cfg.transport = &tx_b;
    cfg.storage = &sb;
    cfg.trust_anchor = phone.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    if (popopx_init(&b, &cfg) != POPOPX_OK)
        return 1;

    popopx_subscribe(&b, "lamp");
    popopx_connect(&a, id_b.pub, cred_a, cred_a_len);

    for (i = 0; i < 8; i++) {           /* drive the Noise handshake */
        deliver_all(&b, &to_b);
        deliver_all(&a, &to_a);
        drain(&a);
        drain(&b);
    }

    popopx_publish(&a, "lamp", "on", 2);
    deliver_all(&b, &to_b);
    drain(&b);                          /* prints [lamp] on */

    popopx_deinit(&a);
    popopx_deinit(&b);
    return 0;
}
```

In production the seeds come from the PAL entropy hook (or the
provisioning station), the phone key is the trust anchor pinned at build
time, and the credential is obtained once through
[Pairing](pairing.md) instead of being written by the application.

## What is shipped and what is adapter-only

Shipped in the SDK: the `popopx` handle, the Noise/credential state
machines, topic framing, the RAM storage backend, the software signer and
the host tools.

Adapter-only, i.e. documented contracts the application implements:
transports (`popopx_transport.send()` plus
`popopx_transport_receive()`), persistent storage on real flash, the
pairing bearer (QR screen/camera), and secure-element signing. For BLE
deployments the Mobile Profile v0.3 reference adapters ship in the
ESP32-S3 and nRF52840 examples (`app_ble_mobile.c` in each, spec in
[mobile-profile.md](mobile-profile.md), gated by `CONFIG_APP_BLE_MOBILE`);
they cover the GATT bearer, provisioning pushes and CRL delivery.

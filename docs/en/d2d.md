# D2D frames and routing

## Frame layout

Every frame starts with a 34-byte header:

```
off  size  field
0    1     magic 'P' (0x50)
1    1     magic 'X' (0x58)
2    1     version (1)
3    1     type (1 = DATA, 2 = CONTROL)
4    1     flags (bit0 ENCRYPTED)
5    1     TTL
6    2     reserved
8    8     source node id
16   8     destination node id (all-ones = broadcast)
24   8     sequence number (session transport seq when ENCRYPTED)
32   2     payload length (u16 LE)
34   N     payload (ciphertext || tag when ENCRYPTED)
```

Encrypted payloads follow the header. The session layer authenticates the
header as AEAD associated data with the TTL byte zeroed, so a relay may
decrement TTL without invalidating the tag, but cannot touch any other
field.

## Router

```c
popopx_router r;
popopx_router_init(&r, popopx_node_id(id.pub));
popopx_router_link_set(&r, 0, my_link_send, my_ctx);
popopx_router_route_add(&r, peer_node_id, 0 /* link */, 1 /* metric */);
```

- Links are opaque send callbacks: UART, ESP-NOW, BLE L2CAP, lwIP, ...
- `popopx_router_handle()` consumes a received frame, applies the TTL and
  routing rules, and queues outgoing frames.
- `popopx_router_poll()` drains the transmit queue into link callbacks.
- Split horizon and broadcast delivery are built in; routes are static unless
  the advert API below is used, and advert-derived routes are only ever
  first-hop hints.

## Route advertisements

v1.2 routers can learn first-hop routes from CONTROL frames carrying a
`PECS_CTRL_ROUTE_ADVERTISE` (kind 82) payload:

```
off  size  field
0    1     kind 82 (PECS_CTRL_ROUTE_ADVERTISE)
1    1     version (1)
2    1     entry count (>= 1)
3    9*n   entries: destination u64 LE, metric u8
```

Entry 0 is always the sender itself with metric 0, which is how a neighbour
learns a first-hop route; the remaining entries are that sender's used
routes. `popopx_router_advertise(r, now_ms)` broadcasts one advert on every
configured link with TTL `PECS_MAX_TTL` and a per-router sequence counter. It
is rate-limited by `PECS_ROUTE_ADVERTISE_MS` (default 30000 ms) against
`now_ms` and returns `POPOPX_ERR_WAIT` when the interval has not elapsed,
when adverts are disabled (`PECS_ROUTE_ADVERTISE_MS == 0`) or when the router
has no links. `popopx_poll()` calls it opportunistically once at least two
links are configured.

v1.2.1 adds a signed variant (version 2) that appends a trailer to the same
entry list:

```
off     size  field
0       1     kind 82 (PECS_CTRL_ROUTE_ADVERTISE)
1       1     version (2)
2       1     entry count (1..PECS_MAX_ROUTES + 1)
3       9*n   entries: destination u64 LE, metric u8
3+9*n   32    origin Ed25519 public key
35+9*n  64    Ed25519 signature
```

The signature covers a canonical message — a 32-byte zero-padded
`"POPOPX-PECS-ADVERT-v2"` label, the kind byte `0x52`, the version byte
`0x02`, the entry count, every entry destination in order (u64 LE) and the
origin key — while metric bytes are excluded so relays can bump them with
the TTL. A router with a signer installed
(`popopx_router_set_advert_signer()`) sends the v2 frame first and then a v1
copy with fresh sequence numbers; pre-v1.2.1 nodes learn from the copy at
notice level, upgraded nodes verify the signed frame. The v2 send path is
compiled out when `PECS_MAX_FRAME_SIZE` cannot hold the maximum v2 payload
(`PECS_ADVERT_V2_ENABLED`).

On ingress the router:

- refuses locally injected adverts (`in_link == -1`, `POPOPX_ERR_ARG`) and
  silently drops its own advert coming back;
- validates the exact payload length for the announced version (v1:
  `3 + 9n`; v2: `3 + 9n + 96`, n up to `PECS_MAX_ROUTES + 1`) and counts
  malformed adverts in `dropped_malformed`;
- rate-limits per ingress link: at most `PECS_ADVERT_RATE_MAX` (8) adverts
  are accepted per `PECS_ADVERT_RATE_WINDOW_MS` (1000 ms) before signature
  verification, the excess is counted in `adverts_rate_limited`, and a zero
  clock disables the window;
- for v2, requires the frame source to equal `popopx_node_id(origin)` and a
  valid signature over the canonical message; failures are counted in
  `adverts_sig_rejected` and are neither learned nor relayed;
- learns each entry as `metric + 1` over the ingress link, skipping entries
  for itself, the broadcast id and `0xFF` metrics (unreachable);
- assigns a trust tier (`advert_upsert`): a v2 advert from the issuer pinned
  with `popopx_router_set_advert_issuer()` yields `TRUSTED` routes
  (`adverts_trusted`); everything else yields notice-level `ADVERT` routes.
  Notice-level adverts never override `TRUSTED` routes, a `TRUSTED` advert
  upgrades a notice route, same-tier adverts keep the lower metric, and
  `STATIC` routes from `popopx_router_route_add()` are never displaced;
- never queues the advert for the application;
- relays a copy to every other link with the TTL decremented by one and every
  non-`0xFF` metric incremented by one, so the distance grows per hop; the
  v2 trailer is copied verbatim, which keeps the frame verifiable
  downstream.

Learned routes age: `popopx_router_tick(r, now_ms)` purges non-`STATIC`
routes that have seen no liveness evidence for
`PECS_ROUTE_ADVERTISE_LIFETIME_MS` (default 90000 ms) and counts them in
`routes_expired`; routes learned before the first tick warm up instead of
expiring, and 0 disables aging. The plain `popopx_router_handle()` runs with
the timestamp recorded by the last tick; `popopx_router_handle_at()` takes
an explicit clock.

Adverts deliberately bypass the generic `(src, seq)` broadcast filter below:
two copies of one advert can arrive over different paths and carry different
metrics, and a later copy can be strictly better. Loop control for adverts is
the TTL plus best-metric selection, not duplicate suppression.

**Threat model.** v1 adverts — and v2 adverts whose origin is not the pinned
issuer — remain unauthenticated hints: a neighbour can lie about
reachability, inflate metrics to steer traffic away, deflate them to attract
it, or replay an old advert. A v2 signature ties the claimed route list to
the origin key, so pinning that key with `popopx_router_set_advert_issuer()`
turns its routes into `TRUSTED` facts; metrics still travel unauthenticated
because every relay bumps them, which is why they stay advisory. The other
local mitigations are unchanged: adverts are only accepted from a real
ingress link, relays re-derive metrics instead of trusting a forwarded path,
and the end-to-end session still decides whether a data frame is genuine.
Availability still depends on redundant paths.

## Broadcast deduplication

Broadcast frames (destination `PECS_NODE_BROADCAST`) are deduplicated by a
sliding table of `PECS_BCAST_DEDUP_SLOTS` (16) `(src, seq)` entries, filled
round-robin (entry position is reused, not aged). The check is
check-and-insert before delivery or flooding:

- an ingress copy already in the table is counted as `dropped_dup` and is
  neither delivered nor forwarded again;
- the rule applies to every broadcast, including locally injected ones, so a
  router records its own `(src, seq)` and later drops its own flood when it
  comes back around a loop;
- unicast frames are not deduplicated — the session replay window covers
  those per peer;
- route adverts bypass this table entirely (see above).

The table is bounded, so a flood returning after more than 16 distinct
broadcasts from other sources can still be re-delivered; the TTL bounds the
damage and the table is a de-duplication aid, not a reliability mechanism.

## Queues

- One SPSC ring per router for RX (`PECS_RX_QUEUE_BYTES`, default 8192).
- Packet queue for pending transmissions with bounded depth.
- The rings are lock-free single-producer/single-consumer; use one router
  per CPU boundary or protect with the PAL lock.

## Queue overflow policies

The RX packet queue is bounded by `PECS_RX_QUEUE_BYTES` and drops the newest
frame when full (`PECS_QUEUE_DROP_NEWEST`, the default), which keeps the ring
a strict lock-free single-producer/single-consumer structure.

`popopx_router_set_overflow(r, PECS_QUEUE_DROP_OLDEST)` instead evicts the
oldest queued frame to admit the new one. That mutates the ring from the
producer side, so it **weakens the strict SPSC contract** and is only valid
under the router's documented single-threaded contract (one thread calling
`handle`, `poll` and `advertise`). Do not combine it with a concurrent
consumer. Any other policy value falls back to `PECS_QUEUE_DROP_NEWEST`;
drops are counted in `dropped_full`.

## Link framing is yours

PECS defines the D2D frame, not the byte stream. The ESP32 example uses a
u16 LE length prefix on UART1:

```
u16 LE length | complete PECS frame
```

A relay forwarding a frame does not parse the payload; it only rewrites TTL,
recomputes the header authentication as specified, and sends it on.

## Choosing links and TTL

- Initial TTL is application policy; `PECS_MAX_TTL` (16) is the recommended
  ceiling.
- A frame with TTL 0 is dropped and reported as `POPOPX_ERR_TTL`.
- Broadcast destinations use the reserved broadcast id; every link receives
  one copy, and loops are prevented by the TTL, the source id and the
  broadcast dedup table.
- A locally injected frame starts its hop budget unchanged; only a relay
  decrements the TTL.

## Router statistics

`popopx_router_get_stats(r, &st)` snapshots the cumulative counters:

| field | meaning |
|-------|---------|
| `routes_used` | computed at snapshot time: occupied route slots |
| `rx_frames` | frames parsed from a real ingress link |
| `forwarded` | successful forwards: one per unicast relay, one per link a broadcast was flooded to |
| `dropped_ttl` | frames dropped with TTL 0 |
| `dropped_noroute` | no route, or the route points back at the ingress link |
| `dropped_full` | queue overflow, or a link send callback failed |
| `dropped_dup` | broadcast duplicates caught by the dedup table |
| `dropped_malformed` | parse failures and malformed adverts |
| `adverts_sent` | adverts originated |
| `adverts_recv` | adverts received on a link (malformed ones included) |
| `adverts_relayed` | successful advert sends to other links |
| `adverts_rate_limited` | adverts dropped by the per-link window (v1.2.1) |
| `adverts_sig_rejected` | v2 source mismatch or bad signature (v1.2.1) |
| `adverts_trusted` | v2 adverts signed by the pinned issuer (v1.2.1) |
| `routes_expired` | routes purged by `popopx_router_tick()` (v1.2.1) |

Counters are cumulative since `popopx_router_init()`; passing a NULL router
zeroes the snapshot.

## Concurrency contract

- The whole `popopx_*` / `popopx_router_*` surface is thread API, not ISR
  API. No router or handle call may run in interrupt context.
- An ISR may only push received bytes or frames into the transport's own
  SPSC RX ring and return; the owner thread drains it with
  `popopx_router_handle()`.
- Each router or high-level `popopx` handle has a single owner thread for
  every call: `handle`, `poll`, `tick`, `advertise`, and the route and
  signer setters. Handing a router to another thread needs the PAL lock or
  a queue between the threads.
- `PECS_QUEUE_DROP_OLDEST` is valid only under that single-threaded
  contract; the default `PECS_QUEUE_DROP_NEWEST` ring stays lock-free SPSC
  between one producer and one consumer.
- Link send callbacks run in the caller's context (the thread inside
  `handle`/`poll`/`advertise`). They must not block and must not call back
  into the same router; a callback that feeds another router directly is
  how the test bench chains routers.
- `popopx_router_tick()` and `popopx_router_advertise()` must run in the
  same context as `handle()`; the plain `handle` reads the clock recorded
  by the last tick.

## Testing on the bench

The ESP32 thermostat firmware registers link 0 on UART1 at 115200 8N1
(GPIO17 TX, GPIO18 RX). Cross-wire two boards or attach a USB-UART adapter
and speak the same length-prefixed framing from a host.

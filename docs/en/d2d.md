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
- Split horizon and broadcast delivery are built in; routes are static
  (application-managed).

## Queues

- One SPSC ring per router for RX (`PECS_RX_QUEUE_BYTES`, default 8192).
- Packet queue for pending transmissions with bounded depth.
- The rings are lock-free single-producer/single-consumer; use one router
  per CPU boundary or protect with the PAL lock.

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
  one copy, loops are prevented by the TTL and source id.

## Testing on the bench

The ESP32 thermostat firmware registers link 0 on UART1 at 115200 8N1
(GPIO17 TX, GPIO18 RX). Cross-wire two boards or attach a USB-UART adapter
and speak the same length-prefixed framing from a host.

/*
 * PECS v1.1 - transport adapter interface.
 *
 * The SDK never opens sockets, BLE links or UARTs itself. A transport is a
 * single send() hook for complete D2D frames; ingress is pushed back with
 * popopx_transport_receive() (declared in popopx/popopx.h).
 *
 * BLE GATT adapter contract (documented, not shipped in-tree):
 *   - advertise one vendor service UUID;
 *   - one RX characteristic: accept writes of complete length-prefixed
 *     D2D frames and feed them to popopx_transport_receive(link=1, ...);
 *   - one TX characteristic: notify with whatever send() is handed;
 *   - fragments larger than the ATT MTU are reassembled by the adapter
 *     before injection; the SDK only ever sees whole frames.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_TRANSPORT_H
#define POPOPX_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_transport {
    /* Transmit one complete D2D frame on `link`. Return 0 on success. */
    int (*send)(void *ctx, uint8_t link, const uint8_t *frame, size_t len);
    void *ctx;
} popopx_transport;

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_TRANSPORT_H */

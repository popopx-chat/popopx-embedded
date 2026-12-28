/*
 * popopx dual-mode transport HAL contract.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_HAL_H
#define POPOPX_HAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_HAL_OK 0
#define POPOPX_HAL_ERR_ARG (-1)
#define POPOPX_HAL_ERR_IO (-2)
#define POPOPX_HAL_ERR_UNSUPPORTED (-3)
#define POPOPX_HAL_ERR_BUFFER (-4)
#define POPOPX_HAL_ERR_NOT_FOUND (-5)
#define POPOPX_HAL_ERR_TIMEOUT (-6)

#define POPOPX_HAL_LOG_ERROR 0
#define POPOPX_HAL_LOG_WARN 1
#define POPOPX_HAL_LOG_INFO 2
#define POPOPX_HAL_LOG_DEBUG 3

/*
 * Every entry point is optional unless stated otherwise; a NULL pointer behaves
 * as "feature absent" (offline radio, unsupported storage, zero clock, etc.).
 * The router and relay never call a function pointer without checking it.
 */
typedef struct popopx_hal_ops {
    /* Monotonic milliseconds used for state-machine timeouts. */
    uint64_t (*time_ms)(void *ctx);
    /* Wall-clock milliseconds since the Unix epoch, used for envelope sentAt. */
    uint64_t (*wall_time_ms)(void *ctx);
    /* Fill out with len cryptographically strong random bytes. Returns
     * POPOPX_HAL_OK on success. */
    int (*random_bytes)(void *ctx, uint8_t *out, size_t len);
    /* Returns 1 when the internet link is up and an SMP session is usable. */
    int (*smp_is_online)(void *ctx);
    /* Send one serialized envelope to recipient_fp over SMP. Returns
     * POPOPX_HAL_OK when the transport accepted the frame. */
    int (*smp_send)(void *ctx, const char *recipient_fp,
                    const uint8_t *data, size_t len);
    /* Returns 1 when a BLE central/peripheral link can carry a Mesh frame. */
    int (*ble_ready)(void *ctx);
    /* Broadcast/notify one PopopxMeshKit-compatible wire frame over BLE. */
    int (*ble_send)(void *ctx, const uint8_t *data, size_t len);
    /* Read a persistent blob. Return POPOPX_HAL_ERR_NOT_FOUND when absent. */
    int (*storage_read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                        size_t *out_len);
    /* Write a persistent blob atomically enough for the backing store. */
    int (*storage_write)(void *ctx, const char *key, const uint8_t *data,
                         size_t len);
    /* Optional diagnostic sink; may be NULL. */
    void (*log)(void *ctx, int level, const char *msg);
    /* Optional direct public SMP relay send (MsgType 0x02): seals the
     * serialized envelope JSON to recipient_key and sends it to
     * relay_address. Appended last so positional initializers keep working. */
    int (*smp_send_public)(void *ctx, const char *recipient_fp,
                           const char *relay_address,
                           const uint8_t recipient_key[32],
                           const char *queue_id,
                           const uint8_t *data, size_t len);
    /* Optional public SMP relay send using the phone-native 61-byte carrier:
     * seals with the adapter's static sender key and binds message_id into
     * the AAD. Appended last so positional initializers keep working. */
    int (*smp_send_public_native)(void *ctx, const char *recipient_fp,
                                  const char *relay_address,
                                  const uint8_t recipient_key[32],
                                  const char *queue_id,
                                  const char *message_id,
                                  const uint8_t *data, size_t len);
    /* Optional external LoRa (Meshtastic UART/SPI bridge) fallback transport.
     * lora_ready returns 1 when the bridge node is attached and ready;
     * lora_send writes one popopx_lora_bridge frame. Appended last so
     * positional initializers keep working. */
    int (*lora_ready)(void *ctx);
    int (*lora_send)(void *ctx, const uint8_t *data, size_t len);
} popopx_hal_ops;

typedef struct popopx_hal {
    const popopx_hal_ops *ops;
    void *ctx;
} popopx_hal;

static inline uint64_t popopx_hal_time_ms(const popopx_hal *hal)
{
    if (!hal || !hal->ops || !hal->ops->time_ms)
        return 0;
    return hal->ops->time_ms(hal->ctx);
}

static inline uint64_t popopx_hal_wall_time_ms(const popopx_hal *hal)
{
    if (!hal || !hal->ops || !hal->ops->wall_time_ms)
        return 0;
    return hal->ops->wall_time_ms(hal->ctx);
}

static inline int popopx_hal_random_bytes(const popopx_hal *hal, uint8_t *out,
                                          size_t len)
{
    if (!hal || !hal->ops || !hal->ops->random_bytes)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->random_bytes(hal->ctx, out, len);
}

static inline int popopx_hal_smp_online(const popopx_hal *hal)
{
    if (!hal || !hal->ops || !hal->ops->smp_is_online)
        return 0;
    return hal->ops->smp_is_online(hal->ctx) != 0;
}

static inline int popopx_hal_smp_send(const popopx_hal *hal,
                                      const char *recipient_fp,
                                      const uint8_t *data, size_t len)
{
    if (!hal || !hal->ops || !hal->ops->smp_send)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->smp_send(hal->ctx, recipient_fp, data, len);
}

static inline int popopx_hal_ble_ready(const popopx_hal *hal)
{
    if (!hal || !hal->ops || !hal->ops->ble_ready)
        return 0;
    return hal->ops->ble_ready(hal->ctx) != 0;
}

static inline int popopx_hal_ble_send(const popopx_hal *hal,
                                      const uint8_t *data, size_t len)
{
    if (!hal || !hal->ops || !hal->ops->ble_send)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->ble_send(hal->ctx, data, len);
}

static inline int popopx_hal_storage_read(const popopx_hal *hal,
                                          const char *key, uint8_t *buf,
                                          size_t cap, size_t *out_len)
{
    if (!hal || !hal->ops || !hal->ops->storage_read)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->storage_read(hal->ctx, key, buf, cap, out_len);
}

static inline int popopx_hal_storage_write(const popopx_hal *hal,
                                           const char *key, const uint8_t *data,
                                           size_t len)
{
    if (!hal || !hal->ops || !hal->ops->storage_write)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->storage_write(hal->ctx, key, data, len);
}

static inline void popopx_hal_log(const popopx_hal *hal, int level,
                                  const char *msg)
{
    if (hal && hal->ops && hal->ops->log && msg)
        hal->ops->log(hal->ctx, level, msg);
}

static inline int popopx_hal_smp_send_public(
    const popopx_hal *hal, const char *recipient_fp,
    const char *relay_address, const uint8_t recipient_key[32],
    const char *queue_id, const uint8_t *data, size_t len)
{
    if (!hal || !hal->ops || !hal->ops->smp_send_public)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->smp_send_public(hal->ctx, recipient_fp, relay_address,
                                     recipient_key, queue_id, data, len);
}

static inline int popopx_hal_smp_send_public_native(
    const popopx_hal *hal, const char *recipient_fp,
    const char *relay_address, const uint8_t recipient_key[32],
    const char *queue_id, const char *message_id,
    const uint8_t *data, size_t len)
{
    if (!hal || !hal->ops || !hal->ops->smp_send_public_native)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->smp_send_public_native(
        hal->ctx, recipient_fp, relay_address, recipient_key, queue_id,
        message_id, data, len);
}

static inline int popopx_hal_lora_ready(const popopx_hal *hal)
{
    if (!hal || !hal->ops || !hal->ops->lora_ready)
        return 0;
    return hal->ops->lora_ready(hal->ctx) != 0;
}

static inline int popopx_hal_lora_send(const popopx_hal *hal,
                                       const uint8_t *data, size_t len)
{
    if (!hal || !hal->ops || !hal->ops->lora_send)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    return hal->ops->lora_send(hal->ctx, data, len);
}

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_HAL_H */

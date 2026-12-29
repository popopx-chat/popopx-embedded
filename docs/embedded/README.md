# Embedded dual-mode transport notes

This directory records runtime details for the ESP32-S3 / STM32 `dual/` transport
that do not fit on the language-split documentation pages. The canonical design
reference is `docs/reports/DUAL_MODE_TRANSPORT_ARCHITECTURE.md`.

## Queue and backpressure model

The dual-mode path has three separate bounded structures. It is **not a single
ring FIFO**; each layer has a different owner, capacity and overflow behaviour:

| Layer | Structure | Capacity | On full | Owner |
| --- | --- | --- | --- | --- |
| SMP uplink | FreeRTOS worker queue (`POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH`) | **4 jobs** (`frame ptr + len`) | `xQueueSend(..., 0)` fails; `smp_send*` returns `POPOPX_HAL_ERR_BUFFER`; router immediately falls back to BLE with zero delay | ESP32 HAL SMP worker task (`popopx_smp`, stack 8192) |
| Persistent retry state | Router outbox (`POPOPX_ROUTER_OUTBOX_CAPACITY`) | **32 records** | Completed `DELIVERED` slots are reclaimed first; otherwise the oldest undelivered/timed-out retry record is evicted, so a valid new send is never rejected with `POPOPX_ROUTER_ERR_FULL` (worst-case NVS blob ≤ 62976 bytes) | `popopx_transport_router` (RAM + NVS blob) |
| Inbound dedup | Deduplicator (`POPOPX_DEDUP_CAPACITY`) | **256 slots** circular replacement | Oldest slot is evicted by ring replacement; not a delivery queue | Router receive path, keyed by normalized `shared_msg_id` |
| BLE GATT RX (ESP32) | Preallocated slot pool + ready queue (`POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH`) | **8 slots × 2048 bytes** | `gatt_access()` returns `BLE_ATT_ERR_INSUFFICIENT_RES`, increments `ble_rx_drops`; no blocking on the NimBLE host task | ESP32 HAL `popopx_ble_rx` worker (stack 32768) |

Rules that follow from the model:

- The SMP worker queue is a temporary transmission handoff (depth 4), not the
  durable queue. Durability and retry live in the router outbox (32 records, with
  delivered-first and oldest-undelivered eviction so backlog never blocks new
  sends) plus
  the 256-slot dedup ring; do not describe the combined path as a ring FIFO.
- `smp_send` / `smp_send_public` / `smp_send_public_native` never block for the
  network. They encode a frame, enqueue one owned job, and return. Queue-full or
  missing-configuration errors let the router downgrade to BLE inside the same
  call.
- The outbox retries BLE every `ble_retry_interval_ms` (default **5000 ms**) up
  to `1 + ble_max_retries` transmissions (default **3**). Receiving a phone
  `BRIDGED_ACK` (raw 0x33 `BRIDGED_ACK:<id>` or an Envelope-wrapped control
  frame) marks the record `DELIVERED`; `tick()` skips delivered records, so the
  5-second resend loop stops. Legacy raw 0x32 `BLE_ACK:<id>` is still accepted.
- GATT RX copies a NimBLE mbuf **once** into a preallocated slot and enqueues the
  slot pointer. The application callback runs on the dedicated RX worker, never
  on the NimBLE host task (host stack configured to 16384 bytes).
- Phone-native public bridge carriers (`PUBLIC_BRIDGE_NATIVE_V1`, 61 bytes
  fixed overhead: `0x01 || static_sender_pub[32] || nonce[12] || ciphertext ||
  tag[16]`, AAD bound to trimmed `message_id`) are encoded by
  `popopx_smp_bridge_native_seal()`; the legacy 60-byte ephemeral carrier remains
  available for `PUBLIC_BRIDGE_V2`.
- `wall_time_ms()` returns a real epoch timestamp only when the netif is online
  and SNTP has synchronized; otherwise it returns 0 and the router substitutes
  its monotonic millisecond clock.

See also `docs/en/platforms/esp32.md` / `docs/zh-Hans/platforms/esp32.md` and the
embedded example `examples/esp32_dual/`.

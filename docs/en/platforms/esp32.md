# ESP32 platform (ESP-IDF)

The repository is an ESP-IDF component named `popopx/pecs` (root
`idf_component.yml` + `Kconfig` + dual-mode `CMakeLists.txt`), and ships a
complete ESP32-S3 thermostat firmware in `examples/esp32/`.

## Consumption

```yaml
# your project's idf_component.yml
dependencies:
  popopx/pecs:
    path: ../popopx-embedded   # or the registry name/version once published
```

`idf.py build` picks up `include/`, compiles the core plus the bare-metal and
FreeRTOS PALs, and applies these Kconfig tunables:

| Kconfig | macro | default |
|---------|-------|---------|
| `CONFIG_PECS_MAX_FRAME_SIZE` | `PECS_MAX_FRAME_SIZE` | 1024 |
| `CONFIG_PECS_RX_QUEUE_BYTES` | `PECS_RX_QUEUE_BYTES` | 8192 |
| `CONFIG_PECS_MAX_ROUTES` | `PECS_MAX_ROUTES` | 16 |
| `CONFIG_PECS_MAX_LINKS` | `PECS_MAX_LINKS` | 4 |
| `CONFIG_PECS_NOISE_MAX_HS_PAYLOAD` | `PECS_NOISE_MAX_HS_PAYLOAD` | 256 |
| `CONFIG_PECS_MAX_TTL` | `PECS_MAX_TTL` | 16 |

Targets: esp32, esp32s2, esp32s3, esp32c2, esp32c3, esp32c5, esp32c6, esp32h2,
esp32p4; ESP-IDF >= 5.1.

## Thermostat reference firmware

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

What runs on the device:

- Ed25519 identity in NVS (`seed`), generated on first boot or pre-flashed
  by a provisioning station;
- factory credential verification with a pinned issuer key;
- on-device Noise XX + bind + sealed-record proof (`session_demo.c`);
- D2D router with link 0 on UART1 (u16 LE length prefix, 115200 8N1);
- signed OTA into the next A/B slot with anti-rollback (`app_ota.c`);
- simulated thermostat with 0.25 °C hysteresis on relay GPIO4 / LED GPIO48;
- UART0 console: `status`, `setpoint`, `mode`, `identity`, `credential`,
  `session`, `ota-status`.

Hardware defaults and partitions are documented in
`examples/esp32/README.md`.

## Dual-mode transport example (ESP32-S3)

`examples/esp32_dual/` is the ESP-IDF v5.4 smoke firmware for the `dual/`
transport (separate from the thermostat example above). It boots into a
self-check (Octal 8 MB PSRAM, X25519 + HKDF-SHA256 + ChaCha20-Poly1305 self-test
for both the legacy 60-byte carrier and the phone-native 61-byte carrier), then
runs the BLE GATT and optional Wi-Fi/SMP modes.

- **BLE GATT:** phone-aligned service `D3A6F5A1-2C4E-4B9A-8F7D-1E2C3B4A5960`
  with one duplex characteristic `B7C1D4E2-5A6F-4B3C-9D8E-0F1A2B3C4D5E`
  (Write, Write Without Response, Notify). The primary advertising packet
  carries the service UUID and short name `POPOPX`; the scan response/GAP name
  is `POPOPX-RELAY`.
- **Async GATT RX:** `gatt_access()` never invokes application code on the
  NimBLE host task. It copies the mbuf once into one of four preallocated
  2048-byte slots and enqueues the slot pointer; a dedicated `popopx_ble_rx`
  worker (12288-byte stack) delivers callbacks. The NimBLE host stack is
  configured to 16384 bytes. Keep `CONFIG_MBEDTLS_CHACHAPOLY_C`,
  `CONFIG_MBEDTLS_CHACHA20_C`, `CONFIG_MBEDTLS_POLY1305_C` and
  `CONFIG_MBEDTLS_HKDF_C` enabled for the public bridge carriers.
- **Queue model:** the SMP worker queue has depth 4 (`ERR_BUFFER` on full ->
  immediate BLE fallback), the router outbox stores 8 persistent records, and
  the deduplicator is a 256-slot ring. This is not one ring FIFO; details live in
  `docs/embedded/README.md` and `docs/reports/DUAL_MODE_TRANSPORT_ARCHITECTURE.md`.
- **ACK and time:** incoming BLE messages are acknowledged with a raw 0x33
  `BRIDGED_ACK:<id>` frame; a matching ACK moves the outbox record to
  `DELIVERED` and stops the 5-second BLE retry loop. Legacy raw 0x32 `BLE_ACK`
  is accepted for inbound compatibility. When Wi-Fi is online the HAL starts
  SNTP (`pool.ntp.org`) lazily and returns epoch milliseconds; offline or before
  sync it returns 0 so the router uses its monotonic clock.
- **Wi-Fi/SMP:** put local credentials and keys only in a copy of
  `examples/esp32_dual/main/local_bringup_config.example.h` outside the repo and
  pass `POPOPX_LOCAL_CFG_H=/path/to/local_bringup_config.h` when building. The
  template itself has empty credentials; the native carrier route is selected
  only when its optional sender static key is configured.
- **IRAM note:** `CONFIG_ESP_WIFI_IRAM_OPT=n` and
  `CONFIG_ESP_WIFI_RX_IRAM_OPT=n` are set in `sdkconfig.defaults` alongside the
  Octal PSRAM settings. `idf.py size` reports the dedicated 16 KB IRAM pseudo
  region as full because ESP32-S3 spills IRAM code into shared D/IRAM; use the
  D/IRAM remain and runtime `internal_free` heap figures for real headroom.

## PAL wiring

`main.c` installs the bare-metal PAL with `esp_fill_random()` as entropy and
`esp_timer_get_time()/1000` as monotonic time; no FreeRTOS primitives are
required by the core itself.

## CI

The `esp32s3` job builds the example inside `espressif/idf:release-v5.4`,
so every push proves the component compiles against a real ESP-IDF release,
and publishes `idf.py size` to the job summary.

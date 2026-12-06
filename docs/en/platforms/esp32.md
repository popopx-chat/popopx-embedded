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

## PAL wiring

`main.c` installs the bare-metal PAL with `esp_fill_random()` as entropy and
`esp_timer_get_time()/1000` as monotonic time; no FreeRTOS primitives are
required by the core itself.

## CI

The `esp32s3` job builds the example inside `espressif/idf:release-v5.4`,
so every push proves the component compiles against a real ESP-IDF release,
and publishes `idf.py size` to the job summary.

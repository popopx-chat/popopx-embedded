# PECS smart thermostat - ESP32-S3 reference firmware

A complete, buildable smart-thermostat firmware that consumes this repository
as a normal ESP-IDF component (`idf_component.yml` → `popopx/pecs`). It shows
the whole commercial path on one device: persistent Ed25519 identity, factory
credential verification, an on-device Noise XX session proof, a D2D router on
a UART bench link, and signed OTA with anti-rollback.

Everything except the radio itself is real: the sensor is simulated, the
"cloud" is absent by design.

## Hardware

| Signal        | GPIO | Notes                                   |
|---------------|------|-----------------------------------------|
| Relay         | 4    | active-high heater relay                |
| Status LED    | 48   | on while heating (S3 devkit RGB)        |
| Bench UART TX | 17   | UART1, 115200 8N1                       |
| Bench UART RX | 18   | UART1, 115200 8N1                       |
| Console       | USB  | UART0, 115200 8N1                       |

All values are Kconfig options (`idf.py menuconfig` → "PECS thermostat demo").
8 MB flash is assumed (`partitions.csv`: 3 MB `ota_0` + 3 MB `ota_1`).

## Build

Requires ESP-IDF v5.1+ (`idf.py` on PATH; CI uses `espressif/idf:release-v5.4`).

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

The component is picked up from the repository root through
`idf_component.yml` (`path: ../../`), exactly as a released registry
dependency would be. Component tunables (`CONFIG_PECS_*`) come from the root
`Kconfig`; this app's own tunables come from `main/Kconfig.projbuild`.

## Console

```
pecs> help
pecs> status
temp=18.4 C setpoint=21.5 C mode=auto relay=on
node_id=0f3c1d9a77b0c245 free_heap=...
pecs> setpoint 22.5
pecs> mode off
pecs> identity        # Ed25519 public key + PECS node id
pecs> credential      # verify the factory-provisioned credential
pecs> session         # Noise XX + bind + sealed records, on this chip
pecs> ota-status      # running/next slot, anti-rollback floor
```

## Identity and provisioning

- First boot generates a 32-byte Ed25519 seed from `esp_random()` and stores
  it in NVS namespace `pecs`, key `seed`. Delete that key (or the NVS
  partition) to re-identify the board.
- A factory station can pre-flash `seed`, `cred` and `issuer` with your
  provisioning flow (`nvs_partition_gen.py` or your own station tool) so the
  device ships with the fleet identity.
- `credential` decodes the stored credential, checks the signature by the
  pinned issuer, checks subject == this device and prints the capabilities.
  No wall-clock window check: RTC-less fleets issue credentials with
  `not_before 0`.

## Bench link (D2D)

`link_uart.c` registers link 0 on UART1. Wire format on the wire:

```
u16 LE length | complete PECS D2D frame (opaque to the link)
```

Frames are passed to `popopx_router_handle(router, 0, frame, len)` unchanged;
encryption/decryption and TTL routing happen in the core. Wire TX↔RX of two
boards (crossed) to exchange frames, or attach a USB-UART adapter and speak
the same length-prefix framing from a host.

## Signed OTA

`app_ota.c` implements the deployment side of `popopx_ota`:

1. `popopx_ota_begin()` pins the publisher
   (`CONFIG_APP_OTA_PUBLISHER_PUB_HEX`, 64 hex chars) and enforces
   `image_version > stored_version` (anti-rollback; NVS key `ota_ver`).
2. The image is streamed through `popopx_ota_update()` into
   `esp_ota_get_next_update_partition()` with `esp_ota_write()`.
3. Only after `popopx_ota_finish()` (SHA-256 + Ed25519 over the header)
   returns OK is `esp_ota_set_boot_partition()` called. Any failure aborts
   the OTA handle; the slot never becomes bootable.

The transport (HTTPS, BLE, UART) is application-specific: collect the
148-byte header and the image bytes, then call `app_ota_install()`.

Sign and verify offline with the host tools:

```sh
# once, on the build host
cmake -S ../.. -B ../../build -DPECS_BUILD_TOOLS=ON
cmake --build ../../build --target popopx_ota_sign

# publisher seed: popopx-provision authority --out publisher.seed  (0600)
../../build/popopx-ota-sign --seed publisher.seed --version 7 \
    --image build/pecs_thermostat.bin --out thermostat-7.pxfw
# -> publisher: <pub hex>  image-sha256: <hex>  envelope: ... verified
```

Split `thermostat-7.pxfw` into `header` (first 148 bytes) + image at the
transport layer and feed `app_ota_install(header, 148, image, len)`.

Until a publisher is pinned, `app_ota_install()` returns
`ESP_ERR_NOT_SUPPORTED` and the boot log says `installation disabled`.

## Layout

```
examples/esp32/
  CMakeLists.txt        project(pecs_thermostat)
  idf_component.yml     popopx/pecs: path ../../  (component dependency)
  sdkconfig.defaults    8MB flash, custom partitions, task stacks
  partitions.csv        nvs | otadata | phy_init | ota_0 | ota_1
  main/
    main.c              boot order + PAL wiring
    app_identity.c      NVS identity, credential load/report
    thermostat.c        simulated sensor, 0.25 C hysteresis, relay/LED
    link_uart.c         UART1 D2D bench link (u16 LE length prefix)
    session_demo.c      on-device Noise XX proof
    app_ota.c           streaming signed OTA into the next slot
    app_console.c       UART0 line console
    Kconfig.projbuild   app tunables (setpoint, GPIOs, publisher key)
```

## Notes

- The core is allocation-free; the app allocates only the thermostat block.
- The identity seed lives in plain NVS. For production, enable NVS
  encryption or flash-encryption so the seed is not readable over UART.
- `CONFIG_APP_THERMOSTAT_SENSOR_SIM=n` makes the loop hold a constant value;
  replace `thermostat_read_sensor()` with a real driver (DS18B20, SHT4x, ...).

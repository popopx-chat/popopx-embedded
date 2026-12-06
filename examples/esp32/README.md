# PECS on ESP32 (ESP-IDF reference)

Bare-metal PAL bring-up: hardware RNG (`esp_random`) + microsecond timer
(`esp_timer`), self-sovereign identity generation, self-issued credential and
a full Noise XX + encrypted-record loopback session on the device.

## Layout

```
examples/esp32/
  CMakeLists.txt        project() wrapper
  main/
    CMakeLists.txt      pulls ../../../core + pal/baremetal into the component
    main.c              app_main demo
```

## Build

Requires ESP-IDF v5.x (`idf.py` on PATH).

```sh
cd examples/esp32
idf.py set-target esp32        # or esp32c3 / esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

Expected console output (values differ per boot):

```
node_id: 74d54236b5b21299
public:  877022fa...
self-credential: ok (105 bytes)
session loopback: ok (0)
```

## Hooking a real transport

The loopback session in `main.c` uses the exact frame path a radio would:
swap `loopback_session()` for ESP-NOW (or BLE L2CAP / lwIP) send/receive
callbacks and route frames with `popopx_router_handle`. encrypted D2D frames
carry the 34-byte header as AAD with the TTL byte zeroed - see
`include/popopx/pecs_d2d.h`.

## Notes

- `PECS_MAX_FRAME_SIZE` (1024 by default) bounds one D2D frame; override it
  in `main/CMakeLists.txt` with a compile definition if your MTU is smaller.
- The device identity is regenerated every boot in this demo. Persist
  `id.seed` in NVS (encrypted NVS partition recommended) for a stable node id.
- No dynamic allocation is used by the core.

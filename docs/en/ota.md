# Signed OTA

OTA images travel in a fixed **148-byte PXFW envelope header** followed by
the raw image. The device verifies while flashing and only then switches the
boot slot.

## Envelope layout

| off | size | field |
|-----|------|-------|
| 0 | 4 | magic `"PXFW"` |
| 4 | 2 | format version (1, u16 LE) |
| 6 | 2 | header length (148, u16 LE) |
| 8 | 4 | image version (u32 LE) |
| 12 | 4 | flags: `0x1` MANDATORY, `0x2` ALLOW_DOWNGRADE |
| 16 | 4 | image length (u32 LE) |
| 20 | 32 | SHA-256 of the image |
| 52 | 32 | publisher Ed25519 public key |
| 84 | 64 | Ed25519 signature |

Signature message: `"POPOPX-PECS-OTA-v1"` zero-padded to 32 bytes ||
header bytes `[0, 84)`.

## Signing (factory)

```sh
popopx-ota-sign --seed publisher.seed --version 7 \
    --image firmware.bin --out firmware-7.pxfw
# publisher: <pub hex>
# image-sha256: <hex>
# envelope: firmware-7.pxfw (N bytes), verified
```

`--header` also writes the bare 148-byte header (useful when the transport
sends header and image separately). The publisher seed never leaves the
signing host; devices hold only the public key.

## Device-side verification

One-shot:

```c
int rc = popopx_ota_verify(header, 148, image, image_len,
                           current_version, pinned_publisher);
```

Streaming, interleaved with flashing (reference: `examples/esp32/main/app_ota.c`):

```c
popopx_ota_verifier v;
popopx_ota_begin(&v, header, 148, current_version, pinned_publisher);
while (off < image_len) {
    popopx_ota_update(&v, chunk, n);   /* hashes; ESP: esp_ota_write() */
    off += n;
}
popopx_ota_finish(&v);                 /* hash + signature */
```

Policy enforced by `popopx_ota_begin()`:

1. strict parse of the 148-byte header;
2. `image_version > current_version` unless `ALLOW_DOWNGRADE`
   (`POPOPX_ERR_VERSION`);
3. envelope publisher must equal the pinned publisher
   (`POPOPX_ERR_AUTH`).

`popopx_ota_finish()` compares the streamed SHA-256 in constant time and
verifies the signature; `POPOPX_ERR_AUTH` on any mismatch. The verifier is
wiped on every path.

## ESP32 integration

`examples/esp32/main/app_ota.c`:

- publisher comes from `CONFIG_APP_OTA_PUBLISHER_PUB_HEX`;
- the anti-rollback floor is stored in NVS (`ota_ver`);
- the image is written with `esp_ota_write()` into
  `esp_ota_get_next_update_partition()`;
- `esp_ota_set_boot_partition()` is called only after
  `popopx_ota_finish()` returns OK; every failure path calls
  `esp_ota_abort()`.

The transport (HTTPS, BLE, UART) is application-specific; deliver header +
image and call `app_ota_install()`.

## Operational notes

- Keep image versions strictly increasing; a factory floor of 0 means the
  first rollout must be ≥ 1.
- `ALLOW_DOWNGRADE` exists for lab recovery only; leave it off in
  production.
- The envelope authenticates the image; it does not encrypt it. Confidential
  firmware needs an encrypted transport or an encrypted image format.

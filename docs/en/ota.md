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
3. envelope publisher must equal the pinned publisher — or match one of the
   pinned set for `popopx_ota_begin_multi()` (`POPOPX_ERR_AUTH`).

`popopx_ota_finish()` compares the streamed SHA-256 in constant time and
verifies the signature. Finish-stage failures — short stream, hash mismatch,
signature mismatch — wipe the verifier and return `POPOPX_ERR_ERASED`
(-16), the explicit erased indicator; only a fully valid envelope returns
`POPOPX_OK`. The verifier is wiped on every path (see below).

## Multi-publisher pins and rotation

A build can pin a *set* of publisher keys instead of one:

```c
int popopx_ota_begin_multi(popopx_ota_verifier *v, const void *header_bytes,
                           size_t header_len, uint32_t current_version,
                           const uint8_t (*publishers)[32], uint8_t count);
int popopx_ota_verify_multi(const void *header_bytes, size_t header_len,
                            const void *image, size_t image_len,
                            uint32_t current_version,
                            const uint8_t (*publishers)[32], uint8_t count);
```

`count` must be 1..`PECS_OTA_MAX_PUBLISHERS` (4) and `publishers` points at
that many 32-byte Ed25519 public keys. An envelope is accepted when its
embedded publisher key matches *any* pinned key (constant-time compare);
header parse, `image_version` policy, hash and signature checks are
unchanged. `popopx_ota_begin()` / `popopx_ota_verify()` are the one-key
wrappers, kept for existing firmware.

This is what makes zero-downtime signer rotation possible:

1. ship a build whose pin set is `{old, new}`;
2. from then on sign releases with the new key — each envelope carries one
   publisher key and either pin accepts it, in any order;
3. once no deployed device still pins only the old key, ship a pin set of
   `{new}` and retire the old seed.

Old-only firmware refuses new-key envelopes with `POPOPX_ERR_AUTH`, so the
rotation window lasts as long as the oldest supported build, not as long as
a build flag.

## Streaming progress

```c
void popopx_ota_set_progress(popopx_ota_verifier *v, popopx_ota_progress_cb cb,
                             void *ctx);
typedef void (*popopx_ota_progress_cb)(void *ctx, uint32_t done,
                                       uint32_t total);
```

Attach the callback between `begin` and `finish`. It fires after every
*accepted* `popopx_ota_update()` with the running byte count, and once more
with `(image_len, image_len)` when `finish` validates the image — that final
call happens before the verifier is wiped. A rejected update
(`POPOPX_ERR_BUFFER`, `POPOPX_ERR_STATE`) never fires it, `done` is
monotonic, and `popopx_ota_set_progress(v, NULL, NULL)` silences the stream.
Keep the callback short: it runs inside the flashing loop.

## Failure semantics

`popopx_ota_finish()` is terminal in every case:

| condition | result |
|-----------|--------|
| exactly `image_len` bytes, hash and signature match | `POPOPX_OK`, verifier wiped after the final callback |
| short or early stream | verifier wiped, `POPOPX_ERR_ERASED` (-16) |
| streamed SHA-256 mismatch | verifier wiped, `POPOPX_ERR_ERASED` |
| signature mismatch | verifier wiped, `POPOPX_ERR_ERASED` |
| already finished or wiped | `POPOPX_ERR_STATE`, no further wipe |
| `update()` beyond `image_len` | `POPOPX_ERR_BUFFER`, stream left intact |

The wipe happens *before* the error is returned: `POPOPX_ERR_ERASED` means
"the context holding the partial hash is gone, restart from the header". The
recovery path is a fresh `begin` / `begin_multi` and a full re-transfer;
there is no resume from a half-fed verifier. A failed `begin` also leaves the
verifier wiped, so `update` / `finish` on it report `POPOPX_ERR_STATE`.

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

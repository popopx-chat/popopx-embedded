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
  NimBLE host task. It copies the mbuf once into one of eight preallocated
  2048-byte slots and enqueues the slot pointer; a dedicated `popopx_ble_rx`
  worker (32768-byte stack) delivers callbacks. The NimBLE host stack is
  configured to 16384 bytes and the dual-mode example pins
  `CONFIG_ESP_MAIN_TASK_STACK_SIZE=16384` for boot-time node-key loading;
  large PPV1 pairing and vault encode/decode buffers are heap-backed and
  wiped before free. Keep `CONFIG_MBEDTLS_CHACHAPOLY_C`,
  `CONFIG_MBEDTLS_CHACHA20_C`, `CONFIG_MBEDTLS_POLY1305_C` and
  `CONFIG_MBEDTLS_HKDF_C` enabled for the public bridge carriers.
- **Queue model:** the SMP worker queue has depth 4 (`ERR_BUFFER` on full ->
  immediate BLE fallback), the router outbox stores 32 persistent records
  (`DELIVERED` slots are reclaimed first; otherwise the oldest
  undelivered/timed-out retry record is evicted, so a full backlog never
  blocks a new send), and the deduplicator is a 256-slot ring. The example's
  `partitions.csv` grows `nvs` to 92 KiB (`0x9000`–`0x20000`) and places
  `otadata`/`phy_init` after the `vault` partition at `0x620000` to fit the
  62976-byte worst-case outbox blob. This is not one ring FIFO; details live in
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
- **Inbound phone-native bridge:** the router also accepts the phone
  `MESSAGE` carrier over the BLE GATT write path. `handle_mesh_bridge()`
  parses top-level JSON `message_id` and base64 `ciphertext`, normalizes the
  message id, opens the 61-byte native carrier with the node X25519 private
  key (`popopx_smp_bridge_native_open()`), and accepts either an inner JSON
  envelope or raw text. It replies with a raw 0x33 `BRIDGED_ACK:<id>` frame;
  legacy JSON `MESSAGE` envelopes remain supported.
- **Configurable test echo:** the bring-up example answers up to
  `POPOPX_TEST_ECHO_MAX` `ping-` BLE messages per boot (default 8, `0`
  disables). Up to four queued echoes are kept (`POPOPX_TEST_ECHO_QUEUE_SLOTS`,
  default 4) so consecutive phones can exercise the link without a reboot.

### Encrypted vault, QR pairing, multi-link BT relay and LoRa fallback

The bring-up firmware also includes the security and offline-forwarding stack:

- **Encrypted vault (`hal/esp32/popopx_secure_vault*.c`):** `vault` partition
  at `0x620000` (size `0x6000`, NVS data), namespace `popopx_vault`, blob
  `vault`. The record stores SMP host/port/relay address/queue/recipient
  fingerprint and receive key, XFTP relay/queue/receive key, and the node
  X25519 private key. It is encoded as a `PPXV` v1 ChaCha20-Poly1305 record
  (`POPOPX_VAULT_HEADER_LEN`, 12-byte nonce, 16-byte tag). With
  `CONFIG_NVS_ENCRYPTION=y`, `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y` and a
  pre-provisioned HMAC eFuse key (`CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID=5`), the
  partition is initialized as encrypted NVS (AES-XTS keys derived from the
  HMAC eFuse key) and a random 32-byte `vk` key stored inside it protects the
  record; boot logs report `hw_nvs_enc=1 vault_sw_enc=0`. The firmware reads
  the existing security config via
  `nvs_flash_read_security_cfg_v2()` and never calls
  `nvs_flash_generate_keys_v2()` or burns an eFuse key at runtime. If the HMAC
  key is absent (for example an un-provisioned development board), the
  backend falls back to a plain NVS partition `vault`, logs
  `hw_nvs_enc=0 vault_sw_enc=1` at WARN level, and derives the AEAD key from
  the factory MAC and a random per-device `salt` with HMAC-SHA256; the vault
  record itself remains ChaCha20-Poly1305 encrypted, but this is a
  software-level fallback, not a hardware root of trust.
- **No secret disclosure:** serial logs print only flags, lengths, error codes
  and public identifiers; vault fields are never formatted into `ESP_LOG*`.
  The BLE GATT characteristic is write/notify-only: a READ request is rejected
  with `BLE_ATT_ERR_READ_NOT_PERMITTED`, and no BLE interface exposes server
  configuration. Provisioning is accepted only through the authorized
  encrypted friend channel. Stack temporaries are cleared with
  `mbedtls_platform_zeroize()`, and a tampered or wrong-key vault record is
  rejected (`VAULT load rejected`) and left unavailable rather than silently
  used. The legacy compile-time SMP settings are imported once into the vault
  when present; production images should provision through QR pairing and
  keep the local config template empty.
- **QR authorization packet (`popopx_node_pairing`):** packet magic `PXQ1`
  (version 1, capabilities `BLE|SMP|LORA` = `0x01|0x02|0x04`, reserved zero,
  node id length, 6-digit one-time code as big-endian `u32`, issued/expires
  wall-clock milliseconds `u64`, node X25519 public key, node Ed25519 public
  key, 16-byte nonce, node id, Ed25519 signature over the domain-separated
  body). The scan string is
  `popopx://pair?v=1&p=<base64url(packet)>`; the console logs
  `PAIR_QR node_id=... code=... ttl_ms=... uri_len=... uri="..."`. QR
  generation and verification need a synced SNTP wall clock; the default
  `POPOPX_TEST_PAIR_TTL_MS` is `300000`.
- **Handshake and persistent friends:** the phone scans the QR, verifies the
  node signature, expiry and 6-digit confirmation code, then sends a signed
  `PXH1` hello bound to the QR nonce and its own X25519/Ed25519 public keys.
  The node verifies signature, node nonce, code and time, consumes the
  one-time pending QR state, persists the friend in HAL storage
  `popopx.pairs` (namespace `popopx_hal`, at most 8 friends), and returns a
  signed `PXA1` ack. Over BLE these use Mesh packet types `0x30`
  (PAIRING_REQUEST) and `0x31` (PAIRING_ACK) with the existing fragment
  assembler; node replies use sender `"ESP32S3!"`.
- **Encrypted friend channel and provisioning:** channel carrier is
  `version(0x01) || sender_x25519_pub[32] || nonce[12] || ciphertext[N] ||
  tag[16]` (61-byte overhead) using X25519 + HKDF-SHA256 + ChaCha20-Poly1305
  with AAD `popopx.pair.channel.v1\0 || kind || sender_pub ||
  recipient_pub`. Kind `1` (`MESSAGE`) is answered with an encrypted `ACK`;
  kind `2` (`PROVISION`) carries a `PPV1` SMP/XFTP configuration block from
  an authorized friend, is applied to the encrypted vault, refreshes the
  router route, and is answered with encrypted `PROVISION_OK`. Only
  persisted friend X25519 keys can open the channel.
- **Multi-link BLE and blind relay:** `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`
  and `POPOPX_HAL_ESP32_MAX_BLE_LINKS=4`. The GATT single duplex
  characteristic is write/notify-only; multiple links are tracked by slot,
  and advertising restarts while fewer than four links are active.
  `popopx_ble_relay` delivers each inbound frame locally first, then
  forwards a TTL-decremented copy through `popopx_relay` dedup/TTL rules to
  every active link except the source. Pairing frames `0x30`/`0x31` are
  handled locally by the pairing parser but still pass through the blind
  relay.
- **LoRa bridge and offline fallback:** `popopx_lora_bridge` frames are
  `magic "PLB1"[4] || type[1] || payload_len[2 big-endian] || payload ||
  crc32[4 big-endian]`, at most 233 bytes total (222-byte payload); types are
  MESSAGE `0x01`, ACK `0x02`, PING `0x03`, PONG `0x04`. The HAL supports an
  external LoRa (Meshtastic) bridge over UART or SPI, configured only through
  `POPOPX_TEST_LORA_*` in the out-of-tree local config. Router
  `offline_fallback` bits are `0x01` BLE and `0x02` LORA (the example sets
  both): online SMP failure falls back to BLE and then LoRa, while offline
  sending tries BLE and then LoRa. An inbound LoRa `MESSAGE` dispatches to
  the router, sends a LoRa ACK, and sends a 0x33 `BRIDGED_ACK` when a BLE
  link is available; a matching LoRa `ACK` moves the outbox record to
  `DELIVERED`.
- **Host tests:** `tests/dual/test_secure_vault.c`,
  `tests/dual/test_pairing.c` and `tests/dual/test_ble_relay_lora.c` cover
  vault zero-plaintext/tamper rejection, QR/6-digit hello/ack/provisioning,
  multi-link blind relay, native 61-byte inbound unsealing, and offline
  BLE/LoRa fallback. Release and ASan/UBSan builds run the same nine dual
  host tests.

## PAL wiring

`main.c` installs the bare-metal PAL with `esp_fill_random()` as entropy and
`esp_timer_get_time()/1000` as monotonic time; no FreeRTOS primitives are
required by the core itself.

## CI

The `esp32s3` job builds the example inside `espressif/idf:release-v5.4`,
so every push proves the component compiles against a real ESP-IDF release,
and publishes `idf.py size` to the job summary.

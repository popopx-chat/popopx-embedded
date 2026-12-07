# Porting guide — bringing PECS onto a new RTOS or bare-metal target

PECS has no OS dependencies. The core is plain C11 with no heap and no
libc beyond `memcpy`/`memset`; everything platform-specific enters through
three seams: the `popopx_pal` vtable (time, entropy, locks, logging), a
transport adapter that moves whole D2D frames, and a storage adapter for
the few values that must survive reboot. This guide walks a new port
through those seams, the tuning knobs of v1.2.1 and the checks CI runs on
every platform already in the tree.

## The PAL contract

One process-wide vtable is installed with `popopx_pal_set()`:

```c
typedef struct popopx_pal {
    uint64_t (*time_ms)(void *ctx);
    int      (*random)(void *ctx, uint8_t *buf, size_t len);
    void     (*lock)(void *ctx);
    void     (*unlock)(void *ctx);
    void     (*log)(void *ctx, int level, const char *msg, size_t len);
    void *ctx;
} popopx_pal;
```

- `random` must fill the whole buffer and return 0; any other value is a
  severe failure. It may be `NULL`, but then every key operation fails
  closed.
- `time_ms` must return monotonic milliseconds. It may be `NULL`; helpers
  that need time then fail with `POPOPX_ERR_TIME`.
- `lock`/`unlock` are optional (`NULL` is a no-op) and only matter when
  sessions are shared across execution contexts.
- `log` is an optional sink; `msg` is not NUL-terminated.

Install the PAL before the first identity, pairing or session call;
`popopx_pal_set(NULL)` detaches it. Ready-made PALs are selected by which
`pal/` source is linked: `popopx_pal_posix()`, `popopx_pal_baremetal()`,
`popopx_pal_freertos()` and `popopx_pal_zephyr()`. The bare-metal PAL is
wired with `popopx_pal_baremetal_set_entropy()` and
`popopx_pal_baremetal_set_time()`; the FreeRTOS PAL expects the
application to provide `int pecs_freertos_entropy(void *, uint8_t *,
size_t)` and uses `xTaskGetTickCount() * portTICK_PERIOD_MS` as its clock;
the Zephyr PAL uses `sys_rand_get()` and `k_uptime_get()`.

## Entropy must fail closed

`popopx_random()` lives in `core/hmac.c` (the PAL registry in `core/pal.c`
only stores the vtable) and enforces the contract:

- `NULL` buffer -> `POPOPX_ERR_ARG`;
- no PAL or no `random` hook -> `POPOPX_ERR_CRYPTO`;
- hook returning non-zero -> `POPOPX_ERR_CRYPTO`;
- hook returning 0 but filling the buffer with zeros -> buffer wiped and
  `POPOPX_ERR_CRYPTO`.

There is no fallback and no degraded mode. `popopx_identity_generate()`
surfaces the same `POPOPX_ERR_CRYPTO`, and session initialisation returns
it when it cannot draw the handshake ephemeral. On MCUs the hook must be
a hardware CSPRNG (TRNG plus conditioning or the vendor RNG driver). A
stub that returns non-zero constant or predictable bytes is not caught by
the all-zero check and silently destroys security; never ship one, not
even behind a debug flag.

## Monotonic time and session deadlines

Two clocks exist and must not be confused:

- `cfg.time` is the unix-seconds callback used for credential, CRL and
  pairing-offer validity windows. It may be `NULL`.
- `cfg.time_ms` is a monotonic millisecond callback required when
  `cfg.session_timeout_ms` is non-zero. `popopx_init()` rejects that
  combination with `POPOPX_ERR_TIME`.

Deadlines are armed with `popopx_session_set_timeout(s, timeout_ms,
now_ms)` and enforced from a periodic context with
`popopx_session_tick(s, now_ms)`. Every successful read/write before the
peer proof is verified counts as progress and slides the deadline; expiry
poisons the session and returns `POPOPX_ERR_TIMEOUT` (-17). Once the bind
is verified, `tick` returns `POPOPX_OK` and no longer expires the session:
`session_timeout_ms` is a handshake/bind deadline, not an idle timeout.

A non-monotonic clock is a porting bug. The implementation compares
`(int64_t)(now_ms - deadline_ms) >= 0`; a backward jump (RTC correction,
suspend/resume that resets the tick) can postpone expiry indefinitely,
while a forward jump expires live handshakes instantly. Note also that
`cfg.time_ms` returns `uint32_t`: it wraps after roughly 49.7 days. Feed
it from a free-running millisecond tick and keep the wrap in mind for
long-lived deployments; the PAL `time_ms` itself is `uint64_t`.

## Locking, threading and allocation

The core never calls `malloc`; every capacity is a compile-time macro and
every buffer is either inside a caller-owned structure or static. A
configured `popopx` handle is several kilobytes (frame buffers, peer
slots, the router RX ring), so keep it static or global on MCUs. A
`popopx_session` is roughly 700 bytes; a router is roughly 9 KB, dominated
by `PECS_RX_QUEUE_BYTES`.

`lock`/`unlock` protect shared sessions only if your integration shares
them. The router RX ring and packet ring are lock-free single-producer /
single-consumer: use one router per CPU boundary, or serialise with the
PAL lock. `PECS_QUEUE_DROP_OLDEST` is only valid under the router's
single-threaded contract; the default `PECS_QUEUE_DROP_NEWEST` keeps the
lock-free SPSC ring intact.

## Concurrency contract

The rules below are the contract the router and the high-level handle are
written against; a port that breaks them gets corruption, not an error
code.

- The entire `popopx_*` / `popopx_router_*` surface is a thread API, not
  an ISR API. No router or handle call may run in interrupt context.
- An ISR may only post received bytes or frames into the transport's own
  SPSC RX ring and return; the owner thread drains it with
  `popopx_router_handle()`.
- Exactly one owner thread per router or high-level `popopx` handle calls
  `handle`, `poll`, `tick`, `advertise` and the route/signer setters.
  Handing a router to another thread requires a PAL lock or a queue
  between the threads.
- `PECS_QUEUE_DROP_OLDEST` is only valid under that single-thread
  contract; the default `PECS_QUEUE_DROP_NEWEST` ring stays lock-free
  between one producer and one consumer.
- Link send callbacks run in the caller's context (the thread that called
  `handle`, `poll` or `advertise`). They must not block and must not
  re-enter the same router; the bench tests chain routers by feeding one
  router directly from another's callback.
- `popopx_router_tick()` and `popopx_router_advertise()` must run in the
  same context as `handle()`; plain `handle()` uses the timestamp of the
  most recent tick.

## Transport adapter seam

A transport is one function:

```c
typedef struct popopx_transport {
    int (*send)(void *ctx, uint8_t link, const uint8_t *frame, size_t len);
    void *ctx;
} popopx_transport;
```

`send()` receives one complete D2D frame and returns 0 on success. It is
called synchronously from the frame path (`popopx_transport_receive()`,
`popopx_poll()`, publishing and router housekeeping), so it must not block
indefinitely: copy the frame into a bounded adapter queue and return, or
return non-zero when the queue is full. Blocking here stalls handshakes
and deadline servicing.

Ingress is pushed back with `popopx_transport_receive(h, link, frame,
len)`; the frame must be complete and within
`[PECS_D2D_HEADER_SIZE, PECS_MAX_FRAME_SIZE]`. Byte-stream framing is the
adapter's job, not PECS's. The reference framing is a 2-byte little-endian
length followed by the frame; `examples/esp32/main/link_uart.c`
implements it and rejects out-of-range lengths. For BLE, `transport.h`
points at the Mobile Profile v0.3 reference adapters (shared core in
`examples/interop/pecs_ble_profile.h`, ESP32-S3 NimBLE and nRF52840
Zephyr bridges; RX writes fed to link 1, TX notifications chunked to the
ATT MTU with at most one in flight, reassembly before injection). Keep
the `link` index consistent with `cfg.link` and the router's route
entries.

## Storage and secure-storage seams

`popopx_storage` is a key/value adapter with `read`, `write`, `erase`.
The SDK uses five keys, plus two legacy keys during a one-time migration:

| key | contents | bound |
|-----|----------|-------|
| `pair` | own credential learned by `popopx_pair()` | `PECS_CRED_MAX_SIZE` (193 bytes) |
| `pair_used` | consumed pairing-challenge ring | `PECS_PAIR_REPLAY_SLOTS` records |
| `crl_a`, `crl_b` | CRL slot records (16-byte header + encoded list) | 776 bytes each |
| `crl_commit` | commit marker naming the active slot | 12 bytes |
| `crl`, `crl_epoch` | v1.1 legacy pair, read once and erased by the migration | 760 + 4 bytes |

Writes and erases must be durable before returning: the two-slot CRL
transaction assumes every step it observed as complete survives power
loss. Per-key torn writes are caught by the magic/CRC each record
carries, so the adapter needs no cross-key atomicity. `read()` returns
`POPOPX_ERR_NOTFOUND` for a missing key and `POPOPX_ERR_BUFFER` when
`cap` is too small; `erase()` returns `POPOPX_OK` once the key is absent
and `POPOPX_ERR_NOTFOUND` when it already was. `popopx_memstore` (8 slots
x 1024 bytes) is the RAM reference backend; on hardware wrap NVS, a
read-protected partition or an encrypted key-value store.

`popopx_signer` is the hardware boundary for private keys: `pubkey()` and
`sign()` only, with `popopx_signer_sign_checked()` rejecting a broken
adapter before a malformed credential is emitted. The seed never needs to
enter the host address space, and the signer object must outlive the
handle. The ABI 2 `popopx_identity_provider` goes further and keeps the
Noise static scalar inside the boundary too — its `dh` hook replaces every
static-key X25519 computation in the session (see
[Secure storage](secure-storage.md)).

## Provisioning before init

Provision identity, trust anchor and credential before `popopx_init()`:

1. derive the `popopx_identity` from a factory-injected 32-byte seed, or
   generate it once if the board has no provisioning station;
2. store the 32-byte issuer public key that will act as trust anchor;
3. write the signed credential whose subject is the device public key
   under the `pair` key, or pass it to `popopx_connect()` later;
4. then call `popopx_init()` with `identity`, `trust_anchor`, `storage`,
   `transport` and `policy_caps`.

`popopx_init()` loads the `pair` credential only if it decodes and
verifies against the anchor; without an anchor, peer credentials and
pairing offers are rejected with `POPOPX_ERR_CREDENTIAL`. With
`cfg.fail_closed` set with either the anchor or storage missing, init
returns `POPOPX_ERR_NOTFOUND`. The provisioning bundle format and station
tooling are covered in [Factory provisioning](provisioning.md).

## Memory tuning

Every tunable is a compile-time macro from `include/popopx/pecs_config.h`,
mirrored as Kconfig options where the range is shown. Defaults for v1.2.1:

| macro | default | Kconfig range | notes |
|-------|---------|---------------|-------|
| `PECS_MAX_FRAME_SIZE` | 1024 | 128..4096 | whole D2D frame bound |
| `PECS_RX_QUEUE_BYTES` | 8192 | 512..65536 | router RX ring, power of two |
| `PECS_MAX_ROUTES` | 16 | 4..64 | routing table entries |
| `PECS_MAX_LINKS` | 4 | 1..8 | links per router |
| `PECS_MAX_TTL` | 16 | 1..255 | initial TTL ceiling |
| `PECS_NOISE_MAX_HS_PAYLOAD` | 256 | 0..512 | handshake payload limit |
| `PECS_MAX_PEERS` | 4 | 1..16 | high-level peer slots |
| `PECS_TOPIC_MAX` | 32 | 1..64 | topic length limit |
| `PECS_CRL_MAX_ENTRIES` | 16 | 1..128 | CRL size 56 + 40n + 64 |
| `PECS_ROUTE_ADVERTISE_MS` | 30000 | 0..3600000 | 0 disables adverts |
| `PECS_ROUTE_ADVERTISE_LIFETIME_MS` | 90000 | 0..86400000 | 0 disables route aging |
| `PECS_ADVERT_RATE_WINDOW_MS` | 1000 | 100..60000 | per-link advert rate window |
| `PECS_ADVERT_RATE_MAX` | 8 | 1..64 | adverts per window per link |
| `PECS_PAIR_REPLAY_SLOTS` | 4 | 1..15 | persisted consumed challenges |
| `PECS_BCAST_DEDUP_SLOTS` | 16 | 4..256 | 20 bytes of static RAM each |
| `PECS_OTA_MAX_PUBLISHERS` | 4 | 1..8 | trusted publisher keys |
| `PECS_REKEY_TOMBSTONE_FRAMES` | 16 | 0..255 (header fixes 16) | old-key straggler budget |
| `PECS_REPLAY_WINDOW` | 64 | fixed | one u64 anti-replay bitmap |

Derived values follow automatically: `PECS_MAX_PAYLOAD` is
`PECS_MAX_FRAME_SIZE - 34` (990 by default) and
`PECS_MAX_ENCRYPTED_PAYLOAD` is that minus the 8-byte sequence and the
16-byte tag (966). `PECS_QUEUE_OVERFLOW_POLICY` defaults to
`PECS_QUEUE_DROP_NEWEST`; `POPOPX_MAX_SUBSCRIPTIONS` is 8 and the RAM
memstore has 8 slots of 1024 bytes. The frozen wire numbers are exported
in `generated/pecs_constants.json` and checked by
`python3 scripts/gen_constants.py --check`.

## Integration order and bring-up checklist

1. Link the core plus one PAL source; call `popopx_pal_set()` before any
   crypto.
2. Smoke-test entropy: read 32 bytes with `popopx_random()` and require
   `POPOPX_OK`; an all-zero source must fail here.
3. Smoke-test the clock: two calls to `time_ms` must be non-decreasing,
   and the tick must advance without wall-clock input.
4. Provision seed, trust anchor and credential into storage; run
   `popopx_init()` and expect `POPOPX_OK`.
5. Run the host loopback test (or two boards) until `POPOPX_EVENT_PEER_UP`
   arrives; confirm the peer credential verified.
6. Connect with `popopx_connect()` (or pair first with `popopx_pair()`),
   then `popopx_subscribe()` and `popopx_publish()`; check
   `POPOPX_EVENT_MESSAGE` payloads round-trip.
7. Exercise `popopx_rekey()` from the initiator and confirm traffic
   continues through the tombstone window.
8. Force a handshake stall and confirm the slot becomes
   `POPOPX_PEER_FAILED` (with `POPOPX_ERR_TIMEOUT` at the session level)
   and that recovery is explicit.
9. Verify OTA: `popopx_ota_begin()`, streamed `popopx_ota_update()`,
   `popopx_ota_finish()`, and a rejected image leaving the boot slot
   untouched.
10. Measure the ELF with the target `size -B` and compare against the
    size budget before shipping.

## CI checklist

The host job in `.github/workflows/ci.yml` runs:

```sh
python3 scripts/gen_constants.py --check
sh scripts/check-docs.sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j"$(nproc)"
ctest --test-dir build-release --output-on-failure
cmake -S . -B build-sanitize -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-sanitize -j"$(nproc)"
ctest --test-dir build-sanitize --output-on-failure
cmake -S . -B build-variant -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-DPECS_MAX_ROUTES=24 -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8"
cmake --build build-variant -j"$(nproc)"
ctest --test-dir build-variant --output-on-failure
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Release \
  -DPECS_BUILD_TOOLS=OFF -DPECS_FUZZ_ITERATIONS=200000
cmake --build build-fuzz --target test_fuzz -j"$(nproc)"
ctest --test-dir build-fuzz -R '^test_fuzz$' --output-on-failure
cmake -S . -B build-stack -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-fstack-usage"
cmake --build build-stack --target pecs -j"$(nproc)"
python3 scripts/stack-usage.py build-stack --top 20
```

The coverage job builds with `-DPECS_COVERAGE=ON` and enforces
`gcovr --filter 'core/' --fail-under-line 93`. Release, sanitizer, variant
and fuzz runs must all stay green: the variant build proves the macros are
really compile-time, and ASan/UBSan catch pointer and arithmetic bugs that
the functional tests miss. The stack-usage step is report-only: it parses
the GCC/Clang `.su` files and prints the largest frames, flagging dynamic
or unbounded ones so a port can budget its stack.

Firmware targets add a size gate. `scripts/check-size.py` runs
`<toolchain>-size -B` on the ELF, treats flash as `text + data` and RAM as
`data + bss` (the ESP32-S3 step reads the IDF image report instead), and
compares the result with `scripts/size-budgets.json`. Schema 2 keeps three
tiers per board:

| tier | meaning | CI effect |
|------|---------|-----------|
| `minimal` | calibrated +1% | warning only |
| `recommended` | calibrated +3% | **gate**; the default `--tier` |
| `full` | calibrated +10% | hard cap, fails even under a wider tier |

The ladder must be monotonic — `check-size.py` exits 2 otherwise. The JSON
is the single source of truth for the numbers; the v1.2.1 values are the
measurements of CI run 47720704686 with the tier headroom applied. Example
invocation:

```sh
python3 scripts/check-size.py --board stm32-f407 \
    --elf build-f407/pecs_stm32_demo.elf --size-tool arm-none-eabi-size \
    --tier recommended
```

## Common pitfalls

1. **A wall clock instead of a monotonic tick.** RTC corrections and NTP
   steps break deadline arithmetic; a backward step can postpone a
   handshake timeout indefinitely. Use milliseconds since boot, and mind
   the 32-bit `cfg.time_ms` wrap after about 49.7 days.
2. **An entropy stub that returns zeros.** `popopx_random()` catches the
   all-zero case and fails closed, which shows up as
   `POPOPX_ERR_CRYPTO` during identity generation or the first handshake.
   Do not "fix" it by returning a constant or a seeded PRNG; hook a real
   CSPRNG.
3. **A blocking `send()` in the transport.** The callback runs inside the
   frame path (`popopx_transport_receive()`, `popopx_poll()`); sleeping on
   a UART or BLE buffer there freezes timeouts and the whole state
   machine. Copy into a bounded queue and return.
4. **Missing the 2-byte length prefix.** Adapters that feed raw byte
   chunks to `popopx_transport_receive()` corrupt the router with partial
   frames. Collect exactly the prefix length, validate it against
   `[34, 1024]`, then inject one complete frame; resynchronise on a bad
   length.
5. **A mismatched link index.** `cfg.link` must be below
   `PECS_MAX_LINKS` and must agree with the route entries and the
   adapter's `send()` link argument. The ESP32 example uses link 0 on
   UART1; the Zephyr example uses link 1.
6. **Non-durable storage.** The two-slot CRL transaction assumes every
   write and erase it saw succeed survives power loss. A backend that
   acknowledges writes it did not persist can lose the newest list, and
   a RAM-only backend silently re-enables revoked credentials after
   reboot.
7. **`DROP_OLDEST` with concurrent producers and consumers.** The policy
   is only valid under the router's single-threaded contract; otherwise
   it violates the lock-free SPSC ring. Keep the default
   `PECS_QUEUE_DROP_NEWEST` or serialise access.
8. **Mistaking `session_timeout_ms` for an idle timeout.** It only bounds
   the handshake and identity bind. Long-lived established sessions need
   an application-level liveness policy; poisoning is reserved for
   protocol failures.

# PECS Mobile Profile & BLE GATT / UART mapping v0.3

This page is a normative profile for phone-to-device deployments of PECS
v1.2. It pins the handshake roles, the BLE GATT attribute layout and the
UART byte stream so that independently written phone SDKs and firmware
adapters interoperate. Anything not stated here follows [D2D](d2d.md),
[Sessions](sessions.md) and the normative
[PECS v1.0 specification](../PECS-v1.0.md). Reference adapters for this
profile ship in this repository — the NimBLE bridge in
`examples/esp32/main/app_ble_mobile.c` and the Zephyr GATT bridge in
`examples/zephyr_nrf52/src/app_ble_mobile.c`, both compiled only with
`CONFIG_APP_BLE_MOBILE` — and the adapter contract remains the one
documented in `include/popopx/transport.h`.

## Scope and role pinning

A phone app is the Noise **initiator** and the only side that may start a
rekey round. The embedded device is the **responder**. The full protocol
allows either side to initiate; this profile narrows that freedom so both
ends can be implemented without negotiation.

| Function | Phone | Device |
|----------|-------|--------|
| First Noise handshake message | sends (initiator) | answers (responder) |
| `popopx_connect()` | initiator path | not used (responder; see recovery below) |
| Rekey starter | `popopx_rekey()` | never; responder returns `POPOPX_ERR_NOTFOUND` |
| Credential presentation | as initiator | as responder |

In the SDK an initiator slot is armed by `popopx_connect()`; a responder
slot is created when a `POPOPX_CTRL_HANDSHAKE` control frame arrives from
an unknown peer (`core/popopx.c`). A device therefore leaves
`popopx_connect()` out of its normal path: it waits for the phone to start
the handshake (the slot-recovery exception is noted below).

## BLE GATT service

The profile allocates one vendor service and five characteristics: the
two transport characteristics every adapter implements, plus three
provisioning characteristics. The UUIDs below are part of Mobile Profile
v0.3 (not values exported by the SDK); the phone stack and the device
adapter must both use them verbatim.

```
Service   5ec50001-706f-4f70-8a2b-706f706f7821
  RX      5ec50002-706f-4f70-8a2b-706f706f7821   Write + Write Without Response
  TX      5ec50003-706f-4f70-8a2b-706f706f7821   Notify
    CCCD  0x2902 (Client Characteristic Configuration) on TX
  Offer   5ec50004-706f-4f70-8a2b-706f706f7821   Read
  Auth    5ec50005-706f-4f70-8a2b-706f706f7821   Read + Write
  CRL     5ec50006-706f-4f70-8a2b-706f706f7821   Write + Write Without Response
```

- RX carries phone -> device units; TX carries device -> phone units.
- TX must not notify before the phone has written the CCCD notify bit.
- Offer, Auth (Authorization) and CRL are the provisioning
  characteristics described in the next section. They are outside the
  Noise session; acceptance is gated by the pinned mobile-authority key.
- Recommended ATT MTU is at least 247 bytes, leaving 244 bytes per
  notification or write. Larger payloads are handled below.
- PECS security is end-to-end and independent of BLE pairing. Link-layer
  encryption (LE Security Mode 1) is recommended but is not a substitute
  for the Noise handshake.
- Give BLE its own device link index (the adapter contract in
  `transport.h` documents `link = 1`) and keep `cfg.link` consistent with
  the router's route entries.

## Provisioning characteristics

The three extra characteristics let a phone that holds the mobile
authority key provision a device over BLE instead of a programmer:

- **Offer (5ec50004, Read).** Returns the UTF-8 pairing offer URI without
  a terminator, `popopx://pair?v=1&d=...`, exactly as
  `popopx_pair_offer_create()` + `popopx_pair_offer_uri()` produce it.
  The URI is signed by the device identity and is regenerated after boot
  and after each phone connection; it may be empty before initialisation.
  The reference adapters also print it on the serial console as the QR
  content, so the phone can scan the QR code or read this characteristic.
  The normative grammar, the 121-byte binary layout behind the URI, the
  validation pipeline and the cross-platform vector corpus are fixed by
  the [Offer contract](offer-contract-v0.3.md).
- **Auth (5ec50005, Read + Write).** The write carries one complete
  encoded credential — the `popopx_credential_encode()` output with the
  signature appended, at most `PECS_CRED_MAX_SIZE` (193) bytes, no length
  prefix. The device accepts it only when it decodes, its `subject`
  equals the device's own public key, its signature verifies under the
  pinned mobile-authority key, and it carries `PECS_CAP_MESSAGE`; it is
  then persisted under storage key `pair` and the PECS handle is
  reinitialised so the credential loads. Verification and persistence
  happen before any change takes effect: a rejection or a failed store
  leaves the previous credential and the live handle untouched. The
  read returns the application status as three fields, no terminator:
  `state (1 byte) | reason (1 byte) | UTF-8 text`. The state byte walks
  IDLE (0, nothing pushed yet) → RECEIVED (1, push queued) → VERIFYING
  (2) → STORED (3, verified and persisted, handle reload pending) →
  APPLIED (4, device reinitialised with the new credential), or FAILED
  (5) with the low 8 bits of the applying `POPOPX_ERR_*` code in the
  reason byte. The text reads `awaiting credential`, `credential
  stored`, `credential stored; init failed` or `credential rejected
  (<code>)`. The status survives a disconnect on purpose: after
  reconnecting, the phone can still read whether its last credential
  verified, stored and became live.
- **CRL (5ec50006, Write + Write Without Response).** Two forms share
  the characteristic, selected by the first byte. A write starting with
  the CRL magic `'P'` (0x50) is the legacy whole-CRL form: it carries
  one complete signed CRL, at most `PECS_CRL_MAX_SIZE` (760) bytes — a
  56-byte header, up to 16 40-byte entries and a 64-byte signature —
  stored with `popopx_crl_store()` against the pinned mobile-authority
  key. A 'P'-leading write shorter than 120 bytes (56-byte header plus
  64-byte signature) or longer than 760 is rejected up front with
  Invalid Attribute Length and never reaches the provisioning queue.
  Any other first byte starts the fragment protocol below. Epoch rules
  are unchanged: a CRL that is not strictly newer than the stored one
  fails with `POPOPX_ERR_VERSION`, and the A/B slot commit keeps the
  previous list intact on a torn write.
- **Fail-closed pinning.** The authority key is a build-time pin, 64 hex
  characters in `CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`. When the pin is
  empty or unparsable, every Auth and CRL write is rejected with
  `POPOPX_ERR_CREDENTIAL` and pairing stays QR-only; there is no runtime
  setter. Both written payloads are public artifacts (a signed credential
  and a signed revocation list), which is why they do not need an
  encrypted session — but only the holder of the authority private key
  can create a payload the device accepts.
- **Push delivery is queued, not applied inline.** The BLE stack handler
  only validates and enqueues the push; the application
  thread verifies, persists and applies it. The queue holds one push
  being applied plus one pending push, and a write that finds both slots
  occupied is rejected at the ATT layer with Insufficient Resources. A
  later write can therefore never overwrite a push the device has not
  processed yet. A CRL fragment reassembly in progress is not a queue
  slot: it enters the queue only when COMPLETE validates, and if the
  queue is full at that point the reassembled message is kept so a
  retried COMPLETE can deliver it.

## CRL fragmentation (v0.3)

A CRL characteristic write whose first byte is not `'P'` starts the
fragment protocol. Every fragment frame is one physical GATT write
(offset 0) that fits the phone's write capacity; the phone splits a CRL
that exceeds it into one BEGIN sequence followed by ordered CHUNKs and a
COMPLETE:

| Frame | Layout |
|-------|--------|
| BEGIN | `'B' (0x42) \| tx_id (1) \| part (1) \| payload slice` |
| CHUNK | `'K' (0x4B) \| tx_id (1) \| seq u16 LE \| offset u16 LE \| data` |
| COMPLETE | `'E' (0x45) \| tx_id (1)` |

The BEGIN logical payload is 38 bytes — declared CRL `total` (u16 LE,
120..760) | `epoch` (u32 LE) | SHA-256 digest of the whole CRL (32) —
and is sliced by the phone's write capacity into one to three physical
writes whose `part` indices run 0, 1, 2 in order. At the default ATT MTU
23 (20-byte writes) the slices are 17 / 17 / 4 payload bytes; a phone
with 41 bytes of write capacity sends all 38 in one write. CHUNK
sequence numbers start at 0 and offsets are absolute byte positions, so
the device checks `seq` and `offset` against its running state: a gap, a
duplicate, a wrong `tx_id` or data past `total` drops the reassembly.
COMPLETE is accepted only after every declared byte arrived; the device
recomputes SHA-256 over the reassembled bytes and compares it with the
digest from BEGIN. Only a complete, digest-matched CRL enters the
provisioning queue, where `popopx_crl_store()` still runs Ed25519
verification and the atomic A/B persistence — so a failed or aborted
push can never overwrite the stored CRL.

Fragmentation failure semantics:

- A duplicate BEGIN for the transaction already in progress drops that
  reassembly; a BEGIN with a different `tx_id` supersedes any stale one.
- A reassembly that sees no accepted fragment for 10 s is dropped. The
  device advances this clock from its housekeeping loop (the reference
  core does it in `pecs_ble_tick()`, called periodically with a monotonic
  millisecond clock).
- Every BLE connect and disconnect clears the reassembly, like the RX,
  TX and mailbox state.
- Malformed frames and out-of-order fragments are rejected at the ATT
  layer with Invalid Attribute Length (the reassembly is dropped); a
  digest mismatch is rejected the same way; a full provisioning queue at
  COMPLETE returns Insufficient Resources and keeps the reassembly.

## BLE framing and flow control

Every GATT write and every notification carries one length-prefixed unit:

```
u16 LE length | one complete PECS D2D frame (length in [34, 1024])
```

The 2-byte prefix is the frame length only, not including the prefix
itself. The receiver rejects a unit shorter than `PECS_D2D_HEADER_SIZE`
(34) or longer than `PECS_MAX_FRAME_SIZE` (1024, the default) exactly as
`examples/esp32/main/link_uart.c` does, and resynchronises on the next
length prefix.

- RX: keep each write at or below `ATT MTU - 3` bytes. A unit larger than
  that is sent as several consecutive writes (each with offset 0); the
  adapter concatenates the byte stream, so the length prefix and the
  frame may arrive split across writes. GATT long writes
  (Prepare/Execute) are not part of this profile — the Zephyr reference
  adapter rejects a non-zero offset with Invalid Offset — and a phone
  must not depend on them.
- TX: a unit larger than `ATT MTU - 3` starts with the 2-byte prefix in the
  first notification and continues in following notifications until the
  prefix length is satisfied. The phone concatenates the bytes; a
  notification never begins a new unit while the previous one is
  incomplete.

Flow control is bounded-queue based, not ack based. PECS v1.2 defines
exactly two frame types, `PECS_FRAME_DATA` (1) and `PECS_FRAME_CONTROL`
(2); there is no wire-level acknowledgement frame to throttle on. Keep
both adapter queues bounded, use Write (with response) when the phone
needs ATT-level backpressure, and treat notification loss as normal: the
session sequence number plus the 64-frame anti-replay window reject
duplicates, and recovery is an application-level retry. On the device the
router RX ring is `PECS_RX_QUEUE_BYTES` (default 8192) and its overflow
policy defaults to `PECS_QUEUE_DROP_NEWEST`; `PECS_QUEUE_DROP_OLDEST` is
valid only under the router's single-threaded contract. During a rekey,
up to `PECS_REKEY_TOMBSTONE_FRAMES` (16) old-key frames are tolerated in
both directions before the session fails closed.

Exactly one phone is served at a time. A second concurrent BLE connection
is terminated immediately with the Connection Limit Exceeded error, and
every connect and disconnect clears the reassembly prefix, any partial
frame, the TX queue, both pending push slots and any CRL fragment
reassembly, so no state leaks from one connection into the next. On the
TX side at most one notification is in flight; the next chunk is handed
to the stack as soon as the previous one completes, which keeps units
ordered without ever blocking the caller.

TX progress is observable and bounded in time. The adapter exposes a TX
state machine — IDLE, QUEUED, SENDING, WAIT_NOTIFY_COMPLETE, NEXT_CHUNK,
FRAME_COMPLETE — and latches a failure code: QUEUE_FULL, SUBMIT_FAILED,
NOTIFY_TIMEOUT, DISCONNECTED or STALE_GENERATION. A notification whose
completion callback does not arrive within 5 s fails the whole queue:
queued units are dropped, a generation counter is bumped so a late
completion cannot revive them, the state returns to IDLE and
NOTIFY_TIMEOUT is latched. Timeouts are checked from the adapter's
housekeeping loop, not from a timer interrupt; the same tick drives the
10 s CRL reassembly timeout. A late completion after a disconnect or
timeout latches STALE_GENERATION instead of touching the new link's
state.

## Concurrency contract

The device-side adapter must respect the SDK's threading contract; a BLE
stack delivers events on its own task, which is exactly where these rules
bite:

- The entire `popopx_*` / `popopx_router_*` surface is a thread API, not
  an ISR API. No router or handle call may run in interrupt context.
- The BLE RX handler may only copy the received bytes or one complete
  frame into the transport's own SPSC RX ring and return; the application
  thread drains it with `popopx_transport_receive()` or
  `popopx_router_handle()`.
- When the adapter core delivers a complete frame to a profile-owned
  callback while holding its own lock (the reference core's RX sink
  contract), that callback must not block, must not re-enter the profile
  and must not call any `popopx_*` function — those take their own locks
  and may call back into the transport. Hand the frame to a fixed-size
  application queue (the reference bridges use a message queue drained
  by the application thread) and return.
- Exactly one owner thread per router or high-level `popopx` handle calls
  `handle`, `poll`, `tick`, `advertise` and the route/signer setters.
  Calling into the handle from the BLE task while the application thread
  also does requires a PAL lock or a queue between them.
- `PECS_QUEUE_DROP_OLDEST` is only valid under that single-thread
  contract; the default `PECS_QUEUE_DROP_NEWEST` ring stays lock-free
  between one producer and one consumer.
- The transport `send()` callback runs in the caller's context (the
  thread that called `handle`, `poll` or `advertise`). Post the notify to
  the BLE stack and return — never block waiting for a GATT send to
  complete, and never re-enter the same router.
- `popopx_router_tick()` and `popopx_router_advertise()` must run in the
  same context as `handle()`; plain `handle()` uses the timestamp of the
  most recent tick.

## UART mapping

A UART link uses the same unit framing at 115200 baud, 8 data bits, no
parity, 1 stop bit:

```
u16 LE length | complete PECS D2D frame
```

This is not a guess: `examples/esp32/main/link_uart.c` configures
`.baud_rate = 115200`, `UART_DATA_8_BITS`, `UART_PARITY_DISABLE`,
`UART_STOP_BITS_1` with hardware flow control disabled, writes the length
prefix as `len & 0xff` then `len >> 8`, and drops any length below
`PECS_D2D_HEADER_SIZE` or above its frame buffer. The same framing is
documented in `examples/esp32/README.md` and used by the nRF52840 example
(`examples/zephyr_nrf52/nrf52840dk_nrf52840.overlay` sets
`current-speed = <115200>` on UART1) and the RP2040 example
(`uart_init(LINK_UART, 115200)` in `examples/rp2040/src/main.c`). The
ESP32 firmware registers this link as link 0; the Zephyr example uses
link 1. The link index is local to each node and must match its route
entries.

## Lifecycle: provisioning, connect and rekey

Credentials are provisioned before `popopx_init()`:

1. The device holds an Ed25519 identity seed, the issuer trust anchor
   (32 bytes) and a credential whose subject is the device public key.
2. `popopx_init()` loads the credential persisted under storage key
   `pair` only if it decodes and verifies against the anchor; otherwise
   the credential must be supplied later (for example `popopx_connect()`
   with `cred_buf`). First-boot provisioning may instead run
   `popopx_pair()` with a bearer.
3. Only then does the phone connect. In this profile the phone is always
   the initiator.

Reconnect always means a fresh Noise handshake. v0.3 has no session
resumption: there is no resumption ticket, PSK or cached traffic key in
the API, and every link loss discards the session. The credential is
presented again inside the new session.

The phone drives rekey. `popopx_rekey()` rotates keys only for ACTIVE
slots that this node initiated; it returns `POPOPX_OK` if at least one
round started and `POPOPX_ERR_NOTFOUND` when no ACTIVE initiator slot
exists. A responder therefore gets `POPOPX_ERR_NOTFOUND`, and the
session-level starter rejects a responder with `POPOPX_ERR_STATE`. Old
keys stay valid until the round commits; stragglers are bounded by
`PECS_REKEY_TOMBSTONE_FRAMES`.

Peer slots move through `POPOPX_PEER_FREE`, `HANDSHAKE`, `WAIT_CRED`,
`ACTIVE` and `FAILED`. A `FAILED` slot can be re-armed by
`popopx_connect()`. Note the asymmetry: inbound handshake frames do not
revive a `FAILED` slot, and against an `ACTIVE` or `FAILED` slot the
device drops the new handshake, so a device that hit its handshake
deadline must be re-initialised or deliberately call
`popopx_connect()` before the phone can reconnect. Surface that
condition to the user instead of retrying silently. The reference
bridges re-initialise on every tracked disconnect: the BLE event clears
the profile and schedules `popopx_deinit()` + re-init on the sole
popopx-owner thread, so every new connection handshakes against a fresh
handle.

## Security profile

The following settings are mandatory in this profile.

```c
popopx_config cfg;
memset(&cfg, 0, sizeof(cfg));
cfg.identity = &device_id;       /* provisioned before init */
cfg.trust_anchor = issuer_pub;   /* 32-byte Ed25519 issuer key */
cfg.storage = &nvs_storage;
cfg.transport = &ble_transport;
cfg.policy_caps = PECS_CAP_MESSAGE;
cfg.link = 1;                    /* BLE adapter link */
cfg.session_timeout_ms = 30000;
cfg.time_ms = monotonic_ms;      /* monotonic milliseconds */
cfg.time_ms_ctx = &clock;
```

- **Trust anchor.** The 32-byte issuer key must be set. Without it peer
  credentials and pairing are rejected with `POPOPX_ERR_CREDENTIAL`, and
  `fail_closed` with either the anchor or storage missing makes
  `popopx_init()` return `POPOPX_ERR_NOTFOUND`.
- **Entropy is fail-closed.** `popopx_random()` returns
  `POPOPX_ERR_ARG` for a NULL buffer, `POPOPX_ERR_CRYPTO` when the PAL
  hook is missing or fails, and also `POPOPX_ERR_CRYPTO` after wiping an
  all-zero "successful" read. There is no degraded mode: the handshake
  aborts instead of using weak randomness. The checks live in
  `core/hmac.c` (`popopx_random`), not in the PAL registry.
- **Deadline.** Set `cfg.session_timeout_ms = 30000` and wire
  `cfg.time_ms` to a monotonic millisecond clock. `popopx_init()` returns
  `POPOPX_ERR_TIME` if a timeout is configured without a clock. The
  timeout covers the handshake and identity bind only, not the lifetime
  of an established session.
- **Poison on timeout.** Expiry poisons the session: key material is
  wiped, the phase becomes FAILED, `POPOPX_ERR_TIMEOUT` (-17) is
  returned, and further read/write/seal/open calls fail with
  `POPOPX_ERR_STATE`. At the high-level API the slot is wiped and marked
  `POPOPX_PEER_FAILED`; `POPOPX_EVENT_PEER_DOWN` is emitted only if the
  slot had reached ACTIVE, so a handshake-stage death is silent at the
  event level and must be detected with `popopx_peer_state()`.
- **Provisioning authority.** The Offer, Auth and CRL characteristics
  are outside the Noise session: the device accepts a credential or CRL
  only when it verifies under the pinned mobile-authority Ed25519 key
  (`CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`; an empty pin rejects every
  push and keeps pairing QR-only). A credential must also bind to the
  device's own public key and carry `PECS_CAP_MESSAGE`. The authority
  private key is the only thing standing between a nearby BLE writer
  and the device's stored credential, so treat it as a provisioning
  secret.
- Treat a poisoned or FAILED session as a user-visible failure. Never
  retry it silently in the background; recovery is an explicit new
  handshake (or a re-arm via `popopx_connect()`).

## Client conformance (informative)

This section is informative; the wire text above is the contract. The current state of the two phone clients is tracked in [Interop evidence](interop-evidence.md) and in the [cross-platform reconciliation report](../reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md): Android `feat/android-parity` @ `23003e3b1` speaks the binary credential, B/K/E fragment and signed-int8 Auth-status contract end to end and reads the `0004` value as the firmware URI text, routing it through `popopxPecsOfferValidate` (code-verified); iOS `feat/ios-dev` @ `6d97c67e2` implements the same binary contract and its Offer parser accepts the firmware `popopx://pair?v=1&d=` URI and validates the embedded 121-byte `0xB8` offer (source-verified), while its live UI still drives the JSON control path and the Noise session has no production call site. Released builds of both apps lag behind these branches, and neither client initiates the role-locked rekey. No client/board combination has been verified on hardware yet. The earlier 2026-12-07 reconciliation snapshot (`7287f9702` / `6bd192f7f`) is historical.

## Conformance checklist

- [ ] One vendor service with the transport pair RX (Write and Write
  Without Response) and TX (Notify, with a CCCD); the provisioning
  characteristics Offer (Read), Auth (Read + Write) and CRL (Write and
  Write Without Response) when BLE provisioning is implemented.
- [ ] Every unit starts with a 2-byte little-endian length prefix and
  contains exactly one D2D frame; lengths outside [34, 1024] are
  rejected.
- [ ] RX writes stay at or below `ATT MTU - 3`; larger units are split
  over consecutive writes and the adapter reassembles on the length
  prefix. GATT Prepare/Execute long writes are not required.
- [ ] Auth and CRL pushes verify against the pinned mobile-authority key;
  an empty pin rejects every push and leaves QR pairing available.
- [ ] Auth and CRL pushes are applied only after verification and
  persistence succeed; a failed push leaves the previous credential in
  place, and a full push queue rejects the write with Insufficient
  Resources instead of overwriting an unprocessed push.
- [ ] The Auth read returns `state | reason | text`: the state byte walks
  IDLE, RECEIVED, VERIFYING, STORED, APPLIED or FAILED, the reason byte
  carries the applying `POPOPX_ERR_*` code on failure, and the status
  survives a reconnect.
- [ ] One phone at a time; a second concurrent connection is terminated
  with the Connection Limit Exceeded error, and every connect and
  disconnect resets the RX prefix, any partial frame, the TX queue, the
  pending push slots and any CRL fragment reassembly.
- [ ] A 'P'-leading CRL write is the legacy whole-CRL form and must fit
  `PECS_CRL_MAX_SIZE` (760 bytes); a write shorter than 120 bytes is
  rejected with Invalid Attribute Length before it can enter the queue.
- [ ] CRL fragments: BEGIN parts 0..2 in order (38-byte payload: total |
  epoch | SHA-256), CHUNK `seq`/`offset` strictly in order, and
  COMPLETE delivers to the provisioning queue only when the declared
  length and digest match; a 10 s idle timeout, a disconnect, a
  duplicate BEGIN or any out-of-order frame drops the reassembly
  without touching the stored CRL.
- [ ] TX notification timeouts are enforced: a completion that does not
  arrive within 5 s drops the queued units, bumps the generation and
  latches NOTIFY_TIMEOUT, and the failure codes (QUEUE_FULL,
  SUBMIT_FAILED, NOTIFY_TIMEOUT, DISCONNECTED, STALE_GENERATION) are
  observable.
- [ ] ATT MTU of at least 247 requested; adapter queues are bounded and
  the router overflow policy is explicit.
- [ ] Identity, trust anchor and credential provisioned before
  `popopx_init()`; the phone starts every connection.
- [ ] Every reconnect performs a fresh Noise handshake; no state is
  resumed.
- [ ] Rekey is initiated only by the phone; the device never calls
  `popopx_rekey()`.
- [ ] `session_timeout_ms = 30000` with a monotonic `time_ms`; timeouts
  and poisoned sessions are reported to the user.
- [ ] UART links, if used, run 115200 8N1 with the same framing.

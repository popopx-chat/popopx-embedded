# API reference

All public headers live under `include/popopx/`. Include `popopx/pecs.h` for
the v1.0 protocol core, or `popopx/popopx.h` for the v1.2 high-level handle
(it includes `pecs.h` and the new headers).

## High-level API (`popopx.h`)

```c
int popopx_init(popopx *h, const popopx_config *cfg);
int popopx_pair(popopx *h, const popopx_pair_bearer *bearer,
                uint32_t timeout_ms);
int popopx_connect(popopx *h, const uint8_t peer_pub[32],
                   const uint8_t *cred_buf, size_t cred_len);
int popopx_publish(popopx *h, const char *topic, const void *payload,
                   size_t payload_len);
int popopx_subscribe(popopx *h, const char *topic);
int popopx_poll(popopx *h, popopx_event *ev);
int popopx_peer_state(popopx *h, const uint8_t peer_pub[32]);
int popopx_rekey(popopx *h);
int popopx_authorization_check(popopx *h, const uint8_t *cred_buf,
                               size_t cred_len,
                               const uint8_t expected_subject[32]);
int popopx_authorization_check_chain(popopx *h,
                                     const uint8_t *const *creds,
                                     const size_t *lens, size_t count,
                                     const uint8_t expected_subject[32]);
int popopx_stats(const popopx *h, popopx_stats_snapshot *out);
int popopx_transport_receive(popopx *h, uint8_t link, const uint8_t *frame,
                             size_t len);
void popopx_deinit(popopx *h);
```

`popopx_peer_state()` returns the `popopx_peer_lifecycle` of the slot that
tracks one peer identity: `POPOPX_PEER_FREE` (0), `POPOPX_PEER_HANDSHAKE`
(1), `POPOPX_PEER_WAIT_CRED` (2), `POPOPX_PEER_ACTIVE` (3) or
`POPOPX_PEER_FAILED` (4). `popopx_rekey()` starts a key rotation on every
ACTIVE slot this handle initiated, returns `POPOPX_OK` if at least one round
started and `POPOPX_ERR_NOTFOUND` when only responder slots (or none) exist;
rounds finish inside later `popopx_poll()` calls. A FAILED slot is re-armed
by calling `popopx_connect()` again.

The v1.2 configuration fields are:

```c
uint32_t session_timeout_ms;    /* handshake/bind deadline, 0 = off */
uint32_t (*time_ms)(void *ctx); /* monotonic ms, required if timeout set */
void *time_ms_ctx;
```

Configuring `session_timeout_ms` without `time_ms` fails `popopx_init()`
with `POPOPX_ERR_TIME` (-7). `popopx_poll()` services the deadline for every
busy slot and emits no `POPOPX_EVENT_PEER_DOWN` for a peer that was never
ACTIVE. Control payloads inside D2D CONTROL frames start with one of
`POPOPX_CTRL_HANDSHAKE` (0x01), `POPOPX_CTRL_CREDENTIAL` (0x02) or
`POPOPX_CTRL_REKEY` (0x03).

### Authorization gate

`popopx_authorization_check()` is the single decision point for one
credential. It:

- runs `popopx_credential_verify()` against the pinned trust anchor with the
  configured wall clock;
- compares `cred.subject` with `expected_subject` in constant time;
- applies the time-trust rule: with no wall clock available — the time
  callback is NULL or returns 0 — a credential that carries any non-zero
  validity window (`not_before` or `not_after`) is denied with
  `POPOPX_ERR_TIME`, even when only `not_after` is set;
- consults the loaded CRL: a valid list containing the credential's
  `(subject, serial)` pair denies with `POPOPX_ERR_CREDENTIAL`; when no
  valid list is loaded, `fail_closed = 1` denies with `POPOPX_ERR_NOTFOUND`
  while `fail_closed = 0` lets the credential through.

Fail-open covers list availability only: revocation of a known subject is
always denied. Every refusal increments the `authz_denied` counter, and a
handle without a pinned anchor denies with `POPOPX_ERR_CREDENTIAL`. Returns
`POPOPX_OK`, `POPOPX_ERR_ARG`, `POPOPX_ERR_CREDENTIAL`, `POPOPX_ERR_TIME` or
`POPOPX_ERR_NOTFOUND`.

The handle calls the gate itself when a peer credential arrives in the
handshake, when `popopx_connect()` validates its own `cred_buf` argument,
and at init when it adopts the credential persisted under
`PECS_STORE_KEY_PAIR`. The CRL is loaded first, so a revoked or
subject-mismatched stored credential is not adopted (`own_cred_len` stays
0).

`popopx_authorization_check_chain()` is the delegation-aware form: it
accepts a root-first chain of 1 .. `PECS_CRED_MAX_CHAIN` credentials,
re-runs the chain verification against the pinned anchor, requires the leaf
subject to equal `expected_subject` in constant time and consults the CRL
for every link — revoking an intermediate key denies the whole chain. The
time-trust and fail-open/fail-closed rules are unchanged; every refusal
except `POPOPX_ERR_ARG` counts in the same `authz_denied` counter.
`popopx_authorization_check()` is exactly the depth-1 case.

### Runtime counters

```c
typedef struct popopx_stats_snapshot {
    uint32_t events_posted;   /* events enqueued successfully          */
    uint32_t events_dropped;  /* pending-queue overflows (drop-newest) */
    uint32_t authz_denied;    /* authorization_check refusals          */
    uint32_t pending;         /* queued events, sampled at call time   */
    uint32_t peers_active;    /* ACTIVE slots, sampled at call time    */
} popopx_stats_snapshot;
```

`popopx_stats()` fills a snapshot of the runtime counters. `events_posted`
counts events that were successfully enqueued; `events_dropped` counts
pending-queue overflows under the drop-newest policy — when the fixed ring
is full the newest event is discarded. `authz_denied` counts every refusal
from `popopx_authorization_check()`, including the init-time adoption probe.
`pending` and `peers_active` are sampled at call time; the other fields are
cumulative. NULL arguments return `POPOPX_ERR_ARG`.

The handle drives Noise handshakes, credential exchange, the two-layer
permission model and topic pub/sub over frozen v1 data frames. Start with
[Quickstart](quickstart.md); the v1.1 subsystems have their own pages:

- [Pairing](pairing.md) — `pecs_pairing.h`: offers, URIs, bearer contract.
- [Revocation](revocation.md) — `pecs_revocation.h`: signed CRLs.
- [Secure storage](secure-storage.md) — `secure_storage.h` (signer vtable)
  and `storage.h` (persistence adapter, `popopx_memstore`).
- `transport.h` — the one-function transport adapter plus the BLE GATT
  reference adapters (Mobile Profile v0.3: ESP32-S3 NimBLE and nRF52840
  Zephyr bridges over the shared `examples/interop/pecs_ble_profile.h`
  core).

The v1.2 behaviour is described in [Sessions](sessions.md),
[D2D frames and routing](d2d.md), [Signed OTA](ota.md) and
[Security](security.md).

## Configuration (`pecs_config.h`)

| macro | default | meaning |
|-------|---------|---------|
| `PECS_VERSION_STRING` | `"1.2.1"` | SDK version |
| `PECS_MAX_FRAME_SIZE` | 1024 | whole D2D frame bound |
| `PECS_D2D_HEADER_SIZE` | 34 | frame header |
| `PECS_MAX_PAYLOAD` | 990 | `MAX_FRAME_SIZE - 34` |
| `PECS_RX_QUEUE_BYTES` | 8192 | router RX ring |
| `PECS_MAX_ROUTES` | 16 | routing table |
| `PECS_MAX_LINKS` | 4 | links per router |
| `PECS_MAX_TTL` | 16 | recommended TTL ceiling |
| `PECS_NOISE_MAX_HS_PAYLOAD` | 256 | payload per handshake message |
| `PECS_CRED_MAX_SIZE` | 193 | credential wire bound |
| `PECS_MAX_PEERS` | 4 | high-level peer slots |
| `PECS_TOPIC_MAX` | 32 | application topic length limit |
| `PECS_CRL_MAX_ENTRIES` | 16 | entries per revocation list |
| `PECS_ROUTE_ADVERTISE_MS` | 30000 | route advert cadence, 0 disables |
| `PECS_ROUTE_ADVERTISE_LIFETIME_MS` | 90000 | learned-route aging window, 0 disables |
| `PECS_ADVERT_RATE_WINDOW_MS` | 1000 | per-link advert rate window |
| `PECS_ADVERT_RATE_MAX` | 8 | adverts accepted per link per window |
| `PECS_BCAST_DEDUP_SLOTS` | 16 | broadcast dedup table slots |
| `PECS_OTA_MAX_PUBLISHERS` | 4 | trusted publisher keys per OTA begin |
| `PECS_REKEY_TOMBSTONE_FRAMES` | 16 | old-key frames tolerated after a rekey |
| `PECS_PAIR_REPLAY_SLOTS` | 4 | persisted pairing replay ring slots (1 .. 15) |

Compile-time only; there is no runtime configuration and no allocation.
The frozen wire numbers are also exported in `generated/pecs_constants.json`
and cross-checked by `scripts/gen_constants.py --check` in CI.

## PAL (`pecs_pal.h`)

```c
void popopx_pal_set(const popopx_pal *pal);
const popopx_pal *popopx_pal_get(void);
const popopx_pal *popopx_pal_posix(void);
const popopx_pal *popopx_pal_baremetal(void);
const popopx_pal *popopx_pal_freertos(void);
const popopx_pal *popopx_pal_zephyr(void);
```

The bare-metal PAL is wired with `popopx_pal_baremetal_set_entropy()` and
`popopx_pal_baremetal_set_time()` (see the ESP32 and RP2040 examples).

## Identity (`pecs_identity.h`)

```c
int popopx_identity_generate(popopx_identity *id);
int popopx_identity_from_seed(popopx_identity *id, const uint8_t seed[32]);
int popopx_identity_public(const popopx_identity *id, uint8_t pk[32]);
int popopx_identity_sign(const popopx_identity *id, const void *msg,
                         size_t len, uint8_t sig[64]);
int popopx_identity_verify(const uint8_t pk[32], const void *msg,
                           size_t len, const uint8_t sig[64]);
int popopx_identity_to_x25519(const popopx_identity *id,
                              uint8_t x_sk[32], uint8_t x_pk[32]);
uint64_t popopx_node_id(const uint8_t ed_pk[32]);
void popopx_identity_wipe(popopx_identity *id);
```

## Credentials (`pecs_credential.h`)

```c
int popopx_credential_encode(const popopx_credential *c, uint8_t *out,
                             size_t cap, size_t *out_len);
int popopx_credential_decode(popopx_credential *c, const uint8_t *buf,
                             size_t len);
int popopx_credential_issue(const popopx_identity *issuer,
                            popopx_credential *c, uint8_t *out, size_t cap,
                            size_t *out_len);
int popopx_credential_issue_signed(const popopx_signer *signer,
                                   popopx_credential *c, uint8_t *out,
                                   size_t cap, size_t *out_len);
int popopx_credential_issue_delegated(const popopx_signer *signer,
                                      const popopx_credential *parent,
                                      popopx_credential *child, uint8_t *out,
                                      size_t cap, size_t *out_len);
int popopx_credential_verify(popopx_credential *c, const uint8_t *buf,
                             size_t len, const uint8_t trust_anchor[32],
                             int64_t now_s);
int popopx_credential_verify_chain(popopx_credential *leaf,
                                   const uint8_t *const *chain,
                                   const size_t *chain_lens, size_t depth,
                                   const uint8_t trust_anchor[32],
                                   const popopx_time_info *time_info);
int popopx_credential_has_cap(const popopx_credential *c, uint16_t cap);
uint16_t popopx_credential_effective_caps(const popopx_credential *c,
                                          uint16_t local_policy);
int popopx_credential_permits(const popopx_credential *c, uint16_t required,
                              uint16_t local_policy);
```

Verification is anchored in v1.1: `trust_anchor` must be non-NULL and the
credential issuer must equal it. See [Credentials](credentials.md).

### Delegation chains

`popopx_credential_verify_chain()` verifies up to `PECS_CRED_MAX_CHAIN` (4)
links in one call. `chain[0]` is signed by the trust anchor and `chain[i]` by
`chain[i-1].subject`; `depth` must lie in `[1, PECS_CRED_MAX_CHAIN]`
(`POPOPX_ERR_ARG` otherwise). Each link is decoded and verified against its
parent key, and attenuation is re-checked at verify time instead of being
trusted from issuance: a SELF_ISSUED credential is accepted only at the root,
child capabilities must be a subset of the parent's (`POPOPX_ERR_CREDENTIAL`),
`child.not_before` must not precede the parent's, and a parent that expires
requires the child to expire no later (`POPOPX_ERR_TIME`). `leaf` may be NULL;
otherwise it receives the final credential. The `popopx_time_info` argument
states the clock's trust level: `now_s` is only meaningful with
`POPOPX_TIME_WALL`, while with `POPOPX_TIME_UNTRUSTED` (or a NULL
`time_info`) a link that carries a validity window is rejected with
`POPOPX_ERR_TIME` instead of being silently extended.

Chain verification proves validity, not authorization: the handle's
`popopx_authorization_check_chain()` re-runs it at the decision point,
pins the leaf subject and consults the CRL for every link.

## Sessions (`pecs_session.h`)

```c
int popopx_session_init(popopx_session *s, popopx_role role,
                        const popopx_identity *local);
int popopx_session_init_ex(popopx_session *s, popopx_role role,
                           const popopx_identity *local,
                           const uint8_t eph_priv[32]);
int popopx_session_init_provider(popopx_session *s, popopx_role role,
                                 const popopx_identity_provider *provider,
                                 const uint8_t eph_priv[32]);
int popopx_session_write(popopx_session *s, uint8_t *out, size_t cap,
                         const void *payload, size_t plen, size_t *out_len);
int popopx_session_read(popopx_session *s, const uint8_t *msg, size_t len,
                        uint8_t *payload, size_t cap, size_t *plen);
int popopx_session_remote_identity(const popopx_session *s, uint8_t ed_pk[32]);
int popopx_session_seal(popopx_session *s, const uint8_t *aad, size_t aad_len,
                        const void *pt, size_t pt_len, uint8_t *ct,
                        size_t cap, size_t *ct_len);
int popopx_session_open(popopx_session *s, uint64_t seq,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len, void *pt,
                        size_t cap, size_t *pt_len);
void popopx_session_wipe(popopx_session *s);
void popopx_session_set_timeout(popopx_session *s, uint32_t timeout_ms,
                                uint64_t now_ms);
int popopx_session_tick(popopx_session *s, uint64_t now_ms);
void popopx_session_poison(popopx_session *s);
int popopx_session_poisoned(const popopx_session *s);
void popopx_session_get_stats(const popopx_session *s,
                              popopx_session_stats *out);
uint64_t popopx_session_next_tx_seq(const popopx_session *s);
int popopx_session_rekey_seal_start(popopx_session *s, const uint8_t *aad,
                                    size_t aad_len, uint8_t *out, size_t cap,
                                    size_t *out_len, uint64_t *seq);
int popopx_session_rekey_respond(popopx_session *s, uint64_t seq,
                                 const uint8_t *start_aad,
                                 size_t start_aad_len,
                                 const uint8_t *reply_aad,
                                 size_t reply_aad_len, const uint8_t *in,
                                 size_t in_len, uint8_t *out, size_t cap,
                                 size_t *out_len, uint64_t *reply_seq);
int popopx_session_rekey_commit(popopx_session *s);
int popopx_session_rekey_finish(popopx_session *s, uint64_t seq,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *in, size_t in_len);
int popopx_session_rekey_abort(popopx_session *s);
```

`popopx_session_tick()` returns `POPOPX_ERR_TIMEOUT` (-17) and poisons the
session on expiry; it returns `POPOPX_OK` when no timeout is configured, the
session already FAILED, or the peer proof is verified. The counters in
`popopx_session_stats` are `tx_frames`, `rx_frames`, `replay_rejects`,
`auth_rejects`, `timeouts`, `poisons`, `rekeys` and `rekey_stragglers`; see
[Sessions](sessions.md) for the rekey sequencing.

## Identity provider (`secure_storage.h`)

```c
#define POPOPX_IDENTITY_PROVIDER_ABI 2

typedef struct popopx_identity_provider {
    uint8_t abi_version;                 /* must be ABI 2 */
    uint8_t public_key[32];              /* Ed25519 public key of the identity */
    int (*sign)(void *ctx, const void *msg, size_t len, uint8_t sig[64]);
    int (*dh)(void *ctx, uint8_t out[32], const uint8_t peer_u[32]);
    void *ctx;
} popopx_identity_provider;
```

ABI 2 keeps the static Ed25519 scalar inside the provider. `sign()` must
produce an Ed25519 signature under `public_key`; `dh()` must compute
`X25519(static_scalar, peer_u)` and reject an all-zero result
(`POPOPX_ERR_CRYPTO`) — that is also how a secure element without an
RTC/PAL RNG still runs the static Noise step. When `peer_u` is the
Montgomery base point, `dh()` returns the identity's Montgomery public key,
which the session uses to bind its static key. `popopx_session_init_provider()`
builds the same handshake transcript as `popopx_session_init_ex()` and
self-verifies the provider's identity-proof signature against the public key
before sending it (`POPOPX_ERR_CREDENTIAL` on mismatch); the seed never
enters the session state. `popopx_identity_provider_software()` returns a
software provider over a `popopx_identity`. Set `popopx_config.identity_provider`
before `popopx_init()`: a wrong ABI or a missing callback fails with
`POPOPX_ERR_ARG`, and a provider whose `public_key` differs from
`cfg.identity` fails with `POPOPX_ERR_BINDING`. See
[Secure storage](secure-storage.md).

## D2D (`pecs_d2d.h`)

```c
void popopx_router_init(popopx_router *r, uint64_t self_id);
int popopx_router_link_set(popopx_router *r, uint8_t link,
                           popopx_link_send send, void *ctx);
int popopx_router_route_add(popopx_router *r, uint64_t dst, uint8_t link,
                            uint8_t metric);
int popopx_router_route_del(popopx_router *r, uint64_t dst);
const popopx_route *popopx_router_route_find(const popopx_router *r,
                                             uint64_t dst);
int popopx_router_handle(popopx_router *r, int in_link,
                         const uint8_t *frame, size_t len);
int popopx_router_handle_at(popopx_router *r, int in_link,
                            const uint8_t *frame, size_t len, uint64_t now_ms);
int popopx_router_tick(popopx_router *r, uint64_t now_ms);
int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap,
                       size_t *len);
int popopx_router_advertise(popopx_router *r, uint64_t now_ms);
int popopx_router_set_advert_signer(popopx_router *r,
                                    const popopx_signer *signer);
int popopx_router_set_advert_issuer(popopx_router *r,
                                    const uint8_t ed_pub[32]);
void popopx_router_set_overflow(popopx_router *r, uint8_t policy);
void popopx_router_get_stats(const popopx_router *r, popopx_router_stats *out);
```

`popopx_router_advertise()` returns `POPOPX_ERR_WAIT` when the
`PECS_ROUTE_ADVERTISE_MS` interval is not due, adverts are disabled or no
link is configured. `popopx_router_set_overflow()` accepts
`PECS_QUEUE_DROP_NEWEST` (0, default, lock-free SPSC) or
`PECS_QUEUE_DROP_OLDEST` (1, single-threaded contract only);
`popopx_router_get_stats()` fills `routes_used`, `rx_frames`, `forwarded`,
`dropped_ttl`, `dropped_noroute`, `dropped_full`, `dropped_dup`,
`dropped_malformed`, `adverts_sent`, `adverts_recv`, `adverts_relayed`,
plus the v1.2.1 counters `adverts_rate_limited`, `adverts_sig_rejected`,
`adverts_trusted` and `routes_expired`.

Adverts are signed v2 when `popopx_router_set_advert_signer()` is
configured; `NULL` reverts to unsigned v1 adverts. Only adverts signed by
the key pinned with `popopx_router_set_advert_issuer()` become TRUSTED
routes (all others stay notice level; `NULL` clears the pin), and a trusted
advert never displaces a STATIC route. `popopx_router_handle_at()` applies
the per-link rate limit of `PECS_ADVERT_RATE_MAX` adverts per
`PECS_ADVERT_RATE_WINDOW_MS` (`now_ms == 0` disables it) and
`popopx_router_tick()` ages learned routes after
`PECS_ROUTE_ADVERTISE_LIFETIME_MS` without liveness evidence (0 disables
aging); see [D2D frames and routing](d2d.md).

## OTA (`pecs_ota.h`)

```c
int popopx_ota_header_parse(popopx_ota_header *h, const void *buf, size_t len);
int popopx_ota_header_write(void *buf, size_t cap,
                            const popopx_ota_header *h);
int popopx_ota_sign(void *header_out, size_t cap,
                    const uint8_t publisher_seed[32], uint32_t version,
                    uint32_t flags, const void *image, size_t image_len);
int popopx_ota_verify(const void *header, size_t header_len,
                      const void *image, size_t image_len,
                      uint32_t current_version,
                      const uint8_t trusted_publisher[32]);
int popopx_ota_begin(popopx_ota_verifier *v, const void *header,
                     size_t header_len, uint32_t current_version,
                     const uint8_t trusted_publisher[32]);
int popopx_ota_update(popopx_ota_verifier *v, const void *chunk, size_t len);
int popopx_ota_finish(popopx_ota_verifier *v);
void popopx_ota_set_progress(popopx_ota_verifier *v, popopx_ota_progress_cb cb,
                             void *ctx);
int popopx_ota_begin_multi(popopx_ota_verifier *v, const void *header_bytes,
                           size_t header_len, uint32_t current_version,
                           const uint8_t (*publishers)[32], uint8_t count);
int popopx_ota_verify_multi(const void *header_bytes, size_t header_len,
                            const void *image, size_t image_len,
                            uint32_t current_version,
                            const uint8_t (*publishers)[32], uint8_t count);
typedef void (*popopx_ota_progress_cb)(void *ctx, uint32_t done,
                                       uint32_t total);
```

`popopx_ota_begin_multi()` / `popopx_ota_verify_multi()` accept an envelope
whose publisher key matches any of `count` (1 .. `PECS_OTA_MAX_PUBLISHERS`)
pinned keys. `popopx_ota_finish()` returns
`POPOPX_ERR_ERASED` (-16) after wiping the verifier on a short stream, hash
mismatch or signature mismatch, and `POPOPX_ERR_STATE` once the verifier is
inactive. See [Signed OTA](ota.md).

## Error codes (`pecs.h`)

`POPOPX_OK` 0; `ERR_ARG` -1; `ERR_STATE` -2; `ERR_AUTH` -3; `ERR_REPLAY`
-4; `ERR_BUFFER` -5; `ERR_CRYPTO` -6; `ERR_TIME` -7; `ERR_NOTFOUND` -8;
`ERR_TTL` -9; `ERR_FULL` -10; `ERR_EMPTY` -11; `ERR_CREDENTIAL` -12;
`ERR_BINDING` -13; `ERR_WAIT` -14; `ERR_VERSION` -15; `ERR_ERASED` -16;
`ERR_TIMEOUT` -17; `ERR_CORRUPT` -18 (persisted data failed integrity
checks); `ERR_IO` -19 (storage backend I/O failure).

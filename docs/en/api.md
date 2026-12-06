# API reference

All public headers live under `include/popopx/`. Include `popopx/pecs.h` for
the v1.0 protocol core, or `popopx/popopx.h` for the v1.1 high-level handle
(it includes `pecs.h` and the new headers).

## High-level API (`popopx.h`)

```c
int popopx_init(popopx *h, const popopx_config *cfg);
int popopx_pair(popopx *h, const popopx_pair_bearer *bearer,
                uint32_t timeout_ms);
int popopx_connect(popopx *h, const uint8_t peer_pub[32],
                   const uint8_t *cred_buf, size_t cred_len);
int popopx_authorization_check(popopx *h, const uint8_t *cred_buf,
                               size_t cred_len,
                               const uint8_t peer_pub[32],
                               uint16_t required_caps,
                               popopx_credential *out);
int popopx_publish(popopx *h, const char *topic, const void *payload,
                   size_t payload_len);
int popopx_subscribe(popopx *h, const char *topic);
int popopx_poll(popopx *h, popopx_event *ev);
int popopx_stats(const popopx *h, popopx_stats_info *out);
int popopx_transport_receive(popopx *h, uint8_t link, const uint8_t *frame,
                             size_t len);
void popopx_deinit(popopx *h);
```

`popopx_authorization_check` is the single gate for every credential the
handle accepts: anchor verification, subject binding to `peer_pub`, the local
capability policy, and the CRL revocation check (fail-closed when configured)
run in that order. `popopx_stats` reports event-queue depth, the number of
events dropped by the bounded queue during bursts, and active peers. The
event queue keeps `PECS_MAX_PEERS + 2` entries and drops the oldest event
when a burst overruns it, so loss is counted rather than silent.

`popopx_config.time_info` is the preferred clock. Only `POPOPX_TIME_RTC` and
`POPOPX_TIME_TRUSTED` are treated as wall time; `POPOPX_TIME_NONE` and
`POPOPX_TIME_UPTIME` yield `now_s == 0`, which fails validity windows that
start in the future instead of guessing a date.

The handle drives Noise handshakes, credential exchange, the two-layer
permission model and topic pub/sub over frozen v1 data frames. Start with
[Quickstart](quickstart.md); the v1.1 subsystems have their own pages:

- [Pairing](pairing.md) — `pecs_pairing.h`: offers, URIs, bearer contract.
- [Revocation](revocation.md) — `pecs_revocation.h`: signed CRLs.
- [Secure storage](secure-storage.md) — `secure_storage.h` (signer vtable)
  and `storage.h` (persistence adapter, `popopx_memstore`).
- `transport.h` — the one-function transport adapter plus the documented
  BLE GATT adapter contract.

## Configuration (`pecs_config.h`)

| macro | default | meaning |
|-------|---------|---------|
| `PECS_VERSION_STRING` | `"1.1.1"` | SDK version |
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
                                   const popopx_credential_ref *chain,
                                   size_t chain_len,
                                   const uint8_t trust_anchor[32],
                                   int64_t now_s);
int popopx_credential_has_cap(const popopx_credential *c, uint16_t cap);
uint16_t popopx_credential_effective_caps(const popopx_credential *c,
                                          uint16_t local_policy);
int popopx_credential_permits(const popopx_credential *c, uint16_t required,
                              uint16_t local_policy);
```

Verification is anchored in v1.1: `trust_anchor` must be non-NULL and the
credential issuer must equal it. `popopx_credential_verify_chain` verifies a
root-first delegation chain and enforces per-hop signature linkage,
capability narrowing and validity-window narrowing. See
[Credentials](credentials.md).

## Sessions (`pecs_session.h`)

```c
int popopx_session_init(popopx_session *s, popopx_role role,
                        const popopx_identity *local);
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
```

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
int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap,
                       size_t *len);
```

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
```

## Error codes (`pecs.h`)

`POPOPX_OK` 0; `ERR_ARG` -1; `ERR_STATE` -2; `ERR_AUTH` -3; `ERR_REPLAY`
-4; `ERR_BUFFER` -5; `ERR_CRYPTO` -6; `ERR_TIME` -7; `ERR_NOTFOUND` -8;
`ERR_TTL` -9; `ERR_FULL` -10; `ERR_EMPTY` -11; `ERR_CREDENTIAL` -12;
`ERR_BINDING` -13; `ERR_WAIT` -14; `ERR_VERSION` -15; `ERR_CORRUPT` -18;
`ERR_IO` -19. `ERR_CORRUPT` means persisted state failed integrity checks;
`ERR_IO` means the storage backend itself failed. Neither may be collapsed
into `ERR_NOTFOUND`.

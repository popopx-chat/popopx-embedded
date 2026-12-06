# API 参考

所有公共头文件位于 `include/popopx/`。引入 `popopx/pecs.h` 可使用
v1.0 协议核心；引入 `popopx/popopx.h` 可使用 v1.1 高层句柄
（它会包含 `pecs.h` 以及新增头文件）。

## 高层 API（`popopx.h`）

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

`popopx_authorization_check` 是句柄接受任何凭证的唯一入口：依次执行锚定
校验、与 `peer_pub` 的主体绑定、本地能力策略以及 CRL 撤销检查（配置为
`fail_closed` 时缺省拒绝）。`popopx_stats` 报告事件队列深度、突发时被
有界队列丢弃的事件数以及活跃对端数。事件队列保留
`PECS_MAX_PEERS + 2` 个条目；突发溢出时丢弃最旧事件并计数，而不是静默
丢失。

`popopx_config.time_info` 是首选时钟。只有 `POPOPX_TIME_RTC` 与
`POPOPX_TIME_TRUSTED` 会被当作墙钟时间；`POPOPX_TIME_NONE` 与
`POPOPX_TIME_UPTIME` 产生 `now_s == 0`，因此未来才生效的凭证会被拒绝，
而不是靠猜一个日期放行。

该句柄在冻结的 v1 数据帧之上驱动 Noise 握手、凭证交换、两层权限模型与
主题发布/订阅。请从[快速开始](quickstart.md)入手；v1.1 各子系统有独立
页面：

- [配对](pairing.md) —— `pecs_pairing.h`：offer、URI 与承载契约。
- [撤销](revocation.md) —— `pecs_revocation.h`：签名 CRL。
- [安全存储](secure-storage.md) —— `secure_storage.h`（签名器 vtable）
  与 `storage.h`（持久化适配器、`popopx_memstore`）。
- `transport.h` —— 单函数传输适配器，以及记录在案的 BLE GATT 适配器
  契约。

## 配置（`pecs_config.h`）

| 宏 | 默认值 | 含义 |
|----|--------|------|
| `PECS_VERSION_STRING` | `"1.1.1"` | SDK 版本 |
| `PECS_MAX_FRAME_SIZE` | 1024 | 整个 D2D 帧上限 |
| `PECS_D2D_HEADER_SIZE` | 34 | 帧头部 |
| `PECS_MAX_PAYLOAD` | 990 | `MAX_FRAME_SIZE - 34` |
| `PECS_RX_QUEUE_BYTES` | 8192 | 路由 RX 环 |
| `PECS_MAX_ROUTES` | 16 | 路由表 |
| `PECS_MAX_LINKS` | 4 | 每个路由的链路数 |
| `PECS_MAX_TTL` | 16 | 推荐 TTL 上限 |
| `PECS_NOISE_MAX_HS_PAYLOAD` | 256 | 每条握手消息的载荷上限 |
| `PECS_CRED_MAX_SIZE` | 193 | 凭证线路格式上限 |
| `PECS_MAX_PEERS` | 4 | 高层对端槽数 |
| `PECS_TOPIC_MAX` | 32 | 应用主题长度上限 |
| `PECS_CRL_MAX_ENTRIES` | 16 | 每份撤销列表的条目数 |

仅编译期生效；没有运行时配置，也没有内存分配。冻结的线路数字同时导出
到 `generated/pecs_constants.json`，并由 CI 中的
`scripts/gen_constants.py --check` 交叉校验。

## PAL（`pecs_pal.h`）

```c
void popopx_pal_set(const popopx_pal *pal);
const popopx_pal *popopx_pal_get(void);
const popopx_pal *popopx_pal_posix(void);
const popopx_pal *popopx_pal_baremetal(void);
const popopx_pal *popopx_pal_freertos(void);
const popopx_pal *popopx_pal_zephyr(void);
```

裸机 PAL 需要用 `popopx_pal_baremetal_set_entropy()` 与
`popopx_pal_baremetal_set_time()` 接线（参见 ESP32 与 RP2040 示例）。

## 身份（`pecs_identity.h`）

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

## 凭证（`pecs_credential.h`）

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

v1.1 的校验改为锚定式：`trust_anchor` 必须非 NULL，且凭证发行方必须等于
它。`popopx_credential_verify_chain` 校验根在前的委托链，并逐跳强制
签名链接、能力收窄与有效期收窄。详见[凭证](credentials.md)。

## 会话（`pecs_session.h`）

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

## D2D（`pecs_d2d.h`）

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

## OTA（`pecs_ota.h`）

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

## 错误码（`pecs.h`）

`POPOPX_OK` 0；`ERR_ARG` -1；`ERR_STATE` -2；`ERR_AUTH` -3；`ERR_REPLAY`
-4；`ERR_BUFFER` -5；`ERR_CRYPTO` -6；`ERR_TIME` -7；`ERR_NOTFOUND` -8；
`ERR_TTL` -9；`ERR_FULL` -10；`ERR_EMPTY` -11；`ERR_CREDENTIAL` -12；
`ERR_BINDING` -13；`ERR_WAIT` -14；`ERR_VERSION` -15；`ERR_CORRUPT` -18；
`ERR_IO` -19。`ERR_CORRUPT` 表示持久化状态未通过完整性检查；`ERR_IO`
表示存储后端本身故障。二者都不得与 `ERR_NOTFOUND` 混为一谈。

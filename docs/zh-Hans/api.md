# API 参考

所有公共头文件位于 `include/popopx/`。引入 `popopx/pecs.h` 可使用
v1.0 协议核心；引入 `popopx/popopx.h` 可使用 v1.2 高层句柄
（它会包含 `pecs.h` 以及新增头文件）。

## 高层 API（`popopx.h`）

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

`popopx_peer_state()` 返回跟踪某一对端身份槽位的 `popopx_peer_lifecycle`：
`POPOPX_PEER_FREE`（0）、`POPOPX_PEER_HANDSHAKE`（1）、
`POPOPX_PEER_WAIT_CRED`（2）、`POPOPX_PEER_ACTIVE`（3）或
`POPOPX_PEER_FAILED`（4）。`popopx_rekey()` 对本句柄已发起的每个 ACTIVE
槽位启动密钥轮换：至少启动一轮返回 `POPOPX_OK`，只有响应方槽位（或没有
槽位）时返回 `POPOPX_ERR_NOTFOUND`；轮次在后续 `popopx_poll()` 调用中完成。
FAILED 槽位可通过再次调用 `popopx_connect()` 重新武装。

v1.2 的配置字段为：

```c
uint32_t session_timeout_ms;    /* handshake/bind deadline, 0 = off */
uint32_t (*time_ms)(void *ctx); /* monotonic ms, required if timeout set */
void *time_ms_ctx;
```

配置了 `session_timeout_ms` 却没有 `time_ms` 会让 `popopx_init()` 以
`POPOPX_ERR_TIME`（-7）失败。`popopx_poll()` 为每个忙碌槽位维护截止时间，
且对从未 ACTIVE 过的对端不会发出 `POPOPX_EVENT_PEER_DOWN`。D2D CONTROL 帧
内的控制载荷以一个 kind 字节开头：`POPOPX_CTRL_HANDSHAKE`（0x01）、
`POPOPX_CTRL_CREDENTIAL`（0x02）或 `POPOPX_CTRL_REKEY`（0x03）。

### 授权闸门

`popopx_authorization_check()` 是对一份凭证的唯一裁决点。它会：

- 用固化的信任锚与配置的墙上时钟执行 `popopx_credential_verify()`；
- 以常数时间比较 `cred.subject` 与 `expected_subject`；
- 应用时间信任规则：没有可用的墙上时钟时 —— 时间回调为 NULL 或返回 0
  —— 凡携带非零有效期窗口（`not_before` 或 `not_after`）的凭证都以
  `POPOPX_ERR_TIME` 拒绝，即便只设置了 `not_after` 也是如此；
- 查询已加载的 CRL：有效列表若包含该凭证的 `(subject, serial)` 组合，
  以 `POPOPX_ERR_CREDENTIAL` 拒绝；没有加载到有效列表时，
  `fail_closed = 1` 以 `POPOPX_ERR_NOTFOUND` 拒绝，`fail_closed = 0`
  则放行。

失败开放只针对列表是否可用：已知 subject 的撤销永远被拒绝。每次拒绝都会
递增 `authz_denied` 计数器；句柄没有固化信任锚时以 `POPOPX_ERR_CREDENTIAL`
拒绝。返回 `POPOPX_OK`、`POPOPX_ERR_ARG`、`POPOPX_ERR_CREDENTIAL`、
`POPOPX_ERR_TIME` 或 `POPOPX_ERR_NOTFOUND`。

句柄在以下场合自行调用该闸门：握手中收到对端凭证时、`popopx_connect()`
校验自身的 `cred_buf` 参数时，以及初始化时采纳存储键
`PECS_STORE_KEY_PAIR` 下持久化的凭证时。CRL 先于采纳加载，因此被撤销或
subject 不匹配的已存凭证不会被采纳（`own_cred_len` 保持 0）。

`popopx_authorization_check_chain()` 是感知委托的形态：它接受一条根在前、
长度 1 .. `PECS_CRED_MAX_CHAIN` 的凭证链，用固化锚重跑链校验，以常数
时间要求叶子主体等于 `expected_subject`，并对每一节查询 CRL —— 吊销
中间层密钥会让整条链被拒。时间信任与失败开放/关闭规则不变；除
`POPOPX_ERR_ARG` 外的每次拒绝都计入同一个 `authz_denied` 计数器。
`popopx_authorization_check()` 正是深度为 1 的特例。

### 运行时计数器

```c
typedef struct popopx_stats_snapshot {
    uint32_t events_posted;   /* events enqueued successfully          */
    uint32_t events_dropped;  /* pending-queue overflows (drop-newest) */
    uint32_t authz_denied;    /* authorization_check refusals          */
    uint32_t pending;         /* queued events, sampled at call time   */
    uint32_t peers_active;    /* ACTIVE slots, sampled at call time    */
} popopx_stats_snapshot;
```

`popopx_stats()` 填充一份运行时计数器的快照。`events_posted` 统计成功入队
的事件；`events_dropped` 统计待处理队列的溢出次数，策略是丢弃最新 ——
固定环形队列满时，最新的事件被丢弃。`authz_denied` 统计
`popopx_authorization_check()` 的所有拒绝，包括初始化时的采纳探测。
`pending` 与 `peers_active` 在调用时采样；其余字段为累计值。传入 NULL
参数返回 `POPOPX_ERR_ARG`。

该句柄在冻结的 v1 数据帧之上驱动 Noise 握手、凭证交换、两层权限模型与
主题发布/订阅。请从[快速开始](quickstart.md)入手；v1.1 各子系统有独立
页面：

- [配对](pairing.md) —— `pecs_pairing.h`：offer、URI 与承载契约。
- [撤销](revocation.md) —— `pecs_revocation.h`：签名 CRL。
- [安全存储](secure-storage.md) —— `secure_storage.h`（签名器 vtable）
  与 `storage.h`（持久化适配器、`popopx_memstore`）。
- `transport.h` —— 单函数传输适配器，以及 BLE GATT 参考适配器
  （Mobile Profile v0.2：ESP32-S3 NimBLE 与 nRF52840 Zephyr 桥接，
  共用 `examples/interop/pecs_ble_profile.h` 核心）。

v1.2 的行为详见[会话](sessions.md)、[D2D 帧与路由](d2d.md)、
[签名 OTA](ota.md) 与[安全](security.md)。

## 配置（`pecs_config.h`）

| 宏 | 默认值 | 含义 |
|----|--------|------|
| `PECS_VERSION_STRING` | `"1.2.1"` | SDK 版本 |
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
| `PECS_ROUTE_ADVERTISE_MS` | 30000 | 路由通告节奏，0 表示禁用 |
| `PECS_ROUTE_ADVERTISE_LIFETIME_MS` | 90000 | 学到的路由的老化窗口，0 表示禁用 |
| `PECS_ADVERT_RATE_WINDOW_MS` | 1000 | 每链路通告限速窗口 |
| `PECS_ADVERT_RATE_MAX` | 8 | 每链路每窗口接受的通告数 |
| `PECS_BCAST_DEDUP_SLOTS` | 16 | 广播去重表槽位数 |
| `PECS_OTA_MAX_PUBLISHERS` | 4 | 每次 OTA begin 的可信发布方公钥数 |
| `PECS_REKEY_TOMBSTONE_FRAMES` | 16 | 重密钥后容忍的旧密钥帧数 |
| `PECS_PAIR_REPLAY_SLOTS` | 4 | 持久化配对重放环的槽位数（1 .. 15） |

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

v1.1 的校验改为锚定式：`trust_anchor` 必须非 NULL，且凭证发行方必须等于
它。详见[凭证](credentials.md)。

### 委托链

`popopx_credential_verify_chain()` 在单次调用中校验最多
`PECS_CRED_MAX_CHAIN`（4）个链接。`chain[0]` 由信任锚签名，`chain[i]` 由
`chain[i-1].subject` 签名；`depth` 必须位于 `[1, PECS_CRED_MAX_CHAIN]`
（否则返回 `POPOPX_ERR_ARG`）。每个链接先解码、再用其父级公钥校验，并且
衰减在校验时重新检查，而不是沿用签发时的结论：自签（SELF_ISSUED）凭证
只在根（下标 0）被接受，子凭证能力必须是父凭证能力的子集（否则
`POPOPX_ERR_CREDENTIAL`），`child.not_before` 不得早于父凭证的
`not_before`，父凭证有期限时子凭证的期限不得晚于父凭证（否则
`POPOPX_ERR_TIME`）。`leaf` 可为 NULL，否则接收最终的凭证。
`popopx_time_info` 参数声明时钟的信任级别：`now_s` 仅在
`POPOPX_TIME_WALL` 下有效；`POPOPX_TIME_UNTRUSTED`（或 `time_info` 为
NULL）时，携带有效期窗口的链接会以 `POPOPX_ERR_TIME` 被拒绝，而不是被
悄悄延长。

链校验只证明有效性，不构成授权：句柄的
`popopx_authorization_check_chain()` 在判定点重跑链校验、钉住叶子主体，
并对每一节查询 CRL。

## 会话（`pecs_session.h`）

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

到期时 `popopx_session_tick()` 返回 `POPOPX_ERR_TIMEOUT`（-17）并毒化会话；
未配置超时、会话已 FAILED、或对端证明已验证时返回 `POPOPX_OK`。
`popopx_session_stats` 的计数器为 `tx_frames`、`rx_frames`、
`replay_rejects`、`auth_rejects`、`timeouts`、`poisons`、`rekeys` 与
`rekey_stragglers`；重密钥时序见[会话](sessions.md)。

## 身份提供者（`secure_storage.h`）

```c
#define POPOPX_IDENTITY_PROVIDER_ABI 2

typedef struct popopx_identity_provider {
    uint8_t abi_version;                 /* 必须为 ABI 2 */
    uint8_t public_key[32];              /* 身份的 Ed25519 公钥 */
    int (*sign)(void *ctx, const void *msg, size_t len, uint8_t sig[64]);
    int (*dh)(void *ctx, uint8_t out[32], const uint8_t peer_u[32]);
    void *ctx;
} popopx_identity_provider;
```

ABI 2 把静态 Ed25519 标量留在提供者内部。`sign()` 必须以 `public_key`
产出 Ed25519 签名；`dh()` 必须计算 `X25519(static_scalar, peer_u)` 并
拒绝全零结果（`POPOPX_ERR_CRYPTO`）—— 安全元件即便没有 RTC/PAL 随机源，
也能借此完成静态 Noise 步骤。当 `peer_u` 为 Montgomery 基点时，`dh()`
返回该身份的 Montgomery 公钥，会话用它绑定静态密钥。
`popopx_session_init_provider()` 构造与 `popopx_session_init_ex()` 完全
相同的握手记录，并在发出前用公钥自校验提供者的身份证明签名（不匹配返回
`POPOPX_ERR_CREDENTIAL`）；种子不进入会话状态。
`popopx_identity_provider_software()` 基于一个 `popopx_identity` 返回
软件提供者。在 `popopx_init()` 之前设置
`popopx_config.identity_provider`：ABI 错误或缺少回调以
`POPOPX_ERR_ARG` 失败，提供者的 `public_key` 与 `cfg.identity` 不一致
以 `POPOPX_ERR_BINDING` 失败。详见[安全存储](secure-storage.md)。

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

`popopx_router_advertise()` 在 `PECS_ROUTE_ADVERTISE_MS` 间隔未到、通告被
禁用或未配置链路时返回 `POPOPX_ERR_WAIT`。`popopx_router_set_overflow()`
接受 `PECS_QUEUE_DROP_NEWEST`（0，默认，无锁 SPSC）或
`PECS_QUEUE_DROP_OLDEST`（1，仅限单线程契约）；
`popopx_router_get_stats()` 填充 `routes_used`、`rx_frames`、`forwarded`、
`dropped_ttl`、`dropped_noroute`、`dropped_full`、`dropped_dup`、
`dropped_malformed`、`adverts_sent`、`adverts_recv` 与 `adverts_relayed`，
以及 v1.2.1 计数器 `adverts_rate_limited`、`adverts_sig_rejected`、
`adverts_trusted` 与 `routes_expired`。

配置 `popopx_router_set_advert_signer()` 后通告以签名 v2 发出；传 `NULL`
回退为未签名 v1 通告。只有用 `popopx_router_set_advert_issuer()` 钉住的
密钥签名的通告才成为 TRUSTED 路由（其余保持提示级；传 `NULL` 清除钉住），
而可信通告永远不会顶掉 STATIC 路由。`popopx_router_handle_at()` 按
`PECS_ADVERT_RATE_MAX` 条 / `PECS_ADVERT_RATE_WINDOW_MS` 执行每链路限速
（`now_ms == 0` 关闭限速），`popopx_router_tick()` 把
`PECS_ROUTE_ADVERTISE_LIFETIME_MS` 内没有存活证据的学到的路由老化清除
（0 表示禁用老化）；见[D2D 帧与路由](d2d.md)。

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

`popopx_ota_begin_multi()` / `popopx_ota_verify_multi()` 接受发布方公钥
匹配 `count`（1 .. `PECS_OTA_MAX_PUBLISHERS`）个固化公钥中任意一个的信封。
流太短、哈希不匹配或签名不匹配时，`popopx_ota_finish()` 会先擦除校验器
再返回 `POPOPX_ERR_ERASED`（-16）；校验器已失效时返回
`POPOPX_ERR_STATE`。详见[签名 OTA](ota.md)。

## 错误码（`pecs.h`）

`POPOPX_OK` 0；`ERR_ARG` -1；`ERR_STATE` -2；`ERR_AUTH` -3；`ERR_REPLAY`
-4；`ERR_BUFFER` -5；`ERR_CRYPTO` -6；`ERR_TIME` -7；`ERR_NOTFOUND` -8；
`ERR_TTL` -9；`ERR_FULL` -10；`ERR_EMPTY` -11；`ERR_CREDENTIAL` -12；
`ERR_BINDING` -13；`ERR_WAIT` -14；`ERR_VERSION` -15；`ERR_ERASED` -16；
`ERR_TIMEOUT` -17；`ERR_CORRUPT` -18（持久化的数据未通过完整性检查）；
`ERR_IO` -19（存储后端 I/O 失败）。

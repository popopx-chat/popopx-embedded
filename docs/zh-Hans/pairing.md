# 配对

v1.1 新增动态配对：只固化了信任锚的设备，通过一条二维码大小的信道即可
在首次启动时获得发行方签名的凭证 —— 不需要配置线缆，也不需要信任该信道。

## 三消息交换

| 步骤 | 方向 | 消息 | 状态 |
|------|------|------|------|
| 1 | 设备 → 手机 | `popopx://pair?v=1&d=<offer>` | `IDLE` → `OFFERED` |
| 2 | 手机 → 设备 | `popopx://cred?v=1&c=<credential>` | `OFFERED` → `RESPONDED` |
| 3 | 设备本地校验 | — | `RESPONDED` → `ACTIVE` |

设备创建并签名一份 offer，通过承载发布其 URI，然后阻塞等待手机返回凭证
URI。手机解码 offer，构造 subject 为 offer 中设备公钥的凭证，用发行方
密钥签名后返回凭证 URI。设备随后对着信任锚校验凭证、把它与本轮 offer
绑定（subject 必须等于 offer 中的公钥，也就等于自身身份），并持久化到
存储键 `pair`。

`popopx_pair(h, bearer, timeout_ms)` 在设备侧完成全部三步；它所属的句柄
见[快速开始](quickstart.md)。手机侧是用下列原语构建的应用代码 —— SDK
不附带手机应用。

## Offer 线路格式（121 字节）

Offer 是固定 121 字节的签名块：

```
off  size  field
0    1     magic 0xb8
1    32    device Ed25519 public key
33   16    nonce (freshness, from PAL entropy when not supplied)
49   8     not_after (i64 LE unix seconds, 0 = no expiry)
57   64    Ed25519 signature
```

被签名消息为 `label(32) || bytes[0, 57)`，其中 label 是补零到 32 字节的
`POPOPX-PECS-PAIR-v1`。自签名使 offer 可防篡改；nonce 让截获的旧 offer
无法复用到新的配对上。解码（`popopx_pair_offer_decode()`）检查 magic、
长度（必须恰好 121 字节）、签名，并在提供非零 `now_s` 时检查
`not_after` 过期（`POPOPX_ERR_TIME`）。

## URI

两种 URI 形式都是 `前缀 + 无填充 base64url`（字母表 `A-Z a-z 0-9 - _`，
不带 `=` 填充）：

| 形式 | 前缀 | 内容 | 长度 |
|------|------|------|------|
| offer | `popopx://pair?v=1&d=` | 121 字节 offer | 182 个字符 |
| 凭证 | `popopx://cred?v=1&c=` | 凭证，最长 193 字节 | 最长 278 个字符 |

`PECS_PAIR_URI_MAX` 为 288，足以容纳最大的凭证加终止符。URI API 为
`popopx_pair_offer_uri()` / `popopx_pair_offer_from_uri()` 与
`popopx_pair_cred_uri()` / `popopx_pair_cred_from_uri()`。

## 状态机

```c
typedef enum popopx_pair_state {
    POPOPX_PAIR_IDLE = 0,
    POPOPX_PAIR_OFFERED,
    POPOPX_PAIR_RESPONDED,
    POPOPX_PAIR_ACTIVE,
    POPOPX_PAIR_FAILED
} popopx_pair_state;
```

| 迁移 | 调用 | 前提 |
|------|------|------|
| `IDLE`/`FAILED` → `OFFERED` | `popopx_pairing_begin()`（设备） | 签名一份新 offer |
| `IDLE`/`FAILED` → `OFFERED` | `popopx_pairing_accept()`（手机） | 复验 offer 签名与有效期 |
| `OFFERED` → `RESPONDED` | `popopx_pairing_respond()`（手机） | 凭证 subject 必须等于 offer 公钥 |
| `OFFERED`/`RESPONDED` → `ACTIVE` | `popopx_pairing_complete()`（设备） | 信任锚、签名、窗口与 subject 绑定 |
| 任意 → `FAILED` | 任一调用失败，或 `popopx_pairing_fail()` | — |

任何失败都会锁定为 `FAILED`；重试需重新调用 `popopx_pairing_begin()`
或 `popopx_pairing_accept()`。新的一轮配对会替换已存储的凭证。

## 重放保护

四条性质让截获或重放的配对轮次无法成功：

- 过期的 offer（`not_after` 已过）在接受阶段就以 `POPOPX_ERR_TIME` 被
  拒绝；`popopx_pairing_accept()` 会重新校验 offer 的签名与有效期，而
  不是信任承载。
- 为其他设备签发的凭证无法完成本轮配对，即便它由信任锚有效签名：
  subject 不匹配以 `POPOPX_ERR_CREDENTIAL` 失败。
- 对已处于 `ACTIVE` 的配对再次执行完成操作属于状态错误
  （`POPOPX_ERR_STATE`）。
- 每次 `popopx_pairing_begin()` 都会生成新的 nonce；调用方未自行提供时
  取自 PAL 熵源，因此旧的 offer URI 无法重放到新的配对轮次上。接入了
  存储适配器后，被接受的挑战还会被记录，把该防线延伸到重启之后（见下节）。

## 已消费挑战的持久化（v1.2.1）

没有 RTC 时，`not_after` 窗口无法阻止 offer 在断电重启后被重放：nonce
才是挑战的一次性部分。因此 v1.2.1 通过存储适配器持久化一个小环，记录每个
已被接受的 offer：

- `popopx_pair_binding_init()` 推导 offer 的 64 字节绑定：`pairing_id`
  （对带标签的 57 字节签名域做 SHA-256，因此同一 nonce 换个新窗口重签
  仍会被识别）与 `offer_nonce_hash`（对带标签的 nonce 做 SHA-256）。
- `popopx_pairing_init_store()` / `popopx_pairing_attach_store()` 把配对
  上下文绑定到 `popopx_storage`。普通 `popopx_pairing_init()` 保持 v1.1
  的内存内行为，字节级不变。
- `popopx_pairing_accept()` 查询已持久化的环，命中即以
  `POPOPX_ERR_REPLAY` 失败。更新后的记录在调用返回 `POPOPX_OK`
  **之前**写盘，因此无法写入（IO/FULL）的后端会令配对失败，而不是悄悄
  接受 offer。
- 损坏的记录——magic、长度或 CRC 不对——以 `POPOPX_ERR_CORRUPT` 失败
  关闭。`popopx_pair_used_reset()` 清空该环（用于恢复出厂），之后同一
  offer 可再次被接受。
- 环容量为 `PECS_PAIR_REPLAY_SLOTS` 项（默认 4；Kconfig 上限 15）：比
  最近这么多次成功配对更旧的 offer 可以被重放，这是无时钟设备已文档化的
  残余风险。

记录存放在存储键 `pair_used` 下；适配器契约见
[安全存储](secure-storage.md)。

记录中的 CRC 是撕裂写检测器，不是 MAC：它让半写的环记录在掉电后失败
关闭，而任何能改写存储的人都能重新计算它。offer 的防篡改由其自身的
Ed25519 签名保障，`popopx_pairing_accept()` 会先复验签名再查询环。环的
防重放完整性——如同 CRL 的单调 `epoch`——依赖可信存储边界；环没有安全
计数器，因此整镜像回滚环数据与 CRL 属于同一类已文档化的残余风险。

## 承载契约

配对交换只搬运短文本 URI，因此承载只有两个函数 —— 一个渲染器和一个读取器：

```c
typedef struct popopx_pair_bearer {
    int (*publish)(void *ctx, const char *uri);      /* emit one URI       */
    int (*receive)(void *ctx, char *uri, size_t cap,
                   uint32_t timeout_ms);             /* block for one URI  */
    void *ctx;
} popopx_pair_bearer;
```

`receive()` 最多阻塞 `timeout_ms`，超时返回 `POPOPX_ERR_WAIT`。任何能
传递约 182 字符字符串的通道都可用：电子纸显示的二维码加手机摄像头、
BLE 特征写入加通知，或者聊天消息。设备每个阶段只发出一条 URI。

## 信任锚

两条规则让交换即使在不信任的信道上也安全：

1. **凭证发行方必须等于设备配置的信任锚。** `popopx_pairing_complete()`
   用信任锚调用 `popopx_credential_verify()`，任何其他发行方都会以
   `POPOPX_ERR_CREDENTIAL` 被拒绝。
2. **凭证 subject 必须等于 offer 的对端公钥。** 手机无法为第三台设备
   伪造凭证，`popopx_pair_respond()` 也拒绝签署 subject 与 offer 不符的
   凭证。

自签凭证不能绕过：v1.1 只在 issuer、subject、信任锚三者同一时才接受自签
凭证，因此手机无法把设备自己的密钥原样反射回来当作"已配对"凭证。配置了
时间源时，`popopx_pair()` 把 offer 限制在 24 小时
（`not_after = now + 86400`）；没有时间源时 offer 携带
`not_after = 0`、永不过期，请用策略控制配对会话的生命周期。

## 主机 CLI

主机配对工具新增两条台架命令：

```sh
# 设备侧：打印签名后的 offer URI（默认 not-after：now + 24 小时）
pecs_pair uri <seed-hex> [not-after-unix]

# 扫描侧：解码并校验 offer URI（默认 now：0 = 不检查）
pecs_pair show-uri <offer-uri> [now-unix]
```

`uri` 从种子派生身份，用 PAL 熵生成 nonce 并签名新 offer，经 URI 编码器
往返自检后，把 `peer:` 与 `not_after:` 输出到 stderr、URI 输出到 stdout。
`show-uri` 校验 offer 签名，拒绝过期 offer（`offer expired`）并打印设备
公钥。`pecs_pair verify <credential> --issuer <hex> [now]` 用于闭环校验
返回的凭证。

## 哪些已交付，哪些只是适配器

已交付：offer 的创建/解码、URI 编码、配对状态机、设备侧
`popopx_pair()` 流程、手机侧凭证签名（`popopx_pair_respond()`）、
上述 CLI 命令，以及把签名 offer URI 通过 Offer 特征提供的 BLE Mobile
Profile v0.3 参考适配器（`examples/esp32/main/app_ble_mobile.c`、
`examples/zephyr_nrf52/src/app_ble_mobile.c`；规范见
[mobile-profile.md](mobile-profile.md)）。

仅为适配器：承载硬件。本仓库没有二维码渲染器、没有摄像头扫描器；签出
凭证的手机钱包应用同样不在范围内 —— `popopx_pair_respond()` 就是它
需要的全部 SDK 接口。

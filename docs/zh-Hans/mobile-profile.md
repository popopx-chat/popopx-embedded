# PECS 移动端配置文件（Mobile Profile）与 BLE GATT / UART 对接规范 v0.3

本页是 PECS v1.2 手机—设备部署的规范性配置文件（Mobile Profile）。它固化
握手角色、BLE GATT 属性布局与 UART 字节流，使独立实现的手机端 SDK 与固件
适配器能够互操作。本页未作规定的内容遵循 [D2D](d2d.md)、[会话](sessions.md)
以及规范性文件 [PECS v1.0 规范](../PECS-v1.0.md)。本仓库内置该配置文件
的参考适配器 —— `examples/esp32/main/app_ble_mobile.c` 的 NimBLE 桥与
`examples/zephyr_nrf52/src/app_ble_mobile.c` 的 Zephyr GATT 桥，二者仅
在 `CONFIG_APP_BLE_MOBILE` 下参与编译；适配器契约仍以
`include/popopx/transport.h` 为准。

## 范围与角色固化

手机应用是 Noise **发起方（initiator）**，也是唯一允许发起重密钥轮次的一
侧。嵌入式设备是**响应方（responder）**。完整协议允许任一侧发起；本配置
文件收窄这一自由度，使两端无需协商即可实现。

| 功能 | 手机 | 设备 |
|------|------|------|
| Noise 握手首条消息 | 发送（发起方） | 应答（响应方） |
| `popopx_connect()` | 发起方路径 | 不使用（响应方；恢复见下文） |
| 重密钥发起 | `popopx_rekey()` | 禁止；响应方返回 `POPOPX_ERR_NOTFOUND` |
| 凭证呈递 | 以发起方身份 | 以响应方身份 |

在 SDK 中，发起方槽位由 `popopx_connect()` 建立；当来自未知对端的
`POPOPX_CTRL_HANDSHAKE` 控制帧到达时，才会创建响应方槽位
（`core/popopx.c`）。因此设备在正常路径中不使用 `popopx_connect()`：它
等待手机发起握手（槽位恢复例外见下文）。

## BLE GATT 服务

本配置文件分配一个厂商服务与五个特征：所有适配器都必须实现的两个传输
特征，以及三个预置特征。下列 UUID 属于 Mobile Profile v0.3 的一部分
（并非 SDK 导出的数值）；手机协议栈与设备适配器必须原样使用。

```
Service   5ec50001-706f-4f70-8a2b-706f706f7821
  RX      5ec50002-706f-4f70-8a2b-706f706f7821   Write + Write Without Response
  TX      5ec50003-706f-4f70-8a2b-706f706f7821   Notify
    CCCD  0x2902（Client Characteristic Configuration，挂在 TX 上）
  Offer   5ec50004-706f-4f70-8a2b-706f706f7821   Read
  Auth    5ec50005-706f-4f70-8a2b-706f706f7821   Read + Write
  CRL     5ec50006-706f-4f70-8a2b-706f706f7821   Write + Write Without Response
```

- RX 承载手机 -> 设备的单元；TX 承载设备 -> 手机的单元。
- 手机写入 CCCD 的 notify 位之前，TX 不得发送通知。
- Offer、Auth（Authorization）与 CRL 是下一节描述的预置特征；它们
  工作在 Noise 会话之外，只有通过固化的 mobile-authority 密钥校验才
  会被接受。
- 建议 ATT MTU 不小于 247 字节，即每次通知或写入 244 字节。更大的载荷
  按下文处理。
- PECS 安全是端到端的，与 BLE 配对相互独立。建议启用链路层加密（LE
  Security Mode 1），但它不能替代 Noise 握手。
- 为 BLE 分配独立的设备链路索引（`transport.h` 的适配器契约写明
  `link = 1`），并让 `cfg.link` 与路由表项保持一致。

## 预置特征

三个附加特征让持有 mobile-authority 密钥的手机通过 BLE 完成预置，
无需编程器：

- **Offer（5ec50004，Read）。** 返回不带终止符的 UTF-8 配对 offer URI，
  `popopx://pair?v=1&d=...`，与 `popopx_pair_offer_create()` +
  `popopx_pair_offer_uri()` 的输出一致。URI 由设备身份签名，在启动后
  与每次手机连接后重新生成；初始化完成前可能为空。参考适配器还会把它
  打印到串口控制台作为二维码内容，手机可以扫码或直接读该特征。
  URI 语法、其背后的 121 字节二进制布局、验证流水线与跨平台向量语料
  由 [Offer 合同](offer-contract-v0.3.md) 钉死。
- **Auth（5ec50005，Read + Write）。** 写入内容是一个完整的编码凭证
  —— `popopx_credential_encode()` 的输出加尾部签名，最长
  `PECS_CRED_MAX_SIZE`（193）字节，无长度前缀。设备仅在以下条件全部
  满足时接受：能够解码；`subject` 等于设备自身公钥；签名在固化的
  mobile-authority 密钥下验证通过；携带 `PECS_CAP_MESSAGE`。接受后
  凭证写入存储键 `pair`，并重新初始化 PECS 句柄使其加载。校验与持久化
  全部成功之后才会生效：拒绝或落盘失败都会保留旧凭证与在线句柄不变。
  Read 返回应用状态，三个字段、无终止符：
  `state（1 字节）| reason（1 字节）| UTF-8 文本`。state 字节依次推进
  IDLE（0，尚未收到推送）→ RECEIVED（1，推送已入队）→ VERIFYING（2）
  → STORED（3，校验并持久化完成，句柄重载待进行）→ APPLIED（4，设备已
  用新凭证重新初始化），失败时为 FAILED（5），reason 字节携带导致失败
  的 `POPOPX_ERR_*` 码低 8 位。文本为 `awaiting credential`、
  `credential stored`、`credential stored; init failed` 或
  `credential rejected (<code>)`。状态在断连后刻意保留：手机重连后仍能
  读回上一次凭证是否通过校验、落盘并生效。
- **CRL（5ec50006，Write + Write Without Response）。** 该特征承载两种
  形式，由首字节区分。首字节为 CRL 魔数 `'P'`（0x50）的写入是传统整份
  形式：携带一份完整的签名 CRL，最长 `PECS_CRL_MAX_SIZE`（760）字节
  —— 56 字节头部、最多 16 条 40 字节条目与 64 字节签名 —— 经
  `popopx_crl_store()` 以固化的 mobile-authority 密钥校验后落盘。以
  `'P'` 开头但短于 120 字节（56 字节头部加 64 字节签名）或长于 760
  字节的写入会在入口处以 Invalid Attribute Length 拒绝，绝不进入预置
  队列。其他任何首字节都会启动下文的分片协议。纪元规则不变：不严格
  新于已存 CRL 的列表以 `POPOPX_ERR_VERSION` 失败；A/B 槽提交保证撕裂
  写入时旧列表完好。
- **失败关闭的固化。** authority 密钥是构建期固化的 64 个十六进制
  字符（`CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`）。固化为空或无法解析时，
  每次 Auth 与 CRL 写入都以 `POPOPX_ERR_CREDENTIAL` 被拒，配对退回
  纯二维码路径；不存在运行时设置接口。两个写入载荷都是公开产物
  （签名凭证与签名撤销列表），因此不需要加密会话 —— 但只有持有
  authority 私钥的一方能构造设备接受的载荷。
- **推送入队处理，不就地应用。** BLE 协议栈处理函数只做校验并把推送
  入队；由应用线程完成校验、持久化与应用。队列容纳一个正在应用的推送
  加一个待处理推送；两个槽位都占用时，后续写入在 ATT 层以 Insufficient
  Resources 拒绝。因此后到的写入绝不会覆盖设备尚未处理的推送。进行中的
  CRL 分片重组不占用队列槽位：COMPLETE 校验通过后才入队；若此时队列
  已满，重组结果会保留，手机重试 COMPLETE 即可投递。

## CRL 分片协议（v0.3）

首字节不是 `'P'` 的 CRL 特征写入会启动分片协议。每个分片帧是一次
独立的物理 GATT 写入（offset 0），大小不超过手机的写入容量；手机把
超出容量的 CRL 拆成一次 BEGIN 前缀、若干有序 CHUNK 与一次 COMPLETE：

| 帧 | 布局 |
|----|------|
| BEGIN | `'B' (0x42) \| tx_id (1) \| part (1) \| 载荷切片` |
| CHUNK | `'K' (0x4B) \| tx_id (1) \| seq u16 LE \| offset u16 LE \| 数据` |
| COMPLETE | `'E' (0x45) \| tx_id (1)` |

BEGIN 的逻辑载荷为 38 字节 —— 声明的 CRL 总长 `total`（u16 LE，
120..760）| `epoch`（u32 LE）| 整份 CRL 的 SHA-256 摘要（32 字节）
—— 手机按写入容量把它切成 1 至 3 次物理写入，`part` 序号依次为
0、1、2。默认 ATT MTU 23（20 字节写入）时切片为 17 / 17 / 4 字节
载荷；写入容量达到 41 字节的手机可一次发完全部 38 字节。CHUNK 序号
从 0 开始，offset 为绝对字节位置，设备按运行状态核对 `seq` 与
`offset`：出现空洞、重复、`tx_id` 不符或数据越过 `total` 都会丢弃
整个重组。仅当声明的每个字节都按序到达，设备才对重组结果重新计算
SHA-256 并与 BEGIN 中的摘要比对；只有完整且摘要匹配的 CRL 才进入
预置队列，由 `popopx_crl_store()` 继续做 Ed25519 验签与原子 A/B
持久化 —— 因此失败或中止的推送绝不可能覆盖已存 CRL。

分片失败语义：

- 对进行中的同一事务重复发送 BEGIN 会丢弃该重组；携带不同 `tx_id`
  的 BEGIN 会取代任何陈旧重组。
- 重组在 10 秒内没有收到任何被接受的帧即被丢弃。设备从自己的后台
  循环推进该时钟（参考核心在 `pecs_ble_tick()` 中完成，以单调毫秒
  时钟周期性调用）。
- 每次 BLE 连接与断开都会清空重组，与 RX、TX 和邮箱状态一致。
- 畸形帧与乱序分片在 ATT 层以 Invalid Attribute Length 拒绝（重组
  被丢弃）；摘要不匹配同样被拒绝；COMPLETE 时若预置队列已满，返回
  Insufficient Resources 并保留重组。

## BLE 成帧与流控

每次 GATT 写入与每条通知都承载一个带长度前缀的单元：

```
u16 LE 长度 | 一个完整的 PECS D2D 帧（长度范围 [34, 1024]）
```

2 字节前缀只表示帧长，不包含前缀自身。接收方拒绝短于
`PECS_D2D_HEADER_SIZE`（34）或长于 `PECS_MAX_FRAME_SIZE`（默认 1024）的
单元，行为与 `examples/esp32/main/link_uart.c` 一致，并在下一个长度前缀
处重新同步。

- RX：每次写入保持不超过 `ATT MTU - 3` 字节。更大的单元拆成连续多次
  写入（每次 offset 为 0），适配器按字节流拼接，因此长度前缀与帧体
  都可能跨写入分割。GATT 长写（Prepare/Execute）不属于本配置文件 ——
  Zephyr 参考适配器以 Invalid Offset 拒绝非零 offset —— 手机不得依赖它。
- TX：单元大于 `ATT MTU - 3` 时，2 字节前缀位于第一条通知的开头，后续
  通知继续承载，直到满足前缀长度。手机按序拼接字节；前一单元未完成时，
  新通知绝不开始新单元。

流控基于有界队列，而不是确认帧。PECS v1.2 只定义两种帧类型：
`PECS_FRAME_DATA`（1）与 `PECS_FRAME_CONTROL`（2）；不存在可用于限速的
线上确认帧。两端适配器队列都必须有界；手机需要 ATT 级背压时使用带响应
的 Write；把通知丢失视为正常现象：会话序列号与 64 帧防重放窗口会拒绝
重复，恢复手段是应用层重试。设备侧路由 RX 环形缓冲区为
`PECS_RX_QUEUE_BYTES`（默认 8192），溢出策略默认
`PECS_QUEUE_DROP_NEWEST`；`PECS_QUEUE_DROP_OLDEST` 仅在路由的单线程
契约下有效。重密钥期间，双向各容忍最多 `PECS_REKEY_TOMBSTONE_FRAMES`
（16）个旧密钥帧，之后会话失败关闭。

同一时刻只服务一部手机。并发的第二条 BLE 连接会立即以 Connection Limit
Exceeded 错误终止；每次连接与断开都会清空重组前缀、任何半帧、TX 队列、
两个待处理推送槽位以及任何 CRL 分片重组，状态绝不会从一条连接泄漏到
下一条。TX 侧同一时刻至多一条通知在飞；上一条完成即向协议栈递交下一个
分块，从而在不阻塞调用者的前提下保持单元有序。

TX 进度可观测且有明确时限。适配器暴露一个 TX 状态机 —— IDLE、QUEUED、
SENDING、WAIT_NOTIFY_COMPLETE、NEXT_CHUNK、FRAME_COMPLETE —— 并锁存
失败码：QUEUE_FULL、SUBMIT_FAILED、NOTIFY_TIMEOUT、DISCONNECTED 或
STALE_GENERATION。通知的完成回调若在 5 秒内没有到达，整个队列失败：
已排队单元被丢弃，代际计数器自增使迟到的完成无法复活它们，状态回到
IDLE 并锁存 NOTIFY_TIMEOUT。超时由适配器的后台循环检查，而不是定时器
中断；同一 tick 也驱动 10 秒的 CRL 重组超时。断连或超时之后迟到的
完成回调只会锁存 STALE_GENERATION，绝不触碰新链路的状态。

## 并发契约

设备侧适配器必须遵守 SDK 的线程契约；BLE 协议栈在自己的任务上投递
事件，这些规则恰好在那一侧生效：

- 整个 `popopx_*` / `popopx_router_*` 接口是线程 API，不是 ISR API。
  任何路由器或句柄调用都不得在中断上下文运行。
- BLE 的 RX 处理函数只允许把收到的字节或一个完整帧复制进 transport
  自己的 SPSC RX 环后返回；由应用线程用 `popopx_transport_receive()` 或
  `popopx_router_handle()` 排空。
- 适配器核心把完整帧投递给自身持有锁的 profile 回调时（参考核心的
  RX sink 契约），该回调不得阻塞、不得重入该 profile、不得调用任何
  `popopx_*` 函数 —— 那些函数会获取自己的锁并可能回调 transport。
  把帧交给固定大小的应用队列（参考桥接使用由应用线程排空的消息队列）
  后立即返回。
- 每个路由器或高层 `popopx` 句柄只有一个所有者线程调用 `handle`、
  `poll`、`tick`、`advertise` 以及路由与 signer 设置函数。BLE 任务与
  应用线程都要进入句柄时，必须有 PAL 锁或两者之间的队列。
- `PECS_QUEUE_DROP_OLDEST` 只在该单线程契约下有效；默认的
  `PECS_QUEUE_DROP_NEWEST` 环在单生产者/单消费者之间保持无锁 SPSC。
- transport 的 `send()` 回调运行在调用者的上下文（调用 `handle`、
  `poll` 或 `advertise` 的线程）。把通知投递给 BLE 协议栈后即返回 ——
  绝不阻塞等待 GATT 发送完成，也绝不回调同一个路由器。
- `popopx_router_tick()` 与 `popopx_router_advertise()` 必须与
  `handle()` 在同一上下文调用；普通 `handle()` 使用最近一次 tick
  记录的时间戳。

## UART 映射

UART 链路使用相同的单元成帧：115200 波特率、8 数据位、无校验、1 停止位：

```
u16 LE 长度 | 完整的 PECS D2D 帧
```

这不是猜测：`examples/esp32/main/link_uart.c` 配置
`.baud_rate = 115200`、`UART_DATA_8_BITS`、`UART_PARITY_DISABLE`、
`UART_STOP_BITS_1`，并关闭硬件流控；长度前缀按 `len & 0xff` 与
`len >> 8` 写出，长度小于 `PECS_D2D_HEADER_SIZE` 或超过帧缓冲区时直接
丢弃。相同的成帧方式记录在 `examples/esp32/README.md`，nRF52840 示例
（`examples/zephyr_nrf52/nrf52840dk_nrf52840.overlay` 在 UART1 上设置
`current-speed = <115200>`）与 RP2040 示例
（`examples/rp2040/src/main.c` 中的 `uart_init(LINK_UART, 115200)`）也
相同。ESP32 固件把该链路注册为链路 0，Zephyr 示例使用链路 1。链路索引
是各节点本地的，必须与其路由表项一致。

## 生命周期：预置、连接与重密钥

凭证在 `popopx_init()` 之前完成预置：

1. 设备持有 Ed25519 身份种子、签发方信任锚（32 字节）以及 subject 为
   设备公钥的凭证。
2. 仅当存储键 `pair` 下的凭证能够解码并通过信任锚校验时，
   `popopx_init()` 才会加载它；否则必须在稍后提供凭证（例如调用
   `popopx_connect()` 时传入 `cred_buf`）。首次启动也可通过承载执行
   `popopx_pair()`。
3. 之后手机才发起连接。在本配置文件中，手机始终是发起方。

重连始终意味着全新的 Noise 握手。v0.3 没有会话恢复：API 中不存在恢复
票据、PSK 或缓存的流量密钥，每次链路断开都会丢弃会话。凭证会在新会话
中重新呈递。

重密钥由手机驱动。`popopx_rekey()` 只为本节点发起的 ACTIVE 槽位轮换
密钥；至少启动一轮时返回 `POPOPX_OK`，不存在 ACTIVE 发起方槽位时返回
`POPOPX_ERR_NOTFOUND`。因此响应方得到 `POPOPX_ERR_NOTFOUND`，而会话层
的发起函数对响应方返回 `POPOPX_ERR_STATE`。轮次提交前旧密钥一直有效；
滞后帧受 `PECS_REKEY_TOMBSTONE_FRAMES` 限制。

对端槽位依次经历 `POPOPX_PEER_FREE`、`HANDSHAKE`、`WAIT_CRED`、
`ACTIVE` 与 `FAILED`。`FAILED` 槽位可通过 `popopx_connect()` 重新武装。
注意这种不对称性：入站握手帧不会复活 `FAILED` 槽位，而且设备会丢弃
针对 `ACTIVE` 或 `FAILED` 槽位的新握手，因此握手超时的设备必须先重新
初始化，或有意调用 `popopx_connect()`，手机才能重连。应把该状态作为
用户可见的失败上报，而不是静默重试。参考桥接在每次受跟踪的断链时都会
重新初始化：BLE 事件只清理 profile，并把 `popopx_deinit()` 与重新
初始化调度到唯一的 popopx 属主线程，因此每次新连接都与全新的句柄握手。

## 安全配置

以下设置在本配置文件中是强制的。

```c
popopx_config cfg;
memset(&cfg, 0, sizeof(cfg));
cfg.identity = &device_id;       /* 初始化前已预置 */
cfg.trust_anchor = issuer_pub;   /* 32 字节 Ed25519 签发方公钥 */
cfg.storage = &nvs_storage;
cfg.transport = &ble_transport;
cfg.policy_caps = PECS_CAP_MESSAGE;
cfg.link = 1;                    /* BLE 适配器链路 */
cfg.session_timeout_ms = 30000;
cfg.time_ms = monotonic_ms;      /* 单调毫秒时钟 */
cfg.time_ms_ctx = &clock;
```

- **信任锚。** 必须设置 32 字节签发方公钥。缺少它时，对端凭证与配对都会
  以 `POPOPX_ERR_CREDENTIAL` 被拒绝；在 `fail_closed` 且信任锚或存储任一
  缺失时，`popopx_init()` 返回 `POPOPX_ERR_NOTFOUND`。
- **熵源失败关闭。** `popopx_random()` 对空缓冲区返回 `POPOPX_ERR_ARG`，
  在 PAL 钩子缺失或失败时返回 `POPOPX_ERR_CRYPTO`；读到全零的“成功”
  结果时先擦除缓冲区，同样返回 `POPOPX_ERR_CRYPTO`。不存在降级模式：
  握手直接中止，而不是使用弱随机数。这些检查位于 `core/hmac.c` 的
  `popopx_random`，不在 PAL 注册表中。
- **截止时间。** 设置 `cfg.session_timeout_ms = 30000`，并把 `cfg.time_ms`
  接到单调毫秒时钟。已配置超时却没有时钟时，`popopx_init()` 返回
  `POPOPX_ERR_TIME`。该超时只覆盖握手与身份绑定，不覆盖已建立会话的
  生命周期。
- **超时即毒化。** 到期会毒化会话：密钥材料被擦除，阶段变为 FAILED，
  返回 `POPOPX_ERR_TIMEOUT`（-17），此后 read/write/seal/open 均以
  `POPOPX_ERR_STATE` 失败。在高层 API 中，槽位被擦除并标记为
  `POPOPX_PEER_FAILED`；仅当槽位曾达到 ACTIVE 时才发出
  `POPOPX_EVENT_PEER_DOWN`，因此握手阶段的死亡在事件层是静默的，必须
  通过 `popopx_peer_state()` 检测。
- **预置授权。** Offer、Auth 与 CRL 特征工作在 Noise 会话之外：设备只
  接受在固化的 mobile-authority Ed25519 密钥下验证通过的凭证或 CRL
  （`CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`；固化为空则拒绝一切推送，
  配对仅剩二维码路径）。凭证还须绑定设备自身公钥并携带
  `PECS_CAP_MESSAGE`。authority 私钥是挡在附近 BLE 写入者与设备已存
  凭证之间的唯一屏障，应视作预置机密管理。
- 把被毒化或 FAILED 的会话视为用户可见的失败。绝不要在后台静默重试；
  恢复方式是显式发起新的握手（或通过 `popopx_connect()` 重新武装）。

## 客户端一致性（参考）

本节为参考信息；上文的 wire 文本才是契约。两个手机客户端的现状记录在[互操作证据](interop-evidence.md)与[跨平台对账报告](../reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md)：Android `feat/android-parity` @ `23003e3b1` 端到端支持二进制凭证、B/K/E 分片与带符号 int8 的 Auth 状态契约，并将 `0004` 特征值按固件 URI 文本读取后送入 `popopxPecsOfferValidate`（代码已验证）；iOS `feat/ios-dev` @ `6d97c67e2` 实现同一二进制契约，其 Offer 解析器接受固件 `popopx://pair?v=1&d=` URI 并校验内嵌 121 字节 `0xB8` Offer（源码已验证），但其实时 UI 仍走 JSON 控制路径、Noise 会话无生产调用点。两个应用的已发布构建都落后于这些分支，且两个客户端都不发起角色锁定 rekey。尚无任何客户端/板卡组合在硬件上验证。较早的 2026-12-07 对账快照（`7287f9702` / `6bd192f7f`）属历史快照。

## 一致性检查清单

- [ ] 一个厂商服务，包含传输特征对：RX（Write 与 Write Without
  Response）、TX（Notify，带 CCCD）；实现 BLE 预置时还包含
  Offer（Read）、Auth（Read + Write）与 CRL（Write 与 Write Without
  Response）。
- [ ] 每个单元以 2 字节小端长度前缀开始，且恰好包含一个 D2D 帧；长度
  超出 [34, 1024] 一律拒绝。
- [ ] RX 每次写入不超过 `ATT MTU - 3`；更大单元拆到连续写入，适配器按
  长度前缀重组；不要求 GATT Prepare/Execute 长写。
- [ ] Auth 与 CRL 推送必须通过固化的 mobile-authority 密钥校验；固化
  为空时拒绝一切推送，二维码配对仍可用。
- [ ] Auth 与 CRL 推送只有在校验与持久化全部成功后才会应用；失败的推送
  保留旧凭证，队列已满时以 Insufficient Resources 拒绝写入，而不是
  覆盖未处理的推送。
- [ ] Auth 的 Read 返回 `state | reason | text`：state 字节依次经历
  IDLE、RECEIVED、VERIFYING、STORED、APPLIED 或 FAILED，失败时
  reason 字节携带对应的 `POPOPX_ERR_*` 码，状态在重连后保留。
- [ ] 同一时刻只服务一部手机；并发的第二条连接以 Connection Limit
  Exceeded 终止，每次连接与断开都重置 RX 前缀、任何半帧、TX 队列、
  待处理推送槽位与任何 CRL 分片重组。
- [ ] 以 `'P'` 开头的 CRL 写入是传统整份形式，必须不超过
  `PECS_CRL_MAX_SIZE`（760 字节）；短于 120 字节的写入在进入队列前即
  以 Invalid Attribute Length 拒绝。
- [ ] CRL 分片：BEGIN 的 part 0..2 按序到达（38 字节载荷：total |
  epoch | SHA-256），CHUNK 的 `seq`/`offset` 严格按序，COMPLETE 仅在
  声明长度与摘要均匹配时才投递预置队列；10 秒空闲超时、断连、重复
  BEGIN 或任何乱序帧都会丢弃重组，且不触碰已存 CRL。
- [ ] 强制执行 TX 通知超时：完成回调 5 秒内未到达即丢弃排队单元、
  自增代际并锁存 NOTIFY_TIMEOUT；失败码（QUEUE_FULL、SUBMIT_FAILED、
  NOTIFY_TIMEOUT、DISCONNECTED、STALE_GENERATION）可观测。
- [ ] 请求至少 247 的 ATT MTU；适配器队列有界，路由溢出策略明确。
- [ ] 身份、信任锚与凭证在 `popopx_init()` 之前完成预置；每次连接由手机
  发起。
- [ ] 每次重连都执行全新的 Noise 握手；不恢复任何会话状态。
- [ ] 只有手机发起重密钥；设备绝不调用 `popopx_rekey()`。
- [ ] `session_timeout_ms = 30000` 且 `time_ms` 单调；超时与被毒化的
  会话会上报给用户。
- [ ] 如使用 UART 链路，采用 115200 8N1 与相同的成帧。

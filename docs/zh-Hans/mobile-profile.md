# PECS 移动端配置文件（Mobile Profile）与 BLE GATT / UART 对接规范 v0.1

本页是 PECS v1.2 手机—设备部署的规范性配置文件（Mobile Profile）。它固化
握手角色、BLE GATT 属性布局与 UART 字节流，使独立实现的手机端 SDK 与固件
适配器能够互操作。本页未作规定的内容遵循 [D2D](d2d.md)、[会话](sessions.md)
以及规范性文件 [PECS v1.0 规范](../PECS-v1.0.md)。本仓库不包含 BLE 代码：
适配器契约见 `include/popopx/transport.h`，参考 UART 成帧位于各平台示例。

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

本配置文件分配一个厂商服务与两个特征。下列 UUID 属于 Mobile Profile
v0.1 的一部分（并非 SDK 导出的数值）；手机协议栈与设备适配器必须原样
使用。

```
Service   5ec50001-706f-4f70-8a2b-706f706f7821
  RX      5ec50002-706f-4f70-8a2b-706f706f7821   Write + Write Without Response
  TX      5ec50003-706f-4f70-8a2b-706f706f7821   Notify
    CCCD  0x2902（Client Characteristic Configuration，挂在 TX 上）
```

- RX 承载手机 -> 设备的单元；TX 承载设备 -> 手机的单元。
- 手机写入 CCCD 的 notify 位之前，TX 不得发送通知。
- 建议 ATT MTU 不小于 247 字节，即每次通知或写入 244 字节。更大的载荷
  按下文处理。
- PECS 安全是端到端的，与 BLE 配对相互独立。建议启用链路层加密（LE
  Security Mode 1），但它不能替代 Noise 握手。
- 为 BLE 分配独立的设备链路索引（`transport.h` 的适配器契约写明
  `link = 1`），并让 `cfg.link` 与路由表项保持一致。

## BLE 成帧与流控

每次 GATT 写入与每条通知都承载一个带长度前缀的单元：

```
u16 LE 长度 | 一个完整的 PECS D2D 帧（长度范围 [34, 1024]）
```

2 字节前缀只表示帧长，不包含前缀自身。接收方拒绝短于
`PECS_D2D_HEADER_SIZE`（34）或长于 `PECS_MAX_FRAME_SIZE`（默认 1024）的
单元，行为与 `examples/esp32/main/link_uart.c` 一致，并在下一个长度前缀
处重新同步。

- RX：单元总长（前缀 + 帧）超过 `ATT MTU - 3` 时，使用 GATT 长写
  （Prepare/Execute Write）过程。特征的写处理函数仍然一次性收到完整
  单元。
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

## 并发契约

设备侧适配器必须遵守 SDK 的线程契约；BLE 协议栈在自己的任务上投递
事件，这些规则恰好在那一侧生效：

- 整个 `popopx_*` / `popopx_router_*` 接口是线程 API，不是 ISR API。
  任何路由器或句柄调用都不得在中断上下文运行。
- BLE 的 RX 处理函数只允许把收到的字节或一个完整帧复制进 transport
  自己的 SPSC RX 环后返回；由应用线程用 `popopx_transport_receive()` 或
  `popopx_router_handle()` 排空。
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

重连始终意味着全新的 Noise 握手。v0.1 没有会话恢复：API 中不存在恢复
票据、PSK 或缓存的流量密钥，每次链路断开都会丢弃会话。凭证会在新会话
中重新呈递。

重密钥由手机驱动。`popopx_rekey()` 只为本节点发起的 ACTIVE 槽位轮换
密钥；至少启动一轮时返回 `POPOPX_OK`，不存在 ACTIVE 发起方槽位时返回
`POPOPX_ERR_NOTFOUND`。因此响应方得到 `POPOPX_ERR_NOTFOUND`，而会话层
的发起函数对响应方返回 `POPOPX_ERR_STATE`。轮次提交前旧密钥一直有效；
滞后帧受 `PECS_REKEY_TOMBSTONE_FRAMES` 限制。

对端槽位依次经历 `POPOPX_PEER_FREE`、`HANDSHAKE`、`WAIT_CRED`、
`ACTIVE` 与 `FAILED`。`FAILED` 槽位可通过 `popopx_connect()` 重新武装。
注意这种不对称性：入站握手帧不会复活 `FAILED` 槽位，因此握手超时的设备
必须先重新初始化，或有意调用 `popopx_connect()`，手机才能重连。应把该
状态作为用户可见的失败上报，而不是静默重试。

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
- 把被毒化或 FAILED 的会话视为用户可见的失败。绝不要在后台静默重试；
  恢复方式是显式发起新的握手（或通过 `popopx_connect()` 重新武装）。

## 一致性检查清单

- [ ] 一个厂商服务、恰好两个特征：RX（Write 与 Write Without Response）、
  TX（Notify），且 TX 带 CCCD。
- [ ] 每个单元以 2 字节小端长度前缀开始，且恰好包含一个 D2D 帧；长度
  超出 [34, 1024] 一律拒绝。
- [ ] RX 在超过 `ATT MTU - 3` 时使用 GATT 长写；TX 单元在手机侧按长度
  前缀重组。
- [ ] 请求至少 247 的 ATT MTU；适配器队列有界，路由溢出策略明确。
- [ ] 身份、信任锚与凭证在 `popopx_init()` 之前完成预置；每次连接由手机
  发起。
- [ ] 每次重连都执行全新的 Noise 握手；不恢复任何会话状态。
- [ ] 只有手机发起重密钥；设备绝不调用 `popopx_rekey()`。
- [ ] `session_timeout_ms = 30000` 且 `time_ms` 单调；超时与被毒化的
  会话会上报给用户。
- [ ] 如使用 UART 链路，采用 115200 8N1 与相同的成帧。

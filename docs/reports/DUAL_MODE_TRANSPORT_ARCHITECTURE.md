# popopx-embedded 双模通讯架构与接口说明

日期：2026-12-26
范围：`dual/`、`hal/`、`tests/dual/` 及本报告。
约束：未修改冻结路径（`core/`、`include/`、`pal/`、根 `CMakeLists.txt` 相对 `7001fa8` 无差异），未改 `main`、未动 `v1.2.1` 标签，兄弟仓库仅作只读参考。

## 1. 交付总览

| 模块 | 头文件 | 实现 | 职责 |
| --- | --- | --- | --- |
| 线缆兼容层 | `dual/include/popopx/popopx_mesh_wire.h` | `dual/src/popopx_mesh_wire.c`、`dual/src/popopx_mesh_envelope.c` | 与 PopopxMeshKit / iOS / Android 字节级兼容的包头、填充、分片重组、控制帧、Envelope JSON、Base64 |
| 传输路由器 | `dual/include/popopx/popopx_transport_router.h` | `dual/src/popopx_transport_router.c` | 统一发信入口 `popopx_send_message`、持久化 outbox、SMP 优先 / BLE 降级、补发与 ACK 状态机 |
| 去重器 | `dual/include/popopx/popopx_deduplicator.h` | `dual/src/popopx_deduplicator.c` | 固定 256 槽 `shared_msg_id` 环形去重，零动态内存 |
| 硬件中继 | `dual/include/popopx/popopx_relay.h` | `dual/src/popopx_relay.c` | 盲转发加密/未知 BLE Mesh 帧，TTL 递减与有界重复抑制 |
| 通用 HAL | `hal/include/popopx/hal.h` | 平台各自实现 | 时钟、随机数、SMP 收发、BLE 收发、持久化存储、日志的回调接口 |
| ESP32 HAL | `hal/esp32/include/popopx/hal_esp32.h` | `hal/esp32/popopx_hal_esp32.c` | ESP-IDF：Wi-Fi/以太网在线判定、NimBLE GATT、mbedTLS SMP 上行、NVS 存储 |
| STM32 HAL | `hal/stm32/popopx_hal_stm32.h` | `hal/stm32/popopx_hal_stm32.c` | 可移植 C 适配层：板级 ops 表、缺失能力自动桩退化、Flash 键值存储 |

依赖方向：

```
tests/dual/*  ──>  dual/libpopopx_dual
                     ├── popopx_transport_router ──> popopx_mesh_wire / envelope
                     │                            ├── popopx_deduplicator
                     │                            └── hal.h
                     ├── popopx_relay ────────────> popopx_mesh_wire
                     └── PECS core (sha256/hmac/pal/crc32，只读复用)

hal/esp32  ──> ESP-IDF (NVS / esp_timer / esp_netif / mbedtls / NimBLE)
hal/stm32  ──> 纯 C11，无 ST HAL 依赖；由板级代码注入 ops 表
```

`dual/CMakeLists.txt` 构建独立静态库 `popopx_dual`，`hal/stm32/CMakeLists.txt` 构建 `popopx_hal_stm32`，`hal/esp32/CMakeLists.txt` 是 ESP-IDF component。宿主测试由 `tests/dual/CMakeLists.txt` 独立构建，不接入根工程，因此不会触碰 Offer 语料与 Mobile Profile 冻结路径。

## 2. 线缆兼容层（PopopxMeshKit 字节级对标）

### 2.1 数据包 Packet

14 字节定长头，全部多字节字段为大端：

| 偏移 | 长度 | 字段 |
| --- | --- | --- |
| 0 | 1 | `version`，必须为 1 |
| 1 | 1 | `type`，消息 0x02、分片 0x20、DELIVERY_ACK 0x32、BRIDGED_ACK 0x33 等 |
| 2 | 1 | `ttl` |
| 3 | 8 | `timestamp`（u64，毫秒） |
| 11 | 1 | `flags`：bit0=带 recipient、bit1=带 signature |
| 12 | 2 | `payloadLength`（u16） |
| 14 | 8 | `senderID` |
| 22 | 0/8 | 可选 `recipientID` |
| ... | 变长 | `payload` |
| ... | 0/64 | 可选 `signature` |

- `encode` 拒绝 `version != 1` 或 payload 超过 65535；支持可选填充到 256/512/1024/2048 首个可容纳的块。
- 填充仅在 `target - in_len <= 255` 时执行，末尾字节为填充长度 `n`，且解填充要求末尾 `n` 字节全等于 `n`。
- `decode` 先尝试严格解析 padded，再解析 unpadded；`decode_exact` 要求 `len >= 22`、`version == 1`、flags 合法，尾部多余字节忽略。
- `packetID = SHA256(type(1) || sender(8) || timestamp BE(8) || payload)` 的前 16 字节。
- 广播判定：无 recipientID 或 recipientID 全 `0xFF`。

### 2.2 分片与重组

- 分片包类型固定 `0x20`，payload 前 13 字节头：`fragmentID(8) || index(u16 BE) || total(u16 BE) || originalType(1)`。
- 约束：`total > 0`、`index < total`、`total <= 10000`、分片 payload 至少 13 字节；拒绝源 type `0x20`、预算 `<= 13`、空 payload。
- 即使整包能装入单帧也仍包装为 1 片，保证接收端行为与手机端一致。
- Assembler 默认：生命周期 30000 ms、最多 128 个并发流、重组上限 2048 字节；流键 `(sender u64, fragmentID u64)`；遇到 MALFORMED / EXPIRED / OVERSIZED 会清理该流并释放 in-flight 计数。
- 路由器对入站分片完成后，以最后一片的 sender/recipient 和 `original_type` 派发；超 2048 字节或被拒绝的分片不会回调上层。

### 2.3 控制帧

纯文本前缀协议，经 `popopx_mesh_control_parse` 解析，`argument` 指向去掉前缀后的参数：

- `SYS_POPOPX_REQ:` / `SYS_POPOPX_ACK:`（64 hex）
- `BLE_ACK:` / `BRIDGED_ACK:`（非空，最长 128 字节）
- `PPXREV1_REG:`（<= 8192）、`PPXREV1_REG_ACK:`（<= 4096）、`PPXREV1_REG_NACK:`（<= 1024）
- `PPXID1:`（64 位小写规范 hex）

对应 `message_type` 0x30..0x37。路由器中 `BLE_ACK:<id>`、`BRIDGED_ACK:<id>`、`SYS_POPOPX_ACK:<id>` 与 SMP ack 都用于推进 outbox 状态。

### 2.4 Envelope JSON 与 Base64

- 字段：`id`、`sentAt`（u64 毫秒）、`kind`（`text` / `control`）、`body`；可选 `hop_ttl`（默认 5 省略）、`packet_id`（默认等于 id 省略）、`local_mesh_only`（默认 false 省略）、`smp_bridge`。
- 编码器按顶层键排序输出；`/` 转义为 `\/`；控制字符转义，非 ASCII UTF-8 原样输出。
- 解码器允许 BOM 与首尾空白，重复键首值优先；`1e3`、`1000.0` 归一为 1000；拒绝前导零、尾点、负数、溢出等；Base64 使用标准字母表并校验 canonical padding，本轮修复了合法 `Zm8=`、`Zm9vYmE=` 被误拒的问题。

## 3. popopx_transport_router

### 3.1 公开接口

```c
void popopx_transport_router_config_default(popopx_transport_router_config *cfg);
int  popopx_transport_router_init(popopx_transport_router *router,
                                  const popopx_hal *hal,
                                  const popopx_transport_router_config *cfg,
                                  const popopx_transport_router_callbacks *callbacks,
                                  void *cb_ctx);
void popopx_transport_router_deinit(popopx_transport_router *router);

int  popopx_send_message(popopx_transport_router *router,
                         const char *recipient_fp,
                         const uint8_t *payload, size_t len,
                         uint8_t out_shared_msg_id[16]);

int  popopx_transport_router_on_ble_frame(popopx_transport_router *r,
                                          const uint8_t *frame, size_t len);
int  popopx_transport_router_on_smp_data(popopx_transport_router *r,
                                         const uint8_t *data, size_t len);
int  popopx_transport_router_on_smp_ack(popopx_transport_router *r,
                                        const char *shared_msg_id);
void popopx_transport_router_tick(popopx_transport_router *router);

size_t popopx_transport_router_outbox_count(const popopx_transport_router *r);
size_t popopx_transport_router_in_flight_fragments(const popopx_transport_router *r);
const popopx_outbox_record *popopx_transport_router_find_id(
    const popopx_transport_router *r, const uint8_t id[16]);
const popopx_outbox_record *popopx_transport_router_find_hex(
    const popopx_transport_router *r, const char *id_hex);
int    popopx_transport_router_clear_delivered(popopx_transport_router *r);
const char *popopx_transport_router_status_name(uint8_t status);
```

容量与默认值：

- Outbox 容量 8 条，单条 payload 最大 512 字节，recipient_fp 最大 64 字节，存储 blob 上限 5120 字节。
- 默认配置：`smp_ack_timeout_ms=3000`、`ble_ack_timeout_ms=5000`、`smp_retry_interval_ms=3000`、`ble_retry_interval_ms=5000`、`ble_max_retries=2`、`hop_ttl=5`、`mtu=512`、`fragment_payload_bytes=0`（归一化为 `mtu - 30 = 482`）、`sender_id` 全零（归一化为 `"POPOPX01"`）、`dedup_max_age_ms=0`（交由去重器取 7 天默认）。
- 归一化：SMP/BLE 的 ACK 超时与重试间隔为 0 取默认；`hop_ttl` clamp 1..7（0→5）；`mtu` clamp 44..1024（0→512）；分片预算为 0 或 `<= 13` 时取 `mtu - 30`，再限制不超过 `mtu - 30`；全零 `sender_id` 取 `"POPOPX01"`；`ble_max_retries` 仅由 `config_default`/NULL 配置赋予 2，显式传入零结构时保留 0。
- 本轮修复：`cfg == NULL` 时此前提前返回导致 `fragment_payload_bytes` 仍为 0，超过 MTU 的消息分片失败；现统一走完整归一化，默认 NULL 配置下 512 字节 payload 可正确切成 2 片。

### 3.2 状态模型

```
PENDING ──SMP 接受──> BRIDGED ──任何 ACK──> DELIVERED
   │                     │
   └──BLE 发出──> BLE_SENT ──SMP 补发成功──> BRIDGED
                         └──任何 ACK──> DELIVERED
```

- `PENDING`：已写入持久 outbox，尚无链路接受。
- `BLE_SENT`：BLE Mesh 已发出（单勾）。
- `BRIDGED`：SMP 已接受（单勾）。
- `DELIVERED`：收到 BLE_ACK / BRIDGED_ACK / SMP ack（双勾）。
- flags 独立记录 `POPOPX_OUTBOX_FLAG_BLE_SENT(0x01)` 与 `POPOPX_OUTBOX_FLAG_SMP_SENT(0x02)`，允许同一记录先 BLE 后补发 SMP，或 SMP 超时后降级 BLE 再被 ACK。

### 3.3 发信流程

`popopx_send_message`：

1. 参数校验：空 router、payload 长度 > 512、非空长度但 payload 为 NULL、recipient 超长均报 `ERR_ARG`；0 长度 + NULL payload 为合法空消息。
2. 在 outbox 找空槽；没有空槽时驱逐第一条 `DELIVERED` 记录；仍无槽返回 `ERR_FULL`。
3. 生成 128-bit `shared_msg_id`：优先后端随机数，失败或碰撞时退化为 `SHA256(wall, mono, counter, attempt)` 混合，最多尝试 16 次。
4. recipient_fp 若为 16 位 hex 直接解析成 8 字节 recipient_id，否则取 `SHA256(fp)` 前 8 字节；空 recipient 为广播。
5. 以 `PENDING` 持久化 outbox 后再路由；只要入队成功即返回 OK，即时发送失败交给 `tick` 重试。
6. 路由：
   - `NET_ONLINE`（`smp_is_online` 为真）且定向收件人：构建 Envelope JSON 调 `smp_send`；成功则状态 `BRIDGED`、`SMP_SENT`、`smp_tx_count++` 并持久化；失败立即走 BLE。
   - `NET_OFFLINE` 或广播：走 BLE；短包单帧，长包按 MTU 分片，使用与 PopopxMeshKit 相同的包头和 `fragment_payload_bytes` 预算；成功后状态 `BLE_SENT`、`BLE_SENT` flag、`ble_tx_count++` 并持久化。

### 3.4 BLE 降级、重试与补发（tick）

- SMP 超时判定：`SMP_SENT` 已标记、已有 `last_smp_ms`、尚未 `BLE_SENT` 且 `now - last_smp_ms >= smp_ack_timeout_ms` 时，`tick` 立即发 BLE 降级。
- SMP 重试：从未尝试过或距上次尝试达到 `smp_retry_interval_ms` 时重发 SMP；成功且未触发超时降级则继续下一条。
- BLE 重发：`ble_tx_count < 1 + ble_max_retries` 且距上次发送达到 `ble_retry_interval_ms` 时重发，默认最多 3 次总发送。
- 积压补发闭环：重启或回网后，`tick` 对带 recipient 的未 ACK 记录重发 SMP（即使是 `BLE_SENT`），SMP 接受后转入 `BRIDGED`，随后 ACK 推进至 `DELIVERED`。
- 广播与离线无 BLE 标记的记录由 `tick` 继续尝试 BLE。

### 3.5 入站、ACK 与去重

- `on_ble_frame`：解码 padded/unpadded；忽略自身 sender；分片送 assembler，完成且 `original_type != FRAGMENT` 时派发；坏帧返回 `ERR_FORMAT`，NULL/空返回 `ERR_ARG`。
- `dispatch_packet`：处理 `MESSAGE` 解 Envelope 走 `handle_envelope(source=BLE)`；`DELIVERY_ACK` / `BRIDGED_ACK` 直接解析控制帧并匹配 outbox；其他类型忽略。
- `handle_envelope`：
  - 控制帧消息解析出 ACK 控制时推进 outbox，不回调、不进入去重；
  - 文本消息先调 `dedup_claim(env.id, now_wall)`：重复则静默返回 OK，不回调、不发 ACK；
  - 新消息构造 `popopx_transport_router_message`（含 `id_bytes`、`has_128bit_id`、sender/recipient、source、body、sent_at）调 `on_message`；
  - 若来源为 BLE，再发送单帧 `DELIVERY_ACK` 包（type 0x32，sender 本端 ID，recipient 入站 sender，payload `BLE_ACK:<id>`，TTL 为配置值）。
- `on_smp_data`：解 Envelope 后走同一 `handle_envelope(source=SMP)`，共享同一去重器；坏 JSON 返回 `ERR_FORMAT`。
- `on_smp_ack`：32 位 hex 匹配 outbox，推进 `DELIVERED`；未找到返回 `ERR_NOT_FOUND`；已送达幂等 OK。
- `ack_by_argument`：仅接受 32 字节 hex 参数且大小写不敏感匹配；已 `DELIVERED` 重复 ACK 幂等且不重复触发状态回调。

### 3.6 Outbox 持久化格式

- 存储 key：`"popopx.outbox"`，最大 5120 字节。
- Header 8 字节：magic `"PPXQ"`(4) || version(1)=1 || count(1) || reserved(2)。
- 每条记录：`status(1) || flags(1) || fp_len(1) || payload_len(u16 BE) || id(16) || recipient_id(8) || sent_at_wall_ms(u64 BE) || recipient_fp || payload`。
- 尾部：`CRC32`（大端，覆盖之前全部字节）。
- 加载校验：magic、version、count <= 8、CRC、字段长度范围、恰好消费到 CRC 前；`NOT_FOUND`/`UNSUPPORTED` 视为空队列；IO 错误返回 `ERR_STORAGE`；格式或 CRC 错误返回 `ERR_FORMAT` 且 `init` 清空 outbox。
- 重启后依据保存的 status 重建 flags（`BLE_SENT→BLE_SENT`，`BRIDGED→SMP_SENT`），运行时调度字段含重试次数清零；写失败记录 `last_persist_error`（`UNSUPPORTED` 不记错），不阻塞入队与发送。

### 3.7 查询与维护

- `find_id` / `find_hex`：按 16 字节 ID 或 32 位 hex（大小写不敏感）查记录。
- `outbox_count`：包含 `DELIVERED` 的记录总数。
- `clear_delivered`：返回布尔值 1/0，删除所有 `DELIVERED` 并立即持久化。
- `status_name`：`pending` / `ble_sent` / `bridged` / `delivered` / `unknown`。

## 4. popopx_deduplicator

- 固定 `POPOPX_DEDUP_CAPACITY = 256` 槽环形数组，零堆分配；条目为 `used/seq/seen_at_ms/id[129]`。
- `popopx_dedup_normalize`：裁剪 ASCII 空白、转小写、拒绝空串或超过 128 字节；输出缓冲区容量至少 129。
- `popopx_dedup_init(d, max_age_ms)`：`0` 选择 7 天默认；`reset` 保留 `max_age_ms` 并清空条目与计数。
- `popopx_dedup_claim(d, id, now_ms)`：有效且未见返回 1 并记录；重复返回 0 并 `hits++`；无效 id fail-open 返回 1 且不记录。
- 满 256 槽时驱逐 `seq` 最旧条目；`contains` 不增加 hits 但会顺带清理过期条目；`release` 删除指定 id。
- `prune` 保留 `now - seen_at == max_age` 的条目，仅删除严格更旧条目；`count` 返回清理过期后的活跃数。

## 5. popopx_relay 硬件中继

- `popopx_relay` 面向低功耗纯硬件中继：只解 14 字节包头并操作 TTL，完全不解析 payload 明文，只做不可解释的字节转发（Noise 密文、盲中继信标、任意未知 type 原样保留）。
- 参数：`dedup_window_ms=30000`（0→默认）、`max_ttl=7`（0→7；超过 max_ttl 视为 malformed）、重复表 256 项、输出暂存 4096 字节。
- `popopx_relay_ingest` 流程：
  1. 解码帧，失败记 `dropped_malformed`，不消费 packet_id；
  2. `ttl <= 1` 记 `dropped_ttl` 并丢弃；
  3. `ttl > max_ttl` 记 `dropped_malformed`；
  4. 计算 `packetID`，窗口内已见则记 `dropped_duplicate`；
  5. TTL 减 1 重新编码（保持 recipient、signature、flags、未知 type），调用转发回调；回调失败记 malformed 且不烧 packet_id，允许重试。
- 提供 `prune(now_ms)` 清理过期重复项，`get_stats` 返回 forwarded / dropped_ttl / dropped_duplicate / dropped_malformed 计数；`init/reset` 保持配置默认。

## 6. 通用 HAL 接口

`hal/include/popopx/hal.h` 定义 `popopx_hal_ops` 函数指针表与 `popopx_hal { ops, ctx }`，所有条目可空，空指针即“该能力缺失”：

| 回调 | 语义 | 缺失时行为 |
| --- | --- | --- |
| `time_ms` | 单调毫秒，用于超时状态机 | 返回 0 |
| `wall_time_ms` | Unix 纪元毫秒，用于 envelope `sentAt` | 返回 0 |
| `random_bytes` | 密码学随机数 | 返回 `ERR_UNSUPPORTED`，router 走哈希 fallback |
| `smp_is_online` | 互联网与 SMP 会话可用返回 1 | 返回 0（离线） |
| `smp_send` | 发送序列化 Envelope JSON | `ERR_UNSUPPORTED` |
| `ble_ready` | BLE 链路可承载 Mesh 帧返回 1 | 返回 0 |
| `ble_send` | 发送/广播一帧 BLE Mesh 线缆数据 | `ERR_UNSUPPORTED` |
| `storage_read` | 读取持久 blob，缺失返回 `NOT_FOUND` | `ERR_UNSUPPORTED` |
| `storage_write` | 写入持久 blob | `ERR_UNSUPPORTED` |
| `log` | 可选诊断 | 无操作 |

错误码：OK 0、ARG -1、IO -2、UNSUPPORTED -3、BUFFER -4、NOT_FOUND -5、TIMEOUT -6。内联包装函数统一检查空指针，router 与 relay 不直接解引用空回调。

## 7. 平台实现

### 7.1 ESP32（ESP-IDF + NimBLE + mbedTLS + NVS）

文件：`hal/esp32/include/popopx/hal_esp32.h`、`hal/esp32/popopx_hal_esp32.c`、`hal/esp32/CMakeLists.txt`。

- Component 依赖：`nvs_flash esp_timer esp_netif mbedtls esp_wifi esp_event`；开启 `CONFIG_BT_ENABLED` 时链接 IDF `bt` component 库。源码通过 `#if POPOPX_ESP32_NIMBLE` 区分是否编译 NimBLE 部分。
- 配置：`nvs_namespace`（默认 `"popopx_hal"`，最大 16 字节）、`smp_host`、`smp_port`（默认 443）、`smp_ca_pem`（PEM 根证书）、`smp_allow_insecure`、`enable_ble`。
- 时钟与随机：`esp_timer_get_time()` 转毫秒、系统壁钟毫秒、`esp_fill_random`。
- 在线判定：检查 `WIFI_STA_DEF` 与 `ETH_DEF` 两个 netif 是否 up；应用可调用 `popopx_hal_esp32_wifi_connect` 初始化 STA，亦可自行管理默认 netif。
- BLE GATT：
  - Service `D3A6F5A1-2C4E-4B9A-8F7D-1E2C3B4A5960`
  - RX write `B7C1D4E2-5A6F-4B3C-9D8E-0F1A2B3C4D5E`
  - TX notify `C8E3F6B4-6B70-4C4D-9E8F-1F2B3C4D5E6F`
  - 上行（MCU→手机）通过 TX notify，要求已连接且 `tx_val` 有效；长度受 `ble_att_mtu(conn_handle) - 3` 限制，超限返回 `ERR_BUFFER`；下行 RX write 拷贝到 2048 字节缓冲后回调 `popopx_hal_esp32_rx_cb`，应用把收到的完整线缆帧交给 `popopx_transport_router_on_ble_frame`。
- SMP 上行：mbedTLS TLS 客户端（默认 `MBEDTLS_SSL_VERIFY_REQUIRED` 并校验主机名与 CA，`smp_allow_insecure` 仅供测试显式开启）。当前适配帧为 `u16 BE recipient_len || recipient_fp || u32 BE envelope_len || envelope JSON`，这是本端对 SMP 网关的适配点，接入实际云端 SMP 网关时可在 `esp32_smp_send` 内替换为网关要求的协议封装，不影响上层 router。
- 存储：NVS namespace 下 `nvs_set_blob` / `nvs_get_blob`；空间不足映射 `ERR_BUFFER`，缺失映射 `ERR_NOT_FOUND`，其余 IO 映射 `ERR_IO`；每次写后 `nvs_commit`。

**构建状态说明**：本地环境无 `idf.py` / ESP-IDF 工具链，ESP32 源码按 IDF/NimBLE/mbedTLS API 实现但未在本地编译，真实固件构建需在 ESP-IDF 环境验证。

### 7.2 STM32（可移植 C HAL 适配）

文件：`hal/stm32/popopx_hal_stm32.h`、`hal/stm32/popopx_hal_stm32.c`、`hal/stm32/CMakeLists.txt`。

- 不依赖 ST HAL；通过 `popopx_hal_stm32_ops` 注入板级回调：`millis`、`wall_time_ms`、`random_bytes`、`modem_is_online`、`modem_send`、`ble_ready`、`ble_send`、`flash_read`、`flash_write`。
- `popopx_hal_stm32_init(binding, ops, ctx, base, size)`：`ops == NULL` 选全桩表；`flash_base` / `flash_region_size` 为 0 选默认 `0x080E0000` / `16384` 字节；任意 ops 成员为 NULL 时对应能力退化为桩（时钟 0、离线、发送/随机/存储 `ERR_UNSUPPORTED`）。
- `popopx_hal_stm32_bind` 生成通用 `popopx_hal` 视图；`binding == NULL` 清空 ops。
- Flash 键值存储：
  - 两个固定槽，每槽 8192 字节；按 key 的 FNV-1a 32 位哈希 `% 2` 定槽，基址 + slot*8192。
  - 记录格式：`"PPXS"(4 BE magic) || key_len(1) || payload_len(4 BE) || key || payload`。
  - 限制：key 非空且 `<= 64` 字节，区域 `< 16384` 返回 `ERR_BUFFER`，记录总长超过 8192 返回 `ERR_BUFFER`。
  - 读取：magic 不匹配、key 不匹配、零 key_len、超槽长均返回 `NOT_FOUND`；输出容量不足返回 `ERR_BUFFER` 且不改写既有 payload；Flash IO 错误原样传播。
  - 写入：同槽按 key 覆盖（同槽不同 key 会相互覆盖，这是双槽简化存储的明确取舍）；写入是无 A/B 双副本事务的单槽顺序写，掉电原子性由板级 Flash 驱动或后续扩展负责。
- `hal/stm32/CMakeLists.txt` 以 `-Wall -Wextra -Wpedantic -Werror` 构建独立静态库；宿主测试直接编译该源文件，已验证其 portable C 属性。
- `popopx_hal_stm32_bind` 未提供板级 `log` 回调（`NULL`），其余能力均映射到注入表。

## 8. 测试矩阵与结果

### 8.1 测试套件

| 套件 | 覆盖内容 | 校验计数 |
| --- | --- | --- |
| `test_wire_compat` | 与 Android `PopopxMeshSwiftVectors.kt` 提取的 403 行夹具逐字节比对：Packet 编解码/填充/解填充、packetID、广播判定、控制帧、Envelope JSON 编解码、Base64 | 689 |
| `test_fragments` | 分片器/重组器边界、乱序/重复/过期/超限、10000 片上限、生命周期与并发流、重组上限 | 250 |
| `test_dedup_relay` | 去重归一化/claim/contains/release/prune/256 环形驱逐/fail-open；中继透明转发、TTL 下降、30 s 去重窗口、未知类型与签名保留、回调失败不烧 ID、统计与 prune | 1065 |
| `test_router` | 双模路由全流程、持久化重启、ACK/去重、超时降级、容量驱逐、配置归一化、出站与入站分片集成 | 552 |
| `test_stm32_hal` | 默认/桩退化/部分 ops、Flash 键值记录布局与边界、注入路由器的端到端收发与跨重启恢复 | 150 |

合计 2706 项检查，全部通过。

### 8.2 五大验收场景对应

| 场景 | 覆盖用例 | 验证点 |
| --- | --- | --- |
| ① 有网直走 SMP | `test_router::test_online_smp` | 在线定向发送走 `smp_send`，状态 `BRIDGED`，Envelope 字段/收件人正确，`on_smp_ack` 后 `DELIVERED` |
| ② 断网自动切 BLE 并推进单勾 | `test_offline_ble`、`test_smp_timeout_and_storage_errors`、`test_outbound_fragmentation` | 离线/广播/在线但 SMP 失败立即 BLE，状态 `BLE_SENT`；BLE 重试上限 3；SMP ACK 超时 3000 ms 降级 BLE；512 字节 payload 分为 2 片且被 PopopxMeshKit 重组器还原 |
| ③ 蓝牙收信后回网同 `shared_msg_id` 幂等去重 | `test_dedup_and_ack` | BLE 入站立即回调并回发 `DELIVERY_ACK`/`BLE_ACK:<id>`；重复 BLE 帧、大小写变体、随后 SMP 同 ID 均静默，回调仅一次，dedup hits/size 增长；控制帧/坏帧/重组 ACK 路径覆盖 |
| ④ 断网积压恢复后自动补发闭环 | `test_persistence_and_backlog`、`test_router_over_stm32_hal` | 离线发送落盘 `BLE_SENT`；模拟重启恢复 ID/payload/recipient/status；回网 `tick` 以同一 ID 重发 SMP 转 `BRIDGED`，ACK 转 `DELIVERED`，再重启仍保留；`clear_delivered` 删除并持久化 |
| ⑤ 与 iOS/Android 线缆包及 2048 B 分片字节级兼容 | `test_wire_compat`、`test_fragments`、`test_inbound_fragmentation`、`test_inbound_fragment_edges` | 夹具字节级一致；1850 字节 Envelope body 入站乱序分片重组回调一次并自动 ACK；2049 字节重组超限被拒绝且 in-flight 归零 |

### 8.3 构建与运行命令

```sh
cmake -S tests/dual -B /tmp/popopx_dual_tests -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/popopx_dual_tests -j4
ctest --test-dir /tmp/popopx_dual_tests --output-on-failure
# 5/5 tests passed (100%)

cmake -S tests/dual -B /tmp/popopx_dual_asan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g'
cmake --build /tmp/popopx_dual_asan -j4
ctest --test-dir /tmp/popopx_dual_asan --output-on-failure
# 5/5 tests passed (100%)
```

- 测试目标与库统一启用 `-Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion`，宿主 Clang 构建零警告零错误。
- ASan/UBSan 运行中发现并修复了一处测试夹具自身 `memcpy` 长度越界（字面量 19 字节误拷 21 字节），修复后 5/5 通过。

## 9. 已核对边界与已知限制

1. **本地无嵌入式工具链**：宿主有 CMake 与 AppleClang，但没有 `idf.py`/ESP-IDF，也没有 `arm-none-eabi-gcc`。因此 ESP32 与 STM32 真实固件镜像未在本地构建；已验证的是 portable C 核心、STM32 HAL 源文件在宿主 strict flags 下的编译与行为测试，以及 ESP32 源码按 IDF/NimBLE/mbedTLS API 的静态实现。报告不声称真固件构建通过。
2. **SMP 传输适配**：ESP32 的 `smp_send` 当前采用自定义长度前缀 TLS 帧对接 SMP 网关适配点；实际生产网关协议若不同，需要替换该函数内部封装。路由器内部只依赖 Envelope JSON 字节和 `smp_is_online` 语义。
3. **BLE 上行依赖手机端 GATT 服务**：ESP32 NimBLE 服务/RX/TX UUID 为本端定义，需与手机端连接层约定保持一致；`ble_send` 以 `ble_att_mtu - 3` 为单帧硬上限，router 默认 `mtu=512` 在协商 MTU 较小的链路上会产生 `ERR_BUFFER`，由上层在写入前按实际 MTU 调整 `cfg.mtu` 或分片预算。
4. **入站重组上限**：router 使用 `POPOPX_MESH_DEFAULT_MAX_REASSEMBLED_BYTES = 2048`；超过 2048 字节的重组流会被拒绝，与需求中的 `<= 2048 B` 边界一致。
5. **STM32 Flash 存储取舍**：双槽按 FNV-1a 哈希选槽，同槽不同 key 会覆盖；单槽写入无 A/B 提交与 CRC 包装（outbox blob 自身已有 CRC），对掉电原子性有要求的板级实现应在 `flash_write` 驱动层或后续引入 A/B 日志区。
6. **Outbox 容量**：8 条定长槽，满时驱逐现有 `DELIVERED` 记录，若无 `DELIVERED` 返回 `ERR_FULL`；512 字节 payload + 64 字节收件人 + 元数据的最坏 8 条记录压缩在 5120 字节存储上限内。
7. **配置默认值**：`ble_max_retries` 在显式传入全零结构时归一化为 0（仅首次发送、不重试），而 `cfg == NULL` 或 `config_default` 下为 2；调用方应使用 `config_default` 后按需覆盖。
8. **文档门禁**：本报告位于 `docs/reports/`，不参与 `docs/en` 与 `docs/zh-Hans` 双语页集合检查。

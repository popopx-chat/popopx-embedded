# popopx-embedded 双模通讯架构与接口说明

日期：2026-12-26（2026-12-28 增补：HAL 异步 RX/单特征 GATT/SNTP、61B 手机原生载体、0x33 BRIDGED_ACK 对齐、真机复测与队列背压文档）
范围：`dual/`、`hal/`、`tests/dual/` 及本报告。
约束：未修改冻结路径（`core/`、`include/`、`pal/`、根 `CMakeLists.txt` 相对 `7001fa8` 无差异），未改 `main`、未动 `v1.2.1` 标签，兄弟仓库仅作只读参考。

## 1. 交付总览

| 模块 | 头文件 | 实现 | 职责 |
| --- | --- | --- | --- |
| 线缆兼容层 | `dual/include/popopx/popopx_mesh_wire.h` | `dual/src/popopx_mesh_wire.c`、`dual/src/popopx_mesh_envelope.c` | 与 PopopxMeshKit / iOS / Android 字节级兼容的包头、填充、分片重组、控制帧、Envelope JSON、Base64 |
| SMP 帧编解码 | `dual/include/popopx/smp_frame.h` | `dual/src/popopx_smp_frame.c` | 纯 C、无 ESP-IDF/mbedTLS 依赖的 PXSM 固定 16 字节头帧编解码：`0x01` SEND_ENVELOPE、`0x02` SEND_PUBLIC_BRIDGE、`0x81` ACK，头 CRC32 + 整帧 CRC32 |
| 公共 SMP 桥加密 | `dual/include/popopx/smp_bridge_crypto.h` | `dual/src/popopx_smp_bridge_crypto.c` | 基于 mbedTLS 的 X25519 + HKDF-SHA256 + ChaCha20-Poly1305 封装/解封与密钥辅助函数，可在 ESP32 与宿主运行 |
| 传输路由器 | `dual/include/popopx/popopx_transport_router.h` | `dual/src/popopx_transport_router.c` | 统一发信入口 `popopx_send_message`、公共 SMP 路由配置与持久化、持久化 outbox、双模优先级与零延迟 BLE 降级、补发与 ACK 状态机 |
| 去重器 | `dual/include/popopx/popopx_deduplicator.h` | `dual/src/popopx_deduplicator.c` | 固定 256 槽 `shared_msg_id` 环形去重，零动态内存 |
| 硬件中继 | `dual/include/popopx/popopx_relay.h` | `dual/src/popopx_relay.c` | 盲转发加密/未知 BLE Mesh 帧，TTL 递减与有界重复抑制 |
| 通用 HAL | `hal/include/popopx/hal.h` | 平台各自实现 | 时钟、随机数、SMP 收发（含公共 SMP 直发）、BLE 收发、持久化存储、日志的回调接口 |
| ESP32 HAL | `hal/esp32/include/popopx/hal_esp32.h` | `hal/esp32/popopx_hal_esp32.c` | ESP-IDF：Wi-Fi/以太网在线判定、SNTP 同步时间、NimBLE 单特征 GATT（异步 RX 槽池 + 专用 Worker）、非阻塞 FreeRTOS SMP 后台发送队列与统一 TLS 目的地、ACK 回调、安全配置拷贝、NVS 存储 |
| STM32 HAL | `hal/stm32/popopx_hal_stm32.h` | `hal/stm32/popopx_hal_stm32.c` | 可移植 C 适配层：板级 ops 表、缺失能力自动桩退化、Flash 键值存储 |

依赖方向：

```
tests/dual/*  ──>  dual/libpopopx_dual
                     ├── popopx_transport_router ──> popopx_mesh_wire / envelope
                     │                            ├── popopx_deduplicator
                     │                            ├── smp_frame ──> smp_bridge_crypto
                     │                            └── hal.h
                     ├── popopx_relay ────────────> popopx_mesh_wire
                     └── PECS core (sha256/hmac/pal/crc32，只读复用)

hal/esp32  ──> ESP-IDF (NVS / esp_timer / esp_netif / mbedtls / lwip / FreeRTOS / NimBLE)
              并直接编译 dual/src/popopx_smp_frame.c 与 popopx_smp_bridge_crypto.c
hal/stm32  ──> 纯 C11，无 ST HAL 依赖；由板级代码注入 ops 表
```

`dual/CMakeLists.txt` 构建独立静态库 `popopx_dual`（加入 `popopx_smp_frame.c`、`popopx_smp_bridge_crypto.c` 并链接宿主 mbedTLS `mbedcrypto`，优先发现 `/opt/homebrew/opt/mbedtls@3`，同时兼容 mbedTLS 4.x），`hal/stm32/CMakeLists.txt` 构建 `popopx_hal_stm32`，`hal/esp32/CMakeLists.txt` 是 ESP-IDF component。宿主测试由 `tests/dual/CMakeLists.txt` 独立构建，不接入根工程，因此不会触碰 Offer 语料与 Mobile Profile 冻结路径。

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

## 3. SMP PXSM 帧格式与公共桥加密

### 3.1 PXSM 固定 16 字节头

纯 C 编解码位于 `dual/include/popopx/smp_frame.h` 与 `dual/src/popopx_smp_frame.c`，不依赖 ESP-IDF 或 mbedTLS（仅 `smp_frame.h` 包含 `smp_bridge_crypto.h` 的常量定义）。所有多字节整数均为大端：

| 偏移 | 长度 | 字段 |
| --- | --- | --- |
| 0 | 4 | Magic `"PXSM"` |
| 4 | 1 | Version `0x01` |
| 5 | 1 | MsgType：`0x01` SEND_ENVELOPE、`0x02` SEND_PUBLIC_BRIDGE、`0x81` ACK |
| 6 | 2 | Flags（u16 BE；普通帧为 0；`0x02` 帧可用 `0x0001` 表示手机原生 61 字节桥载体扩展） |
| 8 | 4 | PayloadLen（u32 BE，仅 body 长度，不含 16 字节头和 4 字节尾部） |
| 12 | 4 | HeaderCRC32（u32 BE，覆盖 offset 0..11，共 12 字节） |

整帧布局：`16 字节头 || PayloadLen 字节 body || 4 字节 FrameCRC32（u32 BE，覆盖 header + body）`。CRC 为 IEEE 反射 CRC32（与 zlib/PECS 持久化记录一致，`"123456789"` 结果为 `0xCBF43926`）；`popopx_smp_header_decode()` 校验 magic、version、已知 msg_type、flags（除 `0x02` 的 `0x0001` 外必须为 0）、头 CRC32 及类型相关 payload 长度范围，`popopx_smp_header_frame_len()` 返回合法头对应的整帧总长。

### 3.2 三种 MsgType 的 body

| MsgType | body 布局 | body 范围 | 整帧上限 |
| --- | --- | --- | --- |
| `0x01` SEND_ENVELOPE | `recipient_len(u16 BE, 1..256) || recipient_fp || envelope_json(1..16384)` | 4..16642 | 16662 |
| `0x81` ACK | `status(u16 BE) || shared_msg_id(1..256)` | 3..258 | 278 |
| `0x02` SEND_PUBLIC_BRIDGE（flags=0，旧版 60B 载体） | `relay_len(u16 BE, 1..512) || relay_address || recipient_key[32] || queue_len(u16 BE, 0..512) || queue_id || encrypted_blob(60+N)` | 98..17504 | 17524 |
| `0x02` SEND_PUBLIC_BRIDGE（flags=0x0001，手机原生 61B 载体） | 上述字段之后为 `message_id_len(u16 BE, 1..128) || message_id || encrypted_blob(61+N, 总长 61..2048)` | 102..3238 | 3258 |

- `popopx_smp_encode_send_frame()` 校验 recipient 为 1..256 字节非空、envelope 为 1..16384 字节非空、输出容量；容量不足返回 `POPOPX_SMP_ERR_BUFFER` 且不写输出。
- `popopx_smp_encode_ack_frame()` / `popopx_smp_decode_ack_frame()` 支持 ACK 双向编解码；解码拒绝截断/超长、错误 magic/version/type、任一 CRC32 不匹配、`shared_msg_id` 越界，并把 `shared_msg_id` 强制 NUL 结尾，非法内嵌 NUL 由格式校验拒绝。
- `popopx_smp_encode_public_bridge_frame()` 校验目标字段（`relay_address` 必填 1..512，`recipient_key[32]` 必填且不能全零，`queue_id` 可空可缺省最大 512）。`target->carrier` 默认 0 走旧版 60B `popopx_smp_bridge_seal()`；`POPOPX_SMP_PUBLIC_BRIDGE_CARRIER_NATIVE_V1(1)` 要求非零 `sender_private_key` 与 `message_id`（去首尾空白后 1..128 字节），调用 `popopx_smp_bridge_native_seal()` 并把 flags 置为 `0x0001`，在队列字段后写入 `message_id_len || message_id`，明文上限 1987，整帧附加 CRC32。
- `popopx_smp_decode_public_bridge_frame()` 校验头/flags/字段长度/CRC32，返回 `carrier`、可选 `message_id` 与 `encrypted_blob` 视图（blob 指针别名指向输入帧）；native blobs 为 62..2048 字节，legacy blobs 为 61..16444 字节。
- 错误码：`POPOPX_SMP_OK=0`、`ERR_ARG=-1`、`ERR_BUFFER=-2`、`ERR_FORMAT=-3`、`ERR_CRC=-4`、`ERR_TOO_LARGE=-5`、`ERR_CRYPTO=-6`。

### 3.3 公共 SMP 桥加密载体

`dual/include/popopx/smp_bridge_crypto.h` / `dual/src/popopx_smp_bridge_crypto.c` 基于 mbedTLS，提供旧版 60B 载体与手机原生 61B 适配模式：

- 公共算法：X25519 ECDH + HKDF-SHA256（32 字节全零 salt，相当于 IPv/CryptoKit 的空 salt）+ ChaCha20-Poly1305；`MBEDTLS_CHACHAPOLY_C`、`MBEDTLS_CHACHA20_C`、`MBEDTLS_POLY1305_C`、`MBEDTLS_HKDF_C` 必须启用。
- **旧版 60B 载体**（保留兼容）：`ephemeral_pk[32] || nonce[12] || ciphertext[N] || tag[16]`，固定开销 `POPOPX_SMP_BRIDGE_OVERHEAD=60`；每次生成临时 X25519 密钥对，HKDF info 与 AAD 均为域串 `"popopx.mesh.bridge.v1"`（不含 NUL），明文 1..16384。`popopx_smp_bridge_seal/open()` 保持此语义。
- **手机原生 61B 载体适配**（`POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD=61`，逐字节对齐 `PopopxMeshBridgeDelivery.swift` 的 `PopopxMeshBridgeCrypto.seal/open`）：
  - 线上布局：`version(0x01) || static_sender_pub[32] || nonce[12] || ciphertext[N] || tag[16]`，整载体内上限 2048 字节（明文 `N=0..1987`，允许空明文，与手机一致）。
  - 密钥：静态发送方 X25519 私钥 + 接收方静态公钥；`popopx_smp_bridge_native_seal(sender_priv, recipient_pub, message_id, ...)`；解封 `popopx_smp_bridge_native_open(recipient_priv, blob, blob_len, message_id, sender_pub_out, ...)` 可用接收方私钥解出明文并在可选 out 参数返回认证过的发送方公钥。
  - AAD（`message_id` 先去除首尾 ASCII 空白/换行并按 UTF-8 字节计数检查 1..128）：`"popopx.mesh.bridge.v1" || 0x00 || trimmed_message_id || 0x00 || sender_pub[32] || recipient_pub[32]`，最长 215 字节。
  - HKDF：`salt = empty`（32 个 0 字节的等价表示），`IKM = X25519 shared`，`info = AAD`，输出 32 字节；ChaCha20-Poly1305 使用随机 12 字节 nonce 与同一 AAD。
  - 校验：拒绝全零/非法密钥、低阶共享秘密（`ERR_AUTH`）、长度 <61 或 >2048、版本非 1、全零发送方公钥、错误 message id、任一头部/nonce/密文/tag 篡改；错误码沿用 `ERR_ARG/-1`、`ERR_BUFFER/-2`、`ERR_CRYPTO/-3`、`ERR_AUTH/-4`、`ERR_FORMAT/-5`、`ERR_TOO_LARGE/-6`。
  - 归一化辅助：`popopx_smp_bridge_native_normalize_message_id()` 导出修剪后的 message id，PXSM 编码器与 HAL 都用它。
- mbedTLS 兼容：3.x 且启用 `MBEDTLS_HKDF_C` 时使用 `mbedtls_hkdf()`；mbedTLS 4.x 私有头布局或未启用 HKDF 时使用同语义 HMAC-SHA256 单块 HKDF 推导（info 最大 215+1 字节，落在 256 字节缓冲内）。
- 互操作证据：宿主测试 `test_native_carrier` 内置由独立 Node/OpenSSL 生成的固定手机端向量（静态密钥 0x11/0x22、固定 nonce、message id 32 hex、61B 密文），并用 Apple CryptoKit 的 `Curve25519` + `HKDF<SHA256>` + `ChaChaPoly` 独立解封验证，得到同一明文与发送方公钥；C 侧 seal/open 往返、空明文、最大明文 1987、超长/篡改/错误 id 全部有断言。PXSM 仍是自定义 SMP 适配帧，不是 SimpleX 原生 SMP 线协议。

## 4. popopx_transport_router

### 4.1 公开接口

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
int  popopx_send_message_with_route(popopx_transport_router *router,
                                    const char *recipient_fp,
                                    const popopx_router_smp_route *route,
                                    const uint8_t *payload, size_t len,
                                    uint8_t out_shared_msg_id[16]);
int  popopx_transport_router_set_route(popopx_transport_router *router,
                                       const char *recipient_fp,
                                       const popopx_router_smp_route *route);
int  popopx_transport_router_clear_route(popopx_transport_router *router,
                                         const char *recipient_fp);
const popopx_contact_route *popopx_transport_router_find_route(
    const popopx_transport_router *router, const char *recipient_fp);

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

路由类型与常量：

- `popopx_smp_route_mode`：`POPOPX_SMP_MODE_GATEWAY_V1 = 0x01`（经网关 `smp_send`，PXSM `0x01`）、`POPOPX_SMP_MODE_PUBLIC_BRIDGE_V2 = 0x02`（直连公共 SMP Relay，PXSM `0x02` + X25519/ChaCha20-Poly1305）；提供别名 `POPOPX_SMP_ROUTE_GATEWAY_V1`、`POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2`、`POPOPX_ROUTER_SMP_MODE_GATEWAY_V1`、`POPOPX_ROUTER_SMP_MODE_PUBLIC_BRIDGE_V2`。
- `popopx_router_smp_route` / `popopx_router_smp_route_t`：`mode`、`relay_address`（必填 1..512）、`recipient_key[32]`（X25519 公钥，必填且非零）、`queue_id`（可空 0..512）。
- 每联系人持久化路由 `popopx_contact_route`：`used`、`smp_mode`、`recipient_fp`（最大 64）、`relay_address`（最大 512）、`recipient_key[32]`、`queue_id`（最大 512），容量 8 条。
- outbox 记录新增快照字段 `smp_mode`、`has_public_route`、`relay_address[513]/len`、`recipient_key[32]`、`queue_id[513]/len`；新增标志 `POPOPX_OUTBOX_FLAG_SMP_ROUTE = 0x04`。
- 路由选择优先级：显式 `route` 参数 > 按 `recipient_fp` 精确匹配的联系人路由 > 默认 `GATEWAY_V1`；公共路由在入队时快照进 outbox 记录并持久化，重启和重试沿用同一 relay 地址/密钥/queue_id。

容量与默认值：

- Outbox 容量 32 条，单条 payload 最大 512 字节，recipient_fp 最大 64 字节，relay_address 最大 512 字节，queue_id 最大 512 字节，联系人路由 8 条，存储 blob 上限 `POPOPX_ROUTER_STORAGE_MAX = 62976` 字节。
- 默认配置：`smp_ack_timeout_ms=3000`、`ble_ack_timeout_ms=5000`、`smp_retry_interval_ms=3000`、`ble_retry_interval_ms=5000`、`ble_max_retries=2`、`hop_ttl=5`、`mtu=512`、`fragment_payload_bytes=0`（归一化为 `mtu - 30 = 482`）、`sender_id` 全零（归一化为 `"POPOPX01"`）、`dedup_max_age_ms=0`（交由去重器取 7 天默认）。
- 归一化：SMP/BLE 的 ACK 超时与重试间隔为 0 取默认；`hop_ttl` clamp 1..7（0→5）；`mtu` clamp 44..1024（0→512）；分片预算为 0 或 `<= 13` 时取 `mtu - 30`，再限制不超过 `mtu - 30`；全零 `sender_id` 取 `"POPOPX01"`；`ble_max_retries` 仅由 `config_default`/NULL 配置赋予 2，显式传入零结构时保留 0。
- 本轮修复：`cfg == NULL` 时此前提前返回导致 `fragment_payload_bytes` 仍为 0，超过 MTU 的消息分片失败；现统一走完整归一化，默认 NULL 配置下 512 字节 payload 可正确切成 2 片。

### 4.2 状态模型

```
PENDING ──SMP 接受──> BRIDGED ──任何 ACK──> DELIVERED
   │                     │
   └──BLE 发出──> BLE_SENT ──SMP 补发成功──> BRIDGED
                         └──任何 ACK──> DELIVERED
```

- `PENDING`：已写入持久 outbox，尚无链路接受。
- `BLE_SENT`：BLE Mesh 已发出（单勾）。
- `BRIDGED`：SMP 已接受（单勾；对公共路由而言是 HAL 后台发送队列已接受编码后的 `0x02` 帧）。
- `DELIVERED`：收到 `BRIDGED_ACK`（手机对端原始 0x33 帧或 Envelope 内控制帧）、兼容的旧 `BLE_ACK`（raw 0x32）或 SMP ack（双勾）；ESP32 后台 TLS Worker 收到并校验 ACK 帧后通过回调进入 `popopx_transport_router_on_smp_ack()`；进入 `DELIVERED` 后 `tick` 不再重发。
- flags 独立记录 `POPOPX_OUTBOX_FLAG_BLE_SENT(0x01)`、`POPOPX_OUTBOX_FLAG_SMP_SENT(0x02)` 与 `POPOPX_OUTBOX_FLAG_SMP_ROUTE(0x04)`，允许同一记录先 BLE 后补发 SMP，或 SMP 超时后降级 BLE 再被 ACK。

### 4.3 发信流程与双模策略

`popopx_send_message` / `popopx_send_message_with_route`：

1. 参数校验：空 router、payload 长度 > 512、非空长度但 payload 为 NULL、recipient 超长、公共路由字段非法（空 relay、全零 recipient_key、queue 超长、无效 mode、GATEWAY_V1 携带 relay/queue 等）均报 `ERR_ARG`；0 长度 + NULL payload 为合法空消息。
2. 在 outbox 找空槽；没有空槽时优先回收第一条 `DELIVERED` 记录；仍满则驱逐最旧的未送达/超时重试记录腾出槽位（按 `sent_at_wall_ms` 比较，相同时间戳用运行期入队序号打破平局）；有效新消息不会因队列满返回 `ERR_FULL`。
3. 生成 128-bit `shared_msg_id`：优先后端随机数，失败或碰撞时退化为 `SHA256(wall, mono, counter, attempt)` 混合，最多尝试 16 次。
4. recipient_fp 若为 16 位 hex 直接解析成 8 字节 recipient_id，否则取 `SHA256(fp)` 前 8 字节；空 recipient 为广播。
5. 以 `PENDING` 持久化 outbox 后再路由；只要入队成功即返回 OK，即时发送失败交给 `tick` 重试。
6. 路由策略：
   - 在线（`smp_is_online` 为真）且（有定向收件人或有公共路由）：优先公共 SMP 直发。若记录带 `PUBLIC_BRIDGE_V2`(0x02) 则调 `smp_send_public`（`0x02` 旧版 60B 载体）；若带 `PUBLIC_BRIDGE_NATIVE_V1`(0x03) 则调 `smp_send_public_native`（`0x02` + flags `0x0001` + 61B 手机原生载体，message_id 取正在发送的 32 hex `shared_msg_id`）；否则调 `smp_send`（`0x01` 帧，目标为 `smp_host`）。成功则状态 `BRIDGED`、`SMP_SENT`、`smp_tx_count++` 并持久化；**立即失败（含无公共配置、缺少 native HAL op/未配置发送方密钥、队列满返回 `ERR_BUFFER`、编码参数错误等）在同一调用内零延迟降级 BLE**。
   - 离线或广播（无公共路由）：直接走 BLE；短包单帧，长包按 MTU 分片，使用与 PopopxMeshKit 相同的包头和 `fragment_payload_bytes` 预算；成功后状态 `BLE_SENT`、`BLE_SENT` flag、`ble_tx_count++` 并持久化。

### 4.4 BLE 降级、重试与补发（tick）

- SMP ACK 超时判定：`SMP_SENT` 已标记、已有 `last_smp_ms`、尚未 `BLE_SENT`，且 `now - last_smp_ms >= smp_ack_timeout_ms`（默认 3000 ms）时，`tick` 立即发 BLE 降级；这覆盖公共 SMP Relay 不可达、TLS 超时/失败未产生 ACK 的情形（ESP32 默认单次 TLS 尝试预算 2500 ms，位于 3000 ms 窗口内）。
- SMP 重试：从未尝试过或距上次尝试达到 `smp_retry_interval_ms` 时重发 SMP；公共路由使用同一个持久化的 `relay_address`/`recipient_key`/`queue_id`；成功且未触发超时降级则继续下一条。
- BLE 重发：`ble_tx_count < 1 + ble_max_retries` 且距上次发送达到 `ble_retry_interval_ms` 时重发，默认最多 3 次总发送。
- 积压补发闭环：重启或回网后，`tick` 对带 recipient 或公共路由的未 ACK 记录重发 SMP（即使是 `BLE_SENT`），SMP 接受后转入 `BRIDGED`，随后 ACK 推进至 `DELIVERED`。
- 广播与离线无 BLE 标记的记录由 `tick` 继续尝试 BLE。

### 4.5 入站、ACK 与去重

- `on_ble_frame`：解码 padded/unpadded；忽略自身 sender；分片送 assembler，完成且 `original_type != FRAGMENT` 时派发；坏帧返回 `ERR_FORMAT`，NULL/空返回 `ERR_ARG`。
- `dispatch_packet`：处理 `MESSAGE` 解 Envelope 走 `handle_envelope(source=BLE)`；`BRIDGED_ACK`(0x33) 与旧 `DELIVERY_ACK`(0x32) 直接解析控制帧并匹配 outbox；其他类型忽略。
- `handle_envelope`：
  - 控制帧消息解析出 ACK 控制时推进 outbox，不回调、不进入去重；
  - 文本消息先调 `dedup_claim(env.id, now_wall)`：重复则静默返回 OK，不回调、不发 ACK；
  - 新消息构造 `popopx_transport_router_message`（含 `id_bytes`、`has_128bit_id`、sender/recipient、source、body、sent_at）调 `on_message`；
  - 若来源为 BLE，再发送单帧 `BRIDGED_ACK` 包（type **0x33**，sender 本端 ID，recipient 入站 sender，payload `BRIDGED_ACK:<id>`，TTL 为配置值），对齐手机 `consumeBridgedAck` 对裸 0x33 帧的处理；旧 `DELIVERY_ACK`(0x32)/`BLE_ACK:` 仍作为入站兼容接受但不主动发送。
- `on_smp_data`：解 Envelope 后走同一 `handle_envelope(source=SMP)`，共享同一去重器；坏 JSON 返回 `ERR_FORMAT`。
- `on_smp_ack`：32 位 hex 匹配 outbox，推进 `DELIVERED`；已送达或已确认后被 `clear_delivered`/槽位回收的迟到重复 ACK 幂等返回 OK（不改变状态、不重复回调）；未知或非法 ID 返回 `ERR_NOT_FOUND`。
- `ack_by_argument`：仅接受 32 字节 hex 参数且大小写不敏感匹配；已 `DELIVERED` 重复 ACK 幂等且不重复触发状态回调；维护最近 32 条已送达 ID 的运行时历史，清除/回收后到达的迟到重复 ACK 仍幂等返回成功。

### 4.6 Outbox 与联系人路由持久化格式

- 存储 key：`"popopx.outbox"`，最大 62976 字节（最坏 32 条带公共路由记录 + 8 条联系人路由 + 12 字节头/CRC = 32×1674 + 8×1126 + 12 = 62588，向上取整到 512 字节边界）。
- Header 8 字节：magic `"PPXQ"`(4) || version(1)=1 || outbox record count(1) || contact route count(1, 0..8) || reserved(1)=0。
- 每条 outbox 记录前缀同旧格式：`status(1) || flags(1) || fp_len(1) || payload_len(u16 BE) || id(16) || recipient_id(8) || sent_at_wall_ms(u64 BE) || recipient_fp || payload`；仅当 flags 含 `0x04 (SMP_ROUTE)` 时追加公共路由扩展：`mode(1)=0x02 || relay_len(u16 BE) || relay_address || recipient_key[32] || queue_len(u16 BE) || queue_id`。
- 联系人路由依次序列化：`fp_len(1) || mode(1) || relay_len(u16 BE) || queue_len(u16 BE) || recipient_fp || relay_address || recipient_key[32] || queue_id`。
- 尾部：`CRC32`（大端，覆盖之前全部字节）。
- 加载校验：magic、version、count <= 32、route_count <= 8、reserved 为 0、CRC、字段长度范围、mode 合法、公共路由 relay 非空且无内嵌 NUL、recipient_key 非零、queue_id 无内嵌 NUL、恰好消费到 CRC 前；`NOT_FOUND`/`UNSUPPORTED` 视为空队列；IO 错误返回 `ERR_STORAGE`；格式或 CRC 错误返回 `ERR_FORMAT` 且 `init` 清空 outbox。
- 兼容性：旧版 blob 的字节 6 为 0（`git show HEAD` 旧格式 reserved 字段为 0），因此旧持久化数据无需迁移即可加载（route_count=0、记录 flags 不含 `0x04` 时不解析扩展）。
- 重启后依据保存的 status 重建 flags（`BLE_SENT→BLE_SENT`，`BRIDGED→SMP_SENT`），公共路由字段与联系人路由从 blob 恢复，运行时调度字段含重试次数清零；写失败记录 `last_persist_error`（`UNSUPPORTED` 不记错），不阻塞入队与发送。
- `set_route` / `clear_route` 成功后会立即持久化；联系人路由表满（8 条）返回 `ERR_FULL`（outbox 满载不返回），清除不存在路由返回 `ERR_NOT_FOUND`。

### 4.7 查询与维护

- `find_id` / `find_hex`：按 16 字节 ID 或 32 位 hex（大小写不敏感）查记录。
- `outbox_count`：包含 `DELIVERED` 的记录总数。
- `clear_delivered`：返回布尔值 1/0，删除所有 `DELIVERED` 并立即持久化。
- `status_name`：`pending` / `ble_sent` / `bridged` / `delivered` / `unknown`。

## 5. popopx_deduplicator

- 固定 `POPOPX_DEDUP_CAPACITY = 256` 槽环形数组，零堆分配；条目为 `used/seq/seen_at_ms/id[129]`。
- `popopx_dedup_normalize`：裁剪 ASCII 空白、转小写、拒绝空串或超过 128 字节；输出缓冲区容量至少 129。
- `popopx_dedup_init(d, max_age_ms)`：`0` 选择 7 天默认；`reset` 保留 `max_age_ms` 并清空条目与计数。
- `popopx_dedup_claim(d, id, now_ms)`：有效且未见返回 1 并记录；重复返回 0 并 `hits++`；无效 id fail-open 返回 1 且不记录。
- 满 256 槽时驱逐 `seq` 最旧条目；`contains` 不增加 hits 但会顺带清理过期条目；`release` 删除指定 id。
- `prune` 保留 `now - seen_at == max_age` 的条目，仅删除严格更旧条目；`count` 返回清理过期后的活跃数。

## 6. popopx_relay 硬件中继

- `popopx_relay` 面向低功耗纯硬件中继：只解 14 字节包头并操作 TTL，完全不解析 payload 明文，只做不可解释的字节转发（Noise 密文、盲中继信标、任意未知 type 原样保留）。
- 参数：`dedup_window_ms=30000`（0→默认）、`max_ttl=7`（0→7；超过 max_ttl 视为 malformed）、重复表 256 项、输出暂存 4096 字节。
- `popopx_relay_ingest` 流程：
  1. 解码帧，失败记 `dropped_malformed`，不消费 packet_id；
  2. `ttl <= 1` 记 `dropped_ttl` 并丢弃；
  3. `ttl > max_ttl` 记 `dropped_malformed`；
  4. 计算 `packetID`，窗口内已见则记 `dropped_duplicate`；
  5. TTL 减 1 重新编码（保持 recipient、signature、flags、未知 type），调用转发回调；回调失败记 malformed 且不烧 packet_id，允许重试。
- 提供 `prune(now_ms)` 清理过期重复项，`get_stats` 返回 forwarded / dropped_ttl / dropped_duplicate / dropped_malformed 计数；`init/reset` 保持配置默认。

## 7. 通用 HAL 接口

`hal/include/popopx/hal.h` 定义 `popopx_hal_ops` 函数指针表与 `popopx_hal { ops, ctx }`，所有条目可空，空指针即“该能力缺失”：

| 回调 | 语义 | 缺失时行为 |
| --- | --- | --- |
| `time_ms` | 单调毫秒，用于超时状态机 | 返回 0 |
| `wall_time_ms` | Unix 纪元毫秒，用于 envelope `sentAt` | 返回 0 |
| `random_bytes` | 密码学随机数 | 返回 `ERR_UNSUPPORTED`，router 走哈希 fallback |
| `smp_is_online` | 互联网与 SMP 会话可用返回 1 | 返回 0（离线） |
| `smp_send` | 经 SMP 网关发送序列化 Envelope JSON（PXSM `0x01`） | `ERR_UNSUPPORTED` |
| `smp_send_public` | 公共 SMP Relay 直发（PXSM `0x02`，X25519 + ChaCha20-Poly1305 封装到 `recipient_key`，发往 `relay_address`，`queue_id` 可空）；追加在 ops 表末尾以保持位置初始化兼容 | `ERR_UNSUPPORTED` |
| `ble_ready` | BLE 链路可承载 Mesh 帧返回 1 | 返回 0 |
| `ble_send` | 发送/广播一帧 BLE Mesh 线缆数据 | `ERR_UNSUPPORTED` |
| `storage_read` | 读取持久 blob，缺失返回 `NOT_FOUND` | `ERR_UNSUPPORTED` |
| `storage_write` | 写入持久 blob | `ERR_UNSUPPORTED` |
| `log` | 可选诊断 | 无操作 |

错误码：OK 0、ARG -1、IO -2、UNSUPPORTED -3、BUFFER -4、NOT_FOUND -5、TIMEOUT -6。内联包装函数统一检查空指针，router 与 relay 不直接解引用空回调；新增 `popopx_hal_smp_send_public()` 包装对应可选 op。

## 8. 平台实现

### 8.1 ESP32（ESP-IDF + NimBLE + mbedTLS + lwIP + FreeRTOS + NVS）

文件：`hal/esp32/include/popopx/hal_esp32.h`、`hal/esp32/popopx_hal_esp32.c`、`hal/esp32/CMakeLists.txt`。

- Component：源码包含 `popopx_hal_esp32.c` 以及 `dual/src/popopx_smp_frame.c`、`dual/src/popopx_smp_bridge_crypto.c`（`PRIV_INCLUDE_DIRS` 加 `dual/include`）；`PRIV_REQUIRES nvs_flash esp_timer esp_netif mbedtls esp_wifi esp_event lwip freertos`；开启 `CONFIG_BT_ENABLED` 时链接 IDF `bt` component 库，源码通过 `#if POPOPX_ESP32_NIMBLE` 区分是否编译 NimBLE 部分。
- 配置与安全拷贝：
  - `nvs_namespace[16]`（默认 `"popopx_hal"`；空串恢复默认；固定宽度数组强制最后字节 `'\0'`）、`smp_host[128]`（强制尾 NUL，空表示未配置网关）、`smp_port`（0→443）、`smp_allow_insecure`、`enable_ble`。
  - 可选 `bridge_sender_private_key[32]`：手机原生 61B 公开桥载体的静态 X25519 私钥；全零时 `smp_send_public_native` 返回 `ERR_UNSUPPORTED`，不影响旧版公共路由。
  - `smp_ca_pem`：创建时用有界 `memchr` 在 `POPOPX_HAL_ESP32_CA_PEM_MAX=16384` 内定位 NUL 并拷贝为 HAL 自有 `ca_pem_copy`，`cfg.smp_ca_pem` 重指向该副本，删除时释放，避免调用方字符串生命周期问题。
  - 新增非阻塞 TLS 超时配置 `smp_connect_timeout_ms` / `smp_read_timeout_ms` / `smp_write_timeout_ms`，默认 `1000 / 500 / 1000` ms（0 归一化为默认），单次尝试预算合计 2500 ms，小于路由器 3000 ms BLE 降级窗口。
- 时钟与随机：`esp_timer_get_time()` 转毫秒、`esp_fill_random`；`wall_time_ms` 仅当 `WIFI_STA_DEF`/`ETH_DEF` netif 在线且系统 epoch 已由 SNTP 同步（>= 2020-01-01）时返回真实 epoch 毫秒，否则返回 0 让路由器回退到单调时钟。SNTP 通过 `esp_netif_sntp_init()`（`wait_for_sync=false`，server `pool.ntp.org`，5 s 重试 `esp_netif_sntp_start()`）在首次在线壁钟查询时惰性启动，日志记录 `sntp init/start/synced`。
- 在线判定：检查 `WIFI_STA_DEF` 与 `ETH_DEF` 两个 netif 是否 up；应用可调用 `popopx_hal_esp32_wifi_connect` 初始化 STA，亦可自行管理默认 netif。
- ACK 回调：`popopx_hal_esp32_set_smp_ack_cb(handle, cb, ctx)` 注册 `void (*popopx_hal_esp32_smp_ack_cb)(void *ctx, uint16_t status, const char *shared_msg_id)`；后台 Worker 收到响应 ACK 帧并校验后触发，应用通常把 `status == 0` 的 ACK 转发给 `popopx_transport_router_on_smp_ack()` 完成 `BRIDGED -> DELIVERED`。
- 非阻塞后台发送队列与 Worker：
  - 准确背压模型（不是“环形 FIFO”）：SMP Worker 使用 FreeRTOS 队列，深度 `POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH=4`（每条 job 为堆分配的编码帧指针+长度），`xQueueSend(..., 0)` 非阻塞入队；队列满即返回 `POPOPX_HAL_ERR_BUFFER`，由路由器在同一调用内零延迟降级 BLE。SMP Worker 任务栈 `POPOPX_HAL_ESP32_SMP_WORKER_STACK=8192` 字节。
  - `smp_send` / `smp_send_public` / `smp_send_public_native` 在调用者上下文完成参数/配置校验与帧编码：`smp_send` 调 `popopx_smp_encode_send_frame()`（`0x01`）；`smp_send_public` 先校验 `relay_address` 语法与 CA/配置再用 `popopx_smp_encode_public_bridge_frame()`（`0x02`，旧版 carrier）；`smp_send_public_native` 额外要求 `bridge_sender_private_key` 非零，传入 `carrier=NATIVE_V1`、`message_id`，由 `popopx_smp_bridge_native_seal()` 生成 61B 手机原生载体；编码成功后把自有堆帧 `xQueueSend(..., 0)` 入队并立即返回 `POPOPX_HAL_OK`，不做任何网络阻塞。
  - 队列满返回 `POPOPX_HAL_ERR_BUFFER`，停止中/网关未配置/缺 CA/未配置 native 发送方密钥返回 `POPOPX_HAL_ERR_UNSUPPORTED`，编码参数错误映射 `ARG`/`BUFFER`/`IO`；这些立即错误使路由器可在同一调用内零延迟走 BLE。
  - Worker 轮询（50 ms）取帧，停止时排空并释放队列中所有帧，发完成信号后自删；`delete` 置停止标志并最多等待 6000 ms 完成信号，超时才强制删除任务，随后释放队列、信号量、CA 副本与句柄。
  - HAL 源码显式 `#include "mbedtls/net_sockets.h"`，不再依赖 `-include` 编译选项。`sdkconfig.defaults` 固定 `CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE=16384` 与 `CONFIG_MBEDTLS_CHACHA20_C/CHACHAPOLY_C/POLY1305_C/HKDF_C=y`，并设置 `CONFIG_ESP_WIFI_IRAM_OPT=n`、`CONFIG_ESP_WIFI_RX_IRAM_OPT=n` 以释放 Wi-Fi IRAM 路径并保持 Octal PSRAM 配置不变。
- 统一 TLS 目的地与响应校验：
  - Worker 用 `popopx_smp_header_decode()` 校验帧头与整帧长度，并手动核对整帧 CRC32（`esp32_read_be32(frame + len - 4)` 对比 `popopx_smp_crc32(frame, len - 4)`）。
  - 按帧头 MsgType 选择目的地：`0x01` 使用 `cfg.smp_host` 与 `smp_port`/443；`0x02` 用 `popopx_smp_decode_public_bridge_frame()` 解出 `relay_address`，由 `esp32_parse_relay_address()` 解析为 host/port（支持可选 `smp://` 前缀、可选 `:port`（1..65535，默认端口回落 `cfg.smp_port`/443），拒绝其他 scheme 与畸形 host/port，路径部分忽略）。
  - 每个任务帧独立执行一次 TLS 交换：非阻塞 TCP 连接（`getaddrinfo(AF_INET)` + `fcntl(O_NONBLOCK)` + `select()` 可写 + `SO_ERROR`）；mbedTLS 上下文（`ssl/conf/entropy/drbg/cacert`）全部堆分配；BIO 回调遇 `EAGAIN/EWOULDBLOCK` 返回 `WANT_READ/WANT_WRITE` 并处理 `EINTR`；握手/写/读循环处理 `WANT_READ/WANT_WRITE`；`select()` 使用绝对总截止时间（起始 + connect + read + write）与分阶段 `read`/`write` 超时上限。
  - TLS 校验：默认 `MBEDTLS_SSL_VERIFY_REQUIRED`，解析自有 CA（长度 `ca_pem_len + 1` 含 NUL）并校验对端证书；`smp_allow_insecure=1` 仅供测试显式跳过证书校验；**无论是否 insecure 都调用 `mbedtls_ssl_set_hostname()` 设置 SNI**。
  - 发送后读取 16 字节响应头，要求 `msg_type == 0x81`，按头计算总长并用 `POPOPX_SMP_MAX_ACK_FRAME_LEN` 限幅，读完 body 后调用 `popopx_smp_decode_ack_frame()` 校验头/帧 CRC32 与字段，记录 `smp ack status=%u` 并触发 ACK 回调。
  - 写失败路径记录实际写入函数的返回码（修复此前 `ret` 未赋值日志）；握手成功后清理路径尽力调用 `mbedtls_ssl_close_notify()`（受剩余截止时间约束），再关闭 fd 并销毁/释放所有 mbedTLS 上下文。
- BLE GATT（手机对齐）：
  - Service `D3A6F5A1-2C4E-4B9A-8F7D-1E2C3B4A5960`。
  - 单特征双工 `B7C1D4E2-5A6F-4B3C-9D8E-0F1A2B3C4D5E`：同时具备 Write / Write Without Response / Notify（CoreBluetooth 看到 props `0x1c`）；旧版独立 TX 特征 `C8E3F6B4-6B70-4C4D-9E8F-1F2B3C4D5E6F` 已移除，发送/接收都走同一值句柄。
  - 广播：GAP 设备名与 scan response 为完整 `POPOPX-RELAY`；主 ADV_IND 在 31 字节内同时携带 128-bit Service UUID 与短名 `POPOPX`（用于命名中心立即匹配，避免等到 scan response 时被附近手机先连走），scan response 提供完整 `POPOPX-RELAY` 与节点能力标识。
  - 异步 RX（修复 NimBLE host 栈溢出根因）：`gatt_access()` 不再调用应用回调；它从 `POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH=8` 个预分配 2048 字节槽位中非阻塞取一个槽（8 × 2048 B 槽池用于吸收 PPV1 大帧与确认回执的连续突发），将 NimBLE mbuf **只拷贝一次**写入槽位并把槽指针入 ready 队列；槽池/ready 队列满时返回 `BLE_ATT_ERR_INSUFFICIENT_RES` 并累计 `ble_rx_drops`，不阻塞、不在栈上复制。专用 `popopx_ble_rx` 任务栈 `32768` 字节（优先级 6）阻塞取 ready 队列后在独立任务上下文中调用 `popopx_hal_esp32_rx_cb`（帧仅在回调期间有效），再归还槽位。NimBLE host 任务栈固定 16384；应用把收到的完整线缆帧交给 `popopx_transport_router_on_ble_frame`，路由器的大 Envelope/Packet 工作区已从函数栈移到 router 对象内的 `env_work_in/env_work_out/packet_work/fragment_work`。
  - 线程安全：HAL 持有状态互斥量保护 `connected/conn_handle/notify_val/rx_cb/smp_ack_cb`；`esp32_ble_send()` 先在状态锁下快照连接与通知句柄，再在独立 TX 互斥量内串行执行 `ble_hs_mbuf_from_flat` + `ble_gatts_notify_custom`，不跨 NimBLE 调用持状态锁，避免与 host 任务回调互锁；长度仍受 `ble_att_mtu(conn_handle) - 3` 限制，超限返回 `ERR_BUFFER`。删除时先置停止、等待 RX/SMP worker 完成（各最多 6000 ms）、清空 `g_ble_instance` 并释放槽位/队列/互斥量/信号量。
- 存储：NVS namespace 下 `nvs_set_blob` / `nvs_get_blob`；空间不足映射 `ERR_BUFFER`，缺失映射 `ERR_NOT_FOUND`，其余 IO 映射 `ERR_IO`；每次写后 `nvs_commit`。

**构建与实机状态**：已在 ESP-IDF v5.4.5 真实编译 `examples/esp32_dual`（`idf.py -B /Users/elliot/popopx-bringup/build_fix -DSDKCONFIG=/Users/elliot/popopx-bringup/sdkconfig_fix build`，零源码警告），烧录 ESP32-S3 N16R8 真板后完成启动自检（Octal PSRAM 8 MB、crypto 60B+61B 自检通过）与 BLE GATT 145 帧压力测试（单特征 `0x1c`，145/145 ACK，板端 echo 仅 1 条，收到 raw 0x33 `BRIDGED_ACK` 后 `ble_sent->delivered` 且后续 30+ 秒无重发）。`idf.py size` 的 `IRAM 16383/16384` 是 ESP-IDF 把 16 KB 专用 IRAM 伪区单独计数的结果（溢出的 IRAM 代码落在共享 D/IRAM）；本次无 Wi-Fi 凭据的模板构建实际空闲内部 SRAM 约 186.9 KB（`internal_free`），Octal PSRAM 8 MB 稳定，`CONFIG_ESP_WIFI_IRAM_OPT=n`/`CONFIG_ESP_WIFI_RX_IRAM_OPT=n` 已固化。

### 8.2 STM32（可移植 C HAL 适配）

文件：`hal/stm32/popopx_hal_stm32.h`、`hal/stm32/popopx_hal_stm32.c`、`hal/stm32/CMakeLists.txt`。

- 不依赖 ST HAL；通过 `popopx_hal_stm32_ops` 注入板级回调：`millis`、`wall_time_ms`、`random_bytes`、`modem_is_online`、`modem_send`、`ble_ready`、`ble_send`、`flash_read`、`flash_write`。
- `popopx_hal_stm32_init(binding, ops, ctx, base, size)`：`ops == NULL` 选全桩表；`flash_base` / `flash_region_size` 为 0 选默认 `0x080E0000` / `16384` 字节；任意 ops 成员为 NULL 时对应能力退化为桩（时钟 0、离线、发送/随机/存储 `ERR_UNSUPPORTED`）。
- `popopx_hal_stm32_bind` 生成通用 `popopx_hal` 视图；`binding == NULL` 清空 ops。`g_bind_ops` 末尾追加 `smp_send_public = NULL` 与 `smp_send_public_native = NULL`，因此 STM32 平台不提供公共 SMP 直发/手机原生载体能力，路由到 `PUBLIC_BRIDGE_V2`/`PUBLIC_BRIDGE_NATIVE_V1` 时会得到 `ERR_UNSUPPORTED` 并走既有 BLE 降级路径。
- Flash 键值存储：
  - 两个固定槽，每槽 8192 字节；按 key 的 FNV-1a 32 位哈希 `% 2` 定槽，基址 + slot*8192。
  - 记录格式：`"PPXS"(4 BE magic) || key_len(1) || payload_len(4 BE) || key || payload`。
  - 限制：key 非空且 `<= 64` 字节，区域 `< 16384` 返回 `ERR_BUFFER`，记录总长超过 8192 返回 `ERR_BUFFER`。
  - 读取：magic 不匹配、key 不匹配、零 key_len、超槽长均返回 `NOT_FOUND`；输出容量不足返回 `ERR_BUFFER` 且不改写既有 payload；Flash IO 错误原样传播。
  - 写入：同槽按 key 覆盖（同槽不同 key 会相互覆盖，这是双槽简化存储的明确取舍；outbox blob 最大 62976 字节，超过 8192 单槽上限时会返回 `ERR_BUFFER`，板级若需完整持久化需扩大槽位或更换存储）；写入是无 A/B 双副本事务的单槽顺序写，掉电原子性由板级 Flash 驱动或后续扩展负责。
- `hal/stm32/CMakeLists.txt` 以 `-Wall -Wextra -Wpedantic -Werror` 构建独立静态库；宿主测试直接编译该源文件，已验证其 portable C 属性。
- `popopx_hal_stm32_bind` 未提供板级 `log` 回调（`NULL`），其余能力均映射到注入表。

## 9. 测试矩阵与结果

### 9.1 测试套件

| 套件 | 覆盖内容 | 校验计数 |
| --- | --- | --- |
| `test_wire_compat` | 与 Android `PopopxMeshSwiftVectors.kt` 提取的 403 行夹具逐字节比对：Packet 编解码/填充/解填充、packetID、广播判定、控制帧、Envelope JSON 编解码、Base64 | 689 |
| `test_fragments` | 分片器/重组器边界、乱序/重复/过期/超限、10000 片上限、生命周期与并发流、重组上限 | 250 |
| `test_dedup_relay` | 去重归一化/claim/contains/release/prune/256 环形驱逐/fail-open；中继透明转发、TTL 下降、30 s 去重窗口、未知类型与签名保留、回调失败不烧 ID、统计与 prune | 1065 |
| `test_router` | 双模路由全流程、持久化重启、ACK/去重、超时降级、容量驱逐、配置归一化、出站与入站分片集成；公共 SMP 路由配置/发送/零延迟 BLE 降级/重启恢复/参数与存储校验；新增 native(0x03) 路由/持久化/回退、raw 0x33 `BRIDGED_ACK` 接收与 5 s 重试停止（含无 ACK 上限 3 次与 legacy 0x32 兼容） | 898 |
| `test_smp_frame` | PXSM 头/CRC/大端逐字节断言、0x01 边界、ACK 正常/CRC 篡改/错误状态传播、X25519+HKDF+ChaCha20-Poly1305 往返/篡改拒绝、0x02 公共桥布局与字段边界、public 旧版最大帧；新增 61B 手机原生 carrier 固定向量（独立 Node 生成 + CryptoKit 验证）、AAD/trim/空明文/最大 1987/篡改拒绝与 flags=0x0001 native 公共桥编码/解码/端到端解封 | 313 |
| `test_stm32_hal` | 默认/桩退化/部分 ops、Flash 键值记录布局与边界、注入路由器的端到端收发与跨重启恢复 | 150 |

合计 **3365** 项检查（689 + 250 + 1065 + 898 + 313 + 150），全部通过；Release 与 ASan/UBSan 均为 6/6 测试。

### 9.2 验收场景对应

| 场景 | 覆盖用例 | 验证点 |
| --- | --- | --- |
| ① 有网直走 SMP | `test_router::test_online_smp` | 在线定向发送走 `smp_send`，状态 `BRIDGED`，Envelope 字段/收件人正确，`on_smp_ack` 后 `DELIVERED` |
| ② 断网自动切 BLE 并推进单勾 | `test_offline_ble`、`test_smp_timeout_and_storage_errors`、`test_outbound_fragmentation` | 离线/广播/在线但 SMP 失败立即 BLE，状态 `BLE_SENT`；BLE 重试上限 3；SMP ACK 超时 3000 ms 降级 BLE；512 字节 payload 分为 2 片且被 PopopxMeshKit 重组器还原 |
| ③ 蓝牙收信后回网同 `shared_msg_id` 幂等去重 | `test_dedup_and_ack` | BLE 入站立即回调并回发 `BRIDGED_ACK`(0x33)/`BRIDGED_ACK:<id>`；重复 BLE 帧、大小写变体、随后 SMP 同 ID 均静默，回调仅一次，dedup hits/size 增长；控制帧/坏帧/重组 ACK 与 legacy raw 0x32 兼容路径覆盖 |
| ④ 断网积压恢复后自动补发闭环 | `test_persistence_and_backlog`、`test_router_over_stm32_hal` | 离线发送落盘 `BLE_SENT`；模拟重启恢复 ID/payload/recipient/status；回网 `tick` 以同一 ID 重发 SMP 转 `BRIDGED`，ACK 转 `DELIVERED`，再重启仍保留；`clear_delivered` 删除并持久化 |
| ⑤ 与 iOS/Android 线缆包及 2048 B 分片字节级兼容 | `test_wire_compat`、`test_fragments`、`test_inbound_fragmentation`、`test_inbound_fragment_edges` | 夹具字节级一致；1850 字节 Envelope body 入站乱序分片重组回调一次并自动 ACK；2049 字节重组超限被拒绝且 in-flight 归零 |
| ⑥ 公共 SMP Relay 直发与零延迟 BLE 降级 | `test_router::test_public_bridge_routes`、`test_public_route_validation`、`test_native_public_route`、`test_smp_frame::test_public_bridge_frame`、`test_native_bridge_frame`、`test_native_carrier`、`test_crypto_primitives` | 配置有效公共路由时在线优先 `smp_send_public`（旧 60B）或 `smp_send_public_native`（手机 61B，message_id=shared_msg_id）；`0x02` 帧字段/CRC/flags 断言；独立模拟接收方私钥解封逐字节还原 `envelope_json`；篡改密文/tag/发送方公钥/message id 被拒绝；不可达/队列满/缺少 native op 时立即 BLE 降级；重启后路由字段、native mode 与联系人路由持久保留；非法 route/空 relay/全零 key/超长字段被拒绝 |
| ⑦ BLE ACK 对齐与重发停止 | `test_router::test_ble_ack_resend_stop`、`test_dedup_and_ack`、实机 145 帧压力 | 无 ACK 时 5 s 间隔重发至 1+ble_max_retries=3 次；收到 raw 0x33 `BRIDGED_ACK:<id>` 或 Envelope 内 BRIDGED_ACK 后 `DELIVERED`，后续 tick 不再重发；旧 raw 0x32/BLE_ACK 仍兼容；实机 145/145 ACK、`board_msgs=1`、`board_dups=0`、`OUTBOX ble_sent->delivered` 后 30+ s 心跳 `delivered=1 outbox=1` 且无重复通知 |

### 9.3 构建与运行命令

```sh
cmake -S tests/dual -B build/dual-tests-final -DCMAKE_BUILD_TYPE=Debug
cmake --build build/dual-tests-final -j 8
ctest --test-dir build/dual-tests-final --output-on-failure
# 100% tests passed out of 6 (1.81 sec)

# 逐测试二进制校验计数
./build/dual-tests-final/test_wire_compat   # 689 checks passed, rc=0
./build/dual-tests-final/test_fragments     # 250 checks passed, rc=0
./build/dual-tests-final/test_dedup_relay   # 1065 checks passed, rc=0
./build/dual-tests-final/test_router        # 776 checks passed, rc=0
./build/dual-tests-final/test_smp_frame     # 204 checks passed, rc=0
./build/dual-tests-final/test_stm32_hal     # 150 checks passed, rc=0

cmake -S tests/dual -B build/dual-tests-asan-final -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -g'
cmake --build build/dual-tests-asan-final -j 8
ctest --test-dir build/dual-tests-asan-final --output-on-failure
# 100% tests passed out of 6 (1.94 sec)
```

- 测试目标与库统一启用 `-Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion`，宿主 AppleClang 21 源码编译零警告零错误；macOS 宿主优先链接 Homebrew `mbedtls@3` 静态归档，并仅对预编译对象的 deployment target 较新（`27.2` vs `27.0`）启用 `-Wl,-deployment_target_mismatches,suppress`，链接阶段同样零警告（未使用全局 `-w`）。
- ASan/UBSan 运行中未发现内存越界、未定义行为或泄漏；Debug 与 ASan/UBSan 均为 6/6 测试通过。

## 10. 已核对边界与已知限制

1. **真机验证范围**：ESP-IDF v5.4.5 已构建并烧录 ESP32-S3 N16R8；由于本轮没有 Wi-Fi/SMP 凭据，真机演示覆盖启动自检、Octal PSRAM、crypto 60B+61B、单特征 GATT、异步 RX、145 帧 BLE ACK/重发停止；Mode 1（Wi-Fi+SMP）、BP 队列降级、Mode 3 并发仍由宿主测试/既有报告覆盖，需配置本地凭据后复测。STM32 仍仅做 portable C/宿主验证。
2. **载体兼容边界**：旧版 60B 载体保留且用于 `PUBLIC_BRIDGE_V2`；手机原生 61B 适配为 `PUBLIC_BRIDGE_NATIVE_V1(0x03)`，需 HAL 配置非零 `bridge_sender_private_key`，并使用了 PXSM 0x02 + flags 0x0001 + message_id 扩展（该扩展非 SimpleX 原生协议）。手机普通 `acknowledge()` 走 Noise session 加密的 0x11 CONTROL `BLE_ACK:<id>`，板端无 Noise 实现，不能消费该加密路径；板端消费/发送的是手机 `consumeBridgedAck` 接受的裸 0x33 `BRIDGED_ACK:<id>`（以及为兼容保留的 raw 0x32 `BLE_ACK:<id>`）。
3. **ESP32 TLS/队列限制**：Worker 每个待发帧新建一次 TCP/TLS 连接（SMP queue depth=4，单 Worker 串行）；`select()` 截止时间覆盖 socket 连接与 TLS 读写，但 `getaddrinfo()` 的 DNS 解析本身不在 `select()` 超时内，极端阻塞 DNS 可能超出 3000 ms 降级窗口；SMP worker 栈 8192、BLE RX worker 栈 32768；关闭时最多等待 Worker 6000 ms。SNTP 依赖在线 DNS/UDP123 可达，失败时壁钟返回 0 由路由器回退单调时钟。
4. **SMP 传输适配**：PXSM `0x01` 目的地为 `cfg.smp_host`，`0x02` 目的地为解析后的 `relay_address`；`relay_address` 解析支持 `smp://host[:port][/path]` 或裸 `host[:port][/path]`，只进行 host/port 语法校验，不验证路径语义。实际生产 Relay 若要求不同 URI 语义需在 ESP32 适配层扩展。
5. **BLE GATT/MTU 边界**：已对齐手机单特征 `B7C1D4E2`（Write/Write-No-Rsp/Notify）与 Service UUID；旧版独立 TX 特征 `C8E3F6B4` 不再存在，依赖它的旧中心需改订 `B7C1D4E2`。主 ADV 中的短名 `POPOPX` 与 scan response/GAP 的 `POPOPX-RELAY` 共同作为节点标识；`ble_send` 以 `ble_att_mtu - 3` 为单帧硬上限，router 默认 `mtu=512` 在协商 MTU 较小时会产生 `ERR_BUFFER`，上层需按实际 MTU 调整 `cfg.mtu` 或分片预算。
6. **入站重组上限**：router 使用 `POPOPX_MESH_DEFAULT_MAX_REASSEMBLED_BYTES = 2048`；超过 2048 字节的重组流会被拒绝，与需求中的 `<= 2048 B` 边界一致。
7. **STM32 能力与 Flash 存储取舍**：STM32 不提供 `smp_send_public` / `smp_send_public_native`（返回 `ERR_UNSUPPORTED`，路由器会降级 BLE）；双槽按 FNV-1a 哈希选槽，同槽不同 key 会覆盖；单槽上限 8192 字节，小于 outbox 最大存储 blob 62976 字节，完整 outbox 持久化需板级扩展存储区；单槽写入无 A/B 提交与 CRC 包装（outbox blob 自身已有 CRC），对掉电原子性有要求的板级实现应在 `flash_write` 驱动层或后续引入 A/B 日志区。
8. **Outbox 容量**：32 条定长槽，满时优先回收 `DELIVERED` 记录，仍满则驱逐最旧的未送达/超时重试记录（相同时间戳按运行期入队顺序），有效新消息不会返回 `ERR_FULL`；最坏 32 条 512 字节 payload + 64 字节收件人 + 公共路由字段 + 8 条联系人路由压缩在 62976 字节存储上限内（精确 62588 字节）。ESP32 双模示例将 `nvs` 分区扩至 92 KiB 并把 `otadata`/`phy_init` 移到 `vault` 之后以容纳完整 blob；STM32 单槽 8192 字节限制仍适用。
9. **配置默认值**：`ble_max_retries` 在显式传入全零结构时归一化为 0（仅首次发送、不重试），而 `cfg == NULL` 或 `config_default` 下为 2；调用方应使用 `config_default` 后按需覆盖。
10. **文档门禁**：本报告位于 `docs/reports/`，不参与 `docs/en` 与 `docs/zh-Hans` 双语页集合检查；队列背压摘要另见 `docs/embedded/README.md` 与 ESP32 平台页。

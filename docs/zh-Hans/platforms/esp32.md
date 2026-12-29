# ESP32 平台（ESP-IDF）

本仓库是一个名为 `popopx/pecs` 的 ESP-IDF 组件（根目录
`idf_component.yml` + `Kconfig` + 双模式 `CMakeLists.txt`），并在
`examples/esp32/` 中附带完整的 ESP32-S3 温控固件。

## 消费方式

```yaml
# your project's idf_component.yml
dependencies:
  popopx/pecs:
    path: ../popopx-embedded   # or the registry name/version once published
```

`idf.py build` 会拾取 `include/`，编译核心以及裸机与 FreeRTOS PAL，并
应用以下 Kconfig 可调项：

| Kconfig | 宏 | 默认值 |
|---------|-----|--------|
| `CONFIG_PECS_MAX_FRAME_SIZE` | `PECS_MAX_FRAME_SIZE` | 1024 |
| `CONFIG_PECS_RX_QUEUE_BYTES` | `PECS_RX_QUEUE_BYTES` | 8192 |
| `CONFIG_PECS_MAX_ROUTES` | `PECS_MAX_ROUTES` | 16 |
| `CONFIG_PECS_MAX_LINKS` | `PECS_MAX_LINKS` | 4 |
| `CONFIG_PECS_NOISE_MAX_HS_PAYLOAD` | `PECS_NOISE_MAX_HS_PAYLOAD` | 256 |
| `CONFIG_PECS_MAX_TTL` | `PECS_MAX_TTL` | 16 |

目标芯片：esp32、esp32s2、esp32s3、esp32c2、esp32c3、esp32c5、esp32c6、
esp32h2、esp32p4；ESP-IDF >= 5.1。

## 温控参考固件

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

设备上运行的内容：

- NVS（`seed`）中的 Ed25519 身份，首次启动生成，或由配置站预烧；
- 用固化发行方公钥校验出厂凭证；
- 设备内的 Noise XX + 绑定 + 封装记录自证（`session_demo.c`）；
- D2D 路由，链路 0 位于 UART1（u16 小端长度前缀，115200 8N1）；
- 签名 OTA 写入下一个 A/B 槽并带防回滚（`app_ota.c`）；
- 模拟温控，0.25 °C 迟滞，控制继电器 GPIO4 / LED GPIO48；
- UART0 控制台：`status`、`setpoint`、`mode`、`identity`、`credential`、
  `session`、`ota-status`。

硬件默认值与分区表见 `examples/esp32/README.md`。

## 双模传输示例（ESP32-S3）

`examples/esp32_dual/` 是 `dual/` 传输层的 ESP-IDF v5.4 真机示例（与上面的
温控示例相互独立）。启动后先做自检（Octal 8 MB PSRAM；同时验证旧版 60 字节
载体与手机原生 61 字节载体的 X25519 + HKDF-SHA256 + ChaCha20-Poly1305
自检），随后运行 BLE GATT 与可选的 Wi-Fi/SMP 模式。

- **BLE GATT：** 对齐手机端服务 `D3A6F5A1-2C4E-4B9A-8F7D-1E2C3B4A5960`，
  单特征双工 `B7C1D4E2-5A6F-4B3C-9D8E-0F1A2B3C4D5E`（Write /
  Write Without Response / Notify）。主广播包携带 Service UUID 与短名
  `POPOPX`，scan response / GAP 名为完整 `POPOPX-RELAY`。
- **异步 GATT RX：** `gatt_access()` 不在 NimBLE host 任务上调用应用回调；
  它把 mbuf 只拷贝一次写入 8 个预分配的 2048 字节槽位之一，并把槽指针放入
  就绪队列，由专用 `popopx_ble_rx` Worker（栈 32768 字节）投递回调。NimBLE
  host 栈固定为 16384 字节，双模示例同时固化
  `CONFIG_ESP_MAIN_TASK_STACK_SIZE=16384` 以承载启动阶段的节点密钥加载；
  `PPV1` 配对下发与保险库编解码的大缓冲均改为堆分配并在释放前清零。开启公共桥载体需启用
  `CONFIG_MBEDTLS_CHACHAPOLY_C`、`CONFIG_MBEDTLS_CHACHA20_C`、
  `CONFIG_MBEDTLS_POLY1305_C`、`CONFIG_MBEDTLS_HKDF_C`。
- **队列背压：** SMP Worker 任务队列深度 4（满时 `ERR_BUFFER` 并立即降级
  BLE），路由器持久 outbox 为 32 条记录（满载优先回收 `DELIVERED` 槽，
  仍满则驱逐最旧的未送达/超时重试记录，新消息不会因积压而失败），去重器为
  256 槽环形数组；示例的 `partitions.csv` 将 `nvs` 扩为 92 KiB
  （`0x9000`–`0x20000`），并把 `otadata`/`phy_init` 移到 `vault`
  （`0x620000`）之后，以容纳最坏 62976 字节的 outbox blob。这不是单一
  “环形 FIFO”，详见 `docs/embedded/README.md` 与
  `docs/reports/DUAL_MODE_TRANSPORT_ARCHITECTURE.md`。
- **ACK 与时间：** 收到 BLE 消息后回发裸 0x33 `BRIDGED_ACK:<id>` 帧；匹配的
  ACK 把 outbox 推进到 `DELIVERED` 并停止 5 秒 BLE 重发循环；兼容接收旧版裸
  0x32 `BLE_ACK`。Wi-Fi 在线时 HAL 惰性启动 SNTP（`pool.ntp.org`）并返回
  epoch 毫秒；离线或未同步时返回 0，由路由器回退到单调时钟。
- **Wi-Fi/SMP：** Wi-Fi 凭据与密钥只写入仓库外由
  `examples/esp32_dual/main/local_bringup_config.example.h` 复制的本地文件，
  构建时传 `POPOPX_LOCAL_CFG_H=/path/to/local_bringup_config.h`。模板内
  凭据为空；仅当配置了可选的静态发送方私钥时才选择手机原生载体路由。
- **IRAM 说明：** `sdkconfig.defaults` 已设置 `CONFIG_ESP_WIFI_IRAM_OPT=n`
  与 `CONFIG_ESP_WIFI_RX_IRAM_OPT=n`，并保持 Octal PSRAM 配置不变。
  `idf.py size` 的专用 16 KB IRAM 伪区显示已满，是因为 ESP32-S3 会把 IRAM
  代码溢出到共享 D/IRAM；真实余量应看 D/IRAM remain 与运行时
  `internal_free` 堆数据。
- **入站手机原生桥接：** 路由器同样支持经 BLE GATT 写路径接收手机
  `MESSAGE` 载体。`handle_mesh_bridge()` 解析顶层 JSON 的 `message_id` 与
  base64 `ciphertext`，规范化消息 id，用节点 X25519 私钥调用
  `popopx_smp_bridge_native_open()` 解封 61 字节原生载体，再解析内部 JSON
  封套或按原始文本处理，并回发裸 0x33 `BRIDGED_ACK:<id>` 帧；旧版 JSON
  `MESSAGE` 封套仍然兼容。
- **可配置测试回显：** Bring-up 示例每次启动最多回显
  `POPOPX_TEST_ECHO_MAX` 条 `ping-` BLE 消息（默认 8，`0` 关闭）。示例保留
  最多 4 条排队回显（`POPOPX_TEST_ECHO_QUEUE_SLOTS`，默认 4），便于多台手机
  连续测试而无需重启。

### 加密保险库、二维码配对、多连接 BT 盲中继与 LoRa 回退

Bring-up 固件同时编入安全存储与离线转发栈：

- **加密保险库（`hal/esp32/popopx_secure_vault*.c`）：** 使用 `vault` 分区
  （偏移 `0x620000`，大小 `0x6000`，NVS data），命名空间 `popopx_vault`，
  blob `vault`。记录保存 SMP 主机/端口/relay 地址/队列/接收方指纹与接收
  公钥、XFTP relay/队列/接收公钥，以及节点 X25519 私钥。记录编码为 `PPXV`
  v1 ChaCha20-Poly1305（`POPOPX_VAULT_HEADER_LEN`、12 字节 nonce、16 字节
  tag）。当启用 `CONFIG_NVS_ENCRYPTION=y`、
  `CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y` 且存在预烧录 HMAC eFuse 密钥
  （`CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID=5`）时，分区以加密 NVS 初始化（由
  HMAC eFuse 密钥派生 AES-XTS 密钥），随机 32 字节 `vk` 保存在该加密分区
  内用于保护记录，启动日志报告 `hw_nvs_enc=1 vault_sw_enc=0`。固件通过
  `nvs_flash_read_security_cfg_v2()` 读取既有安全
  配置，绝不在运行时调用 `nvs_flash_generate_keys_v2()` 或烧录 eFuse 密钥。
  若 HMAC 密钥不存在（例如未预置的开发板），后端回退到普通 NVS `vault`
  分区，以 WARN 日志报告 `hw_nvs_enc=0 vault_sw_enc=1`，并以工厂 MAC 与随机
  设备 `salt` 经 HMAC-SHA256 派生 AEAD 密钥；保险库记录本身仍由
  ChaCha20-Poly1305 加密，但这是软件级兜底，不是硬件信任根。
- **禁止明文泄露：** 串口日志仅打印标志、长度、错误码与公开标识符，保险库
  字段绝不进入 `ESP_LOG*`。BLE GATT 特征只支持 Write/Notify：READ 请求以
  `BLE_ATT_ERR_READ_NOT_PERMITTED` 拒绝，任何 BLE 接口都无法查询服务器
  配置。配置下发只接受授权好友的加密通道。栈上临时缓冲用
  `mbedtls_platform_zeroize()` 清零；校验失败或密钥错误的保险库记录会被
  拒绝（`VAULT load rejected`）并保持不可用，不会静默使用。编译期旧版 SMP
  配置会在首次启动时导入保险库一次；生产镜像应改用二维码配对下发，并保持
  本地配置模板为空。
- **二维码授权载荷（`popopx_node_pairing`）：** 载荷魔数 `PXQ1`，包含版本
  1、能力位 `BLE|SMP|LORA`（`0x01|0x02|0x04`）、保留零、节点 id 长度、大端
  `u32` 的 6 位一次性确认码、大端 `u64` 的签发/过期墙钟毫秒时间戳、节点
  X25519 公钥、节点 Ed25519 公钥、16 字节 nonce、节点 id，以及覆盖带域分隔
  正文的 Ed25519 签名。扫码字符串为
  `popopx://pair?v=1&p=<base64url(packet)>`；控制台日志格式为
  `PAIR_QR node_id=... code=... ttl_ms=... uri_len=... uri="..."`。二维码
  生成与校验需要 SNTP 墙钟同步；`POPOPX_TEST_PAIR_TTL_MS` 默认 `300000`。
- **握手与持久化好友：** 手机扫描二维码，校验节点签名、有效期与 6 位确认码
  后发送绑定二维码 nonce 并携带自身 X25519/Ed25519 公钥的签名 `PXH1`
  hello。节点校验签名、节点 nonce、确认码与时间，消费一次性 pending 二维码
  状态，将好友持久化到 HAL 存储 `popopx.pairs`（命名空间 `popopx_hal`，
  最多 8 个好友），并返回签名 `PXA1` ack。BLE 上使用 Mesh 包类型 `0x30`
  （PAIRING_REQUEST）与 `0x31`（PAIRING_ACK），复用既有分片重组器；节点
  回复的 sender 为 `"ESP32S3!"`。
- **加密好友通道与配置下发：** 通道载体为
  `version(0x01) || sender_x25519_pub[32] || nonce[12] || ciphertext[N] ||
  tag[16]`（额外开销 61 字节），使用 X25519 + HKDF-SHA256 +
  ChaCha20-Poly1305，AAD 为 `popopx.pair.channel.v1\0 || kind || sender_pub
  || recipient_pub`。kind `1`（`MESSAGE`）由节点回发加密 `ACK`；kind `2`
  （`PROVISION`）携带授权好友发送的 `PPV1` SMP/XFTP 配置块，写入加密保险库
  并刷新路由器路由，随后回发加密 `PROVISION_OK`。只有已持久化好友的
  X25519 公钥才能打开通道。
- **多连接 BLE 与盲中继：** `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=4`，
  `POPOPX_HAL_ESP32_MAX_BLE_LINKS=4`。GATT 单特征只支持 Write/Notify；多条
  连接按槽位跟踪，活动连接数少于 4 时重新开始广播。`popopx_ble_relay` 先把
  入站帧交给本地回调，再按 `popopx_relay` 的去重/TTL 规则将 TTL 减一的副本
  转发到除来源外的所有活动链路。配对帧 `0x30`/`0x31` 由配对解析器本地处理，
  但仍会经过盲中继转发。
- **LoRa 桥接与断网回退：** `popopx_lora_bridge` 帧格式为
  `magic "PLB1"[4] || type[1] || payload_len[2 大端] || payload ||
  crc32[4 大端]`，总长最多 233 字节（载荷 222 字节）；类型为 MESSAGE `0x01`、
  ACK `0x02`、PING `0x03`、PONG `0x04`。HAL 支持通过 UART 或 SPI 连接外置
  LoRa（Meshtastic）桥，仅由仓库外本地配置的 `POPOPX_TEST_LORA_*` 控制。
  路由器 `offline_fallback` 位为 `0x01` BLE 与 `0x02` LORA（示例同时打开）：
  在线 SMP 失败时按 BLE 再 LoRa 回退，离线发送时依次尝试 BLE 与 LoRa。收到
  LoRa `MESSAGE` 会送入路由器，回发 LoRa ACK，并在有可用 BLE 链路时再发
  0x33 `BRIDGED_ACK`；匹配的 LoRa `ACK` 将 outbox 推进到 `DELIVERED`。
- **宿主机测试：** `tests/dual/test_secure_vault.c`、
  `tests/dual/test_pairing.c` 与 `tests/dual/test_ble_relay_lora.c` 覆盖保险
  库零明文/篡改拒绝、二维码/6 位码 hello/ack/配置下发、多连接盲中继、原生
  61 字节入站解封，以及离线 BLE/LoRa 回退。Release 与 ASan/UBSan 构建各自
  运行同一组 9 个双模宿主机测试。

## PAL 接线

`main.c` 安装裸机 PAL，以 `esp_fill_random()` 作为熵源、
`esp_timer_get_time()/1000` 作为单调时间；核心本身不需要任何 FreeRTOS
原语。

## CI

`esp32s3` 任务在 `espressif/idf:release-v5.4` 容器内构建该示例，因此每
次推送都能证明组件可对真实 ESP-IDF 发行版编译，并把 `idf.py size`
输出到任务摘要。

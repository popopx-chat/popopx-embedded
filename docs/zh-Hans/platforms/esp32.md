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
  它把 mbuf 只拷贝一次写入 4 个预分配的 2048 字节槽位之一，并把槽指针放入
  就绪队列，由专用 `popopx_ble_rx` Worker（栈 12288 字节）投递回调。NimBLE
  host 栈固定为 16384 字节。开启公共桥载体需启用
  `CONFIG_MBEDTLS_CHACHAPOLY_C`、`CONFIG_MBEDTLS_CHACHA20_C`、
  `CONFIG_MBEDTLS_POLY1305_C`、`CONFIG_MBEDTLS_HKDF_C`。
- **队列背压：** SMP Worker 任务队列深度 4（满时 `ERR_BUFFER` 并立即降级
  BLE），路由器持久 outbox 8 条记录，去重器为 256 槽环形数组；这不是单一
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

## PAL 接线

`main.c` 安装裸机 PAL，以 `esp_fill_random()` 作为熵源、
`esp_timer_get_time()/1000` 作为单调时间；核心本身不需要任何 FreeRTOS
原语。

## CI

`esp32s3` 任务在 `espressif/idf:release-v5.4` 容器内构建该示例，因此每
次推送都能证明组件可对真实 ESP-IDF 发行版编译，并把 `idf.py size`
输出到任务摘要。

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

## PAL 接线

`main.c` 安装裸机 PAL，以 `esp_fill_random()` 作为熵源、
`esp_timer_get_time()/1000` 作为单调时间；核心本身不需要任何 FreeRTOS
原语。

## CI

`esp32s3` 任务在 `espressif/idf:release-v5.4` 容器内构建该示例，因此每
次推送都能证明组件可对真实 ESP-IDF 发行版编译，并把 `idf.py size`
输出到任务摘要。

# Zephyr 平台（nRF52840）

`examples/zephyr_nrf52/` 是面向 Nordic nRF52840 DK 的 Zephyr 应用，在
UART 台架链路上运行 v1.1 高层 API。它验证 Zephyr PAL、RAM 存储后端与
轮询式传输；这是台架启动示例，不是产品镜像。

## 示例内容

- Zephyr 3.7.1，板级目标 `nrf52840dk/nrf52840`，west 构建。
- `popopx_init()` 使用运行时生成的标识、RAM 凭证存储与 UART 传输。
  没有信任锚、没有凭证：示例从不调用 `popopx_connect()`，因此不会建立
  加密会话。
- 订阅主题 `demo`，并通过板载控制台（UART0）用 `printk()` 打印
  `PEER_UP`、`PEER_DOWN` 与 `MESSAGE` 事件。
- D2D 链路跑在 UART1 上，控制台日志与协议流量不共用一根线。

## 构建

```sh
# 在 Zephyr 3.7.1 工作区中（已执行 west init / west update）
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 \
    -d build-nrf52 --pristine

west flash -d build-nrf52
```

应用的 `CMakeLists.txt` 直接编译本仓库的整个 `core/` 库以及
`pal/zephyr/pal_zephyr.c`；无需先安装库，除工程配置外也无需开启任何
Kconfig 符号。

## 工程文件

| 文件 | 用途 |
|------|------|
| `CMakeLists.txt` | `find_package(Zephyr)`、核心源文件、`pal/zephyr`、`include/` |
| `prj.conf` | `CONFIG_ENTROPY_GENERATOR`（供 `sys_rand_get`）、`CONFIG_SERIAL`、8 KB 主栈 |
| `nrf52840dk_nrf52840.overlay` | 按板级默认引脚路由启用 115200 的 `uart1` |

`CONFIG_ENTROPY_GENERATOR` 不是可选项：Zephyr PAL 把 `sys_rand_get()`
接入 PAL 熵钩子，熵驱动缺失会让 `popopx_identity_generate()` 大声失败。
8 KB 主栈覆盖演示循环中的 `popopx_config` 与局部缓冲区；`popopx` 句柄
本身是静态的。

## UART 台架链路成帧

两块板之间的线路格式刻意保持简单：

```
[2-byte little-endian length][one complete D2D frame]
```

- 传输的 `send()` 先写出长度前缀，再用 `uart_poll_out()` 逐字节写出整帧。
- 接收路径是字节泵（循环 `uart_poll_in()`）加两状态解析器：先收 2 字节
  头部，再收恰好该长度的字节，然后调用
  `popopx_transport_receive(&g_peers, 1, frame, len)`。
- 长度为 0 或超过 `PECS_MAX_FRAME_SIZE`（1024）视为失步：解析器丢弃
  头部、寻找下一个头部，而不是缓存垃圾数据。
- 两端都使用链路号 1（`cfg.link = 1`），路由条目与入站帧因此一致。

该成帧与 ESP32、RP2040 台架链路相同，因此 nRF52840 板可以通过同一套
UART 协议与二者互通。

## RAM 存储与 PAL 接线

`popopx_memstore` 提供存储适配器（4 个槽，每槽 1024 字节）。配对凭证、
CRL 与 CRL epoch 因此只存在于 RAM：重启后全部重新生成。Zephyr PAL 提供：

- `k_uptime_get()` 作为单调毫秒时钟，
- `sys_rand_get()` 作为密码学熵源，
- 静态定义的 `k_mutex` 供可选的锁钩子使用。

请在生成标识之前用 `popopx_pal_set(popopx_pal_zephyr())` 安装它，
`main.c` 就是这样做的。

## 仅为演示的部分

- 标识每次启动重新生成；不持久化任何内容。
- 没有信任锚、凭证、配对或 CRL：对端无法按现状通过认证。要跑起会话，
  请按[快速开始](../quickstart.md)添加信任锚与凭证。
- 应用从不调用 `popopx_publish()`；它只收不发。
- UART1 使用 DK 的默认引脚路由；自定义板卡需要自己的 overlay。
- BLE 默认关闭：示例带有 Mobile Profile v0.2 GATT 桥
  （`src/app_ble_mobile.c`），仅在 `CONFIG_APP_BLE_MOBILE` 下参与编译，
  默认演示仍运行在 UART1 上。启用还要求项目配置包含蓝牙协议栈
  （`prj_mobile.conf`）。

## CI

`zephyr-nrf52` 任务在 host 任务之后运行于
`zephyrprojectrtos/zephyr-build:v0.26.18`（Zephyr SDK 0.16.9，即 Zephyr
3.7.1 要求的 0.16.x 系列），按标签 `v3.7.1`、提交
`9f824289b28d7aea2eee74f62787c385a5005453` 克隆 Zephyr（标签被移动时
大声失败），缓存工作区，用 `west build ... --pristine` 构建示例，把
`arm-zephyr-eabi-size` 输出到任务摘要，并上传 `zephyr.elf`、`zephyr.hex`
与 `zephyr.map`。

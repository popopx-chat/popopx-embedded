# 架构

## 分层

```
application
  |  credentials, OTA envelopes, provisioning bundles
  +--------------------------------------------------------
  |  PECS core (pure C11, allocation-free)
  |    identity  credential  session (Noise XX)  d2d router  ota
  +--------------------------------------------------------
  |  PAL vtable: time, entropy, lock, log
  +--------------------------------------------------------
  |  platform: POSIX | FreeRTOS | Zephyr | bare-metal | STM32
```

核心从不直接接触硬件。所有平台相关能力都通过 `popopx_pal` 进入：

```c
typedef struct popopx_pal {
    uint64_t (*time_ms)(void *ctx);
    int      (*random)(void *ctx, uint8_t *buf, size_t len);
    void     (*lock)(void *ctx);
    void     (*unlock)(void *ctx);
    void     (*log)(void *ctx, int level, const char *msg, size_t len);
    void *ctx;
} popopx_pal;
```

用 `popopx_pal_set()` 安装；SDK 自带 POSIX、FreeRTOS、Zephyr 与裸机实现，
外加一个 STM32 板级层。

## 信任模型

1. 设备就是它的 Ed25519 密钥对。32 字节种子是唯一的秘密。
2. 凭证是发行方签名的能力授权（MESSAGE、ROUTE、RELAY、PAIR），带有效期
   窗口。自签凭证让没有授权机构的设备完成引导。
3. 首次接触通过带外配对完成：公钥与凭证经二维码、配置包或线缆交换。
4. 会话双向认证（XX + 基于握手哈希的 Ed25519 绑定）；中继永远只能看到
   密文与路由元数据。

## 一帧加密数据的路径

1. 应用封装记录：`popopx_session_seal()`，以 34 字节 D2D 头部作为 AAD
   （TTL 置零）。
2. 路由用 `popopx_router_route_find()` 选择链路，并调用链路的
   `popopx_link_send` 回调。
3. 每个中继按跳递减 TTL、按规范重新认证头部并转发；它无法读取或改写
   载荷。
4. 目的端用 `popopx_session_open()` 打开记录，在释放明文之前强制执行
   防重放窗口。

## 资源模型

- 核心中没有任何 `malloc`。
- 会话状态约 700 字节；路由约 9 KB（主要是 RX 环，
  `PECS_RX_QUEUE_BYTES`）。
- 所有容量都是编译期宏（见 [API](api.md)）。

## 仓库布局

```
include/popopx/   公共 API 与配置宏
core/             协议引擎（纯 C11）
pal/              posix、freertos、zephyr、baremetal
ports/stm32/      STM32F4/H5 板级 + PAL 层（CMSIS）
examples/esp32/   ESP-IDF 组件消费方（温控固件）
examples/stm32/   独立交叉构建演示
tools/            popopx-provision、popopx-ota-sign
tests/            单元、集成与 CLI 测试
docs/             规范 + 双语文档
```

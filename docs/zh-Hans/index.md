# PECS —— Popopx 嵌入式通信标准

面向嵌入式设备的自主主权、端到端加密消息传输。
纯 C11，无外部依赖，无动态内存分配，无中心云。

PECS 是 Popopx 设备到设备（D2D）通信背后的线路与信任标准：

- **Ed25519 身份**由 32 字节种子派生 —— 持有种子即拥有身份，没有 CA，
  没有注册流程。
- **发行方签名的能力凭证**，带有效期窗口与自签引导授权。
- **Noise XX 会话**（`Noise_XX_25519_ChaChaPoly_SHA256`）从零实现，
  握手后追加 Ed25519 身份绑定。
- **TTL 路由的 D2D 帧**：中继只转发无法读取的密文，头部参与 AEAD 认证，
  并带滑动防重放窗口。
- **签名 OTA** 信封，含发布方公钥固化与防回滚。
- **产线配对**：由授权机构签名的 PXPR 配置包。
- **v1.1：** 五调用发布/订阅 API、动态二维码配对、签名撤销列表，
  以及安全元件签名的边界设计。
- **v1.2：** Phase 3 加固 —— 握手/绑定停滞超时与失败即关闭的毒化、
  会话内换钥、限速路由通告与广播风暴抑制、多发布方 OTA 轮换、
  失败即关闭的熵源，以及审查闭环：强制查询 CRL 的统一授权闸门、
  CRL 纪元防回滚与签名器绑定的初始化。

## 状态

| 项目 | 状态 |
|------|------|
| 版本 | 1.2.0 |
| 许可证 | MIT |
| 主机 CI | Release + ASan/UBSan CTest（18 项）、变体限制、模糊冒烟、gcovr 覆盖率下限、常量校验、文档一致性、打包 |
| ESP32 | ESP-IDF 组件（`popopx/pecs`）+ ESP32-S3 温控固件 |
| STM32 | F407 与 H563 独立 CMSIS 交叉构建 |
| Zephyr | nRF52840 DK UART 台架示例（Zephyr 3.7.1） |
| RP2040 | Pico UART 台架示例（pico-sdk 2.1.0） |
| 站点 | `https://embedded.popopx.chat`（规范页面镜像自 `docs/`） |

## 从这里开始

- [快速开始](quickstart.md) —— 一页看完全部五个调用的高层 API。
- [快速上手](getting-started.md) —— 十分钟内完成构建、测试与烧录。
- [配对](pairing.md) —— 二维码大小的 offer/凭证交换及其信任锚规则。
- [撤销](revocation.md) —— 带单调 epoch 的签名 CRL。
- [安全存储](secure-storage.md) —— 签名器 vtable 与持久化适配器。
- [移动端配置](mobile-profile.md) —— 手机/BLE/UART 接入契约。
- [移植](porting.md) —— 把 PECS 带到新的 MCU、PAL 与传输层。
- [架构](architecture.md) —— 各模块如何拼合。
- [安全](security.md) —— 威胁模型与安全保证。
- [ESP32 平台](platforms/esp32.md) / [STM32 平台](platforms/stm32.md) /
  [Zephyr 平台](platforms/zephyr.md) / [RP2040 平台](platforms/rp2040.md) ——
  商业化接入包与台架示例。
- 规范正文 [`../PECS-v1.0.md`](../PECS-v1.0.md)、v1.1 增量
  [`../PECS-v1.1.md`](../PECS-v1.1.md) 与 v1.2 增补
  [`../PECS-v1.2.md`](../PECS-v1.2.md)。

## 常量注册表

`generated/pecs_constants.json` 是所有冻结线路数字的跨语言副本 —— 头部
大小、magic、能力位、CRL 与配对布局、各类上限以及 SDK 版本。
`scripts/gen_constants.py` 负责生成它，并与 `include/popopx/pecs_config.h`
交叉校验；CI 运行 `python3 scripts/gen_constants.py --check`，一旦漂移
即失败，因此 C 头文件与 JSON 不可能悄悄分叉。

## PECS 不是什么

- 不是云服务：没有账号、没有遥测、不依赖任何服务。
- 不是 PKI：信任来自带外配对与固化公钥。
- 不是无线协议栈：传输层（UART、ESP-NOW、BLE、LoRa……）由你决定；
  PECS 只保护在其上传输的帧。

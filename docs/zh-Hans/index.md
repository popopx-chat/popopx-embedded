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

## 状态

| 项目 | 状态 |
|------|------|
| 版本 | 1.0.0 |
| 许可证 | MIT |
| 主机 CI | Release + ASan/UBSan CTest、常量校验、打包 |
| ESP32 | ESP-IDF 组件（`popopx/pecs`）+ ESP32-S3 温控固件 |
| STM32 | F407 与 H563 独立 CMSIS 交叉构建 |
| 站点 | `https://embedded.popopx.chat`（规范页面镜像自 `docs/`） |

## 从这里开始

- [快速上手](getting-started.md) —— 十分钟内完成构建、测试与烧录。
- [架构](architecture.md) —— 各模块如何拼合。
- [安全](security.md) —— 威胁模型与安全保证。
- [ESP32 平台](platforms/esp32.md) / [STM32 平台](platforms/stm32.md) ——
  商业化接入包。
- 规范正文：[`../PECS-v1.0.md`](../PECS-v1.0.md)。

## PECS 不是什么

- 不是云服务：没有账号、没有遥测、不依赖任何服务。
- 不是 PKI：信任来自带外配对与固化公钥。
- 不是无线协议栈：传输层（UART、ESP-NOW、BLE、LoRa……）由你决定；
  PECS 只保护在其上传输的帧。

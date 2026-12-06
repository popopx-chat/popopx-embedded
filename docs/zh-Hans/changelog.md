# 更新日志

## 1.0.0

### 核心协议

- Ed25519 身份、节点 id，以及从同一种子派生的 X25519 静态密钥。
- 紧凑凭证：能力位、有效期窗口与自签引导授权。
- `Noise_XX_25519_ChaChaPoly_SHA256`，握手后追加 Ed25519 身份绑定。
- D2D 帧：头部参与 AEAD 认证（TTL 置零）、显式序列号、64 项滑动
  防重放窗口。
- TTL 路由：水平分割、广播投递与无锁 SPSC 环形缓冲区。
- POSIX、FreeRTOS、Zephyr 与裸机 PAL。

### 商业化增强

- **签名 OTA v1** —— 148 字节 PXFW 信封、发布方固化、防回滚、流式
  校验器、`POPOPX_ERR_VERSION`。
- **`popopx-provision`** —— 授权机构生成、凭证签发、PXPR 配置包
  签名/校验、离线自检。
- **`popopx-ota-sign`** —— 主机侧固件信封签名，带进程内校验。
- **ESP-IDF 组件** —— 根目录 `idf_component.yml`、`Kconfig`、双模式
  `CMakeLists.txt`；ESP32-S3 温控示例固件（NVS 身份、凭证报告、UART
  D2D 台架链路、A/B OTA、控制台）。
- **STM32 接入包** —— F407 与 H563 独立 CMSIS 交叉构建，含链接脚本、
  启动代码与板级/PAL 层；不需要 ST HAL。
- **CI** —— 主机 Release + sanitizer、ESP32-S3 真实固件构建、STM32
  双板交叉构建与尺寸报告。
- **文档** —— 双语树（`docs/en`、`docs/zh-Hans`），带一致性门禁与
  `embedded.popopx.chat` 路由表。
- **打包** —— `scripts/package-release.sh`，可复现清单。

## 阶段历史

- Phase 0 —— 密码学核心，以 FIPS/RFC 向量为锚。
- Phase 1 —— 会话、身份绑定、路由、PAL。
- Phase 2 —— OTA、配对、ESP32/STM32 商业化接入包、CI、双语文档。

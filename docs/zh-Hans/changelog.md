# 更新日志

## 1.1.0

### 高层 API

- 新增 `popopx.h` 句柄（`popopx_init`、`popopx_pair`、`popopx_connect`、
  `popopx_publish`、`popopx_subscribe`、`popopx_poll`、
  `popopx_transport_receive`、`popopx_deinit`），建立在保持不变的 v1
  线路协议之上：Noise 握手、凭证交换、两层权限模型，以及
  `topic_len(1)||topic||payload` 帧格式的主题发布/订阅。
- `popopx_config`：传输、存储、签名器、信任锚、`policy_caps`、
  `crl_max_age_s` 与 `fail_closed` 设置；单一事件队列（`PEER_UP`、
  `PEER_DOWN`、`MESSAGE`）。
- `transport.h`：单函数传输适配器。BLE GATT 映射只是记录在案的适配器
  契约 —— 不附带任何射频代码。

### 配对

- `pecs_pairing.h`：121 字节自签 offer（magic `0xB8`）、base64url 的
  `popopx://pair` 与 `popopx://cred` URI、五状态配对机与承载 vtable。
  `popopx_pair()` 把结果持久化到存储键 `pair`；CLI 中由
  `pecs_pair uri` / `pecs_pair show-uri` 驱动。

### 撤销

- `pecs_revocation.h`：签名 CRL，`PR` magic、56 字节头部、40 字节条目、
  最多 16 条（760 字节）、单调递增的 `u32` 纪元、ttl 与本地 `max_age`
  检查，以及序列号 0 通配。加载失败时按
  `popopx_config.fail_closed` 选择放行或拒绝。高层句柄把列表加载到
  `popopx.crl`，接受/拒绝的决定留给应用。

### 安全存储

- `secure_storage.h` 签名器 vtable（`pubkey`、`sign`），配合
  `popopx_signer_sign_checked()` 与软件参考后端，私钥可以留在 HSM 或
  安全元件中；`storage.h` 持久化适配器，附带内存中的
  `popopx_memstore`（4 x 1024 字节）。

### 平台示例

- `examples/zephyr_nrf52` —— nRF52840 DK 运行于 Zephyr v3.7.1，使用
  Zephyr PAL 与 UART 帧；`examples/rp2040` —— Pico（RP2040）使用
  pico-sdk 2.1.0，UART1 走 GP4/GP5，裸机 PAL 已完成熵与时间接线。
- CI 新增真实 `west build` 与 pico-sdk 交叉构建任务。

### 破坏性变更：锚定凭证

- `popopx_credential_verify()` 现在必须传入 `trust_anchor`；传 NULL 会
  返回 `POPOPX_ERR_ARG` 被拒绝。自签凭证仅当发行方、主体与锚是同一把
  公钥时才能通过校验。签发侧新增
  `popopx_credential_issue_signed()`、`popopx_credential_issue_delegated()`
  （强制衰减）、`popopx_credential_effective_caps()` 与
  `popopx_credential_permits()`。

### 工具、打包与文档

- `generated/pecs_constants.json` 常量注册表由 CI 中
  `scripts/gen_constants.py --check` 交叉校验；`scripts/package-release.sh`
  在 SDK 收集目录中包含 `generated/`。
- CTest 增至 14 个条目（13 个单元套件加 `cli_tools`）；本文档树为每个
  v1.1 子系统在中英两种语言下新增了页面。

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
- Phase 2 —— OTA、配置（provisioning）、ESP32/STM32 商业化接入包、CI、
  双语文档。

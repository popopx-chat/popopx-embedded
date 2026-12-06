# 更新日志

## 1.1.1

### 授权入口与撤销闭环

- 高层句柄新增 `popopx_authorization_check()`：信任锚、签名、有效期
  窗口、主体与对端绑定、本地能力策略，以及 —— 与 1.1.0 不同 ——
  在同一次调用内完成 CRL 包含检查。对端握手复用同一入口，被撤销的
  设备无法进入 `PEER_UP`；配置了 `fail_closed` 且无已验证列表时以
  `POPOPX_ERR_NOTFOUND` 失败，而不是未经检查地放行。
- `popopx_stats()` 报告 `pending_dropped`、`pending_depth` 与
  `peers_active`。pending 事件队列满时丢弃最旧事件并计数；
  `popopx_transport_receive()` 与 `popopx_poll()` 在接收时即把路由帧
  转成事件，超过队列容量的突发成为可见、可计数的丢弃，而非静默背压。

### 身份绑定与硬件抽象

- `popopx_init()` 现在调用所配置签名器的 `pubkey()` 并以常数时间与
  `identity.pub` 比较，不匹配时以 `POPOPX_ERR_BINDING` 失败；句柄无法
  以一个身份示人却用另一个身份签名。
- `popopx_identity_provider` 把身份加载器与签名器加载器成对绑定，
  安全元件启动路径无法混用两个来源的密钥材料；
  `popopx_identity_provider_load()` 在触碰输出之前完成配对校验。

### CRL 持久化：状态区分与防回滚

- 新增错误码 `POPOPX_ERR_CORRUPT`（`-18`）与 `POPOPX_ERR_IO`
  （`-19`）。存储契约区分 NOTFOUND、CORRUPT、IO 与 BUFFER；IO 在
  失败开放与失败关闭两种模式下都是致命错误，`popopx_crl_load()`
  只对前两者降级。
- `popopx_crl_load()` 把列表 epoch 与持久化的 `crl_epoch` 比较；
  回滚在失败开放下被忽略，失败关闭下以 `POPOPX_ERR_VERSION` 拒绝。
  `popopx_crl_store()` 拒绝未增大的 epoch，并在提供 `erase` 回调时
  于 epoch 写入失败后擦除已写入的列表。
- `erase` 可以为 NULL；其成功/状态码契约已写入文档。

### 时间信任与委托链

- `popopx_time_info`（`unix_s`、`source`、`uncertainty_s`）让设备声明
  对自身时钟的信任度。只有 `POPOPX_TIME_RTC` 与 `POPOPX_TIME_TRUSTED`
  把墙钟时间送入凭证/CRL 检查；NONE、UPTIME 与回调失败一律产生
  `now_s = 0`（无 RTC 设备禁用时间策略），凭证窗口本身仍按字面检查。
- 新增 `popopx_credential_verify_chain()` 校验根在前的委托链：逐跳
  主体链接、能力子集（`POPOPX_ERR_CREDENTIAL`）与有效期子集
  （`POPOPX_ERR_TIME`），并在校验时重新检查，被委托方无法超出根的授予。

### 配对加固

- 状态不符的配对调用以 `POPOPX_ERR_STATE` 拒绝且不推进状态；对
  `ACTIVE` 再次 complete、二次 respond、或中断进行的 `begin()` 都无法
  重置会话。过期的截获 offer 以 `POPOPX_ERR_TIME` 失败。未提供 nonce
  的 offer 仍会获得互不相同的 PAL 熵 nonce。

### 测试与文档

- 新增套件/用例覆盖授权入口（被撤销、旁路者、失败关闭、无锚）、
  被撤销对端握手、队列溢出计数、初始化绑定、时间信任、注入故障的
  回滚存储、委托链与配对重放。双语文档树同步记录以上全部内容。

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

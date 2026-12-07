# 更新日志

## 1.2.1

针对 1.2.0 对抗性审查的安全收敛版本。所有线路格式不变。

### 身份资格（Strategy 2）

- 新增 `popopx_ed25519_public_key_eligible()`：设备身份必须是规范编码、
  能解码为曲线点、非单位元，且属于素数阶子群（先 `[8]P` 预筛，再
  `[L]P == identity`）。拒绝时返回 `POPOPX_ERR_AUTH` 并给出
  `popopx_ed25519_key_reason_t`；指针/长度错误返回 `POPOPX_ERR_ARG`。
  所有接受身份的入口都在验签之前调用它（Offer 解码与配对接受、凭证
  签发者与主体、CRL 信任锚、D2D 来源通告、OTA 发布者、安全存储签名者、
  会话连接对端、双向绑定、`popopx_init()`）。小阶、单位元与混合扭结
  密钥可能通过数学意义上的验签；资格是独立判定。验签语义不变，且
  这不是线格式变更。

### 配对抗重放持久化

- `popopx_pairing_accept()` 把每个被接受的 offer 记入
  `PECS_STORE_KEY_PAIR_USED` 下持久化的 `PECS_PAIR_REPLAY_SLOTS`（4）
  环形记录，没有 RTC 的设备上截获的 offer 也无法配对两次。环形记录带
  CRC 保护（损坏返回 `POPOPX_ERR_CORRUPT`），存储先于“已接受”上报写入
  （写入失败以 `POPOPX_ERR_IO` 使配对失败），`popopx_pair_used_reset()`
  清空记录。没有存储时保持 v1 行为。

### 身份提供者 ABI 2

- `POPOPX_IDENTITY_PROVIDER_ABI` 2 取代仅有头文件的 ABI 1：结构体携带
  `public_key`、`sign` 与新增的 X25519 `dh` 钩子，安全元件无需把静态
  标量放进 RAM 即可完成静态 Noise 步骤（`dh` 必须拒绝全零结果）。
  `popopx_session_init_provider()` 产出与 `popopx_session_init_ex()`
  相同的握手记录，并在发出前自校验身份证明；
  `popopx_identity_provider_software()` 是参考实现。`popopx_init()`
  对错误的 ABI 或缺失回调返回 `POPOPX_ERR_ARG`，对与身份不一致的
  提供者公钥返回 `POPOPX_ERR_BINDING`。

### CRL 双槽原子性

- `popopx_crl_store()` 改为经 A/B 槽对加 `PECS_STORE_KEY_CRL_COMMIT`
  提交标记落盘：先校验，要求纪元严格更新（否则 `POPOPX_ERR_VERSION`），
  擦除非活动槽，写新槽，最后写标记。加载只信任标记所指、纪元一致的
  槽，绝不回退；标记或槽被撕裂是 `POPOPX_ERR_CORRUPT`，后端 I/O 错误
  无论 `fail_closed` 取值都会上报。
- 一次性迁移：两个槽键都缺失时，加载器导入 v1.1 的 `crl` /
  `crl_epoch` 对一次，此后不再读取。`popopx_crl_store_clear()` 覆盖
  全部五个 CRL 键。

### 授权时的链闸门

- `popopx_authorization_check_chain()` 在判定点用固化锚重跑
  `popopx_credential_verify_chain()`，以常数时间钉住叶子主体，并对每
  一节查询 CRL —— 吊销中间层密钥会让整条链被拒。
  `popopx_authorization_check()` 是深度为 1 的特例；除
  `POPOPX_ERR_ARG` 外的每次拒绝都计入 `authz_denied`。

### 路由通告防伪与老化

- 签名 v2 通告：`popopx_router_set_advert_signer()` 让
  `popopx_router_advertise()` 发出签名形态，
  `popopx_router_set_advert_issuer()` 钉住产生 TRUSTED 路由的密钥。
  未签名 v1 通告在混合设备群中保持提示级可用，可信通告永远不会顶掉
  STATIC 路由。
- 限速与老化：每条入链路每 `PECS_ADVERT_RATE_WINDOW_MS`（1000 毫秒）
  最多接受 `PECS_ADVERT_RATE_MAX`（8）条通告（由
  `popopx_router_handle_at()` 执行）；`popopx_router_tick()` 把
  `PECS_ROUTE_ADVERTISE_LIFETIME_MS`（90 秒）内没有存活证据的学到的
  路由清除。
- 新增计数器：`adverts_rate_limited`、`adverts_sig_rejected`、
  `adverts_trusted`、`routes_expired`。

### 并发契约、尺寸分档与测试

- 线程契约形成规范性文档：线程 API 绝不在 ISR 中调用、传输层向 SPSC
  RX 环投递、句柄/tick/advertise 由单一属主线程调用、DROP_OLDEST
  仅限单线程使用、链路发送回调在调用方上下文执行。
- CI 对每块板执行三档尺寸预算（schema 2；minimal +1% 仅警告、
  recommended +3% 门禁、full +10% 硬上限），并发布只做报告的
  `-fstack-usage` 栈用量普查。
- 故障注入测试覆盖撕裂/损坏的 CRL 槽与标记、纪元回滚、后端 I/O
  失败、配对先持久化后上报，以及提供者边界（全零 `dh`、说谎的
  签名器/标量、擦除零化）。

## 1.2.0

### 会话加固

- 停滞超时：`popopx_session_set_timeout()` 设置握手/绑定截止时间，
  `popopx_session_tick()` 负责执行。每次成功的读/写都会顺延截止时间；
  超时会毒化会话并返回 `POPOPX_ERR_TIMEOUT`（-17）。高层句柄通过
  `popopx_config.session_timeout_ms` 与 `time_ms` 接入（配置了超时却
  没有时钟时，`popopx_init` 返回 `POPOPX_ERR_TIME`）。
- 失败即关闭的毒化：`popopx_session_poison()` 与
  `popopx_session_poisoned()` 在认证、绑定或密码学错误后擦除全部密钥
  材料，后续读/写/seal/open 一律返回 `POPOPX_ERR_STATE`；重放错误
  永不毒化。高层 FAILED 槽位可通过 `popopx_connect()` 重新启用。
- `popopx_session_get_stats()` 暴露累计计数：`tx_frames`、
  `rx_frames`、`replay_rejects`、`auth_rejects`、`timeouts`、`poisons`、
  `rekeys` 与 `rekey_stragglers`。
- ESTABLISHED 之后的双向换钥：`popopx_session_rekey_seal_start`、
  `popopx_session_rekey_respond`、`popopx_session_rekey_commit`、
  `popopx_session_rekey_finish` 与 `popopx_session_rekey_abort`，
  旧密钥墓碑允许 `PECS_REKEY_TOMBSTONE_FRAMES`（16）个滞后帧，以及
  `POPOPX_CTRL_REKEY`（0x03）控制帧类型。`popopx_rekey()` 对每个由本端
  发起的 ACTIVE 对端启动换钥，`popopx_peer_state()` 返回
  FREE/HANDSHAKE/WAIT_CRED/ACTIVE/FAILED。

### 路由

- 路由通告：`popopx_router_advertise()` 以 ROUTE_ADVERTISE 控制载荷
  （种类 82、版本 1、`{dst u64 LE, metric u8}` 条目，本节点在首位且
  metric 为 0）泛洪，频率不超过 `PECS_ROUTE_ADVERTISE_MS`（30 秒）；
  中继递减 TTL，并把每个 metric 加一。
- 广播风暴抑制：`PECS_BCAST_DEDUP_SLOTS`（16）的 `(src, seq)` 表丢弃
  重复广播，包括回环回来的本地注入副本；通告按设计绕过该表。
- 队列溢出策略：`popopx_router_set_overflow()` 选择
  `PECS_QUEUE_DROP_NEWEST`（0，默认，无锁 SPSC）或
  `PECS_QUEUE_DROP_OLDEST`（1，仅限路由器单线程契约）。
- `popopx_router_get_stats()` 报告在用路由、接收与转发帧数、丢弃原因
  （TTL、无路由、队列满、重复、格式错误）以及通告计数。

### OTA

- 多发布方信任集：`popopx_ota_begin_multi()` 与
  `popopx_ota_verify_multi()` 接受由最多 `PECS_OTA_MAX_PUBLISHERS`（4）
  个固化发布方密钥中任意一个签名的信封，从而零停机轮换密钥：先同时
  配置新旧两把，用新钥发布，再移除旧钥。
- 流式进度：`popopx_ota_set_progress()` 在每次接受的 update 之后收到
  累计字节数，成功时再收到一次 `(image_len, image_len)`。
- 失败安全边界：finish 阶段的失败（数据不足、哈希或签名不匹配）会
  擦除校验器并返回新增的 `POPOPX_ERR_ERASED`（-16）；调用方必须从
  头部重新开始。

### PAL 熵源

- `popopx_random()` 失败即关闭：缺少 PAL 钩子或钩子失败返回
  `POPOPX_ERR_CRYPTO`，全零的“成功”同样被擦除并拒绝；握手、换钥与
  配对 offer 直接中止，绝不回退到可预测的材料。

### 审查闭环

- 统一授权闸门：`popopx_authorization_check()` 以固化锚校验凭证、以常数
  时间绑定主体、执行无 RTC 规则，并在每次判定中查询 CRL。对端凭证握手
  路径、`popopx_connect()` 接受的本地凭证，以及 `popopx_init()` 采纳的
  持久化凭证都走这条路径；已撤销的 `(subject, serial)` 无论
  `fail_closed` 取何值都会被拒绝，该开关只决定没有有效列表时的结果
  （闭合时返回 `POPOPX_ERR_NOTFOUND`，开放时仅在 CRL 可用性上放行）。
- 运行计数：`popopx_stats()` 填充 `popopx_stats_snapshot`，包含
  `events_posted`、`events_dropped`、`authz_denied`、`pending` 与
  `peers_active`。待处理队列溢出时丢弃最新事件并累加 `events_dropped`；
  `pending` 与 `peers_active` 是调用时刻的快照。
- 签名器身份绑定：`popopx_init()` 以常数时间比较显式签名器的 `pubkey()`
  结果与 `identity.pub`，不一致时返回新增的 `POPOPX_ERR_BINDING`；回调为
  NULL 返回 `POPOPX_ERR_ARG`，回调错误原样传播。预留的
  `popopx_identity_provider` ABI（`POPOPX_IDENTITY_PROVIDER_ABI` 1）
  仅以头文件形式发布，核心不会调用。
- CRL 持久化加固：加载时报告 `POPOPX_ERR_NOTFOUND`、
  `POPOPX_ERR_CORRUPT` 或 `POPOPX_ERR_IO`（后端 I/O 错误即使
  `fail_closed = 0` 也总会传播；epoch 键格式错误与解码/校验失败归为
  CORRUPT；新鲜度失败仍是 `POPOPX_ERR_TIME`）。加载期纪元防回滚会拒绝
  比 `PECS_STORE_KEY_CRL_EPOCH` 更旧的 blob；epoch 写入失败时
  `popopx_crl_store()` 会擦除 blob，使两者保持一致。
- 委派链：`popopx_credential_verify_chain()` 按根在前的顺序校验深度为
  1..`PECS_CRED_MAX_CHAIN`（4）的委派链，在校验时重新检查能力与有效期
  窗口的衰减，`SELF_ISSUED` 只允许出现在根，并用 `popopx_time_info`
  表达时间信任：无 RTC 的目标以 `POPOPX_ERR_TIME` 拒绝任何带窗口的
  链节，`POPOPX_TIME_WALL` 则强制执行窗口。
- 新增状态码：`POPOPX_ERR_CORRUPT`（-18）表示持久化数据未通过完整性
  校验，`POPOPX_ERR_IO`（-19）表示存储后端故障。
- 配对重放测试：过期 offer 在 accept 阶段返回 `POPOPX_ERR_TIME`，主体
  不符的凭证在 complete 阶段返回 `POPOPX_ERR_CREDENTIAL`，ACTIVE 之后
  的重放返回 `POPOPX_ERR_STATE`，每次 begin 都使用新的 nonce。

### CI 与文档

- 主机 CI 新增变体限制差分构建（`-DPECS_MAX_ROUTES=24
  -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8`）、20 万次变异的模糊
  测试冒烟（`PECS_FUZZ_ITERATIONS=200000`）与 gcovr 覆盖率下限
  （`core/` 87%）。每个固件任务都通过 `scripts/check-size.py` 与
  `scripts/size-budgets.json` 强制执行 Flash/RAM 预算。
- CTest 增至 18 个条目（17 个套件加 `cli_tools`）；新增套件为
  `test_router`、`test_mesh`、`test_entropy` 与 `test_fuzz`。
- 新增双语页面：移动端配置（`mobile-profile.md`）与移植
  （`porting.md`），以及规范性 v1.2 增补 `docs/PECS-v1.2.md`。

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

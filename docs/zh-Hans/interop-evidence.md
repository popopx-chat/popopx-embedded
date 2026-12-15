# 互操作证据：四种手机/板卡组合

本页记录四种手机/板卡互操作组合——**ESP32-S3 ↔ Android**、**nRF52840 ↔ Android**、**ESP32-S3 ↔ iOS** 与 **nRF52840 ↔ iOS**——各自已被证明到哪一层级、还有哪些未闭环。协议行为的规范定义仍在 [Mobile Profile](mobile-profile.md)；本页是证据账本。其机器可读副本为 `scripts/hardware-matrix.json`，由 `scripts/export_web_manifest.py` 导出到 `generated/hardware-matrix.json` 并嵌入 `generated/web-manifest.json`，因此官网无法引用账本中不存在的事实。

> **状态说明（诚实）：** 四种组合目前都只有主机侧证明（`host_simulated`）。尚无任何组合在真实硬件上运行：SSOT 中的 `evidence.hardware_runs` 是空列表，每块板卡都是 `compile_verified` 加一行 `on_device: hardware_pending`，补齐这一缺口的流程见 [硬件联调](hardware-bringup.md)。两个客户端现已在未发布的特性分支上携带 v0.3 实现——Android `23003e3b1` 与 iOS `6d97c67e2`——见[客户端实现状态](#客户端实现状态)；已发布构建仍然滞后，拒绝通道断言的正是已发布构建的行为。仍有一个客户端侧缺口阻塞真实的 iOS 运行：已发布 iOS 应用仍写 JSON 凭证与 JSON CRL（断言的是**拒绝**，绝不伪装成通过）。Offer 方言缺口已在两个特性分支上闭合——iOS `6d97c67e2` 接受固件 `popopx://pair?v=1&d=` URI 及其内嵌 121 字节 Offer，Android `23003e3b1` 将 `0004` 特征值按该 URI 文本读取——但在板卡运行出现之前，两条 iOS Offer 通道仍为 `hardware_pending`。

## 验证层级

| 层级 | 含义 |
|------|------|
| `compile_verified` | 该固件路径在对应的 CI 作业中编译通过；未在板卡上执行代码。 |
| `host_simulated` | 协议收发两端在主机上确定性地运行；不涉及射频。 |
| `hardware_pending` | 尚未在硬件上验证，或被已知的客户端方言差距阻塞。 |

`host_simulated` 由 `tests/test_interop.c` 产生：它以 `examples/interop/pecs_ble_profile.h` 中的共享桥接核心同时驱动两端——手机侧发出与已发布客户端一致的方言，设备侧运行 NimBLE 与 Zephyr 桥接所编译的同一份 profile 代码。该套件当前报告 **456 项检查、0 失败**，共享核心套件 `tests/test_ble_profile.c` 报告 **265 项检查、0 失败**，在 Release 与 ASan/UBSan 两种主机构建下均通过。

## 覆盖的组合

| 组合 | Offer | 会话 | D2D | 凭证 | 旧式 CRL | 分片 CRL | 回执 |
|------|-------|------|-----|------|----------|----------|------|
| ESP32-S3 ↔ Android | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` |
| nRF52840 ↔ Android | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` |
| ESP32-S3 ↔ iOS | `hardware_pending` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |
| nRF52840 ↔ iOS | `hardware_pending` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |

两种设备家族运行完全相同的 profile 核心；组合之间的差异只在手机方言。iOS 的会话与 D2D 行由**目标协议方言**（二进制凭证、标准 Noise 会话）证明，因为已发布的客户端都还没有驱动 Noise 会话——本表记录的是固件接受什么，客户端侧工作列在「已知缺口」。Offer 通道按固件 `popopx://pair?v=1&d=` URI 内 121 字节魔数 `0xB8` Offer 的方式解码并校验自签名。Android 特性分支 `23003e3b1` 经由其二维码/URI 解析器与 `0004` 特征读取共同消费该方言——特征值现按 URI 文本处理并送入 `popopxPecsOfferValidate`（代码已验证）；iOS `6d97c67e2` 接受同一 URI 形态（源码已验证，见 `PopopxPECSOffer.swift`）。iOS 的 Offer 单元格仍为 `hardware_pending`，因为尚无板卡运行，且已发布构建仍拒绝或根本走不到这些通道。

## 客户端实现状态

两个未发布的客户端分支现已实现固件契约，二者都在本次跨平台对账中针对本 SDK 提交（`d3d5c78`）进行了核验。账本的三个层级不变；客户端证据按如下规则映射：源码审阅加单元/互操作测试为 `code_verified`（在对账报告中记为 `CODE_VERIFIED`），对真实 `libpecs.a` 逐字节再生成一致的向量/夹具保持该通道的主机层级，任何未经射频证明的事项保持 `hardware_pending`。客户端证据绝不升级硬件行。

| 客户端 | 分支与提交 | 针对本 SDK 的代码验证 | 发布状态 | 未闭环项 |
|--------|-----------|------------------------|----------|----------|
| Android | `feat/android-parity` @ `23003e3b1`（含 `7287f9702`、`5e41d8ebe`） | 二维码/URI Offer 解码，且 `0004` 特征读取接受固件 URI 并送入 `popopxPecsOfferValidate`；单次 193 字节二进制 PC 凭证写入；与 B/K/E 逐字节一致、并有链接真实 `libpecs.a` 负向测试的 CRL 分片器；带符号 int8 Auth 原因与仅 APPLIED 成功语义；Noise XX 发起方已接入实时设备面板；凭证 URI 管线、Offer 向量闭环与 512 字节 MTU 门均由桌面测试覆盖（据 Android 轮报告） | 未发布；分支已推送至 origin，`master` 早于 Round G 修复 | 不发起 rekey；未上板 |
| iOS | `feat/ios-dev` @ `6d97c67e2`（含 `f4cc670`、`6bd192f7f`） | Offer 解析器接受固件 `popopx://pair?v=1&d=` URI 并校验 121 字节 `0xB8` Offer（`PopopxPECSOffer.swift`；374 个单元测试、0 失败，据 iOS 轮报告，本页未重跑）；单次写入二进制 PC 凭证；`min(mtu-3,512)` 写入窗口下的整条 `'P'` 旧式 CRL 与 B/K/E 分片；带符号 int8 Auth 原因与仅 APPLIED 成功语义；96 个夹具逐字节再生成一致 | 未发布；`master` 仍使用 JSON Grant/CRL 方言，且拒绝固件 URI | 实时 UI 仍走 JSON 控制路径（Noise 会话无生产调用点）；不发起 rekey；未上板 |

逐项证据——命令、结果与逐字段差异——见跨平台对账报告（`docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`，该轮的在飞产物，尚未提交到本分支）。

## MTU 矩阵

套件在 ATT MTU **23、247 与 517** 三档下运行每一种组合。诚实的结果并不是「处处全绿」——已发布客户端的写入窗口决定了什么可达：

| MTU | 会话 / D2D | Android 凭证（193 B） | 旧式 CRL（120 B） | v0.3 分片（760 B） | TX 分块 |
|-----|------------|-----------------------|-------------------|--------------------|---------|
| 23 | 拒绝：首个握手指令超过单次 ATT 写入，`popopx_connect` 返回 `POPOPX_ERR_STATE` 且槽位进入 FAILED | 拒绝：需要 196 字节窗口 | 拒绝：需要 123 字节窗口 | 可用：BEGIN 切成 17/17/4，CHUNK 载荷 14 | 20 |
| 247 | 可用 | 可用 | 可用 | 可用 | 244 |
| 517 | 可用 | 可用 | 可用 | 可用 | 512（由 514 截断） |

MTU 23 这一行就是套件断言 `ph_refused > 0` 而不期待完成会话的原因：Android 每次 GATT 写入发出一个长度前缀单元，协议栈无法投递超过 `MTU - 3` 字节，手机连第一条握手消息都提交不了。v0.3 分片路径在 MTU 23 下仍然可用，因为每个分片都是一次独立的小写入。

TX 截断发生在 profile 一侧：517 字节 MTU 给出 514 字节的通知窗口，但单个 ATT 属性值上限为 512 字节，因此 `pecs_ble_tx_pump()` 将分块截断到 `PECS_BLE_ATT_VALUE_MAX`（512）。截断测试对 600 字节帧断言精确的通知序列 `[2, 512, 88]`。

早期的 iOS 构建把写入窗口计算为 `min(max(mtu, 20), 512) - 3`，在 MTU 517 时报 509 字节；固件契约始终是 512。iOS 特性分支改为 `min(mtu - 3, 512)`，报 512，与表中一致。

## 凭证方言

两种已发布手机写入 `0005` Auth 特征的方式不同，而这个差异是实质性的：

- **Android** 将完整的二进制 PC 凭证——97 字节头部加 64 字节签名，含标签共 193 字节——在偏移 0 处**单次**写入。固件上限为 `PECS_CRED_MAX_SIZE`（193 字节），在 MTU 247 与 517 下生效。Android 特性分支 `7287f9702` 正是这样单次写入，并在客户端侧拒绝分片（代码已验证）。
- **已发布的 iOS 客户端**（`master` `7e8ce37`）写入其规范化 14 键 JSON Grant（13 个正文字段加签名），约 645 字节，按 `min(mtu, 512) - 3` 字节**分片**写入——MTU 247 时每片 244 字节，MTU 517 时每片 509 字节，每片都是对同一特征的独立偏移 0 写入。特性分支 `6bd192f7f` 改为单次写入二进制 PC 凭证（`sendGrant(credential:)`），并仅把 APPLIED 视为成功；该分支未发布、未上板。

当前固件只接受二进制形式。因此套件把已发布 iOS 通道断言为拒绝：超过 193 字节上限的分片被直接拒绝，放得下的分片进入邮箱后二进制解码失败，Auth 状态回读为 `FAILED` 且原因非零，设备**不**发出任何 D2D 帧作为回应。这是一个 `hardware_pending` 已知缺口而非通过通道：在该二进制凭证版 iOS 构建发布并上板运行之前，iOS 配网通道保持开放。

## CRL 通道

两种 CRL 形态都写入 `0006` 特征，且只有通过 profile 自身的检查后才到达应用：

- **旧式整条写入**：首字节 `'P'`，56 字节头部、每条目 40 字节、64 字节签名——零条目 120 字节，16 条目上限 760 字节。它必须装进一次 ATT 写入（因此有 MTU ≥ 123 一行）；Android 客户端在客户端侧拒绝超过 512 字节的列表，并只在当前写入窗口放得下时发送整条形态；iOS 特性分支在其 `min(mtu-3,512)` 窗口下同样处理。应用通过 `popopx_crl_store()` 应用它，该函数强制纪元严格单调递增。
- **v0.3 分片**：`BEGIN` 携带声明的长度、纪元与 SHA-256 摘要（38 字节载荷，写入窗口不足时按顺序拆成多片），`CHUNK` 携带序号与偏移，`COMPLETE` 提交。重组器在秩序、边界与摘要全部吻合之前不会把任何东西送进邮箱。分片在矩阵中的每一档 MTU 都可用，并以 760 字节、16 条目的列表验证，其纪元（4）严格新于旧式列表的纪元（3）。

分片协议在本套件落地时是**目标客户端方言**：当时没有已发布客户端发送分片。现在两个特性分支都实现了精确的 B/K/E 布局——Android `7287f9702` 与 iOS `6bd192f7f`——其分片序列对本 SDK 逐字节再生成一致，但在板卡运行验证之前，该通道仍属主机侧证据。

## 互操作向量语料库

Offer 语料未覆盖的四条线上通道由 `tests/interop/mobile-profile-v03/` 下的已提交一致性语料逐字节钉死：凭证 URI（`popopx://cred?v=1&c=`）、`0005` Auth 特征、`0006` CRL 特征（旧式整条写入与 v0.3 分片）以及 ATT 属性值 TX 截断。确定性生成器链接真实 `libpecs.a` 与共享 profile 头文件，以固定种子重建凭证与 CRL（RFC 8032，签名可复现），并在写出 `profile-vectors.json` 之前把每一条构造出的期望对核心做现场执行再断言；清单记录该文件的 SHA-256、嵌入提交与受信设备/签发者公钥。校验器将全部 42 个向量（16 正向、26 负向）经 `profile_probe` 回放，对比完整结果——终态与逐帧返回码、邮箱类型/长度/摘要、Auth `state | reason` 字节、通知尺寸与重组流摘要：Release 与 ASan/UBSan 构建下均为 **42 项检查、0 失败**。语料中的一切均为 `host_simulated`；没有任何向量是硬件结果。iOS 与 Android 通过把五个 probe 子命令实现到各自的 profile 移植层并对比同样字段来消费同一份语料。

## 会话恢复与 rekey

恢复套件固定了桥接依赖的行为，全部为主机模拟：

- 在任意握手阶段断链，桥接重新初始化句柄后都通过新会话恢复；
- 凭证在链路上被截断（设备 `WAIT_CRED`、手机凭证未送达）也以同样方式恢复；
- 八个快速连接/断开循环后，RX、TX、邮箱与 CRL 重组全部为空，对端槽位每次都是 `FREE`；
- 撞上 30 秒握手期限的设备槽位进入 `FAILED`，在重连复位之前丢弃新的入站握手，复位之后重新进入 `ACTIVE`——套件中的负向对照证明了未复位时的丢弃行为；
- 中断的 rekey 恢复后发布往返正常；
- 同一手机重复配对时，跨模拟重启（新上下文、同一持久存储）以 `POPOPX_ERR_REPLAY` 拒绝重放的 Offer，并接受新的挑战。

强制性的 30 秒期限在两种参考桥接中都已配置（`session_timeout_ms = 30000` 加单调毫秒时钟）；期限在握手有进展时会重新计时，失败测试在重新计时之后把时钟推进整整一个期限以强制进入 `FAILED` 状态。

恢复的客户端侧尚未在硬件上演练：Android 特性分支每次连接都建立新会话（代码已验证），iOS 特性分支的会话没有生产调用点，且两个客户端都不实现 v1.2 角色锁定的 rekey 发起——设备只应答手机发起的 rekey，因此从当前客户端无法发起重密钥。

## 硬件运行记录结构

`scripts/hardware-matrix.json` 携带 `sdk_tag: "v1.2.1"` 与
`verification_tier: "compile_and_host_simulated"`；其 `sdk_commit`
（`28366e4`）保持为 `generated/` 中记录的测量基线，并与官网页所断言的
`ci.measured_sdk_commit` 一致。发布提交由 `v1.2.1` 标签与 README 的
单一事实来源行钉死，而不是改写测量基线。

`evidence.hardware_runs` 是空列表，`hardware_run_template` 声明了第一条
真实 ESP32-S3 ↔ Android 运行必须填写的精确记录形状：`id`、`board`
（`esp32s3`、`stm32f407`、`stm32h563`、`nrf52840`、`rp2040`）、
`board_rev`、`client_platform`（`android`、`ios`）、`client_build`、
`sdk_commit`（7–40 位十六进制）、`mtu`（23、247 或 517）、
`session_flow`、`log_digest`（64 位十六进制）、`date`（`YYYY-MM-DD`）与
双语 `summary`。在该列表中出现已填写的记录之前，每块板卡与每条通道都
保持 `compile_verified`、`host_simulated` 或 `hardware_pending`；
`scripts/export_web_manifest.py` 会拒绝在 `hardware_runs` 为空时声称
`verification_tier: "hardware_verified"` 的清单。

## 已知缺口

- **当前固件拒绝已发布 iOS 的配网。** 已发布应用的 JSON Grant 与 JSON CRL 无法通过二进制解码器；Auth 状态报告 `FAILED` 且不应用任何内容。特性分支 `6bd192f7f` 改发二进制形态；在该构建发布并上板之前，通道保持 `hardware_pending`。
- **已发布 iOS 构建拒绝固件 URI。** 固件下发 `popopx://pair?v=1&d=`（内含 121 字节 `0xB8` Offer）；已发布应用的解析器只接受自家 `pk`/`n` 查询参数形态并以 `offerInvalid` 失败。特性分支 `6d97c67e2` 现已接受固件形态并校验内嵌 Offer（源码已验证），但没有板卡运行，iOS 的 Offer 通道仍为 `hardware_pending`。
- **已发布 Android 构建在 `0004` 上期待裸 Offer。** 特征携带的是 URI 文本，已发布读取要求恰好 121 字节。特性分支 `23003e3b1` 将特征值按 URI 处理并经 `popopxPecsOfferValidate` 校验内嵌 Offer（代码已验证）；在板卡运行之前该通道仍属主机侧证据。
- **iOS 实时 UI 不驱动 D2D 会话。** 特性分支的 Noise 实现没有生产调用点；UI 仍走 JSON 控制路径。会话与 D2D 通道由目标方言证明。
- **没有客户端发起 v1.2 rekey。** 角色锁定 rekey 已在核心中实现并测试（`popopx_session_rekey_*`）；设备只应答、从不发起，而现有两个客户端都不发起。
- **MTU 23 的手机用已发布客户端无法建立会话。** 首个握手指令装不进 ATT 写入窗口；套件断言这一拒绝。
- **MTU 517 请求 514 字节窗口，但 ATT 属性值上限为 512。** profile 会截断 TX 分块；客户端必须同样截断其写入窗口。早期 iOS 构建在 MTU 517 报 509 字节；特性分支的 `min(mtu-3,512)` 报 512。
- **固件适配器只有编译证明。** NimBLE 与 Zephyr 桥接由各自 CI 作业（「Mobile profile compile proof」）构建，STM32 互操作角色由「Interop compile proof (role A)」构建；其射频行为等待硬件运行。
- **尚无任何硬件运行。** `evidence.hardware_runs` 有意保持为空；加入一次运行是板卡或通道离开 `hardware_pending` 的唯一方式。

## 证据索引

- 主机套件：`tests/test_interop.c`（456 项检查、0 失败）与 `tests/test_ble_profile.c`（265 项检查、0 失败），在 Release 与 ASan/UBSan 的 `ctest --output-on-failure` 运行中均通过。
- 互操作向量语料：`tests/interop/mobile-profile-v03/`（42 项检查、0 失败）——生成器对核心现场断言每条期望，校验器在 Release 与 ASan/UBSan 构建下经 `profile_probe` 回放全部向量。
- 客户端证据（2026-12-07 审计）：Android `feat/android-parity` @ `7287f9702`——桌面测试 1300 个用例、0 失败、0 错误、5 忽略；嵌入式包子集 88 个用例全绿；负向 CRL 测试 56 项检查全部通过（链接真实 `libpecs.a`，普通与 ASan/UBSan 构建）；提交的互操作向量 7 向量 / 91 帧逐字节再生成一致。iOS `feat/ios-dev` @ `6bd192f7f`——96 个夹具全部校验通过并对本 SDK 逐字节再生成一致；Swift 单元套件计数（53 定向 / 346 全量 / 485 mesh）记录在 iOS 仓的审计报告中，本页未重跑。
- 客户端基线同步（2026-12-08）：iOS `feat/ios-dev` @ `6d97c67e2` 新增固件 Offer URI 解析（源码已验证；374 个单元测试、0 失败据 iOS 轮报告，本页未重跑）；Android `feat/android-parity` @ `23003e3b1` 新增凭证 URI 管线、Offer 向量闭环与 512 字节 MTU 门，由桌面测试覆盖（据 Android 轮报告）。两个客户端均无板卡运行；所有硬件行保持不变。
- 跨平台对账：`docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`（在飞、尚未提交到本分支）载有逐项矩阵、证据词汇映射与五项最终状态。
- 结构化账本：`scripts/hardware-matrix.json`，逐字节导出到 `generated/hardware-matrix.json` 并嵌入 `generated/web-manifest.json`；导出闸门在证据路径缺失、层级未知、通道缺项或 CI 步骤名已不存在于 `.github/workflows/ci.yml` 时失败。
- 账本引用的既往 CI 运行：`49493730863`（`2258b42`，v1.2.1 发布提交——六个作业全绿、零失败/跳过步骤）、`48679969081`（`72a915d`，关闭 Round I 的 main 合并——六个作业全绿、零失败/跳过步骤）、`47814835219`（`d3d5c78`，即引入本页的提交——六个作业全绿、零失败/跳过步骤）、`47808177683`（`efa2aa9`）、`47800671776`（`bd1390c`）、`47721702352`（`28366e4`）——六大架构 CI 与 BLE 编译证明全绿。
- 硬件流程：[硬件联调](hardware-bringup.md) 带领两种设备家族从全新检出走到手机实时链路。

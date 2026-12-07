# 互操作证据：四种手机/板卡组合

本页记录四种手机/板卡互操作组合——**ESP32-S3 ↔ Android**、**nRF52840 ↔ Android**、**ESP32-S3 ↔ iOS** 与 **nRF52840 ↔ iOS**——各自已被证明到哪一层级、还有哪些未闭环。协议行为的规范定义仍在 [Mobile Profile](mobile-profile.md)；本页是证据账本。其机器可读副本为 `scripts/hardware-matrix.json`，由 `scripts/export_web_manifest.py` 导出到 `generated/hardware-matrix.json` 并嵌入 `generated/web-manifest.json`，因此官网无法引用账本中不存在的事实。

> **状态说明（诚实）：** 四种组合目前都只有主机侧证明（`host_simulated`）。尚无任何组合在真实硬件上运行：SSOT 中的 `evidence.hardware_runs` 是空列表，每块板卡都是 `compile_verified` 加一行 `on_device: hardware_pending`，补齐这一缺口的流程见 [硬件联调](hardware-bringup.md)。iOS 配网通道断言的是**当前客户端方言被拒**，标记为 `hardware_pending`，绝不伪装成通过。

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
| ESP32-S3 ↔ iOS | `host_simulated` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |
| nRF52840 ↔ iOS | `host_simulated` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |

两种设备家族运行完全相同的 profile 核心；组合之间的差异只在手机方言。iOS 的会话与 D2D 行由**目标协议方言**（二进制凭证、标准 Noise 会话）证明，因为已发布的 iOS 客户端还没有 D2D 会话实现——本表记录的是固件接受什么，客户端侧工作列在「已知缺口」。Offer 通道按两种客户端的方式解码 121 字节、魔数 `0xB8` 的 Offer 并校验其自签名。

## MTU 矩阵

套件在 ATT MTU **23、247 与 517** 三档下运行每一种组合。诚实的结果并不是「处处全绿」——已发布客户端的写入窗口决定了什么可达：

| MTU | 会话 / D2D | Android 凭证（193 B） | 旧式 CRL（120 B） | v0.3 分片（760 B） | TX 分块 |
|-----|------------|-----------------------|-------------------|--------------------|---------|
| 23 | 拒绝：首个握手指令超过单次 ATT 写入，`popopx_connect` 返回 `POPOPX_ERR_STATE` 且槽位进入 FAILED | 拒绝：需要 196 字节窗口 | 拒绝：需要 123 字节窗口 | 可用：BEGIN 切成 17/17/4，CHUNK 载荷 14 | 20 |
| 247 | 可用 | 可用 | 可用 | 可用 | 244 |
| 517 | 可用 | 可用 | 可用 | 可用 | 512（由 514 截断） |

MTU 23 这一行就是套件断言 `ph_refused > 0` 而不期待完成会话的原因：Android 每次 GATT 写入发出一个长度前缀单元，协议栈无法投递超过 `MTU - 3` 字节，手机连第一条握手消息都提交不了。v0.3 分片路径在 MTU 23 下仍然可用，因为每个分片都是一次独立的小写入。

TX 截断发生在 profile 一侧：517 字节 MTU 给出 514 字节的通知窗口，但单个 ATT 属性值上限为 512 字节，因此 `pecs_ble_tx_pump()` 将分块截断到 `PECS_BLE_ATT_VALUE_MAX`（512）。截断测试对 600 字节帧断言精确的通知序列 `[2, 512, 88]`。

## 凭证方言

两种已发布手机写入 `0005` Auth 特征的方式不同，而这个差异是实质性的：

- **Android** 将完整的二进制 PC 凭证——97 字节头部加 64 字节签名，含标签共 193 字节——在偏移 0 处**单次**写入。固件上限为 `PECS_CRED_MAX_SIZE`（193 字节），在 MTU 247 与 517 下生效。
- **iOS** 写入其规范化 14 键 JSON Grant（13 个正文字段加签名），约 645 字节，按 `min(mtu, 512) - 3` 字节**分片**写入——MTU 247 时每片 244 字节，MTU 517 时每片 509 字节，每片都是对同一特征的独立偏移 0 写入。

当前固件只接受二进制形式。因此套件把 iOS 通道断言为拒绝：超过 193 字节上限的分片被直接拒绝，放得下的分片进入邮箱后二进制解码失败，Auth 状态回读为 `FAILED` 且原因非零，设备**不**发出任何 D2D 帧作为回应。这是一个 `hardware_pending` 已知缺口而非通过通道：iOS 应用必须改用二进制 PC 凭证（并停止期待 JSON 回执）之后配网才可能成功。

## CRL 通道

两种 CRL 形态都写入 `0006` 特征，且只有通过 profile 自身的检查后才到达应用：

- **旧式整条写入**：首字节 `'P'`，56 字节头部、每条目 40 字节、64 字节签名——零条目 120 字节，16 条目上限 760 字节。它必须装进一次 ATT 写入（因此有 MTU ≥ 123 一行）；Android 客户端还会在客户端侧拒绝超过 512 字节的列表。应用通过 `popopx_crl_store()` 应用它，该函数强制纪元严格单调递增。
- **v0.3 分片**：`BEGIN` 携带声明的长度、纪元与 SHA-256 摘要（38 字节载荷，写入窗口不足时按顺序拆成多片），`CHUNK` 携带序号与偏移，`COMPLETE` 提交。重组器在秩序、边界与摘要全部吻合之前不会把任何东西送进邮箱。分片在矩阵中的每一档 MTU 都可用，并以 760 字节、16 条目的列表验证，其纪元（4）严格新于旧式列表的纪元（3）。

分片协议是**目标客户端方言**：尚无已发布客户端发送分片，因此该通道按 profile 规范证明固件侧，测试套件也如实如此标注。

## 会话恢复与 rekey

恢复套件固定了桥接依赖的行为，全部为主机模拟：

- 在任意握手阶段断链，桥接重新初始化句柄后都通过新会话恢复；
- 凭证在链路上被截断（设备 `WAIT_CRED`、手机凭证未送达）也以同样方式恢复；
- 八个快速连接/断开循环后，RX、TX、邮箱与 CRL 重组全部为空，对端槽位每次都是 `FREE`；
- 撞上 30 秒握手期限的设备槽位进入 `FAILED`，在重连复位之前丢弃新的入站握手，复位之后重新进入 `ACTIVE`——套件中的负向对照证明了未复位时的丢弃行为；
- 中断的 rekey 恢复后发布往返正常；
- 同一手机重复配对时，跨模拟重启（新上下文、同一持久存储）以 `POPOPX_ERR_REPLAY` 拒绝重放的 Offer，并接受新的挑战。

强制性的 30 秒期限在两种参考桥接中都已配置（`session_timeout_ms = 30000` 加单调毫秒时钟）；期限在握手有进展时会重新计时，失败测试在重新计时之后把时钟推进整整一个期限以强制进入 `FAILED` 状态。

## 已知缺口

- **当前固件拒绝 iOS 配网。** JSON Grant 与 JSON CRL 方言无法通过二进制解码器；Auth 状态报告 `FAILED` 且不应用任何内容。在 iOS 客户端改发二进制凭证之前，账本保持 `hardware_pending`。
- **iOS 尚无 D2D 会话实现。** 会话与 D2D 通道由目标方言证明；iOS 应用的 Noise 会话落地后将对其重跑。
- **MTU 23 的手机用已发布客户端无法建立会话。** 首个握手指令装不进 ATT 写入窗口；套件断言这一拒绝。
- **MTU 517 请求 514 字节窗口，但 ATT 属性值上限为 512。** profile 会截断 TX 分块；客户端必须同样截断其写入窗口。
- **固件适配器只有编译证明。** NimBLE 与 Zephyr 桥接由各自 CI 作业（「Mobile profile compile proof」）构建，STM32 互操作角色由「Interop compile proof (role A)」构建；其射频行为等待硬件运行。
- **尚无任何硬件运行。** `evidence.hardware_runs` 有意保持为空；加入一次运行是板卡或通道离开 `hardware_pending` 的唯一方式。

## 证据索引

- 主机套件：`tests/test_interop.c`（456 项检查、0 失败）与 `tests/test_ble_profile.c`（265 项检查、0 失败），在 Release 与 ASan/UBSan 的 `ctest --output-on-failure` 运行中均通过。
- 结构化账本：`scripts/hardware-matrix.json`，逐字节导出到 `generated/hardware-matrix.json` 并嵌入 `generated/web-manifest.json`；导出闸门在证据路径缺失、层级未知、通道缺项或 CI 步骤名已不存在于 `.github/workflows/ci.yml` 时失败。
- 账本引用的既往 CI 运行：`47808177683`（`efa2aa9`）、`47800671776`（`bd1390c`）、`47721702352`（`28366e4`）——六大架构 CI 与 BLE 编译证明全绿。首次执行本套件的运行，是引入本页的那个提交对应的 CI 运行。
- 硬件流程：[硬件联调](hardware-bringup.md) 带领两种设备家族从全新检出走到手机实时链路。

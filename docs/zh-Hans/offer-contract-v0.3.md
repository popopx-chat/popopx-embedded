# Offer 合同 v0.3（移动端配置）

本页是 Mobile Profile v0.3 的规范性 Offer 合同。下文每条规则都取自生产
核心（`core/pairing.c`、`include/popopx/pecs_pairing.h`）与参考 BLE
适配器（`examples/esp32/main/app_ble_mobile.c`、
`examples/zephyr_nrf52/src/app_ble_mobile.c`），并由
`tests/interop/offer/` 的可执行语料钉死。若本页与代码不一致，以代码为
准，本页计为缺陷。

## A. 范围与规范来源

Offer 是配对握手的引导对象：一条短时有效、自签名的记录，携带设备公钥与
一次性 nonce。设备以两种字节一致的方式提供它：BLE Offer 特征
`5ec50004` 上的 UTF-8 文本，以及控制台打印的二维码文本。规范来源按优先
级为：

1. `core/pairing.c` —— 生成、解析、签名与绑定实现。
2. `include/popopx/pecs_pairing.h` —— 常量与结构布局。
3. `tests/interop/offer/offer-vectors.json` + `manifest.json` —— 每个
   客户端都必须通过的一致性语料（见 O）。

## B. 长度词汇

Offer 周围出现四个不同的数字；把它们混为一谈正是本合同要防止的历史客户
端缺陷。

| 名称 | 值 | 含义 |
|------|-----|------|
| Signed Offer 二进制 | 121 字节 | `PECS_PAIR_OFFER_LEN`：57 字节被签数据 + 64 字节签名。`popopx_pair_offer_create()` 写出。 |
| 规范 URI | 182 字节 | `PECS_PAIR_URI_PREFIX`（20）+ 121 字节二进制的不带填充 base64url（162）。这正是特征下发的字节，无终止符。 |
| GATT 值 | = URI 长度 | URI 文本的精确字节。没有 NUL、没有换行、没有填充。 |
| 生产方缓冲上界 | 288 字节 | `PECS_PAIR_URI_MAX`，固件的 URI 缓冲区。合规设备从不发出超过 182 字节；客户端必须对任何超过 288 字节的值不解析直接拒绝。 |

GATT 值**不是** 121 字节二进制，也**不是** JSON。在 `5ec50004` 上期待
121 字节的读取器对每一台真实设备都会失败。

## C. Wire 常量

```
PECS_PAIR_MAGIC        0xB8
PECS_PAIR_VERSION      1          （仅 URI 标记；从不序列化）
PECS_PAIR_NONCE_LEN    16
PECS_PAIR_SIGNED_LEN   57
PECS_PAIR_OFFER_LEN    121
PECS_PAIR_URI_MAX      288
PECS_PAIR_URI_PREFIX   "popopx://pair?v=1&d="
配对标签               "POPOPX-PECS-PAIR-v1"（补零到 32）
nonce 标签             "POPOPX-PECS-PAIR-NONCE-v1"（补零到 32）
```

## D. Signed Offer 二进制布局

全程小端。

| 偏移 | 大小 | 字段 |
|------|------|------|
| 0 | 1 | Magic `0xB8` |
| 1 | 32 | `peer_pub` —— 发起设备的 Ed25519 公钥 |
| 33 | 16 | `nonce` —— 一次性配对挑战 |
| 49 | 8 | `not_after` —— 带符号 int64 Unix 秒；`0` = 无过期 |
| 57 | 64 | `signature` —— 对 E 中 89 字节消息的 Ed25519 签名 |

没有序列化的版本字段，也没有算法字段。配置由 magic 字节、标签和 URI 的
`v=1` 标记共同标识；C 结构体的 `version` 成员从不传输。无法按上述布局精
确解码的记录即为非法——v0.3 没有保留字段、没有扩展空间、没有算法敏捷性。

## E. 签名域与验证

被签消息恰为 89 字节：

```
布局：    label[32] || payload[57]
label   = "POPOPX-PECS-PAIR-v1" 补零到 32 字节
payload = 二进制的 0..56 字节（magic、peer_pub、nonce、not_after）
```

`signature` 是 `peer_pub` 对该消息的确定性 Ed25519 签名。验证使用记录内
自带公钥（自签名）。签名覆盖包括 `not_after` 在内的每个字段，因此延长
offer 的过期时间必然破坏签名。

## F. 版本语义

`v=1` 是唯一被接受的 URI 版本。`v=0`、`v=2`、任何其他值或缺失 `v` 都会
在字面前缀比较处失败并被拒绝——v0.3 没有降级或协商。改变格式的后续配置
不得复用该前缀。

## G. Offer URI 语法

```
uri        = "popopx://pair?v=1&d=" payload
payload    = base64url-无填充(121 字节)              ; 恰为 162 字符
base64url  = ALPHA / DIGIT / "-" / "_"              ; 无 "="、无 "%"、无 "+"
```

以下规范性规则全部由 `popopx_pair_offer_from_uri()`
（`core/pairing.c:382`）执行：

1. scheme、host 与 query 是一个固定的字面前缀，按大小写敏感比较
   （`strncmp`）。`POPOPX://`、`popopx://device-pair`、`?d=...&v=1`、
   `v=2`、重复 `v` 或缺参数都在此以 `POPOPX_ERR_ARG` 失败。
2. payload 必须是 `A-Za-z0-9-_` 上不带填充的 base64url。`+`、`/`、`=`
   与 `%` 一律拒绝；从不做百分号解码，`+` 从不读作空格。
3. 长度模 4 余 1 的 payload 被拒绝（`POPOPX_ERR_ARG`）。
4. 解码长度必须恰为 121 字节。更短或更长均为 `POPOPX_ERR_CREDENTIAL`
   （会溢出 121 字节缓冲的更长 payload 为 `POPOPX_ERR_BUFFER`；界限检查
   先于字母表扫描）。
5. 第一个解码字节必须是 `0xB8`（`POPOPX_ERR_CREDENTIAL`）。
6. 签名必须验证通过（`POPOPX_ERR_CREDENTIAL`）。
7. 过期按 K 处理（`POPOPX_ERR_TIME`）。

## H. 规范形态

规范 URI 恰为 `popopx_pair_offer_uri()` 发出的字节：一个前缀、一段 162
字符 payload，别无其他。前导/尾随空白、UTF-8 BOM、零宽字符、尾随换行或
NUL、以及任何后缀均为非法，必须拒绝而非裁剪。客户端不得对输入做规范
化：验证在读取到的精确字节上运行。

## I. 验证流水线

客户端按如下顺序镜像核心流水线：

1. **成帧**（客户端侧，解析之前）：原始值长度、内嵌 NUL、尾随字节。
2. **解析**：字面前缀、base64url 语法与长度界限、解码长度 121。
3. **解码**：magic 字节与字段切片。
4. **签名**：用内嵌公钥做 Ed25519 验证。
5. **过期**：将 `not_after` 与当前设备时钟比较。
6. **身份绑定**（客户端侧）：记录的 `peer_pub` 必须是用户正在配对的设备
   的公钥（见 L）。

任何一步失败即终止流水线；后续步骤不得运行，且在第 6 步通过之前不得存
在配对状态、会话或存储写入。

## J. 错误分类

面向客户端的分类及其与核心返回码的映射：

| 客户端分类 | 核心 rc | 触发条件 |
|-----------|---------|----------|
| `OFFER_OK` | 0 | 接受 |
| `OFFER_URI_INVALID` | `POPOPX_ERR_ARG`（-1） | 前缀、字母表、模 4 余 1 |
| `OFFER_INPUT_TOO_LONG` | `POPOPX_ERR_BUFFER`（-5） | payload 解码超过 121 字节；值超过客户端界限 |
| `OFFER_PAYLOAD_INVALID` | `POPOPX_ERR_CREDENTIAL`（-12） | 解码长度 ≠ 121、magic 错误 |
| `OFFER_SIGNATURE_INVALID` | `POPOPX_ERR_CREDENTIAL`（-12） | Ed25519 验证失败 |
| `OFFER_EXPIRED` | `POPOPX_ERR_TIME`（-7） | `now > not_after` |
| `OFFER_IDENTITY_MISMATCH` | 0（客户端阶段） | 由并非所配设备的公钥签署 |
| `OFFER_VALUE_INVALID` | 不适用（客户端阶段） | 内嵌 NUL、尾随字节 |
| `OFFER_GATT_READ_FAILED` | 不适用（传输） | ATT 读取状态 ≠ 成功 |
| `OFFER_GATT_DISCONNECTED` | 不适用（传输） | 读取中途链路断开 |

两个分类共享 `POPOPX_ERR_CREDENTIAL`；客户端通过先检查 magic 再调用签名
验证来复现该区分，这正是核心自身的顺序。该分类表仅供人类阅读与日志：任
何分类都不得被当作授权依据。

## K. 过期语义

- `not_after == 0` 表示无过期；跳过比较。
- 过期仅在严格 `now > not_after` 时触发。`now == not_after` 仍有效——边
  界在接受侧闭合。
- `now_s == 0` 完全禁用检查（无时钟的宿主机路径）；手机总有时钟，必须
  传入当前时间。
- `not_after` 是被签材料；被修改的值在查询过期前即已签名失败（除非攻击
  者重新签名，而那需要设备私钥，也就是另一台设备身份）。

## L. 身份绑定与信任模型

Offer 按设计自签名且公开（它以二维码形式打印）。自签名证明的是持有将运行
后续 Noise 握手的私钥；它本身不授权任何事——对 Authorization 与 CRL 的
所有写入始终受会话与固化 authority 门控。绑定摘要为：

```
pairing_id  = SHA-256( label32 || payload[57] )      ; 即被签消息
nonce_hash  = SHA-256( "POPOPX-PECS-PAIR-NONCE-v1" 补零到 32 || nonce )
```

设备在采纳 offer 之前把 `(pairing_id, nonce_hash)` 持久写入 4 槽环形表
（`popopx_pairing_accept`），因此被录制的 offer 跨重启也会被拒绝。客户端
必须在每次配对尝试时从 `5ec50004` 重新获取 offer——固件在每次被接受的
连接上重新生成 nonce，而过期的已存 offer 可能被当作重放拒绝。

客户端身份规则：当平台对用户选中的外设持有设备身份（存储、绑定记录，或
用户正在显式配对的那个会话）时，`peer_pub` 必须等于该设备的公钥，否则
offer 为 `OFFER_IDENTITY_MISMATCH`。当不存在先前身份时，同一会话中的
Noise 握手完成绑定；没有用户的显式操作，offer 本身绝不创建配对上下文。

## M. GATT 特征契约（0004）

- UUID `5ec50004-706f-4f70-8a2b-706f706f7821`，属性：**仅 Read**（无
  notify、无 write）。
- 值是 B 的精确 UTF-8 URI 字节，无终止符。
- 身份/桥接尚未初始化时值可能为空（零长度）。空值是
  `OFFER_URI_INVALID`（“未就绪”），绝不是“用默认值重试”。
- 值在启动时以及每个被接受的连接上重新生成；因此每次连接呈现全新的
  nonce。
- 固件只接受一台手机连接；第二个连接在特征可读之前即被拒绝。
- 182 字节的值放不进默认 MTU（23）的一次读取。适配器是偏移感知的
  （Zephyr 提供 Read Blob）；客户端必须重组精确字节序列，并且只在最后
  一个分片之后进行验证。
- 该读取未经认证。读取返回的任何内容都不得让客户端状态超出准备配对 UI
  的范围。

## N. 重放防御与挑战绑定

设备侧：见 L。客户端侧：`pairing_id`/`nonce_hash` 是客户端可展示或记录
的规范绑定值（仅作分类用途，绝不是密钥材料）；客户端不得在一次配对尝试
之后继续缓存已解码的 offer，并且必须把设备侧的重放拒绝视为“重新获取
offer”，而不是传输错误。

## O. 一致性向量语料

`tests/interop/offer/` 随附可执行语料。共 47 条向量：8 条正、39 条负；
44 条通过 `offer_probe` 对生产核心执行，3 条是手机必须在不执行核心的情
况下复现的传输声明。每条向量携带输入层
（`GATT_CHARACTERISTIC_BYTES`、`URI_BYTES`、`SIGNED_OFFER_BYTES`）、显
式 `now_s`、逐阶段期望、预期的核心返回码；被接受的向量还携带预期的
`peer_pub`、`pairing_id` 与 `nonce_hash`。`manifest.json` 钉死向量文件的
SHA-256、嵌入提交与生成器版本。用
`tests/interop/offer/run_offer_vector_gen.sh` 重新生成；用
`tests/interop/offer/verify-offer-vectors.sh` 校验（消毒器构建加
`BUILD=build-san SANITIZE=1`）。客户端实现必须通过全部向量，
`OFFER_CLIENT_IMPLEMENTATION_ALLOWED = YES` 才能成立。

本 Offer 语料与 `tests/interop/mobile-profile-v03/` 的 42 条 Mobile
Profile v0.3 通道向量语料（16 条正、26 条负；凭证 URI、Auth、CRL、MTU
上限）是两套独立数据：47 与 42 两个计数描述不同的语料，不可互换。

## P. 客户端实现契约（Android / iOS）

1. 每次尝试读取一次 `5ec50004`；保留精确字节；在任何解析之前拒绝空值、
   内嵌 NUL、NUL 之后的尾随字节、或长度 > 288。
2. 绝不裁剪或规范化；验证在读取到的字节上运行。
3. 在调用方的协程/actor 上解析与验证，绝不在 GATT 回调内；完整流水线通
   过之前不得有授权、会话或存储动作。
4. 复现 J 的错误分类；日志只记录分类与字节数——绝不记录 `d` payload、
   密钥材料或完整 URI。
5. 用平台时钟执行过期规则；不得把 `not_after == 0` 重新判定为过期。
6. 在打开配对面板之前执行 L 的身份规则。
7. 每次尝试重新获取（N）；不得跨尝试持久化 offer。

## Q. 安全考量

Offer 不携带秘密：按公开数据处理。配对的安全性依赖：(a) Ed25519 自签名
证明设备私钥占有；(b) 设备端一次性 nonce 环形表；(c) 随后由固化
authority 锚定的凭证流程。诊断日志可以记录错误分类、字节数与绑定摘要作
为分类值；绝不记录原始 offer、`d` payload 或派生密钥材料。

## R. 范围之外与残留项

本合同不覆盖：凭证 URI（`popopx://cred?v=1&c=`）、Noise 会话 wire 格式、
Authorization/CRL 特征语义、以及硬件资格验证。本配置尚无任何客户端/板卡
组合在硬件上验证；`hardware_runs` 保持为空，任何 HOST_SIMULATED 结果都
不得报告为 HARDWARE_VERIFIED。向量语料证明核心的协议一致性并为客户端提
供通过/失败判据；它不证明任何射频行为。

## S. 状态

- 合同来源：嵌入 `main` 上的 `core/pairing.c`（见审计报告的提交行）。
- 语料：47 条向量，在 Release 与 ASan 构建上全部通过；摘要与提交钉死在
  `tests/interop/offer/manifest.json`。
- 就绪门：`tests/interop/offer/check-offer-contract-ready.sh` 输出
  `OFFER_CONTRACT_READY`、`OFFER_VECTOR_CORPUS` 与
  `OFFER_CLIENT_IMPLEMENTATION_ALLOWED`。
- 审计：[Embedded Offer 合同审计](../reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md)。

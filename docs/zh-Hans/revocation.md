# 撤销

v1.1 新增发行方签名的撤销列表（CRL）：紧凑、单调递增的
`(subject, serial)` 列表，设备持久化保存，并在信任凭证之前检查。

## CRL 线路格式

所有整数均为小端：

```
off     size  field
0       2     magic "PR"
2       1     version (1)
3       1     flags (0)
4       4     epoch (u32, strictly monotonic)
8       8     issued_at (i64 LE, unix seconds)
16      4     ttl_s (u32, 0 = no issuer expiry)
20      4     count (u32, <= PECS_CRL_MAX_ENTRIES)
24      32    issuer Ed25519 public key
56      40n   entries: subject(32) || serial(u64 LE)
56+40n  64    Ed25519 signature over bytes [0, 56+40n)
```

发布者就是发行方本身 —— 列表锚定在与签发凭证相同的密钥上，设备只需已经
固化的那个信任锚。默认 `PECS_CRL_MAX_ENTRIES` = 16，最大列表为
`56 + 16 * 40 + 64 = 760` 字节（`PECS_CRL_MAX_SIZE`）。

**serial 为 0 的条目撤销该 subject 的所有序列号**：用于"整台设备封禁"，
而不只是单个授权。非零 serial 精确撤销一份凭证；凭证的 serial 由发行方
签发时决定，因此 serial 复用会削弱撤销精度 —— 请像 `popopx-provision`
与 `pecs_pair issue` 那样按 subject 保证 serial 唯一。

## 单调 epoch 与持久化

每份列表携带必须严格递增的 `epoch`。设备在固定存储键下持久化两个值：

| 键 | 内容 |
|----|------|
| `crl` | 原始签名列表 |
| `crl_epoch` | 已存列表的 epoch，4 字节小端 |

`popopx_crl_store()` 先校验列表，再读取已存 epoch，未增大者以
`POPOPX_ERR_VERSION` 拒绝 —— 重放的旧 CRL 无法让已撤销凭证复活。写入
顺序是先列表后 epoch；若 epoch 写入失败，会擦除刚写入的列表，避免两者
不一致，擦除本身失败则报告 `POPOPX_ERR_IO`。后端写入失败映射为
`POPOPX_ERR_IO`；`POPOPX_ERR_FULL` 原样保留。

`popopx_crl_load()` 在每次启动时读取 `crl` 并对着信任锚重新校验，并按
失败发生的位置分类：

| 已存状态 | `fail_closed == 0` | `fail_closed == 1` |
|----------|--------------------|--------------------|
| `crl` 不存在 | `POPOPX_OK`，`*valid = 0` | `POPOPX_ERR_NOTFOUND` |
| 后端读取 `crl` 失败 | `POPOPX_ERR_IO` | `POPOPX_ERR_IO` |
| 解码、信任锚或签名校验失败 | `POPOPX_OK`，`*valid = 0` | `POPOPX_ERR_CORRUPT` |
| 新鲜度违规（`ttl_s`、`max_age_s`） | `POPOPX_OK`，`*valid = 0` | `POPOPX_ERR_TIME` |

加载还会对照持久化的 epoch 键执行防回滚检查。已加载列表的 epoch 会与
`crl_epoch` 比较：

- epoch 键不存在表示 epoch 为 0；
- epoch 键畸形 —— 长度不是 4 字节，或后端返回 `POPOPX_ERR_BUFFER` ——
  在失败关闭下是 `POPOPX_ERR_CORRUPT`，失败开放下视为列表无效
  （`*valid = 0`）；
- 读取 epoch 键时后端失败，无论 `fail_closed` 如何都是 `POPOPX_ERR_IO`；
- 列表的 epoch 比已持久化的 epoch 更旧时，失败关闭下以
  `POPOPX_ERR_CORRUPT` 拒绝（失败开放下为无效列表）。

这正是对被恢复的 Flash 镜像的防护：`crl` 数据块被回滚到旧版本，而
`crl_epoch` 仍保持当前值，数据块就比计数器更旧，不再被信任。

存储的擦除契约在这里很关键：`erase()` 只在键此刻确实不存在时返回
`POPOPX_OK`，键本来就不存在时返回 `POPOPX_ERR_NOTFOUND`，调用方把两者
都视为成功；只有 `POPOPX_ERR_IO` 才算失败。`read()` 则区分
`POPOPX_ERR_NOTFOUND`、`POPOPX_ERR_BUFFER` 与 `POPOPX_ERR_IO`，使加载器
能分辨"从未写入"、"内容损坏"与"硬件错误"。

## 新鲜度策略（ttl 与 issued_at）

`popopx_crl_verify()` 接受 `now_s` 与 `max_age_s`：

- `now_s == 0` 完全禁用时间策略（面向没有 RTC 的设备）；信任锚与签名
  始终强制检查。
- `now_s < issued_at` 以 `POPOPX_ERR_TIME` 拒绝 —— 时钟落后于发行方的
  设备无法被喂入"未来"的列表。
- 非零 `ttl_s` 在 `now - issued_at > ttl_s` 后拒绝该列表。
- 非零 `max_age_s` 是**本地**陈旧度门限：设备拒绝比自身信任上限更旧的
  列表，与发行方 ttl 无关。它对应 `popopx_config` 的 `crl_max_age_s`；
  0 表示不设门限。

`popopx_crl_store()` 有意传入 `max_age_s = 0`：接受列表入库不应依赖本地
时钟，但下一次启动的 `popopx_crl_load()` 会应用配置的门限。

## 启动加载：失败开放与失败关闭

当同时配置了存储适配器与信任锚时，`popopx_init()` 会按 `crl_max_age_s`、
配置的时间源与 `fail_closed` 加载 CRL：

| 情形 | `fail_closed == 0` | `fail_closed == 1` |
|------|--------------------|--------------------|
| 未存列表 | 初始化成功，`crl_valid = 0` | `POPOPX_ERR_NOTFOUND`，初始化失败 |
| 后端读取失败（`crl` 或 `crl_epoch`） | `POPOPX_ERR_IO`，初始化失败 | `POPOPX_ERR_IO`，初始化失败 |
| 列表无效（解码、信任锚或签名） | 初始化成功，`crl_valid = 0` | `POPOPX_ERR_CORRUPT`，初始化失败 |
| 列表陈旧，或 epoch 回滚/畸形 | 初始化成功，`crl_valid = 0` | `POPOPX_ERR_TIME` / `POPOPX_ERR_CORRUPT`，初始化失败 |
| 列表有效 | 初始化成功，`crl_valid = 1` | 同上 |
| 无存储或无信任锚 | 初始化成功 | `POPOPX_ERR_NOTFOUND`，初始化失败 |

失败开放是迁移期的默认：从未收到列表的设备继续工作。失败关闭是整队锁定
配置：没有有效列表就不启动。请按产品线选择 —— 门锁与仪表盘完全可以有
不同答案。

## 用 CRL 检查凭证

```c
popopx_crl crl;
int valid = 0;

popopx_crl_verify(&crl, buf, len, anchor, now_s, max_age_s);
if (popopx_crl_contains(&crl, &cred))
    /* revoked: refuse the credential */;
```

`popopx_crl_contains()` 以常数时间比较 subject，并识别 serial 0 通配。
它是纯谓词：不校验列表本身，所以请先校验（或使用 `popopx_init()`
加载的列表）。

## 与两层权限模型的交互

授权分为两层：凭证的能力位（第一层，经信任锚校验）与本地策略掩码过滤
（第二层，见[凭证](credentials.md)）。撤销与两层都正交：被撤销的凭证
无论能力位如何、策略如何都失败。因此对端凭证的推荐检查顺序是

1. `popopx_credential_verify()` —— 信任锚、签名、有效期窗口；
2. `popopx_crl_contains()` —— 未被撤销；
3. `popopx_credential_permits()` —— 所需能力位在本地策略下仍然成立。

高层句柄通过 `popopx_authorization_check()` 完成全部三步：闸门校验凭证、
对照已加载列表检查，然后句柄还要求凭证在 `policy_caps` 下允许
`PECS_CAP_MESSAGE`，槽位才会进入 ACTIVE。已加载的列表仍通过公开句柄的
`h.crl` / `h.crl_valid` 暴露，供应用层策略使用。列表分发（空中、配置时或
管理帧）属于应用工作。

## 交付状态

已交付：CRL 解码/编码、经 `popopx_signer` 的签名（授权种子可存放在安全
元件中）、信任锚与时间策略校验、常数时间包含检查，以及经存储适配器的
单调持久化。RAM 参考后端满足台架使用；生产持久化是
[安全存储](secure-storage.md)中描述的适配器契约。本仓库不含 CRL 传输或
分发的具体协议。

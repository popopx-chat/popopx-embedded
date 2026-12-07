# 凭证

凭证是紧凑的、固定布局的、发行方签名的授权：

```
off  size  field
0    2     magic "PC"
2    1     version (1)
3    1     flags (bit0 SELF_ISSUED)
4    2     capabilities (u16 LE)
6    2     reserved (0)
8    8     serial (u64 LE)
16   8     not_before (i64 LE, unix seconds)
24   8     not_after  (i64 LE, unix seconds, 0 = never)
32   32    issuer Ed25519 public key
64   32    subject Ed25519 public key
96   1     label length (0..32)
97   N     label (UTF-8)
97+N 64    Ed25519 signature over bytes [0, 97+N)
```

## 能力位

| 位 | 宏 | 含义 |
|----|----|------|
| 0 | `PECS_CAP_MESSAGE` | 收发加密消息 |
| 1 | `PECS_CAP_ROUTE` | 充当转发节点 |
| 2 | `PECS_CAP_RELAY` | 接受多跳流量 |
| 3 | `PECS_CAP_PAIR` | 签发配对凭证 |

## 签发

```c
popopx_credential cred;
memset(&cred, 0, sizeof(cred));
memcpy(cred.subject, subject_pub, 32);
cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
cred.serial = 42;
cred.not_before = 0;      /* RTC-less fleets */
cred.not_after = 0;       /* no expiry */
cred.label_len = 3;
memcpy(cred.label, "hub", 3);

uint8_t buf[PECS_CRED_MAX_SIZE];   /* 193 bytes */
size_t len;
popopx_credential_issue(&issuer_id, &cred, buf, sizeof(buf), &len);
```

`popopx_credential_issue()` 从签名身份填充 `issuer`，并对编码后的前缀
签名。线路格式最多 `PECS_CRED_MAX_SIZE` = 97 + 32 + 64 = 193 字节。

## 校验

```c
popopx_credential parsed;
int rc = popopx_credential_verify(&parsed, buf, len, anchor_pub, now_unix);
```

v1.1 的 `popopx_credential_verify()` 接收五个参数：解码、检查发行方是否
等于 `trust_anchor`、验证 Ed25519 签名与有效期窗口。锚点**必须**提供：
传 NULL 会被拒绝并返回 `POPOPX_ERR_ARG`，发行方不匹配返回
`POPOPX_ERR_CREDENTIAL`。v1.1 中锚定不是可选项，调用方不能再把信任
决策推迟。

## 委托

`popopx_credential_issue_delegated()` 基于父凭证签发子凭证，并在签发时
强制衰减：

- 签名者的公钥必须等于 `parent.subject`（否则
  `POPOPX_ERR_CREDENTIAL`）；
- `child.capabilities` 必须是父凭证能力的子集
  （`POPOPX_ERR_CREDENTIAL`）；
- 子凭证的有效期必须落在父凭证之内：`not_before` 不得更早，父凭证
  过期时子凭证必须同时过期（`POPOPX_ERR_TIME`）。

子凭证随后通过签名器 vtable 签名，与
`popopx_credential_issue_signed()` 完全一致，因此父凭证私钥可以留在
安全元件里（见[安全存储](secure-storage.md)）。子凭证就是一份普通凭证：
父凭证的签名不会随线路携带，因此只校验单份凭证的验证方必须要求子凭证的
发行方就是信任锚；多跳委托请改用 `popopx_credential_verify_chain()`
校验，并在授权时通过 `popopx_authorization_check_chain()` 执行。

## 委托链

`popopx_credential_verify_chain()` 在一次调用中按根在前的顺序走完整条链：

```c
#define PECS_CRED_MAX_CHAIN 4

int popopx_credential_verify_chain(popopx_credential *leaf,
                                   const uint8_t *const *chain,
                                   const size_t *chain_lens, size_t depth,
                                   const uint8_t trust_anchor[32],
                                   const popopx_time_info *time_info);
```

`chain[0]` 由信任锚签名，`chain[i]` 由 `chain[i-1].subject` 签名。
`depth` 必须位于 `[1, PECS_CRED_MAX_CHAIN]`，否则返回
`POPOPX_ERR_ARG`。每个链接先解码、再用父级公钥校验，随后在校验时重新
检查衰减 —— 签发时的约束不会被当作既成事实：

- `PECS_CRED_FLAG_SELF_ISSUED` 凭证只在根（下标 0）被接受，链中更深的
  位置一律拒绝（`POPOPX_ERR_CREDENTIAL`）；
- 子凭证能力必须是父凭证能力的子集（`POPOPX_ERR_CREDENTIAL`）；
- `child.not_before >= parent.not_before`；父凭证有期限时，子凭证的期限
  不得更晚（`POPOPX_ERR_TIME`）。

`leaf` 可为 `NULL`，否则接收最终的凭证。

时间信任是显式声明的，而不是隐含推断。`popopx_time_info` 携带 `now_s`
与 `popopx_time_trust` 级别，`now_s` 仅在 `trust == POPOPX_TIME_WALL`
时有效。`POPOPX_TIME_UNTRUSTED`（或 `time_info` 为 `NULL`）时，任何携带
有效期窗口的链接都会以 `POPOPX_ERR_TIME` 被拒绝，而不是被悄悄延长；
`POPOPX_TIME_WALL` 下则按 `now_s` 强制执行窗口。

## 授权时的链闸门（v1.2.1）

`popopx_credential_verify_chain()` 证明链本身有效；它不查询撤销。高层
句柄通过 `popopx_authorization_check_chain()` 暴露完整的判定：

```c
int popopx_authorization_check_chain(popopx *h,
                                     const uint8_t *const *creds,
                                     const size_t *lens, size_t count,
                                     const uint8_t expected_subject[32]);
```

`creds[]` 是一条根在前、长度 1..`PECS_CRED_MAX_CHAIN` 的凭证链。闸门
用固化锚重跑链校验，以常数时间要求叶子主体等于 `expected_subject`，
并对每一节查询已加载的 CRL —— 吊销中间层密钥会让整条链被拒。与单凭证
闸门相同的时间信任规则适用，`cfg.fail_closed` 只约束 CRL 的可用性。
拒绝结果为 `POPOPX_ERR_CREDENTIAL`（校验、主体不匹配、撤销）、
`POPOPX_ERR_TIME`（带窗口的链节没有墙钟）或 `POPOPX_ERR_NOTFOUND`
（fail-closed 且没有有效列表），除 `POPOPX_ERR_ARG` 外的每次拒绝都会
让 `popopx_stats()` 的 `authz_denied` 加一。
`popopx_authorization_check()` 正是深度为 1 的特例，单凭证的行为保持
v1.2 不变。

## 两层权限模型

凭证上的能力位只是授权决策的一半。本地设备持有一份策略掩码
（`popopx_config.policy_caps`，`0` 表示全部拒绝），生效能力是两者的
交集：

```c
uint16_t effective = popopx_credential_effective_caps(&cred, policy_caps);
int ok = popopx_credential_permits(&cred, PECS_CAP_MESSAGE, policy_caps);
```

`popopx_credential_has_cap()` 只测试凭证层；
`popopx_credential_permits()` 仅在要求的每一位都通过本地掩码时返回 1。
高层句柄使用的正是第二层：只有当凭证在 `policy_caps` 下允许
`PECS_CAP_MESSAGE` 时，对端才能进入 `POPOPX_EVENT_PEER_UP`。

## 自签引导

当 `issuer == subject` 且置位 `PECS_CRED_FLAG_SELF_ISSUED` 时，凭证在
没有任何授权机构的情况下声明设备自身的能力。它适用于配对流程与台架
测试；并不会让设备获得他人的信任。在锚定校验下，自签凭证仅当发行方、
主体与信任锚是同一把公钥时才会被接受 —— 仅限首次启动引导，除此之外
没有别的含义。

## 生产签发

`popopx-provision` 是参考的配置站工具：

```sh
popopx-provision authority --out authority.seed          # 0600
popopx-provision issue --authority authority.seed \
    --device-pub <64-hex> --caps message,route \
    --not-before 1000 --not-after 2000 --serial 42 \
    --label field-unit --out device.pxcred
popopx-provision verify device.pxcred --authority <hex> --now 1500
```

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
安全元件里（见[安全存储](secure-storage.md)）。

委托凭证既可以按直接发行方单独校验，也可以按根在前的链校验：

```c
popopx_credential_ref chain[3] = {
    { root_buf, root_len }, { mid_buf, mid_len }, { leaf_buf, leaf_len }
};
popopx_credential leaf;
int rc = popopx_credential_verify_chain(&leaf, chain, 3, anchor_pub, now_unix);
```

`popopx_credential_verify_chain()` 先用与 `popopx_credential_verify()`
相同的规则校验 `chain[0]`，然后逐跳检查：下一份凭证必须由上一份的主体
签发（常数时间比较，否则 `POPOPX_ERR_CREDENTIAL`）、能力必须是子集
（否则 `POPOPX_ERR_CREDENTIAL`）、有效期必须落在父凭证之内（否则
`POPOPX_ERR_TIME`）。最后一份必须是叶子；成功时把解码后的叶子写入
`*leaf`。跳过、乱序或重放某一跳都会失败；衰减在校验时重新检查，因此即使
被委托方直接签名，也无法扩大根授予的权限。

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

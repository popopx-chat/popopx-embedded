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
int rc = popopx_credential_verify(&parsed, buf, len, now_unix);
```

`popopx_credential_verify()` 解码、检查 Ed25519 签名与有效期窗口。它
**不**判断发行方是否可信 —— 那是应用策略，通常用固化授权公钥配合
`popopx_ct_compare()` 完成。

## 自签引导

当 `issuer == subject` 且置位 `PECS_CRED_FLAG_SELF_ISSUED` 时，凭证在
没有任何授权机构的情况下声明设备自身的能力。它适用于配对流程与台架
测试；并不会让设备获得他人的信任。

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

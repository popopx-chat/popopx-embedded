# 产线配对

配对在设备出厂前为其注入身份材料与信任锚。参考的配置站工具是
`popopx-provision`。

## 角色

| 密钥 | 持有者 | 用途 |
|------|--------|------|
| 授权种子 | 仅配置站 | 签发凭证与 PXPR 配置包 |
| 设备种子 | 设备本身 | Ed25519 身份 / 会话静态密钥 |
| 中枢公钥 | 配置包消费方 | 设备允许对话的第一位对端 |
| OTA 发布方密钥 | 固件签名方；公钥固化在固件中 | OTA 信任锚 |

## PXPR 配置包

```
off  size  field
0    4     magic "PXPR"
4    2     format version (1, u16 LE)
6    2     reserved (0)
8    32    device Ed25519 public key
40   32    hub Ed25519 public key
72   2     credential length (u16 LE)
74   2     SSID length (u16 LE)
76   2     label length (u16 LE)
78   N     credential || ssid || label
78+N 64    authority Ed25519 signature over bytes [0, 78+N)
```

配置包刻意**不携带 Wi-Fi PSK**。签名不等于保密；Wi-Fi 秘密会在设备
证明其密钥持有权之后，通过加密会话另行下发。

## 工作流

```sh
# 1. one-time: create the authority (seed file is written mode 0600)
popopx-provision authority --out authority.seed

# 2. issue a credential for the device public key
popopx-provision issue --authority authority.seed \
    --device-pub <64-hex> --caps message,route \
    --not-before 0 --not-after 0 --serial 1 \
    --label home-hub --out device.pxcred

# 3. bundle credential + SSID + label, signed by the authority
popopx-provision bundle --authority authority.seed \
    --device-pub <64-hex> --hub-pub <64-hex> \
    --cred device.pxcred --ssid popopx-bench --label home-hub \
    --out device.pxprov

# 4. verify on the line (pins the authority, optional window check)
popopx-provision verify device.pxprov --authority <64-hex> --now 1750000000

# 5. inspect without secrets
popopx-provision show device.pxprov
```

只有当授权签名、凭证签名、issuer == authority 且 subject == 设备公钥
全部成立时，`verify` 才打印 `status: VALID` 并以 0 退出。窗口校验失败
会打印 `credential-window: INVALID` 并以 1 退出。

## 设备侧

- **ESP32**：配置站预烧 NVS 键 `seed`、`cred`、`issuer`；
  `app_identity_report_credential()` 在启动时解码、校验凭证并记录能力位。
- **STM32**：种子注入读保护的 Flash，由
  `popopx_identity_from_seed()` 恢复身份。

## 持久状态键（v1.2.1）

除身份与凭证外，v1.2.1 设备还拥有以下 `popopx_storage` 键：

| 键 | 写入方 | 内容 |
|----|--------|------|
| `pair` | `popopx_pair()`、`popopx_init()` | 本机凭证 |
| `pair_used` | `popopx_pairing_accept()` | 已消费挑战环（CRC 保护） |
| `crl_a`、`crl_b` | `popopx_crl_store()` | CRL 槽记录（16 字节头 + 列表） |
| `crl_commit` | `popopx_crl_store()` | 12 字节提交标记 |
| `crl`、`crl_epoch` | v1.1 固件 | 旧格式对，迁移时读取一次后擦除 |

配置站只预置 `pair`（或把配对留给首次启动）；其余都是设备自有状态。
因此恢复出厂设置必须考虑全部七个键：`popopx_crl_store_clear()` 覆盖
五个 CRL 键，`popopx_pair_used_reset()` 清空重放环。只删除 `pair` 会
留下一台仍拒绝重放 offer、仍执行旧撤销列表的设备 —— 当设备要改换
归属时，这恰恰可能是错的。

## 秘密处理

- 授权种子永远不离开配置站；条件允许时使用硬件密钥库。
- 配置包与凭证文件是公钥加签名 —— 可以安全传输。
- 授权种子丢失意味着要为每台设备重新配置信任。请像 CA 密钥一样备份它。

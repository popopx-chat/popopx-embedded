# 身份

PECS 身份是一个 32 字节 Ed25519 种子及其派生的公钥。不存在注册、CA 或
账号：**持有种子即拥有身份**。

```c
popopx_identity id;
popopx_identity_generate(&id);        /* 种子 + 公钥 */
popopx_identity_from_seed(&id, seed); /* 确定性恢复 */
popopx_identity_public(&id, pk32);    /* 公钥 */
popopx_node_id(id.pub);               /* u64 路由 id */
```

## 节点 id

`popopx_node_id()` 取 `SHA-256(public_key)` 的前 8 字节按小端解释。它是
路由表与 D2D 头部携带的值；不是秘密，碰撞由会话层的签名校验兜底。

## 密钥派生

- Ed25519 签名标量使用标准的 SHA-512 派生。
- Noise 静态密钥为 X25519：`popopx_identity_to_x25519()` 对
  `SHA-512(seed)[0..31]` 做 clamp，并以双有理映射转换 Ed25519 公钥。
- 两者派生自同一种子，因此会话静态密钥与 Ed25519 身份在密码学上绑定 ——
  握手后的绑定证明的是同一对密钥，而不是两对。

## 身份资格（Strategy 2）

所有来自外部的 Ed25519 公钥都是身份入口，
`popopx_ed25519_public_key_eligible()` 是判定其能否作为设备身份的唯一权威：

- 32 字节必须是规范编码（canonical），
- 能解码为曲线上的点，
- 不是单位元点，且
- 属于素数阶子群（`[L]P == identity`，先以 `[8]P != identity` 预筛）。

```c
popopx_ed25519_key_reason_t why;
int rc = popopx_ed25519_public_key_eligible(pk, 32, &why);
/* rc == POPOPX_OK        -> 合格
   rc == POPOPX_ERR_ARG   -> 指针/长度错误（why 为 INVALID_ARGUMENT / INVALID_LENGTH）
   rc == POPOPX_ERR_AUTH  -> 拒绝，why 指明失败的检查 */
```

该检查在**签名验证之前**运行，覆盖所有接受身份的入口：Offer 解码与配对接受、
凭证的签发者与主体、CRL 信任锚、D2D 来源通告、OTA 发布者、安全存储签名者、
会话连接对端、双向握手绑定，以及 `popopx_init()` 时的本地身份。小阶、单位元与
混合扭结（mixed-torsion）密钥可能携带数学上有效的签名；资格是独立的判定，
绝不因验签成功而被推定。该策略只改变校验规则，不是线格式变更。

## 持久化

| 平台 | 种子存放位置 |
|------|--------------|
| POSIX 主机 | 调用方自管的文件/密钥库（演示工具会显式打印） |
| ESP32 | NVS 命名空间 `pecs`、键 `seed`（生产环境请开启 NVS/Flash 加密） |
| STM32 | 读保护的 Flash 页或安全元件（由应用负责） |

产线流程由配置站注入种子，而不是让设备自己生成：
`popopx_identity_from_seed()` 会复现出相同的公钥与节点 id。

## 擦除

```c
popopx_identity_wipe(&id);   /* 尽力清零 */
```

所有长期秘密在不再需要时都应擦除。核心通过
`popopx_session_wipe()` 擦除临时会话状态。

## 种子不能做什么

- 它不授予能力 —— 那是凭证的职责。
- 它不是网络地址 —— 节点 id 是派生的，不是分配的。
- 它无法在不改变节点 id 的前提下轮换；请按设备的预期生命周期规划凭证。

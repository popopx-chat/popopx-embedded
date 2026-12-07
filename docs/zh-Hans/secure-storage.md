# 安全存储与硬件边界签名

v1.1 把密钥处理拆成两个适配器：把私钥留在硬件边界之后的**签名器**
（signer），以及保存重启后仍需存在状态（配对凭证、已消费的配对挑战、
撤销列表）的**存储**接口。v1.2.1 新增 identity-provider ABI，把 Noise
静态密钥也搬到同样的边界之后。

## popopx_signer vtable

```c
typedef struct popopx_signer {
    int (*pubkey)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    void *ctx;
} popopx_signer;
```

`pubkey()` 返回签名器持有的 32 字节 Ed25519 公钥；`sign()` 返回对 `msg`
的 64 字节 Ed25519 签名。两者成功时返回 `POPOPX_OK`。SDK 中所有签名
路径都接受 `const popopx_signer *`：凭证签发
（`popopx_credential_issue_signed()`、`popopx_credential_issue_delegated()`）、
配对（`popopx_pair_offer_create()`、`popopx_pair_respond()`）、CRL 签名
（`popopx_crl_sign()`）以及设备侧的 `popopx_pair()`。v1.0 的基于身份的
`popopx_credential_issue()` 仍然保留，供直接持有种子的工具使用。

## 硬件边界规则

种子永远不进入主机地址空间。硬件签名器（安全元件、TPM、MPU 隔离的
Flash，或 MCU 上受保护的分区）保存私钥并在内部完成签名；SDK 只看到公钥
和成品签名。凭证、CRL 与配对代码从不请求私钥 —— vtable 里根本没有能
返回它的方法。

两点诚实的提醒：

- **会话身份**仍是一个复制进 `popopx` 句柄的 `popopx_identity`
  （`popopx_init()` 复制 `cfg->identity`），因为 Noise 静态密钥由其种子
  派生。请用读保护 / MPU 保护这块内存，或在启动时从安全元件交付的种子
  派生。`popopx_deinit()` 会擦除句柄。
- 作为**设备自身**密钥使用的签名器，必须暴露与 `cfg->identity` 相同的
  公钥：配对 offer 与 `popopx_connect()` 中的凭证 subject 检查都会与
  `identity.pub` 比对，`popopx_init()` 现在会在启动时就把这层绑定
  卡住（见下文）。

签名器更适合守**授权方**密钥：设备群的发行方、手机侧的配对响应方、
CRL 签名方。

## 初始化时的签名器绑定

`popopx_config.signer` 非 NULL 时，`popopx_init()` 会调用它的 `pubkey()`
回调，并以常数时间把结果与 `identity.pub` 比较。不匹配时初始化以
`POPOPX_ERR_BINDING` 失败：该签名器不是设备声称的那把密钥，它签出的任何
内容都无法绑定到设备身份。`pubkey` 或 `sign` 回调为 NULL 的签名器以
`POPOPX_ERR_ARG` 拒绝；回调本身返回的错误原样透传。因此接错线的安全元件
会在启动时就失败，而不是产出 subject 错误的凭证。

## popopx_signer_software 参考后端

```c
popopx_signer signer;
popopx_signer_software(&signer, &identity);   /* identity 必须更长寿 */
```

`popopx_signer_software()` 用基于 `popopx_identity` 的 `pubkey`/`sign`
函数填充 vtable。它是主机工具与测试使用的后端。当
`popopx_config.signer` 为 `NULL` 时，`popopx` 句柄会内部构造一个，
因此把种子放在 RAM 的设备无需额外代码。

## popopx_signer_sign_checked

```c
int popopx_signer_sign_checked(const popopx_signer *signer, const void *msg,
                               size_t len, uint8_t sig[64]);
```

签名后立即用签名器**自己的**公钥验证。这会在畸形凭证或 CRL 发出之前
拒绝损坏或说谎的 HSM 适配器：对错误字节的签名返回
`POPOPX_ERR_CREDENTIAL`，硬件故障则透传 `POPOPX_ERR_CRYPTO`。SDK 的每条
签名路径都调用它，因此静默签错消息的适配器无法产出看似有效的产物。

## identity-provider ABI 2

`secure_storage.h` 冻结了一套 ABI，供要接管整个身份生命周期（认证度量
引用、片内密钥派生、由安全元件托管的身份轮换）的硬件使用 —— 其中也包括
Noise 握手所需的 X25519 静态密钥 Diffie-Hellman：

```c
#define POPOPX_IDENTITY_PROVIDER_ABI 2

typedef struct popopx_identity_provider {
    uint32_t abi_version;      /* must be POPOPX_IDENTITY_PROVIDER_ABI      */
    int (*public_key)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    /* X25519(static_scalar, peer_u), output must not be all-zero.
     * dh(ctx, out, {9}) must return the Montgomery public key matching the
     * static scalar, i.e. the same value the handshake transmits. */
    int (*dh)(void *ctx, uint8_t out[32],
              const uint8_t peer_x25519_pub[32]);
    void *ctx;
} popopx_identity_provider;
```

`dh` 预言机让边界变得完整：会话可以跑完整个 Noise 握手，而静态标量
始终不离开安全元件。`es`/`se` 步骤以对端的 X25519 公钥调用该回调；
会话初始化时则以基点 `{9}` 调用，取得与静态标量匹配的 Montgomery
公钥。全零输出以 `POPOPX_ERR_CRYPTO` 拒绝。

ABI 1（v1.2.0）只是头文件预留，核心从未调用，因此 v1.2.1 **整体替换**
布局而不是扩展它。为 ABI 1 写的适配器不会被悄悄误读：
`popopx_session_init_provider()` 与 `popopx_init()` 要求
`abi_version == 2`，否则返回 `POPOPX_ERR_ARG`。移植 ABI 1 适配器就是
把 `pubkey` 改名为 `public_key` 并补上 `dh` 钩子。

## provider 驱动的 Noise 会话

`popopx_session_init_provider(s, role, provider, eph_priv)` 针对 ABI 2
provider 运行握手。其 transcript 与 `popopx_session_init_ex()` 完全一致
—— 逐字节常量测试同时钉住两条路径：

- 初始化时由 `public_key()` 提供静态 Ed25519 公钥；身份证明经
  `provider->sign()` 签名后立即用该公钥复验，因此用另一把钥匙签名的
  provider 返回 `POPOPX_ERR_CREDENTIAL`，而不会发出对端验不过的证明。
- 静态 DH 步骤（`es`/`se`）调用 `provider->dh()`；回调出错或共享密钥
  全零会让会话锁定为 `FAILED` 并返回 `POPOPX_ERR_CRYPTO`。
- 种子与静态标量绝不复制进会话：provider 模式的状态里不存在调用方
  提供的临时标量之外的任何私钥材料。

配置 `popopx_config.identity_provider` 后，`popopx_init()` 会按校验
`cfg.signer` 的同样方式校验它：`abi_version` 不符、钩子为 NULL 或
`public_key()` 出错都会让初始化失败，且公钥必须与 `identity.pub` 常数
时间相等，否则以 `POPOPX_ERR_BINDING` 失败 —— provider 不能冒充设备
并未声明的身份。已激活的槽位随后改走
`popopx_session_init_provider()` 而不是种子路径。
`popopx_identity_provider_software()` 为 host 与测试用
`popopx_identity` 填充 ABI 2；identity 必须比 provider 更长寿。

## 接入 HSM 或安全元件

适配器就是一个三字段结构体。示意：

```c
typedef struct se_ctx {
    se_handle_t dev;          /* vendor handle, owns the private key */
} se_ctx;

static int se_pubkey(void *ctx, uint8_t ed_pub[32])
{
    se_ctx *se = (se_ctx *)ctx;

    /* read the public key from the element, or provision it once */
    return se_get_ed25519_pub(se->dev, ed_pub);
}

static int se_sign(void *ctx, const void *msg, size_t len, uint8_t sig[64])
{
    se_ctx *se = (se_ctx *)ctx;

    /* the seed stays inside the element; only the signature returns */
    return se_ed25519_sign(se->dev, msg, len, sig);
}

popopx_signer signer = { se_pubkey, se_sign, &se };
```

然后把 `&signer` 作为 `popopx_config.signer`，或作为
`popopx_credential_issue_signed()` / `popopx_crl_sign()` /
`popopx_pair_respond()` 的发行方参数传入。适配器拥有自己的上下文，
并必须比签名器的每次使用存活更久。请让厂商调用保持阻塞、且与调用 SDK
的线程相同；核心在签名前后不加锁。

## 存储适配器

存储接口持久化配对凭证与 CRL：

```c
typedef struct popopx_storage {
    int (*read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                size_t *len);       /* POPOPX_ERR_NOTFOUND if absent     */
    int (*write)(void *ctx, const char *key, const uint8_t *buf, size_t len);
    int (*erase)(void *ctx, const char *key);
    void *ctx;
} popopx_storage;
```

键是短字符串 `pair`（凭证）、`pair_used`（已消费挑战环）、
`crl_a`/`crl_b`（载荷槽）与 `crl_commit`（提交标记）；从 v1.1 升级的
设备在一次性迁移清除之前还会出现旧键 `crl` 与 `crl_epoch`。值最长
分别为 193 字节（凭证）、数百字节（环记录）与 776 字节（承载 760 字节
CRL 的槽记录）。`read()` 在 `cap` 不足时返回 `POPOPX_ERR_BUFFER`，
键不存在时返回 `POPOPX_ERR_NOTFOUND`；`erase()` 区分 `POPOPX_OK`
（键现已不存在）与 `POPOPX_ERR_NOTFOUND`（本就不存在）。写入与擦除
必须在返回前落盘持久：两槽 CRL 事务假定它观察为完成的每一步都能熬过
掉电。

`popopx_memstore` 是参考 RAM 后端：

```c
popopx_memstore store;
popopx_storage storage;

popopx_memstore_init(&store, &storage);   /* 8 slots x 1024 bytes */
```

8 个槽覆盖五个在用键（迁移挂起时再加两个旧键）并留有余量；内容在重启后
消失，适用于测试与台架。在真实硬件上请封装 NVS、读保护 Flash 分区或
加密键值存储。单键内的撕裂写由加载器校验的记录 magic/CRC 捕获，键与键
之间的中断则是[撤销](revocation.md)中记录的恢复情形，因此适配器不需要
跨键原子性 —— 只需保证返回成功即已持久。

## 硬件安全集成矩阵

硬件边界按层交付；每一行说明本仓库实际提供的内容：

| 层级 | 产物 | 本仓库内状态 |
|------|------|--------------|
| 接口定义 | `include/popopx/secure_storage.h` 中的 `popopx_signer`、`popopx_identity_provider`（ABI 2）与 `popopx_storage` | ABI 已冻结；由主机套件与 transcript 常量测试验证 |
| 软件参考实现 | `popopx_signer_software()`、`popopx_identity_provider_software()`、`popopx_memstore` | 已交付并由主机测试执行；种子位于 RAM，适用于主机、测试与台架 |
| 外部安全元件适配契约 | 实现上述 vtable 的厂商驱动、遵守前文持久性规则的 NVS/Flash 胶水层、`popopx_signer_sign_checked()` 自校验、初始化时的 `POPOPX_ERR_BINDING` 钉住 | 契约在此文档化；适配器是集成方代码 —— 驱动、NVS 胶水层与磨损均衡均不随仓库交付 |
| 实机验证状态 | CI 目标：ESP32-S3、STM32F407/H563、nRF52840、RP2040 | 仅软件路径：本仓库未验证任何安全元件或硬件密钥库。硬件集成必须由集成方自行验证；冻结的 transcript 常量是交叉核对手段 |

离线提醒：安全元件可以封装密钥并执行本地策略，但任何元件都无法在未
收到 CRL 的情况下得知远端撤销 —— 分发始终属于应用层工作（见
[安全](security.md)）。

## 交付内容

已交付：`popopx_signer` 接口、`popopx_signer_software()`、
`popopx_signer_sign_checked()`、ABI 2 `popopx_identity_provider` 接口
及其 `popopx_identity_provider_software()` 参考后端、provider 驱动的
会话（`popopx_session_init_provider()`）、`popopx_storage` 接口以及
`popopx_memstore` RAM 后端。

仅为适配器：所有硬件签名器、所有 identity provider 与所有持久化存储
后端。本仓库不含安全元件驱动、NVS 胶水层或 Flash 磨损均衡代码；这些
适配器需要你基于上述结构体自行实现。

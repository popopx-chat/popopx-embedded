# 安全存储与硬件边界签名

v1.1 把密钥处理拆成两个适配器：把私钥留在硬件边界之后的**签名器**
（signer），以及保存重启后仍需存在状态（配对凭证、撤销列表、CRL epoch）
的**存储**接口。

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
  `identity.pub` 比对。`popopx_init()` 会用常数时间比较强制这一点，
  不匹配时以 `POPOPX_ERR_BINDING` 失败。

签名器更适合守**授权方**密钥：设备群的发行方、手机侧的配对响应方、
CRL 签名方。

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

## 一并加载身份与签名器

从安全元件启动的设备需要从同一处取得密钥材料的两个部分。
`popopx_identity_provider` 把两个加载器成对绑定，避免二者漂移：

```c
typedef struct popopx_identity_provider {
    int (*load)(void *ctx, popopx_identity *identity);
    int (*signer)(void *ctx, popopx_signer *signer);
    void *ctx;
} popopx_identity_provider;

int popopx_identity_provider_load(const popopx_identity_provider *provider,
                                  popopx_identity *identity,
                                  popopx_signer *signer);
```

该辅助函数先把两者读入临时存储，调用签名器的 `pubkey()` 并在复制输出
之前用常数时间与 `identity.pub` 比较。不匹配返回 `POPOPX_ERR_BINDING`
且不触碰输出；回调或输出缺失返回 `POPOPX_ERR_ARG`。`popopx_init()` 对
`cfg->signer` 与 `cfg->identity` 执行同样的绑定检查，因此句柄无法以
一个身份示人却用另一个身份签名。

## 存储适配器

存储接口持久化配对凭证与 CRL：

```c
typedef struct popopx_storage {
    int (*read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                size_t *len);
    int (*write)(void *ctx, const char *key, const uint8_t *buf, size_t len);
    int (*erase)(void *ctx, const char *key);   /* 可为 NULL */
    void *ctx;
} popopx_storage;
```

键是短字符串 `pair`、`crl` 与 `crl_epoch`；值最长分别为 193 字节
（凭证）与 760 字节（CRL）。回调状态码是契约的一部分：

- `POPOPX_ERR_NOTFOUND` —— 键不存在；
- `POPOPX_ERR_CORRUPT` —— 键存在，但字节未通过完整性或长度检查；
- `POPOPX_ERR_IO` —— 后端本身故障（总线、Flash、权限）；
- `POPOPX_ERR_BUFFER` —— `cap` 不足。

CORRUPT 与 IO 不得与 NOTFOUND 混为一谈：SDK 对缺失、损坏与物理故障的
存储区别对待，`popopx_crl_load()` 只对前两者降级。写入必须足够持久且
原子，使掉电后只会留下旧值或新值：CRL epoch 协议假定已写入的列表与
epoch 不会互相矛盾。`erase()` 可以为 `NULL`；存在时返回 OK / NOTFOUND /
CORRUPT / IO，擦除损坏记录在键消失后返回 OK。

`popopx_memstore` 是参考 RAM 后端：

```c
popopx_memstore store;
popopx_storage storage;

popopx_memstore_init(&store, &storage);   /* 4 slots x 1024 bytes */
```

4 个槽覆盖三个键并留一个空位；内容在重启后消失，适用于测试与台架。
在真实硬件上请封装 NVS、读保护 Flash 分区或加密键值存储；让 `write()`
足够原子，使撕裂写不会把 `crl` 与错误的 `crl_epoch` 配成一对。

## 交付内容

已交付：`popopx_signer` 接口、`popopx_signer_software()`、
`popopx_signer_sign_checked()`、`popopx_storage` 接口以及
`popopx_memstore` RAM 后端。

仅为适配器：所有硬件签名器与所有持久化存储后端。本仓库不含安全元件
驱动、NVS 胶水层或 Flash 磨损均衡代码；这些适配器需要你基于上述两个
结构体自行实现。

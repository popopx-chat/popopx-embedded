# 会话

会话从零实现 `Noise_XX_25519_ChaChaPoly_SHA256`（revision 34）：
SHA-256/512、HMAC、HKDF、ChaCha20-Poly1305、X25519 与 Ed25519 全部位于
`core/`，以 RFC/FIPS 向量为锚。

## 握手

```
initiator                          responder
  -> m1 (e)
  <- m2 (e, ee, s, es, payload)
  -> m3 (s, se, payload)
  -> bind(ed_pub, sig)             <- bind(ed_pub, sig)
  <== transport records ==>
```

`popopx_session_write()` / `popopx_session_read()` 驱动状态机。只有在握手
完成后才可调用 `popopx_session_remote_identity()`。

## 身份绑定

XX 完成后，双方各自用 Ed25519 密钥对
`SHA-256(label || handshake_hash || identity_pubkey)` 签名
（97 字节绑定包：`0xb7 | ed_pub(32) | sig(64)`）。只有当证明与握手中
使用的静态密钥匹配时，会话才进入 ESTABLISHED。这阻止了攻击者用自己
的静态密钥完成 Noise 而导致密钥替换的攻击。

## 传输记录

```c
popopx_session_seal(&s, aad, aad_len, plaintext, pt_len,
                    ct, sizeof(ct), &ct_len);
popopx_session_open(&s, seq_hint, aad, aad_len, ct, ct_len,
                    pt, sizeof(pt), &pt_len);
```

- 显式 64 位序列号；接收方在释放明文之前强制执行 64 项滑动防重放窗口。
- AAD 是 TTL 字节置零的 34 字节 D2D 头部。路由字段因此得到认证，中继
  无法在不被发现的情况下改写它们。
- Nonce 由序列号派生，绝不重用。

## 内存与重密钥

- `popopx_session` 约 700 字节；每个对端分配一个。
- `popopx_session_wipe()` 清零密钥与头部状态。
- 对于长连接，可执行下文的在线重密钥流程，或在应用自选的阈值处重新握手；
  PECS 仍不强制自动重密钥定时器或记录数触发条件。

## 超时与进度滑动

`popopx_session_set_timeout(s, timeout_ms, now_ms)` 在
`now_ms + timeout_ms` 处设定握手/绑定截止时间；`0` 表示关闭。每次成功的
`popopx_session_write()` / `read()` 以及每次成功的 `seal()` / `open()` 都
标记进度，下一次 `popopx_session_tick(s, now_ms)` 会把截止时间滑到
`now_ms + timeout_ms` 而不是到期——持续产生有效步骤的对端永远不会在握手
中途被切断。

当未配置超时、会话已处于 FAILED、或对端证明已验证时，
`popopx_session_tick()` 返回 `POPOPX_OK`。停滞的会话会在到达截止时间后的
第一次 tick 被毒化并报告 `POPOPX_ERR_TIMEOUT`（-17）；该到期计入
`stats.timeouts`，同一会话不会重复触发。请从周期性上下文驱动 tick：配置
了 `cfg.session_timeout_ms` 时，高层 `popopx_poll()` 会为每个忙碌槽位执行
这一步。

## 毒化语义

`popopx_session_poison()` 把会话置为终态 FAILED：密钥调度、握手状态与
定时器全部擦除，之后的 `read` / `write` / `seal` / `open` 返回
`POPOPX_ERR_STATE`；该调用是幂等的——再次毒化只会重新擦除。统计计数器在
毒化后保留，并持续累计，直到会话被重新初始化。

会触发毒化的失败：

- 握手或身份证明返回的 `POPOPX_ERR_AUTH` 与 `POPOPX_ERR_BINDING`，以及
  `POPOPX_ERR_CRYPTO`（熵或 DH 失败）——对端或信道并非其所声称的身份；
- 到达或超过截止时间的 tick（`POPOPX_ERR_TIMEOUT`）；
- `popopx_session_open()` 中，在重密钥墓碑回退尝试之后仍未通过 AEAD 认证。

`POPOPX_ERR_REPLAY` **不会**毒化。重放在标签校验之前就被窗口拒绝，只会被
计数（`stats.replay_rejects`），因此被动重放者无法通过回放旧帧杀死健康
会话。毒化后的恢复方式是重新 `popopx_session_init()` 并握手；PECS 绝不
回退到未认证运行或更短的密钥。可用性权衡见[安全](security.md)。

## 重密钥流程

重密钥无需重新握手即可替换传输密钥。它锁定在 Noise 发起方角色，且一次
只运行一轮；所有盐记录都封装在*旧*传输密钥之下，因此这一交换由它即将
替换的密钥认证。新密钥以 `POPOPX-PECS-REKEY-v1` 为标签，由两个当前方向
密钥与两个盐共同派生。

1. 发起方：`popopx_session_rekey_seal_start()` 生成 salt_A 并用旧 tx 密钥
   封装。`*seq` 是调用方必须在外层帧中、*构建 AAD 之前*写入的头序列号。
2. 响应方：`popopx_session_rekey_respond()` 打开起始记录（序列号来自外层
   头部，经过防重放窗口），生成 salt_B，派生新密钥，并用旧 tx 密钥封装
   64 字节回复 `salt_B || SHA256(salt_A)`。回复的 AAD 必须在调用前由
   `popopx_session_next_tx_seq()` 构建——回复头部不能回显起始头部。此时
   尚未发生任何切换。
3. 响应方：仅在回复发送真正成功之后调用
   `popopx_session_rekey_commit()`。提交安装新密钥、把 tx 序列号重置为 0，
   并把旧 rx 密钥移入墓碑。
4. 发起方：`popopx_session_rekey_finish()` 解密回复，以常数时间比较
   `SHA256(salt_A)`，匹配后派生并安装相同的密钥。

失败处理：

- `popopx_session_rekey_abort()`（或任何失败的一轮）丢弃待定的盐与密钥；
  会话保持 ESTABLISHED 并使用旧密钥，不会被毒化。被中止的起始记录仍然
  消耗了一个 tx 序列号。
- 切换之后，旧 rx 密钥最多接受 `PECS_REKEY_TOMBSTONE_FRAMES`（16）个旧密钥
  滞留帧——即在对端看到切换之前已封装的那些帧。预算是每次切换一份，旧
  防重放窗口对这些帧保留，预算归零或第一条新密钥记录成功打开时旧密钥即被
  擦除。第 17 个旧密钥帧会以 `POPOPX_ERR_AUTH` 失败并毒化会话。
- 高层 `popopx_rekey()`（见 [API 参考](api.md)）通过 `POPOPX_CTRL_REKEY`
  帧驱动同一流程，并在后续 `popopx_poll()` 调用中完成；只有 ACTIVE 的
  发起方槽位会启动轮次。

统计计数器（`popopx_session_get_stats()`）：

| 字段 | 统计内容 |
|------|----------|
| `tx_frames` / `rx_frames` | 已封装 / 已成功打开的传输记录 |
| `replay_rejects` | 被防重放窗口拒绝的记录 |
| `auth_rejects` | AEAD 与身份证明失败 |
| `timeouts` | 截止时间到期 |
| `poisons` | 进入毒化状态的变迁 |
| `rekeys` | 完成的重密钥切换 |
| `rekey_stragglers` | 经墓碑接受的旧密钥帧 |

## 错误码

| 代码 | 含义 |
|------|------|
| `POPOPX_ERR_AUTH` | 标签或绑定签名校验失败 |
| `POPOPX_ERR_REPLAY` | 序列号落在防重放窗口之外 |
| `POPOPX_ERR_STATE` | 消息在当前状态下不合法 |
| `POPOPX_ERR_WAIT` | 需要等待对端输入才能继续 |
| `POPOPX_ERR_BINDING` | 证明与握手的静态密钥不匹配 |
| `POPOPX_ERR_TIMEOUT` | 握手/绑定截止时间到期（tick 会毒化） |

## 设备内自证

两个示例运行相同的回环：两个使用设备身份的本地上下文，m1..m3，绑定
交换，以及双向各一条封装记录。ESP32-S3 上位于
`main/session_demo.c`；STM32 上位于 `examples/stm32/main.c`。

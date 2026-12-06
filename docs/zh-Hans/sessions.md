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
- 对于长连接，建议在应用自选的记录数/字节数阈值处重新握手；PECS 不强制
  重密钥定时器。

## 错误码

| 代码 | 含义 |
|------|------|
| `POPOPX_ERR_AUTH` | 标签或绑定签名校验失败 |
| `POPOPX_ERR_REPLAY` | 序列号落在防重放窗口之外 |
| `POPOPX_ERR_STATE` | 消息在当前状态下不合法 |
| `POPOPX_ERR_WAIT` | 需要等待对端输入才能继续 |
| `POPOPX_ERR_BINDING` | 证明与握手的静态密钥不匹配 |

## 设备内自证

两个示例运行相同的回环：两个使用设备身份的本地上下文，m1..m3，绑定
交换，以及双向各一条封装记录。ESP32-S3 上位于
`main/session_demo.c`；STM32 上位于 `examples/stm32/main.c`。

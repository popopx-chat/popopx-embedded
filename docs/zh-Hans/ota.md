# 签名 OTA

OTA 镜像以固定的 **148 字节 PXFW 信封头部**开头，后接原始镜像。设备在
烧写过程中完成校验，之后才切换启动槽。

## 信封布局

| 偏移 | 大小 | 字段 |
|------|------|------|
| 0 | 4 | 魔数 `"PXFW"` |
| 4 | 2 | 格式版本（1，u16 LE） |
| 6 | 2 | 头部长度（148，u16 LE） |
| 8 | 4 | 镜像版本（u32 LE） |
| 12 | 4 | 标志：`0x1` MANDATORY，`0x2` ALLOW_DOWNGRADE |
| 16 | 4 | 镜像长度（u32 LE） |
| 20 | 32 | 镜像的 SHA-256 |
| 52 | 32 | 发布方 Ed25519 公钥 |
| 84 | 64 | Ed25519 签名 |

签名消息：`"POPOPX-PECS-OTA-v1"` 补零至 32 字节 || 头部字节 `[0, 84)`。

## 签名（产线侧）

```sh
popopx-ota-sign --seed publisher.seed --version 7 \
    --image firmware.bin --out firmware-7.pxfw
# publisher: <pub hex>
# image-sha256: <hex>
# envelope: firmware-7.pxfw (N bytes), verified
```

`--header` 还会写出裸的 148 字节头部（适用于传输层分开传送头部与镜像
的场景）。发布方种子永远不离开签名主机；设备只持有公钥。

## 设备侧校验

一次性校验：

```c
int rc = popopx_ota_verify(header, 148, image, image_len,
                           current_version, pinned_publisher);
```

流式校验，与烧写交织进行（参考 `examples/esp32/main/app_ota.c`）：

```c
popopx_ota_verifier v;
popopx_ota_begin(&v, header, 148, current_version, pinned_publisher);
while (off < image_len) {
    popopx_ota_update(&v, chunk, n);   /* hashes; ESP: esp_ota_write() */
    off += n;
}
popopx_ota_finish(&v);                 /* hash + signature */
```

`popopx_ota_begin()` 强制执行的策略：

1. 严格解析 148 字节头部；
2. `image_version > current_version`，除非置位 `ALLOW_DOWNGRADE`
   （`POPOPX_ERR_VERSION`）；
3. 信封中的发布方必须等于固化的发布方——对
   `popopx_ota_begin_multi()` 则是匹配固化集合中的任意一个
   （`POPOPX_ERR_AUTH`）。

`popopx_ota_finish()` 以常数时间比较流式 SHA-256 并验证签名。收尾阶段的
失败——流太短、哈希不匹配、签名不匹配——会擦除校验器并返回
`POPOPX_ERR_ERASED`（-16），即显式的"已擦除"指示；只有完全合法的信封才
返回 `POPOPX_OK`。校验器在每条路径上都会被擦除（见下文）。

## 多发布方固化与轮换

固件可以固化一组发布方公钥，而不是单个公钥：

```c
int popopx_ota_begin_multi(popopx_ota_verifier *v, const void *header_bytes,
                           size_t header_len, uint32_t current_version,
                           const uint8_t (*publishers)[32], uint8_t count);
int popopx_ota_verify_multi(const void *header_bytes, size_t header_len,
                            const void *image, size_t image_len,
                            uint32_t current_version,
                            const uint8_t (*publishers)[32], uint8_t count);
```

`count` 必须为 1..`PECS_OTA_MAX_PUBLISHERS`（4），`publishers` 指向相应
数量的 32 字节 Ed25519 公钥。信封内嵌的发布方公钥匹配*任意*一个固化公钥
（常数时间比较）即被接受；头部解析、`image_version` 策略、哈希与签名校验
均不变。`popopx_ota_begin()` / `popopx_ota_verify()` 是单公钥包装，为既有
固件保留。

这正是零停机签名方轮换的基础：

1. 先发布一个固化集合为 `{old, new}` 的版本；
2. 此后用新密钥签名发布——每个信封只携带一个发布方公钥，两个固化公钥
   任意顺序都可接受；
3. 当不再有设备只固化旧公钥时，发布 `{new}` 集合并退役旧种子。

只固化旧公钥的固件会以 `POPOPX_ERR_AUTH` 拒绝新密钥信封，因此轮换窗口
取决于最旧的受支持版本，而不是某个编译开关。

## 流式进度

```c
void popopx_ota_set_progress(popopx_ota_verifier *v, popopx_ota_progress_cb cb,
                             void *ctx);
typedef void (*popopx_ota_progress_cb)(void *ctx, uint32_t done,
                                       uint32_t total);
```

在 `begin` 与 `finish` 之间挂接回调。每次*被接受*的 `popopx_ota_update()`
之后回调都会以当前累计字节数触发一次；`finish` 校验通过时再以
`(image_len, image_len)` 触发一次——这次最终回调发生在校验器被擦除之前。
被拒绝的更新（`POPOPX_ERR_BUFFER`、`POPOPX_ERR_STATE`）不会触发回调，
`done` 单调递增；`popopx_ota_set_progress(v, NULL, NULL)` 可关闭通知。
请保持回调简短：它运行在烧写循环内部。

## 失败语义

`popopx_ota_finish()` 在任何情况下都是终局操作：

| 条件 | 结果 |
|------|------|
| 恰好 `image_len` 字节，哈希与签名均匹配 | `POPOPX_OK`，最终回调后校验器被擦除 |
| 流太短或提前收尾 | 校验器被擦除，`POPOPX_ERR_ERASED`（-16） |
| 流式 SHA-256 不匹配 | 校验器被擦除，`POPOPX_ERR_ERASED` |
| 签名不匹配 | 校验器被擦除，`POPOPX_ERR_ERASED` |
| 已完成或已擦除 | `POPOPX_ERR_STATE`，不再擦除 |
| `update()` 超出 `image_len` | `POPOPX_ERR_BUFFER`，流保持原状 |

擦除发生在返回错误*之前*：`POPOPX_ERR_ERASED` 的含义是"持有部分哈希的
上下文已不存在，请从头部重新开始"。恢复路径是重新 `begin` /
`begin_multi` 并完整重传；不存在从半途校验器续传的做法。`begin` 失败同样
会留下已擦除的校验器，此时 `update` / `finish` 报告 `POPOPX_ERR_STATE`。

## ESP32 集成

`examples/esp32/main/app_ota.c`：

- 发布方来自 `CONFIG_APP_OTA_PUBLISHER_PUB_HEX`；
- 防回滚下限存储在 NVS（`ota_ver`）；
- 镜像通过 `esp_ota_write()` 写入
  `esp_ota_get_next_update_partition()`；
- 只有 `popopx_ota_finish()` 返回 OK 后才调用
  `esp_ota_set_boot_partition()`；所有失败路径都调用
  `esp_ota_abort()`。

传输方式（HTTPS、BLE、UART）由应用决定；交付头部 + 镜像并调用
`app_ota_install()` 即可。

## 运维注意事项

- 保持镜像版本严格递增；出厂版本为 0，意味着首次推送必须 ≥ 1。
- `ALLOW_DOWNGRADE` 仅用于实验室恢复；生产环境务必关闭。
- 信封只认证镜像，不加密镜像。机密固件需要加密传输或加密镜像格式。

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
3. 信封中的发布方必须等于固化的发布方（`POPOPX_ERR_AUTH`）。

`popopx_ota_finish()` 以常数时间比较流式 SHA-256 并验证签名；任何不匹配
都返回 `POPOPX_ERR_AUTH`。校验器在每条路径上都会被擦除。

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

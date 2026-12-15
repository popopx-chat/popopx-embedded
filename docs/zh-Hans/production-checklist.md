# 生产检查清单与接入路径

本页是交付前的简短检查清单与三条接入路径；规范性细节留在所链接的页面中。

## 生产部署检查清单

- **失败即关闭的熵源。** PAL 的 `random` 钩子必须是硬件 CSPRNG。当钩子
  缺失、返回错误或用全零填满缓冲区时，`popopx_random()` 以
  `POPOPX_ERR_CRYPTO` 失败即关闭；握手会中止而不是降级。交付前对 32 字节
  取样与全零源做冒烟测试。绝不能用带种子的 PRNG 替代。
- **CRL A/B 原子提交。** 通过双槽对 `crl_a` / `crl_b` 与 12 字节
  `crl_commit` 标记持久化撤销列表。新纪元必须严格大于已存纪元（否则
  `POPOPX_ERR_VERSION`）；写入顺序为擦除非活动槽、写入新槽、再写标记。
  存储只能确认真正持久化的写入/擦除。撕裂的标记或槽为
  `POPOPX_ERR_CORRUPT`；非活动槽永远不会被信任。旧式 `crl` /
  `crl_epoch` 仅迁移一次并擦除。`popopx_crl_store_clear()` 清空五个 CRL
  键。
- **Issuer Authority Pin。** 在 `popopx_config.trust_anchor` 中固化 32
  字节 Ed25519 签发方公钥（BLE 桥接：`APP_MOBILE_AUTHORITY_PUB_HEX` 或
  `CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`，64 个十六进制字符）。没有锚就
  既不接受对端凭证，也不接受配对。签发方种子留在产线工作站，权限 0600，
  离线备份。
- **OTA 多发布者签名。** 每个镜像使用 148 字节 PXFW 信封并由已固化的
  发布方签名；固件最多固化 `PECS_OTA_MAX_PUBLISHERS`（4）把公钥用于轮换。
  发布方种子留在签名主机上，绝不进入镜像或设备；保持防回滚生效，被拒绝
  的镜像不得触碰启动槽。
- **配对重放跨重启持久化。** `popopx_pairing_accept()` 在报告成功之前把
  已消费的 offer 写入受 CRC 保护的 `pair_used` 环；写入失败则配对以
  `POPOPX_ERR_IO` 失败。该环跨重启存活，损坏的记录为
  `POPOPX_ERR_CORRUPT`，工厂重新分配时用 `popopx_pair_used_reset()` 清空。
- **无 RTC 时间规则。** 带任何非零有效期窗口（`not_before` 或
  `not_after`）的凭证，在 `cfg.time` 为 `NULL` 或时间不可信时一律以
  `POPOPX_ERR_TIME` 拒绝；窗口绝不会因把 `now` 读成 0 而被延长。无 RTC
  设备群应签发 `not_before = 0` 且 `not_after = 0` 的凭证，否则需提供受
  信任的墙钟回调。

## Path A —— ESP32-S3 烧录与期望串口输出

1. 用 ESP-IDF 5.4 构建并烧录参考固件：`idf.py -B build set-target
   esp32s3`，选择 `APP_INTEROP_ROLE`（0 普通温控示例，1 发起方，2 应答方；
   两块板分别用 1 与 2 构建），然后 `idf.py -B build -p
   /dev/tty.usbmodemXXXX flash monitor`。
2. 如需 BLE 设备角色，使用
   `SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.mobile.defaults"` 与
   `SDKCONFIG="build-mobile/sdkconfig"` 构建，并把
   `APP_MOBILE_AUTHORITY_PUB_HEX` 设为 64 位十六进制签发方公钥。
3. 双板 UART 台架的期望串口输出：启动角色行（ESP32 在 `pecs-itp` 标签下
   输出 `role initiator`；STM32 输出 `interop role 1`；Zephyr 输出 `pecs
   nrf52 interop node <id> role 1`），随后是
   `[PECS-INTEROP] HANDSHAKE_OK`、`[PECS-INTEROP] ROUTE_ADVERTISE_OK` 与
   `[PECS-INTEROP] D2D_PING_PONG_OK`。偶发
   `[PECS-INTEROP] HANDSHAKE_RETRY` 正常；持续不停则说明接线或角色有问题。
   在 BLE 桥接上期望看到 `phone up: <id>`、`credential stored`（或
   `credential rejected (<code>)`）、`cmd [cmd] <n> bytes` 与 `crl push:
   0`。
4. 需要识别的错误码：`-12` `POPOPX_ERR_CREDENTIAL`（签名错误、缺少能力或
   未设置签发方锚）、`-13` `POPOPX_ERR_BINDING`（凭证属于另一把设备密钥）、
   `POPOPX_ERR_STATE`（ATT MTU 23 下拒绝连接）、`POPOPX_ERR_TIMEOUT`
   （握手期限已过）、`POPOPX_ERR_CRYPTO`（熵源失败）与
   `POPOPX_ERR_TIME`（无受信任时钟的有效期凭证）。

接线、Zephyr 与 STM32 构建命令以及手机配对流程见
[硬件上板](hardware-bringup.md)。

## Path B —— 高层 `popopx_*` API 状态机

句柄是由 `popopx_poll()` 驱动、由 `popopx_transport_receive()` 喂入的
单属主状态机：

| 状态 | 调用或事件 | 下一状态 |
|------|-----------|----------|
| 未初始化 | `popopx_init(h, &cfg)` —— 复制身份，加载持久化凭证与 CRL | 就绪 |
| 就绪 | 首次启动调用 `popopx_pair(h, bearer, timeout_ms)`，或 `popopx_connect(h, peer_pub, cred, len)` | 握手 |
| 握手 | `popopx_poll()` 推进 Noise XX 与凭证交换；失败触发 `POPOPX_EVENT_PEER_DOWN` | 收到 `POPOPX_EVENT_PEER_UP` 后进入活动 |
| 活动 | `popopx_subscribe(h, topic)`、`popopx_publish(h, topic, payload, len)`、`popopx_rekey(h)`；`popopx_poll()` 投递 `POPOPX_EVENT_MESSAGE` | 保持活动，失败时 `POPOPX_EVENT_PEER_DOWN` |
| 失败/下线 | 用 `popopx_connect()` 显式重连（失败槽位保持 `POPOPX_PEER_FAILED`） | 握手 |
| 任意 | `popopx_deinit(h)` 擦除整个句柄 | 未初始化 |

对端生命周期取值为 `POPOPX_PEER_FREE`、`POPOPX_PEER_HANDSHAKE`、
`POPOPX_PEER_WAIT_CRED`、`POPOPX_PEER_ACTIVE` 与 `POPOPX_PEER_FAILED`
（`popopx_peer_state()`）。只有当 Noise 会话建立且对端凭证通过锚与策略
校验后，`POPOPX_EVENT_PEER_UP` 才会触发。事件中返回的载荷缓冲区在下一次
`popopx_poll()` 之前有效。五个调用与完整示例见
[快速开始](quickstart.md)。

## Path C —— PAL 移植清单与最小 UART 自测

面向新 RTOS 或裸机目标的检查清单（见[移植](porting.md)）：

1. 在任何密码学、身份、配对或会话调用之前用 `popopx_pal_set()` 安装
   `popopx_pal` 虚表。
2. 实现 `random`（硬件 CSPRNG，填满整个缓冲区，返回 0）、`time_ms`
   （不依赖墙钟的单调毫秒）以及可选的 `lock` / `unlock` / `log`；留意约
   49.7 天处的 32 位 tick 回绕。
3. 提供带 v1.2.1 键的持久存储适配器：`pair`、`pair_used`、`crl_a`、
   `crl_b`、`crl_commit`。
4. 把传输接缝实现为非阻塞的 `send(ctx, link, frame, len)`；接收时按 2
   字节小端长度前缀 + 完整 D2D 帧精确成帧，并在
   `popopx_transport_receive()` 之前按 `[34, 1024]` 校验长度，长度非法时
   重新同步。
5. 句柄保持静态或全局（零动态分配）；遵守单属主线程契约或串行化访问。

最小 UART 自测：

- 调用 `popopx_random()` 取 32 字节并要求 `POPOPX_OK`；全零源必须以
  `POPOPX_ERR_CRYPTO` 失败。
- 连续两次调用安装好的 `time_ms` 钩子，确认数值非递减并随 tick 前进。
- 把 UART 配置为 115200 8N1（TX/RX 交叉、共地），以设置 `trust_anchor`
  的配置注入 `popopx_init()` 并期望 `POPOPX_OK`。
- 经适配器发送一帧 D2D 消息，把收到的完整帧通过
  `popopx_transport_receive()` 回灌；在双板台架或主机回环上，
  `popopx_poll()` 必须返回 `POPOPX_EVENT_PEER_UP`，且 `popopx_publish()` /
  `popopx_subscribe()` 必须完成一次消息往返。

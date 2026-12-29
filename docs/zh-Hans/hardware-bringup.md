# 硬件上板：双节点互通与手机链路

本页把两块开发板从全新检出带到一条活的 PECS 链路，然后让手机通过 BLE
接入同一台设备。互通引擎是可选开启的：默认示例镜像及其尺寸预算不变，
只有在编译期设置角色后，板子才会进入互通模式。共享的握手/心跳引擎位
于 `examples/interop/pecs_interop.h`；BLE 设备侧即
[移动端配置](mobile-profile.md) 描述的参考适配器。

## 需要准备

- 同一家族的两块板：两块 ESP32-S3、两块 nRF52840 DK，或受支持
  F407 / H563 集合中的任意两块 STM32 板（两个 STM32 家族混搭也可以
  —— 线路协议完全一致）。
- 每对板子三根跳线：TX、RX 与一根共地线。
- 对应工具链：ESP32 示例用 ESP-IDF 5.4，nRF52840 用 Zephyr 3.7.1
  （`west`），STM32 用 `arm-none-eabi-gcc` 加
  `scripts/fetch-cmsis.sh`。固件只能通过这些工具链构建；仓库的主机
  测试不会产出板级镜像。
- 可选：一个 115200 8N1 的 USB-UART 适配器，用于观察 STM32 链路 ——
  它的控制台与 D2D 线路是同一个 UART。

## 接线

所有链路均为 3.3 V 逻辑、115200 波特、8 数据位、无校验、1 停止位，
两个方向的 TX 与 RX 交叉，并共地。切勿把 5 V 逻辑接到这些引脚上。

| 板对 | 链路 | 接线 |
|------|------|------|
| ESP32-S3 + ESP32-S3 | `UART_NUM_1` | GPIO17（TX）-> 对方 GPIO18（RX）；GPIO18（RX）<- 对方 GPIO17（TX）；GND 接 GND。引脚来自 `APP_LINK_UART_TX` / `APP_LINK_UART_RX`。控制台仍在 USB Serial/JTAG 上。 |
| nRF52840 DK + nRF52840 DK | UART1 | P1.02（TX）-> 对方 P1.01（RX）；P1.01（RX）<- 对方 P1.02（TX）；GND 接 GND。这些是 Zephyr 3.7.1 板级默认 `uart1_default` 引脚；overlay 只是把 UART1 以 115200 使能。控制台仍在 DK 的 USB VCOM（UART0）上。 |
| STM32 + STM32 | 控制台 USART | F407：USART2 PA2（TX）/ PA3（RX），AF7。H563：USART3 PD8（TX）/ PD9（RX），AF7。TX 与 RX 交叉并共地。控制台就是链路：日志行与 D2D 帧共用同样两根线。 |

示例每次启动都会生成全新的 Ed25519 身份，因此两个节点天然是不同对端，
不需要任何预置步骤。线路协议就是标准 D2D 成帧：u16 小端长度前缀加一
个完整帧（见 [D2D](d2d.md)）。

## 构建与烧录

ESP32-S3 —— 在 menuconfig 里设置角色，其余保持默认即可：

```
idf.py -B build set-target esp32s3
idf.py -B build menuconfig      # PECS thermostat example -> APP_INTEROP_ROLE
idf.py -B build -p /dev/tty.usbmodemXXXX flash monitor
```

节点 A 用 `APP_INTEROP_ROLE=1`（发起方）构建，节点 B 用
`APP_INTEROP_ROLE=2`（响应方）。默认值 `0` 让板子停留在普通温控演示。

Zephyr —— 以 Kconfig 覆盖传入角色；板级 overlay 会自动应用：

```
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/a -- -DCONFIG_APP_INTEROP_ROLE=1
west flash -d build/a
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/b -- -DCONFIG_APP_INTEROP_ROLE=2
west flash -d build/b
```

STM32 —— 先拉取一次 CMSIS，然后每个角色按普通 CMake 目标构建
（产物是 `pecs_stm32_demo.elf`）：

```
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-a -DPECS_STM32_BOARD=f407 -DPECS_INTEROP_ROLE=1
cmake --build build-a
cmake -S examples/stm32 -B build-b -DPECS_STM32_BOARD=f407 -DPECS_INTEROP_ROLE=2
cmake --build build-b
```

用你的调试探针烧录各自的 ELF（`st-flash`、OpenOCD 或 pyOCD）。H563
目标改用 `-DPECS_STM32_BOARD=h563`；一块 F407 可以作为节点 A 与
H563 节点 B 配对。

## 预期串口输出

两个节点启动时都打印角色，随后打印同样的三个里程碑：

```
interop role 1
[PECS-INTEROP] HANDSHAKE_OK
[PECS-INTEROP] ROUTE_ADVERTISE_OK
[PECS-INTEROP] D2D_PING_PONG_OK
```

角色行的形态因平台而异：STM32 在控制台 UART 上打印
`interop role 1`；ESP32 在 `pecs-itp` 标签下记录 `role initiator`；
Zephyr 在进入主循环前打印
`pecs nrf52 interop node <id> role 1`。

- `HANDSHAKE_OK` —— Noise XX 握手与身份绑定完成。发起方在第一个服务
  周期内就开始，干净线路上响应方通常远不到一秒后打印自己的行，因为
  它要读到最后的 bind reply 才进入已建立状态。
- `ROUTE_ADVERTISE_OK` —— 已学习到对端的签名路由通告，通常在握手后
  约半秒到一秒出现。通告每 500 毫秒重复一次。
- `D2D_PING_PONG_OK` —— 发起方密封的 ping 得到了应答。路由就绪后每
  5 秒发送一次 ping，该行只打印一次。
- `[PECS-INTEROP] HANDSHAKE_RETRY` —— 某一握手分支丢失或对端重启。
  引擎每秒重传待确认分支，并在 15 秒无进展后重新开始握手。在临界线路
  上偶发重试属正常；连续不断的重试是接线或角色问题，不能靠重试解决。

在 STM32 对上，控制台 UART 同时承载日志行与帧。每条日志行都包在
`\r\n` 中，对端长度解析器读到越界长度（任何可打印的第二字节都会给出
超过 `PECS_MAX_FRAME_SIZE` 的长度）后，会在下一个真实前缀处重新同步。
用 USB-UART 适配器观察该 UART 时，可读行之间会出现二进制帧突发，属正
常现象。

## 手机配对与 BLE 控制

手机侧是按 [移动端配置](mobile-profile.md) 构建的应用；本仓库提供
设备端适配器。客户端侧状态（基线同步 2026-12-16）：Android
`feat/android-parity` @ `23003e3b1` 已端到端支持二进制凭证、CRL 与
Auth 状态契约，并将 0004 特征值按 URI 文本读取后送入
`popopxPecsOfferValidate`（代码已验证）；iOS `feat/ios-dev` @
`6d97c67e2` 实现同一二进制契约，其 Offer 解析器接受固件
`popopx://pair?v=1&d=` URI 并校验内嵌 121 字节 Offer（源码已验证），
但其实时 UI 仍走 JSON 控制路径。两个特性分支均未发布，且尚无任何客户端
/板卡组合在硬件上运行过——见[互操作证据](interop-evidence.md)与
[跨平台对账报告](../reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md)
（较早的对账快照 `7287f9702` / `6bd192f7f` 测得于 2026-12-07，属历史
快照）。
用随附片段构建即可启用，它同时打开蓝牙协议栈并把互通
角色设为 1：

```
export SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.mobile.defaults"
export SDKCONFIG="build-mobile/sdkconfig"
idf.py -B build-mobile set-target esp32s3
idf.py -B build-mobile build flash monitor
```

```
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/mobile -- -DEXTRA_CONF_FILE=prj_mobile.conf
west flash -d build/mobile
```

先固化预置授权：把 `APP_MOBILE_AUTHORITY_PUB_HEX`（ESP32
menuconfig）或 `CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`（Zephyr 片段）
设为 mobile-authority 的 64 位十六进制 Ed25519 公钥。固化为空时，桥
仍会广播并提供二维码 offer，但每次 Authorization 或 CRL 写入都会以
`POPOPX_ERR_CREDENTIAL` 被拒，启动时控制台也会说明这一点。参考台站
工具是 `popopx-provision`：`popopx-provision authority --out
authority.seed` 创建密钥对，`popopx-provision issue` 签出设备凭证。

1. 读取 offer。控制台在启动时和每次手机连接后打印二维码内容
   `popopx://pair?v=1&d=...`；手机扫该二维码，或读取特征 `5ec50004`
   （Offer）获得同一 URI。offer 由设备身份签名。
2. 连接 GATT 服务 `5ec50001-706f-4f70-8a2b-706f706f7821`，请求至少
   247 的 ATT MTU，并订阅 TX 特征 `5ec50003`（CCCD notify 位）。
3. 以发起方身份在 RX `5ec50002` / TX `5ec50003` 上执行 Noise XX
   握手，每个单元一个带长度前缀的 D2D 帧。设备在链路 1 上应答，会话
   进入 ACTIVE 后记录 `phone up: <id>`。
4. 设备尚无凭证时，把一份签名凭证写入 Authorization 特征
   `5ec50005`（subject = 设备公钥，由固化的 authority 签名，携带
   `PECS_CAP_MESSAGE`）。读同一特征取状态 —— `credential stored`
   表示句柄已重载；`credential rejected (<code>)` 给出失败的
   `POPOPX_ERR_*` 取值。
5. 向主题 `cmd` 发布。示例订阅 `cmd`，记录
   `cmd [cmd] <n> bytes`，并把载荷回显到主题 `ack`，手机以 TX 通知
   收到。
6. 把签名 CRL 写入特征 `5ec50006` 即完成推送；成功时控制台记录
   `crl push: 0`。不严格新于已存纪元的列表会被 CRL 存储拒绝。

UART 互通台架与 BLE 桥可以在同一块板子上同时运行：互通引擎占用链路
0 上的路由器，BLE 桥占用链路 1 上的高层句柄，二者共用同一身份。

## ESP32-S3 双模固件：保险库、二维码配对与中继

`examples/esp32_dual/` 是独立于上方 PECS 温控示例的真机冒烟固件，现已
包含加密配置保险库、授权二维码好友配对、多连接 BLE 盲中继与 LoRa
断网回退。只能配合仓库外的本地配置构建：

```
cp examples/esp32_dual/main/local_bringup_config.example.h /tmp/local_bringup_config.h
POPOPX_LOCAL_CFG_H=/tmp/local_bringup_config.h \
  idf.py -B build-dual set-target esp32s3
POPOPX_LOCAL_CFG_H=/tmp/local_bringup_config.h \
  idf.py -B build-dual build flash monitor
```

切勿提交填好的副本；模板中的所有凭据与密钥均为空。`POPOPX_TEST_NODE_ID`
可选（留空时由 Wi-Fi STA MAC 派生公开节点 id），`POPOPX_TEST_PAIR_TTL_MS`
默认 `300000`，回显上限为 `POPOPX_TEST_ECHO_MAX`（默认 8，`0` 关闭）；
外置 LoRa 桥在设置 `POPOPX_TEST_LORA_ENABLE` /
`POPOPX_TEST_LORA_TRANSPORT` 与 UART 或 SPI 引脚之前保持关闭。务必显式
执行 `set-target esp32s3`（或删除旧的 `sdkconfig`），否则依赖目标芯片的
NVS 加密与 HMAC 选项不会生效。

1. **检查保险库与脱敏。** 启动日志只报告 `VAULT loaded
   hw_nvs_enc=<0|1> vault_sw_enc=<0|1> has_smp=... has_xftp=...
   has_node_key=...` 或 `VAULT empty hw_nvs_enc=<0|1> vault_sw_enc=<0|1>`，
   以及 `ROUTE apply` 的长度/标志；任何日志行都不会打印主机、IP、端口、
   队列名、密钥或好友秘密。BLE GATT READ 返回
   `BLE_ATT_ERR_READ_NOT_PERMITTED`。预烧录 HMAC eFuse 密钥（ID 5）时，
   `vault` 分区以加密 NVS 运行（`hw_nvs_enc=1 vault_sw_enc=0`）；否则固件
   打印带 `hw_nvs_enc=0 vault_sw_enc=1` 的 INFO/WARN 回退说明（不会出现
   易产生歧义的 `ERROR`），并用设备派生密钥把 ChaCha20-Poly1305 记录存进
   普通 NVS，配置数据仍受 ChaCha20-Poly1305 加密保护。被篡改的记录会打印
   `VAULT load rejected` 且不会被使用。
2. **二维码配对。** SNTP 取得墙钟时间后，控制台打印
   `PAIR_QR node_id=... code=... ttl_ms=... uri="popopx://pair?v=1&p=..."`。
   二维码按 TTL 过期并重新生成（重试间隔限制为 5 秒）。手机扫码并校验
   签名载荷与 6 位一次性确认码后，通过 BLE Mesh 包类型 `0x30` 发送签名
   `PXH1` hello（固件支持分片重组）。预期看到
   `PAIR_HELLO ok friend_len=... ack_len=...`，并在类型 `0x31` 上收到
   `PXA1` ack；好友持久化到 `popopx.pairs`（最多 8 个好友）。
3. **使用加密好友通道。** 已配对手机发送 kind `1` `MESSAGE` 帧（
   `kind || version || 发送方 X25519 公钥 || nonce || ciphertext || tag`），
   节点打印 `PAIR_MSG ok friend_len=... plain_len=...` 并回发加密 `ACK`。
   已配对手机发送携带 `PPV1` SMP/XFTP 配置块的 kind `2` `PROVISION` 帧，
   节点写入保险库、刷新路由器路由（`ROUTE apply rc=0 ...
   has_public_route=1`），并回发加密 `PROVISION_OK`。未配对发送方公钥的
   配置下发会被拒绝。
4. **测试双手机盲中继。** 让两台手机同时连接 GATT 服务并确认出现两行
   `ble connected conn=... link=...`。任一手机写入的合法 Mesh 帧会先交给
   本地路由器，再将 TTL 减一的副本转发到另一条活动链路；`BLE_RX link=...
   relay_rc=...` 报告结果（`relay_rc=0` 已转发、`2` 重复、`1` TTL 丢弃、
   `4` 无目标）。配对帧 `0x30`/`0x31` 本地处理，但仍会盲转发到其他链路。
5. **测试 LoRa 回退。** 把外置 LoRa/Meshtastic 桥接到配置的 UART（默认
   `UART_NUM_1`，115200 波特）或 SPI 引脚，并发送 `PLB1` 帧（MESSAGE
   `0x01`、ACK `0x02`，总长最多 233 字节）。Wi-Fi 断网时路由器先尝试活动
   BLE 链路再尝试 LoRa；收到的 LoRa `MESSAGE` 会本地分发、回发 LoRa ACK，
   并在 BLE 可用时再发 0x33 `BRIDGED_ACK`，匹配的 LoRa ACK 把 outbox 记录
   标为 `DELIVERED`。`LORA_RX len=... router_rc=...` 与最终状态行会报告
   活动。宿主机测试位于 `tests/dual/`：`test_secure_vault`、
   `test_pairing` 与 `test_ble_relay_lora`（双模测试共 9 个）。

### TLS 证书要求

`hal/esp32/popopx_hal_esp32.c` 中的 ESP32-S3 SMP TLS 客户端使用 mbedTLS，
在未开启 `POPOPX_TEST_SMP_ALLOW_INSECURE` 时强制校验证书。SMP 服务器证书
以及通过 `POPOPX_TEST_SMP_CA_PEM` 固定的 CA 必须使用 **ECDSA P-256
(prime256v1)** 或 **RSA-2048** 密钥与签名算法；不要使用 Ed448 等未编入
mbedTLS 的签名算法。遇到不支持的签名算法时握手失败，HAL 会输出明确诊断：
`smp tls handshake failed: -9774: TLS cert uses unsupported signature alg (e.g. Ed448); use ECDSA P-256 or RSA`
（对应 `MBEDTLS_ERR_X509_UNKNOWN_SIG_ALG`，即 `-0x262e` / `-9774`）。
可用 `openssl x509 -in server.crt -noout -text` 检查证书的公钥与签名算法。

### 量产烧录 eFuse 启用硬件 NVS 加密

开发板启动时显示 `hw_nvs_enc=0 vault_sw_enc=1`：保险库记录仍由
ChaCha20-Poly1305 保护，但 NVS 分区本身未启用硬件加密。量产板应在首次启动
前烧录 HMAC eFuse 密钥：

1. 在可信主机上于仓库外生成 32 字节 HMAC 密钥，并存入量产密钥保管设施：
   ```
   mkdir -p "$HOME/popopx-provisioning" && chmod 700 "$HOME/popopx-provisioning"
   openssl rand -out "$HOME/popopx-provisioning/hmac_key_id5.bin" 32
   chmod 600 "$HOME/popopx-provisioning/hmac_key_id5.bin"
   ```
   切勿提交该文件或在日志中打印其内容。密钥烧录后不可回读或更改；一旦丢失，
   加密 NVS 分区将无法恢复。
2. 按上文以 `set-target esp32s3` 构建 `examples/esp32_dual`，然后将密钥烧录到
   `BLOCK_KEY5`，用途为 `HMAC_UP`，与 `sdkconfig.defaults` 中的
   `CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID=5` 对应：
   ```
   idf.py -p /dev/cu.usbmodemXXXX efuse-burn-key \
     BLOCK_KEY5 "$HOME/popopx-provisioning/hmac_key_id5.bin" HMAC_UP
   ```
   不要传入 `--no-protect-key` 或 `--show-sensitive-info`；默认会对密钥块启用
   读写保护。用 `idf.py -p /dev/cu.usbmodemXXXX efuse-summary` 确认
   `BLOCK_KEY5` 的用途为 `HMAC_UP`。
3. 擦除此前开发启动遗留的普通 NVS 状态，再烧录并监控：
   ```
   idf.py -p /dev/cu.usbmodemXXXX erase-flash
   idf.py -p /dev/cu.usbmodemXXXX flash monitor
   ```
   已烧录密钥的板卡启动时应看到
   `I (...) popopx-vault: hardware NVS ready; hw_nvs_enc=1 vault_sw_enc=0`
   与 `VAULT ... hw_nvs_enc=1 vault_sw_enc=0`，且没有普通 NVS 回退告警。
   固件绝不在运行时调用 `nvs_flash_generate_keys_v2()` 或烧录 eFuse 密钥；
   密钥准备是量产步骤。

## 故障排查

- 完全没有 `[PECS-INTEROP]` 行：角色仍为 0，或镜像是在加入互通源码
  之前构建的。只有编入互通模式时，启动横幅才会打印角色行。
- 一端打印 `HANDSHAKE_OK`，另一端持续重试：检查 TX 是否交叉接到 RX
  （而不是 TX 接 TX）、两块板是否共地、是否都用 3.3 V 逻辑。
- 两端一直打印 `HANDSHAKE_RETRY`：两块板用了同一角色。必须一侧为
  发起方（1），另一侧为响应方（2）。
- `ROUTE_ADVERTISE_OK` 始终不出现：线路只在一个方向工作，或对端重启
  过；重新检查各板的 RX 一侧。
- 在你的载板上 Zephyr 引脚不同：在应用 overlay 中覆盖 `&uart1` 的
  `pinctrl-0` / `pinctrl-1`；示例只设置 115200 速率。
- 手机上找不到 BLE 服务：片段没有被应用（`SDKCONFIG_DEFAULTS` /
  `EXTRA_CONF_FILE`），或 `APP_BLE_MOBILE` 因 `BT_ENABLED` 关闭而被
  静默禁用 —— 该 Kconfig 选项依赖它。
- Authorization 写入被拒：读 Authorization 特征取状态码。`-13`
  （`POPOPX_ERR_BINDING`）表示凭证属于另一台设备的公钥，`-12`
  （`POPOPX_ERR_CREDENTIAL`）表示签名错误、缺少 `PECS_CAP_MESSAGE`
  能力或未固化 authority 密钥。
- 手机收不到通知：TX CCCD 的 notify 位从未写入，或手机已断开而设备
  处于重新广播状态。

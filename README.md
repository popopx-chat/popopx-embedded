# PECS — Popopx Embedded Communication Standard

[![CI](https://github.com/popopx-chat/popopx-embedded/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/popopx-chat/popopx-embedded/actions/workflows/ci.yml)

**Self-sovereign, end-to-end encrypted messaging for embedded devices.**
Pure C11, no external dependencies, no dynamic allocation, no central cloud.

PECS is the wire and trust standard behind Popopx device-to-device (D2D)
traffic: Ed25519 identities, issuer-signed capability credentials, Noise XX
sessions with post-handshake identity binding, and multi-hop frame routing
in which relays forward ciphertext they cannot read.

- Spec: [`docs/PECS-v1.0.md`](docs/PECS-v1.0.md) ·
  v1.1 delta: [`docs/PECS-v1.1.md`](docs/PECS-v1.1.md)
- Docs: [`docs/en/`](docs/en/index.md) · [`docs/zh-Hans/`](docs/zh-Hans/index.md) ·
  site route map: [`docs/DOCS-MAP.md`](docs/DOCS-MAP.md)
- License: MIT
- Status: v1.1.1 — Phase 0 (crypto core), Phase 1 (sessions, routing, PAL),
  Phase 2 (signed OTA, provisioning, ESP-IDF component, STM32 package, CI,
  bilingual docs), Phase 3 (high-level API, dynamic QR pairing, CRL
  revocation, hardware signer abstraction, Zephyr nRF52 and RP2040
  examples), Phase 3.1 (authorization gate with CRL closure, identity
  binding, CRL anti-rollback, time trust, delegation chains)

## Features

- **Identity** — Ed25519 keys derived from a 32-byte seed; 64-bit node id
  from SHA-256 of the public key. No CA, no registration, no cloud.
- **Credentials** — compact fixed-layout capability grants (MESSAGE, ROUTE,
  RELAY, PAIR) with validity windows and self-issued bootstrap credentials.
- **Sessions** — `Noise_XX_25519_ChaChaPoly_SHA256` (rev 34) from scratch:
  SHA-256/512, HMAC, HKDF, ChaCha20-Poly1305, X25519 and Ed25519 all
  implemented in-repo (FIPS/RFC vectors in the test suite).
- **Identity binding** — after XX completes, each side signs the handshake
  hash with its Ed25519 key; the session is established only when the proof
  matches the handshake static key.
- **Transport security** — explicit sequence numbers, 64-entry sliding
  anti-replay window, header-bound AEAD: routing fields (except the
  decremented TTL) are authenticated so relays cannot rewrite frames.
- **Routing** — lock-free SPSC rings, packet queues, TTL forwarding, split
  horizon, broadcast delivery.
- **Signed OTA** — 148-byte PXFW envelope, publisher pinning,
  anti-rollback, streaming verifier interleaved with flashing.
- **Developer API (v1.1)** — `popopx_init/pair/connect/publish/subscribe/
  poll/deinit`, Noise handshakes, credential exchange and topic pub/sub
  behind seven calls; credentials are verified against a pinned trust
  anchor with a two-layer capability model.
- **Dynamic pairing (v1.1)** — `popopx://pair` / `popopx://cred` URIs over
  QR, BLE or any text bearer; the 121-byte signed offer binds the device
  key, a fresh nonce and an expiry.
- **Revocation (v1.1)** — issuer-signed CRLs with wildcard serials,
  monotonic epochs persisted across reboots, and fail-open/fail-closed
  startup policies.
- **Hardware signers (v1.1)** — `popopx_signer` keeps the Ed25519 seed
  behind a secure-element boundary; `sign_checked` rejects broken adapters
  before a credential is emitted.
- **Provisioning** — authority-signed PXPR bundles (credential + SSID +
  label; no Wi-Fi PSK in signed data).
- **Portability** — POSIX, FreeRTOS, Zephyr and bare-metal PALs; an ESP-IDF
  component with a complete ESP32-S3 thermostat firmware, and a CMSIS-only
  STM32F407 / STM32H563 package with linker scripts and startup code.

## Layout

```
include/popopx/     public C API and resource-configuration macros
core/               pure C11 protocol engine (no libc beyond mem*/str*)
pal/                posix, freertos, zephyr, baremetal PALs
ports/stm32/        F407/H563 board layer, startup, linker scripts (CMSIS)
examples/esp32/     ESP-IDF component consumer: thermostat firmware
examples/stm32/     stand-alone cross-build demo
examples/zephyr_nrf52/  nRF52840 UART bench link on the high-level API
examples/rp2040/    RP2040 (pico-sdk) UART bench link on the bare-metal PAL
tools/provision/    popopx-provision: authority, credentials, PXPR bundles
tools/ota_sign/     popopx-ota-sign: signed PXFW envelopes
tests/              unit suites, 3-node integration, CLI end-to-end (cli_tools)
docs/               normative spec + bilingual documentation (en, zh-Hans)
generated/          pecs_constants.json: cross-language wire constants
scripts/            gen_constants.py, fetch-cmsis.sh, fetch-pico-sdk.sh,
                    package-release.sh, check-docs.sh
.github/workflows/  host + ESP32-S3 + STM32 + Zephyr nRF52 + RP2040 CI
```

## Build and test

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)

cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-san -j
(cd build-san && ctest --output-on-failure)
```

Requirements: a C11 compiler and CMake >= 3.16. The test matrix is 13 unit
suites plus the `cli_tools` end-to-end script (14 ctest entries). CI runs
the same two trees plus a generated-constants check, the docs parity gate
and packaging.

## Host tools

```sh
./build/pecs_pair selftest
./build/popopx-provision selftest
./build/popopx-ota-sign --help
```

`pecs_pair uri <seed-hex>` prints a `popopx://pair` QR offer and verifies
the roundtrip; `pecs_pair show-uri` decodes one.
`popopx-provision authority|issue|bundle|verify|show` manages the authority
seed (written mode 0600), credentials and PXPR bundles.
`popopx-ota-sign --seed ... --image ... --version N` produces a verified
`.pxfw` envelope and self-checks it before writing.

## ESP32-S3

The repository is an ESP-IDF component (`popopx/pecs`) through the root
`idf_component.yml`, `Kconfig` and dual-mode `CMakeLists.txt`:

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

The firmware runs NVS identity, credential verification, a Noise XX
loopback proof, a UART1 D2D link, signed A/B OTA and a console; see
[`examples/esp32/README.md`](examples/esp32/README.md) and
[`docs/en/platforms/esp32.md`](docs/en/platforms/esp32.md).

## STM32

```sh
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407
```

No ST HAL and no CubeMX: pinned CMSIS headers, a C vector table, per-family
linker scripts and the board/PAL layer in `ports/stm32/`. The H563 image
targets the secure world (`-mcmse`, flash at `0x0C000000`). See
[`docs/en/platforms/stm32.md`](docs/en/platforms/stm32.md).

## High-level API (v1.1)

```c
popopx h;
popopx_init(&h, &cfg);                      /* identity, anchor, transport */
popopx_pair(&h, &qr_bearer, 60000);         /* first boot only */
popopx_connect(&h, friend_pub, NULL, 0);    /* stored credential is used */
popopx_subscribe(&h, "lamp");
popopx_publish(&h, "lamp", "on", 2);
```

See [`docs/en/quickstart.md`](docs/en/quickstart.md). The lower-level core
is still available:

## Using the core

```c
popopx_pal_set(popopx_pal_posix());        /* or baremetal/freertos/zephyr */

popopx_identity id;
popopx_identity_generate(&id);             /* seed + public key */

popopx_session s;
popopx_session_init(&s, POPOPX_ROLE_INITIATOR, &id);
/* write/read handshake messages (m1..m3), then the 97-byte bind packet,
 * then seal/open transport records against a D2D header AAD. */

popopx_router r;
popopx_router_init(&r, popopx_node_id(id.pub));
popopx_router_link_set(&r, 0, my_link_send, my_link_ctx);
popopx_router_route_add(&r, peer_id, 0, 1);
```

See `examples/esp32/main/main.c` for a complete loopback, and
`tests/test_integration.c` for the full two-node flow through a relay.

## CI

Every push to `main` and every pull request runs five real builds:
host (Release + ASan/UBSan CTest, constants check, docs parity, packaging),
ESP32-S3 (`idf.py build` in `espressif/idf:release-v5.4`, size report),
STM32 (F407 and H563 cross-builds with `arm-none-eabi-gcc`, Flash/RAM
reports), nRF52840 (Zephyr 3.7.1 west build) and RP2040 (pinned pico-sdk
2.1.0), each with size reports and firmware artifacts. A release tag must
be cut from a fully green run.

## Security notes

- Only the PAL entropy hook must be supplied by the platform; use a hardware
  CSPRNG on MCUs. Everything else is self-contained.
- Relay nodes see routing metadata and ciphertext length only — never
  plaintext, and they cannot redirect or alter frames undetected.
- First contact and credential trust are paired out of band; self-issued
  credentials assert capabilities, not trust. Credential verification
  always requires the issuer trust anchor.
- Revocation is opt-in per issuer: ship a signed CRL and choose fail-open
  (keep serving cached entries) or fail-closed (refuse to start) when it
  is missing or stale.
- OTA envelopes authenticate but do not encrypt images; bundle signatures do
  not hide secrets (Wi-Fi PSKs travel inside an encrypted session).
- Full threat model: [`docs/en/security.md`](docs/en/security.md) and
  [`docs/PECS-v1.1.md`](docs/PECS-v1.1.md).

## License

MIT — see [LICENSE](LICENSE). No telemetry, no service dependency, no
central cloud.

---

# PECS（中文）

[![CI](https://github.com/popopx-chat/popopx-embedded/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/popopx-chat/popopx-embedded/actions/workflows/ci.yml)

**面向嵌入式设备的自主主权、端到端加密通信标准。**
纯 C11、零外部依赖、零动态分配、**零中心云**。

PECS 定义 Popopx 设备间（D2D）通信的线路格式与信任模型：Ed25519 自主身份、
签发方签名的能力凭证、带握手后身份绑定的 Noise XX 加密会话，以及中继节点
只能转发、无法解密的静态路由多跳帧。

- 规范：[`docs/PECS-v1.0.md`](docs/PECS-v1.0.md) ·
  v1.1 增量：[`docs/PECS-v1.1.md`](docs/PECS-v1.1.md)
- 文档：[`docs/en/`](docs/en/index.md) · [`docs/zh-Hans/`](docs/zh-Hans/index.md) ·
  站点路由表：[`docs/DOCS-MAP.md`](docs/DOCS-MAP.md)
- 许可证：MIT
- 状态：v1.1.1 —— Phase 0（密码学核心）、Phase 1（会话、路由、PAL）、
  Phase 2（签名 OTA、产线配对、ESP-IDF 组件、STM32 接入包、CI、双语文档）、
  Phase 3（高层 API、动态二维码配对、CRL 撤销、硬件签名抽象、Zephyr nRF52
  与 RP2040 样例）、Phase 3.1（含 CRL 闭环的授权入口、身份绑定、CRL 防
  回滚、时间信任、委托链）

## 特性

- **身份** — 由 32 字节种子派生 Ed25519 密钥，节点 ID 取公钥 SHA-256 前 8
  字节；无 CA、无注册、无云端。
- **凭证** — 紧凑定长的能力授权（MESSAGE / ROUTE / RELAY / PAIR），支持
  有效期窗口与自签发引导凭证。
- **会话** — 从零实现的 `Noise_XX_25519_ChaChaPoly_SHA256`（rev 34）：
  SHA-256/512、HMAC、HKDF、ChaCha20-Poly1305、X25519、Ed25519 全部内置，
  测试套件锚定 FIPS/RFC 向量。
- **身份绑定** — XX 完成后双方用 Ed25519 对握手哈希签名，只有当证明与握手
  静态密钥一致时会话才进入 ESTABLISHED。
- **传输安全** — 显式序列号、64 格滑动防重放窗口、头部绑定 AEAD：除被逐跳
  递减的 TTL 外，路由字段全部纳入认证，中继无法改写帧而不被发现。
- **路由** — 无锁 SPSC 环形队列、包队列、TTL 转发、水平分割、广播投递。
- **签名 OTA** — 148 字节 PXFW 信封、发布方公钥固化、防回滚，流式校验器
  与烧写交织执行。
- **开发者 API（v1.1）** — `popopx_init/pair/connect/publish/subscribe/
  poll/deinit` 七个调用封装 Noise 握手、凭证交换与主题发布订阅；凭证必须
  通过固化信任锚校验，并受凭证能力与本地策略的双层约束。
- **动态配对（v1.1）** — `popopx://pair` / `popopx://cred` URI 可经二维码、
  BLE 或任意文本通道传递；121 字节签名 offer 绑定设备公钥、随机数有效期。
- **撤销（v1.1）** — 签发方签名 CRL，支持通配序列号、跨重启单调 Epoch，
  以及 fail-open / fail-closed 两种启动策略。
- **硬件签名（v1.1）** — `popopx_signer` 把 Ed25519 种子留在安全元件边界
  之内；`sign_checked` 在签发凭证前拒绝损坏的适配器。
- **产线配对** — 授权机构签名的 PXPR 配置包（凭证 + SSID + 标签；签名数据
  不含 Wi-Fi PSK）。
- **可移植** — POSIX、FreeRTOS、Zephyr、裸机四大 PAL；ESP-IDF 组件附完整
  ESP32-S3 温控固件，另有仅依赖 CMSIS 的 STM32F407 / STM32H563 接入包
  （含链接脚本与启动代码）。

## 仓库布局

```
include/popopx/     公共 API 与资源裁剪宏
core/               纯 C11 协议引擎（仅用 mem*/str*）
pal/                posix、freertos、zephyr、baremetal PAL
ports/stm32/        F407/H563 板级层、启动代码、链接脚本（CMSIS）
examples/esp32/     ESP-IDF 组件消费方：温控固件
examples/stm32/     独立交叉构建演示
examples/zephyr_nrf52/  nRF52840 UART 台架链路（高层 API）
examples/rp2040/    RP2040（pico-sdk）UART 台架链路（裸机 PAL）
tools/provision/    popopx-provision：授权、凭证、PXPR 配置包
tools/ota_sign/     popopx-ota-sign：签名 PXFW 信封
tests/              单元套件、三节点集成、CLI 端到端（cli_tools）
docs/               规范正文 + 双语文档（en、zh-Hans）
generated/          pecs_constants.json：跨语言线路常量
scripts/            gen_constants.py、fetch-cmsis.sh、fetch-pico-sdk.sh、
                    package-release.sh、check-docs.sh
.github/workflows/  主机 + ESP32-S3 + STM32 + Zephyr nRF52 + RP2040 CI
```

## 构建与测试

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)

cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-san -j
(cd build-san && ctest --output-on-failure)
```

要求：C11 编译器与 CMake >= 3.16。测试矩阵为 13 个单元套件加
`cli_tools` 端到端脚本（共 14 项 ctest）。CI 运行同样两棵构建树，外加
生成常量校验、文档一致性门禁与打包。

## 主机工具

```sh
./build/pecs_pair selftest
./build/popopx-provision selftest
./build/popopx-ota-sign --help
```

`pecs_pair uri <seed-hex>` 输出 `popopx://pair` 二维码 offer 并自校验往返；
`pecs_pair show-uri` 解码校验。
`popopx-provision authority|issue|bundle|verify|show` 管理授权种子（写入权限
0600）、凭证与 PXPR 配置包。
`popopx-ota-sign --seed ... --image ... --version N` 生成经过自校验的
`.pxfw` 信封后才落盘。

## ESP32-S3

本仓库通过根目录 `idf_component.yml`、`Kconfig` 与双模式 `CMakeLists.txt`
作为 ESP-IDF 组件（`popopx/pecs`）使用：

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

固件包含 NVS 身份、凭证校验、Noise XX 回环自证、UART1 D2D 链路、签名
A/B OTA 与控制台；详见 [`examples/esp32/README.md`](examples/esp32/README.md)
与 [`docs/zh-Hans/platforms/esp32.md`](docs/zh-Hans/platforms/esp32.md)。

## STM32

```sh
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407
```

不需要 ST HAL，也不需要 CubeMX：固定版本 CMSIS 头文件、C 向量表、
按系列划分的链接脚本，以及 `ports/stm32/` 中的板级/PAL 层。H563 镜像面向
安全世界（`-mcmse`，Flash 位于 `0x0C000000`）。详见
[`docs/zh-Hans/platforms/stm32.md`](docs/zh-Hans/platforms/stm32.md)。

## 高层 API（v1.1）

```c
popopx h;
popopx_init(&h, &cfg);                      /* 身份、信任锚、传输 */
popopx_pair(&h, &qr_bearer, 60000);         /* 仅首次开机 */
popopx_connect(&h, friend_pub, NULL, 0);    /* 使用已存凭证 */
popopx_subscribe(&h, "lamp");
popopx_publish(&h, "lamp", "on", 2);
```

详见 [`docs/zh-Hans/quickstart.md`](docs/zh-Hans/quickstart.md)。底层核心
接口依然可用：

## 安全说明

- 平台只需提供 PAL 熵源钩子（MCU 上请使用硬件 CSPRNG），其余全部自包含。
- 中继节点只能看到路由元数据与密文长度——看不到明文，也无法在不被发现的
  情况下重定向或篡改帧。
- 首次接触与凭证信任通过带外配对建立；自签发凭证只声明能力，不代表他人
  对它的信任。凭证校验始终要求签发方信任锚。
- 撤销按签发方选择性启用：分发签名 CRL，并在缺失或过期时选择 fail-open
  （继续使用缓存条目）或 fail-closed（拒绝启动）。
- OTA 信封只认证不加密镜像；配置包签名不隐藏秘密（Wi-Fi PSK 在加密会话
  内下发）。
- 完整威胁模型见 [`docs/zh-Hans/security.md`](docs/zh-Hans/security.md) 与
  [`docs/PECS-v1.1.md`](docs/PECS-v1.1.md)。

## CI

每次推送到 `main` 与每个拉取请求都会执行五段真实构建：
主机（Release + ASan/UBSan CTest、常量校验、文档一致性、打包）、
ESP32-S3（`espressif/idf:release-v5.4` 内 `idf.py build`，尺寸报告）、
STM32（`arm-none-eabi-gcc` 交叉构建 F407 与 H563，Flash/RAM 报告）、
nRF52840（Zephyr 3.7.1 west 构建）与 RP2040（固定 pico-sdk 2.1.0），
后两者同样输出尺寸报告与固件产物。发布标签必须建立在全绿的 CI 运行之上。

## 许可证

MIT — 见 [LICENSE](LICENSE)。无遥测、无服务依赖、无中心云。

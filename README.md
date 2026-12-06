# PECS — Popopx Embedded Communication Standard

**Self-sovereign, end-to-end encrypted messaging for embedded devices.**
Pure C11, no external dependencies, no dynamic allocation, no central cloud.

PECS is the wire and trust standard behind Popopx device-to-device (D2D)
traffic: Ed25519 identities, issuer-signed capability credentials, Noise XX
sessions with post-handshake identity binding, and multi-hop frame routing
in which relays forward ciphertext they cannot read.

- Spec: [`docs/PECS-v1.0.md`](docs/PECS-v1.0.md)
- License: MIT
- Status: v1.0.0, Phase 0 (crypto core) and Phase 1 (sessions, routing, PAL)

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
- **Portability** — POSIX, FreeRTOS, Zephyr and bare-metal PALs; reference
  samples for ESP32 (ESP-IDF) and STM32 (CubeHAL).

## Layout

```
include/popopx/     public C API and resource-configuration macros
core/               pure C11 protocol engine (no libc beyond mem*/str*)
pal/                posix, freertos, zephyr, baremetal PALs
tests/              unit suites (RFC vectors, wire transcripts, SPSC stress,
                    router behavior, 3-node integration)
examples/pair       identity + credential pairing CLI
examples/esp32      ESP-IDF reference project
examples/stm32      STM32 CubeHAL reference skeleton
docs/PECS-v1.0.md   normative specification
scripts/            reference transcript generator
```

## Build and test

```sh
cmake -S . -B build -DPECS_SANITIZE=ON
cmake --build build -j
(cd build && ctest --output-on-failure)
```

Requirements: a C11 compiler and CMake >= 3.16. The sanitized build runs
the whole suite under AddressSanitizer + UndefinedBehaviorSanitizer.

## Pairing tool

```sh
./build/pecs_pair gen                      # identity: seed, public key, node id
./build/pecs_pair issue <issuer-seed> <subject-pub> message,route \
                       1000 2000 home-hub  # -> base64url credential on stdout
./build/pecs_pair verify <credential> 1500 --issuer <issuer-pub>
./build/pecs_pair selftest                 # end-to-end self check
```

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

## Security notes

- Only the PAL entropy hook must be supplied by the platform; use a hardware
  CSPRNG on MCUs. Everything else is self-contained.
- Relay nodes see routing metadata and ciphertext length only — never
  plaintext, and they cannot redirect or alter frames undetected.
- First contact and credential trust are paired out of band; self-issued
  credentials assert capabilities, not trust.
- Full threat model and wire formats: [`docs/PECS-v1.0.md`](docs/PECS-v1.0.md).

## License

MIT — see [LICENSE](LICENSE). No telemetry, no service dependency, no
central cloud.

---

# PECS（中文）

**面向嵌入式设备的自主主权、端到端加密通信标准。**
纯 C11、零外部依赖、零动态分配、**零中心云**。

PECS 定义 Popopx 设备间（D2D）通信的线路格式与信任模型：Ed25519 自主身份、
签发方签名的能力凭证、带握手后身份绑定的 Noise XX 加密会话，以及中继节点
只能转发、无法解密的静态路由多跳帧。

- 规范：[`docs/PECS-v1.0.md`](docs/PECS-v1.0.md)
- 许可证：MIT
- 状态：v1.0.0，Phase 0（密码学核心）与 Phase 1（会话、路由、PAL）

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
- **可移植** — POSIX、FreeRTOS、Zephyr、裸机四大 PAL，附 ESP32（ESP-IDF）
  与 STM32（CubeHAL）参考样例。

## 构建与测试

```sh
cmake -S . -B build -DPECS_SANITIZE=ON
cmake --build build -j
(cd build && ctest --output-on-failure)
```

要求：C11 编译器与 CMake >= 3.16；开启 sanitizer 时整套测试运行在
ASan + UBSan 之下。

## 配对工具

```sh
./build/pecs_pair gen                      # 生成身份：种子、公钥、节点 ID
./build/pecs_pair issue <issuer-seed> <subject-pub> message,route \
                       1000 2000 home-hub  # stdout 输出 base64url 凭证
./build/pecs_pair verify <credential> 1500 --issuer <issuer-pub>
./build/pecs_pair selftest                 # 端到端自检
```

## 安全说明

- 平台只需提供 PAL 熵源钩子（MCU 上请使用硬件 CSPRNG），其余全部自包含。
- 中继节点只能看到路由元数据与密文长度——看不到明文，也无法在不被发现的
  情况下重定向或篡改帧。
- 首次接触与凭证信任通过带外配对建立；自签发凭证只声明能力，不代表他人
  对它的信任。
- 完整威胁模型与线路格式见 [`docs/PECS-v1.0.md`](docs/PECS-v1.0.md)。

## 许可证

MIT — 见 [LICENSE](LICENSE)。无遥测、无服务依赖、无中心云。

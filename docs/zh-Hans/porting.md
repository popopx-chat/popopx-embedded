# 移植指南 —— 将 PECS 移植到新的 RTOS 或裸机目标

PECS 不依赖操作系统。核心是纯 C11：没有堆分配，除 `memcpy`/`memset`
外不依赖 libc；所有平台相关内容只通过三个接缝进入：`popopx_pal` vtable
（时间、熵、锁、日志）、搬运完整 D2D 帧的传输适配器，以及持久化少量
重启后仍需保留的数值的存储适配器。本指南按这三个接缝讲解移植步骤、
v1.2.1 的调优参数，以及仓库中每个平台都要通过的 CI 检查。

## PAL 契约

全局唯一的 vtable 通过 `popopx_pal_set()` 安装：

```c
typedef struct popopx_pal {
    uint64_t (*time_ms)(void *ctx);
    int      (*random)(void *ctx, uint8_t *buf, size_t len);
    void     (*lock)(void *ctx);
    void     (*unlock)(void *ctx);
    void     (*log)(void *ctx, int level, const char *msg, size_t len);
    void *ctx;
} popopx_pal;
```

- `random` 必须填满整个缓冲区并返回 0；其他任何返回值都视为严重失败。
  它可以是 `NULL`，但这样所有密钥操作都会失败关闭。
- `time_ms` 必须返回单调毫秒。它可以是 `NULL`；需要时间的辅助函数随后
  以 `POPOPX_ERR_TIME` 失败。
- `lock`/`unlock` 可选（`NULL` 表示空操作），仅在会话跨执行上下文共享
  时才需要。
- `log` 是可选的日志出口；`msg` 不以 NUL 结尾。

在第一次身份、配对或会话调用之前安装 PAL；`popopx_pal_set(NULL)` 会
卸载它。现成的 PAL 取决于链接了哪个 `pal/` 源文件：
`popopx_pal_posix()`、`popopx_pal_baremetal()`、`popopx_pal_freertos()`
与 `popopx_pal_zephyr()`。裸机 PAL 通过
`popopx_pal_baremetal_set_entropy()` 与 `popopx_pal_baremetal_set_time()`
接线；FreeRTOS PAL 要求应用提供
`int pecs_freertos_entropy(void *, uint8_t *, size_t)`，并用
`xTaskGetTickCount() * portTICK_PERIOD_MS` 作为时钟；Zephyr PAL 使用
`sys_rand_get()` 与 `k_uptime_get()`。

## 熵源必须失败关闭

`popopx_random()` 位于 `core/hmac.c`（`core/pal.c` 中的 PAL 注册表只
保存 vtable），并强制执行以下契约：

- 缓冲区为 `NULL` -> `POPOPX_ERR_ARG`；
- 没有 PAL 或没有 `random` 钩子 -> `POPOPX_ERR_CRYPTO`；
- 钩子返回非零 -> `POPOPX_ERR_CRYPTO`；
- 钩子返回 0 但把缓冲区填成全零 -> 擦除缓冲区并返回
  `POPOPX_ERR_CRYPTO`。

没有回退，也没有降级模式。`popopx_identity_generate()` 会原样返回
`POPOPX_ERR_CRYPTO`，会话初始化在无法取得握手临时密钥时同样返回它。
在 MCU 上，钩子必须是硬件 CSPRNG（TRNG 加条件化，或厂商 RNG 驱动）。
若桩函数返回非零的固定值或可预测字节，全零检查无法发现，安全性会被
静默摧毁；绝不要交付这样的实现，即使藏在调试开关后面也不行。

## 单调时间与会话截止时间

存在两个时钟，不可混用：

- `cfg.time` 是 unix 秒回调，用于凭证、CRL 与配对 offer 的有效期窗口。
  它可以是 `NULL`。
- `cfg.time_ms` 是单调毫秒回调，在 `cfg.session_timeout_ms` 非零时
  必需。`popopx_init()` 对这种缺少时钟的组合返回 `POPOPX_ERR_TIME`。

截止时间通过 `popopx_session_set_timeout(s, timeout_ms, now_ms)` 武装，
并由周期性上下文中的 `popopx_session_tick(s, now_ms)` 执行。对端证明
尚未验证之前，每次成功的读/写都算作进展并顺延截止时间；到期会毒化
会话并返回 `POPOPX_ERR_TIMEOUT`（-17）。绑定验证完成后，`tick` 返回
`POPOPX_OK` 并不再使会话过期：`session_timeout_ms` 是握手/绑定截止
时间，不是空闲超时。

非单调时钟是移植缺陷。实现比较的是
`(int64_t)(now_ms - deadline_ms) >= 0`；时间回跳（RTC 校正、复位 tick
的挂起/恢复）可能无限期推迟到期，而时间前跳会让进行中的握手立刻过期。
还要注意 `cfg.time_ms` 返回 `uint32_t`：约 49.7 天后回绕。请用自由
运行的毫秒 tick 提供它，并在长生命周期部署中留意回绕；PAL 的
`time_ms` 本身是 `uint64_t`。

## 锁、线程与内存分配

核心绝不调用 `malloc`；所有容量都是编译期宏，所有缓冲区要么位于调用者
拥有的结构体内，要么是静态的。配置完成的 `popopx` 句柄有数 KB（帧
缓冲区、对端槽位、路由 RX 环形缓冲区），在 MCU 上应保持静态或全局。
一个 `popopx_session` 约 700 字节；一个路由约 9 KB，主要由
`PECS_RX_QUEUE_BYTES` 决定。

只有在集成确实共享会话时，`lock`/`unlock` 才用于保护它们。路由 RX
环形缓冲区与包环形缓冲区是无锁单生产者/单消费者：每个 CPU 边界使用
一个路由，或用 PAL 锁串行化。`PECS_QUEUE_DROP_OLDEST` 仅在路由的单
线程契约下有效；默认的 `PECS_QUEUE_DROP_NEWEST` 保持无锁 SPSC 环形
缓冲区成立。

## 并发契约

以下规则是路由器与高层句柄写入时所依据的契约；破坏它们得到的是损坏，
而不是错误码。

- 整个 `popopx_*` / `popopx_router_*` 接口是线程 API，不是 ISR API。
  任何路由器或句柄调用都不得在中断上下文运行。
- ISR 只允许把收到的字节或帧投进 transport 自己的 SPSC RX 环后返回；
  由所有者线程用 `popopx_router_handle()` 排空。
- 每个路由器或高层 `popopx` 句柄只有一个所有者线程调用 `handle`、
  `poll`、`tick`、`advertise` 以及路由与 signer 设置函数。把路由器交给
  其他线程需要 PAL 锁或线程之间的队列。
- `PECS_QUEUE_DROP_OLDEST` 只在该单线程契约下有效；默认的
  `PECS_QUEUE_DROP_NEWEST` 环在单生产者/单消费者之间保持无锁 SPSC。
- 链路发送回调运行在调用者的上下文（调用 `handle`、`poll` 或
  `advertise` 的线程）。回调不得阻塞，也不得回调同一个路由器；测试台
  把路由器串联起来正是靠回调直接喂给另一个路由器。
- `popopx_router_tick()` 与 `popopx_router_advertise()` 必须与
  `handle()` 在同一上下文调用；普通 `handle()` 使用最近一次 tick
  记录的时间戳。

## 传输适配器接口

传输只有一个函数：

```c
typedef struct popopx_transport {
    int (*send)(void *ctx, uint8_t link, const uint8_t *frame, size_t len);
    void *ctx;
} popopx_transport;
```

`send()` 收到一个完整的 D2D 帧，成功返回 0。它由帧路径同步调用
（`popopx_transport_receive()`、`popopx_poll()`、发布与路由日常维护），
因此不得无限阻塞：把帧复制进有界适配器队列后返回，或在队列满时返回
非零。在这里阻塞会拖住握手与截止时间服务。

入站帧通过 `popopx_transport_receive(h, link, frame, len)` 注入；帧必须
完整，且长度位于 `[PECS_D2D_HEADER_SIZE, PECS_MAX_FRAME_SIZE]`。字节流
成帧是适配器的职责，不属于 PECS。参考成帧是 2 字节小端长度加完整帧；
`examples/esp32/main/link_uart.c` 实现了它并拒绝越界长度。对于 BLE，
`transport.h` 指向 Mobile Profile v0.2 参考适配器（共享核心在
`examples/interop/pecs_ble_profile.h`，ESP32-S3 NimBLE 与 nRF52840
Zephyr 桥；RX 写入送入链路 1，TX 通知按 ATT MTU 分块且同一时刻至多一条
在飞，注入前完成重组）。链路索引要与 `cfg.link` 及路由表项保持一致。

## 存储与安全存储接口

`popopx_storage` 是带 `read`、`write`、`erase` 的键值适配器。SDK 使用
五个键，一次性迁移期间还会出现两个旧键：

| 键 | 内容 | 上限 |
|----|------|------|
| `pair` | `popopx_pair()` 学到的本机凭证 | `PECS_CRED_MAX_SIZE`（193 字节） |
| `pair_used` | 已消费配对挑战环 | `PECS_PAIR_REPLAY_SLOTS` 条记录 |
| `crl_a`、`crl_b` | CRL 槽记录（16 字节头 + 编码列表） | 各 776 字节 |
| `crl_commit` | 指明活动槽的提交标记 | 12 字节 |
| `crl`、`crl_epoch` | v1.1 旧格式对，迁移时读取一次后擦除 | 760 + 4 字节 |

写入与擦除必须在返回前持久化：两槽 CRL 事务假定它观察为完成的每一步
都能熬过掉电。单键内的撕裂写由每条记录携带的 magic/CRC 捕获，因此
适配器不需要跨键原子性。键不存在时 `read()` 返回
`POPOPX_ERR_NOTFOUND`，`cap` 太小时返回 `POPOPX_ERR_BUFFER`；
`erase()` 在键此刻确实不存在时返回 `POPOPX_OK`，键本来就不存在时
返回 `POPOPX_ERR_NOTFOUND`。`popopx_memstore`（8 槽 x 1024 字节）是
内存参考后端；在硬件上请封装 NVS、读保护分区或加密键值存储。

`popopx_signer` 是私钥的硬件边界：只有 `pubkey()` 与 `sign()`，而
`popopx_signer_sign_checked()` 会在畸形凭证发出之前拒绝损坏的适配器。
种子无需进入主机地址空间，签名器对象必须比句柄存活更久。ABI 2 的
`popopx_identity_provider` 走得更远：它把 Noise 静态标量也留在边界
之内，其 `dh` 钩子取代会话中每一次静态密钥 X25519 计算（见
[安全存储](secure-storage.md)）。

## 初始化前的凭证预置

在 `popopx_init()` 之前预置身份、信任锚与凭证：

1. 从产线注入的 32 字节种子派生 `popopx_identity`；若没有配置站，则
   只生成一次；
2. 保存将充当信任锚的 32 字节签发方公钥；
3. 把 subject 为设备公钥的已签名凭证写入 `pair` 键，或稍后传给
   `popopx_connect()`；
4. 然后以 `identity`、`trust_anchor`、`storage`、`transport` 与
   `policy_caps` 调用 `popopx_init()`。

只有 `pair` 凭证能够解码并通过信任锚校验时，`popopx_init()` 才会加载
它；没有信任锚时，对端凭证与配对 offer 都会以
`POPOPX_ERR_CREDENTIAL` 被拒绝。设置了 `cfg.fail_closed` 且信任锚或存储
任一缺失时，初始化返回 `POPOPX_ERR_NOTFOUND`。配置包格式与配置站工具见
[产线预置](provisioning.md)。

## 内存调优

所有可调项都是 `include/popopx/pecs_config.h` 中的编译期宏，标出范围
的同时也镜像为 Kconfig 选项。v1.2.1 的默认值：

| 宏 | 默认值 | Kconfig 范围 | 说明 |
|----|--------|--------------|------|
| `PECS_MAX_FRAME_SIZE` | 1024 | 128..4096 | 完整 D2D 帧上限 |
| `PECS_RX_QUEUE_BYTES` | 8192 | 512..65536 | 路由 RX 环形缓冲区，2 的幂 |
| `PECS_MAX_ROUTES` | 16 | 4..64 | 路由表项 |
| `PECS_MAX_LINKS` | 4 | 1..8 | 每路由链路数 |
| `PECS_MAX_TTL` | 16 | 1..255 | 初始 TTL 上限 |
| `PECS_NOISE_MAX_HS_PAYLOAD` | 256 | 0..512 | 握手载荷上限 |
| `PECS_MAX_PEERS` | 4 | 1..16 | 高层对端槽位 |
| `PECS_TOPIC_MAX` | 32 | 1..64 | 主题长度上限 |
| `PECS_CRL_MAX_ENTRIES` | 16 | 1..128 | CRL 大小 56 + 40n + 64 |
| `PECS_ROUTE_ADVERTISE_MS` | 30000 | 0..3600000 | 0 表示关闭通告 |
| `PECS_ROUTE_ADVERTISE_LIFETIME_MS` | 90000 | 0..86400000 | 0 表示关闭路由老化 |
| `PECS_ADVERT_RATE_WINDOW_MS` | 1000 | 100..60000 | 每链路通告限速窗口 |
| `PECS_ADVERT_RATE_MAX` | 8 | 1..64 | 每链路每窗口通告数 |
| `PECS_PAIR_REPLAY_SLOTS` | 4 | 1..15 | 持久化的已消费挑战 |
| `PECS_BCAST_DEDUP_SLOTS` | 16 | 4..256 | 每槽 20 字节静态 RAM |
| `PECS_OTA_MAX_PUBLISHERS` | 4 | 1..8 | 受信发布方密钥数 |
| `PECS_REKEY_TOMBSTONE_FRAMES` | 16 | 0..255（头文件固定 16） | 旧密钥滞后帧预算 |
| `PECS_REPLAY_WINDOW` | 64 | 固定 | 一个 u64 防重放位图 |

派生值自动跟随：`PECS_MAX_PAYLOAD` 为
`PECS_MAX_FRAME_SIZE - 34`（默认 990），
`PECS_MAX_ENCRYPTED_PAYLOAD` 再减去 8 字节序列号与 16 字节标签
（966）。`PECS_QUEUE_OVERFLOW_POLICY` 默认
`PECS_QUEUE_DROP_NEWEST`；`POPOPX_MAX_SUBSCRIPTIONS` 为 8，内存
memstore 为 8 个 1024 字节槽。冻结的线上数值导出到
`generated/pecs_constants.json`，由
`python3 scripts/gen_constants.py --check` 校验。

## 集成顺序与上电自检清单

1. 链接核心加一个 PAL 源文件；在任何加密操作之前调用
   `popopx_pal_set()`。
2. 熵源冒烟测试：用 `popopx_random()` 读 32 字节并要求 `POPOPX_OK`；
   全零源必须在此失败。
3. 时钟冒烟测试：两次 `time_ms` 调用必须非递减，且 tick 不依赖墙上
   时钟也能前进。
4. 把种子、信任锚与凭证预置到存储；调用 `popopx_init()` 并期望
   `POPOPX_OK`。
5. 运行主机回环测试（或两块板），直到收到 `POPOPX_EVENT_PEER_UP`；
   确认对端凭证已通过校验。
6. 用 `popopx_connect()` 连接（或先 `popopx_pair()` 配对），然后
   `popopx_subscribe()` 与 `popopx_publish()`；检查
   `POPOPX_EVENT_MESSAGE` 载荷往返正确。
7. 由发起方执行 `popopx_rekey()`，确认流量穿过 tombstone 窗口后仍然
   正常。
8. 人为制造握手停滞，确认槽位变为 `POPOPX_PEER_FAILED`（会话层返回
   `POPOPX_ERR_TIMEOUT`），且恢复必须是显式的。
9. 验证 OTA：`popopx_ota_begin()`、流式 `popopx_ota_update()`、
   `popopx_ota_finish()`，以及被拒绝的镜像不会改动启动槽。
10. 用目标工具链的 `size -B` 测量 ELF，并在发布前与体积预算比较。

## CI 清单

`.github/workflows/ci.yml` 的主机任务运行：

```sh
python3 scripts/gen_constants.py --check
sh scripts/check-docs.sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j"$(nproc)"
ctest --test-dir build-release --output-on-failure
cmake -S . -B build-sanitize -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-sanitize -j"$(nproc)"
ctest --test-dir build-sanitize --output-on-failure
cmake -S . -B build-variant -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-DPECS_MAX_ROUTES=24 -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8"
cmake --build build-variant -j"$(nproc)"
ctest --test-dir build-variant --output-on-failure
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Release \
  -DPECS_BUILD_TOOLS=OFF -DPECS_FUZZ_ITERATIONS=200000
cmake --build build-fuzz --target test_fuzz -j"$(nproc)"
ctest --test-dir build-fuzz -R '^test_fuzz$' --output-on-failure
cmake -S . -B build-stack -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-fstack-usage"
cmake --build build-stack --target pecs -j"$(nproc)"
python3 scripts/stack-usage.py build-stack --top 20
```

覆盖率任务以 `-DPECS_COVERAGE=ON` 构建，并强制执行
`gcovr --filter 'core/' --fail-under-line 93`。Release、消毒器、变体与
模糊测试都必须保持绿色：变体构建证明这些宏确实是编译期的，而
ASan/UBSan 能捕获功能测试漏掉的指针与算术错误。栈用量步骤只做报告：
它解析 GCC/Clang 的 `.su` 文件并打印最大的栈帧，标出动态或不设界的
帧，供移植方预算栈空间。

固件目标还要通过体积门禁。`scripts/check-size.py` 对 ELF 运行
`<工具链>-size -B`，把 flash 视为 `text + data`、RAM 视为
`data + bss`（ESP32-S3 步骤改读 IDF 镜像报告），并与
`scripts/size-budgets.json` 比较。Schema 2 为每块板保留三个档位：

| 档位 | 含义 | CI 效果 |
|------|------|---------|
| `minimal` | 校准值 +1% | 仅警告 |
| `recommended` | 校准值 +3% | **门禁**；默认 `--tier` |
| `full` | 校准值 +10% | 硬上限，即使所选框位更宽也失败 |

档位阶梯必须单调 —— 否则 `check-size.py` 以退出码 2 失败。数值以该
JSON 为唯一来源；v1.2.1 的三档取运行 47720704686 的实测值并加上档位
余量。调用示例：

```sh
python3 scripts/check-size.py --board stm32-f407 \
    --elf build-f407/pecs_stm32_demo.elf --size-tool arm-none-eabi-size \
    --tier recommended
```

## 常见陷阱

1. **用墙上时钟代替单调 tick。** RTC 校正与 NTP 跳变会破坏截止时间
   运算；时间回跳可能无限期推迟握手超时。请使用自启动以来的毫秒数，
   并留意 32 位 `cfg.time_ms` 在约 49.7 天后的回绕。
2. **返回全零的熵桩。** `popopx_random()` 会发现全零并失败关闭，表现
   为身份生成或首次握手时的 `POPOPX_ERR_CRYPTO`。不要通过返回常量或
   固定种子的 PRNG 来“修复”它；应接入真正的 CSPRNG。
3. **传输层里阻塞的 `send()`。** 该回调在帧路径中运行
   （`popopx_transport_receive()`、`popopx_poll()`）；在那里等待 UART
   或 BLE 缓冲区会冻结超时与整个状态机。复制进有界队列后返回。
4. **缺少 2 字节长度前缀。** 把原始字节块直接喂给
   `popopx_transport_receive()` 的适配器会用半截帧破坏路由。先精确
   收集前缀声明的长度，按 `[34, 1024]` 校验，再注入一个完整帧；遇到
   非法长度时重新同步。
5. **链路索引不一致。** `cfg.link` 必须小于 `PECS_MAX_LINKS`，并与
   路由表项及适配器 `send()` 的 link 参数一致。ESP32 示例在 UART1 上
   使用链路 0；Zephyr 示例使用链路 1。
6. **存储不持久。** 两槽 CRL 事务假定它观察为成功的每次写入与擦除都能
   熬过掉电。确认了写入却未真正持久化的后端可能丢失最新列表，纯 RAM
   后端会在重启后静默地让已撤销凭证重新生效。
7. **并发生产/消费时使用 `DROP_OLDEST`。** 该策略仅在路由的单线程
   契约下有效；否则会破坏无锁 SPSC 环形缓冲区。保持默认的
   `PECS_QUEUE_DROP_NEWEST`，或串行化访问。
8. **把 `session_timeout_ms` 当成空闲超时。** 它只约束握手与身份绑定。
   长生命周期的已建立会话需要应用层活性策略；毒化只用于协议失败。

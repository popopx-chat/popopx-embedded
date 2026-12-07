# 快速开始

v1.1 SDK 在 v1.0 协议核心之上增加了一个高层句柄：应用无需接触 Noise 消息、
D2D 路由表或凭证线路格式，即可获得一条经过加密、凭证授权的发布/订阅链路。

```c
#include "popopx/popopx.h"
```

`popopx/popopx.h` 会引入 `popopx/pecs.h` 以及 v1.1 新增头文件
（`pecs_pairing.h`、`pecs_revocation.h`、`secure_storage.h`、`storage.h`、
`transport.h`）。v1.0 API 保持不变，仍可继续使用。

## 五个调用

| 调用 | 用途 |
|------|------|
| `popopx_init(h, cfg)` | 复制身份、安装传输链路、加载已持久化的凭证与 CRL |
| `popopx_pair(h, bearer, timeout_ms)` | 仅首次启动：执行配对交换并持久化凭证 |
| `popopx_connect(h, peer_pub, cred, cred_len)` | 与一个对端启动 Noise XX 会话并交换凭证 |
| `popopx_publish(h, topic, payload, len)` | 向所有活跃对端加密发布一条主题消息 |
| `popopx_subscribe(h, topic)` | 订阅一个主题（1..32 字节） |

另有两条调用负责驱动与销毁句柄：

- `popopx_poll(h, &ev)` 推进握手并返回下一个事件；入站帧由传输适配器通过
  `popopx_transport_receive(h, link, frame, len)` 注入。
- `popopx_deinit(h)` 擦除整个句柄。

全程无堆分配，所有上限在编译期确定：`PECS_MAX_PEERS`（4）个会话槽、
`POPOPX_MAX_SUBSCRIPTIONS`（8）个主题过滤器，以及容量为
`PECS_MAX_PEERS + 2` 的待取事件环。

## 配置与默认值

`popopx_config` 面向 `memset(&cfg, 0, sizeof(cfg))` 后只填写必填字段的
用法。零初始化后的取值本身就是有意义的默认值：

| 字段 | 零值 | 含义 |
|------|------|------|
| `identity` | 必填 | 本地 Ed25519 身份；会被复制进句柄 |
| `transport` | 无 | 整帧链路适配器（`send(ctx, link, frame, len)`），可选 |
| `storage` | 无 | 凭证与 CRL 的持久化适配器 |
| `signer` | `NULL` | `NULL` 表示基于 `identity` 的软件签名器；见[安全存储](secure-storage.md) |
| `trust_anchor` | `NULL` = 关闭 | 32 字节发行方公钥；缺失时不接受任何对端凭证，也不能配对 |
| `policy_caps` | 0（全部拒绝） | 第二层权限掩码；发布/订阅需设为 `PECS_CAP_MESSAGE` |
| `crl_max_age_s` | 0 = 不设门限 | 对已持久化 CRL 的本地陈旧度上限 |
| `fail_closed` | 0 = 失败开放 | 非零时，未加载到有效 CRL 就拒绝 `popopx_init()` |
| `link` | 0 | 本节点使用的 D2D 链路号，必须 `< PECS_MAX_LINKS`（4） |
| `time` | `NULL` | 返回 Unix 秒的回调；`NULL` 时所有时间戳为 0 |

当 `time == NULL` 时一切时间值为 0：CRL 与配对 offer 的过期策略被禁用
（`now_s == 0`），且 `not_before > 0` 的凭证会被拒绝 —— 对没有 RTC 的
设备群，请像 v1.0 工具链那样把凭证签发为 `not_before = 0`。

句柄会复制 `identity`，但只保存 `transport`、`storage` 与 `signer` 的
指针；这些对象必须比 `popopx` 句柄存活更久。一个配置完成的 `popopx`
有数 KB 大小（帧缓冲、对端槽、路由 RX 环），在 MCU 上请放在静态区或
全局区。

## 事件

| 事件 | 触发时机 |
|------|----------|
| `POPOPX_EVENT_NONE` | 队列为空；`popopx_poll()` 返回 `POPOPX_OK` |
| `POPOPX_EVENT_PEER_UP` | Noise 会话建立**且**对端凭证通过信任锚与策略校验 |
| `POPOPX_EVENT_PEER_DOWN` | 已激活的会话失败（AEAD 失败、握手错误） |
| `POPOPX_EVENT_MESSAGE` | 收到来自活跃对端的已订阅主题 |

`popopx_event` 携带 `peer`（节点 id）、`peer_pub`、`topic`、`topic_len`、
`payload` 与 `payload_len`。载荷指向句柄内部，仅在下一次
`popopx_poll()` 调用之前有效。

## 主题封装

应用消息在 Noise 会话**内部**套一个一字节主题头：

```
plaintext = topic_len(1) || topic(1..32 bytes) || payload(0..)
```

数据帧保持冻结的 v1 线路格式（34 字节 D2D 头、加密标志、头部参与 AEAD），
因此中继、路由表上限与 34 字节头部契约都不受影响。`popopx_publish()`
对空主题或超过 32 字节的主题返回 `POPOPX_ERR_ARG`；当
`1 + topic_len + payload_len + 16` 超过 `PECS_MAX_PAYLOAD`（默认 990）
时返回 `POPOPX_ERR_BUFFER`。会话握手与凭证交换走 D2D 控制帧，只有消息
路径对应用可见。

## 存储键

存储适配器只在两种场景被写入，使用三个固定键：

| 键 | 内容 | 写入方 |
|----|------|--------|
| `pair` | `popopx_pair()` 学到的凭证 | 配对 |
| `crl` | 签名撤销列表 | CRL 分发 |
| `crl_epoch` | 列表 epoch，4 字节小端 | CRL 分发 |

`popopx_init()` 会读取 `pair` 凭证并对着信任锚重新校验；缺失、损坏或
不受信任的值会被忽略，此时 `popopx_connect(h, peer, NULL, 0)` 没有凭证
可出示，直到再次运行 `popopx_pair()`。内置的 `popopx_memstore` 后端有
4 个槽、每槽最长 1024 字节 —— 足够放一份凭证加 CRL 的两项 —— 详见
[安全存储](secure-storage.md)。

## 完整示例

两个同进程节点、一个为双方做信任锚的手机授权方，以及一个进程内帧队列
（每方向 8 帧）充当传输层。它可与主机测试链接相同的库（`libpecs.a` 加
`libpecs_pal_posix.a`）编译；运行后会打印两行 `peer up`，随后是
`[lamp] on`。

```c
#include <stdio.h>
#include <string.h>

#include "popopx/popopx.h"

#define PIPE_DEPTH 8

typedef struct pipe {
    uint8_t frame[PIPE_DEPTH][PECS_MAX_FRAME_SIZE];
    size_t len[PIPE_DEPTH];
    unsigned head, count;
} pipe;

static int pipe_send(void *ctx, uint8_t link, const uint8_t *frame,
                     size_t len)
{
    pipe *p = (pipe *)ctx;
    unsigned tail;

    (void)link;
    if (len > PECS_MAX_FRAME_SIZE || p->count == PIPE_DEPTH)
        return -1;                      /* 队列满：句柄稍后重试 */
    tail = (p->head + p->count) % PIPE_DEPTH;
    memcpy(p->frame[tail], frame, len);
    p->len[tail] = len;
    p->count++;
    return 0;
}

static void deliver_all(popopx *h, pipe *p)
{
    while (p->count) {
        popopx_transport_receive(h, 0, p->frame[p->head], p->len[p->head]);
        p->head = (p->head + 1) % PIPE_DEPTH;
        p->count--;
    }
}

static void drain(popopx *h)
{
    popopx_event ev;

    while (popopx_poll(h, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        if (ev.type == POPOPX_EVENT_MESSAGE)
            printf("[%s] %.*s\n", ev.topic, (int)ev.payload_len,
                   (const char *)ev.payload);
        else if (ev.type == POPOPX_EVENT_PEER_UP)
            printf("peer up: %016llx\n", (unsigned long long)ev.peer);
    }
}

static size_t issue(const popopx_identity *issuer,
                    const uint8_t subject[32], uint64_t serial,
                    uint8_t *out, size_t cap)
{
    popopx_credential cred;
    size_t len = 0;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject, 32);
    cred.capabilities = PECS_CAP_MESSAGE;
    cred.serial = serial;
    popopx_credential_issue(issuer, &cred, out, cap, &len);
    return len;
}

int main(void)
{
    static popopx a, b;                 /* 句柄不要放在栈上 */
    static pipe to_a, to_b;             /* 各 8 KB */
    popopx_identity phone, id_a, id_b;
    popopx_memstore store_a, store_b;
    popopx_storage sa, sb;
    popopx_transport tx_a = {pipe_send, NULL}, tx_b = {pipe_send, NULL};
    popopx_config cfg;
    uint8_t seed[32] = {0};
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len, cred_b_len;
    int i;

    popopx_pal_set(popopx_pal_posix());
    seed[0] = 1;                        /* 仅演示：固定种子 */
    popopx_identity_from_seed(&phone, seed);
    seed[0] = 2;
    popopx_identity_from_seed(&id_a, seed);
    seed[0] = 3;
    popopx_identity_from_seed(&id_b, seed);

    cred_a_len = issue(&phone, id_a.pub, 1, cred_a, sizeof(cred_a));
    cred_b_len = issue(&phone, id_b.pub, 2, cred_b, sizeof(cred_b));

    popopx_memstore_init(&store_a, &sa);
    popopx_memstore_init(&store_b, &sb);
    tx_a.ctx = &to_b;
    tx_b.ctx = &to_a;
    /* 节点 B 的凭证会在 popopx_init() 中从存储加载。 */
    sb.write(sb.ctx, PECS_STORE_KEY_PAIR, cred_b, cred_b_len);

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &id_a;
    cfg.transport = &tx_a;
    cfg.storage = &sa;
    cfg.trust_anchor = phone.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    if (popopx_init(&a, &cfg) != POPOPX_OK)
        return 1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &id_b;
    cfg.transport = &tx_b;
    cfg.storage = &sb;
    cfg.trust_anchor = phone.pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    if (popopx_init(&b, &cfg) != POPOPX_OK)
        return 1;

    popopx_subscribe(&b, "lamp");
    popopx_connect(&a, id_b.pub, cred_a, cred_a_len);

    for (i = 0; i < 8; i++) {           /* 驱动 Noise 握手 */
        deliver_all(&b, &to_b);
        deliver_all(&a, &to_a);
        drain(&a);
        drain(&b);
    }

    popopx_publish(&a, "lamp", "on", 2);
    deliver_all(&b, &to_b);
    drain(&b);                          /* 打印 [lamp] on */

    popopx_deinit(&a);
    popopx_deinit(&b);
    return 0;
}
```

生产中种子来自 PAL 熵钩子（或配置站），手机公钥是构建时固化的信任锚，
凭证则通过[配对](pairing.md)一次性获得，而不是由应用直接写入。

## 哪些已交付，哪些只是适配器

SDK 已交付：`popopx` 句柄、Noise/凭证状态机、主题封装、RAM 存储后端、
软件签名器与主机工具。

仅为适配器契约（由应用实现）：传输层（`popopx_transport.send()` 加
`popopx_transport_receive()`）、真实 Flash 上的持久化、配对承载
（二维码屏幕/摄像头），以及安全元件签名。BLE 部署所需的 Mobile
Profile v0.2 参考适配器已随 ESP32-S3 与 nRF52840 示例交付
（各自的 `app_ble_mobile.c`，规范见 [mobile-profile.md](mobile-profile.md)，
由 `CONFIG_APP_BLE_MOBILE` 控制）；覆盖 GATT 承载、预置推送与 CRL
分发。

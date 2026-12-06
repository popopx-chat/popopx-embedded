# D2D 帧与路由

## 帧布局

每一帧都以 34 字节头部开始：

```
off  size  field
0    1     magic 'P' (0x50)
1    1     magic 'X' (0x58)
2    1     version (1)
3    1     type (1 = DATA, 2 = CONTROL)
4    1     flags (bit0 ENCRYPTED)
5    1     TTL
6    2     reserved
8    8     source node id
16   8     destination node id (all-ones = broadcast)
24   8     sequence number (session transport seq when ENCRYPTED)
32   2     payload length (u16 LE)
34   N     payload (ciphertext || tag when ENCRYPTED)
```

加密载荷紧随头部。会话层把 TTL 字节置零后的头部作为 AEAD 关联数据认证，
因此中继可以递减 TTL 而不使标签失效，但无法触碰其他任何字段。

## 路由

```c
popopx_router r;
popopx_router_init(&r, popopx_node_id(id.pub));
popopx_router_link_set(&r, 0, my_link_send, my_ctx);
popopx_router_route_add(&r, peer_node_id, 0 /* link */, 1 /* metric */);
```

- 链路是不透明的发送回调：UART、ESP-NOW、BLE L2CAP、lwIP……
- `popopx_router_handle()` 消费收到的帧，应用 TTL 与路由规则，并排队
  待发帧。
- `popopx_router_poll()` 把发送队列排空到链路回调。
- 内置水平分割与广播投递；路由默认是静态的，除非使用下文的通告 API，
  且通告派生的路由只是首跳提示。

## 路由通告

v1.2 的路由器可以从携带 `PECS_CTRL_ROUTE_ADVERTISE`（kind 82）载荷的
CONTROL 帧中学习首跳路由：

```
off  size  field
0    1     kind 82 (PECS_CTRL_ROUTE_ADVERTISE)
1    1     version (1)
2    1     entry count (>= 1)
3    9*n   entries: destination u64 LE, metric u8
```

条目 0 永远是发送方自身、metric 为 0，邻居据此学习首跳路由；其余条目是
该发送方已使用的路由。`popopx_router_advertise(r, now_ms)` 在每条已配置
链路上广播一条通告，TTL 为 `PECS_MAX_TTL`，并使用每路由独立的序列号
计数器。它以 `PECS_ROUTE_ADVERTISE_MS`（默认 30000 ms）对 `now_ms` 限速：
间隔未到、通告被禁用（`PECS_ROUTE_ADVERTISE_MS == 0`）或路由器没有链路时
返回 `POPOPX_ERR_WAIT`。配置了至少两条链路后，`popopx_poll()` 会择机调用
它。

在入口处，路由器会：

- 拒绝本地注入的通告（`in_link == -1`，`POPOPX_ERR_ARG`），并静默丢弃
  自己回环回来的通告；
- 以 `metric + 1` 经入口链路学习每个条目，跳过指向自身、广播 id 与
  `0xFF`（不可达）的条目；
- 绝不把通告排入应用队列；
- 向除入口外的每条链路转发一份：TTL 减一，所有非 `0xFF` 的 metric 加一，
  因此距离逐跳增长；
- 把格式错误的通告（版本错误、条目数为 0、条目数与长度不符）计入
  `dropped_malformed` 并丢弃。

通告有意绕过下文的通用 `(src, seq)` 广播过滤：同一通告的两份拷贝可能经
不同路径到达并携带不同的 metric，后到的一份可能严格更优。通告的环路控制
依靠 TTL 加最佳 metric 选择，而不是重复抑制。

**威胁模型。** 路由通告是未认证的控制流量。邻居可以在可达性上撒谎、
抬高 metric 把流量引开、压低 metric 把流量引来，或重放旧通告。路由器只能
在本地做力所能及的缓解：通告只从真正的入口链路接受（本地注入会被拒绝），
中继重新推导 metric 而不是照搬转发路径，通告条目最多只成为一个最佳 metric
的下一跳，绝不会被提升为单播事实。通告声明本身无法被认证——请把通告派生
的路由当作提示而非认证事实。端到端会话仍然决定数据帧是否真实，可用性仍
依赖冗余路径。

## 广播去重

广播帧（目的为 `PECS_NODE_BROADCAST`）由一张 `PECS_BCAST_DEDUP_SLOTS`
（16）项的滑动 `(src, seq)` 表去重，按轮转方式填入（复用的是槽位位置，
而非按时间老化）。检查是"查表并插入"，发生在投递或泛洪之前：

- 已在表中的入口拷贝计入 `dropped_dup`，既不投递也不再转发；
- 该规则适用于每一个广播，包括本地注入的广播，因此路由器会记录自己的
  `(src, seq)`，之后自己泛洪回来的帧会被丢弃；
- 单播帧不做去重——那是每个对端的会话防重放窗口的职责；
- 路由通告完全绕过此表（见上文）。

该表是有界的，因此如果泛洪在中间又经过了超过 16 条来自其他源的广播后才
绕回，仍可能被再次投递；TTL 限制损害范围，这张表是去重辅助手段，不是
可靠性机制。

## 队列

- 每个路由一个 SPSC 环形缓冲区用于 RX（`PECS_RX_QUEUE_BYTES`，默认
  8192）。
- 待发包队列，深度有界。
- 环形缓冲区是无锁单生产者/单消费者；跨 CPU 边界请每个 CPU 一个路由，
  或用 PAL 锁保护。

## 队列溢出策略

RX 包队列以 `PECS_RX_QUEUE_BYTES` 为界，满时丢弃最新的帧
（`PECS_QUEUE_DROP_NEWEST`，默认值），从而保持环形缓冲区严格的
无锁单生产者/单消费者结构。

`popopx_router_set_overflow(r, PECS_QUEUE_DROP_OLDEST)` 则改为逐出最旧的
待处理帧以接纳新帧。这会在生产者一侧修改环形缓冲区，因此**削弱了严格的
SPSC 契约**，只在路由器记录在案的单线程契约（同一线程调用 `handle`、
`poll` 与 `advertise`）下有效。请勿与并发消费者混用。其他策略值一律回退
为 `PECS_QUEUE_DROP_NEWEST`；丢弃计入 `dropped_full`。

## 链路成帧由你决定

PECS 定义 D2D 帧，不定义字节流。ESP32 示例在 UART1 上使用 u16 小端
长度前缀：

```
u16 LE length | complete PECS frame
```

中继转发帧时不解析载荷；它只按规范重写 TTL、重新计算头部认证并继续
发送。

## 选择链路与 TTL

- 初始 TTL 是应用策略；`PECS_MAX_TTL`（16）是推荐上限。
- TTL 为 0 的帧会被丢弃并报告 `POPOPX_ERR_TTL`。
- 广播目的使用保留的广播 id；每条链路收到一份拷贝，环路由 TTL、源 id 与
  广播去重表防止。
- 本地注入的帧不会消耗跳数预算；只有中继才递减 TTL。

## 路由器统计

`popopx_router_get_stats(r, &st)` 快照累计计数器：

| 字段 | 含义 |
|------|------|
| `routes_used` | 快照时计算：已占用的路由槽位数 |
| `rx_frames` | 从真实入口链路解析的帧 |
| `forwarded` | 成功转发：每次单播中继一次，广播每泛洪到一条链路一次 |
| `dropped_ttl` | TTL 为 0 而丢弃的帧 |
| `dropped_noroute` | 无路由，或路由指回入口链路 |
| `dropped_full` | 队列溢出，或链路发送回调失败 |
| `dropped_dup` | 被去重表捕获的广播重复 |
| `dropped_malformed` | 解析失败与格式错误的通告 |
| `adverts_sent` | 本机发起的通告 |
| `adverts_recv` | 从链路收到的通告（含格式错误者） |
| `adverts_relayed` | 成功发往其他链路的通告 |

计数器自 `popopx_router_init()` 起累计；传入 NULL 路由器会把快照清零。

## 台架测试

ESP32 温控固件在 UART1 上注册链路 0，115200 8N1（GPIO17 TX、
GPIO18 RX）。交叉连接两块板，或接 USB-UART 适配器，从主机用相同的
长度前缀帧格式通信。

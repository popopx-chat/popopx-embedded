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
- 内置水平分割与广播投递；路由为静态（由应用管理）。

## 队列

- 每个路由一个 SPSC 环形缓冲区用于 RX（`PECS_RX_QUEUE_BYTES`，默认
  8192）。
- 待发包队列，深度有界。
- 环形缓冲区是无锁单生产者/单消费者；跨 CPU 边界请每个 CPU 一个路由，
  或用 PAL 锁保护。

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
- 广播目的使用保留的广播 id；每条链路收到一份拷贝，环路由 TTL 与源
  id 防止。

## 台架测试

ESP32 温控固件在 UART1 上注册链路 0，115200 8N1（GPIO17 TX、
GPIO18 RX）。交叉连接两块板，或接 USB-UART 适配器，从主机用相同的
长度前缀帧格式通信。

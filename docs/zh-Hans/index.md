# PECS —— Popopx 嵌入式通信标准

面向嵌入式设备的自主主权、端到端加密消息传输。
纯 C11，无外部依赖，无动态内存分配，无中心云。

PECS 是 Popopx 设备到设备（D2D）通信背后的线路与信任标准：

- **Ed25519 身份**由 32 字节种子派生 —— 持有种子即拥有身份，没有 CA，
  没有注册流程。
- **发行方签名的能力凭证**，带有效期窗口与自签引导授权。
- **Noise XX 会话**（`Noise_XX_25519_ChaChaPoly_SHA256`）从零实现，
  握手后追加 Ed25519 身份绑定。
- **TTL 路由的 D2D 帧**：中继只转发无法读取的密文，头部参与 AEAD 认证，
  并带滑动防重放窗口。
- **签名 OTA** 信封，含发布方公钥固化与防回滚。
- **产线配对**：由授权机构签名的 PXPR 配置包。
- **v1.1：** 五调用发布/订阅 API、动态二维码配对、签名撤销列表，
  以及安全元件签名的边界设计。
- **v1.2：** Phase 3 加固 —— 握手/绑定停滞超时与失败即关闭的毒化、
  会话内换钥、限速路由通告与广播风暴抑制、多发布方 OTA 轮换、
  失败即关闭的熵源，以及审查闭环：强制查询 CRL 的统一授权闸门、
  CRL 纪元防回滚与签名器绑定的初始化。

## v1.2.1 新增内容

v1.2.1 是针对 v1.2.0 对抗性代码审查的安全收敛版本。它保持所有线路格式
不变，关闭了六个缺口：

1. **跨重启的配对抗重放** —— 被接受的 offer 记入持久化环，没有 RTC 的
   设备上截获的 offer 也无法配对两次（见[配对](pairing.md)）。
2. **Noise 静态密钥边界** —— identity-provider ABI 2 新增 X25519 `dh`
   钩子，安全元件可以在静态标量不进入 RAM 的情况下完成握手（见
   [安全存储](secure-storage.md)）。
3. **CRL 掉电原子性** —— 撤销列表改为 A/B 槽对加提交标记，并提供一次性
   旧格式迁移（见[撤销](revocation.md)）。
4. **判定点的委托链** —— `popopx_authorization_check_chain()` 在授权
   发生时执行衰减、窗口与逐链节撤销检查（见[凭证](credentials.md)）。
5. **路由通告防伪** —— 签名 v2 通告、签发者钉住、路由老化与每链路限速；
   未签名通告在混合设备群中保持提示级（见[D2D 帧与路由](d2d.md)）。
6. **并发契约与体积分档** —— 线程契约形成规范性文档，CI 执行分档体积
   预算与只做报告的栈用量普查（见[移植](porting.md)）。

## 状态

| 项目 | 状态 |
|------|------|
| 版本 | 1.2.1 |
| 许可证 | MIT |
| 验证状态 | 协议与主机已验证（编译与主机模拟；真机 Bring-up 待完成） |
| 主机 CI | Release + ASan/UBSan CTest（21 项）、变体限制、模糊冒烟、gcovr 覆盖率下限、常量校验、文档一致性、打包 |
| ESP32 | ESP-IDF 组件（`popopx/pecs`）+ ESP32-S3 温控固件 |
| STM32 | F407 与 H563 独立 CMSIS 交叉构建 |
| Zephyr | nRF52840 DK UART 台架示例（Zephyr 3.7.1） |
| RP2040 | Pico UART 台架示例（pico-sdk 2.1.0） |
| 站点 | `https://embedded.popopx.chat`（规范页面镜像自 `docs/`） |

## 从这里开始

- [快速开始](quickstart.md) —— 一页看完全部五个调用的高层 API。
- [快速上手](getting-started.md) —— 十分钟内完成构建、测试与烧录。
- [信任边界](trust-boundary.md) —— 信任锚在哪里以及 Mobile Profile v0.3
  对齐状态。
- [生产检查清单](production-checklist.md) —— 交付前检查清单与 Path A/B/C
  接入路径。
- [配对](pairing.md) —— 二维码大小的 offer/凭证交换及其信任锚规则。
- [撤销](revocation.md) —— 带单调 epoch 的签名 CRL。
- [安全存储](secure-storage.md) —— 签名器 vtable 与持久化适配器。
- [移动端配置](mobile-profile.md) —— 手机/BLE/UART 接入契约。
- [硬件上板](hardware-bringup.md) —— 两块板一条线，再加一部手机的 BLE 链路，附预期串口输出。
- [移植](porting.md) —— 把 PECS 带到新的 MCU、PAL 与传输层。
- [架构](architecture.md) —— 各模块如何拼合。
- [安全](security.md) —— 威胁模型与安全保证。
- [ESP32 平台](platforms/esp32.md) / [STM32 平台](platforms/stm32.md) /
  [Zephyr 平台](platforms/zephyr.md) / [RP2040 平台](platforms/rp2040.md) ——
  商业化接入包与台架示例。
- 规范正文 [`../PECS-v1.0.md`](../PECS-v1.0.md)、v1.1 增量
  [`../PECS-v1.1.md`](../PECS-v1.1.md) 与 v1.2 增补
  [`../PECS-v1.2.md`](../PECS-v1.2.md)。

## 常量注册表

`generated/pecs_constants.json` 是所有冻结线路数字的跨语言副本 —— 头部
大小、magic、能力位、CRL 与配对布局、各类上限以及 SDK 版本。
`scripts/gen_constants.py` 负责生成它，并与 `include/popopx/pecs_config.h`
交叉校验；CI 运行 `python3 scripts/gen_constants.py --check`，一旦漂移
即失败，因此 C 头文件与 JSON 不可能悄悄分叉。

## PECS 不是什么

- 不是云服务：没有账号、没有遥测、不依赖任何服务。
- 不是 PKI：信任来自带外配对与固化公钥。
- 不是无线协议栈：仓库为 UART 与 Mobile Profile 的 BLE GATT 提供参考
  适配器，其余传输（ESP-NOW、LoRa……）由你实现；PECS 只保护在其上
  传输的帧。

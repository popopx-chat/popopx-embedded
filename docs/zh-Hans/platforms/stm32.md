# STM32 平台

面向 **STM32F407**（Cortex-M4）与 **STM32H563**（Cortex-M33，安全世界）的
独立商业化接入包：`arm-none-eabi-gcc` 配合固定版本的 CMSIS 头文件即可
构建 —— 不需要 ST HAL、不需要 CubeMX 工程、不需要厂商 IDE。

## 端口层

```
ports/stm32/
  include/popopx_stm32.h   board API and PAL vtable
  board.c                  clocks, console UART, RNG (bounded waits), SysTick, LED
  pal_stm32.c              popopx_pal -> board layer
  startup/startup.c        C vector table, .data/.bss init, SystemInit
  linker/*.ld              per-family memory maps
  cmake/arm-none-eabi.cmake
```

## 构建

```sh
scripts/fetch-cmsis.sh     # tag + SHA pinned CMSIS_6, device-f4, device-h5

cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407    # elf/hex/bin + Berkeley size

cmake -S examples/stm32 -B build-h563 -DPECS_STM32_BOARD=h563
cmake --build build-h563
```

要求：CMake >= 3.20 与带 newlib 的 `gcc-arm-none-eabi`
（Debian/Ubuntu 上为 `gcc-arm-none-eabi` + `libnewlib-arm-none-eabi`）。

## 板级默认值

| | STM32F407VG | STM32H563ZI |
|---|---|---|
| 内核 | Cortex-M4 | Cortex-M33（`-mcmse`） |
| Flash / RAM | 1024K @ 0x08000000 / 128K | 安全 Flash 2048K @ 0x0C000000 / 640K |
| 时钟 | HSI 16 MHz（复位默认） | HSI 64 MHz（复位默认） |
| 控制台 | USART2 PA2/PA3 | USART3 PD8/PD9 |
| LED | PD12 | PB0 |
| RNG 时钟 | AHB2 | HSI48（启动时使能） |

**TrustZone：** H563 镜像是通过安全 Flash 别名 `0x0C000000` 链接的安全
世界应用，对应 TZEN=1（出厂状态）的芯片。端口层使用 CMSIS 安全外设
别名，因此带 `-mcmse`。

自定义硬件请在 `ports/stm32/board.c` 中修改引脚。

## 演示验证了什么

`examples/stm32/main.c` 通过控制台 UART 打印：

```
PECS v1.0 on STM32F407VG (Cortex-M4)
node_id=...
public=...
self-credential: ok (105 bytes)
session loopback: ok
self-test done; heartbeat on
```

- 硬件 RNG 驱动 PAL 熵钩子；RNG 失效时大声失败而不是挂死（有界轮询）；
- 身份生成 -> 自签凭证（签发 + 校验）->
  Noise XX m1..m3 + 绑定 + 双向各一条封装记录；
- 无堆：所有状态都是静态或栈上的。

## CI

`stm32` 矩阵任务安装 `gcc-arm-none-eabi`，拉取固定版本的 CMSIS 树，
对两块板做交叉构建，并把 `arm-none-eabi-size -B/-A` 发布到任务摘要，
ELF/HEX/BIN 作为构建产物上传。

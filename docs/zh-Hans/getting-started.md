# 快速上手

## 主机构建

要求：CMake >= 3.16、C11 编译器（GCC 或 Clang）、POSIX 线程。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)
```

CI 使用的 sanitizer 构建：

```sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-san -j
(cd build-san && ctest --output-on-failure)
```

测试矩阵覆盖 RFC/FIPS 向量、固定的 Noise 会话记录、凭证与 D2D 线路格式、
路由行为、三节点集成流程、配对、撤销、安全存储、高层句柄、OTA 负路径，
以及 CLI 端到端冒烟（`cli_tools`）。合计 13 个单元套件加 `cli_tools` =
14 个 ctest 条目。

## 第一个程序

```c
#include "popopx/pecs.h"

int main(void)
{
    popopx_pal_set(popopx_pal_posix());

    popopx_identity id;
    if (popopx_identity_generate(&id) != POPOPX_OK)
        return 1;
    printf("node_id=%016llx\n",
           (unsigned long long)popopx_node_id(id.pub));
    return 0;
}
```

链接 `libpecs.a`，并且只链接一个 PAL（主机上用 `libpecs_pal_posix.a`）。

## 主机工具

```sh
./build/pecs_pair selftest
./build/popopx-provision selftest
./build/popopx-ota-sign --help
```

`popopx-provision` 生成授权种子（权限 0600）、签发凭证并签署 PXPR 配置包。
`popopx-ota-sign` 把固件镜像封装成签名后的 `.pxfw` 信封。

## ESP32-S3

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

该示例通过 `idf_component.yml`（`path: ../../`）把本仓库作为 ESP-IDF
组件消费。见 [ESP32 平台](platforms/esp32.md)。

## STM32

```sh
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407
```

不需要 ST HAL，不需要 CubeMX：只需要 `arm-none-eabi-gcc` 与固定版本的
CMSIS 头文件。见 [STM32 平台](platforms/stm32.md)。

## 打包发布

```sh
sh scripts/package-release.sh
# -> dist/pecs-sdk-1.1.1.tar.gz、.zip、SHA256SUMS、release-manifest.json
```

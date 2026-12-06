# Getting started

## Host build

Requirements: CMake >= 3.16, a C11 compiler (GCC or Clang), POSIX threads.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)
```

For the sanitizer run used by CI:

```sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DPECS_SANITIZE=ON
cmake --build build-san -j
(cd build-san && ctest --output-on-failure)
```

The test matrix covers RFC/FIPS vectors, a pinned Noise transcript, credential
and D2D wire layouts, router behavior, a three-node integration flow,
pairing, revocation, secure storage, the high-level handle, OTA negative
paths, and CLI end-to-end smoke (`cli_tools`). That is 13 unit suites plus
`cli_tools` = 14 ctest entries.

## First program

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

Link `libpecs.a` plus exactly one PAL (`libpecs_pal_posix.a` on hosts).

## Host tools

```sh
./build/pecs_pair selftest
./build/popopx-provision selftest
./build/popopx-ota-sign --help
```

`popopx-provision` creates the authority seed (mode 0600), issues credentials
and signs PXPR bundles. `popopx-ota-sign` turns a firmware image into a
signed `.pxfw` envelope.

## ESP32-S3

```sh
cd examples/esp32
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

The example consumes this repository as an ESP-IDF component through
`idf_component.yml` (`path: ../../`). See [ESP32 platform](platforms/esp32.md).

## STM32

```sh
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407
```

No ST HAL, no CubeMX: only `arm-none-eabi-gcc` and pinned CMSIS headers.
See [STM32 platform](platforms/stm32.md).

## Packaging a release

```sh
sh scripts/package-release.sh
# -> dist/pecs-sdk-1.1.1.tar.gz, .zip, SHA256SUMS, release-manifest.json
```

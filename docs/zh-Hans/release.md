# 发布流程

## 版本管理

SDK 遵循语义化版本。版本只在 `include/popopx/pecs_config.h` 中定义一次：

```c
#define PECS_VERSION_STRING "1.2.1"
```

ESP-IDF 组件在 `idf_component.yml` 中声明同一版本号，主机构建在
`CMakeLists.txt` 中声明 `project(pecs VERSION 1.2.1)`。当前发布版本为
`1.2.1`。

## 构建发布包

```sh
sh scripts/package-release.sh
```

脚本会：

1. 配置并构建 Release 树（`build-release/`）；
2. 运行完整 CTest 测试套件；
3. 收集 SDK（`dist/pecs-sdk-<version>/`）：头文件、核心、PAL、端口层、
   示例、工具、测试、文档、`generated/` 以及构建出的库/二进制；
4. 为每个收集的文件写出可复现的 `SHA256SUMS` 清单；
5. 生成 `pecs-sdk-<version>.tar.gz` 与 `.zip`；
6. 写出 `release-manifest.json`（版本、提交、时间戳、测试状态、归档
   哈希）。

`<version>` 并非取自 CMake：脚本从 `include/popopx/pecs_config.h` 中
提取 `PECS_VERSION_STRING`（除非用 `--version X.Y.Z` 覆盖），因此当
发布树携带 `1.2.1` 头文件时，产物为 `dist/pecs-sdk-1.2.1.tar.gz` 与
`dist/pecs-sdk-1.2.1.zip`，与 `SHA256SUMS`、`release-manifest.json`
并列。

选项：`--version X.Y.Z`、`--out <dir>`、`--skip-tests`（不得用于生产
标签）。

## 校验下载

```sh
sha256sum -c SHA256SUMS            # GNU coreutils
shasum -a 256 -c SHA256SUMS        # macOS
```

然后把 `release-manifest.json` 的 `commit` 与打标签的提交比对，
`tarball_sha256` 与 `SHA256SUMS` 比对。

## CI 门禁

每次推送到 `main` 与每个拉取请求都会运行：

1. **host** —— Release CTest 与 ASan/UBSan CTest（18 项，含
   `cli_tools` 端到端）、变体限制差分构建
   （`-DPECS_MAX_ROUTES=24 -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8`）、
   20 万次变异模糊冒烟、gcovr 覆盖率下限（`core/` 上
   `--fail-under-line 88`）、只做报告的 `-fstack-usage` 栈用量普查
   （`scripts/stack-usage.py`）、生成常量校验、文档一致性、官网清单校验
   （`scripts/export_web_manifest.py --check`）、打包、产物上传；
2. **esp32s3** —— 在 `espressif/idf:release-v5.4` 内真实执行
   `idf.py build`，`idf.py size` 输出到任务摘要，
   `scripts/check-size.py` 强制执行 Flash/RAM 尺寸预算，上传固件产物；
3. **stm32** —— 用 `gcc-arm-none-eabi` 对 F407 与 H563 做基于固定 CMSIS
   的交叉构建，输出 Flash/RAM 报告，强制执行尺寸预算，产出
   ELF/HEX/BIN 产物；
4. **zephyr-nrf52** —— 对 nRF52840 DK 真实执行 `west build` 构建
   `examples/zephyr_nrf52`，Zephyr v3.7.1（固定提交），强制执行尺寸
   预算，上传 `.elf`/`.hex`/`.map` 产物；
5. **rp2040** —— 用 `arm-none-eabi` 针对 pico-sdk 2.1.0（固定提交）构建
   `examples/rp2040`，输出 Flash/RAM 报告，强制执行尺寸预算，产出 ELF
   产物。

发布标签必须建立在 CI 全绿的提交上。

## 尺寸预算分档

固件预算存放在 `scripts/size-budgets.json`（schema 2），每次发布按实测
运行重新标定。每块板在同一份镜像上携带三个分档：

| 分档 | 余量 | 执行方式 |
|------|------|----------|
| `minimal` | 实测 +1% | 仅警告 |
| `recommended` | 实测 +3% | CI 门禁（默认 `--tier`） |
| `full` | 实测 +10% | 任何分档下的硬上限 |

`scripts/check-size.py` 在测量失败或分档阶梯非单调时以 2 退出；镜像
超过 `full` 或所选分档时以 1 退出。CI 始终以 `--tier recommended`
把关；JSON 是唯一事实来源 —— 评审里引用的单板数值会过时，文件不会。

## 支持矩阵

| 组件 | 要求 |
|------|------|
| 主机 | CMake >= 3.16、C11 编译器、POSIX 线程 |
| ESP-IDF | >= 5.1（CI：release-v5.4） |
| ARM 工具链 | `arm-none-eabi-gcc` + newlib nano |
| CMSIS | 由 `scripts/fetch-cmsis.sh` 固定版本 |
| Zephyr | v3.7.1（CI 中固定提交） |
| pico-sdk | 2.1.0（CI 中固定提交） |

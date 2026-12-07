# Release process

## Versioning

The SDK follows semantic versioning. The version is defined once in
`include/popopx/pecs_config.h`:

```c
#define PECS_VERSION_STRING "1.2.1"
```

The ESP-IDF component declares the same version in `idf_component.yml`,
and the host build declares `project(pecs VERSION 1.2.1)` in
`CMakeLists.txt`. The current release is `1.2.1`.

## Building a release

```sh
sh scripts/package-release.sh
```

The script:

1. configures and builds a Release tree (`build-release/`);
2. runs the full CTest suite;
3. stages the SDK (`dist/pecs-sdk-<version>/`) with headers, core, PALs,
   ports, examples, tools, tests, docs, `generated/` and built
   libraries/binaries;
4. writes a reproducible `SHA256SUMS` manifest over every staged file;
5. creates `pecs-sdk-<version>.tar.gz` and `.zip`;
6. writes `release-manifest.json` (version, commit, timestamp, test status,
   archive hashes).

`<version>` is not read from CMake: the script greps `PECS_VERSION_STRING`
out of `include/popopx/pecs_config.h` (unless `--version X.Y.Z` overrides
it), so the shipped `1.2.1` header produces `dist/pecs-sdk-1.2.1.tar.gz`
and `dist/pecs-sdk-1.2.1.zip` next to `SHA256SUMS` and
`release-manifest.json`.

Options: `--version X.Y.Z`, `--out <dir>`, `--skip-tests` (not for
production tags).

## Verifying a download

```sh
sha256sum -c SHA256SUMS            # GNU coreutils
shasum -a 256 -c SHA256SUMS        # macOS
```

Then compare `release-manifest.json` `commit` with the tagged commit and
`tarball_sha256` with `SHA256SUMS`.

## CI gates

Every push to `main` and every pull request runs:

1. **host** — Release CTest and ASan/UBSan CTest (18 entries including the
   `cli_tools` end-to-end), a variant-limits differential build
   (`-DPECS_MAX_ROUTES=24 -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8`),
   a 200k-mutation fuzz smoke, the gcovr coverage floor
   (`--fail-under-line 93` over `core/`), a report-only `-fstack-usage`
   census (`scripts/stack-usage.py`), generated-constants check, docs
   parity, web-manifest check (`scripts/export_web_manifest.py --check`),
   packaging, artifact upload;
2. **esp32s3** — real `idf.py build` inside `espressif/idf:release-v5.4`,
   `idf.py size` to the job summary, flash/RAM size budget enforced by
   `scripts/check-size.py`, firmware artifacts;
3. **stm32** — `gcc-arm-none-eabi` cross-builds for F407 and H563 from
   pinned CMSIS, Flash/RAM report, size budget enforced, ELF/HEX/BIN
   artifacts;
4. **zephyr-nrf52** — real `west build` of `examples/zephyr_nrf52` for the
   nRF52840 DK against Zephyr v3.7.1 (pinned commit), size budget
   enforced, `.elf`/`.hex`/`.map` artifacts;
5. **rp2040** — `arm-none-eabi` build of `examples/rp2040` against pico-sdk
   2.1.0 (pinned commit), Flash/RAM report, size budget enforced, ELF
   artifact.

A release tag must be created from a commit whose CI run is fully green.

## Size-budget tiers

Firmware budgets live in `scripts/size-budgets.json` (schema 2) and are
recalibrated from the measured run of each release. Every board carries
three tiers over the same single image:

| tier | headroom | enforcement |
|------|----------|-------------|
| `minimal` | measured +1% | warning only |
| `recommended` | measured +3% | CI gate (the default `--tier`) |
| `full` | measured +10% | hard cap at every tier |

`scripts/check-size.py` exits 2 on a measurement failure or a non-monotonic
tier ladder, and 1 when the image exceeds `full` or the selected tier. CI
always gates with `--tier recommended`; the JSON is the single source of
truth — per-board numbers quoted in a review age, the file does not.

## Support matrix

| Component | Requirement |
|-----------|-------------|
| Host | CMake >= 3.16, C11 compiler, POSIX threads |
| ESP-IDF | >= 5.1 (CI: release-v5.4) |
| ARM toolchain | `arm-none-eabi-gcc` with newlib nano |
| CMSIS | pinned by `scripts/fetch-cmsis.sh` |
| Zephyr | v3.7.1 (pinned commit in CI) |
| pico-sdk | 2.1.0 (pinned commit in CI) |

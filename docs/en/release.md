# Release process

## Versioning

The SDK follows semantic versioning. The version is defined once in
`include/popopx/pecs_config.h`:

```c
#define PECS_VERSION_STRING "1.1.1"
```

The ESP-IDF component declares the same version in `idf_component.yml`.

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

1. **host** — Release CTest, ASan/UBSan CTest, generated-constants check,
   CLI smoke, packaging, artifact upload;
2. **esp32s3** — real `idf.py build` inside `espressif/idf:release-v5.4`,
   `idf.py size` to the job summary, firmware artifacts;
3. **stm32** — `gcc-arm-none-eabi` cross-builds for F407 and H563 from
   pinned CMSIS, Flash/RAM report, ELF/HEX/BIN artifacts;
4. **zephyr-nrf52** — real `west build` of `examples/zephyr_nrf52` for the
   nRF52840 DK against Zephyr v3.7.1 (pinned commit), `.elf`/`.hex`/`.map`
   artifacts;
5. **rp2040** — `arm-none-eabi` build of `examples/rp2040` against pico-sdk
   2.1.0 (pinned commit), Flash/RAM report, ELF artifact.

A release tag must be created from a commit whose CI run is fully green.

## Support matrix

| Component | Requirement |
|-----------|-------------|
| Host | CMake >= 3.16, C11 compiler, POSIX threads |
| ESP-IDF | >= 5.1 (CI: release-v5.4) |
| ARM toolchain | `arm-none-eabi-gcc` with newlib nano |
| CMSIS | pinned by `scripts/fetch-cmsis.sh` |
| Zephyr | v3.7.1 (pinned commit in CI) |
| pico-sdk | 2.1.0 (pinned commit in CI) |

#!/bin/sh
# Build, test and stage a commercial PECS SDK release.
#
#   scripts/package-release.sh [--version X.Y.Z] [--out dist] [--skip-tests]
#
# Produces:
#   <out>/pecs-sdk-<version>.tar.gz
#   <out>/pecs-sdk-<version>.zip
#   <out>/SHA256SUMS
#   <out>/release-manifest.json
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/dist
VERSION=""
SKIP_TESTS=0
BUILD=$ROOT/build-release

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || { echo "--version needs a value" >&2; exit 2; }
            VERSION=$2
            shift 2
            ;;
        --out)
            [ $# -ge 2 ] || { echo "--out needs a directory" >&2; exit 2; }
            OUT=$2
            shift 2
            ;;
        --skip-tests)
            SKIP_TESTS=1
            shift
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [ -z "$VERSION" ]; then
    VERSION=$(sed -n 's/^#define PECS_VERSION_STRING "\(.*\)"/\1/p' \
        "$ROOT/include/popopx/pecs_config.h")
fi
case "$VERSION" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "invalid version: $VERSION" >&2; exit 2 ;;
esac

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

echo "== PECS SDK $VERSION =="
echo "root:  $ROOT"
echo "build: $BUILD"

cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release \
    -DPECS_BUILD_TESTS=ON -DPECS_BUILD_TOOLS=ON >/dev/null
cmake --build "$BUILD" --parallel

if [ "$SKIP_TESTS" -eq 1 ]; then
    echo "tests: SKIPPED (--skip-tests)"
else
    (cd "$BUILD" && ctest --output-on-failure)
fi

STAGE=$OUT/pecs-sdk-$VERSION
rm -rf "$STAGE"
mkdir -p "$STAGE/include" "$STAGE/lib" "$STAGE/bin" "$STAGE/docs" \
    "$STAGE/tests" "$STAGE/scripts" "$STAGE/examples" "$STAGE/tools"

cp -R "$ROOT/include/popopx" "$STAGE/include/"
mkdir -p "$STAGE/core" "$STAGE/generated"
cp -R "$ROOT/generated/." "$STAGE/generated/"
cp "$ROOT"/core/*.c "$ROOT"/core/*.h "$STAGE/core/"
cp -R "$ROOT/pal" "$STAGE/pal"
cp -R "$ROOT/tests/." "$STAGE/tests/"
cp -R "$ROOT/scripts/." "$STAGE/scripts/"
cp -R "$ROOT/examples/." "$STAGE/examples/"
cp -R "$ROOT/tools/." "$STAGE/tools/"
cp -R "$ROOT/docs/." "$STAGE/docs/"
for f in CMakeLists.txt idf_component.yml Kconfig LICENSE README.md; do
    [ -f "$ROOT/$f" ] && cp "$ROOT/$f" "$STAGE/"
done
[ -d "$ROOT/ports" ] && cp -R "$ROOT/ports" "$STAGE/ports"
[ -d "$ROOT/cmake" ] && cp -R "$ROOT/cmake" "$STAGE/cmake"
cp "$ROOT/CHANGELOG.md" "$STAGE/" 2>/dev/null || true

cp "$BUILD"/libpecs.a "$BUILD"/libpecs_pal_*.a "$STAGE/lib/"
cp "$BUILD/pecs_pair" "$BUILD/popopx-provision" "$BUILD/popopx-ota-sign" \
    "$STAGE/bin/"

# Reproducible file manifest inside the package.
(
    cd "$STAGE"
    find . -type f ! -name SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do
        printf '%s  %s\n' "$(sha256_file "$f")" "${f#./}"
    done >SHA256SUMS
)

mkdir -p "$OUT"
rm -f "$OUT/pecs-sdk-$VERSION.tar.gz" "$OUT/pecs-sdk-$VERSION.zip"
tar -czf "$OUT/pecs-sdk-$VERSION.tar.gz" -C "$OUT" "pecs-sdk-$VERSION"
if command -v zip >/dev/null 2>&1; then
    (cd "$OUT" && zip -qr "pecs-sdk-$VERSION.zip" "pecs-sdk-$VERSION")
else
    echo "zip not found - skipping .zip archive" >&2
fi

COMMIT=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
TAR_SHA=$(sha256_file "$OUT/pecs-sdk-$VERSION.tar.gz")
if [ -f "$OUT/pecs-sdk-$VERSION.zip" ]; then
    ZIP_SHA=$(sha256_file "$OUT/pecs-sdk-$VERSION.zip")
else
    ZIP_SHA=""
fi

(
    cd "$OUT"
    echo "$TAR_SHA  pecs-sdk-$VERSION.tar.gz"
    [ -n "$ZIP_SHA" ] && echo "$ZIP_SHA  pecs-sdk-$VERSION.zip"
) >"$OUT/SHA256SUMS"

{
    printf '{\n'
    printf '  "name": "pecs-sdk",\n'
    printf '  "version": "%s",\n' "$VERSION"
    printf '  "commit": "%s",\n' "$COMMIT"
    printf '  "generated": "%s",\n' "$NOW"
    printf '  "tests": "%s",\n' \
        "$([ "$SKIP_TESTS" -eq 1 ] && echo skipped || echo passed)"
    printf '  "tarball": "pecs-sdk-%s.tar.gz",\n' "$VERSION"
    printf '  "tarball_sha256": "%s",\n' "$TAR_SHA"
    printf '  "zip_sha256": "%s"\n' "$ZIP_SHA"
    printf '}\n'
} >"$OUT/release-manifest.json"

echo
echo "staged:   $STAGE"
echo "tarball:  $OUT/pecs-sdk-$VERSION.tar.gz"
[ -n "$ZIP_SHA" ] && echo "zip:      $OUT/pecs-sdk-$VERSION.zip"
echo "sha256:   $TAR_SHA (tar.gz)"
echo "manifest: $OUT/release-manifest.json"
echo "file count: $(find "$STAGE" -type f | wc -l | tr -d ' ')"

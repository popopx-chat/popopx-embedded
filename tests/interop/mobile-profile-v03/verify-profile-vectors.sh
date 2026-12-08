#!/bin/sh
# Execute the Mobile Profile v0.3 vector corpus against a built libpecs.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
#
# BUILD    - build tree holding libpecs.a + libpecs_pal_posix.a (default: build)
# SANITIZE - 1 to compile the probe with ASan+UBSan (pair with a sanitizer
#            build tree, e.g. BUILD=build-san SANITIZE=1)
# CC       - C compiler (default: cc)
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
build=${BUILD:-"$root/build"}
sanitize=${SANITIZE:-0}
cc=${CC:-cc}
out="${TMPDIR:-/tmp}/pecs_profile_probe.$$"
flags="-std=c11 -O1 -Wall -Wextra -Werror -I$root/include -I$root/examples/interop"

if [ "$sanitize" = "1" ]; then
    flags="$flags -fsanitize=address,undefined -fno-omit-frame-pointer"
fi

trap 'rm -f "$out"' EXIT
# shellcheck disable=SC2086
$cc $flags -o "$out" "$here/profile_probe.c" \
    "$build/libpecs.a" "$build/libpecs_pal_posix.a" -lpthread || exit 1
exec python3 "$here/verify_profile_vectors.py" --probe "$out" --build-dir "$build"

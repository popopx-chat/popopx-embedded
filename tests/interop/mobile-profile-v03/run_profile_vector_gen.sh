#!/bin/sh
# Regenerate the Mobile Profile v0.3 vector corpus from a built libpecs.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
#
# BUILD  - build tree holding libpecs.a + libpecs_pal_posix.a (default: build)
# CC     - C compiler (default: cc)
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
build=${BUILD:-"$root/build"}
cc=${CC:-cc}
out="${TMPDIR:-/tmp}/pecs_profile_vector_gen.$$"
commit=$(git -C "$root" rev-parse HEAD) || exit 1

trap 'rm -f "$out"' EXIT
"$cc" -std=c11 -O1 -Wall -Wextra -Werror -I"$root/include" \
    -I"$root/examples/interop" \
    -o "$out" "$here/profile_vector_gen.c" \
    "$build/libpecs.a" "$build/libpecs_pal_posix.a" -lpthread || exit 1
"$out" "$here" "$commit"

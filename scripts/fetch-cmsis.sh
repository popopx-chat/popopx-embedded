#!/bin/sh
# Fetch the pinned CMSIS sources used by the STM32 port.
#
# Pins are tag + peeled commit SHA: the clone is shallow but the resolved
# HEAD is checked against the SHA below, so a moved tag fails loudly instead of
# silently changing the build.
#
# Usage: scripts/fetch-cmsis.sh [destination]
#        default: <repo>/third_party/cmsis
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${1:-"$ROOT/third_party/cmsis"}

fetch() {
    name=$1
    url=$2
    tag=$3
    sha=$4

    mkdir -p "$DEST"
    if [ -d "$DEST/$name/.git" ]; then
        have=$(git -C "$DEST/$name" rev-parse HEAD)
        if [ "$have" != "$sha" ]; then
            echo "fetch-cmsis: $name at $have, expected $sha; re-cloning" >&2
            rm -rf "$DEST/$name"
        fi
    fi
    if [ ! -d "$DEST/$name" ]; then
        echo "fetch-cmsis: cloning $name $tag"
        git clone --quiet --depth 1 --branch "$tag" "$url" "$DEST/$name"
    fi
    have=$(git -C "$DEST/$name" rev-parse HEAD)
    if [ "$have" != "$sha" ]; then
        echo "fetch-cmsis: $name HEAD $have does not match pinned $sha" >&2
        exit 1
    fi
    echo "fetch-cmsis: $name $tag @ $sha"
}

fetch CMSIS_6 https://github.com/ARM-software/CMSIS_6.git \
    v6.3.0 45dab712ad84f8cbbf2b7bfc089c19088507df6f
fetch cmsis-device-f4 https://github.com/STMicroelectronics/cmsis-device-f4.git \
    v2.6.9 3b64b7b0b546cefe84f13c65508126eea58b97d8
fetch cmsis-device-h5 https://github.com/STMicroelectronics/cmsis-device-h5.git \
    v1.7.0 884b8dc78e41cbfca008363342b17f4a9e8641f7

echo "fetch-cmsis: OK -> $DEST"

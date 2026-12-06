#!/bin/sh
# Fetch the pinned Raspberry Pi Pico SDK used by the RP2040 example.
#
# Pins are tag + resolved commit SHA: the clone is shallow but the resolved
# HEAD is checked against the SHA below, so a moved tag fails loudly instead
# of silently changing the build. Submodules are not needed for pico_stdlib;
# the example only uses the UART and RAM-resident PECS core.
#
# Usage: scripts/fetch-pico-sdk.sh [destination]
#        default: <repo>/third_party/pico-sdk
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${1:-"$ROOT/third_party/pico-sdk"}
TAG=2.1.0
SHA=95ea6acad131124694cda1c162c52cd30e0aece0
URL=https://github.com/raspberrypi/pico-sdk.git

mkdir -p "$(dirname "$DEST")"
if [ -d "$DEST/.git" ]; then
    have=$(git -C "$DEST" rev-parse HEAD)
    if [ "$have" != "$SHA" ]; then
        echo "fetch-pico-sdk: $DEST at $have, expected $SHA; re-cloning" >&2
        rm -rf "$DEST"
    fi
fi
if [ ! -d "$DEST/.git" ]; then
    echo "fetch-pico-sdk: cloning $TAG"
    git clone --quiet --depth 1 --branch "$TAG" "$URL" "$DEST"
fi
have=$(git -C "$DEST" rev-parse HEAD)
if [ "$have" != "$SHA" ]; then
    echo "fetch-pico-sdk: HEAD $have does not match pinned $SHA" >&2
    exit 1
fi
echo "fetch-pico-sdk: $TAG @ $SHA"

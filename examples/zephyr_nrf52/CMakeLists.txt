# PECS v1.1 - nRF52840 (Zephyr) UART bench link example.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
cmake_minimum_required(VERSION 3.20.0)

set(KCONFIG_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/Kconfig)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pecs_nrf52 LANGUAGES C)

set(PECS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)

target_sources(app PRIVATE
    src/main.c
    src/app_ble_mobile.c

    ${PECS_ROOT}/core/chacha20poly1305.c
    ${PECS_ROOT}/core/crc32.c
    ${PECS_ROOT}/core/credential.c
    ${PECS_ROOT}/core/curve25519.c
    ${PECS_ROOT}/core/d2d.c
    ${PECS_ROOT}/core/ed25519.c
    ${PECS_ROOT}/core/hmac.c
    ${PECS_ROOT}/core/identity.c
    ${PECS_ROOT}/core/ota.c
    ${PECS_ROOT}/core/pairing.c
    ${PECS_ROOT}/core/pal.c
    ${PECS_ROOT}/core/popopx.c
    ${PECS_ROOT}/core/replay.c
    ${PECS_ROOT}/core/revocation.c
    ${PECS_ROOT}/core/ringbuf.c
    ${PECS_ROOT}/core/secure_storage.c
    ${PECS_ROOT}/core/session.c
    ${PECS_ROOT}/core/sha256.c
    ${PECS_ROOT}/core/sha512.c
    ${PECS_ROOT}/core/storage.c

    ${PECS_ROOT}/pal/zephyr/pal_zephyr.c
)

target_include_directories(app PRIVATE
    ${PECS_ROOT}/include
    ${PECS_ROOT}/examples/interop
)

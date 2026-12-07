# PECS v1.1 - RP2040 UART bench link example.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
cmake_minimum_required(VERSION 3.13)

if(NOT PICO_SDK_PATH AND DEFINED ENV{PICO_SDK_PATH})
  set(PICO_SDK_PATH "$ENV{PICO_SDK_PATH}")
endif()
if(NOT PICO_SDK_PATH)
  message(FATAL_ERROR "PICO_SDK_PATH is not set; pass -DPICO_SDK_PATH=... or export it")
endif()

include("${PICO_SDK_PATH}/external/pico_sdk_import.cmake")

project(pecs_rp2040 LANGUAGES C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

pico_sdk_init()

set(PECS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)

add_executable(pecs_rp2040
    src/main.c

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

    ${PECS_ROOT}/pal/baremetal/pal_baremetal.c
)

target_include_directories(pecs_rp2040 PRIVATE ${PECS_ROOT}/include)
target_link_libraries(pecs_rp2040 pico_stdlib pico_rand hardware_uart hardware_gpio)

# Console on UART0, D2D bench link on UART1 (GP4 TX / GP5 RX).
pico_enable_stdio_usb(pecs_rp2040 0)
pico_enable_stdio_uart(pecs_rp2040 1)
pico_add_extra_outputs(pecs_rp2040)

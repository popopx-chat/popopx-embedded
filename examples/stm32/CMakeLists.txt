# PECS v1.0 - STM32 stand-alone cross-build (CMSIS only, no ST HAL).
#
#   cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
#   cmake --build build-f407
#   cmake -S examples/stm32 -B build-h563 -DPECS_STM32_BOARD=h563
#   cmake --build build-h563
#
# CMSIS sources are pinned by scripts/fetch-cmsis.sh (third_party/cmsis);
# override the location with -DPECS_CMSIS_ROOT=<path>.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX
cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
    set(CMAKE_TOOLCHAIN_FILE
        "${CMAKE_CURRENT_LIST_DIR}/../../ports/stm32/cmake/arm-none-eabi.cmake"
        CACHE FILEPATH "arm-none-eabi-gcc toolchain file")
endif()

project(pecs_stm32_demo C)

set(PECS_STM32_BOARD "f407" CACHE STRING "Target board: f407 or h563")
set(PECS_INTEROP_ROLE 0 CACHE STRING
    "Dual-node interop role: 0 = off, 1 = initiator, 2 = responder")
set(PECS_CMSIS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../third_party/cmsis"
    CACHE PATH "Directory populated by scripts/fetch-cmsis.sh")

set(PECS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")

if(PECS_STM32_BOARD STREQUAL "f407")
    set(PECS_CPU_FLAGS -mcpu=cortex-m4 -mthumb -mfloat-abi=soft)
    set(PECS_BOARD_DEFINE POPOPX_STM32_F4)
    set(PECS_DEVICE_DEFINE STM32F407xx)
    set(PECS_DEVICE_INCLUDE ${PECS_CMSIS_ROOT}/cmsis-device-f4/Include)
    set(PECS_SYSTEM_SRC
        ${PECS_CMSIS_ROOT}/cmsis-device-f4/Source/Templates/system_stm32f4xx.c)
    set(PECS_LINKER_SCRIPT ${PECS_ROOT}/ports/stm32/linker/stm32f407vg.ld)
elseif(PECS_STM32_BOARD STREQUAL "h563")
    set(PECS_CPU_FLAGS -mcpu=cortex-m33 -mthumb -mfloat-abi=soft -mcmse)
    set(PECS_BOARD_DEFINE POPOPX_STM32_H5)
    set(PECS_DEVICE_DEFINE STM32H563xx)
    set(PECS_DEVICE_INCLUDE ${PECS_CMSIS_ROOT}/cmsis-device-h5/Include)
    set(PECS_SYSTEM_SRC
        ${PECS_CMSIS_ROOT}/cmsis-device-h5/Source/Templates/system_stm32h5xx.c)
    set(PECS_LINKER_SCRIPT ${PECS_ROOT}/ports/stm32/linker/stm32h563zi.ld)
else()
    message(FATAL_ERROR "PECS_STM32_BOARD must be f407 or h563 "
                        "(got '${PECS_STM32_BOARD}')")
endif()

if(NOT EXISTS "${PECS_DEVICE_INCLUDE}")
    message(FATAL_ERROR
        "CMSIS device headers not found under ${PECS_CMSIS_ROOT}; "
        "run scripts/fetch-cmsis.sh first")
endif()

set(PECS_CORE_SRC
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
)

add_executable(pecs_stm32_demo
    ${CMAKE_CURRENT_LIST_DIR}/main.c
    ${PECS_ROOT}/ports/stm32/startup/startup.c
    ${PECS_ROOT}/ports/stm32/board.c
    ${PECS_ROOT}/ports/stm32/pal_stm32.c
    ${PECS_SYSTEM_SRC}
    ${PECS_CORE_SRC}
)
set_target_properties(pecs_stm32_demo PROPERTIES SUFFIX ".elf")

target_include_directories(pecs_stm32_demo PRIVATE
    ${PECS_ROOT}/include
    ${PECS_ROOT}/examples/interop
    ${PECS_ROOT}/ports/stm32/include
    ${PECS_CMSIS_ROOT}/CMSIS_6/CMSIS/Core/Include
    ${PECS_DEVICE_INCLUDE}
)

target_compile_definitions(pecs_stm32_demo PRIVATE
    ${PECS_BOARD_DEFINE}=1
    ${PECS_DEVICE_DEFINE}
    PECS_INTEROP_ROLE=${PECS_INTEROP_ROLE}
)

target_compile_options(pecs_stm32_demo PRIVATE
    ${PECS_CPU_FLAGS}
    -Os
    -ffunction-sections
    -fdata-sections
    -fno-common
    -Wall
    -Wextra
)

target_link_options(pecs_stm32_demo PRIVATE
    ${PECS_CPU_FLAGS}
    -T${PECS_LINKER_SCRIPT}
    -nostartfiles
    -specs=nano.specs
    -specs=nosys.specs
    -Wl,--gc-sections
    -Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/pecs_stm32_demo.map
)

add_custom_command(TARGET pecs_stm32_demo POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O ihex
            $<TARGET_FILE:pecs_stm32_demo> pecs_stm32_demo.hex
    COMMAND ${CMAKE_OBJCOPY} -O binary
            $<TARGET_FILE:pecs_stm32_demo> pecs_stm32_demo.bin
    COMMAND ${CMAKE_SIZE} -B $<TARGET_FILE:pecs_stm32_demo>
    COMMENT "pecs_stm32_demo: hex/bin + size"
    VERBATIM
)

# PECS v1.0 - arm-none-eabi-gcc cross toolchain.
# CPU flags are added per board in examples/stm32/CMakeLists.txt.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX

set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

find_program(PECS_ARM_GCC arm-none-eabi-gcc REQUIRED
    DOC "arm-none-eabi-gcc (Debian/Ubuntu: gcc-arm-none-eabi)")
get_filename_component(PECS_ARM_BIN "${PECS_ARM_GCC}" DIRECTORY)

set(CMAKE_C_COMPILER "${PECS_ARM_BIN}/arm-none-eabi-gcc")
set(CMAKE_ASM_COMPILER "${PECS_ARM_BIN}/arm-none-eabi-gcc")
set(CMAKE_AR "${PECS_ARM_BIN}/arm-none-eabi-ar")
set(CMAKE_RANLIB "${PECS_ARM_BIN}/arm-none-eabi-ranlib")
set(CMAKE_OBJCOPY "${PECS_ARM_BIN}/arm-none-eabi-objcopy")
set(CMAKE_OBJDUMP "${PECS_ARM_BIN}/arm-none-eabi-objdump")
set(CMAKE_SIZE "${PECS_ARM_BIN}/arm-none-eabi-size")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE NEVER)

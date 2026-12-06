# PECS v1.0 - Popopx Embedded Communication Standard
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX

cmake_minimum_required(VERSION 3.16)
project(pecs VERSION 1.0.0 LANGUAGES C)

option(PECS_BUILD_TESTS "Build the unit test suite" ON)
option(PECS_BUILD_TOOLS "Build the pairing tool" ON)
option(PECS_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(PECS_WERROR "Treat compiler warnings as errors" ON)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(PECS_WARNINGS "")
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    list(APPEND PECS_WARNINGS -Wall -Wextra -Wpedantic)
    if(PECS_WERROR)
        list(APPEND PECS_WARNINGS -Werror)
    endif()
endif()

if(PECS_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(pecs STATIC
    core/chacha20poly1305.c
    core/credential.c
    core/curve25519.c
    core/d2d.c
    core/ed25519.c
    core/hmac.c
    core/identity.c
    core/pal.c
    core/replay.c
    core/ringbuf.c
    core/session.c
    core/sha256.c
    core/sha512.c
)
target_include_directories(pecs
    PUBLIC include
    PRIVATE core
)
target_compile_options(pecs PRIVATE ${PECS_WARNINGS})

# ---- Platform abstraction layers -----------------------------------------
# Every PAL is built; the application links exactly one. On non-embedded
# hosts the FreeRTOS and Zephyr sources compile to NULL stubs.
add_library(pecs_pal_posix STATIC pal/posix/pal_posix.c)
add_library(pecs_pal_baremetal STATIC pal/baremetal/pal_baremetal.c)
add_library(pecs_pal_freertos STATIC pal/freertos/pal_freertos.c)
add_library(pecs_pal_zephyr STATIC pal/zephyr/pal_zephyr.c)
foreach(pal_target pecs_pal_posix pecs_pal_baremetal pecs_pal_freertos
        pecs_pal_zephyr)
    target_include_directories(${pal_target} PUBLIC include)
    target_compile_options(${pal_target} PRIVATE ${PECS_WARNINGS})
endforeach()

# ---- Tests ---------------------------------------------------------------
if(PECS_BUILD_TESTS)
    enable_testing()
    find_package(Threads REQUIRED)

    set(PECS_TEST_SUITES
        test_crypto
        test_identity
        test_credential
        test_replay
        test_session
        test_ringbuf
        test_d2d
        test_integration
    )
    foreach(suite ${PECS_TEST_SUITES})
        add_executable(${suite} tests/${suite}.c tests/test_pal.c)
        target_include_directories(${suite} PRIVATE tests)
        target_link_libraries(${suite} PRIVATE pecs pecs_pal_posix
            Threads::Threads)
        target_compile_options(${suite} PRIVATE ${PECS_WARNINGS})
        add_test(NAME ${suite} COMMAND ${suite})
    endforeach()
endif()

# ---- Pairing tool --------------------------------------------------------
if(PECS_BUILD_TOOLS)
    add_executable(pecs_pair examples/pair/pair.c)
    target_link_libraries(pecs_pair PRIVATE pecs pecs_pal_posix)
    target_compile_options(pecs_pair PRIVATE ${PECS_WARNINGS})
endif()

# PECS v1.2 - Popopx Embedded Communication Standard
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 POPOPX

# ---------------------------------------------------------------------------
# ESP-IDF component mode. The repository doubles as the `popopx/pecs`
# component (idf_component.yml + Kconfig at the root); when ESP-IDF includes
# this file the host project below is skipped.
# ---------------------------------------------------------------------------
if(DEFINED ESP_PLATFORM)
    idf_component_register(
        SRCS
            "core/chacha20poly1305.c"
            "core/crc32.c"
            "core/credential.c"
            "core/curve25519.c"
            "core/d2d.c"
            "core/ed25519.c"
            "core/hmac.c"
            "core/identity.c"
            "core/ota.c"
            "core/pairing.c"
            "core/pal.c"
            "core/popopx.c"
            "core/replay.c"
            "core/revocation.c"
            "core/ringbuf.c"
            "core/secure_storage.c"
            "core/session.c"
            "core/sha256.c"
            "core/sha512.c"
            "core/storage.c"
            "pal/baremetal/pal_baremetal.c"
            "pal/freertos/pal_freertos.c"
        INCLUDE_DIRS "include"
        PRIV_REQUIRES freertos
    )
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PECS_PAL_FREERTOS)
    set(PECS_IDF_DEFINITIONS "")
    if(CONFIG_PECS_MAX_FRAME_SIZE)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_MAX_FRAME_SIZE=${CONFIG_PECS_MAX_FRAME_SIZE}")
    endif()
    if(CONFIG_PECS_RX_QUEUE_BYTES)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_RX_QUEUE_BYTES=${CONFIG_PECS_RX_QUEUE_BYTES}")
    endif()
    if(CONFIG_PECS_MAX_ROUTES)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_MAX_ROUTES=${CONFIG_PECS_MAX_ROUTES}")
    endif()
    if(CONFIG_PECS_MAX_LINKS)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_MAX_LINKS=${CONFIG_PECS_MAX_LINKS}")
    endif()
    if(CONFIG_PECS_NOISE_MAX_HS_PAYLOAD)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_NOISE_MAX_HS_PAYLOAD=${CONFIG_PECS_NOISE_MAX_HS_PAYLOAD}")
    endif()
    if(CONFIG_PECS_MAX_TTL)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_MAX_TTL=${CONFIG_PECS_MAX_TTL}")
    endif()
    if(CONFIG_PECS_MAX_PEERS)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_MAX_PEERS=${CONFIG_PECS_MAX_PEERS}")
    endif()
    if(CONFIG_PECS_TOPIC_MAX)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_TOPIC_MAX=${CONFIG_PECS_TOPIC_MAX}")
    endif()
    if(CONFIG_PECS_CRL_MAX_ENTRIES)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_CRL_MAX_ENTRIES=${CONFIG_PECS_CRL_MAX_ENTRIES}")
    endif()
    if(CONFIG_PECS_ROUTE_ADVERTISE_MS)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_ROUTE_ADVERTISE_MS=${CONFIG_PECS_ROUTE_ADVERTISE_MS}")
    endif()
    if(CONFIG_PECS_BCAST_DEDUP_SLOTS)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_BCAST_DEDUP_SLOTS=${CONFIG_PECS_BCAST_DEDUP_SLOTS}")
    endif()
    if(CONFIG_PECS_OTA_MAX_PUBLISHERS)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_OTA_MAX_PUBLISHERS=${CONFIG_PECS_OTA_MAX_PUBLISHERS}")
    endif()
    if(CONFIG_PECS_REKEY_TOMBSTONE_FRAMES)
        list(APPEND PECS_IDF_DEFINITIONS
            "PECS_REKEY_TOMBSTONE_FRAMES=${CONFIG_PECS_REKEY_TOMBSTONE_FRAMES}")
    endif()
    if(PECS_IDF_DEFINITIONS)
        target_compile_definitions(${COMPONENT_LIB} PUBLIC
            ${PECS_IDF_DEFINITIONS})
    endif()
    return()
endif()

cmake_minimum_required(VERSION 3.16)
project(pecs VERSION 1.2.1 LANGUAGES C)

option(PECS_BUILD_TESTS "Build the unit test suite" ON)
option(PECS_BUILD_TOOLS "Build the host CLI tools" ON)
option(PECS_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(PECS_WERROR "Treat compiler warnings as errors" ON)
option(PECS_COVERAGE "Build the host tests with gcov instrumentation" OFF)
set(PECS_FUZZ_ITERATIONS "5000" CACHE STRING
    "Mutation iterations for the deterministic fuzz smoke test")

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

if(PECS_COVERAGE)
    add_compile_options(--coverage -O0 -g)
    add_link_options(--coverage)
endif()

add_library(pecs STATIC
    core/chacha20poly1305.c
    core/crc32.c
    core/credential.c
    core/curve25519.c
    core/d2d.c
    core/ed25519.c
    core/hmac.c
    core/identity.c
    core/ota.c
    core/pairing.c
    core/pal.c
    core/popopx.c
    core/replay.c
    core/revocation.c
    core/ringbuf.c
    core/secure_storage.c
    core/session.c
    core/sha256.c
    core/sha512.c
    core/storage.c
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
        test_ota
        test_integration
        test_secure_storage
        test_revocation
        test_pairing
        test_highlevel
        test_router
        test_mesh
        test_entropy
        test_ble_profile
        test_interop
        test_identity_eligibility
        test_fuzz
    )
    foreach(suite ${PECS_TEST_SUITES})
        add_executable(${suite} tests/${suite}.c tests/test_pal.c)
        target_include_directories(${suite} PRIVATE tests)
        target_link_libraries(${suite} PRIVATE pecs pecs_pal_posix
            Threads::Threads)
        target_compile_options(${suite} PRIVATE ${PECS_WARNINGS})
        add_test(NAME ${suite} COMMAND ${suite})
    endforeach()
    target_compile_definitions(test_identity_eligibility PRIVATE
        PECS_IDENTITY_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/tests/interop/ed25519-identity-eligibility/vectors.tsv")
    target_include_directories(test_ble_profile PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/interop)
    target_include_directories(test_interop PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/interop)
    target_compile_definitions(test_fuzz PRIVATE
        PECS_FUZZ_ITERATIONS=${PECS_FUZZ_ITERATIONS})

    if(UNIX AND PECS_BUILD_TOOLS)
        add_test(NAME cli_tools
            COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_tools.sh
                    $<TARGET_FILE:pecs_pair>
                    $<TARGET_FILE:popopx_provision>
                    $<TARGET_FILE:popopx_ota_sign>)
    endif()
endif()

# ---- Host tools ----------------------------------------------------------
if(PECS_BUILD_TOOLS)
    add_executable(pecs_pair examples/pair/pair.c)
    target_link_libraries(pecs_pair PRIVATE pecs pecs_pal_posix)
    target_compile_options(pecs_pair PRIVATE ${PECS_WARNINGS})

    add_executable(popopx_provision tools/provision/provision.c)
    set_target_properties(popopx_provision PROPERTIES
        OUTPUT_NAME popopx-provision)
    target_link_libraries(popopx_provision PRIVATE pecs pecs_pal_posix)
    target_compile_options(popopx_provision PRIVATE ${PECS_WARNINGS})

    add_executable(popopx_ota_sign tools/ota_sign/ota_sign.c)
    set_target_properties(popopx_ota_sign PROPERTIES
        OUTPUT_NAME popopx-ota-sign)
    target_link_libraries(popopx_ota_sign PRIVATE pecs pecs_pal_posix)
    target_compile_options(popopx_ota_sign PRIVATE ${PECS_WARNINGS})
endif()

cmake_minimum_required(VERSION 3.16)
project(popopx_dual LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(POPOPX_EMBEDDED_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

if(POPOPX_MBEDTLS_ROOT)
    set(POPOPX_MBEDTLS_HINTS "${POPOPX_MBEDTLS_ROOT}")
else()
    set(POPOPX_MBEDTLS_HINTS
        /opt/homebrew/opt/mbedtls@3
        /usr/local/opt/mbedtls@3
        /opt/homebrew/opt/mbedtls
        /usr/local/opt/mbedtls
    )
endif()

find_path(POPOPX_MBEDTLS_INCLUDE_DIR
    NAMES mbedtls/ecp.h
    HINTS ${POPOPX_MBEDTLS_HINTS}
    PATH_SUFFIXES include
)
if(NOT POPOPX_MBEDTLS_INCLUDE_DIR)
    find_path(POPOPX_MBEDTLS_INCLUDE_DIR
        NAMES mbedtls/private/ecp.h
        HINTS ${POPOPX_MBEDTLS_HINTS}
        PATH_SUFFIXES include
    )
endif()
set(POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY "")
if(APPLE)
    find_file(POPOPX_MBEDTLS_CRYPTO_STATIC_ARCHIVE
        NAMES libmbedcrypto.a
        HINTS ${POPOPX_MBEDTLS_HINTS}
        PATH_SUFFIXES lib
    )
    if(POPOPX_MBEDTLS_CRYPTO_STATIC_ARCHIVE)
        set(POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY
            "${POPOPX_MBEDTLS_CRYPTO_STATIC_ARCHIVE}")
    endif()
endif()
if(NOT POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY)
    find_library(POPOPX_MBEDTLS_CRYPTO_LIBRARY
        NAMES mbedcrypto
        HINTS ${POPOPX_MBEDTLS_HINTS}
        PATH_SUFFIXES lib
    )
    if(POPOPX_MBEDTLS_CRYPTO_LIBRARY)
        set(POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY
            "${POPOPX_MBEDTLS_CRYPTO_LIBRARY}")
    endif()
endif()
if(NOT POPOPX_MBEDTLS_INCLUDE_DIR OR
        NOT POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY)
    message(FATAL_ERROR
        "mbedTLS (mbedcrypto) is required by popopx_dual; install libmbedtls-dev "
        "or pass -DPOPOPX_MBEDTLS_ROOT=<prefix>")
endif()

add_library(popopx_dual STATIC
    src/popopx_mesh_wire.c
    src/popopx_mesh_envelope.c
    src/popopx_deduplicator.c
    src/popopx_transport_router.c
    src/popopx_relay.c
    src/popopx_smp_frame.c
    src/popopx_smp_bridge_crypto.c
    src/popopx_lora_bridge.c
    src/popopx_ble_relay.c
    src/popopx_node_pairing.c
    ${POPOPX_EMBEDDED_ROOT}/hal/esp32/popopx_secure_vault.c
    ${POPOPX_EMBEDDED_ROOT}/core/chacha20poly1305.c
    ${POPOPX_EMBEDDED_ROOT}/core/curve25519.c
    ${POPOPX_EMBEDDED_ROOT}/core/ed25519.c
    ${POPOPX_EMBEDDED_ROOT}/core/sha256.c
    ${POPOPX_EMBEDDED_ROOT}/core/sha512.c
    ${POPOPX_EMBEDDED_ROOT}/core/hmac.c
    ${POPOPX_EMBEDDED_ROOT}/core/pal.c
    ${POPOPX_EMBEDDED_ROOT}/core/crc32.c
)

target_include_directories(popopx_dual
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${POPOPX_EMBEDDED_ROOT}/hal/include
        ${POPOPX_EMBEDDED_ROOT}/hal/esp32/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${POPOPX_EMBEDDED_ROOT}/include
        ${POPOPX_EMBEDDED_ROOT}/core
        ${POPOPX_MBEDTLS_INCLUDE_DIR}
)

target_link_libraries(popopx_dual PUBLIC ${POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY})

if(APPLE AND POPOPX_MBEDTLS_CRYPTO_LINK_LIBRARY MATCHES "\\.a$")
    include(CheckCSourceCompiles)
    set(_popopx_saved_required_link_options
        "${CMAKE_REQUIRED_LINK_OPTIONS}")
    set(CMAKE_REQUIRED_LINK_OPTIONS
        "-Wl,-deployment_target_mismatches,suppress")
    check_c_source_compiles("int main(void) { return 0; }"
        POPOPX_HAVE_DEPLOYMENT_TARGET_MISMATCH_SUPPRESS)
    set(CMAKE_REQUIRED_LINK_OPTIONS
        "${_popopx_saved_required_link_options}")
    unset(_popopx_saved_required_link_options)
    if(POPOPX_HAVE_DEPLOYMENT_TARGET_MISMATCH_SUPPRESS)
        target_link_options(popopx_dual INTERFACE
            "-Wl,-deployment_target_mismatches,suppress")
    endif()
endif()

target_compile_options(popopx_dual PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
)

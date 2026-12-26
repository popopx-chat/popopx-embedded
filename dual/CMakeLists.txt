cmake_minimum_required(VERSION 3.16)
project(popopx_dual LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(POPOPX_EMBEDDED_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

add_library(popopx_dual STATIC
    src/popopx_mesh_wire.c
    src/popopx_mesh_envelope.c
    src/popopx_deduplicator.c
    src/popopx_transport_router.c
    src/popopx_relay.c
    ${POPOPX_EMBEDDED_ROOT}/core/sha256.c
    ${POPOPX_EMBEDDED_ROOT}/core/hmac.c
    ${POPOPX_EMBEDDED_ROOT}/core/pal.c
    ${POPOPX_EMBEDDED_ROOT}/core/crc32.c
)

target_include_directories(popopx_dual
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${POPOPX_EMBEDDED_ROOT}/hal/include
    PRIVATE
        ${POPOPX_EMBEDDED_ROOT}/include
        ${POPOPX_EMBEDDED_ROOT}/core
)

target_compile_options(popopx_dual PRIVATE
    -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
)

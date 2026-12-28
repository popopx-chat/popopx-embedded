cmake_minimum_required(VERSION 3.16)
project(popopx_embedded_dual_tests C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

enable_testing()

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../dual"
                 "${CMAKE_CURRENT_BINARY_DIR}/dual")

set(DUAL_TEST_FLAGS
    -Wall -Wextra -Wpedantic -Werror -Wshadow
    -Wconversion -Wsign-conversion)

function(popopx_add_dual_test name)
    add_executable(${name}
        "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/mock_hal.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../hal/stm32/popopx_hal_stm32.c")
    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../dual/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../hal/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../hal/stm32"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../hal/esp32/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../core")
    target_link_libraries(${name} PRIVATE popopx_dual)
    target_compile_options(${name} PRIVATE ${DUAL_TEST_FLAGS})
    add_test(NAME ${name} COMMAND ${name})
endfunction()

popopx_add_dual_test(test_wire_compat)
popopx_add_dual_test(test_fragments)
popopx_add_dual_test(test_dedup_relay)
popopx_add_dual_test(test_router)
popopx_add_dual_test(test_smp_frame)
popopx_add_dual_test(test_stm32_hal)
popopx_add_dual_test(test_secure_vault)
popopx_add_dual_test(test_pairing)
popopx_add_dual_test(test_ble_relay_lora)

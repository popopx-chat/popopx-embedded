cmake_minimum_required(VERSION 3.16)
project(popopx_hal_stm32 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(popopx_hal_stm32 STATIC popopx_hal_stm32.c)
target_include_directories(popopx_hal_stm32 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR})
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(popopx_hal_stm32 PRIVATE
        -Wall -Wextra -Wpedantic -Werror)
endif()

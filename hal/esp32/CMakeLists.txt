# ESP-IDF component for the ESP32 HAL adapter.
# Add this directory as an EXTRA_COMPONENT_DIRS component (name: popopx_hal_esp32)
# or copy it under components/. It is intentionally not part of the host build.

set(POPOPX_DUAL_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../dual")

idf_component_register(
    SRCS "popopx_hal_esp32.c"
         "${POPOPX_DUAL_ROOT}/src/popopx_smp_frame.c"
         "${POPOPX_DUAL_ROOT}/src/popopx_smp_bridge_crypto.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "${POPOPX_DUAL_ROOT}/include"
    PRIV_REQUIRES nvs_flash esp_timer esp_netif mbedtls esp_wifi esp_event
                  lwip freertos
)

if(CONFIG_BT_ENABLED)
    idf_component_get_property(bt_lib bt COMPONENT_LIB)
    target_link_libraries(${COMPONENT_LIB} PRIVATE ${bt_lib})
endif()

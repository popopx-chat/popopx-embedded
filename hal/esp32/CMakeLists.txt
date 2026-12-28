# ESP-IDF component for the ESP32 HAL adapter.
# Add this directory as an EXTRA_COMPONENT_DIRS component (name: popopx_hal_esp32)
# or copy it under components/. It is intentionally not part of the host build.

set(POPOPX_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(POPOPX_DUAL_ROOT "${POPOPX_ROOT}/dual")

idf_component_register(
    SRCS "popopx_hal_esp32.c"
         "popopx_secure_vault.c"
         "popopx_secure_vault_esp32.c"
         "${POPOPX_DUAL_ROOT}/src/popopx_smp_frame.c"
         "${POPOPX_DUAL_ROOT}/src/popopx_smp_bridge_crypto.c"
         "${POPOPX_DUAL_ROOT}/src/popopx_lora_bridge.c"
         "${POPOPX_ROOT}/core/sha256.c"
         "${POPOPX_ROOT}/core/hmac.c"
         "${POPOPX_ROOT}/core/pal.c"
         "${POPOPX_ROOT}/core/crc32.c"
         "${POPOPX_ROOT}/core/chacha20poly1305.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "${POPOPX_DUAL_ROOT}/include"
                     "${POPOPX_ROOT}/include"
                     "${POPOPX_ROOT}/core"
    PRIV_REQUIRES nvs_flash nvs_sec_provider efuse esp_timer esp_netif
                  mbedtls esp_wifi esp_event esp_hw_support esp_driver_uart
                  esp_driver_spi lwip freertos
)

if(CONFIG_BT_ENABLED)
    idf_component_get_property(bt_lib bt COMPONENT_LIB)
    target_link_libraries(${COMPONENT_LIB} PRIVATE ${bt_lib})
endif()

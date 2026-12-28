set(POPOPX_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../..")

set(POPOPX_LOCAL_CFG_H "$ENV{POPOPX_LOCAL_CFG_H}")
if(NOT POPOPX_LOCAL_CFG_H)
    set(POPOPX_LOCAL_CFG_H
        "${CMAKE_CURRENT_LIST_DIR}/local_bringup_config.example.h")
else()
    get_filename_component(POPOPX_LOCAL_CFG_H "${POPOPX_LOCAL_CFG_H}"
        ABSOLUTE)
endif()
if(NOT EXISTS "${POPOPX_LOCAL_CFG_H}")
    message(FATAL_ERROR "POPOPX_LOCAL_CFG_H not found: ${POPOPX_LOCAL_CFG_H}")
endif()
configure_file("${POPOPX_LOCAL_CFG_H}"
    "${CMAKE_CURRENT_BINARY_DIR}/local_bringup_config.h" COPYONLY)

idf_component_register(
    SRCS
        "main.c"
        "${POPOPX_ROOT}/hal/esp32/popopx_hal_esp32.c"
        "${POPOPX_ROOT}/hal/esp32/popopx_secure_vault.c"
        "${POPOPX_ROOT}/hal/esp32/popopx_secure_vault_esp32.c"
        "${POPOPX_ROOT}/dual/src/popopx_mesh_wire.c"
        "${POPOPX_ROOT}/dual/src/popopx_mesh_envelope.c"
        "${POPOPX_ROOT}/dual/src/popopx_deduplicator.c"
        "${POPOPX_ROOT}/dual/src/popopx_transport_router.c"
        "${POPOPX_ROOT}/dual/src/popopx_relay.c"
        "${POPOPX_ROOT}/dual/src/popopx_ble_relay.c"
        "${POPOPX_ROOT}/dual/src/popopx_lora_bridge.c"
        "${POPOPX_ROOT}/dual/src/popopx_node_pairing.c"
        "${POPOPX_ROOT}/dual/src/popopx_smp_frame.c"
        "${POPOPX_ROOT}/dual/src/popopx_smp_bridge_crypto.c"
        "${POPOPX_ROOT}/core/sha256.c"
        "${POPOPX_ROOT}/core/sha512.c"
        "${POPOPX_ROOT}/core/hmac.c"
        "${POPOPX_ROOT}/core/pal.c"
        "${POPOPX_ROOT}/core/crc32.c"
        "${POPOPX_ROOT}/core/chacha20poly1305.c"
        "${POPOPX_ROOT}/core/curve25519.c"
        "${POPOPX_ROOT}/core/ed25519.c"
        "${POPOPX_ROOT}/pal/baremetal/pal_baremetal.c"
    INCLUDE_DIRS
        "."
        "${POPOPX_ROOT}/hal/esp32/include"
        "${POPOPX_ROOT}/dual/include"
        "${POPOPX_ROOT}/hal/include"
    PRIV_INCLUDE_DIRS
        "${POPOPX_ROOT}/core"
        "${POPOPX_ROOT}/include"
    PRIV_REQUIRES
        bt
        efuse
        esp_driver_spi
        esp_driver_uart
        esp_event
        esp_hw_support
        esp_netif
        esp_psram
        esp_timer
        esp_wifi
        freertos
        lwip
        mbedtls
        nvs_flash
        nvs_sec_provider
        spi_flash
)
target_include_directories(${COMPONENT_LIB} PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}")

idf_component_register(
    SRCS
        "main.c"
        "app_identity.c"
        "app_console.c"
        "app_ota.c"
        "app_ble_mobile.c"
        "app_interop.c"
        "link_uart.c"
        "session_demo.c"
        "thermostat.c"
    INCLUDE_DIRS
        "."
        "../../interop"
    PRIV_REQUIRES
        app_update
        driver
        esp_partition
        esp_timer
        nvs_flash
        spi_flash
)

# The BLE Mobile Profile bridge needs the Bluetooth stack, but IDF resolves
# REQUIRES from an early expansion pass that runs without CONFIG_* values, so
# a conditional PRIV_REQUIRES entry is dropped before the real pass sees it.
# Link bt here instead, where the imported configuration is available: only
# the mobile build links the stack and the default image keeps its previous
# component set and size budget.
if(CONFIG_APP_BLE_MOBILE)
    idf_component_get_property(pecs_bt_lib bt COMPONENT_LIB)
    target_link_libraries(${COMPONENT_LIB} PRIVATE ${pecs_bt_lib})
endif()

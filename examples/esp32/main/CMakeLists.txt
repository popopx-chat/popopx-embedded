set(pecs_priv_requires
    app_update
    driver
    esp_partition
    esp_timer
    nvs_flash
    spi_flash
)
# Only the BLE Mobile Profile bridge pulls in the Bluetooth stack; the
# default image keeps its previous component set and size budget.
if(CONFIG_APP_BLE_MOBILE)
    list(APPEND pecs_priv_requires bt)
endif()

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
        ${pecs_priv_requires}
)

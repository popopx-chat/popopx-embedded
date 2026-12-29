#ifndef POPOPX_LOCAL_BRINGUP_CONFIG_H
#define POPOPX_LOCAL_BRINGUP_CONFIG_H

/*
 * Bring-up configuration template. Copy this file outside the repository,
 * fill in real values, and point POPOPX_LOCAL_CFG_H at the copy when building:
 *
 *   POPOPX_LOCAL_CFG_H=/path/to/local_bringup_config.h idf.py build
 *
 * Never commit a filled-in copy: it carries Wi-Fi credentials and test keys.
 */

#define POPOPX_TEST_WIFI_SSID ""
#define POPOPX_TEST_WIFI_PASSWORD ""
#define POPOPX_TEST_SMP_ALLOW_INSECURE 0
#define POPOPX_TEST_SMP_HOST ""
#define POPOPX_TEST_SMP_PORT 443
#define POPOPX_TEST_SMP_RELAY_ADDRESS ""
#define POPOPX_TEST_SMP_RECIPIENT_FP "popopx-bringup-peer"
#define POPOPX_TEST_SMP_RECIPIENT_KEY_HEX ""
#define POPOPX_TEST_SMP_QUEUE_ID "bringup-queue"
#define POPOPX_TEST_SMP_SLOW_QUEUE_ID "slow-ack"
#define POPOPX_TEST_SMP_CA_PEM "" /* require ECDSA P-256 (prime256v1) or RSA-2048 certs */
/* Optional phone-native 61-byte carrier sender static X25519 private key
 * (64 hex chars). Empty keeps the legacy 60-byte carrier route. */
#define POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX ""
#define POPOPX_TEST_SMP_NATIVE_CARRIER 0
/* Maximum number of ping-* BLE echoes answered per boot (0 disables). */
#define POPOPX_TEST_ECHO_MAX 8
/* Optional printable node id used in the pairing QR (max 64 chars). Empty
 * derives a stable public id from the factory Wi-Fi STA MAC. */
#define POPOPX_TEST_NODE_ID ""
/* Pairing QR validity window in milliseconds (requires SNTP wall clock). */
#define POPOPX_TEST_PAIR_TTL_MS 300000
/* Optional external LoRa (Meshtastic) bridge; disabled by default.
 * lora_transport: 0 none, 1 UART, 2 SPI. */
#define POPOPX_TEST_LORA_ENABLE 0
#define POPOPX_TEST_LORA_TRANSPORT 0
#define POPOPX_TEST_LORA_UART_PORT 1
#define POPOPX_TEST_LORA_UART_TX_GPIO -1
#define POPOPX_TEST_LORA_UART_RX_GPIO -1
#define POPOPX_TEST_LORA_UART_BAUD 115200
#define POPOPX_TEST_LORA_SPI_MOSI_GPIO -1
#define POPOPX_TEST_LORA_SPI_MISO_GPIO -1
#define POPOPX_TEST_LORA_SPI_SCLK_GPIO -1
#define POPOPX_TEST_LORA_SPI_CS_GPIO -1
#define POPOPX_TEST_LORA_SPI_CLOCK_HZ 1000000

#endif /* POPOPX_LOCAL_BRINGUP_CONFIG_H */

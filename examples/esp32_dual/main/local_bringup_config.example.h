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
#define POPOPX_TEST_SMP_CA_PEM ""
/* Optional phone-native 61-byte carrier sender static X25519 private key
 * (64 hex chars). Empty keeps the legacy 60-byte carrier route. */
#define POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX ""
#define POPOPX_TEST_SMP_NATIVE_CARRIER 0

#endif /* POPOPX_LOCAL_BRINGUP_CONFIG_H */

/*
 * POPOPX ESP32-S3 dual-mode bring-up firmware.
 *
 * Boot self-check followed by:
 *   Mode 1  Wi-Fi -> mbedTLS -> local PXSM relay, SMP ACK receipt
 *   Mode 2  BLE GATT peripheral served by the ESP32 HAL, BLE_ACK notify
 *   BP      HAL SMP job queue (depth 4) backpressure burst -> BLE fallback
 *   Mode 3  concurrent Wi-Fi SMP delivery + BLE GATT traffic
 *
 * Additional services:
 *   - encrypted vault for SMP/XFTP server configuration and node key
 *   - authorized QR + 6-digit pairing and encrypted friend channel
 *   - multi-link BLE blind relay and LoRa offline fallback
 *
 * Local secrets come only from POPOPX_LOCAL_CFG_H (kept outside the repo).
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"

#include "esp_chip_info.h"
#include "esp_err.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_psram.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "nvs_flash.h"
#if defined(CONFIG_NVS_ENCRYPTION) && \
    defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
#include "esp_efuse.h"
#include "nvs_sec_provider.h"
#endif

#include "popopx/hal.h"
#include "popopx/hal_esp32.h"
#include "popopx/pecs_pal.h"
#include "popopx/popopx_ble_relay.h"
#include "popopx/popopx_lora_bridge.h"
#include "popopx/popopx_mesh_wire.h"
#include "popopx/popopx_node_pairing.h"
#include "popopx/popopx_secure_vault.h"
#include "popopx/popopx_secure_vault_esp32.h"
#include "popopx/popopx_transport_router.h"
#include "popopx/smp_bridge_crypto.h"

#include "local_bringup_config.h"

#ifndef POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX
#define POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX ""
#endif
#ifndef POPOPX_TEST_SMP_NATIVE_CARRIER
#define POPOPX_TEST_SMP_NATIVE_CARRIER 0
#endif
#ifndef POPOPX_TEST_ECHO_MAX
#define POPOPX_TEST_ECHO_MAX 8
#endif
#ifndef POPOPX_TEST_ECHO_QUEUE_SLOTS
#define POPOPX_TEST_ECHO_QUEUE_SLOTS 4
#endif
#ifndef POPOPX_TEST_NODE_ID
#define POPOPX_TEST_NODE_ID ""
#endif
#ifndef POPOPX_TEST_PAIR_TTL_MS
#define POPOPX_TEST_PAIR_TTL_MS 300000u
#endif
#ifndef POPOPX_TEST_LORA_ENABLE
#define POPOPX_TEST_LORA_ENABLE 0
#endif
#ifndef POPOPX_TEST_LORA_TRANSPORT
#define POPOPX_TEST_LORA_TRANSPORT 0
#endif
#ifndef POPOPX_TEST_LORA_UART_PORT
#define POPOPX_TEST_LORA_UART_PORT 1
#endif
#ifndef POPOPX_TEST_LORA_UART_TX_GPIO
#define POPOPX_TEST_LORA_UART_TX_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_UART_RX_GPIO
#define POPOPX_TEST_LORA_UART_RX_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_UART_BAUD
#define POPOPX_TEST_LORA_UART_BAUD 115200
#endif
#ifndef POPOPX_TEST_LORA_SPI_MOSI_GPIO
#define POPOPX_TEST_LORA_SPI_MOSI_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_SPI_MISO_GPIO
#define POPOPX_TEST_LORA_SPI_MISO_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_SPI_SCLK_GPIO
#define POPOPX_TEST_LORA_SPI_SCLK_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_SPI_CS_GPIO
#define POPOPX_TEST_LORA_SPI_CS_GPIO -1
#endif
#ifndef POPOPX_TEST_LORA_SPI_CLOCK_HZ
#define POPOPX_TEST_LORA_SPI_CLOCK_HZ 1000000
#endif

static const char *TAG = "bringup";

#define LAT_CAP 96u
#define PAIR_QR_RETRY_MS 5000ULL
#define PAIR_REASSEMBLY_MAX 5120u
#define PAIR_MAX_FRAME_OUT 1024u

enum {
    LAT_GROUP_MODE1 = 1,
    LAT_GROUP_BP = 2,
    LAT_GROUP_MODE3 = 3,
};

typedef struct lat_entry {
    uint8_t used;
    uint8_t group;
    uint8_t delivered;
    char id_hex[33];
    uint64_t t_send_ms;
    uint64_t t_done_ms;
} lat_entry;

typedef struct bringup_state {
    popopx_hal_esp32 *hal32;
    popopx_hal hal;
    popopx_transport_router *router;
    SemaphoreHandle_t mu;
    volatile int wifi_got_ip;
    char last_ip[16];
    uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    int has_public_route;
    int native_carrier;
    popopx_vault_esp32_backend vault_backend;
    popopx_vault vault;
    int vault_ready;
    int vault_encrypted;
    popopx_vault_smp_config legacy_smp;
    int legacy_smp_valid;
    popopx_pair_identity pair_identity;
    int pair_identity_ready;
    popopx_pair_store pair_store;
    int pair_store_ready;
    popopx_mesh_assembler pair_assembler;
    uint8_t pair_assembled_buf[PAIR_REASSEMBLY_MAX];
    uint8_t pair_plain[POPOPX_PAIR_CHANNEL_MAX_PLAINTEXT + 1u];
    uint8_t pair_reply[POPOPX_PAIR_CHANNEL_OVERHEAD + 64u];
    uint8_t pair_send_payload[POPOPX_PAIR_CHANNEL_OVERHEAD + 65u];
    uint8_t pair_frame_out[PAIR_MAX_FRAME_OUT];
    uint8_t pair_ack[POPOPX_PAIR_PACKET_MAX];
    char pair_friend_id[POPOPX_PAIR_MAX_ID + 1u];
    char pair_uri[POPOPX_PAIR_URI_MAX];
    char node_id[POPOPX_PAIR_MAX_ID + 1u];
    uint64_t pair_last_qr_ms;
    int pair_qr_deferred_logged;
    popopx_ble_relay ble_relay;
    int ble_relay_ready;
    volatile uint32_t ble_rx_frames;
    volatile uint32_t ble_rx_msgs;
    volatile uint32_t ble_ping_seen;
    volatile uint32_t smp_ack_ok;
    volatile uint32_t smp_ack_bad;
    volatile uint32_t delivered_events;
    volatile uint32_t ble_fallback_events;
    volatile uint32_t pair_hi_ok;
    volatile uint32_t pair_msg_ok;
    volatile uint32_t pair_prov_ok;
    volatile uint32_t pair_err;
    volatile uint32_t lora_rx_frames;
    uint32_t outbox_full_events;
    char echo_pending[POPOPX_TEST_ECHO_QUEUE_SLOTS][POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    size_t echo_pending_len[POPOPX_TEST_ECHO_QUEUE_SLOTS];
    unsigned echo_head;
    unsigned echo_tail;
    unsigned echo_pending_count;
    unsigned echo_max;
    unsigned echo_count;
    char forward_pending[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    volatile size_t forward_pending_len;
    volatile int forward_pending_valid;
    volatile uint32_t ble_forward_ok;
    lat_entry lat[LAT_CAP];
    int mode1_ok;
    int mode2_ok;
    int bp_fallback_hits;
    int bp_delivered;
    int mode3_rounds;
    int mode3_delivered;
} bringup_state;

static bringup_state g;

static uint64_t mono_ms(void)
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static void hex32(const uint8_t id[16], char out[33])
{
    static const char H[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 16; i++) {
        out[i * 2] = H[id[i] >> 4];
        out[i * 2 + 1] = H[id[i] & 0x0f];
    }
    out[32] = '\0';
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (!hex || strlen(hex) != out_len * 2u)
        return -1;
    for (i = 0; i < out_len; i++) {
        unsigned int hi, lo;
        char a = hex[i * 2], b = hex[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = (unsigned)(a - '0');
        else if (a >= 'a' && a <= 'f') hi = (unsigned)(a - 'a' + 10);
        else if (a >= 'A' && a <= 'F') hi = (unsigned)(a - 'A' + 10);
        else return -1;
        if (b >= '0' && b <= '9') lo = (unsigned)(b - '0');
        else if (b >= 'a' && b <= 'f') lo = (unsigned)(b - 'a' + 10);
        else if (b >= 'A' && b <= 'F') lo = (unsigned)(b - 'A' + 10);
        else return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void log_heap(const char *label)
{
    size_t internal_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    size_t internal_min = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    size_t internal_largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    size_t total_free = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
    size_t psram_size = 0;
    size_t psram_free = 0;

#ifdef CONFIG_SPIRAM
    psram_size = esp_psram_get_size();
    psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
#endif
    ESP_LOGI(TAG,
             "HEAP %s internal_free=%u internal_min=%u internal_largest=%u "
             "total_free=%u psram_size=%u psram_free=%u uptime_ms=%" PRIu64,
             label, (unsigned)internal_free, (unsigned)internal_min,
             (unsigned)internal_largest, (unsigned)total_free,
             (unsigned)psram_size, (unsigned)psram_free, mono_ms());
}

static void log_tasks(const char *label)
{
    char *buf = (char *)malloc(2048);
    char *line;
    char *save = NULL;

    if (!buf)
        return;
    buf[0] = '\0';
    vTaskList(buf);
    ESP_LOGI(TAG, "TASKS %s header: name state prio hwm_words", label);
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save))
        ESP_LOGI(TAG, "TASK %s", line);
    free(buf);
}

static void lat_add_locked(uint8_t group, const uint8_t id[16], uint64_t t_send)
{
    size_t i;

    for (i = 0; i < LAT_CAP; i++) {
        if (!g.lat[i].used) {
            g.lat[i].used = 1;
            g.lat[i].group = group;
            g.lat[i].delivered = 0;
            hex32(id, g.lat[i].id_hex);
            g.lat[i].t_send_ms = t_send;
            g.lat[i].t_done_ms = 0;
            return;
        }
    }
}

static int lat_delivered_locked(uint8_t group)
{
    size_t i;
    int n = 0;

    for (i = 0; i < LAT_CAP; i++) {
        if (g.lat[i].used && g.lat[i].group == group && g.lat[i].delivered)
            n++;
    }
    return n;
}

static int lat_snapshot(uint8_t group, const char *id_hex, uint64_t *rtt_ms,
                        uint64_t *min_ms, uint64_t *max_ms, uint64_t *sum_ms,
                        int *count)
{
    size_t i;
    int delivered = 0;
    int n = 0;
    uint64_t min_v = 0, max_v = 0, sum_v = 0;

    xSemaphoreTake(g.mu, portMAX_DELAY);
    for (i = 0; i < LAT_CAP; i++) {
        if (!g.lat[i].used || g.lat[i].group != group)
            continue;
        if (id_hex && strcmp(g.lat[i].id_hex, id_hex) == 0 &&
            g.lat[i].delivered) {
            delivered = 1;
            if (rtt_ms)
                *rtt_ms = g.lat[i].t_done_ms - g.lat[i].t_send_ms;
        }
        if (g.lat[i].delivered) {
            uint64_t rtt = g.lat[i].t_done_ms - g.lat[i].t_send_ms;
            if (n == 0 || rtt < min_v)
                min_v = rtt;
            if (n == 0 || rtt > max_v)
                max_v = rtt;
            sum_v += rtt;
            n++;
        }
    }
    xSemaphoreGive(g.mu);
    if (min_ms) *min_ms = min_v;
    if (max_ms) *max_ms = max_v;
    if (sum_ms) *sum_ms = sum_v;
    if (count) *count = n;
    return delivered;
}

/* ---- Crypto / configuration helpers ------------------------------------ */

static int bytes_nonzero(const uint8_t *buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (buf[i] != 0u)
            return 1;
    }
    return 0;
}

static int copy_cstr(char *dst, size_t cap, const char *src)
{
    size_t n;

    if (!dst || !src || cap == 0u)
        return -1;
    n = strlen(src);
    if (n >= cap)
        return -1;
    memcpy(dst, src, n + 1u);
    return 0;
}

static int pal_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static uint64_t pal_time_ms(void *ctx)
{
    (void)ctx;
    return mono_ms();
}

static void pal_install(void)
{
    popopx_pal_baremetal_set_entropy(pal_entropy, NULL);
    popopx_pal_baremetal_set_time(pal_time_ms, NULL);
    popopx_pal_set(popopx_pal_baremetal());
}

static int smp_config_usable(const popopx_vault_smp_config *smp)
{
    return smp && smp->present && smp->recipient_fp[0] != '\0' &&
           smp->relay_address[0] != '\0' &&
           bytes_nonzero(smp->recipient_key, sizeof(smp->recipient_key));
}

static const popopx_vault_smp_config *active_smp_locked(void)
{
    if (g.vault_ready && g.vault.has_record && g.vault.record.has_smp &&
        smp_config_usable(&g.vault.record.smp))
        return &g.vault.record.smp;
    if (g.legacy_smp_valid && smp_config_usable(&g.legacy_smp))
        return &g.legacy_smp;
    return NULL;
}

static const char *current_recipient_fp_locked(void)
{
    const popopx_vault_smp_config *smp = active_smp_locked();

    if (smp)
        return smp->recipient_fp;
    return POPOPX_TEST_SMP_RECIPIENT_FP;
}

static int apply_vault_runtime_locked(void)
{
    const popopx_vault_smp_config *smp;
    popopx_router_smp_route route;
    int rc;

    if (!g.router)
        return POPOPX_ROUTER_ERR_ARG;
    g.has_public_route = 0;
    smp = active_smp_locked();
    if (!smp) {
        memset(g.recipient_key, 0, sizeof(g.recipient_key));
        ESP_LOGI(TAG, "ROUTE apply none has_public_route=0");
        return POPOPX_ROUTER_ERR_NOT_FOUND;
    }
    memset(&route, 0, sizeof(route));
    route.mode = g.native_carrier ? POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_NATIVE_V1
                                  : POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2;
    route.relay_address = smp->relay_address;
    memcpy(route.recipient_key, smp->recipient_key,
           sizeof(route.recipient_key));
    route.queue_id = smp->queue_id;
    memcpy(g.recipient_key, smp->recipient_key, sizeof(g.recipient_key));
    rc = popopx_transport_router_set_route(g.router, smp->recipient_fp,
                                           &route);
    g.has_public_route = rc == POPOPX_ROUTER_OK ? 1 : 0;
    ESP_LOGI(TAG,
             "ROUTE apply rc=%d mode=%s fp_len=%u relay_len=%u "
             "queue_len=%u key_len=%u native_carrier=%d has_public_route=%d",
             rc,
             g.native_carrier ? "PUBLIC_BRIDGE_NATIVE_V1"
                              : "PUBLIC_BRIDGE_V2",
             (unsigned)strlen(smp->recipient_fp),
             (unsigned)strlen(smp->relay_address),
             (unsigned)strlen(smp->queue_id),
             (unsigned)sizeof(route.recipient_key), g.native_carrier,
             g.has_public_route);
    return rc;
}

static void vault_bringup(void)
{
    popopx_vault_backend ops;
    int rc;

    memset(&ops, 0, sizeof(ops));
    rc = popopx_vault_esp32_backend_init(&g.vault_backend, &ops, NULL, NULL);
    if (rc != POPOPX_VAULT_OK) {
        ESP_LOGE(TAG, "VAULT backend init failed rc=%d", rc);
        g.vault_ready = 0;
        return;
    }
    g.vault_encrypted = g.vault_backend.encrypted_partition ? 1 : 0;
    rc = popopx_vault_init(&g.vault, &ops);
    if (rc != POPOPX_VAULT_OK) {
        ESP_LOGE(TAG, "VAULT init failed rc=%d", rc);
        popopx_vault_esp32_backend_deinit(&g.vault_backend);
        g.vault_ready = 0;
        return;
    }
    rc = popopx_vault_load(&g.vault);
    if (rc == POPOPX_VAULT_OK) {
        g.vault_ready = 1;
        ESP_LOGI(TAG,
                 "VAULT loaded hw_nvs_enc=%d vault_sw_enc=%d has_smp=%d "
                 "has_xftp=%d has_node_key=%d",
                 g.vault_encrypted, g.vault_encrypted ? 0 : 1,
                 g.vault.record.has_smp ? 1 : 0,
                 g.vault.record.has_xftp ? 1 : 0,
                 g.vault.record.has_node_key ? 1 : 0);
    } else if (rc == POPOPX_VAULT_ERR_NOT_FOUND) {
        g.vault_ready = 1;
        ESP_LOGI(TAG, "VAULT empty hw_nvs_enc=%d vault_sw_enc=%d",
                 g.vault_encrypted, g.vault_encrypted ? 0 : 1);
    } else {
        ESP_LOGW(TAG,
                 "VAULT load rejected rc=%d hw_nvs_enc=%d vault_sw_enc=%d "
                 "(record left unavailable)",
                 rc, g.vault_encrypted, g.vault_encrypted ? 0 : 1);
        g.vault_ready = 0;
    }
}

static void legacy_smp_prepare(void)
{
    uint8_t key[POPOPX_SMP_BRIDGE_KEY_LEN];

    memset(&g.legacy_smp, 0, sizeof(g.legacy_smp));
    memset(key, 0, sizeof(key));
    g.legacy_smp_valid = 0;
    if (POPOPX_TEST_SMP_RELAY_ADDRESS[0] == '\0' ||
        POPOPX_TEST_SMP_RECIPIENT_FP[0] == '\0' ||
        hex_decode(POPOPX_TEST_SMP_RECIPIENT_KEY_HEX, key, sizeof(key)) != 0 ||
        !bytes_nonzero(key, sizeof(key))) {
        mbedtls_platform_zeroize(key, sizeof(key));
        return;
    }
    if (copy_cstr(g.legacy_smp.host, sizeof(g.legacy_smp.host),
                  POPOPX_TEST_SMP_HOST) != 0 ||
        copy_cstr(g.legacy_smp.relay_address,
                  sizeof(g.legacy_smp.relay_address),
                  POPOPX_TEST_SMP_RELAY_ADDRESS) != 0 ||
        copy_cstr(g.legacy_smp.queue_id, sizeof(g.legacy_smp.queue_id),
                  POPOPX_TEST_SMP_QUEUE_ID) != 0 ||
        copy_cstr(g.legacy_smp.recipient_fp,
                  sizeof(g.legacy_smp.recipient_fp),
                  POPOPX_TEST_SMP_RECIPIENT_FP) != 0) {
        mbedtls_platform_zeroize(key, sizeof(key));
        mbedtls_platform_zeroize(&g.legacy_smp, sizeof(g.legacy_smp));
        return;
    }
    g.legacy_smp.port = (uint16_t)POPOPX_TEST_SMP_PORT;
    memcpy(g.legacy_smp.recipient_key, key, sizeof(key));
    g.legacy_smp.present = 1u;
    g.legacy_smp_valid = 1;
    mbedtls_platform_zeroize(key, sizeof(key));
}

static void legacy_smp_import(void)
{
    int rc;

    if (!g.vault_ready || !g.legacy_smp_valid)
        return;
    if (g.vault.has_record && g.vault.record.has_smp &&
        g.vault.record.smp.present)
        return;
    rc = popopx_vault_update_smp(&g.vault, &g.legacy_smp);
    if (rc == POPOPX_VAULT_OK) {
        ESP_LOGI(TAG, "VAULT imported legacy SMP config");
        mbedtls_platform_zeroize(&g.legacy_smp, sizeof(g.legacy_smp));
        g.legacy_smp_valid = 0;
    } else {
        ESP_LOGW(TAG, "VAULT legacy SMP import failed rc=%d", rc);
    }
}

static int legacy_node_key_get(uint8_t out[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    memset(out, 0, POPOPX_SMP_BRIDGE_KEY_LEN);
    if (POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX[0] == '\0')
        return 0;
    if (hex_decode(POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX, out,
                   POPOPX_SMP_BRIDGE_KEY_LEN) != 0 ||
        !bytes_nonzero(out, POPOPX_SMP_BRIDGE_KEY_LEN)) {
        mbedtls_platform_zeroize(out, POPOPX_SMP_BRIDGE_KEY_LEN);
        return 0;
    }
    return 1;
}

static int node_id_prepare(void)
{
    const char *cfg_id = POPOPX_TEST_NODE_ID;
    size_t i;
    size_t n;

    memset(g.node_id, 0, sizeof(g.node_id));
    if (cfg_id[0] != '\0') {
        n = strlen(cfg_id);
        if (n > POPOPX_PAIR_MAX_ID)
            return -1;
        for (i = 0; i < n; i++) {
            unsigned char c = (unsigned char)cfg_id[i];
            if (c < 0x21u || c > 0x7eu)
                return -1;
        }
        memcpy(g.node_id, cfg_id, n + 1u);
        return 0;
    }
    {
        uint8_t mac[6] = {0};
        esp_err_t err = esp_read_mac(mac, ESP_MAC_WIFI_STA);
        if (err == ESP_OK) {
            snprintf(g.node_id, sizeof(g.node_id), "popopx-esp-%02x%02x%02x",
                     (unsigned)mac[3], (unsigned)mac[4], (unsigned)mac[5]);
        } else {
            uint32_t r = esp_random() & 0xffffffu;
            snprintf(g.node_id, sizeof(g.node_id), "popopx-esp-%06x",
                     (unsigned)r);
        }
    }
    return g.node_id[0] != '\0' ? 0 : -1;
}

static int node_key_prepare(uint8_t node_key[POPOPX_SMP_BRIDGE_KEY_LEN])
{
    uint8_t pub[POPOPX_SMP_BRIDGE_KEY_LEN];
    int rc;

    memset(node_key, 0, POPOPX_SMP_BRIDGE_KEY_LEN);
    if (g.vault_ready && g.vault.has_record &&
        g.vault.record.has_node_key &&
        bytes_nonzero(g.vault.record.node_private_key,
                      sizeof(g.vault.record.node_private_key))) {
        memcpy(node_key, g.vault.record.node_private_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        ESP_LOGI(TAG, "NODE_KEY source=vault");
        return 0;
    }
    if (legacy_node_key_get(node_key)) {
        ESP_LOGI(TAG, "NODE_KEY source=legacy");
        if (g.vault_ready) {
            rc = popopx_vault_update_node_key(&g.vault, node_key);
            ESP_LOGI(TAG, "VAULT node key import rc=%d", rc);
        }
        return 0;
    }
    memset(pub, 0, sizeof(pub));
    rc = popopx_smp_bridge_generate_keypair(node_key, pub);
    mbedtls_platform_zeroize(pub, sizeof(pub));
    if (rc != 0) {
        mbedtls_platform_zeroize(node_key, POPOPX_SMP_BRIDGE_KEY_LEN);
        ESP_LOGE(TAG, "NODE_KEY generate failed rc=%d", rc);
        return -1;
    }
    ESP_LOGI(TAG, "NODE_KEY source=generated");
    if (g.vault_ready) {
        rc = popopx_vault_update_node_key(&g.vault, node_key);
        ESP_LOGI(TAG, "VAULT node key persist rc=%d", rc);
    }
    return 0;
}

/* ---- Pairing BLE transport (frames are opaque Mesh packets) ------------ */

static int send_pair_packet_locked(uint8_t link, uint8_t type,
                                   const uint8_t *payload, size_t payload_len,
                                   const uint8_t reply_to[8])
{
    popopx_mesh_packet pkt;
    size_t out_len = 0;
    int rc;
    uint64_t wall;

    if (!payload || payload_len == 0u ||
        payload_len > sizeof(g.pair_frame_out) - 100u)
        return POPOPX_MESH_ERR_BUFFER;
    memset(&pkt, 0, sizeof(pkt));
    pkt.version = POPOPX_MESH_PACKET_VERSION;
    pkt.type = type;
    pkt.ttl = POPOPX_MESH_HOP_TTL_DEFAULT;
    wall = popopx_hal_wall_time_ms(&g.hal);
    pkt.timestamp = wall != 0 ? wall / 1000u : mono_ms() / 1000u;
    memcpy(pkt.sender_id, "ESP32S3!", POPOPX_MESH_SENDER_BYTES);
    if (reply_to && bytes_nonzero(reply_to, POPOPX_MESH_RECIPIENT_BYTES)) {
        pkt.flags |= POPOPX_MESH_FLAG_RECIPIENT;
        pkt.has_recipient = 1u;
        memcpy(pkt.recipient_id, reply_to, POPOPX_MESH_RECIPIENT_BYTES);
    }
    pkt.payload = payload;
    pkt.payload_length = payload_len;
    rc = popopx_mesh_packet_encode(&pkt, 0, g.pair_frame_out,
                                   sizeof(g.pair_frame_out), &out_len);
    if (rc == POPOPX_MESH_OK) {
        if (link < POPOPX_HAL_ESP32_MAX_BLE_LINKS)
            rc = popopx_hal_esp32_ble_send_link(g.hal32, link,
                                                g.pair_frame_out, out_len);
        else
            rc = POPOPX_HAL_ERR_ARG;
        if (rc != POPOPX_HAL_OK) {
            ESP_LOGW(TAG, "PAIR_TX link send failed link=%u rc=%d, broadcast",
                     (unsigned)link, rc);
            rc = popopx_hal_ble_send(&g.hal, g.pair_frame_out, out_len);
        }
    }
    ESP_LOGI(TAG, "PAIR_TX type=0x%02x link=%u len=%u rc=%d",
             (unsigned)type, (unsigned)link, (unsigned)payload_len, rc);
    mbedtls_platform_zeroize(g.pair_frame_out, out_len != 0u ? out_len
                                                            : sizeof(g.pair_frame_out));
    return rc;
}

static void handle_pair_request_locked(uint8_t link,
                                       const uint8_t sender[8],
                                       const uint8_t *payload, size_t len)
{
    const uint8_t *blob;
    size_t blob_len;
    uint8_t kind;
    int rc;

    if (!g.pair_store_ready || !payload || len == 0u) {
        g.pair_err++;
        return;
    }
    if (len >= 4u && memcmp(payload, "PXH1", 4u) == 0) {
        uint64_t wall = popopx_hal_wall_time_ms(&g.hal);
        size_t ack_len = 0;
        char friend_id[POPOPX_PAIR_MAX_ID + 1u];

        if (wall == 0u) {
            g.pair_err++;
            ESP_LOGW(TAG, "PAIR_HELLO rejected wall clock unavailable");
            return;
        }
        memset(g.pair_ack, 0, sizeof(g.pair_ack));
        memset(friend_id, 0, sizeof(friend_id));
        rc = popopx_pair_store_accept_hello(
            &g.pair_store, &g.hal, payload, len, wall, g.pair_ack,
            sizeof(g.pair_ack), &ack_len, friend_id);
        if (rc == POPOPX_PAIR_OK) {
            g.pair_hi_ok++;
            g.pair_last_qr_ms = 0;
            ESP_LOGI(TAG, "PAIR_HELLO ok friend_len=%u ack_len=%u",
                     (unsigned)strlen(friend_id), (unsigned)ack_len);
            rc = send_pair_packet_locked(link, POPOPX_MESH_TYPE_PAIRING_ACK,
                                         g.pair_ack, ack_len, sender);
        } else {
            g.pair_err++;
            ESP_LOGW(TAG, "PAIR_HELLO rejected rc=%d", rc);
        }
        mbedtls_platform_zeroize(g.pair_ack, sizeof(g.pair_ack));
        mbedtls_platform_zeroize(friend_id, sizeof(friend_id));
        return;
    }
    if (payload[0] != POPOPX_PAIR_CHANNEL_MESSAGE &&
        payload[0] != POPOPX_PAIR_CHANNEL_PROVISION) {
        g.pair_err++;
        ESP_LOGW(TAG, "PAIR_REQUEST unknown kind len=%u",
                 (unsigned)len);
        return;
    }
    kind = payload[0];
    blob = payload + 1u;
    blob_len = len - 1u;
    memset(g.pair_friend_id, 0, sizeof(g.pair_friend_id));
    memset(g.pair_plain, 0, sizeof(g.pair_plain));
    if (kind == POPOPX_PAIR_CHANNEL_MESSAGE) {
        size_t plain_len = 0;
        size_t sealed_len = 0;

        rc = popopx_pair_channel_open_for_node(
            &g.pair_store, kind, blob, blob_len, g.pair_friend_id,
            g.pair_plain, sizeof(g.pair_plain), &plain_len);
        if (rc == POPOPX_PAIR_OK) {
            size_t send_len = 0;

            g.pair_msg_ok++;
            ESP_LOGI(TAG, "PAIR_MSG ok friend_len=%u plain_len=%u",
                     (unsigned)strlen(g.pair_friend_id),
                     (unsigned)plain_len);
            rc = popopx_pair_channel_seal_node(
                &g.pair_store, g.pair_friend_id, kind,
                (const uint8_t *)"ACK", 3u, g.pair_reply,
                sizeof(g.pair_reply), &sealed_len);
            if (rc == POPOPX_PAIR_OK &&
                sealed_len + 1u <= sizeof(g.pair_send_payload)) {
                g.pair_send_payload[0] = kind;
                memcpy(g.pair_send_payload + 1u, g.pair_reply, sealed_len);
                send_len = sealed_len + 1u;
                (void)send_pair_packet_locked(
                    link, POPOPX_MESH_TYPE_PAIRING_ACK,
                    g.pair_send_payload, send_len, sender);
            } else {
                ESP_LOGW(TAG, "PAIR_MSG reply seal failed rc=%d", rc);
            }
        } else {
            g.pair_err++;
            ESP_LOGW(TAG, "PAIR_MSG rejected rc=%d", rc);
        }
    } else {
        size_t sealed_len = 0;

        if (!g.vault_ready) {
            g.pair_err++;
            ESP_LOGW(TAG, "PAIR_PROV rejected vault unavailable");
        } else {
            rc = popopx_pair_receive_provision(
                &g.pair_store, blob, blob_len, &g.vault,
                g.pair_friend_id);
            if (rc == POPOPX_PAIR_OK) {
                const char reply[] = "PROVISION_OK";

                g.pair_prov_ok++;
                ESP_LOGI(TAG,
                         "PAIR_PROV ok friend_len=%u has_smp=%d has_xftp=%d",
                         (unsigned)strlen(g.pair_friend_id),
                         g.vault.record.has_smp ? 1 : 0,
                         g.vault.record.has_xftp ? 1 : 0);
                (void)apply_vault_runtime_locked();
                rc = popopx_pair_channel_seal_node(
                    &g.pair_store, g.pair_friend_id, kind,
                    (const uint8_t *)reply, sizeof(reply) - 1u,
                    g.pair_reply, sizeof(g.pair_reply), &sealed_len);
                if (rc == POPOPX_PAIR_OK &&
                    sealed_len + 1u <= sizeof(g.pair_send_payload)) {
                    g.pair_send_payload[0] = kind;
                    memcpy(g.pair_send_payload + 1u, g.pair_reply,
                           sealed_len);
                    (void)send_pair_packet_locked(
                        link, POPOPX_MESH_TYPE_PAIRING_ACK,
                        g.pair_send_payload, sealed_len + 1u, sender);
                } else {
                    ESP_LOGW(TAG, "PAIR_PROV reply seal failed rc=%d", rc);
                }
            } else {
                g.pair_err++;
                ESP_LOGW(TAG, "PAIR_PROV rejected rc=%d", rc);
            }
        }
    }
    mbedtls_platform_zeroize(g.pair_plain, sizeof(g.pair_plain));
    mbedtls_platform_zeroize(g.pair_reply, sizeof(g.pair_reply));
    mbedtls_platform_zeroize(g.pair_send_payload,
                             sizeof(g.pair_send_payload));
    mbedtls_platform_zeroize(g.pair_friend_id, sizeof(g.pair_friend_id));
}

static void handle_ble_local_frame_locked(uint8_t source_link,
                                          const uint8_t *frame, size_t len)
{
    popopx_mesh_packet pkt;
    int pair_only = 0;
    int rc;

    if (popopx_mesh_packet_decode(frame, len, &pkt) == POPOPX_MESH_OK &&
        memcmp(pkt.sender_id, "ESP32S3!", POPOPX_MESH_SENDER_BYTES) != 0) {
        if (pkt.type == POPOPX_MESH_TYPE_FRAGMENT) {
            popopx_mesh_fragment_header fh;

            memset(&fh, 0, sizeof(fh));
            if (popopx_mesh_fragment_header_parse(&pkt, &fh) ==
                    POPOPX_MESH_OK &&
                (fh.original_type == POPOPX_MESH_TYPE_PAIRING_REQUEST ||
                 fh.original_type == POPOPX_MESH_TYPE_PAIRING_ACK)) {
                popopx_mesh_assembler_outcome outcome;
                size_t complete_len = 0;

                pair_only = 1;
                memset(&outcome, 0, sizeof(outcome));
                rc = popopx_mesh_assembler_append(
                    &g.pair_assembler, &pkt, mono_ms(),
                    g.pair_assembled_buf, sizeof(g.pair_assembled_buf),
                    &complete_len, &outcome);
                if (rc == POPOPX_MESH_OK &&
                    outcome.kind == POPOPX_MESH_APPEND_COMPLETE &&
                    outcome.original_type ==
                        POPOPX_MESH_TYPE_PAIRING_REQUEST) {
                    handle_pair_request_locked(source_link, pkt.sender_id,
                                               g.pair_assembled_buf,
                                               complete_len);
                    mbedtls_platform_zeroize(g.pair_assembled_buf,
                                             sizeof(g.pair_assembled_buf));
                }
            }
        } else if (pkt.type == POPOPX_MESH_TYPE_PAIRING_REQUEST) {
            pair_only = 1;
            handle_pair_request_locked(source_link, pkt.sender_id, pkt.payload,
                                       pkt.payload_length);
        } else if (pkt.type == POPOPX_MESH_TYPE_PAIRING_ACK) {
            pair_only = 1;
        }
    }
    if (!pair_only)
        (void)popopx_transport_router_on_ble_frame(g.router, frame, len);
}

static int ble_relay_local_cb(void *ctx, uint8_t source_link,
                              const uint8_t *frame, size_t len)
{
    (void)ctx;
    g.ble_rx_frames++;
    handle_ble_local_frame_locked(source_link, frame, len);
    return 0;
}

static int ble_relay_send_cb(void *ctx, uint8_t target_link,
                             const uint8_t *frame, size_t len)
{
    (void)ctx;
    return popopx_hal_esp32_ble_send_link(g.hal32, target_link, frame, len) ==
                   POPOPX_HAL_OK
               ? 0
               : -1;
}

static void ble_rx_link_callback(void *ctx, uint8_t link,
                                 const uint8_t *frame, size_t len)
{
    uint32_t mask;
    popopx_ble_relay_result relay_rc;
    int router_len;
    (void)ctx;

    xSemaphoreTake(g.mu, portMAX_DELAY);
    mask = popopx_hal_esp32_ble_link_mask(g.hal32);
    if (g.ble_relay_ready) {
        unsigned i;
        for (i = 0; i < POPOPX_BLE_RELAY_MAX_LINKS; i++)
            popopx_ble_relay_set_link(&g.ble_relay, (uint8_t)i,
                                      (mask & (1u << i)) != 0u ? 1 : 0);
        relay_rc = popopx_ble_relay_ingest(
            &g.ble_relay, link, frame, len, mono_ms(), ble_relay_local_cb,
            NULL, ble_relay_send_cb, NULL);
    } else {
        g.ble_rx_frames++;
        handle_ble_local_frame_locked(link, frame, len);
        relay_rc = POPOPX_BLE_RELAY_NO_TARGET;
    }
    router_len = (int)len;
    xSemaphoreGive(g.mu);
    ESP_LOGI(TAG,
             "BLE_RX link=%u len=%d relay_rc=%d rx_worker_hwm_words=%u",
             (unsigned)link, router_len, (int)relay_rc,
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

static void lora_rx_callback(void *ctx, const uint8_t *frame, size_t len)
{
    int rc;
    (void)ctx;

    xSemaphoreTake(g.mu, portMAX_DELAY);
    g.lora_rx_frames++;
    rc = popopx_transport_router_on_lora_frame(g.router, frame, len);
    xSemaphoreGive(g.mu);
    ESP_LOGI(TAG, "LORA_RX len=%u router_rc=%d", (unsigned)len, rc);
}

static void pair_service_qr_locked(void)
{
    uint64_t wall;
    uint64_t now;
    uint32_t code = 0;
    char code_str[POPOPX_PAIR_CODE_LEN + 1u];
    size_t uri_len = 0;
    int rc;

    if (!g.pair_store_ready || !g.pair_identity_ready)
        return;
    wall = popopx_hal_wall_time_ms(&g.hal);
    now = mono_ms();
    if (g.pair_store.has_pending && wall != 0u &&
        wall <= g.pair_store.pending_qr.expires_ms)
        return;
    if (wall == 0u) {
        if (!g.pair_qr_deferred_logged) {
            g.pair_qr_deferred_logged = 1;
            ESP_LOGW(TAG, "PAIR_QR deferred: wall clock not synced");
        }
        return;
    }
    if (g.pair_store.has_pending) {
        memset(&g.pair_store.pending_qr, 0,
               sizeof(g.pair_store.pending_qr));
        g.pair_store.has_pending = 0;
    } else if (g.pair_last_qr_ms != 0u &&
               now - g.pair_last_qr_ms < PAIR_QR_RETRY_MS) {
        return;
    }
    rc = popopx_pair_code_generate(&code);
    if (rc != POPOPX_PAIR_OK) {
        ESP_LOGW(TAG, "PAIR_QR code generate failed rc=%d", rc);
        return;
    }
    rc = popopx_pair_format_code(code, code_str);
    if (rc != POPOPX_PAIR_OK) {
        memset(code_str, 0, sizeof(code_str));
        ESP_LOGW(TAG, "PAIR_QR code format failed rc=%d", rc);
        return;
    }
    rc = popopx_pair_store_begin(
        &g.pair_store, POPOPX_PAIR_CAP_ALL, code, wall,
        (uint64_t)POPOPX_TEST_PAIR_TTL_MS, NULL, g.pair_uri,
        sizeof(g.pair_uri), &uri_len);
    if (rc == POPOPX_PAIR_OK) {
        g.pair_last_qr_ms = now;
        g.pair_qr_deferred_logged = 0;
        ESP_LOGI(TAG,
                 "PAIR_QR node_id=%s code=%s ttl_ms=%u uri_len=%u uri=\"%s\"",
                 g.node_id, code_str, (unsigned)POPOPX_TEST_PAIR_TTL_MS,
                 (unsigned)uri_len, g.pair_uri);
    } else {
        ESP_LOGW(TAG, "PAIR_QR generate failed rc=%d", rc);
    }
    memset(code_str, 0, sizeof(code_str));
}

static unsigned pair_store_friend_count(const popopx_pair_store *store)
{
    unsigned i;
    unsigned n = 0;

    if (!store)
        return 0;
    for (i = 0; i < POPOPX_PAIR_MAX_FRIENDS; i++) {
        if (store->friends[i].used)
            n++;
    }
    return n;
}

#if defined(CONFIG_NVS_ENCRYPTION) && \
    defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
static int hmac_efuse_key_ready(void)
{
    unsigned key_id = (unsigned)CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID;
    esp_efuse_block_t block;

    if (key_id >= (unsigned)(EFUSE_BLK_KEY_MAX - EFUSE_BLK_KEY0))
        return 0;
    block = (esp_efuse_block_t)(EFUSE_BLK_KEY0 + (esp_efuse_block_t)key_id);
    return esp_efuse_get_key_purpose(block) == ESP_EFUSE_KEY_PURPOSE_HMAC_UP;
}
#endif

static void nvs_bringup(void)
{
    esp_err_t err = ESP_FAIL;

#if defined(CONFIG_NVS_ENCRYPTION) && \
    defined(CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
    if (!hmac_efuse_key_ready()) {
        ESP_LOGW(TAG,
                 "NVS nvs hardware encryption unavailable (HMAC eFuse key ID "
                 "%d not provisioned); hw_nvs_enc=0 using plain partition",
                 (int)CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID);
    } else {
        nvs_sec_config_hmac_t scheme_cfg = NVS_SEC_PROVIDER_CFG_HMAC_DEFAULT();
        nvs_sec_scheme_t *scheme = NULL;
        nvs_sec_cfg_t cfg;

        memset(&cfg, 0, sizeof(cfg));
        err = nvs_sec_provider_register_hmac(&scheme_cfg, &scheme);
        if (err == ESP_OK) {
            err = nvs_flash_read_security_cfg_v2(scheme, &cfg);
            if (err == ESP_OK) {
                err = nvs_flash_secure_init_partition("nvs", &cfg);
                if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
                    err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
                    if (nvs_flash_erase_partition("nvs") == ESP_OK)
                        err = nvs_flash_secure_init_partition("nvs", &cfg);
                }
            }
            mbedtls_platform_zeroize(&cfg, sizeof(cfg));
            if (scheme)
                (void)nvs_sec_provider_deregister(scheme);
        }
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "NVS nvs encrypted partition ready (hw_nvs_enc=1)");
            return;
        }
        ESP_LOGW(TAG,
                 "NVS encrypted nvs unavailable (%s); using plain partition",
                 esp_err_to_name(err));
    }
#endif
    err = nvs_flash_init_partition("nvs");
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        if (nvs_flash_erase_partition("nvs") == ESP_OK)
            err = nvs_flash_init_partition("nvs");
    }
    if (err != ESP_OK)
        ESP_LOGE(TAG, "NVS plain partition init failed: %s",
                 esp_err_to_name(err));
    else
        ESP_LOGI(TAG, "NVS plain partition ready (hw_nvs_enc=0)");
}

/* ---- Router / HAL callbacks (invoked while g.mu is held) --------------- */

static void router_on_message(void *ctx, const popopx_transport_router_message *msg)
{
    char body[129];
    size_t n;
    size_t i;
    const char *src;
    (void)ctx;

    n = msg->payload_len < sizeof(body) - 1u ? msg->payload_len : sizeof(body) - 1u;
    memcpy(body, msg->payload, n);
    body[n] = '\0';
    for (i = 0; i < n; i++) {
        if ((unsigned char)body[i] < 0x20u || (unsigned char)body[i] > 0x7eu)
            body[i] = '?';
    }
    src = msg->source == POPOPX_ROUTER_SOURCE_SMP
              ? "smp"
              : (msg->source == POPOPX_ROUTER_SOURCE_LORA ? "lora" : "ble");
    ESP_LOGI(TAG, "MSG source=%s id=%.*s len=%u body=\"%s\"", src,
             (int)msg->id_len, msg->id, (unsigned)msg->payload_len, body);
    if (msg->source == POPOPX_ROUTER_SOURCE_BLE) {
        g.ble_rx_msgs++;
        if (g.has_public_route && !g.forward_pending_valid &&
            msg->payload_len <= sizeof(g.forward_pending)) {
            memcpy(g.forward_pending, msg->payload, msg->payload_len);
            g.forward_pending_len = msg->payload_len;
            g.forward_pending_valid = 1;
        }
        if (strncmp(body, "ping-", 5) == 0) {
            g.ble_ping_seen++;
            if (g.echo_pending_count < POPOPX_TEST_ECHO_QUEUE_SLOTS &&
                g.echo_count + g.echo_pending_count < g.echo_max &&
                msg->payload_len < POPOPX_ROUTER_MAX_PAYLOAD_BYTES) {
                unsigned slot = g.echo_tail;
                memcpy(g.echo_pending[slot], msg->payload,
                       msg->payload_len);
                g.echo_pending[slot][msg->payload_len] = '\0';
                g.echo_pending_len[slot] = msg->payload_len;
                g.echo_tail =
                    (g.echo_tail + 1u) % POPOPX_TEST_ECHO_QUEUE_SLOTS;
                g.echo_pending_count++;
            }
        }
    }
}

static void router_on_status(void *ctx, const popopx_outbox_record *rec,
                             uint8_t old_status)
{
    (void)ctx;
    ESP_LOGI(TAG,
             "OUTBOX id=%s %s->%s flags=0x%02x smp_tx=%u ble_tx=%u len=%u",
             rec->id_hex, popopx_transport_router_status_name(old_status),
             popopx_transport_router_status_name(rec->status),
             (unsigned)rec->flags, (unsigned)rec->smp_tx_count,
             (unsigned)rec->ble_tx_count, (unsigned)rec->payload_len);
    if (old_status == POPOPX_OUTBOX_PENDING &&
        rec->status == POPOPX_OUTBOX_BLE_SENT)
        g.ble_fallback_events++;
    if (rec->status == POPOPX_OUTBOX_DELIVERED) {
        uint64_t now = mono_ms();
        size_t i;
        g.delivered_events++;
        for (i = 0; i < LAT_CAP; i++) {
            if (g.lat[i].used && !g.lat[i].delivered &&
                strcmp(g.lat[i].id_hex, rec->id_hex) == 0) {
                g.lat[i].delivered = 1;
                g.lat[i].t_done_ms = now;
                ESP_LOGI(TAG, "LAT id=%s group=%u rtt_ms=%" PRIu64,
                         rec->id_hex, (unsigned)g.lat[i].group,
                         now - g.lat[i].t_send_ms);
                break;
            }
        }
    }
}

static void smp_ack_callback(void *ctx, uint16_t status, const char *shared_msg_id)
{
    (void)ctx;
    ESP_LOGI(TAG, "SMP_ACK status=%u shared_msg_id=%s t_ms=%" PRIu64,
             (unsigned)status, shared_msg_id ? shared_msg_id : "(null)",
             mono_ms());
    xSemaphoreTake(g.mu, portMAX_DELAY);
    if (status == 0 && shared_msg_id &&
        popopx_transport_router_on_smp_ack(g.router, shared_msg_id) ==
            POPOPX_ROUTER_OK)
        g.smp_ack_ok++;
    else
        g.smp_ack_bad++;
    xSemaphoreGive(g.mu);
}

/* ---- Pump helpers ------------------------------------------------------- */

static void pump_tick(void)
{
    uint32_t mask;
    unsigned i;

    xSemaphoreTake(g.mu, portMAX_DELAY);
    if (g.ble_relay_ready) {
        mask = popopx_hal_esp32_ble_link_mask(g.hal32);
        for (i = 0; i < POPOPX_BLE_RELAY_MAX_LINKS; i++)
            popopx_ble_relay_set_link(&g.ble_relay, (uint8_t)i,
                                      (mask & (1u << i)) != 0u ? 1 : 0);
    }
    (void)popopx_mesh_assembler_prune(&g.pair_assembler, mono_ms());
    if (g.router)
        popopx_transport_router_tick(g.router);
    pair_service_qr_locked();
    xSemaphoreGive(g.mu);
}

static void service_pending_echo(void)
{
    xSemaphoreTake(g.mu, portMAX_DELAY);
    if (g.forward_pending_valid) {
        uint8_t id[16];
        char hex[33] = "-";
        size_t flen = g.forward_pending_len;
        const char *fp = current_recipient_fp_locked();
        int rc;

        g.forward_pending_valid = 0;
        rc = popopx_send_message(g.router, fp,
                                 (const uint8_t *)g.forward_pending, flen, id);
        if (rc == POPOPX_ROUTER_OK) {
            hex32(id, hex);
            g.ble_forward_ok++;
        }
        ESP_LOGI(TAG,
                 "BLE_FWD queued rc=%d id=%s len=%u recipient_fp_len=%u "
                 "route=%s",
                 rc, hex, (unsigned)flen, (unsigned)strlen(fp),
                 g.native_carrier ? "PUBLIC_BRIDGE_NATIVE_V1"
                                  : "PUBLIC_BRIDGE_V2");
    }
    if (g.echo_pending_count > 0u) {
        char payload[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
        uint8_t id[16];
        char hex[33] = "-";
        unsigned slot = g.echo_head;
        const char *queued = g.echo_pending[slot];
        int n;
        int rc;

        n = snprintf(payload, sizeof(payload), "echo:%s", queued);
        if (n < 0 || (size_t)n >= sizeof(payload))
            n = (int)strlen(queued);
        memset(g.echo_pending[slot], 0,
               sizeof(g.echo_pending[slot]));
        g.echo_pending_len[slot] = 0;
        g.echo_head =
            (g.echo_head + 1u) % POPOPX_TEST_ECHO_QUEUE_SLOTS;
        g.echo_pending_count--;
        rc = popopx_send_message(g.router, NULL, (const uint8_t *)payload,
                                 (size_t)n, id);
        if (rc == POPOPX_ROUTER_OK) {
            hex32(id, hex);
            g.echo_count++;
        }
        ESP_LOGI(TAG,
                 "MODE2 board->central echo queued rc=%d id=%s len=%d "
                 "echo_count=%u echo_max=%u pending=%u",
                 rc, hex, n, g.echo_count, g.echo_max,
                 g.echo_pending_count);
    }
    xSemaphoreGive(g.mu);
}

static void wait_pump(uint32_t total_ms)
{
    uint32_t elapsed = 0;

    while (elapsed < total_ms) {
        esp_task_wdt_reset();
        pump_tick();
        service_pending_echo();
        vTaskDelay(pdMS_TO_TICKS(50));
        elapsed += 50;
    }
}

/* ---- Wi-Fi events ------------------------------------------------------- */

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id,
                               void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = (wifi_event_sta_disconnected_t *)data;
        g.wifi_got_ip = 0;
        ESP_LOGW(TAG, "WIFI disconnected reason=%d rssi=%d reconnecting",
                 (int)d->reason, (int)d->rssi);
        (void)esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        wifi_ap_record_t ap;
        int rssi = 0, channel = 0;

        snprintf(g.last_ip, sizeof(g.last_ip), IPSTR, IP2STR(&e->ip_info.ip));
        memset(&ap, 0, sizeof(ap));
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            rssi = ap.rssi;
            channel = ap.primary;
        }
        g.wifi_got_ip = 1;
        ESP_LOGI(TAG,
                 "WIFI got_ip=%s gw=" IPSTR " mask=" IPSTR
                 " rssi=%d channel=%d",
                 g.last_ip, IP2STR(&e->ip_info.gw),
                 IP2STR(&e->ip_info.netmask), rssi, channel);
    }
}

static int crypto_selftest(void)
{
    uint8_t priv[32], pub[32], pub2[32], blob[128], out[64];
    uint8_t sender_priv[32], sender_pub[32], sender_pub_out[32];
    uint8_t recipient_priv[32], recipient_pub[32];
    uint8_t native_blob[128];
    size_t blob_len = 0, out_len = 0, native_len = 0;
    const char *msg = "crypto-selftest";
    size_t msg_len = strlen(msg);
    const char *native_id = "  bringup-native-id  ";

    if (popopx_smp_bridge_generate_keypair(priv, pub) != POPOPX_SMP_BRIDGE_OK)
        return -1;
    if (popopx_smp_bridge_public_from_private(priv, pub2) !=
        POPOPX_SMP_BRIDGE_OK)
        return -2;
    if (memcmp(pub, pub2, 32) != 0)
        return -3;
    if (popopx_smp_bridge_seal(pub, (const uint8_t *)msg, msg_len, blob,
                               sizeof(blob), &blob_len) != POPOPX_SMP_BRIDGE_OK)
        return -4;
    if (blob_len != msg_len + POPOPX_SMP_BRIDGE_OVERHEAD)
        return -5;
    if (popopx_smp_bridge_open(priv, blob, blob_len, out, sizeof(out),
                               &out_len) != POPOPX_SMP_BRIDGE_OK)
        return -6;
    if (out_len != msg_len || memcmp(out, msg, msg_len) != 0)
        return -7;
    blob[blob_len - 1] ^= 0x01;
    if (popopx_smp_bridge_open(priv, blob, blob_len, out, sizeof(out),
                               &out_len) != POPOPX_SMP_BRIDGE_ERR_AUTH)
        return -8;

    if (popopx_smp_bridge_generate_keypair(sender_priv, sender_pub) !=
            POPOPX_SMP_BRIDGE_OK ||
        popopx_smp_bridge_generate_keypair(recipient_priv, recipient_pub) !=
            POPOPX_SMP_BRIDGE_OK)
        return -9;
    if (popopx_smp_bridge_native_seal(
            sender_priv, recipient_pub, native_id, (const uint8_t *)msg,
            msg_len, native_blob, sizeof(native_blob), &native_len) !=
            POPOPX_SMP_BRIDGE_OK ||
        native_len != msg_len + POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD)
        return -10;
    if (native_blob[0] != POPOPX_SMP_BRIDGE_NATIVE_VERSION ||
        memcmp(native_blob + 1u, sender_pub, 32) != 0)
        return -11;
    if (popopx_smp_bridge_native_open(
            recipient_priv, native_blob, native_len, "bringup-native-id",
            sender_pub_out, out, sizeof(out), &out_len) !=
            POPOPX_SMP_BRIDGE_OK ||
        out_len != msg_len || memcmp(out, msg, msg_len) != 0 ||
        memcmp(sender_pub_out, sender_pub, 32) != 0)
        return -12;
    if (popopx_smp_bridge_native_open(
            recipient_priv, native_blob, native_len, "wrong-id",
            NULL, out, sizeof(out), &out_len) !=
            POPOPX_SMP_BRIDGE_ERR_AUTH)
        return -13;
    native_blob[native_len - 1u] ^= 0x01;
    if (popopx_smp_bridge_native_open(
            recipient_priv, native_blob, native_len, "bringup-native-id",
            NULL, out, sizeof(out), &out_len) !=
            POPOPX_SMP_BRIDGE_ERR_AUTH)
        return -14;
    return 0;
}

static void selfcheck_log(void)
{
    esp_chip_info_t ci;
    uint32_t flash_bytes = 0;
    int rc;

    esp_chip_info(&ci);
    (void)esp_flash_get_size(NULL, &flash_bytes);
    ESP_LOGI(TAG,
             "SELFCHECK chip_model=%d cores=%u revision=%d features=0x%" PRIx32
             " flash_mb=%u reset_reason=%d",
             (int)ci.model, (unsigned)ci.cores, (int)ci.revision,
             (uint32_t)ci.features, (unsigned)(flash_bytes / (1024u * 1024u)),
             (int)esp_reset_reason());
#ifdef CONFIG_SPIRAM
    ESP_LOGI(TAG, "SELFCHECK psram_bytes=%u spiram_oct=%d",
             (unsigned)esp_psram_get_size(),
#ifdef CONFIG_SPIRAM_MODE_OCT
             1
#else
             0
#endif
    );
#else
    ESP_LOGI(TAG, "SELFCHECK psram_bytes=0 spiram_oct=0");
#endif
    rc = crypto_selftest();
    if (rc == 0)
        ESP_LOGI(TAG,
                 "SELFCHECK crypto=ok x25519+hkdf_sha256+chacha20_poly1305 "
                 "bridge_overhead=%u native_overhead=%u tamper_rejected=1 "
                 "native_tamper_rejected=1",
                 (unsigned)POPOPX_SMP_BRIDGE_OVERHEAD,
                 (unsigned)POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD);
    else
        ESP_LOGE(TAG, "SELFCHECK crypto=FAIL rc=%d", rc);
    ESP_LOGI(TAG,
             "SELFCHECK wifi_configured=%d public_route=%d vault_ready=%d "
             "vault_encrypted=%d pair_store_ready=%d friends=%u "
             "ble_relay_ready=%d lora_enable=%d",
             strlen(POPOPX_TEST_WIFI_SSID) > 0 ? 1 : 0, g.has_public_route,
             g.vault_ready, g.vault_encrypted, g.pair_store_ready,
             (unsigned)(g.pair_store_ready
                            ? pair_store_friend_count(&g.pair_store)
                            : 0u),
             g.ble_relay_ready, (int)POPOPX_TEST_LORA_ENABLE);
}

static void setup_wifi(void)
{
    esp_err_t err;

    if (strlen(POPOPX_TEST_WIFI_SSID) == 0) {
        ESP_LOGW(TAG, "WIFI skipped: POPOPX_TEST_WIFI_SSID empty");
        return;
    }
    err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "WIFI esp_netif_init failed: %d", (int)err);
        return;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "WIFI event loop create failed: %d", (int)err);
        return;
    }
    /* popopx_hal_esp32_wifi_connect() creates the default STA netif itself;
     * creating it here too aborts on a duplicate if_key. */
    esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                        wifi_event_handler, NULL, NULL);
    esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                        wifi_event_handler, NULL, NULL);
    err = (esp_err_t)popopx_hal_esp32_wifi_connect(
        g.hal32, POPOPX_TEST_WIFI_SSID, POPOPX_TEST_WIFI_PASSWORD);
    ESP_LOGI(TAG, "WIFI connect_started rc=%d ssid_len=%u",
             (int)err, (unsigned)strlen(POPOPX_TEST_WIFI_SSID));
}

/* ---- Modes -------------------------------------------------------------- */

static void mode1_run(void)
{
    const char *payload = "bringup-mode1-hello-from-esp32s3";
    uint8_t id[16];
    char hex[33] = "-";
    uint32_t waited;
    size_t fp_len = 0;
    int rc;
    int delivered = 0;
    uint64_t rtt = 0;

    g.mode1_ok = 0;
    if (strlen(POPOPX_TEST_WIFI_SSID) == 0) {
        ESP_LOGW(TAG, "MODE1 skipped: no Wi-Fi credentials configured");
        return;
    }
    for (waited = 0; waited < 30000 && !g.wifi_got_ip; waited += 100)
        wait_pump(100);
    if (!g.wifi_got_ip) {
        ESP_LOGW(TAG, "MODE1 WARN wifi not connected within 30000ms");
        return;
    }
    wait_pump(300);
    for (waited = 0; waited < 5000; waited += 100) {
        if (popopx_hal_wall_time_ms(&g.hal) != 0)
            break;
        wait_pump(100);
    }
    ESP_LOGI(TAG, "MODE1 time_sync wall_ms=%" PRIu64,
             popopx_hal_wall_time_ms(&g.hal));

    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)popopx_transport_router_clear_delivered(g.router);
    {
        const char *fp = current_recipient_fp_locked();
        fp_len = strlen(fp);
        rc = popopx_send_message(g.router, fp,
                                 (const uint8_t *)payload, strlen(payload), id);
    }
    if (rc == POPOPX_ROUTER_OK) {
        hex32(id, hex);
        lat_add_locked(LAT_GROUP_MODE1, id, mono_ms());
    }
    xSemaphoreGive(g.mu);
    ESP_LOGI(TAG,
             "MODE1 queued rc=%d id=%s recipient_fp_len=%u len=%u online=%d",
             rc, hex, (unsigned)fp_len, (unsigned)strlen(payload),
             popopx_hal_smp_online(&g.hal));
    if (rc != POPOPX_ROUTER_OK) {
        ESP_LOGW(TAG, "MODE1 FAIL rc=%d", rc);
        return;
    }

    for (waited = 0; waited < 12000; waited += 100) {
        wait_pump(100);
        delivered = lat_snapshot(LAT_GROUP_MODE1, hex, &rtt, NULL, NULL, NULL,
                                 NULL);
        if (delivered)
            break;
    }
    g.mode1_ok = delivered;
    ESP_LOGI(TAG, "MODE1 result id=%s delivered=%d rtt_ms=%" PRIu64
                  " smp_ack_ok=%u smp_ack_bad=%u",
             hex, delivered, rtt, (unsigned)g.smp_ack_ok,
             (unsigned)g.smp_ack_bad);
    log_heap("after_mode1");
}

static void mode2_run(void)
{
    uint32_t waited;

    g.mode2_ok = 0;
    ESP_LOGI(TAG,
             "MODE2 GATT service=d3a6f5a1-2c4e-4b9a-8f7d-1e2c3b4a5960 "
             "chr=b7c1d4e2-5a6f-4b3c-9d8e-0f1a2b3c4d5e "
             "props=write|write_no_rsp|notify name=POPOPX-RELAY");
    for (waited = 0; waited < 60000 && !popopx_hal_ble_ready(&g.hal);
         waited += 100)
        wait_pump(100);
    if (!popopx_hal_ble_ready(&g.hal)) {
        ESP_LOGW(TAG, "MODE2 WARN ble link not up within 60000ms");
        return;
    }
    ESP_LOGI(TAG, "MODE2 BLE link up ble_ready=1");

    for (waited = 0; waited < 30000 && g.ble_ping_seen == 0; waited += 100)
        wait_pump(100);
    service_pending_echo();
    wait_pump(500);
    g.mode2_ok = g.ble_ping_seen > 0;
    ESP_LOGI(TAG,
             "MODE2 result ble_rx_frames=%u ble_rx_msgs=%u ping_seen=%u "
             "echo_sent=%d ble_ready=%d rx_drops=%u",
             (unsigned)g.ble_rx_frames, (unsigned)g.ble_rx_msgs,
             (unsigned)g.ble_ping_seen, g.echo_count,
             popopx_hal_ble_ready(&g.hal),
             (unsigned)popopx_hal_esp32_ble_rx_drops(g.hal32));
    log_heap("after_mode2");
}

static void bp_run(void)
{
    static const int total = 6;
    popopx_router_smp_route route;
    char relay[POPOPX_VAULT_RELAY_MAX + 1u];
    char queue[POPOPX_VAULT_QUEUE_MAX + 1u];
    char fp[POPOPX_VAULT_RECIPIENT_FP_MAX + 1u];
    char ids[6][33];
    uint32_t fb0;
    uint32_t waited;
    size_t fp_len = 0;
    size_t relay_len = 0;
    size_t queue_len = 0;
    int i;
    int fallbacks = 0;
    int delivered = 0;

    g.bp_fallback_hits = 0;
    g.bp_delivered = 0;
    if (!popopx_hal_smp_online(&g.hal) || !popopx_hal_ble_ready(&g.hal) ||
        !g.has_public_route) {
        ESP_LOGW(TAG,
                 "BP skipped: requires online=%d ble_ready=%d public_route=%d",
                 popopx_hal_smp_online(&g.hal),
                 popopx_hal_ble_ready(&g.hal), g.has_public_route);
        return;
    }
    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)popopx_transport_router_clear_delivered(g.router);
    fb0 = g.ble_fallback_events;
    xSemaphoreGive(g.mu);

    memset(&route, 0, sizeof(route));
    memset(relay, 0, sizeof(relay));
    memset(queue, 0, sizeof(queue));
    memset(fp, 0, sizeof(fp));
    xSemaphoreTake(g.mu, portMAX_DELAY);
    {
        const popopx_vault_smp_config *smp = active_smp_locked();
        if (smp) {
            if (copy_cstr(relay, sizeof(relay), smp->relay_address) != 0 ||
                copy_cstr(queue, sizeof(queue),
                          POPOPX_TEST_SMP_SLOW_QUEUE_ID[0] != '\0'
                              ? POPOPX_TEST_SMP_SLOW_QUEUE_ID
                              : smp->queue_id) != 0 ||
                copy_cstr(fp, sizeof(fp), smp->recipient_fp) != 0) {
                smp = NULL;
            }
            if (smp)
                memcpy(route.recipient_key, smp->recipient_key,
                       sizeof(route.recipient_key));
        }
        xSemaphoreGive(g.mu);
        if (!smp) {
            ESP_LOGW(TAG, "BP skipped: no usable SMP route snapshot");
            return;
        }
    }
    route.mode = POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2;
    route.relay_address = relay;
    route.queue_id = queue;
    fp_len = strlen(fp);
    relay_len = strlen(relay);
    queue_len = strlen(queue);

    memset(ids, 0, sizeof(ids));
    ESP_LOGI(TAG,
             "BP start total=%d hal_smp_queue_depth=%u queue_id_len=%u "
             "fp_len=%u relay_len=%u",
             total, (unsigned)POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH,
             (unsigned)queue_len, (unsigned)fp_len, (unsigned)relay_len);

    for (i = 0; i < total; i++) {
        char payload[64];
        uint8_t id[16];
        int plen;
        int rc;
        int st = -1;
        int fl = 0;
        uint64_t t0 = mono_ms();

        memset(id, 0, sizeof(id));
        plen = snprintf(payload, sizeof(payload),
                        "bp-slow-%d-0123456789abcdef", i);
        xSemaphoreTake(g.mu, portMAX_DELAY);
        rc = popopx_send_message_with_route(g.router, fp, &route,
                                            (const uint8_t *)payload,
                                            (size_t)plen, id);
        if (rc == POPOPX_ROUTER_OK) {
            const popopx_outbox_record *r;

            hex32(id, ids[i]);
            lat_add_locked(LAT_GROUP_BP, id, t0);
            r = popopx_transport_router_find_hex(g.router, ids[i]);
            if (r) {
                st = r->status;
                fl = r->flags;
            }
        }
        xSemaphoreGive(g.mu);
        if (st == POPOPX_OUTBOX_BLE_SENT && (fl & POPOPX_OUTBOX_FLAG_BLE_SENT))
            fallbacks++;
        ESP_LOGI(TAG,
                 "BP send idx=%d rc=%d id=%s status=%d flags=0x%02x",
                 i, rc, rc == POPOPX_ROUTER_OK ? ids[i] : "-", st, fl);
        if (i == 0) {
            esp_task_wdt_reset();
            vTaskDelay(pdMS_TO_TICKS(15));
        } else if (i < total - 1) {
            vTaskDelay(pdMS_TO_TICKS(2));
        }
    }

    for (waited = 0; waited < 25000; waited += 100) {
        wait_pump(100);
        xSemaphoreTake(g.mu, portMAX_DELAY);
        delivered = lat_delivered_locked(LAT_GROUP_BP);
        xSemaphoreGive(g.mu);
        if (delivered >= total)
            break;
    }
    g.bp_fallback_hits = fallbacks;
    g.bp_delivered = delivered;
    ESP_LOGI(TAG,
             "BP result total=%d delivered=%d immediate_ble_fallback=%d "
             "fallback_events=%u smp_ack_ok=%u outbox_count=%u",
             total, delivered, fallbacks,
             (unsigned)(g.ble_fallback_events - fb0),
             (unsigned)g.smp_ack_ok,
             (unsigned)popopx_transport_router_outbox_count(g.router));
    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)popopx_transport_router_clear_delivered(g.router);
    xSemaphoreGive(g.mu);
    log_heap("after_bp");
}

static void mode3_run(void)
{
    static const int rounds = 16;
    uint32_t rx0;
    uint32_t ack0;
    uint64_t t_start;
    uint64_t t_elapsed;
    uint64_t min_ms = 0, max_ms = 0, sum_ms = 0, avg_ms = 0;
    int count = 0;
    int accepted = 0;
    int delivered = 0;
    int i;
    uint32_t waited;
    int ble_up;

    g.mode3_rounds = 0;
    g.mode3_delivered = 0;
    if (!popopx_hal_smp_online(&g.hal)) {
        ESP_LOGW(TAG, "MODE3 skipped: Wi-Fi offline");
        return;
    }
    ble_up = popopx_hal_ble_ready(&g.hal);
    if (!ble_up)
        ESP_LOGW(TAG, "MODE3 WARN ble link not up; SMP rounds only");
    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)popopx_transport_router_clear_delivered(g.router);
    rx0 = g.ble_rx_frames;
    ack0 = g.smp_ack_ok;
    xSemaphoreGive(g.mu);
    wait_pump(300);
    log_heap("mode3_before");
    t_start = mono_ms();
    ESP_LOGI(TAG, "MODE3 start rounds=%d ble_ready=%d interval_ms=300",
             rounds, popopx_hal_ble_ready(&g.hal));

    for (i = 0; i < rounds; i++) {
        char payload[128];
        uint8_t id[16];
        int plen;
        int rc;

        if (ble_up && !popopx_hal_ble_ready(&g.hal)) {
            ble_up = 0;
            ESP_LOGW(TAG, "MODE3 BLE link dropped at round=%d", i);
        }
        memset(id, 0, sizeof(id));
        plen = snprintf(payload, sizeof(payload),
                        "m3-r%02d-0123456789abcdef0123456789abcdef", i);
        xSemaphoreTake(g.mu, portMAX_DELAY);
        {
            const char *fp_now = current_recipient_fp_locked();
            rc = popopx_send_message(g.router, fp_now,
                                     (const uint8_t *)payload, (size_t)plen,
                                     id);
        }
        if (rc == POPOPX_ROUTER_OK) {
            lat_add_locked(LAT_GROUP_MODE3, id, mono_ms());
            accepted++;
        }
        xSemaphoreGive(g.mu);
        if (rc != POPOPX_ROUTER_OK)
            ESP_LOGW(TAG, "MODE3 send round=%d rc=%d", i, rc);
        if ((i % 4) == 3) {
            ESP_LOGI(TAG,
                     "MODE3 heartbeat round=%d accepted=%d smp_ack_ok=%u "
                     "ble_rx_frames=%u elapsed_ms=%" PRIu64,
                     i + 1, accepted, (unsigned)(g.smp_ack_ok - ack0),
                     (unsigned)(g.ble_rx_frames - rx0), mono_ms() - t_start);
        }
        wait_pump(300);
    }

    for (waited = 0; waited < 12000; waited += 100) {
        wait_pump(100);
        xSemaphoreTake(g.mu, portMAX_DELAY);
        delivered = lat_delivered_locked(LAT_GROUP_MODE3);
        xSemaphoreGive(g.mu);
        if (delivered >= accepted)
            break;
    }
    wait_pump(1500);
    t_elapsed = mono_ms() - t_start;
    (void)lat_snapshot(LAT_GROUP_MODE3, "no-such-id", NULL, &min_ms, &max_ms,
                       &sum_ms, &count);
    if (count > 0)
        avg_ms = sum_ms / (uint64_t)count;
    g.mode3_rounds = accepted;
    g.mode3_delivered = delivered;
    ESP_LOGI(TAG,
             "MODE3 result rounds=%d accepted=%d delivered=%d "
             "smp_ack_ok=%u ble_rx_frames=%u ble_rx_msgs=%u elapsed_ms=%" PRIu64
             " smp_lat_min=%" PRIu64 " avg=%" PRIu64 " max=%" PRIu64
             " lat_samples=%d",
             rounds, accepted, delivered, (unsigned)(g.smp_ack_ok - ack0),
             (unsigned)(g.ble_rx_frames - rx0), (unsigned)g.ble_rx_msgs,
             t_elapsed, min_ms, avg_ms, max_ms, count);
    ESP_LOGI(TAG, "MODE3 control_stack_hwm_words=%u",
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
    log_heap("mode3_after");
    log_tasks("mode3_after");
    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)popopx_transport_router_clear_delivered(g.router);
    xSemaphoreGive(g.mu);
}

static void heartbeat_loop(void)
{
    for (;;) {
        int i;
        popopx_ble_relay_stats rs;
        unsigned friends;
        uint32_t pair_hi;
        uint32_t pair_msg;
        uint32_t pair_prov;
        uint32_t pair_err;
        uint32_t lora_rx;

        for (i = 0; i < 100; i++)
            wait_pump(50);
        xSemaphoreTake(g.mu, portMAX_DELAY);
        rs = g.ble_relay.stats;
        friends = g.pair_store_ready
                      ? pair_store_friend_count(&g.pair_store)
                      : 0u;
        pair_hi = g.pair_hi_ok;
        pair_msg = g.pair_msg_ok;
        pair_prov = g.pair_prov_ok;
        pair_err = g.pair_err;
        lora_rx = g.lora_rx_frames;
        xSemaphoreGive(g.mu);
        ESP_LOGI(TAG,
                 "HEARTBEAT uptime_ms=%" PRIu64 " internal_free=%u "
                 "internal_min=%u ble_rx_frames=%u ble_rx_msgs=%u "
                 "smp_ack_ok=%u smp_ack_bad=%u delivered=%u outbox=%u "
                 "ble_ready=%d smp_online=%d wall_ms=%" PRIu64
                 " rx_drops=%u ble_fwd=%u pair_hi=%u pair_msg=%u "
                 "pair_prov=%u pair_err=%u friends=%u lora_rx=%u "
                 "relay_fwd=%" PRIu64 " relay_dup=%" PRIu64
                 " relay_notarget=%" PRIu64 " vault=%d vault_enc=%d",
                 mono_ms(),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)g.ble_rx_frames, (unsigned)g.ble_rx_msgs,
                 (unsigned)g.smp_ack_ok, (unsigned)g.smp_ack_bad,
                 (unsigned)g.delivered_events,
                 (unsigned)popopx_transport_router_outbox_count(g.router),
                 popopx_hal_ble_ready(&g.hal),
                 popopx_hal_smp_online(&g.hal),
                 popopx_hal_wall_time_ms(&g.hal),
                 (unsigned)popopx_hal_esp32_ble_rx_drops(g.hal32),
                 (unsigned)g.ble_forward_ok, (unsigned)pair_hi,
                 (unsigned)pair_msg, (unsigned)pair_prov,
                 (unsigned)pair_err, friends, (unsigned)lora_rx,
                 rs.forwarded, rs.dropped_duplicate, rs.no_target,
                 g.vault_ready, g.vault_encrypted);
    }
}

static void control_task(void *arg)
{
    (void)arg;
    esp_task_wdt_add(NULL);
    wait_pump(1000);
    log_heap("boot");
    selfcheck_log();
    log_tasks("boot");
    mode1_run();
    mode2_run();
    bp_run();
    mode3_run();
    ESP_LOGI(TAG,
             "SUMMARY mode1_smp_ack=%d mode2_ble=%d bp_immediate_fallback=%d "
             "bp_delivered=%d mode3_delivered=%d/%d ble_rx_frames=%u "
             "smp_ack_ok=%u smp_ack_bad=%u ble_fwd=%u pair_hi=%u "
             "pair_msg=%u pair_prov=%u pair_err=%u lora_rx=%u "
             "vault_ready=%d vault_encrypted=%d friends=%u",
             g.mode1_ok, g.mode2_ok, g.bp_fallback_hits, g.bp_delivered,
             g.mode3_delivered, g.mode3_rounds, (unsigned)g.ble_rx_frames,
             (unsigned)g.smp_ack_ok, (unsigned)g.smp_ack_bad,
             (unsigned)g.ble_forward_ok, (unsigned)g.pair_hi_ok,
             (unsigned)g.pair_msg_ok, (unsigned)g.pair_prov_ok,
             (unsigned)g.pair_err, (unsigned)g.lora_rx_frames, g.vault_ready,
             g.vault_encrypted,
             (unsigned)(g.pair_store_ready
                            ? pair_store_friend_count(&g.pair_store)
                            : 0u));
    heartbeat_loop();
    vTaskDelete(NULL);
}

void app_main(void)
{
    popopx_hal_esp32_config hcfg;
    popopx_transport_router_config rcfg;
    popopx_transport_router_callbacks cbs;
    popopx_relay_config relay_cfg;
    uint8_t node_key[POPOPX_SMP_BRIDGE_KEY_LEN];
    int enable_ble;
    int rc;
    int load_rc;

    ESP_LOGI(TAG, "BOOT popopx-esp32-dual bringup build=%s %s", __DATE__,
             __TIME__);
    pal_install();
    g.mu = xSemaphoreCreateMutex();
    if (!g.mu) {
        ESP_LOGE(TAG, "sync alloc failed");
        return;
    }
    g.echo_max = POPOPX_TEST_ECHO_MAX;
    nvs_bringup();
    log_heap("app_main");

    vault_bringup();
    legacy_smp_prepare();
    legacy_smp_import();

    memset(node_key, 0, sizeof(node_key));
    if (node_key_prepare(node_key) != 0) {
        ESP_LOGE(TAG, "node key unavailable; pairing disabled");
    }
    if (node_id_prepare() != 0) {
        ESP_LOGE(TAG, "node id invalid; pairing disabled");
        memset(g.node_id, 0, sizeof(g.node_id));
    }
    if (g.node_id[0] != '\0' && bytes_nonzero(node_key, sizeof(node_key))) {
        rc = popopx_pair_identity_init(&g.pair_identity, g.node_id, node_key);
        if (rc == POPOPX_PAIR_OK) {
            g.pair_identity_ready = 1;
            popopx_pair_store_init(&g.pair_store, &g.pair_identity);
        } else {
            ESP_LOGW(TAG, "PAIR identity init failed rc=%d", rc);
        }
    }

    popopx_hal_esp32_config_default(&hcfg);
    (void)copy_cstr(hcfg.nvs_namespace, sizeof(hcfg.nvs_namespace),
                    "popopx_hal");
    (void)copy_cstr(hcfg.smp_host, sizeof(hcfg.smp_host),
                    POPOPX_TEST_SMP_HOST);
    hcfg.smp_port = (uint16_t)(POPOPX_TEST_SMP_PORT);
    hcfg.smp_allow_insecure = (uint8_t)(POPOPX_TEST_SMP_ALLOW_INSECURE);
    hcfg.smp_ca_pem = strlen(POPOPX_TEST_SMP_CA_PEM) > 0
                          ? POPOPX_TEST_SMP_CA_PEM
                          : NULL;
    {
        const popopx_vault_smp_config *smp = active_smp_locked();
        if (smp) {
            (void)copy_cstr(hcfg.smp_host, sizeof(hcfg.smp_host), smp->host);
            hcfg.smp_port = smp->port;
        }
    }
    if (bytes_nonzero(node_key, sizeof(node_key))) {
        memcpy(hcfg.bridge_sender_private_key, node_key, sizeof(node_key));
        g.native_carrier = POPOPX_TEST_SMP_NATIVE_CARRIER ? 1 : 0;
    }
    hcfg.lora_enable = (uint8_t)(POPOPX_TEST_LORA_ENABLE);
    hcfg.lora_transport = (uint8_t)(POPOPX_TEST_LORA_TRANSPORT);
    hcfg.lora_uart_port = (uint8_t)(POPOPX_TEST_LORA_UART_PORT);
    hcfg.lora_uart_tx_gpio = (int)(POPOPX_TEST_LORA_UART_TX_GPIO);
    hcfg.lora_uart_rx_gpio = (int)(POPOPX_TEST_LORA_UART_RX_GPIO);
    hcfg.lora_uart_baud = (uint32_t)(POPOPX_TEST_LORA_UART_BAUD);
    hcfg.lora_spi_mosi_gpio = (int)(POPOPX_TEST_LORA_SPI_MOSI_GPIO);
    hcfg.lora_spi_miso_gpio = (int)(POPOPX_TEST_LORA_SPI_MISO_GPIO);
    hcfg.lora_spi_sclk_gpio = (int)(POPOPX_TEST_LORA_SPI_SCLK_GPIO);
    hcfg.lora_spi_cs_gpio = (int)(POPOPX_TEST_LORA_SPI_CS_GPIO);
    hcfg.lora_spi_clock_hz = (uint32_t)(POPOPX_TEST_LORA_SPI_CLOCK_HZ);
    hcfg.enable_ble = 1;
    enable_ble = hcfg.enable_ble;
    g.hal32 = popopx_hal_esp32_new(&hcfg);
    mbedtls_platform_zeroize(&hcfg, sizeof(hcfg));
    if (!g.hal32) {
        ESP_LOGE(TAG, "hal alloc failed");
        mbedtls_platform_zeroize(node_key, sizeof(node_key));
        return;
    }
    rc = popopx_hal_esp32_bind(&g.hal, g.hal32);
    if (rc != POPOPX_HAL_OK) {
        ESP_LOGE(TAG, "hal bind failed rc=%d", rc);
        mbedtls_platform_zeroize(node_key, sizeof(node_key));
        return;
    }

    if (g.pair_identity_ready) {
        load_rc = popopx_pair_store_load(&g.pair_store, &g.hal);
        if (load_rc == POPOPX_PAIR_OK) {
            g.pair_store_ready = 1;
            ESP_LOGI(TAG, "PAIR store loaded friends=%u",
                     pair_store_friend_count(&g.pair_store));
        } else if (load_rc == POPOPX_PAIR_ERR_NOT_FOUND) {
            g.pair_store_ready = 1;
            ESP_LOGI(TAG, "PAIR store empty");
        } else {
            ESP_LOGW(TAG, "PAIR store load rejected rc=%d", load_rc);
        }
    }
    popopx_mesh_assembler_init(&g.pair_assembler, 60000u, 16u,
                               sizeof(g.pair_assembled_buf));

    popopx_ble_relay_config_default(&relay_cfg);
    popopx_ble_relay_init(&g.ble_relay, &relay_cfg);
    g.ble_relay_ready = 1;

    g.router = (popopx_transport_router *)calloc(1, sizeof(*g.router));
    if (!g.router) {
        ESP_LOGE(TAG, "router alloc failed size=%u",
                 (unsigned)sizeof(popopx_transport_router));
        mbedtls_platform_zeroize(node_key, sizeof(node_key));
        return;
    }
    ESP_LOGI(TAG, "ROUTER alloc size=%u", (unsigned)sizeof(*g.router));
    popopx_transport_router_config_default(&rcfg);
    rcfg.mtu = 180u;
    memcpy(rcfg.sender_id, "ESP32S3!", 8);
    memcpy(rcfg.node_private_key, node_key, sizeof(rcfg.node_private_key));
    rcfg.offline_fallback =
        POPOPX_OFFLINE_FALLBACK_BLE | POPOPX_OFFLINE_FALLBACK_LORA;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_message = router_on_message;
    cbs.on_status = router_on_status;
    rc = popopx_transport_router_init(g.router, &g.hal, &rcfg, &cbs, NULL);
    ESP_LOGI(TAG,
             "ROUTER init rc=%d outbox_count=%u sender_id=ESP32S3! mtu=%u "
             "offline_fallback=0x%02x node_key_present=%d",
             rc, (unsigned)popopx_transport_router_outbox_count(g.router),
             (unsigned)rcfg.mtu, (unsigned)rcfg.offline_fallback,
             bytes_nonzero(node_key, sizeof(node_key)));
    (void)popopx_transport_router_clear_delivered(g.router);
    mbedtls_platform_zeroize(node_key, sizeof(node_key));
    mbedtls_platform_zeroize(&rcfg, sizeof(rcfg));

    popopx_hal_esp32_set_rx_link_callback(g.hal32, ble_rx_link_callback, NULL);
    popopx_hal_esp32_set_lora_rx_cb(g.hal32, lora_rx_callback, NULL);
    popopx_hal_esp32_set_smp_ack_cb(g.hal32, smp_ack_callback, NULL);

    xSemaphoreTake(g.mu, portMAX_DELAY);
    (void)apply_vault_runtime_locked();
    xSemaphoreGive(g.mu);

    rc = popopx_hal_esp32_start(g.hal32);
    ESP_LOGI(TAG,
             "HAL start rc=%d enable_ble=%d lora_enable=%u lora_transport=%u",
             rc, enable_ble, (unsigned)(POPOPX_TEST_LORA_ENABLE),
             (unsigned)(POPOPX_TEST_LORA_TRANSPORT));
    setup_wifi();

    if (xTaskCreate(control_task, "bringup", 24576, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "control task create failed");
        return;
    }
    ESP_LOGI(TAG, "BOOT control task started");
}

/*
 * POPOPX ESP32-S3 dual-mode bring-up firmware.
 *
 * Boot self-check followed by:
 *   Mode 1  Wi-Fi -> mbedTLS -> local PXSM relay, SMP ACK receipt
 *   Mode 2  BLE GATT peripheral served by the ESP32 HAL, BLE_ACK notify
 *   BP      HAL SMP job queue (depth 4) backpressure burst -> BLE fallback
 *   Mode 3  concurrent Wi-Fi SMP delivery + BLE GATT traffic
 *
 * Local secrets come only from POPOPX_LOCAL_CFG_H (kept outside the repo).
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"

#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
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
#include "nvs_flash.h"

#include "popopx/hal.h"
#include "popopx/hal_esp32.h"
#include "popopx/popopx_transport_router.h"
#include "popopx/smp_bridge_crypto.h"

#include "local_bringup_config.h"

#ifndef POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX
#define POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX ""
#endif
#ifndef POPOPX_TEST_SMP_NATIVE_CARRIER
#define POPOPX_TEST_SMP_NATIVE_CARRIER 0
#endif

static const char *TAG = "bringup";

#define LAT_CAP 96u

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
    volatile uint32_t ble_rx_frames;
    volatile uint32_t ble_rx_msgs;
    volatile uint32_t ble_ping_seen;
    volatile uint32_t smp_ack_ok;
    volatile uint32_t smp_ack_bad;
    volatile uint32_t delivered_events;
    volatile uint32_t ble_fallback_events;
    uint32_t outbox_full_events;
    char echo_pending[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
    volatile int echo_pending_valid;
    int echo_sent_once;
    int echo_count;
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
    src = msg->source == POPOPX_ROUTER_SOURCE_SMP ? "smp" : "ble";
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
            if (!g.echo_sent_once && !g.echo_pending_valid) {
                memcpy(g.echo_pending, msg->payload, n);
                g.echo_pending[n] = '\0';
                g.echo_pending_valid = 1;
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

/* Invoked by the HAL's dedicated BLE RX worker task (never on the NimBLE
 * host task): the HAL already copied the mbuf once into a preallocated slot
 * and enqueued it without any extra stack copy. */
static void ble_rx_callback(void *ctx, const uint8_t *frame, size_t len)
{
    int rc;
    (void)ctx;

    xSemaphoreTake(g.mu, portMAX_DELAY);
    g.ble_rx_frames++;
    rc = popopx_transport_router_on_ble_frame(g.router, frame, len);
    xSemaphoreGive(g.mu);
    ESP_LOGI(TAG, "BLE_RX len=%u router_rc=%d rx_worker_hwm_words=%u",
             (unsigned)len, rc,
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
}

/* ---- Pump helpers ------------------------------------------------------- */

static void pump_tick(void)
{
    xSemaphoreTake(g.mu, portMAX_DELAY);
    popopx_transport_router_tick(g.router);
    xSemaphoreGive(g.mu);
}

static void service_pending_echo(void)
{
    xSemaphoreTake(g.mu, portMAX_DELAY);
    if (g.forward_pending_valid) {
        uint8_t id[16];
        char hex[33] = "-";
        size_t flen = g.forward_pending_len;
        int rc;

        g.forward_pending_valid = 0;
        rc = popopx_send_message(g.router, POPOPX_TEST_SMP_RECIPIENT_FP,
                                 (const uint8_t *)g.forward_pending, flen, id);
        if (rc == POPOPX_ROUTER_OK) {
            hex32(id, hex);
            g.ble_forward_ok++;
        }
        ESP_LOGI(TAG,
                 "BLE_FWD queued rc=%d id=%s len=%u route=%s",
                 rc, hex, (unsigned)flen,
                 g.native_carrier ? "PUBLIC_BRIDGE_NATIVE_V1"
                                  : "PUBLIC_BRIDGE_V2");
    }
    if (g.echo_pending_valid) {
        char payload[POPOPX_ROUTER_MAX_PAYLOAD_BYTES];
        uint8_t id[16];
        char hex[33] = "-";
        int n;
        int rc;

        n = snprintf(payload, sizeof(payload), "echo:%s", g.echo_pending);
        if (n < 0 || (size_t)n >= sizeof(payload))
            n = (int)strlen(g.echo_pending);
        g.echo_pending_valid = 0;
        rc = popopx_send_message(g.router, NULL, (const uint8_t *)payload,
                                 (size_t)n, id);
        if (rc == POPOPX_ROUTER_OK) {
            hex32(id, hex);
            g.echo_sent_once = 1;
            g.echo_count++;
        }
        ESP_LOGI(TAG, "MODE2 board->central echo queued rc=%d id=%s len=%d",
                 rc, hex, n);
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

static esp_err_t nvs_bringup(void)
{
    esp_err_t err = nvs_flash_init();

    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        err = nvs_flash_erase();
        if (err == ESP_OK)
            err = nvs_flash_init();
    }
    return err;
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
    ESP_LOGI(TAG, "SELFCHECK wifi_configured=%d public_route=%d",
             strlen(POPOPX_TEST_WIFI_SSID) > 0 ? 1 : 0, g.has_public_route);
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
    rc = popopx_send_message(g.router, POPOPX_TEST_SMP_RECIPIENT_FP,
                             (const uint8_t *)payload, strlen(payload), id);
    if (rc == POPOPX_ROUTER_OK) {
        hex32(id, hex);
        lat_add_locked(LAT_GROUP_MODE1, id, mono_ms());
    }
    xSemaphoreGive(g.mu);
    ESP_LOGI(TAG, "MODE1 queued rc=%d id=%s recipient_fp=%s len=%u online=%d",
             rc, hex, POPOPX_TEST_SMP_RECIPIENT_FP,
             (unsigned)strlen(payload), popopx_hal_smp_online(&g.hal));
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
    char ids[6][33];
    uint32_t fb0;
    uint32_t waited;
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
    route.mode = POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2;
    route.relay_address = POPOPX_TEST_SMP_RELAY_ADDRESS;
    memcpy(route.recipient_key, g.recipient_key, POPOPX_SMP_BRIDGE_KEY_LEN);
    route.queue_id = POPOPX_TEST_SMP_SLOW_QUEUE_ID;

    memset(ids, 0, sizeof(ids));
    ESP_LOGI(TAG, "BP start total=%d hal_smp_queue_depth=%u queue_id=%s",
             total, (unsigned)POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH,
             POPOPX_TEST_SMP_SLOW_QUEUE_ID);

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
        rc = popopx_send_message_with_route(g.router,
                                            POPOPX_TEST_SMP_RECIPIENT_FP,
                                            &route,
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
        rc = popopx_send_message(g.router, POPOPX_TEST_SMP_RECIPIENT_FP,
                                 (const uint8_t *)payload, (size_t)plen, id);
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

        for (i = 0; i < 100; i++)
            wait_pump(50);
        ESP_LOGI(TAG,
                 "HEARTBEAT uptime_ms=%" PRIu64 " internal_free=%u "
                 "internal_min=%u ble_rx_frames=%u ble_rx_msgs=%u "
                 "smp_ack_ok=%u smp_ack_bad=%u delivered=%u outbox=%u "
                 "ble_ready=%d smp_online=%d wall_ms=%" PRIu64
                 " rx_drops=%u ble_fwd=%u",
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
                 (unsigned)g.ble_forward_ok);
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
             "smp_ack_ok=%u smp_ack_bad=%u ble_fwd=%u",
             g.mode1_ok, g.mode2_ok, g.bp_fallback_hits, g.bp_delivered,
             g.mode3_delivered, g.mode3_rounds, (unsigned)g.ble_rx_frames,
             (unsigned)g.smp_ack_ok, (unsigned)g.smp_ack_bad,
             (unsigned)g.ble_forward_ok);
    heartbeat_loop();
    vTaskDelete(NULL);
}

void app_main(void)
{
    popopx_hal_esp32_config hcfg;
    popopx_transport_router_config rcfg;
    popopx_transport_router_callbacks cbs;
    esp_err_t err;
    int rc;

    ESP_LOGI(TAG, "BOOT popopx-esp32-dual bringup build=%s %s", __DATE__,
             __TIME__);
    err = nvs_bringup();
    if (err != ESP_OK)
        ESP_LOGE(TAG, "NVS init failed: %d", (int)err);
    g.mu = xSemaphoreCreateMutex();
    if (!g.mu) {
        ESP_LOGE(TAG, "sync alloc failed");
        return;
    }
    log_heap("app_main");

    popopx_hal_esp32_config_default(&hcfg);
    snprintf(hcfg.nvs_namespace, sizeof(hcfg.nvs_namespace), "popopx_hal");
    snprintf(hcfg.smp_host, sizeof(hcfg.smp_host), "%s", POPOPX_TEST_SMP_HOST);
    hcfg.smp_port = (uint16_t)(POPOPX_TEST_SMP_PORT);
    hcfg.smp_allow_insecure = (uint8_t)(POPOPX_TEST_SMP_ALLOW_INSECURE);
    hcfg.smp_ca_pem = strlen(POPOPX_TEST_SMP_CA_PEM) > 0
                          ? POPOPX_TEST_SMP_CA_PEM
                          : NULL;
    {
        uint8_t sender_key[POPOPX_HAL_ESP32_BRIDGE_KEY_LEN];
        if (hex_decode(POPOPX_TEST_SMP_SENDER_PRIVATE_KEY_HEX, sender_key,
                       sizeof(sender_key)) == 0) {
            unsigned i;
            int nonzero = 0;
            for (i = 0; i < sizeof(sender_key); i++) {
                if (sender_key[i] != 0)
                    nonzero = 1;
            }
            if (nonzero) {
                memcpy(hcfg.bridge_sender_private_key, sender_key,
                       sizeof(sender_key));
                g.native_carrier = POPOPX_TEST_SMP_NATIVE_CARRIER ? 1 : 0;
            }
            memset(sender_key, 0, sizeof(sender_key));
        }
    }
    hcfg.enable_ble = 1;
    g.hal32 = popopx_hal_esp32_new(&hcfg);
    if (!g.hal32) {
        ESP_LOGE(TAG, "hal alloc failed");
        return;
    }
    rc = popopx_hal_esp32_bind(&g.hal, g.hal32);
    if (rc != POPOPX_HAL_OK) {
        ESP_LOGE(TAG, "hal bind failed rc=%d", rc);
        return;
    }
    popopx_hal_esp32_set_rx_callback(g.hal32, ble_rx_callback, NULL);
    popopx_hal_esp32_set_smp_ack_cb(g.hal32, smp_ack_callback, NULL);

    if (hex_decode(POPOPX_TEST_SMP_RECIPIENT_KEY_HEX, g.recipient_key,
                   sizeof(g.recipient_key)) == 0 &&
        strlen(POPOPX_TEST_SMP_RELAY_ADDRESS) > 0)
        g.has_public_route = 1;

    g.router = (popopx_transport_router *)calloc(1, sizeof(*g.router));
    if (!g.router) {
        ESP_LOGE(TAG, "router alloc failed size=%u",
                 (unsigned)sizeof(popopx_transport_router));
        return;
    }
    ESP_LOGI(TAG, "ROUTER alloc size=%u", (unsigned)sizeof(*g.router));
    popopx_transport_router_config_default(&rcfg);
    rcfg.mtu = 180u;
    memcpy(rcfg.sender_id, "ESP32S3!", 8);
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_message = router_on_message;
    cbs.on_status = router_on_status;
    rc = popopx_transport_router_init(g.router, &g.hal, &rcfg, &cbs, NULL);
    ESP_LOGI(TAG, "ROUTER init rc=%d outbox_count=%u sender_id=ESP32S3! mtu=%u",
             rc, (unsigned)popopx_transport_router_outbox_count(g.router),
             (unsigned)rcfg.mtu);
    (void)popopx_transport_router_clear_delivered(g.router);
    if (g.has_public_route) {
        popopx_router_smp_route route;
        memset(&route, 0, sizeof(route));
        route.mode = g.native_carrier
                         ? POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_NATIVE_V1
                         : POPOPX_SMP_ROUTE_PUBLIC_BRIDGE_V2;
        route.relay_address = POPOPX_TEST_SMP_RELAY_ADDRESS;
        memcpy(route.recipient_key, g.recipient_key,
               POPOPX_SMP_BRIDGE_KEY_LEN);
        route.queue_id = POPOPX_TEST_SMP_QUEUE_ID;
        rc = popopx_transport_router_set_route(g.router,
                                               POPOPX_TEST_SMP_RECIPIENT_FP,
                                               &route);
        ESP_LOGI(TAG,
                 "ROUTE set rc=%d mode=%s fp=%s relay=%s queue=%s "
                 "recipient_key_len=32 native_carrier=%d",
                 rc, g.native_carrier ? "PUBLIC_BRIDGE_NATIVE_V1"
                                      : "PUBLIC_BRIDGE_V2",
                 POPOPX_TEST_SMP_RECIPIENT_FP,
                 POPOPX_TEST_SMP_RELAY_ADDRESS, POPOPX_TEST_SMP_QUEUE_ID,
                 g.native_carrier);
    } else {
        ESP_LOGW(TAG, "ROUTE not set: template config has no recipient key");
    }

    rc = popopx_hal_esp32_start(g.hal32);
    ESP_LOGI(TAG, "BLE start rc=%d cfg_enable_ble=%u", rc, hcfg.enable_ble);
    setup_wifi();

    if (xTaskCreate(control_task, "bringup", 24576, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "control task create failed");
        return;
    }
    ESP_LOGI(TAG, "BOOT control task started");
}

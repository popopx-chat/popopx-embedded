/*
 * PECS thermostat reference - control loop with a simulated sensor.
 *
 * The heater relay switches on 0.25 C below the setpoint and off 0.25 C
 * above it. Swap thermostat_read_sensor() for a real sensor (DS18B20,
 * SHT4x, ...) and keep the rest unchanged.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdlib.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "thermostat.h"

static const char *TAG = "thermostat";
#define RELAY_GPIO ((gpio_num_t)CONFIG_APP_THERMOSTAT_RELAY_GPIO)
#define LED_GPIO ((gpio_num_t)CONFIG_APP_THERMOSTAT_LED_GPIO)

struct thermostat {
    SemaphoreHandle_t lock;
    float current_c;
    float setpoint_c;
    thermostat_mode mode;
    int relay_on;
    uint32_t ticks;
};

static float thermostat_read_sensor(thermostat *t)
{
#if CONFIG_APP_THERMOSTAT_SENSOR_SIM
    /* Relax towards the setpoint plus a slow oscillation, so the control
     * loop visibly toggles the relay. Bounded to 5..35 C. */
    float wobble = ((float)(t->ticks % 40) - 20.0f) * 0.1f;
    float target = t->setpoint_c + wobble;
    float v = t->current_c + (target - t->current_c) * 0.05f;

    if (v < 5.0f)
        v = 5.0f;
    if (v > 35.0f)
        v = 35.0f;
    return v;
#else
    return t->current_c; /* replace with your sensor driver */
#endif
}

static void thermostat_drive(thermostat *t, int on)
{
    gpio_set_level(RELAY_GPIO, on);
    gpio_set_level(LED_GPIO, on);
}

thermostat *thermostat_create(void)
{
    gpio_config_t io = {
        .pin_bit_mask = (1ULL << RELAY_GPIO) | (1ULL << LED_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    thermostat *t = calloc(1, sizeof(*t));

    if (!t)
        return NULL;
    t->lock = xSemaphoreCreateMutex();
    if (!t->lock || gpio_config(&io) != ESP_OK) {
        free(t);
        return NULL;
    }
    t->setpoint_c = (float)CONFIG_APP_THERMOSTAT_SETPOINT_X10 / 10.0f;
    t->current_c = 18.0f;
    t->mode = THERMOSTAT_MODE_AUTO;
    t->relay_on = 0;
    thermostat_drive(t, 0);
    ESP_LOGI(TAG, "ready: setpoint %.1f C, relay gpio %d",
             t->setpoint_c, CONFIG_APP_THERMOSTAT_RELAY_GPIO);
    return t;
}

void thermostat_tick(thermostat *t)
{
    int want;

    if (!t || !t->lock)
        return;
    xSemaphoreTake(t->lock, portMAX_DELAY);
    t->ticks++;
    t->current_c = thermostat_read_sensor(t);
    if (t->mode == THERMOSTAT_MODE_OFF) {
        want = 0;
    } else if (t->relay_on) {
        want = t->current_c <= t->setpoint_c + 0.25f;
    } else {
        want = t->current_c < t->setpoint_c - 0.25f;
    }
    if (want != t->relay_on)
        t->relay_on = want;
    thermostat_drive(t, want);
    xSemaphoreGive(t->lock);
}

float thermostat_current(const thermostat *t)
{
    float v;

    xSemaphoreTake(t->lock, portMAX_DELAY);
    v = t->current_c;
    xSemaphoreGive(t->lock);
    return v;
}

float thermostat_setpoint(const thermostat *t)
{
    float v;

    xSemaphoreTake(t->lock, portMAX_DELAY);
    v = t->setpoint_c;
    xSemaphoreGive(t->lock);
    return v;
}

void thermostat_set_setpoint(thermostat *t, float celsius)
{
    xSemaphoreTake(t->lock, portMAX_DELAY);
    t->setpoint_c = celsius;
    xSemaphoreGive(t->lock);
    ESP_LOGI(TAG, "setpoint -> %.1f C", celsius);
}

thermostat_mode thermostat_mode_get(const thermostat *t)
{
    thermostat_mode m;

    xSemaphoreTake(t->lock, portMAX_DELAY);
    m = t->mode;
    xSemaphoreGive(t->lock);
    return m;
}

void thermostat_set_mode(thermostat *t, thermostat_mode mode)
{
    xSemaphoreTake(t->lock, portMAX_DELAY);
    t->mode = mode;
    if (mode == THERMOSTAT_MODE_OFF) {
        t->relay_on = 0;
        thermostat_drive(t, 0);
    }
    xSemaphoreGive(t->lock);
    ESP_LOGI(TAG, "mode -> %s", thermostat_mode_name(mode));
}

int thermostat_relay_on(const thermostat *t)
{
    int on;

    xSemaphoreTake(t->lock, portMAX_DELAY);
    on = t->relay_on;
    xSemaphoreGive(t->lock);
    return on;
}

const char *thermostat_mode_name(thermostat_mode mode)
{
    return mode == THERMOSTAT_MODE_OFF ? "off" : "auto";
}

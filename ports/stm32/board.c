/*
 * PECS v1.0 - STM32F407 / STM32H563 board support on CMSIS headers.
 *
 * Deliberately small: no ST HAL, no CubeMX project. Clocks stay at the
 * reset defaults (F407: HSI 16 MHz; H563: HSI 64 MHz), which keeps UART
 * dividers and RNG clocking deterministic.
 *
 *  F407: console USART2 PA2/PA3 AF7, LED PD12, RNG on AHB2.
 *  H563: console USART3 PD8/PD9 AF7, LED PB0, RNG clocked by HSI48.
 *        Build with -mcmse so the CMSIS secure aliases are used: the image
 *        is a secure-world application for the factory-default TZEN=1 part
 *        (e.g. NUCLEO-H563ZI).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stddef.h>
#include <stdint.h>

#if defined(POPOPX_STM32_F4)
#include "stm32f4xx.h"
#define BOARD_NAME "STM32F407VG (Cortex-M4)"
#define BOARD_BAUD_DIV (16000000u + 57600u) / 115200u
#elif defined(POPOPX_STM32_H5)
#include "stm32h5xx.h"
#define BOARD_NAME "STM32H563ZI (Cortex-M33 secure)"
#define BOARD_BAUD_DIV (64000000u + 57600u) / 115200u
#else
#error "define POPOPX_STM32_F4 or POPOPX_STM32_H5"
#endif

#include "popopx_stm32.h"

static volatile uint32_t s_ms;

void SysTick_Handler(void)
{
    s_ms++;
}

const char *popopx_stm32_name(void)
{
    return BOARD_NAME;
}

uint64_t popopx_stm32_millis(void)
{
    static uint32_t last;
    static uint64_t high;
    uint32_t primask = __get_PRIMASK();
    uint32_t now;
    uint64_t v;

    __disable_irq();
    now = s_ms;
    if (now < last)
        high += 0x100000000ULL;
    last = now;
    v = high + now;
    __set_PRIMASK(primask);
    return v;
}

#if defined(POPOPX_STM32_F4)
static int uart_init(void)
{
    RCC->AHB1ENR |= RCC_AHB1ENR_GPIOAEN | RCC_AHB1ENR_GPIODEN;
    (void)RCC->AHB1ENR;
    RCC->APB1ENR |= RCC_APB1ENR_USART2EN;
    (void)RCC->APB1ENR;

    GPIOA->MODER = (GPIOA->MODER & ~((3u << 4) | (3u << 6))) |
                   (2u << 4) | (2u << 6);
    GPIOA->PUPDR = (GPIOA->PUPDR & ~((3u << 4) | (3u << 6))) | (1u << 6);
    GPIOA->AFR[0] = (GPIOA->AFR[0] & ~(0xFu << 8 | 0xFu << 12)) |
                    (7u << 8) | (7u << 12);

    USART2->CR1 = 0;
    USART2->BRR = BOARD_BAUD_DIV;
    USART2->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
    return 0;
}

static void led_init(void)
{
    GPIOD->MODER = (GPIOD->MODER & ~(3u << 24)) | (1u << 24);
    GPIOD->BSRR = 1u << (12 + 16);
}

static void rng_init(void)
{
    RCC->AHB2ENR |= RCC_AHB2ENR_RNGEN;
    (void)RCC->AHB2ENR;
    RNG->CR = RNG_CR_RNGEN;
}

static int rng_word(uint32_t *out)
{
    int i;

    for (i = 0; i < 100000; i++) {
        uint32_t sr = RNG->SR;

        if (sr & (RNG_SR_SEIS | RNG_SR_CEIS)) {
            RNG->SR = sr & ~(RNG_SR_SEIS | RNG_SR_CEIS);
            RNG->CR = 0;
            RNG->CR = RNG_CR_RNGEN;
            continue;
        }
        if (sr & RNG_SR_DRDY) {
            *out = RNG->DR;
            return 0;
        }
    }
    return -1;
}

static void uart_putc(char c)
{
    while (!(USART2->SR & USART_SR_TXE))
        ;
    USART2->DR = (uint32_t)(uint8_t)c;
}

static int uart_getc(uint8_t *out)
{
    if (!(USART2->SR & USART_SR_RXNE))
        return 0;
    *out = (uint8_t)USART2->DR;
    return 1;
}

static void led_write(int on)
{
    GPIOD->BSRR = on ? (1u << 12) : (1u << (12 + 16));
}
#else /* POPOPX_STM32_H5 */
static int uart_init(void)
{
    uint32_t i;

    RCC->CR |= RCC_CR_HSI48ON;
    for (i = 0; i < 1000000 && !(RCC->CR & RCC_CR_HSI48RDY); i++)
        ;

    RCC->AHB2ENR |= RCC_AHB2ENR_GPIODEN | RCC_AHB2ENR_GPIOBEN |
                    RCC_AHB2ENR_RNGEN;
    (void)RCC->AHB2ENR;
    RCC->APB1LENR |= RCC_APB1LENR_USART3EN;
    (void)RCC->APB1LENR;

    GPIOD->MODER = (GPIOD->MODER & ~((3u << 16) | (3u << 18))) |
                   (2u << 16) | (2u << 18);
    GPIOD->PUPDR = (GPIOD->PUPDR & ~((3u << 16) | (3u << 18))) |
                   (1u << 18);
    GPIOD->AFR[1] = (GPIOD->AFR[1] & ~(0xFu | (0xFu << 4))) |
                    (7u | (7u << 4));

    USART3->CR1 = 0;
    USART3->BRR = BOARD_BAUD_DIV;
    USART3->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
    return 0;
}

static void led_init(void)
{
    GPIOB->MODER = (GPIOB->MODER & ~3u) | 1u;
    GPIOB->BSRR = 1u << 16;
}

static void rng_init(void)
{
    RNG->CR = RNG_CR_RNGEN;
}

static int rng_word(uint32_t *out)
{
    int i;

    for (i = 0; i < 2000000; i++) {
        uint32_t sr = RNG->SR;

        if (sr & (RNG_SR_SEIS | RNG_SR_CEIS)) {
            RNG->SR = sr & ~(RNG_SR_SEIS | RNG_SR_CEIS);
            RNG->CR = 0;
            RNG->CR = RNG_CR_RNGEN;
            continue;
        }
        if (sr & RNG_SR_DRDY) {
            *out = RNG->DR;
            return 0;
        }
    }
    return -1;
}

static void uart_putc(char c)
{
    while (!(USART3->ISR & USART_ISR_TXE_TXFNF))
        ;
    USART3->TDR = (uint32_t)(uint8_t)c;
}

static int uart_getc(uint8_t *out)
{
    if (!(USART3->ISR & USART_ISR_RXNE_RXFNE))
        return 0;
    *out = (uint8_t)USART3->RDR;
    return 1;
}

static void led_write(int on)
{
    GPIOB->BSRR = on ? 1u : (1u << 16);
}
#endif

int popopx_stm32_init(void)
{
    uart_init();
    led_init();
    led_write(1);
    rng_init();
    if (SysTick_Config(SystemCoreClock / 1000u) != 0)
        return -1;
    return 0;
}

int popopx_stm32_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    while (len) {
        uint32_t v;
        size_t i;
        size_t n;

        if (rng_word(&v) != 0)
            return -1;
        n = len < sizeof(v) ? len : sizeof(v);
        for (i = 0; i < n; i++)
            buf[i] = (uint8_t)(v >> (8 * i));
        buf += n;
        len -= n;
    }
    return 0;
}

void popopx_stm32_uart_write(const char *s, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        uart_putc(s[i]);
}

int popopx_stm32_uart_getc(uint8_t *out)
{
    if (!out)
        return 0;
    return uart_getc(out);
}

void popopx_stm32_led(int on)
{
    led_write(on);
}

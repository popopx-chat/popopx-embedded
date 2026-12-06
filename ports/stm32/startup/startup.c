/*
 * PECS v1.0 - STM32 startup: C vector table, data/bss init, SystemInit.
 *
 * Shared by STM32F407 (Cortex-M4) and STM32H563 (Cortex-M33 secure world):
 * the exception layout used here (SVCall 11, PendSV 14, SysTick 15) is the
 * same in both states. No assembly, no libc startup; the ELF entry symbol
 * is irrelevant because boot goes through the vector table.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdint.h>

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
extern int main(void);

void SystemInit(void);
void Reset_Handler(void);
void Default_Handler(void);

void NMI_Handler(void) __attribute__((weak, alias("Default_Handler")));
void HardFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void MemManage_Handler(void) __attribute__((weak, alias("Default_Handler")));
void BusFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void UsageFault_Handler(void) __attribute__((weak, alias("Default_Handler")));
void SVC_Handler(void) __attribute__((weak, alias("Default_Handler")));
void DebugMon_Handler(void) __attribute__((weak, alias("Default_Handler")));
void PendSV_Handler(void) __attribute__((weak, alias("Default_Handler")));
void SysTick_Handler(void) __attribute__((weak, alias("Default_Handler")));

/* 0 SP, 1 Reset, 2 NMI, 3 HardFault, 4 MemManage, 5 BusFault, 6 UsageFault,
 * 7 SecureFault (H5 secure) / reserved, 8-10 reserved, 11 SVCall,
 * 12 DebugMon, 13 reserved, 14 PendSV, 15 SysTick. */
const uintptr_t g_vectors[16]
    __attribute__((section(".isr_vector"), used)) = {
        (uintptr_t)&_estack,
        (uintptr_t)Reset_Handler,
        (uintptr_t)NMI_Handler,
        (uintptr_t)HardFault_Handler,
        (uintptr_t)MemManage_Handler,
        (uintptr_t)BusFault_Handler,
        (uintptr_t)UsageFault_Handler,
        (uintptr_t)Default_Handler,
        0, 0, 0,
        (uintptr_t)SVC_Handler,
        (uintptr_t)DebugMon_Handler,
        0,
        (uintptr_t)PendSV_Handler,
        (uintptr_t)SysTick_Handler,
};

void Reset_Handler(void)
{
    uint32_t *src = &_sidata;
    uint32_t *dst;

    for (dst = &_sdata; dst < &_edata; )
        *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss; )
        *dst++ = 0;

    SystemInit();
    *(volatile uint32_t *)0xE000ED08u = (uint32_t)(uintptr_t)&g_vectors[0];

    (void)main();
    for (;;)
        ;
}

void Default_Handler(void)
{
    for (;;)
        ;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

/* Adapter for the private, fixed early-clock state machine. No device I/O
 * request accepts an address, register offset, bit mask, or polling time. */
typedef struct _COLD_WDF_ACCESS {
    WDFDEVICE Device;
    IDENTITY_CONTEXT *Context;
    uint64_t CounterFrequency;
    BOOLEAN Inaccessible;
} COLD_WDF_ACCESS;

static int MarcoColdPresent(void *opaque)
{
    COLD_WDF_ACCESS *access = opaque;
    return !access->Inaccessible &&
        !InterlockedCompareExchange(&access->Context->Removed, 0, 0);
}

static uint32_t ColdReadCsr(COLD_WDF_ACCESS *access, ULONG offset)
{
    IDENTITY_CONTEXT *context = access->Context;
    uint32_t value = UINT32_MAX;
    AcquireSRWLockShared(&context->AccessLock);
    if (MarcoColdPresent(access) && context->RegisterBase) {
        value = WDF_READ_REGISTER_ULONG(access->Device,
            (PULONG)((PUCHAR)context->RegisterBase + offset));
        if (value == UINT32_MAX || (value & 0xfffffff0u) == 0xa5a5a5a0u ||
            (value & 0xfffffff0u) == 0x5a5a5a50u) {
            access->Inaccessible = TRUE;
            value = UINT32_MAX;
        }
    }
    ReleaseSRWLockShared(&context->AccessLock);
    return value;
}

static int ColdWriteCsr(COLD_WDF_ACCESS *access, ULONG offset, uint32_t value)
{
    IDENTITY_CONTEXT *context = access->Context;
    int issued = 0;
    AcquireSRWLockShared(&context->AccessLock);
    if (MarcoColdPresent(access) && context->RegisterBase) {
        WDF_WRITE_REGISTER_ULONG(access->Device,
            (PULONG)((PUCHAR)context->RegisterBase + offset), value);
        issued = 1;
    }
    ReleaseSRWLockShared(&context->AccessLock);
    return issued;
}

#define COLD_CSR_ACCESSORS(name, offset)                                    \
    static uint32_t MarcoColdRead##name(void *ctx)                          \
    { return ColdReadCsr(ctx, (offset)); }                                  \
    static int MarcoColdWrite##name(void *ctx, uint32_t value)              \
    { return ColdWriteCsr(ctx, (offset), value); }
COLD_CSR_ACCESSORS(HwIf, CSR_HW_IF_CONFIG)
COLD_CSR_ACCESSORS(Reset, 0x20u)
COLD_CSR_ACCESSORS(Gp, CSR_GP_CNTRL)
COLD_CSR_ACCESSORS(Mbox, 0x88u)
#undef COLD_CSR_ACCESSORS
C_ASSERT(0x88u + sizeof(ULONG) <= REGISTER_SPAN);

static uint64_t MarcoColdNowUs(void *opaque)
{
    COLD_WDF_ACCESS *access = opaque;
    LARGE_INTEGER counter;
    uint64_t ticks, seconds;
    uint64_t frequency = access->CounterFrequency;
    if (!frequency || frequency > UINT64_MAX / 1000000u ||
        !QueryPerformanceCounter(&counter) || counter.QuadPart < 0) return UINT64_MAX;
    ticks = (uint64_t)counter.QuadPart;
    seconds = ticks / frequency;
    if (seconds >= UINT64_MAX / 1000000u) return UINT64_MAX;
    return seconds * 1000000u + (ticks % frequency) * 1000000u / frequency;
}

static void MarcoColdPause(void *opaque)
{
    UNREFERENCED_PARAMETER(opaque);
    YieldProcessor();
}

#include "cold_clock.h"

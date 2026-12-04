/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "irq_format.h"

enum { MarcoIrqBarBytes = 0x28c0 };
typedef struct _MARCO_AX101_IRQ {
    WDFINTERRUPT Vectors[MarcoIrqVectorCount];
    PUCHAR Bar;
    KEVENT Wake;
    volatile LONG Pending;
    volatile LONG Active;
    WDFWORKITEM RuntimeWork; /* Device lifetime; DPC only enqueues after D0 handoff. */
    volatile LONG RuntimeEnabled;
} MARCO_AX101_IRQ;

void MarcoIrqRearm(MARCO_AX101_IRQ *state);

/* Device Add -> PrepareHardware -> D0EntryPostInterruptsEnabled. Create
 * once for each device. Prepare admits exactly two MSI-X resource pairs.
 * Keep the exact PCI BAR mapping alive until after WDF disconnects them. */
NTSTATUS MarcoIrqCreate(WDFDEVICE Device, MARCO_AX101_IRQ* State);
BOOLEAN MarcoIrqPrepare(MARCO_AX101_IRQ* State, WDFCMRESLIST Raw, WDFCMRESLIST Translated,
    PUCHAR Bar0, ULONG BarBytes);
/* Called by the D0 boot worker after Windows has connected its interrupts.
 * Both assigned messages must match the fixed q0 and hardware-cause routes. */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN MarcoIrqBootPairConnected(MARCO_AX101_IRQ* State);
/* After this device's UREG_CHICK has been set to MSI-X during NIC init,
 * arm both vectors before releasing its firmware CPU. One passive worker
 * owns Arm/Wait/Disarm. Deadline is in KeQueryInterruptTime() units. */
NTSTATUS MarcoIrqArm(MARCO_AX101_IRQ* State);
NTSTATUS MarcoIrqWait(MARCO_AX101_IRQ* State, LONGLONG Deadline, ULONG* Events);
/* Cancels a waiter without touching BAR0. Stop/join the passive worker
 * before leaving EvtDeviceD0ExitPreInterruptsDisabled. */
void MarcoIrqCancelWait(MARCO_AX101_IRQ* State);
void MarcoIrqDisarm(MARCO_AX101_IRQ* State);
void MarcoIrqRelease(MARCO_AX101_IRQ* State);

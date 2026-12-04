/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "boot_buffers.h"
#include "rx_queue.h"
#include "runtime_init.h"

typedef struct _MARCO_GEN3_BOOT MARCO_GEN3_BOOT;
/* Private D0-only interface for the single, matched and Windows-owned BAR0.
 * Calls which mutate hardware are externally serialized with D0 transitions.
 * Neither the interrupt handler nor a second thread may use the PRPH window. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3Prepare(WDFDMAENABLER enabler, ULONG rawHwRev,
    const MARCO_AX101_BOOT_BUFFERS *firmware, const MARCO_RX_QUEUE *rx, MARCO_GEN3_BOOT **result);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3PrepareNic(PUCHAR bar, SIZE_T length, BOOLEAN *claimed);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3Start(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, BOOLEAN *dmaExposed);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3SampleClock(PUCHAR bar,SIZE_T length,ULONG *gp2,ULONGLONG *stamp);
NTSTATUS MarcoGen3NotifyEmptyPnvm(PUCHAR bar, SIZE_T length);
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS MarcoGen3PostRx(PUCHAR bar, SIZE_T length, USHORT producer);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3Quiesce(PUCHAR bar, SIZE_T length);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3StopBeforeDma(PUCHAR bar, SIZE_T length);
_IRQL_requires_(PASSIVE_LEVEL)
void MarcoGen3Release(MARCO_GEN3_BOOT *boot);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3SendInit(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, MarcoInitState *state);
/* Mirror only acknowledgements accepted by the startup protocol's RX drain.
 * An unsolicited notification cannot advance the command ring. */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN MarcoGen3ConfirmInit(MARCO_GEN3_BOOT *boot, const MarcoInitState *state);

/* Private runtime control queue. The worker owns the entire encode-submit-
 * dispatch path, including validation of the firmware-specific result. */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN MarcoGen3NextRuntimeSequence(const MARCO_GEN3_BOOT *boot, UCHAR *sequence);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoGen3SendRuntime(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, const UCHAR *wire, SIZE_T bytes);
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN MarcoGen3ConfirmRuntime(MARCO_GEN3_BOOT *boot, UCHAR group, UCHAR opcode, UCHAR sequence);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoReadLocalAddress(PUCHAR bar, SIZE_T length, UCHAR mac[6]);
struct _MARCO_RADIO_BOOT;
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS MarcoPostDiscoveryProducer(struct _MARCO_RADIO_BOOT *radio, USHORT queue, USHORT producer, ULONGLONG deadline);

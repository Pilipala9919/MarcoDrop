/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include "rx_format.h"
#include "runtime_rx.h"
#include "runtime_init.h"
#include "runtime_event.h"

typedef struct _MARCO_RX_QUEUE MARCO_RX_QUEUE;

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoRxCreate(WDFDMAENABLER enabler, MARCO_RX_QUEUE **result);

/* Only after the device and interrupt consumer are both quiescent. */
_IRQL_requires_(PASSIVE_LEVEL)
void MarcoRxRelease(MARCO_RX_QUEUE *queue);

/* Handles belong to this RX queue. The boot control block uses their logical
 * addresses for free_rbd_addr, mcr_base_addr and cr_head_idx_arr_base_addr. */
BOOLEAN MarcoRxBootView(const MARCO_RX_QUEUE *queue, WDFCOMMONBUFFER *freeRing,
    WDFCOMMONBUFFER *usedRing, WDFCOMMONBUFFER *status);
USHORT MarcoRxProducer(const MARCO_RX_QUEUE *queue);

/* Single consumer under the device's current boot-generation lock. Call only
 * when q0 has been posted to this device. STATUS_PENDING means no matching
 * ALIVE yet. In that case publish a changed producer to the q0 doorbell. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoRxDrain(MARCO_RX_QUEUE *queue, UCHAR notificationVersion, MarcoAx101AliveInfo *info);

/* After this generation delivered ALIVE, the single owner drains q0 before
 * waiting for more interrupts. Publish a changed producer after each drain. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoRxDrainInit(MARCO_RX_QUEUE *queue, MarcoInitState *init);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoRxDrainAwdl(MARCO_RX_QUEUE *queue, UCHAR notificationVersion,
    const MarcoAwdlRxFilter *filter, MarcoAwdlRxConsumer consume, void *context);

/* One snapshot of at most the 64 actually posted RBDs, serialized with init
 * and teardown. The delivered packet expires when this callback returns. */
typedef NTSTATUS (*MarcoRuntimeConsumer)(void *context, MarcoRuntimeEvent kind,
    const UCHAR *packet, SIZE_T size);
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoRxDrainRuntime(MARCO_RX_QUEUE *queue, MarcoRuntimeConsumer consume, void *context);

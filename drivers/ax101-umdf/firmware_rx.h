/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "firmware_staging.h"
#include "../ax101/rx_alive_batch.h"

static inline const uint8_t *MarcoUmdfRxPayload(void *context, unsigned slot, size_t *bytes)
{
    MARCO_UMDF_FIRMWARE_STAGE *owner = (MARCO_UMDF_FIRMWARE_STAGE *)context;
    WDFCOMMONBUFFER payload;
    if (slot >= MarcoRxBuffers || !(payload = owner->RxBuffers[slot])) return NULL;
    *bytes = WdfCommonBufferGetLength(payload);
    return (const uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(payload);
}

/* Called under the D0 owner's lock. Before publication this can only verify
 * the empty generation. For hardware evidence the caller must first have
 * started this generation and posted its q0 to the device. This reader
 * neither publishes descriptors nor writes to any device register. */
static inline MarcoRxAliveBatchResult MarcoUmdfDrainFirstAlive(MARCO_UMDF_FIRMWARE_STAGE *owner,
    MarcoAx101AliveInfo *info)
{
    WDFCOMMONBUFFER head, used, freeRing;
    const volatile uint16_t *headView;
    uint8_t *descriptors;
    uint16_t first, tags[MarcoRxBatch];
    MarcoRxAliveBatchResult result;
    if (!info) return MarcoRxAliveBatchInvalid;
    memset(info, 0, sizeof(*info));
    if (!owner || !owner->Enabler || owner->RxDelivered || owner->RxFaulted)
        return MarcoRxAliveBatchInvalid;
    head = owner->Controls[MarcoUmdfRxHead];
    used = owner->Controls[MarcoUmdfUsedRing];
    freeRing = owner->Controls[MarcoUmdfFreeRing];
    if (!head || !used || !freeRing || WdfCommonBufferGetLength(head) < sizeof(*headView) ||
        WdfCommonBufferGetLength(freeRing) != MarcoGen3FreeBytes) goto invalid;
    headView = (const volatile uint16_t *)WdfCommonBufferGetAlignedVirtualAddress(head);
    descriptors = (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(freeRing);
    if (!headView || ((uintptr_t)headView & 1u) || !descriptors) goto invalid;
    result = MarcoRxConsumeAliveBatch(&owner->RxState, ReadUShortAcquire(headView),
        owner->AliveVersion, (const uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(used),
        WdfCommonBufferGetLength(used), MarcoUmdfRxPayload, owner, info);
    if (result != MarcoRxAliveBatchDelivered && result != MarcoRxAliveBatchPending) {
        owner->RxFaulted = 1;
        return result;
    }
    while (MarcoRxRestockBatch(&owner->RxState, &first, tags)) {
        unsigned i;
        for (i = 0; i < MarcoRxBatch; ++i) {
            unsigned slot = (tags[i] - 1u) & (MarcoRxBuffers - 1u);
            WDFCOMMONBUFFER buffer = owner->RxBuffers[slot];
            uint8_t *bytes;
            if (!buffer || WdfCommonBufferGetLength(buffer) != MarcoRxBufferBytes)
                goto invalid;
            bytes = (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(buffer);
            if (!bytes) goto invalid;
            memset(bytes, 0, MarcoRxBufferBytes);
            MarcoRxWriteTransfer(descriptors + ((size_t)first + i) * MarcoRxTransferBytes,
                tags[i], MarcoUmdfLogical(buffer));
        }
    }
    MemoryBarrier();
    owner->RxDelivered = (uint8_t)(result == MarcoRxAliveBatchDelivered);
    return result;
invalid:
    owner->RxFaulted = 1;
    memset(info, 0, sizeof(*info));
    return MarcoRxAliveBatchInvalid;
}

/* No previous completion may be carried into a freshly assembled context. */
static inline int MarcoUmdfRxStartsEmpty(MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    MarcoAx101AliveInfo info;
    return MarcoUmdfDrainFirstAlive(owner, &info) == MarcoRxAliveBatchPending &&
        owner->RxState.consumer == 0 && owner->RxState.producer == MarcoRxBuffers &&
        owner->RxState.postedCount == MarcoRxBuffers && owner->RxState.waitingCount == 0;
}

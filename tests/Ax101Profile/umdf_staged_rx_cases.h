/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

/* The fixture has one thread and uses ordinary process memory for both ends. */
static uint16_t ReadUShortAcquire(const volatile uint16_t *value) { return *value; }
#define MemoryBarrier() ((void)0)
#include "../../drivers/ax101-umdf/firmware_rx.h"
#undef MemoryBarrier

static void checkStagedRx(MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    uint16_t *head = WdfCommonBufferGetAlignedVirtualAddress(owner->Controls[MarcoUmdfRxHead]);
    uint8_t *used = WdfCommonBufferGetAlignedVirtualAddress(owner->Controls[MarcoUmdfUsedRing]);
    uint8_t *descriptors = WdfCommonBufferGetAlignedVirtualAddress(owner->Controls[MarcoUmdfFreeRing]);
    MarcoAx101AliveInfo info, blank = {0};
    uint8_t *p;
    unsigned i;
    assert(owner->AliveVersion == 6 && MarcoUmdfRxStartsEmpty(owner));
    for (i = 0; i < MarcoRxBatch; ++i) {
        p = WdfCommonBufferGetAlignedVirtualAddress(owner->RxBuffers[i]);
        used[i * MarcoRxCompletionBytes + 4] = (uint8_t)(i + 1);
        MarcoGen3Le(p, 0x55550000u, 4);
    }
    *head = MarcoRxBatch;
    assert(MarcoUmdfDrainFirstAlive(owner, &info) == MarcoRxAliveBatchPending);
    assert(!memcmp(&info, &blank, sizeof(info)) && !owner->RxDelivered && !owner->RxFaulted);
    assert(owner->RxState.producer == MarcoRxBuffers + MarcoRxBatch);
    for (i = 0; i < MarcoRxBatch; ++i) {
        const uint8_t *descriptor = descriptors + (MarcoRxBuffers + i) * MarcoRxTransferBytes;
        p = WdfCommonBufferGetAlignedVirtualAddress(owner->RxBuffers[i]);
        assert(MarcoAx101AliveLe16(descriptor) == MarcoRxBuffers + i + 1);
        assert(MarcoAx101AliveLe32(descriptor + 8) == MarcoUmdfLogical(owner->RxBuffers[i]));
        assert(!MarcoAx101AliveLe32(p));
    }
    /* Synthetic NIC: payload, matching completion tag, then the head. */
    i = MarcoRxBatch;
    p = WdfCommonBufferGetAlignedVirtualAddress(owner->RxBuffers[i]);
    MarcoGen3Le(p, 4 + MarcoAx101AlivePayloadBytes, 4);
    p[4] = MarcoAx101AliveCommand;
    MarcoGen3Le(p + 6, 0x8000u, 2);
    MarcoGen3Le(p + 8, 0xcafeu, 2);
    MarcoGen3Le(p + 12, 37, 4);
    used[i * MarcoRxCompletionBytes + 4] = (uint8_t)(i + 1);
    ++i;
    p = WdfCommonBufferGetAlignedVirtualAddress(owner->RxBuffers[i]);
    MarcoGen3Le(p, 4, 4);
    p[4] = 3;
    used[i * MarcoRxCompletionBytes + 4] = (uint8_t)(i + 1);
    *head = (uint16_t)(i + 1);
    assert(MarcoUmdfDrainFirstAlive(owner, &info) == MarcoRxAliveBatchDelivered);
    assert(info.status == 0xcafe && info.lmacMajor[0] == 37 && owner->RxDelivered);
    assert(!owner->RxFaulted && owner->RxState.consumer == i);
    assert(MarcoUmdfDrainFirstAlive(owner, &info) == MarcoRxAliveBatchInvalid);
    assert(!memcmp(&blank, &info, sizeof(info)));
}

static void checkStaleStagedRx(MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    uint16_t *head = WdfCommonBufferGetAlignedVirtualAddress(owner->Controls[MarcoUmdfRxHead]);
    uint8_t *used = WdfCommonBufferGetAlignedVirtualAddress(owner->Controls[MarcoUmdfUsedRing]);
    MarcoAx101AliveInfo info = {0}, blank = {0};
    assert(MarcoUmdfRxStartsEmpty(owner));
    used[4] = MarcoRxBuffers + 1; /* An unposted tag from another turn of q0. */
    *head = 1;
    assert(!MarcoUmdfRxStartsEmpty(owner) && owner->RxFaulted && !owner->RxDelivered);
    used[4] = 1;
    memset(&info, 0xff, sizeof(info));
    assert(MarcoUmdfDrainFirstAlive(owner, &info) == MarcoRxAliveBatchInvalid);
    assert(!memcmp(&blank, &info, sizeof(info)));
}

/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared q0/interrupt fixture for the diagnostic and full firmware wait. */
#pragma once
#include "../../drivers/ax101/radio_boot.h"
#include "../../drivers/ax101/gen3_boot.h"
#include <assert.h>
#include <stdio.h>

enum Scenario { GoodReply, IrqTimeout, IrqFailure, CancelWhileWaiting, BadReply,
                OwnershipDenied, ClockTimeout, SilentCompletion, SilentEmpty,
                RxWithoutReady, CancelInQueueRead, RfKillAtSample, ErrorInQueueRead,
                StaleCompletion, ExpiredReply, NoVectors, PairDisconnected, CancelOnSignaledRx, ErrorOnSignaledRx };
static enum Scenario scenario;
static UCHAR fakeBar[1];
static MARCO_RADIO_BOOT testRadio;
static unsigned waits, posts, drains;
static LONGLONG now, longestWaitAfterPost;
static MarcoRxState ring;
static unsigned head;
static const LONGLONG bootStart = 100;

NTSTATUS MarcoIrqWait(MARCO_AX101_IRQ *irq, LONGLONG deadline, ULONG *events)
{
    assert(irq == &testRadio.Irq && deadline > now && testRadio.Exposed && ++waits <= 105);
    if (posts && deadline - now > longestWaitAfterPost) longestWaitAfterPost = deadline - now;
    *events = 0;
    if (scenario == IrqTimeout || (scenario == RxWithoutReady && waits > 1)) {
        now = deadline;
        return STATUS_IO_TIMEOUT;
    }
    if (scenario == IrqFailure) *events = MarcoIrqError;
    else if (scenario == CancelWhileWaiting) testRadio.Cancel = 1;
    else if (scenario == RxWithoutReady) { head = 1; *events = MarcoIrqRx; }
    else if (waits == 1) *events = MarcoIrqMacReady;
    else if (scenario == GoodReply || scenario == BadReply ||
             scenario == CancelOnSignaledRx || scenario == ErrorOnSignaledRx) { head = 1; *events = MarcoIrqRx; }
    else {
        assert(posts == 1);
        now = deadline;
        if (scenario == ExpiredReply) { head = 1; now = bootStart + 2 * 1000 * 10000 + 1; }
        else if (scenario != SilentEmpty && now >= bootStart + 40 * 10000) head = 1;
        if (scenario == RfKillAtSample && head) irq->Pending |= MarcoIrqRfKill;
        return STATUS_IO_TIMEOUT;
    }
    ++now;
    return STATUS_SUCCESS;
}
USHORT MarcoRxProducer(const MARCO_RX_QUEUE *rx)
{
    assert(rx == testRadio.Rx);
    return 8;
}
NTSTATUS MarcoGen3PostRx(PUCHAR bar, SIZE_T size, USHORT producer)
{
    assert(bar == fakeBar && size == sizeof(fakeBar) && producer == 8 && waits == 1);
    ++posts;
    return STATUS_SUCCESS;
}
NTSTATUS MarcoRxDrain(MARCO_RX_QUEUE *rx, UCHAR version, MarcoAx101AliveInfo *reply)
{
    UCHAR wire[8 + MarcoAx101AlivePayloadBytes] = {0};
    MarcoAx101AliveResult result;
    UCHAR entry[MarcoRxCompletionBytes] = {0};
    unsigned buffer = 0;
    int whole = 0;
    assert(rx == testRadio.Rx && version == 6 && posts == 1 && waits >= 2);
    ++drains;
    /* An old payload in a posted buffer cannot supply a fresh completion. */
    assert(MarcoRxHeadValid(&ring, head));
    if (head == ring.consumer) return STATUS_PENDING;
    entry[4] = scenario == StaleCompletion ? MarcoRxBuffers + 1 : 1;
    if (!MarcoRxTake(&ring, entry, &buffer, &whole)) return STATUS_DEVICE_PROTOCOL_ERROR;
    assert(whole && buffer == 0);
    wire[0] = 4 + MarcoAx101AlivePayloadBytes;
    wire[4] = MarcoAx101AliveCommand;
    wire[7] = 0x80;
    wire[8] = scenario == BadReply ? 0xad : 0xfe;
    wire[9] = scenario == BadReply ? 0xde : 0xca;
    wire[12] = 41;        /* LMAC major */
    wire[108] = 17;       /* UMAC major */
    wire[132] = 1;        /* This SKU would request platform data in the normal build. */
    result = MarcoAx101DecodeAlive(version, wire, sizeof(wire), reply);
    if (result == MarcoAx101AliveFirmwareError) return STATUS_DEVICE_HARDWARE_ERROR;
    assert(result == MarcoAx101AliveOk);
    if (scenario == CancelInQueueRead || scenario == CancelOnSignaledRx) testRadio.Cancel = 1;
    if (scenario == ErrorInQueueRead || scenario == ErrorOnSignaledRx) testRadio.Irq.Pending |= MarcoIrqError;
    return STATUS_SUCCESS;
}
#undef KeQueryInterruptTime
#define KeQueryInterruptTime() ((ULONGLONG)now)

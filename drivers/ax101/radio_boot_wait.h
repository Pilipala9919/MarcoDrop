/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
/* Shared by both KMDF builds after the hardware transport declarations. */
static BOOLEAN Cancelled(MARCO_RADIO_BOOT *radio)
{
    return InterlockedCompareExchange(&radio->Cancel, 0, 0) != 0;
}

static NTSTATUS AliveWaitStatus(MARCO_RADIO_BOOT *radio, ULONG events, LONGLONG deadline)
{
    if (Cancelled(radio) || !InterlockedCompareExchange(&radio->Irq.Active, 0, 0)) return STATUS_CANCELLED;
    events |= (ULONG)InterlockedCompareExchange(&radio->Irq.Pending, 0, 0);
    if (events & MarcoIrqError) return STATUS_DEVICE_HARDWARE_ERROR;
    if (events & MarcoIrqRfKill) return STATUS_DEVICE_POWERED_OFF;
    return (LONGLONG)KeQueryInterruptTime() < deadline ? STATUS_SUCCESS : STATUS_IO_TIMEOUT;
}

static NTSTATUS ReceiveAlive(MARCO_RADIO_BOOT *radio, UCHAR version, MarcoAx101AliveInfo *info)
{
    /* Intel mvm/fw.c MVM_UCODE_ALIVE_TIMEOUT is two seconds. Use interrupt
     * time so a time-of-day adjustment cannot extend this boot generation. */
    const LONGLONG deadline = (LONGLONG)KeQueryInterruptTime() + 2 * 1000 * 10000;
    BOOLEAN posted = FALSE;
    USHORT postedProducer = 0;
    for (;;) {
        ULONG events = 0;
        USHORT producer;
        NTSTATUS status;
        BOOLEAN inspectQueue;
        LONGLONG waitUntil = deadline;
        if (Cancelled(radio)) return STATUS_CANCELLED;
        /* Only after a real MAC-ready interrupt has allowed q0 to be posted:
         * DMA completion can become visible without a second interrupt. */
        if (posted) {
            const LONGLONG nextSample = (LONGLONG)KeQueryInterruptTime() + 20 * 10000;
            if (nextSample < waitUntil) waitUntil = nextSample;
        }
        status = MarcoIrqWait(&radio->Irq, waitUntil, &events);
        inspectQueue = (events & MarcoIrqRx) != 0;
        if (posted && waitUntil < deadline && (status == STATUS_IO_TIMEOUT || status == STATUS_TIMEOUT)) {
            status = STATUS_SUCCESS;
            inspectQueue = TRUE;
        }
        if (status == STATUS_SUCCESS) status = AliveWaitStatus(radio, events, deadline);
        if (status == STATUS_TIMEOUT) return STATUS_IO_TIMEOUT;
        if (status != STATUS_SUCCESS) return status;
        if ((events & MarcoIrqMacReady) && !posted) {
            postedProducer = MarcoRxProducer(radio->Rx);
            status = MarcoGen3PostRx(radio->Bar, radio->BarBytes, postedProducer);
            if (status != STATUS_SUCCESS) return status;
            radio->PostedRx = postedProducer;
            posted = TRUE;
        }
        if (!inspectQueue || !posted) continue;
        status = MarcoRxDrain(radio->Rx, version, info);
        /* A stop, fatal IRQ or removal can race a coherent queue read. Never
         * publish the proof or ring a new doorbell after observing one. */
        if (status == STATUS_SUCCESS || status == STATUS_PENDING) {
            NTSTATUS state = AliveWaitStatus(radio, 0, deadline);
            if (state != STATUS_SUCCESS) {
                RtlZeroMemory(info, sizeof(*info));
                return state;
            }
        }
        if (status != STATUS_PENDING) return status;
        producer = MarcoRxProducer(radio->Rx);
        if (producer != postedProducer) {
            status = MarcoGen3PostRx(radio->Bar, radio->BarBytes, producer);
            if (status != STATUS_SUCCESS) return status;
            postedProducer = producer;
            radio->PostedRx = producer;
        }
    }
}

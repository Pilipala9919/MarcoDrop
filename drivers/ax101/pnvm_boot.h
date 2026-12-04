/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
/* Private to the D0 radio worker; also compiled by the register/IRQ model. */
static NTSTATUS RunOptionalPnvm(MARCO_RADIO_BOOT *radio, MarcoInitState *state,
    const MarcoAx101FirmwareLayout *layout, const MarcoAx101AliveInfo *alive)
{
    LONGLONG deadline;
    NTSTATUS status;
    if (!alive->needsPnvm) return STATUS_SUCCESS;
    if (Cancelled(radio)) return STATUS_CANCELLED;
    if (layout->pnvmNotificationVersion != 1) return STATUS_REVISION_MISMATCH;
    status = MarcoCheckEmptyPnvm(alive->hasOemSku);
    if (status != STATUS_SUCCESS) return status;
    /* Drain preexisting ALIVE-batch packets before arming. A stale
     * completion already in q0 must fail, never satisfy this handshake. */
    status = DrainInitAndRepost(radio, state);
    if (status != STATUS_SUCCESS) return status;
    if (Cancelled(radio)) return STATUS_CANCELLED;
    state->pnvmAwaiting = 1;
    status = MarcoGen3NotifyEmptyPnvm(radio->Bar, radio->BarBytes);
    if (status != STATUS_SUCCESS) return status;
    deadline = (LONGLONG)KeQueryInterruptTime() + 250 * 10000;
    for (;;) {
        ULONG events = 0;
        /* Intel fw/pnvm.h gives PNVM its own HZ/4 timeout. Read q0
         * only after an RX interrupt, even if other causes arrived first. */
        if (Cancelled(radio)) return STATUS_CANCELLED;
        status = MarcoIrqWait(&radio->Irq, deadline, &events);
        if (status == STATUS_TIMEOUT) return STATUS_IO_TIMEOUT;
        if (status != STATUS_SUCCESS) return status;
        if (events & MarcoIrqError) return STATUS_DEVICE_HARDWARE_ERROR;
        if (events & MarcoIrqRfKill) return STATUS_DEVICE_POWERED_OFF;
        if (!(events & MarcoIrqRx)) continue;
        status = DrainInitAndRepost(radio, state);
        if (status != STATUS_SUCCESS) return status;
        if (state->pnvmReceived) {
            if (Cancelled(radio)) return STATUS_CANCELLED;
            if ((LONGLONG)KeQueryInterruptTime() >= deadline) return STATUS_IO_TIMEOUT;
            DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
                "MarcoDropAx101: PNVM completion status 0x%08lx\n", (ULONG)state->pnvmStatus);
            /* Intel logs this opaque word. Limit this profile to zero. */
            return state->pnvmStatus ? STATUS_DEVICE_HARDWARE_ERROR : STATUS_SUCCESS;
        }
    }
}

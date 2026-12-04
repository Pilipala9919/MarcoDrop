/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "../../drivers/ax101/runtime_init.h"
#include "../../drivers/ax101/firmware_layout.h"

/* Exercise the production handshake together with its real fixed-register
 * writer and notification parser. Model only the platform query, IRQ/RX
 * delivery, and kernel clock. Never opens a device. */
typedef struct {
    PUCHAR Bar;
    SIZE_T BarBytes;
    int Irq, Cancel;
} MARCO_RADIO_BOOT;
enum {
    STATUS_CANCELLED=-10, STATUS_DEVICE_PROTOCOL_ERROR=-11, STATUS_DEVICE_HARDWARE_ERROR=-12,
    STATUS_REVISION_MISMATCH=-13, STATUS_NOT_SUPPORTED=-14, STATUS_TIMEOUT=0x102,
    MarcoIrqError=1, MarcoIrqRfKill=2, MarcoIrqRx=4
};
enum PnvmFixture { PnvmOk, PnvmStale, PnvmDuplicate, PnvmReject, PnvmTimeout, PnvmLate,
    PnvmRadioOff, PnvmError, PnvmCancel };
static enum PnvmFixture scenario;
static unsigned drains, waits, queries;
static NTSTATUS queryResult;
static BOOLEAN queriedOem;

static int Cancelled(const MARCO_RADIO_BOOT *radio) { return radio->Cancel; }
static NTSTATUS MarcoCheckEmptyPnvm(BOOLEAN oem) { queriedOem=oem; ++queries; return queryResult; }
static NTSTATUS DrainInitAndRepost(MARCO_RADIO_BOOT *radio, MarcoInitState *state)
{
    uint8_t p[12]={8,0,0,0,0xfe,12,0,0x80,0,0,0,0};
    ++drains;
    if (drains == 1) {
        assert(!state->pnvmAwaiting && registers[0x444/4] != 0x03d05c04);
        if (scenario != PnvmStale) return STATUS_SUCCESS;
    } else {
        assert(waits == 2 && state->pnvmAwaiting && registers[0x444/4] == 0x03d05c04 &&
            registers[0x44c/4] == 1u << 20 && !(registers[0x24/4] & 8));
        if (scenario == PnvmReject) p[8]=7;
        if (scenario == PnvmCancel) radio->Cancel=1;
        if (scenario == PnvmLate) ticks+=250*10000;
    }
    if (!MarcoInitConsume(state,p,sizeof(p)) ||
        (scenario == PnvmDuplicate && !MarcoInitConsume(state,p,sizeof(p)))) return STATUS_DEVICE_PROTOCOL_ERROR;
    return STATUS_SUCCESS;
}
static NTSTATUS MarcoIrqWait(int *irq,LONGLONG deadline,ULONG *out)
{
    (void)irq;
    ++waits;
    assert((ULONGLONG)deadline == ticks + 250*10000 && waits <= 2);
    if (scenario == PnvmTimeout) { ticks=(ULONGLONG)deadline; return STATUS_IO_TIMEOUT; }
    if (scenario == PnvmRadioOff) *out=MarcoIrqRx|MarcoIrqRfKill;
    else if (scenario == PnvmError) *out=MarcoIrqRx|MarcoIrqError;
    else *out=waits==1 ? 8u : MarcoIrqRx; /* non-RX activity cannot complete */
    return STATUS_SUCCESS;
}
#define KeQueryInterruptTime() ticks
#define DbgPrintEx(...) ((void)0)
#include "../../drivers/ax101/pnvm_boot.h"
#undef KeQueryInterruptTime
#undef DbgPrintEx

static NTSTATUS runPnvm(enum PnvmFixture action, unsigned sku, unsigned abi, NTSTATUS probe)
{
    MARCO_RADIO_BOOT radio={bar(),sizeof registers,0,0};
    MarcoAx101AliveInfo alive={0};
    MarcoAx101FirmwareLayout fw={0};
    MarcoInitState state={0};
    resetModel();
    registers[0x24/4]|=1; /* As after ALIVE, MAC clocks are on. */
    queryResult=probe; scenario=action; drains=waits=queries=0; queriedOem=FALSE;
    alive.needsPnvm=(uint8_t)(sku!=0); alive.hasOemSku=(uint8_t)(sku==2);
    fw.pnvmNotificationVersion=(uint8_t)abi;
    return RunOptionalPnvm(&radio,&state,&fw,&alive);
}

static void verifyOptionalPnvm(void)
{
    assert(runPnvm(PnvmOk,0,0,STATUS_NOT_SUPPORTED)==STATUS_SUCCESS && !queries && !writeCount);
    assert(runPnvm(PnvmOk,1,2,0)==STATUS_REVISION_MISMATCH && !queries && !writeCount);
    assert(runPnvm(PnvmOk,2,1,STATUS_NOT_SUPPORTED)==STATUS_NOT_SUPPORTED && queries==1 && queriedOem && !writeCount);
    assert(runPnvm(PnvmOk,1,1,STATUS_DEVICE_BUSY)==STATUS_DEVICE_BUSY && queries==1 && !queriedOem && !writeCount);
    assert(runPnvm(PnvmStale,1,1,0)==STATUS_DEVICE_PROTOCOL_ERROR && !waits && !writeCount);
    assert(runPnvm(PnvmOk,2,1,0)==STATUS_SUCCESS && queriedOem && waits==2 && drains==2);
    assert(runPnvm(PnvmDuplicate,1,1,0)==STATUS_DEVICE_PROTOCOL_ERROR);
    assert(runPnvm(PnvmReject,1,1,0)==STATUS_DEVICE_HARDWARE_ERROR);
    assert(runPnvm(PnvmLate,1,1,0)==STATUS_IO_TIMEOUT);
    assert(runPnvm(PnvmTimeout,1,1,0)==STATUS_IO_TIMEOUT && drains==1);
    assert(runPnvm(PnvmRadioOff,1,1,0)==STATUS_DEVICE_POWERED_OFF && drains==1);
    assert(runPnvm(PnvmError,1,1,0)==STATUS_DEVICE_HARDWARE_ERROR && drains==1);
    assert(runPnvm(PnvmCancel,1,1,0)==STATUS_CANCELLED);
    puts("AX101 post-ALIVE PNVM absence, fixed doorbell, RX notification and 250 ms timeout checks passed (mock PCI/IRQ).");
}

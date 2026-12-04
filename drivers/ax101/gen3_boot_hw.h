/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
/* AX210-family CSR window and fixed, private PRPH operations. Only
 * this module accesses the indirect window, serialized by the D0 worker. */
enum {
    HwIf = 0, InterruptTimer = 4, InterruptCauses = 8, ResetReg = 0x20, GpControl = 0x24,
    HwRevision = 0x28, Gio = 0x3c, Gp1Clear = 0x5c, MailboxSet = 0x88,
    RfId = 0x9c, ShadowControl = 0xa8, LastLtr = 0xdc, ChickenBits = 0x100,
    ContextAddr = 0x118, ImlAddr = 0x120, ImlSize = 0x128, HpetDebug = 0x240,
    PeriphWriteAddr = 0x444, PeriphReadAddr = 0x448, PeriphWriteData = 0x44c,
    PeriphReadData = 0x450, RxDoorbell = 0x1c80, MsixHwCause = 0x2808
};
/* AX210 UMAC offset 0x300000, 24-bit window and 32-bit access selector. */
enum { SelectSbModifyCfgFlag = 0x03d03088, SbCfgResidesInRom = 0x80,
       SelectMsiMode = 0x03d05c00, SelectCpuRun = 0x03d05c44,
       SelectRxConfig = 0x03d07880, SelectRxStatus = 0x03d07824 };

static ULONG GetCsr(PUCHAR bar, ULONG offset)
{
    return READ_REGISTER_ULONG((PULONG)(bar + offset));
}
static void SetCsr(PUCHAR bar, ULONG offset, ULONG value)
{
    WRITE_REGISTER_ULONG((PULONG)(bar + offset), value);
}
static BOOLEAN Unavailable(ULONG value)
{
    return value == MAXULONG || (value & 0xfffffff0u) == 0xa5a5a5a0u ||
        (value & 0xfffffff0u) == 0x5a5a5a50u;
}
static NTSTATUS UpdateCsr(PUCHAR bar, ULONG offset, ULONG set, ULONG clear)
{
    ULONG current = GetCsr(bar, offset);
    if (Unavailable(current)) return STATUS_DEVICE_NOT_CONNECTED;
    SetCsr(bar, offset, (current & ~clear) | set);
    return STATUS_SUCCESS;
}
static void DelayMs(ULONG ms)
{
    LARGE_INTEGER relative;
    relative.QuadPart = -(LONGLONG)ms * 10000;
    (void)KeDelayExecutionThread(KernelMode, FALSE, &relative);
}
static ULONGLONG Now100ns(void)
{
    ULONGLONG counter;
    return KeQueryInterruptTimePrecise(&counter);
}
static NTSTATUS PollCsr(PUCHAR bar, ULONG reg, ULONG mask, ULONG want, ULONG maxUs)
{
    ULONGLONG end = Now100ns() + (ULONGLONG)maxUs * 10;
    for (;;) {
        ULONG current = GetCsr(bar, reg);
        if (Unavailable(current)) return STATUS_DEVICE_NOT_CONNECTED;
        if ((current & mask) == want) return STATUS_SUCCESS;
        if (Now100ns() >= end) return STATUS_IO_TIMEOUT;
        if (maxUs > 1000) DelayMs(1);
        else KeStallExecutionProcessor(5);
    }
}

static NTSTATUS MatchedCard(PUCHAR bar, SIZE_T length)
{
    ULONG mac, rf;
    if (!bar || length < MsixHwCause + sizeof(ULONG)) return STATUS_DEVICE_CONFIGURATION_ERROR;
    mac = GetCsr(bar, HwRevision); rf = GetCsr(bar, RfId);
    if (Unavailable(mac) || Unavailable(rf)) return STATUS_DEVICE_NOT_CONNECTED;
    if (((mac >> 4) & 0xfff) != 0x43 || ((rf >> 12) & 0xfff) != 0x10c ||
        (rf & (1u << 28))) return STATUS_DEVICE_CONFIGURATION_ERROR;
    return STATUS_SUCCESS;
}

/* Respect Intel management-engine ownership if the first handshake fails. */
static NTSTATUS Claim(PUCHAR bar, BOOLEAN *claimed)
{
    NTSTATUS status = UpdateCsr(bar, HwIf, 0x400000, 0);
    if (NT_SUCCESS(status)) status = PollCsr(bar, HwIf, 0x400000, 0x400000, 50);
    if (!NT_SUCCESS(status)) return status;
    /* The ownership grant precedes the OS_ALIVE mailbox write. If that
     * write cannot be issued, the caller still owns the cleanup. */
    *claimed = TRUE;
    return UpdateCsr(bar, MailboxSet, 1u << 5, 0);
}

static NTSTATUS GrabMac(PUCHAR bar)
{
    NTSTATUS status = UpdateCsr(bar, GpControl, 8, 0);
    if (!NT_SUCCESS(status)) return status;
    KeStallExecutionProcessor(2);
    status = PollCsr(bar, GpControl, 0x11, 1, 15000);
    if (!NT_SUCCESS(status)) (void)UpdateCsr(bar, GpControl, 0, 8);
    return status;
}

static NTSTATUS RequestResetControl(PUCHAR bar, ULONG bit)
{
    ULONG reset = GetCsr(bar, ResetReg);
    if (Unavailable(reset)) return STATUS_DEVICE_NOT_CONNECTED;
    /* FORCE_NMI and SW_RESET are active commands. NEVO_RESET (bit 0) is a
     * post-reset status flag on SoF; clear it from RMWs instead of failing. */
    if (reset & 0x82) return STATUS_DEVICE_BUSY;
    SetCsr(bar, ResetReg, (reset & ~1u) | bit);
    return STATUS_SUCCESS;
}

static NTSTATUS ResetAndWait(PUCHAR bar)
{
    NTSTATUS status = RequestResetControl(bar, 0x80);
    if (NT_SUCCESS(status)) DelayMs(6);
    return status;
}

/* Gen2 cold initialization through iwl_finish_nic_init. No MAC access
 * request, internal registers, firmware addresses, interrupts or queues. */
static NTSTATUS PrepareColdClock(PUCHAR bar, SIZE_T length, BOOLEAN *claimed)
{
    NTSTATUS status;
    if (!claimed) return STATUS_INVALID_PARAMETER;
    *claimed = FALSE;
    status = MatchedCard(bar, length);
    if (NT_SUCCESS(status)) status = Claim(bar, claimed);
    if (!NT_SUCCESS(status)) return status;
    status = ResetAndWait(bar);
    if (!NT_SUCCESS(status)) return status;
    *claimed = FALSE;
    status = Claim(bar, claimed);
    if (!NT_SUCCESS(status)) return status;
    status = UpdateCsr(bar, ChickenBits, 0x00800000, 0);
    if (NT_SUCCESS(status)) status = UpdateCsr(bar, HpetDebug, 0xffff0000, 0);
    if (NT_SUCCESS(status)) status = UpdateCsr(bar, HwIf, 0x00080000, 0);
    if (NT_SUCCESS(status)) status = UpdateCsr(bar, Gio, 2, 0);
    if (NT_SUCCESS(status)) status = UpdateCsr(bar, GpControl, 4, 0);
    if (NT_SUCCESS(status)) status = PollCsr(bar, GpControl, 1, 1, 25000);
    return status;
}

NTSTATUS MarcoGen3PrepareNic(PUCHAR bar, SIZE_T length, BOOLEAN *claimed)
{
    ULONG gp;
    NTSTATUS status = PrepareColdClock(bar, length, claimed);
    if (!NT_SUCCESS(status)) return status;
    gp = GetCsr(bar, GpControl);
    if (Unavailable(gp)) return STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000)) return STATUS_DEVICE_POWERED_OFF;
    SetCsr(bar, Gp1Clear, 2);
    SetCsr(bar, Gp1Clear, 4);
    SetCsr(bar, InterruptCauses, MAXULONG);
    WRITE_REGISTER_UCHAR(bar + InterruptTimer, 0x40);
    status = UpdateCsr(bar, ShadowControl, 0x800fffff, 0);
    if (NT_SUCCESS(status)) status = GrabMac(bar);
    if (!NT_SUCCESS(status)) return status;
    SetCsr(bar, PeriphWriteAddr, SelectMsiMode);
    SetCsr(bar, PeriphWriteData, 1u << 25);
    return UpdateCsr(bar, GpControl, 0, 8);
}

static NTSTATUS CheckNicOwnership(PUCHAR bar)
{
    ULONG hwIf = GetCsr(bar, HwIf);
    if (Unavailable(hwIf)) return STATUS_DEVICE_NOT_CONNECTED;
    return (hwIf & 0x400000) ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
}

static NTSTATUS StopBusMaster(PUCHAR bar)
{
    NTSTATUS status = RequestResetControl(bar, 0x200);
    if (NT_SUCCESS(status)) status = PollCsr(bar, ResetReg, 0x100, 0x100, 100);
    return status;
}

/* Pre-DMA only: the caller owns a confirmed claim and has never published
 * a buffer address. Use Gen2 APM stop's order. A missing acknowledgment or
 * ownership loss ends the sequence instead of resetting another owner. */
NTSTATUS MarcoGen3StopBeforeDma(PUCHAR bar, SIZE_T length)
{
    ULONG gp;
    NTSTATUS status = MatchedCard(bar, length);
    if (NT_SUCCESS(status)) status = CheckNicOwnership(bar);
    if (NT_SUCCESS(status)) status = StopBusMaster(bar);
    if (NT_SUCCESS(status)) status = CheckNicOwnership(bar);
    if (NT_SUCCESS(status)) status = ResetAndWait(bar);
    if (!NT_SUCCESS(status)) return status;

    /* Conservatively require reset and master-stop indications to clear.
     * Reset can release ownership; observe the GP bits before deciding
     * whether a final write to INIT_DONE is necessary and still permitted. */
    status = PollCsr(bar, ResetReg, 0x380, 0, 100);
    if (!NT_SUCCESS(status)) return status;
    gp = GetCsr(bar, GpControl);
    if (Unavailable(gp)) return STATUS_DEVICE_NOT_CONNECTED;
    if (gp & 4) {
        status = CheckNicOwnership(bar);
        if (NT_SUCCESS(status)) status = UpdateCsr(bar, GpControl, 0, 4);
        if (!NT_SUCCESS(status)) return status;
    }
    return PollCsr(bar, GpControl, 0xc, 0, 100);
}

/* Fixed Intel AX210-family GP2 (cfg/ax210.c). RX_MPDU v5 timestamps
 * are sampled from this counter in microseconds (mvm/rxmq.c). Bracket
 * the read to bound error introduced by a preempted passive worker. */
NTSTATUS MarcoGen3SampleClock(PUCHAR bar, SIZE_T length, ULONG *gp2, ULONGLONG *stamp)
{
    ULONGLONG before, after;
    NTSTATUS status = MatchedCard(bar,length);
    if (status!=STATUS_SUCCESS) return status;
    status=GrabMac(bar);
    if (status!=STATUS_SUCCESS) return status;
    before=Now100ns();
    SetCsr(bar,PeriphReadAddr,0x03d02c68);
    *gp2=GetCsr(bar,PeriphReadData);
    after=Now100ns();
    status=UpdateCsr(bar,GpControl,0,8);
    if (status!=STATUS_SUCCESS) return status;
    if (after<before || after-before>5000u) return STATUS_DEVICE_BUSY;
    *stamp=before+(after-before)/2u;
    return STATUS_SUCCESS;
}

NTSTATUS MarcoGen3NotifyEmptyPnvm(PUCHAR bar, SIZE_T length)
{
    /* Linux v6.12 fw/pnvm.c and iwl-prph.h: fixed SoF UMAC ISR6 PNVM
     * doorbell after ALIVE, with zero PNVM/reduced-power scratch fields. */
    NTSTATUS status = MatchedCard(bar, length);
    if (status == STATUS_SUCCESS) status = GrabMac(bar);
    if (status == STATUS_SUCCESS) {
        ULONG gp = GetCsr(bar, GpControl);
        if (Unavailable(gp)) status = STATUS_DEVICE_NOT_CONNECTED;
        else if (!(gp & 0x08000000)) status = STATUS_DEVICE_POWERED_OFF;
        else {
            SetCsr(bar, PeriphWriteAddr, 0x03d05c04);
            SetCsr(bar, PeriphWriteData, 1u << 20);
        }
        if (status == STATUS_SUCCESS) status = UpdateCsr(bar, GpControl, 0, 8);
        else (void)UpdateCsr(bar, GpControl, 0, 8);
    }
    return status;
}

NTSTATUS MarcoGen3Start(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, BOOLEAN *dmaExposed)
{
    ULONGLONG context, iml, end;
    ULONG causes, gp, sbConfig;
    NTSTATUS status;
    if (!boot || !dmaExposed || *dmaExposed) return STATUS_INVALID_PARAMETER;
    status = MatchedCard(bar, length);
    if (!NT_SUCCESS(status)) return status;
    if (GetCsr(bar, HwRevision) != boot->RawRevision) return STATUS_DEVICE_CONFIGURATION_ERROR;
    gp = GetCsr(bar, GpControl);
    if (Unavailable(gp)) return STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000)) return STATUS_DEVICE_POWERED_OFF;
    status = GrabMac(bar);
    if (!NT_SUCCESS(status)) return status;
    /* iwlwifi v6.12 mvm/fw.c: iwl_run_unified_mvm_ucode checks this exact
     * ROM value before boot. Managed platforms can require a coordinated
     * product reset with Intel MEI. We cannot establish that agreement. */
    SetCsr(bar, PeriphReadAddr, SelectSbModifyCfgFlag);
    sbConfig = GetCsr(bar, PeriphReadData);
    if (Unavailable(sbConfig) || sbConfig == SbCfgResidesInRom) {
        status = UpdateCsr(bar, GpControl, 0, 8);
        if (!NT_SUCCESS(status)) return status;
        return Unavailable(sbConfig) ? STATUS_DEVICE_NOT_CONNECTED : STATUS_DEVICE_BUSY;
    }
    context = Logical(boot->Objects[Context]); iml = Logical(boot->Iml);
    KeMemoryBarrier();
    *dmaExposed = TRUE;
    SetCsr(bar, ContextAddr, (ULONG)context); SetCsr(bar, ContextAddr + 4, (ULONG)(context >> 32));
    SetCsr(bar, ImlAddr, (ULONG)iml); SetCsr(bar, ImlAddr + 4, (ULONG)(iml >> 32));
    SetCsr(bar, ImlSize, MarcoGen3ImImageBytes);
    status = UpdateCsr(bar, HwIf, 2, 0); /* CSR_AUTO_FUNC_BOOT_ENA */
    if (NT_SUCCESS(status)) {
        SetCsr(bar, MsixHwCause, 2); /* discard any stale IML indication */
        SetCsr(bar, PeriphWriteAddr, SelectCpuRun);
        SetCsr(bar, PeriphWriteData, 1);
        status = UpdateCsr(bar, GpControl, 0, 8);
    } else {
        (void)UpdateCsr(bar, GpControl, 0, 8);
    }
    if (!NT_SUCCESS(status)) return status;
    /* Integrated AX210 ROM LTR workaround: continuous CSR traffic until the
     * IML interrupt or 100 ms. The real ALIVE deadline is separate. */
    end = Now100ns() + 1000000;
    do {
        causes = GetCsr(bar, MsixHwCause);
        if (Unavailable(causes)) return STATUS_DEVICE_NOT_CONNECTED;
        if (causes & 2) break;
        (void)GetCsr(bar, LastLtr);
    } while (Now100ns() < end);
    return STATUS_SUCCESS;
}

NTSTATUS MarcoGen3PostRx(PUCHAR bar, SIZE_T length, USHORT producer)
{
    if (!bar || length < RxDoorbell + sizeof(ULONG) || (producer & 7) || producer >= 4096)
        return STATUS_INVALID_PARAMETER;
    if (Unavailable(GetCsr(bar, HwRevision))) return STATUS_DEVICE_NOT_CONNECTED;
    KeMemoryBarrier();
    SetCsr(bar, RxDoorbell, producer);
    return STATUS_SUCCESS;
}

NTSTATUS MarcoGen3Quiesce(PUCHAR bar, SIZE_T length)
{
    ULONG state;
    NTSTATUS status = MatchedCard(bar, length);
    ULONGLONG end;
    if (!NT_SUCCESS(status)) return status;
    /* Caller has already masked and drained the interrupt handler. An RX
     * idle failure still permits trying the chip-wide bus-master handshake. */
    if (NT_SUCCESS(GrabMac(bar))) {
        SetCsr(bar, PeriphWriteAddr, SelectRxConfig);
        SetCsr(bar, PeriphWriteData, 0);
        end = Now100ns() + 10000;
        do {
            SetCsr(bar, PeriphReadAddr, SelectRxStatus);
            state = GetCsr(bar, PeriphReadData);
            if (Unavailable(state) || (state & (1u << 31))) break;
            KeStallExecutionProcessor(5);
        } while (Now100ns() < end);
        (void)UpdateCsr(bar, GpControl, 0, 8);
    }
    status = StopBusMaster(bar);
    /* Leave STOP_MASTER asserted. A new D0 generation starts with SW_RESET.
     * The caller must preserve all DMA mappings on any failure. */
    return status;
}

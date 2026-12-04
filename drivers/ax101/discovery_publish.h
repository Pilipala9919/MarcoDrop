/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

/* Called only with the lease spin lock and serialized radio worker ownership.
 * Recheck stop/kill and pending RX (may contain a new regulatory report)
 * before publishing one already-validated local discovery descriptor. */
NTSTATUS MarcoPostDiscoveryProducer(MARCO_RADIO_BOOT *r, USHORT queue, USHORT producer, ULONGLONG deadline)
{
    ULONG gp, fh, hw;
    const MarcoDiscoveryGrant *grant=&r->DiscoveryTx.Grant;
    if (!r->Bar || r->BarBytes < MarcoIrqBarBytes || !r->Exposed || !r->Control ||
        !MarcoHasDataQueue(r->DiscoveryTx.Radio.queueMask,queue) || queue!=grant->queue || producer!=(USHORT)(grant->pointer+1u) ||
        grant->kind!=MarcoDiscoveryMgmt || grant->stage!=4 ||
        !r->ActivePolicy || r->Runtime.Phase!=MarcoRuntimeListening || r->Runtime.PowerState!=2 ||
        !MarcoDiscoveryOwned(grant,&r->DiscoveryTx.Radio) || r->Runtime.Generation!=grant->generation ||
        InterlockedCompareExchange(&r->Cancel,0,0)) return STATUS_INVALID_DEVICE_STATE;
    if (!NT_SUCCESS(MatchedCard(r->Bar,r->BarBytes)) || GetCsr(r->Bar,HwRevision)!=r->Control->RawRevision)
        return STATUS_DEVICE_NOT_CONNECTED;
    gp=GetCsr(r->Bar,GpControl); fh=GetCsr(r->Bar,0x2800); hw=GetCsr(r->Bar,MsixHwCause);
    if (Unavailable(gp) || Unavailable(fh) || Unavailable(hw)) return STATUS_DEVICE_NOT_CONNECTED;
    if (!(gp & 0x08000000u) || (hw & (MARCO_HW_RFKILL | MARCO_HW_ERRORS)) || (fh & MARCO_FLOW_ERR))
        return STATUS_DEVICE_POWERED_OFF;
    if ((fh & MARCO_FLOW_RX) || InterlockedCompareExchange(&r->Irq.Pending,0,0) ||
        Now100ns()>=deadline) return STATUS_RETRY;
    KeMemoryBarrier();
    SetCsr(r->Bar,0x460,((ULONG)queue<<16)|producer);
    return STATUS_SUCCESS;
}

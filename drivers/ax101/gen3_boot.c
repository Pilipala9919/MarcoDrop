/* SPDX-License-Identifier: GPL-3.0-only */
#include "gen3_boot.h"
#include "ax101_common_buffer.h"
#include "gen3_boot_layout.h"
#include "gen3_q0.h"
#include "ax101_address.h"
#include "radio_boot.h"

#define MARCO_GEN3_TAG '3DcM'
enum { Scratch, Info, Context, Command, Sentinel, CommandPayloads, ObjectCount };
static const ULONG ObjectSizes[ObjectCount] = {
    MarcoGen3ScratchBytes, MarcoGen3InfoBytes, MarcoGen3ContextBytes,
    MarcoGen3CommandBytes, MarcoGen3SentinelBytes, MarcoQ0PayloadBytes
};
struct _MARCO_GEN3_BOOT {
    WDFMEMORY Allocation;
    WDFCOMMONBUFFER Objects[ObjectCount];
    WDFCOMMONBUFFER Iml; /* borrowed from the same generation's pinned firmware */
    ULONG RawRevision;
    MarcoQ0Owner CommandOwner;
};

static ULONGLONG Logical(WDFCOMMONBUFFER buffer)
{
    return (ULONGLONG)WdfCommonBufferGetAlignedLogicalAddress(buffer).QuadPart;
}

static BOOLEAN Suitable(WDFCOMMONBUFFER buffer, SIZE_T size)
{
    return buffer && WdfCommonBufferGetLength(buffer) == size && MarcoGen3Range(Logical(buffer), size);
}

/* Intel's optional six-byte v1 equalizer configuration, fw/uefi.c. A missing
 * or unsupported variable has the all-zero fallback used by that driver. */
static void ReadStep(UCHAR step[6])
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"UefiCnvCommonSTEP");
    GUID guid = {0x92daaf2f, 0xc02b, 0x455b, {0xb2,0xec,0xf5,0xa3,0x59,0x4f,0x4a,0xea}};
    ULONG length = 6;
    NTSTATUS status = ExGetFirmwareEnvironmentVariable(&name, &guid, step, &length, NULL);
    if (status == STATUS_BUFFER_TOO_SMALL && length > 6 && length <= PAGE_SIZE) {
        PUCHAR more = ExAllocatePool2(POOL_FLAG_PAGED, length, MARCO_GEN3_TAG);
        if (more) {
            status = ExGetFirmwareEnvironmentVariable(&name, &guid, more, &length, NULL);
            if (NT_SUCCESS(status) && length >= 6) RtlCopyMemory(step, more, 6);
            ExFreePoolWithTag(more, MARCO_GEN3_TAG);
        }
    }
    if (!NT_SUCCESS(status) || length < 6) RtlZeroMemory(step, 6);
}

NTSTATUS MarcoGen3Prepare(WDFDMAENABLER enabler, ULONG rawHwRev,
    const MARCO_AX101_BOOT_BUFFERS *firmware, const MARCO_RX_QUEUE *rx, MARCO_GEN3_BOOT **result)
{
    WDFMEMORY allocation;
    WDF_OBJECT_ATTRIBUTES attributes;
    const MarcoAx101DramMap *dram;
    WDFCOMMONBUFFER iml, freeRing, usedRing, rxHead;
    MarcoGen3Addresses a;
    MARCO_GEN3_BOOT *boot;
    UCHAR step[6] = {0};
    NTSTATUS status;
    ULONG i;
    if (!result || *result || !enabler || ((rawHwRev >> 4) & 0xfff) != 0x43 ||
        !MarcoBootGetInputs(firmware, &dram, &iml) ||
        !MarcoRxBootView(rx, &freeRing, &usedRing, &rxHead) ||
        !Suitable(iml, MarcoGen3ImImageBytes) || !Suitable(freeRing, MarcoGen3FreeBytes) ||
        !Suitable(usedRing, MarcoGen3UsedBytes) || !Suitable(rxHead, MarcoGen3InfoBytes))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = enabler;
    status = WdfMemoryCreate(&attributes, NonPagedPoolNx, MARCO_GEN3_TAG,
        sizeof(*boot), &allocation, (PVOID *)&boot);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(boot, sizeof(*boot));
    boot->Allocation = allocation;
    boot->Iml = iml;
    boot->RawRevision = rawHwRev;
    for (i = 0; i < ObjectCount; ++i) {
        ULONG alignment = i == Command ? MarcoGen3CommandBytes : PAGE_SIZE;
        status = MarcoAx101CreateCommonBuffer(enabler, ObjectSizes[i], alignment, &boot->Objects[i]);
        if (!NT_SUCCESS(status)) goto Fail;
        RtlZeroMemory(WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[i]), ObjectSizes[i]);
    }
    a.info = Logical(boot->Objects[Info]); a.scratch = Logical(boot->Objects[Scratch]);
    a.command = Logical(boot->Objects[Command]); a.sentinel = Logical(boot->Objects[Sentinel]);
    a.freeRing = Logical(freeRing); a.usedRing = Logical(usedRing); a.rxHead = Logical(rxHead);
    ReadStep(step);
    if (!MarcoGen3Encode(&a, rawHwRev, step, dram,
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[Scratch]),
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[Context]),
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[Command]),
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[Sentinel]))) {
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
        goto Fail;
    }
    *result = boot;
    return STATUS_SUCCESS;
Fail:
    MarcoGen3Release(boot);
    return status;
}

void MarcoGen3Release(MARCO_GEN3_BOOT *boot)
{
    ULONG n = ObjectCount;
    if (!boot) return;
    while (n) {
        WDFCOMMONBUFFER object = boot->Objects[--n];
        if (object) WdfObjectDelete(object);
    }
    WdfObjectDelete(boot->Allocation);
}

/* Fixed-register sequence is compiled by the offline test against a model as well. */
#include "gen3_boot_hw.h"

NTSTATUS MarcoReadLocalAddress(PUCHAR bar, SIZE_T length, UCHAR mac[6])
{
    ULONG first, last;
    NTSTATUS status;
    if (!mac) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(mac, 6);
    status = MatchedCard(bar, length);
    if (!NT_SUCCESS(status)) return status;
    first = GetCsr(bar, MarcoStrapMac0); last = GetCsr(bar, MarcoStrapMac1);
    if (MarcoDecodeFactoryMac(first, last, mac)) return STATUS_SUCCESS;
    first = GetCsr(bar, MarcoOtpMac0); last = GetCsr(bar, MarcoOtpMac1);
    return MarcoDecodeFactoryMac(first, last, mac) ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
}

static NTSTATUS SubmitCommand(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot,
    const UCHAR *wire, SIZE_T bytes, BOOLEAN runtime)
{
    const ULONG commandDoorbell = 0x460; /* HBUS_TARG_WRPTR, dedicated command queue 0 */
    ULONG gp;
    if (!NT_SUCCESS(MatchedCard(bar, length)) || GetCsr(bar, HwRevision) != boot->RawRevision)
        return STATUS_DEVICE_NOT_CONNECTED;
    gp = GetCsr(bar, GpControl);
    if (Unavailable(gp) || !(gp & 0x08000000)) return STATUS_DEVICE_POWERED_OFF;
    if (!MarcoQ0Stage(&boot->CommandOwner, wire, bytes,
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[Command]),
        WdfCommonBufferGetAlignedVirtualAddress(boot->Objects[CommandPayloads]),
        Logical(boot->Objects[CommandPayloads]))) return STATUS_INVALID_DEVICE_STATE;
    if (runtime) {
        boot->CommandOwner.runtimeGroup = wire[1];
        boot->CommandOwner.runtimeOpcode = wire[0];
        boot->CommandOwner.runtimePending = 1;
    }
    ++boot->CommandOwner.published;
    KeMemoryBarrier();
    SetCsr(bar, commandDoorbell, (USHORT)boot->CommandOwner.published);
    return STATUS_SUCCESS;
}

NTSTATUS MarcoGen3SendInit(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, MarcoInitState *state)
{
    UCHAR wire[MarcoInitWireCapacity];
    size_t bytes;
    NTSTATUS status;
    if (!boot || !state || state->submitted != boot->CommandOwner.published ||
        !MarcoInitBuild(state, wire)) return STATUS_INVALID_DEVICE_STATE;
    bytes = 8u + wire[4];
    if (bytes > sizeof(wire)) return STATUS_INVALID_DEVICE_STATE;
    status = SubmitCommand(bar, length, boot, wire, bytes, FALSE);
    if (NT_SUCCESS(status)) ++state->submitted;
    return status;
}

BOOLEAN MarcoGen3ConfirmInit(MARCO_GEN3_BOOT *boot, const MarcoInitState *state)
{
    return boot && state && MarcoQ0Confirm(&boot->CommandOwner, state->submitted, state->acknowledged);
}

BOOLEAN MarcoGen3NextRuntimeSequence(const MARCO_GEN3_BOOT *boot, UCHAR *sequence)
{
    if (!sequence || !boot || boot->CommandOwner.published < MarcoInitCommandCount ||
        boot->CommandOwner.published != boot->CommandOwner.retired ||
        boot->CommandOwner.published == UINT64_MAX) return FALSE;
    *sequence = (UCHAR)boot->CommandOwner.published;
    return TRUE;
}

NTSTATUS MarcoGen3SendRuntime(PUCHAR bar, SIZE_T length, MARCO_GEN3_BOOT *boot, const UCHAR *wire, SIZE_T bytes)
{
    UCHAR seq;
    if (!MarcoGen3NextRuntimeSequence(boot, &seq) || !MarcoQ0RuntimeShape(wire, bytes) || wire[2] != seq)
        return STATUS_INVALID_DEVICE_STATE;
    return SubmitCommand(bar, length, boot, wire, bytes, TRUE);
}

BOOLEAN MarcoGen3ConfirmRuntime(MARCO_GEN3_BOOT *boot, UCHAR group, UCHAR opcode, UCHAR sequence)
{
    return boot && MarcoQ0RuntimeAck(&boot->CommandOwner, group, opcode, sequence);
}

#include "discovery_publish.h"

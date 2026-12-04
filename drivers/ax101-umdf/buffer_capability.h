/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

typedef struct {
    ULONG AvailableMask;
    ULONG Stage;
    NTSTATUS Status;
    ULONG ObservedLength;
} MARCO_BUFFER_RESULT;

enum {
    MarcoBufferApisUnavailable = 1, MarcoBufferEnablerFailed,
    MarcoBufferCreateFailed, MarcoBufferInvalidLength, MarcoBufferAllocatedReleased
};

/* The device is never given a descriptor or an address. This checks only
 * what the framework will allocate for this function device in the current D0. */
static MARCO_BUFFER_RESULT MarcoProbeCommonBuffer(WDFDEVICE device)
{
    enum { ProbeBytes = 4096 };
    MARCO_BUFFER_RESULT result = { 0, MarcoBufferApisUnavailable, STATUS_NOT_SUPPORTED, 0 };
    WDF_DMA_ENABLER_CONFIG config;
    WDFDMAENABLER enabler = NULL;
    WDFCOMMONBUFFER buffer = NULL;

    if (WDF_IS_FUNCTION_AVAILABLE(WdfDmaEnablerCreate)) result.AvailableMask |= 1u;
    if (WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferCreate)) result.AvailableMask |= 2u;
    if (WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferGetLength)) result.AvailableMask |= 4u;
    if (result.AvailableMask != 7u) return result;

    result.Stage = MarcoBufferEnablerFailed;
    if (!WDF_IS_STRUCTURE_AVAILABLE(WDF_DMA_ENABLER_CONFIG) ||
        !WDF_IS_FIELD_AVAILABLE(WDF_DMA_ENABLER_CONFIG, MaximumLength) ||
        !WDF_IS_FUNCTION_AVAILABLE(WdfDeviceGetAlignmentRequirement) ||
        !WDF_IS_FUNCTION_AVAILABLE(WdfDeviceSetAlignmentRequirement))
        return result;

    WdfDeviceSetAlignmentRequirement(device, WdfDeviceGetAlignmentRequirement(device));
    WDF_DMA_ENABLER_CONFIG_INIT(&config, WdfDmaProfileScatterGather, ProbeBytes);
    result.Status = WdfDmaEnablerCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, &enabler);
    if (!NT_SUCCESS(result.Status)) return result;

    result.Stage = MarcoBufferCreateFailed;
    result.Status = WdfCommonBufferCreate(enabler, ProbeBytes, WDF_NO_OBJECT_ATTRIBUTES, &buffer);
    if (NT_SUCCESS(result.Status)) {
        if (WdfCommonBufferGetLength(buffer) == ProbeBytes) {
            result.Stage = MarcoBufferAllocatedReleased;
            result.Status = STATUS_SUCCESS;
            result.ObservedLength = ProbeBytes;
        } else {
            result.Stage = MarcoBufferInvalidLength;
            result.Status = STATUS_INFO_LENGTH_MISMATCH;
        }
        WdfObjectDelete(buffer);
    }
    WdfObjectDelete(enabler);
    return result;
}

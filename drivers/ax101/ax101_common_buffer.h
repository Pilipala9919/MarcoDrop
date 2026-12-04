/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>

/* The 32-bit DMA profile can return a legal mapping whose exclusive end
 * lands on 4 GiB. Intel's transport rejects that boundary. As in iwlwifi
 * v6.12 pcie/ctxt-info.c, keep unsuitable mappings until a different
 * mapping has been requested, for at most three allocations in total. */
static inline NTSTATUS MarcoAx101CreateCommonBuffer(WDFDMAENABLER enabler, SIZE_T length,
    ULONG alignment, WDFCOMMONBUFFER *result)
{
    WDFCOMMONBUFFER held[3];
    WDF_COMMON_BUFFER_CONFIG config;
    NTSTATUS status;
    unsigned count = 0;
    if (!enabler || !result || *result || !length || length > MAXULONG ||
        !alignment || (alignment & (alignment - 1))) return STATUS_INVALID_PARAMETER;
    WDF_COMMON_BUFFER_CONFIG_INIT(&config, alignment - 1);
    do {
        WDFCOMMONBUFFER candidate;
        ULONGLONG address;
        status = WdfCommonBufferCreateWithConfig(enabler, length, &config,
            WDF_NO_OBJECT_ATTRIBUTES, &candidate);
        if (!NT_SUCCESS(status)) break;
        address = (ULONGLONG)WdfCommonBufferGetAlignedLogicalAddress(candidate).QuadPart;
        if (!address || address > MAXULONG || (address & (alignment - 1)) ||
            WdfCommonBufferGetLength(candidate) != length ||
            !WdfCommonBufferGetAlignedVirtualAddress(candidate)) {
            WdfObjectDelete(candidate);
            status = STATUS_DEVICE_CONFIGURATION_ERROR;
            break;
        }
        if (address <= MAXULONG - length) {
            *result = candidate;
            break;
        }
        held[count++] = candidate;
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
    } while (count < RTL_NUMBER_OF(held));
    while (count) WdfObjectDelete(held[--count]);
    return status;
}

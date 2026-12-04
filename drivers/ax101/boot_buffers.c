/* SPDX-License-Identifier: GPL-3.0-only */
#include "boot_buffers.h"
#include "ax101_common_buffer.h"
#include "boot_buffers_plan.h"
#include "gen3_scratch.h"

#define MARCO_BOOT_TAG 'bDcM'
C_ASSERT(PAGE_SIZE == 4096);

struct _MARCO_AX101_BOOT_BUFFERS {
    WDFMEMORY Allocation;
    MarcoAx101BootSet Payloads;
    /* Host copy only. No complete scratch or context has been published. */
    MarcoAx101DramMap Dram;
};

typedef struct _MARCO_STAGE_CONTEXT {
    WDFDMAENABLER Enabler;
    NTSTATUS Status;
    const MarcoAx101FirmwareLayout *Layout;
    const MarcoAx101BootSet *Payloads;
} MARCO_STAGE_CONTEXT;

NTSTATUS MarcoBootCreateEnabler(WDFDEVICE device, WDFDMAENABLER *enabler)
{
    WDF_DMA_ENABLER_CONFIG config;
    NTSTATUS status;
    /* Intel's transport permits a 32-bit fallback. Use the constrained profile
     * for this stage, even on systems that provide wider logical addresses. */
    WdfDeviceSetAlignmentRequirement(device, PAGE_SIZE - 1u);
    WDF_DMA_ENABLER_CONFIG_INIT(&config, WdfDmaProfileScatterGather, MarcoAx101BootMaxChunk);
    status = WdfDmaEnablerCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, enabler);
    if (NT_SUCCESS(status)) WdfDmaEnablerSetMaximumScatterGatherElements(*enabler, 1);
    return status;
}

static void ReleaseChunk(void *context, void *handle)
{
    UNREFERENCED_PARAMETER(context);
    WdfObjectDelete((WDFCOMMONBUFFER)handle);
}

static void *StageChunk(void *context, const uint8_t *source, uint32_t bytes, uint32_t alignment)
{
    MARCO_STAGE_CONTEXT *stage = context;
    WDFCOMMONBUFFER buffer = NULL;
    stage->Status = MarcoAx101CreateCommonBuffer(stage->Enabler, bytes, alignment, &buffer);
    if (!NT_SUCCESS(stage->Status)) return NULL;
    RtlCopyMemory(WdfCommonBufferGetAlignedVirtualAddress(buffer), source, bytes);
    return buffer;
}

/* Look up the WDF-owned logical mapping only while the complete set is held.
 * The separate IML handle is never addressable through a DRAM-bank index. */
static int ReadOwnedSection(void *context, unsigned group, unsigned index,
    uint64_t *logical, size_t *length)
{
    const MARCO_STAGE_CONTEXT *stage = context;
    unsigned prior, slot = index;
    WDFCOMMONBUFFER buffer;
    PHYSICAL_ADDRESS address;
    if (group >= MarcoAx101GroupCount || index >= stage->Layout->groups[group].count) return 0;
    for (prior = 0; prior < group; ++prior) slot += stage->Layout->groups[prior].count;
    if (slot >= stage->Payloads->count) return 0;
    buffer = (WDFCOMMONBUFFER)stage->Payloads->handles[slot];
    if (!buffer) return 0;
    address = WdfCommonBufferGetAlignedLogicalAddress(buffer);
    *logical = (uint64_t)address.QuadPart;
    *length = WdfCommonBufferGetLength(buffer);
    if (*length != stage->Layout->groups[group].sections[index].length) return 0;
    return MarcoAx101BootDmaRangeValid(*logical, (uint32_t)*length,
        MarcoAx101BootAlignment((uint32_t)*length));
}

NTSTATUS MarcoBootStageFirmware(WDFDMAENABLER enabler, MarcoAx101Profile profile,
    const UCHAR *verifiedImage, size_t length, const MarcoAx101FirmwareLayout *layout,
    MARCO_AX101_BOOT_BUFFERS **result)
{
    MARCO_AX101_BOOT_BUFFERS *buffers;
    MARCO_STAGE_CONTEXT context;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFMEMORY allocation;
    NTSTATUS status;
    if (!result || *result || !enabler || !verifiedImage) return STATUS_INVALID_PARAMETER;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = enabler;
    status = WdfMemoryCreate(&attributes, NonPagedPoolNx, MARCO_BOOT_TAG, sizeof(*buffers),
        &allocation, (PVOID *)&buffers);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(buffers, sizeof(*buffers));
    buffers->Allocation = allocation;
    context.Enabler = enabler;
    context.Status = STATUS_INVALID_IMAGE_FORMAT;
    context.Layout = layout;
    context.Payloads = &buffers->Payloads;
    if (!MarcoAx101StageBootSet(profile, verifiedImage, length, layout, &context,
        StageChunk, ReleaseChunk, &buffers->Payloads)) {
        WdfObjectDelete(allocation);
        return context.Status;
    }
    if (!MarcoAx101BuildDramMap(layout, ReadOwnedSection, &context, &buffers->Dram)) {
        MarcoBootReleaseBuffers(buffers);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    *result = buffers;
    return STATUS_SUCCESS;
}

BOOLEAN MarcoBootGetInputs(const MARCO_AX101_BOOT_BUFFERS *buffers,
    const MarcoAx101DramMap **dram, WDFCOMMONBUFFER *iml)
{
    if (!buffers || !dram || !iml || buffers->Payloads.count != MarcoAx101BootBufferCount)
        return FALSE;
    *iml = (WDFCOMMONBUFFER)buffers->Payloads.handles[MarcoAx101BootBufferCount - 1];
    *dram = &buffers->Dram;
    return *iml != NULL;
}

void MarcoBootReleaseBuffers(MARCO_AX101_BOOT_BUFFERS *buffers)
{
    if (buffers) {
        RtlSecureZeroMemory(&buffers->Dram, sizeof(buffers->Dram));
        MarcoAx101ReleaseBootSet(NULL, ReleaseChunk, &buffers->Payloads);
        WdfObjectDelete(buffers->Allocation);
    }
}

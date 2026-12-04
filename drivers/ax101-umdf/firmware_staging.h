/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "../ax101/boot_buffers_plan.h"
#include "../ax101/gen3_q0.h"
#include "../ax101/rx_format.h"

enum {
    MarcoUmdfFreeRing, MarcoUmdfUsedRing, MarcoUmdfRxHead, MarcoUmdfScratch,
    MarcoUmdfInfo, MarcoUmdfContext, MarcoUmdfCommand, MarcoUmdfSentinel,
    MarcoUmdfCommandPayloads, MarcoUmdfControlCount
};

/* Owned by a single device D0. Only the driver sees these WDF handles.
 * This stage never submits descriptors or transfers ownership to hardware. */
typedef struct {
    WDFDMAENABLER Enabler;
    MarcoAx101BootSet Buffers;
    WDFCOMMONBUFFER Controls[MarcoUmdfControlCount];
    WDFCOMMONBUFFER RxBuffers[MarcoRxBuffers];
    MarcoRxState RxState;
    uint8_t AliveVersion, RxDelivered, RxFaulted;
} MARCO_UMDF_FIRMWARE_STAGE;

typedef struct {
    WDFDMAENABLER Enabler;
    ULONG DeviceAlignmentMask;
    NTSTATUS Status;
    const MarcoAx101FirmwareLayout *Layout;
    const MarcoAx101BootSet *Payloads;
} MARCO_UMDF_STAGE_CONTEXT;

static void MarcoUmdfReleaseChunk(void *context, void *handle)
{
    (void)context;
    WdfObjectDelete((WDFCOMMONBUFFER)handle);
}

static void MarcoUmdfReleaseFirmware(MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    unsigned i;
    if (!owner) return;
    for (i = MarcoRxBuffers; i > 0; --i) {
        if (owner->RxBuffers[i - 1]) WdfObjectDelete(owner->RxBuffers[i - 1]);
        owner->RxBuffers[i - 1] = NULL;
    }
    memset(&owner->RxState, 0, sizeof(owner->RxState));
    owner->AliveVersion = 0;
    owner->RxDelivered = owner->RxFaulted = 0;
    for (i = MarcoUmdfControlCount; i > 0; --i) {
        if (owner->Controls[i - 1]) WdfObjectDelete(owner->Controls[i - 1]);
        owner->Controls[i - 1] = NULL;
    }
    MarcoAx101ReleaseBootSet(NULL, MarcoUmdfReleaseChunk, &owner->Buffers);
    if (owner->Enabler) {
        WdfObjectDelete(owner->Enabler);
        owner->Enabler = NULL;
    }
}

static int MarcoUmdfCanStageFirmware(void)
{
    return WDF_IS_FUNCTION_AVAILABLE(WdfDeviceGetAlignmentRequirement) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfDeviceSetAlignmentRequirement) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfDmaEnablerCreate) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferCreateWithConfig) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferGetLength) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferGetAlignedVirtualAddress) &&
        WDF_IS_FUNCTION_AVAILABLE(WdfCommonBufferGetAlignedLogicalAddress) &&
        WDF_IS_STRUCTURE_AVAILABLE(WDF_DMA_ENABLER_CONFIG) &&
        WDF_IS_FIELD_AVAILABLE(WDF_DMA_ENABLER_CONFIG, MaximumLength) &&
        WDF_IS_STRUCTURE_AVAILABLE(WDF_COMMON_BUFFER_CONFIG) &&
        WDF_IS_FIELD_AVAILABLE(WDF_COMMON_BUFFER_CONFIG, CacheType);
}

static WDFCOMMONBUFFER MarcoUmdfAllocateBuffer(MARCO_UMDF_STAGE_CONTEXT *stage, const uint8_t *source,
    uint32_t bytes, uint32_t alignment)
{
    WDF_COMMON_BUFFER_CONFIG config;
    WDFCOMMONBUFFER held[3], result = NULL;
    unsigned heldCount = 0;
    ULONG mask = alignment - 1;
    if (mask < stage->DeviceAlignmentMask) mask = stage->DeviceAlignmentMask;
    WDF_COMMON_BUFFER_CONFIG_INIT(&config, mask);
    do {
        WDFCOMMONBUFFER candidate = NULL;
        uint64_t logical;
        void *cpu;
        stage->Status = WdfCommonBufferCreateWithConfig(stage->Enabler, bytes, &config,
            WDF_NO_OBJECT_ATTRIBUTES, &candidate);
        if (!NT_SUCCESS(stage->Status)) break;
        stage->Status = STATUS_DEVICE_CONFIGURATION_ERROR;
        if (!candidate) break;
        logical = (uint64_t)WdfCommonBufferGetAlignedLogicalAddress(candidate).QuadPart;
        cpu = WdfCommonBufferGetAlignedVirtualAddress(candidate);
        if (!cpu || !logical || logical > UINT32_MAX || (logical & mask) ||
            WdfCommonBufferGetLength(candidate) != bytes) {
            WdfObjectDelete(candidate);
            break;
        }
        if (MarcoGen3Range(logical, bytes)) {
            if (source) memcpy(cpu, source, bytes);
            else memset(cpu, 0, bytes);
            result = candidate;
            stage->Status = STATUS_SUCCESS;
            break;
        }
        /* Keep a rejected boundary mapping until a new one has been requested. */
        held[heldCount++] = candidate;
    } while (heldCount < sizeof(held) / sizeof(held[0]));
    while (heldCount) WdfObjectDelete(held[--heldCount]);
    return result;
}

static void *MarcoUmdfStageChunk(void *context, const uint8_t *source, uint32_t bytes, uint32_t alignment)
{
    return MarcoUmdfAllocateBuffer((MARCO_UMDF_STAGE_CONTEXT *)context, source, bytes, alignment);
}

static uint64_t MarcoUmdfLogical(WDFCOMMONBUFFER buffer)
{
    return (uint64_t)WdfCommonBufferGetAlignedLogicalAddress(buffer).QuadPart;
}

static int MarcoUmdfReadOwnedSection(void *context, unsigned group, unsigned index,
    uint64_t *logical, size_t *length)
{
    const MARCO_UMDF_STAGE_CONTEXT *stage = (const MARCO_UMDF_STAGE_CONTEXT *)context;
    unsigned prior, slot = index;
    WDFCOMMONBUFFER buffer;
    uint32_t expected;
    if (group >= MarcoAx101GroupCount || index >= stage->Layout->groups[group].count) return 0;
    for (prior = 0; prior < group; ++prior) slot += stage->Layout->groups[prior].count;
    /* Only the three DRAM banks, never the separate final IML record. */
    if (slot >= MarcoAx101BootBufferCount - 1 || stage->Payloads->count != MarcoAx101BootBufferCount)
        return 0;
    buffer = (WDFCOMMONBUFFER)stage->Payloads->handles[slot];
    if (!buffer) return 0;
    *logical = MarcoUmdfLogical(buffer);
    *length = WdfCommonBufferGetLength(buffer);
    expected = stage->Layout->groups[group].sections[index].length;
    return *length == expected && MarcoAx101BootDmaRangeValid(*logical, expected,
        MarcoAx101BootAlignment(expected));
}

static NTSTATUS MarcoUmdfPrepareGen3(MARCO_UMDF_STAGE_CONTEXT *stage, uint32_t rawHwRev,
    const uint8_t step[6], MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    static const struct { uint32_t bytes, alignment; } controls[MarcoUmdfControlCount] = {
        {MarcoGen3FreeBytes, MarcoGen3FreeBytes}, {MarcoGen3UsedBytes, MarcoGen3UsedBytes},
        {MarcoGen3InfoBytes, 4096}, {MarcoGen3ScratchBytes, 4096}, {MarcoGen3InfoBytes, 4096},
        {MarcoGen3ContextBytes, 4096}, {MarcoGen3CommandBytes, MarcoGen3CommandBytes},
        {MarcoGen3SentinelBytes, 4096}, {MarcoQ0PayloadBytes, 4096}
    };
    WDFCOMMONBUFFER *control = owner->Controls;
    WDFCOMMONBUFFER iml = (WDFCOMMONBUFFER)owner->Buffers.handles[MarcoAx101BootBufferCount - 1];
    MarcoAx101DramMap dram;
    MarcoGen3Addresses addresses;
    uint8_t *freeRing;
    unsigned i;
    if (!iml || WdfCommonBufferGetLength(iml) != MarcoGen3ImImageBytes ||
        !MarcoGen3Range(MarcoUmdfLogical(iml), MarcoGen3ImImageBytes) ||
        !MarcoAx101BuildDramMap(stage->Layout, MarcoUmdfReadOwnedSection, stage, &dram))
        return STATUS_DEVICE_CONFIGURATION_ERROR;

    for (i = 0; i < MarcoUmdfControlCount; ++i) {
        control[i] = MarcoUmdfAllocateBuffer(stage, NULL, controls[i].bytes, controls[i].alignment);
        if (!control[i]) return stage->Status;
    }
    if ((uintptr_t)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfRxHead]) & 1u)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    freeRing = (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfFreeRing]);
    MarcoRxStateInit(&owner->RxState);
    for (i = 0; i < MarcoRxBuffers; ++i) {
        owner->RxBuffers[i] = MarcoUmdfAllocateBuffer(stage, NULL, MarcoRxBufferBytes, 4096);
        if (!owner->RxBuffers[i]) return stage->Status;
        MarcoRxWriteTransfer(freeRing + i * MarcoRxTransferBytes, owner->RxState.expected[i],
            MarcoUmdfLogical(owner->RxBuffers[i]));
    }
    addresses.info = MarcoUmdfLogical(control[MarcoUmdfInfo]);
    addresses.scratch = MarcoUmdfLogical(control[MarcoUmdfScratch]);
    addresses.command = MarcoUmdfLogical(control[MarcoUmdfCommand]);
    addresses.sentinel = MarcoUmdfLogical(control[MarcoUmdfSentinel]);
    addresses.freeRing = MarcoUmdfLogical(control[MarcoUmdfFreeRing]);
    addresses.usedRing = MarcoUmdfLogical(control[MarcoUmdfUsedRing]);
    addresses.rxHead = MarcoUmdfLogical(control[MarcoUmdfRxHead]);
    if (!MarcoGen3Encode(&addresses, rawHwRev, step, &dram,
        (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfScratch]),
        (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfContext]),
        (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfCommand]),
        (uint8_t *)WdfCommonBufferGetAlignedVirtualAddress(control[MarcoUmdfSentinel])))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    return STATUS_SUCCESS;
}

/* The caller has verified SHA-256 on the complete private package image;
 * that same byte array remains immutable until this function returns.
 * PnP power callbacks serialize stage and release. */
static NTSTATUS MarcoUmdfStageFirmware(WDFDEVICE device, MarcoAx101Profile profile,
    uint32_t rawHwRev, const uint8_t step[6], const uint8_t *verifiedImage, size_t length,
    MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    MarcoAx101FirmwareLayout layout;
    MARCO_UMDF_STAGE_CONTEXT stage;
    WDF_DMA_ENABLER_CONFIG config;
    if (!device || !verifiedImage || !owner) return STATUS_INVALID_PARAMETER;
    if (owner->Enabler || owner->Buffers.count) return STATUS_INVALID_DEVICE_STATE;
    if (profile != MarcoAx101ProfileSofHr1) return STATUS_NOT_SUPPORTED;
    if (rawHwRev != 0x430u) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!MarcoAx101ReadFirmwareLayout(profile, verifiedImage, length, &layout) ||
        !MarcoAx101BootLayoutValid(profile, length, &layout)) return STATUS_INVALID_IMAGE_FORMAT;
    if (!MarcoUmdfCanStageFirmware()) return STATUS_NOT_SUPPORTED;

    stage.Enabler = NULL;
    stage.Layout = &layout;
    stage.Payloads = &owner->Buffers;
    stage.DeviceAlignmentMask = WdfDeviceGetAlignmentRequirement(device);
    if (stage.DeviceAlignmentMask == UINT32_MAX ||
        (stage.DeviceAlignmentMask & (stage.DeviceAlignmentMask + 1u)))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (stage.DeviceAlignmentMask < 4095u) stage.DeviceAlignmentMask = 4095u;
    WdfDeviceSetAlignmentRequirement(device, stage.DeviceAlignmentMask);
    WDF_DMA_ENABLER_CONFIG_INIT(&config, WdfDmaProfileScatterGather, MarcoAx101BootMaxChunk);
    stage.Status = WdfDmaEnablerCreate(device, &config, WDF_NO_OBJECT_ATTRIBUTES, &stage.Enabler);
    if (!NT_SUCCESS(stage.Status)) return stage.Status;
    if (!stage.Enabler) return STATUS_DEVICE_CONFIGURATION_ERROR;
    owner->Enabler = stage.Enabler;
    if (!MarcoAx101StageBootSet(profile, verifiedImage, length, &layout, &stage,
            MarcoUmdfStageChunk, MarcoUmdfReleaseChunk, &owner->Buffers)) {
        if (NT_SUCCESS(stage.Status)) stage.Status = STATUS_INVALID_IMAGE_FORMAT;
    } else {
        stage.Status = MarcoUmdfPrepareGen3(&stage, rawHwRev, step, owner);
    }
    if (NT_SUCCESS(stage.Status)) owner->AliveVersion = layout.aliveNotificationVersion;
    else MarcoUmdfReleaseFirmware(owner);
    return stage.Status;
}

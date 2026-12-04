/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../drivers/ax101/boot_buffers_plan.h"
#include "../../drivers/ax101/gen3_q0.h"
#include "../../drivers/ax101/rx_format.h"

#ifdef NDEBUG
#error These regression checks require assertions.
#endif

/* These objects live in the test process. Logical addresses below are test values. */
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef void *WDFDEVICE;
typedef void *WDFDMAENABLER;
typedef void *WDFCOMMONBUFFER;
typedef struct { int64_t QuadPart; } PHYSICAL_ADDRESS;
typedef struct { int Profile; size_t MaximumLength; } WDF_DMA_ENABLER_CONFIG;
typedef struct { ULONG AlignmentRequirement; } WDF_COMMON_BUFFER_CONFIG;
#define WDF_NO_OBJECT_ATTRIBUTES NULL
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bbu)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000du)
#define STATUS_INVALID_IMAGE_FORMAT ((NTSTATUS)0xc000007bu)
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xc0000184u)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009au)
#define STATUS_DEVICE_CONFIGURATION_ERROR ((NTSTATUS)0xc0000182u)
#define NT_SUCCESS(status) ((status) >= 0)
enum { WdfDmaProfileScatterGather = 2 };
enum Fault { NoFault, NoMemory, ShortMapping, NoCpu, Unaligned, AtBoundary };
enum { GuardSize = 8, Guard = 0xB6, ImageBytes = 1530736,
    ExpectedControlCount = 9, TotalMappings = MarcoAx101BootBufferCount + ExpectedControlCount + MarcoRxBuffers };

typedef struct {
    uint8_t *allocation;
    uint8_t *view;
    PHYSICAL_ADDRESS logical;
    ULONG bytes;
    ULONG alignment;
    enum Fault fault;
} Mapping;

static struct {
    int device, enabler, enablerFailure;
    ULONG alignmentMask;
    unsigned creates, releases, live, firstFault, faultCount;
    enum Fault fault;
    const char *missing;
    Mapping mappings[TotalMappings + 2];
} mock;

static int available(const char *name) { return !mock.missing || strcmp(mock.missing, name) != 0; }
#define WDF_IS_FUNCTION_AVAILABLE(name) available(#name)
#define WDF_IS_STRUCTURE_AVAILABLE(name) available(#name)
#define WDF_IS_FIELD_AVAILABLE(name, field) available(#name "." #field)
static void WDF_DMA_ENABLER_CONFIG_INIT(WDF_DMA_ENABLER_CONFIG *config, int profile, size_t maximum)
{
    config->Profile = profile;
    config->MaximumLength = maximum;
}
#define WDF_COMMON_BUFFER_CONFIG_INIT(config, mask) ((config)->AlignmentRequirement = (mask))

static ULONG WdfDeviceGetAlignmentRequirement(WDFDEVICE device)
{
    assert(device == &mock.device);
    return mock.alignmentMask;
}

static void WdfDeviceSetAlignmentRequirement(WDFDEVICE device, ULONG mask)
{
    assert(device == &mock.device && !mock.enabler && mask >= mock.alignmentMask);
    mock.alignmentMask = mask;
}

static NTSTATUS WdfDmaEnablerCreate(WDFDEVICE device, WDF_DMA_ENABLER_CONFIG *config,
    void *attributes, WDFDMAENABLER *result)
{
    assert(device == &mock.device && !attributes && !mock.enabler && !mock.live);
    assert(config->Profile == WdfDmaProfileScatterGather && config->MaximumLength == MarcoAx101BootMaxChunk);
    if (mock.enablerFailure) return STATUS_INSUFFICIENT_RESOURCES;
    mock.enabler = 1;
    *result = &mock.enabler;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfCommonBufferCreateWithConfig(WDFDMAENABLER enabler, size_t bytes,
    WDF_COMMON_BUFFER_CONFIG *config, void *attributes, WDFCOMMONBUFFER *result)
{
    Mapping *mapping;
    uintptr_t start;
    ULONG alignment;
    assert(mock.enabler && enabler == &mock.enabler && !attributes);
    assert(mock.creates < sizeof(mock.mappings) / sizeof(mock.mappings[0]));
    assert(bytes > 0 && bytes <= MarcoGen3UsedBytes);
    mapping = &mock.mappings[mock.creates++];
    if (mock.creates >= mock.firstFault && mock.creates - mock.firstFault < mock.faultCount)
        mapping->fault = mock.fault;
    if (mapping->fault == NoMemory) return STATUS_INSUFFICIENT_RESOURCES;
    alignment = config->AlignmentRequirement + 1;
    assert(alignment && !(alignment & (alignment - 1)) && alignment > mock.alignmentMask);
    mapping->alignment = alignment;
    if (mapping->fault == AtBoundary && mock.creates > mock.firstFault)
        assert(mock.mappings[mock.creates - 2].allocation);
    mapping->allocation = malloc(bytes + alignment + 2 * GuardSize);
    assert(mapping->allocation);
    start = (uintptr_t)(mapping->allocation + GuardSize);
    mapping->view = (uint8_t *)((start + alignment - 1) & ~(uintptr_t)(alignment - 1));
    memset(mapping->view - GuardSize, Guard, bytes + 2 * GuardSize);
    mapping->bytes = (ULONG)bytes;
    /* Even the largest ring owns a disjoint range. */
    mapping->logical.QuadPart = 0x100000 + (int64_t)mock.creates * 0x20000;
    if (mapping->fault == Unaligned) ++mapping->logical.QuadPart;
    if (mapping->fault == AtBoundary) {
        assert(bytes == alignment);
        mapping->logical.QuadPart = INT64_C(0x100000000) - (int64_t)bytes;
    }
    ++mock.live;
    *result = mapping;
    return STATUS_SUCCESS;
}

static size_t WdfCommonBufferGetLength(WDFCOMMONBUFFER handle)
{
    Mapping *mapping = handle;
    assert(mapping->allocation);
    return mapping->bytes - (mapping->fault == ShortMapping);
}

static void *WdfCommonBufferGetAlignedVirtualAddress(WDFCOMMONBUFFER handle)
{
    Mapping *mapping = handle;
    assert(mapping->allocation);
    return mapping->fault == NoCpu ? NULL : mapping->view;
}

static PHYSICAL_ADDRESS WdfCommonBufferGetAlignedLogicalAddress(WDFCOMMONBUFFER handle)
{
    Mapping *mapping = handle;
    assert(mapping->allocation);
    return mapping->logical;
}

static void WdfObjectDelete(void *object)
{
    Mapping *mapping;
    unsigned i;
    assert(mock.enabler);
    if (object == &mock.enabler) {
        assert(!mock.live);
        mock.enabler = 0;
        return;
    }
    mapping = object;
    assert(mapping && mapping->allocation && mock.live);
    for (i = 0; i < GuardSize; ++i) {
        assert((mapping->view - GuardSize)[i] == Guard);
        assert(mapping->view[mapping->bytes + i] == Guard);
    }
    if (mapping->fault != NoFault)
        for (i = 0; i < mapping->bytes; ++i) assert(mapping->view[i] == Guard);
    free(mapping->allocation);
    mapping->allocation = NULL;
    --mock.live;
    ++mock.releases;
}

#include "../../drivers/ax101-umdf/firmware_staging.h"
#include "umdf_staged_rx_cases.h"

static uint8_t *readImage(const char *path)
{
    FILE *file = NULL;
    uint8_t *image = malloc(ImageBytes);
    assert(image);
#ifdef _MSC_VER
    assert(fopen_s(&file, path, "rb") == 0);
#else
    file = fopen(path, "rb");
#endif
    assert(file && fread(image, 1, ImageBytes, file) == ImageBytes && fgetc(file) == EOF && !ferror(file));
    assert(fclose(file) == 0);
    return image;
}

static void reset(enum Fault fault, unsigned firstCall, unsigned calls)
{
    assert(!mock.enabler && !mock.live);
    memset(&mock, 0, sizeof(mock));
    mock.alignmentMask = 127;
    mock.fault = fault;
    mock.firstFault = firstCall;
    mock.faultCount = calls;
}

static void expectEmpty(const MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    unsigned i;
    assert(!owner->Enabler && !owner->Buffers.count && !mock.live && !mock.enabler);
    for (i = 0; i < MarcoAx101BootBufferCount; ++i) assert(!owner->Buffers.handles[i]);
    for (i = 0; i < MarcoUmdfControlCount; ++i) assert(!owner->Controls[i]);
    for (i = 0; i < MarcoRxBuffers; ++i) {
        assert(!owner->RxBuffers[i] && !owner->RxState.expected[i] && !owner->RxState.waiting[i]);
    }
    assert(!owner->RxState.producer && !owner->RxState.consumer && !owner->RxState.postedCount);
    assert(!owner->RxState.waitingCount && !owner->RxState.fragmentContinues);
    assert(!owner->AliveVersion && !owner->RxDelivered && !owner->RxFaulted);
}

static Mapping *owned(void *handle, ULONG bytes, ULONG alignment)
{
    unsigned i;
    if (alignment <= mock.alignmentMask) alignment = mock.alignmentMask + 1;
    for (i = 0; i < mock.creates; ++i) {
        Mapping *mapping = &mock.mappings[i];
        if (mapping == handle && mapping->allocation) {
            assert(mapping->fault == NoFault && mapping->bytes == bytes && mapping->alignment == alignment);
            return mapping;
        }
    }
    assert(0 && "descriptor references a mapping outside this device generation");
    return NULL;
}

static uint64_t wireValue(const uint8_t *field, unsigned bytes)
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < bytes; ++i) value |= (uint64_t)field[i] << (i * 8);
    return value;
}

static void expectZero(const uint8_t *bytes, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) assert(bytes[i] == 0);
}

static void checkControls(const MARCO_UMDF_FIRMWARE_STAGE *owner,
    const MarcoAx101FirmwareLayout *layout, const uint8_t *step)
{
    /* Order in the on-wire directory is UMAC, LMAC, paging. The pinned file
     * was staged in parsed group order. Resolve each entry independently. */
    const unsigned wireGroups[] = {MarcoAx101Umac, MarcoAx101Lmac, MarcoAx101Paging};
    const ULONG sizes[] = {MarcoGen3FreeBytes, MarcoGen3UsedBytes, MarcoGen3InfoBytes,
        MarcoGen3ScratchBytes, MarcoGen3InfoBytes, MarcoGen3ContextBytes, MarcoGen3CommandBytes,
        MarcoGen3SentinelBytes, MarcoQ0PayloadBytes};
    const ULONG alignments[] = {65536, 131072, 4096, 4096, 4096, 4096, 32768, 4096, 4096};
    Mapping *controls[ExpectedControlCount];
    const uint8_t *scratch, *context, *freeRing;
    unsigned i, bank;
    assert((unsigned)MarcoUmdfControlCount == ExpectedControlCount);
    for (i = 0; i < ExpectedControlCount; ++i)
        controls[i] = owned(owner->Controls[i], sizes[i], alignments[i]);
    scratch = controls[MarcoUmdfScratch]->view;
    context = controls[MarcoUmdfContext]->view;
    freeRing = controls[MarcoUmdfFreeRing]->view;
    assert(wireValue(scratch, 2) == 0x430 && wireValue(scratch + 4, 2) == MarcoGen3ScratchBytes / 4);
    assert(wireValue(scratch + 48, 8) == (uint64_t)controls[MarcoUmdfFreeRing]->logical.QuadPart);
    if (step && step[0] == 1) {
        assert(scratch[76] == step[0] && !memcmp(scratch + 77, step + 2, 4));
    } else expectZero(scratch + 76, 5);
    for (bank = 0; bank < 3; ++bank) {
        const unsigned group = wireGroups[bank];
        unsigned start = 0;
        for (i = 0; i < group; ++i) start += layout->groups[i].count;
        for (i = 0; i < MarcoAx101DramSlots; ++i) {
            uint64_t expected = 0;
            if (i < layout->groups[group].count) {
                const ULONG bytes = layout->groups[group].sections[i].length;
                expected = (uint64_t)owned(owner->Buffers.handles[start + i], bytes,
                    MarcoAx101BootAlignment(bytes))->logical.QuadPart;
            }
            assert(wireValue(scratch + MarcoGen3DramOffset + (bank * MarcoAx101DramSlots + i) * 8, 8) == expected);
        }
    }
    assert(wireValue(context + 8, 8) == (uint64_t)controls[MarcoUmdfInfo]->logical.QuadPart);
    assert(wireValue(context + 16, 8) == (uint64_t)controls[MarcoUmdfRxHead]->logical.QuadPart);
    assert(wireValue(context + 24, 8) == (uint64_t)controls[MarcoUmdfInfo]->logical.QuadPart + 2048);
    assert(wireValue(context + 32, 8) == (uint64_t)controls[MarcoUmdfInfo]->logical.QuadPart + 3072);
    assert(wireValue(context + 52, 8) == (uint64_t)controls[MarcoUmdfCommand]->logical.QuadPart);
    assert(wireValue(context + 60, 8) == (uint64_t)controls[MarcoUmdfUsedRing]->logical.QuadPart);
    assert(wireValue(context + 88, 8) == (uint64_t)controls[MarcoUmdfScratch]->logical.QuadPart);
    assert(wireValue(context + 96, 4) == MarcoGen3ScratchBytes);
    assert(wireValue(controls[MarcoUmdfSentinel]->view, 8) == UINT32_C(0xffff0f06));
    for (i = 0; i < MarcoGen3CommandSlots; ++i) {
        const uint8_t *slot = controls[MarcoUmdfCommand]->view + i * MarcoGen3CommandStride;
        assert(wireValue(slot, 2) == 1 && wireValue(slot + 2, 2) == MarcoGen3SentinelBytes);
        assert(wireValue(slot + 4, 8) == (uint64_t)controls[MarcoUmdfSentinel]->logical.QuadPart);
    }
    assert(owner->RxState.producer == MarcoRxBuffers && owner->RxState.postedCount == MarcoRxBuffers);
    assert(!owner->RxState.consumer && !owner->RxState.waitingCount);
    assert(owner->AliveVersion == layout->aliveNotificationVersion && !owner->RxDelivered && !owner->RxFaulted);
    for (i = 0; i < MarcoRxBuffers; ++i) {
        Mapping *buffer = owned(owner->RxBuffers[i], MarcoRxBufferBytes, 4096);
        const uint8_t *entry = freeRing + i * MarcoRxTransferBytes;
        assert(wireValue(entry, 8) == i + 1 && owner->RxState.expected[i] == i + 1);
        assert(wireValue(entry + 8, 8) == (uint64_t)buffer->logical.QuadPart);
        expectZero(buffer->view, buffer->bytes);
    }
    expectZero(freeRing + MarcoRxBuffers * MarcoRxTransferBytes, MarcoGen3FreeBytes - MarcoRxBuffers * MarcoRxTransferBytes);
    expectZero(controls[MarcoUmdfUsedRing]->view, MarcoGen3UsedBytes);
    expectZero(controls[MarcoUmdfRxHead]->view, MarcoGen3InfoBytes);
    expectZero(controls[MarcoUmdfInfo]->view, MarcoGen3InfoBytes);
    expectZero(controls[MarcoUmdfCommandPayloads]->view, MarcoQ0PayloadBytes);
}

static void checkCopies(const MARCO_UMDF_FIRMWARE_STAGE *owner, const uint8_t *image,
    const MarcoAx101FirmwareSection *sections)
{
    unsigned i;
    size_t total = 0;
    assert(owner->Enabler == &mock.enabler && owner->Buffers.count == 51 && mock.live == TotalMappings);
    for (i = 0; i < owner->Buffers.count; ++i) {
        Mapping *mapping = owned(owner->Buffers.handles[i], sections[i].length,
            MarcoAx101BootAlignment(sections[i].length));
        assert(memcmp(image + sections[i].fileOffset, mapping->view, mapping->bytes) == 0);
        total += mapping->bytes;
    }
    assert(total == MarcoAx101BootPayloadBytes);
}

static NTSTATUS stage(const uint8_t *image, MARCO_UMDF_FIRMWARE_STAGE *owner)
{
    return MarcoUmdfStageFirmware(&mock.device, MarcoAx101ProfileSofHr1,
        0x430, NULL, image, ImageBytes, owner);
}

int main(int argc, char **argv)
{
    const MarcoAx101Profile profile = MarcoAx101ProfileSofHr1;
    const char *requirements[] = {
        "WdfDmaEnablerCreate", "WdfCommonBufferCreateWithConfig", "WdfCommonBufferGetLength",
        "WdfCommonBufferGetAlignedVirtualAddress", "WdfCommonBufferGetAlignedLogicalAddress",
        "WdfDeviceGetAlignmentRequirement", "WdfDeviceSetAlignmentRequirement",
        "WDF_DMA_ENABLER_CONFIG", "WDF_DMA_ENABLER_CONFIG.MaximumLength",
        "WDF_COMMON_BUFFER_CONFIG", "WDF_COMMON_BUFFER_CONFIG.CacheType"
    };
    const enum Fault mappingErrors[] = {ShortMapping, NoCpu, Unaligned};
    const uint8_t step[6] = {1, 0, 17, 20, 31, 45};
    const unsigned mappingErrorCalls[] = {MarcoAx101BootBufferCount, MarcoAx101BootBufferCount + 1, TotalMappings};
    MARCO_UMDF_FIRMWARE_STAGE owner = {0};
    MarcoAx101FirmwareLayout layout;
    MarcoAx101FirmwareSection sections[MarcoAx101BootBufferCount];
    unsigned group, i, n = 0, boundaryCall = 0;
    uint8_t *image;
    if (argc != 2) return 2;
    image = readImage(argv[1]);
    assert(MarcoAx101ReadFirmwareLayout(profile, image, ImageBytes, &layout));
    for (group = 0; group < MarcoAx101GroupCount; ++group)
        for (i = 0; i < layout.groups[group].count; ++i)
            sections[n++] = layout.groups[group].sections[i];
    sections[n++] = layout.iml;
    assert(n == MarcoAx101BootBufferCount);
    for (i = 0; i < n && !boundaryCall; ++i)
        if (sections[i].length == MarcoAx101BootAlignment(sections[i].length)) boundaryCall = i + 1;
    assert(boundaryCall);

    reset(NoFault, 0, 0);
    assert(NT_SUCCESS(MarcoUmdfStageFirmware(&mock.device, profile, 0x430, step, image, ImageBytes, &owner)));
    checkCopies(&owner, image, sections);
    checkControls(&owner, &layout, step);
    assert(!NT_SUCCESS(stage(image, &owner)));
    assert(mock.creates == TotalMappings && mock.releases == 0);
    checkStagedRx(&owner);
    MarcoUmdfReleaseFirmware(&owner);
    MarcoUmdfReleaseFirmware(&owner);
    expectEmpty(&owner);
    assert(mock.releases == TotalMappings);
    for (i = 1; i <= TotalMappings; ++i) {
        reset(NoMemory, i, 1);
        assert(!NT_SUCCESS(stage(image, &owner)));
        assert(mock.creates == i && mock.releases == i - 1);
        expectEmpty(&owner);
        MarcoUmdfReleaseFirmware(&owner);
        expectEmpty(&owner);
    }
    for (i = 0; i < sizeof(mappingErrors) / sizeof(mappingErrors[0]); ++i) {
        unsigned j;
        for (j = 0; j < sizeof(mappingErrorCalls) / sizeof(mappingErrorCalls[0]); ++j) {
            const unsigned faultAt = mappingErrorCalls[j];
            reset(mappingErrors[i], faultAt, 1);
            assert(!NT_SUCCESS(stage(image, &owner)));
            assert(mock.creates == faultAt && mock.releases == faultAt);
            expectEmpty(&owner);
        }
    }
    reset(AtBoundary, boundaryCall, 2);
    assert(NT_SUCCESS(stage(image, &owner)));
    assert(mock.creates == TotalMappings + 2 && mock.releases == 2);
    checkCopies(&owner, image, sections);
    checkControls(&owner, &layout, NULL);
    checkStaleStagedRx(&owner);
    MarcoUmdfReleaseFirmware(&owner);
    expectEmpty(&owner);
    reset(AtBoundary, boundaryCall, 3);
    assert(!NT_SUCCESS(stage(image, &owner)));
    assert(mock.creates == boundaryCall + 2 && mock.releases == mock.creates);
    expectEmpty(&owner);
    reset(AtBoundary, MarcoAx101BootBufferCount + 2, 1); /* 128 KiB completion ring */
    assert(NT_SUCCESS(stage(image, &owner)));
    assert(mock.creates == TotalMappings + 1 && mock.releases == 1);
    checkControls(&owner, &layout, NULL);
    MarcoUmdfReleaseFirmware(&owner);
    expectEmpty(&owner);

    for (i = 0; i < sizeof(requirements) / sizeof(requirements[0]); ++i) {
        reset(NoFault, 0, 0);
        mock.missing = requirements[i];
        assert(!NT_SUCCESS(stage(image, &owner)));
        assert(!mock.creates);
        expectEmpty(&owner);
    }
    reset(NoFault, 0, 0);
    mock.enablerFailure = 1;
    assert(stage(image, &owner) == STATUS_INSUFFICIENT_RESOURCES);
    assert(!mock.creates);
    expectEmpty(&owner);
    reset(NoFault, 0, 0);
    mock.alignmentMask = 65535;
    assert(NT_SUCCESS(stage(image, &owner)));
    checkCopies(&owner, image, sections);
    checkControls(&owner, &layout, NULL);
    MarcoUmdfReleaseFirmware(&owner);
    expectEmpty(&owner);
    reset(NoFault, 0, 0);
    assert(!NT_SUCCESS(MarcoUmdfStageFirmware(&mock.device, MarcoAx101ProfileOtherRadio, 0x430, NULL, image, ImageBytes, &owner)));
    assert(!NT_SUCCESS(MarcoUmdfStageFirmware(&mock.device, profile, 0x777, NULL, image, ImageBytes, &owner)));
    assert(!NT_SUCCESS(MarcoUmdfStageFirmware(&mock.device, profile, 0x430, NULL, image, ImageBytes - 1, &owner)));
    image[4] ^= 1;
    assert(!NT_SUCCESS(stage(image, &owner)));
    assert(!mock.creates);
    expectEmpty(&owner);
    free(image);
    puts("UMDF private Gen3 staging: 51 firmware copies (1494816 bytes), 9 controls, 64 RX buffers; directory and queue ownership, all 124 allocation failures, mappings, retries and cleanup passed (mock WDF).");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_BOOT_BUFFERS_PLAN_H
#define MARCODROP_AX101_BOOT_BUFFERS_PLAN_H

#include "firmware_layout.h"

/* Private budget for the pinned So/HR API 89 image, independent of the
 * larger maximum number of entries in Intel's on-device context format. */
enum {
    MarcoAx101BootBufferCount = 51,
    MarcoAx101BootPayloadBytes = 1494816,
    MarcoAx101BootMaxChunk = 32768
};

typedef struct MarcoAx101BootSet {
    void *handles[MarcoAx101BootBufferCount];
    unsigned count;
} MarcoAx101BootSet;

typedef void *(*MarcoAx101StageChunk)(void *context, const uint8_t *source,
    uint32_t bytes, uint32_t alignment);
typedef void (*MarcoAx101ReleaseChunk)(void *context, void *handle);

/* Mirror the Linux coherent allocator's page-order alignment on x64.
 * The WDF adapter uses the returned alignment on the device's logical address. */
static inline uint32_t MarcoAx101BootAlignment(uint32_t bytes)
{
    uint32_t alignment = 4096;
    if (!bytes || bytes > MarcoAx101BootMaxChunk) return 0;
    while (alignment < bytes) alignment *= 2;
    return alignment;
}

/* iwlwifi v6.12 pcie/internal.h compares high bits of start and start+len,
 * including the case where the exclusive end is exactly 4 GiB. The Windows
 * adapter uses the transport's conservative 32-bit DMA profile. Zero cannot
 * designate a populated DRAM-map entry. */
static inline int MarcoAx101BootDmaRangeValid(uint64_t address, uint32_t bytes,
    uint32_t alignment)
{
    return alignment && alignment == MarcoAx101BootAlignment(bytes) &&
        address && (address & (alignment - 1u)) == 0 &&
        address <= UINT32_MAX - bytes;
}

/* AX210-family 52-bit physical DMA range (iwlwifi v6.12 pcie/drv.c),
 * preserving Intel's requirement that no buffer cross or end on 4 GiB. */
static inline int MarcoAx101BootDmaRangeValid64(uint64_t address, uint32_t bytes,
    uint32_t alignment)
{
    const uint64_t maxAddress = (UINT64_C(1) << 52) - 1u;
    return alignment && alignment == MarcoAx101BootAlignment(bytes) &&
        address && (address & (alignment - 1u)) == 0 &&
        address <= maxAddress - bytes &&
        (uint32_t)address <= UINT32_MAX - bytes;
}

/* All ranges are offsets into a single immutable, digest-verified file.
 * Preflight the complete plan before allocating any device-bound buffer. */
static inline int MarcoAx101BootLayoutValid(MarcoAx101Profile profile, size_t imageLength,
    const MarcoAx101FirmwareLayout *layout)
{
    static const uint32_t counts[MarcoAx101GroupCount] = {15, 15, 20};
    static const uint32_t byteCounts[MarcoAx101GroupCount] = {441392, 419328, 620152};
    uint32_t previousEnd = 0, total;
    unsigned groupIndex;

    if (!MarcoAx101FirmwarePrefix(profile) || imageLength != 1530736u || !layout ||
        layout->versionMinor != 0x6b44fa0bu ||
        layout->iml.fileOffset != 443140u || layout->iml.length != 13944u) return 0;
    total = layout->iml.length;
    for (groupIndex = 0; groupIndex < MarcoAx101GroupCount; ++groupIndex) {
        const MarcoAx101FirmwareGroup *group = &layout->groups[groupIndex];
        uint32_t bytes = 0;
        unsigned i;
        if (group->count != counts[groupIndex] || group->bytes != byteCounts[groupIndex]) return 0;
        for (i = 0; i < group->count; ++i) {
            const MarcoAx101FirmwareSection *section = &group->sections[i];
            uint32_t end;
            if (!section->length || section->length > MarcoAx101BootMaxChunk ||
                section->fileOffset < 88 || section->fileOffset < previousEnd ||
                section->fileOffset > imageLength - section->length) return 0;
            end = section->fileOffset + section->length;
            if (section->fileOffset < layout->iml.fileOffset + layout->iml.length &&
                end > layout->iml.fileOffset) return 0;
            previousEnd = end;
            bytes += section->length;
        }
        if (bytes != group->bytes) return 0;
        total += bytes;
    }
    return total == MarcoAx101BootPayloadBytes;
}

static inline void MarcoAx101ReleaseBootSet(void *context, MarcoAx101ReleaseChunk release,
    MarcoAx101BootSet *set)
{
    if (!set || !release) return;
    while (set->count) {
        unsigned index = --set->count;
        void *handle = set->handles[index];
        set->handles[index] = NULL;
        release(context, handle);
    }
}

/* 'set' starts empty and is exclusively owned by this call. A successful
 * callback returns ownership of one new buffer. On failure the callback is
 * responsible for its incomplete allocation; the caller unwinds earlier ones.
 * The last entry is IML, preceded by LMAC, UMAC and paging in file order. */
static inline int MarcoAx101StageBootSet(MarcoAx101Profile profile, const uint8_t *image,
    size_t length, const MarcoAx101FirmwareLayout *layout, void *context,
    MarcoAx101StageChunk stage, MarcoAx101ReleaseChunk release, MarcoAx101BootSet *set)
{
    unsigned groupIndex;
    if (!image || !stage || !release || !set || set->count ||
        !MarcoAx101BootLayoutValid(profile, length, layout)) return 0;
    for (groupIndex = 0; groupIndex <= MarcoAx101GroupCount; ++groupIndex) {
        const MarcoAx101FirmwareSection *sections;
        uint32_t count, i;
        if (groupIndex == MarcoAx101GroupCount) {
            sections = &layout->iml;
            count = 1;
        } else {
            sections = layout->groups[groupIndex].sections;
            count = layout->groups[groupIndex].count;
        }
        for (i = 0; i < count; ++i) {
            const MarcoAx101FirmwareSection *section = &sections[i];
            void *handle = stage(context, image + section->fileOffset, section->length,
                MarcoAx101BootAlignment(section->length));
            if (!handle) {
                MarcoAx101ReleaseBootSet(context, release, set);
                return 0;
            }
            set->handles[set->count++] = handle;
        }
    }
    return 1;
}

#endif

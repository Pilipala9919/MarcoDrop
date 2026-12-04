/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/boot_buffers_plan.h"
#include <stdio.h>
#include <stdlib.h>

static void require(int ok, const char *description)
{
    if (!ok) {
        fprintf(stderr, "AX101 boot buffer check failed: %s\n", description);
        exit(1);
    }
}

/* Build-Driver verifies the pinned SHA-256 before invoking this test. */
static uint8_t *readReference(const char *path, size_t bytes)
{
    FILE *stream;
    uint8_t *file;
#ifdef _MSC_VER
    require(fopen_s(&stream, path, "rb") == 0, "open reference image");
#else
    stream = fopen(path, "rb");
    require(stream != NULL, "open reference image");
#endif
    file = (uint8_t *)malloc(bytes);
    require(file != NULL, "allocate reference image");
    require(fread(file, 1, bytes, stream) == bytes && fgetc(stream) == EOF && !ferror(stream),
            "complete reference image");
    fclose(stream);
    return file;
}

typedef struct Allocation {
    uint8_t *copy;
    const uint8_t *source;
    uint32_t bytes;
    uint32_t alignment;
} Allocation;

/* User-mode allocator. Bus addresses are numeric test values and the backing
 * storage is ordinary heap memory. No address is mapped into a device. */
typedef struct Heap {
    Allocation entries[MarcoAx101BootBufferCount];
    unsigned calls;
    unsigned live;
    unsigned releases;
    unsigned failAt;
} Heap;

static void *stage(void *context, const uint8_t *source, uint32_t bytes, uint32_t alignment)
{
    Heap *heap = (Heap *)context;
    Allocation *entry;
    uint64_t address;
    ++heap->calls;
    if (heap->calls == heap->failAt) return NULL;
    require(heap->live < MarcoAx101BootBufferCount, "extra allocation");
    address = 0x100000ull + heap->live * 0x10000ull;
    require(MarcoAx101BootDmaRangeValid(address, bytes, alignment), "valid assigned test address");
    entry = &heap->entries[heap->live++];
    entry->copy = (uint8_t *)malloc(bytes);
    require(entry->copy != NULL, "test heap exhaustion");
    memcpy(entry->copy, source, bytes);
    entry->source = source;
    entry->bytes = bytes;
    entry->alignment = alignment;
    return entry;
}

static void release(void *context, void *handle)
{
    Heap *heap = (Heap *)context;
    Allocation *entry = (Allocation *)handle;
    require(heap->live && entry == &heap->entries[heap->live - 1], "release in reverse allocation order");
    require(entry->copy != NULL, "release current allocation exactly once");
    free(entry->copy);
    entry->copy = NULL;
    --heap->live;
    ++heap->releases;
}

static void requireEmpty(const MarcoAx101BootSet *set)
{
    unsigned i;
    require(set->count == 0, "empty buffer count");
    for (i = 0; i < MarcoAx101BootBufferCount; ++i)
        require(set->handles[i] == NULL, "no stale handle");
}

static void checkRanges(void)
{
    require(MarcoAx101BootDmaRangeValid(0x10000, 4096, 4096), "aligned range");
    require(MarcoAx101BootDmaRangeValid(0xffff0000ull, 32768, 32768), "32 KiB below boundary");
    require(MarcoAx101BootDmaRangeValid(0xffffe000ull, 4096, 4096), "page below final page");
    require(MarcoAx101BootDmaRangeValid(0xfffff000ull, 4095, 4096), "exclusive end one byte below 4 GiB");
    require(!MarcoAx101BootDmaRangeValid(0, 4096, 4096), "zero bus address");
    require(!MarcoAx101BootDmaRangeValid(0x10001, 4096, 4096), "unaligned start");
    require(!MarcoAx101BootDmaRangeValid(0x10000, 4097, 4096), "requested alignment too small");
    require(!MarcoAx101BootDmaRangeValid(0x100000000ull, 4096, 4096), "starts above 4 GiB");
    require(!MarcoAx101BootDmaRangeValid(0xfffff000ull, 4096, 4096), "exclusive end exactly at 4 GiB");
    require(!MarcoAx101BootDmaRangeValid(UINT64_MAX - 4095u, 4096, 4096), "wrapped 64-bit end");
    require(!MarcoAx101BootDmaRangeValid(0x10000, 0, 4096), "zero size");
    require(!MarcoAx101BootAlignment(32769), "exceeds maximum allocation size");
    require(MarcoAx101BootAlignment(1) == 4096 && MarcoAx101BootAlignment(4096) == 4096,
            "smallest allocation alignment");
    require(MarcoAx101BootAlignment(4097) == 8192 && MarcoAx101BootAlignment(32768) == 32768,
            "larger allocation alignment");
    require(MarcoAx101BootDmaRangeValid64(0x100000000ull, 4096, 4096), "64-bit page at 4 GiB");
    require(MarcoAx101BootDmaRangeValid64(0x2ffff0000ull, 32768, 32768), "64-bit 32 KiB below 12 GiB");
    require(!MarcoAx101BootDmaRangeValid64(0x1fffff000ull, 4096, 4096), "64-bit exclusive end at 8 GiB boundary");
    require(!MarcoAx101BootDmaRangeValid64(1ull << 52, 4096, 4096), "beyond 52-bit AX210 DMA mask");
}

static void reject(MarcoAx101Profile profile, const uint8_t *file, size_t fileBytes,
    const MarcoAx101FirmwareLayout *layout, const char *description)
{
    MarcoAx101BootSet set = {0};
    Heap heap = {0};
    require(!MarcoAx101StageBootSet(profile, file, fileBytes, layout, &heap, stage, release, &set),
            description);
    requireEmpty(&set);
    require(!heap.calls && !heap.live && !heap.releases, "preflight rejects before allocation");
}

static uint32_t verifyEntry(const MarcoAx101BootSet *set, const Heap *heap, unsigned i,
    const uint8_t *file, MarcoAx101FirmwareSection span)
{
    const Allocation *entry = &heap->entries[i];
    require(set->handles[i] == entry, "ordered handle");
    require(entry->source == file + span.fileOffset && entry->bytes == span.length, "source span and length");
    require(entry->alignment == MarcoAx101BootAlignment(span.length), "section alignment");
    require(memcmp(entry->copy, file + span.fileOffset, span.length) == 0, "all copied bytes");
    return span.length;
}

static void checkReference(const char *path)
{
    const size_t fileBytes = 1530736;
    const MarcoAx101Profile profile = MarcoAx101ProfileSofHr1;
    uint8_t *file = readReference(path, fileBytes);
    MarcoAx101FirmwareLayout layout, bad;
    MarcoAx101BootSet set = {0};
    Heap heap = {0};
    unsigned failAt, group, section, i = 0;
    uint32_t total = 0;
    require(MarcoAx101ReadFirmwareLayout(profile, file, fileBytes, &layout), "parse pinned image");
    require(MarcoAx101StageBootSet(profile, file, fileBytes, &layout, &heap, stage, release, &set),
            "stage pinned image");
    require(set.count == 51 && heap.live == 51 && heap.calls == 51, "exactly 51 allocations");
    for (group = 0; group < MarcoAx101GroupCount; ++group) {
        const MarcoAx101FirmwareGroup *list = &layout.groups[group];
        for (section = 0; section < list->count; ++section)
            total += verifyEntry(&set, &heap, i++, file, list->sections[section]);
    }
    total += verifyEntry(&set, &heap, i++, file, layout.iml);
    require(i == 51 && total == 1494816u, "reference payload count and total bytes");
    require(!MarcoAx101StageBootSet(profile, file, fileBytes, &layout, &heap, stage, release, &set),
            "second stage into occupied set");
    require(set.count == 51 && heap.calls == 51 && !heap.releases, "occupied set retained");
    MarcoAx101ReleaseBootSet(&heap, release, &set);
    requireEmpty(&set);
    MarcoAx101ReleaseBootSet(&heap, release, &set);
    require(!heap.live && heap.releases == 51, "repeated teardown");

    for (failAt = 1; failAt <= 51; ++failAt) {
        memset(&heap, 0, sizeof(heap));
        heap.failAt = failAt;
        require(!MarcoAx101StageBootSet(profile, file, fileBytes, &layout, &heap, stage, release, &set),
                "injected allocation failure");
        requireEmpty(&set);
        require(heap.calls == failAt && !heap.live && heap.releases == failAt - 1, "released entire partial set");
        MarcoAx101ReleaseBootSet(&heap, release, &set);
        require(heap.releases == failAt - 1, "cleanup after rollback");
    }
    reject(MarcoAx101ProfileOtherRadio, file, fileBytes, &layout, "unsupported radio profile");
    reject(profile, file, fileBytes - 1, &layout, "truncated image");
    bad = layout;
    --bad.groups[MarcoAx101Lmac].count;
    reject(profile, file, fileBytes, &bad, "section count mismatch");
    bad = layout;
    ++bad.groups[MarcoAx101Umac].bytes;
    reject(profile, file, fileBytes, &bad, "group byte count mismatch");
    bad = layout;
    bad.groups[MarcoAx101Paging].sections[0].fileOffset = (uint32_t)fileBytes;
    reject(profile, file, fileBytes, &bad, "source out of bounds");
    bad = layout;
    bad.groups[MarcoAx101Lmac].sections[1].fileOffset = bad.groups[MarcoAx101Lmac].sections[0].fileOffset;
    reject(profile, file, fileBytes, &bad, "overlapping sections");
    bad = layout;
    bad.groups[MarcoAx101Lmac].sections[14].fileOffset = bad.iml.fileOffset;
    reject(profile, file, fileBytes, &bad, "overlapping IML");
    free(file);
    puts("Pinned firmware: 51 heap copies, 1494816 bytes, all 51 allocation failures rolled back.");
}

int main(int argc, char **argv)
{
    if (argc > 2) return 2;
    checkRanges();
    if (argc == 2) checkReference(argv[1]);
    puts("AX101 offline boot buffer checks passed.");
    return 0;
}

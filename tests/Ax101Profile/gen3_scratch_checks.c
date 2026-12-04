/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/gen3_scratch.h"
#include <stdio.h>
#include <stdlib.h>

static void require(int ok, const char *why)
{
    if (!ok) {
        fprintf(stderr, "Gen3 DRAM map check failed: %s\n", why);
        exit(1);
    }
}

typedef struct Section {
    uint64_t logical;
    size_t length;
    int present;
} Section;

typedef struct Fixture {
    MarcoAx101FirmwareLayout layout;
    Section slots[3][64];
    size_t reads;
} Fixture;

static int readOwned(void *owner, unsigned group, unsigned index, uint64_t *address, size_t *length)
{
    Fixture *f = (Fixture *)owner;
    const Section *s;
    require(group < 3 && index < 64, "lookup out of bounds");
    s = &f->slots[group][index];
    ++f->reads;
    if (!s->present) return 0;
    *address = s->logical;
    *length = s->length;
    return 1;
}

static void fill(Fixture *f, unsigned lmac, unsigned umac, unsigned paging)
{
    const unsigned counts[3] = {lmac, umac, paging};
    unsigned group, index;
    memset(f, 0, sizeof(*f));
    for (group = 0; group < 3; ++group) {
        MarcoAx101FirmwareGroup *dir = &f->layout.groups[group];
        dir->count = counts[group];
        for (index = 0; index < dir->count; ++index) {
            Section *slot = &f->slots[group][index];
            slot->logical = UINT64_C(0x8877665533220000) + group * 0x800000u + index * 0x10000u;
            slot->length = index % 2 ? 32768 : 1656;
            slot->present = 1;
            dir->sections[index].length = (uint32_t)slot->length;
            dir->bytes += (uint32_t)slot->length;
        }
    }
}

static void reject(Fixture *f, const char *why)
{
    MarcoAx101DramMap map;
    size_t i;
    memset(&map, 0xa5, sizeof map);
    require(!MarcoAx101BuildDramMap(&f->layout, readOwned, f, &map), why);
    for (i = 0; i < sizeof map.bytes; ++i)
        require(!map.bytes[i], "partial or stale map after failure");
}

static void checkSuccess(unsigned lmac, unsigned umac, unsigned paging)
{
    Fixture f;
    MarcoAx101DramMap map;
    const unsigned groups[3] = {MarcoAx101Umac, MarcoAx101Lmac, MarcoAx101Paging};
    unsigned bank, index;
    fill(&f, lmac, umac, paging);
    memset(&map, 0xa5, sizeof map);
    require(sizeof map == 1536, "only the exact wire map");
    require(MarcoAx101BuildDramMap(&f.layout, readOwned, &f, &map), "valid map");
    require(f.reads == lmac + umac + paging, "one lookup for each mapped section");
    for (bank = 0; bank < 3; ++bank) {
        for (index = 0; index < 64; ++index) {
            const uint8_t *wire = map.bytes + 512 * bank + 8 * index;
            uint64_t actual = 0;
            int byte;
            for (byte = 7; byte >= 0; --byte) actual = (actual << 8) | wire[byte];
            require(actual == f.slots[groups[bank]][index].logical, "bank, slot, LE64 and zero-padding");
        }
    }
}

int main(void)
{
    Fixture f;
    MarcoAx101DramMap map;
    Section *last;
    MarcoAx101FirmwareGroup *dir;
    checkSuccess(15, 15, 20); /* counts from the pinned image */
    checkSuccess(2, 1, 3);
    checkSuccess(64, 64, 64);
    fill(&f, 2, 1, 3);
    last = &f.slots[MarcoAx101Paging][2];
    dir = &f.layout.groups[MarcoAx101Paging];
    last->present = 0; reject(&f, "late missing handle"); last->present = 1;
    last->logical = 0; reject(&f, "zero used address");
    last->logical = UINT64_MAX - last->length + 1; reject(&f, "exclusive end wraps at address limit");
    last->logical = UINT64_C(0x200000000) - last->length; reject(&f, "exclusive end at 4 GiB boundary");
    ++last->logical; reject(&f, "crossing 4 GiB boundary");
    last->logical -= 2;
    require(MarcoAx101BuildDramMap(&f.layout, readOwned, &f, &map), "last valid address before boundary");
    ++last->length; reject(&f, "payload length mismatch"); --last->length;
    dir->sections[2].length = 0; reject(&f, "empty section");
    dir->sections[2].length = 32769; last->length = 32769; reject(&f, "excess section length");
    fill(&f, 2, 1, 3);
    ++dir->bytes; reject(&f, "group total mismatch");
    dir->count = 65; reject(&f, "too many rows");
    dir->count = 0; reject(&f, "missing group");
    require(!MarcoAx101BuildDramMap(NULL, readOwned, &f, &map), "null layout");
    require(!MarcoAx101BuildDramMap(&f.layout, NULL, &f, &map), "null lookup");
    require(!MarcoAx101BuildDramMap(&f.layout, readOwned, NULL, &map), "null owner");
    require(!MarcoAx101BuildDramMap(&f.layout, readOwned, &f, NULL), "null output");
    puts("Gen3 peripheral scratch DRAM map checks passed (host-only synthetic addresses).");
    return 0;
}

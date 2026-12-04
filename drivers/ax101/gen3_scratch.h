/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_GEN3_SCRATCH_H
#define MARCODROP_AX101_GEN3_SCRATCH_H

#include "firmware_layout.h"

/* The dram member of Intel's Gen3 peripheral scratch, not a whole scratch
 * allocation or an object that can be handed to the NIC on its own. All sizes
 * describe the device ABI, independent of the host's alignment and endianness.
 * Linux v6.12: iwl-context-info.h (iwl_context_info_dram),
 * iwl-context-info-gen3.h (iwl_prph_scratch), pcie/ctxt-info-gen3.c and
 * pcie/ctxt-info.c (iwl_pcie_init_fw_sec); pcie/internal.h (4 GiB test). */
enum { MarcoAx101DramSlots = 64, MarcoAx101DramSectionLimit = 32768 };
typedef struct MarcoAx101DramMap {
    uint8_t bytes[3 * MarcoAx101DramSlots * 8];
} MarcoAx101DramMap;

/* Driver-internal accessor for an existing section's common buffer. It must
 * originate the logical address in this adapter's DMA domain. It reports the
 * actual payload length; allocator slack is not part of the firmware section.
 * All handles and the validated layout must remain stable throughout. */
typedef int (*MarcoAx101ReadOwnedSection)(void *owner, unsigned group,
    unsigned index, uint64_t *logical, size_t *length);

/* Output is private host storage and must not alias the owner or layout. */
static inline int MarcoAx101BuildDramMap(const MarcoAx101FirmwareLayout *layout,
    MarcoAx101ReadOwnedSection readSection, void *owner, MarcoAx101DramMap *map)
{
    const unsigned wireGroups[] = {MarcoAx101Umac, MarcoAx101Lmac, MarcoAx101Paging};
    unsigned bank, index;
    if (!map) return 0;
    memset(map, 0, sizeof(*map));
    if (!layout || !readSection || !owner) return 0;
    for (bank = 0; bank < 3; ++bank) {
        const unsigned group = wireGroups[bank];
        const MarcoAx101FirmwareGroup *directory = &layout->groups[group];
        uint32_t total = 0;
        if (!directory->count || directory->count > MarcoAx101DramSlots) goto invalid;
        for (index = 0; index < directory->count; ++index) {
            const uint32_t expected = directory->sections[index].length;
            const unsigned offset = (bank * MarcoAx101DramSlots + index) * 8;
            uint64_t logical = 0;
            size_t length = 0;
            unsigned byte;
            if (!expected || expected > MarcoAx101DramSectionLimit ||
                !readSection(owner, group, index, &logical, &length) ||
                length != expected || !logical)
                goto invalid;
            /* Intel compares the start and exclusive end. Testing only the
             * low half avoids overflowing at the top of the address space. */
            if ((uint32_t)logical > UINT32_MAX - expected) goto invalid;
            for (byte = 0; byte < 8; ++byte)
                map->bytes[offset + byte] = (uint8_t)(logical >> (byte * 8));
            total += expected;  /* bounded by 64 slots of 32768 bytes */
        }
        if (total != directory->bytes) goto invalid;
    }
    return 1;

invalid:
    memset(map, 0, sizeof(*map));
    return 0;
}

#endif

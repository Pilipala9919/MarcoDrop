/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "gen3_scratch.h"

/* AX101 SoF/HR1, device 7A70: Linux v6.12 cfg/ax210.c, pcie/drv.c,
 * iwl-context-info-gen3.h, iwl-fh.h, pcie/ctxt-info-gen3.c and pcie/tx.c.
 * Explicit byte offsets avoid host ABI padding in the packed device format. */
enum {
    MarcoGen3ScratchBytes = 1660, MarcoGen3DramOffset = 124,
    MarcoGen3ContextBytes = 104, MarcoGen3InfoBytes = 4096,
    MarcoGen3CommandSlots = 128, MarcoGen3CommandStride = 256,
    MarcoGen3CommandBytes = MarcoGen3CommandSlots * MarcoGen3CommandStride,
    MarcoGen3SentinelBytes = 8, MarcoGen3ImImageBytes = 13944,
    MarcoGen3FreeBytes = 4096 * 16, MarcoGen3UsedBytes = 4096 * 32
};

static inline void MarcoGen3Le(uint8_t *out, uint64_t n, unsigned bytes)
{
    unsigned i;
    for (i = 0; i < bytes; ++i) out[i] = (uint8_t)(n >> (8 * i));
}

/* The WDF caller derives every logical address from its own live handles. */
typedef struct MarcoGen3Addresses {
    uint64_t info, scratch, command, sentinel, freeRing, usedRing, rxHead;
} MarcoGen3Addresses;

static inline int MarcoGen3Range(uint64_t logical, size_t length)
{
    return length && length <= UINT32_MAX && logical && !(logical & 4095) &&
        logical <= UINT32_MAX - length;
}

static inline int MarcoGen3Range64(uint64_t logical, size_t length)
{
    const uint64_t maxAddress = (UINT64_C(1) << 52) - 1u;
    return length && length <= UINT32_MAX && logical && !(logical & 4095) &&
        logical <= maxAddress - length &&
        (uint32_t)logical <= UINT32_MAX - (uint32_t)length;
}

static inline int MarcoGen3EncodeWithValidator(const MarcoGen3Addresses *a, uint32_t hwRev,
    const uint8_t step[6], const MarcoAx101DramMap *dram, uint8_t *scratch,
    uint8_t *infoContext, uint8_t *commandRing, uint8_t *sentinel,
    int (*validRange)(uint64_t, size_t))
{
    unsigned i;
    if (!a || !dram || !scratch || !infoContext || !commandRing || !sentinel || !validRange ||
        ((hwRev >> 4) & 0xfff) != 0x43 ||
        !validRange(a->info, MarcoGen3InfoBytes) ||
        !validRange(a->scratch, MarcoGen3ScratchBytes) ||
        !validRange(a->command, MarcoGen3CommandBytes) ||
        !validRange(a->sentinel, MarcoGen3SentinelBytes) ||
        !validRange(a->freeRing, MarcoGen3FreeBytes) ||
        !validRange(a->usedRing, MarcoGen3UsedBytes) ||
        !validRange(a->rxHead, MarcoGen3InfoBytes)) return 0;
    memset(scratch, 0, MarcoGen3ScratchBytes);
    memset(infoContext, 0, MarcoGen3ContextBytes);
    memset(commandRing, 0, MarcoGen3CommandBytes);
    memset(sentinel, 0, MarcoGen3SentinelBytes);

    MarcoGen3Le(scratch, hwRev & 0xffff, 2);
    MarcoGen3Le(scratch + 4, MarcoGen3ScratchBytes / 4, 2);
    /* IMR-capable integrated 7A70, 4K RX buffers, 256-byte TFH descriptors. */
    MarcoGen3Le(scratch + 8, 0xf0002, 4);
    MarcoGen3Le(scratch + 48, a->freeRing, 8);
    if (step && step[0] == 1) {
        scratch[76] = step[0];
        scratch[77] = step[2];
        scratch[78] = step[3];
        scratch[79] = step[4];
        scratch[80] = step[5];
    }
    memcpy(scratch + MarcoGen3DramOffset, dram->bytes, sizeof(dram->bytes));

    MarcoGen3Le(infoContext + 8, a->info, 8);
    MarcoGen3Le(infoContext + 16, a->rxHead, 8);
    MarcoGen3Le(infoContext + 24, a->info + 2048, 8);
    MarcoGen3Le(infoContext + 32, a->info + 3072, 8);
    MarcoGen3Le(infoContext + 52, a->command, 8);
    MarcoGen3Le(infoContext + 60, a->usedRing, 8);
    MarcoGen3Le(infoContext + 68, 4, 2);  /* log2(128) - 3 */
    MarcoGen3Le(infoContext + 70, 12, 2); /* log2(4096) */
    MarcoGen3Le(infoContext + 88, a->scratch, 8);
    MarcoGen3Le(infoContext + 96, MarcoGen3ScratchBytes, 4);

    /* Empty slots point at INVALID_WR_PTR_CMD. After a validated ALIVE,
     * the serialized command owner replaces individual slots before posting. */
    sentinel[0] = 6; sentinel[1] = 15; sentinel[2] = 255; sentinel[3] = 255;
    for (i = 0; i < MarcoGen3CommandSlots; ++i) {
        uint8_t *slot = commandRing + i * MarcoGen3CommandStride;
        MarcoGen3Le(slot, 1, 2);
        MarcoGen3Le(slot + 2, MarcoGen3SentinelBytes, 2);
        MarcoGen3Le(slot + 4, a->sentinel, 8);
    }
    return 1;
}

static inline int MarcoGen3Encode(const MarcoGen3Addresses *a, uint32_t hwRev,
    const uint8_t step[6], const MarcoAx101DramMap *dram, uint8_t *scratch,
    uint8_t *infoContext, uint8_t *commandRing, uint8_t *sentinel)
{
    return MarcoGen3EncodeWithValidator(a, hwRev, step, dram, scratch,
        infoContext, commandRing, sentinel, MarcoGen3Range);
}

static inline int MarcoGen3Encode64(const MarcoGen3Addresses *a, uint32_t hwRev,
    const uint8_t step[6], const MarcoAx101DramMap *dram, uint8_t *scratch,
    uint8_t *infoContext, uint8_t *commandRing, uint8_t *sentinel)
{
    return MarcoGen3EncodeWithValidator(a, hwRev, step, dram, scratch,
        infoContext, commandRing, sentinel, MarcoGen3Range64);
}

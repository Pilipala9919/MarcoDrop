/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../drivers/ax101-umdf/umdf_alive_boot.h"

#ifdef NDEBUG
#error These regression checks require assertions.
#endif

enum {
    BatchCap = MarcoAweSteadyBatchPages,
    BitmapWords = MarcoAweBitmapWords
};

typedef struct {
    int allowPrivilege;
    int fragmentFirstAttempt;
    int colorBucketMode;
    int failWindowMap;
    unsigned allocCalls;
    size_t livePfns;
    size_t peakPfns;
    uintptr_t nextPfn;
    unsigned curColor;
    unsigned pagesInColor;
    uint8_t *backing;
    size_t mappedCount;
    uintptr_t mappedPfns[MarcoAweMaxUsedPages];
} SimAweHost;

static int simEnablePrivilege(void *opaque)
{
    SimAweHost *h = (SimAweHost *)opaque;
    return h->allowPrivilege;
}

static int simAllocatePfns(void *opaque, size_t *count, uintptr_t *pfns, int32_t *failureStatus)
{
    SimAweHost *h = (SimAweHost *)opaque;
    size_t n = *count, i;
    if (failureStatus) *failureStatus = 0;
    ++h->allocCalls;
    assert(n > 0 && n <= BatchCap);
    for (i = 0; i < n; ++i) {
        uintptr_t pfn;
        if (h->colorBucketMode) {
            /* Simulate Windows 64-color page lists: 8192 PFNs per color bucket,
             * spaced by 64 PFNs until subsequent batches visit adjacent colors. */
            if (h->curColor >= 64u) {
                n = i;
                break;
            }
            pfn = h->nextPfn + (uintptr_t)h->pagesInColor * 64u + h->curColor;
            if (++h->pagesInColor >= 8192u) {
                h->pagesInColor = 0;
                ++h->curColor;
            }
        } else if (h->fragmentFirstAttempt && h->allocCalls == 1) {
            /* Break every run at 16 pages so the 32-page usedRing forces retry. */
            pfn = h->nextPfn++;
            if ((i & 15u) == 15u) h->nextPfn += 3u;
        } else if (i == 0) {
            /* Inject an exact 8 GiB-boundary page that must be skipped for >0 bytes if touching boundary. */
            pfn = (uintptr_t)0x1fffffu;
        } else {
            pfn = h->nextPfn++;
        }
        pfns[i] = pfn;
    }
    if (n == 0) return 0;
    *count = n;
    /* Reverse order to verify PFN sorting before contiguous carving. */
    for (i = 0; i < n / 2; ++i) {
        uintptr_t tmp = pfns[i];
        pfns[i] = pfns[n - 1 - i];
        pfns[n - 1 - i] = tmp;
    }
    h->livePfns += n;
    if (h->livePfns > h->peakPfns) h->peakPfns = h->livePfns;
    return 1;
}

static size_t simFreePfns(void *opaque, size_t count, uintptr_t *pfns)
{
    SimAweHost *h = (SimAweHost *)opaque;
    assert(count > 0 && pfns != NULL && h->livePfns >= count);
    h->livePfns -= count;
    return count;
}

static void *simReserveWindow(void *opaque, size_t bytes)
{
    SimAweHost *h = (SimAweHost *)opaque;
    assert(!h->backing && bytes > 0 && (bytes % MarcoAwePageBytes) == 0);
    h->backing = (uint8_t *)calloc(1, bytes);
    assert(h->backing != NULL);
    return h->backing;
}

static void simReleaseWindow(void *opaque, void *window)
{
    SimAweHost *h = (SimAweHost *)opaque;
    assert(h->backing && window == h->backing);
    free(h->backing);
    h->backing = NULL;
}

static int simMapWindow(void *opaque, void *window, size_t count, const uintptr_t *pfns)
{
    SimAweHost *h = (SimAweHost *)opaque;
    assert(h->backing && window == h->backing && count <= MarcoAweMaxUsedPages);
    if (pfns == NULL) {
        h->mappedCount = 0;
        return 1;
    }
    if (h->failWindowMap) return 0;
    /* Unused pool PFNs must already have been returned before mapping. */
    assert(h->livePfns == count);
    memcpy(h->mappedPfns, pfns, count * sizeof(uintptr_t));
    h->mappedCount = count;
    return 1;
}

static const MarcoAweHostOps SimAweOps = {
    simEnablePrivilege, simAllocatePfns, simFreePfns,
    simReserveWindow, simReleaseWindow, simMapWindow
};

typedef struct {
    uint32_t regs[MarcoUmdfBootWindowBytes / 4];
    uint64_t nowUs;
    int removed;
    int armed;
    int rearmCount;
    int cpuStarted;
    int doorbellCount;
    int noStopAck;
    int deliverCorruptStatus;
    uint32_t sbCfg;
    MarcoUmdfAweStage *stage;
} SimNic;

static void writeAlivePacket(uint8_t *buf, uint16_t statusWord)
{
    const size_t payloadLen = MarcoAx101AlivePayloadBytes;
    const size_t frameLen = 4u + payloadLen;
    uint8_t *p = buf;
    memset(buf, 0, MarcoRxBufferBytes);
    /* len_n_flags: frameLen in low 14 bits, q0 = 0 */
    p[0] = (uint8_t)(frameLen & 0xffu);
    p[1] = (uint8_t)((frameLen >> 8) & 0x3fu);
    /* command header: opcode=1 (ALIVE), group=0, seq=0x8000 (unsolicited notif) */
    p[4] = MarcoAx101AliveCommand;
    p[5] = 0;
    p[6] = 0x00;
    p[7] = 0x80;
    /* payload: status (LE16), flags (LE16), LMAC0, LMAC1, UMAC */
    p[8] = (uint8_t)(statusWord & 0xffu);
    p[9] = (uint8_t)(statusWord >> 8);
    p[10] = 0x02;
    p[11] = 0x00;
    /* LMAC0 ver_type/ver_subtype/mac/etc -> major at +12+8=20? Let's match alive.h offsets! */
    /* In alive.h: payload starts at buf+8:
     * payload+0: status (2), payload+2: flags (2)
     * firstLmacOffset = 4 (lmac0 at payload+4, 48 bytes; lmac1 at payload+52, 48 bytes; umac at payload+100):
     * Inside LMAC (iwl_lmac_alive): ucode_major (LE32) at +0, ucode_minor (LE32) at +4.
     * Inside UMAC (iwl_umac_alive): umac_major (LE32) at +0, umac_minor (LE32) at +4. */
    MarcoGen3Le(p + 8 + 4, 89u, 4);
    MarcoGen3Le(p + 8 + 8, 0x6b44fa0bu, 4);
    MarcoGen3Le(p + 8 + 100, 89u, 4);
    MarcoGen3Le(p + 8 + 104, 0x6b44fa0bu, 4);
}

static int simPresent(void *opaque) { return !((SimNic *)opaque)->removed; }
static uint64_t simNowUs(void *opaque)
{
    SimNic *n = (SimNic *)opaque;
    n->nowUs += 10u;
    return n->nowUs;
}
static void simSleepUs(void *opaque, uint32_t us) { ((SimNic *)opaque)->nowUs += us; }
static void simBarrier(void *opaque) { (void)opaque; }

static uint32_t simRead32(void *opaque, uint32_t offset)
{
    SimNic *n = (SimNic *)opaque;
    assert(offset + 4u <= MarcoUmdfBootWindowBytes && (offset & 3u) == 0);
    if (offset == MarcoUmdfCsrPeriphReadData) {
        uint32_t addr = n->regs[MarcoUmdfCsrPeriphReadAddr / 4];
        if (addr == MarcoUmdfPrphSbModifyCfgFlag) return n->sbCfg;
        if (addr == MarcoUmdfPrphRxStatus) return 1u << 31;
    }
    if (offset == MarcoUmdfCsrHwCauses && n->cpuStarted) {
        n->regs[offset / 4] |= 2u; /* IML complete */
    }
    return n->regs[offset / 4];
}

static int simWrite32(void *opaque, uint32_t offset, uint32_t value)
{
    SimNic *n = (SimNic *)opaque;
    assert(offset + 4u <= MarcoUmdfBootWindowBytes && (offset & 3u) == 0);
    if (offset == MarcoUmdfCsrHwIf) {
        n->regs[offset / 4] = value;
        return 1;
    }
    if (offset == MarcoUmdfCsrReset) {
        /* Verify bit 0 (NEVO_RESET) is never replayed in CSR_RESET writes. */
        assert((value & 1u) == 0);
        if (value & 0x80u) {
            n->regs[MarcoUmdfCsrHwIf / 4] &= ~0x400000u;
            n->regs[MarcoUmdfCsrGpControl / 4] &= 0x08000000u;
            n->regs[offset / 4] = 0x1u; /* Hardware re-asserts sticky NEVO_RESET after reset */
            return 1;
        }
        if (value & 0x200u) {
            n->regs[offset / 4] = n->noStopAck ? value : (value | 0x100u);
            return 1;
        }
    }
    if (offset == MarcoUmdfCsrGpControl) {
        n->regs[offset / 4] = value;
        if (value & 4u) n->regs[offset / 4] |= 1u; /* MAC_CLOCK_READY */
        return 1;
    }
    if (offset == MarcoUmdfCsrPeriphWriteData &&
        n->regs[MarcoUmdfCsrPeriphWriteAddr / 4] == MarcoUmdfPrphCpuRun && value == 1u) {
        n->cpuStarted = 1;
    }
    if (offset == MarcoUmdfCsrRxDoorbell) {
        ++n->doorbellCount;
        if (n->doorbellCount == 1 && n->stage) {
            /* Simulate NIC DMAing ALIVE v6 into slot 0 using the freeRing descriptor. */
            const uint8_t *freeDesc = n->stage->controls[MarcoAweControlFreeRing].cpu;
            uint16_t tag = (uint16_t)(freeDesc[0] | ((uint16_t)freeDesc[1] << 8));
            uint64_t phys = 0;
            unsigned b;
            for (b = 0; b < 8; ++b) phys |= (uint64_t)freeDesc[8 + b] << (b * 8);
            assert(tag == 1u && phys == n->stage->rx[0].physical && phys >= UINT64_C(0x200000000));
            writeAlivePacket(n->stage->rx[0].cpu, n->deliverCorruptStatus ? 0xdead : 0xcafe);
            memset(n->stage->controls[MarcoAweControlUsedRing].cpu, 0, MarcoRxCompletionBytes);
            n->stage->controls[MarcoAweControlUsedRing].cpu[4] = (uint8_t)tag;
            n->stage->controls[MarcoAweControlUsedRing].cpu[5] = (uint8_t)(tag >> 8);
            *(uint16_t *)n->stage->controls[MarcoAweControlRxHead].cpu = 1u;
        }
    }
    n->regs[offset / 4] = value;
    return 1;
}

static int simWrite8(void *opaque, uint32_t offset, uint8_t value)
{
    SimNic *n = (SimNic *)opaque;
    assert(offset < MarcoUmdfBootWindowBytes);
    ((uint8_t *)n->regs)[offset] = value;
    return 1;
}

static int simArmIrqs(void *opaque)
{
    SimNic *n = (SimNic *)opaque;
    assert(!n->armed);
    n->armed = 1;
    return 1;
}
static void simDisarmIrqs(void *opaque) { ((SimNic *)opaque)->armed = 0; }
static void simRearmIrqs(void *opaque) { ++((SimNic *)opaque)->rearmCount; }
static uint32_t simWaitIrqs(void *opaque, uint32_t maxWaitUs)
{
    SimNic *n = (SimNic *)opaque;
    n->nowUs += maxWaitUs > 100u ? 100u : maxWaitUs;
    if (!n->doorbellCount) return MarcoIrqMacReady;
    return MarcoIrqRx;
}

static const MarcoUmdfBootIoOps SimIoOps = {
    simPresent, simRead32, simWrite32, simWrite8,
    simNowUs, simSleepUs, simBarrier,
    simArmIrqs, simDisarmIrqs, simRearmIrqs, simWaitIrqs
};

static uint8_t *loadPinnedFirmware(const char *path, size_t *outBytes)
{
    FILE *fp = NULL;
    long sz;
    uint8_t *buf;
#ifdef _MSC_VER
    assert(fopen_s(&fp, path, "rb") == 0 && fp != NULL);
#else
    fp = fopen(path, "rb");
    assert(fp != NULL);
#endif
    assert(fseek(fp, 0, SEEK_END) == 0);
    sz = ftell(fp);
    assert(sz == 1530736L && fseek(fp, 0, SEEK_SET) == 0);
    buf = (uint8_t *)malloc((size_t)sz);
    assert(buf != NULL);
    assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    *outBytes = (size_t)sz;
    return buf;
}

static void initSimNic(SimNic *nic, MarcoUmdfAweStage *stage)
{
    memset(nic, 0, sizeof(*nic));
    nic->regs[MarcoUmdfCsrHwRev / 4] = 0x430u;
    nic->regs[MarcoUmdfCsrRfId / 4] = 0x0010c000u;
    nic->regs[MarcoUmdfCsrGpControl / 4] = 0x08000000u;
    nic->regs[MarcoUmdfCsrReset / 4] = 0x1u; /* Pre-existing NEVO_RESET observed on real AX101 */
    nic->stage = stage;
}

int main(int argc, char **argv)
{
    size_t fwBytes = 0;
    uint8_t *fwImage;
    MarcoAx101FirmwareLayout layout;
    uintptr_t *batchBuffer;
    uint64_t *pfnBitmap;
    SimAweHost awe;
    SimNic nic;
    MarcoUmdfAweStage stage;
    MarcoUmdfAliveOutcome res;

    assert(argc == 2);
    fwImage = loadPinnedFirmware(argv[1], &fwBytes);
    assert(MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1, fwImage, fwBytes, &layout));
    batchBuffer = (uintptr_t *)malloc(BatchCap * sizeof(uintptr_t));
    pfnBitmap = (uint64_t *)malloc(BitmapWords * sizeof(uint64_t));
    assert(batchBuffer && pfnBitmap);

    /* 1. Reject when IOMMU DMA remapping is active on the binding. */
    memset(&awe, 0, sizeof(awe));
    awe.allowPrivilege = 1;
    awe.nextPfn = (uintptr_t)0x200100u;
    memset(&stage, 0, sizeof(stage));
    initSimNic(&nic, &stage);
    res = MarcoUmdfRunAliveBoot(&awe, &SimAweOps, &nic, &SimIoOps, 1, 1,
        fwImage, fwBytes, &layout, batchBuffer, BatchCap, pfnBitmap, BitmapWords, &stage);
    assert(res.stage == MarcoUmdfAliveRemappingActive && res.buffersReleased == 1 && awe.livePfns == 0);

    /* 2. Reject cleanly when SeLockMemoryPrivilege is absent. */
    awe.allowPrivilege = 0;
    res = MarcoUmdfRunAliveBoot(&awe, &SimAweOps, &nic, &SimIoOps, 0, 1,
        fwImage, fwBytes, &layout, batchBuffer, BatchCap, pfnBitmap, BitmapWords, &stage);
    assert(res.stage == MarcoUmdfAliveAweStagingFailed && res.ntStatus == (int32_t)0xc0000061u &&
           res.buffersReleased == 1 && awe.livePfns == 0);

    /* 3. Fragmented initial pool accumulates next batch, boots across >4 GiB PFNs,
     * tolerates NEVO_RESET=1, decodes ALIVE v6 (0xCAFE), stops NIC, and frees all PFNs. */
    memset(&awe, 0, sizeof(awe));
    awe.allowPrivilege = 1;
    awe.fragmentFirstAttempt = 1;
    awe.nextPfn = (uintptr_t)0x200100u; /* > 8 GiB physical addresses */
    memset(&stage, 0, sizeof(stage));
    initSimNic(&nic, &stage);
    res = MarcoUmdfRunAliveBoot(&awe, &SimAweOps, &nic, &SimIoOps, 0, 1,
        fwImage, fwBytes, &layout, batchBuffer, BatchCap, pfnBitmap, BitmapWords, &stage);
    assert(res.stage == MarcoUmdfAliveSucceeded && res.ntStatus == 0);
    assert(awe.allocCalls == 2 && res.aliveDelivered == 1 && res.buffersReleased == 1);
    assert(res.alive.status == 0xcafeu && res.alive.umacMajor == 89u && res.alive.lmacMajor[0] == 89u);
    assert(nic.cpuStarted == 1 && nic.doorbellCount == 1 && !nic.armed && awe.livePfns == 0 && !awe.backing);
    assert(nic.regs[MarcoUmdfCsrContextAddr / 4 + 1] == 2u && nic.regs[MarcoUmdfCsrImlAddr / 4 + 1] == 2u);

    /* 4. 64-color bucket interleaved allocation accumulates across colors until 32-page
     * runs form in the bitmap, boots ALIVE v6, and returns 100% of PFNs cleanly. */
    memset(&awe, 0, sizeof(awe));
    awe.allowPrivilege = 1;
    awe.colorBucketMode = 1;
    awe.nextPfn = (uintptr_t)0x300000u; /* > 12 GiB physical addresses */
    memset(&stage, 0, sizeof(stage));
    initSimNic(&nic, &stage);
    res = MarcoUmdfRunAliveBoot(&awe, &SimAweOps, &nic, &SimIoOps, 0, 1,
        fwImage, fwBytes, &layout, batchBuffer, BatchCap, pfnBitmap, BitmapWords, &stage);
    assert(res.stage == MarcoUmdfAliveSucceeded && res.ntStatus == 0);
    assert(awe.allocCalls >= 5 && res.aliveDelivered == 1 && res.buffersReleased == 1 && awe.livePfns == 0);

    /* 5. Unconfirmed bus-master stop after DMA exposure MUST keep AWE PFNs pinned. */
    memset(&awe, 0, sizeof(awe));
    awe.allowPrivilege = 1;
    awe.nextPfn = (uintptr_t)0x200100u;
    memset(&stage, 0, sizeof(stage));
    initSimNic(&nic, &stage);
    nic.noStopAck = 1;
    res = MarcoUmdfRunAliveBoot(&awe, &SimAweOps, &nic, &SimIoOps, 0, 1,
        fwImage, fwBytes, &layout, batchBuffer, BatchCap, pfnBitmap, BitmapWords, &stage);
    assert(res.stage == MarcoUmdfAliveStopUnconfirmed && res.ntStatus != 0);
    assert(stage.pinnedForDmaSafety == 1 && res.buffersReleased == 0);
    assert(awe.livePfns == stage.mappedPages && awe.livePfns > 480u && awe.backing != NULL);
    /* Cleanup test memory after verifying safety retention. */
    stage.pinnedForDmaSafety = 0;
    assert(MarcoUmdfAweRelease(&stage) == 1 && awe.livePfns == 0 && !awe.backing);

    free(pfnBitmap);
    free(batchBuffer);
    free(fwImage);
    puts("UMDF 2.33 AWE staging, >4 GiB Gen3 boot, NEVO_RESET, ALIVE v6 and stop-fence checks passed.");
    return 0;
}

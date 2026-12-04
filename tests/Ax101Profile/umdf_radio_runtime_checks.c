/* SPDX-License-Identifier: GPL-3.0-only */
#define _CRT_SECURE_NO_WARNINGS
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../drivers/ax101-umdf/umdf_radio_runtime.h"

typedef struct {
    uintptr_t nextPfn;
    size_t outstandingPfns;
    int lockHeld;
    int failFreePfns;
    size_t maxFreePerCall;
    size_t streakFreed;
    unsigned allocCalls;
    unsigned allocCallsAfterFreeFailure;
    unsigned failedFreeCalls;
    int fragmentFirstTwoBatches;
    uintptr_t basePfn;
    uint64_t liveMask[4096]; /* Tracks up to 262,144 sequential PFNs to catch double-free or invalid PFN */
} MockRadioAweHost;

static int MockEnablePriv(void *h)
{
    ((MockRadioAweHost *)h)->lockHeld = 1;
    return 1;
}

static int MockAllocPfns(void *h, size_t *count, uintptr_t *pfns, int32_t *fail)
{
    MockRadioAweHost *m = (MockRadioAweHost *)h;
    size_t i;
    if (!m->lockHeld) {
        if (fail) *fail = (int32_t)0xc0000061u;
        return 0;
    }
    if (m->failedFreeCalls) ++m->allocCallsAfterFreeFailure;
    ++m->allocCalls;
    if (!m->basePfn) m->basePfn = m->nextPfn;
    for (i = 0; i < *count; ++i) {
        uintptr_t p = m->nextPfn++;
        size_t idx = (size_t)(p - m->basePfn);
        assert(idx < 4096u * 64u);
        assert((m->liveMask[idx >> 6] & (UINT64_C(1) << (idx & 63u))) == 0u);
        m->liveMask[idx >> 6] |= (UINT64_C(1) << (idx & 63u));
        pfns[i] = p;
        if (m->fragmentFirstTwoBatches && m->allocCalls <= 2u) {
            ++m->nextPfn;
        }
    }
    m->outstandingPfns += *count;
    if (fail) *fail = 0;
    return 1;
}

static size_t MockFreePfns(void *h, size_t count, uintptr_t *pfns)
{
    MockRadioAweHost *m = (MockRadioAweHost *)h;
    size_t toFree, i;
    assert(pfns != NULL);
    if (m->failFreePfns) {
        m->streakFreed = 0;
        ++m->failedFreeCalls;
        return 0u;
    }
    if (m->maxFreePerCall > 0u && m->streakFreed >= m->maxFreePerCall) {
        m->streakFreed = 0;
        ++m->failedFreeCalls;
        return 0u;
    }
    toFree = (m->maxFreePerCall > 0u && m->streakFreed + count > m->maxFreePerCall) ?
        (m->maxFreePerCall - m->streakFreed) : count;
    assert(m->outstandingPfns >= toFree);
    for (i = 0; i < toFree; ++i) {
        uintptr_t p = pfns[i];
        size_t idx;
        assert(m->basePfn != 0u && p >= m->basePfn);
        idx = (size_t)(p - m->basePfn);
        assert(idx < 4096u * 64u);
        /* Every freed PFN MUST currently be live (catches any double-free or corrupted PFN!). */
        assert((m->liveMask[idx >> 6] & (UINT64_C(1) << (idx & 63u))) != 0u);
        m->liveMask[idx >> 6] &= ~(UINT64_C(1) << (idx & 63u));
    }
    m->outstandingPfns -= toFree;
    if (m->maxFreePerCall > 0u) m->streakFreed += toFree;
    if (m->outstandingPfns == 0u) m->streakFreed = 0u;
    if (toFree < count) ++m->failedFreeCalls;
    return toFree;
}

static void *MockReserveWin(void *h, size_t bytes)
{
    (void)h;
    return calloc(1, bytes);
}

static void MockReleaseWin(void *h, void *w)
{
    (void)h;
    free(w);
}

static int MockMapWin(void *h, void *w, size_t count, const uintptr_t *pfns)
{
    (void)h;
    (void)w;
    (void)count;
    (void)pfns;
    return 1;
}

static const MarcoAweHostOps MockAweOps = {
    MockEnablePriv, MockAllocPfns, MockFreePfns, MockReserveWin, MockReleaseWin, MockMapWin
};

typedef enum {
    QueueReplyNormal = 0,
    QueueReplySyntheticFwFlagsNonZero,
    QueueReplySyntheticCustomQueue,
    QueueReplyCorruptHostQ0Ack
} MockQueueReplyMode;

typedef struct {
    MarcoUmdfAweStage *stage;
    MarcoQ0Owner *q0;
    uint32_t csr[MarcoUmdfBootWindowBytes / 4u];
    uint32_t prphReadAddr;
    uint32_t prphWriteAddr;
    uint32_t gp2;
    uint64_t nowUs;
    uint32_t pendingIrqs;
    int irqArmed;
    uint16_t rxSlotCursor;
    uint16_t rxCompleteCursor;
    uint8_t coldWorldMcc;
    uint8_t coldWorldSource; /* 0 -> default (8 if coldWorldMcc else 1); e.g. 7 mirrors .36 real AX101 */
    uint16_t coldNonWorldMcc; /* optional non-zero cold MCC override (e.g. 'US' 0x5553) */
    uint8_t allow5GhzIbssAndZeroGeo;
    uint8_t passiveOnlyForUsMcc;
    uint32_t boardNvmChannel6Flags; /* 0 -> default 0x034b; non-zero overrides NVM ch 6 flags */
    MockQueueReplyMode queueMode;
    uint16_t customQueueNum;
    uint16_t customQueueFlags;
    uint16_t customQueueWritePtr;
    uint16_t lastDataTxChannel;
    uint8_t lastDataTxMacDa[6];
} MockRadioIo;

static void DeliverRxPacket(MockRadioIo *io, const uint8_t *pkt, size_t len)
{
    MarcoUmdfAweStage *s = io->stage;
    uint16_t slot = (uint16_t)(io->rxSlotCursor & (MarcoRxBuffers - 1u));
    uint8_t *freeDesc = s->controls[MarcoAweControlFreeRing].cpu +
        (size_t)(io->rxCompleteCursor & (MarcoRxEntries - 1u)) * MarcoRxTransferBytes;
    uint16_t tag = MarcoAx101AliveLe16(freeDesc);
    uint8_t *usedDesc = s->controls[MarcoAweControlUsedRing].cpu +
        (size_t)(io->rxCompleteCursor & (MarcoRxEntries - 1u)) * MarcoRxCompletionBytes;

    assert(len <= MarcoRxBufferBytes && tag != 0);
    memset(s->rx[slot].cpu, 0, MarcoRxBufferBytes);
    memcpy(s->rx[slot].cpu, pkt, len);
    memset(usedDesc, 0, MarcoRxCompletionBytes);
    usedDesc[0] = (uint8_t)len;
    usedDesc[1] = (uint8_t)(len >> 8);
    usedDesc[4] = (uint8_t)tag;
    usedDesc[5] = (uint8_t)(tag >> 8);

    ++io->rxSlotCursor;
    io->rxCompleteCursor = (uint16_t)((io->rxCompleteCursor + 1u) & (MarcoRxEntries - 1u));
    *(uint16_t *)s->controls[MarcoAweControlRxHead].cpu = io->rxCompleteCursor;
    io->pendingIrqs |= MarcoIrqRx;
}

static void HandleDoorbellCommand(MockRadioIo *io, uint32_t val)
{
    uint16_t queue = (uint16_t)(val >> 16);
    uint16_t prod = (uint16_t)(val & 0xffffu);
    if (queue == 0u) {
        unsigned slot = (unsigned)((prod - 1u) % MarcoGen3CommandSlots);
        const uint8_t *tfd = io->stage->controls[MarcoAweControlCommand].cpu + slot * MarcoGen3CommandStride;
        uint16_t tb0Len = MarcoAx101AliveLe16(tfd + 2u);
        uint16_t tb1Len = MarcoAx101AliveLe16(tfd + 12u);
        const uint8_t *data = io->stage->q0Payloads.cpu + slot * MarcoQ0SlotBytes;
        uint8_t wire[MarcoQ0MaxWire];
        uint8_t op, grp, seq;
        uint8_t reply[600];

        assert(tb0Len <= 20u && (size_t)tb0Len + tb1Len <= sizeof(wire));
        memcpy(wire, data, tb0Len);
        if (tb1Len) memcpy(wire + tb0Len, data + MarcoQ0TailOffset, tb1Len);
        op = wire[0];
        grp = wire[1];
        seq = wire[2];

        memset(reply, 0, sizeof(reply));
        if (seq == MarcoInitExtended && op == 3u && grp == 2u) {
            MarcoGen3Le(reply, 4u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
        } else if (seq == MarcoInitNvmComplete && op == 0u && grp == 12u) {
            MarcoGen3Le(reply, 4u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
            memset(reply, 0, 16u);
            MarcoGen3Le(reply, 4u, 4);
            reply[4] = 4u; reply[5] = 0u; reply[6] = 0u; reply[7] = 0x80u;
            DeliverRxPacket(io, reply, 8u);
        } else if (seq == MarcoInitGetNvm && op == 2u && grp == 12u) {
            unsigned i;
            size_t body = 28u + 110u * 4u;
            uint32_t fiveFlags = io->allow5GhzIbssAndZeroGeo ? 0x074bu : 0x0749u;
            MarcoGen3Le(reply, 4u + body, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            MarcoGen3Le(reply + 8u + 4u, 4679u, 2);
            MarcoGen3Le(reply + 8u + 8u, 0x0fu, 4);
            MarcoGen3Le(reply + 8u + 12u, 1u, 4);
            MarcoGen3Le(reply + 8u + 16u, 1u, 4);
            MarcoGen3Le(reply + 8u + 20u, 1u, 4);
            MarcoGen3Le(reply + 8u + 24u, 51u, 4);
            for (i = 0; i < 51u; ++i) {
                uint32_t nvmChFlags = (i < 14u) ? 0x034bu : fiveFlags;
                if (i == 5u && io->boardNvmChannel6Flags != 0u) {
                    nvmChFlags = io->boardNvmChannel6Flags;
                }
                MarcoGen3Le(reply + 8u + 28u + i * 4u, nvmChFlags, 4);
            }
            DeliverRxPacket(io, reply, 8u + body);
        } else if (op == 0xc8u && grp == 1u) {
            unsigned i;
            uint16_t reqMcc = MarcoAx101AliveLe16(wire + 8u);
            uint16_t defaultColdMcc = io->coldNonWorldMcc ? io->coldNonWorldMcc : (io->coldWorldMcc ? 0x3030u : 0x434eu);
            uint16_t mcc = (wire[10] == 0x10u) ? defaultColdMcc : reqMcc;
            uint8_t defaultColdSrc = io->coldWorldSource ? io->coldWorldSource : (io->coldWorldMcc ? 8u : MarcoMccSourceBios);
            uint8_t src = (wire[10] == 0x10u) ? defaultColdSrc : wire[10];
            uint16_t geo = io->allow5GhzIbssAndZeroGeo ? 0u : 1u;
            size_t body = 20u + 51u * 4u;
            MarcoGen3Le(reply, 4u + body, 4);
            reply[4] = op; reply[5] = 0u; reply[6] = seq;
            MarcoGen3Le(reply + 8u, 1u, 4);
            MarcoGen3Le(reply + 12u, mcc, 2);
            MarcoGen3Le(reply + 14u, 0x3bu, 2);
            MarcoGen3Le(reply + 18u, geo, 2);
            reply[20] = src;
            MarcoGen3Le(reply + 24u, 51u, 4);
            for (i = 0; i < 51u; ++i) {
                uint32_t chFlags;
                if (mcc == 0x5553u && io->passiveOnlyForUsMcc) {
                    /* Synthetic CN-locked board profile: 'US' yields passive-only channels. */
                    chFlags = 0x0101u;
                } else if (io->allow5GhzIbssAndZeroGeo) {
                    chFlags = (i < 14u) ? 0x034bu : 0x074bu;
                } else {
                    chFlags = (i < 14u) ? 0x034bu : (i >= 42u ? 0x074bu : 0x0761u);
                }
                MarcoGen3Le(reply + 28u + i * 4u, chFlags, 4);
            }
            DeliverRxPacket(io, reply, 8u + body);
        } else if (grp == 4u && op == 0u) {
            MarcoGen3Le(reply, 0xa0000008u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            MarcoGen3Le(reply + 8u, 43u, 4);
            DeliverRxPacket(io, reply, 12u);
        } else if (grp == 5u && op == 0x17u) {
            /* Pair observed real-hardware packet header (0x2000000C / group=5, op=0x17, seq)
             * with explicitly labeled synthetic SCD_QUEUE_CONFIG_CMD payload cases! */
            MarcoGen3Le(reply, 0x2000000cu, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq; reply[7] = 0u;
            if (io->queueMode == QueueReplySyntheticFwFlagsNonZero) {
                /* Synthetic test input: firmware failure flags != 0 (unsupported bits outside bit 0) */
                MarcoGen3Le(reply + 8u, 0u, 2);
                MarcoGen3Le(reply + 10u, io->customQueueFlags ? io->customQueueFlags : 2u, 2);
                MarcoGen3Le(reply + 12u, 0u, 2);
                MarcoGen3Le(reply + 14u, 0x00aa, 2);
            } else if (io->queueMode == QueueReplySyntheticCustomQueue) {
                /* Synthetic test input: out-of-range or duplicate queue_number */
                MarcoGen3Le(reply + 8u, io->customQueueNum, 2);
                MarcoGen3Le(reply + 10u, io->customQueueFlags, 2);
                MarcoGen3Le(reply + 12u, io->customQueueWritePtr, 2);
                MarcoGen3Le(reply + 14u, 0x1234u, 2);
            } else {
                /* Synthetic test input: valid data queue 5 grant */
                MarcoGen3Le(reply + 8u, 5u, 2);
                MarcoGen3Le(reply + 10u, 0u, 2);
                MarcoGen3Le(reply + 12u, io->customQueueWritePtr, 2);
                MarcoGen3Le(reply + 14u, 0x1234u, 2);
                if (io->queueMode == QueueReplyCorruptHostQ0Ack && io->q0) {
                    /* Corrupt host q0 pending state after doorbell to test HostQ0AckFailed branch. */
                    io->q0->runtimePending = 0;
                }
            }
            DeliverRxPacket(io, reply, 16u);
        } else {
            MarcoGen3Le(reply, 0xa0000004u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
        }
    } else if (queue == 1u || queue == 5u) {
        unsigned slot = (unsigned)((prod - 1u) & (MarcoMgmtRingDepth - 1u));
        const uint8_t *stagedCmd = io->stage->peerCommands.cpu + slot * MarcoPeerCommandStride;
        uint8_t rsp[56];
        if (stagedCmd[32] == 0x08u) {
            memcpy(io->lastDataTxMacDa, stagedCmd + 36u, 6u);
        }
        memset(rsp, 0, sizeof(rsp));
        MarcoGen3Le(rsp, 52u, 4);
        rsp[4] = 0x1cu; rsp[5] = 0u; rsp[6] = 0u; rsp[7] = 0x80u;
        rsp[8] = 1u;
        rsp[8 + 33] = (uint8_t)(2u << 4);
        rsp[8 + 34] = stagedCmd[32];
        MarcoGen3Le(rsp + 8u + 36u, queue, 2);
        rsp[8 + 40] = 1u;
        MarcoGen3Le(rsp + 8u + 44u, prod, 2);
        DeliverRxPacket(io, rsp, sizeof(rsp));
    }
}

static int MockPresent(void *h) { (void)h; return 1; }
static uint32_t MockRead32(void *h, uint32_t off)
{
    MockRadioIo *io = (MockRadioIo *)h;
    if (off == MarcoUmdfCsrPeriphReadData) {
        if (io->prphReadAddr == MarcoUmdfPrphGp2Timer) return io->gp2;
        if (io->prphReadAddr == MarcoUmdfPrphRxStatus) return 1u << 31;
        return 0u;
    }
    return io->csr[off / 4u];
}
static int MockWrite32(void *h, uint32_t off, uint32_t val)
{
    MockRadioIo *io = (MockRadioIo *)h;
    if (off == MarcoUmdfCsrPeriphReadAddr) { io->prphReadAddr = val; return 1; }
    if (off == MarcoUmdfCsrPeriphWriteAddr) { io->prphWriteAddr = val; return 1; }
    if (off == MarcoUmdfCsrPeriphWriteData) {
        if (io->prphWriteAddr == MarcoUmdfPrphCpuRun && val == 1u) {
            io->csr[MarcoUmdfCsrHwCauses / 4u] |= 2u;
            io->pendingIrqs |= MarcoIrqMacReady;
        } else if (io->prphWriteAddr == MarcoUmdfPrphIsr6Doorbell && (val & (1u << 20))) {
            uint8_t pnvm[12] = { 0 };
            MarcoGen3Le(pnvm, 8u, 4);
            pnvm[4] = 0xfeu; pnvm[5] = 12u; pnvm[7] = 0x80u;
            DeliverRxPacket(io, pnvm, sizeof(pnvm));
        }
        return 1;
    }
    if (off == MarcoUmdfCsrReset) {
        if (val & 0x200u) io->csr[off / 4u] = 0x101u;
        else if (val & 0x80u) io->csr[off / 4u] = 0x01u;
        else io->csr[off / 4u] = val;
        return 1;
    }
    if (off == MarcoUmdfCsrGpControl) {
        io->csr[off / 4u] = (val & ~8u) | 0x08000001u;
        return 1;
    }
    if (off == MarcoUmdfCsrRxDoorbell) {
        if (io->rxCompleteCursor == 0u) {
            uint8_t alive[152] = { 0 };
            MarcoGen3Le(alive, 148u, 4);
            alive[4] = 1u; alive[7] = 0x80u;
            MarcoGen3Le(alive + 8u, 0xcafeu, 2);
            MarcoGen3Le(alive + 12u, 89u, 4);
            MarcoGen3Le(alive + 16u, 0x6b44fa0bu, 4);
            MarcoGen3Le(alive + 108u, 25u, 4);
            MarcoGen3Le(alive + 124u, 0x1234u, 4);
            DeliverRxPacket(io, alive, sizeof(alive));
        }
        return 1;
    }
    if (off == MarcoUmdfCsrTxDoorbell) {
        HandleDoorbellCommand(io, val);
        return 1;
    }
    io->csr[off / 4u] = val;
    return 1;
}
static int MockWrite8(void *h, uint32_t off, uint8_t v)
{
    ((uint8_t *)((MockRadioIo *)h)->csr)[off] = v;
    return 1;
}
static uint64_t MockNowUs(void *h) { return ((MockRadioIo *)h)->nowUs; }
static void MockSleepUs(void *h, uint32_t us) { ((MockRadioIo *)h)->nowUs += us; }
static void MockBarrier(void *h) { (void)h; }
static int MockArmIrqs(void *h) { ((MockRadioIo *)h)->irqArmed = 1; return 1; }
static void MockDisarmIrqs(void *h) { ((MockRadioIo *)h)->irqArmed = 0; }
static void MockRearmIrqs(void *h) { (void)h; }
static uint32_t MockWaitIrqs(void *h, uint32_t maxUs)
{
    MockRadioIo *io = (MockRadioIo *)h;
    uint32_t ev = io->pendingIrqs;
    io->pendingIrqs = 0;
    io->nowUs += maxUs > 100u ? 100u : maxUs;
    return ev;
}

static const MarcoUmdfBootIoOps MockIoOps = {
    MockPresent, MockRead32, MockWrite32, MockWrite8,
    MockNowUs, MockSleepUs, MockBarrier,
    MockArmIrqs, MockDisarmIrqs, MockRearmIrqs, MockWaitIrqs
};

/* --- Production Platform Provider Test Double --- */
typedef struct {
    int hasUefiWrdd;
    uint32_t uefiWrddMcc;
    uint8_t uefiWrddRev;
    int uefiWrdsPresent;
    uint8_t uefiWrdsRev;
    int uefiWrdsEnabled;
    size_t uefiWrdsLenOverride;
    int uefiWgdsPresent;
    uint8_t uefiWgdsRev;
    uint8_t uefiWgdsProfiles;
    int uefiSgomPresent;
    uint8_t uefiSgomRev;
    int uefiPpagPresent;
    uint8_t uefiPpagRev;
    uint32_t uefiPpagModes;
    int uefiWtasPresent;
    uint8_t uefiWtasRev;
    uint32_t uefiWtasSelection;
    int uefiSplcPresent;
    uint8_t uefiSplcRev;
    uint32_t uefiSplcLimit;
    int uefiGeneralCfgPresent;
    uint8_t uefiGeneralCfgRev;
    uint32_t uefiGeneralCfgVal;
    int uefiUatsPresent;
    int uefiReducedPowerMode; /* 0=absent, 1=unknownRev, 2=1skuEmptyBody, 3=2sku1Record, 4=0sku1Record, 5=0skuValidEmpty, 6=1skuValidMatch, 7=1skuValidNoMatch, 8=15bTruncated */
    int hasWinGeo;
    uint16_t winGeoHint;
    int foundDsdtLeaf;
    int acpiUnreadableInUmdf;
    int acpiWrdsPresent;
    uint32_t acpiWrdsRev;
    int acpiWrdsEnabled;
    size_t acpiWrdsFieldsOverride;
    int acpiEwrdPresent;
    uint32_t acpiEwrdRev;
    uint32_t acpiEwrdEnabled;
    int acpiWgdsPresent;
    uint32_t acpiWgdsRev;
    uint32_t acpiWgdsNumProfiles;
    int acpiPpagPresent;
    uint32_t acpiPpagRev;
    uint32_t acpiPpagMode;
    int acpiWtasPresent;
    uint32_t acpiWtasRev;
    uint32_t acpiWtasSelection;
    int acpiSplcPresent;
    uint32_t acpiSplcDomain;
    uint32_t acpiSplcRev;
    uint32_t acpiSplcLimit;
    uint16_t acpiSplcLimitDataLenOverride;
    int acpiEckvPresent;
    uint32_t acpiEckvRev;
    uint32_t acpiEckvVal;
    int hasAcpiWrdd;
    uint32_t acpiWrddDomain;
    uint32_t acpiWrddRev;
    uint32_t acpiWrddMcc;
    int acpiDsmPresent;
    uint32_t acpiDsmFunc0Mask;
    int acpiDsmFunc0ReturnInt;
    uint8_t acpiDsmFunc0RawBuf[16];
    uint16_t acpiDsmFunc0RawLen;
    uint32_t acpiDsmFuncValues[16];
    uint8_t acpiDsmFunc1RawBuf[16];
    uint16_t acpiDsmFunc1RawLen;
    int acpiDsmFunc1UseRawBuf;
    int acpiDsmUnreadableSubfunc;
    int acpiDsmErrorSubfunc;
} MockPlatformDouble;

static size_t BuildAcpiWifiPkgV1N(uint8_t *out, size_t cap, uint32_t rev,
    uint32_t domain, size_t fieldCount, uint32_t field0, uint32_t field1)
{
    size_t subElems = 1u + fieldCount;
    size_t subDataLen = subElems * 8u;
    size_t totalLen = 12u + 8u + 4u + subDataLen;
    size_t i;
    assert(totalLen <= cap && subDataLen <= 0xffffu);
    memset(out, 0, totalLen);
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4); /* WDK 'BoeA' (0x426F6541) */
    MarcoGen3Le(out + 4u, (uint32_t)totalLen, 4);
    MarcoGen3Le(out + 8u, 2u, 4); /* rev + subpackage */
    MarcoGen3Le(out + 12u, 0u, 2); /* INTEGER */
    MarcoGen3Le(out + 14u, 4u, 2);
    MarcoGen3Le(out + 16u, rev, 4);
    MarcoGen3Le(out + 20u, 3u, 2); /* PACKAGE */
    MarcoGen3Le(out + 22u, (uint32_t)subDataLen, 2);
    MarcoGen3Le(out + 24u, 0u, 2);
    MarcoGen3Le(out + 26u, 4u, 2);
    MarcoGen3Le(out + 28u, domain, 4);
    for (i = 0; i < fieldCount; ++i) {
        size_t off = 32u + i * 8u;
        uint32_t val = (i == 0u) ? field0 : ((i == 1u) ? field1 : 0u);
        MarcoGen3Le(out + off, 0u, 2);
        MarcoGen3Le(out + off + 2u, 4u, 2);
        MarcoGen3Le(out + off + 4u, val, 4);
    }
    return totalLen;
}

static size_t BuildAcpiDuplicateWifiPkgV1(uint8_t *out, size_t cap, uint32_t rev,
    uint32_t field0A, uint32_t field0B)
{
    size_t totalLen = 12u + 8u + (4u + 16u) + (4u + 16u);
    assert(totalLen <= cap);
    memset(out, 0, totalLen);
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4);
    MarcoGen3Le(out + 4u, (uint32_t)totalLen, 4);
    MarcoGen3Le(out + 8u, 3u, 4);
    MarcoGen3Le(out + 12u, 0u, 2); MarcoGen3Le(out + 14u, 4u, 2); MarcoGen3Le(out + 16u, rev, 4);
    /* Subpackage 1: domain 0x07 */
    MarcoGen3Le(out + 20u, 3u, 2); MarcoGen3Le(out + 22u, 16u, 2);
    MarcoGen3Le(out + 24u, 0u, 2); MarcoGen3Le(out + 26u, 4u, 2); MarcoGen3Le(out + 28u, 7u, 4);
    MarcoGen3Le(out + 32u, 0u, 2); MarcoGen3Le(out + 34u, 4u, 2); MarcoGen3Le(out + 36u, field0A, 4);
    /* Subpackage 2: duplicate domain 0x07 */
    MarcoGen3Le(out + 40u, 3u, 2); MarcoGen3Le(out + 42u, 16u, 2);
    MarcoGen3Le(out + 44u, 0u, 2); MarcoGen3Le(out + 46u, 4u, 2); MarcoGen3Le(out + 48u, 7u, 4);
    MarcoGen3Le(out + 52u, 0u, 2); MarcoGen3Le(out + 54u, 4u, 2); MarcoGen3Le(out + 56u, field0B, 4);
    return totalLen;
}

static size_t BuildAcpiDsmIntV1(uint8_t *out, size_t cap, uint32_t value)
{
    assert(cap >= 20u);
    memset(out, 0, 20u);
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4);
    MarcoGen3Le(out + 4u, 20u, 4);
    MarcoGen3Le(out + 8u, 1u, 4);
    MarcoGen3Le(out + 12u, 0u, 2); /* INTEGER */
    MarcoGen3Le(out + 14u, 4u, 2);
    MarcoGen3Le(out + 16u, value, 4);
    return 20u;
}

static size_t BuildAcpiDsmBufV1(uint8_t *out, size_t cap, const uint8_t *bytes, uint16_t byteLen)
{
    size_t span = byteLen < 4u ? 4u : (size_t)byteLen;
    size_t total = 16u + span;
    assert(cap >= total);
    memset(out, 0, total);
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4);
    MarcoGen3Le(out + 4u, (uint32_t)total, 4);
    MarcoGen3Le(out + 8u, 1u, 4);
    MarcoGen3Le(out + 12u, 2u, 2); /* BUFFER */
    MarcoGen3Le(out + 14u, byteLen, 2);
    if (byteLen > 0u && bytes) memcpy(out + 16u, bytes, byteLen);
    return total;
}

static void InitClearRealBoardDouble(MockPlatformDouble *d, uint32_t mcc, int useUefiWrdd, int useAcpiWrdd)
{
    memset(d, 0, sizeof(*d));
    d->foundDsdtLeaf = 1;
    if (useUefiWrdd) {
        d->hasUefiWrdd = 1;
        d->uefiWrddMcc = mcc;
        d->uefiWrddRev = 0u;
    }
    /* Match Colorful BATTLE-AX B760M-GHA WIFI D5 _SB_.PC00.CNVW method revisions & structures */
    d->acpiWrdsPresent = 1; d->acpiWrdsRev = 2u; d->acpiWrdsEnabled = 0;
    d->acpiEwrdPresent = 1; d->acpiEwrdRev = 2u; d->acpiEwrdEnabled = 0u;
    d->acpiWgdsPresent = 1; d->acpiWgdsRev = 3u; d->acpiWgdsNumProfiles = 3u;
    d->acpiPpagPresent = 1; d->acpiPpagRev = 1u; d->acpiPpagMode = 0u;
    d->acpiWtasPresent = 1; d->acpiWtasRev = 1u; d->acpiWtasSelection = 0u;
    d->acpiSplcPresent = 1; d->acpiSplcDomain = 0x80000000u; d->acpiSplcRev = 0u; d->acpiSplcLimit = 0x80000000u;
    d->acpiEckvPresent = 1; d->acpiEckvRev = 0u; d->acpiEckvVal = 0u;
    if (useAcpiWrdd) {
        d->hasAcpiWrdd = 1;
        d->acpiWrddDomain = MarcoAcpiWifiDomain;
        d->acpiWrddRev = 0u;
        d->acpiWrddMcc = mcc;
    }
    d->acpiDsmPresent = 1;
    d->acpiDsmFunc0Mask = 0x1fffu; /* Real board EFUN when WGAS==1: functions 0..12 */
}

static MarcoUefiVarResult DoubleReadUefiVar(void *rawCtx, const char *varName,
    uint8_t *buf, size_t cap, size_t *outLen, int32_t *outError)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    *outLen = 0;
    *outError = 0;
    assert(cap >= 256u);
    if (!strcmp(varName, "UefiCnvWlanReducedPower") && d->uefiReducedPowerMode != 0) {
        const uint32_t matchSku = 0x000fe501u;
        const uint32_t otherSku = 0x11223344u;
        if (d->uefiReducedPowerMode == 1) {
            memset(buf, 0, 14u);
            buf[0] = 2u; /* unknown revision */
            *outLen = 14u;
        } else if (d->uefiReducedPowerMode == 2) {
            /* 1 SKU declared, empty 14 B body */
            memset(buf, 0, 14u);
            buf[0] = 1u; MarcoGen3Le(buf + 1u, 14u, 4); buf[5] = 1u;
            *outLen = 14u;
        } else if (d->uefiReducedPowerMode == 3) {
            /* 2 SKUs declared, only 1 complete SKU record (34 B) */
            memset(buf, 0, 34u);
            buf[0] = 1u; MarcoGen3Le(buf + 1u, 34u, 4); buf[5] = 2u;
            MarcoGen3Le(buf + 14u, 64u, 4); MarcoGen3Le(buf + 18u, 12u, 4); MarcoGen3Le(buf + 22u, otherSku, 4);
            *outLen = 34u;
        } else if (d->uefiReducedPowerMode == 4) {
            /* 0 SKUs declared, but 1 matching SKU record present (34 B) */
            memset(buf, 0, 34u);
            buf[0] = 1u; MarcoGen3Le(buf + 1u, 34u, 4); buf[5] = 0u;
            MarcoGen3Le(buf + 14u, 64u, 4); MarcoGen3Le(buf + 18u, 12u, 4); MarcoGen3Le(buf + 22u, matchSku, 4);
            *outLen = 34u;
        } else if (d->uefiReducedPowerMode == 5) {
            /* Valid 0 SKUs empty package (14 B) */
            memset(buf, 0, 14u);
            buf[0] = 1u; MarcoGen3Le(buf + 1u, 14u, 4); buf[5] = 0u;
            *outLen = 14u;
        } else if (d->uefiReducedPowerMode == 6 || d->uefiReducedPowerMode == 7) {
            /* Valid 1 SKU (34 B): mode 6 = matching HR1 SKU, mode 7 = non-matching laptop SKU */
            memset(buf, 0, 34u);
            buf[0] = 1u; MarcoGen3Le(buf + 1u, 34u, 4); buf[5] = 1u;
            MarcoGen3Le(buf + 14u, 64u, 4); MarcoGen3Le(buf + 18u, 12u, 4);
            MarcoGen3Le(buf + 22u, d->uefiReducedPowerMode == 6 ? matchSku : otherSku, 4);
            *outLen = 34u;
        } else if (d->uefiReducedPowerMode == 8) {
            /* 15-byte truncated TLV header */
            memset(buf, 0, 15u);
            buf[0] = 0u; buf[5] = 1u;
            *outLen = 15u;
        }
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanWRDD") && d->hasUefiWrdd) {
        memset(buf, 0, 5u);
        buf[0] = d->uefiWrddRev;
        MarcoGen3Le(buf + 1u, d->uefiWrddMcc, 4);
        *outLen = 5u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanWRDS") && d->uefiWrdsPresent) {
        size_t n = d->uefiWrdsLenOverride ? d->uefiWrdsLenOverride : 49u;
        memset(buf, 0, n);
        buf[0] = d->uefiWrdsRev ? d->uefiWrdsRev : 2u;
        if (n >= 5u) MarcoGen3Le(buf + 1u, d->uefiWrdsEnabled ? 1u : 0u, 4);
        *outLen = n;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanWGDS") && d->uefiWgdsPresent) {
        uint8_t np = d->uefiWgdsProfiles ? d->uefiWgdsProfiles : 3u;
        size_t n = 2u + (size_t)np * 9u;
        memset(buf, 0, n);
        buf[0] = d->uefiWgdsRev;
        buf[1] = np;
        *outLen = n;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanSarGeoOffsetMapping") && d->uefiSgomPresent) {
        memset(buf, 0, 65u);
        buf[0] = d->uefiSgomRev;
        *outLen = 65u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanPPAG") && d->uefiPpagPresent) {
        size_t n = (d->uefiPpagRev >= 4u) ? 29u : 27u;
        memset(buf, 0, n);
        buf[0] = d->uefiPpagRev;
        MarcoGen3Le(buf + 1u, d->uefiPpagModes, 4);
        *outLen = n;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanWTAS") && d->uefiWtasPresent) {
        memset(buf, 0, 22u);
        buf[0] = d->uefiWtasRev;
        MarcoGen3Le(buf + 1u, d->uefiWtasSelection, 4);
        buf[5] = 0u;
        *outLen = 22u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanSPLC") && d->uefiSplcPresent) {
        memset(buf, 0, 9u);
        buf[0] = d->uefiSplcRev;
        MarcoGen3Le(buf + 1u, d->uefiSplcLimit, 4);
        *outLen = 9u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "UefiCnvWlanGeneralCfg") && d->uefiGeneralCfgPresent) {
        memset(buf, 0, 9u);
        buf[0] = d->uefiGeneralCfgRev;
        MarcoGen3Le(buf + 1u, d->uefiGeneralCfgVal, 4);
        *outLen = 9u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "CnvUefiWlanUATS") && d->uefiUatsPresent) {
        memset(buf, 0, 8u);
        buf[0] = 0u;
        *outLen = 8u;
        return MarcoUefiVarPresent;
    }
    return MarcoUefiVarAbsent;
}

static int DoubleReadWindowsGeo(void *rawCtx, uint16_t *outGeoHint)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    if (!d->hasWinGeo) return 0;
    *outGeoHint = d->winGeoHint;
    return 1;
}

static int32_t DoubleVerifyDeviceAcpiNode(void *rawCtx, int *outFoundDsdtLeaf)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    *outFoundDsdtLeaf = d->foundDsdtLeaf;
    return d->foundDsdtLeaf ? 0 : MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
}

static MarcoAcpiEvalResult DoubleEvalDeviceAcpiMethod(void *rawCtx, const char *method,
    uint8_t *buf, size_t cap, size_t *outLen)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    *outLen = 0;
    assert(cap >= 2048u);
    if (d->acpiUnreadableInUmdf) return MarcoAcpiEvalUnreadableInUmdf;
    if (!strcmp(method, "WRDS") && d->acpiWrdsPresent) {
        size_t nFields = d->acpiWrdsFieldsOverride ? d->acpiWrdsFieldsOverride :
            (d->acpiWrdsRev == 0u ? 11u : (d->acpiWrdsRev == 1u ? 23u : 45u));
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiWrdsRev, MarcoAcpiWifiDomain,
            nFields, d->acpiWrdsEnabled ? 1u : 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "EWRD") && d->acpiEwrdPresent) {
        size_t nFields = (d->acpiEwrdRev == 0u ? 32u : (d->acpiEwrdRev == 1u ? 68u : 134u));
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiEwrdRev, MarcoAcpiWifiDomain,
            nFields, d->acpiEwrdEnabled, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WGDS") && d->acpiWgdsPresent) {
        size_t nFields = (d->acpiWgdsRev == 0u ? 18u : (d->acpiWgdsRev == 1u ? 27u :
            (d->acpiWgdsRev == 2u ? 45u : 73u)));
        uint32_t np = d->acpiWgdsNumProfiles ? d->acpiWgdsNumProfiles : 3u;
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiWgdsRev, MarcoAcpiWifiDomain,
            nFields, np, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "PPAG") && d->acpiPpagPresent) {
        size_t nFields = (d->acpiPpagRev == 0u ? 11u : 23u);
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiPpagRev, MarcoAcpiWifiDomain,
            nFields, d->acpiPpagMode, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WTAS") && d->acpiWtasPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiWtasRev, MarcoAcpiWifiDomain,
            18u, d->acpiWtasSelection, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "SPLC") && d->acpiSplcPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiSplcRev, d->acpiSplcDomain,
            2u, d->acpiSplcLimit, 1000u);
        if (d->acpiSplcLimitDataLenOverride != 0u) {
            /* Mutate only DataLength of field0 (offset 34) while keeping the 4-byte payload intact. */
            MarcoGen3Le(buf + 34u, d->acpiSplcLimitDataLenOverride, 2);
        }
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "ECKV") && d->acpiEckvPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiEckvRev, MarcoAcpiWifiDomain,
            1u, d->acpiEckvVal, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WRDD") && d->hasAcpiWrdd) {
        uint32_t dom = d->acpiWrddDomain ? d->acpiWrddDomain : MarcoAcpiWifiDomain;
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiWrddRev, dom, 1u, d->acpiWrddMcc, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "_DSM") && d->acpiDsmPresent) {
        uint8_t maskBytes[4];
        MarcoGen3Le(maskBytes, d->acpiDsmFunc0Mask, 4);
        *outLen = BuildAcpiDsmBufV1(buf, cap, maskBytes, 2u);
        return MarcoAcpiEvalPresent;
    }
    return MarcoAcpiEvalAbsent;
}

static MarcoAcpiEvalResult DoubleEvalDeviceAcpiDsm(void *rawCtx, uint32_t rev, uint32_t func,
    uint8_t *buf, size_t cap, size_t *outLen)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    (void)rev;
    *outLen = 0;
    assert(cap >= 64u);
    if (d->acpiUnreadableInUmdf) return MarcoAcpiEvalUnreadableInUmdf;
    if (!d->acpiDsmPresent) return MarcoAcpiEvalAbsent;
    if (func == 0u) {
        if (d->acpiDsmFunc0ReturnInt) {
            *outLen = BuildAcpiDsmIntV1(buf, cap, d->acpiDsmFunc0Mask);
        } else if (d->acpiDsmFunc0RawLen > 0u) {
            *outLen = BuildAcpiDsmBufV1(buf, cap, d->acpiDsmFunc0RawBuf, d->acpiDsmFunc0RawLen);
        } else {
            uint8_t maskBytes[4];
            MarcoGen3Le(maskBytes, d->acpiDsmFunc0Mask, 4);
            *outLen = BuildAcpiDsmBufV1(buf, cap, maskBytes, 4u);
        }
        return MarcoAcpiEvalPresent;
    }
    if (d->acpiDsmUnreadableSubfunc) return MarcoAcpiEvalUnreadableInUmdf;
    if (d->acpiDsmErrorSubfunc) return MarcoAcpiEvalError;
    if (func == 1u && d->acpiDsmFunc1UseRawBuf) {
        *outLen = BuildAcpiDsmBufV1(buf, cap, d->acpiDsmFunc1RawBuf, d->acpiDsmFunc1RawLen);
        return MarcoAcpiEvalPresent;
    }
    if (func < 16u) {
        *outLen = BuildAcpiDsmIntV1(buf, cap, d->acpiDsmFuncValues[func]);
        return MarcoAcpiEvalPresent;
    }
    return MarcoAcpiEvalAbsent;
}

static const MarcoUmdfPlatformProviderOps MockPlatformOps = {
    DoubleReadUefiVar,
    DoubleReadWindowsGeo,
    DoubleVerifyDeviceAcpiNode,
    DoubleEvalDeviceAcpiMethod,
    DoubleEvalDeviceAcpiDsm
};

static const MarcoUmdfPlatformProviderOps MockPlatformOpsNoDsmCallback = {
    DoubleReadUefiVar,
    DoubleReadWindowsGeo,
    DoubleVerifyDeviceAcpiNode,
    DoubleEvalDeviceAcpiMethod,
    NULL
};

static void ResetMockIo(MockRadioIo *io, MarcoUmdfRadioEngine *engine)
{
    memset(io, 0, sizeof(*io));
    io->stage = &engine->stage;
    io->q0 = &engine->q0;
    io->nowUs = 100000u;
    io->gp2 = 50000u;
    io->coldWorldMcc = 1;
    io->csr[MarcoUmdfCsrHwRev / 4u] = 0x430u;
    io->csr[MarcoUmdfCsrRfId / 4u] = 0x0010c000u;
    io->csr[MarcoUmdfCsrGpControl / 4u] = 0x08000001u;
    io->csr[MarcoStrapMac0 / 4u] = 0x08112233u;
    io->csr[MarcoStrapMac1 / 4u] = 0x00004455u;
}

static void StepRuntimeTicks(MockRadioIo *io, MarcoUmdfRadioEngine *engine, unsigned maxSteps)
{
    unsigned s;
    for (s = 0; s < maxSteps; ++s) {
        uint32_t ev = io->pendingIrqs;
        io->pendingIrqs = 0;
        io->nowUs += 500u;
        io->gp2 += 500u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    }
}

static void DrainPendingRadioIrqs(MockRadioIo *io, MarcoUmdfRadioEngine *engine)
{
    unsigned guard = 0;
    while (io->pendingIrqs != 0u && guard++ < 8u) {
        uint32_t ev = io->pendingIrqs;
        io->pendingIrqs = 0;
        io->nowUs += 100u;
        io->gp2 += 100u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    }
    assert(io->pendingIrqs == 0u);
}

static void AssertPassiveZeroTx(MockRadioAweHost *aweHost, MockRadioIo *io,
    MarcoUmdfRadioEngine *engine, MarcoUmdfDiscoveryLease *lease,
    const MarcoUmdfPlatformSnapshot *plat, const uint8_t *fw,
    const MarcoAx101FirmwareLayout *layout, uintptr_t *batchBuf, uint64_t *bitmap,
    uint64_t gen, uint32_t expectedSetupReason, uint8_t expectedChannel)
{
    MarcoUmdfAliveStage st = 0;
    uint64_t ep = 0;
    assert(MarcoUmdfBootAndStartRadio(aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        plat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, gen, engine, &st) == 0);
    StepRuntimeTicks(io, engine, 10u);
    assert(MarcoUmdfLeaseOpenFile(lease, &ep));
    assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)(0x2100u + gen), ep, io->nowUs * 10u) == 0);
    StepRuntimeTicks(io, engine, 6u);
    assert(engine->runtime.phase == MarcoUmdfRtPhy);
    assert(engine->runtime.allowedSocial20 == 0u);
    assert(engine->runtime.discoverySubmitted == 0u);
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed, 6u));
    assert(MarcoAwdlPhyChannelBit(engine->policy.receive.allowed, 6u));
    if (expectedSetupReason != 0u) {
        assert(engine->runtime.setupReason == expectedSetupReason);
    }
    if (expectedChannel != 0u) {
        assert(engine->runtime.channel == expectedChannel);
    }
    MarcoUmdfLeaseCloseFile(lease, (uintptr_t)(0x2100u + gen));
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(engine->stage.mappedPages == 0u && engine->diag.unreleasedAwePages == 0u);
}

static void TestPlatformParsers(void)
{
    uint8_t *pkg = (uint8_t *)malloc(2048u);
    uint8_t dsmBuf[64] = { 0 };
    uint8_t uefiBuf[256] = { 0 };
    int wrdsEn = 0, wrdsDis = 0, foundDom = 0;
    uint16_t biosMcc = 0;
    uint32_t rev = 0;
    size_t n = 0, totalFields = 0, outLen = 0;
    uint8_t outBytes[8];
    uint64_t outInt = 0;
    MarcoPlatformSourceDisposition disp = MarcoPlatDispNotInvoked;
    assert(pkg != NULL);

    /* 1. Positive ACPI real-board structures (rev & exact field counts) */
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 45u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WRDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(!wrdsEn && wrdsDis && rev == 2u && foundDom == 1 && totalFields == 45u && disp == MarcoPlatDispValidClear);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 134u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("EWRD", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(disp == MarcoPlatDispValidClear && totalFields == 134u);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 3u, 7u, 73u, 3u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WGDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(disp == MarcoPlatDispValidClear && totalFields == 73u);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 23u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("PPAG", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(disp == MarcoPlatDispValidClear);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 18u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WTAS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(disp == MarcoPlatDispValidClear);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 2u, 0u, 1000u);
    assert(MarcoAcpiCheckTableOutputEx("SPLC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(disp == MarcoPlatDispValidClear);

    /* Non-Wi-Fi domain (0x80000000 or 0x12) -> AbsentWifiDomain */
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 0x80000000u, 2u, 0x80000000u, 0x80000000u);
    assert(MarcoAcpiCheckTableOutputEx("SPLC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(foundDom == 0 && disp == MarcoPlatDispAbsentWifiDomain);

    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 4u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WPFC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 1u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("ECKV", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 1u, 0x434eu, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WRDD", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
    assert(biosMcc == 0x434eu && disp == MarcoPlatDispValidMcc);

    /* 2. Negative ACPI: unknown revisions MUST fail closed (NEVER return 0) */
    {
        static const struct { const char *m; uint32_t badRev; size_t fields; } badAcpiRevs[] = {
            { "WRDS", 3u, 45u }, { "EWRD", 3u, 134u }, { "WGDS", 4u, 73u },
            { "PPAG", 4u, 25u }, { "WTAS", 2u, 18u }, { "WRDD", 1u, 1u },
            { "SPLC", 1u, 2u },  { "WPFC", 1u, 4u },  { "ECKV", 1u, 1u }
        };
        size_t i;
        for (i = 0; i < sizeof(badAcpiRevs) / sizeof(badAcpiRevs[0]); ++i) {
            n = BuildAcpiWifiPkgV1N(pkg, 2048u, badAcpiRevs[i].badRev, 7u, badAcpiRevs[i].fields, 0u, 0u);
            assert(MarcoAcpiCheckTableOutputEx(badAcpiRevs[i].m, pkg, n, &wrdsEn, &wrdsDis,
                &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED);
            assert(disp == MarcoPlatDispUnsupportedFormat);
        }
    }

    /* 3. Negative ACPI: empty Wi-Fi domain, truncated/short counts, duplicate 0x07 subpackages */
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 0u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WRDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 10u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WRDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 100u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("EWRD", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 3u, 7u, 28u, 8u, 0u); /* SDGN=8 needs 73 fields */
    assert(MarcoAcpiCheckTableOutputEx("WGDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 3u, 7u, 73u, 2u, 0u); /* SDGN=2 < 3 */
    assert(MarcoAcpiCheckTableOutputEx("WGDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 12u, 0u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("PPAG", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 18u, 0u, 17u); /* WTAS bl_size=17 > 16 */
    assert(MarcoAcpiCheckTableOutputEx("WTAS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 1u, 0u, 0u); /* SPLC short */
    assert(MarcoAcpiCheckTableOutputEx("SPLC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 2u, 0x434eu, 0u); /* WRDD extra field */
    assert(MarcoAcpiCheckTableOutputEx("WRDD", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    n = BuildAcpiDuplicateWifiPkgV1(pkg, 2048u, 0u, 0x434eu, 0x5553u);
    assert(MarcoAcpiCheckTableOutputEx("WRDD", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);

    /* P1-2: Multi-domain WRDD: valid foreign domain + Wi-Fi CN succeeds; ANY non-4B INTEGER in a foreign domain fails closed! */
    {
        uint8_t multi[96];
        uint16_t badLens[] = { 1u, 2u, 8u };
        size_t li;
        /* Positive: valid 4B foreign domain (6) + valid Wi-Fi CN */
        memset(multi, 0, sizeof(multi));
        MarcoGen3Le(multi, 0x426f6541u, 4); MarcoGen3Le(multi + 4u, 60u, 4); MarcoGen3Le(multi + 8u, 3u, 4);
        MarcoGen3Le(multi + 12u, 0u, 2); MarcoGen3Le(multi + 14u, 4u, 2); MarcoGen3Le(multi + 16u, 0u, 4);
        MarcoGen3Le(multi + 20u, 3u, 2); MarcoGen3Le(multi + 22u, 16u, 2);
        MarcoGen3Le(multi + 24u, 0u, 2); MarcoGen3Le(multi + 26u, 4u, 2); MarcoGen3Le(multi + 28u, 6u, 4);
        MarcoGen3Le(multi + 32u, 0u, 2); MarcoGen3Le(multi + 34u, 4u, 2); MarcoGen3Le(multi + 36u, 0x1234u, 4);
        MarcoGen3Le(multi + 40u, 3u, 2); MarcoGen3Le(multi + 42u, 16u, 2);
        MarcoGen3Le(multi + 44u, 0u, 2); MarcoGen3Le(multi + 46u, 4u, 2); MarcoGen3Le(multi + 48u, 7u, 4);
        MarcoGen3Le(multi + 52u, 0u, 2); MarcoGen3Le(multi + 54u, 4u, 2); MarcoGen3Le(multi + 56u, 0x434eu, 4);
        biosMcc = 0u; disp = MarcoPlatDispNotInvoked;
        assert(MarcoAcpiCheckTableOutputEx("WRDD", multi, 60u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == 0);
        assert(biosMcc == 0x434eu && disp == MarcoPlatDispValidMcc && foundDom == 1);

        /* Negative: non-Wi-Fi domain with bad INTEGER DataLength (1, 2, 8) + Wi-Fi CN MUST fail closed! */
        for (li = 0; li < sizeof(badLens) / sizeof(badLens[0]); ++li) {
            size_t span = badLens[li] < 4u ? 4u : (size_t)badLens[li];
            size_t sub1Len = 8u + 4u + span;
            size_t tot = 12u + 8u + (4u + sub1Len) + 20u;
            uint8_t *q = multi;
            memset(multi, 0, sizeof(multi));
            MarcoGen3Le(q, 0x426f6541u, 4); MarcoGen3Le(q + 4u, (uint32_t)tot, 4); MarcoGen3Le(q + 8u, 3u, 4); q += 12u;
            MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 0u, 4); q += 8u;
            MarcoGen3Le(q, 3u, 2); MarcoGen3Le(q + 2u, (uint16_t)sub1Len, 2); q += 4u;
            MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 6u, 4); q += 8u;
            MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, badLens[li], 2); MarcoGen3Le(q + 4u, 0x1234u, 4); q += 4u + span;
            MarcoGen3Le(q, 3u, 2); MarcoGen3Le(q + 2u, 16u, 2); q += 4u;
            MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 7u, 4); q += 8u;
            MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 0x434eu, 4);
            biosMcc = 0u; disp = MarcoPlatDispNotInvoked;
            assert(MarcoAcpiCheckTableOutputEx("WRDD", multi, tot, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
            assert(disp == MarcoPlatDispEvalError && biosMcc == 0u);
        }

        /* R3 P2: Depth-bounded recursive validation for nested PACKAGE inside non-Wi-Fi WRDD subpackages */
        {
            static const struct { unsigned depth; uint16_t intLen; int32_t expSt; MarcoPlatformSourceDisposition expDisp; uint16_t expMcc; } nestCases[] = {
                { 1u, 4u, 0,                                  MarcoPlatDispValidMcc,  0x434eu },
                { 2u, 4u, 0,                                  MarcoPlatDispValidMcc,  0x434eu },
                { 1u, 1u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR, MarcoPlatDispEvalError, 0u      },
                { 1u, 8u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR, MarcoPlatDispEvalError, 0u      },
                { 2u, 1u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR, MarcoPlatDispEvalError, 0u      },
                { 9u, 4u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR, MarcoPlatDispEvalError, 0u      }
            };
            size_t ni;
            for (ni = 0; ni < sizeof(nestCases) / sizeof(nestCases[0]); ++ni) {
                uint8_t inner[256], nbuf[320];
                size_t span = nestCases[ni].intLen < 4u ? 4u : (size_t)nestCases[ni].intLen;
                size_t curLen = 4u + span;
                unsigned d;
                uint8_t *q;
                memset(inner, 0, sizeof(inner));
                MarcoGen3Le(inner, 0u, 2); MarcoGen3Le(inner + 2u, nestCases[ni].intLen, 2); MarcoGen3Le(inner + 4u, 0x1234u, 4);
                for (d = 0; d < nestCases[ni].depth; ++d) {
                    uint8_t w[256];
                    memset(w, 0, sizeof(w));
                    MarcoGen3Le(w, 3u, 2); MarcoGen3Le(w + 2u, (uint32_t)curLen, 2);
                    memcpy(w + 4u, inner, curLen);
                    curLen += 4u;
                    memcpy(inner, w, curLen);
                }
                {
                    size_t sub1Len = 8u + curLen;
                    size_t tot = 12u + 8u + (4u + sub1Len) + 20u;
                    memset(nbuf, 0, sizeof(nbuf));
                    q = nbuf;
                    MarcoGen3Le(q, 0x426f6541u, 4); MarcoGen3Le(q + 4u, (uint32_t)tot, 4); MarcoGen3Le(q + 8u, 3u, 4); q += 12u;
                    MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 0u, 4); q += 8u;
                    MarcoGen3Le(q, 3u, 2); MarcoGen3Le(q + 2u, (uint32_t)sub1Len, 2); q += 4u;
                    MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 6u, 4); q += 8u;
                    memcpy(q, inner, curLen); q += curLen;
                    MarcoGen3Le(q, 3u, 2); MarcoGen3Le(q + 2u, 16u, 2); q += 4u;
                    MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 7u, 4); q += 8u;
                    MarcoGen3Le(q, 0u, 2); MarcoGen3Le(q + 2u, 4u, 2); MarcoGen3Le(q + 4u, 0x434eu, 4);
                    biosMcc = 0u; disp = MarcoPlatDispNotInvoked;
                    assert(MarcoAcpiCheckTableOutputEx("WRDD", nbuf, tot, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == nestCases[ni].expSt);
                    assert(disp == nestCases[ni].expDisp && biosMcc == nestCases[ni].expMcc);
                }
            }
        }
    }

    /* 4. Negative ACPI: active restrictions & WGDS without verified-disabled WRDS */
    wrdsEn = 0; wrdsDis = 0;
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 3u, 7u, 73u, 3u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WGDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED);
    assert(disp == MarcoPlatDispValidRestricted);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 2u, 7u, 45u, 1u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WRDS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && wrdsEn);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 2u, 1000u, 1000u);
    assert(MarcoAcpiCheckTableOutputEx("SPLC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 23u, 1u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("PPAG", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 1u, 7u, 18u, 1u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("WTAS", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 4u, 0u, 1u);
    assert(MarcoAcpiCheckTableOutputEx("WPFC", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);
    n = BuildAcpiWifiPkgV1N(pkg, 2048u, 0u, 7u, 1u, 1u, 0u);
    assert(MarcoAcpiCheckTableOutputEx("ECKV", pkg, n, &wrdsEn, &wrdsDis, &biosMcc, &rev, &foundDom, &totalFields, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);

    /* 5. _DSM output parsing: valid buffer, valid int, empty buffer rejected */
    {
        const uint8_t mask1fff[2] = { 0xffu, 0x1fu };
        n = BuildAcpiDsmBufV1(dsmBuf, sizeof(dsmBuf), mask1fff, 2u);
        assert(MarcoAcpiParseDsmBufferOrIntV1(dsmBuf, n, outBytes, sizeof(outBytes), &outLen, &outInt));
        assert(outLen == 2u && outInt == 0x1fffu);
        n = BuildAcpiDsmIntV1(dsmBuf, sizeof(dsmBuf), 0u);
        assert(MarcoAcpiParseDsmBufferOrIntV1(dsmBuf, n, outBytes, sizeof(outBytes), &outLen, &outInt) && outInt == 0u);
        n = BuildAcpiDsmBufV1(dsmBuf, sizeof(dsmBuf), NULL, 0u);
        assert(!MarcoAcpiParseDsmBufferOrIntV1(dsmBuf, n, outBytes, sizeof(outBytes), &outLen, &outInt));
    }

    /* 6. Positive & negative UEFI regulatory payloads (real struct revisions & byte sizes) */
    wrdsEn = 0; wrdsDis = 0;
    memset(uefiBuf, 0, sizeof(uefiBuf));
    uefiBuf[0] = 0u; MarcoGen3Le(uefiBuf + 1u, 0x434eu, 4);
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDD", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && biosMcc == 0x434eu && disp == MarcoPlatDispValidMcc);
    uefiBuf[0] = 0u; MarcoGen3Le(uefiBuf + 1u, 0x5553u, 4);
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDD", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && biosMcc == 0x5553u && disp == MarcoPlatDispValidUntrustedMcc);
    uefiBuf[0] = 0u; MarcoGen3Le(uefiBuf + 1u, 0x4150u, 4);
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDD", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && biosMcc == 0x4150u && disp == MarcoPlatDispUnsupportedFormat);
    uefiBuf[0] = 0u; MarcoGen3Le(uefiBuf + 1u, 0x4555u, 4);
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDD", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && biosMcc == 0x4555u && disp == MarcoPlatDispUnsupportedFormat);
    uefiBuf[0] = 0u; MarcoGen3Le(uefiBuf + 1u, 0x0001434eu, 4);
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDD", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && biosMcc == 0xffffu && disp == MarcoPlatDispUnsupportedFormat);

    /* UEFI WGDS / SGOM before WRDS verified disabled -> Restricted */
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 3u; uefiBuf[1] = 3u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WGDS", uefiBuf, 29u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 0u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("SGOM", uefiBuf, 65u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);

    /* UEFI WRDS valid 49 B clear, then WGDS & SGOM clear */
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 2u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDS", uefiBuf, 49u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && wrdsDis == 1 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 3u; uefiBuf[1] = 3u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WGDS", uefiBuf, 29u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 0u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("SGOM", uefiBuf, 65u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 2u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("EWRD", uefiBuf, 141u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 4u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("PPAG", uefiBuf, 29u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 2u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WTAS", uefiBuf, 22u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 0u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("SPLC", uefiBuf, 9u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    assert(MarcoUefiCheckRegulatoryPayloadEx("ECKV", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);
    uefiBuf[0] = 4u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("DSM", uefiBuf, 9u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == 0 && disp == MarcoPlatDispValidClear);

    /* Unknown UEFI revisions & truncated sizes MUST fail closed */
    {
        static const struct { const char *tag; uint8_t badRev; size_t len; } badUefiRevs[] = {
            { "WRDS", 3u, 49u }, { "EWRD", 3u, 141u }, { "WGDS", 4u, 74u },
            { "SGOM", 1u, 65u }, { "PPAG", 5u, 29u },  { "WTAS", 3u, 22u },
            { "WRDD", 1u, 5u },  { "SPLC", 1u, 9u },   { "ECKV", 1u, 5u },
            { "DSM",  5u, 9u },  { "UATS", 1u, 8u }
        };
        size_t i;
        for (i = 0; i < sizeof(badUefiRevs) / sizeof(badUefiRevs[0]); ++i) {
            memset(uefiBuf, 0, sizeof(uefiBuf));
            uefiBuf[0] = badUefiRevs[i].badRev;
            assert(MarcoUefiCheckRegulatoryPayloadEx(badUefiRevs[i].tag, uefiBuf, badUefiRevs[i].len,
                &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_NOT_SUPPORTED);
            assert(disp == MarcoPlatDispUnsupportedFormat);
        }
    }
    memset(uefiBuf, 0, sizeof(uefiBuf)); uefiBuf[0] = 2u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WRDS", uefiBuf, 5u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    assert(MarcoUefiCheckRegulatoryPayloadEx("EWRD", uefiBuf, 9u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    uefiBuf[0] = 4u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("PPAG", uefiBuf, 27u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    uefiBuf[0] = 1u; uefiBuf[5] = 17u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("WTAS", uefiBuf, 22u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    uefiBuf[0] = 4u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("DSM", uefiBuf, 6u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    uefiBuf[0] = 0u;
    assert(MarcoUefiCheckRegulatoryPayloadEx("UATS", uefiBuf, 8u, &wrdsEn, &wrdsDis, &biosMcc, &rev, &disp) == MARCO_STATUS_NOT_SUPPORTED && disp == MarcoPlatDispValidRestricted);

    /* ReducedPower SKU parsing: valid empty, valid match/nomatch + 3 count-mismatch + 15B truncated + unknown rev */
    {
        uint8_t rpEmpty[14] = { 0 };
        uint8_t rp15[15] = { 0 };
        uint8_t rpBlob[34] = { 0 };
        MarcoUmdfPlatformSnapshot rpSnap = { 0 };
        const uint32_t laptopSku[3] = { 0x11223344u, 0u, 0u };
        const uint32_t hr1Sku[3] = { 0x000fe501u, 0u, 0u };

        /* Valid empty package (n_skus=0, 14 B) */
        rpEmpty[0] = 1u; MarcoGen3Le(rpEmpty + 1u, 14u, 4); rpEmpty[5] = 0u;
        assert(MarcoUefiParseReducedPowerSkus(rpEmpty, sizeof(rpEmpty), &rpSnap) == 0 && rpSnap.reducedSkuCount == 0u);

        /* Negative 1: 1 SKU declared, empty 14 B body -> fail closed */
        rpEmpty[5] = 1u;
        assert(MarcoUefiParseReducedPowerSkus(rpEmpty, sizeof(rpEmpty), &rpSnap) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && rpSnap.reducedSkuCount == 0u);

        /* Negative 2: 15-byte truncated TLV header -> fail closed (0xC0000186) */
        rp15[0] = 0u; rp15[5] = 1u;
        assert(MarcoUefiParseReducedPowerSkus(rp15, sizeof(rp15), &rpSnap) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);

        /* Valid 1 SKU (34 B): match and non-match */
        rpBlob[0] = 1u;
        MarcoGen3Le(rpBlob + 1u, 34u, 4);
        rpBlob[5] = 1u;
        MarcoGen3Le(rpBlob + 14u, 64u, 4);
        MarcoGen3Le(rpBlob + 18u, 12u, 4);
        MarcoGen3Le(rpBlob + 22u, laptopSku[0], 4);
        assert(MarcoUefiParseReducedPowerSkus(rpBlob, sizeof(rpBlob), &rpSnap) == 0);
        assert(rpSnap.reducedSkuCount == 1u);
        assert(MarcoUefiHasMatchingReducedPowerSku(&rpSnap, laptopSku) == 1);
        assert(MarcoUefiHasMatchingReducedPowerSku(&rpSnap, hr1Sku) == 0);

        /* Negative 3: 2 SKUs declared, only 1 complete record -> fail closed & skuCount reset to 0 */
        rpBlob[5] = 2u;
        assert(MarcoUefiParseReducedPowerSkus(rpBlob, sizeof(rpBlob), &rpSnap) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && rpSnap.reducedSkuCount == 0u);

        /* Negative 4: 0 SKUs declared, 1 matching SKU record present -> fail closed (0xC0000186) */
        rpBlob[5] = 0u;
        assert(MarcoUefiParseReducedPowerSkus(rpBlob, sizeof(rpBlob), &rpSnap) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && rpSnap.reducedSkuCount == 0u);
        rpBlob[5] = 1u;

        /* Truncated TLV body fails closed */
        assert(MarcoUefiParseReducedPowerSkus(rpBlob, 26u, &rpSnap) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
        /* Unknown rev > 1 fails closed */
        rpBlob[0] = 2u;
        assert(MarcoUefiParseReducedPowerSkus(rpBlob, sizeof(rpBlob), &rpSnap) == MARCO_STATUS_NOT_SUPPORTED);
    }

    free(pkg);
}

static void TestPlatformEntryDoubles(const uint8_t *fw, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuf, uint64_t *bitmap)
{
    uint8_t *scratch = (uint8_t *)malloc(16384u);
    MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
    MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
    MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x180000u };
    static MarcoUmdfDiscoveryLease lease;
    assert(scratch && engine && io);
    MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
    engine->lease = &lease;

    /* Case 1A: UEFI non-CN ('US' 0x5553) under BiosWrddCnOnly_LinuxIwlwifiV6_12 vs Windows Geo 'CN':
     * US is officially assigned ISO-3166-1 alpha-2, yet UNTRUSTED from BIOS WRDD -> NEVER applied to firmware,
     * active channel gate stays CLOSED, NEVER masquerades Windows Geo 'CN'! */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        InitClearRealBoardDouble(&dbl, 0x5553u, 1, 0);
        dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceUntrusted && plat.platformMcc == 0x5553u && plat.platformMccRaw32 == 0x5553u);
        assert(plat.platformMccCodeTableClass == MarcoMccClassOfficiallyAssignedIso3166Alpha2);
        assert(plat.platformMccSourceTrusted == 0u && plat.biosCandidateDomain == 0u && plat.effectiveRegulatoryDomain == 0u);
        assert(plat.windowsGeoHint == 0x434eu && plat.windowsGeoConflict == 1u);
        assert(plat.sarState == MarcoPlatSarVerifiedClear);
        assert(plat.dsmEvaluatedMask == 0x1fffu);

        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 10u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u); /* NEVER applies untrusted BIOS 'US' or Windows 'CN'! */
        assert(engine->diag.platformMccSource == MarcoPlatMccSourceUntrusted && engine->diag.windowsGeoConflict == 1u);

        /* Case 1A-2: Real physical capture 'AP' (0x4150), synthetic 'EU' (0x4555), non-alpha '12', and high-16-bit 0x0001434E
         * via ACPI WRDD -> MarcoPlatMccSourceInvalid, biosMccApplied=0, active channel gate CLOSED! */
        {
            static const struct { uint32_t raw32; uint8_t expClass; } badWrdd[] = {
                { 0x00004150u, MarcoMccClassUnassignedOrReservedAlpha2 },
                { 0x00004555u, MarcoMccClassUnassignedOrReservedAlpha2 },
                { 0x00003132u, MarcoMccClassNonAlpha2OrOutOfRange },
                { 0x0001434eu, MarcoMccClassNonAlpha2OrOutOfRange }
            };
            size_t bi;
            for (bi = 0; bi < sizeof(badWrdd) / sizeof(badWrdd[0]); ++bi) {
                InitClearRealBoardDouble(&dbl, badWrdd[bi].raw32, 0, 1);
                dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
                MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
                assert(plat.mccSource == MarcoPlatMccSourceInvalid);
                assert(plat.platformMccRaw32 == badWrdd[bi].raw32);
                assert(plat.platformMccCodeTableClass == badWrdd[bi].expClass);
                assert(plat.platformMccSourceTrusted == 0u && plat.biosCandidateDomain == 0u && plat.effectiveRegulatoryDomain == 0u);
                assert(plat.windowsGeoConflict == 1u);
                ResetMockIo(io, engine);
                AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 101u + bi, MarcoUmdfPlatformUnresolved, 0u);
                assert(engine->init.biosMccApplied == 0u);
            }
        }
    }

    /* Case 1B: UEFI 'US' vs ACPI 'CN' WRDD conflict + UEFI '00' + ACPI 'ZZ' invalid */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        InitClearRealBoardDouble(&dbl, 0x5553u, 1, 1);
        dbl.acpiWrddMcc = 0x434eu;
        dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceConflict);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 11u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u);

        InitClearRealBoardDouble(&dbl, 0x3030u, 1, 0);
        dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceInvalid && plat.windowsGeoConflict == 1u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 12u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u);

        InitClearRealBoardDouble(&dbl, 0x5a5au, 0, 1); /* ACPI WRDD = 'ZZ' */
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceInvalid);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 121u, MarcoUmdfPlatformUnresolved, 0u);
    }

    /* Case 2: Firmware/platform country code missing + Windows 'CN' */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        InitClearRealBoardDouble(&dbl, 0u, 0, 0);
        dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceNone && plat.platformMcc == 0u);
        assert(plat.windowsGeoHint == 0x434eu);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 13u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u);
    }

    /* Case 3: Real .36 physical AX101 mirror (CurrentMcc=00/Source=7, Flags6=0x34B, WinGeo=CN,
     * ACPI UnreadableInUmdf -> 0xC00000BB / Unknown -> PassivePhy Ch=44, AllowedSocial20=0, TX=0) */
    {
        MockPlatformDouble dbl = { 0 };
        MarcoUmdfPlatformSnapshot plat = { 0 };
        uint32_t qi, unreachableAcpi = 0;
        dbl.foundDsdtLeaf = 1;
        dbl.acpiUnreadableInUmdf = 1;
        dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceNone && plat.platformMcc == 0u);
        assert(plat.windowsGeoHint == 0x434eu);
        assert(plat.uefiSarState == MarcoPlatSarVerifiedClear);
        assert(plat.acpiSarState == MarcoPlatSarUnknown && plat.sarState == MarcoPlatSarUnknown);
        assert(plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
        for (qi = 0; qi < plat.queryCount; ++qi) {
            if (!strncmp(plat.queries[qi].name, "ACPI:", 5u) &&
                strcmp(plat.queries[qi].name, "ACPI:NodeVerify") != 0 &&
                plat.queries[qi].disposition == MarcoPlatDispUnreachable) {
                ++unreachableAcpi;
            }
        }
        assert(unreachableAcpi == 10u); /* 9 methods + _DSM[0] */

        ResetMockIo(io, engine);
        io->coldWorldMcc = 1;
        io->coldWorldSource = 7u; /* Mirrors real .36 CurrentMcc=00/Source=7 */
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 14u, MarcoUmdfPlatformUnresolved, 44u);
        assert(engine->init.currentMcc.country == 0x3030u && engine->init.currentMcc.source == 7u);
        assert(engine->diag.platformSarState == MarcoPlatSarUnknown);
    }

    /* Case 4A-4G: Hardened fail-closed negative regulatory & _DSM cases (ALL zero-TX) */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };

        /* 4A: Active ACPI WRDS SAR restriction */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiWrdsEnabled = 1;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarRestricted && (plat.acpiOverrideMask & MarcoAcpiBitWrds) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 150u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4B: Active ACPI SPLC power cap for Wi-Fi domain 0x07 */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiSplcDomain = MarcoAcpiWifiDomain;
        dbl.acpiSplcLimit = 1000u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarRestricted && (plat.acpiOverrideMask & MarcoAcpiBitSplc) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 151u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4C: Unknown ACPI WRDS revision (rev 3) -- pure Unknown without WGDS, and Restricted when WGDS is present */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiWrdsRev = 3u;
        dbl.acpiWgdsPresent = 0;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarUnknown && plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 152u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4D: Truncated ACPI WRDS payload (10 fields instead of 45) */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiWrdsFieldsOverride = 10u;
        dbl.acpiWgdsPresent = 0;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarError && plat.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 153u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4E: ACPI WGDS present without verified-disabled WRDS */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiWrdsPresent = 0;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarRestricted && (plat.acpiOverrideMask & MarcoAcpiBitWgds) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 154u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4F: UEFI unknown WRDS rev / active PPAG / active GeneralCfg / UATS present */
        InitClearRealBoardDouble(&dbl, 0x434eu, 1, 1);
        dbl.uefiWrdsPresent = 1; dbl.uefiWrdsRev = 3u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.uefiSarState == MarcoPlatSarUnknown && plat.sarState == MarcoPlatSarUnknown);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 155u, MarcoUmdfPlatformUnresolved, 0u);

        InitClearRealBoardDouble(&dbl, 0x434eu, 1, 1);
        dbl.uefiPpagPresent = 1; dbl.uefiPpagRev = 2u; dbl.uefiPpagModes = 1u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.uefiSarState == MarcoPlatSarRestricted && plat.sarState == MarcoPlatSarRestricted);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 156u, MarcoUmdfPlatformUnresolved, 0u);

        InitClearRealBoardDouble(&dbl, 0x434eu, 1, 1);
        dbl.uefiGeneralCfgPresent = 1; dbl.uefiGeneralCfgRev = 4u; dbl.uefiGeneralCfgVal = 1u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.uefiSarState == MarcoPlatSarRestricted && plat.sarState == MarcoPlatSarRestricted);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 157u, MarcoUmdfPlatformUnresolved, 0u);

        InitClearRealBoardDouble(&dbl, 0x434eu, 1, 1);
        dbl.uefiUatsPresent = 1;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.uefiSarState == MarcoPlatSarRestricted && plat.sarState == MarcoPlatSarRestricted);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 158u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G: _DSM capability & effective restrictions */
        /* 4G-1: Advertised 0x1FFF but evalDeviceAcpiDsm callback missing (unqueried) -> Unknown -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOpsNoDsmCallback, scratch, 16384u, &plat);
        assert(plat.dsmFunctionMask == 0x1fffu && plat.dsmEvaluatedMask == 1u);
        assert(plat.sarState == MarcoPlatSarUnknown);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 159u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-2: Advertised 0x1FFF with unreadable subfunctions -> Unknown -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiDsmUnreadableSubfunc = 1;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarUnknown);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 160u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-3: Unknown _DSM function bit 13 (0x2001) -> UnsupportedFormat -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiDsmFunc0Mask = 0x2001u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarUnknown && (plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 161u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-4: Active _DSM restrictions (fn=1 DISABLE_SRD, fn=8 WFIC, fn=10 WEDT, fn=11 CDRM==0->1) -> Restricted */
        {
            static const uint32_t dsmFuncs[] = { 1u, 8u, 10u, 11u };
            size_t fi;
            for (fi = 0; fi < sizeof(dsmFuncs) / sizeof(dsmFuncs[0]); ++fi) {
                InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
                dbl.acpiDsmFuncValues[dsmFuncs[fi]] = 1u;
                MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
                assert(plat.sarState == MarcoPlatSarRestricted && (plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
                ResetMockIo(io, engine);
                AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap,
                    162u + (uint64_t)fi, MarcoUmdfPlatformUnresolved, 0u);
            }
        }

        /* 4G-5: _DSM Function 0 bit 64 set (9-byte buffer) -> Unknown / UnsupportedFormat -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiDsmFunc0RawBuf[0] = 0x01u;
        dbl.acpiDsmFunc0RawBuf[8] = 0x01u; /* bit 64 */
        dbl.acpiDsmFunc0RawLen = 9u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarUnknown && plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
        assert((plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 166u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-6: _DSM Function 1 9-byte buffer with byte 8 non-zero -> Restricted -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiDsmFunc0Mask = 0x0003u;
        dbl.acpiDsmFunc1UseRawBuf = 1;
        dbl.acpiDsmFunc1RawBuf[8] = 0x01u;
        dbl.acpiDsmFunc1RawLen = 9u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarRestricted && plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
        assert((plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 167u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-7: _DSM Function 1 oversized 9-byte all-zero buffer -> Unknown / UnsupportedFormat -> zero TX */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        dbl.acpiDsmFunc0Mask = 0x0003u;
        dbl.acpiDsmFunc1UseRawBuf = 1;
        dbl.acpiDsmFunc1RawLen = 9u;
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarUnknown && plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
        assert((plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
        ResetMockIo(io, engine);
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 168u, MarcoUmdfPlatformUnresolved, 0u);

        /* 4G-8: ReducedPower SKU mismatch / truncated cases fail closed at PNVM gate (zero init, zero TX, clean AWE release) */
        {
            static const int badRpModes[] = { 2, 3, 4, 8 }; /* 1skuEmpty, 2sku1Rec, 0sku1Rec, 15bTruncated */
            size_t ri;
            for (ri = 0; ri < sizeof(badRpModes) / sizeof(badRpModes[0]); ++ri) {
                MarcoUmdfAliveStage st = 0;
                InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
                dbl.uefiReducedPowerMode = badRpModes[ri];
                MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
                assert(plat.emptyPnvmBaseStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                assert(plat.uefiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                assert(plat.uefiSarState == MarcoPlatSarError && plat.sarState == MarcoPlatSarError);
                assert(plat.reducedSkuCount == 0u);
                ResetMockIo(io, engine);
                assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
                    &plat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
                    MarcoAweBitmapWords, 180u + (uint64_t)ri, engine, &st) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                assert(engine->init.initResult == MarcoUmdfInitNeedsPlatformNvm);
                assert(engine->runtime.phase == MarcoUmdfRtInactive && engine->runtime.discoverySubmitted == 0u);
                assert(engine->stage.mappedPages == 0u && engine->diag.unreleasedAwePages == 0u);
            }
            /* Positive ReducedPower controls: valid 0-SKU empty & valid 1-SKU non-matching both stay clear */
            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.uefiReducedPowerMode = 5;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.emptyPnvmBaseStatus == 0 && plat.sarState == MarcoPlatSarVerifiedClear && plat.reducedSkuCount == 0u);

            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.uefiReducedPowerMode = 7;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.emptyPnvmBaseStatus == 0 && plat.sarState == MarcoPlatSarVerifiedClear && plat.reducedSkuCount == 1u);
        }

        /* 4G-9: Round 17 P1-1 -- SPLC limit=256 with DataLength=1 MUST fail closed (Error, zero TX),
         * while canonical 4-byte limit=0 stays VerifiedClear and 4-byte limit=256 stays Restricted. */
        {
            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.acpiSplcDomain = MarcoAcpiWifiDomain;
            dbl.acpiSplcLimit = 256u;
            dbl.acpiSplcLimitDataLenOverride = 1u;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && plat.sarState == MarcoPlatSarError);
            ResetMockIo(io, engine);
            AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 188u, MarcoUmdfPlatformUnresolved, 0u);

            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.acpiSplcDomain = MarcoAcpiWifiDomain;
            dbl.acpiSplcLimit = 0u;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.acpiPlatformStatus == 0 && plat.sarState == MarcoPlatSarVerifiedClear);
        }

        /* 4G-10: Round 17 P1-2 -- _DSM Function 0 returning INTEGER (0 or 3) MUST fail closed (Error, zero TX),
         * while valid Buffer(0) or Buffer(3) + integer subfunction remains VerifiedClear. */
        {
            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.acpiDsmFunc0Mask = 0u;
            dbl.acpiDsmFunc0ReturnInt = 1;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && plat.sarState == MarcoPlatSarError && plat.dsmEvaluatedMask == 0u);
            ResetMockIo(io, engine);
            AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 189u, MarcoUmdfPlatformUnresolved, 0u);

            InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
            dbl.acpiDsmFunc0Mask = 3u;
            dbl.acpiDsmFunc0ReturnInt = 1;
            MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
            assert(plat.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && plat.sarState == MarcoPlatSarError && plat.dsmEvaluatedMask == 0u);
            ResetMockIo(io, engine);
            AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 190u, MarcoUmdfPlatformUnresolved, 0u);
        }
    }

    /* Case 4H: P1-1 firmware MCC source allowlist & contradiction checks -> zero TX on all unproven sources! */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        /* (a) BIOS CN vs Firmware US / source=1 (ME) contradiction */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarVerifiedClear && plat.platformMcc == 0x434eu && plat.biosCandidateDomain == 0x434eu && plat.effectiveRegulatoryDomain == 0u);
        ResetMockIo(io, engine);
        io->coldWorldMcc = 0;
        io->coldNonWorldMcc = 0x5553u; /* Firmware US, source=1 (ME) */
        io->coldWorldSource = MarcoMccSourceMe;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 170u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u);

        /* (b) BIOS CN + Firmware CN from unproven/non-independent sources (DEFAULT=7, MCC_API=9, ME=1, WIFI=5) -> active gate CLOSED! */
        {
            static const uint8_t badFwSources[] = { MarcoMccSourceDefault, MarcoMccSourceMccApi, MarcoMccSourceMe, MarcoMccSourceWifi };
            size_t si;
            for (si = 0; si < sizeof(badFwSources) / sizeof(badFwSources[0]); ++si) {
                ResetMockIo(io, engine);
                io->coldWorldMcc = 0;
                io->coldNonWorldMcc = 0x434eu;
                io->coldWorldSource = badFwSources[si];
                AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1700u + si, MarcoUmdfPlatformUnresolved, 0u);
                assert(engine->init.biosMccApplied == 0u);
            }
        }

        /* (c) No BIOS WRDD + Firmware US/1 (ME), CN/1 (ME), US/7 (DEFAULT), or CN/2 (uncorroborated BIOS) -> active gate CLOSED! */
        InitClearRealBoardDouble(&dbl, 0u, 0, 0);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceNone && plat.biosCandidateDomain == 0u && plat.effectiveRegulatoryDomain == 0u);
        {
            static const struct { uint16_t mcc; uint8_t src; } noBiosCases[] = {
                { 0x5553u, MarcoMccSourceMe },
                { 0x434eu, MarcoMccSourceMe },
                { 0x5553u, MarcoMccSourceDefault },
                { 0x434eu, MarcoMccSourceBios }
            };
            size_t ni;
            for (ni = 0; ni < sizeof(noBiosCases) / sizeof(noBiosCases[0]); ++ni) {
                ResetMockIo(io, engine);
                io->coldWorldMcc = 0;
                io->coldNonWorldMcc = noBiosCases[ni].mcc;
                io->coldWorldSource = noBiosCases[ni].src;
                AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1710u + ni, MarcoUmdfPlatformUnresolved, 0u);
                assert(engine->init.biosMccApplied == 0u);
            }
        }

        /* (d) R3 P1-1 (Codex 21:00:29): Three BIOS-only CN cases WITHOUT an independently confirmed
         *     device effective regulatory domain (plat.effectiveRegulatoryDomain == 0):
         *       (1) BIOS CN + FW 00/DEFAULT(7) -> host applies CN/BIOS(2) -> active mask MUST stay 0x00, ch6Active=0!
         *       (2) BIOS CN + FW 00/UNINITIALIZED(8) -> host applies CN/BIOS(2) -> active mask MUST stay 0x00, ch6Active=0!
         *       (3) BIOS CN + FW CN/BIOS(2) -> single BIOS source only -> active mask MUST stay 0x00, ch6Active=0!
         *     Plus (4) contradiction when synthetic effectiveRegulatoryDomain=US vs BIOS/FW CN -> 0xC0000182, active mask 0x00! */
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.biosCandidateDomain == 0x434eu && plat.effectiveRegulatoryDomain == 0u);

        ResetMockIo(io, engine);
        io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceDefault;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1720u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0x434eu && engine->init.verifiedDeviceEffectiveDomain == 0u);
        assert(engine->init.currentMcc.country == 0x434eu && engine->init.currentMcc.source == MarcoMccSourceBios);

        ResetMockIo(io, engine);
        io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceUninitialized;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1721u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0x434eu && engine->init.verifiedDeviceEffectiveDomain == 0u);
        assert(engine->init.currentMcc.country == 0x434eu && engine->init.currentMcc.source == MarcoMccSourceBios);

        ResetMockIo(io, engine);
        io->coldWorldMcc = 0; io->coldNonWorldMcc = 0x434eu; io->coldWorldSource = MarcoMccSourceBios;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1722u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->init.biosMccApplied == 0u && engine->init.verifiedDeviceEffectiveDomain == 0u);
        assert(engine->init.currentMcc.country == 0x434eu && engine->init.currentMcc.source == MarcoMccSourceBios);

        plat.effectiveRegulatoryDomain = 0x5553u; /* Contradiction: effective US vs BIOS/FW CN */
        ResetMockIo(io, engine);
        io->coldWorldMcc = 0; io->coldNonWorldMcc = 0x434eu; io->coldWorldSource = MarcoMccSourceBios;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 1723u, MarcoUmdfPlatformUnresolved, 0u);
        assert(engine->runtime.platformStatus == MARCO_STATUS_DEVICE_CONFIGURATION_ERROR);
    }

    /* Case 4I: Board NVM channel 6 vs Firmware MCC channel 6 disagreement -> zero TX */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.sarState == MarcoPlatSarVerifiedClear && plat.effectiveRegulatoryDomain == 0u);
        /* Explicitly inject synthetic verified effective domain ONLY to isolate NVM vs FW channel flag gating. */
        plat.effectiveRegulatoryDomain = 0x434eu;

        /* NVM channel 6 lacks IBSS/active (0x0301) while FW MCC returns 0x034B -> passive-only! */
        ResetMockIo(io, engine);
        io->boardNvmChannel6Flags = 0x0301u;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 171u, MarcoUmdfPassiveChannelsOnly, 0u);

        /* NVM channel 6 marked Indoor+Radar (0x036B) while FW MCC returns 0x034B -> passive-only! */
        ResetMockIo(io, engine);
        io->boardNvmChannel6Flags = 0x036bu;
        AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, layout, batchBuf, bitmap, 172u, MarcoUmdfPassiveChannelsOnly, 0u);
    }

    /* Case 5: Synthetic active-plane positive fixture (Colorful BATTLE-AX B760M-GHA WIFI D5 _SB_.PC00.CNVW
     * structures + ACPI WRDD='CN' + all 12 _DSM functions queried & clear + explicitly injected synthetic
     * independently confirmed effectiveRegulatoryDomain='CN' + matching CN NVM/FW) */
    {
        MockPlatformDouble dbl;
        MarcoUmdfPlatformSnapshot plat = { 0 };
        MarcoUmdfAliveStage st = 0;
        uint64_t ep = 0;
        InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
        MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
        assert(plat.mccSource == MarcoPlatMccSourceAcpiWrdd && plat.platformMcc == 0x434eu);
        assert(plat.biosCandidateDomain == 0x434eu && plat.effectiveRegulatoryDomain == 0u);
        assert(plat.sarState == MarcoPlatSarVerifiedClear);
        assert(plat.dsmFunctionMask == 0x1fffu && plat.dsmEvaluatedMask == 0x1fffu);
        assert(plat.acpiOverrideMask == 0u);
        assert(plat.queryCount >= 30u); /* 14 UEFI + NodeVerify + 9 ACPI + 13 _DSM */
        /* MarcoCollectPlatformSnapshot NEVER auto-sets effectiveRegulatoryDomain; inject explicitly for synthetic active-plane fixture. */
        plat.effectiveRegulatoryDomain = 0x434eu;

        ResetMockIo(io, engine);
        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            &plat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 16u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        /* CN geo == 1 blocks 5 GHz standalone AWDL without ETSI WMM; only ch 6 is active! */
        assert(engine->runtime.channel == 6u && engine->runtime.allowedSocial20 == 0x01u);

        assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x2005u, ep, io->nowUs * 10u) == 0);
        StepRuntimeTicks(io, engine, 8u);
        assert(engine->runtime.discoverySubmitted >= 1u && engine->runtime.discoverySuccessful >= 1u);
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x2005u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(engine->runtime.phase == MarcoUmdfRtInactive && engine->diag.deviceStopped == 1u);
        assert(engine->stage.mappedPages == 0u && engine->diag.unreleasedAwePages == 0u);
    }

    assert(aweHost.outstandingPfns == 0u);
    free(io);
    free(engine);
    free(scratch);
}

static void RunQueueFaultScenario(const uint8_t *fw, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuf, uint64_t *bitmap, const MarcoUmdfPlatformSnapshot *trustedPlat,
    MockQueueReplyMode mode, uint16_t customQ, uint16_t customFlags, uint16_t customWptr,
    int preReserveQ, MarcoUmdfFaultReason expectedReason)
{
    MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x200000u };
    static MarcoUmdfDiscoveryLease lease;
    MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
    MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
    MarcoUmdfAliveStage st = 0;
    uint64_t ep = 0;
    int32_t svc = 0;
    unsigned s;
    assert(engine && io);
    MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
    engine->lease = &lease;

    ResetMockIo(io, engine);
    io->queueMode = mode;
    io->customQueueNum = customQ;
    io->customQueueFlags = customFlags;
    io->customQueueWritePtr = customWptr;

    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 20u, engine, &st) == 0);
    StepRuntimeTicks(io, engine, 12u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    if (preReserveQ) {
        assert(MarcoReserveDataQueue(engine->discoveryTx.radio.queueMask, customQ));
    }

    assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x3001u, ep, io->nowUs * 10u) == 0);
    for (s = 0; s < 8u; ++s) {
        uint32_t ev = io->pendingIrqs;
        io->pendingIrqs = 0;
        io->nowUs += 500u;
        io->gp2 += 500u;
        svc = MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev);
        if (svc != 0) break;
    }
    assert(svc == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    MarcoUmdfRadioFault(engine, svc);
    assert(engine->runtime.phase == MarcoUmdfRtFault);
    assert(engine->runtime.discoverySubmitted == 0u);
    assert(engine->faultWords[0] == 0x2000000cu);
    assert((engine->faultWords[1] & 0xffffu) == 0x0517u);
    assert(engine->diag.faultStage == MarcoUmdfFaultStageDiscoveryQueueCfg);
    assert(engine->diag.faultReason == (uint32_t)expectedReason);
    assert(engine->diag.cmdGroup == 5u && engine->diag.cmdOpcode == 0x17u);
    assert(engine->diag.grantStageBefore == 3u && engine->diag.replyPayloadBytes == 8u);
    assert(engine->diag.queueNumber == customQ);
    assert(engine->diag.queueFlags == customFlags);
    assert(engine->diag.queueWritePtr == customWptr);
    assert(engine->diag.lastFaultStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);

    MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x3001u);
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    /* Fault diagnostics remain preserved across stop! */
    assert(engine->diag.lastFaultStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
    assert(engine->diag.faultReason == (uint32_t)expectedReason);
    assert(engine->diag.deviceStopped == 1u && aweHost.outstandingPfns == 0u);

    free(io);
    free(engine);
}

static void TestQueueDiagAndCleanup(const uint8_t *fw, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuf, uint64_t *bitmap, const MarcoUmdfPlatformSnapshot *trustedPlat)
{
    const uint16_t outOfRange[] = { 0u, 512u, 65535u };
    unsigned i;

    /* 1. Synthetic firmware unsupported flag bits reply (flags = 2) */
    RunQueueFaultScenario(fw, layout, batchBuf, bitmap, trustedPlat,
        QueueReplySyntheticFwFlagsNonZero, 0u, 2u, 0u, 0, MarcoUmdfFaultReasonFwFlagsOrStatus);

    /* 2. Synthetic out-of-range queue numbers (0 with flags=0, 0 with flags=1, 512, 65535) */
    for (i = 0; i < sizeof(outOfRange) / sizeof(outOfRange[0]); ++i) {
        RunQueueFaultScenario(fw, layout, batchBuf, bitmap, trustedPlat,
            QueueReplySyntheticCustomQueue, outOfRange[i], 0u, 4u, 0, MarcoUmdfFaultReasonQueueOutOfRange);
    }
    RunQueueFaultScenario(fw, layout, batchBuf, bitmap, trustedPlat,
        QueueReplySyntheticCustomQueue, 0u, 1u, 0u, 0, MarcoUmdfFaultReasonQueueOutOfRange);

    /* 2b. Physical AX101 SCD_QUEUE_CONFIG_CMD reply (queue = 1, flags = 0x0001 TX_QUEUE_CFG_ENABLE_QUEUE, wptr = 0) succeeds */
    {
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x238000u };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        uint64_t ep = 0u;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);
        io->queueMode = QueueReplySyntheticCustomQueue;
        io->customQueueNum = 1u;
        io->customQueueFlags = 1u;
        io->customQueueWritePtr = 0u;

        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 24u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x3011u, ep, io->nowUs * 10u) == 0);
        StepRuntimeTicks(io, engine, 16u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        assert(engine->runtime.discoverySubmitted >= 1u && engine->runtime.discoverySuccessful >= 1u);
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x3011u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(aweHost.outstandingPfns == 0u);
        free(io);
        free(engine);
    }

    /* 3. Synthetic duplicate/occupied queue (queue 7 already reserved) */
    RunQueueFaultScenario(fw, layout, batchBuf, bitmap, trustedPlat,
        QueueReplySyntheticCustomQueue, 7u, 0u, 3u, 1, MarcoUmdfFaultReasonQueueInUse);

    /* 4. Host q0 runtime confirmation failure after valid queue 5 reply */
    RunQueueFaultScenario(fw, layout, batchBuf, bitmap, trustedPlat,
        QueueReplyCorruptHostQ0Ack, 5u, 0u, 9u, 0, MarcoUmdfFaultReasonHostQ0AckFailed);

    /* 5. AWE freePfns failure accounting + idempotent retry */
    {
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x240000u };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        size_t expectedMapped;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);

        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 25u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        expectedMapped = engine->stage.mappedPages;
        assert(expectedMapped > 600u);

        aweHost.failFreePfns = 1;
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(engine->runtime.phase == MarcoUmdfRtInactive);
        assert(engine->stage.mappedPages == expectedMapped);
        assert(engine->stage.unreleasedPages == expectedMapped);
        assert(engine->diag.unreleasedAwePages == expectedMapped);
        assert(engine->diag.stopCleanupStatus == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        /* Second stop attempt must not double-count unreleasedPages! */
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(engine->diag.unreleasedAwePages == expectedMapped);

        aweHost.failFreePfns = 0;
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(engine->stage.mappedPages == 0u && engine->stage.unreleasedPages == 0u);
        assert(engine->diag.unreleasedAwePages == 0u && engine->diag.stopCleanupStatus == 0);
        assert(aweHost.outstandingPfns == 0u);

        free(io);
        free(engine);
    }

    /* 6. Staging-time freePfns failure aborts before radio start, retains all 4,096 PFNs, and releases on retry */
    {
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x260000u, .failFreePfns = 1 };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);

        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 26u, engine, &st) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(st == MarcoUmdfAliveAweStagingFailed);
        assert(engine->runtime.phase == MarcoUmdfRtInactive);
        assert(!engine->dmaExposed && !engine->nicClaimed);
        assert(aweHost.outstandingPfns == MarcoAweBatch0Pages);
        assert(engine->stage.mappedPages == 0u);
        assert(engine->stage.unreleasedPages == MarcoAweBatch0Pages);
        assert(engine->diag.unreleasedAwePages == MarcoAweBatch0Pages);
        assert(engine->diag.stopCleanupStatus == MARCO_STATUS_MEMORY_NOT_ALLOCATED);

        /* Partial release retries: free at most 1,000 pages per call with zero double-free! */
        aweHost.failFreePfns = 0;
        aweHost.maxFreePerCall = 1000u;
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(aweHost.outstandingPfns == 3096u && engine->diag.unreleasedAwePages == 3096u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(aweHost.outstandingPfns == 2096u && engine->diag.unreleasedAwePages == 2096u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(aweHost.outstandingPfns == 1096u && engine->diag.unreleasedAwePages == 1096u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(aweHost.outstandingPfns == 96u && engine->diag.unreleasedAwePages == 96u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);
        assert(engine->diag.stopCleanupStatus == 0);
        /* Repeat stop remains idempotent at 0! */
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

        free(io);
        free(engine);
    }

    /* 7. Partial staging-time PFN release (first 1,000 of 3,444 unchosen freed, 200 of 652 carved freed) */
    {
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x280000u, .maxFreePerCall = 1000u };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);

        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 27u, engine, &st) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(engine->runtime.phase == MarcoUmdfRtInactive);
        assert(engine->diag.unreleasedAwePages == aweHost.outstandingPfns);
        assert(aweHost.outstandingPfns > 0u);

        aweHost.maxFreePerCall = 0u; /* Restore full release */
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

        free(io);
        free(engine);
    }

    /* 8. Out-of-bitmap overflow PFN release failure halts immediately (0 extra batch allocations!)
     *    AND 3-batch in-range 86,016-page failure reports exact 86,016 (no 16-bit 65,535 saturation!) */
    {
        const uintptr_t pfnLimit = (uintptr_t)MarcoAweBitmapWords * 64u;
        MockRadioAweHost overHost = { .nextPfn = pfnLimit, .failFreePfns = 1 };
        MockRadioAweHost bigHost = { .nextPfn = (uintptr_t)0x2a0000u, .failFreePfns = 1, .fragmentFirstTwoBatches = 1 };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);

        assert(MarcoUmdfBootAndStartRadio(&overHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 28u, engine, &st) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(overHost.allocCalls == 1u && overHost.allocCallsAfterFreeFailure == 0u);
        assert(overHost.outstandingPfns == 4096u && engine->diag.unreleasedAwePages == 4096u);
        overHost.failFreePfns = 0;
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(overHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

        ResetMockIo(io, engine);
        assert(MarcoUmdfBootAndStartRadio(&bigHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 29u, engine, &st) == MARCO_STATUS_MEMORY_NOT_ALLOCATED);
        assert(bigHost.allocCalls == 3u && bigHost.outstandingPfns == 86016u);
        assert(engine->diag.unreleasedAwePages == 86016u); /* Exact 32-bit count, NOT 65535! */
        bigHost.failFreePfns = 0;
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(bigHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

        free(io);
        free(engine);
    }

    /* 9. REPLY_ERROR notification while waiting on SCD_QUEUE_CONFIG_CMD preserves pending command + header */
    {
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x2e0000u };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
        MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
        MarcoUmdfAliveStage st = 0;
        uint64_t ep = 0;
        unsigned tick;
        int sawFwError = 0;
        assert(engine && io);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        engine->lease = &lease;
        ResetMockIo(io, engine);
        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 30u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep, io->nowUs * 10u) == 0);
        for (tick = 0; tick < 32u; ++tick) {
            if (io->pendingIrqs && io->rxSlotCursor) {
                size_t slot = (io->rxSlotCursor - 1u) & (MarcoRxBuffers - 1u);
                uint8_t *reply = io->stage->rx[slot].cpu;
                if (reply[4] == 0x17u && reply[5] == 5u && !(reply[7] & 0x80u)) {
                    size_t cursor = (io->rxCompleteCursor - 1u) & (MarcoRxEntries - 1u);
                    uint8_t *comp = io->stage->controls[MarcoAweControlUsedRing].cpu + cursor * MarcoRxCompletionBytes;
                    uint8_t expectedSeq = reply[6];
                    int32_t errSt;
                    memset(reply, 0, 28u);
                    MarcoGen3Le(reply, 24u, 4);
                    reply[4] = 2u; reply[7] = 0x80u;
                    MarcoGen3Le(reply + 8u, 1u, 4);
                    reply[12] = 0x17u;
                    MarcoGen3Le(reply + 14u, expectedSeq, 2);
                    MarcoGen3Le(comp, 28u, 2);
                    errSt = MarcoUmdfServiceRadio(io, &MockIoOps, engine, io->pendingIrqs);
                    assert(errSt == (int32_t)0xc0000284u);
                    MarcoUmdfRadioFault(engine, errSt);
                    assert(engine->diag.faultStage == MarcoUmdfFaultStageDiscoveryQueueCfg);
                    assert(engine->diag.faultReason == MarcoUmdfFaultReasonFwErrorNotif);
                    assert(engine->diag.cmdGroup == 5u && engine->diag.cmdOpcode == 0x17u && engine->diag.cmdSeq == expectedSeq);
                    assert(engine->faultWords[0] == 0x00000018u && engine->faultWords[1] == 0x80000002u);
                    sawFwError = 1;
                    break;
                }
            }
            StepRuntimeTicks(io, engine, 1u);
        }
        assert(sawFwError == 1);
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x5001u);
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        free(io);
        free(engine);
    }
}

/* Build an iOS 26.x-style 16-slot iPhone master announcement MPDU:
 * slots 0, 2, 10 = 44/128; slot 8 = 6/81; others = 0/0; directMaster metric = 70.
 * Matches the 1,462 iPhone frames in Owly iOS 26.x captures. */
static size_t BuildIos26PeerMif(uint8_t *rxPkt, const uint8_t peerMac[6],
    uint8_t rxChannel, uint16_t awCounter, uint16_t downTu, uint16_t seq12, uint32_t gp2)
{
    static const uint8_t bss[6] = { 0, 0x25, 0, 0xff, 0x94, 0x73 };
    static const uint8_t vendor[6] = { 0x7f, 0, 0x17, 0xf2, 8, 0x10 };
    uint8_t *mac = rxPkt + 72u;
    uint8_t *p = mac + 40u, *sync, *list, *v2, *ver;
    size_t mpduLen;
    memset(rxPkt, 0, 512u);
    mac[0] = 0xd0u;
    memset(mac + 4u, 0xff, 6u);
    memcpy(mac + 10u, peerMac, 6u);
    memcpy(mac + 16u, bss, 6u);
    MarcoGen3Le(mac + 22u, (uint32_t)(seq12 & 0xfffu) << 4, 2);
    memcpy(mac + 24u, vendor, 6u);
    mac[30] = 3u; /* MIF */

    sync = MarcoActionTag(&p, 4u, 73u);
    sync[0] = sync[3] = rxChannel;
    MarcoGen3Le(sync + 1u, downTu, 2);
    sync[5] = 16u; sync[7] = 110u; sync[10] = 0x18u; sync[11] = sync[13] = 16u;
    memset(sync + 17u, 3, 4u);
    memcpy(sync + 21u, peerMac, 6u);
    sync[27] = 4u;
    MarcoGen3Le(sync + 29u, awCounter, 2);
    MarcoGen3Le(sync + 31u, awCounter, 2);
    list = sync + 33u;
    list[0] = 15u; list[1] = 3u; list[3] = 3u; list[4] = list[5] = 0xffu;
    /* Slots 0, 2, 10 = 44/128; Slot 8 = 6/81 */
    list[6 + 2 * 0] = 44u;  list[7 + 2 * 0] = 128u;
    list[6 + 2 * 2] = 44u;  list[7 + 2 * 2] = 128u;
    list[6 + 2 * 8] = 6u;   list[7 + 2 * 8] = 81u;
    list[6 + 2 * 10] = 44u; list[7 + 2 * 10] = 128u;

    memcpy(MarcoActionTag(&p, 18u, 41u), list, 38u);
    v2 = MarcoActionTag(&p, 24u, 40u);
    memcpy(v2, peerMac, 6u);
    memcpy(v2 + 6u, peerMac, 6u);
    MarcoGen3Le(v2 + 12u, 1u, 4);
    MarcoGen3Le(v2 + 16u, 0u, 4);  /* height = 0 (direct master) */
    MarcoGen3Le(v2 + 20u, 70u, 4); /* masterMetric = 70 > local 60 */

    ver = MarcoActionTag(&p, 21u, 2u);
    ver[0] = 0x34u; ver[1] = 1u;

    mpduLen = (size_t)(p - mac);
    MarcoGen3Le(rxPkt, (uint32_t)(mpduLen + 68u), 2);
    rxPkt[4] = 0xc1u; rxPkt[7] = 0x80u;
    MarcoGen3Le(rxPkt + 8u, (uint32_t)mpduLen, 2);
    rxPkt[20] = 3u;
    rxPkt[50] = rxChannel;
    MarcoGen3Le(rxPkt + 52u, gp2, 4);
    return 72u + mpduLen;
}

static void SetIpv6TransportChecksum(uint8_t *ip, size_t totalBytes, size_t csumOffset)
{
    uint16_t sum;
    ip[csumOffset] = 0;
    ip[csumOffset + 1u] = 0;
    sum = MarcoDiscoveryChecksum(ip, (unsigned)(totalBytes - 40u));
    if (ip[6] == 17u && sum == 0u) sum = 0xffffu;
    ip[csumOffset] = (uint8_t)(sum >> 8);
    ip[csumOffset + 1u] = (uint8_t)sum;
}

/* Real-format IPv6 UDP multicast mDNS PTR query for _airdrop._tcp.local (ff02::fb:5353). */
static size_t BuildRealMdnsQueryIp(const uint8_t localMac[6], uint8_t *outIp)
{
    static const uint8_t mdnsDst[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb };
    static const uint8_t dnsQuery[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p',
        4, '_', 't', 'c', 'p',
        5, 'l', 'o', 'c', 'a', 'l', 0,
        0x00, 0x0c, 0x00, 0x01
    };
    size_t udpLen = 8u + sizeof(dnsQuery);
    memset(outIp, 0, 48u + sizeof(dnsQuery));
    outIp[0] = 0x60u;
    outIp[4] = (uint8_t)(udpLen >> 8);
    outIp[5] = (uint8_t)udpLen;
    outIp[6] = 17u;
    outIp[7] = 255u;
    MarcoPortAddress(localMac, outIp + 8u);
    memcpy(outIp + 24u, mdnsDst, 16u);
    outIp[40] = 0x14u; outIp[41] = 0xe9u; /* 5353 */
    outIp[42] = 0x14u; outIp[43] = 0xe9u; /* 5353 */
    outIp[44] = (uint8_t)(udpLen >> 8);
    outIp[45] = (uint8_t)udpLen;
    memcpy(outIp + 48u, dnsQuery, sizeof(dnsQuery));
    SetIpv6TransportChecksum(outIp, 40u + udpLen, 46u);
    assert(MarcoDiscoveryMdns(outIp + 48u, sizeof(dnsQuery), localMac) == 1);
    return 40u + udpLen;
}

/* Real-format IPv6 UDP multicast mDNS AirDrop service announcement (PTR + SRV + TXT + AAAA). */
static size_t BuildRealMdnsAnnouncementIp(const uint8_t localMac[6], uint8_t *outIp)
{
    static const uint8_t mdnsDst[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb };
    uint8_t dns[256];
    uint8_t localIp[16];
    size_t pos = 0, svcOff, instOff, hostOff, rdataPos, udpLen;
    MarcoPortAddress(localMac, localIp);
    memset(dns, 0, sizeof(dns));
    dns[2] = 0x84u; dns[3] = 0x00u; /* QR + AA */
    dns[7] = 4u;                    /* 4 answers: PTR, SRV, TXT, AAAA */
    pos = 12u;

    /* Answer 1: _airdrop._tcp.local PTR 1a0b0000001f._airdrop._tcp.local */
    svcOff = pos;
    memcpy(dns + pos, "\x08" "_airdrop" "\x04" "_tcp" "\x05" "local" "\x00", 21u); pos += 21u;
    dns[pos++] = 0x00; dns[pos++] = 12u; /* PTR */
    dns[pos++] = 0x00; dns[pos++] = 1u;
    dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 120u;
    rdataPos = pos; pos += 2u;
    instOff = pos;
    memcpy(dns + pos, "\x0c" "1a0b0000001f", 13u); pos += 13u;
    dns[pos++] = 0xc0u; dns[pos++] = (uint8_t)svcOff;
    dns[rdataPos] = 0; dns[rdataPos + 1u] = (uint8_t)(pos - rdataPos - 2u);

    /* Answer 2: SRV 0 0 8773 marcodrop.local */
    dns[pos++] = 0xc0u; dns[pos++] = (uint8_t)instOff;
    dns[pos++] = 0x00; dns[pos++] = 33u; /* SRV */
    dns[pos++] = 0x80u; dns[pos++] = 1u;
    dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 120u;
    rdataPos = pos; pos += 2u;
    pos += 4u; /* priority=0, weight=0 */
    dns[pos++] = (uint8_t)(8773u >> 8); dns[pos++] = (uint8_t)(8773u & 0xffu);
    hostOff = pos;
    memcpy(dns + pos, "\x09" "marcodrop" "\x05" "local" "\x00", 17u); pos += 17u;
    dns[rdataPos] = 0; dns[rdataPos + 1u] = (uint8_t)(pos - rdataPos - 2u);

    /* Answer 3: TXT "flags=142" */
    dns[pos++] = 0xc0u; dns[pos++] = (uint8_t)instOff;
    dns[pos++] = 0x00; dns[pos++] = 16u; /* TXT */
    dns[pos++] = 0x80u; dns[pos++] = 1u;
    dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 120u;
    dns[pos++] = 0; dns[pos++] = 10u;
    memcpy(dns + pos, "\x09" "flags=142", 10u); pos += 10u;

    /* Answer 4: marcodrop.local AAAA <link-local EUI-64> */
    dns[pos++] = 0xc0u; dns[pos++] = (uint8_t)hostOff;
    dns[pos++] = 0x00; dns[pos++] = 28u; /* AAAA */
    dns[pos++] = 0x80u; dns[pos++] = 1u;
    dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 0; dns[pos++] = 120u;
    dns[pos++] = 0; dns[pos++] = 16u;
    memcpy(dns + pos, localIp, 16u); pos += 16u;

    assert(MarcoDiscoveryMdns(dns, pos, localMac) == 1);
    udpLen = 8u + pos;
    memset(outIp, 0, 40u + udpLen);
    outIp[0] = 0x60u;
    outIp[4] = (uint8_t)(udpLen >> 8);
    outIp[5] = (uint8_t)udpLen;
    outIp[6] = 17u;
    outIp[7] = 255u;
    memcpy(outIp + 8u, localIp, 16u);
    memcpy(outIp + 24u, mdnsDst, 16u);
    outIp[40] = 0x14u; outIp[41] = 0xe9u;
    outIp[42] = 0x14u; outIp[43] = 0xe9u;
    outIp[44] = (uint8_t)(udpLen >> 8);
    outIp[45] = (uint8_t)udpLen;
    memcpy(outIp + 48u, dns, pos);
    SetIpv6TransportChecksum(outIp, 40u + udpLen, 46u);
    return 40u + udpLen;
}

static size_t BuildPeerIpv6RxMpdu(uint8_t *rxPkt, const uint8_t dstMac[6], const uint8_t srcMac[6],
    uint8_t channel, uint32_t gp2, const uint8_t *ip, size_t ipLen)
{
    static const uint8_t bss[6] = { 0, 0x25, 0, 0xff, 0x94, 0x73 };
    static const uint8_t awdlDataHdr[16] = { 0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 1, 0, 0, 0, 0x86, 0xdd };
    uint8_t *mac = rxPkt + 72u;
    size_t mpduLen = 24u + 16u + ipLen;
    memset(rxPkt, 0, 72u + mpduLen);
    MarcoGen3Le(rxPkt, (uint32_t)(68u + mpduLen), 2);
    rxPkt[4] = 0xc1u; rxPkt[7] = 0x80u;
    MarcoGen3Le(rxPkt + 8u, (uint32_t)mpduLen, 2);
    rxPkt[20] = 3u;
    rxPkt[50] = channel;
    MarcoGen3Le(rxPkt + 52u, gp2, 4);
    mac[0] = 0x08u;
    memcpy(mac + 4u, dstMac, 6u);
    memcpy(mac + 10u, srcMac, 6u);
    memcpy(mac + 16u, bss, 6u);
    memcpy(mac + 24u, awdlDataHdr, 16u);
    memcpy(mac + 40u, ip, ipLen);
    return 72u + mpduLen;
}

static size_t BuildScopedTcpIp(const uint8_t srcMac[6], const uint8_t dstMac[6],
    uint16_t srcPort, uint16_t dstPort, uint32_t seq, uint32_t ack, uint8_t flags,
    uint8_t payloadTag, size_t payloadBytes, uint8_t *outIp)
{
    size_t tcpLen = 20u + payloadBytes;
    memset(outIp, 0, 40u + tcpLen);
    outIp[0] = 0x60u;
    outIp[4] = (uint8_t)(tcpLen >> 8);
    outIp[5] = (uint8_t)tcpLen;
    outIp[6] = 6u;
    outIp[7] = 64u;
    MarcoPortAddress(srcMac, outIp + 8u);
    MarcoPortAddress(dstMac, outIp + 24u);
    outIp[40] = (uint8_t)(srcPort >> 8); outIp[41] = (uint8_t)srcPort;
    outIp[42] = (uint8_t)(dstPort >> 8); outIp[43] = (uint8_t)dstPort;
    outIp[44] = (uint8_t)(seq >> 24); outIp[45] = (uint8_t)(seq >> 16);
    outIp[46] = (uint8_t)(seq >> 8);  outIp[47] = (uint8_t)seq;
    outIp[48] = (uint8_t)(ack >> 24); outIp[49] = (uint8_t)(ack >> 16);
    outIp[50] = (uint8_t)(ack >> 8);  outIp[51] = (uint8_t)ack;
    outIp[52] = 0x50u;
    outIp[53] = flags;
    outIp[54] = 0x40u;
    if (payloadBytes) memset(outIp + 60u, payloadTag, payloadBytes);
    SetIpv6TransportChecksum(outIp, 40u + tcpLen, 56u);
    return 40u + tcpLen;
}

static uint64_t ReadBindingToken(MarcoUmdfDiscoveryLease *lease, uintptr_t owner, uint64_t fileEpoch, uint64_t now100ns)
{
    uint8_t buf[32] = { 0 };
    size_t used = 0;
    if (MarcoUmdfLeasePortControl(lease, owner, fileEpoch, MarcoPortQuery,
            NULL, 0, buf, sizeof(buf), now100ns, &used) != 0 || used != 32u)
        return 0u;
    return MarcoPortReadToken(buf + 8u);
}

static void WritePortPacket(MarcoUmdfDiscoveryLease *lease, uintptr_t owner, uint64_t fileEpoch,
    uint64_t token, const uint8_t *ip, size_t ipLen, uint64_t now100ns)
{
    uint8_t req[12 + MarcoPortMtu];
    size_t used = 0;
    unsigned i;
    memset(req, 0, 12u);
    req[0] = 1u;
    for (i = 0; i < 8u; ++i) req[4u + i] = (uint8_t)(token >> (8u * i));
    memcpy(req + 12u, ip, ipLen);
    assert(MarcoUmdfLeasePortControl(lease, owner, fileEpoch, MarcoPortWrite,
        req, 12u + ipLen, NULL, 0, now100ns, &used) == 0);
}

static void TestSingleChannelSlot8AndContinuity(const uint8_t *fw, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuf, uint64_t *bitmap, const MarcoUmdfPlatformSnapshot *trustedPlat)
{
    static const uint8_t peerA[6] = { 0x02, 0xaa, 0x11, 0x22, 0x33, 0x44 };
    static const uint8_t peerB[6] = { 0x02, 0xbb, 0x55, 0x66, 0x77, 0x88 };
    static const uint8_t expectedMdnsDa[6] = { 0x33, 0x33, 0x00, 0x00, 0x00, 0xfb };
    MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x300000u };
    static MarcoUmdfDiscoveryLease lease;
    MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
    MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
    MarcoUmdfAliveStage st = 0;
    uint64_t ep = 0, token = 0;
    uint8_t rxPkt[600], ipBuf[512];
    size_t mifBytes, ipLen;
    uint32_t ev, baseDataSubmitted, baseGroupReported;
    uint64_t slot8SeenUs;
    assert(engine && io);
    MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
    engine->lease = &lease;

    /* --- Part A: Fixed single-channel 6/81 + iOS 26.x slot 8 discovery + continuity --- */
    ResetMockIo(io, engine);
    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        trustedPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 30u, engine, &st) == 0);
    StepRuntimeTicks(io, engine, 12u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    assert(engine->runtime.channel == 6u && engine->runtime.allowedSocial20 == 0x01u);
    assert(MarcoSingleChannelPolicy(&engine->policy.active) == 1);

    assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    StepRuntimeTicks(io, engine, 8u);
    assert(engine->discoveryTx.grant.stage == 4u && engine->discoveryTx.grant.queue == 5u);
    assert(engine->runtime.discoverySuccessful >= 1u);

    /* Inject iOS 26.x iPhone MIF at start of slot 8 (awCounter = 32 -> slot 8 = 6/81, downTu = 64). */
    io->gp2 = 200000u;
    slot8SeenUs = io->nowUs;
    mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 10u, io->gp2);
    DeliverRxPacket(io, rxPkt, mifBytes);
    ev = io->pendingIrqs; io->pendingIrqs = 0;
    /* Advance 2000 us (< 3072 us start guard!): peer observed, port opens, NO TX inside guard! */
    io->nowUs = slot8SeenUs + 2000u;
    io->gp2 = 202000u;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    assert(engine->runtime.awdlActions == 1u);
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    token = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
    assert(token != 0u);
    assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) == 0u);
    assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 0) == 0u);

    /* Queue real-format multicast mDNS query while still inside < 3072 us start guard -> silent! */
    ipLen = BuildRealMdnsQueryIp(engine->filter.local, ipBuf);
    WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
    baseDataSubmitted = engine->runtime.dataSubmitted;
    baseGroupReported = engine->runtime.groupReported;
    /* Keep DiscoveryRadioService past MIF timer so PeerService runs directly */
    engine->discoveryTx.nextMifUs = slot8SeenUs + 500000u;
    engine->discoveryTx.nextPsfUs = slot8SeenUs + 500000u;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    assert(engine->runtime.dataSubmitted == baseDataSubmitted);

    /* Advance to 4000 us into slot 8 (>= 3072 us guard): mDNS query submits AND reclaims! */
    io->nowUs = slot8SeenUs + 4000u;
    io->gp2 = 204000u;
    assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) > io->nowUs * 10u);
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    assert(engine->runtime.dataSubmitted == baseDataSubmitted + 1u);
    assert(memcmp(io->lastDataTxMacDa, expectedMdnsDa, 6u) == 0);
    DrainPendingRadioIrqs(io, engine);
    assert(engine->runtime.groupReported == baseGroupReported + 1u);

    /* Queue real-format multicast mDNS announcement at 10000 us into slot 8 -> submits AND reclaims! */
    io->nowUs = slot8SeenUs + 10000u;
    io->gp2 = 210000u;
    baseDataSubmitted = engine->runtime.dataSubmitted;
    baseGroupReported = engine->runtime.groupReported;
    memset(io->lastDataTxMacDa, 0, sizeof(io->lastDataTxMacDa));
    ipLen = BuildRealMdnsAnnouncementIp(engine->filter.local, ipBuf);
    WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    assert(engine->runtime.dataSubmitted == baseDataSubmitted + 1u);
    assert(memcmp(io->lastDataTxMacDa, expectedMdnsDa, 6u) == 0);
    DrainPendingRadioIrqs(io, engine);
    assert(engine->runtime.groupReported == baseGroupReported + 1u);

    /* Inside end guard of slot 8 (65536 - 2000 us): multicast must stay silent! */
    io->nowUs = slot8SeenUs + 65536u - 2000u;
    io->gp2 = 200000u + 65536u - 2000u;
    assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) == 0u);
    ipLen = BuildRealMdnsQueryIp(engine->filter.local, ipBuf);
    WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
    baseDataSubmitted = engine->runtime.dataSubmitted;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    assert(engine->runtime.dataSubmitted == baseDataSubmitted);
    /* Clear queued query before next cycle */
    MarcoPortPop(&lease.port.tx);
    DrainPendingRadioIrqs(io, engine);

    /* Promote Peer A to Proven via 3-way TCP handshake in slot 8! */
    io->nowUs = slot8SeenUs + MarcoPeerCycleUs;
    io->gp2 = 200000u + MarcoPeerCycleUs;
    slot8SeenUs = io->nowUs;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 96u, 64u, 20u, io->gp2);
    DeliverRxPacket(io, rxPkt, mifBytes);
    ev = io->pendingIrqs; io->pendingIrqs = 0;
    io->nowUs = slot8SeenUs + 5000u;
    io->gp2 += 5000u;
    engine->discoveryTx.nextMifUs = slot8SeenUs + 800000u;
    engine->discoveryTx.nextPsfUs = slot8SeenUs + 800000u;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    DrainPendingRadioIrqs(io, engine);
    assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);

    /* SYN from peerA -> SYN-ACK from local -> final ACK from peerA => portBound == 1 on same token! */
    ipLen = BuildScopedTcpIp(peerA, engine->filter.local, 50123u, 8773u, 1000u, 0u, 0x02u, 0u, 0u, ipBuf);
    DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerA, 6u, io->gp2, ipBuf, ipLen));
    DrainPendingRadioIrqs(io, engine);

    ipLen = BuildScopedTcpIp(engine->filter.local, peerA, 8773u, 50123u, 5000u, 1001u, 0x12u, 0u, 0u, ipBuf);
    WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    DrainPendingRadioIrqs(io, engine);

    ipLen = BuildScopedTcpIp(peerA, engine->filter.local, 50123u, 8773u, 1001u, 5001u, 0x10u, 0u, 0u, ipBuf);
    io->nowUs += 200u; io->gp2 += 200u;
    DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerA, 6u, io->gp2, ipBuf, ipLen));
    DrainPendingRadioIrqs(io, engine);
    assert(engine->runtime.portBound == 1u && engine->runtime.portBindings == 1u);
    assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);

    /* Continuity Case 0 (Same-Batch Ordering & End-Guard mDNS Retention):
     * Enqueue local mDNS announcement at end guard (+64ms), advance across >1.05s gap (+1.20s),
     * deliver peer IPv6 mDNS query FIRST and peer MIF 100us SECOND in a single IRQ batch delayed
     * by 5ms: both orders must resync the schedule, preserve the token, and send the queued mDNS! */
    {
        uint8_t dnsFrame[600], mifFrame[600];
        size_t dnsFrameLen, mifFrameLen;
        uint32_t gp2Anchor = engine->heardPeer.gp2;
        uint32_t actionsBefore = engine->runtime.awdlActions;
        uint32_t txBefore;
        uint64_t seenBefore = engine->heardPeer.seen100ns;

        io->nowUs = slot8SeenUs + 64000u;
        io->gp2 = gp2Anchor + 64000u;
        ipLen = BuildRealMdnsAnnouncementIp(engine->filter.local, ipBuf);
        WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(lease.port.tx.count == 1u);

        io->nowUs = slot8SeenUs + 1116000u;
        io->gp2 = gp2Anchor + 1116000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(lease.port.tx.count == 1u); /* Retained across >1.05s gap on same proven binding! */

        ipLen = BuildRealMdnsQueryIp(peerA, ipBuf);
        dnsFrameLen = BuildPeerIpv6RxMpdu(dnsFrame, expectedMdnsDa, peerA, 6u, gp2Anchor + 1200000u, ipBuf, ipLen);
        mifFrameLen = BuildIos26PeerMif(mifFrame, peerA, 6u, 32u, 64u, 28u, gp2Anchor + 1200100u);
        io->nowUs = slot8SeenUs + 1205000u;
        io->gp2 = gp2Anchor + 1205000u;
        slot8SeenUs = slot8SeenUs + 1200100u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        DeliverRxPacket(io, dnsFrame, dnsFrameLen); /* Data FIRST */
        DeliverRxPacket(io, mifFrame, mifFrameLen); /* MIF 100us SECOND */
        txBefore = engine->runtime.dataSubmitted;
        DrainPendingRadioIrqs(io, engine);
        if (engine->runtime.dataSubmitted == txBefore) {
            assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
            DrainPendingRadioIrqs(io, engine);
        }
        assert(engine->runtime.awdlActions == actionsBefore + 1u);
        assert(engine->heardPeer.seen100ns > seenBefore);
        assert(engine->runtime.dataSubmitted == txBefore + 1u);
        assert(lease.port.tx.count == 0u);
        assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);
        /* Drain the received peer mDNS query so port RX starts clean */
        {
            uint8_t drainBuf[1500], readHdr[12] = { 1, 0, 0, 0 };
            size_t drainUsed = 0;
            unsigned b;
            for (b = 0; b < 8u; ++b) readHdr[4u + b] = (uint8_t)(token >> (8u * b));
            assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
                readHdr, sizeof(readHdr), drainBuf, sizeof(drainBuf), io->nowUs * 10u, &drainUsed) == 0);
            assert(drainUsed == ipLen);
        }
    }

    /* Continuity Case 1: 1.2s announcement gap (> 1.05s prediction expiry) pauses TX,
     * preserves proven binding token, and resumes TX immediately on fresh MIF at 1.2s! */
    io->nowUs = slot8SeenUs + 1120000u; /* 1.12s since last MIF */
    io->gp2 = engine->heardPeer.gp2 + 1120000u;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    ipLen = BuildScopedTcpIp(engine->filter.local, peerA, 8773u, 50123u, 5001u, 1001u, 0x18u, 0x5au, 64u, ipBuf);
    WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
    baseDataSubmitted = engine->runtime.dataSubmitted;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    assert(engine->runtime.portBound == 1u);
    assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);
    assert(engine->runtime.dataSubmitted == baseDataSubmitted); /* TX paused on expired schedule! */
    DrainPendingRadioIrqs(io, engine);

    /* At 1.20s, fresh MIF from Peer A arrives in slot 8 -> resyncs & transmits queued packet on SAME token! */
    io->nowUs = slot8SeenUs + 1200000u;
    io->gp2 = engine->heardPeer.gp2 + 1200000u;
    slot8SeenUs = io->nowUs;
    mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 35u, io->gp2);
    DeliverRxPacket(io, rxPkt, mifBytes);
    ev = io->pendingIrqs; io->pendingIrqs = 0;
    io->nowUs = slot8SeenUs + 5000u;
    io->gp2 += 5000u;
    engine->discoveryTx.nextMifUs = slot8SeenUs + 800000u;
    engine->discoveryTx.nextPsfUs = slot8SeenUs + 800000u;
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    if (engine->runtime.dataSubmitted == baseDataSubmitted) {
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    }
    assert(engine->runtime.dataSubmitted == baseDataSubmitted + 1u);
    DrainPendingRadioIrqs(io, engine);
    assert(engine->runtime.portBound == 1u && engine->runtime.portBindings == 1u);
    assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);

    /* Continuity Case 2: Continuous valid incoming IPv6 data across 4 cycles (~4.20s > 3.15s idle limit!)
     * without MIF keeps the active binding alive while TX stays paused, then resumes TX on fresh MIF! */
    {
        unsigned stepIdx;
        uint32_t baseGp2 = io->gp2 - 5000u;
        for (stepIdx = 1u; stepIdx <= 4u; ++stepIdx) {
            uint8_t rxReadBuf[1500];
            uint8_t readReq[12] = { 1, 0, 0, 0 };
            size_t readUsed = 0;
            uint64_t midUs = slot8SeenUs + (uint64_t)(stepIdx - 1u) * MarcoPeerCycleUs + 550000u;
            uint64_t targetUs = slot8SeenUs + (uint64_t)stepIdx * MarcoPeerCycleUs + 10000u;
            unsigned b;
            for (b = 0; b < 8u; ++b) readReq[4u + b] = (uint8_t)(token >> (8u * b));

            io->nowUs = midUs;
            io->gp2 = baseGp2 + (uint32_t)(midUs - slot8SeenUs);
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);

            io->nowUs = targetUs; /* up to ~4.20s since MIF! */
            io->gp2 = baseGp2 + (uint32_t)(targetUs - slot8SeenUs);
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
            ipLen = BuildScopedTcpIp(peerA, engine->filter.local, 50123u, 8773u,
                1001u + stepIdx * 32u, 5065u, 0x18u, (uint8_t)stepIdx, 32u, ipBuf);
            DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerA, 6u, io->gp2, ipBuf, ipLen));
            DrainPendingRadioIrqs(io, engine);
            assert(engine->runtime.portBound == 1u);
            assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);
            assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
                readReq, sizeof(readReq), rxReadBuf, sizeof(rxReadBuf), io->nowUs * 10u, &readUsed) == 0);
            assert(readUsed == ipLen);
        }
        /* Fresh MIF at ~4.25s resynchronizes without rebinding! */
        io->nowUs = slot8SeenUs + 4u * MarcoPeerCycleUs + 60000u;
        io->gp2 = baseGp2 + 4u * MarcoPeerCycleUs + 60000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        slot8SeenUs = io->nowUs;
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 90u, io->gp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs = slot8SeenUs + 5000u;
        io->gp2 += 5000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(engine->runtime.portBound == 1u && engine->runtime.portBindings == 1u);
        assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);
    }

    /* Continuity Case 2B: Air MPDU counter excludes internal setup replies, MIF arriving 2ms before
     * idle cutoff drained 5ms later preserves binding & queued mDNS, and severely backlogged data
     * with unverified air time does NOT extend peer liveness! */
    assert(engine->diag.rxMpduPackets > 0u && engine->diag.rxMpduPackets < engine->runtime.packets);
    {
        uint32_t anchorGp2 = engine->heardPeer.gp2;
        uint32_t txBeforeCutoff;
        uint64_t lastActiveBeforeBacklog;
        uint8_t drainBuf[1500], readHdr[12] = { 1, 0, 0, 0 };
        size_t drainUsed = 0;
        unsigned b;

        /* Advance 20.48ms into slot 8 with valid Peer A data so cutoffUs lands inside slot 8 (+3,166,208 us) */
        io->nowUs = slot8SeenUs + 20600u;
        io->gp2 = anchorGp2 + 20600u;
        ipLen = BuildRealMdnsQueryIp(peerA, ipBuf);
        DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, expectedMdnsDa, peerA, 6u, anchorGp2 + 20480u, ipBuf, ipLen));
        DrainPendingRadioIrqs(io, engine);
        for (b = 0; b < 8u; ++b) readHdr[4u + b] = (uint8_t)(token >> (8u * b));
        assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
            readHdr, sizeof(readHdr), drainBuf, sizeof(drainBuf), io->nowUs * 10u, &drainUsed) == 0);

        /* Enqueue mDNS announcement at end guard (+64ms) */
        io->nowUs = slot8SeenUs + 64000u;
        io->gp2 = anchorGp2 + 64000u;
        ipLen = BuildRealMdnsAnnouncementIp(engine->filter.local, ipBuf);
        WritePortPacket(&lease, (uintptr_t)0x4001u, ep, token, ipBuf, ipLen, io->nowUs * 10u);
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(lease.port.tx.count == 1u);

        io->nowUs = slot8SeenUs + 800000u; io->gp2 = anchorGp2 + 800000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        io->nowUs = slot8SeenUs + 1600000u; io->gp2 = anchorGp2 + 1600000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        io->nowUs = slot8SeenUs + 2400000u; io->gp2 = anchorGp2 + 2400000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        io->nowUs = slot8SeenUs + 3000000u; io->gp2 = anchorGp2 + 3000000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);

        /* MIF arrives at +3,164,160 us (2,048 us BEFORE 3,166,208 us cutoff), drained 5 ms later at +3,169,160 us! */
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 289u, 46u, 91u, anchorGp2 + 3164160u);
        io->nowUs = slot8SeenUs + 3169160u;
        io->gp2 = anchorGp2 + 3169160u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        DeliverRxPacket(io, rxPkt, mifBytes);
        txBeforeCutoff = engine->runtime.dataSubmitted;
        engine->discoveryTx.nextMifUs = io->nowUs + 800000u;
        engine->discoveryTx.nextPsfUs = io->nowUs + 800000u;
        DrainPendingRadioIrqs(io, engine);
        if (engine->runtime.dataSubmitted == txBeforeCutoff) {
            assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
            DrainPendingRadioIrqs(io, engine);
        }
        assert(engine->runtime.portBound == 1u && engine->runtime.portBindings == 1u);
        assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == token);
        assert(engine->runtime.dataSubmitted == txBeforeCutoff + 1u && lease.port.tx.count == 0u);
        slot8SeenUs = engine->heardPeer.seen100ns / 10u;

        /* Severely backlogged data (air GP2 +20ms after MIF, dequeued at +1.25s -> unverified air time)
         * is delivered to the bound port without extending lastActive100ns! */
        lastActiveBeforeBacklog = engine->heardPeer.lastActive100ns;
        io->nowUs = slot8SeenUs + 800000u; io->gp2 = engine->heardPeer.gp2 + 800000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        io->nowUs = slot8SeenUs + 1250000u; io->gp2 = engine->heardPeer.gp2 + 1250000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        ipLen = BuildScopedTcpIp(peerA, engine->filter.local, 50123u, 8773u, 1193u, 5065u, 0x18u, 0x77u, 16u, ipBuf);
        DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerA, 6u, engine->heardPeer.gp2 + 20000u, ipBuf, ipLen));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.lastActive100ns == lastActiveBeforeBacklog);
        for (b = 0; b < 8u; ++b) readHdr[4u + b] = (uint8_t)(token >> (8u * b));
        assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
            readHdr, sizeof(readHdr), drainBuf, sizeof(drainBuf), io->nowUs * 10u, &drainUsed) == 0);
        assert(drainUsed == ipLen);
    }

    /* Continuity Case 3: True disconnect (>= 3.2s idle) cleans old binding, then Peer B gets new token! */
    io->nowUs = slot8SeenUs + 800000u; io->gp2 += 800000u;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    io->nowUs = slot8SeenUs + 1600000u; io->gp2 += 800000u;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    io->nowUs = slot8SeenUs + 2400000u; io->gp2 += 800000u;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    io->nowUs = slot8SeenUs + 3250000u; io->gp2 += 850000u;
    assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
    DrainPendingRadioIrqs(io, engine);
    assert(engine->runtime.portBound == 0u && engine->heardPeer.generation == 0u);
    assert(ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0u);

    /* Peer B arrives -> opens new binding token2 != token; then Peer A replaces unproven Peer B after 1.15s; then lease end cleans binding! */
    {
        uint64_t tokenB, tokenA2;
        uint32_t baseGp2;
        slot8SeenUs = io->nowUs;
        baseGp2 = io->gp2;
        mifBytes = BuildIos26PeerMif(rxPkt, peerB, 6u, 32u, 64u, 4u, io->gp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs = slot8SeenUs + 5000u; io->gp2 = baseGp2 + 5000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        tokenB = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
        assert(tokenB != 0u && tokenB != token);

        /* Unproven Peer B schedule expires at +1.15s, Peer A sends MIF -> Peer B cleaned, Peer A gets tokenA2 != tokenB! */
        io->nowUs = slot8SeenUs + 1150000u; io->gp2 = baseGp2 + 1150000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        slot8SeenUs = io->nowUs;
        baseGp2 = io->gp2;
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 6u, io->gp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs = slot8SeenUs + 5000u; io->gp2 = baseGp2 + 5000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        tokenA2 = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
        assert(tokenA2 != 0u && tokenA2 != tokenB);

        /* Lease end cleans binding immediately! */
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x4001u);
        io->nowUs += 1000u; io->gp2 += 1000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.generation == 0u && engine->discoveryTx.proof.ownerEpoch == 0u);
    }

    /* --- Part A2: Cross-cycle 1.05s Solicited NA bind, non-TCP background rotation, and single-peer quiet recovery --- */
    {
        uint64_t anchorUs = io->nowUs;
        uint32_t anchorGp2 = io->gp2;
        uint32_t step;
        uint32_t baseAnswers = engine->runtime.solicitedAnswers;
        uint32_t baseBindings = engine->runtime.portBindings;
        uint8_t naIp[128];
        size_t naLen;
        uint64_t tokBg, tokPhone, tokSingle;

        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        /* 1. Background passerby peerA arrives on Ch 6 -> triggers unicast NS (MarcoUmdfSendProbe) in slot 8 */
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 11u, anchorGp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs = anchorUs + 5000u; io->gp2 = anchorGp2 + 5000u;
        engine->discoveryTx.nextMifUs = io->nowUs + 800000u;
        engine->discoveryTx.nextPsfUs = io->nowUs + 800000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
        DrainPendingRadioIrqs(io, engine);
        if (!engine->runtime.confirmedProbes) {
            assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
            DrainPendingRadioIrqs(io, engine);
        }
        assert(engine->runtime.confirmedProbes >= 1u);
        assert(engine->discoveryTx.proof.until >= io->nowUs * 10u + 20000000u);
        tokBg = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
        assert(tokBg != 0u);

        /* 2. Cross-cycle (+1.05s > old 500ms limit!) Solicited NA from peerA proves ND binding (tcpProven == 0) */
        anchorUs += MarcoPeerCycleUs;
        anchorGp2 += MarcoPeerCycleUs;
        io->nowUs = anchorUs + 4000u; io->gp2 = anchorGp2 + 4000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, 96u, 64u, 12u, anchorGp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        DrainPendingRadioIrqs(io, engine);
        io->nowUs = anchorUs + 8000u; io->gp2 = anchorGp2 + 8000u;
        MarcoMakeNeighborAnswer(peerA, engine->filter.local, naIp);
        naLen = MarcoNeighborProbeBytes;
        DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerA, 6u, io->gp2, naIp, naLen));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->runtime.solicitedAnswers == baseAnswers + 1u);
        assert(engine->runtime.portBindings == baseBindings + 1u);
        assert(engine->runtime.portBound == 1u && engine->discoveryTx.proof.tcpProven == 0u);

        /* 3. peerA keeps sending MIFs without any AirDrop query or TCP past 8.8s dwell -> rotates into cooldown! */
        for (step = 2u; step <= 10u; ++step) {
            anchorUs += MarcoPeerCycleUs;
            anchorGp2 += MarcoPeerCycleUs;
            io->nowUs = anchorUs; io->gp2 = anchorGp2;
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
            engine->discoveryTx.nextMifUs = io->nowUs + 800000u;
            engine->discoveryTx.nextPsfUs = io->nowUs + 800000u;
            mifBytes = BuildIos26PeerMif(rxPkt, peerA, 6u, (uint16_t)(32u + 64u * step), 64u, (uint16_t)(12u + step), anchorGp2);
            DeliverRxPacket(io, rxPkt, mifBytes);
            DrainPendingRadioIrqs(io, engine);
            io->nowUs += 5000u; io->gp2 += 5000u;
            assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
            DrainPendingRadioIrqs(io, engine);
        }
        assert(engine->heardPeer.generation == 0u && engine->runtime.portBound == 0u);

        /* 4. Immediate MIF from cooled-down peerA is ignored; peerB MIF immediately wins & completes TCP 3WHS! */
        io->nowUs += 20000u; io->gp2 += 20000u;
        DeliverRxPacket(io, rxPkt, BuildIos26PeerMif(rxPkt, peerA, 6u, 48u, 64u, 25u, io->gp2));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.generation == 0u);

        io->nowUs += 20000u; io->gp2 += 20000u;
        slot8SeenUs = io->nowUs;
        DeliverRxPacket(io, rxPkt, BuildIos26PeerMif(rxPkt, peerB, 6u, 32u, 64u, 26u, io->gp2));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.generation != 0u && memcmp(engine->filter.peer, peerB, 6u) == 0);
        tokPhone = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
        assert(tokPhone != 0u && tokPhone != tokBg);

        ipLen = BuildScopedTcpIp(peerB, engine->filter.local, 51234u, 8773u, 2000u, 0u, 0x02u, 0u, 0u, ipBuf);
        DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerB, 6u, io->gp2 + 4000u, ipBuf, ipLen));
        DrainPendingRadioIrqs(io, engine);
        ipLen = BuildScopedTcpIp(engine->filter.local, peerB, 8773u, 51234u, 6000u, 2001u, 0x12u, 0u, 0u, ipBuf);
        WritePortPacket(&lease, (uintptr_t)0x4001u, ep, tokPhone, ipBuf, ipLen, (io->nowUs + 5000u) * 10u);
        io->nowUs += 5000u; io->gp2 += 5000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        ipLen = BuildScopedTcpIp(peerB, engine->filter.local, 51234u, 8773u, 2001u, 6001u, 0x10u, 0u, 0u, ipBuf);
        io->nowUs += 200u; io->gp2 += 200u;
        DeliverRxPacket(io, rxPkt, BuildPeerIpv6RxMpdu(rxPkt, engine->filter.local, peerB, 6u, io->gp2, ipBuf, ipLen));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->runtime.portBound == 1u && engine->discoveryTx.proof.tcpProven == 1u);

        /* Release lease so peerB clears cleanly, verify 2.0s stays cooled down and >6.5s recovers peerA! */
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x4001u);
        io->nowUs += 1000u; io->gp2 += 1000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);

        io->nowUs += 2000000u; io->gp2 += 2000000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        DeliverRxPacket(io, rxPkt, BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 29u, io->gp2));
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.generation == 0u);

        io->nowUs += 5000000u; io->gp2 += 5000000u; /* cumulative ~7.0s > 6.5s quiet reset */
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
        DeliverRxPacket(io, rxPkt, BuildIos26PeerMif(rxPkt, peerA, 6u, 32u, 64u, 30u, io->gp2));
        DrainPendingRadioIrqs(io, engine);
        tokSingle = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
        assert(tokSingle != 0u && memcmp(engine->filter.peer, peerA, 6u) == 0);

        /* --- Part A3: Legacy ch-seq v[1]==0/1, Fixed-Ch6 multi-hop 16-slot MIF, unsplit QoS A-MSDU + FCS, & 1.5s preemption --- */
        {
            static const uint8_t topMaster[6] = { 0x02, 0xcc, 0x11, 0x22, 0x33, 0x44 };
            static const uint8_t awdlBss[6] = { 0, 0x25, 0, 0xff, 0x94, 0x73 };
            static const uint8_t awdlDataHdr[16] = { 0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 1, 0, 0, 0, 0x86, 0xdd };
            static const uint8_t multiMdnsQuery[] = {
                0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                15, '_', 'c', 'o', 'm', 'p', 'a', 'n', 'i', 'o', 'n', '-', 'l', 'i', 'n', 'k',
                4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0x00, 0x0c, 0x00, 0x01,
                8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 0xc0, 28,
                0x00, 0x0c, 0x00, 0x01
            };
            MarcoAwdlRxEvent rxEv;
            MarcoAwdlRxFilter f6;
            MarcoHeardSchedule hs;
            uint8_t legPkt[512], adv[MarcoLocalActionMax];
            uint8_t *mac = legPkt + 72u, *sync = mac + 43u, *tlv18 = sync + 73u + 3u, *v2 = tlv18 + 41u + 3u;
            size_t legLen, advLen;
            unsigned k;

            /* 1. Test Type 1 Legacy channel sequence (flags+ch) & Type 3 Ch6 opclass 83 */
            legLen = BuildIos26PeerMif(legPkt, peerB, 6u, 32u, 64u, 40u, io->gp2 + 100u);
            memset(sync + 33u + 6u, 0xffu, 32u);
            sync[33u + 1u] = 1u;
            sync[33u + 6u + 2u * 8u] = 0x2bu; sync[33u + 6u + 2u * 8u + 1u] = 6u;
            memset(tlv18 + 6u, 0xffu, 32u);
            tlv18[1u] = 1u;
            tlv18[6u + 2u * 8u] = 0x2bu; tlv18[6u + 2u * 8u + 1u] = 6u;
            memcpy(sync + 21u, topMaster, 6u);
            memcpy(v2, topMaster, 6u);
            memcpy(v2 + 6u, peerB, 6u);
            MarcoGen3Le(v2 + 16u, 1u, 4);
            MarcoGen3Le(v2 + 20u, 340u, 4);
            memset(&f6, 0, sizeof(f6));
            memcpy(f6.local, engine->filter.local, 6u);
            f6.channel = 6u;
            assert(MarcoRxReadAwdlMpdu(5u, &f6, legPkt, legLen, &rxEv) == MarcoAwdlRxAction);
            assert(MarcoHeardAction(&rxEv, 81u, &hs) == 1);
            assert(hs.directMaster == 1u && hs.peerHeight == 1u && hs.channels[8] == 6u && hs.classes[8] == 81u && !hs.channels[0]);
            tlv18[1u] = 3u;
            tlv18[6u + 2u * 8u] = 6u; tlv18[6u + 2u * 8u + 1u] = 83u;
            assert(MarcoRxReadAwdlMpdu(5u, &f6, legPkt, legLen, &rxEv) == MarcoAwdlRxAction);
            assert(MarcoHeardAction(&rxEv, 81u, &hs) == 1 && hs.classes[8] == 81u);

            /* 2. Keep silent peerA alive across 1 cycle (still MarcoHeardCurrent), then preempt at +1.6s with peerB! */
            io->nowUs += 1000000u; io->gp2 += 1000000u;
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
            engine->discoveryTx.nextMifUs = io->nowUs + 800000u;
            engine->discoveryTx.nextPsfUs = io->nowUs + 800000u;
            DeliverRxPacket(io, rxPkt, BuildIos26PeerMif(rxPkt, peerA, 6u, 96u, 64u, 31u, io->gp2));
            DrainPendingRadioIrqs(io, engine);
            assert(memcmp(engine->filter.peer, peerA, 6u) == 0);

            io->nowUs += 600000u; io->gp2 += 600000u; /* +1.6s total since peerA opened, still current, trafficSeen == 0 */
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u) == 0);
            legLen = BuildIos26PeerMif(legPkt, peerB, 6u, 32u, 64u, 41u, io->gp2);
            sync = legPkt + 72u + 43u; tlv18 = sync + 73u + 3u; v2 = tlv18 + 41u + 3u;
            memcpy(sync + 21u, topMaster, 6u);
            memcpy(v2, topMaster, 6u);
            memcpy(v2 + 6u, peerB, 6u);
            MarcoGen3Le(v2 + 16u, 1u, 4);
            MarcoGen3Le(v2 + 20u, 340u, 4);
            DeliverRxPacket(io, legPkt, legLen);
            DrainPendingRadioIrqs(io, engine);
            assert(memcmp(engine->filter.peer, peerB, 6u) == 0);

            /* Fixed-Ch6 single-channel Presence::Fixed emits all 16 slots = (6,81) and height = 2! */
            advLen = MarcoScheduledAction(adv, engine->filter.local, 6u, 81u, 5u,
                engine->discoveryTx.epochUs, io->nowUs, 1, &engine->heardPeer, engine->filter.peer,
                &engine->policy.active, io->nowUs * 10u, 0);
            assert(advLen == 273u);
            assert(MarcoDiscoveryAction(adv + 24u, advLen - 24u, engine->filter.local, 6u, 81u,
                (uint32_t)io->nowUs, &engine->policy.active, engine->filter.peer) == 1);
            for (k = 0; k < 16u; ++k) {
                assert(adv[40u + 76u + 24u + 3u + 6u + 2u * k] == 6u);
                assert(adv[40u + 76u + 24u + 3u + 7u + 2u * k] == 81u);
            }
            assert(adv[40u + 76u + 3u + 3u] == 2u);

            /* 3. Unsplit QoS A-MSDU with trailing unmarked CRC-32 FCS delivers 2 IPv6 packets, rejects FragAttacks spoof! */
            {
                uint8_t amsdu[1200], *amMac = amsdu + 72u, *sub1, *sub2;
                uint8_t udpQuery[256], tcpSyn[128], drainBuf[1500], readHdr[12] = { 1, 0, 0, 0 };
                size_t udpIpLen, tcpIpLen, sub1PayloadLen, sub2PayloadLen, sub1Total, pad1, mpduLen, drainUsed = 0;
                uint32_t fcs, ipv6Before = engine->runtime.awdlIpv6;
                uint64_t tokB2 = ReadBindingToken(&lease, (uintptr_t)0x4001u, ep, io->nowUs * 10u);
                unsigned b;

                memset(udpQuery, 0, sizeof(udpQuery));
                udpIpLen = 40u + 8u + sizeof(multiMdnsQuery);
                udpQuery[0] = 0x60u; udpQuery[4] = (uint8_t)((udpIpLen - 40u) >> 8); udpQuery[5] = (uint8_t)(udpIpLen - 40u);
                udpQuery[6] = 17u; udpQuery[7] = 255u;
                MarcoPortAddress(peerB, udpQuery + 8u);
                MarcoPortAddress(engine->filter.local, udpQuery + 24u);
                udpQuery[40] = 0x14u; udpQuery[41] = 0xe9u;
                udpQuery[42] = 0x14u; udpQuery[43] = 0xe9u;
                udpQuery[44] = udpQuery[4]; udpQuery[45] = udpQuery[5];
                memcpy(udpQuery + 48u, multiMdnsQuery, sizeof(multiMdnsQuery));
                SetIpv6TransportChecksum(udpQuery, udpIpLen, 46u);

                tcpIpLen = BuildScopedTcpIp(peerB, engine->filter.local, 52222u, 8773u, 3000u, 0u, 0x02u, 0u, 0u, tcpSyn);

                memset(amsdu, 0, sizeof(amsdu));
                amMac[0] = 0x88u;
                memcpy(amMac + 4u, engine->filter.local, 6u);
                memcpy(amMac + 10u, peerB, 6u);
                memcpy(amMac + 16u, awdlBss, 6u);
                amMac[24] = 0x80u;

                sub1 = amMac + 26u + 2u;
                sub1PayloadLen = 16u + udpIpLen;
                memcpy(sub1, engine->filter.local, 6u);
                memcpy(sub1 + 6u, peerB, 6u);
                sub1[12] = (uint8_t)(sub1PayloadLen >> 8); sub1[13] = (uint8_t)sub1PayloadLen;
                memcpy(sub1 + 14u, awdlDataHdr, 16u);
                memcpy(sub1 + 30u, udpQuery, udpIpLen);
                sub1Total = 14u + sub1PayloadLen;
                pad1 = (4u - (sub1Total & 3u)) & 3u;

                sub2 = sub1 + sub1Total + pad1;
                sub2PayloadLen = 16u + tcpIpLen;
                memcpy(sub2, engine->filter.local, 6u);
                memcpy(sub2 + 6u, peerB, 6u);
                sub2[12] = (uint8_t)(sub2PayloadLen >> 8); sub2[13] = (uint8_t)sub2PayloadLen;
                memcpy(sub2 + 14u, awdlDataHdr, 16u);
                memcpy(sub2 + 30u, tcpSyn, tcpIpLen);

                mpduLen = (size_t)((sub2 + 14u + sub2PayloadLen) - amMac) + 4u;
                fcs = MarcoCrc32Ieee80211(amMac, 26u, sub1, (size_t)((sub2 + 14u + sub2PayloadLen) - sub1));
                MarcoGen3Le(amMac + mpduLen - 4u, fcs, 4);
                MarcoGen3Le(amsdu, (uint32_t)(68u + mpduLen), 2);
                amsdu[4] = 0xc1u; amsdu[7] = 0x80u;
                MarcoGen3Le(amsdu + 8u, (uint32_t)mpduLen, 2);
                amsdu[8u + 3u] = 0x20u;
                amsdu[8u + 12u] = 3u;
                amsdu[8u + 42u] = 6u;
                MarcoGen3Le(amsdu + 8u + 44u, io->gp2 + 4000u, 4);

                DeliverRxPacket(io, amsdu, 72u + mpduLen);
                DrainPendingRadioIrqs(io, engine);
                assert(engine->runtime.awdlIpv6 == ipv6Before + 2u);
                assert(engine->discoveryTx.proof.trafficSeen == 1u);
                for (b = 0; b < 8u; ++b) readHdr[4u + b] = (uint8_t)(tokB2 >> (8u * b));
                assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
                    readHdr, sizeof(readHdr), drainBuf, sizeof(drainBuf), io->nowUs * 10u, &drainUsed) == 0 && drainUsed == udpIpLen);
                assert(MarcoUmdfLeasePortControl(&lease, (uintptr_t)0x4001u, ep, MarcoPortRead,
                    readHdr, sizeof(readHdr), drainBuf, sizeof(drainBuf), io->nowUs * 10u, &drainUsed) == 0 && drainUsed == tcpIpLen);

                sub1[0] = 0xaa;
                fcs = MarcoCrc32Ieee80211(amMac, 26u, sub1, (size_t)((sub2 + 14u + sub2PayloadLen) - sub1));
                MarcoGen3Le(amMac + mpduLen - 4u, fcs, 4);
                DeliverRxPacket(io, amsdu, 72u + mpduLen);
                DrainPendingRadioIrqs(io, engine);
                assert(engine->runtime.awdlIpv6 == ipv6Before + 2u);
            }
        }

        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x4001u);
        io->nowUs += 1000u; io->gp2 += 1000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
        DrainPendingRadioIrqs(io, engine);
        assert(engine->heardPeer.generation == 0u && engine->discoveryTx.proof.ownerEpoch == 0u);
    }
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);

    /* --- Part B: Multi-channel (6/81 + 44/128) preserves slots 0/10 + 16 TU multicast rule! --- */
    {
        MockPlatformDouble usDbl;
        MarcoUmdfPlatformSnapshot usPlat = { 0 };
        uint8_t *scratch = (uint8_t *)malloc(16384u);
        uint64_t slot0SeenUs;
        uint32_t slot0Gp2;
        assert(scratch != NULL);
        InitClearRealBoardDouble(&usDbl, MarcoBiosMccChina, 1, 0);
        MarcoCollectPlatformSnapshot(&usDbl, &MockPlatformOps, scratch, 16384u, &usPlat);
        assert(usPlat.effectiveRegulatoryDomain == 0u);
        usPlat.effectiveRegulatoryDomain = MarcoBiosMccChina; /* Synthetic active-plane multi-channel fixture */
        free(scratch);

        ResetMockIo(io, engine);
        io->allow5GhzIbssAndZeroGeo = 1;
        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            &usPlat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 31u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        assert(engine->runtime.allowedSocial20 == 0x07u && engine->runtime.channel == 44u);
        assert(MarcoSingleChannelPolicy(&engine->policy.active) == 0);

        assert(MarcoUmdfLeaseOpenFile(&lease, &ep));
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x4002u, ep, io->nowUs * 10u) == 0);
        StepRuntimeTicks(io, engine, 8u);
        DrainPendingRadioIrqs(io, engine);

        /* Observe iPhone MIF on ch 44/128 at slot 0 (awCounter = 0, downTu = 64). */
        slot0SeenUs = io->nowUs;
        slot0Gp2 = io->gp2;
        mifBytes = BuildIos26PeerMif(rxPkt, peerA, 44u, 0u, 64u, 1u, io->gp2);
        DeliverRxPacket(io, rxPkt, mifBytes);
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs = slot0SeenUs + 4000u; io->gp2 = slot0Gp2 + 4000u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
        /* Multi-channel: at 4000 us in slot 0 (< 16384 us 16-TU guard), unicast OK, multicast blocked! */
        assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 0) > io->nowUs * 10u);
        assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) == 0u);
        DrainPendingRadioIrqs(io, engine);
        /* At 20000 us in slot 0 (>= 16384 us), multicast IS allowed! */
        io->nowUs = slot0SeenUs + 20000u; io->gp2 = slot0Gp2 + 20000u;
        assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) > io->nowUs * 10u);

        /* Retune to slot 8 (6/81) at slot0SeenUs + 8 * 65536 us: unicast OK, multicast BLOCKED (not slot 0/10)! */
        io->nowUs = slot0SeenUs + 8u * MarcoPeerSlotUs + 20000u;
        io->gp2 = slot0Gp2 + 8u * MarcoPeerSlotUs + 20000u;
        StepRuntimeTicks(io, engine, 8u);
        DrainPendingRadioIrqs(io, engine);
        assert(engine->runtime.channel == 6u);
        assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 0) > io->nowUs * 10u);
        assert(MarcoUmdfPeerWindowUntil(engine, io->nowUs * 10u, 1) == 0u);

        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x4002u);
        /* Standalone async REPLY_ERROR when commandDeadline100ns == 0 must NOT report stale completed command! */
        assert(engine->commandDeadline100ns == 0u);
        {
            uint8_t errPkt[28] = { 0 };
            int32_t errSt;
            MarcoGen3Le(errPkt, 24u, 4);
            errPkt[4] = 2u;
            errPkt[7] = 0x80u;
            MarcoGen3Le(errPkt + 8u, 1u, 4);
            DeliverRxPacket(io, errPkt, sizeof(errPkt));
            ev = io->pendingIrqs; io->pendingIrqs = 0;
            io->nowUs += 500u; io->gp2 += 500u;
            errSt = MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev);
            assert(errSt == (int32_t)0xc0000284u);
            MarcoUmdfRadioFault(engine, errSt);
            assert(engine->runtime.phase == MarcoUmdfRtFault);
            assert(engine->diag.faultReason == 1u);
            assert(engine->diag.cmdGroup == 0u && engine->diag.cmdOpcode == 0u && engine->diag.cmdSeq == 0u);
        }
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    }

    assert(aweHost.outstandingPfns == 0u);
    free(io);
    free(engine);
}

int main(int argc, char **argv)
{
    FILE *fp;
    uint8_t *fw;
    size_t readBytes;
    MarcoAx101FirmwareLayout layout;
    uintptr_t *batchBuf;
    uint64_t *bitmap;
    uint8_t *platScratch;
    MockPlatformDouble trustedDbl = { 0 };
    MarcoUmdfPlatformSnapshot trustedPlat = { 0 };

    assert(argc == 2);
    TestPlatformParsers();

    fp = fopen(argv[1], "rb");
    assert(fp != NULL);
    fw = (uint8_t *)malloc(1530736u);
    assert(fw != NULL);
    readBytes = fread(fw, 1, 1530736u, fp);
    fclose(fp);
    assert(readBytes == 1530736u);
    assert(MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1, fw, 1530736u, &layout));

    batchBuf = (uintptr_t *)malloc(MarcoAweSteadyBatchPages * sizeof(uintptr_t));
    bitmap = (uint64_t *)malloc(MarcoAweBitmapWords * sizeof(uint64_t));
    platScratch = (uint8_t *)malloc(16384u);
    assert(batchBuf && bitmap && platScratch);

    InitClearRealBoardDouble(&trustedDbl, MarcoBiosMccChina, 1, 0);
    MarcoCollectPlatformSnapshot(&trustedDbl, &MockPlatformOps, platScratch, 16384u, &trustedPlat);
    assert(trustedPlat.effectiveRegulatoryDomain == 0u);
    trustedPlat.effectiveRegulatoryDomain = MarcoBiosMccChina; /* Explicitly labeled synthetic active-plane fixture */
    free(platScratch);

    TestPlatformEntryDoubles(fw, &layout, batchBuf, bitmap);
    TestQueueDiagAndCleanup(fw, &layout, batchBuf, bitmap, &trustedPlat);
    TestSingleChannelSlot8AndContinuity(fw, &layout, batchBuf, bitmap, &trustedPlat);
    {
        MarcoAwdlPhyPolicy pol = { 0 };
        uint8_t compat[MarcoLocalActionMax], baseline[MarcoLocalActionMax];
        uint8_t mac[6] = { 0x02u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u };
        uint8_t peer[6] = { 0x02u, 0x66u, 0x77u, 0x88u, 0x99u, 0xaau };
        size_t compatLen, baseLen;
        MarcoTcpProof proof = { 0 };
        MarcoTcpObservation synA = { 1000u, 0u, 52001u, 8773u, 0u, 0x02u };
        MarcoTcpObservation synB = { 2000u, 0u, 52002u, 8770u, 0u, 0x02u };
        MarcoTcpObservation synAckA = { 9000u, 2001u, 52002u, 8773u, 0u, 0x12u };
        MarcoTcpObservation synAckB = { 9000u, 2001u, 52002u, 8770u, 0u, 0x12u };
        pol.allowed[0] = (1u << 6);
        baseLen = MarcoScheduledAction(baseline, mac, 6u, 81u, 7u, 1000u, 1000u, 1, NULL, peer, &pol, UINT64_C(10000), 0);
        compatLen = MarcoScheduledActionEx(compat, mac, 6u, 81u, 7u, 1000u, 1000u, 1, NULL, peer, &pol, UINT64_C(10000), 0, 1);
        assert(compatLen == baseLen + 16u);
        assert(MarcoDiscoveryAction(compat + 24u, compatLen - 24u, mac, 6u, 81u, 1000u, &pol, peer) == 1);
        assert(MarcoTcpRememberSyn(&proof, &synA, UINT64_C(1000000)) == 1);
        assert(MarcoTcpRememberSyn(&proof, &synB, UINT64_C(2000000)) == 0);
        assert(MarcoTcpRememberSyn(&proof, &synB, UINT64_C(2600000)) == 1);
        assert(MarcoTcpMatchesSynAck(&proof, &synAckA, UINT64_C(2700000)) == 0);
        assert(MarcoTcpMatchesSynAck(&proof, &synAckB, UINT64_C(2700000)) == 1);
    }
    {
        /* Step 1 checks: PSF (>1.05s) resync when active port is open, non-Slot-8 Fixed-Ch6 MIF,
         * non-AirDrop peer mDNS dwell/cooldown clear, and Slot-8 IPv6 priority over overdue MIF/PSF. */
        static const uint8_t peerMac[6] = { 0x02u, 0xaa, 0x11, 0x22, 0x33, 0x55 };
        static const uint8_t companionQ[] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            15, '_', 'c', 'o', 'm', 'p', 'a', 'n', 'i', 'o', 'n', '-', 'l', 'i', 'n', 'k',
            4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0x00, 0x0c, 0x00, 0x01
        };
        MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x400000u };
        static MarcoUmdfDiscoveryLease lease;
        MarcoUmdfRadioEngine *eng = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*eng));
        MockRadioIo *io2 = (MockRadioIo *)calloc(1, sizeof(*io2));
        MarcoUmdfAliveStage st2 = 0;
        uint64_t ep2 = 0, tok2 = 0, s8Us, graceBefore;
        uint8_t pkt[600], frame[MarcoLocalActionMax], ipBuf[512];
        size_t len, ipLen;
        uint32_t ev2, dataBefore;
        MarcoAwdlRxEvent rxEv;
        MarcoHeardPeer savedPeer;
        MarcoAwdlRxFilter savedFilter;
        static const uint8_t expectedMdnsDa2[6] = { 0x33u, 0x33u, 0x00u, 0x00u, 0x00u, 0xfbu };
        assert(eng && io2);
        MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
        eng->lease = &lease;
        ResetMockIo(io2, eng);
        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io2, &MockIoOps, 0, 1,
            &trustedPlat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 32u, eng, &st2) == 0);
        StepRuntimeTicks(io2, eng, 12u);
        assert(MarcoUmdfLeaseOpenFile(&lease, &ep2));
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
        StepRuntimeTicks(io2, eng, 8u);
        assert(eng->discoveryTx.grant.stage == 4u);

        s8Us = io2->nowUs;
        io2->gp2 = 300000u;
        len = BuildIos26PeerMif(pkt, peerMac, 6u, 32u, 64u, 10u, io2->gp2);
        DeliverRxPacket(io2, pkt, len);
        ev2 = io2->pendingIrqs; io2->pendingIrqs = 0;
        io2->nowUs = s8Us + 5000u; io2->gp2 += 5000u;
        assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, ev2) == 0);
        DrainPendingRadioIrqs(io2, eng);
        tok2 = ReadBindingToken(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u);
        assert(tok2 != 0u);

        /* Background _companion-link._tcp.local must NOT extend grace or clear cooldown,
         * while Share-Sheet _asquic._udp.local extends grace AND clears cooldown! */
        MarcoUmdfRecordPeerCooldown(&eng->discoveryTx, peerMac, io2->nowUs * 10u, 0);
        assert(MarcoUmdfIsPeerCooledDown(eng, peerMac, io2->nowUs * 10u) == 1);
        graceBefore = eng->discoveryTx.proof.discoveryGraceUntil100ns;
        memset(ipBuf, 0, 48u + sizeof(companionQ));
        ipLen = 40u + 8u + sizeof(companionQ);
        ipBuf[0] = 0x60u; ipBuf[4] = (uint8_t)((ipLen - 40u) >> 8); ipBuf[5] = (uint8_t)(ipLen - 40u);
        ipBuf[6] = 17u; ipBuf[7] = 255u;
        MarcoPortAddress(peerMac, ipBuf + 8u);
        ipBuf[24] = 0xffu; ipBuf[25] = 0x02u; ipBuf[39] = 0xfbu;
        ipBuf[40] = 0x14u; ipBuf[41] = 0xe9u; ipBuf[42] = 0x14u; ipBuf[43] = 0xe9u;
        ipBuf[44] = ipBuf[4]; ipBuf[45] = ipBuf[5];
        memcpy(ipBuf + 48u, companionQ, sizeof(companionQ));
        SetIpv6TransportChecksum(ipBuf, ipLen, 46u);
        DeliverRxPacket(io2, pkt, BuildPeerIpv6RxMpdu(pkt, expectedMdnsDa2, peerMac, 6u, io2->gp2, ipBuf, ipLen));
        DrainPendingRadioIrqs(io2, eng);
        assert(eng->discoveryTx.proof.trafficSeen == 0u);
        assert(eng->discoveryTx.proof.discoveryGraceUntil100ns == graceBefore);
        assert(MarcoUmdfIsPeerCooledDown(eng, peerMac, io2->nowUs * 10u) == 1);

        {
            static const uint8_t asquicQ[] = {
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                7, '_', 'a', 's', 'q', 'u', 'i', 'c', 4, '_', 'u', 'd', 'p',
                5, 'l', 'o', 'c', 'a', 'l', 0, 0x00, 0x0c, 0x00, 0x01
            };
            ipLen = 40u + 8u + sizeof(asquicQ);
            ipBuf[4] = (uint8_t)((ipLen - 40u) >> 8); ipBuf[5] = (uint8_t)(ipLen - 40u);
            ipBuf[44] = ipBuf[4]; ipBuf[45] = ipBuf[5];
            memcpy(ipBuf + 48u, asquicQ, sizeof(asquicQ));
            ipBuf[46] = 0u; ipBuf[47] = 0u;
            SetIpv6TransportChecksum(ipBuf, ipLen, 46u);
            DeliverRxPacket(io2, pkt, BuildPeerIpv6RxMpdu(pkt, expectedMdnsDa2, peerMac, 6u, io2->gp2, ipBuf, ipLen));
            DrainPendingRadioIrqs(io2, eng);
            assert(eng->discoveryTx.proof.trafficSeen == 1u);
            assert(eng->discoveryTx.proof.discoveryGraceUntil100ns > graceBefore);
            assert(MarcoUmdfIsPeerCooledDown(eng, peerMac, io2->nowUs * 10u) == 0);
        }

        /* Fixed-Ch6 MIF in Slot 0 (peer schedule has channel 0 in slot 0!) succeeds! */
        {
            size_t advLen = MarcoScheduledActionEx(frame, eng->filter.local, 6u, 81u, 1u,
                eng->discoveryTx.epochUs, s8Us + 8u * MarcoPeerSlotUs, 1,
                &eng->heardPeer, eng->filter.peer, &eng->policy.active, (s8Us + 8u * MarcoPeerSlotUs) * 10u, 0, 1);
            assert(advLen > 0u);
            assert(MarcoDiscoveryAction(frame + 24u, advLen - 24u, eng->filter.local, 6u, 81u,
                (uint32_t)(s8Us + 8u * MarcoPeerSlotUs), &eng->policy.active, eng->filter.peer) == 1);
        }

        /* PSF (subtype==0) after >1.05s gap: fails when hasActivePort==0, resyncs when hasActivePort==1! */
        io2->nowUs = s8Us + MarcoPeerCycleUs + 20000u;
        io2->gp2 = 300000u + MarcoPeerCycleUs + 20000u;
        assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
        len = BuildIos26PeerMif(pkt, peerMac, 6u, 32u, 64u, 12u, io2->gp2);
        pkt[72u + 30u] = 0u; /* PSF */
        assert(MarcoRxReadAwdlMpdu(5u, &eng->filter, pkt, len, &rxEv) == MarcoAwdlRxAction);
        savedPeer = eng->heardPeer; savedFilter = eng->filter;
        assert(MarcoObserveHeardPeerAt(&savedPeer, &savedFilter, &rxEv, eng->runtime.generation,
            io2->nowUs * 10u, io2->nowUs * 10u, eng->phy.operatingClass, 0) == 0);
        DeliverRxPacket(io2, pkt, len);
        ev2 = io2->pendingIrqs; io2->pendingIrqs = 0;
        io2->nowUs += 5000u; io2->gp2 += 5000u;
        /* Queue mDNS announcement + make MIF overdue -> Slot 8 MUST prioritize DataTX over MIF! */
        ipLen = BuildRealMdnsAnnouncementIp(eng->filter.local, ipBuf);
        WritePortPacket(&lease, (uintptr_t)0x5001u, ep2, tok2, ipBuf, ipLen, io2->nowUs * 10u);
        eng->discoveryTx.nextMifUs = io2->nowUs - 1000u;
        dataBefore = eng->runtime.dataSubmitted;
        assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, ev2) == 0);
        assert(eng->runtime.awdlActions == 2u);
        assert(eng->runtime.dataSubmitted == dataBefore + 1u);
        DrainPendingRadioIrqs(io2, eng);
        /* 3-cycle projection + true 33:33:00:00:00:fb multicast in all slots + unicast priority + continuous clock */
        {
            uint64_t cycAnchorUs = eng->heardPeer.seen100ns / 10u;
            uint64_t savedEpochUs = eng->discoveryTx.epochUs;
            uint32_t txN = eng->runtime.dataSubmitted;
            const uint8_t *txMacDa = eng->discoveryTx.prepared.command + 32u + 4u;
            /* Cycle 3 Slot 8 (+2.11s without MIF): active port keeps TX open, passive 1-cycle rejects it. */
            {
                unsigned s0 = 0, l0 = 0;
                uint16_t a0 = 0;
                assert(MarcoHeardPosition(&eng->heardPeer.schedule, 2u * MarcoPeerCycleUs + 15000u, &s0, &l0, &a0) == 0);
                assert(MarcoHeardPositionMulti(&eng->heardPeer.schedule, 2u * MarcoPeerCycleUs + 15000u,
                    MarcoPeerActiveCycles, &s0, &l0, &a0) == 1 && s0 == 8u);
            }
            /* Pre-Slot-8 wake in Slot 7 at -5 ms before Slot 8 -> waitMs <= 6 ms (< default 10 ms). */
            io2->nowUs = cycAnchorUs + MarcoPeerCycleUs - 5000u;
            io2->gp2 = eng->heardPeer.gp2 + MarcoPeerCycleUs - 5000u;
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
            assert(MarcoUmdfComputeNextWaitMs(io2, &MockIoOps, eng) <= 6u);

            /* Non-Slot-8 single-channel check (Slot 9 in Cycle 2 where peer schedule has channel != 6):
             * unicast window MUST be 0, multicast group window MUST be open, and queued ff02::fb
             * MUST transmit with true multicast MAC 33:33:00:00:00:fb! */
            io2->nowUs = cycAnchorUs + MarcoPeerCycleUs + MarcoPeerSlotUs + 15000u;
            io2->gp2 = eng->heardPeer.gp2 + MarcoPeerCycleUs + MarcoPeerSlotUs + 15000u;
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
            assert(MarcoUmdfPeerWindowUntil(eng, io2->nowUs * 10u, 0) == 0u);
            assert(MarcoUmdfPeerWindowUntil(eng, io2->nowUs * 10u, 1) > io2->nowUs * 10u);
            ipLen = BuildRealMdnsAnnouncementIp(eng->filter.local, ipBuf);
            WritePortPacket(&lease, (uintptr_t)0x5001u, ep2, tok2, ipBuf, ipLen, io2->nowUs * 10u);
            assert(MarcoUmdfComputeNextWaitMs(io2, &MockIoOps, eng) == 1u);
            txN = eng->runtime.dataSubmitted;
            assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, 0u) == 0);
            assert(eng->runtime.dataSubmitted == txN + 1u);
            assert(memcmp(txMacDa, expectedMdnsDa2, 6u) == 0);
            assert(memcmp(io2->lastDataTxMacDa, expectedMdnsDa2, 6u) == 0);
            DrainPendingRadioIrqs(io2, eng);

            /* Second consecutive ff02::fb copy in Cycle 3 Slot 8 MUST also keep 33:33:00:00:00:fb (never toggle to peerMac)! */
            io2->nowUs = cycAnchorUs + 2u * MarcoPeerCycleUs + 15000u;
            io2->gp2 = eng->heardPeer.gp2 + 2u * MarcoPeerCycleUs + 15000u;
            assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
            assert(MarcoUmdfPeerWindowUntil(eng, io2->nowUs * 10u, 1) > io2->nowUs * 10u);
            WritePortPacket(&lease, (uintptr_t)0x5001u, ep2, tok2, ipBuf, ipLen, io2->nowUs * 10u);
            txN = eng->runtime.dataSubmitted;
            assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, 0u) == 0);
            assert(eng->runtime.dataSubmitted == txN + 1u);
            assert(memcmp(txMacDa, expectedMdnsDa2, 6u) == 0);
            assert(memcmp(io2->lastDataTxMacDa, expectedMdnsDa2, 6u) == 0);
            DrainPendingRadioIrqs(io2, eng);

            /* Post-bind Neighbor Solicitation priority reply + bound 8.8s dwell + continuous clock check */
            {
                uint8_t nsIp[MarcoNeighborProbeBytes], naIp2[MarcoNeighborProbeBytes];
                size_t rxBefore = lease.port.rx.count;
                if (!eng->discoveryTx.proof.bound) {
                    eng->discoveryTx.proof.nextProbe = 0u;
                    eng->discoveryTx.proof.tryGroup = 0u;
                    io2->nowUs += 1000u; io2->gp2 += 1000u;
                    assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, 0u) == 0);
                    DrainPendingRadioIrqs(io2, eng);
                    io2->nowUs += 200u; io2->gp2 += 200u;
                    MarcoMakeNeighborAnswer(peerMac, eng->filter.local, naIp2);
                    DeliverRxPacket(io2, pkt, BuildPeerIpv6RxMpdu(pkt, eng->filter.local, peerMac, 6u, io2->gp2, naIp2, MarcoNeighborProbeBytes));
                    DrainPendingRadioIrqs(io2, eng);
                }
                assert(eng->discoveryTx.proof.bound == 1u);
                assert(eng->discoveryTx.proof.discoveryGraceUntil100ns >= io2->nowUs * 10u + UINT64_C(85000000));

                /* Bound peer must not be silently preempted past 1.5 s when trafficSeen == 0 */
                {
                    uint8_t savedTraffic = eng->discoveryTx.proof.trafficSeen;
                    uint64_t savedOpened = eng->discoveryTx.proof.openedAt100ns;
                    eng->discoveryTx.proof.trafficSeen = 0u;
                    eng->discoveryTx.proof.openedAt100ns = io2->nowUs * 10u - UINT64_C(18000000);
                    assert(MarcoUmdfCanPreemptSilentPeer(eng, io2->nowUs * 10u) == 0);
                    eng->discoveryTx.proof.trafficSeen = savedTraffic;
                    eng->discoveryTx.proof.openedAt100ns = savedOpened;
                }

                /* Queue mDNS packet, deliver incoming NS -> NA must transmit FIRST ahead of mDNS! */
                io2->nowUs += 5000u; io2->gp2 += 5000u;
                assert(MarcoUmdfLeaseRenewFile(&lease, (uintptr_t)0x5001u, ep2, io2->nowUs * 10u) == 0);
                WritePortPacket(&lease, (uintptr_t)0x5001u, ep2, tok2, ipBuf, ipLen, io2->nowUs * 10u);
                MarcoMakeNeighborProbe(peerMac, eng->filter.local, nsIp);
                DeliverRxPacket(io2, pkt, BuildPeerIpv6RxMpdu(pkt, eng->filter.local, peerMac, 6u, io2->gp2, nsIp, MarcoNeighborProbeBytes));
                ev2 = io2->pendingIrqs; io2->pendingIrqs = 0u;
                eng->discoveryTx.proof.nextAnswer = 0u;
                assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, ev2) == 0);
                assert(lease.port.rx.count == rxBefore); /* Driver consumed NS instead of dumping to Wintun */
                assert(eng->discoveryTx.prepared.body[16u + 40u] == 136u &&
                    eng->discoveryTx.prepared.body[16u + 64u] == 2u &&
                    memcmp(eng->discoveryTx.prepared.body + 16u + 66u, eng->filter.local, 6u) == 0);
                assert(lease.port.tx.count == 1u); /* Queued mDNS yielded to NA */
                DrainPendingRadioIrqs(io2, eng);
                if (lease.port.tx.count != 0u) {
                    io2->nowUs += 1000u; io2->gp2 += 1000u;
                    assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, 0u) == 0);
                    DrainPendingRadioIrqs(io2, eng);
                }
                assert(lease.port.tx.count == 0u);

                /* Asymmetric cooldown: bound=32s vs unbound=45s; MarcoUmdfForgetPeer keeps continuous clock! */
                {
                    static const uint8_t unboundPeer[6] = { 0x02u, 0xbb, 0x11, 0x22, 0x33, 0x66 };
                    uint64_t tNow = io2->nowUs * 10u;
                    MarcoUmdfRecordPeerCooldown(&eng->discoveryTx, peerMac, tNow, 1);
                    MarcoUmdfRecordPeerCooldown(&eng->discoveryTx, unboundPeer, tNow, 0);
                    assert(MarcoUmdfIsPeerCooledDown(eng, peerMac, tNow + UINT64_C(250000000)) == 1);
                    assert(MarcoUmdfIsPeerCooledDown(eng, peerMac, tNow + UINT64_C(350000000)) == 0);
                    assert(MarcoUmdfIsPeerCooledDown(eng, unboundPeer, tNow + UINT64_C(350000000)) == 1);
                    MarcoUmdfForgetPeer(eng);
                    assert(eng->discoveryTx.clockStarted == 1u);
                    assert(eng->discoveryTx.epochUs == savedEpochUs);
                }
            }
        }
        MarcoUmdfLeaseCloseFile(&lease, (uintptr_t)0x5001u);
        io2->nowUs += 1000u; io2->gp2 += 1000u;
        assert(MarcoUmdfServiceRadio(io2, &MockIoOps, eng, 0u) == 0);
        DrainPendingRadioIrqs(io2, eng);
        assert(MarcoUmdfStopRadioEngine(io2, &MockIoOps, eng) == 0);
        assert(aweHost.outstandingPfns == 0u);
        free(io2);
        free(eng);
    }

    free(bitmap);
    free(batchBuf);
    free(fw);
    puts("UMDF 2.33 64-bit AWE AWDL radio runtime, MDUA regulatory parser & gate hardening, MDU9 queue diagnostics, platform doubles, slot-8 6/81 discovery and active-peer continuity checks passed.");
    return 0;
}

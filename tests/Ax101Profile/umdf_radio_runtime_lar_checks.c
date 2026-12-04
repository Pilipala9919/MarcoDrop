/* SPDX-License-Identifier: GPL-3.0-only */
#define _CRT_SECURE_NO_WARNINGS
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../drivers/ax101-umdf/umdf_radio_runtime.h"

/* Plan B (MarcoTxPolicyFirmwareLarCh6) runtime verification checks.
 * Compiled with default MARCO_TX_REGULATORY_POLICY == MarcoTxPolicyFirmwareLarCh6. */
_Static_assert(MARCO_TX_REGULATORY_POLICY == MarcoTxPolicyFirmwareLarCh6,
    "umdf_radio_runtime_lar_checks must run under FirmwareLarCh6 policy");

typedef struct {
    uintptr_t nextPfn;
    size_t outstandingPfns;
    int lockHeld;
    uintptr_t basePfn;
    uint64_t liveMask[4096];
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
    if (!m->basePfn) m->basePfn = m->nextPfn;
    for (i = 0; i < *count; ++i) {
        uintptr_t p = m->nextPfn++;
        size_t idx = (size_t)(p - m->basePfn);
        assert(idx < 4096u * 64u);
        assert((m->liveMask[idx >> 6] & (UINT64_C(1) << (idx & 63u))) == 0u);
        m->liveMask[idx >> 6] |= (UINT64_C(1) << (idx & 63u));
        pfns[i] = p;
    }
    m->outstandingPfns += *count;
    if (fail) *fail = 0;
    return 1;
}

static size_t MockFreePfns(void *h, size_t count, uintptr_t *pfns)
{
    MockRadioAweHost *m = (MockRadioAweHost *)h;
    size_t i;
    assert(pfns != NULL);
    assert(m->outstandingPfns >= count);
    for (i = 0; i < count; ++i) {
        uintptr_t p = pfns[i];
        size_t idx;
        assert(m->basePfn != 0u && p >= m->basePfn);
        idx = (size_t)(p - m->basePfn);
        assert(idx < 4096u * 64u);
        assert((m->liveMask[idx >> 6] & (UINT64_C(1) << (idx & 63u))) != 0u);
        m->liveMask[idx >> 6] &= ~(UINT64_C(1) << (idx & 63u));
    }
    m->outstandingPfns -= count;
    return count;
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
    (void)h; (void)w; (void)count; (void)pfns;
    return 1;
}

static const MarcoAweHostOps MockAweOps = {
    MockEnablePriv, MockAllocPfns, MockFreePfns, MockReserveWin, MockReleaseWin, MockMapWin
};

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
    uint8_t coldWorldSource;
    uint16_t coldNonWorldMcc;
    uint8_t allow5GhzIbssAndZeroGeo;
    uint32_t boardNvmChannel6Flags;
    uint32_t fwMccChannel6Flags;
    int injectRegChangeDuringMcc;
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
        op = wire[0]; grp = wire[1]; seq = wire[2];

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
            if (io->injectRegChangeDuringMcc) {
                uint8_t ntf[16] = { 0 };
                MarcoGen3Le(ntf, 12u, 4);
                ntf[4] = 0xc9u; ntf[5] = 1u; ntf[7] = 0x80u;
                DeliverRxPacket(io, ntf, 16u);
            }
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
                if (io->allow5GhzIbssAndZeroGeo) {
                    chFlags = (i < 14u) ? 0x034bu : 0x074bu;
                } else {
                    chFlags = (i < 14u) ? 0x034bu : (i >= 42u ? 0x074bu : 0x0761u);
                }
                if (i == 5u && io->fwMccChannel6Flags != 0u) {
                    chFlags = io->fwMccChannel6Flags;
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
            MarcoGen3Le(reply, 0x2000000cu, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq; reply[7] = 0u;
            MarcoGen3Le(reply + 8u, 1u, 2);
            MarcoGen3Le(reply + 10u, 1u, 2);
            MarcoGen3Le(reply + 12u, 0u, 2);
            MarcoGen3Le(reply + 14u, 0u, 2);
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

typedef struct {
    int hasUefiWrdd;
    uint32_t uefiWrddMcc;
    int uefiUatsPresent;
    int hasWinGeo;
    uint16_t winGeoHint;
    int foundDsdtLeaf;
    int acpiUnreadableInUmdf;
    int acpiWrdsPresent;
    uint32_t acpiWrdsRev;
    int acpiWrdsEnabled;
    size_t acpiWrdsFieldsOverride;
    int acpiEwrdPresent;
    int acpiWgdsPresent;
    int acpiPpagPresent;
    int acpiWtasPresent;
    int acpiSplcPresent;
    int acpiEckvPresent;
    int hasAcpiWrdd;
    uint32_t acpiWrddMcc;
    int acpiDsmPresent;
    uint32_t acpiDsmFunc0Mask;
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
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4);
    MarcoGen3Le(out + 4u, (uint32_t)totalLen, 4);
    MarcoGen3Le(out + 8u, 2u, 4);
    MarcoGen3Le(out + 12u, 0u, 2);
    MarcoGen3Le(out + 14u, 4u, 2);
    MarcoGen3Le(out + 16u, rev, 4);
    MarcoGen3Le(out + 20u, 3u, 2);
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

static size_t BuildAcpiDsmIntV1(uint8_t *out, size_t cap, uint32_t value)
{
    assert(cap >= 20u);
    memset(out, 0, 20u);
    MarcoGen3Le(out, MarcoAcpiEvalOutputSigV1, 4);
    MarcoGen3Le(out + 4u, 20u, 4);
    MarcoGen3Le(out + 8u, 1u, 4);
    MarcoGen3Le(out + 12u, 0u, 2);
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
    MarcoGen3Le(out + 12u, 2u, 2);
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
    }
    d->acpiWrdsPresent = 1; d->acpiWrdsRev = 2u; d->acpiWrdsEnabled = 0;
    d->acpiEwrdPresent = 1;
    d->acpiWgdsPresent = 1;
    d->acpiPpagPresent = 1;
    d->acpiWtasPresent = 1;
    d->acpiSplcPresent = 1;
    d->acpiEckvPresent = 1;
    if (useAcpiWrdd) {
        d->hasAcpiWrdd = 1;
        d->acpiWrddMcc = mcc;
    }
    d->acpiDsmPresent = 1;
    d->acpiDsmFunc0Mask = 0x1fffu;
}

static MarcoUefiVarResult DoubleReadUefiVar(void *rawCtx, const char *varName,
    uint8_t *buf, size_t cap, size_t *outLen, int32_t *outError)
{
    const MockPlatformDouble *d = (const MockPlatformDouble *)rawCtx;
    *outLen = 0;
    *outError = 0;
    assert(cap >= 64u);
    if (!strcmp(varName, "UefiCnvWlanWRDD") && d->hasUefiWrdd) {
        memset(buf, 0, 5u);
        buf[0] = 0u;
        MarcoGen3Le(buf + 1u, d->uefiWrddMcc, 4);
        *outLen = 5u;
        return MarcoUefiVarPresent;
    }
    if (!strcmp(varName, "CnvUefiWlanUATS") && d->uefiUatsPresent) {
        memset(buf, 0, 8u);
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
        size_t nFields = d->acpiWrdsFieldsOverride ? d->acpiWrdsFieldsOverride : 45u;
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, d->acpiWrdsRev, MarcoAcpiWifiDomain,
            nFields, d->acpiWrdsEnabled ? 1u : 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "EWRD") && d->acpiEwrdPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 2u, MarcoAcpiWifiDomain, 134u, 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WGDS") && d->acpiWgdsPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 3u, MarcoAcpiWifiDomain, 73u, 3u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "PPAG") && d->acpiPpagPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 1u, MarcoAcpiWifiDomain, 23u, 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WTAS") && d->acpiWtasPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 1u, MarcoAcpiWifiDomain, 18u, 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "SPLC") && d->acpiSplcPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 0u, 0x80000000u, 2u, 0x80000000u, 1000u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "ECKV") && d->acpiEckvPresent) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 0u, MarcoAcpiWifiDomain, 1u, 0u, 0u);
        return MarcoAcpiEvalPresent;
    }
    if (!strcmp(method, "WRDD") && d->hasAcpiWrdd) {
        *outLen = BuildAcpiWifiPkgV1N(buf, cap, 0u, MarcoAcpiWifiDomain, 1u, d->acpiWrddMcc, 0u);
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
        uint8_t maskBytes[4];
        MarcoGen3Le(maskBytes, d->acpiDsmFunc0Mask, 4);
        *outLen = BuildAcpiDsmBufV1(buf, cap, maskBytes, 4u);
        return MarcoAcpiEvalPresent;
    }
    if (func < 16u) {
        *outLen = BuildAcpiDsmIntV1(buf, cap, 0u);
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

static void AssertPassiveZeroTx(MockRadioAweHost *aweHost, MockRadioIo *io,
    MarcoUmdfRadioEngine *engine, MarcoUmdfDiscoveryLease *lease,
    const MarcoUmdfPlatformSnapshot *plat, const uint8_t *fw,
    const MarcoAx101FirmwareLayout *layout, uintptr_t *batchBuf, uint64_t *bitmap,
    uint64_t gen, uint32_t expectedSetupReason, uint32_t expectedPhase)
{
    MarcoUmdfAliveStage st = 0;
    uint64_t ep = 0;
    assert(MarcoUmdfBootAndStartRadio(aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        plat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, gen, engine, &st) == 0);
    StepRuntimeTicks(io, engine, 10u);
    assert(MarcoUmdfLeaseOpenFile(lease, &ep));
    assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)(0x3100u + gen), ep, io->nowUs * 10u) == 0);
    StepRuntimeTicks(io, engine, 6u);
    assert(engine->runtime.phase == expectedPhase);
    assert(engine->runtime.allowedSocial20 == 0u);
    assert(engine->activePolicy == 0u);
    assert(engine->runtime.discoverySubmitted == 0u);
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed, 6u));
    if (expectedPhase == MarcoUmdfRtPhy) {
        assert(MarcoAwdlPhyChannelBit(engine->policy.receive.allowed, 6u));
    }
    if (expectedSetupReason != 0u) {
        assert(engine->runtime.setupReason == expectedSetupReason);
    }
    MarcoUmdfLeaseCloseFile(lease, (uintptr_t)(0x3100u + gen));
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(engine->stage.mappedPages == 0u && engine->diag.unreleasedAwePages == 0u);
    assert(aweHost->outstandingPfns == 0u);
}

static void AssertActiveChannel6Only(MockRadioAweHost *aweHost, MockRadioIo *io,
    MarcoUmdfRadioEngine *engine, MarcoUmdfDiscoveryLease *lease,
    const MarcoUmdfPlatformSnapshot *plat, const uint8_t *fw,
    const MarcoAx101FirmwareLayout *layout, uintptr_t *batchBuf, uint64_t *bitmap,
    uint64_t gen)
{
    MarcoUmdfAliveStage st = 0;
    uint64_t ep = 0;
    assert(MarcoUmdfBootAndStartRadio(aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        plat, fw, 1530736u, layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, gen, engine, &st) == 0);
    assert(engine->activePolicy == 1u);
    assert(engine->runtime.allowedSocial20 == 0x01u);
    assert(engine->homeChannel == 6u);
    assert(engine->runtime.setupReason == MarcoUmdfConfiguring);
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed, 44u));
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed, 149u));
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed80, 44u));
    assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed80, 149u));

    StepRuntimeTicks(io, engine, 12u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    assert(engine->runtime.channel == 6u);
    assert(engine->runtime.allowedSocial20 == 0x01u);

    assert(MarcoUmdfLeaseOpenFile(lease, &ep));
    assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)(0x4100u + gen), ep, io->nowUs * 10u) == 0);
    StepRuntimeTicks(io, engine, 8u);
    assert(engine->runtime.discoverySubmitted >= 1u && engine->runtime.discoverySuccessful >= 1u);

    MarcoUmdfLeaseCloseFile(lease, (uintptr_t)(0x4100u + gen));
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(engine->runtime.phase == MarcoUmdfRtInactive && engine->diag.deviceStopped == 1u);
    assert(engine->stage.mappedPages == 0u && engine->diag.unreleasedAwePages == 0u);
    assert(aweHost->outstandingPfns == 0u);
}

int main(int argc, char **argv)
{
    FILE *fp;
    uint8_t *fw;
    size_t readBytes;
    MarcoAx101FirmwareLayout layout;
    uintptr_t *batchBuf;
    uint64_t *bitmap;
    uint8_t *scratch;
    MarcoUmdfRadioEngine *engine;
    MockRadioIo *io;
    MockRadioAweHost aweHost = { .nextPfn = (uintptr_t)0x300000u };
    static MarcoUmdfDiscoveryLease lease;
    MockPlatformDouble dbl;
    MarcoUmdfPlatformSnapshot plat;
    MarcoUmdfAliveStage st = 0;

    assert(argc == 2);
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
    scratch = (uint8_t *)malloc(16384u);
    engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
    io = (MockRadioIo *)calloc(1, sizeof(*io));
    assert(batchBuf && bitmap && scratch && engine && io);
    MarcoUmdfLeaseInit(&lease, NULL, NULL, NULL);
    engine->lease = &lease;

    /* 1. Real .36 fixture: ACPI UnreadableInUmdf (0xC00000BB / SarUnknown), UEFI absent,
     *    FW 00/DEFAULT(7), ch6 flags 0x34B, NVM 0x34B -> Active ch 6 ONLY (0x01) + Listening + MIF TX. */
    memset(&dbl, 0, sizeof(dbl));
    dbl.foundDsdtLeaf = 1;
    dbl.acpiUnreadableInUmdf = 1;
    dbl.hasWinGeo = 1; dbl.winGeoHint = 0x434eu;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.sarState == MarcoPlatSarUnknown && plat.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED);
    ResetMockIo(io, engine);
    io->coldWorldMcc = 1;
    io->coldWorldSource = MarcoMccSourceDefault;
    AssertActiveChannel6Only(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 1u);

    /* 1b. BIOS WRDD='AP' (0x4150 -> Invalid) is ignored under FirmwareLarCh6 -> still Active ch 6 ONLY. */
    dbl.hasUefiWrdd = 1; dbl.uefiWrddMcc = 0x4150u;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.mccSource == MarcoPlatMccSourceInvalid);
    ResetMockIo(io, engine);
    io->coldWorldMcc = 1;
    io->coldWorldSource = MarcoMccSourceDefault;
    AssertActiveChannel6Only(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 2u);

    /* 2. SAR Restricted (ACPI WRDS enabled and UEFI UATS present) -> passive-only. */
    InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
    dbl.acpiWrdsEnabled = 1;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.sarState == MarcoPlatSarRestricted);
    ResetMockIo(io, engine);
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 3u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);

    InitClearRealBoardDouble(&dbl, 0u, 0, 0);
    dbl.acpiUnreadableInUmdf = 1;
    dbl.uefiUatsPresent = 1;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.uefiSarState == MarcoPlatSarRestricted && plat.sarState == MarcoPlatSarRestricted);
    ResetMockIo(io, engine);
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 4u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);

    /* 3. SAR Error (truncated ACPI WRDS) -> passive-only. */
    InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
    dbl.acpiWrdsFieldsOverride = 10u;
    dbl.acpiWgdsPresent = 0;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.sarState == MarcoPlatSarError);
    ResetMockIo(io, engine);
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 5u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);

    /* 4. acpiOverrideMask != 0 even when sarState == MarcoPlatSarUnknown -> passive-only. */
    InitClearRealBoardDouble(&dbl, 0u, 0, 0);
    dbl.acpiDsmFunc0Mask = 0x3fffu; /* unknown bit 13 -> UnsupportedFormat -> acpiOverrideMask != 0 */
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    assert(plat.sarState == MarcoPlatSarUnknown && (plat.acpiOverrideMask & MarcoAcpiBitDsm) != 0u);
    ResetMockIo(io, engine);
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 6u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);

    /* 5. PNVM status != 0 -> fails/passive with zero TX and clean AWE release. */
    memset(&dbl, 0, sizeof(dbl));
    dbl.foundDsdtLeaf = 1; dbl.acpiUnreadableInUmdf = 1;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    plat.emptyPnvmOemStatus = MARCO_STATUS_NOT_SUPPORTED;
    ResetMockIo(io, engine);
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 7u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);

    plat.emptyPnvmOemStatus = 0;
    plat.emptyPnvmBaseStatus = MARCO_STATUS_NOT_SUPPORTED;
    ResetMockIo(io, engine);
    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 32u, engine, &st) == MARCO_STATUS_NOT_SUPPORTED);
    assert(engine->runtime.phase == MarcoUmdfRtInactive && engine->runtime.allowedSocial20 == 0u);
    assert(aweHost.outstandingPfns == 0u);

    /* 6. Trusted BIOS CN vs FW official US -> MARCO_STATUS_DEVICE_CONFIGURATION_ERROR -> passive-only. */
    InitClearRealBoardDouble(&dbl, 0x434eu, 0, 1);
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);
    ResetMockIo(io, engine);
    io->coldWorldMcc = 0; io->coldNonWorldMcc = 0x5553u; io->coldWorldSource = MarcoMccSourceBios;
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 8u, MarcoUmdfPlatformUnresolved, MarcoUmdfRtPhy);
    assert(engine->runtime.platformStatus == MARCO_STATUS_DEVICE_CONFIGURATION_ERROR);

    /* 7. FW country ZZ / 0 / AP or source UNINITIALIZED(8) / RESERVED(6) / 10 -> zero TX. */
    memset(&dbl, 0, sizeof(dbl));
    dbl.foundDsdtLeaf = 1; dbl.acpiUnreadableInUmdf = 1;
    memset(&plat, 0, sizeof(plat));
    MarcoCollectPlatformSnapshot(&dbl, &MockPlatformOps, scratch, 16384u, &plat);

    /* 7a: 00 + UNINITIALIZED(8) -> boots to passive RX only */
    ResetMockIo(io, engine);
    io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceUninitialized;
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 9u, MarcoUmdfPassiveChannelsOnly, MarcoUmdfRtPhy);

    /* 7b: Wire-rejected ZZ, AP, RESERVED(6), source=10 -> fails boot cleanly with zero TX & zero leaked PFNs */
    {
        static const struct { uint16_t mcc; uint8_t src; } badWireCases[] = {
            { 0x5a5au, MarcoMccSourceDefault },
            { 0x4150u, MarcoMccSourceDefault },
            { 0x3030u, MarcoMccSourceReserved },
            { 0x3030u, 10u }
        };
        size_t bi;
        for (bi = 0; bi < sizeof(badWireCases) / sizeof(badWireCases[0]); ++bi) {
            ResetMockIo(io, engine);
            io->coldWorldMcc = 0;
            io->coldNonWorldMcc = badWireCases[bi].mcc;
            io->coldWorldSource = badWireCases[bi].src;
            assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
                &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
                MarcoAweBitmapWords, 10u + bi, engine, &st) != 0);
            assert(engine->runtime.phase == MarcoUmdfRtInactive && engine->runtime.allowedSocial20 == 0u);
            assert(aweHost.outstandingPfns == 0u);
        }
    }

    /* 8. FW CN from MCC_API(9) -> Active ch 6 ONLY. */
    ResetMockIo(io, engine);
    io->coldWorldMcc = 0; io->coldNonWorldMcc = 0x434eu; io->coldWorldSource = MarcoMccSourceMccApi;
    AssertActiveChannel6Only(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 15u);

    /* 9. FW 44/149 also allow active -> allowedSocial20 STILL 0x01, home=6, allowed80 active empty. */
    ResetMockIo(io, engine);
    io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceDefault;
    io->allow5GhzIbssAndZeroGeo = 1;
    AssertActiveChannel6Only(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 16u);

    /* 10. Ch 6 FW lacks Active (0x0301), Radar (0x031b), Indoor (0x032b), or NVM lacks Ibss (0x0309) -> passive. */
    {
        static const struct { uint32_t nvm; uint32_t fwFlags; } ch6Neg[] = {
            { 0u,      0x0301u },
            { 0u,      0x031bu },
            { 0u,      0x032bu },
            { 0x0309u, 0x034bu }
        };
        size_t ci;
        for (ci = 0; ci < sizeof(ch6Neg) / sizeof(ch6Neg[0]); ++ci) {
            ResetMockIo(io, engine);
            io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceDefault;
            io->boardNvmChannel6Flags = ch6Neg[ci].nvm;
            io->fwMccChannel6Flags = ch6Neg[ci].fwFlags;
            AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 20u + ci, MarcoUmdfPassiveChannelsOnly, MarcoUmdfRtPhy);
        }
    }

    /* 11. regulatoryStale during init AND MarcoRtRegChange (0xC9) at runtime -> revoked cleanly. */
    ResetMockIo(io, engine);
    io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceDefault;
    io->injectRegChangeDuringMcc = 1;
    AssertPassiveZeroTx(&aweHost, io, engine, &lease, &plat, fw, &layout, batchBuf, bitmap, 30u, MarcoUmdfCurrentProfileUnavailable, MarcoUmdfRtControl);
    assert(engine->init.currentMccStatus == 0 && engine->runtime.allowedSocial20 == 0u);

    /* Runtime MarcoRtRegChange revocation */
    {
        uint8_t regNtf[16] = { 0 };
        uint32_t ev;
        ResetMockIo(io, engine);
        io->coldWorldMcc = 1; io->coldWorldSource = MarcoMccSourceDefault;
        assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
            &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
            MarcoAweBitmapWords, 31u, engine, &st) == 0);
        StepRuntimeTicks(io, engine, 12u);
        assert(engine->runtime.phase == MarcoUmdfRtListening && engine->runtime.allowedSocial20 == 0x01u);

        MarcoGen3Le(regNtf, 12u, 4);
        regNtf[4] = 0xc9u; regNtf[5] = 1u; regNtf[7] = 0x80u;
        DeliverRxPacket(io, regNtf, sizeof(regNtf));
        ev = io->pendingIrqs; io->pendingIrqs = 0;
        io->nowUs += 500u; io->gp2 += 500u;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == MARCO_STATUS_DEVICE_CONFIGURATION_ERROR);
        MarcoUmdfRadioFault(engine, MARCO_STATUS_DEVICE_CONFIGURATION_ERROR);
        assert(engine->runtime.phase == MarcoUmdfRtFault);
        assert(engine->runtime.allowedSocial20 == 0u);
        assert(engine->diag.faultReason == MarcoUmdfFaultReasonRegulatoryRevoked);
        assert(!MarcoAwdlPhyChannelBit(engine->policy.active.allowed, 6u));
        assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
        assert(aweHost.outstandingPfns == 0u);
    }

    free(io);
    free(engine);
    free(scratch);
    free(bitmap);
    free(batchBuf);
    free(fw);
    puts("UMDF 2.33 FirmwareLarCh6 (Plan B) policy, channel-6 active gating, SAR/PNVM/BIOS-contradiction fail-closed, and regulatory revocation checks passed.");
    return 0;
}

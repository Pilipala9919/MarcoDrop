/* SPDX-License-Identifier: GPL-3.0-only */
#define _CRT_SECURE_NO_WARNINGS
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../drivers/ax101-umdf/umdf_radio_runtime.h"

/* FirmwareLarAuto (txPolicy == 2) + 5 GHz (44/149 80 MHz) + 16-peer concurrent bridge
 * + persistent port token + L2 unicast retry + air diagnostic ring verification. */
_Static_assert(MARCO_TX_REGULATORY_POLICY == MarcoTxPolicyFirmwareLarAuto,
    "umdf_radio_runtime_5ghz_checks must run under FirmwareLarAuto policy");
_Static_assert(sizeof(MarcoUmdfDiagPeerEntry) == 96u, "DiagPeerEntry ABI size");
_Static_assert(sizeof(MarcoUmdfDiagPacketEntry) == 72u, "DiagPacketEntry ABI size");
_Static_assert(sizeof(MarcoUmdfAirDiagLog) == 6176u, "AirDiagLog ABI size");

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
    assert(pfns != NULL && m->outstandingPfns >= count);
    for (i = 0; i < count; ++i) {
        uintptr_t p = pfns[i];
        size_t idx = (size_t)(p - m->basePfn);
        assert(idx < 4096u * 64u);
        assert((m->liveMask[idx >> 6] & (UINT64_C(1) << (idx & 63u))) != 0u);
        m->liveMask[idx >> 6] &= ~(UINT64_C(1) << (idx & 63u));
    }
    m->outstandingPfns -= count;
    return count;
}

static void *MockReserveWin(void *h, size_t bytes) { (void)h; return calloc(1, bytes); }
static void MockReleaseWin(void *h, void *w) { (void)h; free(w); }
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
    int rejectWifiSource;
    int rejectAllMccUpdates;
    int mldLinkActive;
    unsigned phyModifyCount;
    unsigned failNextUnicastTxCount;
    unsigned observedRetryBitCount;
    uint8_t lastTxDestMac[6];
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
            /* Exact AX101 raw world NVM: Ch 6 = 0x034B, UNII-1 = 0x0761, UNII-3 = 0x0741 */
            unsigned i;
            size_t body = 28u + 110u * 4u;
            MarcoGen3Le(reply, 4u + body, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            MarcoGen3Le(reply + 8u + 4u, 4679u, 2);
            MarcoGen3Le(reply + 8u + 8u, 0x3fu, 4); /* 2.4 + 5 + 11n + 11ac + 11ax + MIMO_DISABLED */
            MarcoGen3Le(reply + 8u + 12u, 1u, 4);
            MarcoGen3Le(reply + 8u + 16u, 1u, 4);
            MarcoGen3Le(reply + 8u + 20u, 1u, 4);
            MarcoGen3Le(reply + 8u + 24u, 51u, 4);
            for (i = 0; i < 51u; ++i) {
                uint32_t nvmFlags = (i < 14u) ? 0x034bu : (i < 30u ? 0x0761u : 0x0741u);
                MarcoGen3Le(reply + 8u + 28u + i * 4u, nvmFlags, 4);
            }
            DeliverRxPacket(io, reply, 8u + body);
        } else if (op == 0xc8u && grp == 1u) {
            unsigned i;
            uint16_t reqMcc = MarcoAx101AliveLe16(wire + 8u);
            uint8_t reqSrc = wire[10];
            size_t body = 20u + 51u * 4u;
            uint32_t fwStatus = 1u;
            uint16_t mcc = 0x3030u;
            uint8_t src = 7u;
            if (reqSrc != 0x10u) {
                if (io->rejectAllMccUpdates || (io->rejectWifiSource && reqSrc == MarcoMccSourceWifi)) {
                    fwStatus = 5u; /* MCC_RESP_LOW_PRIORITY */
                    mcc = 0x3030u;
                    src = 7u;
                } else {
                    fwStatus = 0u; /* MCC_RESP_NEW_CHAN_PROFILE */
                    mcc = reqMcc;
                    src = reqSrc;
                }
            }
            MarcoGen3Le(reply, 4u + body, 4);
            reply[4] = op; reply[5] = 0u; reply[6] = seq;
            MarcoGen3Le(reply + 8u, fwStatus, 4);
            MarcoGen3Le(reply + 12u, mcc, 2);
            MarcoGen3Le(reply + 14u, 0x3bu, 2); /* Capabilities = 0x3B */
            MarcoGen3Le(reply + 18u, 1u, 2);    /* Geo = 1 (WGDS SAR profile) */
            reply[20] = src;
            MarcoGen3Le(reply + 24u, 51u, 4);
            for (i = 0; i < 51u; ++i) {
                uint32_t chFlags;
                if (mcc == 0x434eu) {
                    /* Real AX101 CN profile for the modeled session:
                     * 2.4 GHz = 0x034B, UNII-1 (44) = 0x0761 (passive indoor), UNII-3 (149) = 0x074B */
                    chFlags = (i < 14u) ? 0x034bu : (i < 30u ? 0x0761u : 0x074bu);
                } else if (mcc == 0x5553u) {
                    /* Dual-5GHz US profile: both UNII-1 (44) and UNII-3 (149) active (0x074B) */
                    chFlags = (i < 14u) ? 0x034bu : 0x074bu;
                } else {
                    chFlags = (i < 14u) ? 0x034bu : (i < 30u ? 0x0761u : 0x0741u);
                }
                MarcoGen3Le(reply + 28u + i * 4u, chFlags, 4);
            }
            DeliverRxPacket(io, reply, 8u + body);
        } else if (grp == 1u && op == 8u) {
            /* Enforce physical AX101 MLD firmware invariant: FW_CTXT_ACTION_REMOVE (3)
             * on phy_id 0 while MLD link 0 is active triggers uCode SYSASSERT 0xC0000284! */
            uint8_t phyAction = wire[8u + 4u];
            if (phyAction == 3u) {
                assert(!io->mldLinkActive);
            } else if (phyAction == 2u) {
                ++io->phyModifyCount;
            }
            MarcoGen3Le(reply, 0xa0000004u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
        } else if (grp == 3u && op == 9u) {
            uint8_t linkAction = wire[8u + 0u];
            if (linkAction == 2u) {
                if (wire[8u + 24u] == 3u && wire[8u + 28u] == 1u) io->mldLinkActive = 1;
                else if (wire[8u + 24u] == 1u) io->mldLinkActive = 0;
            } else if (linkAction == 3u) {
                io->mldLinkActive = 0;
            }
            MarcoGen3Le(reply, 0xa0000004u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
        } else if (grp == 4u && op == 0u) {
            MarcoGen3Le(reply, 0xa0000008u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            MarcoGen3Le(reply + 8u, 33u, 4);
            DeliverRxPacket(io, reply, 12u);
        } else if (grp == 5u && op == 0x17u) {
            MarcoGen3Le(reply, 0x2000000cu, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq; reply[7] = 0u;
            MarcoGen3Le(reply + 8u, 1u, 2);
            MarcoGen3Le(reply + 10u, 1u, 2);
            DeliverRxPacket(io, reply, 16u);
        } else {
            MarcoGen3Le(reply, 0xa0000004u, 4);
            reply[4] = op; reply[5] = grp; reply[6] = seq;
            DeliverRxPacket(io, reply, 8u);
        }
    } else if (queue == 1u) {
        unsigned slot = (unsigned)((prod - 1u) & (MarcoMgmtRingDepth - 1u));
        const uint8_t *stagedCmd = io->stage->peerCommands.cpu + slot * MarcoPeerCommandStride;
        uint8_t rsp[56];
        uint8_t txStatus = 1u;
        if (stagedCmd[32] == 0x08u && (stagedCmd[36] & 1u) == 0u) {
            memcpy(io->lastTxDestMac, stagedCmd + 36u, 6u);
            if (stagedCmd[33] & 0x08u) ++io->observedRetryBitCount;
            if (io->failNextUnicastTxCount > 0u) {
                --io->failNextUnicastTxCount;
                txStatus = 0x83u; /* No 802.11 ACK */
            }
        }
        memset(rsp, 0, sizeof(rsp));
        MarcoGen3Le(rsp, 52u, 4);
        rsp[4] = 0x1cu; rsp[5] = 0u; rsp[6] = 0u; rsp[7] = 0x80u;
        rsp[8] = 1u;
        rsp[8 + 33] = (uint8_t)(2u << 4);
        rsp[8 + 34] = stagedCmd[32];
        MarcoGen3Le(rsp + 8 + 36, queue, 2);
        rsp[8 + 40] = txStatus;
        MarcoGen3Le(rsp + 8 + 44, prod, 2);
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

static void ResetMockIo(MockRadioIo *io, MarcoUmdfRadioEngine *engine)
{
    memset(io, 0, sizeof(*io));
    io->stage = &engine->stage;
    io->q0 = &engine->q0;
    io->nowUs = 200000u;
    io->gp2 = 100000u;
    io->csr[MarcoUmdfCsrHwRev / 4u] = 0x430u;
    io->csr[MarcoUmdfCsrRfId / 4u] = 0x0010c000u;
    io->csr[MarcoUmdfCsrGpControl / 4u] = 0x08000001u;
    io->csr[MarcoStrapMac0 / 4u] = 0x08112233u;
    io->csr[MarcoStrapMac1 / 4u] = 0x00004455u;
}

static void StepTicks(MockRadioIo *io, MarcoUmdfRadioEngine *engine, unsigned count, uint32_t stepUs)
{
    unsigned i;
    for (i = 0; i < count; ++i) {
        uint32_t ev = io->pendingIrqs;
        io->pendingIrqs = 0;
        io->nowUs += stepUs;
        io->gp2 += stepUs;
        assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, ev) == 0);
    }
}

static size_t BuildRxMpduAction(uint8_t *out, uint8_t channel, uint8_t op,
    const uint8_t peerMac[6], uint16_t seq, uint32_t gp2, uint32_t metric, int mif)
{
    uint8_t mpdu[MarcoLocalActionMax];
    MarcoAwdlPhyPolicy pol = { 0 };
    unsigned ch;
    size_t mpduLen;
    pol.generation = 1u;
    pol.rxAntennaMask = 1u;
    MarcoBoardSetChannel(pol.allowed, 6u);
    for (ch = 36u; ch <= 48u; ch += 4u) MarcoBoardSetChannel(pol.allowed, (uint8_t)ch);
    for (ch = 149u; ch <= 161u; ch += 4u) MarcoBoardSetChannel(pol.allowed, (uint8_t)ch);
    MarcoBoardSetChannel(pol.allowed80, 44u);
    MarcoBoardSetChannel(pol.allowed80, 149u);
    mpduLen = MarcoScheduledActionCountry(mpdu, peerMac, channel, op, seq, 0u, 8000u,
        mif, NULL, NULL, &pol, 80000u, 0, 1, MARCO_MCC_CHINA_CN);
    assert(mpduLen > 0u);
    /* Patch peer masterMetric in TLV 5 & TLV 24 */
    MarcoGen3Le(mpdu + 40u + 76u + 3u + 11u, metric, 4);
    MarcoGen3Le(mpdu + 40u + 76u + 24u + 44u + 3u + 20u, metric, 4);

    memset(out, 0, 72u + mpduLen);
    MarcoGen3Le(out, (uint32_t)(68u + mpduLen), 4);
    out[4] = 0xc1u; out[7] = 0x80u;
    MarcoGen3Le(out + 8u, (uint32_t)mpduLen, 2);
    MarcoGen3Le(out + 8u + 12u, 3u, 4);
    out[8u + 42u] = channel;
    MarcoGen3Le(out + 8u + 44u, gp2, 4);
    memcpy(out + 72u, mpdu, mpduLen);
    return 72u + mpduLen;
}

static size_t BuildRxMpduIpv6(uint8_t *out, uint8_t channel, const uint8_t srcMac[6],
    const uint8_t dstMac[6], uint16_t seq, uint32_t gp2, const uint8_t *ip, size_t ipLen)
{
    static const uint8_t bssid[6] = { 0, 0x25, 0, 0xff, 0x94, 0x73 };
    static const uint8_t snap[16] = { 0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 0, 0, 0, 0, 0x86, 0xdd };
    size_t mpduLen = 24u + 16u + ipLen;
    uint8_t *mac = out + 72u;
    memset(out, 0, 72u + mpduLen);
    MarcoGen3Le(out, (uint32_t)(68u + mpduLen), 4);
    out[4] = 0xc1u; out[7] = 0x80u;
    MarcoGen3Le(out + 8u, (uint32_t)mpduLen, 2);
    MarcoGen3Le(out + 8u + 12u, 3u, 4);
    out[8u + 42u] = channel;
    MarcoGen3Le(out + 8u + 44u, gp2, 4);
    mac[0] = 0x08u;
    memcpy(mac + 4u, dstMac, 6u);
    memcpy(mac + 10u, srcMac, 6u);
    memcpy(mac + 16u, bssid, 6u);
    MarcoGen3Le(mac + 22u, (uint32_t)(seq << 4), 2);
    memcpy(mac + 24u, snap, 16u);
    memcpy(mac + 40u, ip, ipLen);
    return 72u + mpduLen;
}

int main(int argc, char **argv)
{
    FILE *fp;
    uint8_t *fw;
    MarcoAx101FirmwareLayout layout;
    MockRadioAweHost aweHost = { 0x40000u, 0, 0, 0, { 0 } };
    MarcoUmdfRadioEngine *engine = (MarcoUmdfRadioEngine *)calloc(1, sizeof(*engine));
    MarcoUmdfDiscoveryLease *lease = (MarcoUmdfDiscoveryLease *)calloc(1, sizeof(*lease));
    MockRadioIo *io = (MockRadioIo *)calloc(1, sizeof(*io));
    uintptr_t *batchBuf = (uintptr_t *)calloc(MarcoAweSteadyBatchPages, sizeof(uintptr_t));
    uint64_t *bitmap = (uint64_t *)calloc(MarcoAweBitmapWords, sizeof(uint64_t));
    MarcoUmdfPlatformSnapshot plat = { 0 };
    MarcoUmdfAliveStage st = 0;

    assert(argc == 2 && engine && lease && io && batchBuf && bitmap);
    fp = fopen(argv[1], "rb");
    assert(fp != NULL);
    fw = (uint8_t *)malloc(1530736u);
    assert(fw != NULL);
    assert(fread(fw, 1u, 1530736u, fp) == 1530736u);
    fclose(fp);
    assert(MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1, fw, 1530736u, &layout));

    MarcoUmdfLeaseInit(lease, NULL, NULL, NULL);
    engine->lease = lease;

    /* Simulate Colorful B760M board: WRDD absent/AP, SAR clear, WindowsGeoHint = "CN" (0x434E) */
    plat.sarState = MarcoPlatSarVerifiedClear;
    plat.uefiSarState = MarcoPlatSarVerifiedClear;
    plat.acpiSarState = MarcoPlatSarVerifiedClear;
    plat.mccSource = MarcoPlatMccSourceNone;
    plat.windowsGeoHint = MARCO_MCC_CHINA_CN;

    /* Case 1: Firmware rejects all MCC_UPDATE sources -> graceful fallback to Ch 6 Listening! */
    ResetMockIo(io, engine);
    io->rejectAllMccUpdates = 1;
    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 1u, engine, &st) == 0);
    StepTicks(io, engine, 12u, 500u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    assert(engine->runtime.allowedSocial20 == 1u);
    assert(engine->runtime.channel == 6u);
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

    /* Case 2: Firmware rejects WIFI(5) and accepts BIOS(2) for "CN" -> 5 GHz Ch 149 (80 MHz)
     * locked without 2.4 GHz cross-band PHY REMOVE, persistent multi-peer port opens immediately,
     * early pre-MIF NS answered, 3 concurrent peers tracked, auto-NA + 2x unicast retry! */
    ResetMockIo(io, engine);
    io->rejectWifiSource = 1;
    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 2u, engine, &st) == 0);
    StepTicks(io, engine, 12u, 500u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    assert(engine->multiPeerMode == 1u);
    assert(engine->init.biosMccApplied == MARCO_MCC_CHINA_CN);
    assert(engine->runtime.allowedSocial20 == 4u); /* 5 GHz Ch 149 only; Ch 6 excluded to prevent MLD REMOVE assert */
    assert(engine->homeChannel == 149u && engine->homeClass == 128u);
    assert(engine->runtime.channel == 149u);

    {
        uint64_t fileEpoch = 0u, firstToken;
        uint8_t portQuery[32] = { 0 };
        size_t used = 0u;
        static const uint8_t peerA[6] = { 0x02, 0xdc, 0x00, 0x00, 0x01, 0x01 };
        static const uint8_t peerB[6] = { 0x02, 0xdc, 0x00, 0x00, 0x01, 0x02 };
        static const uint8_t peerC[6] = { 0x02, 0xdc, 0x00, 0x00, 0x01, 0x03 };
        uint8_t rxBuf[512];
        size_t rxLen;

        assert(MarcoUmdfLeaseOpenFile(lease, &fileEpoch));
        assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)0x9001u, fileEpoch, io->nowUs * 10u) == 0);
        StepTicks(io, engine, 10u, 500u);
        assert(engine->runtime.discoveryState == 2u);
        assert(engine->runtime.portBound == 1u);

        /* Step across > 4.5 full AWDL slots (320 ms) while idle to prove zero cross-band PHY REMOVE! */
        StepTicks(io, engine, 320u, 1000u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        assert(engine->runtime.channel == 149u);
        assert(engine->runtime.discoverySuccessful >= 6u);

        assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
            MarcoPortQuery, NULL, 0u, portQuery, sizeof(portQuery), io->nowUs * 10u, &used) == 0);
        assert(used == 32u && portQuery[4] == MarcoPortProven);
        assert(MarcoPortIsMultiPeer(portQuery + 22u));
        firstToken = MarcoPortReadToken(portQuery + 8u);
        assert(firstToken != 0u);

        /* Pre-MIF early ICMPv6 NS from Peer C (peerCount == 0) is answered immediately on Ch 149! */
        {
            uint8_t nsIp[MarcoNeighborProbeBytes], drainBuf[1500], ioHdr[12] = { 1 };
            uint8_t mcastMac[6] = { 0x33, 0x33, 0xff, 0, 0, 0 };
            MarcoMakeGroupProbe(peerC, engine->filter.local, nsIp);
            memcpy(mcastMac + 3u, engine->filter.local + 3u, 3u);
            rxLen = BuildRxMpduIpv6(rxBuf, 149u, peerC, mcastMac, 9u, io->gp2, nsIp, sizeof(nsIp));
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 6u, 1000u);
            assert(engine->airDiag.peerCount == 0u);
            assert(engine->airDiag.autoNaQueuedTotal == 1u);
            assert(memcmp(io->lastTxDestMac, peerC, 6u) == 0);
            memcpy(ioHdr + 4u, &firstToken, 8u);
            while (MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                       MarcoPortRead, ioHdr, 12u, drainBuf, sizeof(drainBuf), io->nowUs * 10u, &used) == 0 &&
                   used != 0u) {
            }
        }

        /* Unsolicited LAR 0xc9 notification does NOT fault FirmwareLarAuto session */
        {
            uint8_t regNtf[16] = { 0 };
            MarcoGen3Le(regNtf, 12u, 4);
            regNtf[4] = 0xc9u; regNtf[5] = 1u; regNtf[7] = 0x80u;
            DeliverRxPacket(io, regNtf, sizeof(regNtf));
            StepTicks(io, engine, 2u, 500u);
            assert(engine->runtime.phase == MarcoUmdfRtListening);
            assert(engine->runtime.regulatoryChanges == 1u);
        }

        /* Deliver 3 simultaneous Apple peers on Ch 149 (including 20 MHz opClass=125 & PSF subtype=0!) */
        rxLen = BuildRxMpduAction(rxBuf, 149u, 125u, peerA, 10u, io->gp2, 120u, 1);
        DeliverRxPacket(io, rxBuf, rxLen);
        StepTicks(io, engine, 2u, 500u);
        rxLen = BuildRxMpduAction(rxBuf, 149u, 128u, peerB, 11u, io->gp2, 180u, 1);
        DeliverRxPacket(io, rxBuf, rxLen);
        StepTicks(io, engine, 2u, 500u);
        rxLen = BuildRxMpduAction(rxBuf, 149u, 128u, peerC, 12u, io->gp2, 95u, 0); /* PSF! */
        DeliverRxPacket(io, rxBuf, rxLen);
        StepTicks(io, engine, 2u, 500u);

        assert(engine->airDiag.peerCount == 3u);
        assert(io->phyModifyCount == 0u); /* Normalized 125 -> 128 avoided spurious width retune! */
        assert(memcmp(engine->primaryPeerMac, peerB, 6u) == 0); /* Highest metric = 180 */
        assert(lease->port.token == firstToken && engine->runtime.portBindings == 1u);

        /* Peer C (iPhone) sends ICMPv6 NS (135) -> auto-NA queued & sent to Peer C! */
        {
            uint8_t nsIp[MarcoNeighborProbeBytes];
            uint8_t mcastMac[6] = { 0x33, 0x33, 0xff, 0, 0, 0 };
            MarcoMakeGroupProbe(peerC, engine->filter.local, nsIp);
            memcpy(mcastMac + 3u, engine->filter.local + 3u, 3u);
            rxLen = BuildRxMpduIpv6(rxBuf, 149u, peerC, mcastMac, 20u, io->gp2, nsIp, sizeof(nsIp));
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 6u, 1000u);
            assert(engine->airDiag.autoNaQueuedTotal == 2u);
            assert(memcmp(io->lastTxDestMac, peerC, 6u) == 0);
        }

        /* Peer C sends TCP SYN + ACK to :8773 -> delivered to port.rx & promotes Peer C to primary! */
        {
            uint8_t synIp[60] = { 0 }, drainBuf[1500], ioHdr[12] = { 1 };
            synIp[0] = 0x60u; synIp[5] = 20u; synIp[6] = 6u; synIp[7] = 64u;
            MarcoPortAddress(peerC, synIp + 8u);
            MarcoPortAddress(engine->filter.local, synIp + 24u);
            synIp[40] = 0xc0u; synIp[41] = 0x11u;
            synIp[42] = 0x22u; synIp[43] = 0x45u; /* 8773 */
            synIp[52] = 0x50u; synIp[53] = 0x02u; /* SYN */
            rxLen = BuildRxMpduIpv6(rxBuf, 149u, peerC, engine->filter.local, 21u, io->gp2, synIp, sizeof(synIp));
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 2u, 500u);

            synIp[53] = 0x10u; /* ACK */
            rxLen = BuildRxMpduIpv6(rxBuf, 149u, peerC, engine->filter.local, 22u, io->gp2, synIp, sizeof(synIp));
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 2u, 500u);

            assert(engine->runtime.tcpHandshakes == 1u);
            assert(memcmp(engine->primaryPeerMac, peerC, 6u) == 0);
            assert(lease->port.token == firstToken);

            memcpy(ioHdr + 4u, &firstToken, 8u);
            /* Drain NS + SYN + ACK from port.rx */
            while (MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                       MarcoPortRead, ioHdr, 12u, drainBuf, sizeof(drainBuf), io->nowUs * 10u, &used) == 0 &&
                   used != 0u) {
            }
        }

        /* Queue outbound TCP SYN-ACK to Peer C; fail first 2 802.11 transmissions, succeed on 3rd! */
        {
            uint8_t writeBuf[72] = { 1 };
            uint8_t *ip = writeBuf + 12u;
            memcpy(writeBuf + 4u, &firstToken, 8u);
            ip[0] = 0x60u; ip[5] = 20u; ip[6] = 6u; ip[7] = 64u;
            MarcoPortAddress(engine->filter.local, ip + 8u);
            MarcoPortAddress(peerC, ip + 24u);
            ip[40] = 0x22u; ip[41] = 0x45u; /* 8773 */
            ip[42] = 0xc0u; ip[43] = 0x11u;
            ip[52] = 0x50u; ip[53] = 0x12u; /* SYN-ACK */

            io->failNextUnicastTxCount = 2u;
            io->observedRetryBitCount = 0u;
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortWrite, writeBuf, sizeof(writeBuf), NULL, 0u, io->nowUs * 10u, &used) == 0);
            StepTicks(io, engine, 24u, 1000u);

            assert(io->failNextUnicastTxCount == 0u);
            assert(io->observedRetryBitCount == 2u);
            assert(engine->airDiag.unicastRetriesTotal == 2u);
            assert(engine->runtime.tcpSynAckReported == 1u);
            assert(lease->port.tx.count == 0u);
            assert(memcmp(io->lastTxDestMac, peerC, 6u) == 0);
        }

        /* An outgoing desktop transfer uses two dynamic ports on the existing
         * multi-peer binding. Check the actual TX destination and RX payload. */
        {
            uint8_t openBuf[16] = {1}, selection[8], closeBuf[20] = {1};
            uint8_t writeBuf[72] = {1}, reply[60] = {0}, received[1500];
            uint8_t *syn = writeBuf + 12u;
            uint32_t reported = engine->runtime.unicastReported;
            memcpy(openBuf + 4, &firstToken, 8);
            openBuf[12] = 0x03; openBuf[13] = 0xc0; /* local 49155 */
            openBuf[14] = 0x49; openBuf[15] = 0x99; /* service 39241 */
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortOpenOutbound, openBuf, sizeof(openBuf), selection, sizeof(selection),
                io->nowUs * 10u, &used) == 0 && used == sizeof(selection));
            memcpy(writeBuf + 4, &firstToken, 8);
            syn[0] = 0x60; syn[5] = 20; syn[6] = 6; syn[7] = 64;
            MarcoPortAddress(engine->filter.local, syn + 8);
            MarcoPortAddress(peerC, syn + 24);
            syn[40] = 0xc0; syn[41] = 0x03; syn[42] = 0x99; syn[43] = 0x49;
            syn[52] = 0x50; syn[53] = 2;
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortWrite, writeBuf, sizeof(writeBuf), NULL, 0, io->nowUs * 10u, &used) == 0);
            StepTicks(io, engine, 8u, 500u);
            assert(lease->port.tx.count == 0u && engine->runtime.unicastReported > reported);
            assert(memcmp(io->lastTxDestMac, peerC, 6u) == 0);
            memcpy(reply, syn, sizeof(reply));
            MarcoPortAddress(peerC, reply + 8);
            MarcoPortAddress(engine->filter.local, reply + 24);
            memcpy(reply + 40, syn + 42, 2);
            memcpy(reply + 42, syn + 40, 2);
            reply[53] = 0x12;
            rxLen = BuildRxMpduIpv6(rxBuf, 149u, peerC, engine->filter.local, 23u,
                io->gp2, reply, sizeof(reply));
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 2u, 500u);
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortRead, writeBuf, 12u, received, sizeof(received), io->nowUs * 10u, &used) == 0);
            assert(used == sizeof(reply) && memcmp(received, reply, sizeof(reply)) == 0);
            memcpy(closeBuf + 4, &firstToken, 8);
            memcpy(closeBuf + 12, selection, sizeof(selection));
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortCloseOutbound, closeBuf, sizeof(closeBuf), NULL, 0, io->nowUs * 10u, &used) == 0);
            assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                MarcoPortWrite, writeBuf, sizeof(writeBuf), NULL, 0, io->nowUs * 10u, &used) != 0);
        }

        /* Modeled peer discovery regression:
         * 1) Pre-MIF 1a0b00000c01.local mDNS query records lastData100ns without premature peerCount++
         * 2) Subsequent MIF with master_channel=6, duplicate_count=1, step_count=1, fill_channel=0x5106,
         *    and nominal slot=(6,81) received dynamically on Ch 149 is accepted & promoted to primaryPeerMac!
         * 3) Closing lease + expiring peers preserves airDiag.peerCount & peers[] for post-session export! */
        {
            static const uint8_t iphonePeer[6] = { 0x02, 0xdc, 0x00, 0x00, 0x01, 0x04 };
            static const uint8_t mdnsMcastMac[6] = { 0x33, 0x33, 0, 0, 0, 0xfb };
            static const uint8_t hostQueryDns[] = {
                0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                12, '1', 'a', '0', 'b', '0', '0', '0', '0', '0', 'c', '0', '1',
                5, 'l', 'o', 'c', 'a', 'l', 0,
                0, 28, 0, 1
            };
            uint8_t mdnsIp[128] = { 0 };
            size_t udpLen = 8u + sizeof(hostQueryDns);
            uint8_t *sync, *list1, *list2;
            unsigned si;

            mdnsIp[0] = 0x60u;
            mdnsIp[4] = (uint8_t)(udpLen >> 8);
            mdnsIp[5] = (uint8_t)udpLen;
            mdnsIp[6] = 17u;
            mdnsIp[7] = 255u;
            MarcoPortAddress(iphonePeer, mdnsIp + 8u);
            mdnsIp[24] = 0xffu; mdnsIp[25] = 0x02u; mdnsIp[39] = 0xfbu;
            mdnsIp[40] = 0x14u; mdnsIp[41] = 0xe9u; /* 5353 */
            mdnsIp[42] = 0x14u; mdnsIp[43] = 0xe9u; /* 5353 */
            mdnsIp[44] = (uint8_t)(udpLen >> 8);
            mdnsIp[45] = (uint8_t)udpLen;
            memcpy(mdnsIp + 48u, hostQueryDns, sizeof(hostQueryDns));

            for (si = 0u; si < 4u; ++si) {
                StepTicks(io, engine, 40u, 100000u); /* +4s per step (total +16s > 15s window) while keeping 10s lease alive */
                assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)0x9001u, fileEpoch, io->nowUs * 10u) == 0);
            }
            rxLen = BuildRxMpduAction(rxBuf, 149u, 128u, peerB, 30u, io->gp2, 180u, 1);
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 2u, 500u);

            rxLen = BuildRxMpduIpv6(rxBuf, 149u, iphonePeer, mdnsMcastMac, 31u, io->gp2, mdnsIp, 40u + udpLen);
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 2u, 500u);

            rxLen = BuildRxMpduAction(rxBuf, 149u, 128u, iphonePeer, 32u, io->gp2, 90u, 1);
            /* Mutate TLV 4 & TLV 18 to match iOS 18/26 dual-band AP-associated MIF */
            sync = rxBuf + 72u + 40u + 3u;
            sync[3] = 6u; /* master_channel = 6 */
            list1 = sync + 33u;
            list1[2] = 1u; /* duplicate_count = 1 */
            list1[3] = 1u; /* step_count = 1 */
            list1[4] = 6u; list1[5] = 81u; /* fill_channel = (6, 81) != 0xffff */
            for (si = 0u; si < 16u; ++si) {
                list1[6u + 2u * si] = (si & 2u) ? 149u : 6u;
                list1[7u + 2u * si] = (si & 2u) ? 128u : 81u;
            }
            list2 = rxBuf + 72u + 40u + 76u + 24u + 3u;
            memcpy(list2, list1, 38u);
            DeliverRxPacket(io, rxBuf, rxLen);
            StepTicks(io, engine, 6u, 500u);

            assert(engine->airDiag.peerCount == 4u);
            assert(memcmp(engine->primaryPeerMac, iphonePeer, 6u) == 0);
            assert(engine->runtime.confirmedProbes >= 1u);

            /* Verify XNU HopLimit=64 ICMPv6 Echo Reply (OWLY-2 ID=0x4f77) increments solicitedAnswers cleanly */
            {
                uint8_t echoReply[MarcoNeighborEchoBytes];
                uint16_t csum;
                uint32_t answersBefore = engine->runtime.solicitedAnswers;
                MarcoMakeNeighborEchoRequest(iphonePeer, engine->filter.local,
                    MarcoNeighborEchoId, 1u, echoReply);
                echoReply[7] = 64u; /* XNU ip6_defhlim = 64 */
                echoReply[40] = 129u; /* Echo Reply */
                echoReply[42] = echoReply[43] = 0u;
                csum = MarcoTransportSum(echoReply, sizeof(echoReply));
                echoReply[42] = (uint8_t)(csum >> 8);
                echoReply[43] = (uint8_t)csum;
                assert(MarcoIsNeighborEchoReply(engine->filter.local, iphonePeer,
                    MarcoNeighborEchoId, echoReply, sizeof(echoReply)) == 1);
                rxLen = BuildRxMpduIpv6(rxBuf, 149u, iphonePeer, engine->filter.local,
                    33u, io->gp2, echoReply, sizeof(echoReply));
                DeliverRxPacket(io, rxBuf, rxLen);
                StepTicks(io, engine, 2u, 500u);
                assert(engine->runtime.solicitedAnswers == answersBefore + 1u);
            }

            /* Modeled peer discovery regression:
             * 1) 72-byte NS probe (echoToggle == 1) hitting MARCO_FLOW_RX (MARCO_STATUS_RETRY)
             *    must NEVER overflow pendingIpHead into pendingTx or trigger TxCompletionTimeout!
             * 2) Active TCP session suppresses unsolicited neighbor probes across all peers.
             * 3) Unconsumed unicast MPDU (e.g. ADDBA Action category=3) is logged as kind=6 DropUnicast. */
            {
                MarcoUmdfPeerTableEntry *ipEntry = MarcoUmdfFindPeerEntry(engine, iphonePeer);
                assert(ipEntry != NULL);
                ipEntry->echoToggle = 1u; /* Force 72-byte MarcoMakeNeighborProbe path */
                ipEntry->nextProbe100ns = io->nowUs * 10u;
                io->csr[MarcoUmdfCsrFlowCauses / 4u] = MARCO_FLOW_RX;
                assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
                io->csr[MarcoUmdfCsrFlowCauses / 4u] = 0u;
                assert(engine->discoveryTx.pendingTx == 0u);
                assert(engine->discoveryTx.qualified == 1u);
                StepTicks(io, engine, 4u, 1000u);
                assert(engine->runtime.phase == MarcoUmdfRtListening);
                assert(engine->diag.faultReason == MarcoUmdfFaultReasonNone);

                /* Active TCP suppresses MarcoUmdfPickMultiPeerProbeTarget for 15 seconds */
                ipEntry->lastTcp100ns = io->nowUs * 10u;
                ipEntry->nextProbe100ns = io->nowUs * 10u;
                assert(MarcoUmdfPickMultiPeerProbeTarget(engine, io->nowUs * 10u + 1000u, NULL) == NULL);

                /* Unicast 802.11 BlockAck ADDBA Request (0xd0, category=3) -> kind=6 DropUnicast in airDiag */
                {
                    uint8_t addbaPkt[128] = { 0 };
                    uint8_t *mac = addbaPkt + 72u;
                    uint32_t beforeDiag = engine->airDiag.totalDiagPackets;
                    MarcoGen3Le(addbaPkt, 68u + 33u, 4);
                    addbaPkt[4] = 0xc1u; addbaPkt[7] = 0x80u;
                    MarcoGen3Le(addbaPkt + 8u, 33u, 2);
                    MarcoGen3Le(addbaPkt + 8u + 12u, 3u, 4);
                    addbaPkt[8u + 42u] = 149u;
                    mac[0] = 0xd0u;
                    memcpy(mac + 4u, engine->filter.local, 6u);
                    memcpy(mac + 10u, iphonePeer, 6u);
                    mac[24] = 3u; /* Category 3: Block Ack */
                    mac[25] = 0u; /* Action 0: ADDBA Request */
                    DeliverRxPacket(io, addbaPkt, 72u + 33u);
                    StepTicks(io, engine, 2u, 500u);
                    assert(engine->airDiag.totalDiagPackets == beforeDiag + 1u);
                }

                /* Regression check for the modeled session: a 64-byte Wintun multicast ICMPv6 NS
                 * (ff02::1:ff4c:01e0 without SLLA) must be upgraded to 72 bytes with SLLA (01 01 <localMac>)
                 * and valid ICMPv6 checksum so iOS XNU nd6_ns_input accepts it per RFC 4861 §7.1.1! */
                {
                    uint8_t bareNsWrite[12 + 64] = { 0 };
                    uint8_t *nsIp = bareNsWrite + 12u;
                    uint16_t nsSum;
                    uint32_t groupBefore = engine->runtime.groupReported;
                    bareNsWrite[0] = 1u;
                    memcpy(bareNsWrite + 4u, &firstToken, 8u);
                    nsIp[0] = 0x60u;
                    nsIp[5] = 24u;
                    nsIp[6] = 58u;
                    nsIp[7] = 255u;
                    MarcoPortAddress(engine->filter.local, nsIp + 8u);
                    nsIp[24] = 0xffu; nsIp[25] = 0x02u;
                    nsIp[35] = 0x01u; nsIp[36] = 0xffu;
                    memcpy(nsIp + 37u, iphonePeer + 3u, 3u);
                    nsIp[40] = 135u;
                    MarcoPortAddress(iphonePeer, nsIp + 48u);
                    nsSum = MarcoTransportSum(nsIp, 64u);
                    nsIp[42] = (uint8_t)(nsSum >> 8);
                    nsIp[43] = (uint8_t)nsSum;
                    used = 0u;
                    assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                        MarcoPortWrite, bareNsWrite, sizeof(bareNsWrite), NULL, 0u,
                        io->nowUs * 10u, &used) == 0);
                    StepTicks(io, engine, 6u, 500u);
                    assert(engine->discoveryTx.pendingIpBytes == 72u);
                    assert(engine->discoveryTx.pendingIpHead[64] == 1u);
                    assert(engine->discoveryTx.pendingIpHead[65] == 1u);
                    assert(memcmp(engine->discoveryTx.pendingIpHead + 66u, engine->filter.local, 6u) == 0);
                    assert(MarcoTransportSum(engine->discoveryTx.pendingIpHead, 72u) == 0u);
                    assert(engine->runtime.groupReported == groupBefore + 1u);
                }

                /* Regression check (modeled session):
                 * 1) Outbound TCP SYN+ACK queued at unaligned 100ns (placed = nowUs*10 + 7)
                 *    and serviced in the same InterruptTime tick (now100ns = nowUs*10) MUST NOT
                 *    be popped as stale by MarcoPortFront and MUST transmit cleanly!
                 * 2) Inbound unicast MPDU followed by 5 IEEE 802.11 L2 retries (FC Retry=1,
                 *    identical 12-bit sequence number) MUST deliver only 1 IPv6 packet to Wintun! */
                {
                    uint8_t synAckWrite[12 + 60] = { 0 };
                    uint8_t *saIp = synAckWrite + 12u;
                    uint16_t saSum;
                    uint32_t unicastBefore = engine->runtime.unicastReported;
                    uint32_t synAckBefore = engine->runtime.tcpSynAckReported;
                    uint8_t rxTcpIp[60] = { 0 };
                    uint8_t rxMpdu[256] = { 0 };
                    uint8_t readHdr[12] = { 0 };
                    uint8_t readBuf[1500] = { 0 };
                    size_t rxMpduLen;
                    unsigned rIdx, deliveredCount = 0u;

                    synAckWrite[0] = 1u;
                    memcpy(synAckWrite + 4u, &firstToken, 8u);
                    saIp[0] = 0x60u;
                    saIp[5] = 20u;
                    saIp[6] = 6u;
                    saIp[7] = 64u;
                    MarcoPortAddress(engine->filter.local, saIp + 8u);
                    MarcoPortAddress(iphonePeer, saIp + 24u);
                    saIp[40] = (uint8_t)(8770u >> 8); saIp[41] = (uint8_t)(8770u & 0xffu);
                    saIp[42] = 0xd4u; saIp[43] = 0xac; /* 54444 */
                    saIp[52] = 0x50u;
                    saIp[53] = 0x12u; /* SYN+ACK */
                    saIp[54] = 0xffu; saIp[55] = 0xffu;
                    saSum = MarcoTransportSum(saIp, 60u);
                    saIp[56] = (uint8_t)(saSum >> 8);
                    saIp[57] = (uint8_t)saSum;
                    used = 0u;
                    assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                        MarcoPortWrite, synAckWrite, sizeof(synAckWrite), NULL, 0u,
                        io->nowUs * 10u + 7u, &used) == 0);
                    /* Service IMMEDIATELY at io->nowUs * 10u (0 us elapsed, placed - now == 7)! */
                    assert(MarcoUmdfServiceRadio(io, &MockIoOps, engine, 0u) == 0);
                    StepTicks(io, engine, 4u, 200u);
                    assert(engine->runtime.unicastReported == unicastBefore + 1u);
                    assert(engine->runtime.tcpSynAckReported == synAckBefore + 1u);

                    /* Drain any existing RX packets first */
                    readHdr[0] = 1u;
                    memcpy(readHdr + 4u, &firstToken, 8u);
                    for (;;) {
                        used = 0u;
                        assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                            MarcoPortRead, readHdr, sizeof(readHdr), readBuf, sizeof(readBuf),
                            io->nowUs * 10u, &used) == 0);
                        if (used == 0u) break;
                    }

                    /* Build inbound unicast TCP SYN from iphonePeer (seq = 0x245u) + 5 L2 retries */
                    rxTcpIp[0] = 0x60u;
                    rxTcpIp[5] = 20u;
                    rxTcpIp[6] = 6u;
                    rxTcpIp[7] = 64u;
                    MarcoPortAddress(iphonePeer, rxTcpIp + 8u);
                    MarcoPortAddress(engine->filter.local, rxTcpIp + 24u);
                    rxTcpIp[40] = 0xd4u; rxTcpIp[41] = 0xacu;
                    rxTcpIp[42] = (uint8_t)(8770u >> 8); rxTcpIp[43] = (uint8_t)(8770u & 0xffu);
                    rxTcpIp[52] = 0x50u;
                    rxTcpIp[53] = 0x02u;
                    saSum = MarcoTransportSum(rxTcpIp, 60u);
                    rxTcpIp[56] = (uint8_t)(saSum >> 8);
                    rxTcpIp[57] = (uint8_t)saSum;

                    rxMpduLen = BuildRxMpduIpv6(rxMpdu, 149u, iphonePeer, engine->filter.local,
                        0x245u, io->gp2, rxTcpIp, sizeof(rxTcpIp));
                    DeliverRxPacket(io, rxMpdu, rxMpduLen);
                    for (rIdx = 0u; rIdx < 5u; ++rIdx) {
                        rxMpdu[73] |= 0x08u; /* 802.11 FC Retry bit */
                        DeliverRxPacket(io, rxMpdu, rxMpduLen);
                    }
                    StepTicks(io, engine, 2u, 200u);
                    for (;;) {
                        used = 0u;
                        assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                            MarcoPortRead, readHdr, sizeof(readHdr), readBuf, sizeof(readBuf),
                            io->nowUs * 10u, &used) == 0);
                        if (used == 0u) break;
                        ++deliveredCount;
                    }
                    assert(deliveredCount == 1u);

                    /* Next distinct 802.11 sequence number (0x246u, even with Retry=1 if first copy missed) MUST deliver! */
                    rxMpduLen = BuildRxMpduIpv6(rxMpdu, 149u, iphonePeer, engine->filter.local,
                        0x246u, io->gp2, rxTcpIp, sizeof(rxTcpIp));
                    rxMpdu[73] |= 0x08u;
                    DeliverRxPacket(io, rxMpdu, rxMpduLen);
                    StepTicks(io, engine, 2u, 200u);
                    used = 0u;
                    assert(MarcoUmdfLeasePortControl(lease, (uintptr_t)0x9001u, fileEpoch,
                        MarcoPortRead, readHdr, sizeof(readHdr), readBuf, sizeof(readBuf),
                        io->nowUs * 10u, &used) == 0);
                    assert(used == sizeof(rxTcpIp));
                }
            }
        }

        MarcoUmdfLeaseCloseFile(lease, (uintptr_t)0x9001u);
        StepTicks(io, engine, 4u, 1000u);
        assert(engine->airDiag.peerCount == 4u); /* Preserved across lease close! */
    }

    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

    /* Case 3: Dual-5GHz domain ("US" 0x5553) -> both 149 and 44 (80 MHz) permitted (allowedSocial20 == 6),
     * sweeps 149 <-> 44 via in-place FW_CTXT_ACTION_MODIFY (2) with zero cross-band PHY REMOVE! */
    plat.windowsGeoHint = 0x5553u;
    ResetMockIo(io, engine);
    assert(MarcoUmdfBootAndStartRadio(&aweHost, &MockAweOps, io, &MockIoOps, 0, 1,
        &plat, fw, 1530736u, &layout, batchBuf, MarcoAweSteadyBatchPages, bitmap,
        MarcoAweBitmapWords, 3u, engine, &st) == 0);
    StepTicks(io, engine, 12u, 500u);
    assert(engine->runtime.phase == MarcoUmdfRtListening);
    assert(engine->runtime.allowedSocial20 == 6u);
    assert(engine->runtime.channel == 149u);
    {
        uint64_t fileEpoch = 0u;
        assert(MarcoUmdfLeaseOpenFile(lease, &fileEpoch));
        assert(MarcoUmdfLeaseRenewFile(lease, (uintptr_t)0x9002u, fileEpoch, io->nowUs * 10u) == 0);
        StepTicks(io, engine, 320u, 1000u);
        assert(engine->runtime.phase == MarcoUmdfRtListening);
        assert(io->phyModifyCount >= 2u);
        assert(engine->runtime.discoverySuccessful >= 4u);
        MarcoUmdfLeaseCloseFile(lease, (uintptr_t)0x9002u);
    }
    assert(MarcoUmdfStopRadioEngine(io, &MockIoOps, engine) == 0);
    assert(aweHost.outstandingPfns == 0u && engine->diag.unreleasedAwePages == 0u);

    free(fw);
    free(bitmap);
    free(batchBuf);
    free(io);
    free(lease);
    free(engine);
    puts("UMDF 5 GHz FirmwareLarAuto, 16-peer concurrent bridge, persistent port, L2 unicast retry and air diag checks passed.");
    return 0;
}

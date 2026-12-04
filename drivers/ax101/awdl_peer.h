/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_tx.h"
#include "firmware_layout.h"

/* Driver-private, serialized by the radio owner. This profile binds one peer
 * on firmware link zero, station one, TID zero. The MAC/link, channel policy
 * and mappings must belong to this boot. No userspace command interface. */
enum {
    MarcoPeerStationId = 1, MarcoPeerMaxCommand = 8 + 96
};
typedef struct MarcoPeerDmaMap {
    uint64_t tfd, byteCount; /* only the two device-owned rings named by SCD */
} MarcoPeerDmaMap;
typedef struct MarcoPeerRadio {
    uint64_t generation, lastAllocation;
    uint32_t stationMask, queueMask[MarcoAx101QueueWords]; /* includes the command queue */
    uint8_t linkReady, nvmRead, txChains, local[6];
} MarcoPeerRadio;
typedef enum MarcoPeerPhase {
    MarcoPeerIdle, MarcoPeerAddSta, MarcoPeerConfigureRate, MarcoPeerAddQueue,
    MarcoPeerReady, MarcoPeerRemoveQueue, MarcoPeerRemoveSta, MarcoPeerFault
} MarcoPeerPhase;
typedef struct MarcoPeerState {
    MarcoPeerPhase phase;
    uint64_t generation, allocation;
    uint8_t local[6], peer[6], txChains, seq, waiting, issued;
    uint16_t rates, grantedQueue;
    MarcoPeerDmaMap dma;
    MarcoAwdlTxQueue queue;
} MarcoPeerState;
typedef struct MarcoPeerCommand { uint8_t wire[MarcoPeerMaxCommand]; size_t length; } MarcoPeerCommand;

static inline int MarcoPeerSupports(const MarcoAx101FirmwareLayout *fw)
{
    /* v6.12 mvm/mld-sta.c uses the fixed v1 STA_CONFIG/REMOVE layouts on
     * MLD-capable firmware. API-89 does not list either command in TLV48.
     * Explicit unknown ABIs must not select that fallback. */
    return MarcoAx101SupportsAwdlUnicast(fw) && fw->versionMinor == 0x6b44fa0bu &&
        fw->hasMldCapabilityWord && fw->mldSupport && fw->stationConfigVersion <= 1 &&
        fw->stationRemoveVersion <= 1 && fw->rateConfigVersion == 4 &&
        fw->scdQueueVersion == 3 && fw->scdQueueResponse == 2 && fw->txResponseVersion == 7;
}

static inline int MarcoPeerUnicastMac(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    return mac && !(mac[0] & 1) && memcmp(mac, zero, 6);
}

static inline int MarcoPeerSeparateRingsOfDepth(const MarcoPeerDmaMap *m, unsigned depth)
{
    const uint64_t bytes = (uint64_t)depth * MarcoPeerTfdStride;
    if (depth != MarcoPeerRingDepth && depth != MarcoMgmtRingDepth && depth != MarcoGroupRingDepth) return 0;
    return m && m->tfd && m->byteCount && !(m->tfd & 4095u) && !(m->byteCount & 4095u) &&
        m->tfd <= UINT32_MAX - bytes && m->byteCount <= UINT32_MAX - MarcoPeerByteCountBytes &&
        (m->byteCount + MarcoPeerByteCountBytes <= m->tfd || m->tfd + bytes <= m->byteCount);
}

static inline int MarcoPeerSeparateRingsOfDepth64(const MarcoPeerDmaMap *m, unsigned depth)
{
    const uint64_t limit52 = UINT64_C(1) << 52;
    const uint64_t bytes = (uint64_t)depth * MarcoPeerTfdStride;
    if (depth != MarcoPeerRingDepth && depth != MarcoMgmtRingDepth && depth != MarcoGroupRingDepth) return 0;
    return m && m->tfd && m->byteCount && !(m->tfd & 4095u) && !(m->byteCount & 4095u) &&
        m->tfd <= limit52 - bytes && m->byteCount <= limit52 - MarcoPeerByteCountBytes &&
        (uint32_t)m->tfd <= UINT32_MAX - (uint32_t)bytes &&
        (uint32_t)m->byteCount <= UINT32_MAX - (uint32_t)MarcoPeerByteCountBytes &&
        (m->byteCount + MarcoPeerByteCountBytes <= m->tfd || m->tfd + bytes <= m->byteCount);
}

static inline int MarcoPeerSeparateRings(const MarcoPeerDmaMap *m)
{
    return MarcoPeerSeparateRingsOfDepth(m, MarcoPeerRingDepth);
}

static inline int MarcoPeerSeparateRings64(const MarcoPeerDmaMap *m)
{
    return MarcoPeerSeparateRingsOfDepth64(m, MarcoPeerRingDepth);
}

static inline int MarcoPeerBegin(MarcoPeerState *s, MarcoPeerRadio *radio,
    const MarcoAx101FirmwareLayout *fw, const MarcoPeerDmaMap *dma, const uint8_t peer[6],
    uint16_t mutuallySupportedOfdm)
{
    /* Mandatory OFDM rates 6/12/24 Mbps occupy Intel legacy bits 4/6/8.
     * Only use rates that the caller has established at both endpoints. */
    if (!s || s->phase != MarcoPeerIdle || !radio || !radio->generation || radio->lastAllocation == UINT64_MAX ||
        radio->linkReady != 1 || radio->nvmRead != 1 || !radio->txChains || (radio->txChains & ~3u) ||
        !MarcoPeerUnicastMac(radio->local) || !MarcoPeerUnicastMac(peer) || !memcmp(radio->local, peer, 6) ||
        !(radio->queueMask[0] & 1u) || (radio->stationMask & (1u << MarcoPeerStationId)) ||
        !MarcoPeerSupports(fw) || !MarcoPeerSeparateRings(dma) || !(mutuallySupportedOfdm & 0x150u))
        return 0;
    memset(s, 0, sizeof(*s));
    s->phase = MarcoPeerAddSta;
    s->generation = radio->generation;
    s->allocation = ++radio->lastAllocation;
    s->txChains = radio->txChains;
    s->rates = mutuallySupportedOfdm & 0x150u;
    memcpy(s->local, radio->local, 6);
    memcpy(s->peer, peer, 6);
    s->dma = *dma;
    radio->stationMask |= 1u << MarcoPeerStationId;
    return 1;
}

static inline int MarcoPeerOwned(const MarcoPeerState *s, const MarcoPeerRadio *r)
{
    return s && r && s->generation && s->generation == r->generation &&
        s->allocation && s->allocation == r->lastAllocation &&
        (r->stationMask & (1u << MarcoPeerStationId)) && !memcmp(s->local, r->local, 6);
}

static inline void MarcoPeerLe64(uint8_t *dst, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; ++i) { dst[i] = (uint8_t)v; v >>= 8; }
}

static inline int MarcoPeerNext(MarcoPeerState *s, const MarcoPeerRadio *r, uint8_t seq, MarcoPeerCommand *c)
{
    uint8_t *body, opcode, group, length;
    if (!c) return 0;
    memset(c, 0, sizeof(*c));
    if (!MarcoPeerOwned(s, r) || s->waiting || (s->issued && s->seq == seq)) return 0;
    body = c->wire + 8;
    switch (s->phase) {
    case MarcoPeerAddSta:
        /* iwl_sta_cfg_cmd v1. Non-MLO peer with a single known link address.
         * Disable features not established by AWDL discovery. */
        opcode = 0x0a; group = 3; length = 96;
        body[0] = MarcoPeerStationId;
        memcpy(body + 8, s->peer, 6);
        memcpy(body + 16, s->peer, 6);
        break;
    case MarcoPeerConfigureRate:
        /* iwl_tlc_config_cmd_v4, non-HT legacy OFDM on the primary 20 MHz
         * even when the local PHY is configured for a wider channel. */
        opcode = 0x0f; group = 5; length = 28;
        body[0] = MarcoPeerStationId;
        body[6] = s->txChains;
        body[10] = (uint8_t)s->rates;
        body[11] = (uint8_t)(s->rates >> 8);
        break;
    case MarcoPeerAddQueue:
        opcode = 0x17; group = 5; length = 36;
        body[4] = 1u << MarcoPeerStationId;
        body[16] = MarcoPeerCbSize;
        MarcoPeerLe64(body + 20, s->dma.byteCount);
        MarcoPeerLe64(body + 28, s->dma.tfd);
        break;
    case MarcoPeerRemoveQueue:
        opcode = 0x17; group = 5; length = 36;
        body[0] = 1; body[4] = 1u << MarcoPeerStationId;
        break;
    case MarcoPeerRemoveSta:
        opcode = 0x0c; group = 3; length = 4;
        body[0] = MarcoPeerStationId;
        break;
    default:
        return 0;
    }
    if (s->phase <= MarcoPeerAddQueue &&
        (r->linkReady != 1 || r->nvmRead != 1 || r->txChains != s->txChains)) return 0;
    c->wire[0] = opcode; c->wire[1] = group; c->wire[2] = seq; c->wire[4] = length;
    c->length = 8u + length;
    s->seq = seq; s->issued = s->waiting = 1;
    return 1;
}

/* An unknown completion after publication cannot release DMA resources.
 * Invalidate the transmit view; retain every reservation until hardware stop. */
static inline int MarcoPeerFaulted(MarcoPeerState *s)
{
    s->queue.ready = 0; s->phase = MarcoPeerFault; s->waiting = 0;
    return -1;
}

static inline int MarcoPeerComplete(MarcoPeerState *s, MarcoPeerRadio *r, const uint8_t *p, size_t n)
{
    unsigned expected, group;
    uint32_t len;
    uint16_t seq, qid;
    if (!MarcoPeerOwned(s, r) || !s->waiting || !p || n < 8) return 0;
    seq = MarcoAx101AliveLe16(p + 6);
    if (seq & 0x8000u) return p[4] == 2 && p[5] <= 1 ? MarcoPeerFaulted(s) : 0;
    if (seq != s->seq) return 0;
    len = MarcoAx101AliveLe32(p);
    if ((len & 0x3f0000u) || (len & 0x3fffu) > n - 4) return MarcoPeerFaulted(s);
    len &= 0x3fffu;
    switch (s->phase) {
    case MarcoPeerAddSta: expected = 0x0a; group = 3; break;
    case MarcoPeerConfigureRate: expected = 0x0f; group = 5; break;
    case MarcoPeerAddQueue: case MarcoPeerRemoveQueue: expected = 0x17; group = 5; break;
    case MarcoPeerRemoveSta: expected = 0x0c; group = 3; break;
    default: return MarcoPeerFaulted(s);
    }
    if (p[4] != expected || p[5] != group) return MarcoPeerFaulted(s);
    if (s->phase == MarcoPeerAddQueue) {
        if (len != 12 || (MarcoAx101AliveLe16(p + 10) & ~1u) || MarcoAx101AliveLe16(p + 14)) return MarcoPeerFaulted(s);
        qid = MarcoAx101AliveLe16(p + 8);
        if (r->linkReady != 1 || r->nvmRead != 1 || s->txChains != r->txChains ||
            !MarcoReserveDataQueue(r->queueMask,qid)) return MarcoPeerFaulted(s);
        s->grantedQueue = qid;
        s->queue.generation = s->generation;
        s->queue.allocationGeneration = s->allocation;
        s->queue.reservationSerial = 1;
        s->queue.queueId = qid;
        s->queue.writePointer = MarcoAx101AliveLe16(p + 12);
        s->queue.ringDepth = MarcoPeerRingDepth;
        s->queue.stationId = MarcoPeerStationId;
        s->queue.commandVersion = 10;
        memcpy(s->queue.localMac, s->local, 6); memcpy(s->queue.peerMac, s->peer, 6);
        s->queue.ready = 1; s->phase = MarcoPeerReady;
    } else {
        if (len != 4 && (len != 8 || MarcoAx101AliveLe32(p + 8))) return MarcoPeerFaulted(s);
        switch (s->phase) {
        case MarcoPeerAddSta: s->phase = MarcoPeerConfigureRate; break;
        case MarcoPeerConfigureRate: s->phase = MarcoPeerAddQueue; break;
        case MarcoPeerRemoveQueue:
            if (!MarcoReleaseDataQueue(r->queueMask,s->grantedQueue)) return MarcoPeerFaulted(s);
            s->grantedQueue = 0; s->phase = MarcoPeerRemoveSta; break;
        case MarcoPeerRemoveSta:
            r->stationMask &= ~(1u << MarcoPeerStationId);
            memset(s, 0, sizeof(*s)); return 1;
        default: return MarcoPeerFaulted(s);
        }
    }
    s->waiting = 0;
    return 1;
}

/* Only after pending TX has drained may the command owner request removal.
 * Data admission closes as soon as shutdown begins. */
static inline int MarcoPeerBeginClose(MarcoPeerState *s, const MarcoPeerRadio *r, int txDrained)
{
    if (!MarcoPeerOwned(s, r) || s->phase != MarcoPeerReady) return 0;
    s->queue.ready = 0;
    if (!txDrained) return 0;
    s->phase = MarcoPeerRemoveQueue;
    return 1;
}

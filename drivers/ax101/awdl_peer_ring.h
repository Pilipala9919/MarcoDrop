/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_tx.h"

/* Serialized per-queue state for the API-89 TFH long TFD path. Views are
 * derived exclusively from this device's common buffers. There is no user
 * request for a firmware command, descriptor, queue ID or DMA address. */
typedef struct MarcoPeerRingView {
    uint8_t *tfds, *counts, *commands, *bodies;
    uint64_t commandBase, bodyBase;
} MarcoPeerRingView;

typedef struct MarcoPeerRing {
    uint64_t generation, allocation;
    uint16_t consumer, producer, queueId;
    uint8_t stationId;
} MarcoPeerRing;

static inline int MarcoPeerRingAttach(MarcoPeerRing *r, const MarcoAwdlTxQueue *q)
{
    if (!r || r->generation || !q || !q->ready || q->ringDepth != MarcoPeerRingDepth || q->tid ||
        !q->generation || !q->allocationGeneration || !q->reservationSerial ||
        !MarcoTxDataQueue(q->queueId) || q->stationId >= 16) return 0;
    r->generation = q->generation; r->allocation = q->allocationGeneration;
    r->consumer = r->producer = q->writePointer;
    r->queueId = q->queueId; r->stationId = q->stationId;
    return 1;
}

static inline void MarcoPeerTb(uint8_t *dst, uint64_t addr, uint16_t size)
{
    unsigned i;
    dst[0] = (uint8_t)size; dst[1] = (uint8_t)(size >> 8);
    for (i = 0; i < 8; ++i) dst[2+i] = (uint8_t)(addr >> (i * 8));
}

/* Gen2/3 transport cannot describe a TB straddling a 4 GiB boundary.
 * No padding bytes of a QoS header count towards the on-air byte total. */
static inline int MarcoPeerTbFits(uint64_t addr, uint16_t len)
{
    /* Intel's TFH erratum compares the exclusive end address as well. */
    return addr && len && addr <= UINT64_MAX - len && (addr >> 32) == ((addr + len) >> 32);
}

static inline int MarcoWritePreparedTfd(const MarcoPeerRingView *v, const MarcoAwdlPreparedTx *tx,
    uint16_t queue, uint16_t depth, uint16_t producer)
{
    uint64_t cmd, body;
    uint8_t *tfd;
    uint16_t slot, mpduBytes;
    if (!v || !v->tfds || !v->counts || !v->commands || !v->bodies ||
        !v->commandBase || !v->bodyBase || (v->commandBase & 63u) || (v->bodyBase & 63u) ||
        v->commandBase > UINT64_MAX - MarcoPeerRingDepth * MarcoPeerCommandStride ||
        v->bodyBase > UINT64_MAX - MarcoPeerRingDepth * MarcoPeerBodyStride ||
        !tx || tx->tb0Length != 20 || (tx->tb1Length != 36 && tx->tb1Length != 40) ||
        !tx->tb2Length || tx->tb2Length > sizeof(tx->body) || !MarcoTxDataQueue(queue) || tx->queueId != queue ||
        (depth != MarcoPeerRingDepth && depth != MarcoMgmtRingDepth) || tx->ringDepth != depth ||
        tx->writePointer != producer) return 0;
    slot = producer & (depth - 1u);
    cmd = v->commandBase + slot * MarcoPeerCommandStride;
    body = v->bodyBase + slot * MarcoPeerBodyStride;
    mpduBytes = (uint16_t)((tx->tb1Length == 36 ? 24 : 26) + tx->tb2Length);
    if (tx->command[0] != 0x1c || tx->command[1] || tx->command[2] != slot ||
        tx->command[3] != MarcoTxHeaderQueue(queue) || MarcoAx101AliveLe16(tx->command+4) != mpduBytes ||
        !MarcoPeerTbFits(cmd, 20) || !MarcoPeerTbFits(cmd + 20, tx->tb1Length) ||
        !MarcoPeerTbFits(body, tx->tb2Length)) return 0;
    tfd = v->tfds + slot * MarcoPeerTfdStride;
    memcpy(v->commands + slot * MarcoPeerCommandStride, tx->command, 20u + tx->tb1Length);
    memcpy(v->bodies + slot * MarcoPeerBodyStride, tx->body, tx->tb2Length);
    memset(tfd, 0, MarcoPeerTfdStride);
    tfd[0] = 3;
    MarcoPeerTb(tfd + 2, cmd, 20);
    MarcoPeerTb(tfd + 12, cmd + 20, tx->tb1Length);
    MarcoPeerTb(tfd + 22, body, tx->tb2Length);
    /* AX210 byte-count entry: bytes 0..13, descriptor fetch chunks minus 1
     * in bits 14..15. Our three TBs occupy 32 bytes and need one chunk. */
    v->counts[slot*2] = (uint8_t)mpduBytes;
    v->counts[slot*2+1] = (uint8_t)(mpduBytes >> 8);
    return 1;
}

typedef struct MarcoPeerPagedRingView {
    uint8_t *tfds, *counts, *commands;
    uint64_t commandBase;
    uint8_t * const *bodyPages;
    const uint64_t *bodyBases;
    uint16_t bodySlotCount;
} MarcoPeerPagedRingView;

static inline int MarcoWritePreparedTfdPaged(const MarcoPeerPagedRingView *v, const MarcoAwdlPreparedTx *tx,
    uint16_t queue, uint16_t depth, uint16_t producer)
{
    const uint64_t limit52 = UINT64_C(1) << 52;
    uint64_t cmd, body;
    uint8_t *tfd, *bodyDst;
    uint16_t slot, mpduBytes;
    if (!v || !v->tfds || !v->counts || !v->commands || !v->bodyPages || !v->bodyBases ||
        !v->commandBase || (v->commandBase & 63u) ||
        v->commandBase > limit52 - (uint64_t)depth * MarcoPeerCommandStride ||
        !tx || tx->tb0Length != 20 || (tx->tb1Length != 36 && tx->tb1Length != 40) ||
        !tx->tb2Length || tx->tb2Length > sizeof(tx->body) || !MarcoTxDataQueue(queue) || tx->queueId != queue ||
        (depth != MarcoPeerRingDepth && depth != MarcoMgmtRingDepth) || tx->ringDepth != depth ||
        v->bodySlotCount < depth || tx->writePointer != producer) return 0;
    slot = producer & (depth - 1u);
    cmd = v->commandBase + (uint64_t)slot * MarcoPeerCommandStride;
    body = v->bodyBases[slot];
    bodyDst = v->bodyPages[slot];
    mpduBytes = (uint16_t)((tx->tb1Length == 36 ? 24 : 26) + tx->tb2Length);
    if (!bodyDst || !body || (body & 4095u) || body > limit52 - 4096u ||
        tx->command[0] != 0x1c || tx->command[1] || tx->command[2] != slot ||
        tx->command[3] != MarcoTxHeaderQueue(queue) || MarcoAx101AliveLe16(tx->command+4) != mpduBytes ||
        !MarcoPeerTbFits(cmd, 20) || !MarcoPeerTbFits(cmd + 20, tx->tb1Length) ||
        !MarcoPeerTbFits(body, tx->tb2Length)) return 0;
    tfd = v->tfds + (size_t)slot * MarcoPeerTfdStride;
    memcpy(v->commands + (size_t)slot * MarcoPeerCommandStride, tx->command, 20u + tx->tb1Length);
    memcpy(bodyDst, tx->body, tx->tb2Length);
    memset(tfd, 0, MarcoPeerTfdStride);
    tfd[0] = 3;
    MarcoPeerTb(tfd + 2, cmd, 20);
    MarcoPeerTb(tfd + 12, cmd + 20, tx->tb1Length);
    MarcoPeerTb(tfd + 22, body, tx->tb2Length);
    v->counts[slot*2] = (uint8_t)mpduBytes;
    v->counts[slot*2+1] = (uint8_t)(mpduBytes >> 8);
    return 1;
}

static inline int MarcoPeerRingStage(const MarcoPeerRing *r, const MarcoPeerRingView *v,
    const MarcoAwdlPreparedTx *tx, const MarcoAwdlTxQueue *q, const MarcoAwdlPhyState *phy,
    const MarcoAwdlPhyPolicy *policy, const MarcoAwdlTxWindow *w, uint64_t nowUs)
{
    if (!r || !q || !MarcoAwdlTxReadyToPublish(tx, q, phy, policy, w, nowUs) ||
        r->generation != q->generation || r->allocation != q->allocationGeneration ||
        r->queueId != q->queueId || r->stationId != q->stationId || r->producer != q->writePointer ||
        q->ringDepth != MarcoPeerRingDepth || q->reservationSerial == UINT64_MAX ||
        (uint16_t)(r->producer - r->consumer) >= MarcoPeerRingDepth - 1)
        return 0;
    return MarcoWritePreparedTfd(v,tx,q->queueId,q->ringDepth,q->writePointer);
}

/* After staging and a final policy/deadline check the owner orders writes,
 * updates ownership, and posts the fixed queue producer while holding its lock. */
static inline void MarcoPeerRingPublished(MarcoPeerRing *r, MarcoAwdlTxQueue *q)
{
    ++r->producer;
    q->writePointer = r->producer;
    ++q->reservationSerial;
}

/* Nonaggregated TX_RSP v7. The reported SCD SSN is the next consumer;
 * it may reclaim several entries. Only one frame has reported TX status.
 * Caller fences old device generations before recycling a queue ID. */
static inline int MarcoPeerRingComplete(MarcoPeerRing *r, uint64_t generation, uint64_t allocation,
    uint8_t notifVersion, const uint8_t *p, size_t capacity, uint16_t *reclaimed, int *acked)
{
    const uint8_t *reply;
    uint16_t next, distance;
    uint32_t length;
    if (!reclaimed || !acked) return 0;
    *reclaimed = 0; *acked = 0;
    if (!r || !r->generation || r->generation != generation || r->allocation != allocation ||
        notifVersion != 7 || !p || capacity < 56 || p[4] != 0x1c || p[5] > 1) return 0;
    length = MarcoAx101AliveLe32(p);
    if ((length & 0x3fffu) != 52 || (length & 0x3f0000u)) return 0;
    reply = p + 8;
    if (reply[0] != 1 || MarcoAx101AliveLe16(reply+36) != r->queueId ||
        (reply[33] >> 4) != r->stationId ||
        (reply[34] != 0x08 && reply[34] != 0x88) ||
        ((reply[33] & 15u) != 0 && !(reply[34] == 0x08 && (reply[33] & 15u) == 8))) return 0;
    next = MarcoAx101AliveLe16(reply + 44);
    distance = (uint16_t)(next - r->consumer);
    if (!distance || distance > (uint16_t)(r->producer - r->consumer)) return 0;
    *acked = reply[40] == 1 || reply[40] == 2;
    *reclaimed = distance;
    r->consumer = next;
    return 1;
}

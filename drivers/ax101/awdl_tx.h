/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_phy.h"
#include "ax101_tx_queue.h"

/* v6.12 mvm/sta.c, mvm/mld-sta.c, cfg/ax210.c, fw/api/txq.h.
 * TFD_QUEUE_CB_SIZE is log2(depth)-3. The internal TID 0 group
 * station has no ieee80211_sta (CAB queue); the peer has legacy OFDM. */
enum {
    MarcoPeerCbSize = 5, MarcoMgmtCbSize = 4, MarcoGroupCbSize = 1,
    MarcoPeerRingDepth = 8 << MarcoPeerCbSize, MarcoMgmtRingDepth = 8 << MarcoMgmtCbSize,
    MarcoGroupRingDepth = 8 << MarcoGroupCbSize,
    MarcoPeerTfdStride = 256, MarcoPeerByteCountBytes = 2048,
    MarcoPeerCommandStride = 64, MarcoPeerBodyStride = 2304
};

/* Host preparation for the SoF/HR1 API-89 Gen3 TX_CMD v10. The transport
 * exclusively owns these inputs under its queue lock. 'ready' requires an
 * acknowledged peer station, working FW rate control, an acknowledged SCD
 * data queue for that station/TID, and a reserved free entry. Allocation
 * generations are unique across peer/queue rebinds in this boot, and a
 * reservation serial is never recycled in that allocation. No hardware
 * state is inferred from a packet or address supplied by an application. */
typedef struct MarcoAwdlTxQueue {
    uint64_t generation, allocationGeneration, reservationSerial;
    uint16_t queueId, writePointer, ringDepth;
    uint8_t stationId, tid, ready, localMac[6], peerMac[6], commandVersion;
} MarcoAwdlTxQueue;

/* Interval already shortened by the AWDL scheduler's channel guards. */
typedef struct MarcoAwdlTxWindow {
    uint64_t generation, allocationGeneration, opensUs, deadlineUs;
    uint8_t operatingClass, channel;
} MarcoAwdlTxWindow;

typedef struct MarcoAwdlPreparedTx {
    /* TB0 starts at command[0], TB1 at command[tb0Length], TB2 at body[0].
     * These are host copies; they are not DMA mappings or a live TFD. */
    uint8_t command[60], body[2304];
    uint16_t tb0Length, tb1Length, tb2Length;
    uint64_t generation, allocationGeneration, reservationSerial, opensUs, preparedAtUs, deadlineUs;
    uint16_t queueId, writePointer, ringDepth;
    uint8_t stationId, operatingClass, channel;
} MarcoAwdlPreparedTx;

static inline int MarcoAwdlTxHasWindow(const MarcoAwdlTxQueue *q, const MarcoAwdlPhyState *phy,
    const MarcoAwdlPhyPolicy *policy, const MarcoAwdlTxWindow *w, uint64_t nowUs)
{
    static const uint8_t zero[6] = {0};
    return q && w && policy && q->ready == 1 && q->commandVersion == 10 && q->generation && q->allocationGeneration &&
        q->reservationSerial && q->generation == policy->generation && w->generation == q->generation &&
        w->allocationGeneration == q->allocationGeneration && MarcoTxDataQueue(q->queueId) &&
        q->stationId < 32 && q->tid == 0 && q->ringDepth == MarcoPeerRingDepth &&
        !(q->localMac[0] & 1u) && !(q->peerMac[0] & 1u) &&
        memcmp(q->localMac, zero, 6) && memcmp(q->peerMac, zero, 6) &&
        memcmp(q->localMac, q->peerMac, 6) && w->opensUs <= nowUs && nowUs < w->deadlineUs &&
        phy && !phy->waiting && MarcoAwdlPhyCanUseClass(phy, policy, w->channel, w->operatingClass);
}

static inline int MarcoAwdlTxEndpoint(const uint8_t *addr, const uint8_t mac[6])
{
    static const uint8_t prefix[8] = {0xfe,0x80};
    return !memcmp(addr, prefix, 8) && addr[8] == (uint8_t)(mac[0] ^ 2u) &&
        addr[9] == mac[1] && addr[10] == mac[2] && addr[11] == 0xff && addr[12] == 0xfe &&
        !memcmp(addr + 13, mac + 3, 3);
}

/* Accept only the fixed managed link's short AWDL IPv6 MSDU on its
 * point-to-point data queue. Support basic Data or unaggregated QoS/Data
 * TID 0. The caller supplies no firmware fields, rates, queue or bus address
 * through the MPDU. Caller-owned output and input buffers must be distinct. */
static inline int MarcoAwdlTxPrepare(const MarcoAwdlTxQueue *q, const MarcoAwdlPhyState *phy,
    const MarcoAwdlPhyPolicy *policy, const MarcoAwdlTxWindow *w, uint64_t nowUs,
    const uint8_t *mpdu, size_t mpduLength, MarcoAwdlPreparedTx *out)
{
    static const uint8_t bssid[6] = {0,0x25,0,0xff,0x94,0x73};
    static const uint8_t snap[10] = {0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4};
    const uint8_t *msdu, *ip;
    size_t headerLength, bodyLength;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!MarcoAwdlTxHasWindow(q, phy, policy, w, nowUs) || !mpdu || mpduLength < 24 ||
        (mpdu[0] != 0x08 && mpdu[0] != 0x88) || mpdu[1] || mpdu[2] || mpdu[3] ||
        memcmp(mpdu + 4, q->peerMac, 6) || memcmp(mpdu + 10, q->localMac, 6) ||
        memcmp(mpdu + 16, bssid, 6) || (mpdu[22] & 15u)) return 0;
    headerLength = mpdu[0] == 0x88 ? 26u : 24u;
    if (mpduLength < headerLength + 56 || mpduLength > headerLength + sizeof(out->body) ||
        (headerLength == 26 && (mpdu[24] || mpdu[25]))) return 0;
    msdu = mpdu + headerLength;
    bodyLength = mpduLength - headerLength;
    ip = msdu + 16;
    if (memcmp(msdu, snap, sizeof(snap)) || msdu[12] || msdu[13] ||
        msdu[14] != 0x86 || msdu[15] != 0xdd || (ip[0] >> 4) != 6 ||
        bodyLength - 56 != (size_t)((ip[4] << 8) | ip[5]) ||
        !MarcoAwdlTxEndpoint(ip + 8, q->localMac) || !MarcoAwdlTxEndpoint(ip + 24, q->peerMac)) return 0;

    /* Linux v6.12 fw/api/{tx.h,cmdhdr.h}, mvm/tx.c and pcie/tx-gen2.c.
     * TLV48 advertises LONG_GROUP:0x1c v10; the data ring uses a 4-byte
     * legacy header. The firmware takes the authorized peer rate from the
     * queue binding. Disable encryption and all checksum/aggregation offloads.
     * Do not include the QoS dword pad in MPDU length. */
    out->command[0] = 0x1c;
    out->command[2] = (uint8_t)(q->writePointer & (q->ringDepth - 1u));
    out->command[3] = MarcoTxHeaderQueue(q->queueId);
    out->command[4] = (uint8_t)mpduLength;
    out->command[5] = (uint8_t)(mpduLength >> 8);
    out->command[6] = 2;
    out->command[9] = (uint8_t)((headerLength / 2u) | (headerLength == 26 ? 0x20u : 0));
    memcpy(out->command + 32, mpdu, headerLength);
    memcpy(out->body, msdu, bodyLength);
    out->tb0Length = 20;
    out->tb1Length = headerLength == 26 ? 40 : 36;
    out->tb2Length = (uint16_t)bodyLength;
    out->generation = q->generation;
    out->allocationGeneration = q->allocationGeneration;
    out->reservationSerial = q->reservationSerial;
    out->writePointer = q->writePointer;
    out->queueId = q->queueId;
    out->ringDepth = q->ringDepth;
    out->stationId = q->stationId;
    out->opensUs = w->opensUs;
    out->preparedAtUs = nowUs;
    out->deadlineUs = w->deadlineUs;
    out->operatingClass = w->operatingClass;
    out->channel = w->channel;
    return 1;
}

/* Recheck local state immediately before any future transport consumes this
 * privately held preparation. Discard it on radio loss, schedule replacement,
 * slot reuse or expiry. No device publication or airtime completion here. */
static inline int MarcoAwdlTxReadyToPublish(const MarcoAwdlPreparedTx *tx, const MarcoAwdlTxQueue *q,
    const MarcoAwdlPhyState *phy, const MarcoAwdlPhyPolicy *policy, const MarcoAwdlTxWindow *w, uint64_t nowUs)
{
    return tx && tx->tb0Length == 20 && (tx->tb1Length == 36 || tx->tb1Length == 40) &&
        tx->tb2Length >= 56 && tx->tb2Length <= sizeof(tx->body) &&
        MarcoAwdlTxHasWindow(q, phy, policy, w, nowUs) &&
        tx->generation == q->generation && tx->allocationGeneration == q->allocationGeneration &&
        tx->reservationSerial == q->reservationSerial && tx->queueId == q->queueId &&
        tx->writePointer == q->writePointer && tx->ringDepth == q->ringDepth && tx->stationId == q->stationId &&
        !memcmp(tx->command + 36, q->peerMac, 6) && !memcmp(tx->command + 42, q->localMac, 6) &&
        tx->opensUs == w->opensUs && tx->preparedAtUs <= nowUs && tx->deadlineUs == w->deadlineUs &&
        tx->operatingClass == w->operatingClass && tx->channel == w->channel;
}

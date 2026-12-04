/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "rx_format.h"
#include "power_runtime.h"

typedef enum MarcoRxAliveBatchResult {
    MarcoRxAliveBatchPending, MarcoRxAliveBatchDelivered, MarcoRxAliveBatchWrongVersion,
    MarcoRxAliveBatchInvalid, MarcoRxAliveBatchFirmwareError, MarcoRxAliveBatchPoweredOff
} MarcoRxAliveBatchResult;

/* The driver supplies one of its own posted q0 buffers and its readable
 * extent. The slot comes from a validated, still-outstanding completion tag. */
typedef const uint8_t *(*MarcoRxAliveBufferView)(void *context, unsigned slot, size_t *capacity);

/* Consume one acquired q0 head snapshot. The caller serializes the boot
 * generation, retains terminal outcomes, and reposts only committed buffers
 * on Pending or Delivered. The private lookahead validates the rest of the
 * snapshot without consuming notifications needed after ALIVE. */
static inline MarcoRxAliveBatchResult MarcoRxConsumeAliveBatch(MarcoRxState *state,
    uint16_t head, uint8_t version, const uint8_t *usedRing, size_t usedRingBytes,
    MarcoRxAliveBufferView view, void *context, MarcoAx101AliveInfo *info)
{
    MarcoRxState lookahead, *cursor = state;
    MarcoAx101AliveInfo observed = {0};
    int found = 0;
    if (!info) return MarcoRxAliveBatchInvalid;
    memset(info, 0, sizeof(*info));
    if (version != MarcoAx101AliveVersion) return MarcoRxAliveBatchWrongVersion;
    if (!state || !usedRing || !view || state->consumer >= MarcoRxEntries ||
        !MarcoRxHeadValid(state, head)) return MarcoRxAliveBatchInvalid;
    while (cursor->consumer != head) {
        size_t offset = (size_t)cursor->consumer * MarcoRxCompletionBytes;
        size_t capacity = 0;
        unsigned slot;
        int whole;
        const uint8_t *bytes;
        MarcoAx101AliveInfo packetInfo;
        MarcoAx101AliveResult packet;
        if (offset + MarcoRxCompletionBytes > usedRingBytes ||
            !MarcoRxTake(cursor, usedRing + offset, &slot, &whole)) return MarcoRxAliveBatchInvalid;
        if (!whole) continue;
        bytes = view(context, slot, &capacity);
        if (!bytes || capacity < MarcoRxBufferBytes) return MarcoRxAliveBatchInvalid;
        if (MarcoPowerCtKill(bytes, MarcoRxBufferBytes)) return MarcoRxAliveBatchPoweredOff;
        packet = MarcoRxReadPacket(version, bytes, &packetInfo);
        if (packet == MarcoAx101AliveUnrelated) continue;
        if (packet == MarcoAx101AliveFirmwareError) return MarcoRxAliveBatchFirmwareError;
        if (packet != MarcoAx101AliveOk || found) return MarcoRxAliveBatchInvalid;
        observed = packetInfo;
        found = 1;
        lookahead = *state;
        cursor = &lookahead;
    }
    if (!found) return MarcoRxAliveBatchPending;
    *info = observed;
    return MarcoRxAliveBatchDelivered;
}

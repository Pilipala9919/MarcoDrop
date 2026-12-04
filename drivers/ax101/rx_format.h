/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "alive.h"

/* Intel v6.12 cfg/ax210.c: iwl_cfg_so_a0_hr_a0 uses 4096 RBDs. The SoF
 * transport uses the AX210 layout in pcie/internal.h and pcie/rx.c. This
 * queue is for firmware boot, so post a rolling window of 64 4-KiB buffers
 * in the full-size rings. Only q0 and one transport packet per RB are used. */
enum {
    MarcoRxEntries = 4096, MarcoRxBuffers = 128, MarcoRxBufferBytes = 4096,
    MarcoRxTransferBytes = 16, MarcoRxCompletionBytes = 32, MarcoRxBatch = 8
};

typedef struct MarcoRxState {
    uint16_t consumer, producer, postedCount, waitingCount;
    uint16_t expected[MarcoRxBuffers];
    uint16_t waiting[MarcoRxBuffers];
    uint8_t fragmentContinues;
} MarcoRxState;

static inline void MarcoRxStateInit(MarcoRxState *state)
{
    unsigned i;
    memset(state, 0, sizeof(*state));
    state->producer = state->postedCount = MarcoRxBuffers;
    for (i = 0; i < MarcoRxBuffers; ++i) state->expected[i] = (uint16_t)(i + 1);
}

static inline void MarcoRxWriteTransfer(uint8_t *entry, uint16_t tag, uint64_t address)
{
    unsigned i;
    memset(entry, 0, MarcoRxTransferBytes);
    entry[0] = (uint8_t)tag;
    entry[1] = (uint8_t)(tag >> 8);
    for (i = 0; i < 8; ++i) entry[8 + i] = (uint8_t)(address >> (i * 8));
}

/* The device owns the completion head. The maximum distance is bounded by
 * the number of buffers actually posted. Do not mask an invalid head value
 * into the ring. On this AX210-family target the head occupies a whole LE16. */
static inline int MarcoRxHeadValid(const MarcoRxState *state, unsigned head)
{
    return head < MarcoRxEntries &&
        ((head - state->consumer) & (MarcoRxEntries - 1u)) <= state->postedCount;
}

/* Check the opaque tag from one completion. A tag must belong to one of our
 * outstanding descriptors. On repost the tag changes, so late completions
 * from the previous use do not identify the new buffer. Intel drops every
 * fragment of a split packet, including its last unflagged continuation. */
static inline int MarcoRxTake(MarcoRxState *state, const uint8_t *completion,
    unsigned *buffer, int *wholePacket)
{
    uint16_t tag = MarcoAx101AliveLe16(completion + 4);
    unsigned index = (tag - 1u) & (MarcoRxBuffers - 1u);
    int more = completion[6] & 1u;
    if (!state->postedCount || state->waitingCount >= MarcoRxBuffers ||
        !tag || tag != state->expected[index]) return 0;
    *buffer = index;
    *wholePacket = !more && !state->fragmentContinues;
    state->fragmentContinues = (uint8_t)more;
    state->expected[index] = 0;
    state->waiting[state->waitingCount++] =
        (uint16_t)(1u + ((tag - 1u + MarcoRxBuffers) & (MarcoRxEntries - 1u)));
    --state->postedCount;
    state->consumer = (uint16_t)((state->consumer + 1u) & (MarcoRxEntries - 1u));
    return 1;
}

/* Withdraw a batch of eight returned buffers. The caller writes all eight
 * transfer descriptors and makes them visible before publishing producer. */
static inline int MarcoRxRestockBatch(MarcoRxState *state, uint16_t *first, uint16_t tags[MarcoRxBatch])
{
    unsigned i;
    if (state->waitingCount < MarcoRxBatch) return 0;
    *first = state->producer;
    for (i = 0; i < MarcoRxBatch; ++i) {
        tags[i] = state->waiting[i];
        state->expected[(tags[i] - 1u) & (MarcoRxBuffers - 1u)] = tags[i];
    }
    state->waitingCount -= MarcoRxBatch;
    memmove(state->waiting, state->waiting + MarcoRxBatch, state->waitingCount * sizeof(tags[0]));
    state->postedCount += MarcoRxBatch;
    state->producer = (uint16_t)((state->producer + MarcoRxBatch) & (MarcoRxEntries - 1u));
    return 1;
}

static inline MarcoAx101AliveResult MarcoRxReadPacket(uint8_t version,
    const uint8_t *packet, MarcoAx101AliveInfo *info)
{
    uint32_t flags = MarcoAx101AliveLe32(packet);
    MarcoAx101AliveResult result;
    if (flags == 0x55550000u) return MarcoAx101AliveUnrelated; /* Intel RX end marker */
    if (flags & 0x003f0000u) return MarcoAx101AliveMalformed; /* only q0 is configured */
    result = MarcoAx101DecodeAlive(version, packet, MarcoRxBufferBytes, info);
    if (result == MarcoAx101AliveUnrelated && packet[4] == 2 && packet[5] <= 1 &&
        (MarcoAx101AliveLe16(packet + 6) & 0x8000u)) {
        /* An unsolicited legacy REPLY_ERROR can share a completion batch with
         * ALIVE. The Linux v6.12 fw/api/debug.h iwl_error_resp payload is
         * 20 packed bytes following the four-byte command header. The decoder
         * above has already checked the declared frame against the RX buffer. */
        if ((flags & 0x3fffu) < 4u + 20u) return MarcoAx101AliveMalformed;
        return MarcoAx101AliveFirmwareError;
    }
    return result;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "rx_format.h"
#include "ax101_tx_queue.h"

/* AX210 q0: one firmware transport packet per whole RBD. A command response
 * is accepted by the transition that owns its sequence, never by its opcode
 * alone. TX_CMD replies on a data queue are neither q0 command ACKs nor RX
 * frames. A CHUB update invalidates permission immediately, even if malformed. */
typedef enum MarcoRuntimeEvent {
    MarcoRtIgnored, MarcoRtInvalid, MarcoRtFirmwareError, MarcoRtRestart,
    MarcoRtRegChange, MarcoRtCommandReply, MarcoRtMpdu, MarcoRtTxReply, MarcoRtOther
} MarcoRuntimeEvent;

static inline MarcoRuntimeEvent MarcoRuntimeClassify(const uint8_t *p, size_t capacity, size_t *size)
{
    uint32_t frame, length;
    unsigned seq;
    if (!size) return MarcoRtInvalid;
    *size = 0;
    if (!p || capacity < 8 || capacity > MarcoRxBufferBytes) return MarcoRtInvalid;
    frame = MarcoAx101AliveLe32(p);
    if (frame == 0x55550000u) return MarcoRtIgnored;
    length = frame & 0x3fffu;
    if ((frame & 0x003f0000u) || length < 4 || length > capacity - 4) return MarcoRtInvalid;
    *size = 4u + length;
    seq = MarcoAx101AliveLe16(p + 6);
    if (p[5] <= 1) {
        if (p[4] == 2) return MarcoRtFirmwareError;
        if ((seq & 0x8000u) && p[4] == 1) return MarcoRtRestart;
        if ((seq & 0x8000u) && p[4] == 0xc9) return MarcoRtRegChange;
        if ((seq & 0x8000u) && p[4] == 0xc1) return MarcoRtMpdu;
        /* No runtime host command uses TX_CMD on q0. The v7 data queue
         * is identified by the reply's tx_queue, not host-command sequence.
         * A queue owner still needs to see a malformed completion. */
        if (p[4] == 0x1c) return MarcoRtTxReply;
    }
    return seq < 256u ? MarcoRtCommandReply : MarcoRtOther;
}

static inline int MarcoRuntimeTxReport(const uint8_t *p, size_t size)
{
    return size == 56 && p[8] == 1 && MarcoTxDataQueue(MarcoAx101AliveLe16(p + 44));
}

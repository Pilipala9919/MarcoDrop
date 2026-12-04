/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>

/* Intel SoF/AX210 cfg/ax210.c: 512 physical TX queues. The SCD grant,
 * doorbell and TX response carry the full queue ID. Only the command header
 * truncates it to five bits (fw/api/cmdhdr.h QUEUE_TO_SEQ). */
enum { MarcoAx101TxQueueCount=512, MarcoAx101QueueWords=MarcoAx101TxQueueCount/32 };
static inline int MarcoTxDataQueue(unsigned id) { return id>0 && id<MarcoAx101TxQueueCount; }
static inline uint8_t MarcoTxHeaderQueue(unsigned id) { return (uint8_t)(id&31u); }
static inline int MarcoHasDataQueue(const uint32_t words[MarcoAx101QueueWords],unsigned id)
{
    return MarcoTxDataQueue(id) && (words[id/32] & (UINT32_C(1)<<(id%32)))!=0;
}
static inline int MarcoReserveDataQueue(uint32_t words[MarcoAx101QueueWords],unsigned id)
{
    if (!MarcoTxDataQueue(id) || MarcoHasDataQueue(words,id)) return 0;
    words[id/32] |= UINT32_C(1)<<(id%32);
    return 1;
}
static inline int MarcoReleaseDataQueue(uint32_t words[MarcoAx101QueueWords],unsigned id)
{
    if (!MarcoHasDataQueue(words,id)) return 0;
    words[id/32] &= ~(UINT32_C(1)<<(id%32));
    return 1;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_UMDF_AWE_STAGING_H
#define MARCODROP_UMDF_AWE_STAGING_H

#include "../ax101/boot_buffers_plan.h"
#include "../ax101/gen3_q0.h"
#include "../ax101/awdl_peer.h"
#include "../ax101/awdl_peer_ring.h"
#include "../ax101/power_runtime.h"
#include "../ax101/runtime_init.h"
#include "../ax101/runtime_event.h"
#include "../ax101/rx_alive_batch.h"
#include "../ax101/rx_format.h"

/* Host-abstracted AWE page pool for UMDF 2.33 on systems without IOMMU DMA
 * remapping. Pages belong exclusively to the driver host process; callers
 * never supply or observe physical addresses. */
enum {
    MarcoAwePageBytes = 4096u,
    MarcoAweControlFreeRing = 0,
    MarcoAweControlUsedRing,
    MarcoAweControlRxHead,
    MarcoAweControlScratch,
    MarcoAweControlInfo,
    MarcoAweControlContext,
    MarcoAweControlCommand,
    MarcoAweControlSentinel,
    MarcoAweControlCount,
    MarcoAweRadioExtraSlices = 4u + MarcoMgmtRingDepth,
    MarcoAweTotalSlices = MarcoAx101BootBufferCount + MarcoAweControlCount + MarcoRxBuffers + MarcoAweRadioExtraSlices,
    MarcoAweBatch0Pages = 4096u,
    MarcoAweBatch1Pages = 16384u,
    MarcoAweSteadyBatchPages = 65536u,
    MarcoAweMaxBatches = 64u,
    MarcoAweBitmapWords = 1048576u, /* 8 MiB bitmap covering 67,108,864 PFNs (256 GiB physical span) */
    MarcoAweMaxUsedPages = 1024u
};

#include <stdlib.h>

typedef struct {
    int (*enableLockMemoryPrivilege)(void *host);
    int (*allocatePfns)(void *host, size_t *count, uintptr_t *pfns, int32_t *failureStatus);
    size_t (*freePfns)(void *host, size_t count, uintptr_t *pfns);
    void *(*reserveWindow)(void *host, size_t bytes);
    void (*releaseWindow)(void *host, void *window);
    int (*mapWindow)(void *host, void *window, size_t count, const uintptr_t *pfns);
} MarcoAweHostOps;

typedef struct {
    uint8_t *cpu;
    uint64_t physical;
    uint32_t bytes;
    uint32_t pages;
} MarcoAweSlice;

typedef struct {
    void *host;
    const MarcoAweHostOps *ops;
    void *window;
    size_t mappedPages;
    size_t leakedStagingPages;
    size_t unreleasedPages;
    size_t retainedCount;
    size_t retainedHeapCap;
    uintptr_t *heapRetainedPfns;
    uintptr_t inlineRetainedPfns[MarcoAweBatch0Pages];
    uintptr_t pfns[MarcoAweMaxUsedPages];
    MarcoAweSlice firmware[MarcoAx101BootBufferCount];
    MarcoAweSlice controls[MarcoAweControlCount];
    MarcoAweSlice rx[MarcoRxBuffers];
    MarcoAweSlice q0Payloads;
    MarcoAweSlice peerTfd;
    MarcoAweSlice peerByteCount;
    MarcoAweSlice peerCommands;
    MarcoAweSlice peerBodies[MarcoMgmtRingDepth];
    uint8_t *peerBodyPtrs[MarcoMgmtRingDepth];
    uint64_t peerBodyPhys[MarcoMgmtRingDepth];
    const MarcoAx101FirmwareLayout *layout;
    MarcoRxState rxState;
    uint32_t aliveSku[3];
    uint16_t postedRx;
    uint8_t aliveVersion, rxDelivered, rxFaulted, pinnedForDmaSafety, radioRingsReady, windowMapped, releaseFailed;
} MarcoUmdfAweStage;

static inline int MarcoAweSpanValid(uintptr_t firstPfn, uint32_t pages, uint32_t payloadBytes)
{
    const uint64_t maxAddr = (UINT64_C(1) << 52) - 1u;
    uint64_t start, spanBytes;
    if (!firstPfn || !pages || !payloadBytes || payloadBytes > (uint64_t)pages * MarcoAwePageBytes)
        return 0;
    if ((uint64_t)firstPfn > (maxAddr >> 12)) return 0;
    start = (uint64_t)firstPfn << 12;
    spanBytes = (uint64_t)pages * MarcoAwePageBytes;
    if (start > maxAddr - spanBytes) return 0;
    return (uint32_t)start <= UINT32_MAX - payloadBytes;
}

typedef struct {
    MarcoAweSlice *target;
    const uint8_t *source;
    uint32_t bytes;
    uint32_t pages;
    uint32_t alignPages;
    size_t firstMappedPage;
} MarcoAweRequest;

/* Carves all requested contiguous non-4GiB-crossing slices from the PFN bitmap,
 * largest multi-page slices first. On success, chosen PFNs are cleared from the
 * bitmap so the caller can return every remaining set bit to the OS. On failure,
 * all tentatively cleared bits are restored so zero PFNs are ever lost. */
static inline int MarcoAweCarveBitmap(uint64_t *bitmap, size_t minWord, size_t maxWord,
    MarcoAweRequest *requests, size_t requestCount, uintptr_t *chosen, size_t *chosenCount)
{
    const uintptr_t maxPfns = (uintptr_t)MarcoAweBitmapWords * 64u;
    size_t order[MarcoAweTotalSlices];
    size_t i, j;
    *chosenCount = 0;
    if (requestCount > MarcoAweTotalSlices || minWord > maxWord || maxWord >= MarcoAweBitmapWords)
        return 0;
    for (i = 0; i < requestCount; ++i) order[i] = i;
    for (i = 1; i < requestCount; ++i) {
        size_t key = order[i];
        j = i;
        while (j > 0 && requests[order[j - 1]].pages < requests[key].pages) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = key;
    }

    for (i = 0; i < requestCount; ++i) {
        MarcoAweRequest *req = &requests[order[i]];
        const uint32_t need = req->pages;
        const uintptr_t alignMask = req->alignPages > 1u ? (uintptr_t)(req->alignPages - 1u) : 0u;
        int found = 0;
        size_t w;
        if (!need || *chosenCount + need > MarcoAweMaxUsedPages) goto rollback;
        for (w = minWord; w <= maxWord && !found; ++w) {
            uint64_t word = bitmap[w];
            unsigned bit;
            if (!word) continue;
            for (bit = 0; bit < 64u; ++bit) {
                uintptr_t firstPfn;
                uint32_t k;
                int contiguous = 1;
                if ((word & (UINT64_C(1) << bit)) == 0) continue;
                firstPfn = ((uintptr_t)w << 6) + bit;
                if ((firstPfn & alignMask) != 0) continue;
                if (firstPfn + need > maxPfns) break;
                for (k = 1; k < need; ++k) {
                    uintptr_t p = firstPfn + k;
                    if ((bitmap[p >> 6] & (UINT64_C(1) << (p & 63u))) == 0) {
                        contiguous = 0;
                        break;
                    }
                }
                if (!contiguous) continue;
                if (!MarcoAweSpanValid(firstPfn, need, req->bytes)) continue;
                for (k = 0; k < need; ++k) {
                    uintptr_t p = firstPfn + k;
                    bitmap[p >> 6] &= ~(UINT64_C(1) << (p & 63u));
                    chosen[*chosenCount + k] = p;
                }
                req->firstMappedPage = *chosenCount;
                req->target->physical = (uint64_t)firstPfn << 12;
                req->target->bytes = req->bytes;
                req->target->pages = need;
                *chosenCount += need;
                found = 1;
                break;
            }
        }
        if (!found) goto rollback;
    }
    return 1;

rollback:
    for (i = 0; i < *chosenCount; ++i) {
        uintptr_t p = chosen[i];
        bitmap[p >> 6] |= (UINT64_C(1) << (p & 63u));
    }
    *chosenCount = 0;
    return 0;
}

static inline int MarcoAweEnsureRetainedCapacity(MarcoUmdfAweStage *stage, size_t needed)
{
    uintptr_t *grown;
    if (!stage) return 0;
    if (needed <= MarcoAweBatch0Pages && !stage->heapRetainedPfns) return 1;
    if (needed <= stage->retainedHeapCap && stage->heapRetainedPfns) return 1;
    if (needed > (SIZE_MAX / sizeof(uintptr_t))) return 0;
    grown = (uintptr_t *)realloc(stage->heapRetainedPfns, needed * sizeof(uintptr_t));
    if (!grown) return 0;
    if (!stage->heapRetainedPfns && stage->retainedCount > 0) {
        memcpy(grown, stage->inlineRetainedPfns, stage->retainedCount * sizeof(uintptr_t));
    }
    stage->heapRetainedPfns = grown;
    stage->retainedHeapCap = needed;
    return 1;
}

static inline void MarcoAweRetainUnfreedPfns(MarcoUmdfAweStage *stage, const uintptr_t *pfns, size_t count)
{
    uintptr_t *dst;
    size_t cap;
    if (!stage || !pfns || !count) return;
    if (!MarcoAweEnsureRetainedCapacity(stage, stage->retainedCount + count)) {
        /* Fallback only if caller bypassed pre-reservation: preserve count accounting. */
        stage->leakedStagingPages += count;
        return;
    }
    dst = stage->heapRetainedPfns ? stage->heapRetainedPfns : stage->inlineRetainedPfns;
    cap = stage->heapRetainedPfns ? stage->retainedHeapCap : (size_t)MarcoAweBatch0Pages;
    if (stage->retainedCount + count <= cap) {
        memcpy(dst + stage->retainedCount, pfns, count * sizeof(uintptr_t));
        stage->retainedCount += count;
    } else {
        stage->leakedStagingPages += count;
    }
}

/* Win32 FreeUserPhysicalPages only guarantees the count of freed pages on a
 * multi-page failure, not prefix order. Querying the host adapter one PFN at a
 * time (count = 1) eliminates subset ambiguity: 1 means this exact PFN was
 * released, 0 means this exact PFN remains owned. */
static inline void MarcoAweFreeOrRetainBatch(MarcoUmdfAweStage *stage, uintptr_t *pfns, size_t count)
{
    size_t i;
    if (!stage || !stage->ops || !pfns || !count) return;
    for (i = 0; i < count; ++i) {
        uintptr_t pfn = pfns[i];
        size_t freed = stage->ops->freePfns(stage->host, 1u, &pfn);
        if (freed == 0u) {
            MarcoAweRetainUnfreedPfns(stage, pfns + i, count - i);
            return;
        }
    }
}

static inline int MarcoAweReleaseArrayInPlace(void *host, const MarcoAweHostOps *ops,
    uintptr_t *pfns, size_t *ioCount)
{
    size_t total, i;
    if (!ioCount || !*ioCount) return 1;
    if (!ops || !pfns) return 0;
    total = *ioCount;
    for (i = 0; i < total; ++i) {
        uintptr_t pfn = pfns[i];
        size_t freed = ops->freePfns(host, 1u, &pfn);
        if (freed == 0u) {
            /* Discard confirmed prefix pfns[0..i-1], rotate the failed PFN behind
             * untried pfns[i+1..total-1] to prevent head-of-line blocking on retry. */
            size_t rem = total - i;
            if (rem > 1u) {
                memmove(pfns, pfns + i + 1u, (rem - 1u) * sizeof(uintptr_t));
                pfns[rem - 1u] = pfn;
            } else {
                pfns[0] = pfn;
            }
            *ioCount = rem;
            return 0;
        }
    }
    *ioCount = 0;
    return 1;
}

static inline void MarcoAweFreeBitmapPfns(MarcoUmdfAweStage *stage,
    uint64_t *bitmap, size_t minWord, size_t maxWord, uintptr_t *batchBuf, size_t batchCap)
{
    size_t count = 0, w;
    if (!stage || !bitmap || !batchBuf || !batchCap || minWord > maxWord) return;
    for (w = minWord; w <= maxWord; ++w) {
        uint64_t word = bitmap[w];
        unsigned bit;
        if (!word) continue;
        bitmap[w] = 0;
        for (bit = 0; bit < 64u && word != 0; ++bit) {
            if (word & (UINT64_C(1) << bit)) {
                word &= ~(UINT64_C(1) << bit);
                batchBuf[count++] = ((uintptr_t)w << 6) + bit;
                if (count == batchCap) {
                    MarcoAweFreeOrRetainBatch(stage, batchBuf, count);
                    count = 0;
                }
            }
        }
    }
    if (count) {
        MarcoAweFreeOrRetainBatch(stage, batchBuf, count);
    }
}

static inline int MarcoAweReadSection(void *context, unsigned group, unsigned index,
    uint64_t *logical, size_t *length)
{
    const MarcoUmdfAweStage *stage = (const MarcoUmdfAweStage *)context;
    unsigned prior, slot = index;
    uint32_t expected;
    if (!stage || !stage->layout || group >= MarcoAx101GroupCount ||
        index >= stage->layout->groups[group].count) return 0;
    for (prior = 0; prior < group; ++prior) slot += stage->layout->groups[prior].count;
    if (slot >= MarcoAx101BootBufferCount - 1) return 0;
    expected = stage->layout->groups[group].sections[index].length;
    if (!stage->firmware[slot].cpu || stage->firmware[slot].bytes != expected) return 0;
    *logical = stage->firmware[slot].physical;
    *length = stage->firmware[slot].bytes;
    return *logical != 0 && (uint32_t)*logical <= UINT32_MAX - expected;
}

/* Returns 1 when all pinned PFNs have been released, 0 if retained because the
 * caller marked DMA safety unconfirmed or if unmapping/freePfns failed. Retains
 * exact unfreed PFN suffixes so subsequent retries release remaining pages. */
static inline int MarcoUmdfAweRelease(MarcoUmdfAweStage *stage)
{
    int unmapOk = 1, mappedFreed = 1, retainedFreed = 1;
    uintptr_t *retainedBuf;
    if (!stage) return 1;
    if (stage->pinnedForDmaSafety) {
        stage->unreleasedPages = stage->leakedStagingPages + stage->retainedCount + stage->mappedPages;
        return 0;
    }
    if (stage->window && stage->ops) {
        if (stage->windowMapped && stage->mappedPages) {
            unmapOk = stage->ops->mapWindow(stage->host, stage->window, stage->mappedPages, NULL);
            if (unmapOk) stage->windowMapped = 0;
        }
        if (!stage->windowMapped) {
            stage->ops->releaseWindow(stage->host, stage->window);
            stage->window = NULL;
        } else {
            stage->releaseFailed = 1;
            stage->unreleasedPages = stage->leakedStagingPages + stage->retainedCount + stage->mappedPages;
            return 0;
        }
    }
    if (stage->mappedPages && stage->ops) {
        mappedFreed = MarcoAweReleaseArrayInPlace(stage->host, stage->ops, stage->pfns, &stage->mappedPages);
    }
    if (mappedFreed && stage->retainedCount && stage->ops) {
        retainedBuf = stage->heapRetainedPfns ? stage->heapRetainedPfns : stage->inlineRetainedPfns;
        retainedFreed = MarcoAweReleaseArrayInPlace(stage->host, stage->ops, retainedBuf, &stage->retainedCount);
    } else if (!mappedFreed && stage->retainedCount) {
        retainedFreed = 0;
    }
    if (stage->retainedCount == 0 && stage->heapRetainedPfns) {
        free(stage->heapRetainedPfns);
        stage->heapRetainedPfns = NULL;
        stage->retainedHeapCap = 0;
    }
    stage->unreleasedPages = stage->leakedStagingPages + stage->retainedCount + stage->mappedPages;
    stage->releaseFailed = (uint8_t)(stage->unreleasedPages != 0);
    memset(stage->firmware, 0, sizeof(stage->firmware));
    memset(stage->controls, 0, sizeof(stage->controls));
    memset(stage->rx, 0, sizeof(stage->rx));
    memset(&stage->q0Payloads, 0, sizeof(stage->q0Payloads));
    memset(&stage->peerTfd, 0, sizeof(stage->peerTfd));
    memset(&stage->peerByteCount, 0, sizeof(stage->peerByteCount));
    memset(&stage->peerCommands, 0, sizeof(stage->peerCommands));
    memset(stage->peerBodies, 0, sizeof(stage->peerBodies));
    memset(stage->peerBodyPtrs, 0, sizeof(stage->peerBodyPtrs));
    memset(stage->peerBodyPhys, 0, sizeof(stage->peerBodyPhys));
    memset(&stage->rxState, 0, sizeof(stage->rxState));
    memset(stage->aliveSku, 0, sizeof(stage->aliveSku));
    stage->layout = NULL;
    stage->postedRx = 0;
    stage->aliveVersion = stage->rxDelivered = stage->rxFaulted = stage->radioRingsReady = 0;
    return mappedFreed && retainedFreed && !stage->unreleasedPages;
}

static inline const uint8_t *MarcoUmdfAweRxPayload(void *context, unsigned slot, size_t *bytes)
{
    MarcoUmdfAweStage *stage = (MarcoUmdfAweStage *)context;
    const uint8_t *p;
    if (!stage || slot >= MarcoRxBuffers || !stage->rx[slot].cpu) return NULL;
    p = stage->rx[slot].cpu;
    *bytes = stage->rx[slot].bytes;
    if (*bytes >= 136u && p[4] == MarcoAx101AliveCommand && p[5] <= 1u &&
        (MarcoAx101AliveLe16(p + 6u) & 0x8000u) &&
        (MarcoAx101AliveLe32(p) & 0x3fffu) >= 148u) {
        const uint8_t *pl = p + 8u;
        stage->aliveSku[0] = MarcoAx101AliveLe32(pl + 116u);
        stage->aliveSku[1] = MarcoAx101AliveLe32(pl + 120u);
        stage->aliveSku[2] = MarcoAx101AliveLe32(pl + 124u);
    }
    return p;
}

static inline MarcoRxAliveBatchResult MarcoUmdfAweDrainFirstAlive(MarcoUmdfAweStage *stage,
    MarcoAx101AliveInfo *info)
{
    const volatile uint16_t *headView;
    uint8_t *descriptors;
    uint16_t first, tags[MarcoRxBatch];
    MarcoRxAliveBatchResult result;
    if (!info) return MarcoRxAliveBatchInvalid;
    memset(info, 0, sizeof(*info));
    if (!stage || !stage->window || stage->rxDelivered || stage->rxFaulted)
        return MarcoRxAliveBatchInvalid;
    if (!stage->controls[MarcoAweControlRxHead].cpu ||
        !stage->controls[MarcoAweControlUsedRing].cpu ||
        !stage->controls[MarcoAweControlFreeRing].cpu) goto invalid;
    headView = (const volatile uint16_t *)stage->controls[MarcoAweControlRxHead].cpu;
    descriptors = stage->controls[MarcoAweControlFreeRing].cpu;
    if (((uintptr_t)headView & 1u) != 0) goto invalid;
    result = MarcoRxConsumeAliveBatch(&stage->rxState, *headView,
        stage->aliveVersion, stage->controls[MarcoAweControlUsedRing].cpu,
        stage->controls[MarcoAweControlUsedRing].bytes, MarcoUmdfAweRxPayload, stage, info);
    if (result != MarcoRxAliveBatchDelivered && result != MarcoRxAliveBatchPending) {
        stage->rxFaulted = 1;
        return result;
    }
    while (MarcoRxRestockBatch(&stage->rxState, &first, tags)) {
        unsigned i;
        for (i = 0; i < MarcoRxBatch; ++i) {
            unsigned slot = (tags[i] - 1u) & (MarcoRxBuffers - 1u);
            if (!stage->rx[slot].cpu || stage->rx[slot].bytes != MarcoRxBufferBytes)
                goto invalid;
            memset(stage->rx[slot].cpu, 0, MarcoRxBufferBytes);
            MarcoRxWriteTransfer(descriptors + ((size_t)first + i) * MarcoRxTransferBytes,
                tags[i], stage->rx[slot].physical);
        }
    }
    stage->rxDelivered = (uint8_t)(result == MarcoRxAliveBatchDelivered);
    return result;
invalid:
    stage->rxFaulted = 1;
    memset(info, 0, sizeof(*info));
    return MarcoRxAliveBatchInvalid;
}

static inline int MarcoUmdfAweRxStartsEmpty(MarcoUmdfAweStage *stage)
{
    MarcoAx101AliveInfo info;
    return MarcoUmdfAweDrainFirstAlive(stage, &info) == MarcoRxAliveBatchPending &&
        stage->rxState.consumer == 0 && stage->rxState.producer == MarcoRxBuffers &&
        stage->rxState.postedCount == MarcoRxBuffers && stage->rxState.waitingCount == 0;
}

typedef int32_t (*MarcoUmdfRuntimeConsumer)(void *context, MarcoRuntimeEvent event,
    const uint8_t *packet, size_t bytes);

static inline int MarcoUmdfAweRestockRx(MarcoUmdfAweStage *stage)
{
    uint8_t *descriptors = stage->controls[MarcoAweControlFreeRing].cpu;
    uint16_t first, tags[MarcoRxBatch];
    if (!descriptors) return 0;
    while (MarcoRxRestockBatch(&stage->rxState, &first, tags)) {
        unsigned i;
        for (i = 0; i < MarcoRxBatch; ++i) {
            unsigned slot = (tags[i] - 1u) & (MarcoRxBuffers - 1u);
            if (!stage->rx[slot].cpu || stage->rx[slot].bytes != MarcoRxBufferBytes)
                return 0;
            memset(stage->rx[slot].cpu, 0, MarcoRxBufferBytes);
            MarcoRxWriteTransfer(descriptors + ((size_t)first + i) * MarcoRxTransferBytes,
                tags[i], stage->rx[slot].physical);
        }
    }
    return 1;
}

static inline int32_t MarcoUmdfAweDrainInit(MarcoUmdfAweStage *stage, MarcoInitState *init)
{
    const volatile uint16_t *headView;
    uint16_t head;
    int32_t failure = (int32_t)0xc0000186u; /* STATUS_DEVICE_PROTOCOL_ERROR */
    if (!stage || !init) return (int32_t)0xc000000du;
    if (!stage->window || !stage->rxDelivered || stage->rxFaulted ||
        !stage->controls[MarcoAweControlRxHead].cpu ||
        !stage->controls[MarcoAweControlUsedRing].cpu) return (int32_t)0xc0000184u;
    headView = (const volatile uint16_t *)stage->controls[MarcoAweControlRxHead].cpu;
    if (((uintptr_t)headView & 1u) != 0) goto fault;
    head = *headView;
    if (!MarcoRxHeadValid(&stage->rxState, head)) goto fault;
    while (stage->rxState.consumer != head) {
        const uint8_t *entry = stage->controls[MarcoAweControlUsedRing].cpu +
            (size_t)stage->rxState.consumer * MarcoRxCompletionBytes;
        unsigned slot = 0;
        int whole = 0;
        const uint8_t *bytes;
        if (!MarcoRxTake(&stage->rxState, entry, &slot, &whole)) goto fault;
        if (!whole) continue;
        bytes = stage->rx[slot].cpu;
        if (!bytes) goto fault;
        if (MarcoPowerCtKill(bytes, MarcoRxBufferBytes)) {
            failure = (int32_t)0xc0000265u; /* STATUS_DEVICE_POWERED_OFF */
            goto fault;
        }
        if (MarcoAx101AliveLe32(bytes) != 0x55550000u && bytes[5] <= 1u &&
            (MarcoAx101AliveLe16(bytes + 6) & 0x8000u) && (bytes[4] == 1u || bytes[4] == 2u)) {
            if (bytes[4] == 2u) failure = (int32_t)0xc0000284u; /* STATUS_DEVICE_HARDWARE_ERROR */
            goto fault;
        }
        if (!MarcoInitConsume(init, bytes, MarcoRxBufferBytes)) goto fault;
    }
    if (!MarcoUmdfAweRestockRx(stage)) goto fault;
    return 0;
fault:
    stage->rxFaulted = 1;
    return failure;
}

static inline int32_t MarcoUmdfAweDrainRuntime(MarcoUmdfAweStage *stage,
    MarcoUmdfRuntimeConsumer consume, void *context)
{
    const volatile uint16_t *headView;
    uint16_t head;
    int32_t status = (int32_t)0xc0000186u; /* STATUS_DEVICE_PROTOCOL_ERROR */
    if (!stage || !consume || !stage->window || !stage->rxDelivered || stage->rxFaulted ||
        !stage->controls[MarcoAweControlRxHead].cpu ||
        !stage->controls[MarcoAweControlUsedRing].cpu) return (int32_t)0xc0000184u;
    headView = (const volatile uint16_t *)stage->controls[MarcoAweControlRxHead].cpu;
    if (((uintptr_t)headView & 1u) != 0) goto fault;
    head = *headView;
    if (!MarcoRxHeadValid(&stage->rxState, head)) goto fault;
    while (stage->rxState.consumer != head) {
        const uint8_t *entry = stage->controls[MarcoAweControlUsedRing].cpu +
            (size_t)stage->rxState.consumer * MarcoRxCompletionBytes;
        unsigned slot = 0;
        int whole = 0;
        const uint8_t *p;
        size_t size = 0;
        MarcoRuntimeEvent kind;
        if (!MarcoRxTake(&stage->rxState, entry, &slot, &whole)) goto fault;
        if (!whole) continue;
        p = stage->rx[slot].cpu;
        if (!p) goto fault;
        kind = MarcoRuntimeClassify(p, MarcoRxBufferBytes, &size);
        if (kind == MarcoRtIgnored) continue;
        status = consume(context, kind, p, size ? size : MarcoRxBufferBytes);
        if (status == 0 && (kind == MarcoRtInvalid || kind == MarcoRtRestart))
            status = (int32_t)0xc0000186u;
        else if (status == 0 && kind == MarcoRtFirmwareError)
            status = (int32_t)0xc0000284u;
        if (status != 0) goto fault;
        status = (int32_t)0xc0000186u;
    }
    if (!MarcoUmdfAweRestockRx(stage)) goto fault;
    return 0;
fault:
    stage->rxFaulted = 1;
    return status;
}

static inline int MarcoUmdfAweStageRadioFirmwareEx(void *host, const MarcoAweHostOps *ops,
    MarcoAx101Profile profile, uint32_t rawHwRev, const uint8_t step[6], int includeRadioRings,
    const uint8_t *verifiedImage, size_t imageLength, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuffer, size_t batchCapacity, uint64_t *pfnBitmap, size_t bitmapWords,
    MarcoUmdfAweStage *out, int32_t *failureStatus)
{
    static const uint32_t controlBytes[MarcoAweControlCount] = {
        MarcoGen3FreeBytes, MarcoGen3UsedBytes, MarcoGen3InfoBytes,
        MarcoGen3ScratchBytes, MarcoGen3InfoBytes, MarcoGen3ContextBytes,
        MarcoGen3CommandBytes, MarcoGen3SentinelBytes
    };
    const uintptr_t maxPfns = (uintptr_t)MarcoAweBitmapWords * 64u;
    const size_t minHoldFloor = includeRadioRings ? 896u : 640u;
    MarcoAweRequest requests[MarcoAweTotalSlices];
    MarcoAx101DramMap dram;
    MarcoGen3Addresses addresses;
    size_t reqCount = 0, batch, i;
    size_t minWord = MarcoAweBitmapWords, maxWord = 0, heldPfns = 0, chosenCount = 0;
    unsigned groupIndex;
    int32_t lastAllocStatus = (int32_t)0xc000009au;
    int carved = 0;

    if (failureStatus) *failureStatus = (int32_t)0xc000000du;
    if (!ops || !verifiedImage || !layout || !batchBuffer || batchCapacity < MarcoAweSteadyBatchPages ||
        !pfnBitmap || bitmapWords < MarcoAweBitmapWords || !out || out->window || out->mappedPages ||
        out->retainedCount || out->unreleasedPages || out->releaseFailed ||
        out->pinnedForDmaSafety || ((rawHwRev >> 4) & 0xfffu) != 0x43u ||
        layout->aliveNotificationVersion != MarcoAx101AliveVersion ||
        !MarcoAx101BootLayoutValid(profile, imageLength, layout)) return 0;

    memset(out, 0, sizeof(*out));
    memset(pfnBitmap, 0, MarcoAweBitmapWords * sizeof(uint64_t));
    out->host = host;
    out->ops = ops;
    out->layout = layout;
    out->aliveVersion = layout->aliveNotificationVersion;

    if (!ops->enableLockMemoryPrivilege(host)) {
        if (failureStatus) *failureStatus = (int32_t)0xc0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
        return 0;
    }

    for (groupIndex = 0; groupIndex <= MarcoAx101GroupCount; ++groupIndex) {
        const MarcoAx101FirmwareSection *sections = (groupIndex == MarcoAx101GroupCount) ?
            &layout->iml : layout->groups[groupIndex].sections;
        uint32_t count = (groupIndex == MarcoAx101GroupCount) ? 1u : layout->groups[groupIndex].count;
        uint32_t s;
        for (s = 0; s < count; ++s) {
            uint32_t len = sections[s].length;
            requests[reqCount].target = &out->firmware[reqCount];
            requests[reqCount].source = verifiedImage + sections[s].fileOffset;
            requests[reqCount].bytes = len;
            requests[reqCount].pages = (len + MarcoAwePageBytes - 1u) / MarcoAwePageBytes;
            requests[reqCount].alignPages = 1u;
            requests[reqCount].firstMappedPage = 0;
            ++reqCount;
        }
    }
    for (i = 0; i < MarcoAweControlCount; ++i) {
        uint32_t len = controlBytes[i];
        requests[reqCount].target = &out->controls[i];
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = len;
        requests[reqCount].pages = (len + MarcoAwePageBytes - 1u) / MarcoAwePageBytes;
        requests[reqCount].alignPages = (i == MarcoAweControlCommand) ? 8u : 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;
    }
    for (i = 0; i < MarcoRxBuffers; ++i) {
        requests[reqCount].target = &out->rx[i];
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = MarcoRxBufferBytes;
        requests[reqCount].pages = 1u;
        requests[reqCount].alignPages = 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;
    }
    if (includeRadioRings) {
        requests[reqCount].target = &out->q0Payloads;
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = MarcoQ0PayloadBytes;
        requests[reqCount].pages = (MarcoQ0PayloadBytes + MarcoAwePageBytes - 1u) / MarcoAwePageBytes;
        requests[reqCount].alignPages = 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;

        requests[reqCount].target = &out->peerTfd;
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = MarcoPeerRingDepth * MarcoPeerTfdStride;
        requests[reqCount].pages = (MarcoPeerRingDepth * MarcoPeerTfdStride) / MarcoAwePageBytes;
        requests[reqCount].alignPages = 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;

        requests[reqCount].target = &out->peerByteCount;
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = MarcoPeerByteCountBytes;
        requests[reqCount].pages = 1u;
        requests[reqCount].alignPages = 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;

        requests[reqCount].target = &out->peerCommands;
        requests[reqCount].source = NULL;
        requests[reqCount].bytes = MarcoMgmtRingDepth * MarcoPeerCommandStride;
        requests[reqCount].pages = (MarcoMgmtRingDepth * MarcoPeerCommandStride) / MarcoAwePageBytes;
        requests[reqCount].alignPages = 1u;
        requests[reqCount].firstMappedPage = 0;
        ++reqCount;

        for (i = 0; i < MarcoMgmtRingDepth; ++i) {
            requests[reqCount].target = &out->peerBodies[i];
            requests[reqCount].source = NULL;
            requests[reqCount].bytes = MarcoAwePageBytes;
            requests[reqCount].pages = 1u;
            requests[reqCount].alignPages = 1u;
            requests[reqCount].firstMappedPage = 0;
            ++reqCount;
        }
    }

    /* Accumulate batches across Windows page-color buckets until all contiguous
     * multi-page slices snap together in the bitmap, then immediately return
     * every unchosen PFN (~99.9%) before mapping or touching the NIC. */
    for (batch = 0; batch < MarcoAweMaxBatches; ++batch) {
        const size_t wanted = (batch == 0) ? MarcoAweBatch0Pages :
            ((batch == 1) ? MarcoAweBatch1Pages : MarcoAweSteadyBatchPages);
        size_t allocated = wanted, overflowCount = 0;
        int32_t stepStatus = 0;
        int shouldProbe;
        if (!MarcoAweEnsureRetainedCapacity(out, out->retainedCount + heldPfns + wanted)) {
            lastAllocStatus = (int32_t)0xc0000017u;
            break;
        }
        if (!ops->allocatePfns(host, &allocated, batchBuffer, &stepStatus) || allocated == 0) {
            if (stepStatus < 0) lastAllocStatus = stepStatus;
            break;
        }
        if (allocated > batchCapacity) {
            MarcoAweFreeOrRetainBatch(out, batchBuffer, allocated);
            MarcoAweFreeBitmapPfns(out, pfnBitmap, minWord, maxWord, batchBuffer, batchCapacity);
            (void)MarcoUmdfAweRelease(out);
            if (failureStatus) *failureStatus = out->unreleasedPages ? (int32_t)0xc00000a0u : (int32_t)0xc000009au;
            return 0;
        }
        for (i = 0; i < allocated; ++i) {
            uintptr_t pfn = batchBuffer[i];
            if (!pfn || pfn >= maxPfns) {
                batchBuffer[overflowCount++] = pfn;
            } else {
                size_t w = (size_t)(pfn >> 6);
                pfnBitmap[w] |= (UINT64_C(1) << (pfn & 63u));
                if (w < minWord) minWord = w;
                if (w > maxWord) maxWord = w;
                ++heldPfns;
            }
        }
        if (overflowCount) {
            MarcoAweFreeOrRetainBatch(out, batchBuffer, overflowCount);
            if (out->retainedCount || out->leakedStagingPages) break;
        }

        shouldProbe = (batch <= 2u) || ((batch & 3u) == 3u) || (allocated < wanted);
        if (shouldProbe && heldPfns >= minHoldFloor &&
            MarcoAweCarveBitmap(pfnBitmap, minWord, maxWord, requests, reqCount, out->pfns, &chosenCount)) {
            carved = 1;
            break;
        }
        if (allocated < wanted) break;
    }
    if (!carved && heldPfns >= minHoldFloor && minWord <= maxWord) {
        carved = MarcoAweCarveBitmap(pfnBitmap, minWord, maxWord, requests, reqCount, out->pfns, &chosenCount);
    }
    /* Return every unchosen PFN to Windows immediately. Never start the radio if
     * any staging page release failed; retain all unfreed PFNs for retry on stop. */
    MarcoAweFreeBitmapPfns(out, pfnBitmap, minWord, maxWord, batchBuffer, batchCapacity);
    if (!carved || !chosenCount) {
        (void)MarcoUmdfAweRelease(out);
        if (failureStatus) {
            *failureStatus = out->unreleasedPages ? (int32_t)0xc00000a0u :
                (heldPfns ? (int32_t)0xc0000018u : lastAllocStatus);
        }
        return 0;
    }
    if (out->retainedCount || out->leakedStagingPages) {
        MarcoAweFreeOrRetainBatch(out, out->pfns, chosenCount);
        (void)MarcoUmdfAweRelease(out);
        if (failureStatus) *failureStatus = (int32_t)0xc00000a0u;
        return 0;
    }
    out->mappedPages = chosenCount;

    out->window = ops->reserveWindow(host, out->mappedPages * MarcoAwePageBytes);
    if (!out->window || !ops->mapWindow(host, out->window, out->mappedPages, out->pfns)) {
        int hadWindow = out->window != NULL;
        (void)MarcoUmdfAweRelease(out);
        if (failureStatus) *failureStatus = hadWindow ? (int32_t)0xc00000a0u : (int32_t)0xc0000017u;
        return 0;
    }
    out->windowMapped = 1;

    for (i = 0; i < reqCount; ++i) {
        uint8_t *base = (uint8_t *)out->window + requests[i].firstMappedPage * MarcoAwePageBytes;
        size_t span = (size_t)requests[i].pages * MarcoAwePageBytes;
        requests[i].target->cpu = base;
        memset(base, 0, span);
        if (requests[i].source) memcpy(base, requests[i].source, requests[i].bytes);
    }

    if (includeRadioRings) {
        MarcoPeerDmaMap map;
        map.tfd = out->peerTfd.physical;
        map.byteCount = out->peerByteCount.physical;
        if (!MarcoGen3Range64(out->q0Payloads.physical, MarcoQ0PayloadBytes) ||
            !MarcoPeerSeparateRings64(&map)) {
            (void)MarcoUmdfAweRelease(out);
            if (failureStatus) *failureStatus = (int32_t)0xc0000182u;
            return 0;
        }
        for (i = 0; i < MarcoMgmtRingDepth; ++i) {
            out->peerBodyPtrs[i] = out->peerBodies[i].cpu;
            out->peerBodyPhys[i] = out->peerBodies[i].physical;
        }
        out->radioRingsReady = 1;
    }

    if (!MarcoGen3Range64(out->firmware[MarcoAx101BootBufferCount - 1].physical, MarcoGen3ImImageBytes) ||
        !MarcoAx101BuildDramMap(layout, MarcoAweReadSection, out, &dram)) {
        (void)MarcoUmdfAweRelease(out);
        if (failureStatus) *failureStatus = (int32_t)0xc0000182u;
        return 0;
    }

    MarcoRxStateInit(&out->rxState);
    for (i = 0; i < MarcoRxBuffers; ++i) {
        MarcoRxWriteTransfer(out->controls[MarcoAweControlFreeRing].cpu + i * MarcoRxTransferBytes,
            out->rxState.expected[i], out->rx[i].physical);
    }

    addresses.info = out->controls[MarcoAweControlInfo].physical;
    addresses.scratch = out->controls[MarcoAweControlScratch].physical;
    addresses.command = out->controls[MarcoAweControlCommand].physical;
    addresses.sentinel = out->controls[MarcoAweControlSentinel].physical;
    addresses.freeRing = out->controls[MarcoAweControlFreeRing].physical;
    addresses.usedRing = out->controls[MarcoAweControlUsedRing].physical;
    addresses.rxHead = out->controls[MarcoAweControlRxHead].physical;

    if (!MarcoGen3Encode64(&addresses, rawHwRev, step, &dram,
            out->controls[MarcoAweControlScratch].cpu,
            out->controls[MarcoAweControlContext].cpu,
            out->controls[MarcoAweControlCommand].cpu,
            out->controls[MarcoAweControlSentinel].cpu) ||
        !MarcoUmdfAweRxStartsEmpty(out)) {
        (void)MarcoUmdfAweRelease(out);
        if (failureStatus) *failureStatus = (int32_t)0xc0000186u;
        return 0;
    }
    if (failureStatus) *failureStatus = 0;
    return 1;
}

static inline int MarcoUmdfAweStageFirmwareEx(void *host, const MarcoAweHostOps *ops,
    MarcoAx101Profile profile, uint32_t rawHwRev, const uint8_t step[6],
    const uint8_t *verifiedImage, size_t imageLength, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuffer, size_t batchCapacity, uint64_t *pfnBitmap, size_t bitmapWords,
    MarcoUmdfAweStage *out, int32_t *failureStatus)
{
    return MarcoUmdfAweStageRadioFirmwareEx(host, ops, profile, rawHwRev, step, 0,
        verifiedImage, imageLength, layout, batchBuffer, batchCapacity, pfnBitmap, bitmapWords,
        out, failureStatus);
}

static inline int MarcoUmdfAweStageFirmware(void *host, const MarcoAweHostOps *ops,
    MarcoAx101Profile profile, uint32_t rawHwRev, const uint8_t step[6],
    const uint8_t *verifiedImage, size_t imageLength, const MarcoAx101FirmwareLayout *layout,
    uintptr_t *batchBuffer, size_t batchCapacity, uint64_t *pfnBitmap, size_t bitmapWords,
    MarcoUmdfAweStage *out)
{
    return MarcoUmdfAweStageFirmwareEx(host, ops, profile, rawHwRev, step,
        verifiedImage, imageLength, layout, batchBuffer, batchCapacity, pfnBitmap, bitmapWords, out, NULL);
}

#endif

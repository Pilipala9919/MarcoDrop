/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>

/* Serialized by the discovery spin lock, time measured in KeQueryInterruptTime
 * units. Each successful file creation saves the non-reusable open epoch. */
typedef struct MarcoDiscoveryState {
    uintptr_t owner;
    uint64_t generation, fileEpoch, until;
} MarcoDiscoveryState;

static inline void MarcoLeaseStop(MarcoDiscoveryState *s)
{
    s->owner = 0; s->until = s->generation = 0;
}
static inline void MarcoLeaseStart(MarcoDiscoveryState *s, uint64_t generation)
{
    MarcoLeaseStop(s);
    if (generation && s->fileEpoch != UINT64_MAX) {
        ++s->fileEpoch;
        s->generation = generation;
    }
}
typedef enum MarcoRenewResult { MarcoRenewStale, MarcoRenewBusy, MarcoRenewOverflow, MarcoRenewOk } MarcoRenewResult;
static inline MarcoRenewResult MarcoLeaseRenew(MarcoDiscoveryState *s, uintptr_t owner, uint64_t epoch, uint64_t now)
{
    const uint64_t interval = 10u * UINT64_C(10000000);
    if (!s->generation || !owner || !epoch || epoch != s->fileEpoch) return MarcoRenewStale;
    if (s->owner && s->owner != owner && now < s->until) return MarcoRenewBusy;
    if (now > UINT64_MAX - interval) return MarcoRenewOverflow;
    s->owner = owner; s->until = now + interval;
    return MarcoRenewOk;
}
static inline void MarcoLeaseClose(MarcoDiscoveryState *s, uintptr_t owner)
{
    if (s->owner == owner) { s->owner = 0; s->until = 0; }
}
static inline uint64_t MarcoLeaseUntil(const MarcoDiscoveryState *s, uint64_t gen, uint64_t now)
{
    return gen && gen == s->generation && s->owner && now < s->until ? s->until : 0;
}
static inline int MarcoLeaseCanPublish(const MarcoDiscoveryState *s, uint64_t gen, uint64_t now, uint64_t validThrough)
{
    return now < validThrough && validThrough <= MarcoLeaseUntil(s,gen,now);
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "gen3_boot_layout.h"

/* One serialized host command. Intel's host-command header uses the low
 * eight bits of the producer, the coherent ring index uses seven, and the
 * AX210 doorbell uses sixteen (iwlwifi/pcie/tx-gen2.c and internal.h).
 * A timed-out command remains pinned until the hardware generation stops. */
enum {
    MarcoQ0FirstBytes = 20, MarcoQ0TailOffset = 64,
    MarcoQ0SlotBytes = 320, MarcoQ0MaxWire = 216,
    MarcoQ0PayloadBytes = MarcoGen3CommandSlots * MarcoQ0SlotBytes
};
typedef struct MarcoQ0Owner {
    uint64_t published, retired;
    uint8_t runtimeGroup, runtimeOpcode, runtimePending;
} MarcoQ0Owner;

/* Pointers are the aligned views of distinct, validated WDF common buffers.
 * Only the private KMDF startup wrapper calls this in the device path.
 * Intel v6.12 pcie/tx-gen2.c iwl_pcie_gen2_enqueue_hcmd uses at most 20
 * bytes in TB0, with the remainder in TB1. Keep TB1 off the TB0 cache line. */
static inline int MarcoQ0StageCore(const MarcoQ0Owner *owner, const uint8_t *wire, size_t length,
    uint8_t *ring, uint8_t *payloads, uint64_t payloadBase, int (*rangeOk)(uint64_t, size_t))
{
    uint8_t *descriptor, *data;
    uint64_t logical;
    size_t firstBytes, tailBytes;
    unsigned slot;
    if (!owner || owner->published != owner->retired || owner->published == UINT64_MAX ||
        !wire || length < 8 || length > MarcoQ0MaxWire || !ring || !payloads ||
        !rangeOk(payloadBase, MarcoQ0PayloadBytes) ||
        wire[2] != (uint8_t)owner->published || wire[3] ||
        (size_t)(wire[4] | ((unsigned)wire[5] << 8)) != length - 8) return 0;
    slot = (unsigned)(owner->published % MarcoGen3CommandSlots);
    data = payloads + slot * MarcoQ0SlotBytes;
    logical = payloadBase + slot * MarcoQ0SlotBytes;
    descriptor = ring + slot * MarcoGen3CommandStride;
    firstBytes = length < MarcoQ0FirstBytes ? length : MarcoQ0FirstBytes;
    tailBytes = length - firstBytes;
    if ((logical >> 32) != ((logical + firstBytes) >> 32)) return 0;
    if (tailBytes && (((logical + MarcoQ0TailOffset) >> 32) !=
            ((logical + MarcoQ0TailOffset + tailBytes) >> 32))) return 0;
    memcpy(data, wire, firstBytes);
    memset(descriptor, 0, MarcoGen3CommandStride);
    MarcoGen3Le(descriptor, length == firstBytes ? 1 : 2, 2);
    MarcoGen3Le(descriptor + 2, firstBytes, 2);
    MarcoGen3Le(descriptor + 4, logical, 8);
    if (tailBytes) {
        memcpy(data + MarcoQ0TailOffset, wire + firstBytes, tailBytes);
        MarcoGen3Le(descriptor + 12, tailBytes, 2);
        MarcoGen3Le(descriptor + 14, logical + MarcoQ0TailOffset, 8);
    }
    return 1;
}

static inline int MarcoQ0Stage(const MarcoQ0Owner *owner, const uint8_t *wire, size_t length,
    uint8_t *ring, uint8_t *payloads, uint64_t payloadBase)
{
    return MarcoQ0StageCore(owner, wire, length, ring, payloads, payloadBase, MarcoGen3Range);
}

static inline int MarcoQ0Stage64(const MarcoQ0Owner *owner, const uint8_t *wire, size_t length,
    uint8_t *ring, uint8_t *payloads, uint64_t payloadBase)
{
    return MarcoQ0StageCore(owner, wire, length, ring, payloads, payloadBase, MarcoGen3Range64);
}

/* Called after an RX drain has accepted every packet in its batch. A
 * notification may leave the counters unchanged. A failed or timed-out
 * exchange leaves the outstanding descriptor pinned until hardware stops. */
static inline int MarcoQ0Confirm(MarcoQ0Owner *owner, unsigned submitted, unsigned acknowledged)
{
    if (!owner || owner->runtimePending || submitted != owner->published ||
        acknowledged > submitted || acknowledged < owner->retired ||
        submitted - owner->retired > 1) return 0;
    owner->retired = acknowledged;
    return 1;
}

/* Only the fixed onboard setup commands may follow boot. There is no user
 * request for constructing a host command or supplying DMA addresses. */
static inline int MarcoQ0RuntimeShape(const uint8_t *w, size_t n)
{
    if (!w || n < 8 || w[3] || w[6] || n != 8u + (w[4] | ((unsigned)w[5] << 8))) return 0;
    if (w[0] == 8 && w[1] == 1) return n == 40 && !w[7];
    if (w[0] == 8 && w[1] == 5) return n == 40 && w[7] == 2;
    if (w[1] == 3 && (w[0] == 8 || w[0] == 9))
        return n == (w[0] == 8 ? 60u : 216u) && !w[7];
    if (w[1] == 4 && !w[7]) return (w[0] == 4 && n == 28) || (!w[0] && n == 8);
    if (w[1] == 1 && w[0] == 0x77) return n == 12 && !w[7];
    if (w[1] == 3 && w[0] == 0x0a)
        return n == 104 && !w[7] && w[8] == 2 && w[32] == 1 && w[44] == 1;
    if (w[1] == 5 && w[0] == 0x17)
        return n == 44 && !w[7] && !w[8] && w[12] == 4 && w[16] == 15 && w[24] == 4;
    return 0;
}

static inline int MarcoQ0RuntimeAck(MarcoQ0Owner *owner, uint8_t group, uint8_t op, uint8_t seq)
{
    if (!owner || !owner->runtimePending || owner->published <= owner->retired ||
        owner->published - owner->retired != 1 || seq != (uint8_t)owner->retired ||
        owner->runtimeOpcode != op ||
        (group != owner->runtimeGroup && !(group == 0 && owner->runtimeGroup == 1))) return 0;
    owner->runtimePending = 0;
    owner->retired = owner->published;
    return 1;
}

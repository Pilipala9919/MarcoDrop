/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "alive.h"

/* SoF/HR1 89.6b44fa0b.0, non-CDB LMAC0. Only the first, exclusively
 * owned PHY context of this boot (id=0/color=0) is used. Linux v6.12
 * fw/api/{phy-ctxt.h,datapath.h,cmdhdr.h}, mvm/phy-ctxt.c and iwl-trans.c.
 * The caller owns serialization with q0 and the lifetime of the radio. */
typedef struct MarcoAwdlPhyPolicy {
    /* The radio owner refreshes this epoch on boot or regulatory change.
     * A set bit requires current device, country and operating restrictions
     * to permit active AWDL at this 20-MHz primary. A peer advertisement or
     * an NVM_GET_INFO channel flag alone cannot confer this permission. */
    uint64_t generation;
    uint8_t rxAntennaMask;
    uint8_t allowed[32];
    /* Additional active 80-MHz permission keyed by primary, granted for the
     * full contiguous block. All four component primaries also need allowed[]. */
    uint8_t allowed80[32];
} MarcoAwdlPhyPolicy;

typedef enum MarcoAwdlPhyPhase {
    MarcoPhyIdle, MarcoPhyRemove, MarcoPhyAdd, MarcoPhyModify, MarcoPhyRlc, MarcoPhyFault
} MarcoAwdlPhyPhase;
typedef struct MarcoAwdlPhyState {
    uint64_t generation;
    MarcoAwdlPhyPhase phase;
    uint8_t desired, confirmed, waiting, sequence, haveSequence, rxMask, operatingClass;
} MarcoAwdlPhyState;
typedef struct MarcoAwdlPhyCommand { uint8_t bytes[40]; } MarcoAwdlPhyCommand;

static inline uint8_t MarcoAwdlPhy20Class(uint8_t ch)
{
    if (ch >= 1 && ch <= 13) return 81;
    if (ch >= 36 && ch <= 64 && ch % 4u == 0) return ch <= 48 ? 115 : 118;
    if (ch >= 100 && ch <= 144 && ch % 4u == 0) return 121;
    if (ch >= 149 && ch <= 177 && (ch - 149) % 4u == 0) return ch <= 161 ? 124 : 125;
    return 0;
}

static inline int MarcoAwdlPhyClassMatches(uint8_t op, uint8_t ch)
{
    uint8_t narrow = MarcoAwdlPhy20Class(ch);
    return narrow && (narrow == op || (op == 125 && narrow == 124) || (op == 128 && ch >= 36));
}

/* Valid 5-GHz primary only. Per Linux v6.12 net/wireless/util.c,
 * ieee80211_operating_class_to_chandef(), each 80-MHz block contains
 * four consecutive 20-MHz primaries anchored at 5180 or 5745 MHz. */
static inline uint8_t MarcoAwdlPhy80Index(uint8_t ch)
{
    unsigned base = ch >= 149 ? 149u : 36u;
    return (uint8_t)((((unsigned)ch - base) / 4u) % 4u);
}

static inline int MarcoAwdlPhyChannelBit(const uint8_t bits[32], uint8_t ch)
{
    return (bits[ch / 8u] & (1u << (ch % 8u))) != 0;
}

static inline int MarcoAwdlPhyPermittedClass(const MarcoAwdlPhyPolicy *p, uint8_t ch, uint8_t op)
{
    unsigned i, first;
    if (!p || !p->generation || !p->rxAntennaMask || (p->rxAntennaMask & ~7u) ||
        !MarcoAwdlPhyClassMatches(op, ch) || !MarcoAwdlPhyChannelBit(p->allowed, ch)) return 0;
    if (op != 128) return 1;
    if (!MarcoAwdlPhyChannelBit(p->allowed80, ch)) return 0;
    first = ch - 4u * MarcoAwdlPhy80Index(ch);
    for (i = 0; i < 4; ++i)
        if (!MarcoAwdlPhyChannelBit(p->allowed, (uint8_t)(first + 4u * i))) return 0;
    return 1;
}

static inline int MarcoAwdlPhyPermitted(const MarcoAwdlPhyPolicy *p, uint8_t ch)
{
    return MarcoAwdlPhyPermittedClass(p, ch, MarcoAwdlPhy20Class(ch));
}

/* After a timeout, partial transition or lost authority, hardware state is
 * unknown. Reset this structure only together with a reset of its context. */
static inline void MarcoAwdlPhyInvalidate(MarcoAwdlPhyState *s)
{
    s->phase = MarcoPhyFault;
    s->waiting = 0;
    s->confirmed = 0;
}

static inline int MarcoAwdlPhyCurrent(const MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p)
{
    return s && p && s->generation == p->generation && s->rxMask == p->rxAntennaMask &&
        MarcoAwdlPhyPermittedClass(p, s->desired, s->operatingClass);
}

static inline int MarcoAwdlPhyCanUseClass(const MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p,
    uint8_t channel, uint8_t op)
{
    return s && s->phase == MarcoPhyIdle && s->confirmed == channel && s->desired == channel &&
        s->operatingClass == op && MarcoAwdlPhyCurrent(s, p);
}

static inline int MarcoAwdlPhyCanUse(const MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p,
    uint8_t channel)
{
    return s && s->operatingClass != 128 && MarcoAwdlPhyCanUseClass(s, p, channel, s->operatingClass);
}

static inline int MarcoAwdlPhyBeginClass(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p,
    uint8_t channel, uint8_t op)
{
    uint8_t old;
    if (!s || s->phase != MarcoPhyIdle || s->waiting) return 0;
    if (s->generation && !MarcoAwdlPhyCurrent(s, p)) {
        MarcoAwdlPhyInvalidate(s);
        return 0;
    }
    if (!MarcoAwdlPhyPermittedClass(p, channel, op)) return 0;
    old = s->confirmed;
    if (old == channel && s->operatingClass == op) return 1;
    s->confirmed = 0;
    s->desired = channel;
    s->operatingClass = op;
    s->generation = p->generation;
    s->rxMask = p->rxAntennaMask;
    if (!old) s->phase = MarcoPhyAdd;
    else if ((old <= 13) != (channel <= 13)) s->phase = MarcoPhyRemove;
    else s->phase = MarcoPhyModify;
    return 1;
}

static inline int MarcoAwdlPhyBegin(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p, uint8_t channel)
{
    return MarcoAwdlPhyBeginClass(s, p, channel, MarcoAwdlPhy20Class(channel));
}

/* Reserves this q0 sequence for the one transport-issued command. On send
 * failure/timeout the caller invalidates the state. No queue doorbell here. */
static inline int MarcoAwdlPhyNext(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p,
    uint16_t sequence, MarcoAwdlPhyCommand *cmd)
{
    uint8_t *body;
    if (!cmd) return 0;
    memset(cmd, 0, sizeof(*cmd));
    if (!s || s->phase == MarcoPhyIdle || s->phase == MarcoPhyFault || s->waiting || sequence > 255)
        return 0;
    if (!MarcoAwdlPhyCurrent(s, p)) { MarcoAwdlPhyInvalidate(s); return 0; }
    /* A delayed duplicate REMOVE reply must never stand in for ADD. */
    if (s->haveSequence && sequence == s->sequence) return 0;
    body = cmd->bytes + 8;
    cmd->bytes[0] = 8;
    cmd->bytes[2] = (uint8_t)sequence;
    cmd->bytes[4] = 32;
    if (s->phase == MarcoPhyRlc) {
        /* RLC v2: single idle and active receive stream; NVM antenna mask.
         * phy_id=0, no forced antenna, SAD overrides or offload flags. */
        cmd->bytes[1] = 5;
        cmd->bytes[7] = 2;
        body[4] = (uint8_t)(s->rxMask << 1);
        body[5] = 0x14;
    } else {
        /* Legacy PHY uses the wide group-1 header, version field zero,
         * and the negotiated ABI v4 body. Apply the destination chandef
         * even to REMOVE on a band change as mvm/phy-ctxt.c does. */
        cmd->bytes[1] = 1;
        body[4] = s->phase == MarcoPhyAdd ? 1 : s->phase == MarcoPhyModify ? 2 : 3;
        body[8] = s->desired;
        body[12] = (uint8_t)(s->desired <= 13);
        if (s->operatingClass == 128) {
            /* mvm/phy-ctxt.c, iwl_mvm_get_ctrl_pos(): -30/-10/+10/+30 MHz
             * offsets, bit 2 denotes above center and bit 0 the outer pair. */
            static const uint8_t controlOffsets[4] = {1, 0, 4, 5};
            body[13] = 2;
            body[14] = controlOffsets[MarcoAwdlPhy80Index(s->desired)];
        }
    }
    s->sequence = (uint8_t)sequence;
    s->haveSequence = 1;
    s->waiting = 1;
    return 1;
}

/* Consume only a command reply from this session's device-owned RX queue.
 * Returns 1 for the expected successful completion, 0 for an unrelated
 * packet, -1 for a fault. Unknown states never authorize TX. */
static inline int MarcoAwdlPhyCompleteRx(MarcoAwdlPhyState *s, const MarcoAwdlPhyPolicy *p,
    const uint8_t *rx, size_t capacity)
{
    uint32_t flags, bytes;
    uint16_t seq;
    if (!s || !s->waiting) return 0;
    if (!MarcoAwdlPhyCurrent(s, p)) { MarcoAwdlPhyInvalidate(s); return -1; }
    if (!rx || capacity < 8) return 0;
    flags = MarcoAx101AliveLe32(rx);
    bytes = flags & 0x3fffu;
    seq = MarcoAx101AliveLe16(rx + 6);
    if (flags == 0x55550000u || (flags & 0x003f0000u)) return 0;
    if (rx[4] == 2 && rx[5] <= 1 && bytes >= 4 && bytes <= capacity - 4) {
        MarcoAwdlPhyInvalidate(s); /* firmware REPLY_ERROR */
        return -1;
    }
    if (seq != s->sequence) return 0;
    /* A matching q0 sequence cannot simultaneously identify another command.
     * Accept only empty acknowledgements or a conventional zero status word. */
    if (rx[4] != 8 || (s->phase == MarcoPhyRlc ? rx[5] != 5 : rx[5] > 1) ||
        bytes > capacity - 4 || (bytes != 4 && (bytes != 8 || MarcoAx101AliveLe32(rx + 8)))) {
        MarcoAwdlPhyInvalidate(s);
        return -1;
    }
    s->waiting = 0;
    switch (s->phase) {
    case MarcoPhyRemove: s->phase = MarcoPhyAdd; break;
    case MarcoPhyAdd:
    case MarcoPhyModify: s->phase = MarcoPhyRlc; break;
    case MarcoPhyRlc: s->confirmed = s->desired; s->phase = MarcoPhyIdle; break;
    default: MarcoAwdlPhyInvalidate(s); return -1;
    }
    return 1;
}

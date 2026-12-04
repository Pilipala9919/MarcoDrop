/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_phy.h"
#include "firmware_layout.h"

/* Sole MAC/link/PHY (IDs zero) on the driver's exclusive MLD radio. This
 * listener does not associate, create a BSS, install keys, or set up a TX
 * queue. Only the AWDL RX filter in runtime_rx.h may consume its frames.
 * Wire layouts and transitions: Intel, Linux v6.12 fw/api/mac-cfg.h,
 * mvm/{mld-mac.c,link.c,mld-mac80211.c,mac-ctxt.c,sf.c}. */
enum { MarcoMacPayloadBytes = 52, MarcoLinkPayloadBytes = 208, MarcoMacMaxWire = 216 };
typedef enum MarcoMacPhase {
    MarcoMacIdle, MarcoMacAdd, MarcoMacAddLink, MarcoMacBindPhy,
    MarcoMacActivate, MarcoMacListening, MarcoMacDeactivate, MarcoMacRemoveLink,
    MarcoMacRemove, MarcoMacClosed, MarcoMacFault
} MarcoMacPhase;

typedef struct MarcoAwdlMacState {
    uint64_t generation;
    MarcoMacPhase phase;
    uint8_t localMac[6], sequence, waiting, hasSequence, channel, operatingClass;
} MarcoAwdlMacState;

typedef struct MarcoAwdlMacCommand {
    uint16_t length;
    uint8_t wire[MarcoMacMaxWire];
} MarcoAwdlMacCommand;

static inline int MarcoAwdlMacBegin(MarcoAwdlMacState *s, const MarcoAx101FirmwareLayout *fw,
    const uint8_t localMac[6], uint64_t generation)
{
    static const uint8_t zero[6] = {0};
    if (!s || s->phase != MarcoMacIdle || s->generation || !generation || !localMac ||
        (localMac[0] & 1u) || !memcmp(localMac, zero, sizeof(zero)) ||
        !fw || fw->versionMinor != 0x6b44fa0bu || !fw->hasMldCapabilityWord || !fw->mldSupport ||
        !fw->hasSmartFifoApiWord || !fw->smartFifoOffload || fw->macConfigVersion != 2 ||
        fw->linkConfigVersion != 2 || !MarcoAx101SupportsAwdlPhy(fw)) return 0;
    memcpy(s->localMac, localMac, sizeof(s->localMac));
    s->generation = generation;
    s->phase = MarcoMacAdd;
    return 1;
}

/* The generation owner fences any outstanding device writes before it
 * reuses storage. An uncertain command outcome always requires stop/reset. */
static inline void MarcoAwdlMacInvalidate(MarcoAwdlMacState *s)
{
    if (s) { s->phase = MarcoMacFault; s->waiting = 0; }
}

static inline int MarcoAwdlMacNext(MarcoAwdlMacState *s, const MarcoAwdlPhyState *phy,
    const MarcoAwdlPhyPolicy *policy, unsigned sequence, MarcoAwdlMacCommand *cmd)
{
    uint8_t *body;
    if (!cmd) return 0;
    memset(cmd, 0, sizeof(*cmd));
    if (!s || !s->generation || s->waiting || sequence > UINT8_MAX ||
        (s->hasSequence && s->sequence == sequence)) return 0;
    body = cmd->wire + 8;
    switch (s->phase) {
    case MarcoMacAdd:
    case MarcoMacRemove:
        cmd->wire[0] = 8;
        cmd->length = 8 + MarcoMacPayloadBytes;
        body[4] = s->phase == MarcoMacAdd ? 1 : 3;
        if (s->phase == MarcoMacAdd) {
            body[8] = 2; /* FW_MAC_TYPE_LISTENER */
            memcpy(body + 12, s->localMac, 6);
            body[20] = 0x2f; /* Intel's listener MAC filter; software validates AWDL BSSID and peer. */
            body[32] = 1; /* No HE ACK-enabled aggregation capability for a listener. */
        }
        break;
    case MarcoMacAddLink:
    case MarcoMacRemoveLink:
        cmd->wire[0] = 9;
        cmd->length = 8 + MarcoLinkPayloadBytes;
        body[0] = s->phase == MarcoMacAddLink ? 1 : 3;
        memset(body + 12, 0xff, 4); /* Firmware requires an unbound PHY on ADD/REMOVE. */
        if (s->phase == MarcoMacAddLink) memcpy(body + 16, s->localMac, 6);
        break;
    case MarcoMacBindPhy:
    case MarcoMacActivate:
    case MarcoMacDeactivate:
        if (s->phase != MarcoMacDeactivate) {
            if (!phy || !policy || policy->generation != s->generation ||
                !MarcoAwdlPhyCanUseClass(phy, policy, phy->confirmed, phy->operatingClass) ||
                (phy->confirmed != 6 && phy->confirmed != 44 && phy->confirmed != 149)) return 0;
            if (s->phase == MarcoMacBindPhy) {
                s->channel = phy->confirmed;
                s->operatingClass = phy->operatingClass;
            } else if (phy->confirmed != s->channel || phy->operatingClass != s->operatingClass) {
                return 0;
            }
        }
        /* First assign PHY 0 to the inactive link. A distinct MODIFY applies
         * ACTIVE and basic legacy rates only after the binding was confirmed. */
        cmd->wire[0] = 9;
        cmd->length = 8 + MarcoLinkPayloadBytes;
        body[0] = 2;
        memcpy(body + 16, s->localMac, 6);
        body[36] = 0x0f; /* Intel mandatory CCK bitmap; ignored on 5 GHz. */
        body[40] = 0x15; /* 6, 12 and 24 Mbps legacy OFDM. */
        if (s->phase == MarcoMacActivate) { body[24] = 3; body[28] = 1; }
        if (s->phase == MarcoMacDeactivate) body[24] = 1;
        break;
    default:
        return 0;
    }
    cmd->wire[1] = 3;
    cmd->wire[2] = (uint8_t)sequence;
    cmd->wire[4] = (uint8_t)(cmd->length - 8);
    /* iwl_mvm_send_cmd_pdu(WIDE_ID(...)): the header version is zero;
     * the two negotiated v2 ABIs select the fixed body layouts above. */
    s->waiting = s->hasSequence = 1;
    s->sequence = (uint8_t)sequence;
    return 1;
}

/* Returns 1 for this command's ACK, 0 for unrelated RX, -1 for an
 * inconsistent/failed response. A matched ACK is not physical RX evidence. */
static inline int MarcoAwdlMacCompleteRx(MarcoAwdlMacState *s, uint64_t generation,
    const uint8_t *rx, size_t capacity)
{
    uint32_t flags, length;
    unsigned opcode;
    if (!s || !s->waiting) return 0;
    if (s->generation != generation) { MarcoAwdlMacInvalidate(s); return -1; }
    if (!rx || capacity < 8) return 0;
    flags = MarcoAx101AliveLe32(rx);
    if ((flags & 0x003f0000u) || flags == 0x55550000u) return 0;
    length = flags & 0x3fffu;
    if (rx[4] == 2 && rx[5] <= 1 && length >= 4 && length <= capacity - 4) {
        MarcoAwdlMacInvalidate(s); return -1;
    }
    if (MarcoAx101AliveLe16(rx + 6) != s->sequence) return 0;
    opcode = s->phase == MarcoMacAdd || s->phase == MarcoMacRemove ? 8 : 9;
    if (rx[4] != opcode || rx[5] != 3 || length > capacity - 4 ||
        (length != 4 && (length != 8 || MarcoAx101AliveLe32(rx + 8)))) {
        MarcoAwdlMacInvalidate(s); return -1;
    }
    s->waiting = 0;
    switch (s->phase) {
    case MarcoMacAdd: s->phase = MarcoMacAddLink; break;
    case MarcoMacAddLink: s->phase = MarcoMacBindPhy; break;
    case MarcoMacBindPhy: s->phase = MarcoMacActivate; break;
    case MarcoMacActivate: s->phase = MarcoMacListening; break;
    case MarcoMacDeactivate: s->phase = MarcoMacRemoveLink; break;
    case MarcoMacRemoveLink: s->phase = MarcoMacRemove; break;
    case MarcoMacRemove: s->phase = MarcoMacClosed; break;
    default: MarcoAwdlMacInvalidate(s); return -1;
    }
    return 1;
}

static inline int MarcoAwdlMacClose(MarcoAwdlMacState *s)
{
    if (!s || s->waiting) return 0;
    /* Do not send a REMOVE for an object whose ADD has never completed. */
    switch (s->phase) {
    case MarcoMacAdd: s->phase = MarcoMacClosed; break;
    case MarcoMacAddLink: s->phase = MarcoMacRemove; break;
    case MarcoMacBindPhy:
    case MarcoMacActivate: s->phase = MarcoMacRemoveLink; break;
    case MarcoMacListening: s->phase = MarcoMacDeactivate; break;
    default: return 0;
    }
    return 1;
}

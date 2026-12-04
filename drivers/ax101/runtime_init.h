/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "alive.h"
#include "regulatory_snapshot.h"
#include "regulatory_mcc_policy.h"

/* SoF/HR1 unified firmware, iwlwifi v6.12 mvm/fw.c and fw/api/nvm-reg.h.
 * No NVM writes, OTP overrides, country selection or RF commands are offered. */
typedef enum MarcoInitCommand {
    MarcoInitExtended = 0, MarcoInitNvmComplete, MarcoInitGetNvm, MarcoInitTxAntenna,
    MarcoInitBluetoothCoex, MarcoInitSocLatency, MarcoInitReadCurrentMcc, MarcoInitCommandCount
} MarcoInitCommand;
enum { MarcoInitWireCapacity = 36, MarcoSoc7a70XtalUs = 12000 };

typedef struct MarcoInitState {
    unsigned submitted, acknowledged;
    int initComplete, nvmReady;
    uint8_t pnvmAwaiting, pnvmReceived;
    uint32_t pnvmStatus;
    uint8_t allowedTxAntennas, btModules, soc7a70Ready;
    uint8_t nvmLar, currentMccReady, regulatoryStale;
    uint32_t macSkuFlags;
    uint32_t txChains, rxChains, channelCount, nvmVersion;
    MarcoCurrentRegulatory regulatory;
    /* Independently confirmed device current effective regulatory domain (e.g. CN=0x434E).
     * NEVER auto-populated from single-source BIOS/ACPI/UEFI WRDD alone; 0 keeps active TX closed. */
    uint16_t verifiedDeviceEffectiveDomain;
    MarcoBoardChannels boardChannels, regionChannels;
    uint8_t txPolicy;
} MarcoInitState;

static inline int MarcoInitCommandHeader(unsigned slot, uint8_t *opcode, uint8_t *group)
{
    static const uint8_t opcodes[] = {3, 0, 2, 0x98, 0x9b, 1, 0xc8};
    static const uint8_t groups[] = {2, 12, 12, 1, 1, 2, 1};
    if (slot >= MarcoInitCommandCount) return 0;
    *opcode = opcodes[slot]; *group = groups[slot];
    return 1;
}

/* Queue zero starts at sequence zero after this boot. Each of the fixed
 * commands owns a separate descriptor and first transfer buffer until stop. */
static inline int MarcoInitBuild(const MarcoInitState *state, uint8_t command[MarcoInitWireCapacity])
{
    unsigned slot = state->submitted;
    memset(command, 0, MarcoInitWireCapacity);
    if (state->pnvmAwaiting || (state->pnvmReceived && state->pnvmStatus) ||
        slot != state->acknowledged || (slot == MarcoInitGetNvm && !state->initComplete) ||
        !MarcoInitCommandHeader(slot, &command[0], &command[1])) return 0;
    command[2] = (uint8_t)slot; command[4] = 4;
    if (slot == MarcoInitExtended) command[8] = 2; /* BIT(IWL_INIT_NVM) */
    if (slot == MarcoInitTxAntenna) {
        uint8_t mask = (uint8_t)(state->allowedTxAntennas & state->txChains);
        if (!state->nvmReady || !state->initComplete || !mask || (mask & ~3u)) return 0;
        command[8] = mask; /* TX_ANT_CONFIGURATION_CMD v1; enables no transmitter */
    }
    if (slot == MarcoInitBluetoothCoex) {
        if (!state->nvmReady || (state->btModules != 0x14 && state->btModules != 0x15)) return 0;
        command[4] = 8; command[8] = 1; /* negotiated coexistence, never force either radio */
        command[12] = state->btModules;
    }
    if (slot == MarcoInitSocLatency) {
        /* v6.12 pcie/drv.c + cfg/ax210.c: 7a70 uses integrated So long
         * latency IMR, 2500us LTR and the low latency oscillator. No scan is sent. */
        if (!state->nvmReady || state->soc7a70Ready != 1) return 0;
        command[4] = 8; command[8] = 0x0a;
        command[12] = (uint8_t)(MarcoSoc7a70XtalUs & 0xff);
        command[13] = (uint8_t)(MarcoSoc7a70XtalUs >> 8);
    }
    if (slot == MarcoInitReadCurrentMcc) {
        /* Intel v6.12 mvm/mac80211.c:iwl_mvm_get_current_regdomain and
         * mvm/nvm.c:iwl_mvm_update_mcc. Only the multi-source GET_CURRENT
         * branch; a country selection or OLD_FW fallback is never issued. */
        if (!state->nvmReady || !state->nvmLar || state->currentMccReady != 1) return 0;
        command[4] = 28; command[8] = command[9] = 'Z'; command[10] = 0x10;
    }
    return 1;
}

static inline void MarcoReadBoardChannelFlags(const uint8_t *wire, uint32_t count, MarcoBoardChannels *out)
{
    static const uint8_t indices[MarcoBoardChannelCount] = {5,14,15,16,17,42,43,44,45};
    unsigned i;
    for (i = 0; i < MarcoBoardChannelCount; ++i)
        out->flags[i] = indices[i] < count ? MarcoAx101AliveLe32(wire + 4u * indices[i]) : 0;
}

static inline int MarcoReadCurrentMcc(const uint8_t *p, size_t size, MarcoCurrentRegulatory *out)
{
    uint32_t count, country, source, status;
    if (size < 20) return 0;
    count = MarcoAx101AliveLe32(p + 16);
    if (!count || count > 110 || size != 20u + 4u * count) return 0;
    status = MarcoAx101AliveLe32(p);
    country = MarcoAx101AliveLe16(p + 4);
    source = p[12];
    /* The firmware may use zero for world. Discard error/test statuses,
     * unassigned/reserved/non-ISO-3166-1 country codes and reserved or test-mode sources. */
    if (!country) country = MARCO_MCC_WORLD_00;
    if (status > 1 || (country != MARCO_MCC_WORLD_00 && !MarcoRegIsOfficiallyAssignedAlpha2(country)) ||
        source > 9 || source == 6 || p[13] || p[14] || p[15]) return 0;
    out->country = country; out->source = source; out->channelCount = count;
    out->fwStatus = status; out->capabilities = MarcoAx101AliveLe16(p + 6);
    out->geo = MarcoAx101AliveLe16(p + 10);
    /* Intel iwl-nvm-parse.c ext-NVM map. Short tables omit the trailing
     * channels; channelCount distinguishes absent entries from zero flags. */
    out->flags6 = count > 5 ? MarcoAx101AliveLe16(p + 20 + 5 * 4) : 0;
    out->flags44 = count > 16 ? MarcoAx101AliveLe16(p + 20 + 16 * 4) : 0;
    out->flags149 = count > 42 ? MarcoAx101AliveLe16(p + 20 + 42 * 4) : 0;
    return 1;
}

/* Inspect one device-owned q0 packet. NVM_GET_INFO v4 contains a fixed
 * array of 110 channel entries; it does not convey current MCC permission
 * to transmit. No per-device identifiers or NVM contents leave the driver. */
static inline int MarcoInitConsume(MarcoInitState *s, const uint8_t *p, size_t capacity)
{
    uint8_t op, group;
    uint16_t seq;
    size_t frame;
    uint32_t flags, count, tx, rx;
    if (!s || !p || capacity < 8) return 0;
    flags = MarcoAx101AliveLe32(p);
    if (flags == 0x55550000u) return 1;
    frame = flags & 0x3fffu;
    if ((flags & 0x3f0000u) || frame < 4 || frame > capacity - 4) return 0;
    seq = MarcoAx101AliveLe16(p + 6);
    if (p[4] == 0xfe && p[5] == 12) {
        /* PNVM_INIT_COMPLETE_NTFY v1, no host sequence or queue ACK.
         * A premature, duplicate or structurally different reply cannot
         * release initialization. Preserve the exact firmware status. */
        if (!s->pnvmAwaiting || s->pnvmReceived || s->submitted ||
            !(seq & 0x8000u) || frame != 8) return 0;
        s->pnvmStatus = MarcoAx101AliveLe32(p + 8);
        s->pnvmReceived = 1;
        s->pnvmAwaiting = 0;
        return 1;
    }
    if (seq & 0x8000u) {
        if (p[4] == 0xc9 && p[5] <= 1 && s->submitted > MarcoInitReadCurrentMcc) {
            /* A new MCC notification raced or followed the in-flight query.
             * A later GET_CURRENT response cannot erase this uncertainty. */
            s->regulatoryStale = 1;
        }
        if (p[4] == 4 && p[5] <= 1) {
            /* iwl_wait_init_complete recognizes this notification by opcode.
             * Firmware revisions may append data, which this exchange never reads. */
            if (s->submitted < 2 || s->initComplete) return 0;
            s->initComplete = 1;
        }
        return !(p[4] == 2 && p[5] <= 1); /* firmware REPLY_ERROR */
    }
    if (s->acknowledged >= s->submitted || seq != s->acknowledged ||
        !MarcoInitCommandHeader(seq, &op, &group) || p[4] != op ||
        (p[5] != group && !(group == 1 && p[5] == 0))) return 0;
    if (seq == MarcoInitGetNvm) {
        const uint8_t *value = p + 8;
        if (!s->initComplete || frame != 4 + 28 + 110 * 4) return 0;
        tx = MarcoAx101AliveLe32(value + 12);
        rx = MarcoAx101AliveLe32(value + 16);
        count = MarcoAx101AliveLe32(value + 24);
        if ((MarcoAx101AliveLe32(value) & 1) || !tx || !rx ||
            (tx & ~7u) || (rx & ~7u) || !count || count > 110) return 0;
        s->nvmVersion = MarcoAx101AliveLe16(value + 4);
        s->macSkuFlags = MarcoAx101AliveLe32(value + 8);
        MarcoReadBoardChannelFlags(value + 28, count, &s->boardChannels);
        s->nvmLar = (uint8_t)(MarcoAx101AliveLe32(value + 20) == 1);
        s->txChains = tx; s->rxChains = rx; s->channelCount = count; s->nvmReady = 1;
    } else if (seq == MarcoInitReadCurrentMcc) {
        if (!s->currentMccReady || !s->nvmLar ||
            !MarcoReadCurrentMcc(p + 8, frame - 4, &s->regulatory)) return 0;
        MarcoReadBoardChannelFlags(p + 28, s->regulatory.channelCount, &s->regionChannels);
    } else if (frame != 4 && !(frame == 8 && !MarcoAx101AliveLe32(p + 8))) {
        return 0;
    }
    ++s->acknowledged;
    return 1;
}

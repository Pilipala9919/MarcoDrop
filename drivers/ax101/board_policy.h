/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "runtime_init.h"
#include "awdl_phy.h"

/* Separate capabilities: a receive-only geometry must never authorize a TX
 * queue, automatic responses, or a MAC/link that could transmit autonomously. */
typedef struct MarcoBoardPolicy {
    MarcoAwdlPhyPolicy receive, active;
} MarcoBoardPolicy;

static inline void MarcoBoardPolicyRevoke(MarcoBoardPolicy *out)
{
    if (out) memset(out, 0, sizeof(*out));
}

static inline void MarcoBoardSetChannel(uint8_t bits[32], uint8_t channel)
{
    bits[channel / 8u] |= (uint8_t)(1u << (channel % 8u));
}

/* Intel v6.12 iwl-nvm-parse.c, fw/api/nvm-reg.h. MCC notification version
 * five uses GEO_CHANNEL_CAPABILITIES v1 (the v2 split starts at reply v6).
 * Only the two 5-GHz 80-MHz blocks used by this AWDL implementation are
 * evaluated. A complete regulatory change requires a new owning epoch. */
static inline int MarcoBoardPolicyBuild(const MarcoInitState *s, uint64_t epoch,
    uint8_t imageRxMask, int platformCleared, MarcoBoardPolicy *out)
{
    enum { Valid=1, Ibss=2, Active=8, Radar=16, Indoor=32, Uniform=128,
        Width20=256, Width40=512, Width80=1024 };
    uint8_t rxMask;
    unsigned i, first;
    int regionLocated, receiveCount = 0;
    if (!out) return 0;
    MarcoBoardPolicyRevoke(out);
    if (!s || !epoch || !s->nvmReady || !s->initComplete || !s->nvmLar || !s->currentMccReady ||
        s->submitted != MarcoInitCommandCount || s->acknowledged != MarcoInitCommandCount ||
        !s->regulatory.channelCount || s->regulatoryStale) return 0;
    rxMask = (uint8_t)(s->rxChains & imageRxMask);
    if (!rxMask || (rxMask & ~3u)) return 0;
    out->receive.generation = out->active.generation = epoch;
    out->receive.rxAntennaMask = out->active.rxAntennaMask = rxMask;
    /* Under MarcoTxPolicyVerifiedDomain (strict): world, unassigned/reserved
     * codes (e.g. AP/EU), untrusted BIOS WRDD non-CN codes, high-bit malformed
     * values, uninitialized/reserved/unproven firmware sources, AND single-source
     * BIOS presets without an independently confirmed device effective regulatory
     * domain NEVER open active AWDL channels; receive-only remains guarded.
     * Under MarcoTxPolicyFirmwareLarCh6 (Plan B): align with Linux v6.12 iwlwifi
     * LAR by trusting the firmware LAR channel map for channel 6 (20 MHz) only,
     * rejecting unknown/uninitialized sources and invalid country codes. */
    if (s->txPolicy == MarcoTxPolicyFirmwareLarCh6 ||
        s->txPolicy == MarcoTxPolicyFirmwareLarAuto) {
        regionLocated = MarcoRegFirmwareLarCountryUsable(s->regulatory.source, s->regulatory.country);
    } else {
        regionLocated = (s->verifiedDeviceEffectiveDomain != 0u &&
            MarcoRegIsOfficiallyAssignedAlpha2(s->verifiedDeviceEffectiveDomain) &&
            s->verifiedDeviceEffectiveDomain == s->regulatory.country &&
            MarcoRegIsTrustedFirmwareMccSource(s->regulatory.source, s->regulatory.country));
    }
    for (i = 0; i < MarcoBoardChannelCount; ++i) {
        uint8_t ch = MarcoBoardChannel(i);
        uint32_t nvm = s->boardChannels.flags[i], mcc = s->regionChannels.flags[i];
        if (!(s->macSkuFlags & (ch == 6 ? 1u : 2u)) ||
            ((nvm & mcc) & (Valid | Width20)) != (Valid | Width20)) continue;
        ++receiveCount;
        MarcoBoardSetChannel(out->receive.allowed, ch);
        if (s->txPolicy == MarcoTxPolicyFirmwareLarAuto) {
            /* Under FirmwareLarAuto, trust the firmware LAR active bitmap (mcc)
             * on non-DFS social channels (6, 36..48, 149..161) when raw NVM marks
             * the hardware channel Valid|Width20 without Radar/Uniform/unknown flags.
             * Keep strict Ibss & non-Indoor checks on 2.4 GHz channel 6. */
            if (platformCleared != 1 || !regionLocated || !(s->txChains & s->allowedTxAntennas) ||
                !(mcc & Active) || ((nvm | mcc) & (Radar | Uniform | 0xffff8000u)) ||
                (ch == 6u && (!(nvm & Ibss) || !(nvm & Active) || ((nvm | mcc) & Indoor)))) continue;
            MarcoBoardSetChannel(out->active.allowed, ch);
            continue;
        }
        /* Standalone AWDL cannot claim exceptions for a concurrent BSS,
         * radar detection or an indoor location. The prototype does not
         * apply mandated ETSI 5-GHz WMM parameters or uniform spreading. */
        if (platformCleared != 1 || !regionLocated || !(s->txChains & s->allowedTxAntennas) ||
            (s->txPolicy == MarcoTxPolicyFirmwareLarCh6 && ch != 6u) ||
            !(nvm & Ibss) || !(nvm & mcc & Active) ||
            ((nvm | mcc) & (Radar | Indoor | Uniform | 0xffff8000u)) ||
            (ch != 6 && s->regulatory.geo != 0)) continue;
        MarcoBoardSetChannel(out->active.allowed, ch);
    }
    /* The 20 MHz operation is independent of VHT. Both width bits and the
     * complete four-channel geometry must agree before permitting 80 MHz. */
    if ((s->macSkuFlags & 0xcu) == 0xcu && (s->regulatory.capabilities & 8u) &&
        (s->txPolicy == MarcoTxPolicyFirmwareLarAuto || !(s->regulatory.capabilities & 0x80u))) {
        for (first = 1; first <= 5; first += 4) {
            int usable = 1, active = 1;
            for (i = first; i < first + 4; ++i) {
                uint32_t flags = s->boardChannels.flags[i] & s->regionChannels.flags[i];
                uint8_t ch = MarcoBoardChannel(i);
                if ((flags & (Width40 | Width80)) != (Width40 | Width80) ||
                    !MarcoAwdlPhyChannelBit(out->receive.allowed, ch)) usable = 0;
                if (!MarcoAwdlPhyChannelBit(out->active.allowed, ch)) active = 0;
            }
            if (usable) {
                uint8_t primary = first == 1 ? 44 : 149;
                MarcoBoardSetChannel(out->receive.allowed80, primary);
                if (active) MarcoBoardSetChannel(out->active.allowed80, primary);
            }
        }
    }
    if (!receiveCount) MarcoBoardPolicyRevoke(out);
    return receiveCount != 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>

/* Indices in the pinned AX210 family EXT/UHB NVM layout, before any 6 GHz
 * entries. The shared indices for NVM and MCC are NOT 802.11 channel numbers. */
enum { MarcoBoardChannelCount = 9 };
typedef struct MarcoBoardChannels { uint32_t flags[MarcoBoardChannelCount]; } MarcoBoardChannels;
static inline uint8_t MarcoBoardChannel(unsigned i)
{
    static const uint8_t channels[MarcoBoardChannelCount] = {6,36,40,44,48,149,153,157,161};
    return i < MarcoBoardChannelCount ? channels[i] : 0;
}

/* Current firmware observations only. Board/OS policy, radar and channel
 * width restrictions are independent inputs and can change after a sample. */
typedef struct MarcoCurrentRegulatory {
    uint32_t country, source, channelCount, fwStatus, capabilities, geo;
    uint32_t flags6, flags44, flags149;
} MarcoCurrentRegulatory;

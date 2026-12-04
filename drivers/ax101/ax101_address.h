/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>
#include <string.h>

/* SoF/HR1 uses CSR base 0x380. iwlwifi v6.12 iwl-csr.h and
 * iwl-nvm-parse.c: OEM STRAP takes precedence over the OTP pair. */
enum { MarcoOtpMac0 = 0x380, MarcoOtpMac1 = 0x384, MarcoStrapMac0 = 0x388, MarcoStrapMac1 = 0x38c };

static inline int MarcoDecodeFactoryMac(uint32_t first, uint32_t last, uint8_t mac[6])
{
    uint8_t candidate[6];
    if (!mac) return 0;
    memset(mac, 0, 6);
    if (first == UINT32_MAX || last == UINT32_MAX ||
        (first & 0xfffffff0u) == 0xa5a5a5a0u || (first & 0xfffffff0u) == 0x5a5a5a50u ||
        (last & 0xfffffff0u) == 0xa5a5a5a0u || (last & 0xfffffff0u) == 0x5a5a5a50u) return 0;
    candidate[0] = (uint8_t)(first >> 24); candidate[1] = (uint8_t)(first >> 16);
    candidate[2] = (uint8_t)(first >> 8);  candidate[3] = (uint8_t)first;
    candidate[4] = (uint8_t)(last >> 8);   candidate[5] = (uint8_t)last;
    if ((candidate[0] & 1u) || (!first && !(last & 0xffffu))) return 0;
    memcpy(mac, candidate, 6);
    return 1;
}

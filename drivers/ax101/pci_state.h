/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct MarcoAx101PciState {
    int busMaster, memoryEnabled, twoVectorMsix;
} MarcoAx101PciState;

/* The bus driver supplies this device's conventional PCI configuration space.
 * Validate the linked capability list before using MSI-X or PCIe status. */
static inline int MarcoAx101ReadPciState(const uint8_t *cfg, size_t size, MarcoAx101PciState *out)
{
    MarcoAx101PciState value = {0};
    uint64_t seen = 0;
    unsigned cap, links = 0;
    int msix = 0;
    if (!out) return 0;
    *out = value;
    if (!cfg || size != 256 || cfg[0] != 0x86 || cfg[1] != 0x80 ||
        cfg[2] != 0x70 || cfg[3] != 0x7a || cfg[8] != 0x11 ||
        cfg[0x2c] != 0x86 || cfg[0x2d] != 0x80 || cfg[0x2e] != 0x44 || cfg[0x2f] != 0x02 ||
        (cfg[0xe] & 0x7f) != 0 || !(cfg[6] & 0x10)) return 0;
    value.busMaster = !!(cfg[4] & 4);
    value.memoryEnabled = !!(cfg[4] & 2);
    cap = cfg[0x34];
    while (cap) {
        uint64_t mask;
        if (cap < 0x40 || cap > 0xfc || (cap & 3) || ++links > 48) return 0;
        mask = (uint64_t)1 << (cap / 4);
        if (seen & mask) return 0;
        seen |= mask;
        if (cfg[cap] == 0x11) {
            unsigned control = cfg[cap + 2] | ((unsigned)cfg[cap + 3] << 8);
            if (msix++ || cap > 0xf4) return 0;
            value.twoVectorMsix = (control & 0xc000u) == 0x8000u && (control & 0x7ffu) >= 1;
        }
        cap = cfg[cap + 1];
    }
    *out = value;
    return 1;
}

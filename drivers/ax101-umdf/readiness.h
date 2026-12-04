/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>

/* Intel iwlwifi v6.12, iwl-csr.h. SoF/HR1 CSR bits, reported without
 * asserting MAC_ACCESS_REQ, changing power state, or acknowledging IRQs. */
static inline int MarcoDecodePassiveReadiness(uint32_t gp, uint32_t hwIf, uint32_t *flags)
{
    const uint32_t values[] = {gp, hwIf};
    unsigned i;
    *flags = 0;
    for (i = 0; i < 2; ++i) {
        if (values[i] == UINT32_MAX || (values[i] & 0xfffffff0u) == 0xa5a5a5a0u ||
            (values[i] & 0xfffffff0u) == 0x5a5a5a50u) return 0;
    }
    if (gp & 0x00000001u) *flags |= 1u << 0; /* MAC_CLOCK_READY */
    if (gp & 0x00000010u) *flags |= 1u << 1; /* GOING_TO_SLEEP */
    if (gp & 0x08000000u) *flags |= 1u << 2; /* HW_RF_KILL_SW (1 = allowed) */
    if (hwIf & 0x00400000u) *flags |= 1u << 3; /* NIC_READY / PCI_OWN_SEM */
    if (gp & 0x00000008u) *flags |= 1u << 4; /* MAC_ACCESS_REQ */
    if (gp & 0x00000004u) *flags |= 1u << 5; /* INIT_DONE */
    return 1;
}

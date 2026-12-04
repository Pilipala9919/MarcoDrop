/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_IRQ_FORMAT_H
#define MARCODROP_AX101_IRQ_FORMAT_H

#include <stdint.h>

/* AX210-family SoF, pre-Bz. Intel v6.12 iwl-csr.h and
 * pcie/trans.c (IVAR routing), pcie/rx.c (MSI-X causes).
 * IRQs wake the current boot or runtime owner. Only the RX DMA ring can deliver
 * an actual firmware notification. IML bit 1 belongs to the LTR handshake. */
enum { MarcoIrqMacReady = 1, MarcoIrqRx = 2, MarcoIrqError = 4, MarcoIrqRfKill = 8 };
enum { MarcoIrqFlowVector, MarcoIrqHardwareVector, MarcoIrqVectorCount };
#define MARCO_FLOW_RX   UINT32_C(0x00000001)
#define MARCO_FLOW_ERR  UINT32_C(0x00200000)
#define MARCO_HW_READY  UINT32_C(0x00000001)
#define MARCO_HW_RFKILL UINT32_C(0x00000080)
#define MARCO_HW_ERRORS UINT32_C(0x22000048) /* top fatal, critical temp, SW, HW */

static inline uint32_t MarcoIrqOwnedMask(unsigned vector)
{
    if (vector == MarcoIrqFlowVector) return MARCO_FLOW_RX | MARCO_FLOW_ERR;
    if (vector == MarcoIrqHardwareVector) return MARCO_HW_READY | MARCO_HW_RFKILL | MARCO_HW_ERRORS;
    return 0;
}

static inline int MarcoIrqReadFailed(uint32_t cause)
{
    const uint32_t pattern = cause & UINT32_C(0xfffffff0);
    return cause == UINT32_MAX || pattern == UINT32_C(0xa5a5a5a0) || pattern == UINT32_C(0x5a5a5a50);
}

static inline uint32_t MarcoIrqDecode(unsigned vector, uint32_t cause)
{
    uint32_t events = 0;
    if (vector >= MarcoIrqVectorCount) return 0;
    if (MarcoIrqReadFailed(cause)) return MarcoIrqError;
    if (vector == MarcoIrqFlowVector) {
        if (cause & MARCO_FLOW_RX) events |= MarcoIrqRx;
        if (cause & MARCO_FLOW_ERR) events |= MarcoIrqError;
    } else {
        if (cause & MARCO_HW_READY) events |= MarcoIrqMacReady;
        if (cause & MARCO_HW_RFKILL) events |= MarcoIrqRfKill;
        if (cause & MARCO_HW_ERRORS) events |= MarcoIrqError;
    }
    return events;
}

#endif

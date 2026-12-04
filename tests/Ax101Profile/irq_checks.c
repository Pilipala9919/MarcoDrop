/* SPDX-License-Identifier: GPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include "../../drivers/ax101/irq_format.h"

static void check(int good, const char* operation)
{
    if (!good) { fprintf(stderr, "Failed: %s\n", operation); exit(EXIT_FAILURE); }
}

int main(void)
{
    unsigned i;
    const uint32_t hardwareErrors = (UINT32_C(1) << 3) | (UINT32_C(1) << 6) |
        (UINT32_C(1) << 25) | (UINT32_C(1) << 29);
    check(MarcoIrqOwnedMask(0) == ((UINT32_C(1) << 21) | 1), "q0 and FH error ownership");
    check(MarcoIrqOwnedMask(1) == (0x81 | hardwareErrors), "hardware bank and RF-kill ownership");
    check(MarcoIrqOwnedMask(2) == 0 && MarcoIrqDecode(2, 1) == 0, "foreign vector");
    check(MarcoIrqDecode(0, 1) == MarcoIrqRx, "flow bit 0 schedules q0");
    check(MarcoIrqDecode(1, 1) == MarcoIrqMacReady, "HW bit 0 permits first restock");
    check(MarcoIrqDecode(1, 2) == 0 && !(MarcoIrqOwnedMask(1) & 2), "preserve ROM IML cause");
    for (i = 0; i < 32; ++i) {
        uint32_t bit = UINT32_C(1) << i;
        unsigned expectedFlow = i == 0 ? MarcoIrqRx : i == 21 ? MarcoIrqError : 0;
        unsigned expectedHardware = i == 0 ? MarcoIrqMacReady : i == 7 ? MarcoIrqRfKill :
            (hardwareErrors & bit) ? MarcoIrqError : 0;
        check(MarcoIrqDecode(0, bit) == expectedFlow, "all flow single-bit events");
        check(MarcoIrqDecode(1, bit) == expectedHardware, "all HW single-bit events");
    }
    check(MarcoIrqDecode(0, MarcoIrqOwnedMask(0)) == (MarcoIrqError | MarcoIrqRx), "coalesced q0 and DMA error");
    check(MarcoIrqDecode(1, MarcoIrqOwnedMask(1)) == (MarcoIrqError | MarcoIrqMacReady | MarcoIrqRfKill), "coalesced hardware causes");
    check(MarcoIrqDecode(0, 0) == 0 && MarcoIrqDecode(1, 0) == 0, "spurious message");
    check(MarcoIrqDecode(0, UINT32_MAX) == MarcoIrqError && MarcoIrqDecode(1, 0xa5a5a5a1u) == MarcoIrqError &&
          MarcoIrqDecode(0, 0x5a5a5a5au) == MarcoIrqError,
        "inaccessible BAR cannot create receive or ready events");
    puts("AX101 two-vector MSI-X bootstrap cause checks passed (synthetic registers).");
    return EXIT_SUCCESS;
}

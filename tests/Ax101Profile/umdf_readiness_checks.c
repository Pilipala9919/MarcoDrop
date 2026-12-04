/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101-umdf/readiness.h"
#include <assert.h>

int main(void)
{
    const uint32_t invalid[] = {UINT32_MAX, 0xa5a5a5a0u, 0xa5a5a5afu,
                                0x5a5a5a50u, 0x5a5a5a5fu};
    uint32_t expected, flags;
    unsigned i;
    for (expected = 0; expected < 64; ++expected) {
        const uint32_t gp = ((expected & 1u) ? 1u : 0u) |
            ((expected & 2u) ? 0x10u : 0u) | ((expected & 4u) ? 0x08000000u : 0u) |
            ((expected & 16u) ? 8u : 0u) | ((expected & 32u) ? 4u : 0u);
        const uint32_t hwIf = (expected & 8u) ? 0x00400000u : 0u;
        assert(MarcoDecodePassiveReadiness(gp, hwIf, &flags) && flags == expected);
        assert(MarcoDecodePassiveReadiness(gp | 0x100u, hwIf | 2u, &flags) && flags == expected);
    }
    for (i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
        flags = UINT32_MAX;
        assert(!MarcoDecodePassiveReadiness(invalid[i], 0, &flags) && !flags);
        flags = UINT32_MAX;
        assert(!MarcoDecodePassiveReadiness(0, invalid[i], &flags) && !flags);
    }
    return 0;
}

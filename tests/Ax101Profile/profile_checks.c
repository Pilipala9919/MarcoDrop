/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/profile.h"

#include <stdio.h>
#include <string.h>

/* Windows supplied the PCI tuple. One pair was recorded by the previous
 * radio on this PC. Other values are constructed from the public layout. */
typedef struct ProfileCase {
    const char *name;
    uint16_t vendor, device, subsystemVendor, subsystemDevice;
    uint8_t revision;
    uint32_t hwRev, rfId;
    MarcoAx101Profile expected;
} ProfileCase;

int main(void)
{
    const ProfileCase cases[] = {
        {"local AX101 prior radio log", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x00000430, 0x0010c000, MarcoAx101ProfileSofHr1},
        {"So HR1", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileSoHr1},
        {"SoF HR1", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x431, 0x0010c103, MarcoAx101ProfileSofHr1},
        {"jacket and stepping bits", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x373, 0x2010c234, MarcoAx101ProfileSoHr1},
        {"PCI vendor", 0x10ec, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"other AX101 device", 0x8086, 0x54f0, 0x8086, 0x0244, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"subvendor", 0x8086, 0x7a70, 0x1234, 0x0244, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"AX211 subdevice", 0x8086, 0x7a70, 0x8086, 0x0094, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"160 MHz subdevice", 0x8086, 0x7a70, 0x8086, 0x0044, 0x11, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"PCI revision", 0x8086, 0x7a70, 0x8086, 0x0244, 0x10, 0x370, 0x0010c100, MarcoAx101ProfileWrongPci},
        {"empty MAC type", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x2, 0x0010c100, MarcoAx101ProfileMissingIdentity},
        {"absent MAC CSR", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, UINT32_MAX, 0x0010c100, MarcoAx101ProfileMissingIdentity},
        {"absent RF CSR", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, UINT32_MAX, MarcoAx101ProfileMissingIdentity},
        {"blank OTP RF", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0, MarcoAx101ProfileMissingIdentity},
        {"missing RF type", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0x20000100, MarcoAx101ProfileMissingIdentity},
        {"other MAC", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x421, 0x0010c100, MarcoAx101ProfileOtherMac},
        {"HR2 on same PCI", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0x0010a100, MarcoAx101ProfileOtherRadio},
        {"GF on same PCI", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x370, 0x0010d100, MarcoAx101ProfileOtherRadio},
        {"CDB on same PCI", 0x8086, 0x7a70, 0x8086, 0x0244, 0x11, 0x430, 0x1010c100, MarcoAx101ProfileOtherRadio},
    };
    const size_t count = sizeof cases / sizeof cases[0];
    size_t i;
    for (i = 0; i < count; ++i) {
        const ProfileCase *test = &cases[i];
        const MarcoAx101Profile result = MarcoAx101ResolveProfile(test->vendor,
            test->device, test->subsystemVendor, test->subsystemDevice, test->revision,
            test->hwRev, test->rfId);
        const char *prefix = MarcoAx101FirmwarePrefix(result);
        const int accepted = test->expected == MarcoAx101ProfileSoHr1 ||
                             test->expected == MarcoAx101ProfileSofHr1;
        if (result != test->expected || (accepted && (!prefix || strcmp(prefix, "iwlwifi-so-a0-hr-b0"))) ||
            (!accepted && prefix)) {
            fprintf(stderr, "Profile check failed: %s\n", test->name);
            return 1;
        }
    }
    if (MarcoAx101FirmwarePrefix((MarcoAx101Profile)255)) return 1;
    printf("%zu AX101 hardware profile cases passed.\n", count);
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_AX101_PROFILE_H
#define MARCODROP_AX101_PROFILE_H

#include <stdint.h>

/* Only the two positive identifications describe a candidate firmware family.
 * Numeric values are explicit so a diagnostic can transport the result. */
typedef enum MarcoAx101Profile {
    MarcoAx101ProfileWrongPci = 0,
    MarcoAx101ProfileMissingIdentity = 1,
    MarcoAx101ProfileOtherMac = 2,
    MarcoAx101ProfileOtherRadio = 3,
    MarcoAx101ProfileSoHr1 = 4,
    MarcoAx101ProfileSofHr1 = 5
} MarcoAx101Profile;

/* Input is the PCI configuration tuple plus two little-endian CSR values
 * already read by the caller and converted to host order. The Windows ID
 * SUBSYS_02448086 denotes subdevice 0244 and subvendor 8086.
 *
 * The family/feature fields and the two identification rows are documented in
 * Linux v6.12 iwlwifi/iwl-csr.h (295-305), iwl-config.h (414-463), and
 * pcie/drv.c (982-1014, 1412-1437). Our PCI/revision scope is intentionally
 * narrower than that driver's table. In this scope subdevice bit 9 is always
 * set (no 160 MHz). Zero RF type can indicate blank OTP; alternate identity
 * sources cannot be inferred from these inputs.
 */
static inline MarcoAx101Profile MarcoAx101ResolveProfile(
    uint16_t vendor, uint16_t device, uint16_t subsystemVendor,
    uint16_t subsystemDevice, uint8_t pciRevision, uint32_t csrHwRev,
    uint32_t csrHwRfId)
{
    const uint32_t macType = (csrHwRev >> 4) & 0xfffu;
    const uint32_t radioType = (csrHwRfId >> 12) & 0xfffu;
    const uint32_t concurrentDualBand = (csrHwRfId >> 28) & 1u;

    if (vendor != 0x8086u || device != 0x7a70u || subsystemVendor != 0x8086u ||
        subsystemDevice != 0x0244u || pciRevision != 0x11u)
        return MarcoAx101ProfileWrongPci;
    if (csrHwRev == UINT32_MAX || csrHwRfId == UINT32_MAX ||
        macType == 0 || radioType == 0)
        return MarcoAx101ProfileMissingIdentity;
    if (macType != 0x37u && macType != 0x43u)
        return MarcoAx101ProfileOtherMac;
    if (radioType != 0x10cu || concurrentDualBand != 0)
        return MarcoAx101ProfileOtherRadio;
    if (macType == 0x37u)
        return MarcoAx101ProfileSoHr1;
    return MarcoAx101ProfileSofHr1;
}

/* Linux v6.12 iwlwifi/cfg/ax210.c uses this prefix for both configurations.
 * This identifies file metadata to check; it makes no firmware/API claims
 * about this computer and does not authorize uploading or running a file. */
static inline const char *MarcoAx101FirmwarePrefix(MarcoAx101Profile profile)
{
    if (profile == MarcoAx101ProfileSoHr1 || profile == MarcoAx101ProfileSofHr1)
        return "iwlwifi-so-a0-hr-b0";
    return 0;
}

#endif

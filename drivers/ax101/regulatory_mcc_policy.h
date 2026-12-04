/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_REGULATORY_MCC_POLICY_H
#define MARCODROP_REGULATORY_MCC_POLICY_H

/* Single pinned ISO 3166-1 officially assigned alpha-2 table (249 entries) and
 * conservative BIOS WRDD source policy shared across production ACPI/UEFI
 * platform parsing, firmware MCC consumption, and active channel gating.
 *
 * Table provenance:
 *   ISO 3166-1:2020 / ISO Online Browsing Platform / UN M49 (249 officially
 *   assigned alpha-2 codes: AD..ZW). Excludes world default '00' (0x3030),
 *   unknown placeholder 'ZZ' (0x5A5A), user-assigned AA/QM-QZ/XA-XZ/ZZ (incl.
 *   XK), and reserved/unassigned/transitional codes (incl. AP, EU, UK, SU, AN,
 *   CS, AC, CP, CQ, DG, EA, EZ, FX, IC, TA, UN, TP, YU, ZR).
 *
 * BIOS WRDD source policy provenance:
 *   Linux v6.12 drivers/net/wireless/intel/iwlwifi/fw/acpi.c (iwl_acpi_get_mcc)
 *   and drivers/net/wireless/intel/iwlwifi/fw/uefi.c (iwl_uefi_get_wrdd) accept
 *   ONLY 'CN' (0x434E) from BIOS WRDD unless board-specific OEM documentation
 *   establishes another trusted policy. */

#include <stddef.h>
#include <stdint.h>

#define MARCO_ISO3166_1_ALPHA2_TABLE_ID     "ISO-3166-1:2020-OBP-249"
#define MARCO_ISO3166_1_ALPHA2_COUNT        249u
#define MARCO_BIOS_WRDD_SOURCE_POLICY_ID    "BiosWrddCnOnly_LinuxIwlwifiV6_12"
#define MARCO_MCC_WORLD_00                  0x3030u
#define MARCO_MCC_UNKNOWN_ZZ                0x5a5au
#define MARCO_MCC_CHINA_CN                  0x434eu

typedef enum {
    MarcoMccClassAbsent = 0,
    MarcoMccClassOfficiallyAssignedIso3166Alpha2 = 1,
    MarcoMccClassWorldDefault00 = 2,
    MarcoMccClassUnknownPlaceholderZZ = 3,
    MarcoMccClassUnassignedOrReservedAlpha2 = 4,
    MarcoMccClassNonAlpha2OrOutOfRange = 5
} MarcoMccCodeTableClass;

#define MARCO_CC2(a, b) ((uint16_t)(((uint16_t)(unsigned char)(a) << 8) | (uint16_t)(unsigned char)(b)))

static inline int MarcoRegIsOfficiallyAssignedAlpha2(uint32_t raw32)
{
    static const uint16_t kIso3166Alpha2[MARCO_ISO3166_1_ALPHA2_COUNT] = {
        MARCO_CC2('A','D'), MARCO_CC2('A','E'), MARCO_CC2('A','F'), MARCO_CC2('A','G'),
        MARCO_CC2('A','I'), MARCO_CC2('A','L'), MARCO_CC2('A','M'), MARCO_CC2('A','O'),
        MARCO_CC2('A','Q'), MARCO_CC2('A','R'), MARCO_CC2('A','S'), MARCO_CC2('A','T'),
        MARCO_CC2('A','U'), MARCO_CC2('A','W'), MARCO_CC2('A','X'), MARCO_CC2('A','Z'),
        MARCO_CC2('B','A'), MARCO_CC2('B','B'), MARCO_CC2('B','D'), MARCO_CC2('B','E'),
        MARCO_CC2('B','F'), MARCO_CC2('B','G'), MARCO_CC2('B','H'), MARCO_CC2('B','I'),
        MARCO_CC2('B','J'), MARCO_CC2('B','L'), MARCO_CC2('B','M'), MARCO_CC2('B','N'),
        MARCO_CC2('B','O'), MARCO_CC2('B','Q'), MARCO_CC2('B','R'), MARCO_CC2('B','S'),
        MARCO_CC2('B','T'), MARCO_CC2('B','V'), MARCO_CC2('B','W'), MARCO_CC2('B','Y'),
        MARCO_CC2('B','Z'),
        MARCO_CC2('C','A'), MARCO_CC2('C','C'), MARCO_CC2('C','D'), MARCO_CC2('C','F'),
        MARCO_CC2('C','G'), MARCO_CC2('C','H'), MARCO_CC2('C','I'), MARCO_CC2('C','K'),
        MARCO_CC2('C','L'), MARCO_CC2('C','M'), MARCO_CC2('C','N'), MARCO_CC2('C','O'),
        MARCO_CC2('C','R'), MARCO_CC2('C','U'), MARCO_CC2('C','V'), MARCO_CC2('C','W'),
        MARCO_CC2('C','X'), MARCO_CC2('C','Y'), MARCO_CC2('C','Z'),
        MARCO_CC2('D','E'), MARCO_CC2('D','J'), MARCO_CC2('D','K'), MARCO_CC2('D','M'),
        MARCO_CC2('D','O'), MARCO_CC2('D','Z'),
        MARCO_CC2('E','C'), MARCO_CC2('E','E'), MARCO_CC2('E','G'), MARCO_CC2('E','H'),
        MARCO_CC2('E','R'), MARCO_CC2('E','S'), MARCO_CC2('E','T'),
        MARCO_CC2('F','I'), MARCO_CC2('F','J'), MARCO_CC2('F','K'), MARCO_CC2('F','M'),
        MARCO_CC2('F','O'), MARCO_CC2('F','R'),
        MARCO_CC2('G','A'), MARCO_CC2('G','B'), MARCO_CC2('G','D'), MARCO_CC2('G','E'),
        MARCO_CC2('G','F'), MARCO_CC2('G','G'), MARCO_CC2('G','H'), MARCO_CC2('G','I'),
        MARCO_CC2('G','L'), MARCO_CC2('G','M'), MARCO_CC2('G','N'), MARCO_CC2('G','P'),
        MARCO_CC2('G','Q'), MARCO_CC2('G','R'), MARCO_CC2('G','S'), MARCO_CC2('G','T'),
        MARCO_CC2('G','U'), MARCO_CC2('G','W'), MARCO_CC2('G','Y'),
        MARCO_CC2('H','K'), MARCO_CC2('H','M'), MARCO_CC2('H','N'), MARCO_CC2('H','R'),
        MARCO_CC2('H','T'), MARCO_CC2('H','U'),
        MARCO_CC2('I','D'), MARCO_CC2('I','E'), MARCO_CC2('I','L'), MARCO_CC2('I','M'),
        MARCO_CC2('I','N'), MARCO_CC2('I','O'), MARCO_CC2('I','Q'), MARCO_CC2('I','R'),
        MARCO_CC2('I','S'), MARCO_CC2('I','T'),
        MARCO_CC2('J','E'), MARCO_CC2('J','M'), MARCO_CC2('J','O'), MARCO_CC2('J','P'),
        MARCO_CC2('K','E'), MARCO_CC2('K','G'), MARCO_CC2('K','H'), MARCO_CC2('K','I'),
        MARCO_CC2('K','M'), MARCO_CC2('K','N'), MARCO_CC2('K','P'), MARCO_CC2('K','R'),
        MARCO_CC2('K','W'), MARCO_CC2('K','Y'), MARCO_CC2('K','Z'),
        MARCO_CC2('L','A'), MARCO_CC2('L','B'), MARCO_CC2('L','C'), MARCO_CC2('L','I'),
        MARCO_CC2('L','K'), MARCO_CC2('L','R'), MARCO_CC2('L','S'), MARCO_CC2('L','T'),
        MARCO_CC2('L','U'), MARCO_CC2('L','V'), MARCO_CC2('L','Y'),
        MARCO_CC2('M','A'), MARCO_CC2('M','C'), MARCO_CC2('M','D'), MARCO_CC2('M','E'),
        MARCO_CC2('M','F'), MARCO_CC2('M','G'), MARCO_CC2('M','H'), MARCO_CC2('M','K'),
        MARCO_CC2('M','L'), MARCO_CC2('M','M'), MARCO_CC2('M','N'), MARCO_CC2('M','O'),
        MARCO_CC2('M','P'), MARCO_CC2('M','Q'), MARCO_CC2('M','R'), MARCO_CC2('M','S'),
        MARCO_CC2('M','T'), MARCO_CC2('M','U'), MARCO_CC2('M','V'), MARCO_CC2('M','W'),
        MARCO_CC2('M','X'), MARCO_CC2('M','Y'), MARCO_CC2('M','Z'),
        MARCO_CC2('N','A'), MARCO_CC2('N','C'), MARCO_CC2('N','E'), MARCO_CC2('N','F'),
        MARCO_CC2('N','G'), MARCO_CC2('N','I'), MARCO_CC2('N','L'), MARCO_CC2('N','O'),
        MARCO_CC2('N','P'), MARCO_CC2('N','R'), MARCO_CC2('N','U'), MARCO_CC2('N','Z'),
        MARCO_CC2('O','M'),
        MARCO_CC2('P','A'), MARCO_CC2('P','E'), MARCO_CC2('P','F'), MARCO_CC2('P','G'),
        MARCO_CC2('P','H'), MARCO_CC2('P','K'), MARCO_CC2('P','L'), MARCO_CC2('P','M'),
        MARCO_CC2('P','N'), MARCO_CC2('P','R'), MARCO_CC2('P','S'), MARCO_CC2('P','T'),
        MARCO_CC2('P','W'), MARCO_CC2('P','Y'),
        MARCO_CC2('Q','A'),
        MARCO_CC2('R','E'), MARCO_CC2('R','O'), MARCO_CC2('R','S'), MARCO_CC2('R','U'),
        MARCO_CC2('R','W'),
        MARCO_CC2('S','A'), MARCO_CC2('S','B'), MARCO_CC2('S','C'), MARCO_CC2('S','D'),
        MARCO_CC2('S','E'), MARCO_CC2('S','G'), MARCO_CC2('S','H'), MARCO_CC2('S','I'),
        MARCO_CC2('S','J'), MARCO_CC2('S','K'), MARCO_CC2('S','L'), MARCO_CC2('S','M'),
        MARCO_CC2('S','N'), MARCO_CC2('S','O'), MARCO_CC2('S','R'), MARCO_CC2('S','S'),
        MARCO_CC2('S','T'), MARCO_CC2('S','V'), MARCO_CC2('S','X'), MARCO_CC2('S','Y'),
        MARCO_CC2('S','Z'),
        MARCO_CC2('T','C'), MARCO_CC2('T','D'), MARCO_CC2('T','F'), MARCO_CC2('T','G'),
        MARCO_CC2('T','H'), MARCO_CC2('T','J'), MARCO_CC2('T','K'), MARCO_CC2('T','L'),
        MARCO_CC2('T','M'), MARCO_CC2('T','N'), MARCO_CC2('T','O'), MARCO_CC2('T','R'),
        MARCO_CC2('T','T'), MARCO_CC2('T','V'), MARCO_CC2('T','W'), MARCO_CC2('T','Z'),
        MARCO_CC2('U','A'), MARCO_CC2('U','G'), MARCO_CC2('U','M'), MARCO_CC2('U','S'),
        MARCO_CC2('U','Y'), MARCO_CC2('U','Z'),
        MARCO_CC2('V','A'), MARCO_CC2('V','C'), MARCO_CC2('V','E'), MARCO_CC2('V','G'),
        MARCO_CC2('V','I'), MARCO_CC2('V','N'), MARCO_CC2('V','U'),
        MARCO_CC2('W','F'), MARCO_CC2('W','S'),
        MARCO_CC2('Y','E'), MARCO_CC2('Y','T'),
        MARCO_CC2('Z','A'), MARCO_CC2('Z','M'), MARCO_CC2('Z','W')
    };
    size_t lo = 0u, hi = MARCO_ISO3166_1_ALPHA2_COUNT;
    uint16_t key;
    if (raw32 > 0xffffu) return 0;
    key = (uint16_t)raw32;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint16_t cur = kIso3166Alpha2[mid];
        if (cur == key) return 1;
        if (cur < key) lo = mid + 1u;
        else hi = mid;
    }
    return 0;
}

static inline MarcoMccCodeTableClass MarcoRegClassifyMcc(uint32_t raw32)
{
    uint8_t c0, c1;
    if (raw32 > 0xffffu) return MarcoMccClassNonAlpha2OrOutOfRange;
    if (raw32 == MARCO_MCC_WORLD_00) return MarcoMccClassWorldDefault00;
    if (raw32 == MARCO_MCC_UNKNOWN_ZZ) return MarcoMccClassUnknownPlaceholderZZ;
    c0 = (uint8_t)((raw32 >> 8) & 0xffu);
    c1 = (uint8_t)(raw32 & 0xffu);
    if (c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z')
        return MarcoMccClassNonAlpha2OrOutOfRange;
    return MarcoRegIsOfficiallyAssignedAlpha2(raw32) ?
        MarcoMccClassOfficiallyAssignedIso3166Alpha2 :
        MarcoMccClassUnassignedOrReservedAlpha2;
}

/* Intel Linux v6.12 enum iwl_mcc_source (drivers/net/wireless/intel/iwlwifi/fw/api/nvm-reg.h:400-413).
 * Source 1 is MCC_SOURCE_ME (Intel Management Engine), NOT NVM/EEPROM; source 7 is DEFAULT;
 * source 9 is MCC_API (caller/host API override). */
typedef enum {
    MarcoMccSourceOldFw         = 0u,
    MarcoMccSourceMe            = 1u,
    MarcoMccSourceBios          = 2u,
    MarcoMccSource3gLteHost     = 3u,
    MarcoMccSource3gLteDevice   = 4u,
    MarcoMccSourceWifi          = 5u,
    MarcoMccSourceReserved      = 6u,
    MarcoMccSourceDefault       = 7u,
    MarcoMccSourceUninitialized = 8u,
    MarcoMccSourceMccApi        = 9u
} MarcoIntelMccSource;

static inline const char *MarcoRegFirmwareMccSourceName(uint32_t source)
{
    switch (source) {
    case MarcoMccSourceOldFw:         return "OLD_FW";
    case MarcoMccSourceMe:            return "ME";
    case MarcoMccSourceBios:          return "BIOS";
    case MarcoMccSource3gLteHost:     return "3G_LTE_HOST";
    case MarcoMccSource3gLteDevice:   return "3G_LTE_DEVICE";
    case MarcoMccSourceWifi:          return "WIFI";
    case MarcoMccSourceReserved:      return "RESERVED";
    case MarcoMccSourceDefault:       return "DEFAULT";
    case MarcoMccSourceUninitialized: return "UNINITIALIZED";
    case MarcoMccSourceMccApi:        return "MCC_API";
    default:                          return "UNKNOWN";
    }
}

static inline int MarcoRegIsTrustedBiosWrddMcc(uint32_t raw32)
{
    return MarcoRegIsOfficiallyAssignedAlpha2(raw32) && raw32 == MARCO_MCC_CHINA_CN;
}

/* Default-deny per-source firmware MCC trust allowlist:
 * - source 2 (MCC_SOURCE_BIOS): trusted ONLY for CN (0x434E) per Linux v6.12
 *   iwlwifi/fw/acpi.c (iwl_acpi_get_mcc) & fw/uefi.c (iwl_uefi_get_wrdd).
 * - source 1 (MCC_SOURCE_ME): DENY (Intel ME, NOT NVM/EEPROM; no per-board
 *   or firmware provenance establishing authority on this AX101 instance).
 * - source 7 (MCC_SOURCE_DEFAULT) & 9 (MCC_SOURCE_MCC_API): DENY (firmware
 *   default fallback and caller/host API overrides provide zero independent
 *   location corroboration even when numerically equal to BIOS CN).
 * - source 5 (MCC_SOURCE_WIFI): DENY (ambient passive beacons are corroborating only).
 * - source 0 (OLD_FW), 3 (3G_LTE_HOST), 4 (3G_LTE_DEVICE), 6 (RESERVED),
 *   8 (UNINITIALIZED), and >=10 (UNKNOWN): DENY by default. */
static inline int MarcoRegIsTrustedFirmwareMccSource(uint32_t source, uint32_t raw32)
{
    if (!MarcoRegIsOfficiallyAssignedAlpha2(raw32)) return 0;
    if (source == MarcoMccSourceBios) {
        return MarcoRegIsTrustedBiosWrddMcc(raw32);
    }
    return 0;
}

/* Decoupled printable 2-char ASCII display: preserves AP/EU/00/ZZ/CN/US/12
 * for audit visibility while NEVER printing a fake alpha-2 when upper 16 bits
 * are non-zero (e.g. 0x0001434E). */
static inline int MarcoRegFormatPrintableMccText(uint32_t raw32, char out[4])
{
    uint8_t c0, c1;
    if (!out) return 0;
    out[0] = out[1] = out[2] = out[3] = '\0';
    if (raw32 > 0xffffu) return 0;
    c0 = (uint8_t)((raw32 >> 8) & 0xffu);
    c1 = (uint8_t)(raw32 & 0xffu);
    if (c0 < 0x20u || c0 > 0x7eu || c1 < 0x20u || c1 > 0x7eu) return 0;
    out[0] = (char)c0;
    out[1] = (char)c1;
    out[2] = '\0';
    return 1;
}

typedef enum {
    MarcoTxPolicyVerifiedDomain = 0u,
    MarcoTxPolicyFirmwareLarCh6 = 1u,
    MarcoTxPolicyFirmwareLarAuto = 2u
} MarcoTxRegulatoryPolicy;

#ifndef MARCO_TX_REGULATORY_POLICY
#define MARCO_TX_REGULATORY_POLICY MarcoTxPolicyFirmwareLarAuto
#endif

/* Linux v6.12 iwlwifi trusts the firmware LAR channel map. Reject only unknown/uninitialized states. */
static inline int MarcoRegFirmwareLarCountryUsable(uint32_t source, uint32_t country)
{
    if (source == MarcoMccSourceUninitialized || source == MarcoMccSourceReserved || source >= 10u) return 0;
    if (country == MARCO_MCC_WORLD_00) return 1;
    return MarcoRegIsOfficiallyAssignedAlpha2(country); /* rejects ZZ, AP, EU, 0, high bits */
}

#undef MARCO_CC2

#endif

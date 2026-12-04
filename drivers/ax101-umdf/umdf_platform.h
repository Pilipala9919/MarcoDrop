/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_UMDF_PLATFORM_H
#define MARCODROP_UMDF_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "umdf_alive_boot.h"
#include "../ax101/regulatory_mcc_policy.h"

/* Clean-room platform regulatory/SAR verifier for Intel AX101/SoF BIOS & UEFI
 * tables, following upstream Linux v6.12 iwlwifi/fw/{acpi,uefi}.c and mvm/fw.c.
 *
 * Fail-closed contract:
 *  - Unknown table revisions, truncated payloads, empty/duplicate Wi-Fi domain
 *    subpackages, unreadable methods, unqueried/active _DSM functions, active
 *    SAR/PPAG/WTAS/SPLC/WPFC/ECKV/UATS/GeneralCfg constraints, or conflicting
 *    country sources NEVER return VerifiedClear and NEVER authorize TX.
 *  - Every candidate UEFI variable, ACPI method, and _DSM function records an
 *    explicit per-source diagnostic disposition (NotInvoked, Unreachable,
 *    Absent, AbsentWifiDomain, UnsupportedFormat, ValidClear, ValidRestricted,
 *    ValidMcc, EvalError) for offline and read-only auditing. */

enum {
    MarcoAcpiEvalInputSigV1 = 0x42696541u,         /* WDK ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1 ('BieA') */
    MarcoAcpiEvalInputComplexSigV1 = 0x43696541u,  /* WDK ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1 ('CieA') */
    MarcoAcpiEvalOutputSigV1 = 0x426f6541u,        /* WDK ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 ('BoeA') */
    MarcoAcpiIoctlEvalMethodV1 = 0x0032c004u,      /* WDK IOCTL_ACPI_EVAL_METHOD_V1 */
    MarcoAcpiWifiDomain = 0x07u,
    MarcoBiosMccChina = 0x434eu,
    MarcoAcpiArgInteger = 0x0u,
    MarcoAcpiArgBuffer = 0x2u,
    MarcoAcpiArgPackage = 0x3u,
    MarcoAcpiArgPackageEx = 0x4u,
    MarcoPlatformMaxQueries = 40u,
    MarcoAcpiDsmKnownMask = 0x1fffu /* Functions 0..12 per Intel Wifi.asl / Linux v6.12 */
};

#ifdef ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1
_Static_assert((uint32_t)MarcoAcpiEvalInputSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1,
    "MarcoAcpiEvalInputSigV1 must match WDK ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1");
#endif
#ifdef ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1
_Static_assert((uint32_t)MarcoAcpiEvalInputComplexSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1,
    "MarcoAcpiEvalInputComplexSigV1 must match WDK ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1");
#endif
#ifdef ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1
_Static_assert((uint32_t)MarcoAcpiEvalOutputSigV1 == (uint32_t)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1,
    "MarcoAcpiEvalOutputSigV1 must match WDK ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1");
#endif
#ifdef IOCTL_ACPI_EVAL_METHOD_V1
_Static_assert((uint32_t)MarcoAcpiIoctlEvalMethodV1 == (uint32_t)IOCTL_ACPI_EVAL_METHOD_V1,
    "MarcoAcpiIoctlEvalMethodV1 must match WDK IOCTL_ACPI_EVAL_METHOD_V1");
#endif

typedef enum {
    MarcoPlatMccSourceNone = 0,
    MarcoPlatMccSourceUefiWrdd = 1,
    MarcoPlatMccSourceAcpiWrdd = 2,
    MarcoPlatMccSourceConflict = 3,
    MarcoPlatMccSourceInvalid = 4,
    MarcoPlatMccSourceUntrusted = 5
} MarcoPlatformMccSource;

typedef enum {
    MarcoPlatSarUnknown = 0,
    MarcoPlatSarVerifiedClear = 1,
    MarcoPlatSarRestricted = 2,
    MarcoPlatSarError = 3
} MarcoPlatformSarState;

typedef enum {
    MarcoAcpiEvalAbsent = 0,
    MarcoAcpiEvalPresent = 1,
    MarcoAcpiEvalUnreadableInUmdf = 2,
    MarcoAcpiEvalError = 3
} MarcoAcpiEvalResult;

typedef enum {
    MarcoPlatDispNotInvoked = 0,
    MarcoPlatDispUnreachable = 1,
    MarcoPlatDispAbsent = 2,
    MarcoPlatDispAbsentWifiDomain = 3,
    MarcoPlatDispUnsupportedFormat = 4,
    MarcoPlatDispValidClear = 5,
    MarcoPlatDispValidRestricted = 6,
    MarcoPlatDispValidMcc = 7,
    MarcoPlatDispEvalError = 8,
    MarcoPlatDispValidUntrustedMcc = 9
} MarcoPlatformSourceDisposition;

enum {
    MarcoAcpiBitDsdtLeaf = 1u << 0,
    MarcoAcpiBitWrds = 1u << 1,
    MarcoAcpiBitEwrd = 1u << 2,
    MarcoAcpiBitWgds = 1u << 3,
    MarcoAcpiBitPpag = 1u << 4,
    MarcoAcpiBitWtas = 1u << 5,
    MarcoAcpiBitWpfc = 1u << 6,
    MarcoAcpiBitWrdd = 1u << 7,
    MarcoAcpiBitEckv = 1u << 8,
    MarcoAcpiBitDsm = 1u << 9,
    MarcoAcpiBitSplc = 1u << 10
};

typedef struct {
    char name[36];
    uint8_t invoked;
    uint8_t disposition;     /* MarcoPlatformSourceDisposition */
    uint8_t hasRevision;
    uint8_t hasWifiDomain;
    uint32_t revision;
    uint32_t elementOrByteCount;
    int32_t status;
} MarcoPlatformQueryRecord;

typedef struct {
    uint8_t step[6];
    uint8_t mccSource;        /* MarcoPlatformMccSource */
    uint8_t sarState;         /* MarcoPlatformSarState (combined UEFI + device-scoped ACPI) */
    uint8_t uefiSarState;     /* MarcoPlatformSarState */
    uint8_t acpiSarState;     /* MarcoPlatformSarState */
    uint8_t uefiHasWrdd;
    uint8_t acpiHasWrdd;
    uint8_t windowsGeoConflict;
    uint8_t reservedPad[3];
    int32_t emptyPnvmOemStatus;
    int32_t emptyPnvmBaseStatus;
    uint32_t reducedSkuCount;
    uint32_t reducedSkus[32][3];
    int32_t uefiPlatformStatus;
    uint16_t uefiBiosMcc;
    uint16_t acpiBiosMcc;
    uint16_t platformMcc;
    uint16_t windowsGeoHint;  /* diagnostic/display only; NEVER authorizes active TX */
    uint32_t uefiBiosMccRaw32;
    uint32_t acpiBiosMccRaw32;
    uint32_t platformMccRaw32;
    uint8_t  uefiMccCodeTableClass;
    uint8_t  acpiMccCodeTableClass;
    uint8_t  platformMccCodeTableClass;
    uint8_t  platformMccSourceTrusted;
    uint16_t biosCandidateDomain;       /* non-zero ONLY when BIOS WRDD source yields accepted candidate (CN); NOT device runtime effective domain */
    uint16_t effectiveRegulatoryDomain; /* device current effective domain: ALWAYS 0 in platform-only snapshot (pending runtime verification) */
    int32_t acpiPlatformStatus;
    uint32_t acpiPresentMask;
    uint32_t acpiOverrideMask;
    uint32_t dsmFunctionMask;
    uint32_t dsmEvaluatedMask;
    uint32_t queryCount;
    MarcoPlatformQueryRecord queries[MarcoPlatformMaxQueries];
} MarcoUmdfPlatformSnapshot;

static inline void MarcoPlatRecordQuery(MarcoUmdfPlatformSnapshot *plat,
    const char *name, uint8_t invoked, MarcoPlatformSourceDisposition disp,
    uint8_t hasRev, uint32_t rev, uint8_t hasDom, uint32_t count, int32_t status)
{
    MarcoPlatformQueryRecord *rec;
    size_t i = 0;
    if (!plat || !name || plat->queryCount >= MarcoPlatformMaxQueries) return;
    rec = &plat->queries[plat->queryCount++];
    memset(rec, 0, sizeof(*rec));
    while (i + 1u < sizeof(rec->name) && name[i] != '\0') {
        rec->name[i] = name[i];
        ++i;
    }
    rec->name[i] = '\0';
    rec->invoked = invoked;
    rec->disposition = (uint8_t)disp;
    rec->hasRevision = hasRev;
    rec->hasWifiDomain = hasDom;
    rec->revision = rev;
    rec->elementOrByteCount = count;
    rec->status = status;
}

static inline int MarcoIsLocatedAlpha2Mcc(uint32_t raw)
{
    return MarcoRegIsOfficiallyAssignedAlpha2(raw);
}

static inline void MarcoPlatClassifyBiosWrddMcc32(uint32_t raw32,
    uint16_t *biosMcc16, uint8_t *codeClassOut, uint8_t *trustedOut,
    MarcoPlatformSourceDisposition *dispOut)
{
    MarcoMccCodeTableClass cls = MarcoRegClassifyMcc(raw32);
    int trusted = MarcoRegIsTrustedBiosWrddMcc(raw32);
    if (biosMcc16) *biosMcc16 = (raw32 > 0xffffu) ? 0xffffu : (uint16_t)raw32;
    if (codeClassOut) *codeClassOut = (uint8_t)cls;
    if (trustedOut) *trustedOut = trusted ? 1u : 0u;
    if (dispOut) {
        if (cls == MarcoMccClassOfficiallyAssignedIso3166Alpha2 && trusted) {
            *dispOut = MarcoPlatDispValidMcc;
        } else if (cls == MarcoMccClassOfficiallyAssignedIso3166Alpha2) {
            *dispOut = MarcoPlatDispValidUntrustedMcc;
        } else {
            *dispOut = MarcoPlatDispUnsupportedFormat;
        }
    }
}

static inline uint16_t MarcoPlatLe16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t MarcoPlatLe32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t MarcoPlatLe64(const uint8_t *p)
{
    return (uint64_t)MarcoPlatLe32(p) | ((uint64_t)MarcoPlatLe32(p + 4) << 32);
}

/* Step through one ACPI_METHOD_ARGUMENT_V1 element inside a byte slice. */
static inline int MarcoAcpiNextV1Arg(const uint8_t *buf, size_t len, size_t *cursor,
    uint16_t *type, uint16_t *dataLen, const uint8_t **data)
{
    size_t pos, payloadSpan, step;
    if (!buf || !cursor || !type || !dataLen || !data) return 0;
    pos = *cursor;
    if (pos > len || len - pos < 8u) return 0;
    *type = MarcoPlatLe16(buf + pos);
    *dataLen = MarcoPlatLe16(buf + pos + 2u);
    payloadSpan = *dataLen < 4u ? 4u : (size_t)*dataLen;
    step = 4u + payloadSpan;
    if (step > len - pos) return 0;
    *data = buf + pos + 4u;
    *cursor = pos + step;
    return 1;
}

static inline int MarcoAcpiArgToU64(uint16_t type, uint16_t dataLen, const uint8_t *data, uint64_t *value)
{
    if (!data || !value || type != MarcoAcpiArgInteger) return 0;
    /* WDK ACPI_METHOD_ARGUMENT_V1 INTEGER carries a single ULONG (sizeof(ULONG) == 4).
     * Reject all non-canonical widths (0, 1, 2, 3, 8, etc.) so a truncated DataLength
     * cannot silently drop upper bytes of a non-zero ULONG (e.g. 256 -> 0). */
    if (dataLen != 4u) return 0;
    *value = (uint64_t)MarcoPlatLe32(data);
    return 1;
}

enum { MarcoAcpiMaxPackageDepth = 8u };

/* Depth-bounded recursive validator for WDK V1 ACPI_METHOD_ARGUMENT elements inside
 * non-Wi-Fi domain subpackages (including nested PACKAGE elements). Enforces exact
 * 4-byte ULONG width on every INTEGER and rejects truncated or over-nested payloads. */
static inline int MarcoAcpiValidateNestedV1Args(const uint8_t *buf, size_t len, unsigned depth)
{
    size_t pos = 0u;
    if ((!buf && len > 0u) || depth > MarcoAcpiMaxPackageDepth) return 0;
    while (pos < len) {
        uint16_t t, dlen;
        const uint8_t *data;
        if (!MarcoAcpiNextV1Arg(buf, len, &pos, &t, &dlen, &data)) return 0;
        if (t == MarcoAcpiArgInteger && dlen != 4u) return 0;
        if (t == MarcoAcpiArgPackage) {
            if (depth >= MarcoAcpiMaxPackageDepth) return 0;
            if (!MarcoAcpiValidateNestedV1Args(data, dlen, depth + 1u)) return 0;
        }
    }
    return pos == len;
}

/* Parse a WDK V1 ACPI_EVAL_OUTPUT_BUFFER ('BoeA' = 0x426F6541) returned for an
 * Intel Wifi.asl table method (Package { rev, Package { domain, field1, ... } }).
 * Strictly validates WDK signature, Length, top-level Count vs actual elements,
 * integer widths, and every element inside the Wi-Fi (0x07) subpackage. */
static inline int MarcoAcpiParseWifiPkgV1Ex(const uint8_t *outBuf, size_t outBytes,
    uint32_t *outRev, int *foundWifiDomain, uint64_t *fields, size_t maxFields,
    size_t *capturedCount, size_t *totalFieldCount)
{
    uint32_t sig, totalLen, topCount, seenTopArgs = 0u;
    const uint8_t *argsBuf;
    size_t argsLen, pos = 0, subPkgCount = 0u;
    int unwrapped = 0;
    uint16_t t0, len0;
    const uint8_t *d0;
    uint64_t rev64 = 0;

    if (!outBuf || !outRev || !foundWifiDomain || !fields || !capturedCount || !totalFieldCount) return 0;
    *outRev = 0;
    *foundWifiDomain = 0;
    *capturedCount = 0;
    *totalFieldCount = 0;
    if (outBytes < 20u) return 0;
    sig = MarcoPlatLe32(outBuf);
    totalLen = MarcoPlatLe32(outBuf + 4u);
    topCount = MarcoPlatLe32(outBuf + 8u);
    if (sig != MarcoAcpiEvalOutputSigV1 || totalLen < 20u || totalLen > outBytes || topCount == 0u) return 0;

    argsBuf = outBuf + 12u;
    argsLen = (size_t)totalLen - 12u;

    /* Unwrap optional single outer V1 package wrapper when Count==1 and Type==PACKAGE. */
    if (topCount == 1u) {
        size_t probe = 0;
        uint16_t wt, wlen;
        const uint8_t *wd;
        if (!MarcoAcpiNextV1Arg(argsBuf, argsLen, &probe, &wt, &wlen, &wd)) return 0;
        if (wt == MarcoAcpiArgPackage && wlen >= 8u && probe == argsLen) {
            argsBuf = wd;
            argsLen = wlen;
            unwrapped = 1;
        } else {
            return 0;
        }
    }

    if (!MarcoAcpiNextV1Arg(argsBuf, argsLen, &pos, &t0, &len0, &d0) ||
        !MarcoAcpiArgToU64(t0, len0, d0, &rev64) || rev64 > UINT32_MAX)
        return 0;
    *outRev = (uint32_t)rev64;
    ++seenTopArgs;

    while (pos < argsLen) {
        uint16_t pt, plen;
        const uint8_t *pdata;
        size_t subPos = 0;
        uint16_t dt, dlen;
        const uint8_t *ddata;
        uint64_t domain = 0;
        if (!MarcoAcpiNextV1Arg(argsBuf, argsLen, &pos, &pt, &plen, &pdata)) return 0;
        if (pt != MarcoAcpiArgPackage || plen < 8u) return 0;
        ++seenTopArgs;
        ++subPkgCount;
        if (!MarcoAcpiNextV1Arg(pdata, plen, &subPos, &dt, &dlen, &ddata) ||
            !MarcoAcpiArgToU64(dt, dlen, ddata, &domain)) return 0;
        if (domain != MarcoAcpiWifiDomain) {
            if (!MarcoAcpiValidateNestedV1Args(pdata + subPos, (size_t)plen - subPos, 1u)) return 0;
            continue;
        }
        if (*foundWifiDomain) return 0; /* ambiguous duplicate Wi-Fi domain subpackage */

        *foundWifiDomain = 1;
        *capturedCount = 0;
        *totalFieldCount = 0;
        while (subPos < plen) {
            uint16_t ft, flen;
            const uint8_t *fdata;
            uint64_t fval = 0;
            if (!MarcoAcpiNextV1Arg(pdata, plen, &subPos, &ft, &flen, &fdata)) return 0;
            if (!MarcoAcpiArgToU64(ft, flen, fdata, &fval)) return 0;
            if (*capturedCount < maxFields) {
                fields[(*capturedCount)++] = fval;
            }
            ++(*totalFieldCount);
        }
        if (subPos != plen) return 0;
    }
    if (pos != argsLen || subPkgCount == 0u) return 0;
    if (!unwrapped && seenTopArgs != topCount) return 0;
    return 1;
}

static inline int MarcoAcpiParseWifiPkgV1(const uint8_t *outBuf, size_t outBytes,
    uint32_t *outRev, int *foundWifiDomain, uint64_t *fields, size_t maxFields, size_t *fieldCount)
{
    size_t totalFields = 0;
    return MarcoAcpiParseWifiPkgV1Ex(outBuf, outBytes, outRev, foundWifiDomain,
        fields, maxFields, fieldCount, &totalFields);
}

typedef struct {
    uint16_t argType;       /* MarcoAcpiArgInteger or MarcoAcpiArgBuffer */
    size_t dataLen;         /* exact DataLength in bytes (> 0) */
    uint64_t low64;         /* little-endian value of bytes 0..min(dataLen,8)-1 */
    int hasUpper32NonZero;  /* 1 if any bit >= 32 (byte offset >= 4) is non-zero */
    int hasHighNonZero;     /* 1 if any byte at offset >= 8 is non-zero */
    int anyNonZero;         /* 1 if any byte across full DataLength is non-zero */
} MarcoAcpiDsmValue;

/* Parse a WDK V1 ACPI_EVAL_OUTPUT_BUFFER ('BoeA' = 0x426F6541) returned by _DSM.
 * Inspects EVERY byte across the entire DataLength so high bits (>= 64) or
 * trailing non-zero bytes (>= offset 8) are never silently truncated. */
static inline int MarcoAcpiParseDsmOutputV1(const uint8_t *outBuf, size_t outBytes,
    MarcoAcpiDsmValue *valOut)
{
    uint32_t sig, totalLen, count;
    size_t pos = 0, i;
    uint16_t t, dlen;
    const uint8_t *d;
    if (valOut) memset(valOut, 0, sizeof(*valOut));
    if (!outBuf || outBytes < 20u || !valOut) return 0;
    sig = MarcoPlatLe32(outBuf);
    totalLen = MarcoPlatLe32(outBuf + 4u);
    count = MarcoPlatLe32(outBuf + 8u);
    if (sig != MarcoAcpiEvalOutputSigV1 || totalLen < 20u || totalLen > outBytes || count != 1u) return 0;
    if (!MarcoAcpiNextV1Arg(outBuf + 12u, (size_t)totalLen - 12u, &pos, &t, &dlen, &d) ||
        pos != (size_t)totalLen - 12u) return 0;
    if (t == MarcoAcpiArgInteger) {
        uint64_t v = 0;
        if (!MarcoAcpiArgToU64(t, dlen, d, &v)) return 0;
        valOut->argType = MarcoAcpiArgInteger;
        valOut->dataLen = dlen;
        valOut->low64 = v;
        valOut->hasUpper32NonZero = (v > UINT32_MAX) ? 1 : 0;
        valOut->hasHighNonZero = 0;
        valOut->anyNonZero = (v != 0u) ? 1 : 0;
        return 1;
    }
    if (t == MarcoAcpiArgBuffer) {
        if (dlen == 0u) return 0;
        valOut->argType = MarcoAcpiArgBuffer;
        valOut->dataLen = dlen;
        for (i = 0; i < (size_t)dlen; ++i) {
            if (i < 8u) valOut->low64 |= ((uint64_t)d[i] << (i * 8u));
            if (d[i] != 0u) {
                valOut->anyNonZero = 1;
                if (i >= 4u) valOut->hasUpper32NonZero = 1;
                if (i >= 8u) valOut->hasHighNonZero = 1;
            }
        }
        return 1;
    }
    return 0;
}

static inline int MarcoAcpiParseDsmBufferOrIntV1(const uint8_t *outBuf, size_t outBytes,
    uint8_t *bytesOut, size_t maxOut, size_t *actualLen, uint64_t *intOut)
{
    MarcoAcpiDsmValue v;
    size_t i;
    if (!bytesOut || !actualLen || !intOut) return 0;
    *actualLen = 0;
    *intOut = 0;
    memset(bytesOut, 0, maxOut);
    if (!MarcoAcpiParseDsmOutputV1(outBuf, outBytes, &v)) return 0;
    *actualLen = v.dataLen;
    *intOut = v.low64;
    for (i = 0; i < 8u && i < maxOut && i < v.dataLen; ++i) {
        bytesOut[i] = (uint8_t)(v.low64 >> (i * 8u));
    }
    return 1;
}

/* Fail-closed evaluation of one Intel UEFI variable payload (Linux v6.12 fw/uefi.h).
 * Unknown revisions, truncated payloads, or unprogrammed constraints NEVER return
 * MARCO_STATUS_SUCCESS. */
static inline int32_t MarcoUefiCheckRegulatoryPayloadEx(const char *tag,
    const uint8_t *data, size_t len, int *wrdsEnabled, int *wrdsVerifiedDisabled,
    uint16_t *biosMcc, uint32_t *outRev, MarcoPlatformSourceDisposition *outDisp)
{
    uint32_t rev;
    if (outRev) *outRev = 0u;
    if (outDisp) *outDisp = MarcoPlatDispEvalError;
    if (!tag || !data || !wrdsEnabled || !wrdsVerifiedDisabled || !biosMcc || len == 0u)
        return MARCO_STATUS_INVALID_PARAMETER;
    rev = (uint32_t)data[0];
    if (outRev) *outRev = rev;

    if (!strcmp(tag, "WRDS")) {
        /* struct uefi_cnv_var_wrds (rev 2): u8 rev + u32 mode + u8 sar_profile[4][11] = 49 B */
        if (rev != 2u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 49u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            *wrdsEnabled = 1;
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        *wrdsVerifiedDisabled = 1;
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "EWRD")) {
        /* struct uefi_cnv_var_ewrd (rev 2): u8 rev + u32 mode + u32 num_profiles + 3*44 B = 141 B */
        if (rev != 2u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 141u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "WGDS")) {
        /* struct uefi_cnv_var_wgds (rev 3): u8 rev + u8 num_profiles (3..8) + num_profiles * 9 B */
        uint8_t numProfiles;
        if (rev != 3u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 29u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        numProfiles = data[1];
        if (numProfiles < 3u || numProfiles > 8u || len < (size_t)(2u + (size_t)numProfiles * 9u)) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (*wrdsEnabled || !*wrdsVerifiedDisabled) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "SGOM")) {
        /* struct uefi_cnv_var_sgom (rev 0): u8 rev + u8 offset_map[64] = 65 B */
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 65u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (*wrdsEnabled || !*wrdsVerifiedDisabled) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "PPAG")) {
        /* struct uefi_cnv_var_ppag (rev 1..4): u8 rev + u32 ppag_modes + 2*11 B (27 B, rev 4 >= 29 B) */
        size_t minLen;
        if (rev < 1u || rev > 4u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        minLen = (rev >= 4u) ? 29u : 27u;
        if (len < minLen) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "WTAS")) {
        /* struct uefi_cnv_var_wtas (rev 1..2): u8 rev + u32 tas_selection + u8 bl_size + u8 bl[16] = 22 B */
        if (rev < 1u || rev > 2u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 22u || data[5] > 16u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "WRDD")) {
        /* struct uefi_cnv_var_wrdd (rev 0): u8 rev + u32 mcc = 5 B */
        uint32_t mcc;
        if (rev != 0u) {
            *biosMcc = 0xffffu;
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 5u) {
            *biosMcc = 0xffffu;
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        mcc = MarcoPlatLe32(data + 1u);
        MarcoPlatClassifyBiosWrddMcc32(mcc, biosMcc, NULL, NULL, outDisp);
        return MARCO_STATUS_SUCCESS; /* mccSource resolves Valid / Untrusted / Invalid in MarcoCollectPlatformSnapshot */
    }
    if (!strcmp(tag, "SPLC")) {
        /* struct uefi_cnv_var_splc (rev 0): u8 rev + u32 default_pwr_limit + u32 time_window = 9 B */
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 9u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "ECKV")) {
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 5u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (MarcoPlatLe32(data + 1u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "DSM")) {
        /* struct uefi_cnv_var_general_cfg (rev 0 or 4): u8 rev + u32 functions[N] */
        size_t off;
        if (rev != 0u && rev != 4u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 5u || ((len - 1u) % 4u) != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        for (off = 1u; off + 4u <= len; off += 4u) {
            if (MarcoPlatLe32(data + off) != 0u) {
                if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
                return MARCO_STATUS_NOT_SUPPORTED;
            }
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(tag, "UATS")) {
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (len < 2u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        /* Standalone driver does not program UATS regulatory tables; fail-closed if present. */
        if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
        return MARCO_STATUS_NOT_SUPPORTED;
    }
    if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
    return MARCO_STATUS_NOT_SUPPORTED;
}

static inline int32_t MarcoUefiCheckRegulatoryPayload(const char *tag,
    const uint8_t *data, size_t len, int *wrdsEnabled, uint16_t *biosMcc)
{
    int wrdsVerifiedDisabled = (wrdsEnabled && *wrdsEnabled == 0) ? 1 : 0;
    return MarcoUefiCheckRegulatoryPayloadEx(tag, data, len, wrdsEnabled,
        &wrdsVerifiedDisabled, biosMcc, NULL, NULL);
}

/* Parse UefiCnvWlanReducedPower (struct pnvm_sku_package + iwl_ucode_tlv stream)
 * per Linux v6.12 fw/uefi.c iwl_uefi_reduce_power_parse. Enforces strict
 * consistency between declared n_skus (data[5]), parsed SKU_ID (type 64) records,
 * total_size header bounds, and every TLV in the body (including n_skus == 0). */
static inline int32_t MarcoUefiParseReducedPowerSkus(const uint8_t *data, size_t len,
    MarcoUmdfPlatformSnapshot *plat)
{
    size_t offset = 14u;
    uint32_t declaredSkus, totalSize, totalTlvs = 0u;
    if (!plat) return MARCO_STATUS_INVALID_PARAMETER;
    plat->reducedSkuCount = 0;
    if (!data || len < 14u) return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    if (data[0] > 1u) return MARCO_STATUS_NOT_SUPPORTED;
    totalSize = MarcoPlatLe32(data + 1u);
    if (totalSize != 0u && totalSize > len) return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    declaredSkus = (uint32_t)data[5];
    if (declaredSkus > 32u) return MARCO_STATUS_NOT_SUPPORTED;
    while (offset < len) {
        uint32_t tlvType, tlvLen;
        size_t padded;
        if (len - offset < 8u) {
            plat->reducedSkuCount = 0;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        tlvType = MarcoPlatLe32(data + offset);
        tlvLen = MarcoPlatLe32(data + offset + 4u);
        padded = ((size_t)tlvLen + 3u) & ~(size_t)3u;
        offset += 8u;
        if (tlvLen > len - offset || padded < (size_t)tlvLen || padded > len - offset) {
            plat->reducedSkuCount = 0;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        ++totalTlvs;
        if (tlvType == 64u) {
            if (tlvLen < 12u) {
                plat->reducedSkuCount = 0;
                return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
            }
            if (plat->reducedSkuCount >= 32u) {
                plat->reducedSkuCount = 0;
                return MARCO_STATUS_NOT_SUPPORTED;
            }
            plat->reducedSkus[plat->reducedSkuCount][0] = MarcoPlatLe32(data + offset);
            plat->reducedSkus[plat->reducedSkuCount][1] = MarcoPlatLe32(data + offset + 4u);
            plat->reducedSkus[plat->reducedSkuCount][2] = MarcoPlatLe32(data + offset + 8u);
            ++plat->reducedSkuCount;
        }
        offset += padded;
    }
    if (plat->reducedSkuCount != declaredSkus || (declaredSkus == 0u && totalTlvs != 0u)) {
        plat->reducedSkuCount = 0;
        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    }
    return MARCO_STATUS_SUCCESS;
}

static inline int MarcoUefiHasMatchingReducedPowerSku(const MarcoUmdfPlatformSnapshot *plat,
    const uint32_t sku[3])
{
    uint32_t i;
    if (!plat || !sku || (!sku[0] && !sku[1] && !sku[2])) return 0;
    for (i = 0; i < plat->reducedSkuCount && i < 32u; ++i) {
        if (plat->reducedSkus[i][0] == sku[0] &&
            plat->reducedSkus[i][1] == sku[1] &&
            plat->reducedSkus[i][2] == sku[2])
            return 1;
    }
    return 0;
}

/* Fail-closed evaluation of one Intel ACPI table output (Linux v6.12 fw/acpi.c).
 * Validates real revision numbers and exact per-revision Wi-Fi domain element
 * counts (matching Colorful BATTLE-AX B760M-GHA WIFI D5 _SB_.PC00.CNVW & Intel
 * Wifi.asl). Unknown revisions and truncated/empty Wi-Fi packages NEVER return
 * MARCO_STATUS_SUCCESS. */
static inline int32_t MarcoAcpiCheckTableOutputEx(const char *method,
    const uint8_t *outBuf, size_t outBytes, int *wrdsEnabled, int *wrdsVerifiedDisabled,
    uint16_t *biosMcc, uint32_t *outRev, int *outFoundDomain, size_t *outTotalFields,
    MarcoPlatformSourceDisposition *outDisp)
{
    uint32_t rev = 0;
    int foundDomain = 0;
    uint64_t fields[8] = { 0 };
    size_t captured = 0, totalFields = 0;

    if (outRev) *outRev = 0u;
    if (outFoundDomain) *outFoundDomain = 0;
    if (outTotalFields) *outTotalFields = 0u;
    if (outDisp) *outDisp = MarcoPlatDispEvalError;
    if (!method || !outBuf || !wrdsEnabled || !wrdsVerifiedDisabled || !biosMcc)
        return MARCO_STATUS_INVALID_PARAMETER;

    if (!MarcoAcpiParseWifiPkgV1Ex(outBuf, outBytes, &rev, &foundDomain, fields, 8u, &captured, &totalFields)) {
        if (outDisp) *outDisp = MarcoPlatDispEvalError;
        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    }
    if (outRev) *outRev = rev;
    if (outFoundDomain) *outFoundDomain = foundDomain;
    if (outTotalFields) *outTotalFields = totalFields;

    /* Validate method identity & table revision BEFORE treating a missing Wi-Fi
     * domain as benign AbsentWifiDomain, so an unknown future revision (e.g.
     * WRDD rev=42 with a non-Wi-Fi domain) fails closed as UnsupportedFormat. */
    {
        int revSupported = 0;
        if (!strcmp(method, "WRDS") || !strcmp(method, "EWRD")) revSupported = (rev <= 2u);
        else if (!strcmp(method, "WGDS") || !strcmp(method, "PPAG")) revSupported = (rev <= 3u);
        else if (!strcmp(method, "WTAS")) revSupported = (rev <= 1u);
        else if (!strcmp(method, "WRDD") || !strcmp(method, "SPLC") ||
                 !strcmp(method, "WPFC") || !strcmp(method, "ECKV")) revSupported = (rev == 0u);
        if (!revSupported) {
            if (!strcmp(method, "WRDD")) *biosMcc = 0xffffu;
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
    }

    if (!foundDomain) {
        if (outDisp) *outDisp = MarcoPlatDispAbsentWifiDomain;
        return MARCO_STATUS_SUCCESS;
    }
    if (totalFields == 0u || captured == 0u) {
        if (outDisp) *outDisp = MarcoPlatDispEvalError;
        return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    }

    if (!strcmp(method, "WRDS")) {
        size_t expected = (rev == 0u) ? 11u : (rev == 1u ? 23u : (rev == 2u ? 45u : 0u));
        if (expected == 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != expected) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            *wrdsEnabled = 1;
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        *wrdsVerifiedDisabled = 1;
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "EWRD")) {
        size_t expected = (rev == 0u) ? 32u : (rev == 1u ? 68u : (rev == 2u ? 134u : 0u));
        if (expected == 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != expected || captured < 2u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "WGDS")) {
        int layoutOk = 0;
        if (rev == 0u) layoutOk = (totalFields == 18u);
        else if (rev == 1u) layoutOk = (totalFields == 27u);
        else if (rev == 2u) layoutOk = (totalFields == 45u);
        else if (rev == 3u) {
            layoutOk = (totalFields >= 28u && totalFields <= 73u &&
                ((totalFields - 1u) % 9u) == 0u &&
                fields[0] >= 3u && fields[0] <= 8u &&
                totalFields >= (size_t)(1u + fields[0] * 9u));
        } else {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (!layoutOk) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (*wrdsEnabled || !*wrdsVerifiedDisabled) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "PPAG")) {
        int layoutOk = 0;
        if (rev == 0u) layoutOk = (totalFields == 11u);
        else if (rev == 1u || rev == 2u) layoutOk = (totalFields == 23u);
        else if (rev == 3u) layoutOk = (totalFields == 23u || totalFields == 25u);
        else {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (!layoutOk) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "WTAS")) {
        if (rev > 1u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (captured < 2u || fields[1] > 16u ||
            (totalFields != 18u && totalFields != (size_t)(2u + fields[1]))) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "WRDD")) {
        uint32_t raw32;
        if (rev != 0u) {
            *biosMcc = 0xffffu;
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != 1u) {
            *biosMcc = 0xffffu;
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        raw32 = (fields[0] > UINT32_MAX) ? UINT32_MAX : (uint32_t)fields[0];
        MarcoPlatClassifyBiosWrddMcc32(raw32, biosMcc, NULL, NULL, outDisp);
        return MARCO_STATUS_SUCCESS; /* mccSource resolves Valid / Untrusted / Invalid in MarcoCollectPlatformSnapshot */
    }
    if (!strcmp(method, "SPLC")) {
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != 2u || captured < 2u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "WPFC")) {
        size_t i;
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != 4u || captured < 4u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        for (i = 0; i < 4u; ++i) {
            if (fields[i] != 0u) {
                if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
                return MARCO_STATUS_NOT_SUPPORTED;
            }
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (!strcmp(method, "ECKV")) {
        if (rev != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (totalFields != 1u) {
            if (outDisp) *outDisp = MarcoPlatDispEvalError;
            return MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (fields[0] != 0u) {
            if (outDisp) *outDisp = MarcoPlatDispValidRestricted;
            return MARCO_STATUS_NOT_SUPPORTED;
        }
        if (outDisp) *outDisp = MarcoPlatDispValidClear;
        return MARCO_STATUS_SUCCESS;
    }
    if (outDisp) *outDisp = MarcoPlatDispUnsupportedFormat;
    return MARCO_STATUS_NOT_SUPPORTED;
}

static inline int32_t MarcoAcpiCheckTableOutput(const char *method,
    const uint8_t *outBuf, size_t outBytes, int *wrdsEnabled, uint16_t *biosMcc)
{
    int wrdsVerifiedDisabled = (wrdsEnabled && *wrdsEnabled == 0) ? 1 : 0;
    return MarcoAcpiCheckTableOutputEx(method, outBuf, outBytes, wrdsEnabled,
        &wrdsVerifiedDisabled, biosMcc, NULL, NULL, NULL, NULL);
}

typedef enum {
    MarcoUefiVarAbsent = 0,
    MarcoUefiVarPresent = 1,
    MarcoUefiVarBufferTooSmall = 2,
    MarcoUefiVarError = 3
} MarcoUefiVarResult;

/* Production platform-reading seam: real WDF/Win32 callbacks in umdf_radio_wdf.h
 * and offline test doubles in umdf_radio_runtime_checks.c both enter through
 * MarcoCollectPlatformSnapshot without bypassing any validation logic. */
typedef struct {
    MarcoUefiVarResult (*readUefiVar)(void *ctx, const char *varName,
        uint8_t *buf, size_t cap, size_t *outLen, int32_t *outError);
    int (*readWindowsGeo)(void *ctx, uint16_t *outGeoHint);
    int32_t (*verifyDeviceAcpiNode)(void *ctx, int *outFoundDsdtLeaf);
    MarcoAcpiEvalResult (*evalDeviceAcpiMethod)(void *ctx, const char *method,
        uint8_t *buf, size_t cap, size_t *outLen);
    MarcoAcpiEvalResult (*evalDeviceAcpiDsm)(void *ctx, uint32_t rev, uint32_t func,
        uint8_t *buf, size_t cap, size_t *outLen);
} MarcoUmdfPlatformProviderOps;

static inline void MarcoCollectPlatformSnapshot(void *ctx,
    const MarcoUmdfPlatformProviderOps *ops, uint8_t *scratch, size_t scratchCap,
    MarcoUmdfPlatformSnapshot *plat)
{
    static const struct { const char *varName; const char *tag; } uefiVars[] = {
        { "UefiCnvWlanWRDS", "WRDS" },
        { "UefiCnvWlanEWRD", "EWRD" },
        { "UefiCnvWlanWGDS", "WGDS" },
        { "UefiCnvWlanSarGeoOffsetMapping", "SGOM" },
        { "UefiCnvWlanPPAG", "PPAG" },
        { "UefiCnvWlanWTAS", "WTAS" },
        { "UefiCnvWlanWRDD", "WRDD" },
        { "UefiCnvWlanSPLC", "SPLC" },
        { "UefiCnvWlanECKV", "ECKV" },
        { "UefiCnvWlanGeneralCfg", "DSM" },
        { "CnvUefiWlanUATS", "UATS" }
    };
    static const struct { const char *method; uint32_t bit; } acpiMethods[] = {
        { "WRDS", MarcoAcpiBitWrds },
        { "EWRD", MarcoAcpiBitEwrd },
        { "WGDS", MarcoAcpiBitWgds },
        { "PPAG", MarcoAcpiBitPpag },
        { "WTAS", MarcoAcpiBitWtas },
        { "SPLC", MarcoAcpiBitSplc },
        { "WPFC", MarcoAcpiBitWpfc },
        { "WRDD", MarcoAcpiBitWrdd },
        { "ECKV", MarcoAcpiBitEckv }
    };
    size_t i, len = 0;
    int32_t errStatus = 0;
    int uefiWrdsEnabled = 0, uefiWrdsVerifiedDisabled = 0;
    int acpiWrdsEnabled = 0, acpiWrdsVerifiedDisabled = 0;
    int uefiAnyError = 0, uefiAnyRestricted = 0, uefiAnyUnsupported = 0;
    int foundDsdtLeaf = 0;

    if (!plat) return;
    memset(plat, 0, sizeof(*plat));
    if (!ops || !ops->readUefiVar || !ops->verifyDeviceAcpiNode || !ops->evalDeviceAcpiMethod ||
        !scratch || scratchCap < 4096u) {
        plat->emptyPnvmOemStatus = MARCO_STATUS_INVALID_PARAMETER;
        plat->emptyPnvmBaseStatus = MARCO_STATUS_INVALID_PARAMETER;
        plat->uefiPlatformStatus = MARCO_STATUS_INVALID_PARAMETER;
        plat->acpiPlatformStatus = MARCO_STATUS_INVALID_PARAMETER;
        plat->uefiSarState = MarcoPlatSarError;
        plat->acpiSarState = MarcoPlatSarError;
        plat->sarState = MarcoPlatSarError;
        return;
    }

    /* 1. Sample Intel UEFI CNVi variables with full per-variable audit records. */
    {
        MarcoUefiVarResult sr = ops->readUefiVar(ctx, "UefiCnvCommonSTEP", scratch, scratchCap, &len, &errStatus);
        if (sr == MarcoUefiVarPresent && len >= 6u && scratch[0] == 1u) {
            memcpy(plat->step, scratch, 6u);
            MarcoPlatRecordQuery(plat, "UEFI:UefiCnvCommonSTEP", 1u, MarcoPlatDispValidClear,
                1u, (uint32_t)scratch[0], 0u, (uint32_t)len, 0);
        } else if (sr == MarcoUefiVarAbsent) {
            MarcoPlatRecordQuery(plat, "UEFI:UefiCnvCommonSTEP", 1u, MarcoPlatDispAbsent, 0u, 0u, 0u, 0u, 0);
        } else if (sr == MarcoUefiVarPresent) {
            MarcoPlatRecordQuery(plat, "UEFI:UefiCnvCommonSTEP", 1u, MarcoPlatDispUnsupportedFormat,
                len > 0u ? 1u : 0u, len > 0u ? (uint32_t)scratch[0] : 0u, 0u, (uint32_t)len, MARCO_STATUS_NOT_SUPPORTED);
        } else {
            MarcoPlatRecordQuery(plat, "UEFI:UefiCnvCommonSTEP", 1u, MarcoPlatDispUnreachable,
                0u, 0u, 0u, 0u, errStatus < 0 ? errStatus : MARCO_STATUS_UNSUCCESSFUL);
        }
    }

    switch (ops->readUefiVar(ctx, "UefiCnvWlanOemSignedPnvm", scratch, scratchCap, &len, &errStatus)) {
    case MarcoUefiVarAbsent:
        plat->emptyPnvmOemStatus = 0;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanOemSignedPnvm", 1u, MarcoPlatDispAbsent, 0u, 0u, 0u, 0u, 0);
        break;
    case MarcoUefiVarPresent:
    case MarcoUefiVarBufferTooSmall:
        plat->emptyPnvmOemStatus = MARCO_STATUS_NOT_SUPPORTED;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = plat->emptyPnvmOemStatus;
        uefiAnyRestricted = 1;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanOemSignedPnvm", 1u, MarcoPlatDispValidRestricted,
            0u, 0u, 0u, (uint32_t)len, MARCO_STATUS_NOT_SUPPORTED);
        break;
    default:
        plat->emptyPnvmOemStatus = errStatus < 0 ? errStatus : MARCO_STATUS_UNSUCCESSFUL;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = plat->emptyPnvmOemStatus;
        uefiAnyError = 1;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanOemSignedPnvm", 1u, MarcoPlatDispUnreachable,
            0u, 0u, 0u, 0u, plat->emptyPnvmOemStatus);
        break;
    }

    switch (ops->readUefiVar(ctx, "UefiCnvWlanReducedPower", scratch, scratchCap, &len, &errStatus)) {
    case MarcoUefiVarAbsent:
        plat->emptyPnvmBaseStatus = 0;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanReducedPower", 1u, MarcoPlatDispAbsent, 0u, 0u, 0u, 0u, 0);
        break;
    case MarcoUefiVarPresent:
        plat->emptyPnvmBaseStatus = MarcoUefiParseReducedPowerSkus(scratch, len, plat);
        if (plat->emptyPnvmBaseStatus != 0) {
            if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = plat->emptyPnvmBaseStatus;
            if (plat->emptyPnvmBaseStatus == MARCO_STATUS_NOT_SUPPORTED) uefiAnyUnsupported = 1;
            else uefiAnyError = 1;
        }
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanReducedPower", 1u,
            plat->emptyPnvmBaseStatus == 0 ? MarcoPlatDispValidClear :
                (plat->emptyPnvmBaseStatus == MARCO_STATUS_NOT_SUPPORTED ? MarcoPlatDispUnsupportedFormat : MarcoPlatDispEvalError),
            len > 0u ? 1u : 0u, len > 0u ? (uint32_t)scratch[0] : 0u, 0u, (uint32_t)len, plat->emptyPnvmBaseStatus);
        break;
    case MarcoUefiVarBufferTooSmall:
        plat->emptyPnvmBaseStatus = MARCO_STATUS_NOT_SUPPORTED;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = plat->emptyPnvmBaseStatus;
        uefiAnyUnsupported = 1;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanReducedPower", 1u, MarcoPlatDispUnsupportedFormat,
            0u, 0u, 0u, 0u, MARCO_STATUS_NOT_SUPPORTED);
        break;
    default:
        plat->emptyPnvmBaseStatus = errStatus < 0 ? errStatus : MARCO_STATUS_UNSUCCESSFUL;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = plat->emptyPnvmBaseStatus;
        uefiAnyError = 1;
        MarcoPlatRecordQuery(plat, "UEFI:UefiCnvWlanReducedPower", 1u, MarcoPlatDispUnreachable,
            0u, 0u, 0u, 0u, plat->emptyPnvmBaseStatus);
        break;
    }

    for (i = 0; i < sizeof(uefiVars) / sizeof(uefiVars[0]); ++i) {
        uint16_t rawMcc = 0;
        uint32_t rev = 0;
        MarcoPlatformSourceDisposition disp = MarcoPlatDispEvalError;
        int32_t vstat;
        char qname[36] = "UEFI:";
        size_t qlen = 5u, k = 0u;
        MarcoUefiVarResult vr;

        while (qlen + 1u < sizeof(qname) && uefiVars[i].varName[k] != '\0')
            qname[qlen++] = uefiVars[i].varName[k++];
        qname[qlen] = '\0';

        vr = ops->readUefiVar(ctx, uefiVars[i].varName, scratch, scratchCap, &len, &errStatus);
        if (vr == MarcoUefiVarAbsent) {
            MarcoPlatRecordQuery(plat, qname, 1u, MarcoPlatDispAbsent, 0u, 0u, 0u, 0u, 0);
            continue;
        }
        if (vr != MarcoUefiVarPresent) {
            int32_t rstat = (vr == MarcoUefiVarBufferTooSmall) ?
                MARCO_STATUS_NOT_SUPPORTED : (errStatus < 0 ? errStatus : MARCO_STATUS_UNSUCCESSFUL);
            MarcoPlatRecordQuery(plat, qname, 1u,
                vr == MarcoUefiVarBufferTooSmall ? MarcoPlatDispUnsupportedFormat : MarcoPlatDispUnreachable,
                0u, 0u, 0u, 0u, rstat);
            if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = rstat;
            uefiAnyError = 1;
            continue;
        }
        vstat = MarcoUefiCheckRegulatoryPayloadEx(uefiVars[i].tag, scratch, len,
            &uefiWrdsEnabled, &uefiWrdsVerifiedDisabled, &rawMcc, &rev, &disp);
        MarcoPlatRecordQuery(plat, qname, 1u, disp, 1u, rev, 0u, (uint32_t)len, vstat);
        if (!strcmp(uefiVars[i].tag, "WRDD")) {
            uint32_t fullMcc = (vstat == 0 && len >= 5u) ? MarcoPlatLe32(scratch + 1u) : UINT32_MAX;
            plat->uefiHasWrdd = 1;
            plat->uefiBiosMcc = rawMcc;
            plat->uefiBiosMccRaw32 = fullMcc;
            plat->uefiMccCodeTableClass = (vstat == 0 && len >= 5u) ?
                (uint8_t)MarcoRegClassifyMcc(fullMcc) : (uint8_t)MarcoMccClassNonAlpha2OrOutOfRange;
        }
        if (vstat != 0) {
            if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = vstat;
            if (disp == MarcoPlatDispValidRestricted) uefiAnyRestricted = 1;
            else if (disp == MarcoPlatDispUnsupportedFormat) uefiAnyUnsupported = 1;
            else uefiAnyError = 1;
        }
    }
    if (uefiAnyRestricted) {
        plat->uefiSarState = MarcoPlatSarRestricted;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
    } else if (uefiAnyError) {
        plat->uefiSarState = MarcoPlatSarError;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
    } else if (uefiAnyUnsupported) {
        plat->uefiSarState = MarcoPlatSarUnknown;
        if (plat->uefiPlatformStatus == 0) plat->uefiPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
    } else {
        plat->uefiSarState = MarcoPlatSarVerifiedClear;
    }

    /* 2. Windows Geo is strictly diagnostic/display; NEVER sets platformMcc or mccSource! */
    if (ops->readWindowsGeo) {
        uint16_t geoHint = 0;
        if (ops->readWindowsGeo(ctx, &geoHint)) plat->windowsGeoHint = geoHint;
    }

    /* 3. Device-scoped ACPI verification: matching only the 4-byte leaf name in DSDT
     * without readable method outputs records MarcoPlatSarUnknown (passive-only). */
    errStatus = ops->verifyDeviceAcpiNode(ctx, &foundDsdtLeaf);
    if (errStatus != 0 || !foundDsdtLeaf) {
        plat->acpiPlatformStatus = errStatus != 0 ? errStatus : MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        plat->acpiSarState = MarcoPlatSarError;
        MarcoPlatRecordQuery(plat, "ACPI:NodeVerify", 1u, MarcoPlatDispEvalError,
            0u, 0u, 0u, 0u, plat->acpiPlatformStatus);
    } else {
        int anyUnreadable = 0, anyError = 0, anyRestricted = 0, anyUnsupported = 0;
        plat->acpiPresentMask |= MarcoAcpiBitDsdtLeaf;
        MarcoPlatRecordQuery(plat, "ACPI:NodeVerify", 1u, MarcoPlatDispValidClear, 0u, 0u, 0u, 1u, 0);

        for (i = 0; i < sizeof(acpiMethods) / sizeof(acpiMethods[0]); ++i) {
            uint16_t rawMcc = 0;
            uint32_t rev = 0;
            int foundDom = 0;
            size_t totalFields = 0;
            MarcoPlatformSourceDisposition disp = MarcoPlatDispEvalError;
            int32_t mstat;
            char qname[36] = "ACPI:";
            size_t qlen = 5u, k = 0u;
            MarcoAcpiEvalResult ar;

            while (qlen + 1u < sizeof(qname) && acpiMethods[i].method[k] != '\0')
                qname[qlen++] = acpiMethods[i].method[k++];
            qname[qlen] = '\0';

            ar = ops->evalDeviceAcpiMethod(ctx, acpiMethods[i].method, scratch, scratchCap, &len);
            if (ar == MarcoAcpiEvalAbsent) {
                MarcoPlatRecordQuery(plat, qname, 1u, MarcoPlatDispAbsent, 0u, 0u, 0u, 0u, 0);
                continue;
            }
            if (ar == MarcoAcpiEvalUnreadableInUmdf) {
                MarcoPlatRecordQuery(plat, qname, 1u, MarcoPlatDispUnreachable,
                    0u, 0u, 0u, 0u, MARCO_STATUS_NOT_SUPPORTED);
                anyUnreadable = 1;
                continue;
            }
            if (ar != MarcoAcpiEvalPresent) {
                MarcoPlatRecordQuery(plat, qname, 1u, MarcoPlatDispEvalError,
                    0u, 0u, 0u, 0u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                anyError = 1;
                continue;
            }
            plat->acpiPresentMask |= acpiMethods[i].bit;
            mstat = MarcoAcpiCheckTableOutputEx(acpiMethods[i].method, scratch, len,
                &acpiWrdsEnabled, &acpiWrdsVerifiedDisabled, &rawMcc,
                &rev, &foundDom, &totalFields, &disp);
            MarcoPlatRecordQuery(plat, qname, 1u, disp, 1u, rev, foundDom ? 1u : 0u, (uint32_t)totalFields, mstat);
            if (!strcmp(acpiMethods[i].method, "WRDD") && foundDom) {
                uint32_t acpiRev = 0u, fullMcc = UINT32_MAX;
                int fDom = 0;
                uint64_t wrddField[2] = { 0 };
                size_t capCnt = 0u, totCnt = 0u;
                if (mstat == 0 && MarcoAcpiParseWifiPkgV1Ex(scratch, len, &acpiRev, &fDom, wrddField, 2u, &capCnt, &totCnt) &&
                    fDom && totCnt == 1u && capCnt == 1u) {
                    fullMcc = (wrddField[0] > UINT32_MAX) ? UINT32_MAX : (uint32_t)wrddField[0];
                }
                plat->acpiHasWrdd = 1;
                plat->acpiBiosMcc = rawMcc;
                plat->acpiBiosMccRaw32 = fullMcc;
                plat->acpiMccCodeTableClass = (mstat == 0 && totCnt == 1u) ?
                    (uint8_t)MarcoRegClassifyMcc(fullMcc) : (uint8_t)MarcoMccClassNonAlpha2OrOutOfRange;
            }
            if (mstat == MARCO_STATUS_NOT_SUPPORTED) {
                plat->acpiOverrideMask |= acpiMethods[i].bit;
                if (disp == MarcoPlatDispUnsupportedFormat) anyUnsupported = 1;
                else anyRestricted = 1;
            } else if (mstat != 0) {
                anyError = 1;
            }
        }

        /* Evaluate Intel Wi-Fi _DSM ({f21202bf-8f78-4dc6-a5b3-1f738e285ade}):
         * Function 0 discovers supported functions across the FULL returned byte
         * range (including bits >= 64); EVERY advertised function bit 1..12 must be
         * queried and validated by type, full byte length, and value. Unknown high
         * bits or unexpected/non-zero tails fail closed (NEVER VerifiedClear). */
        {
            MarcoAcpiEvalResult dsmRes = ops->evalDeviceAcpiDsm ?
                ops->evalDeviceAcpiDsm(ctx, 0u, 0u, scratch, scratchCap, &len) :
                ops->evalDeviceAcpiMethod(ctx, "_DSM", scratch, scratchCap, &len);
            if (dsmRes == MarcoAcpiEvalPresent) {
                MarcoAcpiDsmValue dsmVal = { 0 };
                plat->acpiPresentMask |= MarcoAcpiBitDsm;
                /* ACPI 6.6 Section 9.1.1: _DSM Function 0 MUST return a non-empty Buffer
                 * bitfield (never an INTEGER); non-zero masks must have bit 0 set. */
                if (!MarcoAcpiParseDsmOutputV1(scratch, len, &dsmVal) ||
                    dsmVal.argType != MarcoAcpiArgBuffer ||
                    dsmVal.dataLen == 0u ||
                    (dsmVal.anyNonZero && (dsmVal.low64 & 1u) == 0u)) {
                    MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispEvalError,
                        1u, 0u, 0u, (uint32_t)(dsmVal.dataLen ? dsmVal.dataLen : len),
                        MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                    anyError = 1;
                } else {
                    uint32_t mask32 = (uint32_t)(dsmVal.low64 & 0xffffffffu);
                    plat->dsmFunctionMask = mask32;
                    plat->dsmEvaluatedMask |= 1u;
                    if (dsmVal.hasHighNonZero || dsmVal.hasUpper32NonZero ||
                        (dsmVal.low64 & ~(uint64_t)MarcoAcpiDsmKnownMask) != 0u) {
                        MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispUnsupportedFormat,
                            1u, 0u, 0u, (uint32_t)dsmVal.dataLen, MARCO_STATUS_NOT_SUPPORTED);
                        plat->acpiOverrideMask |= MarcoAcpiBitDsm;
                        anyUnsupported = 1;
                    } else {
                        uint32_t fn;
                        MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispValidClear,
                            1u, 0u, 0u, (uint32_t)dsmVal.dataLen, 0);
                        for (fn = 1u; fn <= 12u; ++fn) {
                            char dname[36];
                            if ((mask32 & (1u << fn)) == 0u) continue;
                            dname[0] = 'A'; dname[1] = 'C'; dname[2] = 'P'; dname[3] = 'I';
                            dname[4] = ':'; dname[5] = '_'; dname[6] = 'D'; dname[7] = 'S';
                            dname[8] = 'M'; dname[9] = '[';
                            if (fn >= 10u) {
                                dname[10] = '1';
                                dname[11] = (char)('0' + (fn - 10u));
                                dname[12] = ']';
                                dname[13] = '\0';
                            } else {
                                dname[10] = (char)('0' + fn);
                                dname[11] = ']';
                                dname[12] = '\0';
                            }
                            if (!ops->evalDeviceAcpiDsm) {
                                MarcoPlatRecordQuery(plat, dname, 0u, MarcoPlatDispUnreachable,
                                    1u, 0u, 0u, 0u, MARCO_STATUS_NOT_SUPPORTED);
                                anyUnreadable = 1;
                                continue;
                            }
                            {
                                MarcoAcpiEvalResult fnRes = ops->evalDeviceAcpiDsm(ctx, 0u, fn, scratch, scratchCap, &len);
                                if (fnRes == MarcoAcpiEvalUnreadableInUmdf) {
                                    MarcoPlatRecordQuery(plat, dname, 1u, MarcoPlatDispUnreachable,
                                        1u, 0u, 0u, 0u, MARCO_STATUS_NOT_SUPPORTED);
                                    anyUnreadable = 1;
                                } else if (fnRes != MarcoAcpiEvalPresent) {
                                    MarcoPlatRecordQuery(plat, dname, 1u, MarcoPlatDispEvalError,
                                        1u, 0u, 0u, 0u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                                    anyError = 1;
                                } else {
                                    MarcoAcpiDsmValue fnVal = { 0 };
                                    if (!MarcoAcpiParseDsmOutputV1(scratch, len, &fnVal)) {
                                        MarcoPlatRecordQuery(plat, dname, 1u, MarcoPlatDispEvalError,
                                            1u, 0u, 0u, (uint32_t)len, MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                                        anyError = 1;
                                    } else {
                                        plat->dsmEvaluatedMask |= (1u << fn);
                                        if (fnVal.argType == MarcoAcpiArgBuffer && fnVal.dataLen > 4u) {
                                            /* Intel scalar _DSM functions 1..12 are <= 32-bit; oversized
                                             * buffers (especially with non-zero tail bytes) stay unresolved. */
                                            MarcoPlatRecordQuery(plat, dname, 1u,
                                                fnVal.anyNonZero ? MarcoPlatDispValidRestricted : MarcoPlatDispUnsupportedFormat,
                                                1u, 0u, 0u, (uint32_t)fnVal.dataLen, MARCO_STATUS_NOT_SUPPORTED);
                                            plat->acpiOverrideMask |= MarcoAcpiBitDsm;
                                            if (fnVal.anyNonZero) anyRestricted = 1;
                                            else anyUnsupported = 1;
                                        } else if (fnVal.anyNonZero) {
                                            MarcoPlatRecordQuery(plat, dname, 1u, MarcoPlatDispValidRestricted,
                                                1u, 0u, 0u, (uint32_t)fnVal.dataLen, MARCO_STATUS_NOT_SUPPORTED);
                                            plat->acpiOverrideMask |= MarcoAcpiBitDsm;
                                            anyRestricted = 1;
                                        } else {
                                            MarcoPlatRecordQuery(plat, dname, 1u, MarcoPlatDispValidClear,
                                                1u, 0u, 0u, (uint32_t)fnVal.dataLen, 0);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (dsmRes == MarcoAcpiEvalUnreadableInUmdf) {
                MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispUnreachable,
                    1u, 0u, 0u, 0u, MARCO_STATUS_NOT_SUPPORTED);
                anyUnreadable = 1;
            } else if (dsmRes == MarcoAcpiEvalAbsent) {
                MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispAbsent, 1u, 0u, 0u, 0u, 0);
            } else {
                MarcoPlatRecordQuery(plat, "ACPI:_DSM[0]", 1u, MarcoPlatDispEvalError,
                    1u, 0u, 0u, 0u, MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
                anyError = 1;
            }
        }

        if (anyRestricted) {
            plat->acpiSarState = MarcoPlatSarRestricted;
            plat->acpiPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
        } else if (anyError) {
            plat->acpiSarState = MarcoPlatSarError;
            plat->acpiPlatformStatus = MARCO_STATUS_DEVICE_PROTOCOL_ERROR;
        } else if (anyUnsupported || anyUnreadable) {
            plat->acpiSarState = MarcoPlatSarUnknown;
            plat->acpiPlatformStatus = MARCO_STATUS_NOT_SUPPORTED;
        } else {
            plat->acpiSarState = MarcoPlatSarVerifiedClear;
            plat->acpiPlatformStatus = 0;
        }
    }

    /* 4. Combine SAR state and resolve country code + source without Windows Geo masquerade. */
    if (plat->uefiSarState == MarcoPlatSarRestricted || plat->acpiSarState == MarcoPlatSarRestricted) {
        plat->sarState = MarcoPlatSarRestricted;
    } else if (plat->uefiSarState == MarcoPlatSarError || plat->acpiSarState == MarcoPlatSarError) {
        plat->sarState = MarcoPlatSarError;
    } else if (plat->uefiSarState == MarcoPlatSarUnknown || plat->acpiSarState == MarcoPlatSarUnknown) {
        plat->sarState = MarcoPlatSarUnknown;
    } else {
        plat->sarState = MarcoPlatSarVerifiedClear;
    }

    if (plat->uefiHasWrdd && plat->acpiHasWrdd) {
        if (plat->uefiBiosMccRaw32 != plat->acpiBiosMccRaw32) {
            plat->mccSource = MarcoPlatMccSourceConflict;
            plat->platformMcc = plat->uefiBiosMcc;
            plat->platformMccRaw32 = plat->uefiBiosMccRaw32;
            plat->platformMccCodeTableClass = plat->uefiMccCodeTableClass;
            plat->platformMccSourceTrusted = 0u;
            plat->biosCandidateDomain = 0u;
            plat->effectiveRegulatoryDomain = 0u;
        } else {
            uint32_t raw32 = plat->uefiBiosMccRaw32;
            MarcoMccCodeTableClass cls = MarcoRegClassifyMcc(raw32);
            plat->platformMcc = plat->uefiBiosMcc;
            plat->platformMccRaw32 = raw32;
            plat->platformMccCodeTableClass = (uint8_t)cls;
            plat->effectiveRegulatoryDomain = 0u; /* Platform BIOS preset alone never establishes device runtime effective domain */
            if (MarcoRegIsTrustedBiosWrddMcc(raw32)) {
                plat->mccSource = MarcoPlatMccSourceUefiWrdd;
                plat->platformMccSourceTrusted = 1u;
                plat->biosCandidateDomain = (uint16_t)raw32;
            } else if (cls == MarcoMccClassOfficiallyAssignedIso3166Alpha2) {
                plat->mccSource = MarcoPlatMccSourceUntrusted;
                plat->platformMccSourceTrusted = 0u;
                plat->biosCandidateDomain = 0u;
            } else {
                plat->mccSource = MarcoPlatMccSourceInvalid;
                plat->platformMccSourceTrusted = 0u;
                plat->biosCandidateDomain = 0u;
            }
        }
    } else if (plat->uefiHasWrdd) {
        uint32_t raw32 = plat->uefiBiosMccRaw32;
        MarcoMccCodeTableClass cls = MarcoRegClassifyMcc(raw32);
        plat->platformMcc = plat->uefiBiosMcc;
        plat->platformMccRaw32 = raw32;
        plat->platformMccCodeTableClass = (uint8_t)cls;
        plat->effectiveRegulatoryDomain = 0u;
        if (MarcoRegIsTrustedBiosWrddMcc(raw32)) {
            plat->mccSource = MarcoPlatMccSourceUefiWrdd;
            plat->platformMccSourceTrusted = 1u;
            plat->biosCandidateDomain = (uint16_t)raw32;
        } else if (cls == MarcoMccClassOfficiallyAssignedIso3166Alpha2) {
            plat->mccSource = MarcoPlatMccSourceUntrusted;
            plat->platformMccSourceTrusted = 0u;
            plat->biosCandidateDomain = 0u;
        } else {
            plat->mccSource = MarcoPlatMccSourceInvalid;
            plat->platformMccSourceTrusted = 0u;
            plat->biosCandidateDomain = 0u;
        }
    } else if (plat->acpiHasWrdd) {
        uint32_t raw32 = plat->acpiBiosMccRaw32;
        MarcoMccCodeTableClass cls = MarcoRegClassifyMcc(raw32);
        plat->platformMcc = plat->acpiBiosMcc;
        plat->platformMccRaw32 = raw32;
        plat->platformMccCodeTableClass = (uint8_t)cls;
        plat->effectiveRegulatoryDomain = 0u;
        if (MarcoRegIsTrustedBiosWrddMcc(raw32)) {
            plat->mccSource = MarcoPlatMccSourceAcpiWrdd;
            plat->platformMccSourceTrusted = 1u;
            plat->biosCandidateDomain = (uint16_t)raw32;
        } else if (cls == MarcoMccClassOfficiallyAssignedIso3166Alpha2) {
            plat->mccSource = MarcoPlatMccSourceUntrusted;
            plat->platformMccSourceTrusted = 0u;
            plat->biosCandidateDomain = 0u;
        } else {
            plat->mccSource = MarcoPlatMccSourceInvalid;
            plat->platformMccSourceTrusted = 0u;
            plat->biosCandidateDomain = 0u;
        }
    } else {
        plat->platformMcc = 0;
        plat->platformMccRaw32 = 0u;
        plat->platformMccCodeTableClass = (uint8_t)MarcoMccClassAbsent;
        plat->platformMccSourceTrusted = 0u;
        plat->biosCandidateDomain = 0u;
        plat->effectiveRegulatoryDomain = 0u;
        plat->mccSource = MarcoPlatMccSourceNone;
    }

    if (plat->windowsGeoHint != 0u && plat->platformMcc != 0u &&
        (plat->platformMccRaw32 > 0xffffu || plat->windowsGeoHint != plat->platformMcc)) {
        plat->windowsGeoConflict = 1;
    }
}

#endif

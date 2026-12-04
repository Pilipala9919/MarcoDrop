/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCODROP_ACPI_A1_WRDD_CONTRACT_H
#define MARCODROP_ACPI_A1_WRDD_CONTRACT_H

/* Pure standalone Candidate A-1 (single-instance, single-method WRDD) ABI,
 * wire-record, WRDD decoder, and timeline/handback/fallback state machine.
 *
 * Isolation guarantee: includes ONLY standard C headers (<stddef.h>, <stdint.h>,
 * <string.h>). Has ZERO transitive dependency on umdf_alive_boot.h,
 * umdf_awe_alive.h, umdf_radio_runtime.h, umdf_platform.h, firmware_file.h,
 * profile.h, or any PCIe/MMIO/interrupt/DMA/radio/firmware header. */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MarcoA1AcpiInputSigV1        = 0x42696541u, /* WDK ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1 ('BieA') */
    MarcoA1AcpiInputComplexSigV1 = 0x43696541u, /* WDK ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1 ('CieA') */
    MarcoA1AcpiOutputSigV1       = 0x426f6541u, /* WDK ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 ('BoeA') */
    MarcoA1IoctlAcpiEvalMethodV1 = 0x0032c004u, /* WDK IOCTL_ACPI_EVAL_METHOD_V1 */

    MarcoA1ArgInteger            = 0x0u,
    MarcoA1ArgPackage            = 0x3u,
    MarcoA1WifiDomain            = 0x07u,
    MarcoA1MaxPackageDepth       = 8u,

    MarcoA1Magic                 = 0x3141444du, /* 'MDA1' little-endian */
    MarcoA1ContractVersion       = 2u,          /* v2: handle-bound identity query + target arrival-epoch binding */
    MarcoA1MethodWrdd            = 1u,          /* ONLY whitelisted method in A-1 */

    MarcoA1PolicyDefault         = 0u,
    MarcoA1PolicyAllowNullFile   = 1u,

    MarcoA1Timeout2s100ns        = 20000000u,   /* 2,000 ms in 100 ns FILETIME ticks */
    MarcoA1Session6s100ns        = 60000000u,   /* 6,000 ms in 100 ns FILETIME ticks */
    MarcoA1MaxRawBytes           = 16384u,

    /* CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x901, METHOD_BUFFERED=0, FILE_READ_ACCESS|FILE_WRITE_ACCESS=3) */
    MarcoA1IoctlEvalWrdd         = 0x0022E404u,
    /* CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x902, METHOD_BUFFERED=0, FILE_READ_ACCESS|FILE_WRITE_ACCESS=3)
     * Strictly read-only handle-identity query: NEVER evaluates ACPI / WRDD and NEVER sets ProbeExecuted. */
    MarcoA1IoctlQueryIdentity    = 0x0022E408u
};

#ifdef ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1
_Static_assert((uint32_t)MarcoA1AcpiInputSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1,
    "MarcoA1AcpiInputSigV1 must match WDK ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1");
#endif
#ifdef ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1
_Static_assert((uint32_t)MarcoA1AcpiInputComplexSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1,
    "MarcoA1AcpiInputComplexSigV1 must match WDK ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1");
#endif
#ifdef ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1
_Static_assert((uint32_t)MarcoA1AcpiOutputSigV1 == (uint32_t)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1,
    "MarcoA1AcpiOutputSigV1 must match WDK ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1");
#endif
#ifdef IOCTL_ACPI_EVAL_METHOD_V1
_Static_assert((uint32_t)MarcoA1IoctlAcpiEvalMethodV1 == (uint32_t)IOCTL_ACPI_EVAL_METHOD_V1,
    "MarcoA1IoctlAcpiEvalMethodV1 must match WDK IOCTL_ACPI_EVAL_METHOD_V1");
#endif

/* {7D31E0C4-54B7-43B8-9F1E-2C62B9A1A101} -- dedicated A-1 read-only WRDD probe interface */
#define MARCO_AX101_ACPI_A1_INTERFACE_GUID_INIT \
    { 0x7d31e0c4u, 0x54b7u, 0x43b8u, { 0x9fu, 0x1eu, 0x2cu, 0x62u, 0xb9u, 0xa1u, 0xa1u, 0x01u } }

typedef struct {
    uint32_t magic;                   /* MarcoA1Magic */
    uint32_t version;                 /* MarcoA1ContractVersion (2) */
    uint32_t responseBytes;           /* sizeof(MarcoA1IdentityResponse) == 160 */
    uint32_t policyMode;              /* 0 = Default, 1 = AllowNullAndUnknownFileObjects */
    uint32_t pnpEpoch;                /* Active monotonic PnP PrepareHardware epoch (>= 1) */
    uint8_t  targetHardwareIdVerified;/* 1 when exact AX101 HWID matched */
    uint8_t  pdoNameVerified;         /* 1 when non-empty \Device\... PDO name was confirmed */
    uint8_t  probeExecuted;           /* 0 prior to single-shot WRDD attempt, 1 once attempted */
    uint8_t  removed;                 /* 0 when active, 1 when removed */
    uint64_t deviceInstanceToken;     /* Unique non-zero token assigned in A1DeviceAdd */
    uint64_t arrivalEpochToken;       /* Unique non-zero token assigned on each A1PrepareHardware */
    uint64_t prepareHardwareUtc100ns; /* Precise UTC FILETIME recorded on active A1PrepareHardware */
    uint8_t  txAuthorized;            /* Constant 0 */
    uint8_t  firmwareLoaded;          /* Constant 0 */
    uint8_t  dmaExposed;              /* Constant 0 */
    uint8_t  reserved[13];            /* Constant 0 */
    char     pdoNameAscii[96];        /* ASCII copy of DevicePropertyPhysicalDeviceObjectName */
} MarcoA1IdentityResponse;

typedef struct {
    uint32_t magic;                   /* MarcoA1Magic */
    uint32_t version;                 /* MarcoA1ContractVersion (2) */
    uint32_t methodId;                /* MUST be MarcoA1MethodWrdd (1) */
    uint32_t seqNo;                   /* Caller-assigned monotonic sequence number (>= 1) */
    uint32_t expectedPnpEpoch;        /* MUST match active ctx->PnpEpoch (> 0) */
    uint32_t reserved;                /* MUST be 0 */
    uint64_t expectedDeviceToken;     /* MUST match active ctx->DeviceInstanceToken (> 0) */
    uint64_t expectedArrivalToken;    /* MUST match active ctx->ArrivalEpochToken (> 0) */
    char     expectedPdoNameAscii[96];/* MUST exact-match (case-insensitive) ctx->PdoNameAscii */
} MarcoA1WrddRequest;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t recordBytes;
    uint32_t policyMode;               /* 0 = Default, 1 = AllowNullAndUnknownFileObjects */
    uint32_t methodId;                 /* MarcoA1MethodWrdd */
    uint32_t seqNo;
    char     methodName[4];            /* {'W','R','D','D'} */
    uint32_t ioctlCode;                /* 0x0032C004 */
    uint32_t inputBytes;               /* 8 */
    uint32_t inputSignature;           /* 0x42696541 */
    uint32_t outputBufferCapacity;     /* MarcoA1MaxRawBytes (16384) */

    uint8_t  targetHardwareIdVerified; /* 1 when PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11 matched */
    uint8_t  requestFormatted;         /* 1 if WdfIoTargetFormatRequestForIoctl succeeded */
    uint8_t  requestSubmitted;         /* 1 if WdfRequestSend was invoked */
    uint8_t  requestDeadline2sReached; /* 1 if completion/observation crossed SendStart + 2000ms */
    uint8_t  cancelRequestedOrObserved;/* 1 if timeout/cancel was observed (0xC0000120 / 0xC00000B5) */
    uint8_t  actualCompletionObserved; /* 1 ONLY after WdfRequestSend returned */
    uint8_t  completionStatusValid;    /* 1 ONLY when actualCompletionObserved == 1 */
    uint8_t  txAuthorized;             /* Constant 0 */
    uint8_t  firmwareLoaded;           /* Constant 0 */
    uint8_t  dmaExposed;               /* Constant 0 */
    uint8_t  frameworkRejectedBeforeForward; /* 1 ONLY when WdfRequestSend returned FALSE */
    uint8_t  pdoNameVerified;          /* 1 ONLY when non-empty \Device\... PDO name was confirmed */

    int32_t  formatNtStatus;
    int32_t  completionNtStatus;       /* Verbatim WdfRequestGetStatus(req); valid iff completionStatusValid */
    uint32_t informationBytes;         /* Verbatim WdfRequestGetInformation(req) */
    uint32_t rawOutputLength;          /* Bytes stored in rawOutput (<= MarcoA1MaxRawBytes) */

    uint64_t sendStartUtc100ns;
    uint64_t requestDeadline2sUtc100ns;
    uint64_t cancelObservedUtc100ns;
    uint64_t actualCompletionUtc100ns;

    char     pdoNameAscii[96];         /* ASCII copy of DevicePropertyPhysicalDeviceObjectName */
    uint32_t pnpEpoch;                 /* Driver-verified active PnP PrepareHardware epoch */
    uint8_t  targetEpochVerified;      /* 1 ONLY when caller expected PDO + tokens + epoch matched before send */
    uint8_t  epochReserved[3];         /* Constant 0 */
    uint64_t deviceInstanceToken;      /* Driver-verified active WDFDEVICE instance token */
    uint64_t arrivalEpochToken;        /* Driver-verified active PrepareHardware arrival epoch token */
    uint8_t  rawOutput[MarcoA1MaxRawBytes];
} MarcoA1WrddProbeRecord;

_Static_assert(sizeof(MarcoA1IdentityResponse) == 160u, "MarcoA1IdentityResponse wire size must be 160 bytes");
_Static_assert(sizeof(MarcoA1WrddRequest) == 136u, "MarcoA1WrddRequest v2 wire size must be 136 bytes");
_Static_assert(sizeof(MarcoA1WrddProbeRecord) == 16608u, "MarcoA1WrddProbeRecord v2 wire size must be 16608 bytes");
_Static_assert(offsetof(MarcoA1WrddProbeRecord, pnpEpoch) == 200u, "pnpEpoch offset must be 200");
_Static_assert(offsetof(MarcoA1WrddProbeRecord, deviceInstanceToken) == 208u, "deviceInstanceToken offset must be 208");
_Static_assert(offsetof(MarcoA1WrddProbeRecord, arrivalEpochToken) == 216u, "arrivalEpochToken offset must be 216");
_Static_assert(offsetof(MarcoA1WrddProbeRecord, rawOutput) == 224u, "rawOutput offset must be 224");

#define MARCO_A1_ISO3166_1_ALPHA2_TABLE_ID   "ISO-3166-1:2020-OBP-249"
#define MARCO_A1_ISO3166_1_ALPHA2_COUNT      249u
#define MARCO_A1_BIOS_WRDD_SOURCE_POLICY_ID  "BiosWrddCnOnly_LinuxIwlwifiV6_12"

typedef enum {
    MarcoA1MccClassAbsent = 0,
    MarcoA1MccClassOfficiallyAssignedIso3166Alpha2 = 1,
    MarcoA1MccClassWorldDefault00 = 2,
    MarcoA1MccClassUnknownPlaceholderZZ = 3,
    MarcoA1MccClassUnassignedOrReservedAlpha2 = 4,
    MarcoA1MccClassNonAlpha2OrOutOfRange = 5
} MarcoA1MccCodeTableClass;

typedef enum {
    MarcoA1WrddInvalidEnvelope = 0,
    MarcoA1WrddUnknownRevision,
    MarcoA1WrddInvalidLayout,
    MarcoA1WrddUnlocatedOrInvalidMcc,
    MarcoA1WrddAbsentWifiDomain,
    MarcoA1WrddValidLocatedMcc,
    MarcoA1WrddUnassignedOrReservedMcc,
    MarcoA1WrddValidIso3166UntrustedSource
} MarcoA1WrddDecodeDisposition;

typedef struct {
    uint8_t  envelopeValid;                  /* 1 if WDK V1 'BoeA' framing & 4-byte ULONG integers are valid */
    uint8_t  wrddStructureValid;             /* 1 if rev==0 valid WRDD V1 layout (absent Wi-Fi domain or 1 ULONG MCC) */
    uint8_t  wrddSemanticValid;              /* 1 ONLY when biosCandidateAccepted == 1 (valid BIOS WRDD CN candidate) */
    uint8_t  foundWifiDomain;
    uint8_t  disposition;                    /* MarcoA1WrddDecodeDisposition */
    uint8_t  codeTableClass;                 /* MarcoA1MccCodeTableClass */
    uint8_t  sourceTrusted;                  /* 1 ONLY when BIOS WRDD source policy accepts rawMccU32 ('CN') */
    uint8_t  biosCandidateAccepted;          /* 1 ONLY when wrddStructureValid && foundWifiDomain && official ISO-3166-1 && sourceTrusted */
    uint8_t  singleRegulatoryDomainResolved; /* ALWAYS 0 for single-source BIOS WRDD read-only probe (device runtime effective domain pending) */
    uint8_t  canAuthorizeTx;                 /* Constant 0 in read-only A-1 probe */
    uint8_t  reservedFlags[2];
    uint32_t revision;
    uint32_t subPackageCount;
    uint32_t wifiFieldCount;
    uint32_t rawMccU32;                      /* Verbatim 32-bit ULONG from ACPI (never loses high 16 bits) */
    uint16_t mcc;                            /* rawMccU32 <= 0xFFFF ? (uint16_t)rawMccU32 : 0xFFFF */
    uint16_t reserved;
    char     rawMccText[4];                  /* Printable 2-char ASCII when rawMccU32 <= 0xFFFF (e.g. "AP","EU","00","ZZ","CN","US"), else "" */
    char     biosCandidateDomain[4];         /* Non-empty ("CN") ONLY when biosCandidateAccepted == 1; distinct from device runtime effective domain */
    char     effectiveRegulatoryDomain[4];   /* ALWAYS "" in single-source BIOS WRDD probe (device current effective domain pending runtime verification) */
    int32_t  statusCode;                     /* 0, 0xC00000BB (unsupported/untrusted/unresolved), or 0xC0000186 (protocol error) */
} MarcoA1WrddDecodeResult;

static inline uint16_t MarcoA1Le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t MarcoA1Le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

#define MARCO_A1_CC2(a, b) ((uint16_t)(((uint16_t)(unsigned char)(a) << 8) | (uint16_t)(unsigned char)(b)))

/* Self-contained pinned ISO 3166-1:2020 officially assigned alpha-2 table
 * (249 codes, exact mirror of drivers/ax101/regulatory_mcc_policy.h to preserve
 * A-1's strict single-header static zero-TX isolation invariant). */
static inline int MarcoA1IsOfficiallyAssignedAlpha2(uint32_t raw32)
{
    static const uint16_t kIso3166Alpha2[MARCO_A1_ISO3166_1_ALPHA2_COUNT] = {
        MARCO_A1_CC2('A','D'), MARCO_A1_CC2('A','E'), MARCO_A1_CC2('A','F'), MARCO_A1_CC2('A','G'),
        MARCO_A1_CC2('A','I'), MARCO_A1_CC2('A','L'), MARCO_A1_CC2('A','M'), MARCO_A1_CC2('A','O'),
        MARCO_A1_CC2('A','Q'), MARCO_A1_CC2('A','R'), MARCO_A1_CC2('A','S'), MARCO_A1_CC2('A','T'),
        MARCO_A1_CC2('A','U'), MARCO_A1_CC2('A','W'), MARCO_A1_CC2('A','X'), MARCO_A1_CC2('A','Z'),
        MARCO_A1_CC2('B','A'), MARCO_A1_CC2('B','B'), MARCO_A1_CC2('B','D'), MARCO_A1_CC2('B','E'),
        MARCO_A1_CC2('B','F'), MARCO_A1_CC2('B','G'), MARCO_A1_CC2('B','H'), MARCO_A1_CC2('B','I'),
        MARCO_A1_CC2('B','J'), MARCO_A1_CC2('B','L'), MARCO_A1_CC2('B','M'), MARCO_A1_CC2('B','N'),
        MARCO_A1_CC2('B','O'), MARCO_A1_CC2('B','Q'), MARCO_A1_CC2('B','R'), MARCO_A1_CC2('B','S'),
        MARCO_A1_CC2('B','T'), MARCO_A1_CC2('B','V'), MARCO_A1_CC2('B','W'), MARCO_A1_CC2('B','Y'),
        MARCO_A1_CC2('B','Z'),
        MARCO_A1_CC2('C','A'), MARCO_A1_CC2('C','C'), MARCO_A1_CC2('C','D'), MARCO_A1_CC2('C','F'),
        MARCO_A1_CC2('C','G'), MARCO_A1_CC2('C','H'), MARCO_A1_CC2('C','I'), MARCO_A1_CC2('C','K'),
        MARCO_A1_CC2('C','L'), MARCO_A1_CC2('C','M'), MARCO_A1_CC2('C','N'), MARCO_A1_CC2('C','O'),
        MARCO_A1_CC2('C','R'), MARCO_A1_CC2('C','U'), MARCO_A1_CC2('C','V'), MARCO_A1_CC2('C','W'),
        MARCO_A1_CC2('C','X'), MARCO_A1_CC2('C','Y'), MARCO_A1_CC2('C','Z'),
        MARCO_A1_CC2('D','E'), MARCO_A1_CC2('D','J'), MARCO_A1_CC2('D','K'), MARCO_A1_CC2('D','M'),
        MARCO_A1_CC2('D','O'), MARCO_A1_CC2('D','Z'),
        MARCO_A1_CC2('E','C'), MARCO_A1_CC2('E','E'), MARCO_A1_CC2('E','G'), MARCO_A1_CC2('E','H'),
        MARCO_A1_CC2('E','R'), MARCO_A1_CC2('E','S'), MARCO_A1_CC2('E','T'),
        MARCO_A1_CC2('F','I'), MARCO_A1_CC2('F','J'), MARCO_A1_CC2('F','K'), MARCO_A1_CC2('F','M'),
        MARCO_A1_CC2('F','O'), MARCO_A1_CC2('F','R'),
        MARCO_A1_CC2('G','A'), MARCO_A1_CC2('G','B'), MARCO_A1_CC2('G','D'), MARCO_A1_CC2('G','E'),
        MARCO_A1_CC2('G','F'), MARCO_A1_CC2('G','G'), MARCO_A1_CC2('G','H'), MARCO_A1_CC2('G','I'),
        MARCO_A1_CC2('G','L'), MARCO_A1_CC2('G','M'), MARCO_A1_CC2('G','N'), MARCO_A1_CC2('G','P'),
        MARCO_A1_CC2('G','Q'), MARCO_A1_CC2('G','R'), MARCO_A1_CC2('G','S'), MARCO_A1_CC2('G','T'),
        MARCO_A1_CC2('G','U'), MARCO_A1_CC2('G','W'), MARCO_A1_CC2('G','Y'),
        MARCO_A1_CC2('H','K'), MARCO_A1_CC2('H','M'), MARCO_A1_CC2('H','N'), MARCO_A1_CC2('H','R'),
        MARCO_A1_CC2('H','T'), MARCO_A1_CC2('H','U'),
        MARCO_A1_CC2('I','D'), MARCO_A1_CC2('I','E'), MARCO_A1_CC2('I','L'), MARCO_A1_CC2('I','M'),
        MARCO_A1_CC2('I','N'), MARCO_A1_CC2('I','O'), MARCO_A1_CC2('I','Q'), MARCO_A1_CC2('I','R'),
        MARCO_A1_CC2('I','S'), MARCO_A1_CC2('I','T'),
        MARCO_A1_CC2('J','E'), MARCO_A1_CC2('J','M'), MARCO_A1_CC2('J','O'), MARCO_A1_CC2('J','P'),
        MARCO_A1_CC2('K','E'), MARCO_A1_CC2('K','G'), MARCO_A1_CC2('K','H'), MARCO_A1_CC2('K','I'),
        MARCO_A1_CC2('K','M'), MARCO_A1_CC2('K','N'), MARCO_A1_CC2('K','P'), MARCO_A1_CC2('K','R'),
        MARCO_A1_CC2('K','W'), MARCO_A1_CC2('K','Y'), MARCO_A1_CC2('K','Z'),
        MARCO_A1_CC2('L','A'), MARCO_A1_CC2('L','B'), MARCO_A1_CC2('L','C'), MARCO_A1_CC2('L','I'),
        MARCO_A1_CC2('L','K'), MARCO_A1_CC2('L','R'), MARCO_A1_CC2('L','S'), MARCO_A1_CC2('L','T'),
        MARCO_A1_CC2('L','U'), MARCO_A1_CC2('L','V'), MARCO_A1_CC2('L','Y'),
        MARCO_A1_CC2('M','A'), MARCO_A1_CC2('M','C'), MARCO_A1_CC2('M','D'), MARCO_A1_CC2('M','E'),
        MARCO_A1_CC2('M','F'), MARCO_A1_CC2('M','G'), MARCO_A1_CC2('M','H'), MARCO_A1_CC2('M','K'),
        MARCO_A1_CC2('M','L'), MARCO_A1_CC2('M','M'), MARCO_A1_CC2('M','N'), MARCO_A1_CC2('M','O'),
        MARCO_A1_CC2('M','P'), MARCO_A1_CC2('M','Q'), MARCO_A1_CC2('M','R'), MARCO_A1_CC2('M','S'),
        MARCO_A1_CC2('M','T'), MARCO_A1_CC2('M','U'), MARCO_A1_CC2('M','V'), MARCO_A1_CC2('M','W'),
        MARCO_A1_CC2('M','X'), MARCO_A1_CC2('M','Y'), MARCO_A1_CC2('M','Z'),
        MARCO_A1_CC2('N','A'), MARCO_A1_CC2('N','C'), MARCO_A1_CC2('N','E'), MARCO_A1_CC2('N','F'),
        MARCO_A1_CC2('N','G'), MARCO_A1_CC2('N','I'), MARCO_A1_CC2('N','L'), MARCO_A1_CC2('N','O'),
        MARCO_A1_CC2('N','P'), MARCO_A1_CC2('N','R'), MARCO_A1_CC2('N','U'), MARCO_A1_CC2('N','Z'),
        MARCO_A1_CC2('O','M'),
        MARCO_A1_CC2('P','A'), MARCO_A1_CC2('P','E'), MARCO_A1_CC2('P','F'), MARCO_A1_CC2('P','G'),
        MARCO_A1_CC2('P','H'), MARCO_A1_CC2('P','K'), MARCO_A1_CC2('P','L'), MARCO_A1_CC2('P','M'),
        MARCO_A1_CC2('P','N'), MARCO_A1_CC2('P','R'), MARCO_A1_CC2('P','S'), MARCO_A1_CC2('P','T'),
        MARCO_A1_CC2('P','W'), MARCO_A1_CC2('P','Y'),
        MARCO_A1_CC2('Q','A'),
        MARCO_A1_CC2('R','E'), MARCO_A1_CC2('R','O'), MARCO_A1_CC2('R','S'), MARCO_A1_CC2('R','U'),
        MARCO_A1_CC2('R','W'),
        MARCO_A1_CC2('S','A'), MARCO_A1_CC2('S','B'), MARCO_A1_CC2('S','C'), MARCO_A1_CC2('S','D'),
        MARCO_A1_CC2('S','E'), MARCO_A1_CC2('S','G'), MARCO_A1_CC2('S','H'), MARCO_A1_CC2('S','I'),
        MARCO_A1_CC2('S','J'), MARCO_A1_CC2('S','K'), MARCO_A1_CC2('S','L'), MARCO_A1_CC2('S','M'),
        MARCO_A1_CC2('S','N'), MARCO_A1_CC2('S','O'), MARCO_A1_CC2('S','R'), MARCO_A1_CC2('S','S'),
        MARCO_A1_CC2('S','T'), MARCO_A1_CC2('S','V'), MARCO_A1_CC2('S','X'), MARCO_A1_CC2('S','Y'),
        MARCO_A1_CC2('S','Z'),
        MARCO_A1_CC2('T','C'), MARCO_A1_CC2('T','D'), MARCO_A1_CC2('T','F'), MARCO_A1_CC2('T','G'),
        MARCO_A1_CC2('T','H'), MARCO_A1_CC2('T','J'), MARCO_A1_CC2('T','K'), MARCO_A1_CC2('T','L'),
        MARCO_A1_CC2('T','M'), MARCO_A1_CC2('T','N'), MARCO_A1_CC2('T','O'), MARCO_A1_CC2('T','R'),
        MARCO_A1_CC2('T','T'), MARCO_A1_CC2('T','V'), MARCO_A1_CC2('T','W'), MARCO_A1_CC2('T','Z'),
        MARCO_A1_CC2('U','A'), MARCO_A1_CC2('U','G'), MARCO_A1_CC2('U','M'), MARCO_A1_CC2('U','S'),
        MARCO_A1_CC2('U','Y'), MARCO_A1_CC2('U','Z'),
        MARCO_A1_CC2('V','A'), MARCO_A1_CC2('V','C'), MARCO_A1_CC2('V','E'), MARCO_A1_CC2('V','G'),
        MARCO_A1_CC2('V','I'), MARCO_A1_CC2('V','N'), MARCO_A1_CC2('V','U'),
        MARCO_A1_CC2('W','F'), MARCO_A1_CC2('W','S'),
        MARCO_A1_CC2('Y','E'), MARCO_A1_CC2('Y','T'),
        MARCO_A1_CC2('Z','A'), MARCO_A1_CC2('Z','M'), MARCO_A1_CC2('Z','W')
    };
    size_t lo = 0u, hi = MARCO_A1_ISO3166_1_ALPHA2_COUNT;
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

#undef MARCO_A1_CC2

static inline MarcoA1MccCodeTableClass MarcoA1ClassifyMcc(uint32_t raw32)
{
    uint8_t c0, c1;
    if (raw32 > 0xffffu) return MarcoA1MccClassNonAlpha2OrOutOfRange;
    if (raw32 == 0x3030u) return MarcoA1MccClassWorldDefault00;
    if (raw32 == 0x5a5au) return MarcoA1MccClassUnknownPlaceholderZZ;
    c0 = (uint8_t)((raw32 >> 8) & 0xffu);
    c1 = (uint8_t)(raw32 & 0xffu);
    if (c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z')
        return MarcoA1MccClassNonAlpha2OrOutOfRange;
    return MarcoA1IsOfficiallyAssignedAlpha2(raw32) ?
        MarcoA1MccClassOfficiallyAssignedIso3166Alpha2 :
        MarcoA1MccClassUnassignedOrReservedAlpha2;
}

static inline int MarcoA1IsTrustedBiosWrddMcc(uint32_t raw32)
{
    return MarcoA1IsOfficiallyAssignedAlpha2(raw32) && raw32 == 0x434eu;
}

static inline int MarcoA1IsLocatedAlpha2Mcc(uint32_t raw)
{
    return MarcoA1IsOfficiallyAssignedAlpha2(raw);
}

static inline int MarcoA1FormatPrintableMccText(uint32_t raw32, char out[4])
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

static inline int MarcoA1NextV1Arg(const uint8_t *buf, size_t len, size_t *cursor,
    uint16_t *type, uint16_t *dataLen, const uint8_t **data)
{
    size_t pos, span, step;
    if (!buf || !cursor || !type || !dataLen || !data) return 0;
    pos = *cursor;
    if (pos > len || len - pos < 8u) return 0;
    *type = MarcoA1Le16(buf + pos);
    *dataLen = MarcoA1Le16(buf + pos + 2u);
    span = *dataLen < 4u ? 4u : (size_t)*dataLen;
    step = 4u + span;
    if (step > len - pos) return 0;
    *data = buf + pos + 4u;
    *cursor = pos + step;
    return 1;
}

/* Strictly enforces WDK ACPI_METHOD_ARGUMENT_V1 INTEGER == ULONG (4 bytes). */
static inline int MarcoA1ReadV1Ulong(uint16_t type, uint16_t dataLen, const uint8_t *data, uint32_t *val)
{
    if (!data || !val || type != MarcoA1ArgInteger || dataLen != 4u) return 0;
    *val = MarcoA1Le32(data);
    return 1;
}

/* Depth-bounded recursive validator for nested V1 elements inside non-Wi-Fi
 * subpackages, mirroring Production C (umdf_platform.h) and PowerShell decoders. */
static inline int MarcoA1ValidateNestedV1Args(const uint8_t *buf, size_t len, unsigned depth)
{
    size_t pos = 0u;
    if ((!buf && len > 0u) || depth > MarcoA1MaxPackageDepth) return 0;
    while (pos < len) {
        uint16_t t, dlen;
        const uint8_t *data;
        if (!MarcoA1NextV1Arg(buf, len, &pos, &t, &dlen, &data)) return 0;
        if (t == MarcoA1ArgInteger && dlen != 4u) return 0;
        if (t == MarcoA1ArgPackage) {
            if (depth >= MarcoA1MaxPackageDepth) return 0;
            if (!MarcoA1ValidateNestedV1Args(data, dlen, depth + 1u)) return 0;
        }
    }
    return pos == len;
}

/* Pure offline decoder separating transport WDK envelope validity from WRDD semantics.
 * Checks revision == 0 BEFORE accepting a missing Wi-Fi domain so unknown revisions
 * (e.g. rev=42 with a non-Wi-Fi domain) NEVER return wrddSemanticValid == 1. */
static inline void MarcoA1DecodeWrddOutputV1(const uint8_t *raw, size_t rawLen,
    MarcoA1WrddDecodeResult *out)
{
    uint32_t sig, totalLen, topCount, seenTop = 0u, rev = 0u, subCount = 0u;
    const uint8_t *argsBuf;
    size_t argsLen, pos = 0u;
    int unwrapped = 0, foundWifi = 0;
    uint32_t wifiFields = 0u, firstField = 0u;
    uint16_t t0, l0;
    const uint8_t *d0;

    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->disposition = (uint8_t)MarcoA1WrddInvalidEnvelope;
    out->statusCode = (int32_t)0xC0000186u; /* STATUS_DEVICE_PROTOCOL_ERROR */

    if (!raw || rawLen < 20u) return;
    sig = MarcoA1Le32(raw);
    totalLen = MarcoA1Le32(raw + 4u);
    topCount = MarcoA1Le32(raw + 8u);
    if (sig != MarcoA1AcpiOutputSigV1 || totalLen < 20u || totalLen > rawLen || topCount == 0u) return;

    argsBuf = raw + 12u;
    argsLen = (size_t)totalLen - 12u;
    if (topCount == 1u) {
        size_t probe = 0u;
        uint16_t wt, wl;
        const uint8_t *wd;
        if (!MarcoA1NextV1Arg(argsBuf, argsLen, &probe, &wt, &wl, &wd)) return;
        if (wt != MarcoA1ArgPackage || wl < 8u || probe != argsLen) return;
        argsBuf = wd;
        argsLen = wl;
        unwrapped = 1;
    }

    if (!MarcoA1NextV1Arg(argsBuf, argsLen, &pos, &t0, &l0, &d0) ||
        !MarcoA1ReadV1Ulong(t0, l0, d0, &rev)) return;
    ++seenTop;

    while (pos < argsLen) {
        uint16_t pt, pl, dt, dl;
        const uint8_t *pd, *dd;
        size_t sp = 0u;
        uint32_t dom = 0u;
        if (!MarcoA1NextV1Arg(argsBuf, argsLen, &pos, &pt, &pl, &pd)) return;
        if (pt != MarcoA1ArgPackage || pl < 8u) return;
        ++seenTop;
        ++subCount;
        if (!MarcoA1NextV1Arg(pd, pl, &sp, &dt, &dl, &dd) ||
            !MarcoA1ReadV1Ulong(dt, dl, dd, &dom)) return;
        if (dom != MarcoA1WifiDomain) {
            if (!MarcoA1ValidateNestedV1Args(pd + sp, (size_t)pl - sp, 1u)) return;
            continue;
        }
        if (foundWifi) return; /* ambiguous duplicate Wi-Fi domain */
        foundWifi = 1;
        wifiFields = 0u;
        while (sp < pl) {
            uint16_t ft, fl;
            const uint8_t *fd;
            uint32_t fv = 0u;
            if (!MarcoA1NextV1Arg(pd, pl, &sp, &ft, &fl, &fd)) return;
            if (!MarcoA1ReadV1Ulong(ft, fl, fd, &fv)) return;
            if (wifiFields == 0u) firstField = fv;
            ++wifiFields;
        }
        if (sp != pl) return;
    }
    if (pos != argsLen || subCount == 0u) return;
    if (!unwrapped && seenTop != topCount) return;

    /* Valid WDK V1 'BoeA' package envelope received and preserved. */
    out->envelopeValid = 1u;
    out->revision = rev;
    out->subPackageCount = subCount;
    out->foundWifiDomain = (uint8_t)foundWifi;
    out->wifiFieldCount = wifiFields;
    out->canAuthorizeTx = 0u;

    /* Check WRDD revision BEFORE accepting AbsentWifiDomain! */
    if (rev != 0u) {
        out->wrddStructureValid = 0u;
        out->wrddSemanticValid = 0u;
        out->codeTableClass = (uint8_t)MarcoA1MccClassAbsent;
        out->sourceTrusted = 0u;
        out->singleRegulatoryDomainResolved = 0u;
        out->disposition = (uint8_t)MarcoA1WrddUnknownRevision;
        out->statusCode = (int32_t)0xC00000BBu; /* STATUS_NOT_SUPPORTED */
        return;
    }
    if (!foundWifi) {
        out->wrddStructureValid = 1u;
        out->wrddSemanticValid = 0u;
        out->codeTableClass = (uint8_t)MarcoA1MccClassAbsent;
        out->sourceTrusted = 0u;
        out->singleRegulatoryDomainResolved = 0u;
        out->disposition = (uint8_t)MarcoA1WrddAbsentWifiDomain;
        out->statusCode = 0;
        return;
    }
    if (wifiFields != 1u) {
        out->wrddStructureValid = 0u;
        out->wrddSemanticValid = 0u;
        out->codeTableClass = (uint8_t)MarcoA1MccClassAbsent;
        out->sourceTrusted = 0u;
        out->singleRegulatoryDomainResolved = 0u;
        out->disposition = (uint8_t)MarcoA1WrddInvalidLayout;
        out->statusCode = (int32_t)0xC0000186u;
        return;
    }

    /* Structure is valid (rev==0, Wi-Fi domain 0x07, single 4-byte ULONG MCC).
     * Preserve verbatim 32-bit MCC and decoupled printable ASCII text BEFORE
     * evaluating ISO 3166-1 table membership and BIOS WRDD source trust. */
    out->wrddStructureValid = 1u;
    out->rawMccU32 = firstField;
    out->mcc = (firstField > 0xffffu) ? 0xffffu : (uint16_t)firstField;
    (void)MarcoA1FormatPrintableMccText(firstField, out->rawMccText);
    out->codeTableClass = (uint8_t)MarcoA1ClassifyMcc(firstField);
    out->sourceTrusted = MarcoA1IsTrustedBiosWrddMcc(firstField) ? 1u : 0u;

    if (out->codeTableClass == (uint8_t)MarcoA1MccClassOfficiallyAssignedIso3166Alpha2 &&
        out->sourceTrusted == 1u) {
        out->biosCandidateAccepted = 1u;
        out->singleRegulatoryDomainResolved = 0u; /* Single BIOS preset does NOT establish device current effective domain */
        out->wrddSemanticValid = 1u;
        memcpy(out->biosCandidateDomain, out->rawMccText, 4u);
        out->effectiveRegulatoryDomain[0] = '\0';
        out->disposition = (uint8_t)MarcoA1WrddValidLocatedMcc;
        out->statusCode = 0;
        return;
    }

    out->biosCandidateAccepted = 0u;
    out->singleRegulatoryDomainResolved = 0u;
    out->wrddSemanticValid = 0u;
    out->biosCandidateDomain[0] = '\0';
    out->effectiveRegulatoryDomain[0] = '\0';
    if (out->codeTableClass == (uint8_t)MarcoA1MccClassOfficiallyAssignedIso3166Alpha2) {
        out->disposition = (uint8_t)MarcoA1WrddValidIso3166UntrustedSource;
    } else if (out->codeTableClass == (uint8_t)MarcoA1MccClassUnassignedOrReservedAlpha2) {
        out->disposition = (uint8_t)MarcoA1WrddUnassignedOrReservedMcc;
    } else {
        out->disposition = (uint8_t)MarcoA1WrddUnlocatedOrInvalidMcc;
    }
    out->statusCode = (int32_t)0xC00000BBu;
}

/* Candidate A-1 complete outcome classification & lifecycle decision state machine. */
typedef enum {
    MarcoA1ClassInFlightWaiting = 0,
    MarcoA1ClassInFlightPast2sDeadline,
    MarcoA1ClassUnknownInFlightAtSessionDeadline,
    MarcoA1ClassLocalSetupFailed,
    MarcoA1ClassFrameworkRejected,
    MarcoA1ClassTargetPdoConflict,
    MarcoA1ClassTargetTransportDenied,
    MarcoA1ClassMethodNotInstantiated,
    MarcoA1ClassRequestCancelledOrTimedOut,
    MarcoA1ClassCompletedBufferOverflow,
    MarcoA1ClassTargetValidWrdd,
    MarcoA1ClassCompletedUnknownWrddFormat,
    MarcoA1ClassCompletedInvalidPayload,
    MarcoA1ClassCompletedUnresolvedRegulatoryDomain,
    MarcoA1ClassCompletedAbsentWifiDomain
} MarcoA1Classification;

typedef struct {
    uint32_t policyMode;                    /* 0 = Default, 1 = AllowNullAndUnknownFileObjects */
    uint8_t  targetPdoVerified;             /* 1 when exact instance/PDO \_SB.PC00.CNVW confirmed */
    uint8_t  requestFormatted;              /* 1 when WDK 8B WRDD request formatted cleanly */
    uint8_t  requestSubmitted;              /* 1 when WdfRequestSend invoked */
    uint8_t  frameworkRejectedBeforeForward;/* 1 when UMDF rejected/10121 before forwarding */
    uint8_t  requestDeadline2sReached;      /* 1 when >= SendStart + 2000ms */
    uint8_t  cancelRequestedOrObserved;     /* 1 when timeout/CancelIoEx observed */
    uint8_t  actualCompletionObserved;      /* 1 ONLY when lower completion actually observed */
    uint8_t  sessionDeadline6sReached;      /* 1 when outer 6000ms deadline reached */
    uint8_t  hostOrDriverExited;            /* 1 when WUDFHost/owner exited before completion */
    uint8_t  safeRemoveOrDrainConfirmed;    /* 1 ONLY when independent drain/removal confirmed */
    uint8_t  handbackRestoredHealthyIntel;  /* 1 ONLY when exact healthy Netwtw14 confirmed */
    int32_t  completionNtStatus;            /* Verbatim NTSTATUS (only valid if actualCompletionObserved) */
    const uint8_t *rawOutput;
    size_t   rawOutputLen;
} MarcoA1RunObservation;

typedef struct {
    MarcoA1Classification classification;
    uint8_t  transportCompleted;
    uint8_t  wrddStructureValid;
    uint8_t  wrddSemanticValid;
    uint8_t  codeTableClass;
    uint8_t  sourceTrusted;
    uint8_t  biosCandidateAccepted;
    uint8_t  singleRegulatoryDomainResolved;
    uint8_t  canAuthorizeTx;                /* Constant 0 in read-only A-1 probe */
    uint8_t  completionStatusValid;
    uint8_t  shouldRequestCancel;
    uint8_t  safeToInitiateHandback;
    uint8_t  preservePendingRecordsAndWatchdog;
    uint8_t  eligibleForOptionBFallbackReview;
    uint32_t rawMccU32;
    char     rawMccText[4];
    char     biosCandidateDomain[4];
    char     effectiveRegulatoryDomain[4];
    int32_t  preservedCompletionStatus;
    MarcoA1WrddDecodeResult wrddDecode;
} MarcoA1RunDecision;

static inline MarcoA1RunDecision MarcoA1EvaluateRun(const MarcoA1RunObservation *obs)
{
    MarcoA1RunDecision d;
    memset(&d, 0, sizeof(d));
    if (!obs) {
        d.classification = MarcoA1ClassUnknownInFlightAtSessionDeadline;
        d.preservePendingRecordsAndWatchdog = 1u;
        return d;
    }

    /* 0. Target PDO identity conflict on any driver reply: NEVER attribute reply to this
     *    device, NEVER decode as TargetValidWrdd, NEVER authorize handback or cleanup without
     *    separate independent authorization, and NEVER enable Option B fallback! */
    if (!obs->targetPdoVerified &&
        (obs->actualCompletionObserved || obs->frameworkRejectedBeforeForward)) {
        d.classification = MarcoA1ClassTargetPdoConflict;
        d.transportCompleted = 0u;
        d.wrddSemanticValid = 0u;
        d.completionStatusValid = 0u;
        d.preservedCompletionStatus = 0;
        d.safeToInitiateHandback = 0u;
        d.preservePendingRecordsAndWatchdog = 1u;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    /* 1a. Local driver setup/formatting failure BEFORE forwarding (e.g. WdfTimerCreate,
     *     WdfRequestCreate, WdfMemoryCreate, or WdfIoTargetFormatRequestForIoctl failed).
     *     Distinct from FrameworkRejected and TargetTransportDenied: this local status
     *     NEVER proves host ACPI unreachability and NEVER enables Option B fallback! */
    if (!obs->requestFormatted || (!obs->requestSubmitted && !obs->frameworkRejectedBeforeForward)) {
        d.classification = MarcoA1ClassLocalSetupFailed;
        d.completionStatusValid = 0u;
        d.preservedCompletionStatus = 0;
        d.safeToInitiateHandback = obs->targetPdoVerified ? 1u : 0u;
        d.preservePendingRecordsAndWatchdog = (obs->targetPdoVerified && obs->handbackRestoredHealthyIntel) ? 0u : 1u;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    /* 1b. Formatted request explicitly rejected by WDF framework (WdfRequestSend == FALSE). */
    if (obs->frameworkRejectedBeforeForward && !obs->requestSubmitted) {
        d.classification = MarcoA1ClassFrameworkRejected;
        d.completionStatusValid = 0u;
        d.preservedCompletionStatus = 0;
        d.safeToInitiateHandback = 1u;
        d.preservePendingRecordsAndWatchdog = obs->handbackRestoredHealthyIntel ? 0u : 1u;
        /* Option B review requires: Policy 1 + verified target PDO + validly formatted request +
         * verifiable framework rejection + confirmed healthy Intel handback! */
        d.eligibleForOptionBFallbackReview =
            (obs->policyMode == MarcoA1PolicyAllowNullFile &&
             obs->targetPdoVerified &&
             obs->requestFormatted &&
             obs->frameworkRejectedBeforeForward &&
             obs->handbackRestoredHealthyIntel) ? 1u : 0u;
        return d;
    }

    /* 2. Request submitted and still in flight (actualCompletionObserved == 0). */
    if (!obs->actualCompletionObserved) {
        d.completionStatusValid = 0u;
        d.preservedCompletionStatus = 0;
        if (!obs->sessionDeadline6sReached && !obs->hostOrDriverExited) {
            /* Normal in-flight wait: NEVER initiate handback early! */
            d.classification = obs->requestDeadline2sReached ?
                MarcoA1ClassInFlightPast2sDeadline : MarcoA1ClassInFlightWaiting;
            d.shouldRequestCancel = 0u;
            d.safeToInitiateHandback = 0u;
            d.preservePendingRecordsAndWatchdog = 1u;
            d.eligibleForOptionBFallbackReview = 0u;
            return d;
        }
        /* Reached 6s outer session deadline or host/WUDFHost exited while completion unknown. */
        d.classification = MarcoA1ClassUnknownInFlightAtSessionDeadline;
        d.shouldRequestCancel = (!obs->cancelRequestedOrObserved && !obs->hostOrDriverExited) ? 1u : 0u;
        /* Only proceed to handback evaluation AFTER cancellation request or host exit or confirmed drain. */
        d.safeToInitiateHandback =
            (obs->cancelRequestedOrObserved || obs->hostOrDriverExited || obs->safeRemoveOrDrainConfirmed) ? 1u : 0u;
        /* Preserve pending records & watchdog unless BOTH safe drain AND healthy Intel handback are confirmed. */
        d.preservePendingRecordsAndWatchdog =
            (obs->safeRemoveOrDrainConfirmed && obs->handbackRestoredHealthyIntel) ? 0u : 1u;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    /* 3. Actual completion observed from lower target (preserve verbatim NTSTATUS). */
    d.completionStatusValid = 1u;
    d.preservedCompletionStatus = obs->completionNtStatus;
    d.safeToInitiateHandback = 1u;
    d.preservePendingRecordsAndWatchdog = obs->handbackRestoredHealthyIntel ? 0u : 1u;

    if (obs->completionNtStatus == 0) {
        d.transportCompleted = 1u;
        MarcoA1DecodeWrddOutputV1(obs->rawOutput, obs->rawOutputLen, &d.wrddDecode);
        d.wrddStructureValid = d.wrddDecode.wrddStructureValid;
        d.codeTableClass = d.wrddDecode.codeTableClass;
        d.sourceTrusted = d.wrddDecode.sourceTrusted;
        d.biosCandidateAccepted = d.wrddDecode.biosCandidateAccepted;
        d.singleRegulatoryDomainResolved = d.wrddDecode.singleRegulatoryDomainResolved;
        d.canAuthorizeTx = 0u;
        d.rawMccU32 = d.wrddDecode.rawMccU32;
        memcpy(d.rawMccText, d.wrddDecode.rawMccText, 4u);
        memcpy(d.biosCandidateDomain, d.wrddDecode.biosCandidateDomain, 4u);
        memcpy(d.effectiveRegulatoryDomain, d.wrddDecode.effectiveRegulatoryDomain, 4u);

        if (d.wrddDecode.biosCandidateAccepted) {
            d.classification = MarcoA1ClassTargetValidWrdd;
            d.wrddSemanticValid = 1u;
        } else if (d.wrddDecode.wrddStructureValid && !d.wrddDecode.foundWifiDomain &&
                   d.wrddDecode.disposition == MarcoA1WrddAbsentWifiDomain) {
            d.classification = MarcoA1ClassCompletedAbsentWifiDomain;
            d.wrddSemanticValid = 0u;
        } else if (d.wrddDecode.wrddStructureValid && d.wrddDecode.foundWifiDomain &&
                   (d.wrddDecode.disposition == MarcoA1WrddValidIso3166UntrustedSource ||
                    d.wrddDecode.disposition == MarcoA1WrddUnassignedOrReservedMcc ||
                    d.wrddDecode.disposition == MarcoA1WrddUnlocatedOrInvalidMcc)) {
            d.classification = MarcoA1ClassCompletedUnresolvedRegulatoryDomain;
            d.wrddSemanticValid = 0u;
        } else if (d.wrddDecode.envelopeValid &&
                   d.wrddDecode.disposition == MarcoA1WrddUnknownRevision) {
            d.classification = MarcoA1ClassCompletedUnknownWrddFormat;
            d.wrddSemanticValid = 0u;
        } else {
            d.classification = MarcoA1ClassCompletedInvalidPayload;
            d.wrddSemanticValid = 0u;
        }
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    if (obs->completionNtStatus == (int32_t)0x80000005u) {
        /* STATUS_BUFFER_OVERFLOW: lower target completed with larger payload than buffer;
         * distinct from UnknownInFlight, preserves real status, NEVER triggers Option B. */
        d.transportCompleted = 1u;
        d.wrddSemanticValid = 0u;
        d.classification = MarcoA1ClassCompletedBufferOverflow;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    if (obs->completionNtStatus == (int32_t)0xC0000120u ||
        obs->completionNtStatus == (int32_t)0xC00000B5u) {
        /* STATUS_CANCELLED or STATUS_IO_TIMEOUT: completed cleanly, no retry. */
        d.classification = MarcoA1ClassRequestCancelledOrTimedOut;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    if (obs->completionNtStatus == (int32_t)0xC0000034u) {
        /* STATUS_OBJECT_NAME_NOT_FOUND: WRDD resides inside static If(CNIP) scope.
         * Alone this NEVER proves UMDF transport is unreachable and NEVER triggers Option B. */
        d.transportCompleted = 1u;
        d.classification = MarcoA1ClassMethodNotInstantiated;
        d.eligibleForOptionBFallbackReview = 0u;
        return d;
    }

    if (obs->completionNtStatus == (int32_t)0xC0000010u ||
        obs->completionNtStatus == (int32_t)0xC00000BBu ||
        obs->completionNtStatus == (int32_t)0xC0000022u) {
        d.classification = MarcoA1ClassTargetTransportDenied;
        /* Option B review requires Policy 1 + verified PDO + valid request + confirmed healthy handback! */
        d.eligibleForOptionBFallbackReview =
            (obs->policyMode == MarcoA1PolicyAllowNullFile &&
             obs->targetPdoVerified &&
             obs->requestFormatted &&
             obs->handbackRestoredHealthyIntel) ? 1u : 0u;
        return d;
    }

    d.classification = MarcoA1ClassCompletedInvalidPayload;
    d.eligibleForOptionBFallbackReview = 0u;
    return d;
}

#endif

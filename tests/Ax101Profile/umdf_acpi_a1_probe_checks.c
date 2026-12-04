/* SPDX-License-Identifier: GPL-3.0-only */
/* Standalone offline in-process simulation & evidence harness for Candidate A-1
 * (single-instance, single-method WRDD zero-TX UMDF 2.33 probe).
 *
 * Verifies:
 *  1. WDK 10.0.26100 <acpiioct.h> input/output signatures, lengths, and IOCTL.
 *  2. Separation of transport completion vs WRDD semantic validity (including
 *     rev=42 with Wi-Fi and non-Wi-Fi domains, non-4B integers, unlocated MCC).
 *  3. Complete request/deadline/cancel/completion/overflow/handback/Option-B
 *     state machine (including InFlightWaiting, 6s expiry, 0x80000005 overflow,
 *     0xC0000034 non-fallback, and healthy-handback gating for Option B).
 *  4. Collision-free exclusive-create (CREATE_NEW) raw evidence storage proving
 *     duplicate writes fail with ERROR_FILE_EXISTS and preserve original bytes + SHA-256. */

#define _CRT_SECURE_NO_WARNINGS
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winioctl.h>
#include <acpiioct.h>
#include <bcrypt.h>
#include "../../drivers/ax101-acpi-probe/acpi_a1_wrdd_contract.h"

static void BuildWdkWrddPkg(ULONG *storage, size_t storageBytes, ULONG rev, ULONG domain,
    ULONG country, USHORT countryDataLen, ULONG *outLen)
{
    PACPI_EVAL_OUTPUT_BUFFER o = (PACPI_EVAL_OUTPUT_BUFFER)storage;
    PACPI_METHOD_ARGUMENT r = o->Argument, pkg, dom, val;
    memset(storage, 0, storageBytes);
    o->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
    o->Count = 2;
    ACPI_METHOD_SET_ARGUMENT_INTEGER(r, rev);
    pkg = ACPI_METHOD_NEXT_ARGUMENT(r);
    pkg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
    dom = (PACPI_METHOD_ARGUMENT)pkg->Data;
    ACPI_METHOD_SET_ARGUMENT_INTEGER(dom, domain);
    val = ACPI_METHOD_NEXT_ARGUMENT(dom);
    ACPI_METHOD_SET_ARGUMENT_INTEGER(val, country);
    val->DataLength = countryDataLen;
    pkg->DataLength = (USHORT)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(val) - (PUCHAR)dom);
    o->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(pkg) - (PUCHAR)o);
    assert(o->Length <= storageBytes);
    *outLen = o->Length;
}

static void ComputeSha256Hex(const uint8_t *data, size_t len, char hexOut[65])
{
    static const char hx[] = "01a0b00000022DEF";
    UCHAR digest[32] = { 0 };
    NTSTATUS st = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0,
        (PUCHAR)data, (ULONG)len, digest, sizeof(digest));
    size_t i;
    assert(st == 0);
    for (i = 0; i < 32u; ++i) {
        hexOut[i * 2u] = hx[(digest[i] >> 4) & 0x0fu];
        hexOut[i * 2u + 1u] = hx[digest[i] & 0x0fu];
    }
    hexOut[64] = '\0';
}

static DWORD WriteExclusiveEvidenceFile(const wchar_t *path, const uint8_t *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0;
    if (h == INVALID_HANDLE_VALUE) {
        return GetLastError();
    }
    if (!WriteFile(h, data, len, &written, NULL) || written != len) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return err ? err : ERROR_WRITE_FAULT;
    }
    CloseHandle(h);
    return ERROR_SUCCESS;
}

static const char *ClassName(MarcoA1Classification c)
{
    switch (c) {
    case MarcoA1ClassInFlightWaiting: return "InFlightWaiting";
    case MarcoA1ClassInFlightPast2sDeadline: return "InFlightPast2sDeadline";
    case MarcoA1ClassUnknownInFlightAtSessionDeadline: return "UnknownInFlightAtSessionDeadline";
    case MarcoA1ClassLocalSetupFailed: return "LocalSetupFailed";
    case MarcoA1ClassFrameworkRejected: return "FrameworkRejected";
    case MarcoA1ClassTargetPdoConflict: return "TargetPdoConflict";
    case MarcoA1ClassTargetTransportDenied: return "TargetTransportDenied";
    case MarcoA1ClassMethodNotInstantiated: return "MethodNotInstantiated";
    case MarcoA1ClassRequestCancelledOrTimedOut: return "RequestCancelledOrTimedOut";
    case MarcoA1ClassCompletedBufferOverflow: return "CompletedBufferOverflow";
    case MarcoA1ClassTargetValidWrdd: return "TargetValidWrdd";
    case MarcoA1ClassCompletedUnknownWrddFormat: return "CompletedUnknownWrddFormat";
    case MarcoA1ClassCompletedInvalidPayload: return "CompletedInvalidPayload";
    case MarcoA1ClassCompletedUnresolvedRegulatoryDomain: return "CompletedUnresolvedRegulatoryDomain";
    case MarcoA1ClassCompletedAbsentWifiDomain: return "CompletedAbsentWifiDomain";
    default: return "Unknown";
    }
}

int main(int argc, char **argv)
{
    FILE *jsonOut = NULL;
    ULONG wrddBuf[64];
    ULONG wrddLen = 0;
    int firstItem = 1;

    if (argc >= 3 && strcmp(argv[1], "--emit-json") == 0) {
        jsonOut = fopen(argv[2], "wb");
        assert(jsonOut != NULL);
    }

    /* 1. Exact WDK 10.0.26100 V1 input/output ABI, v2 wire-struct layout & IOCTL verification */
    _Static_assert(sizeof(MarcoA1IdentityResponse) == 160u, "MarcoA1IdentityResponse wire size must stay 160 bytes");
    _Static_assert(sizeof(MarcoA1WrddRequest) == 136u, "MarcoA1WrddRequest v2 wire size must stay 136 bytes");
    _Static_assert(sizeof(MarcoA1WrddProbeRecord) == 16608u, "MarcoA1WrddProbeRecord v2 wire size must stay 16608 bytes");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, sendStartUtc100ns) == 72u, "sendStartUtc100ns offset must be 72");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, pdoNameAscii) == 104u, "pdoNameAscii offset must be 104");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, pnpEpoch) == 200u, "pnpEpoch offset must be 200");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, deviceInstanceToken) == 208u, "deviceInstanceToken offset must be 208");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, arrivalEpochToken) == 216u, "arrivalEpochToken offset must be 216");
    _Static_assert(offsetof(MarcoA1WrddProbeRecord, rawOutput) == 224u, "rawOutput offset must be 224");
    assert((uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1 == 0x42696541u);
    assert((uint32_t)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1 == 0x43696541u);
    assert((uint32_t)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 == 0x426f6541u);
    assert((uint32_t)IOCTL_ACPI_EVAL_METHOD_V1 == 0x0032c004u);
    assert(sizeof(ACPI_EVAL_INPUT_BUFFER_V1) == 8u);
    assert(MarcoA1IoctlEvalWrdd == CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS));
    assert(MarcoA1IoctlQueryIdentity == CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS));

    if (jsonOut) {
        fprintf(jsonOut,
            "{\"wdk\":{\"inSimple\":\"0x%08lX\",\"inComplex\":\"0x%08lX\",\"outV1\":\"0x%08lX\",\"ioctl\":\"0x%08lX\",\"inBytes\":%zu},\"wrddDecodeCases\":[",
            (unsigned long)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1,
            (unsigned long)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1,
            (unsigned long)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1,
            (unsigned long)IOCTL_ACPI_EVAL_METHOD_V1,
            sizeof(ACPI_EVAL_INPUT_BUFFER_V1));
    }

    /* 2. Transport completion vs WRDD structure, ISO-3166-1 class, BIOS source trust, and effective domain */
    {
        struct {
            const char *label;
            ULONG rev;
            ULONG domain;
            ULONG mcc;
            USHORT mccLen;
            size_t truncBytes; /* 0 = full 40B */
            MarcoA1Classification expClass;
            uint8_t expEnvValid;
            uint8_t expStructValid;
            uint8_t expSemValid;
            uint8_t expDisp;
            uint8_t expCodeClass;
            uint8_t expSrcTrusted;
            uint8_t expBiosCandAccepted;
            const char *expRawText;
            const char *expBiosCandDom;
        } cases[] = {
            { "wifi_rev0_cn",            0u,  7u,          0x0000434eu, 4u, 0u,  MarcoA1ClassTargetValidWrdd,                    1u, 1u, 1u, MarcoA1WrddValidLocatedMcc,             MarcoA1MccClassOfficiallyAssignedIso3166Alpha2, 1u, 1u, "CN", "CN" },
            { "wifi_rev0_us_untrusted",  0u,  7u,          0x00005553u, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddValidIso3166UntrustedSource, MarcoA1MccClassOfficiallyAssignedIso3166Alpha2, 0u, 0u, "US", ""   },
            { "wifi_rev0_real_ap",       0u,  7u,          0x00004150u, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnassignedOrReservedMcc,     MarcoA1MccClassUnassignedOrReservedAlpha2,      0u, 0u, "AP", ""   },
            { "wifi_rev0_synth_eu",      0u,  7u,          0x00004555u, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnassignedOrReservedMcc,     MarcoA1MccClassUnassignedOrReservedAlpha2,      0u, 0u, "EU", ""   },
            { "wifi_rev0_unlocated00",   0u,  7u,          0x00003030u, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnlocatedOrInvalidMcc,       MarcoA1MccClassWorldDefault00,                  0u, 0u, "00", ""   },
            { "wifi_rev0_unknown_zz",    0u,  7u,          0x00005a5au, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnlocatedOrInvalidMcc,       MarcoA1MccClassUnknownPlaceholderZZ,            0u, 0u, "ZZ", ""   },
            { "wifi_rev0_nonalpha_12",   0u,  7u,          0x00003132u, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnlocatedOrInvalidMcc,       MarcoA1MccClassNonAlpha2OrOutOfRange,           0u, 0u, "12", ""   },
            { "wifi_rev0_high16_cn",     0u,  7u,          0x0001434eu, 4u, 0u,  MarcoA1ClassCompletedUnresolvedRegulatoryDomain,1u, 1u, 0u, MarcoA1WrddUnlocatedOrInvalidMcc,       MarcoA1MccClassNonAlpha2OrOutOfRange,           0u, 0u, "",   ""   },
            { "wrong_domain_6",          0u,  6u,          0x0000434eu, 4u, 0u,  MarcoA1ClassCompletedAbsentWifiDomain,          1u, 1u, 0u, MarcoA1WrddAbsentWifiDomain,            MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   },
            { "foreign_rev0_absent",     0u,  0x80000000u, 0x00008000u, 4u, 0u,  MarcoA1ClassCompletedAbsentWifiDomain,          1u, 1u, 0u, MarcoA1WrddAbsentWifiDomain,            MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   },
            { "future_rev42_wifi",       42u, 7u,          0x0000434eu, 4u, 0u,  MarcoA1ClassCompletedUnknownWrddFormat,         1u, 0u, 0u, MarcoA1WrddUnknownRevision,             MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   },
            { "future_rev42_foreign",    42u, 0x80000000u, 0x00008000u, 4u, 0u,  MarcoA1ClassCompletedUnknownWrddFormat,         1u, 0u, 0u, MarcoA1WrddUnknownRevision,             MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   },
            { "wifi_rev0_badlen1",       0u,  7u,          0x0000434eu, 1u, 0u,  MarcoA1ClassCompletedInvalidPayload,            0u, 0u, 0u, MarcoA1WrddInvalidEnvelope,             MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   },
            { "wifi_rev0_truncated19",   0u,  7u,          0x00004150u, 4u, 19u, MarcoA1ClassCompletedInvalidPayload,            0u, 0u, 0u, MarcoA1WrddInvalidEnvelope,             MarcoA1MccClassAbsent,                          0u, 0u, "",   ""   }
        };
        size_t i;
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            MarcoA1RunObservation obs;
            MarcoA1RunDecision dec;
            size_t effLen;
            BuildWdkWrddPkg(wrddBuf, sizeof(wrddBuf), cases[i].rev, cases[i].domain,
                cases[i].mcc, cases[i].mccLen, &wrddLen);
            assert(wrddLen == 40u);
            effLen = cases[i].truncBytes ? cases[i].truncBytes : (size_t)wrddLen;
            memset(&obs, 0, sizeof(obs));
            obs.policyMode = MarcoA1PolicyAllowNullFile;
            obs.targetPdoVerified = 1u;
            obs.requestFormatted = 1u;
            obs.requestSubmitted = 1u;
            obs.actualCompletionObserved = 1u;
            obs.handbackRestoredHealthyIntel = 1u;
            obs.completionNtStatus = 0;
            obs.rawOutput = (const uint8_t *)wrddBuf;
            obs.rawOutputLen = effLen;
            dec = MarcoA1EvaluateRun(&obs);
            assert(dec.classification == cases[i].expClass);
            assert(dec.transportCompleted == 1u);
            assert(dec.wrddDecode.envelopeValid == cases[i].expEnvValid);
            assert(dec.wrddStructureValid == cases[i].expStructValid);
            assert(dec.wrddSemanticValid == cases[i].expSemValid);
            assert(dec.wrddDecode.disposition == cases[i].expDisp);
            assert(dec.codeTableClass == cases[i].expCodeClass);
            assert(dec.sourceTrusted == cases[i].expSrcTrusted);
            assert(dec.biosCandidateAccepted == cases[i].expBiosCandAccepted);
            assert(dec.singleRegulatoryDomainResolved == 0u); /* Single BIOS preset NEVER proves device current effective domain */
            assert(dec.canAuthorizeTx == 0u);
            assert(strcmp(dec.rawMccText, cases[i].expRawText) == 0);
            assert(strcmp(dec.biosCandidateDomain, cases[i].expBiosCandDom) == 0);
            assert(dec.effectiveRegulatoryDomain[0] == '\0');
            assert(dec.safeToInitiateHandback == 1u);
            assert(dec.preservePendingRecordsAndWatchdog == 0u);
            assert(dec.eligibleForOptionBFallbackReview == 0u);
            if (jsonOut) {
                fprintf(jsonOut,
                    "%s{\"label\":\"%s\",\"rev\":%lu,\"domain\":\"0x%08lX\",\"rawBytes\":%zu,\"class\":\"%s\",\"transportCompleted\":%u,\"envelopeValid\":%u,\"wrddStructureValid\":%u,\"wrddSemanticValid\":%u,\"disp\":%u,\"rawMccHex\":\"0x%08lX\",\"rawMccText\":\"%s\",\"codeTableClass\":%u,\"sourceTrusted\":%u,\"singleDomainResolved\":%u,\"effectiveDomain\":\"%s\",\"canAuthorizeTx\":%u}",
                    i ? "," : "", cases[i].label, (unsigned long)cases[i].rev,
                    (unsigned long)cases[i].domain, effLen,
                    ClassName(dec.classification), dec.transportCompleted,
                    dec.wrddDecode.envelopeValid, dec.wrddStructureValid, dec.wrddSemanticValid,
                    dec.wrddDecode.disposition, (unsigned long)dec.rawMccU32, dec.rawMccText,
                    dec.codeTableClass, dec.sourceTrusted, dec.singleRegulatoryDomainResolved,
                    dec.effectiveRegulatoryDomain, dec.canAuthorizeTx);
            }
        }
    }

    /* 2b. P2: Depth-bounded nested PACKAGE validation inside non-Wi-Fi WRDD subpackages */
    {
        static const struct { unsigned depth; uint16_t intLen; uint8_t expStruct; uint8_t expDisp; } nestCases[] = {
            { 1u, 4u, 1u, MarcoA1WrddValidLocatedMcc },
            { 2u, 4u, 1u, MarcoA1WrddValidLocatedMcc },
            { 1u, 1u, 0u, MarcoA1WrddInvalidEnvelope },
            { 1u, 8u, 0u, MarcoA1WrddInvalidEnvelope },
            { 2u, 1u, 0u, MarcoA1WrddInvalidEnvelope },
            { 9u, 4u, 0u, MarcoA1WrddInvalidEnvelope }
        };
        size_t ni;
        for (ni = 0; ni < sizeof(nestCases) / sizeof(nestCases[0]); ++ni) {
            uint8_t inner[256], buf[320];
            size_t span = nestCases[ni].intLen < 4u ? 4u : (size_t)nestCases[ni].intLen;
            size_t curLen = 4u + span;
            unsigned d;
            uint8_t *p;
            MarcoA1WrddDecodeResult nd;
            memset(inner, 0, sizeof(inner));
            inner[0] = 0u; inner[1] = 0u;
            inner[2] = (uint8_t)(nestCases[ni].intLen & 0xffu);
            inner[3] = (uint8_t)(nestCases[ni].intLen >> 8);
            inner[4] = 0x34u; inner[5] = 0x12u;
            for (d = 0; d < nestCases[ni].depth; ++d) {
                uint8_t w[256];
                memset(w, 0, sizeof(w));
                w[0] = 3u; w[1] = 0u;
                w[2] = (uint8_t)(curLen & 0xffu);
                w[3] = (uint8_t)(curLen >> 8);
                memcpy(w + 4u, inner, curLen);
                curLen += 4u;
                memcpy(inner, w, curLen);
            }
            {
                size_t sub1Len = 8u + curLen;
                size_t tot = 12u + 8u + (4u + sub1Len) + 20u;
                memset(buf, 0, sizeof(buf));
                buf[0] = 'A'; buf[1] = 'e'; buf[2] = 'o'; buf[3] = 'B';
                buf[4] = (uint8_t)(tot & 0xffu); buf[5] = (uint8_t)(tot >> 8);
                buf[8] = 3u;
                p = buf + 12u;
                p[0] = 0u; p[2] = 4u; p += 8u;
                p[0] = 3u; p[2] = (uint8_t)(sub1Len & 0xffu); p[3] = (uint8_t)(sub1Len >> 8); p += 4u;
                p[0] = 0u; p[2] = 4u; p[4] = 6u; p += 8u;
                memcpy(p, inner, curLen); p += curLen;
                p[0] = 3u; p[2] = 16u; p += 4u;
                p[0] = 0u; p[2] = 4u; p[4] = 7u; p += 8u;
                p[0] = 0u; p[2] = 4u; p[4] = 0x4eu; p[5] = 0x43u;
                MarcoA1DecodeWrddOutputV1(buf, tot, &nd);
                assert(nd.wrddStructureValid == nestCases[ni].expStruct);
                assert(nd.disposition == nestCases[ni].expDisp);
                assert(nd.biosCandidateAccepted == nestCases[ni].expStruct);
                assert(nd.singleRegulatoryDomainResolved == 0u && nd.canAuthorizeTx == 0u);
            }
        }
    }

    if (jsonOut) fprintf(jsonOut, "],\"timelineCases\":[");

    /* 3. Complete timeline / cancellation / overflow / handback / Option B matrix */
    BuildWdkWrddPkg(wrddBuf, sizeof(wrddBuf), 0u, 7u, 0x434eu, 4u, &wrddLen);
    {
        struct {
            const char *name;
            MarcoA1RunObservation obs;
            MarcoA1Classification expClass;
            uint8_t expStatusValid;
            uint8_t expShouldCancel;
            uint8_t expSafeHandback;
            uint8_t expKeepPending;
            uint8_t expAllowB;
            int32_t expStatus;
        } tcases[] = {
            /* 3a. Submitted early, neither 2s nor 6s reached -> MUST stay InFlightWaiting, safeHandback=0! */
            {
                "submitted_early_no_deadline_no_cancel",
                { 1u, 1u, 1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0, NULL, 0u },
                MarcoA1ClassInFlightWaiting, 0u, 0u, 0u, 1u, 0u, 0
            },
            /* 3b. Past 2s deadline, before 6s deadline, still in flight -> MUST NOT initiate handback early! */
            {
                "inflight_past_2s_before_6s",
                { 1u, 1u, 1u, 1u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0, NULL, 0u },
                MarcoA1ClassInFlightPast2sDeadline, 0u, 0u, 0u, 1u, 0u, 0
            },
            /* 3c. Reached 6s outer deadline, cancel NOT yet requested -> request cancel first, keep pending! */
            {
                "inflight_at_6s_deadline_no_cancel",
                { 1u, 1u, 1u, 1u, 0u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0, NULL, 0u },
                MarcoA1ClassUnknownInFlightAtSessionDeadline, 0u, 1u, 0u, 1u, 0u, 0
            },
            /* 3d. Reached 6s deadline, cancel requested, completion still unknown -> keep pending & watchdog! */
            {
                "inflight_at_6s_deadline_cancel_attempted",
                { 1u, 1u, 1u, 1u, 0u, 1u, 1u, 0u, 1u, 0u, 0u, 0u, 0, NULL, 0u },
                MarcoA1ClassUnknownInFlightAtSessionDeadline, 0u, 0u, 1u, 1u, 0u, 0
            },
            /* 3e. Reached 6s deadline, completion unknown, even if handback says ok without drain confirmation -> keep pending! */
            {
                "inflight_at_6s_unknown_no_drain_confirm",
                { 1u, 1u, 1u, 1u, 0u, 1u, 1u, 0u, 1u, 0u, 0u, 1u, 0, NULL, 0u },
                MarcoA1ClassUnknownInFlightAtSessionDeadline, 0u, 0u, 1u, 1u, 0u, 0
            },
            /* 3f. Late normal completion after 2s deadline -> preserves true 0x00000000 and valid WRDD */
            {
                "late_success_after_2s_deadline",
                { 1u, 1u, 1u, 1u, 0u, 1u, 0u, 1u, 0u, 0u, 0u, 1u, 0, (const uint8_t *)wrddBuf, wrddLen },
                MarcoA1ClassTargetValidWrdd, 1u, 0u, 1u, 0u, 0u, 0
            },
            /* 3g. Cancelled completion (STATUS_CANCELLED 0xC0000120) */
            {
                "cancelled_completed_0xC0000120",
                { 1u, 1u, 1u, 1u, 0u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, (int32_t)0xC0000120u, NULL, 0u },
                MarcoA1ClassRequestCancelledOrTimedOut, 1u, 0u, 1u, 0u, 0u, (int32_t)0xC0000120u
            },
            /* 3h. Completed buffer overflow (0x80000005) -> CompletedBufferOverflow, preserves 0x80000005! */
            {
                "observed_buffer_overflow_0x80000005",
                { 1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, (int32_t)0x80000005u, NULL, 0u },
                MarcoA1ClassCompletedBufferOverflow, 1u, 0u, 1u, 0u, 0u, (int32_t)0x80000005u
            },
            /* 3i. Method not instantiated (0xC0000034) -> MethodNotInstantiated, NEVER allowB=1! */
            {
                "method_not_found_0xC0000034",
                { 1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, (int32_t)0xC0000034u, NULL, 0u },
                MarcoA1ClassMethodNotInstantiated, 1u, 0u, 1u, 0u, 0u, (int32_t)0xC0000034u
            },
            /* 3j. Policy 1 transport denial with UNCONFIRMED handback -> keepPending=1 AND allowB=0! */
            {
                "transport_denial_handback_unconfirmed",
                { 1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, (int32_t)0xC0000010u, NULL, 0u },
                MarcoA1ClassTargetTransportDenied, 1u, 0u, 1u, 1u, 0u, (int32_t)0xC0000010u
            },
            /* 3k. Policy 1 transport denial with verified PDO + valid req + CONFIRMED healthy handback -> allowB=1! */
            {
                "transport_denial_handback_confirmed",
                { 1u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, (int32_t)0xC0000010u, NULL, 0u },
                MarcoA1ClassTargetTransportDenied, 1u, 0u, 1u, 0u, 1u, (int32_t)0xC0000010u
            },
            /* 3l. Policy 0 transport denial even with confirmed handback -> allowB=0 (must test Policy 1!) */
            {
                "policy0_transport_denial_handback_confirmed",
                { 0u, 1u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, (int32_t)0xC0000010u, NULL, 0u },
                MarcoA1ClassTargetTransportDenied, 1u, 0u, 1u, 0u, 0u, (int32_t)0xC0000010u
            },
            /* 3m. Unformatted local setup failure (e.g. WdfTimerCreate 0xC0000010) -> LocalSetupFailed, NEVER allowB=1! */
            {
                "local_setup_failure_0xC0000010_never_allow_b",
                { 1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, 0, NULL, 0u },
                MarcoA1ClassLocalSetupFailed, 0u, 0u, 1u, 0u, 0u, 0
            },
            /* 3m2. Unformatted local setup failure with unconfirmed handback -> LocalSetupFailed, keepPending=1, allowB=0! */
            {
                "local_setup_failure_unconfirmed_handback",
                { 1u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (int32_t)0xC0000034u, NULL, 0u },
                MarcoA1ClassLocalSetupFailed, 0u, 0u, 1u, 1u, 0u, 0
            },
            /* 3n. Policy 1 framework rejected (WdfRequestSend=FALSE) after valid formatting + verified PDO + healthy handback -> allowB=1! */
            {
                "policy1_framework_rejected_verified_handback_confirmed",
                { 1u, 1u, 1u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, 0, NULL, 0u },
                MarcoA1ClassFrameworkRejected, 0u, 0u, 1u, 0u, 1u, 0
            },
            /* 3o. Target PDO conflict on valid 40B WRDD reply -> TargetPdoConflict, wrddValid=0, safeHandback=0, keepPending=1, allowB=0! */
            {
                "pdo_conflict_valid_40b_wrdd_blocked",
                { 1u, 0u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0, (const uint8_t *)wrddBuf, wrddLen },
                MarcoA1ClassTargetPdoConflict, 0u, 0u, 0u, 1u, 0u, 0
            },
            /* 3p. Target PDO conflict on error reply (0xC0000010) -> TargetPdoConflict, safeHandback=0, keepPending=1, allowB=0! */
            {
                "pdo_conflict_error_reply_blocked",
                { 1u, 0u, 1u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, (int32_t)0xC0000010u, NULL, 0u },
                MarcoA1ClassTargetPdoConflict, 0u, 0u, 0u, 1u, 0u, 0
            }
        };
        size_t i;
        for (i = 0; i < sizeof(tcases) / sizeof(tcases[0]); ++i) {
            MarcoA1RunDecision dec = MarcoA1EvaluateRun(&tcases[i].obs);
            assert(dec.classification == tcases[i].expClass);
            assert(dec.completionStatusValid == tcases[i].expStatusValid);
            assert(dec.shouldRequestCancel == tcases[i].expShouldCancel);
            assert(dec.safeToInitiateHandback == tcases[i].expSafeHandback);
            assert(dec.preservePendingRecordsAndWatchdog == tcases[i].expKeepPending);
            assert(dec.eligibleForOptionBFallbackReview == tcases[i].expAllowB);
            assert(dec.preservedCompletionStatus == tcases[i].expStatus);
            if (jsonOut) {
                fprintf(jsonOut,
                    "%s{\"name\":\"%s\",\"class\":\"%s\",\"statusValid\":%u,\"shouldCancel\":%u,\"safeHandback\":%u,\"keepPending\":%u,\"allowB\":%u,\"status\":\"0x%08X\"}",
                    firstItem ? "" : ",", tcases[i].name, ClassName(dec.classification),
                    dec.completionStatusValid, dec.shouldRequestCancel, dec.safeToInitiateHandback,
                    dec.preservePendingRecordsAndWatchdog, dec.eligibleForOptionBFallbackReview,
                    (unsigned)dec.preservedCompletionStatus);
                firstItem = 0;
            }
        }
    }

    /* 4. Collision-free exclusive CREATE_NEW evidence archival & duplicate rejection test */
    {
        wchar_t tempBase[MAX_PATH] = { 0 };
        wchar_t tempDir[MAX_PATH] = { 0 };
        wchar_t filePath[MAX_PATH] = { 0 };
        DWORD nTemp = GetTempPathW(MAX_PATH, tempBase);
        DWORD rc1, rc2, readBytes = 0;
        uint8_t altBytes[40];
        uint8_t verifyBytes[64] = { 0 };
        char shaFirst[65] = { 0 }, shaVerify[65] = { 0 };
        HANDLE rh;

        assert(nTemp > 0 && nTemp < MAX_PATH - 80);
        swprintf(tempDir, MAX_PATH, L"%lsag-a1-excl-%lu-%lu", tempBase,
            (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
        assert(CreateDirectoryW(tempDir, NULL) != 0);
        swprintf(filePath, MAX_PATH, L"%ls\\raw-acpi-s20261125T235900Z-p1-seq001-WRDD-rev0-fn0.bin", tempDir);

        ComputeSha256Hex((const uint8_t *)wrddBuf, wrddLen, shaFirst);
        rc1 = WriteExclusiveEvidenceFile(filePath, (const uint8_t *)wrddBuf, wrddLen);
        assert(rc1 == ERROR_SUCCESS);

        memset(altBytes, 0xAA, sizeof(altBytes));
        rc2 = WriteExclusiveEvidenceFile(filePath, altBytes, sizeof(altBytes));
        assert(rc2 == ERROR_FILE_EXISTS);

        rh = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        assert(rh != INVALID_HANDLE_VALUE);
        assert(ReadFile(rh, verifyBytes, sizeof(verifyBytes), &readBytes, NULL) != 0);
        CloseHandle(rh);
        assert(readBytes == wrddLen);
        assert(memcmp(verifyBytes, wrddBuf, wrddLen) == 0);
        ComputeSha256Hex(verifyBytes, readBytes, shaVerify);
        assert(strcmp(shaFirst, shaVerify) == 0);

        DeleteFileW(filePath);
        RemoveDirectoryW(tempDir);

        if (jsonOut) {
            fprintf(jsonOut,
                "],\"exclusiveEvidenceTest\":{\"filename\":\"raw-acpi-s20261125T235900Z-p1-seq001-WRDD-rev0-fn0.bin\",\"firstWriteWin32\":%lu,\"secondWriteWin32\":%lu,\"secondWriteRejectedAsFileExists\":true,\"verifiedBytes\":%lu,\"firstSha256\":\"%s\",\"postDuplicateSha256\":\"%s\",\"sha256Identical\":true}}\n",
                (unsigned long)rc1, (unsigned long)rc2, (unsigned long)readBytes, shaFirst, shaVerify);
        }
    }

    if (jsonOut) fclose(jsonOut);
    puts("Candidate A-1 offline WRDD decoder, timeline/handback/Option-B state machine, and exclusive CREATE_NEW evidence checks passed.");
    return 0;
}

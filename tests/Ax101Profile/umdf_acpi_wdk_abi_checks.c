/* SPDX-License-Identifier: GPL-3.0-only */
/* Independent WDK 10.0.26100 <acpiioct.h> ABI conformance and Candidate A-1
 * offline contract checks for umdf_platform.h.
 * Constructs ACPI_EVAL_INPUT_BUFFER_V1, ACPI_EVAL_INPUT_BUFFER_COMPLEX_V1, and
 * ACPI_EVAL_OUTPUT_BUFFER_V1 packets strictly via WDK structs and macros. */
#define _CRT_SECURE_NO_WARNINGS
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <winioctl.h>
#include <acpiioct.h>
#include "../../drivers/ax101-umdf/umdf_platform.h"
#include "../../drivers/ax101-acpi-probe/acpi_a1_wrdd_contract.h"

static void BuildWdkWifiPkg(ULONG *storage, size_t storageBytes, ULONG rev, ULONG domain,
    const ULONG *fields, size_t fieldCount, int wrapInOuterPkg, ULONG *outLen)
{
    PACPI_EVAL_OUTPUT_BUFFER out = (PACPI_EVAL_OUTPUT_BUFFER)storage;
    PACPI_METHOD_ARGUMENT arg, sub, cur;
    size_t i;
    memset(storage, 0, storageBytes);
    out->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;

    if (!wrapInOuterPkg) {
        out->Count = 2;
        arg = out->Argument;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(arg, rev);
        arg = ACPI_METHOD_NEXT_ARGUMENT(arg);
        arg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
        sub = (PACPI_METHOD_ARGUMENT)arg->Data;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(sub, domain);
        cur = ACPI_METHOD_NEXT_ARGUMENT(sub);
        for (i = 0; i < fieldCount; ++i) {
            ACPI_METHOD_SET_ARGUMENT_INTEGER(cur, fields[i]);
            cur = ACPI_METHOD_NEXT_ARGUMENT(cur);
        }
        arg->DataLength = (USHORT)((PUCHAR)cur - (PUCHAR)sub);
        arg = ACPI_METHOD_NEXT_ARGUMENT(arg);
        out->Length = (ULONG)((PUCHAR)arg - (PUCHAR)out);
    } else {
        PACPI_METHOD_ARGUMENT outer = out->Argument;
        PACPI_METHOD_ARGUMENT innerRev, innerPkg;
        out->Count = 1;
        outer->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
        innerRev = (PACPI_METHOD_ARGUMENT)outer->Data;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(innerRev, rev);
        innerPkg = ACPI_METHOD_NEXT_ARGUMENT(innerRev);
        innerPkg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
        sub = (PACPI_METHOD_ARGUMENT)innerPkg->Data;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(sub, domain);
        cur = ACPI_METHOD_NEXT_ARGUMENT(sub);
        for (i = 0; i < fieldCount; ++i) {
            ACPI_METHOD_SET_ARGUMENT_INTEGER(cur, fields[i]);
            cur = ACPI_METHOD_NEXT_ARGUMENT(cur);
        }
        innerPkg->DataLength = (USHORT)((PUCHAR)cur - (PUCHAR)sub);
        innerPkg = ACPI_METHOD_NEXT_ARGUMENT(innerPkg);
        outer->DataLength = (USHORT)((PUCHAR)innerPkg - (PUCHAR)innerRev);
        outer = ACPI_METHOD_NEXT_ARGUMENT(outer);
        out->Length = (ULONG)((PUCHAR)outer - (PUCHAR)out);
    }
    assert(out->Length <= storageBytes);
    *outLen = out->Length;
}

static void BuildWdkDsmBuffer(ULONG *storage, size_t storageBytes, const UCHAR *bytes, USHORT len, ULONG *outLen)
{
    PACPI_EVAL_OUTPUT_BUFFER out = (PACPI_EVAL_OUTPUT_BUFFER)storage;
    PACPI_METHOD_ARGUMENT arg = out->Argument;
    memset(storage, 0, storageBytes);
    out->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
    out->Count = 1;
    arg->Type = ACPI_METHOD_ARGUMENT_BUFFER;
    arg->DataLength = len;
    if (len > 0 && bytes) memcpy(arg->Data, bytes, len);
    out->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(arg) - (PUCHAR)out);
    assert(out->Length <= storageBytes);
    *outLen = out->Length;
}

static void BuildWdkDsmInteger(ULONG *storage, size_t storageBytes, ULONG value, ULONG *outLen)
{
    PACPI_EVAL_OUTPUT_BUFFER out = (PACPI_EVAL_OUTPUT_BUFFER)storage;
    PACPI_METHOD_ARGUMENT arg = out->Argument;
    memset(storage, 0, storageBytes);
    out->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
    out->Count = 1;
    ACPI_METHOD_SET_ARGUMENT_INTEGER(arg, value);
    out->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(arg) - (PUCHAR)out);
    assert(out->Length <= storageBytes);
    *outLen = out->Length;
}

static void BuildWdkWrddInput(ACPI_EVAL_INPUT_BUFFER_V1 *in)
{
    memset(in, 0, sizeof(*in));
    in->Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1;
    in->MethodName[0] = 'W';
    in->MethodName[1] = 'R';
    in->MethodName[2] = 'D';
    in->MethodName[3] = 'D';
}

static ULONG BuildWdkDsmComplexInput(ULONG *storage, size_t storageBytes, ULONG rev, ULONG func)
{
    /* Intel regulatory UUID {f21202bf-8f78-4dc6-a5b3-1f738e285ade} */
    static const UCHAR intelGuid[16] = {
        0xbf, 0x02, 0x12, 0xf2, 0x78, 0x8f, 0xc6, 0x4d,
        0xa5, 0xb3, 0x1f, 0x73, 0x8e, 0x28, 0x5a, 0xde
    };
    PACPI_EVAL_INPUT_BUFFER_COMPLEX_V1 in = (PACPI_EVAL_INPUT_BUFFER_COMPLEX_V1)storage;
    PACPI_METHOD_ARGUMENT a0, a1, a2, a3;
    memset(storage, 0, storageBytes);
    in->Signature = ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1;
    in->MethodName[0] = '_';
    in->MethodName[1] = 'D';
    in->MethodName[2] = 'S';
    in->MethodName[3] = 'M';
    in->ArgumentCount = 4;
    a0 = in->Argument;
    ACPI_METHOD_SET_ARGUMENT_BUFFER(a0, intelGuid, sizeof(intelGuid));
    a1 = ACPI_METHOD_NEXT_ARGUMENT(a0);
    ACPI_METHOD_SET_ARGUMENT_INTEGER(a1, rev);
    a2 = ACPI_METHOD_NEXT_ARGUMENT(a1);
    ACPI_METHOD_SET_ARGUMENT_INTEGER(a2, func);
    a3 = ACPI_METHOD_NEXT_ARGUMENT(a2);
    a3->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
    a3->DataLength = 0;
    in->Size = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(a3) - (PUCHAR)in);
    assert(in->Size <= storageBytes);
    return in->Size;
}

typedef enum {
    DsmCaseBuf0 = 0,
    DsmCaseInt0,
    DsmCaseBuf03IntFn1Clear,
    DsmCaseBuf03BufFn1Clear,
    DsmCaseInt03,
    DsmCaseBufEmpty,
    DsmCaseBufNoBit0,
    DsmCaseFn1Int256Len4,
    DsmCaseFn1Int256Len1
} WdkDsmSnapCase;

static MarcoUefiVarResult SnapReadNoUefi(void *ctx, const char *n, uint8_t *b, size_t cap, size_t *ol, int32_t *oe)
{
    (void)ctx; (void)n; (void)b; (void)cap;
    *ol = 0; *oe = 0;
    return MarcoUefiVarAbsent;
}
static int SnapReadNoGeo(void *ctx, uint16_t *g) { (void)ctx; (void)g; return 0; }
static int32_t SnapVerifyLeafOk(void *ctx, int *f) { (void)ctx; *f = 1; return 0; }
static MarcoAcpiEvalResult SnapEvalOnlyWrdd(void *ctx, const char *m, uint8_t *b, size_t cap, size_t *ol)
{
    ULONG tmp[32];
    ULONG n = 0;
    const ULONG mcc[1] = { 0x434eu };
    (void)ctx;
    *ol = 0;
    if (!strcmp(m, "WRDD")) {
        BuildWdkWifiPkg(tmp, sizeof(tmp), 0u, 7u, mcc, 1u, 0, &n);
        assert(cap >= n);
        memcpy(b, tmp, n);
        *ol = n;
        return MarcoAcpiEvalPresent;
    }
    return MarcoAcpiEvalAbsent;
}
static MarcoAcpiEvalResult SnapEvalWdkDsm(void *ctx, uint32_t rev, uint32_t fn, uint8_t *b, size_t cap, size_t *ol)
{
    WdkDsmSnapCase c = *(const WdkDsmSnapCase *)ctx;
    ULONG tmp[32];
    ULONG n = 0;
    (void)rev;
    *ol = 0;
    if (fn == 0u) {
        if (c == DsmCaseBuf0) {
            const UCHAR z = 0u;
            BuildWdkDsmBuffer(tmp, sizeof(tmp), &z, 1u, &n);
        } else if (c == DsmCaseInt0) {
            BuildWdkDsmInteger(tmp, sizeof(tmp), 0u, &n);
        } else if (c == DsmCaseInt03) {
            BuildWdkDsmInteger(tmp, sizeof(tmp), 3u, &n);
        } else if (c == DsmCaseBufEmpty) {
            BuildWdkDsmBuffer(tmp, sizeof(tmp), NULL, 0u, &n);
        } else if (c == DsmCaseBufNoBit0) {
            const UCHAR m = 0x02u;
            BuildWdkDsmBuffer(tmp, sizeof(tmp), &m, 1u, &n);
        } else {
            const UCHAR m = 0x03u;
            BuildWdkDsmBuffer(tmp, sizeof(tmp), &m, 1u, &n);
        }
        assert(cap >= n);
        memcpy(b, tmp, n);
        *ol = n;
        return MarcoAcpiEvalPresent;
    }
    if (fn == 1u) {
        if (c == DsmCaseBuf03IntFn1Clear || c == DsmCaseInt03) {
            BuildWdkDsmInteger(tmp, sizeof(tmp), 0u, &n);
        } else if (c == DsmCaseBuf03BufFn1Clear) {
            const UCHAR z = 0u;
            BuildWdkDsmBuffer(tmp, sizeof(tmp), &z, 1u, &n);
        } else if (c == DsmCaseFn1Int256Len4 || c == DsmCaseFn1Int256Len1) {
            PACPI_EVAL_OUTPUT_BUFFER o = (PACPI_EVAL_OUTPUT_BUFFER)tmp;
            BuildWdkDsmInteger(tmp, sizeof(tmp), 256u, &n);
            if (c == DsmCaseFn1Int256Len1) o->Argument[0].DataLength = 1u;
        } else {
            return MarcoAcpiEvalAbsent;
        }
        assert(cap >= n);
        memcpy(b, tmp, n);
        *ol = n;
        return MarcoAcpiEvalPresent;
    }
    return MarcoAcpiEvalAbsent;
}

int main(void)
{
    ULONG pkgBuf[512];
    ULONG dsmBuf[64];
    ULONG complexInBuf[64];
    ULONG len = 0;
    uint32_t rev = 0;
    int found = 0, wrdsEn = 0, wrdsDis = 0;
    uint16_t mcc = 0;
    uint64_t fields[8] = { 0 };
    size_t captured = 0, total = 0;
    MarcoPlatformSourceDisposition disp = MarcoPlatDispNotInvoked;
    MarcoAcpiDsmValue dsmVal;

    /* 0. Compile-time & runtime verification of exact WDK 10.0.26100 V1 signatures & IOCTL */
    assert((uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1 == 0x42696541u);
    assert((uint32_t)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1 == 0x43696541u);
    assert((uint32_t)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1 == 0x426f6541u);
    assert((uint32_t)IOCTL_ACPI_EVAL_METHOD_V1 == 0x0032c004u);
    assert((uint32_t)MarcoAcpiEvalInputSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1);
    assert((uint32_t)MarcoAcpiEvalInputComplexSigV1 == (uint32_t)ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE_V1);
    assert((uint32_t)MarcoAcpiEvalOutputSigV1 == (uint32_t)ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1);
    assert((uint32_t)MarcoAcpiIoctlEvalMethodV1 == (uint32_t)IOCTL_ACPI_EVAL_METHOD_V1);

    /* Verify WDK simple WRDD input (8 B, 0x42696541) and complex _DSM input (0x43696541) */
    {
        ACPI_EVAL_INPUT_BUFFER_V1 wrddIn;
        ULONG dsmInSize;
        PACPI_EVAL_INPUT_BUFFER_COMPLEX_V1 dsmIn = (PACPI_EVAL_INPUT_BUFFER_COMPLEX_V1)complexInBuf;
        BuildWdkWrddInput(&wrddIn);
        assert(sizeof(wrddIn) == 8u);
        assert(wrddIn.Signature == 0x42696541u);
        assert(memcmp(wrddIn.MethodName, "WRDD", 4u) == 0);

        dsmInSize = BuildWdkDsmComplexInput(complexInBuf, sizeof(complexInBuf), 0u, 0u);
        assert(dsmIn->Signature == 0x43696541u);
        assert(memcmp(dsmIn->MethodName, "_DSM", 4u) == 0);
        assert(dsmIn->ArgumentCount == 4u);
        assert(dsmInSize == dsmIn->Size && dsmInSize == (16u + 20u + 8u + 8u + 8u));
    }

    /* 1. Valid WDK WRDD (40 B, Count=2) & outer-wrapped single-package WRDD (Count=1) */
    {
        const ULONG wrddVal[1] = { 0x434eu };
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, wrddVal, 1u, 0, &len);
        assert(len == 40u);
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 1);
        assert(rev == 0u && found == 1 && captured == 1u && total == 1u && fields[0] == 0x434eu);
        assert(MarcoAcpiCheckTableOutputEx("WRDD", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
        assert(mcc == 0x434eu && disp == MarcoPlatDispValidMcc);

        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, wrddVal, 1u, 1, &len);
        assert(MarcoAcpiCheckTableOutputEx("WRDD", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
        assert(mcc == 0x434eu && disp == MarcoPlatDispValidMcc);

        /* WRDD rev=0 non-Wi-Fi domain -> AbsentWifiDomain (0); rev=42 non-Wi-Fi domain -> UnsupportedFormat (0xC00000BB)! */
        {
            const ULONG foreignVal[1] = { 0x8000u };
            BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 0x80000000u, foreignVal, 1u, 0, &len);
            assert(MarcoAcpiCheckTableOutputEx("WRDD", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
            assert(disp == MarcoPlatDispAbsentWifiDomain && found == 0);

            BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 42u, 0x80000000u, foreignVal, 1u, 0, &len);
            assert(MarcoAcpiCheckTableOutputEx("WRDD", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == MARCO_STATUS_NOT_SUPPORTED);
            assert(disp == MarcoPlatDispUnsupportedFormat);
        }
    }

    /* 2. P1-1: WDK V1 INTEGER width enforcement (ULONG == 4 B) on SPLC, WRDD & _DSM */
    {
        const ULONG splcZero[2] = { 0u, 0u };
        const ULONG splc256[2] = { 256u, 0u };
        const USHORT badLens[4] = { 0u, 1u, 2u, 3u };
        PACPI_EVAL_OUTPUT_BUFFER out = (PACPI_EVAL_OUTPUT_BUFFER)pkgBuf;
        PACPI_METHOD_ARGUMENT pkgArg, domArg, limitArg;
        size_t i;

        /* Positive 4 B limit=0 -> ValidClear (0x00000000) */
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, splcZero, 2u, 0, &len);
        assert(MarcoAcpiCheckTableOutputEx("SPLC", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
        assert(disp == MarcoPlatDispValidClear);

        /* Positive 4 B limit=256 -> ValidRestricted (0xC00000BB) */
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, splc256, 2u, 0, &len);
        assert(MarcoAcpiCheckTableOutputEx("SPLC", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == MARCO_STATUS_NOT_SUPPORTED);
        assert(disp == MarcoPlatDispValidRestricted);

        /* Negative: keep same 256 data bytes, mutate DataLength to 0/1/2/3 -> MUST reject (0xC0000186), NEVER ValidClear! */
        pkgArg = ACPI_METHOD_NEXT_ARGUMENT(out->Argument);
        domArg = (PACPI_METHOD_ARGUMENT)pkgArg->Data;
        limitArg = ACPI_METHOD_NEXT_ARGUMENT(domArg);
        for (i = 0; i < 4u; ++i) {
            limitArg->DataLength = badLens[i];
            assert(MarcoAcpiCheckTableOutputEx("SPLC", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
            assert(disp == MarcoPlatDispEvalError);
        }

        /* Negative: 8-byte V1 INTEGER (non-ULONG width) MUST also be rejected */
        memset(pkgBuf, 0, sizeof(pkgBuf));
        out->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
        out->Count = 2;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(out->Argument, 0u);
        pkgArg = ACPI_METHOD_NEXT_ARGUMENT(out->Argument);
        pkgArg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
        domArg = (PACPI_METHOD_ARGUMENT)pkgArg->Data;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(domArg, 7u);
        limitArg = ACPI_METHOD_NEXT_ARGUMENT(domArg);
        limitArg->Type = ACPI_METHOD_ARGUMENT_INTEGER;
        limitArg->DataLength = 8u; /* Non-canonical V1 width */
        {
            PACPI_METHOD_ARGUMENT timeArg = ACPI_METHOD_NEXT_ARGUMENT(limitArg);
            ACPI_METHOD_SET_ARGUMENT_INTEGER(timeArg, 0u);
            pkgArg->DataLength = (USHORT)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(timeArg) - (PUCHAR)domArg);
            out->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(pkgArg) - (PUCHAR)out);
        }
        assert(MarcoAcpiCheckTableOutputEx("SPLC", (const uint8_t *)pkgBuf, out->Length, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == MARCO_STATUS_DEVICE_PROTOCOL_ERROR);
        assert(disp == MarcoPlatDispEvalError);

        /* Non-canonical widths on _DSM INTEGER (0/1/2/3/8) rejected; 4-byte INTEGER accepted by low-level parser */
        for (i = 0; i < 4u; ++i) {
            BuildWdkDsmInteger(dsmBuf, sizeof(dsmBuf), 256u, &len);
            ((PACPI_EVAL_OUTPUT_BUFFER)dsmBuf)->Argument[0].DataLength = badLens[i];
            assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, len, &dsmVal) == 0);
        }
        memset(dsmBuf, 0, sizeof(dsmBuf));
        {
            PACPI_EVAL_OUTPUT_BUFFER d8 = (PACPI_EVAL_OUTPUT_BUFFER)dsmBuf;
            d8->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
            d8->Count = 1;
            d8->Argument[0].Type = ACPI_METHOD_ARGUMENT_INTEGER;
            d8->Argument[0].DataLength = 8u;
            d8->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(d8->Argument) - (PUCHAR)d8);
            assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, d8->Length, &dsmVal) == 0);
        }
    }

    /* 3. Valid WDK full-size WRDS rev 2 (45 fields) & EWRD rev 2 (134 fields) */
    {
        ULONG zeros[134] = { 0 };
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 2u, 7u, zeros, 45u, 0, &len);
        assert(MarcoAcpiCheckTableOutputEx("WRDS", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
        assert(!wrdsEn && wrdsDis == 1 && total == 45u && disp == MarcoPlatDispValidClear);

        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 2u, 7u, zeros, 134u, 0, &len);
        assert(MarcoAcpiCheckTableOutputEx("EWRD", (const uint8_t *)pkgBuf, len, &wrdsEn, &wrdsDis, &mcc, &rev, &found, &total, &disp) == 0);
        assert(total == 134u && disp == MarcoPlatDispValidClear);
    }

    /* 4. P1-2 & short-frame init: _DSM Function 0 MUST return non-empty Buffer (INTEGER rejected) */
    {
        uint8_t scratch[4096];
        MarcoUmdfPlatformProviderOps ops = { SnapReadNoUefi, SnapReadNoGeo, SnapVerifyLeafOk, SnapEvalOnlyWrdd, SnapEvalWdkDsm };
        MarcoUmdfPlatformSnapshot snap;
        WdkDsmSnapCase tc;

        /* Short frame (< 20 B) MUST zero valOut even when pre-seeded */
        {
            uint8_t shortFrame[12] = { 0 };
            memset(&dsmVal, 0, sizeof(dsmVal));
            dsmVal.dataLen = 12345u;
            assert(MarcoAcpiParseDsmOutputV1(shortFrame, sizeof(shortFrame), &dsmVal) == 0);
            assert(dsmVal.dataLen == 0u);
        }

        tc = DsmCaseBuf0;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == 0 && snap.sarState == MarcoPlatSarVerifiedClear && snap.dsmEvaluatedMask == 1u);

        tc = DsmCaseInt0;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && snap.sarState == MarcoPlatSarError && snap.dsmEvaluatedMask == 0u);

        tc = DsmCaseBuf03IntFn1Clear;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == 0 && snap.sarState == MarcoPlatSarVerifiedClear && snap.dsmEvaluatedMask == 3u);

        tc = DsmCaseBuf03BufFn1Clear;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == 0 && snap.sarState == MarcoPlatSarVerifiedClear && snap.dsmEvaluatedMask == 3u);

        tc = DsmCaseInt03;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && snap.sarState == MarcoPlatSarError && snap.dsmEvaluatedMask == 0u);

        tc = DsmCaseBufEmpty;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && snap.sarState == MarcoPlatSarError && snap.dsmEvaluatedMask == 0u);

        tc = DsmCaseBufNoBit0;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && snap.sarState == MarcoPlatSarError && snap.dsmEvaluatedMask == 0u);

        tc = DsmCaseFn1Int256Len4;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_NOT_SUPPORTED && snap.sarState == MarcoPlatSarRestricted);

        tc = DsmCaseFn1Int256Len1;
        MarcoCollectPlatformSnapshot(&tc, &ops, scratch, sizeof(scratch), &snap);
        assert(snap.acpiPlatformStatus == MARCO_STATUS_DEVICE_PROTOCOL_ERROR && snap.sarState == MarcoPlatSarError);
    }

    /* 5. Retained negative ABI checks: old signature 0x41656942, V2 signature, Count mismatch, high bits */
    {
        const ULONG wrddVal[1] = { 0x434eu };
        const UCHAR one = 1u;
        const UCHAR f0Bit64[9] = { 0x01u, 0, 0, 0, 0, 0, 0, 0, 0x01u };
        const UCHAR f1TailNz[9] = { 0, 0, 0, 0, 0, 0, 0, 0, 0x01u };
        PACPI_EVAL_OUTPUT_BUFFER pkg = (PACPI_EVAL_OUTPUT_BUFFER)pkgBuf;
        PACPI_EVAL_OUTPUT_BUFFER dsm = (PACPI_EVAL_OUTPUT_BUFFER)dsmBuf;

        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, wrddVal, 1u, 0, &len);
        pkg->Signature = 0x41656942u;
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 0);
        pkg->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V2;
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 0);

        BuildWdkDsmBuffer(dsmBuf, sizeof(dsmBuf), &one, 1u, &len);
        dsm->Signature = 0x41656942u;
        assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, len, &dsmVal) == 0);
        dsm->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V2;
        assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, len, &dsmVal) == 0);

        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, wrddVal, 1u, 0, &len);
        pkg->Count = 3;
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 0);
        pkg->Count = 1;
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 0);
        pkg->Count = 0;
        assert(MarcoAcpiParseWifiPkgV1Ex((const uint8_t *)pkgBuf, len, &rev, &found, fields, 8u, &captured, &total) == 0);

        BuildWdkDsmBuffer(dsmBuf, sizeof(dsmBuf), f0Bit64, 9u, &len);
        assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, len, &dsmVal) == 1);
        assert(dsmVal.dataLen == 9u && dsmVal.low64 == 1u && dsmVal.hasHighNonZero == 1 && dsmVal.anyNonZero == 1);

        BuildWdkDsmBuffer(dsmBuf, sizeof(dsmBuf), f1TailNz, 9u, &len);
        assert(MarcoAcpiParseDsmOutputV1((const uint8_t *)dsmBuf, len, &dsmVal) == 1);
        assert(dsmVal.dataLen == 9u && dsmVal.low64 == 0u && dsmVal.hasHighNonZero == 1 && dsmVal.anyNonZero == 1);
    }

    /* 6. Candidate A-1 WRDD contract parity checks (via acpi_a1_wrdd_contract.h) */
    {
        const ULONG wrddVal[1] = { 0x434eu };
        const ULONG foreignVal[1] = { 0x8000u };
        MarcoA1RunObservation obs;
        MarcoA1RunDecision dec;

        /* 6a. Normal in-flight wait MUST NOT allow early handback */
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassInFlightWaiting && dec.safeToInitiateHandback == 0u && dec.eligibleForOptionBFallbackReview == 0u);

        /* 6b. rev=42 + non-Wi-Fi domain MUST be CompletedUnknownWrddFormat, NEVER TargetValidWrdd */
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 42u, 0x80000000u, foreignVal, 1u, 0, &len);
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        obs.actualCompletionObserved = 1u; obs.handbackRestoredHealthyIntel = 1u; obs.completionNtStatus = 0;
        obs.rawOutput = (const uint8_t *)pkgBuf; obs.rawOutputLen = len;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassCompletedUnknownWrddFormat && dec.wrddDecode.envelopeValid == 1u && dec.wrddSemanticValid == 0u);

        /* 6c. Completed buffer overflow 0x80000005 -> CompletedBufferOverflow (not UnknownInFlight) */
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        obs.actualCompletionObserved = 1u; obs.handbackRestoredHealthyIntel = 1u; obs.completionNtStatus = (int32_t)0x80000005u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassCompletedBufferOverflow && dec.preservedCompletionStatus == (int32_t)0x80000005u && dec.eligibleForOptionBFallbackReview == 0u);

        /* 6d. Late success after 2s deadline */
        BuildWdkWifiPkg(pkgBuf, sizeof(pkgBuf), 0u, 7u, wrddVal, 1u, 0, &len);
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        obs.requestDeadline2sReached = 1u; obs.actualCompletionObserved = 1u; obs.handbackRestoredHealthyIntel = 1u;
        obs.completionNtStatus = 0; obs.rawOutput = (const uint8_t *)pkgBuf; obs.rawOutputLen = len;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassTargetValidWrdd && dec.wrddSemanticValid == 1u && dec.preservedCompletionStatus == 0);

        /* 6e. STATUS_OBJECT_NAME_NOT_FOUND -> MethodNotInstantiated, NEVER Option B */
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        obs.actualCompletionObserved = 1u; obs.handbackRestoredHealthyIntel = 1u; obs.completionNtStatus = (int32_t)0xC0000034u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassMethodNotInstantiated && dec.eligibleForOptionBFallbackReview == 0u);

        /* 6f. Policy 1 transport denial requires confirmed healthy handback for Option B */
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = 1u; obs.targetPdoVerified = 1u; obs.requestFormatted = 1u; obs.requestSubmitted = 1u;
        obs.actualCompletionObserved = 1u; obs.handbackRestoredHealthyIntel = 0u; obs.completionNtStatus = (int32_t)0xC0000010u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassTargetTransportDenied && dec.eligibleForOptionBFallbackReview == 0u);
        obs.handbackRestoredHealthyIntel = 1u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassTargetTransportDenied && dec.eligibleForOptionBFallbackReview == 1u);
    }

    puts("WDK 10.0.26100 ACPI V1 (0x42696541/0x43696541/0x426F6541/0x0032C004) width, DSM F0 type, and A-1 offline contract checks passed.");
    return 0;
}

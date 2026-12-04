/* SPDX-License-Identifier: GPL-3.0-only */
/* Standalone zero-TX Candidate A-1 UMDF 2.33 driver (v0.2.0.18):
 * single-instance, single-shot asynchronous read-only WRDD evaluation against
 * the default local PCI+ACPI PDO I/O target.
 *
 * Concurrency, cancel, generation & target-binding guarantees:
 *  - Single-completer guarantee: WdfRequestUnmarkCancelable is synchronized
 *    under ctx->ProbeLock with A1EvtUserRequestCancel; WdfRequestComplete* is
 *    ALWAYS invoked outside ProbeLock by the unique winning completer.
 *  - All non-success returns from WdfRequestMarkCancelableEx are handled
 *    cleanly without forwarding or double-completing.
 *  - Local setup failures (WdfRequestCreate/WdfMemoryCreate/WdfTimerCreate/
 *    WdfIoTargetFormatRequestForIoctl) keep requestFormatted=0, requestSubmitted=0,
 *    frameworkRejectedBeforeForward=0, actualCompletionObserved=0.
 *  - WdfRequestSend == FALSE strictly records requestFormatted=1,
 *    frameworkRejectedBeforeForward=1, requestSubmitted=0,
 *    actualCompletionObserved=0, completionStatusValid=0, and preserves the
 *    verbatim WDF send-failure NTSTATUS in formatNtStatus.
 *  - acpiReq is explicitly parented to WDFDEVICE (reqAttrs.ParentObject=device),
 *    and lower input/output WDFMEMORY objects plus the per-attempt 2,000 ms
 *    WDFTIMER are parented to acpiReq so WDF's WDFDEVICE ancestor invariant is
 *    satisfied, stale callbacks NEVER touch a newer request or timer, and lower
 *    buffers stay valid until A1AcpiCompletionRoutine.
 *  - ProbeExecuted is initialized once in A1DeviceAdd and NEVER reset by
 *    A1PrepareHardware re-entry (at most one lower send per authorization).
 *  - A1VerifyHardwareIdAndRecordPdo requires BOTH exact AX101 HWID AND a valid
 *    \Device\... PhysicalDeviceObjectName (fail-closed if PDO name is missing).
 *  - Handle-bound identity & arrival-epoch verification (v2 contract):
 *    MarcoA1IoctlQueryIdentity returns read-only (PnpEpoch, DeviceInstanceToken,
 *    ArrivalEpochToken, PdoNameAscii) on the open handle without touching ACPI;
 *    MarcoA1IoctlEvalWrdd requires caller-supplied expected PDO + tokens + epoch
 *    to exact-match the active WDFDEVICE arrival epoch BEFORE ProbeExecuted and
 *    BEFORE WdfRequestSend (rejecting any re-arrival/replacement with
 *    STATUS_DEVICE_REMOVED and 0 lower WRDD sends).
 *
 * Strictly excludes ALL firmware loading, AWE physical pages, BAR0 MMIO mapping,
 * MSI interrupts, DMA enablers, Q0 command rings, and wireless TX code. */

#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winioctl.h>
#include <acpiioct.h>
#ifdef MARCO_A1_WDF_MOCK_HARNESS
/* Offline test harness supplies controllable WDF DDI stubs before including this TU. */
#else
#include <wdf.h>
#include <winmeta.h>
#include <TraceLoggingProvider.h>
#endif
#include "acpi_a1_wrdd_contract.h"

static const GUID MarcoAx101AcpiA1InterfaceGuid = MARCO_AX101_ACPI_A1_INTERFACE_GUID_INIT;

#ifndef MARCO_A1_WDF_MOCK_HARNESS
#if UMDF_VERSION_MAJOR != 2 || UMDF_VERSION_MINOR != 33 || UMDF_MINIMUM_VERSION_REQUIRED != 33
#error Candidate A-1 ACPI probe requires UMDF 2.33 dedicated target.
#endif
#endif

#ifndef MARCO_A1_COMPILED_POLICY_MODE
#define MARCO_A1_COMPILED_POLICY_MODE MarcoA1PolicyAllowNullFile
#endif

#ifndef MARCO_A1_WDF_MOCK_HARNESS
TRACELOGGING_DEFINE_PROVIDER(AcpiA1ProbeTraceProvider, "MarcoDrop.AX101.AcpiA1Probe",
    (0x6e41a101, 0x2b73, 0x41a1, 0x89, 0x31, 0x0a, 0x77, 0x43, 0x52, 0x57, 0x44));
#endif

static const WCHAR ExpectedAx101HardwareId[] =
    L"PCI\\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11";

enum {
    A1UserStateNone = 0u,
    A1UserStateArmedNotCancelable = 1u,
    A1UserStateCancelable = 2u,
    A1UserStateCompleted = 3u
};

typedef struct _ACPI_A1_DEVICE_CONTEXT {
    BOOLEAN HardwareIdVerified;
    BOOLEAN PdoNameVerified;
    volatile LONG ProbeExecuted;   /* Set ONCE across the device lifetime; NEVER reset by PrepareHardware! */
    volatile LONG Removed;
    SRWLOCK ProbeLock;
    uint32_t PnpEpoch;             /* Monotonic across PrepareHardware / ReleaseHardware / SurpriseRemoval */
    uint64_t DeviceInstanceToken;  /* Unique non-zero token per WDFDEVICE instance (set in A1DeviceAdd) */
    uint64_t ArrivalEpochToken;    /* Unique non-zero token per active A1PrepareHardware epoch (0 when removed) */
    uint64_t PrepareHardwareUtc100ns; /* Precise UTC FILETIME at active A1PrepareHardware */
    uint64_t ActiveGeneration;     /* Monotonic per lower ACPI request attempt */
    WDFREQUEST PendingUserRequest;
    MarcoA1WrddProbeRecord *PendingUserRecord;
    uint8_t UserReqState;
    uint8_t RequestDeadline2sReached;
    uint8_t CancelRequestedOrObserved;
    uint8_t UserCancelled;
    WDFREQUEST ActiveAcpiRequest;
    WDFTIMER ActiveDeadlineTimer;
    uint32_t ActiveSeqNo;
    uint64_t SendStartUtc100ns;
    uint64_t RequestDeadline2sUtc100ns;
    uint64_t CancelObservedUtc100ns;
    char PdoNameAscii[96];
} ACPI_A1_DEVICE_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(ACPI_A1_DEVICE_CONTEXT, AcpiA1Context)

typedef struct _ACPI_A1_SUBREQ_CONTEXT {
    WDFDEVICE Device;
    WDFMEMORY OutMemory;
    WDFTIMER Deadline2sTimer;
    uint64_t RequestGeneration;
    uint32_t PnpEpoch;
    uint32_t SeqNo;
} ACPI_A1_SUBREQ_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(ACPI_A1_SUBREQ_CONTEXT, AcpiA1SubReqContext)

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD A1DriverUnload;
EVT_WDF_DRIVER_DEVICE_ADD A1DeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE A1PrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE A1ReleaseHardware;
EVT_WDF_DEVICE_SURPRISE_REMOVAL A1SurpriseRemoval;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL A1IoDeviceControl;
EVT_WDF_TIMER A1Deadline2sTimerFunc;
EVT_WDF_REQUEST_CANCEL A1EvtUserRequestCancel;
EVT_WDF_REQUEST_COMPLETION_ROUTINE A1AcpiCompletionRoutine;

/* Use a constant source filename instead of __FILE__ so /Brepro builds remain
 * 100% byte-for-byte reproducible across independent checkout paths. */
#define A1ObjectReference(Handle)   WdfObjectReferenceActual((Handle), NULL, __LINE__, "acpi_a1_probe.c")
#define A1ObjectDereference(Handle) WdfObjectDereferenceActual((Handle), NULL, __LINE__, "acpi_a1_probe.c")

static volatile LONG64 gA1EpochTokenSeq = 0;

static uint64_t A1PreciseUtc100ns(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

static uint64_t A1NextUniqueToken(WDFDEVICE device)
{
    uint64_t seq = (uint64_t)InterlockedIncrement64(&gA1EpochTokenSeq);
    uint64_t now = A1PreciseUtc100ns();
    uint64_t mix = (now ^ ((uint64_t)(uintptr_t)device * 0x9e3779b97f4a7c15ull)) ^ (seq << 40) ^ seq;
    return (mix != 0u) ? mix : (seq | 1ull);
}

static char A1AsciiToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static BOOLEAN A1AsciiPdoMatches(const char *expectedBuf, size_t expectedCap, const char *actualPdo)
{
    size_t i = 0u;
    static const char prefix[] = "\\device\\";
    if (!expectedBuf || !actualPdo || expectedCap <= 9u) return FALSE;
    for (i = 0u; i < expectedCap; ++i) {
        char e = expectedBuf[i];
        char a = actualPdo[i];
        if (e == '\0' && a == '\0') {
            return (i > 8u) ? TRUE : FALSE;
        }
        if (e == '\0' || a == '\0') return FALSE;
        if ((unsigned char)e < 0x20u || (unsigned char)e >= 0x7fu) return FALSE;
        if (A1AsciiToLower(e) != A1AsciiToLower(a)) return FALSE;
        if (i < 8u && A1AsciiToLower(e) != prefix[i]) return FALSE;
    }
    return FALSE; /* missing NUL terminator */
}

static void A1TryCancelActiveAcpiRequest(ACPI_A1_DEVICE_CONTEXT *ctx,
    uint64_t expectedGeneration, BOOLEAN matchGeneration, BOOLEAN markDeadline2s)
{
    WDFREQUEST localAcpiReq = NULL;
    uint64_t now = A1PreciseUtc100ns();

    AcquireSRWLockExclusive(&ctx->ProbeLock);
    if (matchGeneration && (ctx->ActiveGeneration != expectedGeneration || ctx->ActiveAcpiRequest == NULL)) {
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        return;
    }
    if (markDeadline2s) {
        ctx->RequestDeadline2sReached = 1u;
    }
    if (ctx->CancelRequestedOrObserved == 0u) {
        ctx->CancelRequestedOrObserved = 1u;
        ctx->CancelObservedUtc100ns = now;
    }
    if (ctx->ActiveAcpiRequest != NULL) {
        localAcpiReq = ctx->ActiveAcpiRequest;
        A1ObjectReference(localAcpiReq);
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);

    if (localAcpiReq != NULL) {
        (void)WdfRequestCancelSentRequest(localAcpiReq);
        A1ObjectDereference(localAcpiReq);
    }
}

static NTSTATUS A1VerifyHardwareIdAndRecordPdo(WDFDEVICE device, ACPI_A1_DEVICE_CONTEXT *ctx)
{
    WCHAR ids[512];
    WCHAR pdoWide[96];
    ULONG bytes = 0;
    NTSTATUS status;
    size_t i;

    ctx->HardwareIdVerified = FALSE;
    ctx->PdoNameVerified = FALSE;
    memset(ctx->PdoNameAscii, 0, sizeof(ctx->PdoNameAscii));

    status = WdfDeviceQueryProperty(device, DevicePropertyHardwareID, sizeof(ids), ids, &bytes);
    if (!NT_SUCCESS(status)) return status;
    if (bytes < sizeof(ExpectedAx101HardwareId) + sizeof(WCHAR) ||
        bytes > sizeof(ids) || (bytes % sizeof(WCHAR)) != 0 ||
        ids[bytes / sizeof(WCHAR) - 1] != 0 ||
        ids[bytes / sizeof(WCHAR) - 2] != 0 ||
        ids[ARRAYSIZE(ExpectedAx101HardwareId) - 1] != 0 ||
        CompareStringOrdinal(ids, ARRAYSIZE(ExpectedAx101HardwareId) - 1,
                             ExpectedAx101HardwareId, ARRAYSIZE(ExpectedAx101HardwareId) - 1,
                             TRUE) != CSTR_EQUAL) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    ctx->HardwareIdVerified = TRUE;

    bytes = 0;
    memset(pdoWide, 0, sizeof(pdoWide));
    status = WdfDeviceQueryProperty(device, DevicePropertyPhysicalDeviceObjectName,
        sizeof(pdoWide) - sizeof(WCHAR), pdoWide, &bytes);
    if (!NT_SUCCESS(status) || bytes < 18u || (bytes % sizeof(WCHAR)) != 0 ||
        CompareStringOrdinal(pdoWide, 8, L"\\Device\\", 8, TRUE) != CSTR_EQUAL) {
        /* Fail closed when concrete PDO identity cannot be confirmed. */
        return NT_SUCCESS(status) ? STATUS_DEVICE_CONFIGURATION_ERROR : status;
    }
    for (i = 0; i + 1u < sizeof(ctx->PdoNameAscii) && pdoWide[i] != 0; ++i) {
        if (pdoWide[i] < 0x20 || pdoWide[i] >= 0x7f) {
            memset(ctx->PdoNameAscii, 0, sizeof(ctx->PdoNameAscii));
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        }
        ctx->PdoNameAscii[i] = (char)pdoWide[i];
    }
    ctx->PdoNameAscii[i] = '\0';
    if (i <= 8u) {
        memset(ctx->PdoNameAscii, 0, sizeof(ctx->PdoNameAscii));
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    ctx->PdoNameVerified = TRUE;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;
    (void)TraceLoggingRegister(AcpiA1ProbeTraceProvider);
    WDF_DRIVER_CONFIG_INIT(&config, A1DeviceAdd);
    config.EvtDriverUnload = A1DriverUnload;
    status = WdfDriverCreate(driverObject, registryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        TraceLoggingUnregister(AcpiA1ProbeTraceProvider);
    }
    return status;
}

_Use_decl_annotations_
VOID A1DriverUnload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    TraceLoggingUnregister(AcpiA1ProbeTraceProvider);
}

_Use_decl_annotations_
NTSTATUS A1DeviceAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG queueCfg;
    WDFDEVICE device;
    WDFQUEUE queue;
    ACPI_A1_DEVICE_CONTEXT *ctx;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(driver);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = A1PrepareHardware;
    pnp.EvtDeviceReleaseHardware = A1ReleaseHardware;
    pnp.EvtDeviceSurpriseRemoval = A1SurpriseRemoval;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, ACPI_A1_DEVICE_CONTEXT);
    status = WdfDeviceCreate(&init, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = AcpiA1Context(device);
    InitializeSRWLock(&ctx->ProbeLock);
    InterlockedExchange(&ctx->ProbeExecuted, 0);
    InterlockedExchange(&ctx->Removed, 1);
    ctx->DeviceInstanceToken = A1NextUniqueToken(device);
    ctx->ArrivalEpochToken = 0u;
    ctx->PrepareHardwareUtc100ns = 0u;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueCfg, WdfIoQueueDispatchSequential);
    queueCfg.EvtIoDeviceControl = A1IoDeviceControl;
    status = WdfIoQueueCreate(device, &queueCfg, WDF_NO_OBJECT_ATTRIBUTES, &queue);
    if (!NT_SUCCESS(status)) return status;

    return WdfDeviceCreateDeviceInterface(device, &MarcoAx101AcpiA1InterfaceGuid, NULL);
}

_Use_decl_annotations_
NTSTATUS A1PrepareHardware(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    ACPI_A1_DEVICE_CONTEXT *ctx = AcpiA1Context(device);
    NTSTATUS status;
    UNREFERENCED_PARAMETER(raw);
    UNREFERENCED_PARAMETER(translated);
    /* Strictly read-only ACPI probe: DO NOT map BAR0 MMIO, DO NOT connect interrupts.
     * NEVER reset ProbeExecuted here so single-shot authorization remains strictly <= 1
     * lower ACPI send across any PnP ReleaseHardware/PrepareHardware re-entry. */
    InterlockedExchange(&ctx->Removed, 1);
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    ctx->PnpEpoch += 1u;
    ctx->ArrivalEpochToken = 0u;
    ctx->PrepareHardwareUtc100ns = 0u;
    ReleaseSRWLockExclusive(&ctx->ProbeLock);
    status = A1VerifyHardwareIdAndRecordPdo(device, ctx);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    ctx->ArrivalEpochToken = A1NextUniqueToken(device);
    ctx->PrepareHardwareUtc100ns = A1PreciseUtc100ns();
    ReleaseSRWLockExclusive(&ctx->ProbeLock);
    InterlockedExchange(&ctx->Removed, 0);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS A1ReleaseHardware(WDFDEVICE device, WDFCMRESLIST translated)
{
    ACPI_A1_DEVICE_CONTEXT *ctx = AcpiA1Context(device);
    WDFTIMER localTimer = NULL;
    UNREFERENCED_PARAMETER(translated);
    InterlockedExchange(&ctx->Removed, 1);
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    ctx->PnpEpoch += 1u;
    ctx->ArrivalEpochToken = 0u;
    if (ctx->ActiveDeadlineTimer != NULL) {
        localTimer = ctx->ActiveDeadlineTimer;
        A1ObjectReference(localTimer);
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);
    if (localTimer != NULL) {
        (void)WdfTimerStop(localTimer, TRUE);
        A1ObjectDereference(localTimer);
    }
    A1TryCancelActiveAcpiRequest(ctx, 0u, FALSE, FALSE);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID A1SurpriseRemoval(WDFDEVICE device)
{
    ACPI_A1_DEVICE_CONTEXT *ctx = AcpiA1Context(device);
    WDFTIMER localTimer = NULL;
    InterlockedExchange(&ctx->Removed, 1);
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    ctx->PnpEpoch += 1u;
    ctx->ArrivalEpochToken = 0u;
    if (ctx->ActiveDeadlineTimer != NULL) {
        localTimer = ctx->ActiveDeadlineTimer;
        A1ObjectReference(localTimer);
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);
    if (localTimer != NULL) {
        (void)WdfTimerStop(localTimer, FALSE);
        A1ObjectDereference(localTimer);
    }
    A1TryCancelActiveAcpiRequest(ctx, 0u, FALSE, FALSE);
}

_Use_decl_annotations_
VOID A1Deadline2sTimerFunc(WDFTIMER timer)
{
    /* Timer is parented to its own acpiReq so stale timers only target their exact generation. */
    WDFREQUEST acpiReq = (WDFREQUEST)WdfTimerGetParentObject(timer);
    ACPI_A1_SUBREQ_CONTEXT *sub;
    ACPI_A1_DEVICE_CONTEXT *ctx;
    if (acpiReq == NULL) return;
    sub = AcpiA1SubReqContext(acpiReq);
    if (sub == NULL || sub->Device == NULL) return;
    ctx = AcpiA1Context(sub->Device);
    A1TryCancelActiveAcpiRequest(ctx, sub->RequestGeneration, TRUE, TRUE);
}

_Use_decl_annotations_
VOID A1EvtUserRequestCancel(WDFREQUEST request)
{
    WDFQUEUE queue = WdfRequestGetIoQueue(request);
    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    ACPI_A1_DEVICE_CONTEXT *ctx = AcpiA1Context(device);
    WDFREQUEST localAcpiReq = NULL;
    uint64_t now = A1PreciseUtc100ns();

    /* Synchronized under ProbeLock with WdfRequestUnmarkCancelable in completion/failure paths.
     * WDF invokes EvtRequestCancel iff unmark did not already win; therefore EvtRequestCancel
     * is ALWAYS the unique completer for this cancelled user request. */
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    if (ctx->PendingUserRequest == request) {
        ctx->PendingUserRequest = NULL;
        ctx->PendingUserRecord = NULL;
        ctx->UserReqState = A1UserStateCompleted;
    }
    ctx->UserCancelled = 1u;
    if (ctx->CancelRequestedOrObserved == 0u) {
        ctx->CancelRequestedOrObserved = 1u;
        ctx->CancelObservedUtc100ns = now;
    }
    if (ctx->ActiveAcpiRequest != NULL) {
        localAcpiReq = ctx->ActiveAcpiRequest;
        A1ObjectReference(localAcpiReq);
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);

    if (localAcpiReq != NULL) {
        (void)WdfRequestCancelSentRequest(localAcpiReq);
        A1ObjectDereference(localAcpiReq);
    }
    WdfRequestComplete(request, STATUS_CANCELLED);
}

_Use_decl_annotations_
VOID A1AcpiCompletionRoutine(WDFREQUEST acpiReq, WDFIOTARGET target,
    PWDF_REQUEST_COMPLETION_PARAMS params, WDFCONTEXT context)
{
    ACPI_A1_SUBREQ_CONTEXT *sub = AcpiA1SubReqContext(acpiReq);
    ACPI_A1_DEVICE_CONTEXT *ctx = (ACPI_A1_DEVICE_CONTEXT *)context;
    WDFREQUEST claimedUserReq = NULL;
    MarcoA1WrddProbeRecord *claimedRec = NULL;
    WDFMEMORY outMem = sub ? sub->OutMemory : NULL;
    WDFTIMER ownTimer = sub ? sub->Deadline2sTimer : NULL;
    uint64_t completionUtc = A1PreciseUtc100ns();
    uint64_t deadline2sUtc = 0u;
    uint64_t cancelUtc = 0u;
    uint8_t deadlineReached = 0u;
    uint8_t cancelObserved = 0u;
    uint32_t seqNo = sub ? sub->SeqNo : 0u;
    BOOLEAN matchesActive = FALSE;
    NTSTATUS ioStatus = params ? params->IoStatus.Status : WdfRequestGetStatus(acpiReq);
    ULONG_PTR infoBytes = params ? params->IoStatus.Information : WdfRequestGetInformation(acpiReq);
    uint32_t clampedInfo = (infoBytes > UINT32_MAX) ? UINT32_MAX : (uint32_t)infoBytes;
    uint32_t copyLen = (clampedInfo <= MarcoA1MaxRawBytes) ? clampedInfo : MarcoA1MaxRawBytes;

    UNREFERENCED_PARAMETER(target);

    /* Stop ONLY this attempt's own timer (parented to acpiReq), NEVER a newer attempt's timer! */
    if (ownTimer != NULL) {
        (void)WdfTimerStop(ownTimer, FALSE);
    }

    AcquireSRWLockExclusive(&ctx->ProbeLock);
    matchesActive = (sub != NULL &&
                     ctx->ActiveAcpiRequest == acpiReq &&
                     ctx->ActiveGeneration == sub->RequestGeneration);
    if (matchesActive) {
        ctx->ActiveAcpiRequest = NULL;
        if (ctx->ActiveDeadlineTimer == ownTimer) {
            ctx->ActiveDeadlineTimer = NULL;
        }
        deadline2sUtc = ctx->RequestDeadline2sUtc100ns;
        deadlineReached = ctx->RequestDeadline2sReached;
        cancelObserved = ctx->CancelRequestedOrObserved;
        cancelUtc = ctx->CancelObservedUtc100ns;

        if (ctx->PendingUserRequest != NULL && ctx->UserReqState == A1UserStateCancelable) {
            /* Hold ProbeLock across WdfRequestUnmarkCancelable so A1EvtUserRequestCancel
             * cannot complete PendingUserRequest concurrently; single-completer invariant! */
            NTSTATUS unmarkStatus = WdfRequestUnmarkCancelable(ctx->PendingUserRequest);
            if (unmarkStatus != STATUS_CANCELLED) {
                claimedUserReq = ctx->PendingUserRequest;
                claimedRec = ctx->PendingUserRecord;
                ctx->PendingUserRequest = NULL;
                ctx->PendingUserRecord = NULL;
                ctx->UserReqState = A1UserStateCompleted;
            }
        }
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);

    if (completionUtc >= deadline2sUtc && deadline2sUtc > 0u) {
        deadlineReached = 1u;
    }
    if ((ioStatus == STATUS_CANCELLED || ioStatus == STATUS_IO_TIMEOUT) && cancelObserved == 0u) {
        cancelObserved = 1u;
        cancelUtc = completionUtc;
    }

    (void)seqNo;
    TraceLoggingWrite(AcpiA1ProbeTraceProvider, "A1WrddEvalComplete",
        TraceLoggingLevel(WINEVENT_LEVEL_INFO),
        TraceLoggingUInt32((uint32_t)MARCO_A1_COMPILED_POLICY_MODE, "PolicyMode"),
        TraceLoggingUInt32(seqNo, "SeqNo"),
        TraceLoggingString(ctx->PdoNameAscii, "PdoName"),
        TraceLoggingUInt64(completionUtc, "CompletionUtc100ns"),
        TraceLoggingHexInt32((int32_t)ioStatus, "CompletionNtStatus"),
        TraceLoggingUInt32(clampedInfo, "InformationBytes"),
        TraceLoggingUInt8(deadlineReached, "Deadline2sReached"),
        TraceLoggingUInt8(cancelObserved, "CancelObserved"));

    if (claimedUserReq != NULL && claimedRec != NULL) {
        claimedRec->requestSubmitted = 1u;
        claimedRec->frameworkRejectedBeforeForward = 0u;
        claimedRec->actualCompletionUtc100ns = completionUtc;
        claimedRec->requestDeadline2sReached = deadlineReached;
        claimedRec->cancelRequestedOrObserved = cancelObserved;
        claimedRec->cancelObservedUtc100ns = cancelUtc;
        claimedRec->actualCompletionObserved = 1u;
        claimedRec->completionStatusValid = 1u;
        claimedRec->completionNtStatus = (int32_t)ioStatus;
        claimedRec->informationBytes = clampedInfo;
        claimedRec->rawOutputLength = 0u;
        if (copyLen > 0u && outMem != NULL) {
            size_t outMemSize = 0;
            PVOID outMemBuf = WdfMemoryGetBuffer(outMem, &outMemSize);
            if (outMemBuf != NULL && outMemSize > 0u) {
                if (copyLen > outMemSize) {
                    copyLen = (uint32_t)outMemSize;
                }
                memcpy(claimedRec->rawOutput, outMemBuf, copyLen);
                claimedRec->rawOutputLength = copyLen;
            }
        }
        WdfRequestCompleteWithInformation(claimedUserReq, STATUS_SUCCESS, sizeof(*claimedRec));
    }

    /* Deleting acpiReq automatically deletes its child inMem, outMem, and ownTimer objects. */
    WdfObjectDelete(acpiReq);
}

_Use_decl_annotations_
VOID A1IoDeviceControl(WDFQUEUE queue, WDFREQUEST request, size_t outputLength,
    size_t inputLength, ULONG ioControlCode)
{
    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    ACPI_A1_DEVICE_CONTEXT *ctx = AcpiA1Context(device);
    MarcoA1WrddRequest *reqIn = NULL;
    MarcoA1WrddProbeRecord *rec = NULL;
    WDFIOTARGET target;
    WDFREQUEST acpiReq = NULL;
    WDFMEMORY inMem = NULL, outMem = NULL;
    WDFTIMER attemptTimer = NULL;
    WDF_OBJECT_ATTRIBUTES reqAttrs;
    WDF_OBJECT_ATTRIBUTES memAttrs;
    WDF_OBJECT_ATTRIBUTES timerAttrs;
    WDF_TIMER_CONFIG timerCfg;
    ACPI_A1_SUBREQ_CONTEXT *sub = NULL;
    PVOID inBuf = NULL, outBuf = NULL;
    ACPI_EVAL_INPUT_BUFFER_V1 *acpiIn = NULL;
    uint64_t sendStartUtc, deadline2sUtc, attemptGen;
    uint32_t attemptEpoch, snapPnpEpoch = 0u;
    uint64_t snapDeviceToken = 0u, snapArrivalToken = 0u;
    NTSTATUS status;
    BOOLEAN sent;
    BOOLEAN epochMatched = FALSE;
    BOOLEAN cancelledBeforeSend = FALSE;
    BOOLEAN removedBeforeSend = FALSE;
    BOOLEAN needPostSendCancel = FALSE;

    if (ioControlCode == MarcoA1IoctlQueryIdentity) {
        MarcoA1IdentityResponse *idResp = NULL;
        BOOLEAN readyNow = FALSE;
        uint32_t idPnpEpoch = 0u;
        uint64_t idDevToken = 0u, idArrToken = 0u, idPrepUtc = 0u;
        uint8_t idExec = 0u;
        char idPdoCopy[96];

        if (outputLength < sizeof(MarcoA1IdentityResponse)) {
            WdfRequestComplete(request, STATUS_BUFFER_TOO_SMALL);
            return;
        }
        status = WdfRequestRetrieveOutputBuffer(request, sizeof(MarcoA1IdentityResponse), (PVOID *)&idResp, NULL);
        if (!NT_SUCCESS(status) || !idResp) {
            WdfRequestComplete(request, NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status);
            return;
        }
        memset(idPdoCopy, 0, sizeof(idPdoCopy));
        AcquireSRWLockExclusive(&ctx->ProbeLock);
        readyNow = (InterlockedCompareExchange(&ctx->Removed, 0, 0) == 0 &&
                    ctx->HardwareIdVerified &&
                    ctx->PdoNameVerified &&
                    ctx->PnpEpoch != 0u &&
                    ctx->DeviceInstanceToken != 0u &&
                    ctx->ArrivalEpochToken != 0u);
        if (readyNow) {
            idPnpEpoch = ctx->PnpEpoch;
            idDevToken = ctx->DeviceInstanceToken;
            idArrToken = ctx->ArrivalEpochToken;
            idPrepUtc = ctx->PrepareHardwareUtc100ns;
            idExec = (InterlockedCompareExchange(&ctx->ProbeExecuted, 0, 0) != 0) ? 1u : 0u;
            memcpy(idPdoCopy, ctx->PdoNameAscii, sizeof(idPdoCopy));
        }
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        if (!readyNow) {
            WdfRequestComplete(request, STATUS_DEVICE_NOT_READY);
            return;
        }
        memset(idResp, 0, sizeof(*idResp));
        idResp->magic = MarcoA1Magic;
        idResp->version = MarcoA1ContractVersion;
        idResp->responseBytes = (uint32_t)sizeof(*idResp);
        idResp->policyMode = (uint32_t)MARCO_A1_COMPILED_POLICY_MODE;
        idResp->pnpEpoch = idPnpEpoch;
        idResp->targetHardwareIdVerified = 1u;
        idResp->pdoNameVerified = 1u;
        idResp->probeExecuted = idExec;
        idResp->removed = 0u;
        idResp->deviceInstanceToken = idDevToken;
        idResp->arrivalEpochToken = idArrToken;
        idResp->prepareHardwareUtc100ns = idPrepUtc;
        idResp->txAuthorized = 0u;
        idResp->firmwareLoaded = 0u;
        idResp->dmaExposed = 0u;
        memcpy(idResp->pdoNameAscii, idPdoCopy, sizeof(idResp->pdoNameAscii));
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*idResp));
        return;
    }

    if (ioControlCode != MarcoA1IoctlEvalWrdd) {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }
    if (InterlockedCompareExchange(&ctx->Removed, 0, 0) != 0 ||
        !ctx->HardwareIdVerified || !ctx->PdoNameVerified) {
        WdfRequestComplete(request, STATUS_DEVICE_NOT_READY);
        return;
    }
    if (inputLength < sizeof(MarcoA1WrddRequest) || outputLength < sizeof(MarcoA1WrddProbeRecord)) {
        WdfRequestComplete(request, STATUS_BUFFER_TOO_SMALL);
        return;
    }
    status = WdfRequestRetrieveInputBuffer(request, sizeof(MarcoA1WrddRequest), (PVOID *)&reqIn, NULL);
    if (!NT_SUCCESS(status) || !reqIn ||
        reqIn->magic != MarcoA1Magic ||
        reqIn->version != MarcoA1ContractVersion ||
        reqIn->methodId != MarcoA1MethodWrdd ||
        reqIn->seqNo == 0u ||
        reqIn->reserved != 0u ||
        reqIn->expectedPnpEpoch == 0u ||
        reqIn->expectedDeviceToken == 0u ||
        reqIn->expectedArrivalToken == 0u) {
        WdfRequestComplete(request, STATUS_INVALID_PARAMETER);
        return;
    }
    status = WdfRequestRetrieveOutputBuffer(request, sizeof(MarcoA1WrddProbeRecord), (PVOID *)&rec, NULL);
    if (!NT_SUCCESS(status) || !rec) {
        WdfRequestComplete(request, NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status);
        return;
    }

    /* Receiver-side target PDO + device instance + arrival-epoch binding gate:
     * MUST pass BEFORE ProbeExecuted and BEFORE WdfRequestCreate/WdfRequestSend!
     * Rejects replacement PDOs AND same-name PDO re-arrivals with 0 lower sends. */
    AcquireSRWLockExclusive(&ctx->ProbeLock);
    epochMatched = (InterlockedCompareExchange(&ctx->Removed, 0, 0) == 0 &&
                    ctx->HardwareIdVerified &&
                    ctx->PdoNameVerified &&
                    ctx->PnpEpoch != 0u &&
                    ctx->DeviceInstanceToken != 0u &&
                    ctx->ArrivalEpochToken != 0u &&
                    reqIn->expectedPnpEpoch == ctx->PnpEpoch &&
                    reqIn->expectedDeviceToken == ctx->DeviceInstanceToken &&
                    reqIn->expectedArrivalToken == ctx->ArrivalEpochToken &&
                    A1AsciiPdoMatches(reqIn->expectedPdoNameAscii, sizeof(reqIn->expectedPdoNameAscii), ctx->PdoNameAscii));
    if (epochMatched) {
        snapPnpEpoch = ctx->PnpEpoch;
        snapDeviceToken = ctx->DeviceInstanceToken;
        snapArrivalToken = ctx->ArrivalEpochToken;
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);
    if (!epochMatched) {
        WdfRequestComplete(request, STATUS_DEVICE_REMOVED);
        return;
    }

    /* Strict single-shot guard across entire device lifetime (including PnP re-entry). */
    if (InterlockedCompareExchange(&ctx->ProbeExecuted, 1, 0) != 0) {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_STATE);
        return;
    }

    memset(rec, 0, sizeof(*rec));
    rec->magic = MarcoA1Magic;
    rec->version = MarcoA1ContractVersion;
    rec->recordBytes = (uint32_t)sizeof(*rec);
    rec->policyMode = (uint32_t)MARCO_A1_COMPILED_POLICY_MODE;
    rec->methodId = MarcoA1MethodWrdd;
    rec->seqNo = reqIn->seqNo;
    rec->methodName[0] = 'W';
    rec->methodName[1] = 'R';
    rec->methodName[2] = 'D';
    rec->methodName[3] = 'D';
    rec->ioctlCode = (uint32_t)IOCTL_ACPI_EVAL_METHOD;
    rec->inputBytes = (uint32_t)sizeof(ACPI_EVAL_INPUT_BUFFER_V1);
    rec->inputSignature = (uint32_t)ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1;
    rec->outputBufferCapacity = MarcoA1MaxRawBytes;
    rec->targetHardwareIdVerified = ctx->HardwareIdVerified ? 1u : 0u;
    rec->pdoNameVerified = ctx->PdoNameVerified ? 1u : 0u;
    rec->txAuthorized = 0u;
    rec->firmwareLoaded = 0u;
    rec->dmaExposed = 0u;
    rec->frameworkRejectedBeforeForward = 0u;
    memcpy(rec->pdoNameAscii, ctx->PdoNameAscii, sizeof(rec->pdoNameAscii));
    rec->pnpEpoch = snapPnpEpoch;
    rec->targetEpochVerified = 1u;
    rec->deviceInstanceToken = snapDeviceToken;
    rec->arrivalEpochToken = snapArrivalToken;

    target = WdfDeviceGetIoTarget(device);
    if (!target) {
        rec->formatNtStatus = (int32_t)STATUS_DEVICE_NOT_READY;
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }

    /* Explicitly parent acpiReq to WDFDEVICE so child WDFTIMER (attemptTimer -> acpiReq -> device)
     * satisfies WDF's mandatory WDFDEVICE/WDFQUEUE ancestor chain (avoiding 0xC0000010). */
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&reqAttrs, ACPI_A1_SUBREQ_CONTEXT);
    reqAttrs.ParentObject = device;
    status = WdfRequestCreate(&reqAttrs, target, &acpiReq);
    if (!NT_SUCCESS(status)) {
        rec->formatNtStatus = (int32_t)status;
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }

    /* Parent both WDFMEMORY buffers and the 2s WDFTIMER to acpiReq so they stay
     * isolated to this attempt and remain valid until A1AcpiCompletionRoutine. */
    WDF_OBJECT_ATTRIBUTES_INIT(&memAttrs);
    memAttrs.ParentObject = acpiReq;
    status = WdfMemoryCreate(&memAttrs, NonPagedPoolNx, 0, sizeof(ACPI_EVAL_INPUT_BUFFER_V1), &inMem, &inBuf);
    if (!NT_SUCCESS(status) || !inBuf) {
        rec->formatNtStatus = (int32_t)(NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status);
        WdfObjectDelete(acpiReq);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }
    memset(inBuf, 0, sizeof(ACPI_EVAL_INPUT_BUFFER_V1));
    acpiIn = (ACPI_EVAL_INPUT_BUFFER_V1 *)inBuf;
    acpiIn->Signature = ACPI_EVAL_INPUT_BUFFER_SIGNATURE_V1;
    acpiIn->MethodName[0] = 'W';
    acpiIn->MethodName[1] = 'R';
    acpiIn->MethodName[2] = 'D';
    acpiIn->MethodName[3] = 'D';

    WDF_OBJECT_ATTRIBUTES_INIT(&memAttrs);
    memAttrs.ParentObject = acpiReq;
    status = WdfMemoryCreate(&memAttrs, NonPagedPoolNx, 0, MarcoA1MaxRawBytes, &outMem, &outBuf);
    if (!NT_SUCCESS(status) || !outBuf) {
        rec->formatNtStatus = (int32_t)(NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status);
        WdfObjectDelete(acpiReq);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }
    memset(outBuf, 0, MarcoA1MaxRawBytes);

    WDF_TIMER_CONFIG_INIT(&timerCfg, A1Deadline2sTimerFunc);
    timerCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&timerAttrs);
    timerAttrs.ParentObject = acpiReq;
    status = WdfTimerCreate(&timerCfg, &timerAttrs, &attemptTimer);
    if (!NT_SUCCESS(status) || !attemptTimer) {
        rec->formatNtStatus = (int32_t)(NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status);
        WdfObjectDelete(acpiReq);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }

    status = WdfIoTargetFormatRequestForIoctl(target, acpiReq, IOCTL_ACPI_EVAL_METHOD,
        inMem, NULL, outMem, NULL);
    rec->formatNtStatus = (int32_t)status;
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(acpiReq);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(*rec));
        return;
    }
    rec->requestFormatted = 1u;

    sendStartUtc = A1PreciseUtc100ns();
    deadline2sUtc = sendStartUtc + (uint64_t)MarcoA1Timeout2s100ns;
    rec->sendStartUtc100ns = sendStartUtc;
    rec->requestDeadline2sUtc100ns = deadline2sUtc;
    rec->requestSubmitted = 0u; /* Set to 1 ONLY after WdfRequestSend succeeds! */

    AcquireSRWLockExclusive(&ctx->ProbeLock);
    if (InterlockedCompareExchange(&ctx->Removed, 0, 0) != 0 ||
        ctx->PnpEpoch != snapPnpEpoch ||
        ctx->DeviceInstanceToken != snapDeviceToken ||
        ctx->ArrivalEpochToken != snapArrivalToken) {
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        WdfObjectDelete(acpiReq);
        WdfRequestComplete(request, STATUS_DEVICE_REMOVED);
        return;
    }
    ctx->ActiveGeneration += 1u;
    attemptGen = ctx->ActiveGeneration;
    attemptEpoch = ctx->PnpEpoch;
    ctx->PendingUserRequest = request;
    ctx->PendingUserRecord = rec;
    ctx->UserReqState = A1UserStateArmedNotCancelable;
    ctx->ActiveAcpiRequest = NULL;
    ctx->ActiveDeadlineTimer = NULL;
    ctx->ActiveSeqNo = reqIn->seqNo;
    ctx->SendStartUtc100ns = sendStartUtc;
    ctx->RequestDeadline2sUtc100ns = deadline2sUtc;
    ctx->CancelObservedUtc100ns = 0u;
    ctx->RequestDeadline2sReached = 0u;
    ctx->CancelRequestedOrObserved = 0u;
    ctx->UserCancelled = 0u;
    ReleaseSRWLockExclusive(&ctx->ProbeLock);

    sub = AcpiA1SubReqContext(acpiReq);
    sub->Device = device;
    sub->OutMemory = outMem;
    sub->Deadline2sTimer = attemptTimer;
    sub->RequestGeneration = attemptGen;
    sub->PnpEpoch = attemptEpoch;
    sub->SeqNo = reqIn->seqNo;
    WdfRequestSetCompletionRoutine(acpiReq, A1AcpiCompletionRoutine, ctx);

    /* Handle ALL non-success returns from WdfRequestMarkCancelableEx! */
    status = WdfRequestMarkCancelableEx(request, A1EvtUserRequestCancel);
    if (!NT_SUCCESS(status)) {
        AcquireSRWLockExclusive(&ctx->ProbeLock);
        if (ctx->PendingUserRequest == request) {
            ctx->PendingUserRequest = NULL;
            ctx->PendingUserRecord = NULL;
            ctx->UserReqState = A1UserStateCompleted;
        }
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        WdfObjectDelete(acpiReq);
        WdfRequestComplete(request, status);
        return;
    }

    AcquireSRWLockExclusive(&ctx->ProbeLock);
    if (ctx->UserCancelled != 0u || ctx->PendingUserRequest != request) {
        cancelledBeforeSend = TRUE;
    } else if (InterlockedCompareExchange(&ctx->Removed, 0, 0) != 0 ||
               ctx->PnpEpoch != attemptEpoch ||
               ctx->DeviceInstanceToken != snapDeviceToken ||
               ctx->ArrivalEpochToken != snapArrivalToken) {
        removedBeforeSend = TRUE;
    } else {
        ctx->UserReqState = A1UserStateCancelable;
        ctx->ActiveAcpiRequest = acpiReq;
        ctx->ActiveDeadlineTimer = attemptTimer;
        A1ObjectReference(acpiReq);
    }
    ReleaseSRWLockExclusive(&ctx->ProbeLock);

    if (cancelledBeforeSend) {
        /* A1EvtUserRequestCancel already won and completed the outer user request. */
        WdfObjectDelete(acpiReq);
        return;
    }
    if (removedBeforeSend) {
        WDFREQUEST claimedReq = NULL;
        AcquireSRWLockExclusive(&ctx->ProbeLock);
        if (ctx->PendingUserRequest == request && ctx->UserReqState != A1UserStateCompleted) {
            NTSTATUS um = WdfRequestUnmarkCancelable(request);
            if (um != STATUS_CANCELLED) {
                claimedReq = request;
                ctx->PendingUserRequest = NULL;
                ctx->PendingUserRecord = NULL;
                ctx->UserReqState = A1UserStateCompleted;
            }
        }
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        WdfObjectDelete(acpiReq);
        if (claimedReq != NULL) {
            WdfRequestComplete(claimedReq, STATUS_DEVICE_REMOVED);
        }
        return;
    }

    (void)WdfTimerStart(attemptTimer, WDF_REL_TIMEOUT_IN_MS(2000));
    sent = WdfRequestSend(acpiReq, target, WDF_NO_SEND_OPTIONS);
    if (sent) {
        AcquireSRWLockExclusive(&ctx->ProbeLock);
        if (ctx->ActiveAcpiRequest == acpiReq && ctx->ActiveGeneration == attemptGen) {
            if (ctx->PendingUserRecord == rec && ctx->PendingUserRequest == request) {
                rec->requestSubmitted = 1u;
            }
            if (ctx->CancelRequestedOrObserved != 0u ||
                InterlockedCompareExchange(&ctx->Removed, 0, 0) != 0 ||
                ctx->PnpEpoch != attemptEpoch ||
                ctx->DeviceInstanceToken != snapDeviceToken ||
                ctx->ArrivalEpochToken != snapArrivalToken) {
                needPostSendCancel = TRUE;
            }
        }
        ReleaseSRWLockExclusive(&ctx->ProbeLock);
        if (needPostSendCancel) {
            (void)WdfRequestCancelSentRequest(acpiReq);
        }
        A1ObjectDereference(acpiReq);
        return;
    }

    /* WdfRequestSend returned FALSE: framework rejected BEFORE lower forwarding!
     * Completion routine will NOT be called. Record frameworkRejectedBeforeForward=1,
     * requestSubmitted=0, actualCompletionObserved=0, completionStatusValid=0. */
    (void)WdfTimerStop(attemptTimer, FALSE);
    {
        NTSTATUS sendFailStatus = WdfRequestGetStatus(acpiReq);
        WDFREQUEST claimedReq = NULL;
        MarcoA1WrddProbeRecord *claimedRec = NULL;

        if (NT_SUCCESS(sendFailStatus)) {
            sendFailStatus = STATUS_UNSUCCESSFUL;
        }

        AcquireSRWLockExclusive(&ctx->ProbeLock);
        if (ctx->ActiveAcpiRequest == acpiReq && ctx->ActiveGeneration == attemptGen) {
            ctx->ActiveAcpiRequest = NULL;
            if (ctx->ActiveDeadlineTimer == attemptTimer) {
                ctx->ActiveDeadlineTimer = NULL;
            }
        }
        if (ctx->PendingUserRequest == request && ctx->UserReqState == A1UserStateCancelable) {
            NTSTATUS um = WdfRequestUnmarkCancelable(request);
            if (um != STATUS_CANCELLED) {
                claimedReq = ctx->PendingUserRequest;
                claimedRec = ctx->PendingUserRecord;
                ctx->PendingUserRequest = NULL;
                ctx->PendingUserRecord = NULL;
                ctx->UserReqState = A1UserStateCompleted;
            }
        }
        ReleaseSRWLockExclusive(&ctx->ProbeLock);

        if (claimedReq != NULL && claimedRec != NULL) {
            claimedRec->requestSubmitted = 0u;
            claimedRec->frameworkRejectedBeforeForward = 1u;
            claimedRec->formatNtStatus = (int32_t)sendFailStatus;
            claimedRec->actualCompletionObserved = 0u;
            claimedRec->completionStatusValid = 0u;
            claimedRec->completionNtStatus = 0;
            claimedRec->informationBytes = 0u;
            claimedRec->rawOutputLength = 0u;
            WdfRequestCompleteWithInformation(claimedReq, STATUS_SUCCESS, sizeof(*claimedRec));
        }

        A1ObjectDereference(acpiReq);
        WdfObjectDelete(acpiReq);
    }
}

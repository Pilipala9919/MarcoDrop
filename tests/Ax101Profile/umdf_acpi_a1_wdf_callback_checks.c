/* SPDX-License-Identifier: GPL-3.0-only */
/* Production-callback offline WDF harness for Candidate A-1 (acpi_a1_probe.c).
 *
 * Compiles and executes the ACTUAL production WDF callbacks of acpi_a1_probe.c
 * (A1DeviceAdd, A1PrepareHardware, A1ReleaseHardware, A1SurpriseRemoval,
 * A1IoDeviceControl, A1Deadline2sTimerFunc, A1EvtUserRequestCancel,
 * A1AcpiCompletionRoutine) against a controllable mock WDF runtime to prove:
 *  1. Every outer WDFREQUEST has EXACTLY ONE completer across all interleavings.
 *  2. All WdfRequestMarkCancelableEx failures (STATUS_CANCELLED & non-cancelled)
 *     complete cleanly without forwarding or leaking objects.
 *  3. WdfRequestSend == FALSE records frameworkRejectedBeforeForward=1,
 *     requestSubmitted=0, actualCompletionObserved=0, completionStatusValid=0.
 *  4. 2s timer cancel, late completion after 2s, 6s CancelIoEx + late completion
 *     (zero UAF on child WDFMEMORY!), and unmark-vs-cancel race all balance refs
 *     and objects cleanly.
 *  5. PnP ReleaseHardware + SurpriseRemoval + PrepareHardware re-entry: stale
 *     old completion callback NEVER clears new state or stops any new timer,
 *     and single-shot guard allows at most ONE lower send across PnP re-entry.
 *  6. Missing/malformed PDO name causes fail-closed refusal in PrepareHardware. */

#define _CRT_SECURE_NO_WARNINGS
#define MARCO_A1_WDF_MOCK_HARNESS 1
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winioctl.h>
#include <acpiioct.h>
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Minimal controllable WDF 2.33 mock ABI ---- */
typedef LONG NTSTATUS;
#ifndef _Use_decl_annotations_
#define _Use_decl_annotations_
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#define WDF_NO_OBJECT_ATTRIBUTES ((PWDF_OBJECT_ATTRIBUTES)NULL)
#define WDF_NO_HANDLE            ((PVOID)NULL)
#define WDF_NO_SEND_OPTIONS      ((PVOID)NULL)
#define WDF_REL_TIMEOUT_IN_MS(ms) ((LONGLONG)(ms) * -10000LL)
#define NonPagedPoolNx 512

typedef struct _MOCK_OBJ MOCK_OBJ;
typedef MOCK_OBJ *WDFOBJECT;
typedef MOCK_OBJ *WDFDRIVER;
typedef MOCK_OBJ *WDFDEVICE;
typedef MOCK_OBJ *WDFQUEUE;
typedef MOCK_OBJ *WDFREQUEST;
typedef MOCK_OBJ *WDFIOTARGET;
typedef MOCK_OBJ *WDFMEMORY;
typedef MOCK_OBJ *WDFTIMER;
typedef PVOID PWDFDEVICE_INIT;
typedef PVOID WDFCMRESLIST;
typedef PVOID WDFCONTEXT;
typedef PVOID PDRIVER_OBJECT;
typedef PVOID PUNICODE_STRING;

typedef enum { DevicePropertyHardwareID = 1, DevicePropertyPhysicalDeviceObjectName = 2 } DEVICE_REGISTRY_PROPERTY;
typedef enum { WdfIoQueueDispatchSequential = 1 } WDF_IO_QUEUE_DISPATCH_TYPE;

typedef struct _WDF_OBJECT_ATTRIBUTES {
    ULONG Size;
    WDFOBJECT ParentObject;
    size_t ContextSize;
} WDF_OBJECT_ATTRIBUTES, *PWDF_OBJECT_ATTRIBUTES;

typedef struct _WDF_IO_STATUS_BLOCK {
    NTSTATUS Status;
    ULONG_PTR Information;
} WDF_IO_STATUS_BLOCK;

typedef struct _WDF_REQUEST_COMPLETION_PARAMS {
    WDF_IO_STATUS_BLOCK IoStatus;
} WDF_REQUEST_COMPLETION_PARAMS, *PWDF_REQUEST_COMPLETION_PARAMS;

typedef NTSTATUS DRIVER_INITIALIZE(PDRIVER_OBJECT, PUNICODE_STRING);
typedef VOID EVT_WDF_DRIVER_UNLOAD(WDFDRIVER);
typedef NTSTATUS EVT_WDF_DRIVER_DEVICE_ADD(WDFDRIVER, PWDFDEVICE_INIT);
typedef NTSTATUS EVT_WDF_DEVICE_PREPARE_HARDWARE(WDFDEVICE, WDFCMRESLIST, WDFCMRESLIST);
typedef NTSTATUS EVT_WDF_DEVICE_RELEASE_HARDWARE(WDFDEVICE, WDFCMRESLIST);
typedef VOID EVT_WDF_DEVICE_SURPRISE_REMOVAL(WDFDEVICE);
typedef VOID EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL(WDFQUEUE, WDFREQUEST, size_t, size_t, ULONG);
typedef VOID EVT_WDF_TIMER(WDFTIMER);
typedef VOID EVT_WDF_REQUEST_CANCEL(WDFREQUEST);
typedef VOID EVT_WDF_REQUEST_COMPLETION_ROUTINE(WDFREQUEST, WDFIOTARGET, PWDF_REQUEST_COMPLETION_PARAMS, WDFCONTEXT);

typedef struct _WDF_DRIVER_CONFIG {
    EVT_WDF_DRIVER_DEVICE_ADD *EvtDriverDeviceAdd;
    EVT_WDF_DRIVER_UNLOAD *EvtDriverUnload;
} WDF_DRIVER_CONFIG;

typedef struct _WDF_PNPPOWER_EVENT_CALLBACKS {
    EVT_WDF_DEVICE_PREPARE_HARDWARE *EvtDevicePrepareHardware;
    EVT_WDF_DEVICE_RELEASE_HARDWARE *EvtDeviceReleaseHardware;
    EVT_WDF_DEVICE_SURPRISE_REMOVAL *EvtDeviceSurpriseRemoval;
} WDF_PNPPOWER_EVENT_CALLBACKS;

typedef struct _WDF_IO_QUEUE_CONFIG {
    WDF_IO_QUEUE_DISPATCH_TYPE DispatchType;
    EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL *EvtIoDeviceControl;
} WDF_IO_QUEUE_CONFIG;

typedef struct _WDF_TIMER_CONFIG {
    EVT_WDF_TIMER *EvtTimerFunc;
    BOOLEAN AutomaticSerialization;
} WDF_TIMER_CONFIG;

#define WDF_DRIVER_CONFIG_INIT(cfg, addFn) do { memset((cfg), 0, sizeof(*(cfg))); (cfg)->EvtDriverDeviceAdd = (addFn); } while (0)
#define WDF_PNPPOWER_EVENT_CALLBACKS_INIT(p) memset((p), 0, sizeof(*(p)))
#define WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(q, disp) do { memset((q), 0, sizeof(*(q))); (q)->DispatchType = (disp); } while (0)
#define WDF_TIMER_CONFIG_INIT(t, fn) do { memset((t), 0, sizeof(*(t))); (t)->EvtTimerFunc = (fn); } while (0)
#define WDF_OBJECT_ATTRIBUTES_INIT(a) do { memset((a), 0, sizeof(*(a))); (a)->Size = sizeof(*(a)); } while (0)
#define WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(a, type) do { WDF_OBJECT_ATTRIBUTES_INIT(a); (a)->ContextSize = sizeof(type); } while (0)
#define WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(type, fnName) \
    static inline type *fnName(WDFOBJECT obj) { return (type *)MockGetContext(obj); }

/* TraceLogging no-op stubs */
#define TraceLoggingRegister(p) (0)
#define TraceLoggingUnregister(p) ((void)0)
#define TraceLoggingWrite(...) ((void)0)

enum {
    MockKindDriver = 1,
    MockKindDevice = 2,
    MockKindQueue = 3,
    MockKindTarget = 4,
    MockKindUserReq = 5,
    MockKindLowerReq = 6,
    MockKindMemory = 7,
    MockKindTimer = 8
};

struct _MOCK_OBJ {
    int Kind;
    int RefCount;
    int Deleted;
    int Freed;
    MOCK_OBJ *Parent;
    MOCK_OBJ *Children[32];
    int ChildCount;
    void *Context;
    /* Queue / Device / Target links */
    MOCK_OBJ *Device;
    MOCK_OBJ *Queue;
    MOCK_OBJ *IoTarget;
    /* Memory */
    void *MemBuf;
    size_t MemSize;
    /* Timer */
    EVT_WDF_TIMER *TimerFn;
    int TimerStarted;
    int TimerStopped;
    int TimerStopCount;
    /* Request */
    void *InBuf;
    size_t InLen;
    void *OutBuf;
    size_t OutLen;
    int CompleteCount;
    NTSTATUS CompletedStatus;
    ULONG_PTR CompletedInfo;
    EVT_WDF_REQUEST_CANCEL *CancelFn;
    int Cancelable;
    int CancelInvoked;
    int LowerCancelCount;
    EVT_WDF_REQUEST_COMPLETION_ROUTINE *CompFn;
    WDFCONTEXT CompCtx;
    NTSTATUS RequestStatus;
    ULONG_PTR RequestInfo;
    WDFMEMORY FormattedOutMem;
};

static struct {
    WCHAR HwId[256];
    ULONG HwIdBytes;
    WCHAR PdoName[128];
    ULONG PdoNameBytes;
    NTSTATUS PdoQueryStatus;
    NTSTATUS ForceMarkCancelableStatus;
    NTSTATUS ForceTimerCreateStatus;
    int ForceUnmarkReturnsCancelled;
    int TriggerCancelBeforeSend;
    int ForceSendReturnsFalse;
    NTSTATUS SendFailStatus;
    int AutoCompleteOnSend;
    NTSTATUS AutoCompleteStatus;
    uint8_t AutoCompletePayload[64];
    ULONG AutoCompletePayloadLen;
    int LowerSendCount;
    int LocalSetupFailureCount;
    int FrameworkRejectedCount;
    int TargetCompletionCount;
    MOCK_OBJ *Driver;
    MOCK_OBJ *LastLowerReq;
    MOCK_OBJ *LastCreatedTimer;
    int LiveObjects;
    int TotalDeleted;
    int TotalRefs;
    int TotalDerefs;
    WDF_PNPPOWER_EVENT_CALLBACKS RegisteredPnp;
    EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL *RegisteredIoctl;
    MOCK_OBJ *Device;
    MOCK_OBJ *Queue;
} gMock;

static int MockHasDeviceOrQueueAncestor(MOCK_OBJ *obj)
{
    MOCK_OBJ *cur = obj;
    int hops = 0;
    while (cur != NULL && hops < 32) {
        if (cur->Kind == MockKindDevice || cur->Kind == MockKindQueue) {
            return 1;
        }
        cur = cur->Parent;
        hops++;
    }
    return 0;
}

static void *MockGetContext(WDFOBJECT obj)
{
    assert(obj != NULL && !obj->Freed);
    return obj->Context;
}

static MOCK_OBJ *MockAllocObj(int kind, MOCK_OBJ *parent, size_t ctxSize)
{
    MOCK_OBJ *o = (MOCK_OBJ *)calloc(1, sizeof(MOCK_OBJ));
    assert(o != NULL);
    o->Kind = kind;
    o->RefCount = 1;
    o->Parent = parent;
    if (ctxSize > 0) {
        o->Context = calloc(1, ctxSize);
        assert(o->Context != NULL);
    }
    if (parent != NULL) {
        assert(parent->ChildCount < 32);
        parent->Children[parent->ChildCount++] = o;
    }
    gMock.LiveObjects++;
    return o;
}

static void MockTryFreeObj(MOCK_OBJ *o)
{
    int i;
    if (o->Deleted && o->RefCount == 0 && !o->Freed) {
        for (i = 0; i < o->ChildCount; ++i) {
            MOCK_OBJ *ch = o->Children[i];
            if (ch && !ch->Deleted) {
                ch->Deleted = 1;
                ch->RefCount--;
                MockTryFreeObj(ch);
            }
        }
        o->Freed = 1;
        gMock.LiveObjects--;
        if (o->MemBuf) { free(o->MemBuf); o->MemBuf = NULL; }
        if (o->Context) { free(o->Context); o->Context = NULL; }
    }
}

static VOID WdfObjectReferenceActual(WDFOBJECT h, PVOID tag, LONG line, const char *file)
{
    (void)tag; (void)line; (void)file;
    assert(h != NULL && !h->Freed);
    h->RefCount++;
    gMock.TotalRefs++;
}

static VOID WdfObjectDereferenceActual(WDFOBJECT h, PVOID tag, LONG line, const char *file)
{
    (void)tag; (void)line; (void)file;
    assert(h != NULL && !h->Freed && h->RefCount > 0);
    h->RefCount--;
    gMock.TotalDerefs++;
    MockTryFreeObj(h);
}

static VOID WdfObjectDelete(WDFOBJECT h)
{
    assert(h != NULL && !h->Deleted && !h->Freed);
    h->Deleted = 1;
    h->RefCount--;
    gMock.TotalDeleted++;
    MockTryFreeObj(h);
}

static NTSTATUS WdfDriverCreate(PDRIVER_OBJECT d, PUNICODE_STRING r, PWDF_OBJECT_ATTRIBUTES a, WDF_DRIVER_CONFIG *c, PVOID out)
{
    (void)d; (void)r; (void)a; (void)c; (void)out;
    return STATUS_SUCCESS;
}

static VOID WdfDeviceInitSetPnpPowerEventCallbacks(PWDFDEVICE_INIT init, WDF_PNPPOWER_EVENT_CALLBACKS *pnp)
{
    (void)init;
    gMock.RegisteredPnp = *pnp;
}

static NTSTATUS WdfDeviceCreate(PWDFDEVICE_INIT *init, PWDF_OBJECT_ATTRIBUTES attrs, WDFDEVICE *outDev)
{
    MOCK_OBJ *dev = MockAllocObj(MockKindDevice, NULL, attrs ? attrs->ContextSize : 0);
    (void)init;
    dev->IoTarget = MockAllocObj(MockKindTarget, dev, 0);
    gMock.Device = dev;
    *outDev = dev;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfIoQueueCreate(WDFDEVICE dev, WDF_IO_QUEUE_CONFIG *cfg, PWDF_OBJECT_ATTRIBUTES attrs, WDFQUEUE *outQ)
{
    MOCK_OBJ *q = MockAllocObj(MockKindQueue, dev, attrs ? attrs->ContextSize : 0);
    q->Device = dev;
    gMock.Queue = q;
    gMock.RegisteredIoctl = cfg->EvtIoDeviceControl;
    *outQ = q;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfDeviceCreateDeviceInterface(WDFDEVICE dev, const GUID *guid, PVOID refStr)
{
    (void)dev; (void)guid; (void)refStr;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfDeviceQueryProperty(WDFDEVICE dev, DEVICE_REGISTRY_PROPERTY prop, ULONG len, PVOID buf, PULONG outLen)
{
    (void)dev;
    if (prop == DevicePropertyHardwareID) {
        if (len < gMock.HwIdBytes) return STATUS_BUFFER_TOO_SMALL;
        memcpy(buf, gMock.HwId, gMock.HwIdBytes);
        *outLen = gMock.HwIdBytes;
        return STATUS_SUCCESS;
    }
    if (prop == DevicePropertyPhysicalDeviceObjectName) {
        if (!NT_SUCCESS(gMock.PdoQueryStatus)) return gMock.PdoQueryStatus;
        if (len < gMock.PdoNameBytes) return STATUS_BUFFER_TOO_SMALL;
        memcpy(buf, gMock.PdoName, gMock.PdoNameBytes);
        *outLen = gMock.PdoNameBytes;
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static WDFDEVICE WdfIoQueueGetDevice(WDFQUEUE q) { return q->Device; }
static WDFQUEUE WdfRequestGetIoQueue(WDFREQUEST r) { return r->Queue; }
static WDFIOTARGET WdfDeviceGetIoTarget(WDFDEVICE d) { return d->IoTarget; }
static WDFOBJECT WdfTimerGetParentObject(WDFTIMER t) { return t->Parent; }

static NTSTATUS WdfRequestRetrieveInputBuffer(WDFREQUEST r, size_t minLen, PVOID *buf, size_t *len)
{
    if (r->InLen < minLen) return STATUS_BUFFER_TOO_SMALL;
    *buf = r->InBuf;
    if (len) *len = r->InLen;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfRequestRetrieveOutputBuffer(WDFREQUEST r, size_t minLen, PVOID *buf, size_t *len)
{
    if (r->OutLen < minLen) return STATUS_BUFFER_TOO_SMALL;
    *buf = r->OutBuf;
    if (len) *len = r->OutLen;
    return STATUS_SUCCESS;
}

static VOID WdfRequestComplete(WDFREQUEST r, NTSTATUS st)
{
    assert(r != NULL && !r->Freed);
    r->CompleteCount++;
    r->CompletedStatus = st;
    r->CompletedInfo = 0;
}

static VOID WdfRequestCompleteWithInformation(WDFREQUEST r, NTSTATUS st, ULONG_PTR info)
{
    assert(r != NULL && !r->Freed);
    r->CompleteCount++;
    r->CompletedStatus = st;
    r->CompletedInfo = info;
}

static NTSTATUS WdfRequestCreate(PWDF_OBJECT_ATTRIBUTES attrs, WDFIOTARGET target, WDFREQUEST *outReq)
{
    /* Per WDF contract, passing IoTarget does NOT set ParentObject; default parent is WDFDRIVER! */
    MOCK_OBJ *parent = (attrs && attrs->ParentObject) ? attrs->ParentObject : gMock.Driver;
    MOCK_OBJ *r = MockAllocObj(MockKindLowerReq, parent, attrs ? attrs->ContextSize : 0);
    (void)target;
    *outReq = r;
    return STATUS_SUCCESS;
}

static NTSTATUS WdfMemoryCreate(PWDF_OBJECT_ATTRIBUTES attrs, int pool, ULONG tag, size_t sz, WDFMEMORY *outMem, PVOID *outBuf)
{
    MOCK_OBJ *m = MockAllocObj(MockKindMemory, attrs ? attrs->ParentObject : NULL, 0);
    (void)pool; (void)tag;
    m->MemBuf = calloc(1, sz);
    assert(m->MemBuf != NULL);
    m->MemSize = sz;
    *outMem = m;
    if (outBuf) *outBuf = m->MemBuf;
    return STATUS_SUCCESS;
}

static PVOID WdfMemoryGetBuffer(WDFMEMORY m, size_t *sz)
{
    assert(m != NULL && !m->Freed);
    if (sz) *sz = m->MemSize;
    return m->MemBuf;
}

static NTSTATUS WdfTimerCreate(WDF_TIMER_CONFIG *cfg, PWDF_OBJECT_ATTRIBUTES attrs, WDFTIMER *outTimer)
{
    MOCK_OBJ *parent = attrs ? attrs->ParentObject : NULL;
    MOCK_OBJ *t;
    if (!NT_SUCCESS(gMock.ForceTimerCreateStatus)) {
        gMock.LocalSetupFailureCount++;
        return gMock.ForceTimerCreateStatus;
    }
    /* Per WDF contract (WdfTimerCreate): ParentObject MUST be or descend from WDFDEVICE or WDFQUEUE! */
    if (!MockHasDeviceOrQueueAncestor(parent)) {
        gMock.LocalSetupFailureCount++;
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    t = MockAllocObj(MockKindTimer, parent, 0);
    t->TimerFn = cfg->EvtTimerFunc;
    gMock.LastCreatedTimer = t;
    *outTimer = t;
    return STATUS_SUCCESS;
}

static BOOLEAN WdfTimerStart(WDFTIMER t, LONGLONG due)
{
    (void)due;
    assert(t != NULL && !t->Freed);
    t->TimerStarted = 1;
    return TRUE;
}

static BOOLEAN WdfTimerStop(WDFTIMER t, BOOLEAN wait)
{
    (void)wait;
    assert(t != NULL && !t->Freed);
    t->TimerStopped = 1;
    t->TimerStopCount++;
    return TRUE;
}

static NTSTATUS WdfIoTargetFormatRequestForIoctl(WDFIOTARGET t, WDFREQUEST r, ULONG code,
    WDFMEMORY inM, PVOID inOff, WDFMEMORY outM, PVOID outOff)
{
    (void)t; (void)code; (void)inM; (void)inOff; (void)outOff;
    assert(r != NULL && !r->Freed);
    r->FormattedOutMem = outM;
    return STATUS_SUCCESS;
}

static VOID WdfRequestSetCompletionRoutine(WDFREQUEST r, EVT_WDF_REQUEST_COMPLETION_ROUTINE *fn, WDFCONTEXT ctx)
{
    r->CompFn = fn;
    r->CompCtx = ctx;
}

static NTSTATUS WdfRequestMarkCancelableEx(WDFREQUEST r, EVT_WDF_REQUEST_CANCEL *fn)
{
    if (!NT_SUCCESS(gMock.ForceMarkCancelableStatus)) {
        return gMock.ForceMarkCancelableStatus;
    }
    r->CancelFn = fn;
    r->Cancelable = 1;
    if (gMock.TriggerCancelBeforeSend) {
        r->Cancelable = 0;
        r->CancelInvoked = 1;
        fn(r);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS WdfRequestUnmarkCancelable(WDFREQUEST r)
{
    if (gMock.ForceUnmarkReturnsCancelled || r->CancelInvoked) {
        return STATUS_CANCELLED;
    }
    r->Cancelable = 0;
    r->CancelFn = NULL;
    return STATUS_SUCCESS;
}

static BOOLEAN WdfRequestCancelSentRequest(WDFREQUEST r)
{
    assert(r != NULL && !r->Freed);
    r->LowerCancelCount++;
    return TRUE;
}

static NTSTATUS WdfRequestGetStatus(WDFREQUEST r) { return r->RequestStatus; }
static ULONG_PTR WdfRequestGetInformation(WDFREQUEST r) { return r->RequestInfo; }

static BOOLEAN WdfRequestSend(WDFREQUEST r, WDFIOTARGET t, PVOID opts)
{
    (void)t; (void)opts;
    gMock.LastLowerReq = r;
    if (gMock.ForceSendReturnsFalse) {
        r->RequestStatus = gMock.SendFailStatus;
        r->RequestInfo = 0;
        gMock.FrameworkRejectedCount++;
        return FALSE;
    }
    gMock.LowerSendCount++;
    if (gMock.AutoCompleteOnSend) {
        WDF_REQUEST_COMPLETION_PARAMS p;
        memset(&p, 0, sizeof(p));
        p.IoStatus.Status = gMock.AutoCompleteStatus;
        p.IoStatus.Information = gMock.AutoCompletePayloadLen;
        if (gMock.AutoCompletePayloadLen > 0 && r->FormattedOutMem) {
            memcpy(r->FormattedOutMem->MemBuf, gMock.AutoCompletePayload, gMock.AutoCompletePayloadLen);
        }
        r->RequestStatus = p.IoStatus.Status;
        r->RequestInfo = p.IoStatus.Information;
        gMock.TargetCompletionCount++;
        r->CompFn(r, t, &p, r->CompCtx);
    }
    return TRUE;
}

/* ---- Include the ACTUAL production A-1 driver source! ---- */
#include "../../drivers/ax101-acpi-probe/acpi_a1_probe.c"

static void ResetMockHarness(void)
{
    const WCHAR hw[] = L"PCI\\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\0";
    const WCHAR pdo[] = L"\\Device\\NTPNP_PCI0012";
    memset(&gMock, 0, sizeof(gMock));
    gMock.Driver = MockAllocObj(MockKindDriver, NULL, 0);
    memcpy(gMock.HwId, hw, sizeof(hw));
    gMock.HwIdBytes = sizeof(hw);
    memcpy(gMock.PdoName, pdo, sizeof(pdo));
    gMock.PdoNameBytes = sizeof(pdo);
    gMock.PdoQueryStatus = STATUS_SUCCESS;
    gMock.ForceMarkCancelableStatus = STATUS_SUCCESS;
    gMock.ForceTimerCreateStatus = STATUS_SUCCESS;
}

static void SetupStartedDevice(void)
{
    assert(NT_SUCCESS(A1DeviceAdd(NULL, NULL)));
    assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(gMock.Device, NULL, NULL)));
}

static NTSTATUS QueryDeviceIdentity(MOCK_OBJ *queue, MarcoA1IdentityResponse *outId)
{
    MOCK_OBJ *ur = MockAllocObj(MockKindUserReq, NULL, 0);
    int sendsBefore = gMock.LowerSendCount;
    NTSTATUS st;
    memset(outId, 0, sizeof(*outId));
    ur->Queue = queue;
    ur->InBuf = NULL;
    ur->InLen = 0u;
    ur->OutBuf = outId;
    ur->OutLen = sizeof(*outId);
    A1IoDeviceControl(queue, ur, sizeof(*outId), 0u, MarcoA1IoctlQueryIdentity);
    assert(ur->CompleteCount == 1);
    assert(gMock.LowerSendCount == sendsBefore); /* Read-only identity query MUST NEVER trigger ACPI send! */
    st = ur->CompletedStatus;
    WdfObjectDelete(ur);
    return st;
}

static MOCK_OBJ *MakeUserReqWithEpoch(MOCK_OBJ *queue, MarcoA1WrddRequest *inReq, MarcoA1WrddProbeRecord *outRec,
    uint32_t seq, uint32_t pnpEpoch, uint64_t devToken, uint64_t arrToken, const char *pdoName)
{
    MOCK_OBJ *ur = MockAllocObj(MockKindUserReq, NULL, 0);
    memset(inReq, 0, sizeof(*inReq));
    inReq->magic = MarcoA1Magic;
    inReq->version = MarcoA1ContractVersion;
    inReq->methodId = MarcoA1MethodWrdd;
    inReq->seqNo = seq;
    inReq->expectedPnpEpoch = pnpEpoch;
    inReq->reserved = 0u;
    inReq->expectedDeviceToken = devToken;
    inReq->expectedArrivalToken = arrToken;
    if (pdoName) {
        strncpy(inReq->expectedPdoNameAscii, pdoName, sizeof(inReq->expectedPdoNameAscii) - 1u);
    }
    memset(outRec, 0, sizeof(*outRec));
    ur->Queue = queue;
    ur->InBuf = inReq;
    ur->InLen = sizeof(*inReq);
    ur->OutBuf = outRec;
    ur->OutLen = sizeof(*outRec);
    return ur;
}

static MOCK_OBJ *MakeUserReq(MarcoA1WrddRequest *inReq, MarcoA1WrddProbeRecord *outRec, uint32_t seq)
{
    ACPI_A1_DEVICE_CONTEXT *ctx = gMock.Device ? AcpiA1Context(gMock.Device) : NULL;
    uint32_t ep = (ctx && ctx->PnpEpoch != 0u) ? ctx->PnpEpoch : 1u;
    uint64_t dt = (ctx && ctx->DeviceInstanceToken != 0u) ? ctx->DeviceInstanceToken : 1u;
    uint64_t at = (ctx && ctx->ArrivalEpochToken != 0u) ? ctx->ArrivalEpochToken : 1u;
    const char *pdo = (ctx && ctx->PdoNameAscii[0] != '\0') ? ctx->PdoNameAscii : "\\Device\\NTPNP_PCI0012";
    return MakeUserReqWithEpoch(gMock.Queue, inReq, outRec, seq, ep, dt, at, pdo);
}

static void CompleteLowerAsync(MOCK_OBJ *lowerReq, NTSTATUS st, const uint8_t *payload, ULONG payloadLen)
{
    WDF_REQUEST_COMPLETION_PARAMS p;
    memset(&p, 0, sizeof(p));
    p.IoStatus.Status = st;
    p.IoStatus.Information = payloadLen;
    if (payload && payloadLen > 0 && lowerReq->FormattedOutMem) {
        assert(!lowerReq->FormattedOutMem->Freed);
        memcpy(lowerReq->FormattedOutMem->MemBuf, payload, payloadLen);
    }
    lowerReq->RequestStatus = st;
    lowerReq->RequestInfo = payloadLen;
    gMock.TargetCompletionCount++;
    lowerReq->CompFn(lowerReq, gMock.Device->IoTarget, &p, lowerReq->CompCtx);
}

static void CleanupDeviceAndReq(MOCK_OBJ *ur)
{
    if (ur) WdfObjectDelete(ur);
    if (gMock.Device) WdfObjectDelete(gMock.Device);
    if (gMock.Driver) WdfObjectDelete(gMock.Driver);
    assert(gMock.TotalRefs == gMock.TotalDerefs);
    assert(gMock.LiveObjects == 0);
}

int main(int argc, char **argv)
{
    FILE *jsonOut = NULL;
    uint8_t validWrdd[40];
    int casesPassed = 0;

    if (argc >= 3 && strcmp(argv[1], "--emit-json") == 0) {
        jsonOut = fopen(argv[2], "wb");
        assert(jsonOut != NULL);
    }

    /* Build valid 40-byte WDK V1 WRDD rev=0 'CN' output */
    {
        ULONG tmp[16];
        PACPI_EVAL_OUTPUT_BUFFER o = (PACPI_EVAL_OUTPUT_BUFFER)tmp;
        PACPI_METHOD_ARGUMENT r = o->Argument, pkg, dom, val;
        memset(tmp, 0, sizeof(tmp));
        o->Signature = ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE_V1;
        o->Count = 2;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(r, 0u);
        pkg = ACPI_METHOD_NEXT_ARGUMENT(r);
        pkg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
        dom = (PACPI_METHOD_ARGUMENT)pkg->Data;
        ACPI_METHOD_SET_ARGUMENT_INTEGER(dom, 7u);
        val = ACPI_METHOD_NEXT_ARGUMENT(dom);
        ACPI_METHOD_SET_ARGUMENT_INTEGER(val, 0x434eu);
        pkg->DataLength = (USHORT)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(val) - (PUCHAR)dom);
        o->Length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(pkg) - (PUCHAR)o);
        assert(o->Length == 40u);
        memcpy(validWrdd, tmp, 40u);
    }

    if (jsonOut) fprintf(jsonOut, "{\"callbackHarnessCases\":[");

    /* Case 1: Normal synchronous-during-send WRDD completion (verifies WDFDEVICE timer parent chain & policy mode) */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        ResetMockHarness();
        SetupStartedDevice();
        gMock.AutoCompleteOnSend = 1;
        gMock.AutoCompleteStatus = STATUS_SUCCESS;
        memcpy(gMock.AutoCompletePayload, validWrdd, 40u);
        gMock.AutoCompletePayloadLen = 40u;
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 1 && gMock.TargetCompletionCount == 1);
        assert(gMock.LocalSetupFailureCount == 0 && gMock.FrameworkRejectedCount == 0);
        assert(gMock.LastLowerReq != NULL && gMock.LastLowerReq->Parent == gMock.Device);
        assert(gMock.LastCreatedTimer != NULL && gMock.LastCreatedTimer->Parent == gMock.LastLowerReq);
        assert(rec.policyMode == (uint32_t)MARCO_A1_COMPILED_POLICY_MODE);
        assert(rec.requestFormatted == 1u && rec.requestSubmitted == 1u && rec.frameworkRejectedBeforeForward == 0u);
        assert(rec.actualCompletionObserved == 1u && rec.completionStatusValid == 1u && rec.completionNtStatus == 0);
        assert(rec.pdoNameVerified == 1u && strcmp(rec.pdoNameAscii, "\\Device\\NTPNP_PCI0012") == 0);
        assert(rec.rawOutputLength == 40u && memcmp(rec.rawOutput, validWrdd, 40u) == 0);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, "%s{\"case\":\"normal_wrdd_complete\",\"policyMode\":%u,\"completers\":1,\"sends\":1,\"localSetupFail\":0,\"frameworkRejected\":0,\"targetComp\":1,\"timerParentChainValid\":true,\"refsBalanced\":true}", casesPassed ? "," : "", (unsigned)MARCO_A1_COMPILED_POLICY_MODE);
        casesPassed++;
    }

    /* Case 2: WdfRequestSend == FALSE -> frameworkRejectedBeforeForward=1, requestSubmitted=0, actualCompletionObserved=0 */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        ResetMockHarness();
        SetupStartedDevice();
        gMock.ForceSendReturnsFalse = 1;
        gMock.SendFailStatus = STATUS_INVALID_DEVICE_REQUEST;
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 0 && gMock.LocalSetupFailureCount == 0 && gMock.FrameworkRejectedCount == 1 && gMock.TargetCompletionCount == 0);
        assert(rec.requestFormatted == 1u && rec.requestSubmitted == 0u && rec.frameworkRejectedBeforeForward == 1u);
        assert(rec.actualCompletionObserved == 0u && rec.completionStatusValid == 0u && rec.completionNtStatus == 0);
        assert(rec.formatNtStatus == (int32_t)STATUS_INVALID_DEVICE_REQUEST);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"send_returns_false_framework_rejected\",\"completers\":1,\"sends\":0,\"localSetupFail\":0,\"frameworkRejected\":1,\"targetComp\":0,\"submitted\":0,\"actualComp\":0}");
        casesPassed++;
    }

    /* Case 3a & 3b: WdfRequestMarkCancelableEx fails with STATUS_CANCELLED AND non-cancelled error */
    {
        NTSTATUS errs[2] = { STATUS_CANCELLED, STATUS_INVALID_DEVICE_STATE };
        int ei;
        for (ei = 0; ei < 2; ++ei) {
            MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
            ResetMockHarness();
            SetupStartedDevice();
            gMock.ForceMarkCancelableStatus = errs[ei];
            ur = MakeUserReq(&inReq, &rec, 1u);
            A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
            assert(ur->CompleteCount == 1 && ur->CompletedStatus == errs[ei]);
            assert(gMock.LowerSendCount == 0);
            CleanupDeviceAndReq(ur);
        }
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"mark_cancelable_ex_all_errors\",\"completers\":1,\"sends\":0,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 4: 2-second timer cancel -> WdfRequestCancelSentRequest -> lower completes STATUS_CANCELLED */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur; MOCK_OBJ *lr; MOCK_OBJ *tm;
        ResetMockHarness();
        SetupStartedDevice();
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 0 && gMock.LowerSendCount == 1);
        lr = gMock.LastLowerReq;
        tm = gMock.LastCreatedTimer;
        A1Deadline2sTimerFunc(tm);
        assert(lr->LowerCancelCount == 1);
        CompleteLowerAsync(lr, STATUS_CANCELLED, NULL, 0u);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(rec.requestDeadline2sReached == 1u && rec.cancelRequestedOrObserved == 1u);
        assert(rec.actualCompletionObserved == 1u && rec.completionNtStatus == (int32_t)STATUS_CANCELLED);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"timer_2s_cancel_0xC0000120\",\"completers\":1,\"lowerCancelCount\":1,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 5: 2s timer fires, lower ignores cancel and completes late with valid 40B WRDD */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur; MOCK_OBJ *lr; MOCK_OBJ *tm;
        ResetMockHarness();
        SetupStartedDevice();
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        lr = gMock.LastLowerReq;
        tm = gMock.LastCreatedTimer;
        A1Deadline2sTimerFunc(tm);
        CompleteLowerAsync(lr, STATUS_SUCCESS, validWrdd, 40u);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(rec.requestDeadline2sReached == 1u && rec.completionNtStatus == 0 && rec.rawOutputLength == 40u);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"late_success_after_2s\",\"completers\":1,\"rawBytes\":40,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 6: 6s outer CancelIoEx while lower IRP hangs -> immediate 1 completer, child WDFMEMORY stays alive until late completion (zero UAF!) */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur; MOCK_OBJ *lr;
        ResetMockHarness();
        SetupStartedDevice();
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        lr = gMock.LastLowerReq;
        /* Host CancelIoEx fires A1EvtUserRequestCancel */
        A1EvtUserRequestCancel(ur);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_CANCELLED);
        assert(lr->LowerCancelCount == 1);
        /* Lower child WDFMEMORY MUST still be allocated & valid (zero UAF)! */
        assert(!lr->Freed && lr->FormattedOutMem != NULL && !lr->FormattedOutMem->Freed);
        /* Late lower completion arrives AFTER outer request already completed */
        CompleteLowerAsync(lr, STATUS_SUCCESS, validWrdd, 40u);
        /* Outer request MUST STILL have exactly 1 completion (never double-completed)! */
        assert(ur->CompleteCount == 1);
        assert(lr->Freed);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"outer_6s_cancel_then_late_lower_zero_uaf\",\"completers\":1,\"zeroUaf\":true,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 7: Completion vs Cancel race (UnmarkCancelable returns STATUS_CANCELLED) -> STILL exactly 1 completer! */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur; MOCK_OBJ *lr;
        ResetMockHarness();
        SetupStartedDevice();
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        lr = gMock.LastLowerReq;
        gMock.ForceUnmarkReturnsCancelled = 1;
        CompleteLowerAsync(lr, STATUS_SUCCESS, validWrdd, 40u);
        assert(ur->CompleteCount == 0); /* Completion yielded because Unmark returned STATUS_CANCELLED! */
        A1EvtUserRequestCancel(ur);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_CANCELLED);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"unmark_returns_cancelled_single_completer\",\"completers\":1,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 8: PnP ReleaseHardware + SurpriseRemoval + PrepareHardware re-entry while old lower request is in flight!
     * Proves: (a) old completion cannot touch new state/timer; (b) single-shot guard across PnP re-entry enforces <= 1 send! */
    {
        MarcoA1WrddRequest inReq1, inReq2; MarcoA1WrddProbeRecord rec1, rec2; MOCK_OBJ *ur1, *ur2, *lr1, *tm1;
        MOCK_OBJ *syntheticNewTimer;
        WDF_TIMER_CONFIG tcfg; WDF_OBJECT_ATTRIBUTES tattrs;
        ResetMockHarness();
        SetupStartedDevice();
        ur1 = MakeUserReq(&inReq1, &rec1, 1u);
        A1IoDeviceControl(gMock.Queue, ur1, sizeof(rec1), sizeof(inReq1), MarcoA1IoctlEvalWrdd);
        lr1 = gMock.LastLowerReq;
        tm1 = gMock.LastCreatedTimer;
        assert(gMock.LowerSendCount == 1);

        /* Host cancels outer request, then PnP removes & restarts the device while lr1 is STILL pending! */
        A1EvtUserRequestCancel(ur1);
        assert(ur1->CompleteCount == 1);
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDeviceReleaseHardware(gMock.Device, NULL)));
        gMock.RegisteredPnp.EvtDeviceSurpriseRemoval(gMock.Device);
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(gMock.Device, NULL, NULL)));

        /* Attach a synthetic newer timer on device to prove stale lr1 completion does NOT stop it! */
        WDF_TIMER_CONFIG_INIT(&tcfg, A1Deadline2sTimerFunc);
        WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
        tattrs.ParentObject = gMock.Device;
        assert(NT_SUCCESS(WdfTimerCreate(&tcfg, &tattrs, &syntheticNewTimer)));
        AcpiA1Context(gMock.Device)->ActiveDeadlineTimer = syntheticNewTimer;

        /* Attempt a 2nd WRDD request after PrepareHardware re-entry -> MUST BE REJECTED (single-shot <= 1 send)! */
        ur2 = MakeUserReq(&inReq2, &rec2, 2u);
        A1IoDeviceControl(gMock.Queue, ur2, sizeof(rec2), sizeof(inReq2), MarcoA1IoctlEvalWrdd);
        assert(ur2->CompleteCount == 1 && ur2->CompletedStatus == STATUS_INVALID_DEVICE_STATE);
        assert(gMock.LowerSendCount == 1);

        /* Now stale old lr1 finally completes -> MUST NOT stop syntheticNewTimer or corrupt device! */
        CompleteLowerAsync(lr1, STATUS_CANCELLED, NULL, 0u);
        assert(syntheticNewTimer->TimerStopCount == 0);
        assert(AcpiA1Context(gMock.Device)->ActiveDeadlineTimer == syntheticNewTimer);
        assert(tm1->TimerStopped == 1);
        assert(ur1->CompleteCount == 1 && ur2->CompleteCount == 1);
        WdfObjectDelete(ur2);
        CleanupDeviceAndReq(ur1);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"pnp_reentry_stale_callback_and_single_shot\",\"sendsAcrossReentry\":1,\"newTimerUntouched\":true,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 9: Missing PDO name -> PrepareHardware fails closed (STATUS_DEVICE_CONFIGURATION_ERROR), IOCTL refused */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        ResetMockHarness();
        gMock.PdoQueryStatus = STATUS_OBJECT_NAME_NOT_FOUND;
        assert(NT_SUCCESS(A1DeviceAdd(NULL, NULL)));
        assert(!NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(gMock.Device, NULL, NULL)));
        assert(!AcpiA1Context(gMock.Device)->PdoNameVerified);
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_DEVICE_NOT_READY);
        assert(gMock.LowerSendCount == 0);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"missing_pdo_fail_closed\",\"completers\":1,\"sends\":0,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 10: Local WdfTimerCreate failure (0xC0000010) -> separated from FrameworkRejected and TargetCompletion, NEVER enables Option B! */
    {
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        MarcoA1RunObservation obs; MarcoA1RunDecision dec;
        ResetMockHarness();
        SetupStartedDevice();
        gMock.ForceTimerCreateStatus = STATUS_INVALID_DEVICE_REQUEST;
        ur = MakeUserReq(&inReq, &rec, 1u);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 0 && gMock.LocalSetupFailureCount == 1 && gMock.FrameworkRejectedCount == 0 && gMock.TargetCompletionCount == 0);
        assert(rec.requestFormatted == 0u && rec.requestSubmitted == 0u && rec.frameworkRejectedBeforeForward == 0u);
        assert(rec.actualCompletionObserved == 0u && rec.completionStatusValid == 0u);
        assert(rec.formatNtStatus == (int32_t)STATUS_INVALID_DEVICE_REQUEST);
        memset(&obs, 0, sizeof(obs));
        obs.policyMode = rec.policyMode;
        obs.targetPdoVerified = 1u;
        obs.requestFormatted = rec.requestFormatted;
        obs.requestSubmitted = rec.requestSubmitted;
        obs.frameworkRejectedBeforeForward = rec.frameworkRejectedBeforeForward;
        obs.actualCompletionObserved = rec.actualCompletionObserved;
        obs.handbackRestoredHealthyIntel = 1u;
        dec = MarcoA1EvaluateRun(&obs);
        assert(dec.classification == MarcoA1ClassLocalSetupFailed);
        assert(dec.eligibleForOptionBFallbackReview == 0u);
        assert(dec.completionStatusValid == 0u);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"local_setup_timer_fail_0xC0000010\",\"completers\":1,\"sends\":0,\"localSetupFail\":1,\"frameworkRejected\":0,\"targetComp\":0,\"allowB\":0,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 11: Device release + new device instance + late old callback -> old late callback NEVER affects new device or new request! */
    {
        MarcoA1WrddRequest inReq1, inReq2; MarcoA1WrddProbeRecord rec1, rec2;
        MOCK_OBJ *dev1, *q1, *ur1, *lr1, *dev2, *q2, *ur2, *lr2, *tm2;
        ResetMockHarness();
        SetupStartedDevice();
        dev1 = gMock.Device; q1 = gMock.Queue;
        ur1 = MakeUserReq(&inReq1, &rec1, 1u);
        A1IoDeviceControl(q1, ur1, sizeof(rec1), sizeof(inReq1), MarcoA1IoctlEvalWrdd);
        lr1 = gMock.LastLowerReq;
        assert(gMock.LowerSendCount == 1 && lr1->Parent == dev1);
        A1EvtUserRequestCancel(ur1);
        assert(ur1->CompleteCount == 1);
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDeviceReleaseHardware(dev1, NULL)));

        /* Bring up a brand-new WDFDEVICE instance while dev1's old lower request lr1 is still pending! */
        assert(NT_SUCCESS(A1DeviceAdd(NULL, NULL)));
        dev2 = gMock.Device; q2 = gMock.Queue;
        assert(dev2 != dev1);
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(dev2, NULL, NULL)));
        ur2 = MakeUserReq(&inReq2, &rec2, 2u);
        A1IoDeviceControl(q2, ur2, sizeof(rec2), sizeof(inReq2), MarcoA1IoctlEvalWrdd);
        lr2 = gMock.LastLowerReq; tm2 = gMock.LastCreatedTimer;
        assert(gMock.LowerSendCount == 2 && lr2->Parent == dev2 && tm2->Parent == lr2 && ur2->CompleteCount == 0);

        /* Late old completion from dev1 arrives -> MUST NOT stop dev2's timer or complete ur2! */
        CompleteLowerAsync(lr1, STATUS_CANCELLED, NULL, 0u);
        assert(tm2->TimerStopCount == 0 && ur2->CompleteCount == 0);
        assert(AcpiA1Context(dev2)->ActiveAcpiRequest == lr2 && AcpiA1Context(dev2)->ActiveDeadlineTimer == tm2);

        /* Now dev2's own request completes normally! */
        CompleteLowerAsync(lr2, STATUS_SUCCESS, validWrdd, 40u);
        assert(ur2->CompleteCount == 1 && ur2->CompletedStatus == STATUS_SUCCESS && rec2.rawOutputLength == 40u);
        assert(ur1->CompleteCount == 1);
        WdfObjectDelete(ur1);
        WdfObjectDelete(ur2);
        WdfObjectDelete(dev1);
        WdfObjectDelete(dev2);
        WdfObjectDelete(gMock.Driver);
        gMock.Device = NULL; gMock.Driver = NULL;
        assert(gMock.TotalRefs == gMock.TotalDerefs && gMock.LiveObjects == 0);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"device_release_late_callback_isolated_from_new_device\",\"completers\":1,\"sends\":2,\"newDeviceUntouched\":true,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 12 (R25): Read-only QueryIdentity returns active epoch/tokens/PDO with 0 lower sends,
     * and subsequent matching EvalWrdd succeeds with 1 lower send and echoes verified epoch! */
    {
        MarcoA1IdentityResponse idResp;
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        ResetMockHarness();
        SetupStartedDevice();
        gMock.AutoCompleteOnSend = 1;
        gMock.AutoCompleteStatus = STATUS_SUCCESS;
        memcpy(gMock.AutoCompletePayload, validWrdd, 40u);
        gMock.AutoCompletePayloadLen = 40u;

        assert(QueryDeviceIdentity(gMock.Queue, &idResp) == STATUS_SUCCESS);
        assert(idResp.magic == MarcoA1Magic && idResp.version == MarcoA1ContractVersion && idResp.responseBytes == sizeof(idResp));
        assert(idResp.policyMode == (uint32_t)MARCO_A1_COMPILED_POLICY_MODE);
        assert(idResp.pnpEpoch >= 1u && idResp.deviceInstanceToken != 0u && idResp.arrivalEpochToken != 0u);
        assert(idResp.targetHardwareIdVerified == 1u && idResp.pdoNameVerified == 1u && idResp.probeExecuted == 0u && idResp.removed == 0u);
        assert(idResp.txAuthorized == 0u && idResp.firmwareLoaded == 0u && idResp.dmaExposed == 0u);
        assert(strcmp(idResp.pdoNameAscii, "\\Device\\NTPNP_PCI0012") == 0);
        assert(gMock.LowerSendCount == 0);

        ur = MakeUserReqWithEpoch(gMock.Queue, &inReq, &rec, 1u, idResp.pnpEpoch,
            idResp.deviceInstanceToken, idResp.arrivalEpochToken, idResp.pdoNameAscii);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 1 && gMock.TargetCompletionCount == 1);
        assert(rec.targetEpochVerified == 1u && rec.pnpEpoch == idResp.pnpEpoch);
        assert(rec.deviceInstanceToken == idResp.deviceInstanceToken && rec.arrivalEpochToken == idResp.arrivalEpochToken);
        assert(rec.rawOutputLength == 40u && memcmp(rec.rawOutput, validWrdd, 40u) == 0);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"r25_query_identity_readonly_then_matching_eval\",\"identitySends\":0,\"wrddSends\":1,\"targetEpochVerified\":1,\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 13 (R25): Post-Ready replacement WDFDEVICE with DIFFERENT PDO (\Device\NTPNP_PCI0099)
     * receiving stale request bound to PDO1/A -> rejected with STATUS_DEVICE_REMOVED, LowerSendCount == 0! */
    {
        MarcoA1IdentityResponse id1, id2;
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec;
        MOCK_OBJ *dev1, *q1, *dev2, *q2, *ur;
        const WCHAR pdo2[] = L"\\Device\\NTPNP_PCI0099";
        ResetMockHarness();
        SetupStartedDevice();
        dev1 = gMock.Device; q1 = gMock.Queue;
        assert(QueryDeviceIdentity(q1, &id1) == STATUS_SUCCESS);
        assert(strcmp(id1.pdoNameAscii, "\\Device\\NTPNP_PCI0012") == 0);
        assert(gMock.LowerSendCount == 0);

        /* Device 1 removed; replacement Device 2 arrives with PDO2 */
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDeviceReleaseHardware(dev1, NULL)));
        memcpy(gMock.PdoName, pdo2, sizeof(pdo2));
        gMock.PdoNameBytes = sizeof(pdo2);
        assert(NT_SUCCESS(A1DeviceAdd(NULL, NULL)));
        dev2 = gMock.Device; q2 = gMock.Queue;
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(dev2, NULL, NULL)));
        assert(QueryDeviceIdentity(q2, &id2) == STATUS_SUCCESS);
        assert(strcmp(id2.pdoNameAscii, "\\Device\\NTPNP_PCI0099") == 0);
        assert(id2.deviceInstanceToken != id1.deviceInstanceToken && id2.arrivalEpochToken != id1.arrivalEpochToken);

        /* Dispatch stale request bound to id1 against replacement Device 2 -> MUST REJECT with 0 lower sends! */
        ur = MakeUserReqWithEpoch(q2, &inReq, &rec, 1u, id1.pnpEpoch,
            id1.deviceInstanceToken, id1.arrivalEpochToken, id1.pdoNameAscii);
        A1IoDeviceControl(q2, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_DEVICE_REMOVED);
        assert(gMock.LowerSendCount == 0 && gMock.TargetCompletionCount == 0);
        assert(AcpiA1Context(dev2)->ProbeExecuted == 0);
        WdfObjectDelete(ur);
        WdfObjectDelete(dev1);
        WdfObjectDelete(dev2);
        WdfObjectDelete(gMock.Driver);
        gMock.Device = NULL; gMock.Driver = NULL;
        assert(gMock.TotalRefs == gMock.TotalDerefs && gMock.LiveObjects == 0);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"r25_post_ready_replacement_pdo_rejected\",\"completers\":1,\"sends\":0,\"status\":\"0xC00002B6\",\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 14 (R25): Post-Ready replacement WDFDEVICE with EXACT SAME PDO NAME (\Device\NTPNP_PCI0012, A->B)
     * receiving stale request bound to A -> rejected with STATUS_DEVICE_REMOVED, LowerSendCount == 0! */
    {
        MarcoA1IdentityResponse id1, id2;
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec;
        MOCK_OBJ *dev1, *q1, *dev2, *q2, *ur;
        ResetMockHarness();
        SetupStartedDevice();
        dev1 = gMock.Device; q1 = gMock.Queue;
        assert(QueryDeviceIdentity(q1, &id1) == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 0);

        /* Device 1 removed; fresh Device 2 arrives with IDENTICAL PDO name \Device\NTPNP_PCI0012! */
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDeviceReleaseHardware(dev1, NULL)));
        assert(NT_SUCCESS(A1DeviceAdd(NULL, NULL)));
        dev2 = gMock.Device; q2 = gMock.Queue;
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(dev2, NULL, NULL)));
        assert(QueryDeviceIdentity(q2, &id2) == STATUS_SUCCESS);
        assert(strcmp(id2.pdoNameAscii, id1.pdoNameAscii) == 0);
        assert(id2.deviceInstanceToken != id1.deviceInstanceToken && id2.arrivalEpochToken != id1.arrivalEpochToken);

        /* Dispatch stale request bound to id1 against replacement Device 2 -> MUST REJECT with 0 lower sends! */
        ur = MakeUserReqWithEpoch(q2, &inReq, &rec, 1u, id1.pnpEpoch,
            id1.deviceInstanceToken, id1.arrivalEpochToken, id1.pdoNameAscii);
        A1IoDeviceControl(q2, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_DEVICE_REMOVED);
        assert(gMock.LowerSendCount == 0 && gMock.TargetCompletionCount == 0);
        assert(AcpiA1Context(dev2)->ProbeExecuted == 0);
        WdfObjectDelete(ur);
        WdfObjectDelete(dev1);
        WdfObjectDelete(dev2);
        WdfObjectDelete(gMock.Driver);
        gMock.Device = NULL; gMock.Driver = NULL;
        assert(gMock.TotalRefs == gMock.TotalDerefs && gMock.LiveObjects == 0);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"r25_post_ready_same_pdo_new_device_rearrival_rejected\",\"completers\":1,\"sends\":0,\"status\":\"0xC00002B6\",\"refsBalanced\":true}");
        casesPassed++;
    }

    /* Case 15 (R25): Post-Ready SAME WDFDEVICE + SAME PDO undergoes ReleaseHardware + PrepareHardware (A->B)
     * receiving stale request bound to epoch A -> rejected with STATUS_DEVICE_REMOVED, LowerSendCount == 0! */
    {
        MarcoA1IdentityResponse id1, id2;
        MarcoA1WrddRequest inReq; MarcoA1WrddProbeRecord rec; MOCK_OBJ *ur;
        ResetMockHarness();
        SetupStartedDevice();
        assert(QueryDeviceIdentity(gMock.Queue, &id1) == STATUS_SUCCESS);
        assert(gMock.LowerSendCount == 0);

        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDeviceReleaseHardware(gMock.Device, NULL)));
        assert(NT_SUCCESS(gMock.RegisteredPnp.EvtDevicePrepareHardware(gMock.Device, NULL, NULL)));
        assert(QueryDeviceIdentity(gMock.Queue, &id2) == STATUS_SUCCESS);
        assert(strcmp(id2.pdoNameAscii, id1.pdoNameAscii) == 0);
        assert(id2.deviceInstanceToken == id1.deviceInstanceToken);
        assert(id2.pnpEpoch > id1.pnpEpoch && id2.arrivalEpochToken != id1.arrivalEpochToken);

        ur = MakeUserReqWithEpoch(gMock.Queue, &inReq, &rec, 1u, id1.pnpEpoch,
            id1.deviceInstanceToken, id1.arrivalEpochToken, id1.pdoNameAscii);
        A1IoDeviceControl(gMock.Queue, ur, sizeof(rec), sizeof(inReq), MarcoA1IoctlEvalWrdd);
        assert(ur->CompleteCount == 1 && ur->CompletedStatus == STATUS_DEVICE_REMOVED);
        assert(gMock.LowerSendCount == 0 && gMock.TargetCompletionCount == 0);
        assert(AcpiA1Context(gMock.Device)->ProbeExecuted == 0);
        CleanupDeviceAndReq(ur);
        if (jsonOut) fprintf(jsonOut, ",{\"case\":\"r25_post_ready_same_device_reprepare_rejected\",\"completers\":1,\"sends\":0,\"status\":\"0xC00002B6\",\"refsBalanced\":true}");
        casesPassed++;
    }

    if (jsonOut) {
        fprintf(jsonOut, "],\"policyMode\":%u,\"totalCases\":%d,\"allPassed\":true}\n", (unsigned)MARCO_A1_COMPILED_POLICY_MODE, casesPassed);
        fclose(jsonOut);
    }
    printf("Passed %d production-callback WDF single-completer, async cancel, PnP-reentry, and PDO checks.\n", casesPassed);
    return 0;
}

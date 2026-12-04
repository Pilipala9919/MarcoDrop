/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "firmware_file.h"
#include "umdf_alive_types.h"

typedef struct {
    READINESS_SAMPLE Before;
    ULONG Stage;
    NTSTATUS BootStatus;
    ULONG AliveVersion;
    USHORT AliveStatus;
    USHORT AliveFlags;
    ULONG UmacMajor;
    ULONG UmacMinor;
    ULONG LmacMajor[2];
    ULONG LmacMinor[2];
} UMDF_ALIVE_SAMPLE;
C_ASSERT(sizeof(UMDF_ALIVE_SAMPLE) == 72);
C_ASSERT(FIELD_OFFSET(UMDF_ALIVE_SAMPLE, Stage) == 32);
C_ASSERT(FIELD_OFFSET(UMDF_ALIVE_SAMPLE, AliveVersion) == 40);

typedef struct {
    MARCO_UMDF_ALIVE_IRQ_STATE *State;
    ULONG Index;
    volatile LONG Connected;
    BOOLEAN Armed;
    BOOLEAN NeedsEoi;
} MARCO_UMDF_ALIVE_VECTOR;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_UMDF_ALIVE_VECTOR, MarcoUmdfAliveVectorContext)

static EVT_WDF_INTERRUPT_ISR MarcoUmdfAliveIsr;
static EVT_WDF_INTERRUPT_ENABLE MarcoUmdfAliveInterruptEnable;
static EVT_WDF_INTERRUPT_DISABLE MarcoUmdfAliveInterruptDisable;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfSyncArmVector;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfSyncDisarmVector;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfSyncRearmVector;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfSyncHarvestVector;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL MarcoUmdfBootDeviceControl;
static EVT_WDF_REQUEST_IMPERSONATE MarcoUmdfImpersonateAllocPfns;

static PULONG AliveVectorCauseReg(MARCO_UMDF_ALIVE_VECTOR *v)
{
    return (PULONG)(v->State->Bar +
        (v->Index == MarcoIrqFlowVector ? MarcoUmdfCsrFlowCauses : MarcoUmdfCsrHwCauses));
}

static PULONG AliveVectorMaskReg(MARCO_UMDF_ALIVE_VECTOR *v)
{
    return (PULONG)(v->State->Bar +
        (v->Index == MarcoIrqFlowVector ? MarcoUmdfCsrFlowMask : MarcoUmdfCsrHwMask));
}

static void AliveVectorEoi(MARCO_UMDF_ALIVE_VECTOR *v)
{
    WDF_WRITE_REGISTER_ULONG(v->State->Device,
        (PULONG)(v->State->Bar + MarcoUmdfCsrVectorAutoMask), 1u << v->Index);
}

static void AliveVectorMaskAll(MARCO_UMDF_ALIVE_VECTOR *v)
{
    if (v->Armed && v->State->Bar) {
        WDF_WRITE_REGISTER_ULONG(v->State->Device, AliveVectorMaskReg(v), UINT32_MAX);
        (void)WDF_READ_REGISTER_ULONG(v->State->Device, AliveVectorMaskReg(v));
    }
    v->Armed = FALSE;
    v->NeedsEoi = FALSE;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfAliveInterruptEnable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    UNREFERENCED_PARAMETER(device);
    InterlockedExchange(&MarcoUmdfAliveVectorContext(interrupt)->Connected, 1);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfAliveInterruptDisable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    MARCO_UMDF_ALIVE_VECTOR *v = MarcoUmdfAliveVectorContext(interrupt);
    UNREFERENCED_PARAMETER(device);
    AliveVectorMaskAll(v);
    InterlockedExchange(&v->Connected, 0);
    InterlockedExchange(&v->State->Active, 0);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfAliveIsr(WDFINTERRUPT interrupt, ULONG messageId)
{
    MARCO_UMDF_ALIVE_VECTOR *v = MarcoUmdfAliveVectorContext(interrupt);
    ULONG cause, events;
    UNREFERENCED_PARAMETER(messageId);
    if (!v->Armed || !v->State->Bar) return FALSE;
    cause = WDF_READ_REGISTER_ULONG(v->State->Device, AliveVectorCauseReg(v));
    events = MarcoIrqDecode(v->Index, cause);
    if (MarcoIrqReadFailed(cause)) {
        v->Armed = FALSE;
    } else {
        if (!events) {
            AliveVectorEoi(v);
            return FALSE;
        }
        WDF_WRITE_REGISTER_ULONG(v->State->Device, AliveVectorCauseReg(v),
            cause & MarcoIrqOwnedMask(v->Index));
        v->NeedsEoi = TRUE;
    }
    InterlockedOr(&v->State->Pending, (LONG)events);
    if (v->State->WakeEvent) (void)SetEvent(v->State->WakeEvent);
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfSyncArmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_ALIVE_VECTOR *v = MarcoUmdfAliveVectorContext(interrupt);
    const ULONG owned = MarcoIrqOwnedMask(v->Index);
    PUCHAR bar = v->State->Bar;
    WDFDEVICE dev = v->State->Device;
    ULONG pending, maskAfter;
    UNREFERENCED_PARAMETER(context);
    if (!InterlockedCompareExchange(&v->Connected, 0, 0) || !bar || v->Armed) return FALSE;
    pending = WDF_READ_REGISTER_ULONG(dev, AliveVectorCauseReg(v));
    if (MarcoIrqReadFailed(pending)) return FALSE;
    WDF_WRITE_REGISTER_ULONG(dev, AliveVectorMaskReg(v), UINT32_MAX);
    WDF_WRITE_REGISTER_ULONG(dev, AliveVectorCauseReg(v), pending & owned);
    if (v->Index == MarcoIrqFlowVector) {
        WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrQueueRoutes, 0x80u);
        WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrOtherRoutes + 5u, 0x80u);
    } else {
        static const ULONG bits[] = { 0, 3, 6, 7, 25, 29 };
        ULONG n;
        for (n = 0; n < ARRAYSIZE(bits); ++n) {
            WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrOtherRoutes + 16u + bits[n], 0x81u);
        }
    }
    AliveVectorEoi(v);
    v->NeedsEoi = FALSE;
    v->Armed = TRUE;
    WDF_WRITE_REGISTER_ULONG(dev, AliveVectorMaskReg(v), ~owned);
    maskAfter = WDF_READ_REGISTER_ULONG(dev, AliveVectorMaskReg(v));
    if (maskAfter & owned) {
        AliveVectorMaskAll(v);
        return FALSE;
    }
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfSyncDisarmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    UNREFERENCED_PARAMETER(context);
    AliveVectorMaskAll(MarcoUmdfAliveVectorContext(interrupt));
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfSyncRearmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_ALIVE_VECTOR *v = MarcoUmdfAliveVectorContext(interrupt);
    UNREFERENCED_PARAMETER(context);
    if (v->Armed && v->NeedsEoi && v->State->Bar) {
        v->NeedsEoi = FALSE;
        AliveVectorEoi(v);
    }
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfSyncHarvestVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_ALIVE_VECTOR *v = MarcoUmdfAliveVectorContext(interrupt);
    ULONG cause, events;
    UNREFERENCED_PARAMETER(context);
    if (!v->Armed || !v->State->Bar) return FALSE;
    cause = WDF_READ_REGISTER_ULONG(v->State->Device, AliveVectorCauseReg(v));
    if (MarcoIrqReadFailed(cause)) {
        v->Armed = FALSE;
        InterlockedOr(&v->State->Pending, MarcoIrqError);
        return TRUE;
    }
    events = MarcoIrqDecode(v->Index, cause);
    if (!events) return FALSE;
    WDF_WRITE_REGISTER_ULONG(v->State->Device, AliveVectorCauseReg(v),
        cause & MarcoIrqOwnedMask(v->Index));
    AliveVectorEoi(v);
    InterlockedOr(&v->State->Pending, (LONG)events);
    return TRUE;
}

static void MarcoUmdfReleaseAliveIrqs(MARCO_UMDF_ALIVE_IRQ_STATE *irq)
{
    if (irq->WakeEvent) {
        CloseHandle(irq->WakeEvent);
        irq->WakeEvent = NULL;
    }
    irq->Bar = NULL;
    irq->Count = 0;
    irq->Vectors[0] = irq->Vectors[1] = NULL;
    InterlockedExchange(&irq->Pending, 0);
    InterlockedExchange(&irq->Active, 0);
}

static NTSTATUS MarcoUmdfPrepareAliveIrqs(WDFDEVICE device, WDFCMRESLIST raw,
    WDFCMRESLIST translated, MARCO_UMDF_ALIVE_IRQ_STATE *irq)
{
    ULONG indices[MarcoIrqVectorCount];
    ULONG count, i, found = 0;
    const USHORT required = CM_RESOURCE_INTERRUPT_MESSAGE | CM_RESOURCE_INTERRUPT_LATCHED;
    irq->Device = device;
    irq->WakeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!irq->WakeEvent) return NTSTATUS_FROM_WIN32(GetLastError());

    count = WdfCmResourceListGetCount(raw);
    if (count != WdfCmResourceListGetCount(translated)) {
        MarcoUmdfReleaseAliveIrqs(irq);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    for (i = 0; i < count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t || r->Type != t->Type) {
            MarcoUmdfReleaseAliveIrqs(irq);
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        }
        if (r->Type != CmResourceTypeInterrupt) continue;
        if ((r->Flags & required) != required || (t->Flags & required) != required ||
            r->u.MessageInterrupt.Raw.MessageCount != 1 ||
            r->ShareDisposition != CmResourceShareDeviceExclusive ||
            t->ShareDisposition != CmResourceShareDeviceExclusive ||
            found >= MarcoIrqVectorCount) {
            /* Leave Count=0 so boot reports InterruptsNotReady without failing PnP start. */
            return STATUS_SUCCESS;
        }
        indices[found++] = i;
    }
    if (found != MarcoIrqVectorCount) return STATUS_SUCCESS;

    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDF_INTERRUPT_CONFIG cfg;
        WDF_OBJECT_ATTRIBUTES attrs;
        MARCO_UMDF_ALIVE_VECTOR *vec;
        NTSTATUS status;
        WDF_INTERRUPT_CONFIG_INIT(&cfg, MarcoUmdfAliveIsr, NULL);
        cfg.AutomaticSerialization = FALSE;
        cfg.InterruptRaw = WdfCmResourceListGetDescriptor(raw, indices[i]);
        cfg.InterruptTranslated = WdfCmResourceListGetDescriptor(translated, indices[i]);
        cfg.EvtInterruptEnable = MarcoUmdfAliveInterruptEnable;
        cfg.EvtInterruptDisable = MarcoUmdfAliveInterruptDisable;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, MARCO_UMDF_ALIVE_VECTOR);
        status = WdfInterruptCreate(device, &cfg, &attrs, &irq->Vectors[i]);
        if (!NT_SUCCESS(status)) {
            MarcoUmdfReleaseAliveIrqs(irq);
            return status;
        }
        vec = MarcoUmdfAliveVectorContext(irq->Vectors[i]);
        vec->State = irq;
        vec->Index = i;
        ++irq->Count;
    }
    return STATUS_SUCCESS;
}

static int MarcoUmdfAliveIrqsReady(const MARCO_UMDF_ALIVE_IRQ_STATE *irq)
{
    ULONG i;
    if (irq->Count != MarcoIrqVectorCount || !irq->WakeEvent) return 0;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDFINTERRUPT handle = irq->Vectors[i];
        WDF_INTERRUPT_INFO info;
        if (!handle || !InterlockedCompareExchange(&MarcoUmdfAliveVectorContext(handle)->Connected, 0, 0))
            return 0;
        WDF_INTERRUPT_INFO_INIT(&info);
        WdfInterruptGetInfo(handle, &info);
        if (!info.MessageSignaled || info.MessageNumber != i ||
            info.ShareDisposition != CmResourceShareDeviceExclusive) return 0;
    }
    return 1;
}

typedef struct {
    ULONG_PTR RequestedPages;
    PULONG_PTR Pfns;
    NTSTATUS FailureStatus;
    BOOLEAN Succeeded;
} MARCO_IMPERSONATE_ALLOC_CTX;

/* WUDFx02000 verifies !g_IWudfHost2->IsThreadImpersonating() on every Wdf* DDI.
 * Restrict impersonation strictly to pure Win32 privilege enablement and the
 * AllocateUserPhysicalPages syscall, then revert before touching WDF or MMIO.
 * Pass OpenAsSelf=FALSE so access is checked against the impersonated SYSTEM
 * token rather than WUDFHost.exe's LOCAL SERVICE process token; also continue
 * to AllocateUserPhysicalPages if the caller already enabled the privilege. */
_Use_decl_annotations_
static VOID MarcoUmdfImpersonateAllocPfns(WDFREQUEST request, PVOID rawContext)
{
    MARCO_IMPERSONATE_ALLOC_CTX *ctx = (MARCO_IMPERSONATE_ALLOC_CTX *)rawContext;
    HANDLE token = NULL;
    TOKEN_PRIVILEGES tp;
    DWORD allocErr;
    UNREFERENCED_PARAMETER(request);

    ctx->Succeeded = FALSE;
    ctx->FailureStatus = STATUS_PRIVILEGE_NOT_HELD;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, FALSE, &token)) {
        ZeroMemory(&tp, sizeof(tp));
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(NULL, SE_LOCK_MEMORY_NAME, &tp.Privileges[0].Luid)) {
            (void)AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
        CloseHandle(token);
    }
    SetLastError(ERROR_SUCCESS);
    if (AllocateUserPhysicalPages(GetCurrentProcess(), &ctx->RequestedPages, ctx->Pfns) &&
        ctx->RequestedPages > 0) {
        ctx->Succeeded = TRUE;
        ctx->FailureStatus = STATUS_SUCCESS;
        return;
    }
    allocErr = GetLastError();
    ctx->FailureStatus = allocErr ? NTSTATUS_FROM_WIN32(allocErr) : STATUS_INSUFFICIENT_RESOURCES;
    if (ctx->FailureStatus >= 0) ctx->FailureStatus = STATUS_INSUFFICIENT_RESOURCES;
}

static int MarcoWdfEnableLockPrivilege(void *opaque)
{
    return opaque != NULL ? 1 : 0;
}

static int MarcoWdfAllocatePfns(void *opaque, size_t *count, uintptr_t *pfns, int32_t *failureStatus)
{
    const DWORDLONG osReserveBytes = 512ULL * 1024ULL * 1024ULL;
    MEMORYSTATUSEX memStatus;
    MARCO_IMPERSONATE_ALLOC_CTX ctx;
    size_t allowedPages;
    NTSTATUS status;
    if (!opaque || !count || !*count || !pfns) {
        if (failureStatus) *failureStatus = STATUS_INVALID_PARAMETER;
        return 0;
    }
    ZeroMemory(&memStatus, sizeof(memStatus));
    memStatus.dwLength = sizeof(memStatus);
    if (GlobalMemoryStatusEx(&memStatus)) {
        if (memStatus.ullAvailPhys <= osReserveBytes + MarcoAwePageBytes) {
            if (failureStatus) *failureStatus = STATUS_INSUFFICIENT_RESOURCES;
            return 0;
        }
        allowedPages = (size_t)((memStatus.ullAvailPhys - osReserveBytes) / MarcoAwePageBytes);
        if (*count > allowedPages) *count = allowedPages;
        if (*count == 0) {
            if (failureStatus) *failureStatus = STATUS_INSUFFICIENT_RESOURCES;
            return 0;
        }
    }
    ctx.RequestedPages = (ULONG_PTR)*count;
    ctx.Pfns = (PULONG_PTR)pfns;
    ctx.FailureStatus = STATUS_ACCESS_DENIED;
    ctx.Succeeded = FALSE;
    status = WdfRequestImpersonate((WDFREQUEST)opaque, SecurityImpersonation,
        MarcoUmdfImpersonateAllocPfns, &ctx);
    if (!NT_SUCCESS(status)) {
        if (failureStatus) *failureStatus = (int32_t)status;
        return 0;
    }
    if (!ctx.Succeeded) {
        if (failureStatus) *failureStatus = (int32_t)ctx.FailureStatus;
        return 0;
    }
    *count = (size_t)ctx.RequestedPages;
    if (failureStatus) *failureStatus = 0;
    return 1;
}

static size_t MarcoWdfFreePfns(void *opaque, size_t count, uintptr_t *pfns)
{
    ULONG_PTR pages = (ULONG_PTR)count;
    UNREFERENCED_PARAMETER(opaque);
    if (!count || !pfns) return 0u;
    if (FreeUserPhysicalPages(GetCurrentProcess(), &pages, (PULONG_PTR)pfns)) {
        return pages <= (ULONG_PTR)count ? (size_t)pages : count;
    }
    return pages < (ULONG_PTR)count ? (size_t)pages : 0u;
}

static void *MarcoWdfReserveWindow(void *opaque, size_t bytes)
{
    UNREFERENCED_PARAMETER(opaque);
    return VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
}

static void MarcoWdfReleaseWindow(void *opaque, void *window)
{
    UNREFERENCED_PARAMETER(opaque);
    if (window) (void)VirtualFree(window, 0, MEM_RELEASE);
}

static int MarcoWdfMapWindow(void *opaque, void *window, size_t count, const uintptr_t *pfns)
{
    UNREFERENCED_PARAMETER(opaque);
    return MapUserPhysicalPages(window, (ULONG_PTR)count, (PULONG_PTR)pfns) ? 1 : 0;
}

static const MarcoAweHostOps MarcoWin32AweOps = {
    MarcoWdfEnableLockPrivilege,
    MarcoWdfAllocatePfns,
    MarcoWdfFreePfns,
    MarcoWdfReserveWindow,
    MarcoWdfReleaseWindow,
    MarcoWdfMapWindow
};

typedef struct {
    WDFDEVICE Device;
    IDENTITY_CONTEXT *Context;
    BOOLEAN Inaccessible;
} MARCO_UMDF_WDF_IO;

static int WdfIoPresent(void *opaque)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    return !io->Inaccessible && !InterlockedCompareExchange(&io->Context->Removed, 0, 0) &&
        io->Context->RegisterBase != NULL;
}

static uint32_t WdfIoRead32(void *opaque, uint32_t offset)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    uint32_t v;
    if (!WdfIoPresent(io) || offset + sizeof(ULONG) > MarcoUmdfBootWindowBytes) return UINT32_MAX;
    v = WDF_READ_REGISTER_ULONG(io->Device, (PULONG)((PUCHAR)io->Context->RegisterBase + offset));
    if (MarcoUmdfCsrBad(v)) {
        io->Inaccessible = TRUE;
        return UINT32_MAX;
    }
    return v;
}

static int WdfIoWrite32(void *opaque, uint32_t offset, uint32_t value)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    if (!WdfIoPresent(io) || offset + sizeof(ULONG) > MarcoUmdfBootWindowBytes) return 0;
    WDF_WRITE_REGISTER_ULONG(io->Device, (PULONG)((PUCHAR)io->Context->RegisterBase + offset), value);
    return 1;
}

static int WdfIoWrite8(void *opaque, uint32_t offset, uint8_t value)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    if (!WdfIoPresent(io) || offset >= MarcoUmdfBootWindowBytes) return 0;
    WDF_WRITE_REGISTER_UCHAR(io->Device, (PUCHAR)io->Context->RegisterBase + offset, value);
    return 1;
}

static uint64_t WdfIoNowUs(void *opaque)
{
    ULONGLONG ticks100ns = 0;
    UNREFERENCED_PARAMETER(opaque);
    if (!QueryUnbiasedInterruptTime(&ticks100ns)) return UINT64_MAX;
    return ticks100ns / 10u;
}

static void WdfIoSleepUs(void *opaque, uint32_t us)
{
    UNREFERENCED_PARAMETER(opaque);
    if (us >= 1000u) Sleep(us / 1000u);
    else {
        ULONGLONG start = 0, now = 0;
        if (!QueryUnbiasedInterruptTime(&start)) { YieldProcessor(); return; }
        do {
            YieldProcessor();
            if (!QueryUnbiasedInterruptTime(&now)) break;
        } while (now >= start && (now - start) < (ULONGLONG)us * 10u);
    }
}

static void WdfIoBarrier(void *opaque)
{
    UNREFERENCED_PARAMETER(opaque);
    MemoryBarrier();
}

static int WdfIoArmIrqs(void *opaque)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Alive.Irq;
    ULONG i;
    if (!MarcoUmdfAliveIrqsReady(irq) || !io->Context->RegisterBase) return 0;
    irq->Bar = (PUCHAR)io->Context->RegisterBase;
    if (InterlockedCompareExchange(&irq->Active, 1, 0) != 0) return 0;
    (void)ResetEvent(irq->WakeEvent);
    InterlockedExchange(&irq->Pending, 0);
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (!WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfSyncArmVector, NULL)) {
            ULONG j;
            for (j = 0; j < MarcoIrqVectorCount; ++j) {
                if (irq->Vectors[j]) (void)WdfInterruptSynchronize(irq->Vectors[j], MarcoUmdfSyncDisarmVector, NULL);
            }
            InterlockedExchange(&irq->Active, 0);
            return 0;
        }
    }
    return 1;
}

static void WdfIoDisarmIrqs(void *opaque)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Alive.Irq;
    ULONG i;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfSyncDisarmVector, NULL);
    }
    InterlockedExchange(&irq->Active, 0);
}

static void WdfIoRearmIrqs(void *opaque)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Alive.Irq;
    ULONG i;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfSyncRearmVector, NULL);
    }
}

static uint32_t WdfIoWaitIrqs(void *opaque, uint32_t maxWaitUs)
{
    MARCO_UMDF_WDF_IO *io = (MARCO_UMDF_WDF_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Alive.Irq;
    uint32_t events = (uint32_t)InterlockedExchange(&irq->Pending, 0);
    DWORD waitMs;
    ULONG i;
    if (events) return events;
    waitMs = maxWaitUs / 1000u;
    if (waitMs == 0) waitMs = 1u;
    if (waitMs > 10u) waitMs = 10u;
    (void)WaitForSingleObject(irq->WakeEvent, waitMs);
    events = (uint32_t)InterlockedExchange(&irq->Pending, 0);
    if (!events) {
        for (i = 0; i < MarcoIrqVectorCount; ++i) {
            if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfSyncHarvestVector, NULL);
        }
        events = (uint32_t)InterlockedExchange(&irq->Pending, 0);
    }
    return events;
}

static const MarcoUmdfBootIoOps MarcoWin32BootIoOps = {
    WdfIoPresent, WdfIoRead32, WdfIoWrite32, WdfIoWrite8,
    WdfIoNowUs, WdfIoSleepUs, WdfIoBarrier,
    WdfIoArmIrqs, WdfIoDisarmIrqs, WdfIoRearmIrqs, WdfIoWaitIrqs
};

static int MarcoIsDeviceRemappingActive(WDFDEVICE device)
{
    WDF_DEVICE_PROPERTY_DATA prop;
    ULONG policy = 0, bytes = 0;
    DEVPROPTYPE type = DEVPROP_TYPE_EMPTY;
    NTSTATUS status;
    WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &MarcoDmaRemappingPolicyKey);
    status = WdfDeviceQueryPropertyEx(device, &prop, sizeof(policy), &policy, &bytes, &type);
    if (status == (NTSTATUS)HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
        status == (NTSTATUS)HRESULT_FROM_WIN32(ERROR_NOT_FOUND) ||
        status == STATUS_NOT_FOUND || status == STATUS_OBJECT_NAME_NOT_FOUND ||
        (NT_SUCCESS(status) && type == DEVPROP_TYPE_EMPTY))
        return 0;
    if (!NT_SUCCESS(status) || type != DEVPROP_TYPE_UINT32 || bytes != sizeof(ULONG))
        return 1;
    /* Values >= 2 indicate active IOMMU DMA remapping for this device instance. */
    return policy >= 2u ? 1 : 0;
}

static NTSTATUS MarcoExecuteAliveBootRequest(WDFDEVICE device, WDFREQUEST request,
    IDENTITY_CONTEXT *context, UMDF_ALIVE_SAMPLE *sample)
{
    UCHAR *image = NULL;
    uintptr_t *batchBuffer = NULL;
    uint64_t *pfnBitmap = NULL;
    MarcoAx101FirmwareLayout layout;
    MARCO_UMDF_WDF_IO io = { device, context, FALSE };
    MarcoUmdfAliveOutcome outcome;
    int remapping, irqsReady;
    NTSTATUS status;

    ZeroMemory(sample, sizeof(*sample));
    sample->Before = context->Alive.InitialReadiness;
    sample->Before.Identity.Magic[0] = 'M';
    sample->Before.Identity.Magic[1] = 'D';
    sample->Before.Identity.Magic[2] = 'U';
    sample->Before.Identity.Magic[3] = '7';
    sample->Before.Identity.Version = 7;

    status = MarcoReadUmdfFirmware(&image);
    if (!NT_SUCCESS(status)) return status;
    if (!MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1, image, MarcoUmdfFirmwareBytes, &layout)) {
        MarcoFreeUmdfFirmware(image);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    batchBuffer = (uintptr_t *)HeapAlloc(GetProcessHeap(), 0, MarcoAweSteadyBatchPages * sizeof(uintptr_t));
    pfnBitmap = (uint64_t *)HeapAlloc(GetProcessHeap(), 0, MarcoAweBitmapWords * sizeof(uint64_t));
    if (!batchBuffer || !pfnBitmap) {
        if (batchBuffer) HeapFree(GetProcessHeap(), 0, batchBuffer);
        if (pfnBitmap) HeapFree(GetProcessHeap(), 0, pfnBitmap);
        MarcoFreeUmdfFirmware(image);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    remapping = MarcoIsDeviceRemappingActive(device);
    AcquireSRWLockExclusive(&context->AccessLock);
    if (InterlockedCompareExchange(&context->Removed, 0, 0) || !context->Alive.D0Active || !context->RegisterBase) {
        status = STATUS_DEVICE_NOT_CONNECTED;
    } else if (context->Alive.Stage.pinnedForDmaSafety) {
        status = STATUS_DEVICE_HUNG;
    } else {
        irqsReady = MarcoUmdfAliveIrqsReady(&context->Alive.Irq);
        outcome = MarcoUmdfRunAliveBoot(request, &MarcoWin32AweOps, &io, &MarcoWin32BootIoOps,
            remapping, irqsReady, image, MarcoUmdfFirmwareBytes, &layout,
            batchBuffer, MarcoAweSteadyBatchPages, pfnBitmap, MarcoAweBitmapWords, &context->Alive.Stage);
        GetSystemTimePreciseAsFileTime(&sample->Before.Identity.ObservedUtc);
        sample->Stage = (ULONG)outcome.stage;
        sample->BootStatus = (NTSTATUS)outcome.ntStatus;
        if (outcome.aliveDelivered) {
            sample->AliveVersion = layout.aliveNotificationVersion;
            sample->AliveStatus = outcome.alive.status;
            sample->AliveFlags = outcome.alive.flags;
            sample->UmacMajor = outcome.alive.umacMajor;
            sample->UmacMinor = outcome.alive.umacMinor;
            sample->LmacMajor[0] = outcome.alive.lmacMajor[0];
            sample->LmacMajor[1] = outcome.alive.lmacMajor[1];
            sample->LmacMinor[0] = outcome.alive.lmacMinor[0];
            sample->LmacMinor[1] = outcome.alive.lmacMinor[1];
        }
        status = STATUS_SUCCESS;
    }
    ReleaseSRWLockExclusive(&context->AccessLock);

    HeapFree(GetProcessHeap(), 0, pfnBitmap);
    HeapFree(GetProcessHeap(), 0, batchBuffer);
    MarcoFreeUmdfFirmware(image);
    return status;
}

_Use_decl_annotations_
static VOID MarcoUmdfBootDeviceControl(WDFQUEUE queue, WDFREQUEST request,
    size_t outputBufferLength, size_t inputBufferLength, ULONG ioControlCode)
{
    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    IDENTITY_CONTEXT *context = IdentityContext(device);
    UMDF_ALIVE_SAMPLE sample;
    PVOID outBuffer = NULL;
    size_t outSize = 0;
    NTSTATUS status;

    if (ioControlCode != IOCTL_MARCODROP_AX101_BOOT_ALIVE) {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }
    /* Refuse any caller-supplied payload: no external address or command is accepted. */
    if (inputBufferLength != 0 || (outputBufferLength != 0 && outputBufferLength < sizeof(UMDF_ALIVE_SAMPLE))) {
        WdfRequestComplete(request, STATUS_INVALID_PARAMETER);
        return;
    }
    if (outputBufferLength >= sizeof(UMDF_ALIVE_SAMPLE)) {
        status = WdfRequestRetrieveOutputBuffer(request, sizeof(UMDF_ALIVE_SAMPLE), &outBuffer, &outSize);
        if (!NT_SUCCESS(status)) {
            WdfRequestComplete(request, status);
            return;
        }
    }
    if (InterlockedCompareExchange(&context->Alive.BootAttempted, 1, 0) != 0) {
        WdfRequestComplete(request, STATUS_DEVICE_BUSY);
        return;
    }

    status = MarcoExecuteAliveBootRequest(device, request, context, &sample);
    if (NT_SUCCESS(status) && !InterlockedCompareExchange(&context->Removed, 0, 0)) {
        WDF_DEVICE_PROPERTY_DATA property;
        WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
        status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY,
            sizeof(sample), &sample);
        if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
            (void)ClearSample(device);
            status = STATUS_DEVICE_NOT_CONNECTED;
        }
    }
    if (!NT_SUCCESS(status)) {
        WdfRequestComplete(request, status);
        return;
    }
    if (outBuffer) {
        CopyMemory(outBuffer, &sample, sizeof(sample));
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(sample));
        return;
    }
    WdfRequestComplete(request, STATUS_SUCCESS);
}

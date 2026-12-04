/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "firmware_file.h"
#include "umdf_radio_types.h"

typedef struct {
    ULONGLONG Epoch;
    BOOLEAN IsControl;
} MARCO_UMDF_RADIO_FILE;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_UMDF_RADIO_FILE, MarcoUmdfRadioFileContext)

typedef struct {
    MARCO_UMDF_ALIVE_IRQ_STATE *State;
    ULONG Index;
    volatile LONG Connected;
    BOOLEAN Armed;
    BOOLEAN NeedsEoi;
} MARCO_UMDF_RADIO_VECTOR;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_UMDF_RADIO_VECTOR, MarcoUmdfRadioVectorContext)

static EVT_WDF_INTERRUPT_ISR MarcoUmdfRadioIsr;
static EVT_WDF_INTERRUPT_ENABLE MarcoUmdfRadioInterruptEnable;
static EVT_WDF_INTERRUPT_DISABLE MarcoUmdfRadioInterruptDisable;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfRadioSyncArm;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfRadioSyncDisarm;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfRadioSyncRearm;
static EVT_WDF_INTERRUPT_SYNCHRONIZE MarcoUmdfRadioSyncHarvest;
static EVT_WDF_DEVICE_FILE_CREATE MarcoUmdfRadioFileCreate;
static EVT_WDF_FILE_CLEANUP MarcoUmdfRadioFileCleanup;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL MarcoUmdfRadioDeviceControl;
static EVT_WDF_REQUEST_IMPERSONATE MarcoUmdfRadioImpersonateStart;

static PULONG RadioVectorCauseReg(MARCO_UMDF_RADIO_VECTOR *v)
{
    return (PULONG)(v->State->Bar +
        (v->Index == MarcoIrqFlowVector ? MarcoUmdfCsrFlowCauses : MarcoUmdfCsrHwCauses));
}

static PULONG RadioVectorMaskReg(MARCO_UMDF_RADIO_VECTOR *v)
{
    return (PULONG)(v->State->Bar +
        (v->Index == MarcoIrqFlowVector ? MarcoUmdfCsrFlowMask : MarcoUmdfCsrHwMask));
}

static void RadioVectorEoi(MARCO_UMDF_RADIO_VECTOR *v)
{
    WDF_WRITE_REGISTER_ULONG(v->State->Device,
        (PULONG)(v->State->Bar + MarcoUmdfCsrVectorAutoMask), 1u << v->Index);
}

static void RadioVectorMaskAll(MARCO_UMDF_RADIO_VECTOR *v)
{
    if (v->Armed && v->State->Bar) {
        WDF_WRITE_REGISTER_ULONG(v->State->Device, RadioVectorMaskReg(v), UINT32_MAX);
        (void)WDF_READ_REGISTER_ULONG(v->State->Device, RadioVectorMaskReg(v));
    }
    v->Armed = FALSE;
    v->NeedsEoi = FALSE;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfRadioInterruptEnable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    UNREFERENCED_PARAMETER(device);
    InterlockedExchange(&MarcoUmdfRadioVectorContext(interrupt)->Connected, 1);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfRadioInterruptDisable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    MARCO_UMDF_RADIO_VECTOR *v = MarcoUmdfRadioVectorContext(interrupt);
    UNREFERENCED_PARAMETER(device);
    RadioVectorMaskAll(v);
    InterlockedExchange(&v->Connected, 0);
    InterlockedExchange(&v->State->Active, 0);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfRadioIsr(WDFINTERRUPT interrupt, ULONG messageId)
{
    MARCO_UMDF_RADIO_VECTOR *v = MarcoUmdfRadioVectorContext(interrupt);
    ULONG cause, events;
    UNREFERENCED_PARAMETER(messageId);
    if (!v->Armed || !v->State->Bar) return FALSE;
    cause = WDF_READ_REGISTER_ULONG(v->State->Device, RadioVectorCauseReg(v));
    events = MarcoIrqDecode(v->Index, cause);
    if (MarcoIrqReadFailed(cause)) {
        v->Armed = FALSE;
    } else {
        if (!events) {
            RadioVectorEoi(v);
            return FALSE;
        }
        WDF_WRITE_REGISTER_ULONG(v->State->Device, RadioVectorCauseReg(v),
            cause & MarcoIrqOwnedMask(v->Index));
        v->NeedsEoi = TRUE;
    }
    InterlockedOr(&v->State->Pending, (LONG)events);
    if (v->State->WakeEvent) (void)SetEvent(v->State->WakeEvent);
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfRadioSyncArm(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_RADIO_VECTOR *v = MarcoUmdfRadioVectorContext(interrupt);
    const ULONG owned = MarcoIrqOwnedMask(v->Index);
    PUCHAR bar = v->State->Bar;
    WDFDEVICE dev = v->State->Device;
    ULONG pending, maskAfter;
    UNREFERENCED_PARAMETER(context);
    if (!InterlockedCompareExchange(&v->Connected, 0, 0) || !bar || v->Armed) return FALSE;
    pending = WDF_READ_REGISTER_ULONG(dev, RadioVectorCauseReg(v));
    if (MarcoIrqReadFailed(pending)) return FALSE;
    WDF_WRITE_REGISTER_ULONG(dev, RadioVectorMaskReg(v), UINT32_MAX);
    WDF_WRITE_REGISTER_ULONG(dev, RadioVectorCauseReg(v), pending & owned);
    if (v->Index == MarcoIrqFlowVector) {
        WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrQueueRoutes, 0x80u);
        WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrOtherRoutes + 5u, 0x80u);
    } else {
        static const ULONG bits[] = { 0, 3, 6, 7, 25, 29 };
        ULONG n;
        for (n = 0; n < ARRAYSIZE(bits); ++n)
            WDF_WRITE_REGISTER_UCHAR(dev, bar + MarcoUmdfCsrOtherRoutes + 16u + bits[n], 0x81u);
    }
    RadioVectorEoi(v);
    v->NeedsEoi = FALSE;
    v->Armed = TRUE;
    WDF_WRITE_REGISTER_ULONG(dev, RadioVectorMaskReg(v), ~owned);
    maskAfter = WDF_READ_REGISTER_ULONG(dev, RadioVectorMaskReg(v));
    if (maskAfter & owned) {
        RadioVectorMaskAll(v);
        return FALSE;
    }
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfRadioSyncDisarm(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    UNREFERENCED_PARAMETER(context);
    RadioVectorMaskAll(MarcoUmdfRadioVectorContext(interrupt));
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfRadioSyncRearm(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_RADIO_VECTOR *v = MarcoUmdfRadioVectorContext(interrupt);
    UNREFERENCED_PARAMETER(context);
    if (v->Armed && v->NeedsEoi && v->State->Bar) {
        v->NeedsEoi = FALSE;
        RadioVectorEoi(v);
    }
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN MarcoUmdfRadioSyncHarvest(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_UMDF_RADIO_VECTOR *v = MarcoUmdfRadioVectorContext(interrupt);
    ULONG cause, events;
    UNREFERENCED_PARAMETER(context);
    if (!v->Armed || !v->State->Bar) return FALSE;
    cause = WDF_READ_REGISTER_ULONG(v->State->Device, RadioVectorCauseReg(v));
    if (MarcoIrqReadFailed(cause)) {
        v->Armed = FALSE;
        InterlockedOr(&v->State->Pending, MarcoIrqError);
        return TRUE;
    }
    events = MarcoIrqDecode(v->Index, cause);
    if (!events) return FALSE;
    WDF_WRITE_REGISTER_ULONG(v->State->Device, RadioVectorCauseReg(v),
        cause & MarcoIrqOwnedMask(v->Index));
    RadioVectorEoi(v);
    InterlockedOr(&v->State->Pending, (LONG)events);
    return TRUE;
}

static void MarcoUmdfReleaseRadioIrqs(MARCO_UMDF_ALIVE_IRQ_STATE *irq)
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

static NTSTATUS MarcoUmdfPrepareRadioIrqs(WDFDEVICE device, WDFCMRESLIST raw,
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
        MarcoUmdfReleaseRadioIrqs(irq);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    for (i = 0; i < count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t || r->Type != t->Type) {
            MarcoUmdfReleaseRadioIrqs(irq);
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        }
        if (r->Type != CmResourceTypeInterrupt) continue;
        if ((r->Flags & required) != required || (t->Flags & required) != required ||
            r->u.MessageInterrupt.Raw.MessageCount != 1 ||
            r->ShareDisposition != CmResourceShareDeviceExclusive ||
            t->ShareDisposition != CmResourceShareDeviceExclusive ||
            found >= MarcoIrqVectorCount) {
            return STATUS_SUCCESS;
        }
        indices[found++] = i;
    }
    if (found != MarcoIrqVectorCount) return STATUS_SUCCESS;

    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDF_INTERRUPT_CONFIG cfg;
        WDF_OBJECT_ATTRIBUTES attrs;
        MARCO_UMDF_RADIO_VECTOR *vec;
        NTSTATUS status;
        WDF_INTERRUPT_CONFIG_INIT(&cfg, MarcoUmdfRadioIsr, NULL);
        cfg.AutomaticSerialization = FALSE;
        cfg.InterruptRaw = WdfCmResourceListGetDescriptor(raw, indices[i]);
        cfg.InterruptTranslated = WdfCmResourceListGetDescriptor(translated, indices[i]);
        cfg.EvtInterruptEnable = MarcoUmdfRadioInterruptEnable;
        cfg.EvtInterruptDisable = MarcoUmdfRadioInterruptDisable;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, MARCO_UMDF_RADIO_VECTOR);
        status = WdfInterruptCreate(device, &cfg, &attrs, &irq->Vectors[i]);
        if (!NT_SUCCESS(status)) {
            MarcoUmdfReleaseRadioIrqs(irq);
            return status;
        }
        vec = MarcoUmdfRadioVectorContext(irq->Vectors[i]);
        vec->State = irq;
        vec->Index = i;
        ++irq->Count;
    }
    return STATUS_SUCCESS;
}

static int MarcoUmdfRadioIrqsReady(const MARCO_UMDF_ALIVE_IRQ_STATE *irq)
{
    ULONG i;
    if (irq->Count != MarcoIrqVectorCount || !irq->WakeEvent) return 0;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDFINTERRUPT handle = irq->Vectors[i];
        WDF_INTERRUPT_INFO info;
        if (!handle || !InterlockedCompareExchange(&MarcoUmdfRadioVectorContext(handle)->Connected, 0, 0))
            return 0;
        WDF_INTERRUPT_INFO_INIT(&info);
        WdfInterruptGetInfo(handle, &info);
        if (!info.MessageSignaled || info.MessageNumber != i ||
            info.ShareDisposition != CmResourceShareDeviceExclusive) return 0;
    }
    return 1;
}

static void MarcoWdfLeaseLockAcquire(void *ctx)
{
    AcquireSRWLockExclusive((PSRWLOCK)ctx);
}

static void MarcoWdfLeaseLockRelease(void *ctx)
{
    ReleaseSRWLockExclusive((PSRWLOCK)ctx);
}

/* Pure Win32 callbacks for MarcoCollectPlatformSnapshot inside EvtRequestImpersonate
 * (strictly zero Wdf* calls under impersonation). */
typedef struct {
    int32_t AcpiNodeStatus;
    int FoundDsdtLeaf;
    uint16_t WindowsGeoHint;
    int HasWindowsGeoHint;
    MarcoUmdfPlatformSnapshot *Platform;
    UCHAR *Scratch;
    size_t ScratchCap;
} MARCO_WDF_PLATFORM_CTX;

static MarcoUefiVarResult MarcoWdfReadUefiVar(void *rawCtx, const char *varName,
    uint8_t *buf, size_t cap, size_t *outLen, int32_t *outError)
{
    static const WCHAR vendorGuid[] = L"{92daaf2f-c02b-455b-b2ec-f5a3594f4aea}";
    WCHAR wideName[64] = { 0 };
    size_t i;
    DWORD len, err;
    UNREFERENCED_PARAMETER(rawCtx);
    *outLen = 0;
    *outError = 0;
    if (!varName || !buf || cap > MAXDWORD) return MarcoUefiVarError;
    for (i = 0; i < ARRAYSIZE(wideName) - 1u && varName[i] != '\0'; ++i)
        wideName[i] = (WCHAR)(unsigned char)varName[i];
    if (varName[i] != '\0') return MarcoUefiVarError;

    SetLastError(ERROR_SUCCESS);
    len = GetFirmwareEnvironmentVariableW(wideName, vendorGuid, buf, (DWORD)cap);
    if (len > 0u) {
        *outLen = (size_t)len;
        return MarcoUefiVarPresent;
    }
    err = GetLastError();
    if (err == ERROR_ENVVAR_NOT_FOUND) return MarcoUefiVarAbsent;
    if (err == ERROR_INSUFFICIENT_BUFFER) return MarcoUefiVarBufferTooSmall;
    *outError = (int32_t)NTSTATUS_FROM_WIN32(err);
    return MarcoUefiVarError;
}

static int MarcoWdfReadWindowsGeo(void *rawCtx, uint16_t *outGeoHint)
{
    const MARCO_WDF_PLATFORM_CTX *ctx = (const MARCO_WDF_PLATFORM_CTX *)rawCtx;
    if (!ctx || !ctx->HasWindowsGeoHint) return 0;
    *outGeoHint = ctx->WindowsGeoHint;
    return 1;
}

static int32_t MarcoWdfVerifyDeviceAcpiNode(void *rawCtx, int *outFoundDsdtLeaf)
{
    const MARCO_WDF_PLATFORM_CTX *ctx = (const MARCO_WDF_PLATFORM_CTX *)rawCtx;
    *outFoundDsdtLeaf = ctx ? ctx->FoundDsdtLeaf : 0;
    return ctx ? ctx->AcpiNodeStatus : MARCO_STATUS_INVALID_PARAMETER;
}

static MarcoAcpiEvalResult MarcoWdfEvalDeviceAcpiMethod(void *rawCtx, const char *method,
    uint8_t *buf, size_t cap, size_t *outLen)
{
    UNREFERENCED_PARAMETER(rawCtx);
    UNREFERENCED_PARAMETER(method);
    UNREFERENCED_PARAMETER(buf);
    UNREFERENCED_PARAMETER(cap);
    *outLen = 0;
    /* Production UMDF 2 PCI backend does not issue downward IOCTL_ACPI_EVAL_METHOD
     * to pci.sys PDOs until a reviewed, stack-verified path is approved. Return
     * UnreadableInUmdf so MarcoCollectPlatformSnapshot records MarcoPlatSarUnknown
     * (zero-TX passive receive-only mode) rather than false 'clear'. */
    return MarcoAcpiEvalUnreadableInUmdf;
}

static MarcoAcpiEvalResult MarcoWdfEvalDeviceAcpiDsm(void *rawCtx, uint32_t rev, uint32_t func,
    uint8_t *buf, size_t cap, size_t *outLen)
{
    UNREFERENCED_PARAMETER(rawCtx);
    UNREFERENCED_PARAMETER(rev);
    UNREFERENCED_PARAMETER(func);
    UNREFERENCED_PARAMETER(buf);
    UNREFERENCED_PARAMETER(cap);
    *outLen = 0;
    return MarcoAcpiEvalUnreadableInUmdf;
}

static const MarcoUmdfPlatformProviderOps MarcoWdfPlatformProviderOps = {
    MarcoWdfReadUefiVar,
    MarcoWdfReadWindowsGeo,
    MarcoWdfVerifyDeviceAcpiNode,
    MarcoWdfEvalDeviceAcpiMethod,
    MarcoWdfEvalDeviceAcpiDsm
};

typedef struct {
    WDFREQUEST Request;
} MARCO_RADIO_AWE_HOST;

typedef struct {
    MARCO_RADIO_AWE_HOST *Host;
    ULONG_PTR RequestedPages;
    PULONG_PTR Pfns;
    NTSTATUS FailureStatus;
    BOOLEAN Succeeded;
} MARCO_RADIO_IMPERSONATE_CTX;

static EVT_WDF_REQUEST_IMPERSONATE MarcoUmdfRadioImpersonatePlatform;

_Use_decl_annotations_
static VOID MarcoUmdfRadioImpersonatePlatform(WDFREQUEST request, PVOID rawContext)
{
    MARCO_WDF_PLATFORM_CTX *ctx = (MARCO_WDF_PLATFORM_CTX *)rawContext;
    HANDLE token = NULL;
    UNREFERENCED_PARAMETER(request);

    if (OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, FALSE, &token)) {
        TOKEN_PRIVILEGES tp;
        ZeroMemory(&tp, sizeof(tp));
        if (LookupPrivilegeValueW(NULL, SE_SYSTEM_ENVIRONMENT_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1u;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            (void)AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
        CloseHandle(token);
    }
    if (ctx && ctx->Platform) {
        MarcoCollectPlatformSnapshot(ctx, &MarcoWdfPlatformProviderOps,
            ctx->Scratch, ctx->ScratchCap, ctx->Platform);
    }
}

/* Strictly pure Win32 inside EvtRequestImpersonate: zero Wdf* calls. */
_Use_decl_annotations_
static VOID MarcoUmdfRadioImpersonateStart(WDFREQUEST request, PVOID rawContext)
{
    MARCO_RADIO_IMPERSONATE_CTX *ctx = (MARCO_RADIO_IMPERSONATE_CTX *)rawContext;
    HANDLE token = NULL;
    DWORD allocErr;
    UNREFERENCED_PARAMETER(request);

    ctx->Succeeded = FALSE;
    ctx->FailureStatus = STATUS_PRIVILEGE_NOT_HELD;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, FALSE, &token)) {
        TOKEN_PRIVILEGES tp;
        ZeroMemory(&tp, sizeof(tp));
        if (LookupPrivilegeValueW(NULL, SE_LOCK_MEMORY_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1u;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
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

static int MarcoRadioEnableLockPrivilege(void *opaque)
{
    return opaque != NULL ? 1 : 0;
}

static int MarcoRadioAllocatePfns(void *opaque, size_t *count, uintptr_t *pfns, int32_t *failureStatus)
{
    const DWORDLONG osReserveBytes = 512ULL * 1024ULL * 1024ULL;
    MARCO_RADIO_AWE_HOST *host = (MARCO_RADIO_AWE_HOST *)opaque;
    MEMORYSTATUSEX memStatus;
    MARCO_RADIO_IMPERSONATE_CTX ctx;
    size_t allowedPages;
    NTSTATUS status;
    if (!host || !host->Request || !count || !*count || !pfns) {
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
    ctx.Host = host;
    ctx.RequestedPages = (ULONG_PTR)*count;
    ctx.Pfns = (PULONG_PTR)pfns;
    ctx.FailureStatus = STATUS_ACCESS_DENIED;
    ctx.Succeeded = FALSE;
    status = WdfRequestImpersonate(host->Request, SecurityImpersonation,
        MarcoUmdfRadioImpersonateStart, &ctx);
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

static size_t MarcoRadioFreePfns(void *opaque, size_t count, uintptr_t *pfns)
{
    ULONG_PTR pages = (ULONG_PTR)count;
    UNREFERENCED_PARAMETER(opaque);
    if (!count || !pfns) return 0u;
    if (FreeUserPhysicalPages(GetCurrentProcess(), &pages, (PULONG_PTR)pfns)) {
        return pages <= (ULONG_PTR)count ? (size_t)pages : count;
    }
    return pages < (ULONG_PTR)count ? (size_t)pages : 0u;
}

static void *MarcoRadioReserveWindow(void *opaque, size_t bytes)
{
    UNREFERENCED_PARAMETER(opaque);
    return VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
}

static void MarcoRadioReleaseWindow(void *opaque, void *window)
{
    UNREFERENCED_PARAMETER(opaque);
    if (window) (void)VirtualFree(window, 0, MEM_RELEASE);
}

static int MarcoRadioMapWindow(void *opaque, void *window, size_t count, const uintptr_t *pfns)
{
    UNREFERENCED_PARAMETER(opaque);
    return MapUserPhysicalPages(window, (ULONG_PTR)count, (PULONG_PTR)pfns) ? 1 : 0;
}

static const MarcoAweHostOps MarcoRadioAweOps = {
    MarcoRadioEnableLockPrivilege,
    MarcoRadioAllocatePfns,
    MarcoRadioFreePfns,
    MarcoRadioReserveWindow,
    MarcoRadioReleaseWindow,
    MarcoRadioMapWindow
};

/* UMDF 2 PCI platform verification without downward driver-created PDO IRPs
 * (pci.sys 'PciP' PDOs reject IRP_MJ_CREATE with 0xC0000010, and WUDFHost.exe
 * CWudfDeviceStack::Forward asserts pHostFileObj != NULL on driver-created IRPs).
 * Stage the device's ACPI namespace slot (DEVPKEY_Device_BiosDeviceName + DSDT leaf)
 * and diagnostic Windows Geo hint, then evaluate through MarcoCollectPlatformSnapshot. */
static const DEVPROPKEY MarcoBiosDeviceNamePropertyKey = {
    { 0x540b947e, 0x8b40, 0x45bc, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } }, 10
};

static BOOLEAN MarcoFindAcpiLeafInDsdtKey(HKEY key, ULONG depth, const UCHAR leaf[4])
{
    DWORD cb = 0, type = 0, idx;
    WCHAR subName[128];
    if (depth > 5u) return FALSE;
    if (RegQueryValueExW(key, L"00000000", NULL, &type, NULL, &cb) == ERROR_SUCCESS &&
        type == REG_BINARY && cb >= 36u && cb <= (4u * 1024u * 1024u)) {
        UCHAR *aml = (UCHAR *)HeapAlloc(GetProcessHeap(), 0, cb);
        BOOLEAN matched = FALSE;
        if (!aml) return FALSE;
        if (RegQueryValueExW(key, L"00000000", NULL, &type, aml, &cb) == ERROR_SUCCESS &&
            cb >= 36u && memcmp(aml, "DSDT", 4) == 0) {
            DWORD off;
            for (off = 36u; off + 4u <= cb; ++off) {
                if (aml[off] == leaf[0] && aml[off + 1] == leaf[1] &&
                    aml[off + 2] == leaf[2] && aml[off + 3] == leaf[3]) {
                    matched = TRUE;
                    break;
                }
            }
        }
        HeapFree(GetProcessHeap(), 0, aml);
        if (matched) return TRUE;
    }
    for (idx = 0; ; ++idx) {
        DWORD nameCch = ARRAYSIZE(subName);
        HKEY child = NULL;
        if (RegEnumKeyExW(key, idx, subName, &nameCch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        if (RegOpenKeyExW(key, subName, 0, KEY_READ, &child) == ERROR_SUCCESS) {
            BOOLEAN hit = MarcoFindAcpiLeafInDsdtKey(child, depth + 1u, leaf);
            RegCloseKey(child);
            if (hit) return TRUE;
        }
    }
    return FALSE;
}

static void MarcoStageWdfPlatformInputs(WDFDEVICE device, MARCO_WDF_PLATFORM_CTX *outCtx)
{
    WDF_DEVICE_PROPERTY_DATA prop;
    WCHAR biosName[256] = { 0 };
    WCHAR geoName[16] = { 0 };
    DWORD geoBytes = sizeof(geoName);
    ULONG bytes = 0, chars, dotPos = 0, i;
    DEVPROPTYPE type = DEVPROP_TYPE_EMPTY;
    UCHAR leaf[4] = { '_', '_', '_', '_' };
    HKEY dsdtRoot = NULL;
    NTSTATUS status;

    ZeroMemory(outCtx, sizeof(*outCtx));
    if (RegGetValueW(HKEY_USERS, L".DEFAULT\\Control Panel\\International\\Geo",
            L"Name", RRF_RT_REG_SZ, NULL, geoName, &geoBytes) == ERROR_SUCCESS &&
        geoName[0] >= 0x20u && geoName[0] <= 0x7eu &&
        geoName[1] >= 0x20u && geoName[1] <= 0x7eu && geoName[2] == L'\0') {
        UCHAR c0 = (UCHAR)geoName[0];
        UCHAR c1 = (UCHAR)geoName[1];
        if (c0 >= 'a' && c0 <= 'z') c0 = (UCHAR)(c0 - ('a' - 'A'));
        if (c1 >= 'a' && c1 <= 'z') c1 = (UCHAR)(c1 - ('a' - 'A'));
        outCtx->WindowsGeoHint = (uint16_t)(((uint16_t)c0 << 8) | c1);
        outCtx->HasWindowsGeoHint = 1;
    }

    WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &MarcoBiosDeviceNamePropertyKey);
    status = WdfDeviceQueryPropertyEx(device, &prop, sizeof(biosName), biosName, &bytes, &type);
    if (!NT_SUCCESS(status)) {
        outCtx->AcpiNodeStatus = (int32_t)status;
        return;
    }
    if (type != DEVPROP_TYPE_STRING || bytes < 12u || bytes > sizeof(biosName) ||
        (bytes % sizeof(WCHAR)) != 0u) {
        outCtx->AcpiNodeStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        return;
    }
    chars = (bytes / sizeof(WCHAR)) - 1u;
    if (biosName[chars] != L'\0' || chars < 6u ||
        CompareStringOrdinal(biosName, 5, L"\\_SB.", 5, TRUE) != CSTR_EQUAL) {
        outCtx->AcpiNodeStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        return;
    }
    for (i = 0; i < chars; ++i) {
        if (biosName[i] == L'.') dotPos = i + 1u;
    }
    if (dotPos == 0u || chars <= dotPos || (chars - dotPos) > 4u) {
        outCtx->AcpiNodeStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        return;
    }
    for (i = 0; i < (chars - dotPos); ++i) {
        WCHAR wc = biosName[dotPos + i];
        if (wc < 0x20u || wc > 0x7eu) {
            outCtx->AcpiNodeStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
            return;
        }
        leaf[i] = (UCHAR)wc;
    }

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI\\DSDT", 0, KEY_READ, &dsdtRoot) != ERROR_SUCCESS) {
        outCtx->AcpiNodeStatus = MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
        return;
    }
    outCtx->FoundDsdtLeaf = MarcoFindAcpiLeafInDsdtKey(dsdtRoot, 0u, leaf) ? 1 : 0;
    RegCloseKey(dsdtRoot);
    outCtx->AcpiNodeStatus = outCtx->FoundDsdtLeaf ? 0 : MARCO_STATUS_DEVICE_CONFIGURATION_ERROR;
}

typedef struct {
    WDFDEVICE Device;
    IDENTITY_CONTEXT *Context;
    BOOLEAN Inaccessible;
} MARCO_UMDF_RADIO_IO;

static int RadioIoPresent(void *opaque)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    return !io->Inaccessible && !InterlockedCompareExchange(&io->Context->Removed, 0, 0) &&
        io->Context->RegisterBase != NULL;
}

static uint32_t RadioIoRead32(void *opaque, uint32_t offset)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    uint32_t v;
    if (!RadioIoPresent(io) || offset + sizeof(ULONG) > MarcoUmdfBootWindowBytes) return UINT32_MAX;
    v = WDF_READ_REGISTER_ULONG(io->Device, (PULONG)((PUCHAR)io->Context->RegisterBase + offset));
    if (MarcoUmdfCsrBad(v)) {
        io->Inaccessible = TRUE;
        return UINT32_MAX;
    }
    return v;
}

static int RadioIoWrite32(void *opaque, uint32_t offset, uint32_t value)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    if (!RadioIoPresent(io) || offset + sizeof(ULONG) > MarcoUmdfBootWindowBytes) return 0;
    WDF_WRITE_REGISTER_ULONG(io->Device, (PULONG)((PUCHAR)io->Context->RegisterBase + offset), value);
    return 1;
}

static int RadioIoWrite8(void *opaque, uint32_t offset, uint8_t value)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    if (!RadioIoPresent(io) || offset >= MarcoUmdfBootWindowBytes) return 0;
    WDF_WRITE_REGISTER_UCHAR(io->Device, (PUCHAR)io->Context->RegisterBase + offset, value);
    return 1;
}

static uint64_t RadioIoNowUs(void *opaque)
{
    ULONGLONG ticks100ns = 0;
    UNREFERENCED_PARAMETER(opaque);
    if (!QueryUnbiasedInterruptTime(&ticks100ns)) return UINT64_MAX;
    return ticks100ns / 10u;
}

static ULONGLONG MarcoRadioNow100nsAligned(void)
{
    ULONGLONG ticks100ns = 0;
    if (!QueryUnbiasedInterruptTime(&ticks100ns)) return UINT64_MAX;
    return (ticks100ns / 10ULL) * 10ULL;
}

static void RadioIoSleepUs(void *opaque, uint32_t us)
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

static void RadioIoBarrier(void *opaque)
{
    UNREFERENCED_PARAMETER(opaque);
    MemoryBarrier();
}

static int RadioIoArmIrqs(void *opaque)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Radio.Irq;
    ULONG i;
    if (!MarcoUmdfRadioIrqsReady(irq) || !io->Context->RegisterBase) return 0;
    irq->Bar = (PUCHAR)io->Context->RegisterBase;
    if (InterlockedCompareExchange(&irq->Active, 1, 0) != 0) return 0;
    (void)ResetEvent(irq->WakeEvent);
    InterlockedExchange(&irq->Pending, 0);
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (!WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfRadioSyncArm, NULL)) {
            ULONG j;
            for (j = 0; j < MarcoIrqVectorCount; ++j)
                if (irq->Vectors[j]) (void)WdfInterruptSynchronize(irq->Vectors[j], MarcoUmdfRadioSyncDisarm, NULL);
            InterlockedExchange(&irq->Active, 0);
            return 0;
        }
    }
    return 1;
}

static void RadioIoDisarmIrqs(void *opaque)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Radio.Irq;
    ULONG i;
    for (i = 0; i < MarcoIrqVectorCount; ++i)
        if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfRadioSyncDisarm, NULL);
    InterlockedExchange(&irq->Active, 0);
}

static void RadioIoRearmIrqs(void *opaque)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Radio.Irq;
    ULONG i;
    for (i = 0; i < MarcoIrqVectorCount; ++i)
        if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfRadioSyncRearm, NULL);
}

static uint32_t RadioIoWaitIrqs(void *opaque, uint32_t maxWaitUs)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    MARCO_UMDF_ALIVE_IRQ_STATE *irq = &io->Context->Radio.Irq;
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
        for (i = 0; i < MarcoIrqVectorCount; ++i)
            if (irq->Vectors[i]) (void)WdfInterruptSynchronize(irq->Vectors[i], MarcoUmdfRadioSyncHarvest, NULL);
        events = (uint32_t)InterlockedExchange(&irq->Pending, 0);
    }
    return events;
}

static uint32_t RadioIoPeekPendingIrqs(void *opaque)
{
    MARCO_UMDF_RADIO_IO *io = (MARCO_UMDF_RADIO_IO *)opaque;
    return (uint32_t)InterlockedCompareExchange(&io->Context->Radio.Irq.Pending, 0, 0);
}

static const MarcoUmdfBootIoOps MarcoRadioIoOps = {
    RadioIoPresent, RadioIoRead32, RadioIoWrite32, RadioIoWrite8,
    RadioIoNowUs, RadioIoSleepUs, RadioIoBarrier,
    RadioIoArmIrqs, RadioIoDisarmIrqs, RadioIoRearmIrqs, RadioIoWaitIrqs
};

static int MarcoIsRadioRemappingActive(WDFDEVICE device)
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
    return policy >= 2u ? 1 : 0;
}

static void MarcoSnapshotRadioSampleLocked(IDENTITY_CONTEXT *context, UMDF_RADIO_SAMPLE *out)
{
    MARCO_UMDF_RADIO_CONTEXT *radio = &context->Radio;
    MarcoUmdfRadioEngine *eng = &radio->Engine;
    *out = radio->LastSample;
    GetSystemTimePreciseAsFileTime(&out->Before.Identity.ObservedUtc);
    out->Before.Identity.Magic[0] = 'M';
    out->Before.Identity.Magic[1] = 'D';
    out->Before.Identity.Magic[2] = 'U';
    out->Before.Identity.Magic[3] = (UCHAR)MarcoUmdfRadioRecordMagic3;
    out->Before.Identity.Version = (ULONG)MarcoUmdfRadioRecordVersion;
    out->Init = eng->init;
    out->UefiPlatformStatus = radio->Platform.uefiPlatformStatus;
    out->AcpiPlatformStatus = radio->Platform.acpiPlatformStatus;
    out->AcpiPresentMask = radio->Platform.acpiPresentMask;
    out->AcpiOverrideMask = radio->Platform.acpiOverrideMask;
    out->DsmFunctionMask = radio->Platform.dsmFunctionMask;
    out->MappedAwePages = (ULONG)eng->stage.mappedPages;
    CopyMemory(out->LocalMac, eng->filter.local, 6);
    CopyMemory(out->PeerMac, eng->multiPeerMode ? eng->primaryPeerMac : eng->filter.peer, 6);
    out->ReservedPad[0] = eng->faultWords[0];
    out->ReservedPad[1] = eng->faultWords[1];
    out->Runtime = eng->runtime;
    out->Diag = eng->diag;
    {
        size_t stageUnreleased = eng->stage.unreleasedPages;
        uint32_t diagUnreleased;
        if (eng->stage.retainedCount > stageUnreleased)
            stageUnreleased = eng->stage.retainedCount;
        diagUnreleased = stageUnreleased > UINT32_MAX ?
            UINT32_MAX : (uint32_t)stageUnreleased;
        if (diagUnreleased > out->Diag.unreleasedAwePages)
            out->Diag.unreleasedAwePages = diagUnreleased;
        if (out->Diag.stopCleanupStatus == 0 &&
            (out->Diag.unreleasedAwePages != 0 || eng->stage.releaseFailed)) {
            out->Diag.stopCleanupStatus = MARCO_STATUS_MEMORY_NOT_ALLOCATED;
        }
    }
}

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

static DWORD WINAPI MarcoUmdfRadioWorkerProc(LPVOID param)
{
    WDFDEVICE device = (WDFDEVICE)param;
    IDENTITY_CONTEXT *context = IdentityContext(device);
    MARCO_UMDF_RADIO_CONTEXT *radio = &context->Radio;
    ULONGLONG lastPublishTicks = 0;
    ULONG lastPhase = UINT32_MAX;
    HANDLE hiResTimer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    HANDLE waitHandles[2];
    if (hiResTimer == NULL) {
        hiResTimer = CreateWaitableTimerExW(NULL, NULL, 0, TIMER_ALL_ACCESS);
    }
    waitHandles[0] = radio->Irq.WakeEvent;
    waitHandles[1] = hiResTimer;

    for (;;) {
        MARCO_UMDF_RADIO_IO io = { device, context, FALSE };
        uint32_t events, waitMs = 10u;
        int32_t status;
        BOOLEAN shouldPublish = FALSE;
        UMDF_RADIO_SAMPLE snapshot;

        if (InterlockedCompareExchange(&radio->WorkerStop, 0, 0) ||
            InterlockedCompareExchange(&context->Removed, 0, 0))
            break;

        AcquireSRWLockExclusive(&context->AccessLock);
        if (!radio->D0Active || InterlockedCompareExchange(&radio->WorkerStop, 0, 0) ||
            InterlockedCompareExchange(&context->Removed, 0, 0) ||
            !radio->Engine.dmaExposed) {
            ReleaseSRWLockExclusive(&context->AccessLock);
            break;
        }
        events = (uint32_t)InterlockedExchange(&radio->Irq.Pending, 0);
        if (!events && (radio->Engine.commandDeadline100ns || radio->Engine.discoveryTx.pendingTx ||
                        radio->Lease.port.tx.count != 0u)) {
            ULONG i;
            for (i = 0; i < MarcoIrqVectorCount; ++i)
                if (radio->Irq.Vectors[i])
                    (void)WdfInterruptSynchronize(radio->Irq.Vectors[i], MarcoUmdfRadioSyncHarvest, NULL);
            events = (uint32_t)InterlockedExchange(&radio->Irq.Pending, 0);
        }
        status = MarcoUmdfServiceRadio(&io, &MarcoRadioIoOps, &radio->Engine, events);
        if (status != 0) {
            int32_t stopStatus;
            MarcoUmdfRadioFault(&radio->Engine, status);
            stopStatus = MarcoUmdfStopRadioEngine(&io, &MarcoRadioIoOps, &radio->Engine);
            if (stopStatus != 0 && radio->Engine.stage.pinnedForDmaSafety) {
                radio->LastSample.Stage = MarcoUmdfAliveStopUnconfirmed;
                radio->LastSample.BootStatus = (NTSTATUS)stopStatus;
            }
            MarcoSnapshotRadioSampleLocked(context, &snapshot);
            radio->LastSample = snapshot;
            ReleaseSRWLockExclusive(&context->AccessLock);
            if (!InterlockedCompareExchange(&context->Removed, 0, 0)) {
                WDF_DEVICE_PROPERTY_DATA prop;
                WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &IdentityProperty);
                (void)WdfDeviceAssignProperty(device, &prop, DEVPROP_TYPE_BINARY,
                    sizeof(snapshot), &snapshot);
            }
            break;
        }
        waitMs = MarcoUmdfComputeNextWaitMs(&io, &MarcoRadioIoOps, &radio->Engine);
        {
            ULONGLONG nowTicks = 0;
            (void)QueryUnbiasedInterruptTime(&nowTicks);
            if (radio->Engine.runtime.phase != lastPhase ||
                nowTicks - lastPublishTicks >= 10000000ULL) {
                lastPhase = radio->Engine.runtime.phase;
                lastPublishTicks = nowTicks;
                MarcoSnapshotRadioSampleLocked(context, &snapshot);
                radio->LastSample = snapshot;
                shouldPublish = TRUE;
            }
        }
        ReleaseSRWLockExclusive(&context->AccessLock);

        if (shouldPublish && !InterlockedCompareExchange(&context->Removed, 0, 0)) {
            WDF_DEVICE_PROPERTY_DATA prop;
            WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &IdentityProperty);
            (void)WdfDeviceAssignProperty(device, &prop, DEVPROP_TYPE_BINARY,
                sizeof(snapshot), &snapshot);
        }

        if (InterlockedCompareExchange(&radio->WorkerStop, 0, 0)) break;
        if (InterlockedCompareExchange(&radio->Irq.Pending, 0, 0) != 0) continue;
        if (hiResTimer != NULL && waitMs < 15u) {
            LARGE_INTEGER due;
            due.QuadPart = -(LONGLONG)waitMs * 10000LL;
            if (SetWaitableTimer(hiResTimer, &due, 0, NULL, NULL, FALSE)) {
                (void)WaitForMultipleObjects(2, waitHandles, FALSE, waitMs);
            } else {
                (void)WaitForSingleObject(radio->Irq.WakeEvent, waitMs);
            }
        } else {
            (void)WaitForSingleObject(radio->Irq.WakeEvent, waitMs);
        }
    }

    if (hiResTimer != NULL) CloseHandle(hiResTimer);
    InterlockedExchange(&radio->WorkerActive, 0);
    return 0;
}

static NTSTATUS MarcoStopUmdfRadioSession(WDFDEVICE device, IDENTITY_CONTEXT *context,
    BOOLEAN d0Exiting)
{
    MARCO_UMDF_RADIO_CONTEXT *radio = &context->Radio;
    HANDLE threadToJoin = NULL;
    NTSTATUS stopResult = STATUS_SUCCESS;

    InterlockedExchange(&radio->WorkerStop, 1);
    AcquireSRWLockExclusive(&radio->LeaseLock);
    radio->Lease.cancelling = 1;
    MarcoPortDiscard(&radio->Lease.port);
    MarcoLeaseStop(&radio->Lease.state);
    ReleaseSRWLockExclusive(&radio->LeaseLock);
    if (radio->Irq.WakeEvent) (void)SetEvent(radio->Irq.WakeEvent);

    AcquireSRWLockExclusive(&context->AccessLock);
    if (d0Exiting) radio->D0Active = FALSE;
    radio->Engine.cancelRequested = 1;
    threadToJoin = radio->WorkerThread;
    radio->WorkerThread = NULL;
    ReleaseSRWLockExclusive(&context->AccessLock);

    if (threadToJoin) {
        (void)WaitForSingleObject(threadToJoin, INFINITE);
        CloseHandle(threadToJoin);
    }

    AcquireSRWLockExclusive(&context->AccessLock);
    {
        MARCO_UMDF_RADIO_IO io = { device, context, FALSE };
        int32_t stopStatus = MarcoUmdfStopRadioEngine(&io, &MarcoRadioIoOps, &radio->Engine);
        if (stopStatus != 0) {
            if (radio->Engine.stage.pinnedForDmaSafety) {
                radio->LastSample.Stage = MarcoUmdfAliveStopUnconfirmed;
                radio->LastSample.BootStatus = (NTSTATUS)stopStatus;
            }
            stopResult = (NTSTATUS)stopStatus;
        }
        if (!radio->Engine.stage.pinnedForDmaSafety) {
            radio->Engine.runtime.phase = MarcoUmdfRtInactive;
        }
        MarcoSnapshotRadioSampleLocked(context, &radio->LastSample);
    }
    {
        UMDF_RADIO_SAMPLE stoppedSnapshot = radio->LastSample;
        ReleaseSRWLockExclusive(&context->AccessLock);
        if (!d0Exiting && !InterlockedCompareExchange(&context->Removed, 0, 0)) {
            WDF_DEVICE_PROPERTY_DATA prop;
            WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &IdentityProperty);
            (void)WdfDeviceAssignProperty(device, &prop, DEVPROP_TYPE_BINARY,
                sizeof(stoppedSnapshot), &stoppedSnapshot);
        }
    }

    AcquireSRWLockExclusive(&radio->LeaseLock);
    if (!d0Exiting && !InterlockedCompareExchange(&context->Removed, 0, 0))
        radio->Lease.cancelling = 0;
    ReleaseSRWLockExclusive(&radio->LeaseLock);
    InterlockedExchange(&radio->WorkerStop, 0);
    return stopResult;
}

static NTSTATUS MarcoStartUmdfRadioSession(WDFDEVICE device, WDFREQUEST request,
    IDENTITY_CONTEXT *context, UMDF_RADIO_SAMPLE *outSample)
{
    MARCO_UMDF_RADIO_CONTEXT *radio = &context->Radio;
    UCHAR *image = NULL;
    UCHAR *uefiScratch = NULL;
    uintptr_t *batchBuffer = NULL;
    uint64_t *pfnBitmap = NULL;
    MarcoAx101FirmwareLayout layout;
    MarcoUmdfPlatformSnapshot plat;
    MARCO_WDF_PLATFORM_CTX platCtx;
    MARCO_RADIO_AWE_HOST aweHost;
    MARCO_UMDF_RADIO_IO io = { device, context, FALSE };
    MarcoUmdfAliveStage bootStage = MarcoUmdfAliveRemappingActive;
    int remapping, irqsReady;
    NTSTATUS status;

    status = MarcoReadUmdfFirmware(&image);
    if (!NT_SUCCESS(status)) return status;
    if (!MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1, image, MarcoUmdfFirmwareBytes, &layout)) {
        MarcoFreeUmdfFirmware(image);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    uefiScratch = (UCHAR *)HeapAlloc(GetProcessHeap(), 0, 131072u);
    batchBuffer = (uintptr_t *)HeapAlloc(GetProcessHeap(), 0, MarcoAweSteadyBatchPages * sizeof(uintptr_t));
    pfnBitmap = (uint64_t *)HeapAlloc(GetProcessHeap(), 0, MarcoAweBitmapWords * sizeof(uint64_t));
    if (!uefiScratch || !batchBuffer || !pfnBitmap) {
        if (uefiScratch) HeapFree(GetProcessHeap(), 0, uefiScratch);
        if (batchBuffer) HeapFree(GetProcessHeap(), 0, batchBuffer);
        if (pfnBitmap) HeapFree(GetProcessHeap(), 0, pfnBitmap);
        MarcoFreeUmdfFirmware(image);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ZeroMemory(&plat, sizeof(plat));
    remapping = MarcoIsRadioRemappingActive(device);
    if (!remapping) {
        MarcoStageWdfPlatformInputs(device, &platCtx);
        platCtx.Platform = &plat;
        platCtx.Scratch = uefiScratch;
        platCtx.ScratchCap = 131072u;
        status = WdfRequestImpersonate(request, SecurityImpersonation,
            MarcoUmdfRadioImpersonatePlatform, &platCtx);
        if (!NT_SUCCESS(status)) {
            HeapFree(GetProcessHeap(), 0, uefiScratch);
            HeapFree(GetProcessHeap(), 0, pfnBitmap);
            HeapFree(GetProcessHeap(), 0, batchBuffer);
            MarcoFreeUmdfFirmware(image);
            return status;
        }
    }

    AcquireSRWLockExclusive(&context->AccessLock);
    if (InterlockedCompareExchange(&context->Removed, 0, 0) || !radio->D0Active || !context->RegisterBase) {
        status = STATUS_DEVICE_NOT_CONNECTED;
    } else if (radio->Engine.stage.pinnedForDmaSafety) {
        status = STATUS_DEVICE_HUNG;
    } else if (radio->WorkerThread || radio->Engine.dmaExposed ||
               InterlockedCompareExchange(&radio->WorkerActive, 0, 0) ||
               radio->Engine.stage.unreleasedPages || radio->Engine.stage.releaseFailed) {
        status = STATUS_DEVICE_BUSY;
    } else {
        ULONGLONG gen = ++radio->GenerationSerial;
        int32_t bootStatus;
        AcquireSRWLockExclusive(&radio->LeaseLock);
        radio->Lease.cancelling = 0;
        ReleaseSRWLockExclusive(&radio->LeaseLock);
        InterlockedExchange(&radio->WorkerStop, 0);

        aweHost.Request = request;
        radio->Engine.lease = &radio->Lease;
        radio->Engine.peekPendingIrqs = RadioIoPeekPendingIrqs;

        irqsReady = MarcoUmdfRadioIrqsReady(&radio->Irq);
        bootStatus = MarcoUmdfBootAndStartRadio(&aweHost, &MarcoRadioAweOps, &io, &MarcoRadioIoOps,
            remapping, irqsReady, &plat, image, MarcoUmdfFirmwareBytes, &layout,
            batchBuffer, MarcoAweSteadyBatchPages, pfnBitmap, MarcoAweBitmapWords,
            gen, &radio->Engine, &bootStage);

        radio->Platform = plat;
        ZeroMemory(&radio->LastSample, sizeof(radio->LastSample));
        radio->LastSample.Before = radio->InitialReadiness;
        GetSystemTimePreciseAsFileTime(&radio->LastSample.Before.Identity.ObservedUtc);
        radio->LastSample.Stage = (ULONG)bootStage;
        radio->LastSample.BootStatus = (NTSTATUS)bootStatus;
        if (radio->Engine.aliveDelivered) {
            radio->LastSample.AliveVersion = layout.aliveNotificationVersion;
            radio->LastSample.AliveStatus = radio->Engine.alive.status;
            radio->LastSample.AliveFlags = radio->Engine.alive.flags;
            radio->LastSample.UmacMajor = radio->Engine.alive.umacMajor;
            radio->LastSample.UmacMinor = radio->Engine.alive.umacMinor;
            radio->LastSample.LmacMajor[0] = radio->Engine.alive.lmacMajor[0];
            radio->LastSample.LmacMajor[1] = radio->Engine.alive.lmacMajor[1];
            radio->LastSample.LmacMinor[0] = radio->Engine.alive.lmacMinor[0];
            radio->LastSample.LmacMinor[1] = radio->Engine.alive.lmacMinor[1];
        }

        if (bootStatus == 0 && radio->Engine.dmaExposed) {
            InterlockedExchange(&radio->WorkerActive, 1);
            radio->WorkerThread = CreateThread(NULL, 0, MarcoUmdfRadioWorkerProc, device, 0, NULL);
            if (!radio->WorkerThread) {
                DWORD err = GetLastError();
                InterlockedExchange(&radio->WorkerActive, 0);
                (void)MarcoUmdfStopRadioEngine(&io, &MarcoRadioIoOps, &radio->Engine);
                radio->LastSample.BootStatus = NTSTATUS_FROM_WIN32(err);
            }
        }
        MarcoSnapshotRadioSampleLocked(context, outSample);
        radio->LastSample = *outSample;
        status = STATUS_SUCCESS;
    }
    ReleaseSRWLockExclusive(&context->AccessLock);

    if (NT_SUCCESS(status) && outSample->Stage == (ULONG)MarcoUmdfAliveSucceeded &&
        outSample->Runtime.phase == MarcoUmdfRtControl) {
        ULONG waitIdx;
        for (waitIdx = 0; waitIdx < 25u; ++waitIdx) {
            ULONG curPhase;
            Sleep(20u);
            AcquireSRWLockShared(&context->AccessLock);
            MarcoSnapshotRadioSampleLocked(context, outSample);
            curPhase = outSample->Runtime.phase;
            ReleaseSRWLockShared(&context->AccessLock);
            if (curPhase != MarcoUmdfRtControl) break;
        }
    }

    HeapFree(GetProcessHeap(), 0, uefiScratch);
    HeapFree(GetProcessHeap(), 0, pfnBitmap);
    HeapFree(GetProcessHeap(), 0, batchBuffer);
    MarcoFreeUmdfFirmware(image);

    if (NT_SUCCESS(status) && !InterlockedCompareExchange(&context->Removed, 0, 0)) {
        WDF_DEVICE_PROPERTY_DATA prop;
        WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &IdentityProperty);
        (void)WdfDeviceAssignProperty(device, &prop, DEVPROP_TYPE_BINARY,
            sizeof(*outSample), outSample);
    }
    return status;
}

_Use_decl_annotations_
static VOID MarcoUmdfRadioFileCreate(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    IDENTITY_CONTEXT *context = IdentityContext(device);
    MARCO_UMDF_RADIO_FILE *fc = MarcoUmdfRadioFileContext(file);
    PCUNICODE_STRING name = WdfFileObjectGetFileName(file);
    NTSTATUS status = STATUS_DEVICE_NOT_READY;

    fc->Epoch = 0;
    fc->IsControl = FALSE;
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) {
        WdfRequestComplete(request, STATUS_DEVICE_NOT_CONNECTED);
        return;
    }
    if (name && name->Length > 0) {
        static const WCHAR controlPath[] = L"\\control";
        if (name->Length == sizeof(controlPath) - sizeof(WCHAR) &&
            CompareStringOrdinal(name->Buffer, name->Length / sizeof(WCHAR),
                controlPath, ARRAYSIZE(controlPath) - 1, TRUE) == CSTR_EQUAL) {
            fc->IsControl = TRUE;
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_OBJECT_NAME_INVALID;
        }
    } else {
        uint64_t epoch = 0;
        if (MarcoUmdfLeaseOpenFile(&context->Radio.Lease, &epoch)) {
            fc->Epoch = epoch;
            status = STATUS_SUCCESS;
        }
    }
    WdfRequestComplete(request, status);
}

_Use_decl_annotations_
static VOID MarcoUmdfRadioFileCleanup(WDFFILEOBJECT file)
{
    WDFDEVICE device = WdfFileObjectGetDevice(file);
    IDENTITY_CONTEXT *context = IdentityContext(device);
    MARCO_UMDF_RADIO_FILE *fc = MarcoUmdfRadioFileContext(file);
    if (!fc->IsControl) {
        MarcoUmdfLeaseCloseFile(&context->Radio.Lease, (uintptr_t)file);
        fc->Epoch = 0;
    }
}

_Use_decl_annotations_
static VOID MarcoUmdfRadioDeviceControl(WDFQUEUE queue, WDFREQUEST request,
    size_t outputBufferLength, size_t inputBufferLength, ULONG ioControlCode)
{
    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    IDENTITY_CONTEXT *context = IdentityContext(device);
    WDFFILEOBJECT file = WdfRequestGetFileObject(request);
    MARCO_UMDF_RADIO_FILE *fc = file ? MarcoUmdfRadioFileContext(file) : NULL;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T used = 0;

    if (!fc) {
        WdfRequestComplete(request, STATUS_INVALID_HANDLE);
        return;
    }

    if (fc->IsControl) {
        PVOID outBuf = NULL;
        size_t outCap = 0;
        UMDF_RADIO_SAMPLE sample;
        if (inputBufferLength != 0) {
            WdfRequestComplete(request, STATUS_INVALID_PARAMETER);
            return;
        }
        if (ioControlCode == IOCTL_MARCODROP_AX101_READ_DIAG_LOG) {
            if (outputBufferLength < sizeof(MarcoUmdfAirDiagLog)) {
                WdfRequestComplete(request, STATUS_BUFFER_TOO_SMALL);
                return;
            }
            status = WdfRequestRetrieveOutputBuffer(request, sizeof(MarcoUmdfAirDiagLog), &outBuf, &outCap);
            if (!NT_SUCCESS(status)) {
                WdfRequestComplete(request, status);
                return;
            }
            AcquireSRWLockShared(&context->AccessLock);
            CopyMemory(outBuf, &context->Radio.Engine.airDiag, sizeof(MarcoUmdfAirDiagLog));
            ReleaseSRWLockShared(&context->AccessLock);
            WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(MarcoUmdfAirDiagLog));
            return;
        }
        if (outputBufferLength != 0) {
            if (outputBufferLength < sizeof(UMDF_RADIO_SAMPLE)) {
                WdfRequestComplete(request, STATUS_BUFFER_TOO_SMALL);
                return;
            }
            status = WdfRequestRetrieveOutputBuffer(request, sizeof(UMDF_RADIO_SAMPLE), &outBuf, &outCap);
            if (!NT_SUCCESS(status)) {
                WdfRequestComplete(request, status);
                return;
            }
        }
        if (ioControlCode == IOCTL_MARCODROP_AX101_START_RADIO) {
            status = MarcoStartUmdfRadioSession(device, request, context, &sample);
            if (NT_SUCCESS(status) && outBuf) {
                CopyMemory(outBuf, &sample, sizeof(sample));
                used = sizeof(sample);
            }
        } else if (ioControlCode == IOCTL_MARCODROP_AX101_QUERY_RADIO) {
            if (!outBuf) {
                status = STATUS_INVALID_PARAMETER;
            } else {
                AcquireSRWLockShared(&context->AccessLock);
                MarcoSnapshotRadioSampleLocked(context, &sample);
                ReleaseSRWLockShared(&context->AccessLock);
                CopyMemory(outBuf, &sample, sizeof(sample));
                used = sizeof(sample);
                status = STATUS_SUCCESS;
            }
        } else if (ioControlCode == IOCTL_MARCODROP_AX101_STOP_RADIO) {
            status = MarcoStopUmdfRadioSession(device, context, FALSE);
            AcquireSRWLockShared(&context->AccessLock);
            MarcoSnapshotRadioSampleLocked(context, &sample);
            ReleaseSRWLockShared(&context->AccessLock);
            if (outBuf) {
                CopyMemory(outBuf, &sample, sizeof(sample));
                used = sizeof(sample);
            }
        }
        WdfRequestCompleteWithInformation(request, status, used);
        return;
    }

    /* DiscoveryInterface handle: exact binary protocol expected by MarcoDrop.Discovery. */
    if (ioControlCode == IOCTL_MARCODROP_RENEW_DISCOVERY) {
        if (inputBufferLength || outputBufferLength) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            ULONGLONG now100ns = MarcoRadioNow100nsAligned();
            status = (NTSTATUS)MarcoUmdfLeaseRenewFile(&context->Radio.Lease,
                (uintptr_t)file, fc->Epoch, now100ns);
            if (NT_SUCCESS(status) && context->Radio.Irq.WakeEvent)
                (void)SetEvent(context->Radio.Irq.WakeEvent);
        }
    } else if (ioControlCode == MARCO_UMDF_PORT_CTL(MarcoPortQuery) ||
               ioControlCode == MARCO_UMDF_PORT_CTL(MarcoPortRead) ||
               ioControlCode == MARCO_UMDF_PORT_CTL(MarcoPortWrite) ||
               ioControlCode == MARCO_UMDF_PORT_CTL(MarcoPortOpenOutbound) ||
               ioControlCode == MARCO_UMDF_PORT_CTL(MarcoPortCloseOutbound)) {
        PVOID src = NULL, dst = NULL;
        unsigned op = (ioControlCode >> 2) & 0xfffu;
        ULONGLONG now100ns;
        if (inputBufferLength > 12u + MarcoPortMtu || outputBufferLength > MarcoPortMtu) {
            WdfRequestComplete(request, STATUS_INVALID_PARAMETER);
            return;
        }
        if (inputBufferLength) {
            status = WdfRequestRetrieveInputBuffer(request, inputBufferLength, &src, NULL);
            if (!NT_SUCCESS(status)) {
                WdfRequestComplete(request, status);
                return;
            }
        }
        if (outputBufferLength) {
            status = WdfRequestRetrieveOutputBuffer(request, outputBufferLength, &dst, NULL);
            if (!NT_SUCCESS(status)) {
                WdfRequestComplete(request, status);
                return;
            }
        }
        now100ns = MarcoRadioNow100nsAligned();
        status = (NTSTATUS)MarcoUmdfLeasePortControl(&context->Radio.Lease,
            (uintptr_t)file, fc->Epoch, op,
            (const uint8_t *)src, inputBufferLength, (uint8_t *)dst, outputBufferLength,
            now100ns, &used);
        if (NT_SUCCESS(status) && (op == MarcoPortWrite || op == MarcoPortOpenOutbound) &&
            context->Radio.Irq.WakeEvent) {
            (void)SetEvent(context->Radio.Irq.WakeEvent);
        }
    }
    WdfRequestCompleteWithInformation(request, status, used);
}

static void MarcoUmdfInitRadioDeviceInit(PWDFDEVICE_INIT init)
{
    WDF_FILEOBJECT_CONFIG files;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_FILEOBJECT_CONFIG_INIT(&files, MarcoUmdfRadioFileCreate,
        WDF_NO_EVENT_CALLBACK, MarcoUmdfRadioFileCleanup);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, MARCO_UMDF_RADIO_FILE);
    WdfDeviceInitSetFileObjectConfig(init, &files, &attrs);
}

static NTSTATUS MarcoUmdfCreateRadioDeviceInterfaces(WDFDEVICE device, IDENTITY_CONTEXT *context)
{
    static const WCHAR controlNameBuf[] = L"control";
    UNICODE_STRING controlRef;
    WDF_IO_QUEUE_CONFIG queueCfg;
    WDFQUEUE queue;
    NTSTATUS status;

    InitializeSRWLock(&context->Radio.LeaseLock);
    MarcoUmdfLeaseInit(&context->Radio.Lease, &context->Radio.LeaseLock,
        MarcoWdfLeaseLockAcquire, MarcoWdfLeaseLockRelease);
    context->Radio.Engine.lease = &context->Radio.Lease;
    context->Radio.Engine.peekPendingIrqs = RadioIoPeekPendingIrqs;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueCfg, WdfIoQueueDispatchParallel);
    queueCfg.PowerManaged = WdfFalse;
    queueCfg.EvtIoDeviceControl = MarcoUmdfRadioDeviceControl;
    status = WdfIoQueueCreate(device, &queueCfg, WDF_NO_OBJECT_ATTRIBUTES, &queue);
    if (!NT_SUCCESS(status)) return status;

    controlRef.Buffer = (PWCH)controlNameBuf;
    controlRef.Length = sizeof(controlNameBuf) - sizeof(WCHAR);
    controlRef.MaximumLength = sizeof(controlNameBuf);
    status = WdfDeviceCreateDeviceInterface(device, &MarcoAx101UmdfBootInterfaceGuid, &controlRef);
    if (!NT_SUCCESS(status)) return status;
    return WdfDeviceCreateDeviceInterface(device, &MarcoAx101DiscoveryInterfaceGuid, NULL);
}

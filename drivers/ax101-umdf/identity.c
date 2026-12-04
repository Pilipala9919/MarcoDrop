/* SPDX-License-Identifier: GPL-3.0-only */
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <wdf.h>
#include <winmeta.h>
#include <TraceLoggingProvider.h>
#include "../ax101/profile.h"
#include "readiness.h"
#ifdef MARCO_UMDF_FIRMWARE_STAGING
#if defined(MARCO_UMDF_COLD_CLOCK) || defined(MARCO_UMDF_BUFFER_CAPABILITY) || UMDF_VERSION_MAJOR != 2 || UMDF_VERSION_MINOR != 35 || UMDF_MINIMUM_VERSION_REQUIRED != 35
#error Firmware staging requires the dedicated UMDF 2.35 package.
#endif
#include "firmware_file.h"
#include "firmware_staging.h"
#include "firmware_rx.h"
#include "firmware_interrupts.h"
#endif

#if defined(MARCO_UMDF_COLD_CLOCK) || defined(MARCO_UMDF_BUFFER_CAPABILITY) || defined(MARCO_UMDF_FIRMWARE_STAGING) || defined(MARCO_UMDF_ALIVE_BOOT) || defined(MARCO_UMDF_AWDL_RADIO)
#define MARCO_SERIALIZE_REMOVAL 1
#endif

#ifdef MARCO_UMDF_ALIVE_BOOT
#if defined(MARCO_UMDF_COLD_CLOCK) || defined(MARCO_UMDF_BUFFER_CAPABILITY) || defined(MARCO_UMDF_FIRMWARE_STAGING) || defined(MARCO_UMDF_AWDL_RADIO) || \
    UMDF_VERSION_MAJOR != 2 || UMDF_VERSION_MINOR != 33 || UMDF_MINIMUM_VERSION_REQUIRED != 33
#error The UMDF 2.33 AWE ALIVE boot target must be built as its own dedicated package.
#endif
#endif

#ifdef MARCO_UMDF_AWDL_RADIO
#if defined(MARCO_UMDF_COLD_CLOCK) || defined(MARCO_UMDF_BUFFER_CAPABILITY) || defined(MARCO_UMDF_FIRMWARE_STAGING) || defined(MARCO_UMDF_ALIVE_BOOT) || \
    UMDF_VERSION_MAJOR != 2 || UMDF_VERSION_MINOR != 33 || UMDF_MINIMUM_VERSION_REQUIRED != 33
#error The UMDF 2.33 AWDL radio target must be built as its own dedicated package.
#endif
#endif

#if defined(MARCO_UMDF_BUFFER_CAPABILITY) && defined(MARCO_UMDF_COLD_CLOCK)
#error The buffer capability probe and the cold-clock experiment are distinct packages.
#endif
#ifdef MARCO_UMDF_BUFFER_CAPABILITY
#if UMDF_VERSION_MAJOR != 2 || UMDF_VERSION_MINOR < 35 || UMDF_MINIMUM_VERSION_REQUIRED != 33
#error The buffer capability probe requires UMDF 2.35 headers and a 2.33 runtime minimum.
#endif
#include "buffer_capability.h"
#endif

#define CSR_HW_IF_CONFIG 0x00u
#define CSR_GP_CNTRL     0x24u
#define CSR_HW_REV   0x28u
#define CSR_HW_RF_ID 0x9cu
#define AX101_REGISTER_RESOURCE_BYTES 0x4000u
#if defined(MARCO_UMDF_ALIVE_BOOT) || defined(MARCO_UMDF_AWDL_RADIO)
#define REGISTER_SPAN 0x3000u
#else
#define REGISTER_SPAN (CSR_HW_RF_ID + sizeof(ULONG))
#endif
C_ASSERT(REGISTER_SPAN <= AX101_REGISTER_RESOURCE_BYTES);

TRACELOGGING_DEFINE_PROVIDER(IdentityTraceProvider, "MarcoDrop.AX101.Identity",
    (0x15f1f808, 0x54aa, 0x475d, 0x82, 0x5c, 0xe5, 0x11, 0xa4, 0x08, 0x54, 0xcd));

/* Stable stage IDs in ETW. Start events use STATUS_PENDING; completed operations
 * record their actual NTSTATUS. No register contents or device addresses. */
typedef enum _IDENTITY_STAGE {
    StageDriverEntry = 1, StageDriverCreate = 2,
    StageDeviceAdd = 10, StageDeviceCreate = 11,
    StagePrepare = 20, StagePrepareClear = 21, StageHardwareId = 22,
    StageResources = 23, StageMap = 24, StagePrepareInterrupts = 25,
    StageD0Entry = 30, StageD0Clear = 31, StageReadProfile = 32,
    StageProfileChecked = 33, StagePublish = 34, StagePassiveReadiness = 35,
    StageReadFirmwareFile = 38, StagePrepareFirmwareBuffers = 39,
#ifdef MARCO_UMDF_COLD_CLOCK
    StageColdClockObserved = 36, StageColdControlsVerified = 37,
#endif
    StageQuerySample = 40, StageDeleteSample = 41,
    StageD0ExitClear = 50, StageRemovedClear = 51, StageReleaseClear = 52,
    StageDriverUnload = 60
} IDENTITY_STAGE;

static NTSTATUS TraceStage(IDENTITY_STAGE stage, NTSTATUS status)
{
    TraceLoggingWrite(IdentityTraceProvider, "IdentityStage",
                      TraceLoggingLevel(WINEVENT_LEVEL_INFO),
                      TraceLoggingUInt32((ULONG)stage, "Stage"),
                      TraceLoggingHexInt32(status, "NtStatus"));
    return status;
}

static const WCHAR ExpectedHardwareId[] =
    L"PCI\\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11";
static const DEVPROPKEY IdentityProperty = {
    { 0x1f51a62d, 0xb0b0, 0x4e40,
      { 0xa6, 0x08, 0xe9, 0x7c, 0x73, 0xbf, 0xc8, 0x31 } }, 2
};

typedef struct _IDENTITY_SAMPLE {
    UCHAR Magic[4];
    ULONG Version;
    ULONG HardwareRevision;
    ULONG RadioIdentity;
    FILETIME ObservedUtc;
} IDENTITY_SAMPLE;
C_ASSERT(sizeof(IDENTITY_SAMPLE) == 24);
C_ASSERT(FIELD_OFFSET(IDENTITY_SAMPLE, ObservedUtc) == 16);

typedef struct _READINESS_SAMPLE {
    IDENTITY_SAMPLE Identity;
    uint32_t Flags;
    ULONG MessageInterruptDescriptors;
} READINESS_SAMPLE;
C_ASSERT(sizeof(READINESS_SAMPLE) == 32);
C_ASSERT(FIELD_OFFSET(READINESS_SAMPLE, Flags) == 24);

#ifdef MARCO_UMDF_ALIVE_BOOT
#include "umdf_alive_types.h"
#endif
#ifdef MARCO_UMDF_AWDL_RADIO
#include "umdf_radio_types.h"
#endif

#ifdef MARCO_UMDF_FIRMWARE_STAGING
typedef struct {
    READINESS_SAMPLE Before;
    ULONG BufferCount;
    ULONG PayloadBytes;
} STAGING_SAMPLE;
C_ASSERT(sizeof(STAGING_SAMPLE) == 40);
#endif

#ifdef MARCO_UMDF_BUFFER_CAPABILITY
typedef struct {
    READINESS_SAMPLE Before;
    MARCO_BUFFER_RESULT Buffer;
} BUFFER_SAMPLE;
C_ASSERT(FIELD_OFFSET(BUFFER_SAMPLE, Buffer) == 32);
C_ASSERT(FIELD_OFFSET(BUFFER_SAMPLE, Buffer.Stage) == 36);
C_ASSERT(FIELD_OFFSET(BUFFER_SAMPLE, Buffer.Status) == 40);
C_ASSERT(FIELD_OFFSET(BUFFER_SAMPLE, Buffer.ObservedLength) == 44);
C_ASSERT(sizeof(BUFFER_SAMPLE) == 48);
#endif

typedef struct _IDENTITY_CONTEXT {
    PVOID RegisterBase;
    ULONG MessageInterruptDescriptors;
#ifdef MARCO_SERIALIZE_REMOVAL
    SRWLOCK AccessLock;
    volatile LONG Removed;
#endif
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    MARCO_UMDF_FIRMWARE_STAGE Firmware;
    MARCO_UMDF_INTERRUPTS Interrupts;
#endif
#ifdef MARCO_UMDF_ALIVE_BOOT
    MARCO_UMDF_ALIVE_RUNTIME Alive;
#endif
#ifdef MARCO_UMDF_AWDL_RADIO
    MARCO_UMDF_RADIO_CONTEXT Radio;
#endif
#ifdef MARCO_UMDF_COLD_CLOCK
    volatile LONG ClockTrialStarted;
#endif
} IDENTITY_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(IDENTITY_CONTEXT, IdentityContext)

#ifdef MARCO_UMDF_COLD_CLOCK
#include "cold_clock_wdf.h"
typedef struct _COLD_SAMPLE {
    READINESS_SAMPLE Before;
    MARCO_COLD_RESULT Clock;
} COLD_SAMPLE;
#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
C_ASSERT(sizeof(COLD_SAMPLE) == 48);
C_ASSERT(FIELD_OFFSET(COLD_SAMPLE, Clock.ResetEvidence) == 44);
#else
C_ASSERT(sizeof(COLD_SAMPLE) == 44);
#endif
C_ASSERT(FIELD_OFFSET(COLD_SAMPLE, Clock) == 32);
#endif

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD IdentityDriverUnload;
EVT_WDF_DRIVER_DEVICE_ADD IdentityDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE IdentityPrepare;
EVT_WDF_DEVICE_RELEASE_HARDWARE IdentityRelease;
EVT_WDF_DEVICE_D0_ENTRY IdentityD0Entry;
#ifdef MARCO_UMDF_FIRMWARE_STAGING
EVT_WDF_DEVICE_D0_ENTRY_POST_INTERRUPTS_ENABLED IdentityInterruptsConnected;
#endif
EVT_WDF_DEVICE_D0_EXIT IdentityD0Exit;
EVT_WDF_DEVICE_SURPRISE_REMOVAL IdentityRemoved;
#if !defined(MARCO_UMDF_ALIVE_BOOT) && !defined(MARCO_UMDF_AWDL_RADIO)
EVT_WDF_DEVICE_FILE_CREATE IdentityDenyOpen;
#endif

static NTSTATUS ClearSample(WDFDEVICE device)
{
    WDF_DEVICE_PROPERTY_DATA property;
    ULONG bytes = 0;
    DEVPROPTYPE type = DEVPROP_TYPE_EMPTY;
    NTSTATUS status;
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    /* Zero-length existence probe. A too-small buffer confirms a value exists
     * without reading its contents. Other query failures remain observable. */
    status = TraceStage(StageQuerySample,
                        WdfDeviceQueryPropertyEx(device, &property, 0, NULL, &bytes, &type));
    /* UMDF also reports an absent optional device property as a Win32 HRESULT
     * on this board. Recognize it only for this existence query. */
    if (status == (NTSTATUS)HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
        status == STATUS_NOT_FOUND || status == STATUS_OBJECT_NAME_NOT_FOUND ||
        (NT_SUCCESS(status) && type == DEVPROP_TYPE_EMPTY))
        return STATUS_SUCCESS;
    if (!NT_SUCCESS(status) && status != STATUS_BUFFER_TOO_SMALL)
        return status;
    status = TraceStage(StageDeleteSample,
                        WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_EMPTY, 0, NULL));
    /* A racing removal can clear the property between the query and delete. */
    if (status == STATUS_NOT_FOUND || status == STATUS_OBJECT_NAME_NOT_FOUND)
        return STATUS_SUCCESS;
    return status;
}

#ifdef MARCO_UMDF_ALIVE_BOOT
#include "umdf_alive_wdf.h"
#endif
#ifdef MARCO_UMDF_AWDL_RADIO
#include "umdf_radio_wdf.h"
#endif

static NTSTATUS CheckHardwareId(WDFDEVICE device)
{
    WCHAR ids[512];
    ULONG bytes = 0;
    NTSTATUS status = WdfDeviceQueryProperty(device, DevicePropertyHardwareID,
                                             sizeof(ids), ids, &bytes);
    if (!NT_SUCCESS(status))
        return status;
    if (bytes < sizeof(ExpectedHardwareId) + sizeof(WCHAR) ||
        bytes > sizeof(ids) || bytes % sizeof(WCHAR) != 0 ||
        ids[bytes / sizeof(WCHAR) - 1] != 0 ||
        ids[bytes / sizeof(WCHAR) - 2] != 0 ||
        ids[ARRAYSIZE(ExpectedHardwareId) - 1] != 0 ||
        CompareStringOrdinal(ids, ARRAYSIZE(ExpectedHardwareId) - 1,
                             ExpectedHardwareId, ARRAYSIZE(ExpectedHardwareId) - 1,
                             TRUE) != CSTR_EQUAL)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    return STATUS_SUCCESS;
}

/* This board reports a single 16 KiB register resource to PnP. Raw and
 * translated lists use corresponding indices; map only the first 160 bytes of
 * the translated resource. Refuse any ambiguous or unexpected layout. */
static NTSTATUS FindRegisters(WDFCMRESLIST raw, WDFCMRESLIST translated,
                              PHYSICAL_ADDRESS *address, ULONG *messages)
{
    ULONG count = WdfCmResourceListGetCount(translated);
    ULONG index;
    BOOLEAN found = FALSE;
    const USHORT rejected = CM_RESOURCE_MEMORY_WRITE_ONLY |
#if defined(MARCO_UMDF_COLD_CLOCK) || defined(MARCO_UMDF_ALIVE_BOOT) || defined(MARCO_UMDF_AWDL_RADIO)
                            CM_RESOURCE_MEMORY_READ_ONLY |
#endif
                            CM_RESOURCE_MEMORY_PREFETCHABLE |
                            CM_RESOURCE_MEMORY_COMBINEDWRITE |
                            CM_RESOURCE_MEMORY_CACHEABLE |
                            CM_RESOURCE_MEMORY_WINDOW_DECODE |
                            CM_RESOURCE_MEMORY_COMPAT_FOR_INACCESSIBLE_RANGE |
                            CM_RESOURCE_MEMORY_LARGE;
    *messages = 0;
    if (count != WdfCmResourceListGetCount(raw))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    for (index = 0; index < count; ++index) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR bus =
            WdfCmResourceListGetDescriptor(raw, index);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR system =
            WdfCmResourceListGetDescriptor(translated, index);
        if (!bus || !system || bus->Type == CmResourceTypeMemoryLarge ||
            system->Type == CmResourceTypeMemoryLarge)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (system->Type == CmResourceTypeInterrupt && (system->Flags & CM_RESOURCE_INTERRUPT_MESSAGE)) {
            if (*messages == UINT16_MAX) return STATUS_DEVICE_CONFIGURATION_ERROR;
            ++*messages;
        }
        if (bus->Type != CmResourceTypeMemory && system->Type != CmResourceTypeMemory)
            continue;
        if (found || bus->Type != CmResourceTypeMemory ||
            system->Type != CmResourceTypeMemory ||
            ((bus->Flags | system->Flags) & rejected) != 0 ||
            system->u.Memory.Length != AX101_REGISTER_RESOURCE_BYTES ||
            system->u.Memory.Length != bus->u.Memory.Length ||
            system->u.Memory.Start.QuadPart <= 0 ||
            (system->u.Memory.Start.QuadPart & (sizeof(ULONG) - 1)) != 0)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        *address = system->u.Memory.Start;
        found = TRUE;
    }
    return found ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;
    (void)TraceLoggingRegister(IdentityTraceProvider);
    TraceStage(StageDriverEntry, STATUS_PENDING);
    WDF_DRIVER_CONFIG_INIT(&config, IdentityDeviceAdd);
    config.EvtDriverUnload = IdentityDriverUnload;
    status = TraceStage(StageDriverCreate, WdfDriverCreate(driverObject, registryPath,
                       WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE));
    if (!NT_SUCCESS(status))
        TraceLoggingUnregister(IdentityTraceProvider);
    return status;
}

_Use_decl_annotations_
VOID IdentityDriverUnload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    TraceStage(StageDriverUnload, STATUS_SUCCESS);
    TraceLoggingUnregister(IdentityTraceProvider);
}

_Use_decl_annotations_
NTSTATUS IdentityDeviceAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS callbacks;
    WDF_OBJECT_ATTRIBUTES attributes;
#if !defined(MARCO_UMDF_ALIVE_BOOT) && !defined(MARCO_UMDF_AWDL_RADIO)
    WDF_FILEOBJECT_CONFIG files;
#endif
    WDFDEVICE device;
    UNREFERENCED_PARAMETER(driver);
    TraceStage(StageDeviceAdd, STATUS_PENDING);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&callbacks);
    callbacks.EvtDevicePrepareHardware = IdentityPrepare;
    callbacks.EvtDeviceReleaseHardware = IdentityRelease;
    callbacks.EvtDeviceD0Entry = IdentityD0Entry;
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    callbacks.EvtDeviceD0EntryPostInterruptsEnabled = IdentityInterruptsConnected;
#endif
    callbacks.EvtDeviceD0Exit = IdentityD0Exit;
    callbacks.EvtDeviceSurpriseRemoval = IdentityRemoved;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &callbacks);
#ifdef MARCO_UMDF_AWDL_RADIO
    MarcoUmdfInitRadioDeviceInit(init);
#elif !defined(MARCO_UMDF_ALIVE_BOOT)
    WDF_FILEOBJECT_CONFIG_INIT(&files, IdentityDenyOpen, NULL, NULL);
    WdfDeviceInitSetFileObjectConfig(init, &files, WDF_NO_OBJECT_ATTRIBUTES);
#endif
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, IDENTITY_CONTEXT);
#ifdef MARCO_SERIALIZE_REMOVAL
    {
        NTSTATUS status = TraceStage(StageDeviceCreate, WdfDeviceCreate(&init, &attributes, &device));
        if (!NT_SUCCESS(status)) return status;
        InitializeSRWLock(&IdentityContext(device)->AccessLock);
#ifdef MARCO_UMDF_ALIVE_BOOT
        {
            WDF_IO_QUEUE_CONFIG queueConfig;
            WDFQUEUE queue;
            WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchSequential);
            queueConfig.EvtIoDeviceControl = MarcoUmdfBootDeviceControl;
            status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &queue);
            if (!NT_SUCCESS(status)) return status;
            status = WdfDeviceCreateDeviceInterface(device, &MarcoAx101UmdfBootInterfaceGuid, NULL);
        }
#elif defined(MARCO_UMDF_AWDL_RADIO)
        status = MarcoUmdfCreateRadioDeviceInterfaces(device, IdentityContext(device));
#endif
        return status;
    }
#else
    return TraceStage(StageDeviceCreate, WdfDeviceCreate(&init, &attributes, &device));
#endif
}

#if !defined(MARCO_UMDF_ALIVE_BOOT) && !defined(MARCO_UMDF_AWDL_RADIO)
_Use_decl_annotations_
VOID IdentityDenyOpen(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    UNREFERENCED_PARAMETER(device);
    UNREFERENCED_PARAMETER(file);
    WdfRequestComplete(request, STATUS_ACCESS_DENIED);
}
#endif

_Use_decl_annotations_
NTSTATUS IdentityPrepare(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    IDENTITY_CONTEXT *context = IdentityContext(device);
    PHYSICAL_ADDRESS address = { 0 };
    NTSTATUS status;
    TraceStage(StagePrepare, STATUS_PENDING);
    status = TraceStage(StagePrepareClear, ClearSample(device));
    if (!NT_SUCCESS(status))
        return status;
    status = TraceStage(StageHardwareId, CheckHardwareId(device));
    if (!NT_SUCCESS(status))
        return status;
    if (context->RegisterBase || !raw || !translated)
        return TraceStage(StageResources, STATUS_INVALID_DEVICE_STATE);
    status = TraceStage(StageResources, FindRegisters(raw, translated, &address,
                                                     &context->MessageInterruptDescriptors));
    if (!NT_SUCCESS(status))
        return status;
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    status = TraceStage(StagePrepareInterrupts,
        MarcoUmdfPrepareInterrupts(device, raw, translated, &context->Interrupts));
    /* The WDF PrepareHardware callback prohibits returning STATUS_NOT_SUPPORTED. */
    if (status == STATUS_NOT_SUPPORTED) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!NT_SUCCESS(status)) return status;
#endif
#ifdef MARCO_UMDF_ALIVE_BOOT
    status = TraceStage(StagePrepareInterrupts,
        MarcoUmdfPrepareAliveIrqs(device, raw, translated, &context->Alive.Irq));
    if (status == STATUS_NOT_SUPPORTED) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!NT_SUCCESS(status)) return status;
#endif
#ifdef MARCO_UMDF_AWDL_RADIO
    status = TraceStage(StagePrepareInterrupts,
        MarcoUmdfPrepareRadioIrqs(device, raw, translated, &context->Radio.Irq));
    if (status == STATUS_NOT_SUPPORTED) return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!NT_SUCCESS(status)) return status;
#endif
    return TraceStage(StageMap, WdfDeviceMapIoSpace(device, address, REGISTER_SPAN,
                                                   MmNonCached, &context->RegisterBase));
}

#ifdef MARCO_UMDF_FIRMWARE_STAGING
_Use_decl_annotations_
NTSTATUS IdentityInterruptsConnected(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    IDENTITY_CONTEXT *context = IdentityContext(device);
    ULONG mask;
    UNREFERENCED_PARAMETER(previous);
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) return STATUS_DEVICE_NOT_CONNECTED;
    mask = MarcoUmdfConnectedBootstrapMask(&context->Interrupts);
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) return STATUS_DEVICE_NOT_CONNECTED;
    TraceLoggingWrite(IdentityTraceProvider, "FirmwareInterruptResources",
        TraceLoggingLevel(WINEVENT_LEVEL_INFO),
        TraceLoggingUInt32(context->MessageInterruptDescriptors, "MessageDescriptors"),
        TraceLoggingUInt32(context->Interrupts.Count, "BoundMessageObjects"),
        TraceLoggingUInt32(mask, "ConnectedBootstrapMask"));
    return STATUS_SUCCESS;
}
#endif

#if defined(MARCO_UMDF_BUFFER_CAPABILITY) || defined(MARCO_UMDF_FIRMWARE_STAGING) || defined(MARCO_UMDF_ALIVE_BOOT) || defined(MARCO_UMDF_AWDL_RADIO)
static NTSTATUS ReadExactBoardReadiness(WDFDEVICE device, IDENTITY_CONTEXT *context,
                                        READINESS_SAMPLE *before)
{
    PUCHAR base;
    ULONG gp, hwIf;
    NTSTATUS status = STATUS_DEVICE_NOT_CONNECTED;
    AcquireSRWLockShared(&context->AccessLock);
    base = context->RegisterBase;
    if (!base || InterlockedCompareExchange(&context->Removed, 0, 0))
        goto done;
    before->Identity.HardwareRevision = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_REV));
    before->Identity.RadioIdentity = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_RF_ID));
    if (before->Identity.HardwareRevision != 0x430u || before->Identity.RadioIdentity != 0x0010c000u) {
        status = STATUS_DEVICE_CONFIGURATION_ERROR;
        goto done;
    }
    gp = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_GP_CNTRL));
    hwIf = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_IF_CONFIG));
    if (MarcoDecodePassiveReadiness(gp, hwIf, &before->Flags)) {
        before->MessageInterruptDescriptors = context->MessageInterruptDescriptors;
        status = STATUS_SUCCESS;
    }
done:
    ReleaseSRWLockShared(&context->AccessLock);
    return status;
}
#endif

#ifdef MARCO_UMDF_FIRMWARE_STAGING
/* No descriptor has been submitted to the card at this stage. */
static void ReleaseStagedFirmware(IDENTITY_CONTEXT *context)
{
    AcquireSRWLockExclusive(&context->AccessLock);
    MarcoUmdfReleaseFirmware(&context->Firmware);
    ReleaseSRWLockExclusive(&context->AccessLock);
}

static NTSTATUS StageFirmwareForD0(WDFDEVICE device, IDENTITY_CONTEXT *context)
{
    STAGING_SAMPLE record = { .Before.Identity = { .Magic = { 'M', 'D', 'U', '6' }, .Version = 6 } };
    WDF_DEVICE_PROPERTY_DATA property;
    UCHAR *image = NULL;
    NTSTATUS status = TraceStage(StageReadProfile, ReadExactBoardReadiness(device, context, &record.Before));
    if (!NT_SUCCESS(status)) return status;
    status = TraceStage(StageReadFirmwareFile, MarcoReadUmdfFirmware(&image));
    if (!NT_SUCCESS(status)) return status;

    AcquireSRWLockExclusive(&context->AccessLock);
    if (InterlockedCompareExchange(&context->Removed, 0, 0) || !context->RegisterBase) {
        status = STATUS_DEVICE_NOT_CONNECTED;
    } else {
        status = MarcoUmdfStageFirmware(device, MarcoAx101ProfileSofHr1,
            record.Before.Identity.HardwareRevision, NULL, image, MarcoUmdfFirmwareBytes,
            &context->Firmware);
        if (NT_SUCCESS(status) && !MarcoUmdfRxStartsEmpty(&context->Firmware)) {
            MarcoUmdfReleaseFirmware(&context->Firmware);
            status = STATUS_DEVICE_PROTOCOL_ERROR;
        }
        if (NT_SUCCESS(status)) {
            record.BufferCount = context->Firmware.Buffers.count;
            record.PayloadBytes = MarcoAx101BootPayloadBytes;
            GetSystemTimePreciseAsFileTime(&record.Before.Identity.ObservedUtc);
        }
    }
    ReleaseSRWLockExclusive(&context->AccessLock);
    MarcoFreeUmdfFirmware(image);
    TraceStage(StagePrepareFirmwareBuffers, status);
    if (!NT_SUCCESS(status)) return status;

    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) {
        ReleaseStagedFirmware(context);
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    }
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY, sizeof(record), &record);
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        TraceStage(StageRemovedClear, ClearSample(device));
        status = STATUS_DEVICE_NOT_CONNECTED;
    }
    if (!NT_SUCCESS(status)) ReleaseStagedFirmware(context);
    return TraceStage(StagePublish, status);
}
#endif

#ifdef MARCO_UMDF_ALIVE_BOOT
static void ReleaseAliveStage(IDENTITY_CONTEXT *context)
{
    AcquireSRWLockExclusive(&context->AccessLock);
    context->Alive.D0Active = FALSE;
    (void)MarcoUmdfAweRelease(&context->Alive.Stage);
    ReleaseSRWLockExclusive(&context->AccessLock);
}

static NTSTATUS EnterAliveBootD0(WDFDEVICE device, IDENTITY_CONTEXT *context)
{
    UMDF_ALIVE_SAMPLE record;
    WDF_DEVICE_PROPERTY_DATA property;
    NTSTATUS status;
    ZeroMemory(&record, sizeof(record));
    record.Before.Identity.Magic[0] = 'M';
    record.Before.Identity.Magic[1] = 'D';
    record.Before.Identity.Magic[2] = 'U';
    record.Before.Identity.Magic[3] = '7';
    record.Before.Identity.Version = 7;
    status = TraceStage(StageReadProfile, ReadExactBoardReadiness(device, context, &record.Before));
    if (!NT_SUCCESS(status)) return status;
    GetSystemTimePreciseAsFileTime(&record.Before.Identity.ObservedUtc);
    AcquireSRWLockExclusive(&context->AccessLock);
    if (InterlockedCompareExchange(&context->Removed, 0, 0) || !context->RegisterBase) {
        status = STATUS_DEVICE_NOT_CONNECTED;
    } else if (context->Alive.Stage.pinnedForDmaSafety) {
        status = STATUS_DEVICE_HUNG;
    } else {
        context->Alive.InitialReadiness = record.Before;
        context->Alive.D0Active = TRUE;
        InterlockedExchange(&context->Alive.BootAttempted, 0);
        status = STATUS_SUCCESS;
    }
    ReleaseSRWLockExclusive(&context->AccessLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) {
        ReleaseAliveStage(context);
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    }
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY, sizeof(record), &record);
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        TraceStage(StageRemovedClear, ClearSample(device));
        status = STATUS_DEVICE_NOT_CONNECTED;
    }
    if (!NT_SUCCESS(status)) ReleaseAliveStage(context);
    return TraceStage(StagePublish, status);
}
#endif

#ifdef MARCO_UMDF_AWDL_RADIO
static NTSTATUS EnterAwdlRadioD0(WDFDEVICE device, IDENTITY_CONTEXT *context)
{
    UMDF_RADIO_SAMPLE record;
    WDF_DEVICE_PROPERTY_DATA property;
    NTSTATUS status;
    ZeroMemory(&record, sizeof(record));
    record.Before.Identity.Magic[0] = 'M';
    record.Before.Identity.Magic[1] = 'D';
    record.Before.Identity.Magic[2] = 'U';
    record.Before.Identity.Magic[3] = (UCHAR)MarcoUmdfRadioRecordMagic3;
    record.Before.Identity.Version = (ULONG)MarcoUmdfRadioRecordVersion;
    status = TraceStage(StageReadProfile, ReadExactBoardReadiness(device, context, &record.Before));
    if (!NT_SUCCESS(status)) return status;
    GetSystemTimePreciseAsFileTime(&record.Before.Identity.ObservedUtc);
    AcquireSRWLockExclusive(&context->AccessLock);
    if (InterlockedCompareExchange(&context->Removed, 0, 0) || !context->RegisterBase) {
        status = STATUS_DEVICE_NOT_CONNECTED;
    } else if (context->Radio.Engine.stage.pinnedForDmaSafety) {
        status = STATUS_DEVICE_HUNG;
    } else {
        MarcoUmdfRadioEngine *eng = &context->Radio.Engine;
        size_t stageUnreleased = eng->stage.unreleasedPages;
        if (eng->stage.retainedCount > stageUnreleased)
            stageUnreleased = eng->stage.retainedCount;
        if (eng->stage.mappedPages != 0 || stageUnreleased != 0 ||
            eng->stage.releaseFailed || eng->diag.unreleasedAwePages != 0 ||
            eng->diag.stopCleanupStatus != 0) {
            uint32_t diagUnreleased = stageUnreleased > UINT32_MAX ?
                UINT32_MAX : (uint32_t)stageUnreleased;
            if (eng->diag.unreleasedAwePages > diagUnreleased)
                diagUnreleased = eng->diag.unreleasedAwePages;
            record.MappedAwePages = (ULONG)eng->stage.mappedPages;
            record.Diag = eng->diag;
            record.Diag.unreleasedAwePages = diagUnreleased;
            if (record.Diag.stopCleanupStatus == 0 &&
                (diagUnreleased != 0 || eng->stage.mappedPages != 0 || eng->stage.releaseFailed)) {
                record.Diag.stopCleanupStatus = MARCO_STATUS_MEMORY_NOT_ALLOCATED;
            }
        }
        context->Radio.InitialReadiness = record.Before;
        context->Radio.LastSample = record;
        context->Radio.D0Active = TRUE;
        status = STATUS_SUCCESS;
    }
    ReleaseSRWLockExclusive(&context->AccessLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    if (InterlockedCompareExchange(&context->Removed, 0, 0)) {
        (void)MarcoStopUmdfRadioSession(device, context, TRUE);
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    }
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY, sizeof(record), &record);
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        TraceStage(StageRemovedClear, ClearSample(device));
        status = STATUS_DEVICE_NOT_CONNECTED;
    }
    if (!NT_SUCCESS(status)) (void)MarcoStopUmdfRadioSession(device, context, TRUE);
    return TraceStage(StagePublish, status);
}
#endif

_Use_decl_annotations_
NTSTATUS IdentityD0Entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    IDENTITY_CONTEXT *context = IdentityContext(device);
#if !defined(MARCO_UMDF_FIRMWARE_STAGING) && !defined(MARCO_UMDF_ALIVE_BOOT) && !defined(MARCO_UMDF_AWDL_RADIO)
#ifdef MARCO_UMDF_BUFFER_CAPABILITY
    BUFFER_SAMPLE record = { .Before.Identity = { .Magic = { 'M', 'D', 'U', '5' }, .Version = 5 } };
#elif defined(MARCO_UMDF_COLD_CLOCK)
    COLD_SAMPLE cold = { 0 };
    READINESS_SAMPLE *before = &cold.Before;
    IDENTITY_SAMPLE *sample = &before->Identity;
    COLD_WDF_ACCESS access = { device, context, 0, FALSE };
    LARGE_INTEGER frequency;
#else
    PUCHAR base = (PUCHAR)context->RegisterBase;
    READINESS_SAMPLE record = { { { 'M', 'D', 'U', '1' }, 1, 0, 0, { 0, 0 } }, 0, 0 };
    IDENTITY_SAMPLE *sample = &record.Identity;
    ULONG size = sizeof(IDENTITY_SAMPLE);
#endif
    WDF_DEVICE_PROPERTY_DATA property;
#ifndef MARCO_UMDF_BUFFER_CAPABILITY
    MarcoAx101Profile profile;
#endif
#endif
    NTSTATUS status;
    UNREFERENCED_PARAMETER(previous);
    TraceStage(StageD0Entry, STATUS_PENDING);
    status = TraceStage(StageD0Clear, ClearSample(device));
    if (!NT_SUCCESS(status))
        return status;
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    return StageFirmwareForD0(device, context);
#elif defined(MARCO_UMDF_ALIVE_BOOT)
    return EnterAliveBootD0(device, context);
#elif defined(MARCO_UMDF_AWDL_RADIO)
    return EnterAwdlRadioD0(device, context);
#elif defined(MARCO_UMDF_BUFFER_CAPABILITY)
    status = TraceStage(StageReadProfile, ReadExactBoardReadiness(device, context, &record.Before));
    if (!NT_SUCCESS(status)) return status;
    if (InterlockedCompareExchange(&context->Removed, 0, 0))
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    record.Buffer = MarcoProbeCommonBuffer(device);
    GetSystemTimePreciseAsFileTime(&record.Before.Identity.ObservedUtc);
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    if (InterlockedCompareExchange(&context->Removed, 0, 0))
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY,
                                     sizeof(record), &record);
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        TraceStage(StageRemovedClear, ClearSample(device));
        status = STATUS_DEVICE_NOT_CONNECTED;
    }
    return TraceStage(StagePublish, status);
#elif defined(MARCO_UMDF_COLD_CLOCK)
    /* A D0 power transition or callback retry must never repeat a transaction.
     * The latch lives with this device object and is not reset by D0Exit. */
    if (InterlockedCompareExchange(&context->ClockTrialStarted, 1, 0))
        return STATUS_SUCCESS;
    TraceStage(StageReadProfile, STATUS_PENDING);
    sample->HardwareRevision = ColdReadCsr(&access, CSR_HW_REV);
    sample->RadioIdentity = ColdReadCsr(&access, CSR_HW_RF_ID);
    if (!MarcoColdPresent(&access))
        return TraceStage(StageProfileChecked, STATUS_DEVICE_NOT_CONNECTED);
    profile = MarcoAx101ResolveProfile(0x8086, 0x7a70, 0x8086, 0x0244, 0x11,
                                       sample->HardwareRevision, sample->RadioIdentity);
    if (profile != MarcoAx101ProfileSofHr1 || sample->HardwareRevision != 0x430u ||
        sample->RadioIdentity != 0x0010c000u)
        return TraceStage(StageProfileChecked, STATUS_DEVICE_CONFIGURATION_ERROR);
    TraceStage(StageProfileChecked, STATUS_SUCCESS);
    {
        ULONG gp = MarcoColdReadGp(&access);
        ULONG hwIf = MarcoColdReadHwIf(&access);
        if (!MarcoDecodePassiveReadiness(gp, hwIf, &before->Flags))
            return TraceStage(StagePassiveReadiness, STATUS_DEVICE_NOT_CONNECTED);
        before->MessageInterruptDescriptors = context->MessageInterruptDescriptors;
        TraceStage(StagePassiveReadiness, STATUS_SUCCESS);
    }
    GetSystemTimePreciseAsFileTime(&sample->ObservedUtc);
    if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
        access.CounterFrequency = (uint64_t)frequency.QuadPart;
    cold.Clock = MarcoRunColdClock(&access, sample->HardwareRevision, sample->RadioIdentity);
    TraceStage(StageColdClockObserved, (cold.Clock.Flags & MarcoColdClockObserved) ?
               STATUS_SUCCESS : STATUS_DEVICE_NOT_READY);
    TraceStage(StageColdControlsVerified, (cold.Clock.Flags & MarcoColdPostResetVerified) ?
               STATUS_SUCCESS : STATUS_DEVICE_NOT_READY);
    sample->Magic[0] = 'M'; sample->Magic[1] = 'D';
#ifdef MARCO_UMDF_RESET_DIAGNOSTICS
    sample->Magic[2] = 'U'; sample->Magic[3] = '4';
    sample->Version = 4;
#else
    sample->Magic[2] = 'U'; sample->Magic[3] = '3';
    sample->Version = 3;
#endif
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    if (InterlockedCompareExchange(&context->Removed, 0, 0))
        return TraceStage(StagePublish, STATUS_DEVICE_NOT_CONNECTED);
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_BINARY,
                                     sizeof(cold), &cold);
    /* Do not hold the register-access lock across a PnP property operation.
     * If removal cleared the old value during publication, clear it again. */
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        TraceStage(StageRemovedClear, ClearSample(device));
        status = STATUS_DEVICE_NOT_CONNECTED;
    }
    return TraceStage(StagePublish, status);
#else
    TraceStage(StageReadProfile, STATUS_PENDING);
    if (!base)
        return TraceStage(StageProfileChecked, STATUS_INVALID_DEVICE_STATE);
    sample->HardwareRevision = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_REV));
    sample->RadioIdentity = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_RF_ID));
    profile = MarcoAx101ResolveProfile(0x8086, 0x7a70, 0x8086, 0x0244, 0x11,
                                       sample->HardwareRevision, sample->RadioIdentity);
    if (profile != MarcoAx101ProfileSoHr1 && profile != MarcoAx101ProfileSofHr1)
        return TraceStage(StageProfileChecked, STATUS_DEVICE_CONFIGURATION_ERROR);
    TraceStage(StageProfileChecked, STATUS_SUCCESS);
    if (sample->HardwareRevision == 0x430u && sample->RadioIdentity == 0x0010c000u) {
        ULONG gp = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_GP_CNTRL));
        ULONG hwIf = WDF_READ_REGISTER_ULONG(device, (PULONG)(base + CSR_HW_IF_CONFIG));
        if (!MarcoDecodePassiveReadiness(gp, hwIf, &record.Flags))
            return TraceStage(StagePassiveReadiness, STATUS_DEVICE_NOT_CONNECTED);
        sample->Magic[3] = '2';
        sample->Version = 2;
        record.MessageInterruptDescriptors = context->MessageInterruptDescriptors;
        size = sizeof(record);
        TraceStage(StagePassiveReadiness, STATUS_SUCCESS);
    }
    GetSystemTimePreciseAsFileTime(&sample->ObservedUtc);
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &IdentityProperty);
    return TraceStage(StagePublish, WdfDeviceAssignProperty(device, &property,
                      DEVPROP_TYPE_BINARY, size, &record));
#endif
}

_Use_decl_annotations_
NTSTATUS IdentityD0Exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE target)
{
    UNREFERENCED_PARAMETER(target);
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    ReleaseStagedFirmware(IdentityContext(device));
#elif defined(MARCO_UMDF_ALIVE_BOOT)
    ReleaseAliveStage(IdentityContext(device));
#elif defined(MARCO_UMDF_AWDL_RADIO)
    (void)MarcoStopUmdfRadioSession(device, IdentityContext(device), TRUE);
#endif
    return TraceStage(StageD0ExitClear, ClearSample(device));
}

_Use_decl_annotations_
VOID IdentityRemoved(WDFDEVICE device)
{
#ifdef MARCO_SERIALIZE_REMOVAL
    /* Mark removal before draining register accesses already in progress. */
    IDENTITY_CONTEXT *context = IdentityContext(device);
    InterlockedExchange(&context->Removed, 1);
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    ReleaseStagedFirmware(context);
#elif defined(MARCO_UMDF_ALIVE_BOOT)
    ReleaseAliveStage(context);
#elif defined(MARCO_UMDF_AWDL_RADIO)
    (void)MarcoStopUmdfRadioSession(device, context, TRUE);
#else
    AcquireSRWLockExclusive(&context->AccessLock);
    ReleaseSRWLockExclusive(&context->AccessLock);
#endif
#endif
    TraceStage(StageRemovedClear, ClearSample(device));
}

_Use_decl_annotations_
NTSTATUS IdentityRelease(WDFDEVICE device, WDFCMRESLIST translated)
{
    IDENTITY_CONTEXT *context = IdentityContext(device);
    NTSTATUS status = TraceStage(StageReleaseClear, ClearSample(device));
    UNREFERENCED_PARAMETER(translated);
#ifdef MARCO_UMDF_FIRMWARE_STAGING
    MarcoUmdfReleaseInterrupts(&context->Interrupts);
    ReleaseStagedFirmware(context);
#elif defined(MARCO_UMDF_ALIVE_BOOT)
    MarcoUmdfReleaseAliveIrqs(&context->Alive.Irq);
    ReleaseAliveStage(context);
#elif defined(MARCO_UMDF_AWDL_RADIO)
    (void)MarcoStopUmdfRadioSession(device, context, TRUE);
    MarcoUmdfReleaseRadioIrqs(&context->Radio.Irq);
#endif
    if (context->RegisterBase) {
        WdfDeviceUnmapIoSpace(device, context->RegisterBase, REGISTER_SPAN);
        context->RegisterBase = NULL;
    }
    context->MessageInterruptDescriptors = 0;
    return status;
}

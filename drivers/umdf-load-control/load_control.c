/* SPDX-License-Identifier: GPL-3.0-only */
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <wdf.h>

#if UMDF_VERSION_MAJOR != 2 || (UMDF_VERSION_MINOR != 33 && UMDF_VERSION_MINOR != 35) || \
    (UMDF_MINIMUM_VERSION_REQUIRED != 33 && UMDF_MINIMUM_VERSION_REQUIRED != UMDF_VERSION_MINOR)
#error Build a 2.33 or 2.35 load control with minimum version 2.33 or the target version.
#endif

static const DEVPROPKEY D0Marker = {
    { 0xd957174a, 0x48eb, 0x4dbf, { 0xb7, 0x13, 0x65, 0xfe, 0x05, 0x2f, 0xa1, 0xcb } }, 2
};
typedef struct { volatile LONG Removed; } CONTROL_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CONTROL_CONTEXT, ControlContext)

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD ControlAdd;
EVT_WDF_DEVICE_D0_ENTRY ControlD0Entry;
EVT_WDF_DEVICE_D0_EXIT ControlD0Exit;
EVT_WDF_DEVICE_SURPRISE_REMOVAL ControlRemoved;

static NTSTATUS ClearMarker(WDFDEVICE device)
{
    WDF_DEVICE_PROPERTY_DATA property;
    NTSTATUS status;
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &D0Marker);
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_EMPTY, 0, NULL);
    if (status == STATUS_NOT_FOUND || status == STATUS_OBJECT_NAME_NOT_FOUND ||
        status == (NTSTATUS)HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
        return STATUS_SUCCESS;
    return status;
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, ControlAdd);
    return WdfDriverCreate(driver, registryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}

_Use_decl_annotations_
NTSTATUS ControlAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS callbacks;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFDEVICE device;
    UNREFERENCED_PARAMETER(driver);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&callbacks);
    callbacks.EvtDeviceD0Entry = ControlD0Entry;
    callbacks.EvtDeviceD0Exit = ControlD0Exit;
    callbacks.EvtDeviceSurpriseRemoval = ControlRemoved;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &callbacks);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, CONTROL_CONTEXT);
    return WdfDeviceCreate(&init, &attributes, &device);
}

_Use_decl_annotations_
NTSTATUS ControlD0Entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    const ULONG marker = 100 * UMDF_VERSION_MAJOR + UMDF_VERSION_MINOR;
    CONTROL_CONTEXT *context = ControlContext(device);
    WDF_DEVICE_PROPERTY_DATA property;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(previous);
    if (InterlockedCompareExchange(&context->Removed, 0, 0))
        return STATUS_DEVICE_NOT_CONNECTED;
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &D0Marker);
    status = WdfDeviceAssignProperty(device, &property, DEVPROP_TYPE_UINT32, sizeof(marker), (PVOID)&marker);
    if (NT_SUCCESS(status) && InterlockedCompareExchange(&context->Removed, 0, 0)) {
        (void)ClearMarker(device);
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    return status;
}

_Use_decl_annotations_
NTSTATUS ControlD0Exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE target)
{
    UNREFERENCED_PARAMETER(target);
    return ClearMarker(device);
}

_Use_decl_annotations_
VOID ControlRemoved(WDFDEVICE device)
{
    InterlockedExchange(&ControlContext(device)->Removed, 1);
    (void)ClearMarker(device);
}

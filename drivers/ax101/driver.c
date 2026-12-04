/* SPDX-License-Identifier: GPL-3.0-only */
#include <ntddk.h>
#include <wdf.h>
#include <initguid.h>
#include <wdmguid.h>
#include "firmware.h"

/* Intel iwlwifi v6.12, iwl-csr.h, CSR_HW_REV and CSR_HW_RF_ID. */
#define AX101_SILICON_REVISION_OFFSET 0x28u
#define AX101_RADIO_IDENTITY_OFFSET   0x9cu
#define AX101_BOOT_WINDOW_SIZE        0x3000u

typedef struct _MARCO_PCI_ID {
    USHORT Vendor;
    USHORT Product;
    USHORT SubsystemVendor;
    USHORT Subsystem;
    UCHAR Revision;
} MARCO_PCI_ID;

typedef struct _MARCO_DEVICE_CONTEXT {
    PUCHAR IdentityRegisters;
    BUS_INTERFACE_STANDARD Bus;
    DEVICE_RESET_INTERFACE_STANDARD Reset;
    MARCO_PCI_ID Pci;
    MarcoAx101Profile Profile;
    MARCO_AX101_OBSERVATION_V2 Initial;
    MARCO_FIRMWARE_STATE Firmware;
} MARCO_DEVICE_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_DEVICE_CONTEXT, MarcoGetContext)

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD MarcoDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE MarcoPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE MarcoReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY MarcoD0Entry;
EVT_WDF_DEVICE_D0_EXIT MarcoD0Exit;
EVT_WDF_DEVICE_D0_ENTRY_POST_INTERRUPTS_ENABLED MarcoD0Post;
EVT_WDF_DEVICE_D0_EXIT_PRE_INTERRUPTS_DISABLED MarcoD0PreExit;
EVT_WDF_DEVICE_QUERY_REMOVE MarcoQueryRemove;

NTSTATUS MarcoResetPciFunction(WDFDEVICE device)
{
    DEVICE_RESET_INTERFACE_STANDARD *reset = &MarcoGetContext(device)->Reset;
    return reset->DeviceReset ? reset->DeviceReset(reset->Context, FunctionLevelDeviceReset, 0, NULL) :
        STATUS_NOT_SUPPORTED;
}

_Use_decl_annotations_
NTSTATUS MarcoQueryRemove(WDFDEVICE device)
{
    MARCO_FIRMWARE_STATE *state = &MarcoGetContext(device)->Firmware;
    NTSTATUS status;
    KeWaitForSingleObject(&state->Mutex, Executive, KernelMode, FALSE, NULL);
    /* A running transport is stopped during D0PreExit. Only an unfenced
     * failure blocks voluntary removal, not ordinary runtime ownership. */
    status = state->Radio.Exposed && (!state->Radio.IrqArmed || (state->Radio.Runtime.Phase != MarcoRuntimeControl &&
        state->Radio.Runtime.Phase != MarcoRuntimeListening && state->Radio.Runtime.Phase != MarcoRuntimePhy)) ?
        STATUS_DEVICE_HUNG : STATUS_SUCCESS;
    KeReleaseMutex(&state->Mutex, FALSE);
    return status;
}

BOOLEAN MarcoReadBusState(WDFDEVICE device, MarcoAx101PciState *state)
{
    BUS_INTERFACE_STANDARD *bus = &MarcoGetContext(device)->Bus;
    UCHAR config[256];
    ULONG length;
    if (!bus->GetBusData) return FALSE;
    length = bus->GetBusData(bus->Context, PCI_WHICHSPACE_CONFIG, config, 0, sizeof(config));
    return (BOOLEAN)MarcoAx101ReadPciState(config, length, state);
}

/* Read the fixed standard PCI header using the interface of this device stack. */
static NTSTATUS ReadTargetBar0(WDFDEVICE Device, MARCO_PCI_ID* Target, ULONGLONG* BarAddress)
{
    BUS_INTERFACE_STANDARD *bus = &MarcoGetContext(Device)->Bus;
    PCI_COMMON_CONFIG pci = {0};
    ULONG length, low, width;
    length = bus->GetBusData(bus->Context, PCI_WHICHSPACE_CONFIG, &pci, 0, PCI_COMMON_HDR_LENGTH);
    if (length != PCI_COMMON_HDR_LENGTH || pci.VendorID != 0x8086 || pci.DeviceID != 0x7a70 ||
        pci.RevisionID != 0x11 || (pci.HeaderType & 0x7f) != PCI_DEVICE_TYPE ||
        pci.BaseClass != 0x02 || pci.SubClass != 0x80 ||
        pci.u.type0.SubVendorID != 0x8086 || pci.u.type0.SubSystemID != 0x0244)
        return STATUS_DEVICE_CONFIGURATION_ERROR;

    low = pci.u.type0.BaseAddresses[0];
    width = (low >> 1) & 3;
    /* A non-prefetchable 32- or 64-bit memory BAR. I/O ports and ROM are ineligible. */
    if ((low & 9) != 0 || (width != 0 && width != 2))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    Target->Vendor = pci.VendorID;
    Target->Product = pci.DeviceID;
    Target->Revision = pci.RevisionID;
    Target->SubsystemVendor = pci.u.type0.SubVendorID;
    Target->Subsystem = pci.u.type0.SubSystemID;
    *BarAddress = low & 0xfffffff0u;
    if (width == 2) *BarAddress |= (ULONGLONG)pci.u.type0.BaseAddresses[1] << 32;
    return *BarAddress != 0 ? STATUS_SUCCESS : STATUS_DEVICE_CONFIGURATION_ERROR;
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, MarcoDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}

_Use_decl_annotations_
NTSTATUS MarcoDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS callbacks;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFDEVICE device;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Driver);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&callbacks);
    callbacks.EvtDevicePrepareHardware = MarcoPrepareHardware;
    callbacks.EvtDeviceReleaseHardware = MarcoReleaseHardware;
    callbacks.EvtDeviceD0Entry = MarcoD0Entry;
    callbacks.EvtDeviceD0Exit = MarcoD0Exit;
    callbacks.EvtDeviceD0EntryPostInterruptsEnabled = MarcoD0Post;
    callbacks.EvtDeviceD0ExitPreInterruptsDisabled = MarcoD0PreExit;
    callbacks.EvtDeviceQueryRemove = MarcoQueryRemove;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &callbacks);
#if !defined(MARCO_AX101_ALIVE_ONLY)
    MarcoInitDiscoveryControl(DeviceInit);
#endif
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, MARCO_DEVICE_CONTEXT);
    status = WdfDeviceCreate(&DeviceInit, &attributes, &device);
    if (!NT_SUCCESS(status)) return status;
    /* Shutdown always revokes the discovery lease, including on a probe
     * that never creates a user-mode control interface or allocates a port. */
    KeInitializeSpinLock(&MarcoGetContext(device)->Firmware.Radio.DiscoveryLease.Lock);
    status = MarcoFirmwareInit(device, &MarcoGetContext(device)->Firmware);
#if defined(MARCO_AX101_ALIVE_ONLY)
    return status;
#else
    if (!NT_SUCCESS(status)) return status;
    return MarcoCreateDiscoveryControl(device,&MarcoGetContext(device)->Firmware.Radio.DiscoveryLease,
        &MarcoGetContext(device)->Firmware.Radio.Cancel);
#endif
}

_Use_decl_annotations_
NTSTATUS MarcoPrepareHardware(WDFDEVICE Device, WDFCMRESLIST Raw, WDFCMRESLIST Translated)
{
    MARCO_DEVICE_CONTEXT* context = MarcoGetContext(Device);
    PHYSICAL_ADDRESS assigned = {0};
    ULONGLONG barAddress;
    ULONG index, count;
    BOOLEAN found = FALSE;
    NTSTATUS status;

    /* Windows may retain device properties across a reboot. Clear any older sample first. */
    status = MarcoForgetFirmware(Device, &context->Firmware, "PrepareHardware");
    if (!NT_SUCCESS(status)) return status;
    /* PnP owns these interface references. The worker can call them during
     * shutdown without issuing a fresh PnP request while holding its mutex. */
    {
        BUS_INTERFACE_STANDARD bus = {0};
        DEVICE_RESET_INTERFACE_STANDARD reset = {0};
        USHORT resetSize = (USHORT)RTL_SIZEOF_THROUGH_FIELD(DEVICE_RESET_INTERFACE_STANDARD, Reserved);
        status = WdfFdoQueryForInterface(Device, &GUID_BUS_INTERFACE_STANDARD, (PINTERFACE)&bus, sizeof(bus), 1, NULL);
        if (!NT_SUCCESS(status)) return status;
        context->Bus = bus;
        if (NT_SUCCESS(WdfFdoQueryForInterface(Device, &GUID_DEVICE_RESET_INTERFACE_STANDARD,
            (PINTERFACE)&reset, resetSize, 1, NULL))) context->Reset = reset;
    }
    status = ReadTargetBar0(Device, &context->Pci, &barAddress);
    if (!NT_SUCCESS(status)) return status;
    count = WdfCmResourceListGetCount(Raw);
    if (count != WdfCmResourceListGetCount(Translated) || context->IdentityRegisters != NULL)
        return STATUS_DEVICE_CONFIGURATION_ERROR;

    for (index = 0; index < count; ++index) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR raw = WdfCmResourceListGetDescriptor(Raw, index);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR translated = WdfCmResourceListGetDescriptor(Translated, index);
        if (raw == NULL || translated == NULL) return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (raw->Type != CmResourceTypeMemory ||
            (ULONGLONG)raw->u.Memory.Start.QuadPart != barAddress) continue;
        if (found || translated->Type != CmResourceTypeMemory ||
            raw->u.Memory.Length < AX101_BOOT_WINDOW_SIZE ||
            translated->u.Memory.Length != raw->u.Memory.Length ||
            translated->u.Memory.Start.QuadPart <= 0 ||
            (translated->u.Memory.Start.QuadPart & (sizeof(ULONG) - 1)) != 0)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        found = TRUE;
        assigned = translated->u.Memory.Start;
    }
    if (!found) return STATUS_DEVICE_CONFIGURATION_ERROR;
    context->IdentityRegisters = (PUCHAR)MmMapIoSpaceEx(assigned,
        AX101_BOOT_WINDOW_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
    if (!context->IdentityRegisters) return STATUS_INSUFFICIENT_RESOURCES;
    context->Firmware.Radio.Bar = context->IdentityRegisters;
    context->Firmware.Radio.BarBytes = AX101_BOOT_WINDOW_SIZE;
    context->Firmware.Radio.InterruptResources = MarcoIrqPrepare(&context->Firmware.Radio.Irq,
        Raw, Translated, context->IdentityRegisters, AX101_BOOT_WINDOW_SIZE);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS MarcoD0Entry(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState)
{
    MARCO_DEVICE_CONTEXT* context = MarcoGetContext(Device);
    MARCO_PCI_ID* pci = &context->Pci;
    PUCHAR registers = context->IdentityRegisters;
    MarcoAx101Profile profile;
    MARCO_AX101_OBSERVATION_V2 sample = {{'M', 'D', 'A', '2'}, 2, 0, 0,
        {0}, {0}, MarcoFirmwarePending, STATUS_PENDING};
    UNREFERENCED_PARAMETER(PreviousState);
    if (registers == NULL) return STATUS_DEVICE_NOT_READY;
    sample.SiliconRevision = READ_REGISTER_ULONG((PULONG)(registers + AX101_SILICON_REVISION_OFFSET));
    sample.RadioIdentity = READ_REGISTER_ULONG((PULONG)(registers + AX101_RADIO_IDENTITY_OFFSET));
    profile = MarcoAx101ResolveProfile(pci->Vendor, pci->Product, pci->SubsystemVendor,
        pci->Subsystem, pci->Revision, sample.SiliconRevision, sample.RadioIdentity);
    if (profile != MarcoAx101ProfileSoHr1 && profile != MarcoAx101ProfileSofHr1)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    KeQuerySystemTimePrecise(&sample.SampleUtcFileTime);
    sample.ObservedUtcFileTime = sample.SampleUtcFileTime;
    context->Profile = profile;
    context->Initial = sample;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS MarcoD0Post(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState)
{
    MARCO_DEVICE_CONTEXT* context = MarcoGetContext(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&context->Firmware.Radio.Cancel, 0);
    return MarcoQueueFirmware(Device, &context->Firmware, context->Profile, &context->Initial);
}

_Use_decl_annotations_
NTSTATUS MarcoD0PreExit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState)
{
    MARCO_FIRMWARE_STATE *state = &MarcoGetContext(Device)->Firmware;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(TargetState);
    status = MarcoForgetFirmware(Device, state, "D0ExitPreInterruptsDisabled");
    WdfWorkItemFlush(state->WorkItem);
    if (state->Radio.Irq.RuntimeWork) WdfWorkItemFlush(state->Radio.Irq.RuntimeWork);
    return status;
}

_Use_decl_annotations_
NTSTATUS MarcoD0Exit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState)
{
    UNREFERENCED_PARAMETER(TargetState);
    UNREFERENCED_PARAMETER(Device);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS MarcoReleaseHardware(WDFDEVICE Device, WDFCMRESLIST Translated)
{
    MARCO_DEVICE_CONTEXT* context = MarcoGetContext(Device);
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Translated);
    status = MarcoForgetFirmware(Device, &context->Firmware, "ReleaseHardware");
    WdfWorkItemFlush(context->Firmware.WorkItem);
    if (context->Firmware.Radio.Irq.RuntimeWork) WdfWorkItemFlush(context->Firmware.Radio.Irq.RuntimeWork);
    MarcoIrqRelease(&context->Firmware.Radio.Irq);
    context->Firmware.Radio.Bar = NULL;
    context->Firmware.Radio.BarBytes = 0;
    context->Firmware.Radio.InterruptResources = FALSE;
    if (context->IdentityRegisters != NULL) {
        MmUnmapIoSpace(context->IdentityRegisters, AX101_BOOT_WINDOW_SIZE);
        context->IdentityRegisters = NULL;
    }
    if (context->Reset.InterfaceDereference) context->Reset.InterfaceDereference(context->Reset.Context);
    if (context->Bus.InterfaceDereference) context->Bus.InterfaceDereference(context->Bus.Context);
    RtlZeroMemory(&context->Reset, sizeof(context->Reset));
    RtlZeroMemory(&context->Bus, sizeof(context->Bus));
    return status;
}

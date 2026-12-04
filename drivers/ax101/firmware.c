/* SPDX-License-Identifier: GPL-3.0-only */
#include "firmware.h"
#include <bcrypt.h>
#include "firmware_layout.h"
#include "boot_buffers.h"

/* linux-firmware 22a6c7dcc1d90b6026c56e168aad2d812e3bf54b; FreeBSD ports
 * 24919c784d2345c80dcf65b6444be15dea087c3e independently lists the same digest. */
#define MARCO_IMAGE_BYTES 1530736u
#define MARCO_FIRMWARE_TAG 'fDcM'
static const UCHAR ExpectedHash[32] = {
    0xac,0x87,0x44,0x41,0x45,0x35,0xed,0xa6,0x90,0xad,0xec,0x05,0xea,0x81,0x2d,0xe1,
    0x5d,0xeA,0xae,0xb9,0xae,0xd5,0x75,0x50,0x6a,0x92,0x68,0x41,0x9a,0x0e,0x01,0x58
};
typedef struct _MARCO_FIRMWARE_IMAGE {
    MarcoAx101FirmwareLayout Layout;
    UCHAR Bytes[MARCO_IMAGE_BYTES];
} MARCO_FIRMWARE_IMAGE;

typedef struct _MARCO_FIRMWARE_WORK {
    MARCO_FIRMWARE_STATE* State;
} MARCO_FIRMWARE_WORK;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_FIRMWARE_WORK, MarcoGetWork)
EVT_WDF_WORKITEM MarcoReadFirmwareWork;
#if !defined(MARCO_AX101_ALIVE_ONLY)
static EVT_WDF_WORKITEM MarcoRuntimeWork;
static EVT_WDF_TIMER MarcoRuntimeTick;
#endif

static NTSTATUS SetObservation(WDFDEVICE Device, MARCO_AX101_OBSERVATION_V3* Sample,
    const MARCO_RADIO_BOOT *Radio)
{
    WDF_DEVICE_PROPERTY_DATA property;
#if !defined(MARCO_AX101_ALIVE_ONLY)
    MARCO_AX101_OBSERVATION_V8 full = {0};
    MARCO_AX101_OBSERVATION_V6 *observation = &full.Prior;
    MARCO_AX101_OBSERVATION_V5 *record = &observation->Prior;
#endif
    WDF_DEVICE_PROPERTY_DATA_INIT(&property, &MarcoDropAx101IdentityProperty);
    if (Sample == NULL)
        return WdfDeviceAssignProperty(Device, &property, DEVPROP_TYPE_EMPTY, 0, NULL);
#if defined(MARCO_AX101_ALIVE_ONLY)
    /* The standard v3 record contains exactly the D0 identity and ALIVE reply.
     * No NVM, channel or runtime fields are valid in this build. */
    UNREFERENCED_PARAMETER(Radio);
    return WdfDeviceAssignProperty(Device, &property, DEVPROP_TYPE_BINARY, sizeof(*Sample), Sample);
#else
    record->Prior.Prior = *Sample;
    record->Prior.Prior.Base.Magic[3] = '8';
    record->Prior.Prior.Base.Version = 8;
    if (Radio && (Sample->Base.Stage == MarcoFirmwareAliveReceived || Sample->Base.Stage == MarcoDeviceStopUnconfirmed))
        full.Runtime = Radio->Runtime;
    if (Radio && Sample->Base.Stage == MarcoFirmwareAliveReceived) {
        record->Prior.Init = Radio->Init;
        if (Radio->Init.Result == MarcoInitNvmRead) record->Antenna = Radio->Antenna;
        if (record->Antenna.AppliedTxChains) {
            record->BtModules = Radio->BtModules;
            record->BtStatus = Radio->BtStatus;
            if (record->BtModules) {
                record->SocXtalUs = Radio->SocXtalUs;
                record->SocStatus = Radio->SocStatus;
                if (record->SocXtalUs) {
                    observation->CurrentMccStatus = Radio->CurrentMccStatus;
                    observation->CurrentMcc = Radio->CurrentMcc;
                }
            }
        }
    }
    return WdfDeviceAssignProperty(Device, &property, DEVPROP_TYPE_BINARY, sizeof(full), &full);
#endif
}

/* Only this fixed leaf in our installed driver package is eligible. Keep the
 * same non-share-write handle from the length check through the complete read. */
static NTSTATUS OpenImage(WDFDEVICE Device, HANDLE* File, MARCO_FIRMWARE_OBSERVATION* Stage)
{
    HANDLE directory;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK io;
    UNICODE_STRING leaf = RTL_CONSTANT_STRING(L"iwlwifi-so-a0-hr-b0-89.ucode");
    NTSTATUS status = IoGetDriverDirectory(WdfDriverWdmGetDriverObject(WdfDeviceGetDriver(Device)),
        DriverDirectoryImage, 0, &directory);
    if (!NT_SUCCESS(status)) return status;
    InitializeObjectAttributes(&attributes, &leaf, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        directory, NULL);
    status = ZwOpenFile(File, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes,
        &io, FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT);
    ZwClose(directory);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_NO_SUCH_FILE)
        *Stage = MarcoFirmwareFileMissing;
    else if (status == STATUS_REPARSE_POINT_ENCOUNTERED || status == STATUS_FILE_IS_A_DIRECTORY)
        *Stage = MarcoFirmwareRejected;
    return status;
}

static NTSTATUS ReadImage(WDFDEVICE Device, MarcoAx101Profile Profile, MARCO_FIRMWARE_IMAGE** Result,
    MARCO_FIRMWARE_OBSERVATION* Stage)
{
    HANDLE file;
    FILE_STANDARD_INFORMATION standard;
    FILE_BASIC_INFORMATION basic;
    MARCO_FIRMWARE_IMAGE* image = NULL;
    IO_STATUS_BLOCK io;
    UCHAR digest[sizeof(ExpectedHash)];
    NTSTATUS status;
    *Result = NULL;
    *Stage = MarcoFirmwareReadFailed;
    status = OpenImage(Device, &file, Stage);
    if (!NT_SUCCESS(status)) return status;
    status = ZwQueryInformationFile(file, &io, &basic, sizeof(basic), FileBasicInformation);
    if (!NT_SUCCESS(status)) goto Close;
    if (basic.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) {
        status = STATUS_INVALID_IMAGE_FORMAT;
        *Stage = MarcoFirmwareRejected;
        goto Close;
    }
    status = ZwQueryInformationFile(file, &io, &standard, sizeof(standard), FileStandardInformation);
    if (!NT_SUCCESS(status)) goto Close;
    if (standard.EndOfFile.QuadPart != MARCO_IMAGE_BYTES) {
        status = STATUS_INVALID_IMAGE_FORMAT;
        *Stage = MarcoFirmwareRejected;
        goto Close;
    }

    image = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*image), MARCO_FIRMWARE_TAG);
    if (image == NULL) { status = STATUS_INSUFFICIENT_RESOURCES; goto Close; }
    status = ZwReadFile(file, NULL, NULL, NULL, &io, image->Bytes, MARCO_IMAGE_BYTES, NULL, NULL);
    if (!NT_SUCCESS(status)) goto Close;
    if (io.Information != MARCO_IMAGE_BYTES) { status = STATUS_END_OF_FILE; goto Close; }
    status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, image->Bytes, MARCO_IMAGE_BYTES, digest, sizeof(digest));
    if (!NT_SUCCESS(status)) goto Close;
    if (RtlCompareMemory(digest, ExpectedHash, sizeof(digest)) != sizeof(digest)) {
        status = STATUS_IMAGE_CHECKSUM_MISMATCH;
        *Stage = MarcoFirmwareRejected;
        goto Close;
    }
    if (!MarcoAx101ReadFirmwareLayout(Profile, image->Bytes, MARCO_IMAGE_BYTES, &image->Layout)) {
        status = STATUS_INVALID_IMAGE_FORMAT;
        *Stage = MarcoFirmwareRejected;
        goto Close;
    }
    *Result = image;
    *Stage = MarcoFirmwareValidated;
    image = NULL;
    status = STATUS_SUCCESS;
Close:
    if (image != NULL) ExFreePoolWithTag(image, MARCO_FIRMWARE_TAG);
    ZwClose(file);
    return status;
}

NTSTATUS MarcoFirmwareInit(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State)
{
    WDF_WORKITEM_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;
    NTSTATUS status;
    KeInitializeMutex(&State->Mutex, 0);
    status = MarcoIrqCreate(Device, &State->Radio.Irq);
    if (!NT_SUCCESS(status)) return status;
    /* Identity and file diagnostics remain available if Windows cannot
     * allocate a DMA enabler for this device. */
    State->DmaEnablerStatus = MarcoBootCreateEnabler(Device, &State->DmaEnabler);
    WDF_WORKITEM_CONFIG_INIT(&config, MarcoReadFirmwareWork);
    config.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, MARCO_FIRMWARE_WORK);
    attributes.ParentObject = Device;
    status = WdfWorkItemCreate(&config, &attributes, &State->WorkItem);
    if (!NT_SUCCESS(status)) return status;
    MarcoGetWork(State->WorkItem)->State = State;
#if !defined(MARCO_AX101_ALIVE_ONLY)
    WDF_TIMER_CONFIG timer;
    WDF_WORKITEM_CONFIG_INIT(&config, MarcoRuntimeWork);
    config.AutomaticSerialization = FALSE;
    status = WdfWorkItemCreate(&config, &attributes, &State->Radio.Irq.RuntimeWork);
    if (!NT_SUCCESS(status)) return status;
    MarcoGetWork(State->Radio.Irq.RuntimeWork)->State = State;
    /* For lost command deadlines and publishing the final quiet batch. The
     * timer cannot trigger a DMA drain; only RX interrupts and initial handoff can. */
    WDF_TIMER_CONFIG_INIT(&timer, MarcoRuntimeTick);
    timer.AutomaticSerialization = FALSE;
    timer.UseHighResolutionTimer = WdfTrue;
    status = WdfTimerCreate(&timer, &attributes, &State->RuntimeTimer);
    if (NT_SUCCESS(status)) MarcoGetWork(State->RuntimeTimer)->State = State;
#endif
    return status;
}

NTSTATUS MarcoQueueFirmware(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State,
    MarcoAx101Profile Profile, const MARCO_AX101_OBSERVATION_V2* Sample)
{
    NTSTATUS status;
    KeWaitForSingleObject(&State->Mutex, Executive, KernelMode, FALSE, NULL);
    if (State->Active || State->Radio.NicTouched || State->Radio.Exposed || State->BootBuffers) {
        KeReleaseMutex(&State->Mutex, FALSE);
        return STATUS_INVALID_DEVICE_STATE;
    }
    RtlZeroMemory(&State->Sample, sizeof(State->Sample));
    State->Sample.Base = *Sample;
    State->Sample.Base.Magic[3] = '3';
    State->Sample.Base.Version = 3;
    status = SetObservation(Device, &State->Sample, NULL);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
            "MarcoDropAx101: publishing initial D0 observation failed (0x%08lx)\n", (ULONG)status);
        KeReleaseMutex(&State->Mutex, FALSE);
        return status;
    }
    State->Generation++;
    State->Active = TRUE;
    State->Profile = Profile;
    if (!State->WorkerScheduled) {
        State->WorkerScheduled = TRUE;
        WdfWorkItemEnqueue(State->WorkItem);
    }
    KeReleaseMutex(&State->Mutex, FALSE);
    return STATUS_SUCCESS;
}

NTSTATUS MarcoForgetFirmware(WDFDEVICE Device, MARCO_FIRMWARE_STATE* State, const char* Reason)
{
    NTSTATUS status;
    InterlockedExchange(&State->Radio.Cancel,1);
    MarcoDiscoveryEndGeneration(&State->Radio.DiscoveryLease);
    MarcoIrqCancelWait(&State->Radio.Irq);
    KeWaitForSingleObject(&State->Mutex, Executive, KernelMode, FALSE, NULL);
    /* Boot may already have passed its pre-arm check when PnP set Cancel.
     * Close the handoff again under exclusive ownership before joining work. */
    MarcoIrqCancelWait(&State->Radio.Irq);
    if (State->RuntimeTimer) WdfTimerStop(State->RuntimeTimer, TRUE);
    State->Active = FALSE;
    State->Generation++;
    status = SetObservation(Device, NULL, NULL);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_NOT_FOUND) status = STATUS_SUCCESS;
    if (!NT_SUCCESS(status))
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
            "MarcoDropAx101: %s could not clear last observation (0x%08lx)\n", Reason, (ULONG)status);
    if (State->Radio.NicTouched || State->Radio.Exposed || State->Radio.IrqArmed || State->Radio.Rx || State->Radio.Control) {
        NTSTATUS stop = MarcoStopRadioBoot(Device, &State->Radio);
        if (stop != STATUS_SUCCESS) {
            status = stop;
            if (State->Radio.Runtime.Generation) MarcoRadioFault(&State->Radio,stop);
        }
    }
    if (!State->Radio.Exposed && State->BootBuffers != NULL) {
        MarcoBootReleaseBuffers(State->BootBuffers);
        State->BootBuffers = NULL;
    }
    if (!State->Radio.Exposed) {
        RtlZeroMemory(&State->Radio.Runtime,sizeof(State->Radio.Runtime));
        RtlZeroMemory(&State->Radio.DiscoveryTx,sizeof(State->Radio.DiscoveryTx));
    }
    RtlZeroMemory(&State->Sample, sizeof(State->Sample));
    KeReleaseMutex(&State->Mutex, FALSE);
    return status;
}

#if !defined(MARCO_AX101_ALIVE_ONLY)
_Use_decl_annotations_
static void MarcoRuntimeTick(WDFTIMER timer)
{
    MARCO_AX101_IRQ *irq = &MarcoGetWork(timer)->State->Radio.Irq;
    if (InterlockedCompareExchange(&irq->RuntimeEnabled,0,0)) WdfWorkItemEnqueue(irq->RuntimeWork);
}

/* The dispatcher mutex serializes RX ownership, property writes, callbacks
 * requeued by the DPC, and power teardown. No thread stays blocked in D0. */
_Use_decl_annotations_
static void MarcoRuntimeWork(WDFWORKITEM work)
{
    MARCO_FIRMWARE_STATE *s = MarcoGetWork(work)->State;
    WDFDEVICE device = (WDFDEVICE)WdfWorkItemGetParentObject(work);
    MARCO_RADIO_BOOT *radio = &s->Radio;
    KeWaitForSingleObject(&s->Mutex,Executive,KernelMode,FALSE,NULL);
    if (s->Active && s->Generation == radio->Runtime.Generation &&
        InterlockedCompareExchange(&radio->Irq.RuntimeEnabled,0,0) && !InterlockedCompareExchange(&radio->Cancel,0,0)) {
        NTSTATUS status = MarcoServiceRadio(radio);
        if (status != STATUS_SUCCESS) {
            NTSTATUS stop;
            InterlockedExchange(&radio->Irq.RuntimeEnabled,0);
            WdfTimerStop(s->RuntimeTimer,FALSE);
            MarcoRadioFault(radio,status);
            stop = MarcoStopRadioBoot(device,radio);
            if (stop != STATUS_SUCCESS) {
                s->Sample.Base.Stage = MarcoDeviceStopUnconfirmed;
                s->Sample.Base.FirmwareStatus = stop;
                RtlZeroMemory(&s->Sample.AliveVersion,sizeof(s->Sample)-FIELD_OFFSET(MARCO_AX101_OBSERVATION_V3,AliveVersion));
                WdfDeviceSetFailed(device,WdfDeviceFailedNoRestart);
            } else if (s->BootBuffers) {
                MarcoBootReleaseBuffers(s->BootBuffers); s->BootBuffers = NULL;
            }
        }
        if (RtlCompareMemory(&s->PublishedRuntime,&radio->Runtime,sizeof(radio->Runtime)) != sizeof(radio->Runtime) &&
            (s->PublishedRuntime.Phase != radio->Runtime.Phase || KeQueryInterruptTime()-s->PublishedAt >= 1000 * 10000)) {
            /* Firmware observation time belongs to ALIVE; runtime counters
             * refer to the separately identified generation. */
            if (NT_SUCCESS(SetObservation(device,&s->Sample,radio))) {
                s->PublishedRuntime = radio->Runtime; s->PublishedAt = KeQueryInterruptTime();
            }
        }
        if (status == STATUS_SUCCESS && InterlockedCompareExchange(&radio->Irq.RuntimeEnabled,0,0)) {
            BOOLEAN discovery = radio->Runtime.Phase == MarcoRuntimeListening &&
                (radio->Runtime.DiscoveryState == 3 ||
                MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease,s->Generation) != 0);
            LONGLONG delay=WDF_REL_TIMEOUT_IN_MS(discovery ? 15 : 1000);
            if (discovery) {
                ULONGLONG counter, now=KeQueryInterruptTimePrecise(&counter);
                unsigned slot,left;
                uint16_t aw;
                if (!radio->HeardPeer.generation && radio->DiscoveryTx.ClockStarted &&
                    now/10u>=radio->DiscoveryTx.EpochUs) {
                    left=MarcoPeerSlotUs-(unsigned)((now/10u-radio->DiscoveryTx.EpochUs)%MarcoPeerSlotUs);
                    if (left<15000u) delay=-(LONGLONG)(left*10u);
                } else if (radio->HeardPeer.schedule.directMaster && MarcoHeardCurrent(&radio->HeardPeer,s->Generation,now) &&
                    MarcoHeardPosition(&radio->HeardPeer.schedule,
                        (uint32_t)((now-radio->HeardPeer.seen100ns)/10u),&slot,&left,&aw) && left<15000u)
                    delay=-(LONGLONG)(left*10u);
            }
            WdfTimerStart(s->RuntimeTimer,delay);
        }
    }
    KeReleaseMutex(&s->Mutex,FALSE);
}

#endif

_Use_decl_annotations_
void MarcoReadFirmwareWork(WDFWORKITEM WorkItem)
{
    MARCO_FIRMWARE_STATE* state = MarcoGetWork(WorkItem)->State;
    WDFDEVICE device = (WDFDEVICE)WdfWorkItemGetParentObject(WorkItem);
    KeWaitForSingleObject(&state->Mutex, Executive, KernelMode, FALSE, NULL);
    while (state->Active) {
        ULONGLONG generation = state->Generation;
        MarcoAx101Profile profile = state->Profile;
        MARCO_FIRMWARE_IMAGE* candidate = NULL;
        MARCO_FIRMWARE_OBSERVATION stage;
        NTSTATUS status;
        KeReleaseMutex(&state->Mutex, FALSE);
        /* File I/O is outside PnP power callbacks and holds no device lock. */
        status = ReadImage(device, profile, &candidate, &stage);
        KeWaitForSingleObject(&state->Mutex, Executive, KernelMode, FALSE, NULL);
        if (generation == state->Generation && state->Active) {
            NTSTATUS publishStatus;
            MARCO_AX101_BOOT_BUFFERS* buffers = NULL;
            if (stage == MarcoFirmwareValidated) {
                /* Serialize allocations with D0 exit. Only the pinned image
                 * from this D0 generation can reach the device's DMA enabler. */
                status = state->DmaEnablerStatus;
                if (NT_SUCCESS(status)) {
                    status = MarcoBootStageFirmware(state->DmaEnabler, profile,
                        candidate->Bytes, sizeof(candidate->Bytes), &candidate->Layout, &buffers);
                }
                stage = NT_SUCCESS(status) ? MarcoFirmwareHostBuffersPrepared :
                    MarcoFirmwareBufferPreparationFailed;
            }
            if (stage == MarcoFirmwareHostBuffersPrepared) {
                MarcoAx101AliveInfo alive;
                /* The executable bootstrap is qualified for this SoF/HR1
                 * stepping. The older So/HR1 target retains host staging. */
                if (profile == MarcoAx101ProfileSofHr1 &&
                    state->Sample.Base.SiliconRevision == 0x430 &&
                    state->Sample.Base.RadioIdentity == 0x0010c000) {
                    status = MarcoRunRadioBoot(device, &state->Radio, state->DmaEnabler,
                        state->Sample.Base.SiliconRevision, buffers,
                        &candidate->Layout, generation, &alive, &stage);
                    if (!state->RuntimeTimer || state->Radio.Runtime.Phase == MarcoRuntimeInactive) {
                        NTSTATUS stop = MarcoStopRadioBoot(device, &state->Radio);
                        if (stop != STATUS_SUCCESS) { stage = MarcoDeviceStopUnconfirmed; status = stop; }
                    }
                    if (stage == MarcoFirmwareAliveReceived && status == STATUS_SUCCESS) {
                        state->Sample.AliveVersion = candidate->Layout.aliveNotificationVersion;
                        state->Sample.AliveStatus = alive.status;
                        state->Sample.AliveFlags = alive.flags;
                        state->Sample.UmacMajor = alive.umacMajor;
                        state->Sample.UmacMinor = alive.umacMinor;
                        RtlCopyMemory(state->Sample.LmacMajor, alive.lmacMajor, sizeof(alive.lmacMajor));
                        RtlCopyMemory(state->Sample.LmacMinor, alive.lmacMinor, sizeof(alive.lmacMinor));
                    }
                }
            }
            state->Sample.Base.Stage = stage;
            state->Sample.Base.FirmwareStatus = status;
            KeQuerySystemTimePrecise(&state->Sample.Base.ObservedUtcFileTime);
            publishStatus = SetObservation(device, &state->Sample, &state->Radio);
            if (!NT_SUCCESS(publishStatus)) {
                DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                    "MarcoDropAx101: publishing firmware stage %lu (firmware 0x%08lx) failed (0x%08lx)\n",
                    (ULONG)stage, (ULONG)status, (ULONG)publishStatus);
            } else if (stage != MarcoFirmwareAliveReceived && stage != MarcoFirmwareHostBuffersPrepared) {
                DbgPrintEx(DPFLTR_IHVNETWORK_ID,
                    stage == MarcoFirmwareFileMissing ? DPFLTR_INFO_LEVEL : DPFLTR_WARNING_LEVEL,
                    "MarcoDropAx101: firmware stage %lu completed with status 0x%08lx\n",
                    (ULONG)stage, (ULONG)status);
            }
            if (state->Radio.Exposed || (NT_SUCCESS(publishStatus) && stage == MarcoFirmwareHostBuffersPrepared)) {
                state->BootBuffers = buffers;
                buffers = NULL;
            }
            if (state->RuntimeTimer && state->Radio.Runtime.Generation == generation && state->Radio.Runtime.Phase == MarcoRuntimeControl &&
                !InterlockedCompareExchange(&state->Radio.Cancel,0,0)) {
                state->PublishedRuntime = state->Radio.Runtime;
                state->PublishedAt = KeQueryInterruptTime();
                InterlockedExchange(&state->Radio.Irq.RuntimeEnabled,1);
                /* Always enqueue once: a DPC could have fired before ownership
                 * was handed over. The first drain also processes that batch. */
                WdfWorkItemEnqueue(state->Radio.Irq.RuntimeWork);
                WdfTimerStart(state->RuntimeTimer,WDF_REL_TIMEOUT_IN_MS(1000));
            } else if (state->Radio.Exposed && stage == MarcoDeviceStopUnconfirmed)
                WdfDeviceSetFailed(device, WdfDeviceFailedNoRestart);
            if (buffers != NULL) MarcoBootReleaseBuffers(buffers);
            if (candidate != NULL) ExFreePoolWithTag(candidate, MARCO_FIRMWARE_TAG);
            break;
        }
        /* A suspend/remove raced the read. Discard its generation even if the
         * same device is back in D0; the new generation gets a fresh read. */
        if (candidate != NULL) ExFreePoolWithTag(candidate, MARCO_FIRMWARE_TAG);
    }
    state->WorkerScheduled = FALSE;
    KeReleaseMutex(&state->Mutex, FALSE);
}

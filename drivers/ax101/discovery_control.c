/* SPDX-License-Identifier: GPL-3.0-only */
#include "discovery_control.h"
#include "peer_port_io.h"

static const GUID DiscoveryInterface =
    {0x7ff1c64e,0x227a,0x4f6f,{0x98,0xb1,0x44,0x78,0x53,0x4b,0xf0,0xe1}};
#define MARCO_PORT_CTL(op) CTL_CODE(FILE_DEVICE_UNKNOWN,(op),METHOD_BUFFERED,FILE_WRITE_DATA)
#define MARCO_RENEW_DISCOVERY MARCO_PORT_CTL(0x80a)

typedef struct _DISCOVERY_DEVICE { MARCO_DISCOVERY_LEASE *Lease; } DISCOVERY_DEVICE;
typedef struct _DISCOVERY_FILE { ULONGLONG Epoch; } DISCOVERY_FILE;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DISCOVERY_DEVICE, DiscoveryDevice)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DISCOVERY_FILE, DiscoveryFile)
static EVT_WDF_DEVICE_FILE_CREATE OnFileCreate;
static EVT_WDF_FILE_CLEANUP OnFileCleanup;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL OnControl;

/* The boot worker can race D0PreExit between its initialization check and
 * opening a generation. PnP sets Cancel before acquiring this lock to revoke.
 * The pointer has the lifetime of the device, just like the lease itself. */
static BOOLEAN Cancelling(MARCO_DISCOVERY_LEASE *lease)
{
    return !lease->RadioCancel || InterlockedCompareExchange(lease->RadioCancel,0,0) != 0;
}

#include "peer_port_owner.h"

void MarcoDiscoveryOpenGeneration(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation)
{
    KIRQL old;
    KeAcquireSpinLock(&lease->Lock,&old);
    MarcoPortDiscard(lease->Port);
    MarcoLeaseStart(&lease->State,Cancelling(lease) ? 0 : generation);
    KeReleaseSpinLock(&lease->Lock,old);
}

void MarcoDiscoveryEndGeneration(MARCO_DISCOVERY_LEASE *lease)
{
    KIRQL old;
    KeAcquireSpinLock(&lease->Lock,&old);
    MarcoPortDiscard(lease->Port);
    MarcoLeaseStop(&lease->State);
    KeReleaseSpinLock(&lease->Lock,old);
}

ULONGLONG MarcoDiscoveryLeaseUntil(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation)
{
    KIRQL old;
    ULONGLONG until = 0;
    KeAcquireSpinLock(&lease->Lock,&old);
    if (!Cancelling(lease)) until = MarcoLeaseUntil(&lease->State,generation,KeQueryInterruptTime());
    KeReleaseSpinLock(&lease->Lock,old);
    return until;
}

BOOLEAN MarcoDiscoveryTryBeginPublish(MARCO_DISCOVERY_LEASE *lease, ULONGLONG generation,
    ULONGLONG validThrough100ns, KIRQL *oldIrql)
{
    KeAcquireSpinLock(&lease->Lock,oldIrql);
    if (!Cancelling(lease) && MarcoLeaseCanPublish(&lease->State,generation,KeQueryInterruptTime(),validThrough100ns)) return TRUE;
    KeReleaseSpinLock(&lease->Lock,*oldIrql);
    return FALSE;
}

void MarcoDiscoveryEndPublish(MARCO_DISCOVERY_LEASE *lease, KIRQL oldIrql)
{
    KeReleaseSpinLock(&lease->Lock,oldIrql);
}

_Use_decl_annotations_
static void OnFileCreate(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    MARCO_DISCOVERY_LEASE *lease = DiscoveryDevice(device)->Lease;
    PCUNICODE_STRING name = WdfFileObjectGetFileName(file);
    KIRQL old;
    NTSTATUS status = STATUS_DEVICE_NOT_READY;
    if (name && name->Length) status = STATUS_OBJECT_NAME_INVALID;
    else {
        KeAcquireSpinLock(&lease->Lock,&old);
        if (!Cancelling(lease) && lease->State.generation) {
            DiscoveryFile(file)->Epoch = lease->State.fileEpoch;
            status = STATUS_SUCCESS;
        }
        KeReleaseSpinLock(&lease->Lock,old);
    }
    WdfRequestComplete(request,status);
}

_Use_decl_annotations_
static void OnFileCleanup(WDFFILEOBJECT file)
{
    MARCO_DISCOVERY_LEASE *lease = DiscoveryDevice(WdfFileObjectGetDevice(file))->Lease;
    KIRQL old;
    KeAcquireSpinLock(&lease->Lock,&old);
    ClosePortFileLocked(lease,(uintptr_t)file);
    DiscoveryFile(file)->Epoch = 0;
    KeReleaseSpinLock(&lease->Lock,old);
}

_Use_decl_annotations_
static void OnControl(WDFQUEUE queue, WDFREQUEST request, size_t output, size_t input, ULONG code)
{
    MARCO_DISCOVERY_LEASE *lease = DiscoveryDevice(WdfIoQueueGetDevice(queue))->Lease;
    WDFFILEOBJECT file = WdfRequestGetFileObject(request);
    KIRQL old;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T used=0;
    if (code == MARCO_RENEW_DISCOVERY) {
        if (input || output || !file) status = STATUS_INVALID_PARAMETER;
        else {
            MarcoRenewResult result;
            KeAcquireSpinLock(&lease->Lock,&old);
            result=RenewPortFileLocked(lease,(uintptr_t)file,DiscoveryFile(file)->Epoch,KeQueryInterruptTime());
            switch (result) {
            case MarcoRenewOk: status = STATUS_SUCCESS; break;
            case MarcoRenewBusy: status = STATUS_SHARING_VIOLATION; break;
            case MarcoRenewOverflow: status = STATUS_INTEGER_OVERFLOW; break;
            default: status = STATUS_DEVICE_NOT_READY; break;
            }
            KeReleaseSpinLock(&lease->Lock,old);
        }
    } else if (code==MARCO_PORT_CTL(MarcoPortQuery) || code==MARCO_PORT_CTL(MarcoPortRead) ||
        code==MARCO_PORT_CTL(MarcoPortWrite) || code==MARCO_PORT_CTL(MarcoPortOpenOutbound) ||
        code==MARCO_PORT_CTL(MarcoPortCloseOutbound)) {
        void *src=NULL,*dst=NULL;
        unsigned op=(code>>2)&0xfffu;
        status=STATUS_INVALID_PARAMETER;
        if (!file || input>12u+MarcoPortMtu || output>MarcoPortMtu) goto Complete;
        if (input) {
            status=WdfRequestRetrieveInputBuffer(request,input,&src,NULL);
            if (!NT_SUCCESS(status)) goto Complete;
        }
        if (output) {
            status=WdfRequestRetrieveOutputBuffer(request,output,&dst,NULL);
            if (!NT_SUCCESS(status)) goto Complete;
        }
        KeAcquireSpinLock(&lease->Lock,&old);
        {
            ULONGLONG now=KeQueryInterruptTime();
            status=STATUS_DEVICE_NOT_READY;
            if (MayUsePortFileLocked(lease,(uintptr_t)file,DiscoveryFile(file)->Epoch,now)) {
                MarcoPortIo io=MarcoPortExchange(lease->Port,op,src,input,dst,output,now,&used);
                switch (io) {
                case MarcoIoOk: status=STATUS_SUCCESS; break;
                case MarcoIoStale: status=STATUS_DEVICE_NOT_READY; break;
                case MarcoIoFull: status=STATUS_DEVICE_BUSY; break;
                case MarcoIoShort: status=STATUS_BUFFER_TOO_SMALL; break;
                default: status=STATUS_INVALID_PARAMETER; break;
                }
            }
        }
        KeReleaseSpinLock(&lease->Lock,old);
    }
Complete:
    WdfRequestCompleteWithInformation(request,status,used);
}

void MarcoInitDiscoveryControl(PWDFDEVICE_INIT init)
{
    WDF_FILEOBJECT_CONFIG files;
    WDF_OBJECT_ATTRIBUTES attrs;
    WdfDeviceInitSetCharacteristics(init,FILE_DEVICE_SECURE_OPEN,TRUE);
    WDF_FILEOBJECT_CONFIG_INIT(&files,OnFileCreate,WDF_NO_EVENT_CALLBACK,OnFileCleanup);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs,DISCOVERY_FILE);
    WdfDeviceInitSetFileObjectConfig(init,&files,&attrs);
}

NTSTATUS MarcoCreateDiscoveryControl(WDFDEVICE device, MARCO_DISCOVERY_LEASE *lease, volatile LONG *radioCancel)
{
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG q;
    WDFMEMORY storage;
    DISCOVERY_DEVICE *context;
    NTSTATUS status;
    lease->RadioCancel = radioCancel;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs,DISCOVERY_DEVICE);
    status = WdfObjectAllocateContext(device,&attrs,(void **)&context);
    if (!NT_SUCCESS(status)) return status;
    context->Lease = lease;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject=device;
    status=WdfMemoryCreate(&attrs,NonPagedPoolNx,'pDrM',sizeof(*lease->Port),&storage,(void **)&lease->Port);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(lease->Port,sizeof(*lease->Port));
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&q,WdfIoQueueDispatchSequential);
    /* Fail stale handles immediately through D0 transitions, rather than queueing
     * an old renewal and replaying it on resume. No IOCTL accesses hardware. */
    q.PowerManaged = WdfFalse;
    q.EvtIoDeviceControl = OnControl;
    status = WdfIoQueueCreate(device,&q,WDF_NO_OBJECT_ATTRIBUTES,NULL);
    if (!NT_SUCCESS(status)) return status;
    return WdfDeviceCreateDeviceInterface(device,&DiscoveryInterface,NULL);
}

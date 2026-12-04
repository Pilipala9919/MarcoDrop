/* SPDX-License-Identifier: GPL-3.0-only */
#include "rx_queue.h"
#include "ax101_common_buffer.h"
#include "rx_alive_batch.h"

#define MARCO_RX_TAG 'rDcM'

typedef struct _MARCO_RX_MEMORY {
    WDFCOMMONBUFFER Handle;
    PUCHAR Bytes;
    ULONGLONG Logical;
} MARCO_RX_MEMORY;

struct _MARCO_RX_QUEUE {
    WDFMEMORY Metadata;
    MARCO_RX_MEMORY FreeRing, UsedRing, Status;
    MARCO_RX_MEMORY Buffers[MarcoRxBuffers];
    MarcoRxState State;
    BOOLEAN Faulted, Delivered;
};

static NTSTATUS AllocateRxMemory(WDFDMAENABLER enabler, ULONG length, ULONG alignment,
    MARCO_RX_MEMORY *memory)
{
    PHYSICAL_ADDRESS address;
    NTSTATUS status = MarcoAx101CreateCommonBuffer(enabler, length, alignment, &memory->Handle);
    if (!NT_SUCCESS(status)) return status;
    memory->Bytes = WdfCommonBufferGetAlignedVirtualAddress(memory->Handle);
    address = WdfCommonBufferGetAlignedLogicalAddress(memory->Handle);
    memory->Logical = (ULONGLONG)address.QuadPart;
    RtlZeroMemory(memory->Bytes, length);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS MarcoRxCreate(WDFDMAENABLER enabler, MARCO_RX_QUEUE **result)
{
    MARCO_RX_QUEUE *queue;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFMEMORY metadata;
    PVOID storage;
    NTSTATUS status;
    unsigned i;
    if (!result || *result || !enabler) return STATUS_INVALID_PARAMETER;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = enabler;
    status = WdfMemoryCreate(&attributes, NonPagedPoolNx, MARCO_RX_TAG,
        sizeof(*queue), &metadata, &storage);
    if (!NT_SUCCESS(status)) return status;
    queue = storage;
    RtlZeroMemory(queue, sizeof(*queue));
    queue->Metadata = metadata;
    /* Match the alignment of Intel's coherent DMA allocations. All three
     * rings/pointers are independent OS-owned device DMA objects. Allocate
     * one full page of head indices so the q0 index is naturally aligned. */
    status = AllocateRxMemory(enabler, MarcoRxEntries * MarcoRxTransferBytes,
        MarcoRxEntries * MarcoRxTransferBytes, &queue->FreeRing);
    if (!NT_SUCCESS(status)) goto Failed;
    status = AllocateRxMemory(enabler, MarcoRxEntries * MarcoRxCompletionBytes,
        MarcoRxEntries * MarcoRxCompletionBytes, &queue->UsedRing);
    if (!NT_SUCCESS(status)) goto Failed;
    status = AllocateRxMemory(enabler, PAGE_SIZE, PAGE_SIZE, &queue->Status);
    if (!NT_SUCCESS(status)) goto Failed;
    if ((ULONG_PTR)queue->Status.Bytes & (sizeof(USHORT) - 1u)) {
        status = STATUS_DATATYPE_MISALIGNMENT;
        goto Failed;
    }
    MarcoRxStateInit(&queue->State);
    for (i = 0; i < MarcoRxBuffers; ++i) {
        MARCO_RX_MEMORY *buffer = &queue->Buffers[i];
        status = AllocateRxMemory(enabler, MarcoRxBufferBytes, PAGE_SIZE, buffer);
        if (!NT_SUCCESS(status)) goto Failed;
        MarcoRxWriteTransfer(queue->FreeRing.Bytes + i * MarcoRxTransferBytes,
            queue->State.expected[i], buffer->Logical);
    }
    KeMemoryBarrier();
    *result = queue;
    return STATUS_SUCCESS;
Failed:
    MarcoRxRelease(queue);
    return status;
}

_Use_decl_annotations_
void MarcoRxRelease(MARCO_RX_QUEUE *queue)
{
    unsigned i;
    if (!queue) return;
    for (i = 0; i < MarcoRxBuffers; ++i)
        if (queue->Buffers[i].Handle) WdfObjectDelete(queue->Buffers[i].Handle);
    if (queue->Status.Handle) WdfObjectDelete(queue->Status.Handle);
    if (queue->UsedRing.Handle) WdfObjectDelete(queue->UsedRing.Handle);
    if (queue->FreeRing.Handle) WdfObjectDelete(queue->FreeRing.Handle);
    WdfObjectDelete(queue->Metadata);
}

BOOLEAN MarcoRxBootView(const MARCO_RX_QUEUE *queue, WDFCOMMONBUFFER *freeRing,
    WDFCOMMONBUFFER *usedRing, WDFCOMMONBUFFER *status)
{
    if (!queue || !freeRing || !usedRing || !status) return FALSE;
    *freeRing = queue->FreeRing.Handle;
    *usedRing = queue->UsedRing.Handle;
    *status = queue->Status.Handle;
    return TRUE;
}

USHORT MarcoRxProducer(const MARCO_RX_QUEUE *queue)
{
    return queue->State.producer;
}

static uint16_t ReadHead(const MARCO_RX_QUEUE *queue)
{
    /* After the single aligned head write, acquire the newly completed entries. */
    uint16_t head = *(volatile USHORT *)queue->Status.Bytes;
    KeMemoryBarrier();
    return head;
}

static int TakeBuffer(const MARCO_RX_QUEUE *queue, MarcoRxState *cursor, const UCHAR **bytes)
{
    unsigned index;
    int whole;
    const UCHAR *entry = queue->UsedRing.Bytes + cursor->consumer * MarcoRxCompletionBytes;
    *bytes = NULL;
    if (!MarcoRxTake(cursor, entry, &index, &whole)) return 0;
    if (whole) *bytes = queue->Buffers[index].Bytes;
    return 1;
}

static void Restock(MARCO_RX_QUEUE *queue)
{
    uint16_t first, tags[MarcoRxBatch];
    while (MarcoRxRestockBatch(&queue->State, &first, tags)) {
        unsigned i;
        for (i = 0; i < MarcoRxBatch; ++i) {
            unsigned index = (tags[i] - 1u) & (MarcoRxBuffers - 1u);
            MARCO_RX_MEMORY *buffer = &queue->Buffers[index];
            RtlZeroMemory(buffer->Bytes, MarcoRxBufferBytes);
            MarcoRxWriteTransfer(queue->FreeRing.Bytes + (first + i) * MarcoRxTransferBytes,
                tags[i], buffer->Logical);
        }
    }
    KeMemoryBarrier();
}

static const uint8_t *AliveBuffer(void *context, unsigned slot, size_t *capacity)
{
    const MARCO_RX_QUEUE *queue = (const MARCO_RX_QUEUE *)context;
    *capacity = MarcoRxBufferBytes;
    return queue->Buffers[slot].Bytes;
}

_Use_decl_annotations_
NTSTATUS MarcoRxDrain(MARCO_RX_QUEUE *queue, UCHAR notificationVersion, MarcoAx101AliveInfo *info)
{
    MarcoRxAliveBatchResult result;
    if (!info || !queue) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(info, sizeof(*info));
    if (queue->Faulted || queue->Delivered) return STATUS_INVALID_DEVICE_STATE;
    if (notificationVersion != MarcoAx101AliveVersion) return STATUS_REVISION_MISMATCH;

    /* WDF common buffers on this x64 PCI adapter are coherent. Acquire after
     * the device's single aligned head write, before reading completed data.
     * The device cannot reacquire a payload until its tag is reposted. */
    result = MarcoRxConsumeAliveBatch(&queue->State, ReadHead(queue), notificationVersion,
        queue->UsedRing.Bytes, MarcoRxEntries * MarcoRxCompletionBytes, AliveBuffer, queue, info);
    switch (result) {
    case MarcoRxAliveBatchPending:
        Restock(queue);
        return STATUS_PENDING;
    case MarcoRxAliveBatchDelivered:
        Restock(queue);
        queue->Delivered = TRUE;
        return STATUS_SUCCESS;
    case MarcoRxAliveBatchWrongVersion:
        return STATUS_REVISION_MISMATCH;
    default:
        queue->Faulted = TRUE;
        if (result == MarcoRxAliveBatchPoweredOff) return STATUS_DEVICE_POWERED_OFF;
        if (result == MarcoRxAliveBatchFirmwareError) return STATUS_DEVICE_HARDWARE_ERROR;
        return STATUS_DEVICE_PROTOCOL_ERROR;
    }
}

static NTSTATUS DrainAfterAlive(MARCO_RX_QUEUE *queue, MarcoInitState *init, UCHAR version,
    const MarcoAwdlRxFilter *filter, MarcoAwdlRxConsumer consume, void *context)
{
    uint16_t head;
    NTSTATUS failure = STATUS_DEVICE_PROTOCOL_ERROR;
    if (!queue || (!init && (!consume || !MarcoAwdlRxFilterValid(filter)))) return STATUS_INVALID_PARAMETER;
    if (!init && version != 5) return STATUS_REVISION_MISMATCH;
    if (!queue->Delivered || queue->Faulted) return STATUS_INVALID_DEVICE_STATE;
    head = ReadHead(queue);
    if (!MarcoRxHeadValid(&queue->State, head)) goto Fault;
    while (queue->State.consumer != head) {
        const UCHAR *bytes;
        if (!TakeBuffer(queue, &queue->State, &bytes)) goto Fault;
        if (!bytes) continue;
        if (MarcoPowerCtKill(bytes,MarcoRxBufferBytes)) { failure = STATUS_DEVICE_POWERED_OFF; goto Fault; }
        /* SoF uses the AX210 transport rule: one packet per completed RBD.
         * A second ALIVE or a firmware REPLY_ERROR invalidates this boot. */
        if (MarcoAx101AliveLe32(bytes) != 0x55550000u && bytes[5] <= 1 &&
            (MarcoAx101AliveLe16(bytes + 6) & 0x8000u) && (bytes[4] == 1 || bytes[4] == 2)) {
            if (bytes[4] == 2) failure = STATUS_DEVICE_HARDWARE_ERROR;
            goto Fault;
        }
        if (init) {
            if (!MarcoInitConsume(init, bytes, MarcoRxBufferBytes)) goto Fault;
        } else {
            MarcoAwdlRxEvent event;
            if (MarcoRxReadAwdlMpdu(version, filter, bytes, MarcoRxBufferBytes, &event) != MarcoAwdlRxDrop)
                consume(context, &event);
        }
    }
    Restock(queue);
    return STATUS_SUCCESS;
Fault:
    queue->Faulted = TRUE;
    return failure;
}

_Use_decl_annotations_
NTSTATUS MarcoRxDrainInit(MARCO_RX_QUEUE *queue, MarcoInitState *init)
{
    if (!init) return STATUS_INVALID_PARAMETER;
    return DrainAfterAlive(queue, init, 0, NULL, NULL, NULL);
}

_Use_decl_annotations_
NTSTATUS MarcoRxDrainAwdl(MARCO_RX_QUEUE *queue, UCHAR version,
    const MarcoAwdlRxFilter *filter, MarcoAwdlRxConsumer consume, void *context)
{
    return DrainAfterAlive(queue, NULL, version, filter, consume, context);
}

_Use_decl_annotations_
NTSTATUS MarcoRxDrainRuntime(MARCO_RX_QUEUE *queue, MarcoRuntimeConsumer consume, void *context)
{
    uint16_t head;
    NTSTATUS status = STATUS_DEVICE_PROTOCOL_ERROR;
    if (!queue || !consume || !queue->Delivered || queue->Faulted) return STATUS_INVALID_DEVICE_STATE;
    head = ReadHead(queue);
    if (!MarcoRxHeadValid(&queue->State, head)) goto Fault;
    while (queue->State.consumer != head) {
        const UCHAR *p;
        size_t size;
        MarcoRuntimeEvent kind;
        if (!TakeBuffer(queue, &queue->State, &p)) goto Fault;
        if (!p) continue;
        kind = MarcoRuntimeClassify(p, MarcoRxBufferBytes, &size);
        if (kind == MarcoRtIgnored) continue;
        status = kind == MarcoRtInvalid || kind == MarcoRtRestart ? STATUS_DEVICE_PROTOCOL_ERROR :
            kind == MarcoRtFirmwareError ? STATUS_DEVICE_HARDWARE_ERROR : consume(context,kind,p,size);
        if (status != STATUS_SUCCESS) goto Fault;
        status = STATUS_DEVICE_PROTOCOL_ERROR;
    }
    Restock(queue);
    return STATUS_SUCCESS;
Fault:
    queue->Faulted = TRUE;
    return status;
}

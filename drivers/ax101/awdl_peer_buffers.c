/* SPDX-License-Identifier: GPL-3.0-only */
#include "awdl_peer_buffers.h"
#include "ax101_common_buffer.h"

static NTSTATUS Allocate(WDFDMAENABLER enabler, SIZE_T length, WDFCOMMONBUFFER *buffer)
{
    NTSTATUS status = MarcoAx101CreateCommonBuffer(enabler, length, PAGE_SIZE, buffer);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(WdfCommonBufferGetAlignedVirtualAddress(*buffer), length);
    return STATUS_SUCCESS;
}

BOOLEAN MarcoPeerBuffersView(const MARCO_AWDL_PEER_BUFFERS *buffers, MarcoPeerDmaMap *map)
{
    if (!map) return FALSE;
    RtlZeroMemory(map, sizeof(*map));
    if (!buffers || !buffers->Tfd || !buffers->ByteCount || !buffers->Commands || !buffers->Bodies) return FALSE;
    map->tfd = (uint64_t)WdfCommonBufferGetAlignedLogicalAddress(buffers->Tfd).QuadPart;
    map->byteCount = (uint64_t)WdfCommonBufferGetAlignedLogicalAddress(buffers->ByteCount).QuadPart;
    return (BOOLEAN)MarcoPeerSeparateRings(map);
}

_Use_decl_annotations_
void MarcoPeerBuffersDestroy(MARCO_AWDL_PEER_BUFFERS *buffers)
{
    if (buffers->Bodies) WdfObjectDelete(buffers->Bodies);
    if (buffers->Commands) WdfObjectDelete(buffers->Commands);
    if (buffers->ByteCount) WdfObjectDelete(buffers->ByteCount);
    if (buffers->Tfd) WdfObjectDelete(buffers->Tfd);
    RtlZeroMemory(buffers, sizeof(*buffers));
}

_Use_decl_annotations_
NTSTATUS MarcoPeerBuffersCreate(WDFDMAENABLER enabler, MARCO_AWDL_PEER_BUFFERS *buffers)
{
    NTSTATUS status;
    MarcoPeerDmaMap map;
    if (!enabler || !buffers) return STATUS_INVALID_PARAMETER;
    if (buffers->Tfd || buffers->ByteCount || buffers->Commands || buffers->Bodies) return STATUS_INVALID_DEVICE_STATE;
    status = Allocate(enabler, MarcoPeerRingDepth * MarcoPeerTfdStride, &buffers->Tfd);
    if (NT_SUCCESS(status)) status = Allocate(enabler, MarcoPeerByteCountBytes, &buffers->ByteCount);
    if (NT_SUCCESS(status)) status = Allocate(enabler, MarcoPeerRingDepth * MarcoPeerCommandStride, &buffers->Commands);
    if (NT_SUCCESS(status)) status = Allocate(enabler, MarcoPeerRingDepth * MarcoPeerBodyStride, &buffers->Bodies);
    if (NT_SUCCESS(status) && !MarcoPeerBuffersView(buffers, &map)) status = STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!NT_SUCCESS(status)) MarcoPeerBuffersDestroy(buffers);
    return status;
}

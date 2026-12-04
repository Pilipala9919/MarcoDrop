/* SPDX-License-Identifier: GPL-3.0-only */
#include <ntddk.h>
#include <wdf.h>
#include <assert.h>
#include <stdio.h>

/* A device-address allocator fixture. It refuses to advance if the caller
 * releases the rejected candidate before requesting the next mapping. */
typedef struct Mapping {
    ULONGLONG address;
    int live;
} Mapping;
static Mapping mappings[3];
static unsigned requests, deletes;
static WDFDMAENABLER adapter = (WDFDMAENABLER)mappings;
BOOLEAN WdfClientVersionHigherThanFramework;
ULONG WdfStructureCount;
WDF_STRUCT_INFO WdfStructures;

static NTSTATUS allocate(WDFDMAENABLER enabler, SIZE_T length, WDF_COMMON_BUFFER_CONFIG *config,
    WDF_OBJECT_ATTRIBUTES *attributes, WDFCOMMONBUFFER *result)
{
    Mapping *mapping;
    assert(requests < RTL_NUMBER_OF(mappings) && deletes == 0);
    assert(enabler == adapter && length == PAGE_SIZE && config->AlignmentRequirement == PAGE_SIZE - 1);
    assert(attributes == WDF_NO_OBJECT_ATTRIBUTES);
    mapping = &mappings[requests++];
    if (!mapping->address) return STATUS_INSUFFICIENT_RESOURCES;
    mapping->live = 1;
    *result = (WDFCOMMONBUFFER)mapping;
    return STATUS_SUCCESS;
}

static PHYSICAL_ADDRESS logical(WDFCOMMONBUFFER buffer)
{
    PHYSICAL_ADDRESS a;
    a.QuadPart = ((Mapping *)buffer)->address;
    return a;
}

static void release(WDFCOMMONBUFFER buffer)
{
    Mapping *mapping = (Mapping *)buffer;
    assert(mapping->live);
    mapping->live = 0;
    ++deletes;
}

#define WdfCommonBufferCreateWithConfig allocate
#define WdfCommonBufferGetAlignedLogicalAddress logical
#define WdfCommonBufferGetAlignedVirtualAddress(buffer) ((void *)(buffer))
#define WdfCommonBufferGetLength(buffer) ((SIZE_T)PAGE_SIZE)
#define WdfObjectDelete release
#include "../../drivers/ax101/ax101_common_buffer.h"

static void check(ULONGLONG a, ULONGLONG b, ULONGLONG c, NTSTATUS expected,
    unsigned expectedRequests, unsigned expectedDeletes)
{
    WDFCOMMONBUFFER result = NULL;
    unsigned i;
    memset(mappings, 0, sizeof(mappings));
    mappings[0].address = a; mappings[1].address = b; mappings[2].address = c;
    requests = 0; deletes = 0;
    assert(MarcoAx101CreateCommonBuffer(adapter, PAGE_SIZE, PAGE_SIZE, &result) == expected);
    assert(requests == expectedRequests && deletes == expectedDeletes);
    if (NT_SUCCESS(expected)) {
        assert(result == (WDFCOMMONBUFFER)&mappings[requests - 1] && ((Mapping *)result)->live);
        release(result);
    } else assert(!result);
    for (i = 0; i < RTL_NUMBER_OF(mappings); ++i) assert(!mappings[i].live);
}

int main(void)
{
    const ULONGLONG edge = 0xfffff000ull, good = 0xfe000000ull;
    check(good, 0, 0, STATUS_SUCCESS, 1, 0);
    check(edge, good, 0, STATUS_SUCCESS, 2, 1);
    check(edge, edge, good, STATUS_SUCCESS, 3, 2);
    check(edge, edge, edge, STATUS_DEVICE_CONFIGURATION_ERROR, 3, 3);
    check(edge, 0, 0, STATUS_INSUFFICIENT_RESOURCES, 2, 1);
    check(good + 1, good, 0, STATUS_DEVICE_CONFIGURATION_ERROR, 1, 1);
    check(0x100000000ull, good, 0, STATUS_DEVICE_CONFIGURATION_ERROR, 1, 1);
    puts("AX101 common buffer boundary recovery and ownership checks passed.");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef void *WDFDEVICE;
typedef void *WDFDMAENABLER;
typedef void *WDFCOMMONBUFFER;
typedef struct { int Profile; size_t MaximumLength; } WDF_DMA_ENABLER_CONFIG;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bbu)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xc0000004u)
#define NT_SUCCESS(status) ((status) >= 0)
#define WDF_NO_OBJECT_ATTRIBUTES NULL
enum { WdfDmaProfileScatterGather = 2 };
enum {
    Api_WdfDmaEnablerCreate = 1, Api_WdfCommonBufferCreate = 2,
    Api_WdfCommonBufferGetLength = 4, Api_WdfDeviceGetAlignmentRequirement = 8,
    Api_WdfDeviceSetAlignmentRequirement = 16
};

static struct {
    unsigned apis, haveConfig, haveMaxLength;
    NTSTATUS enablerStatus, bufferStatus;
    size_t reportedLength;
    unsigned enablerCalls, bufferCalls, lengthCalls, setAlignmentCalls;
    int enablerLive, bufferLive;
} mock;
static int deviceToken;
#define WDF_IS_FUNCTION_AVAILABLE(name) ((mock.apis & Api_##name) != 0)
#define WDF_IS_STRUCTURE_AVAILABLE(name) mock.haveConfig
#define WDF_IS_FIELD_AVAILABLE(name, field) mock.haveMaxLength

static ULONG WdfDeviceGetAlignmentRequirement(WDFDEVICE device)
{
    assert(device == &deviceToken);
    return 127;
}
static void WdfDeviceSetAlignmentRequirement(WDFDEVICE device, ULONG requirement)
{
    assert(device == &deviceToken && requirement == 127);
    ++mock.setAlignmentCalls;
}
static void WDF_DMA_ENABLER_CONFIG_INIT(WDF_DMA_ENABLER_CONFIG *config, int profile, size_t bytes)
{
    config->Profile = profile;
    config->MaximumLength = bytes;
}
static NTSTATUS WdfDmaEnablerCreate(WDFDEVICE device, WDF_DMA_ENABLER_CONFIG *config,
                                   void *attributes, WDFDMAENABLER *enabler)
{
    assert(device == &deviceToken && !attributes && !mock.enablerLive && mock.setAlignmentCalls == 1);
    assert(config->Profile == WdfDmaProfileScatterGather && config->MaximumLength == 4096);
    ++mock.enablerCalls;
    if (NT_SUCCESS(mock.enablerStatus)) {
        mock.enablerLive = 1;
        *enabler = &mock.enablerLive;
    }
    return mock.enablerStatus;
}
static NTSTATUS WdfCommonBufferCreate(WDFDMAENABLER enabler, size_t bytes, void *attributes,
                                     WDFCOMMONBUFFER *buffer)
{
    assert(enabler == &mock.enablerLive && mock.enablerLive && !mock.bufferLive);
    assert(!attributes && bytes == 4096);
    ++mock.bufferCalls;
    if (NT_SUCCESS(mock.bufferStatus)) {
        mock.bufferLive = 1;
        *buffer = &mock.bufferLive;
    }
    return mock.bufferStatus;
}
static size_t WdfCommonBufferGetLength(WDFCOMMONBUFFER buffer)
{
    assert(buffer == &mock.bufferLive && mock.bufferLive);
    ++mock.lengthCalls;
    return mock.reportedLength;
}
static void WdfObjectDelete(void *object)
{
    if (object == &mock.bufferLive) {
        assert(mock.bufferLive && mock.enablerLive);
        mock.bufferLive = 0;
    } else {
        assert(object == &mock.enablerLive && mock.enablerLive && !mock.bufferLive);
        mock.enablerLive = 0;
    }
}

#include "../../drivers/ax101-umdf/buffer_capability.h"

static void check(unsigned expectedStage, NTSTATUS expectedStatus, ULONG expectedLength,
                  unsigned enablerCalls, unsigned bufferCalls, unsigned lengthCalls)
{
    MARCO_BUFFER_RESULT result;
    mock.enablerCalls = mock.bufferCalls = mock.lengthCalls = mock.setAlignmentCalls = 0;
    result = MarcoProbeCommonBuffer(&deviceToken);
    assert(result.AvailableMask == (mock.apis & 7u) && result.Stage == expectedStage);
    assert(result.Status == expectedStatus && result.ObservedLength == expectedLength);
    assert(mock.enablerCalls == enablerCalls && mock.bufferCalls == bufferCalls);
    assert(mock.lengthCalls == lengthCalls && mock.setAlignmentCalls == enablerCalls);
    assert(!mock.enablerLive && !mock.bufferLive);
}

int main(void)
{
    unsigned mask;
    mock.haveConfig = mock.haveMaxLength = 1;
    for (mask = 0; mask < 7; ++mask) {
        mock.apis = mask | 24u;
        check(1, STATUS_NOT_SUPPORTED, 0, 0, 0, 0);
    }
    for (mask = 7; mask < 31; mask += 8) {
        mock.apis = mask;
        check(2, STATUS_NOT_SUPPORTED, 0, 0, 0, 0);
    }
    mock.apis = 31;
    mock.haveConfig = 0;
    check(2, STATUS_NOT_SUPPORTED, 0, 0, 0, 0);
    mock.haveConfig = 1;
    mock.haveMaxLength = 0;
    check(2, STATUS_NOT_SUPPORTED, 0, 0, 0, 0);
    mock.haveMaxLength = 1;
    mock.enablerStatus = (NTSTATUS)0xc0000184u;
    check(2, mock.enablerStatus, 0, 1, 0, 0);
    mock.enablerStatus = STATUS_SUCCESS;
    mock.bufferStatus = (NTSTATUS)0xc000009au;
    check(3, mock.bufferStatus, 0, 1, 1, 0);
    mock.bufferStatus = STATUS_SUCCESS;
    mock.reportedLength = 4095;
    check(4, STATUS_INFO_LENGTH_MISMATCH, 0, 1, 1, 1);
    mock.reportedLength = 4097;
    check(4, STATUS_INFO_LENGTH_MISMATCH, 0, 1, 1, 1);
    mock.reportedLength = 4096;
    check(5, STATUS_SUCCESS, 4096, 1, 1, 1);
    check(5, STATUS_SUCCESS, 4096, 1, 1, 1);
    return 0;
}

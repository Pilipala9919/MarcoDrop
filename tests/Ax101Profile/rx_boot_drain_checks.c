/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the production queue consumer with memory-backed q0 rings. */
#include "../../drivers/ax101/rx_queue.c"
#include <assert.h>
#include <stdio.h>

/* The included production unit also defines KMDF allocators. Their framework
 * imports stay zero-initialized: this fixture never opens or allocates a device. */
const WDFFUNC *WdfFunctions;
PWDF_DRIVER_GLOBALS WdfDriverGlobals;
BOOLEAN WdfClientVersionHigherThanFramework;
ULONG WdfStructureCount;
WDF_STRUCT_INFO WdfStructures;

static MARCO_RX_QUEUE rx;
static USHORT head;
static UCHAR used[4][MarcoRxCompletionBytes], buffers[4][MarcoRxBufferBytes];

static void reset(void)
{
    unsigned i;
    memset(&rx, 0, sizeof(rx));
    memset(used, 0, sizeof(used));
    memset(buffers, 0, sizeof(buffers));
    head = 0;
    rx.UsedRing.Bytes = (PUCHAR)&used;
    rx.Status.Bytes = (PUCHAR)&head;
    MarcoRxStateInit(&rx.State);
    for (i = 0; i < 4; ++i) {
        rx.Buffers[i].Bytes = buffers[i];
        used[i][4] = (UCHAR)(i + 1);
    }
}

static UCHAR *append(UCHAR opcode, UCHAR group, USHORT sequence, USHORT frameLength)
{
    UCHAR *p;
    assert(head < 4);
    p = buffers[head++];
    p[0] = (UCHAR)frameLength;
    p[1] = (UCHAR)(frameLength >> 8);
    p[4] = opcode; p[5] = group;
    p[6] = (UCHAR)sequence; p[7] = (UCHAR)(sequence >> 8);
    return p;
}

static void alive(void)
{
    UCHAR *p = append(MarcoAx101AliveCommand, 0, 0x8000, 4 + MarcoAx101AlivePayloadBytes);
    p[8] = 0xfe; p[9] = 0xca;
    p[12] = 41;
}

static void checkDrain(NTSTATUS expected)
{
    MarcoAx101AliveInfo info, empty;
    NTSTATUS actual;
    memset(&info, 0xa5, sizeof(info));
    memset(&empty, 0, sizeof(empty));
    actual = MarcoRxDrain(&rx, MarcoAx101AliveVersion, &info);
    assert(actual == expected);
    if (expected == STATUS_SUCCESS) {
        assert(rx.Delivered && !rx.Faulted && info.status == 0xcafe && info.lmacMajor[0] == 41);
    } else {
        assert(!rx.Delivered && !memcmp(&info, &empty, sizeof(info)));
        assert(!!rx.Faulted == (expected != STATUS_PENDING));
    }
}

static const uint8_t *fixtureView(void *context, unsigned slot, size_t *capacity)
{
    assert(slot < 4);
    *capacity = *(size_t *)context;
    return buffers[slot];
}

static void checkViewBounds(void)
{
    MarcoAx101AliveInfo info;
    size_t extent = MarcoRxBufferBytes;
    reset(); alive();
    assert(MarcoRxConsumeAliveBatch(&rx.State, head, 5, used[0], sizeof(used),
        fixtureView, &extent, &info) == MarcoRxAliveBatchWrongVersion);
    assert(rx.State.consumer == 0 && info.status == 0);
    assert(MarcoRxConsumeAliveBatch(&rx.State, head, 6, used[0], MarcoRxCompletionBytes - 1,
        fixtureView, &extent, &info) == MarcoRxAliveBatchInvalid);
    assert(rx.State.consumer == 0 && info.status == 0);
    --extent;
    assert(MarcoRxConsumeAliveBatch(&rx.State, head, 6, used[0], sizeof(used),
        fixtureView, &extent, &info) == MarcoRxAliveBatchInvalid);
    assert(info.status == 0);
}

int main(void)
{
    unsigned group;
    checkViewBounds();
    reset(); alive(); alive();
    checkDrain(STATUS_DEVICE_PROTOCOL_ERROR);
    reset(); alive(); append(2, 2, 0x8000, 24); used[1][4] = 1;
    checkDrain(STATUS_DEVICE_PROTOCOL_ERROR); /* Reused tag in lookahead. */
    reset(); alive(); append(0xfe, 4, 0x8000, 4);
    checkDrain(STATUS_DEVICE_POWERED_OFF);
    for (group = 0; group <= 1; ++group) {
        reset(); append(2, (UCHAR)group, 0x8000, 24);
        checkDrain(STATUS_DEVICE_HARDWARE_ERROR);
        alive();
        checkDrain(STATUS_INVALID_DEVICE_STATE); /* A later completion cannot clear a fault. */

        reset(); append(2, (UCHAR)group, 0x8000, 24); alive();
        checkDrain(STATUS_DEVICE_HARDWARE_ERROR);
        reset(); alive(); append(2, (UCHAR)group, 0x8000, 24);
        checkDrain(STATUS_DEVICE_HARDWARE_ERROR);
        reset(); alive(); append(2, (UCHAR)group, 0x8000, 23);
        checkDrain(STATUS_DEVICE_PROTOCOL_ERROR);
    }

    reset(); append(2, 0, 0x8000, 4093); alive();
    checkDrain(STATUS_DEVICE_PROTOCOL_ERROR);
    reset(); append(2, 0, 0x8000, 24)[2] = 1; alive();
    checkDrain(STATUS_DEVICE_PROTOCOL_ERROR);

    reset(); append(2, 2, 0x8000, 24); append(2, 0, 3, 24);
    checkDrain(STATUS_PENDING); /* Other group and solicited responses. */
    alive(); append(2, 2, 0x8000, 24);
    checkDrain(STATUS_SUCCESS);
    assert(rx.State.consumer == 3); /* Unrelated lookahead remains for init. */

    reset(); append(2, 0, 0x8000, 0)[2] = 0x55; buffers[0][3] = 0x55;
    append(2, 0, 0x8000, 24); used[1][6] = 1;
    append(2, 0, 0x8000, 24); alive();
    checkDrain(STATUS_SUCCESS); /* End marker, split frame and its last fragment. */
    puts("Production q0 boot drain checks passed (host memory).");
    return 0;
}

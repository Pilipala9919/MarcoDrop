/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/rx_format.h"
#include <stdio.h>
#include <stdlib.h>

static void check(int ok, const char *message)
{
    if (!ok) { fprintf(stderr, "RX check failed: %s\n", message); exit(1); }
}

static int completion(MarcoRxState *state, uint16_t tag, int more, unsigned *slot, int *whole)
{
    uint8_t entry[MarcoRxCompletionBytes] = {0};
    /* Deliberately put a different tag at the BZ offset. */
    entry[0] = 0xee; entry[1] = 0xee;
    entry[4] = (uint8_t)tag; entry[5] = (uint8_t)(tag >> 8);
    entry[6] = (uint8_t)more;
    return MarcoRxTake(state, entry, slot, whole);
}

static void ring(void)
{
    MarcoRxState state;
    int whole;
    unsigned i, slot, group;
    uint16_t first, tags[MarcoRxBatch];
    MarcoRxStateInit(&state);
    check(state.producer == MarcoRxBuffers && state.consumer == 0 && state.postedCount == MarcoRxBuffers, "initial q0");
    check(MarcoRxHeadValid(&state, MarcoRxBuffers) && !MarcoRxHeadValid(&state, MarcoRxBuffers + 1u) &&
        !MarcoRxHeadValid(&state, 4096), "head bound");
    check(!completion(&state, 0, 0, &slot, &whole) && !completion(&state, MarcoRxBuffers + 1u, 0, &slot, &whole),
        "unowned tags rejected");
    check(completion(&state, 32, 1, &slot, &whole) && slot == 31 && !whole, "fragment start");
    check(!completion(&state, 32, 0, &slot, &whole), "duplicate tag");
    check(completion(&state, 1, 0, &slot, &whole) && !whole, "last fragment discarded");
    check(completion(&state, 2, 0, &slot, &whole) && whole, "first whole RB after fragments");
    check(!MarcoRxRestockBatch(&state, &first, tags), "no short doorbells");

    MarcoRxStateInit(&state);
    /* More than two full ring revolutions and more than one tag wrap. A full
     * window uses at most MarcoRxBuffers of 4096 ring entries at any given time. */
    for (group = 0; group < 1300; ++group) {
        unsigned start = (group * 8u) & (MarcoRxBuffers - 1u);
        uint16_t previous[8];
        uint16_t expectedHead = (uint16_t)((state.consumer + 8u) & 4095u);
        check(MarcoRxHeadValid(&state, expectedHead), "wrapped head");
        for (i = 0; i < 8; ++i) {
            previous[i] = state.expected[start + i];
            check(completion(&state, previous[i], 0, &slot, &whole) && whole && slot == start + i,
                "completed owned slot");
        }
        check(state.consumer == expectedHead, "consumer advanced");
        check(MarcoRxRestockBatch(&state, &first, tags) && !(first & 7u) && first <= 4088u,
            "posted group starts at non-wrapping eight");
        for (i = 0; i < 8; ++i) {
            check(tags[i] && tags[i] != previous[i] && state.expected[start + i] == tags[i],
                "new tag for same buffer");
            check(!completion(&state, previous[i], 0, &slot, &whole), "stale tag after repost");
        }
        check(!state.waitingCount && state.postedCount == MarcoRxBuffers, "ownership conserved");
    }
}

static void packets(void)
{
    uint8_t entry[16], data[MarcoRxBufferBytes] = {0};
    MarcoAx101AliveInfo info;
    const uint8_t expected[16] = {0x34,0x12,0,0,0,0,0,0,0x80,0x70,0x60,0x50,0x40,0x30,0x20,0x10};
    MarcoRxWriteTransfer(entry, 0x1234, UINT64_C(0x1020304050607080));
    check(!memcmp(expected, entry, sizeof entry), "AX210 transfer descriptor");
    data[0] = 148; data[4] = 1; data[7] = 0x80; data[8] = 0xfe; data[9] = 0xca;
    check(MarcoRxReadPacket(6, data, &info) == MarcoAx101AliveOk && info.status == 0xcafe, "q0 ALIVE");
    data[2] = 1;
    check(MarcoRxReadPacket(6, data, &info) == MarcoAx101AliveMalformed, "mismatched packet queue");
    data[0] = data[1] = 0; data[2] = data[3] = 0x55;
    check(MarcoRxReadPacket(6, data, &info) == MarcoAx101AliveUnrelated, "RX end marker");
    memset(data, 0, sizeof data);
    check(MarcoRxReadPacket(6, data, &info) == MarcoAx101AliveMalformed, "empty buffer has no packet");
    data[0] = 0xff; data[1] = 0x3f;
    check(MarcoRxReadPacket(6, data, &info) == MarcoAx101AliveMalformed, "overlong packet");
}

static void variable_interrupt_bursts(void)
{
    static const unsigned sizes[]={1,63,64,5,15,31,29,56,8,64};
    uint16_t transfer[MarcoRxEntries]={0}, first, tags[MarcoRxBatch];
    MarcoRxState s;
    unsigned pass,i,used=0;
    MarcoRxStateInit(&s);
    memcpy(transfer,s.expected,sizeof(s.expected));
    for (pass=0;pass<1600;++pass) {
        unsigned n=sizes[pass%(sizeof(sizes)/sizeof(sizes[0]))], head;
        if (n>s.postedCount) n=s.postedCount;
        head=(s.consumer+n)&(MarcoRxEntries-1u);
        check(MarcoRxHeadValid(&s,head),"coalesced IRQ head");
        for(i=0;i<n;++i) {
            unsigned slot;
            int whole;
            check(completion(&s,transfer[s.consumer],0,&slot,&whole) && whole,"burst owned by hardware");
        }
        check(s.consumer==head,"drained entire captured head");
        while(MarcoRxRestockBatch(&s,&first,tags)) {
            check(first+MarcoRxBatch<=MarcoRxEntries,"aligned final burst repost");
            memcpy(transfer+first,tags,sizeof(tags));
        }
        check(s.waitingCount<MarcoRxBatch && s.waitingCount+s.postedCount==MarcoRxBuffers,"combined ownership conserved");
        used+=n;
    }
    check(used>10*MarcoRxEntries,"more than ten ring and opaque-tag wraps");
}

int main(void)
{
    ring();
    variable_interrupt_bursts();
    packets();
    puts("AX101 q0 descriptor, ownership, fragment and ring wrap checks passed (offline).");
    return 0;
}

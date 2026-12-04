/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/awdl_peer_ring.h"
#include "awdl_tx_fixture.h"
#include <stdio.h>

static uint8_t tfds[256*256], counts[2048], commands[256*64], bodies[256*2304];

static void check(void)
{
    Fixture f = fixture();
    MarcoPeerRing r = {0};
    MarcoPeerRingView v = {tfds,counts,commands,bodies,UINT64_C(0x180001000),UINT64_C(0x180020000)};
    MarcoAwdlPreparedTx tx;
    uint8_t bytes[MaxFrame], reply[56] = {52,0,0,0,0x1c,1};
    uint16_t n;
    int acked;
    size_t length = frame(bytes,1,512);
    unsigned i;
    f.queue.writePointer = 0xfff0;
    assert(MarcoPeerRingAttach(&r,&f.queue) && !MarcoPeerRingAttach(&r,&f.queue));
    assert(!MarcoPeerTbFits(UINT64_C(0xfffffff0),32) && !MarcoPeerTbFits(UINT64_MAX,2));
    assert(!MarcoPeerTbFits(UINT64_C(0xfffffff0),16) && MarcoPeerTbFits(UINT64_C(0xfffffff0),15));
    for (i=0; i<255; ++i) {
        uint16_t slot = r.producer & 255u;
        const uint8_t *descriptor = tfds + slot*256;
        uint64_t addr = v.bodyBase + slot*2304u;
        assert(prepare(&f,bytes,length,8200,&tx));
        assert(!MarcoPeerRingStage(&r,&v,&tx,&f.queue,&f.phy,&f.policy,&f.window,31000));
        assert(MarcoPeerRingStage(&r,&v,&tx,&f.queue,&f.phy,&f.policy,&f.window,8220));
        assert(tx.command[2] == slot && MarcoAx101AliveLe16(descriptor) == 3 && descriptor[2] == 20 && descriptor[12] == 40);
        assert(MarcoAx101AliveLe16(descriptor+22) == tx.tb2Length &&
            MarcoAx101AliveLe32(descriptor+24) == (uint32_t)addr && MarcoAx101AliveLe32(descriptor+28) == (addr>>32));
        assert(MarcoAx101AliveLe16(counts + 2*slot) == length);
        assert(!memcmp(commands+64*slot+32,bytes,26) && !memcmp(bodies+2304*slot,bytes+26,length-26));
        MarcoPeerRingPublished(&r,&f.queue);
        assert(!MarcoPeerRingStage(&r,&v,&tx,&f.queue,&f.phy,&f.policy,&f.window,8230));
    }
    assert(prepare(&f,bytes,length,8200,&tx) && !MarcoPeerRingStage(&r,&v,&tx,&f.queue,&f.phy,&f.policy,&f.window,8220));
    reply[8]=1; reply[41]=0x30; reply[42]=0x88; reply[44]=5; reply[48]=1; reply[52]=239;
    assert(!MarcoPeerRingComplete(&r,8,13,7,reply,sizeof(reply),&n,&acked));
    assert(!MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply)-1,&n,&acked));
    reply[52]=240; assert(!MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply),&n,&acked));
    reply[52]=10; assert(MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply),&n,&acked) && n==26 && acked);
    assert(!MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply),&n,&acked));
    reply[44]=3; reply[52]=239; assert(!MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply),&n,&acked));
    reply[44]=5; reply[48]=0x81;
    assert(MarcoPeerRingComplete(&r,8,14,7,reply,sizeof(reply),&n,&acked) && n==229 && !acked);
    assert(r.consumer == r.producer && MarcoPeerRingStage(&r,&v,&tx,&f.queue,&f.phy,&f.policy,&f.window,8220));
}

int main(void)
{
    check();
    puts("AX101 TFD and TX response v7 checks passed (255 occupied of 256 entries, 16-bit wrap and firmware reclaim).");
    return 0;
}

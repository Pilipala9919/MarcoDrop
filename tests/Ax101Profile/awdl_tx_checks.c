/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/awdl_tx.h"
#include <assert.h>
#include <stdio.h>

#include "awdl_tx_fixture.h"

static int current(Fixture *f, const MarcoAwdlPreparedTx *tx, uint64_t now)
{
    return MarcoAwdlTxReadyToPublish(tx,&f->queue,&f->phy,&f->policy,&f->window,now);
}

static void rejected(Fixture *f, const uint8_t *bytes, size_t length, uint64_t now)
{
    static const MarcoAwdlPreparedTx zero = {0};
    MarcoAwdlPreparedTx tx;
    memset(&tx,0xcc,sizeof(tx));
    assert(!prepare(f,bytes,length,now,&tx));
    assert(!memcmp(&tx,&zero,sizeof(tx)));
}

static void valid(int qos, size_t payload)
{
    Fixture f = fixture();
    uint8_t bytes[MaxFrame], expected[60] = {0x1c,0,3,5,0,0,2};
    size_t length = frame(bytes,qos,payload), header = qos ? 26u : 24u;
    MarcoAwdlPreparedTx tx;
    expected[4] = (uint8_t)length; expected[5] = (uint8_t)(length >> 8);
    expected[9] = qos ? 0x2d : 0x0c; /* halfwords and MH_PAD */
    memcpy(expected + 32,bytes,header);
    assert(prepare(&f,bytes,length,f.window.opensUs,&tx));
    assert(prepare(&f,bytes,length,f.window.opensUs + 1,&tx));
    assert(!current(&f,&tx,f.window.opensUs));
    assert(tx.tb0Length == 20 && tx.tb1Length == (qos ? 40 : 36) && tx.tb2Length == length - header);
    assert(!memcmp(expected,tx.command,sizeof(expected)) && !memcmp(tx.body,bytes + header,tx.tb2Length));
    memset(bytes,0x55,length);
    assert(tx.command[0] == 0x1c && tx.body[0] == 0xaa);
    assert(current(&f,&tx,f.window.deadlineUs - 1));
    assert(!current(&f,&tx,f.window.deadlineUs));
    assert(!current(&f,&tx,f.window.opensUs - 1));
    f.queue.reservationSerial++; assert(!current(&f,&tx,8100)); f.queue.reservationSerial--;
    f.queue.writePointer += f.queue.ringDepth; assert(!current(&f,&tx,8100)); f.queue.writePointer -= f.queue.ringDepth;
    f.queue.stationId++; assert(!current(&f,&tx,8100)); f.queue.stationId--;
    f.queue.queueId++; assert(!current(&f,&tx,8100)); f.queue.queueId--;
    f.queue.peerMac[5]++; assert(!current(&f,&tx,8100)); f.queue.peerMac[5]--;
    f.queue.allocationGeneration++; f.window.allocationGeneration++; assert(!current(&f,&tx,8100));
    f.queue.allocationGeneration--; f.window.allocationGeneration--;
    f.window.deadlineUs--; assert(!current(&f,&tx,8100)); f.window.deadlineUs++;
    f.policy.allowed[5]=0; assert(!current(&f,&tx,8100));
}

static void invalid(void)
{
    static const unsigned dirtyOffsets[] = {0,1,2,4,10,16,22,24,25,26,38,39,40,41,46,47,50,66};
    Fixture f = fixture();
    uint8_t bytes[MaxFrame]; MarcoAwdlPreparedTx tx;
    size_t i, length = frame(bytes,1,17);
    for (i=0; i<sizeof(dirtyOffsets)/sizeof(dirtyOffsets[0]); i++) {
        bytes[dirtyOffsets[i]] ^= 1;
        rejected(&f,bytes,length,8100);
        bytes[dirtyOffsets[i]] ^= 1;
    }
    /* Protected/DS/HT-control/A-MSDU and non-data frames cannot pass. */
    bytes[1]=0x40; rejected(&f,bytes,length,8100); bytes[1]=0x80; rejected(&f,bytes,length,8100); bytes[1]=0;
    bytes[24]=0x80; rejected(&f,bytes,length,8100); bytes[24]=0;
    bytes[0]=0xd0; rejected(&f,bytes,length,8100); bytes[0]=0x88;
    bytes[42]=0x40; rejected(&f,bytes,length,8100); bytes[42]=0x60;
    for (i=0; i<length; i++) rejected(&f,bytes,i,8100);
    rejected(&f,bytes,length + 1,8100); rejected(&f,bytes,MaxFrame + 1u,8100);
    rejected(&f,NULL,length,8100); assert(!prepare(&f,bytes,length,8100,NULL));
    rejected(&f,bytes,length,7999); rejected(&f,bytes,length,31000);
    f.queue.ready=0; rejected(&f,bytes,length,8100); f.queue.ready=1;
    f.queue.commandVersion=9; rejected(&f,bytes,length,8100); f.queue.commandVersion=10;
    f.queue.queueId=0; rejected(&f,bytes,length,8100); f.queue.queueId=512; rejected(&f,bytes,length,8100); f.queue.queueId=5;
    f.queue.ringDepth=63; rejected(&f,bytes,length,8100);
    f.queue.ringDepth=64; rejected(&f,bytes,length,8100); f.queue.ringDepth=MarcoPeerRingDepth;
    f.queue.stationId=255; rejected(&f,bytes,length,8100); f.queue.stationId=3;
    f.queue.tid=1; rejected(&f,bytes,length,8100); f.queue.tid=0;
    f.queue.reservationSerial=0; rejected(&f,bytes,length,8100); f.queue.reservationSerial=1;
    f.queue.allocationGeneration++; rejected(&f,bytes,length,8100); f.queue.allocationGeneration--;
    f.window.generation++; rejected(&f,bytes,length,8100); f.window.generation--;
    f.window.operatingClass=128; rejected(&f,bytes,length,8100);
    f.window.operatingClass=81; rejected(&f,bytes,length,8100); f.window.operatingClass=115;
    f.window.channel=48; rejected(&f,bytes,length,8100); f.window.channel=44;
    f.phy.confirmed=0; rejected(&f,bytes,length,8100); f.phy.confirmed=44;
    assert(prepare(&f,bytes,length,8100,&tx));
    MarcoAwdlPhyInvalidate(&f.phy); rejected(&f,bytes,length,8100); assert(!current(&f,&tx,8100));
    f = fixture(); f.policy.generation++; rejected(&f,bytes,length,8100);
}

static void wideWindow(void)
{
    Fixture f = fixture();
    MarcoAwdlPreparedTx narrow, wide;
    MarcoAwdlPhyCommand command;
    uint8_t ack[8] = {4,0,0,0,8,1,3,0}, bytes[MaxFrame];
    const size_t length = frame(bytes,1,553);
    static const uint8_t constituent[] = {36,40,44,48};
    size_t i;
    assert(prepare(&f,bytes,length,8100,&narrow));
    for (i = 0; i < sizeof(constituent); i++)
        f.policy.allowed[constituent[i] / 8u] |= (uint8_t)(1u << (constituent[i] % 8u));
    assert(!MarcoAwdlPhyBeginClass(&f.phy,&f.policy,44,128));
    f.policy.allowed80[44/8] = 1u << (44%8);
    f.window.operatingClass = 128;
    rejected(&f,bytes,length,8100);
    assert(MarcoAwdlPhyBeginClass(&f.phy,&f.policy,44,128)); /* same primary, now 80 MHz */
    assert(!current(&f,&narrow,8100));
    assert(MarcoAwdlPhyNext(&f.phy,&f.policy,3,&command));
    assert(command.bytes[12] == 2 && command.bytes[16] == 44 && command.bytes[21] == 2 &&
        command.bytes[22] == 4); /* PHY MODIFY, 44 primary + 10 MHz relative to center 42 */
    assert(MarcoAwdlPhyCompleteRx(&f.phy,&f.policy,ack,sizeof(ack)) == 1);
    rejected(&f,bytes,length,8100); /* RLC still in flight */
    ack[5]=5; ack[6]=4;
    assert(MarcoAwdlPhyNext(&f.phy,&f.policy,4,&command));
    assert(MarcoAwdlPhyCompleteRx(&f.phy,&f.policy,ack,sizeof(ack)) == 1);
    assert(prepare(&f,bytes,length,8100,&wide) && current(&f,&wide,8101));
    f.window.operatingClass=115;
    rejected(&f,bytes,length,8101); assert(!current(&f,&narrow,8101)); assert(!current(&f,&wide,8101));
    f.window.operatingClass=128;
    f.policy.allowed[36/8] ^= 1u << (36%8); /* known set by the fixture */
    rejected(&f,bytes,length,8101); assert(!current(&f,&wide,8101));
    f.policy.allowed[36/8] |= 1u << (36%8);
    f.policy.allowed80[44/8] = 0;
    rejected(&f,bytes,length,8101); assert(!current(&f,&wide,8101));
}

int main(void)
{
    valid(0,0); valid(0,545); valid(0,2304-56);
    valid(1,0); valid(1,17); valid(1,2304-56);
    invalid(); wideWindow();
    puts("AX101 Gen3 TX_CMD v10 peer IPv6, transfer spans, 20/80-MHz PHY, reservation and deadline checks passed (offline).");
    return 0;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/awdl_peer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static const uint8_t peer[6] = {2,0x42,0x66,5,8,1};
static const MarcoPeerDmaMap rings = {0x100000,0x200000};

static MarcoAx101FirmwareLayout abi(void)
{
    MarcoAx101FirmwareLayout v = {0};
    v.versionMinor = 0x6b44fa0b;
    v.txCommandVersion = 10; v.phyContextCommandVersion = 4; v.rlcConfigCommandVersion = 2;
    v.hasCdbCapabilityWord = v.bindingCdbSupport = 1;
    v.hasMldCapabilityWord = v.mldSupport = 1;
    v.rateConfigVersion = 4; v.scdQueueVersion = 3; v.scdQueueResponse = 2; v.txResponseVersion = 7;
    return v;
}

static MarcoPeerRadio owner(void)
{
    MarcoPeerRadio r = {0};
    r.generation = 21; r.queueMask[0] = 1; r.linkReady = 1; r.nvmRead = 1; r.txChains = 3;
    r.local[0] = 2; r.local[5] = 88;
    return r;
}

static void start(MarcoPeerState *s, MarcoPeerRadio *r, const MarcoAx101FirmwareLayout *v)
{
    assert(MarcoPeerBegin(s,r,v,&rings,peer,0x150));
    assert(!s->queue.ready && (r->stationMask & 2));
}

static void addStationAndRate(MarcoPeerState *s, MarcoPeerRadio *r)
{
    MarcoPeerCommand c;
    uint8_t expected[104] = {0x0a,3,254,0,96}, reply[8] = {4,0,0,0,0x0a,3,254,0};
    expected[8] = 1;
    memcpy(expected+16,peer,6); memcpy(expected+24,peer,6);
    assert(MarcoPeerNext(s,r,254,&c));
    assert(c.length == sizeof(expected) && !memcmp(expected,c.wire,sizeof(expected)));
    assert(!MarcoPeerNext(s,r,20,&c));
    reply[6]--;
    assert(MarcoPeerComplete(s,r,reply,sizeof(reply)) == 0);
    reply[6]++;
    assert(MarcoPeerComplete(s,r,reply,sizeof(reply)) == 1);
    assert(!MarcoPeerComplete(s,r,reply,sizeof(reply)));
    assert(!MarcoPeerNext(s,r,254,&c));
    assert(MarcoPeerNext(s,r,255,&c));
    memset(expected,0,sizeof(expected)); expected[0]=15; expected[1]=5; expected[2]=255;
    expected[4]=28; expected[8]=1; expected[14]=3; expected[18]=0x50; expected[19]=1;
    assert(c.length==36 && !memcmp(c.wire,expected,sizeof(expected)));
    reply[4]=15; reply[5]=5; reply[6]=255;
    assert(MarcoPeerComplete(s,r,reply,sizeof(reply)) == 1);
    assert(!s->queue.ready);
}

static void queueCommand(MarcoPeerState *s, MarcoPeerRadio *r)
{
    MarcoPeerCommand c;
    uint8_t expected[44]={0x17,5,0,0,36};
    expected[12]=2; expected[24]=5;
    expected[30]=0x20; expected[38]=0x10;
    assert(MarcoPeerNext(s,r,0,&c));
    assert(c.length==sizeof(expected) && !memcmp(c.wire,expected,sizeof(expected)));
}

static void lifecycle(void)
{
    MarcoAx101FirmwareLayout v=abi(), bad;
    MarcoPeerRadio r=owner(), other;
    MarcoPeerState s={0}, duplicate={0}, copy;
    MarcoPeerDmaMap wrong;
    MarcoPeerCommand c;
    uint8_t ack[16]={12,0,0,0,0x17,5,0,0,28,0,0,0,0xff,0xfc,0,0};
    unsigned i;
    assert(MarcoPeerSupports(&v));
    bad=v; bad.txResponseVersion=6; assert(!MarcoPeerSupports(&bad));
    bad=v; bad.scdQueueResponse=1; assert(!MarcoPeerSupports(&bad));
    bad=v; bad.stationConfigVersion=99; assert(!MarcoPeerSupports(&bad));
    bad=v; bad.mldSupport=0; assert(!MarcoPeerSupports(&bad));
    bad=v; bad.scdQueueVersion=2; assert(!MarcoPeerSupports(&bad));
    bad=v; bad.rateConfigVersion=3; assert(!MarcoPeerSupports(&bad));
    for (i=0;i<8;i++) {
        other=r;
        switch(i) {
        case 0: other.generation=0; break;
        case 1: other.lastAllocation=UINT64_MAX; break;
        case 2: other.linkReady=0; break;
        case 3: other.nvmRead=0; break;
        case 4: other.txChains=4; break;
        case 5: memcpy(other.local,peer,6); break;
        case 6: other.queueMask[0]=0; break;
        default: other.stationMask=2; break;
        }
        assert(!MarcoPeerBegin(&s,&other,&v,&rings,peer,0x150));
    }
    wrong=rings; wrong.byteCount=wrong.tfd+4096; assert(!MarcoPeerSeparateRings(&wrong));
    wrong.byteCount=wrong.tfd+4096; assert(MarcoPeerSeparateRingsOfDepth(&wrong,16));
    assert(!MarcoPeerSeparateRingsOfDepth(&wrong,128));
    wrong.byteCount=wrong.tfd+32768; assert(MarcoPeerSeparateRingsOfDepth(&wrong,128) && !MarcoPeerSeparateRings(&wrong));
    wrong.byteCount=wrong.tfd+65536; assert(MarcoPeerSeparateRings(&wrong));
    wrong=rings; ++wrong.tfd; assert(!MarcoPeerSeparateRings(&wrong));
    wrong=rings; wrong.tfd=0xfffff000u; assert(!MarcoPeerSeparateRings(&wrong));
    assert(!MarcoPeerBegin(&s,&r,&v,&rings,peer,1));
    start(&s,&r,&v); assert(!MarcoPeerBegin(&duplicate,&r,&v,&rings,peer,0x150));
    addStationAndRate(&s,&r); queueCommand(&s,&r);
    for (i=0;i<11;i++) {
        MarcoPeerRadio fresh=r;
        uint8_t altered[sizeof(ack)];
        memcpy(altered,ack,sizeof(ack)); copy=s;
        switch(i) {
        case 0: altered[0]=11; break;
        case 1: altered[8]=0; break;
        case 2: altered[8]=0; altered[9]=2; break;
        case 3: assert(MarcoReserveDataQueue(fresh.queueMask,28)); break;
        case 4: altered[10]=2; break;
        case 5: altered[15]=6; break;
        case 6: altered[4]=15; break;
        case 7: altered[5]=3; break;
        case 8: altered[2]=1; break;
        case 9: fresh.linkReady=0; break;
        default: altered[4]=2; altered[5]=0; altered[7]=0x80; break;
        }
        assert(MarcoPeerComplete(&copy,&fresh,altered,sizeof(altered))==-1);
        assert(!copy.queue.ready && fresh.stationMask==2 && copy.grantedQueue==0);
    }
    {
        /* Distinct physical queues can have the same five-bit header tag.
         * Releasing the high queue must not clear an unrelated low queue. */
        uint8_t high[sizeof(ack)];
        memcpy(high,ack,sizeof(ack)); high[8]=255; high[9]=1;
        other=r; copy=s;
        assert(MarcoReserveDataQueue(other.queueMask,31));
        assert(MarcoPeerComplete(&copy,&other,high,sizeof(high))==1);
        assert(copy.grantedQueue==511 && copy.queue.queueId==511 && MarcoHasDataQueue(other.queueMask,511));
        assert(MarcoPeerBeginClose(&copy,&other,1) && MarcoPeerNext(&copy,&other,1,&c));
        high[0]=4; high[6]=1;
        assert(MarcoPeerComplete(&copy,&other,high,sizeof(high))==1);
        assert(!MarcoHasDataQueue(other.queueMask,511) && MarcoHasDataQueue(other.queueMask,31));
    }
    {
        /* Physical AX101 iwlwifi-so-a0-hr-b0-89.ucode returns queue=1, flags=0x0001
         * (TX_QUEUE_CFG_ENABLE_QUEUE), write_pointer=0, reserved=0. */
        uint8_t hwAck[sizeof(ack)];
        memcpy(hwAck,ack,sizeof(ack));
        hwAck[8]=1; hwAck[9]=0; hwAck[10]=1; hwAck[11]=0;
        hwAck[12]=0; hwAck[13]=0; hwAck[14]=0; hwAck[15]=0;
        other=r; copy=s;
        assert(MarcoPeerComplete(&copy,&other,hwAck,sizeof(hwAck))==1);
        assert(copy.grantedQueue==1 && copy.queue.queueId==1 && copy.queue.writePointer==0 &&
            MarcoHasDataQueue(other.queueMask,1));
    }
    other=r; other.generation++;
    assert(MarcoPeerComplete(&s,&other,ack,sizeof(ack))==0);
    assert(MarcoPeerComplete(&s,&r,ack,sizeof(ack))==1);
    assert(s.queue.ready && s.grantedQueue==28 && s.queue.writePointer==0xfcff &&
        s.queue.queueId==28 && s.queue.ringDepth==256 && r.queueMask[0]==(1u|(1u<<28)));
    assert(!MarcoPeerBeginClose(&s,&r,0) && !s.queue.ready);
    copy=s;
    assert(MarcoPeerBeginClose(&s,&r,1));
    assert(MarcoPeerNext(&s,&r,1,&c));
    assert(c.length==44 && c.wire[0]==0x17 && c.wire[8]==1 && c.wire[12]==2);
    for (i=13;i<c.length;i++) assert(!c.wire[i]);
    ack[0]=4; ack[6]=1;
    assert(MarcoPeerComplete(&s,&r,ack,sizeof(ack))==1 && r.queueMask[0]==1 && r.stationMask==2);
    assert(MarcoPeerNext(&s,&r,2,&c));
    assert(c.length==12 && c.wire[0]==12 && c.wire[1]==3 && c.wire[8]==1);
    ack[4]=12; ack[5]=3; ack[6]=2;
    assert(MarcoPeerComplete(&s,&r,ack,sizeof(ack))==1 && !r.stationMask && !s.queue.ready);
    start(&s,&r,&v);
    assert(!MarcoPeerOwned(&copy,&r));
    assert(s.allocation==2 && !MarcoPeerComplete(&s,&r,ack,sizeof(ack)));
}

static void pinned(const char *path)
{
    FILE *f;
    uint8_t *image;
    MarcoAx101FirmwareLayout v;
#ifdef _MSC_VER
    assert(!fopen_s(&f,path,"rb"));
#else
    f=fopen(path,"rb"); assert(f);
#endif
    image=(uint8_t *)malloc(1530736); assert(image);
    assert(fread(image,1,1530736,f)==1530736 && fgetc(f)==EOF);
    fclose(f);
    assert(MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1,image,1530736,&v));
    free(image);
    assert(MarcoPeerSupports(&v) && !v.stationConfigVersion && !v.stationRemoveVersion);
    assert(v.hasPhySku && v.imageTxAntennas==3 && v.imageRxAntennas==3 && v.txAntennaVersion==1);
    assert(v.pnvmNotificationVersion == 1);
    assert(v.btConfigVersion==6 && v.hasBtCapabilityWord && v.btMplut==1 && v.txResponseVersion==7);
    assert(v.socLatencySupport && v.socConfigVersion==2 && v.scanRequestVersion==17);
    assert(v.larSupport && v.mccApi && v.mcc11ax && v.mccCmdVersion==1 && v.mccReplyVersion==5);
    puts("Pinned SoF/HR1: MLD fixed STA v1, TLC v4, SCD queue v3/reply v2.");
}

int main(int argc, char **argv)
{
    assert(argc<=2);
    lifecycle();
    if (argc==2) pinned(argv[1]);
    puts("AX101 station, rate, data queue grant, teardown and replay-generation checks passed.");
    return 0;
}

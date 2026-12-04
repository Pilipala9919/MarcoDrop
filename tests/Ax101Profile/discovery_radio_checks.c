/* SPDX-License-Identifier: GPL-3.0-only */
#define MARCO_DISCOVERY_MODEL
#include "../../drivers/ax101/discovery_radio.c"
#include <stdio.h>
#include <stdlib.h>

static const UCHAR local[]={2,0,0,0,0,2};
static const ULONGLONG startUs=(UINT64_C(1)<<32)-4096;
static UCHAR tfds[MarcoMgmtRingDepth*MarcoPeerTfdStride], counts[MarcoPeerByteCountBytes],
    commands[MarcoMgmtRingDepth*MarcoPeerCommandStride], bodies[MarcoMgmtRingDepth*MarcoPeerBodyStride];
static ModelBuffer dma[]={{tfds,0x100000},{counts,0x200000},{commands,0x300000},{bodies,0x400000}};
static ULONG bar[MarcoIrqBarBytes/sizeof(ULONG)];
static MARCO_GEN3_BOOT control;

static MarcoAx101FirmwareLayout baseAbi(void)
{
    MarcoAx101FirmwareLayout fw={0};
    fw.phyContextCommandVersion=4; fw.rlcConfigCommandVersion=2; fw.txCommandVersion=10;
    fw.hasCdbCapabilityWord=fw.bindingCdbSupport=1;
    fw.hasMldCapabilityWord=fw.mldSupport=fw.stationExplicitMfp=1;
    fw.versionMinor=0x6b44fa0b; fw.rateConfigVersion=4;
    fw.scdQueueVersion=3; fw.scdQueueResponse=2; fw.txResponseVersion=7;
    return fw;
}

static void setup(MARCO_RADIO_BOOT *r,const MarcoAx101FirmwareLayout *fw,UCHAR ch)
{
    memset(r,0,sizeof(*r)); memset(&model,0,sizeof(model));
    memset(tfds,0xa5,sizeof(tfds)); memset(counts,0,sizeof(counts));
    memset(commands,0,sizeof(commands)); memset(bodies,0,sizeof(bodies)); memset(bar,0,sizeof(bar));
    r->PeerBuffers.Tfd=(WDFCOMMONBUFFER)&dma[0]; r->PeerBuffers.ByteCount=(WDFCOMMONBUFFER)&dma[1];
    r->PeerBuffers.Commands=(WDFCOMMONBUFFER)&dma[2]; r->PeerBuffers.Bodies=(WDFCOMMONBUFFER)&dma[3];
    r->Bar=(PUCHAR)bar; r->BarBytes=sizeof(bar); r->Exposed=TRUE;
    r->Control=&control; control.RawRevision=bar[HwRevision/4]=0x430; bar[GpControl/4]=0x08000000;
    r->Runtime.Generation=r->Mac.generation=r->Policy.active.generation=r->Phy.generation=37;
    r->Phy.phase=MarcoPhyIdle; r->Phy.desired=r->Phy.confirmed=r->Mac.channel=ch;
    r->Mac.operatingClass=r->Phy.operatingClass=MarcoAwdlPhy20Class(ch);
    r->Policy.active.allowed[ch/8u]=(UCHAR)(1u<<(ch%8u));
    r->Policy.active.rxAntennaMask=r->Phy.rxMask=3;
    r->ActivePolicy=TRUE; r->Mac.phase=MarcoMacListening;
    r->Runtime.Phase=MarcoRuntimeListening; r->Runtime.PowerState=2;
    model.tick=startUs*10u;
    MarcoLeaseStart(&r->DiscoveryLease.State,r->Runtime.Generation);
    assert(MarcoLeaseRenew(&r->DiscoveryLease.State,1,r->DiscoveryLease.State.fileEpoch,model.tick)==MarcoRenewOk);
    MarcoDiscoveryRadioInit(&r->DiscoveryTx,fw,r->Runtime.Generation,local,1);
    assert(r->DiscoveryTx.Qualified);
}

static int configure(MARCO_RADIO_BOOT *r,USHORT first,USHORT queue)
{
    MarcoPeerCommand cmd;
    UCHAR add[8]={4,0,0,0,0x0a,3,30,0}, alloc[16]={12,0,0,0,0x17,5,31,0};
    UCHAR expect[104]={0x0a,3,30,0,96};
    expect[8]=2; expect[32]=1; expect[44]=1; /* listener station, NULL peer, MFP */
    assert(MarcoDiscoveryRadioNext(&r->DiscoveryTx,&r->PeerBuffers,30,&cmd)==1);
    assert(cmd.length==sizeof(expect) && !memcmp(cmd.wire,expect,sizeof(expect)));
    add[6]--; assert(!MarcoDiscoveryRadioReply(&r->DiscoveryTx,add,sizeof(add))); add[6]++;
    assert(MarcoDiscoveryRadioReply(&r->DiscoveryTx,add,sizeof(add))==1);
    assert(MarcoDiscoveryRadioNext(&r->DiscoveryTx,&r->PeerBuffers,31,&cmd)==1);
    assert(cmd.length==44 && cmd.wire[0]==0x17 && cmd.wire[1]==5 &&
        cmd.wire[12]==4 && cmd.wire[16]==15 && cmd.wire[24]==4);
    assert(MarcoAx101AliveLe32(cmd.wire+28)==dma[1].bus && MarcoAx101AliveLe32(cmd.wire+36)==dma[0].bus);
    alloc[8]=(UCHAR)queue; alloc[9]=(UCHAR)(queue>>8);
    alloc[12]=(UCHAR)first; alloc[13]=(UCHAR)(first>>8);
    int accepted=MarcoDiscoveryRadioReply(&r->DiscoveryTx,alloc,sizeof(alloc));
    if (accepted!=1) return accepted;
    assert(!MarcoDiscoveryRadioNext(&r->DiscoveryTx,&r->PeerBuffers,32,&cmd));
    assert(r->DiscoveryTx.Grant.queue==queue && r->DiscoveryTx.Grant.pointer==first);
    return 1;
}

static void txResponse(UCHAR p[56],USHORT next,UCHAR status,USHORT queue)
{
    memset(p,0,56); p[0]=52; p[4]=0x1c; p[7]=(UCHAR)(queue&31u);
    p[8]=1; p[41]=0x2f; p[42]=0xd0; p[44]=(UCHAR)queue; p[45]=(UCHAR)(queue>>8); p[48]=status;
    p[52]=(UCHAR)next; p[53]=(UCHAR)(next>>8);
}

static ULONGLONG frameFingerprint(const UCHAR *p,SIZE_T n,ULONGLONG hash)
{
    while (n--) hash=(hash^*p++)*UINT64_C(1099511628211);
    return hash;
}

/* Golden bytes were independently emitted by AwdlAnnouncer.TryAnnounce with
 * local 02:00:00:00:00:02, epoch 2^32-4096 us, name MarcoDrop, at NextDueUs.
 * Hash covers the entire reassembled MPDU from the three device DMA blocks. */
static void checkAirFrames(const MarcoAx101FirmwareLayout *fw)
{
    const ULONGLONG hashes[][3]={
        {UINT64_C(0xb0febc7cddf642cb),UINT64_C(0xd32bb456e9cca0b7),UINT64_C(0x5be68bb3997b9504)},
        {UINT64_C(0xc99e123cafa32c32),UINT64_C(0x337d6effca20526e),UINT64_C(0x2170106ad56d8795)},
        {UINT64_C(0xed1dd15639636be6),UINT64_C(0xeab153634b3e6c6a),UINT64_C(0xb6b646fa842f2dc1)}
    };
    const unsigned offsets[]={0,98304,112640};
    const UCHAR channels[]={6,44,149};
    const USHORT queues[]={31,32,511};
    MARCO_RADIO_BOOT r;
    unsigned i,j;
    for (i=0;i<3;i++) {
        USHORT queue=queues[i];
        setup(&r,fw,channels[i]); assert(configure(&r,0xffff,queue)==1);
        for (j=0;j<3;j++) {
            USHORT old=r.DiscoveryTx.Grant.pointer, next=(USHORT)(old+1u);
            unsigned slot=old%128, length=j==2 ? 257 : 273;
            const UCHAR *t=tfds+slot*MarcoPeerTfdStride,*cmd=commands+slot*MarcoPeerCommandStride;
            const UCHAR *body=bodies+slot*MarcoPeerBodyStride;
            ULONGLONG hash;
            UCHAR rsp[56];
            if (j) {
                model.tick=(startUs+offsets[j]-1)*10u;
                assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==j);
            }
            model.tick=(startUs+offsets[j])*10u;
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
            assert(model.writes==j+1 && bar[0x460/4]==(((ULONG)queue<<16)|next) && !model.held);
            assert(r.DiscoveryTx.PendingTx && r.DiscoveryTx.Grant.pointer==next && r.Runtime.DiscoveryState==3);
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==j+1);
            assert(MarcoAx101AliveLe16(t)==3 && MarcoAx101AliveLe16(t+2)==20 && MarcoAx101AliveLe16(t+12)==36 &&
                MarcoAx101AliveLe16(t+22)==length-24 && MarcoAx101AliveLe16(counts+2*slot)==length);
            assert(MarcoAx101AliveLe32(t+4)==dma[2].bus+slot*MarcoPeerCommandStride &&
                MarcoAx101AliveLe32(t+14)==dma[2].bus+slot*MarcoPeerCommandStride+20 &&
                MarcoAx101AliveLe32(t+24)==dma[3].bus+slot*MarcoPeerBodyStride);
            assert(cmd[0]==0x1c && cmd[2]==slot && cmd[3]==(queue&31u) && MarcoAx101AliveLe16(cmd+4)==length &&
                MarcoAx101AliveLe16(cmd+6)==3 && MarcoAx101AliveLe32(cmd+8)==0xc00 && MarcoAx101AliveLe32(cmd+20)==0x4100);
            assert(cmd[32]==0xd0 && !memcmp(cmd+42,local,6) && body[6]==(j==2 ? 0 : 3));
            assert(MarcoAx101AliveLe32(body+8)==(uint32_t)(model.tick/10u));
            hash=frameFingerprint(cmd+32,24,UINT64_C(14695981039346656037));
            assert(frameFingerprint(body,length-24,hash)==hashes[i][j]);
            txResponse(rsp,next,1,queue);
            rsp[44]^=32u; /* same five header bits; a different physical queue */
            assert(!MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp)) && r.DiscoveryTx.PendingTx);
            rsp[44]^=32u;
            ++r.Runtime.Generation; assert(!MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))); --r.Runtime.Generation;
            rsp[44]++; assert(!MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))); rsp[44]--;
            rsp[52]^=1; assert(MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))==-1); rsp[52]^=1;
            rsp[42]=8; assert(MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))==-1); rsp[42]=0xd0;
            rsp[41]=0x1f; assert(MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))==-1); rsp[41]=0x2f;
            assert(MarcoDiscoveryRadioComplete(&r,rsp,55)==-1 && r.DiscoveryTx.PendingTx && r.Runtime.DiscoveryReclaimed==j);
            rsp[48]=(UCHAR)(j==0?1 : j==1?2 : 0x82);
            assert(MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp))==1 && !r.DiscoveryTx.PendingTx &&
                r.Runtime.DiscoverySubmitted==j+1 && r.Runtime.DiscoveryReclaimed==j+1 &&
                r.Runtime.DiscoverySuccessful==(j==2?2:j+1));
            assert(!MarcoDiscoveryRadioComplete(&r,rsp,sizeof(rsp)));
        }
    }
}

static void checkGates(const MarcoAx101FirmwareLayout *fw)
{
    MARCO_RADIO_BOOT r; unsigned i;
    enum { Expired, ShortLease, StaleGeneration, NoActive, LostChannel, NoPower, NoPlatform, InactiveMac,
        RevokedUnderLock, ExpiredUnderLock, ExpiredAtPost, RxPending, IrqPending, PhysicalSwitch, KillIrq,
        FlowError, HardwareError, HotUnplug, Stopped, DifferentCard, Count };
    for(i=0;i<Count;i++) {
        ULONGLONG lease, tick;
        NTSTATUS expected=STATUS_SUCCESS;
        setup(&r,fw,44); assert(configure(&r,127,7)==1); lease=r.DiscoveryLease.State.until; tick=model.tick;
        switch(i) {
        case Expired: lease=tick; break;
        case ShortLease: lease=tick+20479; break;
        case StaleGeneration: ++r.Runtime.Generation; break;
        case NoActive: r.ActivePolicy=FALSE; break;
        case LostChannel: memset(r.Policy.active.allowed,0,sizeof(r.Policy.active.allowed)); break;
        case NoPower: r.Runtime.PowerState=1; break;
        case NoPlatform: r.Runtime.PlatformStatus=STATUS_DEVICE_NOT_READY; break;
        case InactiveMac: r.Mac.waiting=1; break;
        case RevokedUnderLock: model.revoke=TRUE; break;
        case ExpiredUnderLock: model.atLock=tick+20480; break;
        case ExpiredAtPost: model.atPost=tick+20480; break;
        case RxPending: model.causeAtLock=&bar[0x2800/4]; break;
        case IrqPending: r.Irq.Pending=1; break;
        case PhysicalSwitch: bar[GpControl/4]=0; expected=STATUS_DEVICE_POWERED_OFF; break;
        case KillIrq: bar[MsixHwCause/4]=MARCO_HW_RFKILL; expected=STATUS_DEVICE_POWERED_OFF; break;
        case FlowError: bar[0x2800/4]=MARCO_FLOW_ERR; expected=STATUS_DEVICE_POWERED_OFF; break;
        case HardwareError: bar[MsixHwCause/4]=MARCO_HW_ERRORS; expected=STATUS_DEVICE_POWERED_OFF; break;
        case HotUnplug: bar[GpControl/4]=MAXULONG; expected=STATUS_DEVICE_NOT_CONNECTED; break;
        case Stopped: r.Cancel=1; expected=STATUS_INVALID_DEVICE_STATE; break;
        case DifferentCard: ++bar[HwRevision/4]; expected=STATUS_DEVICE_NOT_CONNECTED; break;
        }
        assert(MarcoDiscoveryRadioService(&r,lease)==expected);
        assert(model.writes==0 && !model.held && !r.DiscoveryTx.PendingTx && r.DiscoveryTx.Grant.pointer==127 &&
            !r.DiscoveryTx.FrameSequence && !r.Runtime.DiscoverySubmitted);
        assert((model.locks!=0)==(i>=RevokedUnderLock));
        if (i==RxPending || i==IrqPending || i==ExpiredAtPost) {
            /* IRQ draining (or the next timer pass) leaves the queue usable. */
            bar[0x2800/4]=0; model.causeAtLock=NULL; r.Irq.Pending=0;
            model.atPost=0; model.tick+=20480;
            assert(MarcoDiscoveryRadioService(&r,lease)==STATUS_SUCCESS);
            assert(model.writes==1 && r.DiscoveryTx.PendingTx && r.DiscoveryTx.Grant.pointer==128);
        }
    }
    setup(&r,fw,44);
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && r.Runtime.DiscoveryState==1);
    assert(configure(&r,127,7)==1);
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==1);
    model.tick=r.DiscoveryTx.CompletionDeadline-1;
    assert(MarcoDiscoveryRadioService(&r,0)==STATUS_SUCCESS);
    model.tick++;
    assert(MarcoDiscoveryRadioService(&r,0)==STATUS_IO_TIMEOUT && r.DiscoveryTx.PendingTx && model.writes==1);
}

/* The actual encoder and producer are both quiet for the reserved scan
 * slot, even if an IRQ or a late home return wakes the worker then. */
static void checkPassiveAnnouncement(const MarcoAx101FirmwareLayout *fw)
{
    MARCO_RADIO_BOOT r;
    UCHAR reply[56];
    setup(&r,fw,44); r.HomeChannel=44; r.HomeClass=115;
    r.Policy.active.allowed[0]|=1u<<6;
    assert(configure(&r,0,7)==1);
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==1);
    /* DMA body begins after the 24-byte 802.11 MAC header. */
    assert(bodies[16+3+33+6+28]==44 && !bodies[16+3+33+6+30] && !bodies[16+3+33+6+31]);
    assert(!r.DiscoveryTx.HomeMifs);
    txResponse(reply,1,1,7); assert(MarcoDiscoveryRadioComplete(&r,reply,sizeof(reply))==1 && r.DiscoveryTx.HomeMifs==1);
    model.tick=(startUs+15u*MarcoPeerSlotUs)*10u;
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==1);
    r.Phy.confirmed=r.Phy.desired=r.Mac.channel=6;
    r.Phy.operatingClass=r.Mac.operatingClass=81;
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==1);
    model.tick+=10u*MarcoPeerSlotUs; /* hardware still reports old frequency */
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==1);
    r.Phy.confirmed=r.Phy.desired=r.Mac.channel=44;
    r.Phy.operatingClass=r.Mac.operatingClass=115;
    assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && model.writes==2);
}

#include "peer_ipv6_radio_checks.h"

int main(int argc,char **argv)
{
    MarcoAx101FirmwareLayout fw=baseAbi();
    assert(argc<=2);
    if (argc==2) {
        const size_t size=1530736;
        MarcoAx101Profile p=MarcoAx101ResolveProfile(0x8086,0x7a70,0x8086,0x0244,0x11,0x430,0x0010c000);
        UCHAR *data=(UCHAR*)malloc(size);
        FILE *file;
        assert(fopen_s(&file,argv[1],"rb")==0 && data && fread(data,1,size,file)==size && fgetc(file)==EOF && !ferror(file));
        fclose(file); assert(MarcoAx101ReadFirmwareLayout(p,data,size,&fw)); free(data);
    }
    checkPassiveAnnouncement(&fw); checkAirFrames(&fw); checkGates(&fw); checkPeerIpRadio(&fw); checkPeerTcpBootstrap(&fw);
    checkOutboundTcp(&fw);
    puts("IPv6 listener ring: scoped NS/NA, discovery-only TCP handshake, reordered FW/RX and multicast mDNS passed (mock MMIO and host port).");
    {
        MARCO_RADIO_BOOT radio;
        const USHORT invalid[]={0,512,65535};
        for (unsigned i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i) {
            setup(&radio,&fw,44);
            assert(configure(&radio,0xffff,invalid[i])==-1 && !radio.DiscoveryTx.Grant.queue);
            assert(!model.writes && radio.DiscoveryTx.Radio.queueMask[0]==1);
        }
        setup(&radio,&fw,44);
        assert(MarcoReserveDataQueue(radio.DiscoveryTx.Radio.queueMask,511));
        assert(configure(&radio,127,511)==-1 && !model.writes);
    }
    puts("Discovery radio passed 9 managed MPDU vectors and 20 pre-publication gate cases, 9-bit firmware queue grants, ring wrap, timeouts and matched TX completions.");
    return 0;
}

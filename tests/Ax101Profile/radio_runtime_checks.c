/* SPDX-License-Identifier: GPL-3.0-only */
/* Compile the production PASSIVE dispatcher and its real KMDF state. Only
 * PCI/WDF, clock and the optional lease/TX owner are replaced by a fixture. */
#include "../../drivers/ax101/radio_boot.h"
#include "../../drivers/ax101/gen3_boot.h"
#include "../../drivers/ax101/discovery_announce.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static ULONGLONG fixtureNow;
static NTSTATUS platform;
static UCHAR seq, sentOpcode, sentGroup, sentAction, sentChannel;
static ULONG fixtureGp2;
static int optIn, forwarded, dropped;
static unsigned nframes, submitted, retired, drains, restocks;
static UCHAR packets[2][512];

static NTSTATUS Address(PUCHAR bar, SIZE_T length, UCHAR out[6])
{
    static const UCHAR mac[6] = {0x08,0x11,0x22,0x33,0x44,0x55};
    (void)bar; (void)length; memcpy(out,mac,6); return STATUS_SUCCESS;
}
static NTSTATUS Platform(WDFDEVICE device) { (void)device; return platform; }
static BOOLEAN Next(const MARCO_GEN3_BOOT *boot, UCHAR *out)
{
    (void)boot;
    if (submitted != retired) return FALSE;
    *out = (UCHAR)(7u+retired); return TRUE;
}
static NTSTATUS Send(PUCHAR bar,SIZE_T barBytes,MARCO_GEN3_BOOT *boot,const UCHAR *cmd,SIZE_T length)
{
    (void)bar; (void)barBytes; (void)boot;
    assert(submitted == retired && length == 8u + cmd[4] && cmd[2] == (UCHAR)(7u+retired));
    sentOpcode=cmd[0]; sentGroup=cmd[1]; sentAction=length>=13 ? cmd[12] : 0; sentChannel=length>=17 ? cmd[16] : 0; seq=cmd[2]; ++submitted; return STATUS_SUCCESS;
}
static BOOLEAN Confirm(MARCO_GEN3_BOOT *boot,UCHAR gr,UCHAR id,UCHAR index)
{
    (void)boot; assert(retired+1 == submitted && gr==sentGroup && id==sentOpcode && index==seq);
    ++retired; return TRUE;
}
static NTSTATUS Drain(MARCO_RX_QUEUE *rx,MarcoRuntimeConsumer fn,void *ctx)
{
    unsigned i;
    (void)rx;
    ++drains;
    for(i=0;i<nframes;++i) {
        size_t n;
        NTSTATUS status;
        MarcoRuntimeEvent evt=MarcoRuntimeClassify(packets[i],sizeof(packets[i]),&n);
        assert(evt!=MarcoRtInvalid);
        status=fn(ctx,evt,packets[i],n);
        if(status!=STATUS_SUCCESS)return status;
    }
    nframes=0; return STATUS_SUCCESS;
}
static USHORT Producer(const MARCO_RX_QUEUE *rx) { (void)rx; return (USHORT)(8u*drains); }
static NTSTATUS Restock(PUCHAR bar,SIZE_T limit,USHORT value)
{
    (void)bar; (void)limit; assert(value==8u*drains); ++restocks; return STATUS_SUCCESS;
}
static void Rearm(MARCO_AX101_IRQ *irq) { (void)irq; }
static void LeaseOpen(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen) { lease->State.generation=gen; }
static void LeaseEnd(MARCO_DISCOVERY_LEASE *lease) { lease->State.generation=0; }
static ULONGLONG LeaseUntil(MARCO_DISCOVERY_LEASE *lease,ULONGLONG gen) { (void)lease;(void)gen;return optIn ? fixtureNow+100000000 : 0; }
static void DiscoverInit(MarcoDiscoveryRadioTx *tx,const MarcoAx101FirmwareLayout *fw,ULONGLONG gen,const UCHAR mac[6],UCHAR ant)
{ (void)tx;(void)fw;(void)gen;(void)mac;(void)ant; }
static int DiscoveryNext(MarcoDiscoveryRadioTx *tx,const MARCO_AWDL_PEER_BUFFERS *b,UCHAR sequence,MarcoPeerCommand *cmd)
{ (void)tx;(void)b;(void)sequence;(void)cmd; assert(0); return -1; }
static int DiscoveryReply(MarcoDiscoveryRadioTx *tx,const UCHAR *p,SIZE_T n)
{ (void)tx;(void)p;(void)n; return 0; }
static NTSTATUS DiscoveryService(MARCO_RADIO_BOOT *r,ULONGLONG until)
{ (void)r; (void)until; return STATUS_SUCCESS; }
static int DiscoveryComplete(MARCO_RADIO_BOOT *r,const UCHAR *p,SIZE_T n)
{ (void)r;(void)p;(void)n;return 0; }

static ULONGLONG Precise(PULONGLONG qpc) { *qpc=fixtureNow;return fixtureNow; }
static NTSTATUS Sample(PUCHAR bar,SIZE_T len,ULONG *gp,ULONGLONG *host)
{ (void)bar;(void)len;*gp=fixtureGp2;*host=fixtureNow;return STATUS_SUCCESS; }
static void PeerReceive(MARCO_RADIO_BOOT *r, const MarcoAwdlRxEvent *f)
{ (void)r; (void)f; ++forwarded; }
static void PeerForget(MARCO_RADIO_BOOT *r) { (void)r; ++dropped; }
#define MarcoRadioPeerReceive PeerReceive
#define MarcoRadioPeerForget PeerForget
#define KeQueryInterruptTimePrecise Precise
#define MarcoGen3SampleClock Sample
#define MARCO_RUNTIME_HOST_CHECK
#undef KeQueryInterruptTime
#define KeQueryInterruptTime() fixtureNow
#define MarcoCheckBoardPlatform Platform
#define MarcoReadLocalAddress Address
#define MarcoGen3NextRuntimeSequence Next
#define MarcoGen3SendRuntime Send
#define MarcoGen3ConfirmRuntime Confirm
#define MarcoRxDrainRuntime Drain
#define MarcoGen3PostRx Restock
#define MarcoRxProducer Producer
#define MarcoIrqRearm Rearm
#define MarcoDiscoveryOpenGeneration LeaseOpen
#define MarcoDiscoveryEndGeneration LeaseEnd
#define MarcoDiscoveryLeaseUntil LeaseUntil
#define MarcoDiscoveryRadioInit DiscoverInit
#define MarcoDiscoveryRadioNext DiscoveryNext
#define MarcoDiscoveryRadioReply DiscoveryReply
#define MarcoDiscoveryRadioService DiscoveryService
#define MarcoDiscoveryRadioComplete DiscoveryComplete
#include "../../drivers/ax101/radio_runtime.c"

static void Open(MARCO_RADIO_BOOT *r,const MarcoAx101FirmwareLayout *fw,NTSTATUS platformStatus)
{
    MarcoInitState s={0};
    memset(r,0,sizeof(*r));
    optIn=0; fixtureGp2=0; fixtureNow=1000000; platform=platformStatus; nframes=submitted=retired=drains=restocks=0;
    s.nvmReady=s.initComplete=s.nvmLar=s.currentMccReady=1;
    s.submitted=s.acknowledged=MarcoInitCommandCount; s.macSkuFlags=2;
    s.regulatory.country=0x434e; s.regulatory.source=MarcoMccSourceBios; s.regulatory.channelCount=51;
    s.verifiedDeviceEffectiveDomain=0x434e;
    s.rxChains=s.txChains=s.allowedTxAntennas=3;
    s.boardChannels.flags[3]=s.regionChannels.flags[3]=0x10b;
    r->Antenna.AppliedTxChains=3;
    MarcoStartRuntime(NULL,r,&s,fw,17);
    assert(r->Runtime.Phase==MarcoRuntimeControl && r->Runtime.Generation==17 && r->Runtime.PowerState==1);
    assert(MarcoServiceRadio(r)==STATUS_SUCCESS && submitted==1 && drains==1 && restocks==1);
}
static void Reply(void)
{
    unsigned i=nframes++;
    UCHAR *p=packets[i];
    assert(nframes<=2);
    memset(p,0,256);
    p[0]=4; p[4]=sentOpcode; p[5]=sentGroup;p[6]=seq;
    if(sentGroup==4 && sentOpcode==0) {p[0]=8;p[8]=47;}
}
static NTSTATUS Interrupt(MARCO_RADIO_BOOT *r)
{
    ++fixtureNow; r->Irq.Pending=MarcoIrqRx;return MarcoServiceRadio(r);
}
static void QueueMif(UCHAR channel)
{
    static const UCHAR peer[6]={2,1,2,3,4,5};
    UCHAR *p=packets[0];
    size_t n;
    memset(p,0,sizeof(packets[0]));
    n=MarcoLocalAction(p+72,peer,44,115,7,0,0,1);
    assert(n>40 && n<=sizeof(packets[0])-72);
    MarcoGen3Le(p,n+68,2); p[4]=0xc1;p[7]=0x80;
    MarcoGen3Le(p+8,n,2);p[20]=3;p[50]=channel;
    nframes=1;
}
static void SetRxClock(unsigned seq12,ULONG gp2)
{
    MarcoGen3Le(packets[0]+72+22,seq12<<4,2);
    MarcoGen3Le(packets[0]+52,gp2,4); fixtureGp2=gp2;
}
static void QueueLinkLocal(const MARCO_RADIO_BOOT *r, ULONG gp2)
{
    static const UCHAR header[]={0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,1,0,0,0,0x86,0xdd};
    static const UCHAR peer[]={2,1,2,3,4,5}, bss[]={0,0x25,0,0xff,0x94,0x73};
    UCHAR *p=packets[0], *mac=p+72, *ip=mac+24+sizeof(header);
    memset(p,0,sizeof(packets[0]));
    MarcoGen3Le(p,68+80,2); p[4]=0xc1; p[7]=0x80;
    p[8]=80; p[20]=3; p[50]=44;
    mac[0]=0x08; memcpy(mac+4,r->Filter.local,6); memcpy(mac+10,peer,6); memcpy(mac+16,bss,6);
    memcpy(mac+24,header,sizeof(header)); ip[0]=0x60; ip[6]=59;
    ip[8]=ip[24]=0xfe; ip[9]=ip[25]=0x80;
    SetRxClock(8,gp2); nframes=1;
}
static void ObservePeer(MARCO_RADIO_BOOT *r)
{
    const UCHAR *peer=r->Filter.peer;
    ULONGLONG original;
    unsigned length;
    optIn=1;
    QueueLinkLocal(r,1); assert(Interrupt(r)==STATUS_SUCCESS && !r->Runtime.AwdlIpv6);
    QueueMif(44); packets[0][72+30]=0; /* initial PSF */
    assert(Interrupt(r)==STATUS_SUCCESS && !r->Runtime.AwdlActions && !peer[0]);
    QueueMif(44);length=MarcoAx101AliveLe16(packets[0]+8);
    packets[0][72+length-1]=0; /* missing device class in version TLV */
    assert(Interrupt(r)==STATUS_SUCCESS && !r->Runtime.AwdlActions);
    QueueMif(44); SetRxClock(4095,0xfffff000);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1 && peer[0]==2);
    original=r->HeardPeer.seen100ns;
    QueueMif(44); SetRxClock(4095,0xfffff010);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1);
    QueueMif(44); SetRxClock(4094,0xfffff020);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1);
    QueueMif(44); SetRxClock(0,0xffffe000);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1);
    QueueMif(44); packets[0][72+10]^=4; SetRxClock(0,0xfffff200);
    assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1 && r->HeardPeer.seen100ns==original);
    QueueMif(6);SetRxClock(0,0xfffff300);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1);
    /* An embedded complete list says channel 44. Standalone slot 0 says
     * channel 6. Its explicit operating class/primary takes precedence. */
    QueueMif(44); SetRxClock(0,0xfffff400);
    packets[0][72+40+76+24+3+6]=6;
    assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==1);
    QueueMif(44); SetRxClock(0,12); /* wrap both GP2 and sequence */
    packets[0][72+40+76+24+3+8]=0; /* slot 1 unavailable */
    assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==2);
    QueueLinkLocal(r,18); assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlIpv6==1);
    QueueLinkLocal(r,12+65536);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlIpv6==1);
    QueueLinkLocal(r,8);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlIpv6==1);
    fixtureNow=r->HeardPeer.seen100ns + 10u*MarcoPeerCycleUs;
    assert(MarcoServiceRadio(r)==STATUS_SUCCESS && !peer[0] && !r->HeardPeer.generation);
    QueueLinkLocal(r,40); assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlIpv6==1);
    QueueMif(44);SetRxClock(4,100);assert(Interrupt(r)==STATUS_SUCCESS && r->Runtime.AwdlActions==3 && r->HeardPeer.generation==17);
}
static void Handshake(MARCO_RADIO_BOOT *r,int listener)
{
    static const UCHAR cmds[][2]={{4,4},{1,0x77},{4,0},{1,8},{5,8},{3,8},{3,9},{3,9},{3,9}};
    unsigned i,last=listener?9:5;
    for(i=0;i<last;++i){
        unsigned prior=drains;
        assert(sentOpcode==cmds[i][1] && sentGroup==cmds[i][0]);
        assert(MarcoServiceRadio(r)==STATUS_SUCCESS && drains==prior); /* timer alone does not drain */
        Reply(); assert(Interrupt(r)==STATUS_SUCCESS);
    }
    assert(retired==last && submitted==last && r->Runtime.PowerState==2 && r->Runtime.TemperatureC==47);
    assert(r->Runtime.Channel==44 && drains==last+1 && restocks==drains);
    assert(r->Runtime.Phase==(ULONG)(listener?MarcoRuntimeListening:MarcoRuntimePhy));
}
static void FollowChannels(const MarcoAx101FirmwareLayout *fw)
{
    MARCO_RADIO_BOOT r;
    ULONGLONG first;
    UCHAR *m, *election, *table;
    unsigned commands;
    Open(&r,fw,STATUS_SUCCESS); Handshake(&r,1);
    /* Board would normally populate these independent active grants. */
    r.Policy.active.allowed[0]|=1u<<6;
    optIn=1; QueueMif(44); SetRxClock(40,0xffffff00);
    m=packets[0]+72; table=m+40+76+24+3+6; election=m+40+76+24+44+3;
    election[20]=70; /* higher ranking direct master; own local metric 60 */
    table[2]=6; table[3]=81;
    table[4]=149; table[5]=128; /* no board grant */
    fixtureGp2+=200;        /* worker runs 200 us after reception */
    assert(Interrupt(&r)==STATUS_SUCCESS && r.HeardPeer.schedule.directMaster);
    first=r.HeardPeer.seen100ns;
    assert(first+2000==fixtureNow && !MarcoPeerWindowUntil(&r,fixtureNow,FALSE));
    fixtureNow=first+10u*4000; assert(MarcoPeerWindowUntil(&r,fixtureNow,FALSE)>fixtureNow && !MarcoPeerWindowUntil(&r,fixtureNow,TRUE));
    fixtureNow=first+10u*20000; assert(MarcoPeerWindowUntil(&r,fixtureNow,TRUE)>fixtureNow);
    {
        UCHAR adv[MarcoLocalActionMax], foreign[6]={0x02,9,8,7,6,5};
        const UCHAR *list;
        size_t n=MarcoScheduledAction(adv,r.Filter.local,44,115,4,0,fixtureNow/10u,1,
            &r.HeardPeer,r.Filter.peer,&r.Policy.active,fixtureNow,0);
        assert(n==273);
        list=adv+40+76+24+3;
        assert(list[6]==44 && list[7]==115 && list[8]==6 && list[9]==81 && !list[10] && !list[11]);
        assert(!memcmp(adv+40+3+21,r.Filter.peer,6) && adv[40+76+3+3]==1);
        assert(MarcoDiscoveryAction(adv+24,n-24,r.Filter.local,44,115,(uint32_t)(fixtureNow/10u),&r.Policy.active,r.Filter.peer));
        assert(!MarcoDiscoveryAction(adv+24,n-24,r.Filter.local,44,115,(uint32_t)(fixtureNow/10u),&r.Policy.active,foreign));
    }
    fixtureNow=first+10u*65536; commands=submitted;
    r.DiscoveryTx.PendingTx=TRUE;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && submitted==commands && r.Phy.confirmed==44);
    r.DiscoveryTx.PendingTx=FALSE;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && submitted==commands+1 && r.Phy.waiting && !r.Phy.confirmed);
    assert(sentAction==3 && sentChannel==6 && !MarcoPeerWindowUntil(&r,fixtureNow,FALSE));
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentAction==1 && sentChannel==6);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5 && !r.Phy.confirmed);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Phy.confirmed==6 && r.Mac.channel==6 && !r.CommandDeadline);
    fixtureNow=first+10u*(65536+4000); assert(MarcoPeerWindowUntil(&r,fixtureNow,FALSE)>fixtureNow && !MarcoPeerWindowUntil(&r,fixtureNow,TRUE));
    fixtureNow=first+10u*2*65536; assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && sentAction==3 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentAction==1 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Phy.confirmed==44 && r.Mac.channel==44);
    assert(!MarcoPeerWindowUntil(&r,fixtureNow,FALSE));
    commands=submitted; optIn=0;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && submitted==commands && !r.HeardPeer.generation && !r.Filter.peer[0]);
    assert(r.Runtime.PeerRetunes==2 && r.Runtime.CrossBandRetunes==2);
}
static void PassiveScan(const MarcoAx101FirmwareLayout *fw)
{
    MARCO_RADIO_BOOT r;
    uint8_t ch,op;
    unsigned i;
    Open(&r,fw,STATUS_SUCCESS); Handshake(&r,1);
    r.HomeClass=r.Mac.operatingClass=r.Phy.operatingClass=128;
    r.Policy.active.allowed[0]|=1u<<6;
    for(i=36;i<=48;i+=4) r.Policy.active.allowed[i/8]|=(uint8_t)(1u<<(i%8));
    r.Policy.active.allowed80[44/8]|=1u<<(44%8);
    assert(MarcoListenGeometry(&r.Policy.active,44,128,0,&ch,&op)==2 && ch==6 && op==81);
    assert(MarcoListenGeometry(&r.Policy.active,44,128,1,&ch,&op)==2 && ch==44 && op==115);
    optIn=1; r.DiscoveryTx.ClockStarted=TRUE; r.DiscoveryTx.EpochUs=fixtureNow/10;
    fixtureNow+=10u*15*MarcoPeerSlotUs; r.DiscoveryTx.HomeMifs=1;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && r.Phy.confirmed==44 && !r.CommandDeadline);
    r.DiscoveryTx.HomeMifs=2;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && sentAction==3 && sentChannel==6 && !r.Phy.confirmed);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentAction==1 && sentChannel==6);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Phy.confirmed==6);
    fixtureNow+=10u*MarcoPeerSlotUs;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && sentAction==3 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentAction==1 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Phy.confirmed==44 && r.Mac.operatingClass==128);
    assert(!r.Runtime.PeerRetunes && !r.Runtime.CrossBandRetunes);
    fixtureNow+=10u*15*MarcoPeerSlotUs;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && sentAction==2 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Mac.channel==44 && r.Mac.operatingClass==115);
    optIn=0;
    assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && sentAction==2 && sentChannel==44);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && sentGroup==5);
    Reply(); assert(Interrupt(&r)==STATUS_SUCCESS && r.Mac.operatingClass==128);
}
static void Scenarios(const MarcoAx101FirmwareLayout *fw)
{
    MARCO_RADIO_BOOT r;
    unsigned prior;
    Open(&r,fw,STATUS_SUCCESS);Handshake(&r,1);
    assert(r.Runtime.AllowedSocial20==2 && r.Runtime.SetupReason==MarcoSetupNone);
    ObservePeer(&r);
    r.Irq.Pending=MarcoIrqRx|MarcoIrqRfKill;
    prior=drains;
    assert(MarcoServiceRadio(&r)==STATUS_DEVICE_POWERED_OFF && drains==prior);
    MarcoRadioFault(&r,STATUS_DEVICE_POWERED_OFF);
    assert(r.Runtime.Phase==MarcoRuntimeFault && !r.Runtime.Channel && !r.DiscoveryLease.State.generation &&
        !r.HeardPeer.generation && !r.Filter.peer[0]);
    Open(&r,fw,STATUS_NOT_SUPPORTED);Handshake(&r,0);
    assert(r.Runtime.SetupReason==MarcoPlatformUnresolved && !r.Runtime.AllowedSocial20);
    Open(&r,fw,STATUS_SUCCESS);Reply();packets[0][4]^=1;
    assert(Interrupt(&r)==STATUS_DEVICE_PROTOCOL_ERROR && !retired && submitted==1);
    Open(&r,fw,STATUS_SUCCESS);fixtureNow=r.CommandDeadline;
    assert(MarcoServiceRadio(&r)==STATUS_IO_TIMEOUT && submitted==1 && !retired);
    Open(&r,fw,STATUS_SUCCESS);Reply();memset(packets[1],0,256);nframes=2;
    packets[1][0]=4;packets[1][4]=0xc9;packets[1][5]=1;packets[1][7]=0x80;
    assert(Interrupt(&r)==STATUS_DEVICE_CONFIGURATION_ERROR && submitted==1 && retired==1 && r.Runtime.RegulatoryChanges==1);
    Open(&r,fw,STATUS_SUCCESS);memset(packets[0],0,256);nframes=1;
    packets[0][0]=4;packets[0][4]=0xfe;packets[0][5]=4;packets[0][7]=0x80;
    assert(Interrupt(&r)==STATUS_DEVICE_POWERED_OFF && submitted==1 && !retired);
    Open(&r,fw,STATUS_SUCCESS);r.Cancel=1;prior=drains;
    assert(Interrupt(&r)==STATUS_CANCELLED && drains==prior);
}
int main(int argc,char **argv)
{
    MarcoAx101FirmwareLayout fw={0};
    if(argc==2) {
        FILE *f;
        size_t n;
        UCHAR *p;
        assert(fopen_s(&f,argv[1],"rb")==0);
        assert(!fseek(f,0,SEEK_END));n=(size_t)ftell(f); rewind(f);p=malloc(n);assert(p);
        assert(fread(p,1,n,f)==n);fclose(f);assert(MarcoAx101ReadFirmwareLayout(MarcoAx101ProfileSofHr1,p,n,&fw));free(p);
    } else {
        fw.versionMinor=0x6b44fa0b;fw.phyContextCommandVersion=4;fw.rlcConfigCommandVersion=2;
        fw.hasCdbCapabilityWord=fw.bindingCdbSupport=fw.hasMldCapabilityWord=fw.mldSupport=1;
        fw.hasSmartFifoApiWord=fw.smartFifoOffload=1;fw.macConfigVersion=fw.linkConfigVersion=2;
        fw.hasBtCapabilityWord=fw.fwCtKill=fw.fwTempThresholds=fw.setLtrGen2=1;
        fw.tempThresholdVersion=fw.dtsVersion=fw.dtsResponse=1;fw.devicePowerVersion=7;fw.ctKillNotificationVersion=2;
        fw.imageRxAntennas=3;fw.rxMpduNotificationVersion=5;
    }
    Scenarios(&fw); FollowChannels(&fw); PassiveScan(&fw);
    {
        /* Single-channel 6/81 AWDL-16 slot-8 multicast + active-peer 1.2s resync check */
        MARCO_RADIO_BOOT r;
        ULONGLONG slot8Seen;
        Open(&r,&fw,STATUS_SUCCESS); Handshake(&r,1);
        memset(r.Policy.active.allowed,0,sizeof(r.Policy.active.allowed));
        memset(r.Policy.active.allowed80,0,sizeof(r.Policy.active.allowed80));
        MarcoBoardSetChannel(r.Policy.active.allowed,6);
        r.Phy.confirmed=r.Phy.desired=r.Mac.channel=r.HomeChannel=6;
        r.Phy.operatingClass=r.Mac.operatingClass=r.HomeClass=81;
        assert(MarcoSingleChannelPolicy(&r.Policy.active)==1);
        memset(&r.HeardPeer,0,sizeof(r.HeardPeer));
        r.HeardPeer.generation=r.Runtime.Generation;
        r.HeardPeer.seen100ns=r.HeardPeer.lastActive100ns=slot8Seen=fixtureNow;
        r.HeardPeer.channel=6; r.HeardPeer.operatingClass=81;
        r.HeardPeer.schedule.awCounter=32; r.HeardPeer.schedule.downTu=64;
        r.HeardPeer.schedule.channels[0]=44; r.HeardPeer.schedule.classes[0]=128;
        r.HeardPeer.schedule.channels[2]=44; r.HeardPeer.schedule.classes[2]=128;
        r.HeardPeer.schedule.channels[8]=6;  r.HeardPeer.schedule.classes[8]=81;
        r.HeardPeer.schedule.channels[10]=44; r.HeardPeer.schedule.classes[10]=128;
        assert(!MarcoPeerWindowUntil(&r,slot8Seen+10u*3071u,TRUE));
        assert(MarcoPeerWindowUntil(&r,slot8Seen+10u*3072u,TRUE)==slot8Seen+10u*(65536u-3072u));
        assert(!MarcoPeerWindowUntil(&r,slot8Seen+10u*(65536u-3072u),TRUE));
        optIn=1; r.DiscoveryTx.Proof.bound=TRUE; r.Filter.peer[0]=2;
        fixtureNow=slot8Seen+11200000ULL; /* 1.12s: schedule expired, active bound peer stays alive */
        assert(!MarcoPeerWindowUntil(&r,fixtureNow,FALSE));
        assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && r.HeardPeer.generation==r.Runtime.Generation);
        fixtureNow=slot8Seen+32000000ULL; /* 3.20s: true disconnect cleans peer */
        assert(MarcoServiceRadio(&r)==STATUS_SUCCESS && !r.HeardPeer.generation && !r.Filter.peer[0]);
    }
    puts("Production D0 dispatcher passed guarded 44/6/44 peer channel following, single-channel 6/81 slot-8 multicast, active-peer resync, active/passive 44, MIF/peer expiry, scoped IPv6 RX, thermal, q0 ACKs, timeouts, CT-/RF-kill and MCC revocation (mock PCI/IRQ).");
    return 0;
}

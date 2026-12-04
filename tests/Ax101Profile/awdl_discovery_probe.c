/* SPDX-License-Identifier: GPL-3.0-only */
/* A radio-free replay of one locally emitted frame. Every queue grant and
 * completion is synthetic. No unicast peer station is needed for discovery. */
#include "../../drivers/ax101/awdl_discovery_tx.h"
#include "../../drivers/ax101/runtime_rx.h"

#if defined(_WIN32) && !defined(MARCO_DISCOVERY_LOCAL_CHECK)
#define DISCOVERY_EXPORT __declspec(dllexport)
#else
#define DISCOVERY_EXPORT
#endif

static void DiscoveryAddress(uint8_t out[6], uint64_t mac)
{
    unsigned i;
    for (i = 0; i < 6; ++i) out[i] = (uint8_t)(mac >> (40u - 8u * i));
}

static int DiscoveryFixtureGrant(MarcoDiscoveryGrant *g, MarcoPeerRadio *r, MarcoDiscoveryType kind)
{
    const MarcoPeerDmaMap rings = {0x120000, 0x130000};
    MarcoAx101FirmwareLayout fw = {0}; MarcoPeerCommand cmd;
    uint8_t rx[16] = {4,0,0,0,0x0a,3,10,0};
    fw.versionMinor=0x6b44fa0b; fw.txCommandVersion=10; fw.phyContextCommandVersion=4; fw.rlcConfigCommandVersion=2;
    fw.hasCdbCapabilityWord=fw.bindingCdbSupport=fw.hasMldCapabilityWord=fw.mldSupport=1;
    fw.rateConfigVersion=4; fw.scdQueueVersion=3; fw.scdQueueResponse=2; fw.txResponseVersion=7;
    if (!MarcoDiscoveryStart(g,r,&fw,kind,10,&cmd) || cmd.length != 104 ||
        cmd.wire[8] != g->stationId || cmd.wire[32] != kind ||
        cmd.wire[44] != (kind == MarcoDiscoveryMgmt) || !MarcoDiscoveryComplete(g,r,rx,8) ||
        !MarcoDiscoveryAllocate(g,r,&rings,11,&cmd) || cmd.length != 44 || cmd.wire[16] != g->tid ||
        cmd.wire[12] != (1u << g->stationId) || cmd.wire[24] != (kind == MarcoDiscoveryMgmt ? 4 : 1)) return 0;
    rx[0]=12; rx[4]=0x17; rx[5]=5; rx[6]=11;
    rx[8]=(uint8_t)(kind == MarcoDiscoveryMgmt ? 6 : 7);
    rx[10]=(uint8_t)(kind == MarcoDiscoveryMgmt ? 1 : 0);
    rx[12]=rx[13]=255;
    return MarcoDiscoveryComplete(g,r,rx,sizeof(rx)) == 1;
}

DISCOVERY_EXPORT int MarcoProbeDiscovery(uint64_t local, uint64_t listeningStation,
    const uint8_t *frame, int length, uint8_t channel, uint8_t opclass, int64_t nowUs, int64_t deadlineUs)
{
    enum { Offset = 72 };
    static const uint8_t allowed[] = {6,36,40,44,48,149,153,157,161};
    MarcoDiscoveryGrant g={0}; MarcoPeerRadio r={0}; MarcoAwdlPhyState phy={0}; MarcoAwdlPhyPolicy policy={0};
    MarcoAwdlPreparedTx tx; MarcoAwdlRxFilter filter={0}; MarcoAwdlRxEvent event;
    uint8_t packet[Offset + 24 + 2304]={0}; size_t i, size; MarcoDiscoveryType kind; MarcoAwdlRxKind result;
    if (!frame || length < 40 || length > 24 + 2304 || nowUs < 0 || deadlineUs <= nowUs ||
        local > UINT64_C(0xffffffffffff) || listeningStation > UINT64_C(0xffffffffffff) ||
        local == listeningStation) return -1;
    r.generation=1; r.nvmRead=r.linkReady=r.txChains=1; r.queueMask[0]=1;
    DiscoveryAddress(r.local,local); DiscoveryAddress(filter.local,listeningStation); filter.channel=channel;
    if (!MarcoPeerUnicastMac(r.local) || !MarcoPeerUnicastMac(filter.local)) return -1;
    policy.generation=policy.rxAntennaMask=1;
    for (i=0; i<sizeof(allowed); ++i) policy.allowed[allowed[i]/8] |= (uint8_t)(1u << (allowed[i]%8));
    policy.allowed80[44/8] |= 1u << (44%8); policy.allowed80[149/8] |= 1u << (149%8);
    if (!MarcoAwdlPhyBeginClass(&phy,&policy,channel,opclass)) return 0;
    for (i=0;i<3 && phy.phase!=MarcoPhyIdle;++i) {
        MarcoAwdlPhyCommand cmd; uint8_t ack[8]={4};
        if (!MarcoAwdlPhyNext(&phy,&policy,(uint8_t)i,&cmd)) return -1;
        memcpy(ack+4,cmd.bytes,4);
        if (MarcoAwdlPhyCompleteRx(&phy,&policy,ack,sizeof(ack)) != 1) return -1;
    }
    kind = frame[0] == 0xd0 ? MarcoDiscoveryMgmt : MarcoDiscoveryGroup;
    if (!DiscoveryFixtureGrant(&g,&r,kind)) return -1;
    if (!MarcoDiscoveryPrepare(&g,&r,&phy,&policy,channel,opclass,(uint64_t)nowUs,(uint64_t)deadlineUs,
        filter.local,frame,(size_t)length,&tx)) return 0;
    if (tx.tb0Length!=20 || tx.tb1Length!=36 || tx.tb2Length!=length-24 || tx.command[0]!=0x1c ||
        tx.ringDepth!=(kind==MarcoDiscoveryMgmt ? 128 : 16) || tx.command[2]!=tx.ringDepth-1u ||
        tx.command[3]!=MarcoTxHeaderQueue(g.queue) || MarcoAx101AliveLe16(tx.command+4)!=length ||
        MarcoAx101AliveLe16(tx.command+6)!=3 || MarcoAx101AliveLe32(tx.command+8)!=0xc00 ||
        MarcoAx101AliveLe32(tx.command+20)!=0x4100u) return -1;
    ++g.pointer;
    if (g.pointer || !MarcoDiscoveryPrepare(&g,&r,&phy,&policy,channel,opclass,(uint64_t)nowUs,(uint64_t)deadlineUs,
        filter.local,frame,(size_t)length,&tx) || tx.command[2] || tx.command[3]!=MarcoTxHeaderQueue(g.queue)) return -1;
    size=(size_t)length + Offset-4;
    packet[0]=(uint8_t)size; packet[1]=(uint8_t)(size >> 8); packet[4]=0xc1; packet[7]=0x80;
    packet[8]=(uint8_t)length; packet[9]=(uint8_t)((unsigned)length >> 8); packet[8+12]=3; packet[8+42]=channel;
    memcpy(packet+Offset,tx.command+32,24); memcpy(packet+Offset+24,tx.body,tx.tb2Length);
    if (memcmp(packet+Offset,frame,(size_t)length)) return -1;
    if (kind==MarcoDiscoveryGroup) memcpy(filter.peer,r.local,6);
    result=MarcoRxReadAwdlMpdu(5,&filter,packet,size+4,&event);
    if (kind==MarcoDiscoveryMgmt)
        return result==MarcoAwdlRxAction && event.length==(size_t)length-24 && !memcmp(event.body,frame+24,event.length) ? 1 : -1;
    return result==MarcoAwdlRxIpv6 && event.length==(size_t)length-40 && !memcmp(event.body,frame+40,event.length) ? 1 : -1;
}

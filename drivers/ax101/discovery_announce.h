/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_discovery_tx.h"
#include "gen3_boot_layout.h"
#include "runtime_peer.h"

/* Fixed self-master, single social channel, desktop name MarcoDrop.
 * Same fields as AwdlAnnouncer.Encode. No caller supplies a frame or name. */
enum { MarcoLocalActionMax = 304 };
static inline uint8_t *MarcoActionTag(uint8_t **cursor, uint8_t tag, uint8_t bytes)
{
    uint8_t *p = *cursor;
    p[0]=tag; p[1]=bytes; p[2]=0;
    *cursor += 3u + bytes;
    return p+3;
}
static inline size_t MarcoScheduledActionCountry(uint8_t frame[MarcoLocalActionMax], const uint8_t mac[6],
    uint8_t channel, uint8_t op, uint16_t seq, uint64_t start, uint64_t now, int mif,
    const MarcoHeardPeer *peer, const uint8_t peerMac[6], const MarcoAwdlPhyPolicy *policy, uint64_t tick, int reserveListen,
    int appleDataPathCompat, uint16_t countryRaw16)
{
    static const uint8_t bss[]={0,0x25,0,0xff,0x94,0x73}, vendor[]={127,0,23,242,8,16};
    uint8_t *p, *sync, *list, *v1, *v2, *svc, *path, *tag;
    uint16_t aw, down;
    uint64_t elapsed;
    unsigned slot, current=0, left=0;
    uint8_t height=0;
    int fixedSingle=0;
    const uint8_t *master=mac;
    if (!frame || !MarcoPeerUnicastMac(mac) || now < start || seq >= 4096 ||
        (channel != 6 && channel != 44 && channel != 149) ||
        !MarcoSocialGeometry(channel,op)) return 0;
    elapsed=now-start;
    aw=(uint16_t)(elapsed / 16384u);
    down=(uint16_t)((65536u - (elapsed % 65536u) + 1023u) / 1024u);
    if (peer) {
        const uint8_t *topMaster=MarcoPeerUnicastMac(peer->schedule.topMaster) ? peer->schedule.topMaster : peerMac;
        unsigned maxCycles;
        fixedSingle=MarcoSingleChannelPolicy(policy);
        maxCycles=fixedSingle ? (unsigned)MarcoPeerActiveCycles : 1u;
        if (!policy || !MarcoHeardScheduleActive(peer,policy->generation,tick,maxCycles) || !peer->schedule.directMaster ||
            peer->schedule.peerHeight >= 10u ||
            !MarcoPeerUnicastMac(peerMac) || !memcmp(peerMac,mac,6) ||
            !MarcoPeerUnicastMac(topMaster) || !memcmp(topMaster,mac,6) ||
            !MarcoHeardPositionMulti(&peer->schedule,(uint32_t)((tick-peer->seen100ns)/10u),maxCycles,&current,&left,&aw) ||
            (!fixedSingle && (peer->schedule.channels[current]!=channel || peer->schedule.classes[current]!=op)) ||
            !MarcoAwdlPhyPermittedClass(policy,channel,op)) return 0;
        down=(uint16_t)((left+1023u)/1024u);
        master=topMaster;
        height=(uint8_t)(peer->schedule.peerHeight + 1u);
    }
    memset(frame,0,MarcoLocalActionMax); frame[0]=0xd0;
    memset(frame+4,255,6); memcpy(frame+10,mac,6); memcpy(frame+16,bss,6);
    MarcoGen3Le(frame+22,(unsigned)seq<<4,2);
    memcpy(frame+24,vendor,6); frame[30]=mif ? 3 : 0;
    MarcoGen3Le(frame+32,(uint32_t)now,4); memcpy(frame+36,frame+32,4);
    p=frame+40; sync=MarcoActionTag(&p,4,73);
    sync[0]=sync[3]=channel; MarcoGen3Le(sync+1,down,2);
    sync[5]=16; sync[7]=110; sync[10]=0x18; sync[11]=sync[13]=16;
    sync[15]=(uint8_t)(down>48 ? down-48 : 0);
    memset(sync+17,3,4); memcpy(sync+21,master,6); sync[27]=4;
    MarcoGen3Le(sync+29,aw,2); MarcoGen3Le(sync+31,aw,2);
    list=sync+33; list[0]=15; list[1]=list[3]=3; list[4]=list[5]=255;
    for (slot=0;slot<16;++slot) {
        uint8_t ch=(peer && !fixedSingle) ? peer->schedule.channels[slot] : channel;
        uint8_t cl=(peer && !fixedSingle) ? peer->schedule.classes[slot] : op;
        if (fixedSingle || (!peer && (!reserveListen || slot!=15)) ||
            (peer && MarcoSocialGeometry(ch,cl) && MarcoAwdlPhyPermittedClass(policy,ch,cl))) {
            list[6+2*slot]=ch; list[7+2*slot]=cl;
        }
    }
    v1=MarcoActionTag(&p,5,21); memcpy(v1+5,master,6);
    v1[3]=height; v1[15]=60;
    MarcoGen3Le(v1+11,peer ? peer->schedule.masterMetric : 60u,4);
    memcpy(MarcoActionTag(&p,18,41),list,38);
    v2=MarcoActionTag(&p,24,40); memcpy(v2,master,6); memcpy(v2+6,peer ? peerMac : master,6);
    if (peer) { MarcoGen3Le(v2+12,peer->schedule.masterCounter,4); MarcoGen3Le(v2+16,height,4); }
    memcpy(v2+20,v1+11,8);
    svc=MarcoActionTag(&p,6,9);
    (void)svc; /* AWDL_SERVICE_PARAMETERS_TLV: keep SUI=0 and bitmask=0 (owly AWDL-6 / MDNS-2)
                * because DNS-SD records are published over IPv6 mDNS rather than TLV 2. */
    if (appleDataPathCompat) {
        static const uint8_t htCap[8] = {0x00,0x00,0xce,0x11,0x1b,0xff,0x00,0x00};
        tag=MarcoActionTag(&p,7,8); memcpy(tag,htCap,8);
    }
    if (mif) {
        tag=MarcoActionTag(&p,16,13); tag[0]=3; tag[1]=9;
        memcpy(tag+2,"MarcoDrop",9); tag[11]=0xc0; tag[12]=12;
    }
    if (appleDataPathCompat) {
        uint8_t socialBits = (uint8_t)(channel==6 ? 1u : channel==44 ? 2u : 4u);
        uint16_t cc = MarcoRegIsOfficiallyAssignedAlpha2(countryRaw16) ? countryRaw16 : 0x5830u; /* "X0" */
        if (policy) {
            if (MarcoAwdlPhyPermitted(policy, 6)) socialBits |= 1u;
            if (MarcoAwdlPhyPermitted(policy, 44)) socialBits |= 2u;
            if (MarcoAwdlPhyPermitted(policy, 149)) socialBits |= 4u;
        }
        path=MarcoActionTag(&p,12,15); path[0]=0x24; path[1]=0x8f;
        path[2]=(uint8_t)((cc >> 8) & 0xffu); path[3]=(uint8_t)(cc & 0xffu); path[4]=0;
        path[5]=socialBits; path[6]=0;
        memcpy(path+7,mac,6); path[13]=0; path[14]=0;
    } else {
        path=MarcoActionTag(&p,12,10); path[0]=4; path[1]=2;
        path[2]=(uint8_t)(channel==6 ? 1 : channel==44 ? 2 : 4); memcpy(path+4,mac,6);
    }
    tag=MarcoActionTag(&p,21,2); tag[0]=0x34; tag[1]=1;
    return (size_t)(p-frame);
}
static inline size_t MarcoScheduledActionEx(uint8_t frame[MarcoLocalActionMax], const uint8_t mac[6],
    uint8_t channel, uint8_t op, uint16_t seq, uint64_t start, uint64_t now, int mif,
    const MarcoHeardPeer *peer, const uint8_t peerMac[6], const MarcoAwdlPhyPolicy *policy, uint64_t tick, int reserveListen,
    int appleDataPathCompat)
{
    return MarcoScheduledActionCountry(frame,mac,channel,op,seq,start,now,mif,peer,peerMac,policy,tick,reserveListen,appleDataPathCompat,0u);
}
static inline size_t MarcoScheduledAction(uint8_t frame[MarcoLocalActionMax], const uint8_t mac[6],
    uint8_t channel, uint8_t op, uint16_t seq, uint64_t start, uint64_t now, int mif,
    const MarcoHeardPeer *peer, const uint8_t peerMac[6], const MarcoAwdlPhyPolicy *policy, uint64_t tick, int reserveListen)
{
    return MarcoScheduledActionEx(frame,mac,channel,op,seq,start,now,mif,peer,peerMac,policy,tick,reserveListen,0);
}

static inline size_t MarcoLocalAction(uint8_t frame[MarcoLocalActionMax], const uint8_t mac[6],
    uint8_t ch, uint8_t op, uint16_t seq, uint64_t start, uint64_t now, int mif)
{
    return MarcoScheduledAction(frame,mac,ch,op,seq,start,now,mif,NULL,NULL,NULL,0,0);
}

/* One nonaggregated action MPDU outstanding. TX status reports the device's
 * disposition, never presence of a phone. Broadcast has no 802.11 peer ACK. */
static inline int MarcoLocalActionResult(const uint8_t *pkt, size_t bytes, uint16_t queue,
    uint8_t station, uint16_t next, int *sent)
{
    const uint8_t *v;
    if (!pkt || !sent || bytes < 8 || pkt[4]!=0x1c || pkt[5]>1) return 0;
    if (bytes<56 || (MarcoAx101AliveLe32(pkt)&0x3fffu)!=52 || (MarcoAx101AliveLe32(pkt)&0x3f0000u)) return -1;
    v=pkt+8;
    if (MarcoAx101AliveLe16(v+36)!=queue) return 0;
    if (v[0]!=1 || (v[33]>>4)!=station || v[34]!=0xd0 || MarcoAx101AliveLe16(v+44)!=next) return -1;
    *sent=v[40]==1 || v[40]==2;
    return 1;
}

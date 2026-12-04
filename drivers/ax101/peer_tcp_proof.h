/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "peer_port.h"

/* Shared by production and the IPv6 replay. now/until are monotonic host
 * 100ns ticks, GP2 is the device's independent wrapping microsecond clock.
 * The owner clears this state on every file/peer/radio-generation change. */
typedef struct MarcoTcpProof {
    uint64_t until, synAt;
    uint32_t clientIsn, serverIsn, floorGp2;
    uint16_t clientPort, serverPort, finalBytes;
    uint8_t posted, reported;
    uint8_t finalAck[MarcoPortMtu];
} MarcoTcpProof;

static inline uint16_t MarcoTransportSum(const uint8_t *ip,size_t n)
{
    uint32_t sum=(uint32_t)(n-40)+ip[6];
    size_t i;
    for (i=8;i+1<n;i+=2) sum+=((uint32_t)ip[i]<<8)|ip[i+1];
    if (i<n) sum+=(uint32_t)ip[i]<<8;
    while (sum>>16) sum=(sum&0xffffu)+(sum>>16);
    return (uint16_t)~sum;
}

typedef struct MarcoTcpObservation {
    uint32_t seq,ack;
    uint16_t clientPort, serverPort, payloadBytes;
    uint8_t flags;
} MarcoTcpObservation;

static inline uint32_t MarcoTcpBe32(const uint8_t *p)
{
    return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | ((uint32_t)p[2]<<8) | p[3];
}

static inline int MarcoReadScopedTcp(const uint8_t local[6],const uint8_t peer[6],int fromPeer,
    const uint8_t *ip,size_t n,MarcoTcpObservation *o)
{
    const uint8_t *tcp;
    if (!o || !MarcoPortAllows(local,peer,fromPeer,ip,n) || ip[6]!=6 || MarcoTransportSum(ip,n)) return 0;
    tcp=ip+40;
    o->clientPort=(uint16_t)MarcoPortBe16(tcp+(fromPeer ? 0 : 2));
    o->serverPort=(uint16_t)MarcoPortBe16(tcp+(fromPeer ? 2 : 0));
    o->seq=MarcoTcpBe32(tcp+4); o->ack=MarcoTcpBe32(tcp+8); o->flags=tcp[13];
    o->payloadBytes=(uint16_t)(n-40u-4u*(tcp[12]>>4));
    return o->clientPort!=0 && o->serverPort!=0;
}

static inline int MarcoTcpRememberSyn(MarcoTcpProof *t,const MarcoTcpObservation *seg,uint64_t now)
{
    if ((seg->flags&0x3fu)!=2u || seg->payloadBytes) return 0;
    if (now<t->until && t->clientPort==seg->clientPort && t->serverPort==seg->serverPort && t->clientIsn==seg->seq) {
        t->until=now+UINT64_C(30000000);
        return 1;
    }
    if (now>=t->until ||
        (!t->posted && now>=t->synAt && (now-t->synAt)>=UINT64_C(1500000)) ||
        (!t->reported && now>=t->synAt && (now-t->synAt)>=UINT64_C(8000000))) {
        memset(t,0,sizeof(*t));
        t->clientPort=seg->clientPort; t->serverPort=seg->serverPort; t->clientIsn=seg->seq;
        t->synAt=now; t->until=now+UINT64_C(30000000);
        return 1;
    }
    return 0;
}

static inline int MarcoTcpMatchesSynAck(const MarcoTcpProof *t,const MarcoTcpObservation *seg,uint64_t now)
{
    return now<t->until && seg->clientPort==t->clientPort && seg->serverPort==t->serverPort &&
        seg->ack==t->clientIsn+1u && (seg->flags&0x3fu)==0x12u && !seg->payloadBytes;
}

static inline int MarcoTcpSetPosted(MarcoTcpProof *t,const MarcoTcpObservation *seg,
    uint32_t gp2,uint64_t sampledAt)
{
    t->posted=t->reported=0; t->finalBytes=0;
    if (!MarcoTcpMatchesSynAck(t,seg,sampledAt)) return 0;
    t->serverIsn=seg->seq; t->floorGp2=gp2; t->posted=1;
    return 1;
}

static inline int MarcoTcpRememberFinal(MarcoTcpProof *t,const MarcoTcpObservation *seg,
    uint32_t gp2,uint64_t now,const uint8_t *ip,size_t n)
{
    if (!ip || n<60 || n>MarcoPortMtu || !t->posted || now>=t->until ||
        seg->clientPort!=t->clientPort || seg->serverPort!=t->serverPort ||
        (seg->flags&0x37u)!=0x10u || seg->seq!=t->clientIsn+1u || seg->ack!=t->serverIsn+1u ||
        gp2==t->floorGp2 || gp2-t->floorGp2>=UINT32_C(0x80000000)) return 0;
    if (!t->finalBytes) {
        memcpy(t->finalAck,ip,n); t->finalBytes=(uint16_t)n;
    }
    return 1;
}

static inline int MarcoTcpSetReported(MarcoTcpProof *t,int sent,uint64_t now)
{
    if (!t->posted || now>=t->until) return 0;
    t->reported=(uint8_t)(sent!=0);
    if (!sent) { t->posted=0; t->finalBytes=0; }
    return sent!=0;
}

static inline int MarcoTcpIsProven(const MarcoTcpProof *t,uint64_t now)
{
    return t->posted && t->reported && t->finalBytes && now<t->until;
}

/* Outbound connection selected by its current binding and both TCP ports.
 * Parts of this handshake run in either IRQ completion order. A SYN-ACK
 * reaches Windows only after firmware confirms the matching outbound SYN. */
typedef struct MarcoOutboundProof {
    uint64_t selection, until;
    uint32_t localIsn, peerIsn, floor;
    uint8_t reported, delivered, replyBytes;
    uint8_t reply[100]; /* IPv6 + largest TCP header; SYN-ACK has no data */
} MarcoOutboundProof;

static inline int MarcoOutboundSegment(const uint8_t *ip,size_t n,unsigned flags)
{
    return n>=60 && ip[6]==6 && (ip[53]&0x3fu)==flags && !MarcoTransportSum(ip,n) &&
        (unsigned)(ip[52]>>4)>=5u && 40u+4u*(ip[52]>>4)==n;
}
static inline void MarcoOutboundPostSyn(MarcoOutboundProof *o,uint64_t selection,const uint8_t *ip,uint32_t floor,uint64_t now)
{
    memset(o,0,sizeof(*o)); o->selection=selection; o->floor=floor;
    o->localIsn=MarcoTcpBe32(ip+44); o->until=now+UINT64_C(30000000);
}
static inline int MarcoOutboundCapture(MarcoOutboundProof *o,uint64_t selection,const uint8_t *ip,
    size_t n,uint32_t gp2,uint64_t now)
{
    if (!selection || selection!=o->selection || now>=o->until || gp2==o->floor ||
        gp2-o->floor>=UINT32_C(0x80000000) || n>sizeof(o->reply) || !MarcoOutboundSegment(ip,n,0x12) ||
        MarcoTcpBe32(ip+48)!=o->localIsn+1u) return 0;
    if (o->replyBytes && o->peerIsn!=MarcoTcpBe32(ip+44)) return 0;
    o->peerIsn=MarcoTcpBe32(ip+44); memcpy(o->reply,ip,n); o->replyBytes=(uint8_t)n;
    return 1;
}
static inline int MarcoOutboundFinal(const MarcoOutboundProof *o,uint64_t selection,const uint8_t *ip,size_t n,uint64_t now)
{
    return selection && selection==o->selection && now<o->until && o->reported && o->delivered && n>=60 &&
        (ip[53]&0x37u)==0x10u && !MarcoTransportSum(ip,n) && MarcoTcpBe32(ip+44)==o->localIsn+1u &&
        MarcoTcpBe32(ip+48)==o->peerIsn+1u;
}

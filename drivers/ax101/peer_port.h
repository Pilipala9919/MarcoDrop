/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Peer-local datagrams only. The same service scope is enforced by
 * Ax101Traffic before packets enter or leave the Windows IP interface. */
enum { MarcoPortMtu = 1500, MarcoPortDepth = 256, MarcoPortReceiver = 8773, MarcoPortReceiverDirect = 8770 };

static inline int MarcoIsReceiverPort(unsigned port)
{
    return port == MarcoPortReceiver || port == MarcoPortReceiverDirect;
}
static inline void MarcoPortAddress(const uint8_t mac[6], uint8_t ip[16])
{
    memset(ip,0,16);
    ip[0]=0xfe; ip[1]=0x80; ip[8]=mac[0]^2u; ip[9]=mac[1]; ip[10]=mac[2];
    ip[11]=0xff; ip[12]=0xfe; memcpy(ip+13,mac+3,3);
}
static inline unsigned MarcoPortBe16(const uint8_t *p)
{
    return ((unsigned)p[0]<<8) | p[1];
}
static inline uint32_t MarcoPortBe32(const uint8_t *p)
{
    return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | ((uint32_t)p[2]<<8) | p[3];
}
static inline int MarcoPortIsPureCumulativeTcpAck(const uint8_t *ip, size_t size)
{
    if (!ip || ip[6] != 6u || ip[24] == 0xffu) return 0;
    if (size != 60u && !(size == 72u && ip[60] == 1u && ip[61] == 1u && ip[62] == 8u && ip[63] == 10u))
        return 0;
    return 40u + 4u * (unsigned)(ip[52] >> 4) == size && (ip[53] & 0x3fu) == 0x10u;
}
static inline int MarcoPortStation(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    return mac && !(mac[0]&1u) && memcmp(mac,zero,6)!=0;
}
static inline int MarcoPortIsMultiPeer(const uint8_t peerMac[6])
{
    static const uint8_t multi[6] = {0x02u,0xffu,0xffu,0xffu,0xffu,0xfeu};
    return peerMac && memcmp(peerMac,multi,6u)==0;
}
static inline int MarcoPortExtractEui64Mac(const uint8_t ip16[16], uint8_t outMac[6])
{
    static const uint8_t fe80[8] = {0xfe,0x80,0,0,0,0,0,0};
    if (!ip16 || !outMac || memcmp(ip16,fe80,8u)!=0 ||
        ip16[11]!=0xffu || ip16[12]!=0xfeu) return 0;
    outMac[0]=(uint8_t)(ip16[8]^2u);
    outMac[1]=ip16[9];
    outMac[2]=ip16[10];
    outMac[3]=ip16[13];
    outMac[4]=ip16[14];
    outMac[5]=ip16[15];
    return MarcoPortStation(outMac) && !MarcoPortIsMultiPeer(outMac);
}
typedef struct MarcoPortSelection {
    uint64_t id;
    uint16_t local, remote;
    uint8_t remotePeer[6];
} MarcoPortSelection;

static inline int MarcoSelectedTcp(const MarcoPortSelection *s,int fromPeer,const uint8_t *ip,size_t bytes)
{
    uint8_t endpointMac[6];
    if (!s || !s->id || !ip || bytes<60 || ip[6]!=6 ||
        MarcoPortBe16(ip+(fromPeer ? 42 : 40))!=s->local ||
        MarcoPortBe16(ip+(fromPeer ? 40 : 42))!=s->remote) return 0;
    if (MarcoPortStation(s->remotePeer)) {
        if (!MarcoPortExtractEui64Mac(ip+(fromPeer ? 8 : 24), endpointMac) ||
            memcmp(endpointMac, s->remotePeer, 6u)!=0) return 0;
    }
    return 1;
}

static inline int MarcoPortAllowsSelected(const MarcoPortSelection *s,const uint8_t localMac[6], const uint8_t peerMac[6],
    int fromPeer, const uint8_t *ip, size_t bytes)
{
    static const uint8_t mdns[16] = {0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb};
    static const uint8_t solicited[13] = {0xff,2,0,0,0,0,0,0,0,0,0,1,0xff};
    uint8_t resolvedPeer[6], source[16], target[16];
    const uint8_t *effectivePeer = peerMac;
    const uint8_t *body;
    size_t len;
    int unicast;
    if (!ip || bytes<40 || bytes>MarcoPortMtu || (ip[0]>>4)!=6 || !ip[7] ||
        MarcoPortBe16(ip+4)!=bytes-40 || !MarcoPortStation(localMac) ||
        !MarcoPortStation(peerMac) || !memcmp(localMac,peerMac,6)) return 0;
    if (MarcoPortIsMultiPeer(peerMac)) {
        if (fromPeer) {
            if (!MarcoPortExtractEui64Mac(ip+8, resolvedPeer) ||
                !memcmp(resolvedPeer, localMac, 6u)) return 0;
            effectivePeer = resolvedPeer;
        } else if (ip[24]!=0xffu) {
            if (!MarcoPortExtractEui64Mac(ip+24, resolvedPeer) ||
                !memcmp(resolvedPeer, localMac, 6u)) return 0;
            effectivePeer = resolvedPeer;
        } else if (ip[6]==58u && bytes>=64u && ip[40]==135u) {
            if (!MarcoPortExtractEui64Mac(ip+48, resolvedPeer) ||
                !memcmp(resolvedPeer, localMac, 6u)) return 0;
            effectivePeer = resolvedPeer;
        }
    }
    MarcoPortAddress(fromPeer ? effectivePeer : localMac,source);
    MarcoPortAddress(fromPeer ? localMac : effectivePeer,target);
    if (memcmp(ip+8,source,16)) return 0;
    unicast=memcmp(ip+24,target,16)==0;
    body=ip+40; len=bytes-40;
    switch (ip[6]) {
    case 6:
        return unicast && len>=20 && (body[12]>>4)>=5 &&
            4u*(body[12]>>4)<=len && (MarcoIsReceiverPort(MarcoPortBe16(body+(fromPeer ? 2 : 0))) ||
            MarcoSelectedTcp(s,fromPeer,ip,bytes));
    case 17:
        return len>=20 && MarcoPortBe16(body+4)==len && (unicast || !memcmp(ip+24,mdns,16)) &&
            (MarcoPortBe16(body+2)==5353 || (unicast && MarcoPortBe16(body)==5353 &&
             (!fromPeer || ((body[10]&0x80u) && MarcoPortBe16(body+2)>=1024))));
    case 58:
        if (body[0]==128) return !fromPeer && unicast && ip[7]==255 && len>=8 && !body[1];
        if (body[0]==129) return fromPeer && unicast && len>=8 && !body[1];
        if (ip[7]!=255 || len<24 || body[1]) return 0;
        if (body[0]==136) return unicast && !memcmp(body+8,source,16);
        return body[0]==135 && !memcmp(body+8,target,16) &&
            (unicast || (!memcmp(ip+24,solicited,13) && !memcmp(ip+37,target+13,3)));
    default:
        return 0;
    }
}
static inline int MarcoPortAllows(const uint8_t local[6],const uint8_t peer[6],int fromPeer,const uint8_t *ip,size_t bytes)
{
    return MarcoPortAllowsSelected(NULL,local,peer,fromPeer,ip,bytes);
}

enum MarcoPortMode { MarcoPortOffline=0, MarcoPortProven=1, MarcoPortDiscovering=2 };

static inline int MarcoBootstrapShape(int fromPeer, const uint8_t *ip, size_t bytes)
{
    /* Call only after MarcoPortAllows has checked the peer, address, header,
     * receive port and bounds. The third ACK is handled by the radio's proof
     * owner, then delivered through the proven port. */
    if (ip[6]!=6) return 1;
    return (ip[53]&0x3fu)==(fromPeer ? 2u : 0x12u) && 4u*(ip[52]>>4)==bytes-40;
}

typedef struct MarcoPortPacket {
    uint64_t ticket, placed, selectionId;
    uint16_t size;
    uint8_t ip[MarcoPortMtu];
} MarcoPortPacket;
typedef struct MarcoPortQueue {
    unsigned first, count;
    MarcoPortPacket cells[MarcoPortDepth];
} MarcoPortQueue;
typedef struct MarcoDnsQuestion {
    uint64_t placed;
    uint16_t localPort, id;
} MarcoDnsQuestion;
/* Kept in device-parented nonpaged memory. All accesses hold the short
 * discovery lock. Serials survive D0 and peer/handle changes. */
typedef struct MarcoPeerPort {
    uint64_t bindingSerial, packetSerial, token, selectionSerial;
    MarcoPortSelection selection;
    MarcoDnsQuestion dns[8];
    unsigned nextDns;
    uint8_t local[6], peer[6];
    enum MarcoPortMode mode;
    MarcoPortQueue rx, tx;
} MarcoPeerPort;

static inline void MarcoPortDiscard(MarcoPeerPort *p)
{
    if (!p) return;
    p->token=0; p->mode=MarcoPortOffline;
    memset(&p->selection,0,sizeof(p->selection));
    memset(p->dns,0,sizeof(p->dns)); p->nextDns=0;
    p->rx.first=p->rx.count=p->tx.first=p->tx.count=0;
    memset(p->local,0,6); memset(p->peer,0,6);
}
static inline int MarcoPortSelectMode(MarcoPeerPort *p, enum MarcoPortMode mode, const uint8_t local[6], const uint8_t peer[6])
{
    if (!p || (mode!=MarcoPortDiscovering && mode!=MarcoPortProven) || !MarcoPortStation(local) || !MarcoPortStation(peer) || !memcmp(local,peer,6)) return 0;
    if (p->token && !memcmp(local,p->local,6) && !memcmp(peer,p->peer,6)) {
        if (mode==MarcoPortProven) p->mode=MarcoPortProven;
        return 1;
    }
    MarcoPortDiscard(p);
    if (p->bindingSerial==UINT64_MAX) return 0;
    p->token=++p->bindingSerial; p->mode=mode;
    memcpy(p->local,local,6); memcpy(p->peer,peer,6);
    return 1;
}
static inline void MarcoPortPop(MarcoPortQueue *q)
{
    if (!q->count) return;
    q->first=(q->first+1u)%MarcoPortDepth;
    --q->count;
}
static inline uint64_t MarcoPortPacketLifetime100ns(const MarcoPortPacket *item)
{
    /* Scoped mDNS multicast UDP (ff02::fb:5353) waits for a shared multicast slot
     * across brief announcement gaps (up to 3 AWDL cycles, ~3.15s); coalescing
     * and MarcoPortPeekWindow prevent queue bloat or TCP/ND head-of-line blocking. */
    if (item && item->size >= 48u && item->ip[6] == 17u && item->ip[24] == 0xffu && item->ip[39] == 0xfbu)
        return UINT64_C(31457280);
    return UINT64_C(10000000);
}
static inline int MarcoPortPacketAlive(const MarcoPortPacket *item, uint64_t now)
{
    if (!item) return 0;
    if (now < item->placed) return item->placed - now < 10u;
    return now - item->placed < MarcoPortPacketLifetime100ns(item);
}
static inline int MarcoPortIsMdnsMulticastResponse(const uint8_t *ip, size_t size)
{
    return ip && size >= 52u && ip[6] == 17u && ip[24] == 0xffu && ip[39] == 0xfbu &&
        MarcoPortBe16(ip + 42u) == 5353u && (ip[50] & 0x80u) != 0u;
}
static inline MarcoPortPacket *MarcoPortFront(MarcoPortQueue *q, uint64_t now)
{
    while (q->count) {
        MarcoPortPacket *item=&q->cells[q->first];
        if (MarcoPortPacketAlive(item, now)) return item;
        MarcoPortPop(q);
    }
    return NULL;
}
enum MarcoPortResult { MarcoPortBad, MarcoPortOkay, MarcoPortBusy };
/* A legacy mDNS reply is addressed to a local UDP client port. Admit it
 * only for a recent DNS question this exact peer binding could transmit. */
static inline int MarcoPortDns(MarcoPeerPort *p,int fromPeer,const uint8_t *ip,uint64_t now)
{
    const uint8_t *udp=ip+40;
    uint16_t local=(uint16_t)MarcoPortBe16(udp+(fromPeer ? 2 : 0));
    uint16_t id=(uint16_t)MarcoPortBe16(udp+8);
    unsigned i;
    if (local==5353 || local<1024) return 1;
    if (fromPeer && MarcoPortBe16(udp)!=5353) return 1;
    if (!fromPeer && (MarcoPortBe16(udp+2)!=5353 || (udp[10]&0x80u) || !MarcoPortBe16(udp+12))) return 1;
    for (i=0;i<8;++i) {
        MarcoDnsQuestion *q=p->dns+i;
        if (q->localPort==local && q->id==id) {
            if (fromPeer) return now>=q->placed && now-q->placed<UINT64_C(100000000);
            q->placed=now; return 1;
        }
    }
    if (fromPeer) return 0;
    p->dns[p->nextDns].placed=now; p->dns[p->nextDns].id=id; p->dns[p->nextDns].localPort=local;
    p->nextDns=(p->nextDns+1u)%8u;
    return 1;
}
static inline MarcoPortPacket *MarcoPortCurrentFront(MarcoPeerPort *p,MarcoPortQueue *q,uint64_t now)
{
    MarcoPortPacket *item;
    while ((item=MarcoPortFront(q,now))!=NULL) {
        if (!item->selectionId || item->selectionId==p->selection.id) return item;
        MarcoPortPop(q);
    }
    return NULL;
}
static inline MarcoPortPacket *MarcoPortFindTicket(MarcoPeerPort *p, MarcoPortQueue *q,
    uint64_t ticket, uint64_t now)
{
    unsigned i;
    if (!p || !q || !ticket) return NULL;
    (void)MarcoPortCurrentFront(p, q, now);
    for (i = 0u; i < q->count; ++i) {
        MarcoPortPacket *cell = &q->cells[(q->first + i) % MarcoPortDepth];
        if (MarcoPortPacketAlive(cell, now) &&
            (!cell->selectionId || cell->selectionId == p->selection.id) &&
            cell->ticket == ticket) {
            return cell;
        }
    }
    return NULL;
}
static inline void MarcoPortRemoveTicket(MarcoPortQueue *q, uint64_t ticket)
{
    unsigned i;
    if (!q || !ticket) return;
    for (i = 0u; i < q->count; ++i) {
        unsigned idx = (q->first + i) % MarcoPortDepth;
        if (q->cells[idx].ticket == ticket) {
            unsigned j;
            if (i == 0u) {
                MarcoPortPop(q);
                return;
            }
            for (j = i; j + 1u < q->count; ++j) {
                unsigned dst = (q->first + j) % MarcoPortDepth;
                unsigned src = (q->first + j + 1u) % MarcoPortDepth;
                q->cells[dst] = q->cells[src];
            }
            --q->count;
            return;
        }
    }
}
static inline MarcoPortPacket *MarcoPortPeekWindow(MarcoPeerPort *p, int allowUnicast,
    int allowGroup, uint64_t now)
{
    unsigned i;
    if (!p || (!allowUnicast && !allowGroup)) return NULL;
    (void)MarcoPortCurrentFront(p, &p->tx, now);
    if (allowUnicast) {
        for (i = 0u; i < p->tx.count; ++i) {
            MarcoPortPacket *cell = &p->tx.cells[(p->tx.first + i) % MarcoPortDepth];
            if (MarcoPortPacketAlive(cell, now) &&
                (!cell->selectionId || cell->selectionId == p->selection.id) &&
                cell->ip[24] != 0xffu) {
                return cell;
            }
        }
    }
    if (allowGroup) {
        for (i = 0u; i < p->tx.count; ++i) {
            MarcoPortPacket *cell = &p->tx.cells[(p->tx.first + i) % MarcoPortDepth];
            if (MarcoPortPacketAlive(cell, now) &&
                (!cell->selectionId || cell->selectionId == p->selection.id) &&
                cell->ip[24] == 0xffu) {
                return cell;
            }
        }
    }
    return NULL;
}
static inline enum MarcoPortResult MarcoPortPush(MarcoPeerPort *p, int fromPeer,
    const uint8_t *ip, size_t size, uint64_t now)
{
    MarcoPortQueue *q;
    MarcoPortPacket *item;
    int selected;
    if (!p || !p->token || !MarcoPortAllowsSelected(&p->selection,p->local,p->peer,fromPeer,ip,size)) return MarcoPortBad;
    selected=MarcoSelectedTcp(&p->selection,fromPeer,ip,size);
    if (p->mode!=MarcoPortProven && (p->mode!=MarcoPortDiscovering || (!selected && !MarcoBootstrapShape(fromPeer,ip,size))))
        return MarcoPortBad;
    q=fromPeer ? &p->rx : &p->tx;
    (void)MarcoPortCurrentFront(p,q,now);
    if (!fromPeer && MarcoPortIsMdnsMulticastResponse(ip, size)) {
        unsigned i;
        for (i = 0u; i < q->count; ++i) {
            MarcoPortPacket *cell = &q->cells[(q->first + i) % MarcoPortDepth];
            if (MarcoPortPacketAlive(cell, now) &&
                cell->size == size && memcmp(cell->ip + 48u, ip + 48u, size - 48u) == 0) {
                cell->placed = now;
                return MarcoPortOkay;
            }
        }
    }
    /* Coalesce back-to-back pure cumulative receiver TCP ACKs (no payload, no SACK)
     * into the unsent tail slot (never index 0, which may be pendingTx on the air)
     * so high-MCS inbound video bursts do not flood port->tx with obsolete ACKs. */
    if (!fromPeer && p->mode == MarcoPortProven && !selected && q->count >= 2u &&
        MarcoPortIsPureCumulativeTcpAck(ip, size)) {
        MarcoPortPacket *tail = &q->cells[(q->first + q->count - 1u) % MarcoPortDepth];
        if (MarcoPortPacketAlive(tail, now) && !tail->selectionId &&
            MarcoPortIsPureCumulativeTcpAck(tail->ip, tail->size) &&
            memcmp(tail->ip + 8u, ip + 8u, 40u) == 0 &&
            (int32_t)(MarcoPortBe32(ip + 48u) - MarcoPortBe32(tail->ip + 48u)) >= 0) {
            memcpy(tail->ip, ip, size);
            tail->size = (uint16_t)size;
            tail->placed = now;
            return MarcoPortOkay;
        }
    }
    if (q->count==MarcoPortDepth || p->packetSerial==UINT64_MAX) return MarcoPortBusy;
    if (ip[6]==17 && !MarcoPortDns(p,fromPeer,ip,now)) return MarcoPortBad;
    item=&q->cells[(q->first+q->count)%MarcoPortDepth];
    memcpy(item->ip,ip,size);
    item->size=(uint16_t)size; item->placed=now; item->ticket=++p->packetSerial;
    item->selectionId=selected ? p->selection.id : 0;
    ++q->count;
    return MarcoPortOkay;
}

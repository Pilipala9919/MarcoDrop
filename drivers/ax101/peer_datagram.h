/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_discovery_tx.h"
#include "peer_tcp_proof.h"
#include "gen3_boot_layout.h"

/* RFC 4861 sections 4.3, 4.4 and 7.2 + OWLY-2 (NET-2): link-local unicast
 * NS/NA and ICMPv6 Echo Request/Reply teach Apple awdl0 our neighbor entry. */
enum {
    MarcoNeighborProbeBytes = 72,
    MarcoNeighborEchoBytes = 52,
    MarcoNeighborEchoId = 0x4f77u
};
static inline void MarcoMakeNeighborProbe(const uint8_t local[6],const uint8_t peer[6],
    uint8_t ip[MarcoNeighborProbeBytes])
{
    uint16_t sum;
    memset(ip,0,MarcoNeighborProbeBytes);
    ip[0]=0x60; ip[5]=32; ip[6]=58; ip[7]=255;
    MarcoPortAddress(local,ip+8); MarcoPortAddress(peer,ip+24);
    ip[40]=135; memcpy(ip+48,ip+24,16);
    ip[64]=1; ip[65]=1; memcpy(ip+66,local,6);
    sum=MarcoTransportSum(ip,MarcoNeighborProbeBytes);
    ip[42]=(uint8_t)(sum>>8); ip[43]=(uint8_t)sum;
}

static inline void MarcoMakeNeighborEchoRequest(const uint8_t local[6], const uint8_t peer[6],
    uint16_t id, uint16_t seq, uint8_t ip[MarcoNeighborEchoBytes])
{
    static const uint8_t tag[4] = { 'o', 'w', 'l', 'y' };
    uint16_t sum;
    memset(ip, 0, MarcoNeighborEchoBytes);
    ip[0] = 0x60u; ip[5] = 12u; ip[6] = 58u; ip[7] = 255u;
    MarcoPortAddress(local, ip + 8u);
    MarcoPortAddress(peer, ip + 24u);
    ip[40] = 128u;
    ip[44] = (uint8_t)(id >> 8); ip[45] = (uint8_t)id;
    ip[46] = (uint8_t)(seq >> 8); ip[47] = (uint8_t)seq;
    memcpy(ip + 48u, tag, sizeof(tag));
    sum = MarcoTransportSum(ip, MarcoNeighborEchoBytes);
    ip[42] = (uint8_t)(sum >> 8); ip[43] = (uint8_t)sum;
}

static inline int MarcoIsNeighborEchoReply(const uint8_t local[6], const uint8_t peer[6],
    uint16_t id, const uint8_t *ip, size_t n)
{
    if (!MarcoPortAllows(local, peer, 1, ip, n) || n < 48u || ip[6] != 58u ||
        ip[40] != 129u || ip[41] != 0u ||
        (((unsigned)ip[44] << 8) | ip[45]) != id ||
        MarcoTransportSum(ip, n) != 0u) {
        return 0;
    }
    return 1;
}

/* Initial address resolution can require the RFC 4291 solicited-node group
 * even when the AWDL sender already knows the peer's interface address. */
static inline void MarcoMakeGroupProbe(const uint8_t local[6],const uint8_t peer[6],
    uint8_t ip[MarcoNeighborProbeBytes])
{
    static const uint8_t solicited[13]={0xff,2,0,0,0,0,0,0,0,0,0,1,0xff};
    uint16_t sum;
    MarcoMakeNeighborProbe(local,peer,ip);
    ip[42]=ip[43]=0;
    memcpy(ip+24,solicited,sizeof(solicited)); memcpy(ip+37,peer+3,3);
    sum=MarcoTransportSum(ip,MarcoNeighborProbeBytes);
    ip[42]=(uint8_t)(sum>>8); ip[43]=(uint8_t)sum;
}

/* Unicast NS/NA may omit their link-layer option. If supplied it must
 * identify the observed transmitter. Multicast NS requires a source option. */
static inline int MarcoNeighborMessage(const uint8_t local[6],const uint8_t peer[6],
    const uint8_t *ip,size_t n,int advertisement)
{
    size_t i;
    int linkOption=0;
    if (!MarcoPortAllows(local,peer,1,ip,n) || n<64 || ip[6]!=58 ||
        ip[40]!=(advertisement ? 136 : 135) || (advertisement && !(ip[44]&0x40u)) ||
        MarcoTransportSum(ip,n)) return 0;
    for (i=64;i<n;) {
        size_t len;
        if (n-i<2 || !(len=(size_t)ip[i+1]*8u) || n-i<len) return 0;
        if (ip[i]==1 || ip[i]==2) {
            if (ip[i]!=(advertisement ? 2 : 1) || linkOption || len!=8 || memcmp(ip+i+2,peer,6)) return 0;
            linkOption=1;
        }
        i+=len;
    }
    return ip[24]!=0xff || linkOption;
}

static inline void MarcoMakeNeighborAnswer(const uint8_t local[6], const uint8_t peer[6],
    uint8_t ip[MarcoNeighborProbeBytes])
{
    uint16_t sum;
    MarcoMakeNeighborProbe(local,peer,ip);
    ip[40]=136; ip[42]=ip[43]=0; ip[44]=0x60; /* solicited and override */
    memcpy(ip+48,ip+8,16); ip[64]=2;
    sum=MarcoTransportSum(ip,MarcoNeighborProbeBytes);
    ip[42]=(uint8_t)(sum>>8); ip[43]=(uint8_t)sum;
}

/* Intel v6.12 mvm/tx.c sets per-frame legacy rate on its monitor station
 * without an associated ieee80211_sta. Gen3 TX_CMD has no explicit ACK
 * flag; use the normal non-QoS unicast frame policy. All MAC header fields
 * are constructed here. The OS supplies only a scoped IPv6 datagram. */
/* Preamble plus OFDM symbols at the selected legacy 6 Mbps, with FCS,
 * service and tail bits. A unicast exchange also reserves SIFS and a
 * 6 Mbps ACK. This does not predict contention or firmware retries. */
static inline uint64_t MarcoMinimumExchange100ns(size_t ipBytes,int group)
{
    unsigned bits=16u+8u*((unsigned)ipBytes+40u+4u)+6u;
    unsigned us=20u+4u*((bits+23u)/24u)+(group ? 0u : 60u);
    return (uint64_t)us*10u;
}

static inline int MarcoListenerIpv6Retry(const MarcoDiscoveryGrant *g,const MarcoPeerRadio *r,
    const MarcoPortSelection *selection,const uint8_t peer[6],const uint8_t *ip,size_t n,uint16_t frameSeq,uint16_t dataSeq,
    uint8_t ch,uint8_t op,uint64_t nowUs,uint64_t endUs,int unicastGroupMac,int isRetry,MarcoAwdlPreparedTx *out)
{
    static const uint8_t header[16]={0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,0,0,0,0,0x86,0xdd};
    static const uint8_t bssid[6]={0,0x25,0,0xff,0x94,0x73};
    uint8_t resolvedDest[6];
    const uint8_t *destPeer = peer;
    uint8_t *mac;
    unsigned bytes;
    if (!out || !MarcoDiscoveryOwned(g,r) || g->kind!=MarcoDiscoveryMgmt || g->stage!=4 ||
        !MarcoPeerUnicastMac(peer) || !memcmp(peer,r->local,6) || nowUs>=endUs ||
        !MarcoPortAllowsSelected(selection,r->local,peer,0,ip,n) || n>1500) return 0;
    if (MarcoPortIsMultiPeer(peer) && !(ip[24]==0xff && !unicastGroupMac)) {
        if (!MarcoPortExtractEui64Mac(ip+24, resolvedDest) || !memcmp(resolvedDest, r->local, 6u))
            return 0;
        destPeer = resolvedDest;
    }
    bytes=(unsigned)n+40u;
    memset(out,0,sizeof(*out));
    out->command[0]=0x1c; out->command[2]=(uint8_t)(g->pointer&(MarcoMgmtRingDepth-1u));
    out->command[3]=MarcoTxHeaderQueue(g->queue); MarcoGen3Le(out->command+4,bytes,2);
    out->command[6]=3; out->command[9]=12; /* host rate, cleartext, 24-byte 802.11 hdr */
    out->command[21]=(uint8_t)(1u|(g->txAntenna<<6)); /* OFDM 6 Mbps */
    mac=out->command+32;
    mac[0]=8;
    if (isRetry && !(ip[24]==0xff && !unicastGroupMac)) mac[1]=0x08u; /* 802.11 FC Retry */
    if (ip[24]==0xff && !unicastGroupMac) { mac[4]=mac[5]=0x33; memcpy(mac+6,ip+36,4); }
    else memcpy(mac+4,destPeer,6);
    memcpy(mac+10,r->local,6); memcpy(mac+16,bssid,6);
    MarcoGen3Le(mac+22,(uint16_t)(frameSeq<<4),2);
    memcpy(out->body,header,sizeof(header)); MarcoGen3Le(out->body+10,dataSeq,2);
    memcpy(out->body+16,ip,n);
    out->tb0Length=20; out->tb1Length=36; out->tb2Length=(uint16_t)(16+n);
    out->ringDepth=MarcoMgmtRingDepth; out->generation=g->generation; out->allocationGeneration=g->allocation;
    out->writePointer=g->pointer; out->queueId=g->queue; out->stationId=g->stationId;
    out->preparedAtUs=nowUs; out->deadlineUs=endUs; out->operatingClass=op; out->channel=ch;
    return 1;
}

static inline int MarcoListenerIpv6Ex(const MarcoDiscoveryGrant *g,const MarcoPeerRadio *r,
    const MarcoPortSelection *selection,const uint8_t peer[6],const uint8_t *ip,size_t n,uint16_t frameSeq,uint16_t dataSeq,
    uint8_t ch,uint8_t op,uint64_t nowUs,uint64_t endUs,int unicastGroupMac,MarcoAwdlPreparedTx *out)
{
    return MarcoListenerIpv6Retry(g,r,selection,peer,ip,n,frameSeq,dataSeq,ch,op,nowUs,endUs,unicastGroupMac,0,out);
}

static inline int MarcoListenerIpv6(const MarcoDiscoveryGrant *g,const MarcoPeerRadio *r,
    const MarcoPortSelection *selection,const uint8_t peer[6],const uint8_t *ip,size_t n,uint16_t frameSeq,uint16_t dataSeq,
    uint8_t ch,uint8_t op,uint64_t nowUs,uint64_t endUs,MarcoAwdlPreparedTx *out)
{
    return MarcoListenerIpv6Ex(g,r,selection,peer,ip,n,frameSeq,dataSeq,ch,op,nowUs,endUs,0,out);
}

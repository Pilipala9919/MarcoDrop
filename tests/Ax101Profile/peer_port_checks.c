/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/peer_port_io.h"
#include <assert.h>
#include <stdio.h>

static MarcoPeerPort port;
static const uint8_t local[6]={2,0,0,0,0,1},peer[6]={2,0,0,0,0,2};
static const uint8_t mdns[16]={0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0xfb};
static void tcp(uint8_t *p,int fromPeer)
{
    memset(p,0,60); p[0]=0x60; p[5]=20; p[6]=6; p[7]=64;
    MarcoPortAddress(fromPeer ? peer : local,p+8); MarcoPortAddress(fromPeer ? local : peer,p+24);
    p[40+(fromPeer ? 2 : 0)]=0x22; p[41+(fromPeer ? 2 : 0)]=0x45; p[52]=0x50;
}
static void scope(void)
{
    uint8_t ip[65], address[16]; unsigned i;
    int side;
    for (side=0;side<2;++side) {
        tcp(ip,side);
        assert(MarcoPortAllows(local,peer,side,ip,60));
        ip[40+(side ? 2 : 0)]=0x22; ip[41+(side ? 2 : 0)]=0x42;
        assert(MarcoPortAllows(local,peer,side,ip,60));
        ip[41+(side ? 2 : 0)]=0x43;
        assert(!MarcoPortAllows(local,peer,side,ip,60));
        tcp(ip,side);
        assert(!MarcoPortAllows(local,local,side,ip,60));
        assert(!MarcoPortAllows(local,peer,!side,ip,60));
        for (i=0;i<60;++i) assert(!MarcoPortAllows(local,peer,side,ip,i));
        ip[52]=0x40; assert(!MarcoPortAllows(local,peer,side,ip,60));
        ip[52]=0xf0; assert(!MarcoPortAllows(local,peer,side,ip,60));
        ip[6]=44; assert(!MarcoPortAllows(local,peer,side,ip,60));
        ip[6]=17; ip[42]=0x14; ip[43]=0xe9; ip[45]=20;
        memcpy(ip+24,mdns,16);
        assert(MarcoPortAllows(local,peer,side,ip,60));
        ip[39]=1; assert(!MarcoPortAllows(local,peer,side,ip,60));
        ip[6]=58; ip[7]=255; ip[5]=24; memset(ip+40,0,24); ip[40]=135;
        MarcoPortAddress(side ? local : peer,address);
        memcpy(ip+48,address,16); memset(ip+24,0,16); ip[24]=0xff; ip[25]=2;
        ip[35]=1; ip[36]=0xff; memcpy(ip+37,address+13,3);
        assert(MarcoPortAllows(local,peer,side,ip,64));
        ip[7]=1; assert(!MarcoPortAllows(local,peer,side,ip,64));
        ip[7]=255; ip[47]=0; ip[63]^=1; assert(!MarcoPortAllows(local,peer,side,ip,64));
    }
}
static void selectedConnection(void)
{
    uint8_t open[16]={1},close[20]={1},serial[8],ip[60];
    uint64_t old;
    size_t used;
    MarcoPortDiscard(&port);
    assert(MarcoPortSelectMode(&port,MarcoPortDiscovering,local,peer));
    memcpy(open+4,&port.token,8); memcpy(close+4,&port.token,8);
    open[12]=0x03; open[13]=0xc0; open[14]=0x49; open[15]=0x99;
    assert(MarcoPortExchange(&port,MarcoPortOpenOutbound,open,16,serial,8,0,&used)==MarcoIoOk && used==8);
    memcpy(close+12,serial,8); old=port.selection.id;
    assert(MarcoPortExchange(&port,MarcoPortOpenOutbound,open,16,serial,8,0,&used)==MarcoIoFull);
    tcp(ip,0); ip[40]=0xc0; ip[41]=3; ip[42]=0x99; ip[43]=0x49; ip[53]=2;
    assert(MarcoPortPush(&port,0,ip,60,1)==MarcoPortOkay);
    ip[41]++; assert(MarcoPortPush(&port,0,ip,60,1)==MarcoPortBad);
    assert(MarcoPortExchange(&port,MarcoPortCloseOutbound,close,20,NULL,0,1,&used)==MarcoIoOk);
    assert(MarcoPortExchange(&port,MarcoPortOpenOutbound,open,16,serial,8,1,&used)==MarcoIoOk && port.selection.id!=old);
    assert(!MarcoPortCurrentFront(&port,&port.tx,1));
    assert(MarcoPortExchange(&port,MarcoPortCloseOutbound,close,20,NULL,0,1,&used)==MarcoIoStale);
    MarcoPortDiscard(&port); assert(!port.selection.id);
}
int main(void)
{
    uint8_t buf[96]={0}, header[12]={1}, ip[64];
    uint64_t first, oldTicket;
    size_t used; unsigned i;
    scope();
    assert(MarcoPortExchange(&port,MarcoPortQuery,NULL,0,buf,32,0,&used)==MarcoIoOk && used==0);
    assert(MarcoPortSelectMode(&port,MarcoPortProven,local,peer)); first=port.token;
    assert(MarcoPortSelectMode(&port,MarcoPortProven,local,peer) && first==port.token);
    assert(MarcoPortExchange(&port,MarcoPortQuery,NULL,0,buf,32,0,&used)==MarcoIoOk && used==32);
    assert(buf[0]==1 && buf[4]==1 && !memcmp(buf+16,local,6) && !memcmp(buf+22,peer,6) && !buf[31]);
    memcpy(header+4,buf+8,8);
    tcp(ip,1);
    assert(MarcoPortPush(&port,1,ip,60,1)==MarcoPortOkay);
    assert(MarcoPortExchange(&port,MarcoPortRead,header,12,buf,59,2,&used)==MarcoIoShort && !used);
    memcpy(buf,header,12);
    assert(MarcoPortExchange(&port,MarcoPortRead,buf,12,buf,sizeof(buf),2,&used)==MarcoIoOk && used==60 && !memcmp(ip,buf,60));
    assert(MarcoPortExchange(&port,MarcoPortRead,header,12,buf,sizeof(buf),2,&used)==MarcoIoOk && !used);
    memcpy(buf,header,12); tcp(buf+12,0);
    for (i=0;i<MarcoPortDepth;++i) {
        buf[61]=(uint8_t)i;
        assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,10,&used)==MarcoIoOk);
    }
    assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,10,&used)==MarcoIoFull);
    oldTicket=MarcoPortFront(&port.tx,10)->ticket;
    for (i=0;i<MarcoPortDepth;++i) {
        assert(MarcoPortFront(&port.tx,20)->ip[49]==i);
        MarcoPortPop(&port.tx);
        assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,20,&used)==MarcoIoOk);
    }
    assert(!MarcoPortFront(&port.tx,10000020));
    assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,10000020,&used)==MarcoIoOk);
    assert(MarcoPortFront(&port.tx,10000020)->ticket!=oldTicket);
    MarcoPortDiscard(&port); assert(!port.rx.count && !port.tx.count);
    assert(MarcoPortSelectMode(&port,MarcoPortProven,local,peer) && port.token!=first);
    assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,20,&used)==MarcoIoStale);
    buf[1]=1; assert(MarcoPortExchange(&port,MarcoPortWrite,buf,72,NULL,0,20,&used)==MarcoIoInvalid);
    MarcoPortDiscard(&port);
    assert(MarcoPortSelectMode(&port,MarcoPortDiscovering,local,peer)); first=port.token;
    tcp(ip,1); ip[53]=2;
    assert(MarcoPortPush(&port,1,ip,60,1)==MarcoPortOkay);
    ip[53]=0xc2; assert(MarcoPortPush(&port,1,ip,60,1)==MarcoPortOkay);
    ip[53]=0x10; assert(MarcoPortPush(&port,1,ip,60,1)==MarcoPortBad);
    tcp(ip,0); ip[53]=0x12; assert(MarcoPortPush(&port,0,ip,60,1)==MarcoPortOkay);
    ip[5]=21; assert(MarcoPortPush(&port,0,ip,61,1)==MarcoPortBad);
    tcp(ip,0); assert(MarcoPortSelectMode(&port,MarcoPortProven,local,peer) && port.token==first);
    assert(MarcoPortPush(&port,0,ip,60,1)==MarcoPortOkay);
    assert(MarcoPortSelectMode(&port,MarcoPortDiscovering,local,peer) && port.mode==MarcoPortProven);
    selectedConnection();
    {
        uint8_t mdnsRsp[64] = {0}, synPkt[60] = {0};
        MarcoPortPacket *picked;
        uint64_t tMdns, tTcp;
        MarcoPortDiscard(&port);
        assert(MarcoPortSelectMode(&port, MarcoPortProven, local, peer));

        /* Build valid ff02::fb:5353 mDNS response (QR=1 at ip[50]) */
        mdnsRsp[0] = 0x60; mdnsRsp[5] = 24; mdnsRsp[6] = 17; mdnsRsp[7] = 255;
        MarcoPortAddress(local, mdnsRsp + 8);
        memcpy(mdnsRsp + 24, mdns, 16);
        mdnsRsp[40] = 0x14; mdnsRsp[41] = 0xe9;
        mdnsRsp[42] = 0x14; mdnsRsp[43] = 0xe9;
        mdnsRsp[45] = 24;
        mdnsRsp[50] = 0x84; /* Response + AA */

        /* Identical unsent ff02::fb response datagrams coalesce in port.tx instead of filling all 32 slots */
        assert(MarcoPortPush(&port, 0, mdnsRsp, sizeof(mdnsRsp), 100) == MarcoPortOkay);
        assert(port.tx.count == 1);
        tMdns = port.tx.cells[port.tx.first].ticket;
        assert(MarcoPortPush(&port, 0, mdnsRsp, sizeof(mdnsRsp), 200) == MarcoPortOkay);
        assert(port.tx.count == 1);
        assert(port.tx.cells[port.tx.first].placed == 200);
        assert(port.tx.cells[port.tx.first].ticket == tMdns);

        /* Queue unicast TCP behind ff02::fb, then verify window-aware priority & out-of-order remove */
        tcp(synPkt, 0);
        synPkt[53] = 0x12;
        assert(MarcoPortPush(&port, 0, synPkt, sizeof(synPkt), 210) == MarcoPortOkay);
        assert(port.tx.count == 2);
        tTcp = port.tx.cells[(port.tx.first + 1u) % MarcoPortDepth].ticket;

        /* Unicast prioritized ahead of earlier multicast when both windows are open */
        picked = MarcoPortPeekWindow(&port, 1, 1, 220);
        assert(picked && picked->ticket == tTcp && picked->ip[6] == 6);

        /* When only group window is open, ff02::fb transmits behind waiting unicast! */
        picked = MarcoPortPeekWindow(&port, 0, 1, 220);
        assert(picked && picked->ticket == tMdns && picked->ip[24] == 0xff);

        /* Out-of-order ticket search & removal leaves remaining unicast intact */
        assert(MarcoPortFindTicket(&port, &port.tx, tTcp, 220) != NULL);
        MarcoPortRemoveTicket(&port.tx, tTcp);
        assert(port.tx.count == 1 && port.tx.cells[port.tx.first].ticket == tMdns);
        assert(MarcoPortPeekWindow(&port, 1, 0, 220) == NULL);
        MarcoPortRemoveTicket(&port.tx, tMdns);
        assert(port.tx.count == 0);
    }
    {
        /* Multi-peer sentinel (02:ff:ff:ff:ff:fe) accepts multiple distinct valid EUI-64 peers
         * under a single persistent port token while rejecting spoofed/self/sentinel endpoints. */
        static const uint8_t multi[6] = { 0x02, 0xff, 0xff, 0xff, 0xff, 0xfe };
        static const uint8_t peer2[6] = { 0x02, 0xdc, 0x00, 0x00, 0x01, 0x03 };
        uint8_t pktA[60] = { 0 }, pktB[60] = { 0 };
        MarcoPortDiscard(&port);
        assert(MarcoPortSelectMode(&port, MarcoPortProven, local, multi));
        tcp(pktA, 1);
        tcp(pktB, 1);
        MarcoPortAddress(peer2, pktB + 8);
        assert(MarcoPortPush(&port, 1, pktA, 60, 300) == MarcoPortOkay);
        assert(MarcoPortPush(&port, 1, pktB, 60, 301) == MarcoPortOkay);
        MarcoPortAddress(multi, pktB + 8);
        assert(MarcoPortPush(&port, 1, pktB, 60, 302) == MarcoPortBad);
        MarcoPortAddress(local, pktB + 8);
        assert(MarcoPortPush(&port, 1, pktB, 60, 303) == MarcoPortBad);
        tcp(pktB, 0);
        MarcoPortAddress(peer2, pktB + 24);
        assert(MarcoPortPush(&port, 0, pktB, 60, 304) == MarcoPortOkay);
    }
    {
        /* Pure cumulative receiver TCP ACKs coalesce in port.tx tail (never index 0) */
        uint8_t ack0[72] = { 0 }, ack1[72] = { 0 }, ack2[72] = { 0 }, sack[84] = { 0 };
        uint64_t tHead, tTail;
        MarcoPortDiscard(&port);
        assert(MarcoPortDepth == 256);
        assert(MarcoPortSelectMode(&port, MarcoPortProven, local, peer));

        ack0[0] = 0x60; ack0[5] = 32; ack0[6] = 6; ack0[7] = 64;
        MarcoPortAddress(local, ack0 + 8);
        MarcoPortAddress(peer, ack0 + 24);
        ack0[40] = 0x22; ack0[41] = 0x42; /* 8770 */
        ack0[42] = 0xd1; ack0[43] = 0x84; /* 53636 */
        ack0[44] = 0x3b; ack0[45] = 0x9f; ack0[46] = 0x4c; ack0[47] = 0xef;
        ack0[48] = 0x78; ack0[49] = 0xe5; ack0[50] = 0x00; ack0[51] = 0x10;
        ack0[52] = 0x80; ack0[53] = 0x10; /* 32B TCP hdr, pure ACK */
        ack0[60] = 1; ack0[61] = 1; ack0[62] = 8; ack0[63] = 10; /* NOP,NOP,TSopt */

        memcpy(ack1, ack0, sizeof(ack0));
        ack1[50] = 0x05; ack1[51] = 0xba; /* +1450 */
        memcpy(ack2, ack0, sizeof(ack0));
        ack2[50] = 0x16; ack2[51] = 0xf4; /* +5860 */

        assert(MarcoPortPush(&port, 0, ack0, sizeof(ack0), 400) == MarcoPortOkay);
        assert(port.tx.count == 1);
        tHead = port.tx.cells[port.tx.first].ticket;

        assert(MarcoPortPush(&port, 0, ack1, sizeof(ack1), 401) == MarcoPortOkay);
        assert(port.tx.count == 2);
        tTail = port.tx.cells[(port.tx.first + 1u) % MarcoPortDepth].ticket;

        /* Third cumulative ACK updates tail in-place while leaving head (index 0) untouched */
        assert(MarcoPortPush(&port, 0, ack2, sizeof(ack2), 402) == MarcoPortOkay);
        assert(port.tx.count == 2);
        assert(port.tx.cells[port.tx.first].ticket == tHead);
        assert(port.tx.cells[port.tx.first].ip[50] == 0x00);
        assert(port.tx.cells[(port.tx.first + 1u) % MarcoPortDepth].ticket == tTail);
        assert(port.tx.cells[(port.tx.first + 1u) % MarcoPortDepth].ip[50] == 0x16);

        /* SACK ACK (84B, dataOffset=11) is NOT coalesced over */
        memcpy(sack, ack2, 60);
        sack[5] = 44; sack[52] = 0xb0;
        assert(MarcoPortPush(&port, 0, sack, sizeof(sack), 403) == MarcoPortOkay);
        assert(port.tx.count == 3);
    }
    puts("Kernel IPv6 port: peer scope, versioned IO, FIFO wrap, overload, expiry, rebinding and stale writes passed.");
    return 0;
}

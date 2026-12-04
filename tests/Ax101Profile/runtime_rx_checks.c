/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/runtime_rx.h"
#include "../../drivers/ax101/runtime_event.h"
#include <assert.h>
#include <stdio.h>

enum { MacOffset = 72 };
static const MarcoAwdlRxFilter link = {{2,9,8,7,6,5}, {2,1,2,3,4,5}, 44};
static const uint8_t bssid[] = {0,0x25,0,0xff,0x94,0x73};
static const uint8_t llc[] = {0xaa,0xaa,3,0,0x17,0xf2,8,0,3,4,1,0,0,0,0x86,0xdd};
static void le16(uint8_t *p, unsigned x) { p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); }

/* Synthetic Intel RX envelope and direct peer frame; neither comes from
 * hardware. The MPDU includes firmware-indicated padding and FCS. */
static size_t make(uint8_t *packet, int action)
{
    uint8_t *mac = packet + MacOffset;
    unsigned length;
    memset(packet, 0, 256);
    packet[4]=0xc1; packet[7]=0x80;
    packet[8+12]=3; packet[8+42]=44;
    packet[8+44]=0x78; packet[8+45]=0x56; packet[8+46]=0x34; packet[8+47]=0x12;
    memcpy(mac+10, link.peer, 6); memcpy(mac+16, bssid, 6);
    if (action) {
        const uint8_t prefix[] = {0x7f,0,0x17,0xf2,8,0x10,3};
        mac[0]=0xd0; memset(mac+4,255,6);
        memcpy(mac+24,prefix,sizeof(prefix)); length=40;
    } else {
        uint8_t *ip = mac + 28 + sizeof(llc);
        mac[0]=0x88; memcpy(mac+4,link.local,6);
        packet[8+3]=0x20; packet[8+2]=0x20;
        memset(mac+26,0x7a,2); memcpy(mac+28,llc,sizeof(llc));
        ip[0]=0x60; ip[5]=3; ip[6]=17;
        ip[8]=ip[24]=0xfe; ip[9]=ip[25]=0x80; ip[23]=2; ip[39]=1;
        memcpy(ip+40,"abc",3); memset(ip+43,0xab,4);
        length=28+16+43+4;
    }
    le16(packet+8,length); le16(packet,4+64+length);
    return MacOffset+length;
}

static void dropped(const uint8_t *p, size_t n, const MarcoAwdlRxFilter *f, uint8_t version)
{
    MarcoAwdlRxEvent event;
    memset(&event,0x22,sizeof(event));
    assert(MarcoRxReadAwdlMpdu(version,f,p,n,&event)==MarcoAwdlRxDrop);
    assert(!event.body && !event.length && !event.kind && !event.gp2Microseconds);
}

static void runtime_dispatch(void)
{
    uint8_t p[256] = {4,0,0,0,9,3,12};
    size_t length;
    assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtCommandReply && length == 8);
    p[7]=0x80; p[5]=1; p[4]=0xc9;
    assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtRegChange);
    p[4]=1; assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtRestart);
    p[4]=2; assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtFirmwareError);
    p[4]=0x77; assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtOther);
    make(p,1); assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtMpdu);
    p[2]=1; assert(MarcoRuntimeClassify(p,sizeof(p),&length) == MarcoRtInvalid && !length);
    p[2]=0; assert(MarcoRuntimeClassify(p,12,&length) == MarcoRtInvalid);
    p[0]=52; p[1]=0; p[4]=0x1c; p[5]=0; p[7]=5; p[8]=1; p[44]=5; p[45]=0;
    assert(MarcoRuntimeClassify(p,56,&length) == MarcoRtTxReply && length == 56);
    assert(MarcoRuntimeTxReport(p,length));
    p[7]=0; assert(MarcoRuntimeClassify(p,56,&length) == MarcoRtTxReply);
    p[44]=0; assert(MarcoRuntimeClassify(p,56,&length) == MarcoRtTxReply && !MarcoRuntimeTxReport(p,length));
    p[44]=5; p[8]=2; assert(MarcoRuntimeClassify(p,56,&length) == MarcoRtTxReply && !MarcoRuntimeTxReport(p,length));
    p[0]=p[1]=0; p[2]=p[3]=0x55;
    assert(MarcoRuntimeClassify(p,56,&length) == MarcoRtIgnored && !length);
}

int main(void)
{
    runtime_dispatch();
    uint8_t p[256];
    MarcoAwdlRxEvent event;
    MarcoAwdlRxFilter discovery = link;
    size_t n = make(p,1);
    unsigned i;
    memset(discovery.peer,0,6);
    assert(MarcoRxReadAwdlMpdu(5,&discovery,p,n,&event)==MarcoAwdlRxAction);
    assert(event.length==16 && event.body[6]==3 && event.channel==44 && event.gp2Microseconds==0x12345678);
    assert(!memcmp(event.source,link.peer,6));
    p[MacOffset+24+6]=0;
    assert(MarcoRxReadAwdlMpdu(5,&link,p,n,&event)==MarcoAwdlRxAction);
    p[MacOffset+24+6]=2; dropped(p,n,&link,5);
    n=make(p,0);
    assert(MarcoRxReadAwdlMpdu(5,&link,p,n,&event)==MarcoAwdlRxIpv6);
    assert(event.length==43 && !memcmp(event.body+40,"abc",3));
    dropped(p,n,&discovery,5); dropped(p,n,&link,4);
    for (i=0;i<n;++i) dropped(p,i,&link,5);
    p[5]=1; dropped(p,n,&link,5); p[5]=0;
    p[7]=0; dropped(p,n,&link,5); p[7]=0x80;
    p[2]=1; dropped(p,n,&link,5); p[2]=0;
    p[8+12]=1; dropped(p,n,&link,5); p[8+12]=3;
    p[8+13]=1; dropped(p,n,&link,5); p[8+13]=0;
    p[8+42]++; dropped(p,n,&link,5); p[8+42]--;
    p[MacOffset+16]++; dropped(p,n,&link,5); p[MacOffset+16]--;
    p[MacOffset+10]++; dropped(p,n,&link,5); p[MacOffset+10]--;
    p[MacOffset+4]++; dropped(p,n,&link,5); p[MacOffset+4]--;
    p[MacOffset+1]=0x40; dropped(p,n,&link,5); p[MacOffset+1]=0;
    p[MacOffset+24]=0x80; dropped(p,n,&link,5);
    p[8+3]|=0x40;
    assert(MarcoRxReadAwdlMpdu(5,&link,p,n,&event)==MarcoAwdlRxIpv6);
    {
        uint8_t *ip = p + MacOffset + 28 + sizeof(llc);
        const uint8_t multicastMac[] = {0x33,0x33,0,0,0,0xfb};
        ip[8]=0x20; dropped(p,n,&link,5); ip[8]=0xfe;
        memset(ip+24,0,16); ip[24]=0xff; ip[25]=2; ip[39]=0xfb;
        memcpy(p+MacOffset+4,multicastMac,6);
        assert(MarcoRxReadAwdlMpdu(5,&link,p,n,&event)==MarcoAwdlRxIpv6);
        ip[39]=0xfc; dropped(p,n,&link,5); ip[39]=0xfb;
        ip[5]=4; dropped(p,n,&link,5);
    }
    /* Test the long options independently of the ring envelope. */
    {
        uint8_t body[64]={0}; const uint8_t *ip; size_t length;
        memcpy(body,llc,12); body[12]=3; body[14]=3;
        body[16]=0x86; body[17]=0xdd; body[18]=0x60;
        body[26]=body[42]=0xfe; body[27]=body[43]=0x80;
        assert(MarcoAwdlIPv6(body,58,link.local,&ip,&length) && ip==body+18 && length==40);
        body[13]=255; assert(!MarcoAwdlIPv6(body,58,link.local,&ip,&length));
    }
    puts("AX101 v5 RX MPDU peer, group, bounds, padding/FCS, channel and AWDL IPv6 checks passed (synthetic).");
    return 0;
}

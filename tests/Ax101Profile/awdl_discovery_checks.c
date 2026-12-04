/* SPDX-License-Identifier: GPL-3.0-only */
#define MARCO_DISCOVERY_LOCAL_CHECK
#include "awdl_discovery_probe.c"
#include <assert.h>
#include <stdio.h>

static size_t DiscoveryPsf(uint8_t *f)
{
    static const uint8_t local[6]={2,0,0,0,0,1}, bssid[]={0,0x25,0,255,0x94,0x73};
    static const uint8_t vendor[]={127,0,23,242,8,16}, prefix[]={15,3,0,3,255,255};
    uint8_t *sync,*s,*el,*ls,*v2,*path,*tag; unsigned i;
    f[0]=0xd0; memset(f+4,255,6); memcpy(f+10,local,6); memcpy(f+16,bssid,6); memcpy(f+24,vendor,6);
    f[40]=4; f[41]=73; sync=f+43; sync[0]=sync[3]=44; sync[1]=64; sync[5]=16;
    sync[7]=110; sync[10]=24; sync[11]=sync[13]=sync[15]=16; memset(sync+17,3,4); memcpy(sync+21,local,6);
    sync[27]=4; s=sync+33; memcpy(s,prefix,6);
    for (i=0;i<16;++i) { s[6+2*i]=44; s[7+2*i]=128; }
    tag=sync+73; tag[0]=5;tag[1]=21;el=tag+3;memcpy(el+5,local,6);el[11]=el[15]=60;
    tag=el+21;tag[0]=18;tag[1]=41;ls=tag+3;memcpy(ls,s,38);
    tag=ls+41;tag[0]=24;tag[1]=40;v2=tag+3;memcpy(v2,local,6);memcpy(v2+6,local,6);v2[20]=v2[24]=60;
    tag=v2+40; tag[0]=6;tag[1]=9;tag+=12;tag[0]=12;tag[1]=10;path=tag+3;path[0]=4;path[1]=2;
    path[2]=2;memcpy(path+4,local,6);tag=path+10;tag[0]=21;tag[1]=2;tag[3]=0x34;tag[4]=1;
    return (size_t)(tag+5-f);
}

static void DiscoveryPutChecksum(uint8_t *ip, unsigned length, uint8_t *field)
{
    uint16_t value;
    field[0]=field[1]=0; value=MarcoDiscoveryChecksum(ip,length);
    field[0]=(uint8_t)(value>>8); field[1]=(uint8_t)value;
}

/* One locally authored RFC 6763 answer with real backward name compression.
 * Offsets and targets are checked by the receiver as well as the name walker. */
static size_t DiscoveryAnswer(uint8_t *dns, const uint8_t *addr)
{
    static const uint8_t service[]={8,'_','a','i','r','d','r','o','p',4,'_','t','c','p',5,'l','o','c','a','l',0};
    static const uint8_t ptr[]={0,12,0,1,0,0,0,120,0,15,12,'0','1','2','3','4','5','6','7','8','9','a','b',0xc0,12};
    static const uint8_t srv[]={0,33,0x80,1,0,0,0,120,0,18,0,0,0,0,0x22,0x45,9,'M','a','r','c','o','D','r','o','p',0xc0,26};
    static const uint8_t txt[]={0,16,0x80,1,0,0,0,120,0,10,9,'f','l','a','g','s','=','1','4','2'};
    static const uint8_t aaaa[]={0,28,0x80,1,0,0,0,120,0,16};
    uint8_t *p;
    unsigned instance, host;
    memset(dns,0,12); dns[2]=0x84;dns[7]=1; dns[11]=3;
    p=dns+12;memcpy(p,service,sizeof(service));p+=sizeof(service);
    instance=(unsigned)(p-dns)+10;memcpy(p,ptr,sizeof(ptr));p+=sizeof(ptr);
    *p++=0xc0;*p++=(uint8_t)instance;
    host=(unsigned)(p-dns)+16;memcpy(p,srv,sizeof(srv));p+=sizeof(srv);
    *p++=0xc0;*p++=(uint8_t)instance;memcpy(p,txt,sizeof(txt));p+=sizeof(txt);
    *p++=0xc0;*p++=(uint8_t)host;memcpy(p,aaaa,sizeof(aaaa));p+=sizeof(aaaa);
    memcpy(p,addr,16);p+=16;return (size_t)(p-dns);
}

int main(void)
{
    static const uint64_t local=UINT64_C(0x020000000001), listener=UINT64_C(0x020000000002);
    static const uint8_t browse[]={0,0,0,0,0,1,0,0,0,0,0,0,8,'_','a','i','r','d','r','o','p',4,'_','t','c','p',5,'l','o','c','a','l',0,0,12,0,1};
    uint8_t f[330]={0}, m[384]={0}, *ip=m+40, *udp=ip+40, *dns=udp+8;
    uint8_t address[6]={2,0,0,0,0,1};
    size_t n=DiscoveryPsf(f);
    unsigned len=8 + (unsigned)sizeof(browse);
    assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==1);
    {
        uint8_t *sync=f+43, *embedded=sync+33, *list=sync+73+3+21+3;
        embedded[36]=list[36]=0; embedded[37]=list[37]=0;
        assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==1);
        sync[29]=sync[31]=60;
        assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);
        sync[29]=sync[31]=0;
        embedded[36]=list[36]=44; embedded[37]=list[37]=128;
        embedded[34]=list[34]=0; embedded[35]=list[35]=0;
        assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);
        embedded[34]=list[34]=44; embedded[35]=list[35]=128;
    }
    assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2049)==0);
    assert(MarcoProbeDiscovery(local,listener,f,(int)n-1,44,128,0,2048)==0);
    assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,115,0,2048)==0);
    f[10]^=4;assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);f[10]^=4;
    f[0]=0xc0;assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);f[0]=0xd0;
    f[40]=6;assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);f[40]=4;
    f[30]=3;assert(MarcoProbeDiscovery(local,listener,f,(int)n,44,128,0,2048)==0);
    assert(MarcoDiscoveryMdns(browse,sizeof(browse),address));
    memcpy(dns,browse,sizeof(browse));
    m[0]=8; m[4]=m[5]=0x33; m[9]=251; memcpy(m+10,f+10,12);
    m[24]=m[25]=0xaa; m[26]=3;m[28]=23;m[29]=242;m[30]=8;m[32]=3;m[33]=4;m[38]=0x86;m[39]=0xdd;
    ip[0]=0x60;ip[5]=(uint8_t)len;ip[6]=17;ip[7]=255;ip[8]=0xfe;ip[9]=0x80;ip[19]=255;ip[20]=254;ip[23]=1;
    ip[24]=255;ip[25]=2;ip[39]=251;
    udp[0]=udp[2]=0x14;udp[1]=udp[3]=0xe9;udp[5]=(uint8_t)len;
    DiscoveryPutChecksum(ip,len,udp+6);
    assert(MarcoProbeDiscovery(local,listener,m,80+(int)len,44,128,0,18000)==1);
    dns[14]='x';DiscoveryPutChecksum(ip,len,udp+6);
    assert(MarcoProbeDiscovery(local,listener,m,80+(int)len,44,128,0,18000)==0);
    len=(unsigned)DiscoveryAnswer(dns,ip+8)+8;
    ip[5]=udp[5]=(uint8_t)len; DiscoveryPutChecksum(ip,len,udp+6);
    assert(MarcoProbeDiscovery(local,listener,m,80+(int)len,44,128,0,18000)==1);
    dns[len-9]^=1;DiscoveryPutChecksum(ip,len,udp+6);
    assert(MarcoProbeDiscovery(local,listener,m,80+(int)len,44,128,0,18000)==0);
    memset(udp,0,32); ip[6]=58;ip[5]=24; m[6]=ip[36]=255; m[9]=ip[39]=2;
    ip[35]=1; udp[0]=135; memcpy(udp+8,ip+8,16);udp[23]=2;DiscoveryPutChecksum(ip,24,udp+2);
    assert(MarcoProbeDiscovery(local,listener,m,104,44,128,0,18000)==1);
    udp[0]=134;DiscoveryPutChecksum(ip,24,udp+2);
    assert(MarcoProbeDiscovery(local,listener,m,104,44,128,0,18000)==0);
    puts("Scoped AWDL management and AirDrop multicast TX/RX checks passed with separate simulated station and queue grants.");
    return 0;
}

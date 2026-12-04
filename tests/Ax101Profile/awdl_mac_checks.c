/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/awdl_mac.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static const uint8_t local[6] = {0xd4, 0x6d, 0x6d, 0x37, 0x42, 0x20};

static MarcoAx101FirmwareLayout firmware(void)
{
    static const uint8_t versions[] = {8,3,2,0, 9,3,2,0, 8,1,4,0, 8,5,2,0};
    MarcoAx101FirmwareLayout fw = {0};
    assert(MarcoAx101ReadAwdlCommandVersions(versions, sizeof(versions), &fw));
    fw.versionMinor = 0x6b44fa0b;
    fw.hasMldCapabilityWord = fw.mldSupport = 1;
    fw.hasSmartFifoApiWord = fw.smartFifoOffload = 1;
    fw.hasCdbCapabilityWord = fw.bindingCdbSupport = 1;
    return fw;
}

static void ack(MarcoAwdlMacState *s, unsigned seq, unsigned op)
{
    uint8_t rx[8] = {4,0,0,0,0,3,0,0};
    rx[4] = (uint8_t)op;
    rx[6] = (uint8_t)(seq + 1);
    assert(!MarcoAwdlMacCompleteRx(s, s->generation, rx, sizeof(rx)) && s->waiting);
    rx[6] = (uint8_t)seq;
    assert(MarcoAwdlMacCompleteRx(s, s->generation, rx, sizeof(rx)) == 1 && !s->waiting);
    assert(!MarcoAwdlMacCompleteRx(s, s->generation, rx, sizeof(rx)));
}

static void lifecycle(void)
{
    MarcoAx101FirmwareLayout fw = firmware();
    MarcoAwdlMacState s = {0};
    MarcoAwdlMacCommand cmd;
    MarcoAwdlPhyPolicy policy = {0};
    MarcoAwdlPhyState phy = {0};
    uint8_t expected[216] = {8,3,7,0,52,0,0,0};
    policy.generation = 31; policy.rxAntennaMask = 3; policy.allowed[5] = 16;
    phy.generation = 31; phy.rxMask = 3; phy.desired = phy.confirmed = 44; phy.operatingClass = 115;

    assert(MarcoAwdlMacBegin(&s,&fw,local,31));
    assert(!MarcoAwdlMacBegin(&s,&fw,local,31));
    assert(MarcoAwdlMacNext(&s,NULL,NULL,7,&cmd) && cmd.length == 60);
    expected[12]=1; expected[16]=2; memcpy(expected+20,local,6);
    expected[28]=0x2f; expected[40]=1;
    assert(!memcmp(cmd.wire,expected,sizeof(expected)));
    assert(!MarcoAwdlMacNext(&s,&phy,&policy,8,&cmd) && !MarcoAwdlMacClose(&s));
    ack(&s,7,8);

    assert(!MarcoAwdlMacNext(&s,NULL,NULL,7,&cmd)); /* previous seq cannot satisfy a new operation */
    assert(MarcoAwdlMacNext(&s,NULL,NULL,8,&cmd) && cmd.length == 216);
    memset(expected,0,sizeof(expected));
    expected[0]=9; expected[1]=3; expected[2]=8; expected[4]=208; expected[8]=1;
    memset(expected+20,255,4); memcpy(expected+24,local,6);
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,8,9);

    policy.allowed[5]=0; assert(!MarcoAwdlMacNext(&s,&phy,&policy,9,&cmd));
    policy.allowed[5]=16; policy.generation=32;
    assert(!MarcoAwdlMacNext(&s,&phy,&policy,9,&cmd));
    policy.generation=31; phy.confirmed=0;
    assert(!MarcoAwdlMacNext(&s,&phy,&policy,9,&cmd)); phy.confirmed=44;
    assert(MarcoAwdlMacNext(&s,&phy,&policy,9,&cmd));
    memset(expected+20,0,4); expected[2]=9; expected[8]=2;
    expected[44]=15; expected[48]=0x15;
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,9,9);
    phy.confirmed=phy.desired=6; phy.operatingClass=81; policy.allowed[0]=64;
    assert(!MarcoAwdlMacNext(&s,&phy,&policy,10,&cmd));
    phy.confirmed=phy.desired=44; phy.operatingClass=115;
    assert(MarcoAwdlMacNext(&s,&phy,&policy,10,&cmd));
    expected[2]=10; expected[32]=3; expected[36]=1;
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,10,9);
    assert(s.phase==MarcoMacListening && !MarcoAwdlMacNext(&s,&phy,&policy,11,&cmd));

    assert(MarcoAwdlMacClose(&s)); policy.allowed[5]=0;
    assert(MarcoAwdlMacNext(&s,&phy,&policy,11,&cmd));
    expected[2]=11; expected[32]=1; expected[36]=0;
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,11,9);
    assert(MarcoAwdlMacNext(&s,NULL,NULL,12,&cmd));
    memset(expected,0,sizeof(expected)); expected[0]=9; expected[1]=3;
    expected[2]=12; expected[4]=208; expected[8]=3; memset(expected+20,255,4);
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,12,9);
    assert(MarcoAwdlMacNext(&s,NULL,NULL,13,&cmd) && cmd.length==60);
    memset(expected,0,sizeof(expected)); expected[0]=8; expected[1]=3;
    expected[2]=13; expected[4]=52; expected[12]=3;
    assert(!memcmp(cmd.wire,expected,sizeof(expected))); ack(&s,13,8);
    assert(s.phase==MarcoMacClosed && !MarcoAwdlMacClose(&s));
}

static void sequenceBoundary(unsigned first)
{
    MarcoAx101FirmwareLayout fw=firmware();
    MarcoAwdlMacState s={0};
    MarcoAwdlMacCommand c;
    unsigned next=(first+1u)&255u;
    assert(MarcoAwdlMacBegin(&s,&fw,local,21));
    assert(!MarcoAwdlMacNext(&s,NULL,NULL,256,&c));
    assert(MarcoAwdlMacNext(&s,NULL,NULL,first,&c) && c.wire[2]==first && c.wire[3]==0);
    ack(&s,first,8);
    assert(MarcoAwdlMacNext(&s,NULL,NULL,next,&c) && c.wire[2]==next && c.wire[3]==0);
    ack(&s,next,9);
}

static void rejected(void)
{
    MarcoAx101FirmwareLayout fw = firmware();
    MarcoAwdlMacState s = {0};
    MarcoAwdlMacCommand cmd;
    static const uint8_t group[6] = {1,2,3,4,5,6}, zero[6] = {0};
    uint8_t rx[] = {8,0,0,0,8,3,31,0,0,0,0,0};
    assert(!MarcoAwdlMacBegin(&s,&fw,local,0));
    assert(!MarcoAwdlMacBegin(&s,&fw,group,1) && !MarcoAwdlMacBegin(&s,&fw,zero,1));
    fw.smartFifoOffload=0; assert(!MarcoAwdlMacBegin(&s,&fw,local,1));
    fw.smartFifoOffload=1; fw.linkConfigVersion=3; assert(!MarcoAwdlMacBegin(&s,&fw,local,1));
    fw.linkConfigVersion=2; fw.macConfigVersion=1; assert(!MarcoAwdlMacBegin(&s,&fw,local,1));
    fw.macConfigVersion=2; assert(MarcoAwdlMacBegin(&s,&fw,local,1));
    assert(!MarcoAwdlMacNext(&s,NULL,NULL,256,&cmd));
    assert(MarcoAwdlMacNext(&s,NULL,NULL,31,&cmd));
    { MarcoAwdlMacState bad=s;
      assert(MarcoAwdlMacCompleteRx(&bad,9,rx,sizeof(rx))==-1 && bad.phase==MarcoMacFault);
      bad=s; assert(MarcoAwdlMacCompleteRx(&bad,1,rx,sizeof(rx)-1)==-1);
      bad=s; rx[5]=5; assert(MarcoAwdlMacCompleteRx(&bad,1,rx,sizeof(rx))==-1);
      bad=s; rx[5]=3; rx[8]=1; assert(MarcoAwdlMacCompleteRx(&bad,1,rx,sizeof(rx))==-1);
      bad=s; rx[4]=2; rx[5]=0; rx[7]=0x80;
      assert(MarcoAwdlMacCompleteRx(&bad,1,rx,sizeof(rx))==-1 && !MarcoAwdlMacClose(&bad)); }
    ack(&s,31,8); assert(MarcoAwdlMacClose(&s) && s.phase==MarcoMacRemove);
}

static void actualFirmware(const char *path)
{
    const size_t size = 1530736;
    MarcoAx101FirmwareLayout layout;
    MarcoAwdlMacState s = {0};
    MarcoAx101Profile profile = MarcoAx101ResolveProfile(0x8086,0x7a70,0x8086,0x0244,
        0x11,0x430,0x0010c000);
    FILE *stream;
    uint8_t *bytes = (uint8_t *)malloc(size);
#ifdef _MSC_VER
    assert(fopen_s(&stream,path,"rb") == 0);
#else
    stream = fopen(path,"rb"); assert(stream);
#endif
    assert(bytes && fread(bytes,1,size,stream) == size && fgetc(stream) == EOF && !ferror(stream));
    fclose(stream);
    assert(MarcoAx101ReadFirmwareLayout(profile,bytes,size,&layout));
    assert(MarcoAwdlMacBegin(&s,&layout,local,1));
    free(bytes);
}

int main(int argc, char **argv)
{
    lifecycle(); rejected(); sequenceBoundary(127); sequenceBoundary(255);
    if (argc == 2) actualFirmware(argv[1]);
    puts("AX101 listener MAC/link v2 wire, PHY binding, confirmation and teardown checks passed.");
    return 0;
}

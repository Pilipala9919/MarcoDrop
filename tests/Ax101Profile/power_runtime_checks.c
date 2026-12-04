/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/power_runtime.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static MarcoAx101FirmwareLayout supported(void)
{
    const uint8_t versions[] = {4,4,1,0, 0x77,1,7,0, 0,4,1,1, 0xfe,4,99,2};
    MarcoAx101FirmwareLayout fw = {0};
    assert(MarcoAx101ReadAwdlCommandVersions(versions,sizeof(versions),&fw));
    fw.versionMinor=0x6b44fa0b;
    fw.hasBtCapabilityWord=fw.hasCdbCapabilityWord=1;
    fw.fwCtKill=fw.fwTempThresholds=fw.setLtrGen2=1;
    return fw;
}

static void sequenceBoundary(const MarcoAx101FirmwareLayout *fw,unsigned first)
{
    MarcoPowerRuntime s={0};
    MarcoPowerCommand c;
    uint8_t reply[8]={4,0,0,0,4,4};
    unsigned next=(first+1u)&255u;
    assert(MarcoPowerBegin(&s,fw,21));
    assert(!MarcoPowerNext(&s,256,&c));
    assert(MarcoPowerNext(&s,first,&c) && c.wire[2]==first && c.wire[3]==0);
    reply[6]=(uint8_t)first;
    assert(MarcoPowerCompleteRx(&s,21,reply,sizeof(reply))==1);
    assert(MarcoPowerNext(&s,next,&c) && c.wire[2]==next && c.wire[3]==0);
    reply[4]=0x77; reply[5]=1;
    assert(MarcoPowerCompleteRx(&s,21,reply,sizeof(reply))==0);
    reply[6]=(uint8_t)next;
    assert(MarcoPowerCompleteRx(&s,21,reply,sizeof(reply))==1);
}

static void checks(const MarcoAx101FirmwareLayout *layout)
{
    MarcoAx101FirmwareLayout changed=*layout;
    MarcoPowerRuntime s={0}, bad;
    MarcoPowerCommand command;
    uint8_t ref[28]={4,4,7,0,20}, ack[12]={4,0,0,0,4,4,7}, thermalKill[12]={8,0,0,0,0xfe,4,0,128,115,0,1,1};
    sequenceBoundary(layout,127); sequenceBoundary(layout,255);
    changed.ctdpSupport=1;
    assert(!MarcoPowerBegin(&s,&changed,19));
    changed=*layout; changed.fwCtKill=0; assert(!MarcoPowerBegin(&s,&changed,19));
    changed=*layout; changed.setLtrGen2=0; assert(!MarcoPowerBegin(&s,&changed,19));
    changed=*layout; changed.ctKillNotificationVersion=1; assert(!MarcoPowerBegin(&s,&changed,19));
    assert(MarcoPowerBegin(&s,layout,19) && !MarcoPowerBegin(&s,layout,19));
    assert(MarcoPowerNext(&s,7,&command) && command.length==28 && !memcmp(ref,command.wire,28));
    assert(!MarcoPowerNext(&s,8,&command));
    ack[6]=8; assert(!MarcoPowerCompleteRx(&s,19,ack,8) && s.waiting); ack[6]=7;
    bad=s; assert(MarcoPowerCompleteRx(&bad,20,ack,8)==-1 && bad.phase==MarcoPowerFault);
    bad=s; assert(MarcoPowerCompleteRx(&bad,19,thermalKill,8)==-1 && !bad.waiting);
    assert(MarcoPowerCompleteRx(&s,19,ack,8)==1 && !s.waiting && !s.hasTemperature);
    assert(!MarcoPowerNext(&s,7,&command) && MarcoPowerNext(&s,8,&command));
    memset(ref,0,sizeof(ref)); ref[0]=0x77; ref[1]=1; ref[2]=8; ref[4]=4;
    assert(command.length==12 && !memcmp(ref,command.wire,28));
    ack[0]=8; ack[4]=0x77; ack[5]=0; ack[6]=8; ack[8]=1;
    bad=s; assert(MarcoPowerCompleteRx(&bad,19,ack,sizeof(ack))==-1);
    ack[8]=0; assert(MarcoPowerCompleteRx(&s,19,ack,sizeof(ack))==1 && !s.hasTemperature);
    assert(MarcoPowerNext(&s,9,&command));
    memset(ref,0,sizeof(ref)); ref[1]=4; ref[2]=9;
    assert(command.length==8 && !memcmp(ref,command.wire,28));
    ack[4]=0; ack[5]=4; ack[6]=9; ack[8]=39;
    bad=s; assert(MarcoPowerCompleteRx(&bad,19,ack,11)==-1 && !bad.hasTemperature);
    bad=s; ack[0]=4; assert(MarcoPowerCompleteRx(&bad,19,ack,8)==-1); ack[0]=8;
    assert(MarcoPowerCompleteRx(&s,19,ack,12)==1 && s.phase==MarcoPowerReady);
    assert(s.hasTemperature && s.temperatureC==39 && !MarcoPowerNext(&s,10,&command));
    assert(MarcoPowerCtKill(thermalKill,12)); thermalKill[7]=0; assert(!MarcoPowerCtKill(thermalKill,12));
    thermalKill[7]=128; thermalKill[5]=3; assert(!MarcoPowerCtKill(thermalKill,12));
    thermalKill[5]=4; assert(MarcoPowerCompleteRx(&s,19,thermalKill,12)==-1 && s.phase==MarcoPowerFault);
}

int main(int argc,char **argv)
{
    MarcoAx101FirmwareLayout fw=supported();
    checks(&fw);
    if (argc==2) {
        const size_t size=1530736;
        MarcoAx101Profile p=MarcoAx101ResolveProfile(0x8086,0x7a70,0x8086,0x0244,0x11,0x430,0x0010c000);
        uint8_t *bytes=(uint8_t*)malloc(size);
        FILE *file;
#ifdef _MSC_VER
        assert(fopen_s(&file,argv[1],"rb")==0);
#else
        file=fopen(argv[1],"rb"); assert(file);
#endif
        assert(bytes && fread(bytes,1,size,file)==size && fgetc(file)==EOF && !ferror(file));
        fclose(file);
        assert(MarcoAx101ReadFirmwareLayout(p,bytes,size,&fw));
        checks(&fw);
        free(bytes);
    }
    puts("Runtime firmware CT-kill delegation, awake mode and correlated DTS temperature checks passed.");
    return 0;
}

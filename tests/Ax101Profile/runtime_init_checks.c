/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/runtime_init.h"
#include <assert.h>
#include <stdio.h>

/* Each command occupies its own q0 first transfer buffer. */
static void submit(MarcoInitState *s, unsigned slot)
{
    const unsigned op[] = {3,0,2}, group[] = {2,12,12};
    uint8_t cmd[MarcoInitWireCapacity];
    assert(MarcoInitBuild(s, cmd));
    assert(cmd[0] == op[slot] && cmd[1] == group[slot] && cmd[2] == slot &&
        !cmd[3] && cmd[4] == 4 && !cmd[5] && !cmd[6] && !cmd[7] &&
        cmd[8] == (slot == 0 ? 2 : 0) && !cmd[9] && !cmd[10] && !cmd[11]);
    ++s->submitted;
    assert(!MarcoInitBuild(s, cmd));
}

static void checkPnvm(void)
{
    MarcoInitState state = {0}, rejected;
    uint8_t p[13] = {8,0,0,0,0xfe,12,0,0x80};
    uint8_t cmd[MarcoInitWireCapacity];
    assert(!MarcoInitConsume(&state,p,sizeof p)); /* ALIVE coalesced or stale */
    state.pnvmAwaiting = 1;
    assert(!MarcoInitBuild(&state,cmd));
    p[5]=4; /* thermal group: identical opcode does not release PNVM */
    assert(MarcoInitConsume(&state,p,sizeof p) && state.pnvmAwaiting && !state.pnvmReceived);
    p[5]=12; p[7]=0;
    assert(!MarcoInitConsume(&state,p,sizeof p)); /* must be unsolicited */
    p[7]=0x80; p[2]=1;
    assert(!MarcoInitConsume(&state,p,sizeof p)); /* different RX queue */
    p[2]=0; p[0]=9;
    assert(!MarcoInitConsume(&state,p,sizeof p)); /* wrong ABI length */
    p[0]=8;
    assert(!MarcoInitConsume(&state,p,11)); /* short buffer */
    rejected=state; p[11]=0x80;
    assert(MarcoInitConsume(&rejected,p,sizeof p) && rejected.pnvmStatus==0x80000000u &&
        !MarcoInitBuild(&rejected,cmd));
    p[11]=0;
    assert(MarcoInitConsume(&state,p,sizeof p) && !state.pnvmAwaiting && state.pnvmReceived &&
        !state.pnvmStatus && !state.submitted && !state.acknowledged);
    assert(!MarcoInitConsume(&state,p,sizeof p) && MarcoInitBuild(&state,cmd));
}

int main(void)
{
    MarcoInitState s = {0}, wrong;
    uint8_t ack[] = {4,0,0,0,3,2,0,0};
    uint8_t complete[] = {4,0,0,0,4,0,0,0x80};
    uint8_t nvm[8+28+110*4] = {0xd8,1,0,0,2,12,2,0};
    uint8_t cmd[MarcoInitWireCapacity];
    checkPnvm();
    assert(!MarcoInitConsume(&s, complete, sizeof(complete)));
    submit(&s, 0);
    assert(MarcoInitConsume(&s, ack, sizeof(ack)));
    assert(!MarcoInitConsume(&s, ack, sizeof(ack)));
    submit(&s, 1);
    wrong = s;
    ack[4]=0; ack[5]=12; ack[6]=1;
    assert(MarcoInitConsume(&wrong, ack, sizeof(ack)));
    assert(!MarcoInitBuild(&wrong, cmd));
    {
        uint8_t extended[] = {6,0,0,0,4,1,0,0x80,0xaa,0xff};
        assert(!MarcoInitConsume(&wrong, extended, sizeof(extended) - 1));
        assert(MarcoInitConsume(&wrong, extended, sizeof(extended)));
        assert(MarcoInitBuild(&wrong, cmd));
    }
    assert(MarcoInitConsume(&s, complete, sizeof(complete)));
    assert(!MarcoInitConsume(&s, complete, sizeof(complete)));
    assert(MarcoInitConsume(&s, ack, sizeof(ack)));
    submit(&s, 2);
    nvm[8+4]=24; nvm[8+8]=15; nvm[8+12]=1; nvm[8+16]=3; nvm[8+20]=1; nvm[8+24]=110;
    nvm[8+28+15*4]=0xaa; nvm[8+28+45*4+1]=0xdd;
    assert(!MarcoInitConsume(&s, nvm, sizeof(nvm)-1));
    nvm[8+24]=111; assert(!MarcoInitConsume(&s,nvm,sizeof(nvm))); nvm[8+24]=110;
    nvm[8]=1; assert(!MarcoInitConsume(&s,nvm,sizeof(nvm))); nvm[8]=0;
    nvm[2]=1; assert(!MarcoInitConsume(&s,nvm,sizeof(nvm))); nvm[2]=0;
    assert(MarcoInitConsume(&s,nvm,sizeof(nvm)));
    assert(s.nvmReady && s.nvmVersion==24 && s.txChains==1 && s.rxChains==3 && s.channelCount==110);
    assert(s.macSkuFlags==15 && s.boardChannels.flags[2]==0xaa && s.boardChannels.flags[8]==0xdd00);
    assert(!MarcoInitBuild(&s,cmd) && !MarcoInitConsume(&s,nvm,sizeof(nvm)));
    s.allowedTxAntennas = 2;
    assert(!MarcoInitBuild(&s,cmd)); /* NVM only enables chain A */
    s.allowedTxAntennas = 3;
    assert(MarcoInitBuild(&s,cmd) && cmd[0]==0x98 && cmd[1]==1 && cmd[2]==3 && cmd[4]==4 && cmd[8]==1);
    ++s.submitted;
    ack[4]=0x98; ack[5]=1; ack[6]=3;
    assert(MarcoInitConsume(&s,ack,sizeof(ack)) && s.acknowledged==4);
    assert(!MarcoInitConsume(&s,ack,sizeof(ack)) && !MarcoInitBuild(&s,cmd));
    s.btModules = 1;
    assert(!MarcoInitBuild(&s,cmd));
    s.btModules = 0x15;
    assert(MarcoInitBuild(&s,cmd) && cmd[0]==0x9b && cmd[1]==1 && cmd[2]==4 && cmd[4]==8 &&
        cmd[8]==1 && cmd[12]==0x15 && !cmd[9] && !cmd[13] && !cmd[14] && !cmd[15]);
    ++s.submitted;
    ack[4]=0x9b; ack[5]=2; ack[6]=4;
    assert(!MarcoInitConsume(&s,ack,sizeof(ack)));
    ack[5]=0;
    assert(MarcoInitConsume(&s,ack,sizeof(ack)) && s.acknowledged==5 && !MarcoInitBuild(&s,cmd));
    s.soc7a70Ready = 1;
    assert(MarcoInitBuild(&s,cmd) && cmd[0]==1 && cmd[1]==2 && cmd[2]==5 && cmd[4]==8 &&
        cmd[8]==10 && !cmd[9] && !cmd[10] && !cmd[11] && cmd[12]==0xe0 && cmd[13]==0x2e &&
        !cmd[14] && !cmd[15]);
    ++s.submitted;
    ack[4]=1; ack[6]=5;
    assert(!MarcoInitConsume(&s,ack,sizeof(ack)));
    ack[5]=2;
    assert(MarcoInitConsume(&s,ack,sizeof(ack)) && s.acknowledged==6 && !MarcoInitBuild(&s,cmd));
    {
        uint8_t response[8 + 20 + 51 * 4] = {228,0,0,0,0xc8,1,6,0};
        uint8_t expect[36] = {0xc8,1,6,0,28,0,0,0,'Z','Z',0x10};
        uint8_t *v = response + 8;
        MarcoCurrentRegulatory summary = {0};
        s.currentMccReady = 1;
        assert(s.nvmLar && MarcoInitBuild(&s,cmd) && !memcmp(cmd,expect,sizeof(expect)));
        s.nvmLar = 0; assert(!MarcoInitBuild(&s,cmd)); s.nvmLar = 1;
        ++s.submitted;
        v[0]=1; v[4]='N'; v[5]='C'; v[12]=5; v[16]=51;
        v[20+5*4]=9; v[20+16*4]=0x39; v[20+42*4]=1;
        assert(!MarcoInitConsume(&s,response,sizeof(response)-1));
        v[16]=111; assert(!MarcoInitConsume(&s,response,sizeof(response))); v[16]=51;
        v[0]=4; assert(!MarcoInitConsume(&s,response,sizeof(response))); v[0]=1;
        v[12]=0x11; assert(!MarcoInitConsume(&s,response,sizeof(response))); v[12]=5;
        response[6]=5; assert(!MarcoInitConsume(&s,response,sizeof(response))); response[6]=6;
        {
            uint8_t notify[] = {8,0,0,0,0xc9,1,0,0x80,'S','U',5,0};
            wrong = s;
            assert(MarcoInitConsume(&wrong,notify,sizeof(notify)) && wrong.regulatoryStale);
            assert(MarcoInitConsume(&wrong,response,sizeof(response)) && wrong.regulatoryStale);
        }
        assert(MarcoInitConsume(&s,response,sizeof(response)) && s.acknowledged==7);
        assert(s.regionChannels.flags[3]==0x39 && s.regionChannels.flags[5]==1 && !s.regulatoryStale);
        assert(s.regulatory.country==0x434e && s.regulatory.source==5 && s.regulatory.channelCount==51 &&
            s.regulatory.flags6==9 && s.regulatory.flags44==0x39 && s.regulatory.flags149==1);
        v[4]=v[5]=0; v[16]=6;
        assert(MarcoReadCurrentMcc(v,44,&summary) && summary.country==0x3030 &&
            summary.flags6==9 && !summary.flags44 && !summary.flags149);
        /* P1: Firmware MCC parser rejects AP, EU, ZZ, non-alpha while accepting official US/CN and world 00. */
        v[4]='P'; v[5]='A'; assert(!MarcoReadCurrentMcc(v,44,&summary)); /* AP unassigned/reserved */
        v[4]='U'; v[5]='E'; assert(!MarcoReadCurrentMcc(v,44,&summary)); /* EU unassigned/reserved */
        v[4]='Z'; v[5]='Z'; assert(!MarcoReadCurrentMcc(v,44,&summary)); /* ZZ unknown */
        v[4]='2'; v[5]='1'; assert(!MarcoReadCurrentMcc(v,44,&summary)); /* 12 non-alpha */
        v[4]='S'; v[5]='U'; assert(MarcoReadCurrentMcc(v,44,&summary) && summary.country==0x5553); /* US official */
        assert(!MarcoInitBuild(&s,cmd));
    }
    puts("AX101 q0 init, NVM, antenna, BT, SoC and bounded GET_CURRENT MCC profile checks passed (offline).");
    return 0;
}

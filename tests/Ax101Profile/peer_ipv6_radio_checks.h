/* Exercise the same staging, single SCD queue, probe, port and TX_RSP
 * handling used by the KMDF build. Only MMIO/DMA/port/clock are simulated. */
static void peerCompletion(MARCO_RADIO_BOOT *r,UCHAR status)
{
    UCHAR reply[56];
    txResponse(reply,r->DiscoveryTx.Grant.pointer,status,r->DiscoveryTx.Grant.queue);
    reply[42]=8;
    assert(MarcoDiscoveryRadioComplete(r,reply,56)==1);
}
static void peerRx(MARCO_RADIO_BOOT *r,const UCHAR peer[6],const UCHAR *ip,SIZE_T bytes)
{
    MarcoAwdlRxEvent f={0};
    memcpy(f.source,peer,6); memcpy(f.destination,local,6);
    f.kind=MarcoAwdlRxIpv6; f.body=ip; f.length=bytes;
    f.gp2Microseconds=r->HeardPeer.gp2+100u; f.channel=r->Filter.channel;
    MarcoRadioPeerReceive(r,&f);
}
static void checkPeerIpRadio(const MarcoAx101FirmwareLayout *fw)
{
    const UCHAR peer[6]={2,0,0,0,0,4};
    UCHAR ns[72],na[72],bad[72],rsp[56];
    MARCO_RADIO_BOOT r;
    unsigned i;
    for (i=0;i<4;++i) {
        setup(&r,fw,44); memset(&modelPort,0,sizeof(modelPort)); assert(configure(&r,127,511)==1);
        r.DiscoveryTx.ClockStarted=TRUE; r.DiscoveryTx.EpochUs=startUs;
        r.DiscoveryTx.NextMifUs=r.DiscoveryTx.NextPsfUs=startUs+1000000u;
        r.HeardPeer.generation=r.Runtime.Generation; r.HeardPeer.gp2=0xffffffd0u;
        modelPort.gp2=r.HeardPeer.gp2+55u;
        r.Filter.channel=44; memcpy(r.Filter.peer,peer,6); memcpy(r.Filter.local,local,6);
        r.DiscoveryLease.PortEpoch=5; modelPort.window=model.tick+10000000u;
        MarcoMakeNeighborProbe(local,peer,bad);
        assert(bad[42]==0x7d && bad[43]==0x15);
        MarcoMakeNeighborAnswer(local,peer,bad); assert(bad[42]==0x1b && bad[43]==0x17);
        MarcoMakeNeighborProbe(peer,local,ns); MarcoMakeNeighborAnswer(peer,local,na);
        assert(MarcoNeighborMessage(local,peer,na,72,1));
        assert(MarcoNeighborMessage(local,peer,ns,72,0));
        peerRx(&r,peer,na,72); assert(!modelPort.bindCount); /* unsolicited NA */
        if (i==2) {
            peerRx(&r,peer,ns,72);
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
            assert(r.DiscoveryTx.PendingPurpose==MarcoSendNeighborAnswer && model.writes==1);
            assert(MarcoNeighborMessage(peer,local,bodies+127*MarcoPeerBodyStride+16,72,1));
            peerCompletion(&r,1); /* reciprocal resolution, still no proof of the phone's reply */
            assert(!modelPort.bindCount);
        }
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
        assert(r.DiscoveryTx.PendingTx && r.DiscoveryTx.PendingPurpose==MarcoSendProbe);
        { unsigned slot=(r.DiscoveryTx.Grant.pointer-1u)&127u;
          const UCHAR *cmd=commands+slot*MarcoPeerCommandStride;
          assert(cmd[6]==3 && cmd[32]==8 && !memcmp(cmd+36,peer,6) && !memcmp(cmd+42,local,6));
          assert(MarcoNeighborMessage(peer,local,bodies+slot*MarcoPeerBodyStride+16,72,0)); }
        txResponse(rsp,r.DiscoveryTx.Grant.pointer,1,479);
        rsp[42]=8; assert(!MarcoDiscoveryRadioComplete(&r,rsp,56) && r.DiscoveryTx.PendingTx);
        memcpy(bad,na,72); bad[42]^=1; peerRx(&r,peer,bad,72); assert(!r.DiscoveryTx.Proof.answered);
        memcpy(bad,na,72); bad[7]--; peerRx(&r,peer,bad,72); assert(!r.DiscoveryTx.Proof.answered);
        if (i==0) { r.HeardPeer.gp2-=55u;
            peerRx(&r,peer,na,72); assert(!r.DiscoveryTx.Proof.answered);
            r.HeardPeer.gp2+=55u;
            peerRx(&r,peer,na,72); assert(!modelPort.bindCount); peerCompletion(&r,1); }
        if (i==1) { peerCompletion(&r,2); assert(!modelPort.bindCount); peerRx(&r,peer,na,72); }
        if (i==2) {
            peerCompletion(&r,0x84); peerRx(&r,peer,na,72); assert(!modelPort.bindCount);
            model.tick=r.DiscoveryTx.Proof.nextProbe;
            r.DiscoveryTx.NextMifUs=r.DiscoveryTx.NextPsfUs=model.tick/10u+1000000u;
            modelPort.window=model.tick+10000000u;
            modelPort.dropGroupWindow=1;
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS && !r.DiscoveryTx.PendingTx);
            modelPort.dropGroupWindow=0;
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS &&
                r.DiscoveryTx.PendingPurpose==MarcoSendGroupProbe);
            { unsigned slot=(r.DiscoveryTx.Grant.pointer-1u)&127u;
              const UCHAR dst[]={0x33,0x33,0xff,0,0,4};
              assert(!memcmp(commands+slot*MarcoPeerCommandStride+36,dst,6));
              assert(MarcoNeighborMessage(peer,local,bodies+slot*MarcoPeerBodyStride+16,72,0)); }
            peerCompletion(&r,1); peerRx(&r,peer,na,72); assert(!modelPort.bindCount);
            continue;
        }
        if (i==3) { peerRx(&r,peer,na,72); ++r.DiscoveryLease.PortEpoch; peerCompletion(&r,1);
            assert(!modelPort.bindCount); continue; }
        assert(modelPort.bindCount==1 && r.DiscoveryTx.Proof.bound && r.Runtime.PortBound && r.Runtime.ConfirmedProbes==1 &&
            r.Runtime.SolicitedAnswers==1 && r.Runtime.PortBindings==1);
        memset(modelPort.out,0,60); modelPort.out[0]=0x60; modelPort.out[5]=20;
        modelPort.out[6]=6; modelPort.out[7]=64; modelPort.out[40]=0x22; modelPort.out[41]=0x45;
        modelPort.out[52]=0x50; MarcoPortAddress(local,modelPort.out+8); MarcoPortAddress(peer,modelPort.out+24);
        modelPort.ticket=45; modelPort.bytes=60;
        modelPort.window=model.tick+MarcoMinimumExchange100ns(60,0);
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS &&
            !r.DiscoveryTx.PendingTx && !modelPort.consumed);
        modelPort.window=model.tick+10000000u;
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
        assert(r.DiscoveryTx.PendingPurpose==MarcoSendUnicast && modelPort.consumed==1);
        { unsigned slot=(r.DiscoveryTx.Grant.pointer-1u)&127u;
          assert(!memcmp(bodies+slot*MarcoPeerBodyStride+16,modelPort.out,60)); }
        peerCompletion(&r,1);
        modelPort.bytes=60; ++modelPort.ticket; modelPort.out[6]=17;
        modelPort.out[42]=0x14; modelPort.out[43]=0xe9; modelPort.out[45]=20;
        memset(modelPort.out+24,0,16); modelPort.out[24]=0xff; modelPort.out[25]=2; modelPort.out[39]=0xfb;
        modelPort.dropGroupWindow=1;
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS &&
            !r.DiscoveryTx.PendingTx && modelPort.consumed==1);
        modelPort.dropGroupWindow=0; assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
        assert(r.DiscoveryTx.PendingPurpose==MarcoSendGroup && modelPort.consumed==2);
        peerCompletion(&r,1);
        assert(r.Runtime.UnicastReported==2 && r.Runtime.GroupReported==1 &&
            r.Runtime.DataSubmitted==3 && r.Runtime.DataReclaimed==3 && !r.Runtime.DiscoverySubmitted);
        MarcoRadioPeerForget(&r); assert(!r.DiscoveryTx.Proof.bound);
    }
}

static void peerTcpWord(UCHAR *b,uint32_t n)
{
    b[0]=(UCHAR)(n>>24); b[1]=(UCHAR)(n>>16); b[2]=(UCHAR)(n>>8); b[3]=(UCHAR)n;
}
static SIZE_T peerSegment(const UCHAR peer[6],int fromPeer,unsigned clientPort,
    uint32_t seq,uint32_t ack,UCHAR flags,int withData,UCHAR dst[72])
{
    static const UCHAR firstBytes[]={22,3,1,0,1,1};
    unsigned n=withData ? 66 : 60, src=fromPeer ? clientPort : MarcoPortReceiver;
    unsigned port=fromPeer ? MarcoPortReceiver : clientPort;
    uint16_t c;
    memset(dst,0,72);
    dst[0]=0x60; dst[5]=(UCHAR)(n-40); dst[6]=6; dst[7]=64;
    MarcoPortAddress(fromPeer ? peer : local,dst+8);
    MarcoPortAddress(fromPeer ? local : peer,dst+24);
    dst[40]=(UCHAR)(src>>8); dst[41]=(UCHAR)src;
    dst[42]=(UCHAR)(port>>8); dst[43]=(UCHAR)port;
    peerTcpWord(dst+44,seq); peerTcpWord(dst+48,ack);
    dst[52]=0x50; dst[53]=flags; dst[54]=0x20;
    if (withData) memcpy(dst+60,firstBytes,sizeof(firstBytes));
    c=MarcoTransportSum(dst,n); dst[56]=(UCHAR)(c>>8); dst[57]=(UCHAR)c;
    return n;
}

static void checkPeerTcpBootstrap(const MarcoAx101FirmwareLayout *fw)
{
    const UCHAR peer[6]={2,0,0,0,0,4};
    const uint32_t ci=UINT32_MAX,si=0x12345678u;
    enum { client=49152 };
    UCHAR ip[72];
    unsigned i;
    for (i=0;i<5;++i) {
        MARCO_RADIO_BOOT r;
        SIZE_T n;
        setup(&r,fw,44); memset(&modelPort,0,sizeof(modelPort)); assert(configure(&r,127,511)==1);
        r.DiscoveryTx.ClockStarted=TRUE; r.DiscoveryTx.EpochUs=startUs;
        r.DiscoveryTx.NextMifUs=r.DiscoveryTx.NextPsfUs=startUs+10000000u;
        r.HeardPeer.generation=r.Runtime.Generation; r.HeardPeer.gp2=0xffffffc0u;
        modelPort.gp2=r.HeardPeer.gp2+60u;
        r.Filter.channel=44; memcpy(r.Filter.peer,peer,6); memcpy(r.Filter.local,local,6);
        r.DiscoveryLease.PortEpoch=5; modelPort.window=model.tick+50000000u;

        /* Checksum errors, early ACK+data, and SYN+data cannot reach Windows. */
        n=peerSegment(peer,1,client,ci,0,0xc2,0,ip);
        assert(ip[56]==0xb1 && ip[57]==0xd5);
        ip[57]^=1; peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client,ci+1u,si+1u,0x18,1,ip); peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client,ci,0,2,1,ip); peerRx(&r,peer,ip,n);
        assert(modelPort.bootstrapCount==1 && !modelPort.rx && r.Runtime.BootstrapActive && !r.Runtime.PortBound);

        n=peerSegment(peer,1,client,ci,0,0xc2,0,ip); peerRx(&r,peer,ip,n);
        assert(modelPort.rx==1 && modelPort.lastBytes==n && !memcmp(modelPort.lastRx,ip,n));
        n=peerSegment(peer,1,client+1,4,0,2,0,ip); peerRx(&r,peer,ip,n); assert(modelPort.rx==1);
        modelPort.bytes=peerSegment(peer,0,client,si,1,0x12,0,modelPort.out); ++modelPort.ticket;
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS &&
            modelPort.consumed==1 && !r.DiscoveryTx.PendingTx);
        modelPort.bytes=peerSegment(peer,0,client,si,ci+1u,0x52,0,modelPort.out); ++modelPort.ticket;
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS &&
            r.DiscoveryTx.PendingPurpose==MarcoSendSynAck && r.DiscoveryTx.PendingTx &&
            modelPort.consumed==2 && r.DiscoveryTx.Proof.tcp.posted);
        assert(!memcmp(commands+127*MarcoPeerCommandStride+36,peer,6) &&
            !memcmp(bodies+127*MarcoPeerBodyStride+16,modelPort.out,60));

        n=peerSegment(peer,1,client,ci+1u,si+2u,0x18,1,ip); peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client+1,ci+1u,si+1u,0x10,0,ip); peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client,ci+2u,si+1u,0x10,0,ip); peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client,ci+1u,si+1u,0x14,0,ip); peerRx(&r,peer,ip,n);
        n=peerSegment(peer,1,client,ci+1u,si+1u,0x18,1,ip);
        r.HeardPeer.gp2-=40u; peerRx(&r,peer,ip,n); r.HeardPeer.gp2+=40u;
        assert(!r.DiscoveryTx.Proof.tcp.finalBytes && modelPort.rx==1 && !modelPort.bindCount);

        if (i==0) {
            peerCompletion(&r,1); assert(!modelPort.bindCount);
            peerRx(&r,peer,ip,n);
        } else if (i==1) {
            peerRx(&r,peer,ip,n);
            assert(r.DiscoveryTx.Proof.tcp.finalBytes==n && !modelPort.bindCount && modelPort.rx==1);
            peerCompletion(&r,2);
        } else if (i==2) {
            peerRx(&r,peer,ip,n); peerCompletion(&r,0x84); peerRx(&r,peer,ip,n);
            assert(!r.DiscoveryTx.Proof.tcp.finalBytes && !modelPort.bindCount && modelPort.rx==1);
            continue;
        } else if (i==3) {
            peerRx(&r,peer,ip,n); ++r.DiscoveryLease.PortEpoch; peerCompletion(&r,1); peerRx(&r,peer,ip,n);
            assert(modelPort.bootstrapCount==2 && !modelPort.bindCount && modelPort.rx==1);
            continue;
        } else {
            model.tick=r.DiscoveryTx.Proof.tcp.until; peerCompletion(&r,1); peerRx(&r,peer,ip,n);
            assert(!r.DiscoveryTx.Proof.bound && !modelPort.bindCount); continue;
        }
        assert(r.Runtime.PortBound && !r.Runtime.BootstrapActive && modelPort.bindCount==1 &&
            r.Runtime.TcpHandshakes==1 && r.Runtime.TcpSynAckReported==1 && !r.Runtime.SolicitedAnswers &&
            !r.Runtime.ConfirmedProbes && modelPort.rx==2 && modelPort.lastBytes==n && !memcmp(modelPort.lastRx,ip,n));
    }
}

static SIZE_T outboundSegment(const UCHAR peer[6],int fromPeer,uint32_t seq,uint32_t ack,UCHAR flags,UCHAR ip[72])
{
    SIZE_T n=peerSegment(peer,fromPeer,49155,seq,ack,flags,0,ip);
    unsigned lp=49155, rp=39241;
    unsigned from=fromPeer ? rp : lp, to=fromPeer ? lp : rp;
    uint16_t sum;
    ip[40]=(UCHAR)(from>>8); ip[41]=(UCHAR)from; ip[42]=(UCHAR)(to>>8); ip[43]=(UCHAR)to;
    ip[56]=ip[57]=0;
    sum=MarcoTransportSum(ip,n); ip[56]=(UCHAR)(sum>>8); ip[57]=(UCHAR)sum;
    return n;
}

static void checkOutboundTcp(const MarcoAx101FirmwareLayout *fw)
{
    const UCHAR peer[6]={2,0,0,0,0,4};
    unsigned i;
    for (i=0;i<7;++i) {
        UCHAR ip[72];
        MARCO_RADIO_BOOT r;
        SIZE_T n;
        setup(&r,fw,44); memset(&modelPort,0,sizeof(modelPort)); assert(configure(&r,127,511)==1);
        r.DiscoveryTx.ClockStarted=TRUE; r.DiscoveryTx.EpochUs=startUs;
        r.DiscoveryTx.NextMifUs=r.DiscoveryTx.NextPsfUs=startUs+10000000u;
        r.HeardPeer.generation=r.Runtime.Generation; r.HeardPeer.gp2=0xffffffc0u;
        modelPort.gp2=r.HeardPeer.gp2+60u;
        r.Filter.channel=44; memcpy(r.Filter.peer,peer,6); memcpy(r.Filter.local,local,6);
        r.DiscoveryLease.PortEpoch=5; modelPort.window=model.tick+50000000u;
        modelPort.selected.id=1; modelPort.selected.local=49155; modelPort.selected.remote=39241;
        n=outboundSegment(peer,1,53,12,0x12,ip); peerRx(&r,peer,ip,n);
        assert(!modelPort.rx && !modelPort.full);

        modelPort.ticket=53; modelPort.bytes=outboundSegment(peer,0,11,0,2,modelPort.out);
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
        assert(r.DiscoveryTx.PendingPurpose==MarcoSendSelectedSyn && modelPort.consumed==1);
        r.HeardPeer.gp2-=40; peerRx(&r,peer,ip,n); r.HeardPeer.gp2+=40;
        assert(!r.DiscoveryTx.Proof.outbound.replyBytes);
        if (i==0) peerCompletion(&r,1);
        peerRx(&r,peer,ip,n);
        if (i==1) assert(!modelPort.rx && r.DiscoveryTx.Proof.outbound.replyBytes==n);
        if (i!=0) peerCompletion(&r,(UCHAR)(i==2 ? 3 : 1));
        if (i==2) { assert(!modelPort.rx && !modelPort.full); continue; }
        assert(modelPort.rx==1 && !modelPort.full);
        modelPort.ticket=54; modelPort.bytes=outboundSegment(peer,0,12,54,0x10,modelPort.out);
        if (i==3) ++modelPort.selected.id;
        assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
        if (i==3) { assert(!r.DiscoveryTx.PendingTx && !modelPort.full); continue; }
        assert(r.DiscoveryTx.PendingPurpose==MarcoSendSelectedAck && !modelPort.full);
        if (i==4) ++modelPort.selected.id;
        if (i==5) model.tick=r.DiscoveryTx.Proof.outbound.until;
        if (i==6) {
            peerCompletion(&r,3);
            assert(!modelPort.full);
            peerRx(&r,peer,ip,n); /* peer retransmits the original SYN-ACK */
            assert(modelPort.rx==2);
            modelPort.ticket=55; modelPort.bytes=outboundSegment(peer,0,12,54,0x10,modelPort.out);
            assert(MarcoDiscoveryRadioService(&r,r.DiscoveryLease.State.until)==STATUS_SUCCESS);
            assert(r.DiscoveryTx.PendingPurpose==MarcoSendSelectedAck);
        }
        peerCompletion(&r,1);
        assert(modelPort.full==(i<=1 || i==6) && r.Runtime.TcpHandshakes==(i<=1 || i==6 ? 1u:0u));
    }
}

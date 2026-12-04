/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "peer_datagram.h"

/* These operations run under the radio worker mutex. The lease and packet
 * owner get their own final check under the shorter publication spin lock. */
void MarcoRadioPeerForget(MARCO_RADIO_BOOT *r)
{
    MarcoPeerProof *proof=&r->DiscoveryTx.Proof;
    r->Runtime.PortBound=r->Runtime.BootstrapActive=0;
    if (proof->ownerEpoch) {
        MarcoPortUnbind(&r->DiscoveryLease);
        memset(proof,0,sizeof(*proof));
    }
    /* Never forget a descriptor currently owned by the card. */
}

static int TrackPeerOwner(MARCO_RADIO_BOOT *r)
{
    MarcoPeerProof *p=&r->DiscoveryTx.Proof;
    ULONGLONG epoch;
    if (!r->Runtime.Generation || r->HeardPeer.generation!=r->Runtime.Generation ||
        !MarcoPeerUnicastMac(r->Filter.peer)) return 0;
    epoch=MarcoPortOwnerEpoch(&r->DiscoveryLease,r->Runtime.Generation);
    if (epoch!=p->ownerEpoch || memcmp(r->Filter.peer,p->peer,6)) {
        MarcoRadioPeerForget(r);
        if (!epoch) return 0;
        p->ownerEpoch=epoch; memcpy(p->peer,r->Filter.peer,6);
    }
    if (!p->open && epoch && r->DiscoveryTx.Qualified && r->DiscoveryTx.Grant.stage==4 &&
        r->Runtime.Phase==MarcoRuntimeListening && r->Runtime.PowerState==2 && r->ActivePolicy &&
        r->Mac.phase==MarcoMacListening && MarcoDiscoveryOwned(&r->DiscoveryTx.Grant,&r->DiscoveryTx.Radio) &&
        MarcoPortBootstrap(&r->DiscoveryLease,r->Runtime.Generation,epoch,r->Filter.local,p->peer)) {
        p->open=TRUE; r->Runtime.BootstrapActive=1;
        IncrementDiscovery(&r->Runtime.BootstrapOpens);
    }
    return epoch!=0;
}

static int CurrentOwner(MARCO_RADIO_BOOT *r)
{
    MarcoPeerProof *p=&r->DiscoveryTx.Proof;
    return p->ownerEpoch && r->HeardPeer.generation==r->Runtime.Generation &&
        !memcmp(p->peer,r->Filter.peer,6) &&
        p->ownerEpoch==MarcoPortOwnerEpoch(&r->DiscoveryLease,r->Runtime.Generation);
}

static void BindProvenPeer(MARCO_RADIO_BOOT *r,ULONGLONG now)
{
    MarcoPeerProof *p=&r->DiscoveryTx.Proof;
    MarcoTcpProof *t=&p->tcp;
    int tcp=MarcoTcpIsProven(t,now);
    int nd=p->reported && p->answered && p->until>now;
    if (p->open && !p->bound && (tcp || nd) && CurrentOwner(r) &&
        MarcoPortBind(&r->DiscoveryLease,r->Runtime.Generation,p->ownerEpoch,r->Filter.local,p->peer)) {
        p->bound=TRUE; r->Runtime.PortBound=1; r->Runtime.BootstrapActive=0;
        IncrementDiscovery(&r->Runtime.PortBindings);
        if (tcp) {
            IncrementDiscovery(&r->Runtime.TcpHandshakes);
            (void)MarcoPortReceive(&r->DiscoveryLease,r->Runtime.Generation,p->peer,t->finalAck,t->finalBytes);
        }
        t->finalBytes=0;
    }
}

/* NET-2 in the public AWDL protocol notes derives neighbors from peer MACs.
 * A peer need not answer NS. Let an admitted peer browse the advertised
 * service and start a real TCP handshake on the receiver port. */
static void ReceiveBootstrapTcp(MARCO_RADIO_BOOT *r,const MarcoAwdlRxEvent *frame,ULONGLONG now)
{
    MarcoPeerProof *p=&r->DiscoveryTx.Proof;
    MarcoTcpProof *t=&p->tcp;
    MarcoTcpObservation seg;
    MarcoPortSelection selection=MarcoPortSelected(&r->DiscoveryLease,r->Runtime.Generation,p->peer);
    if (MarcoSelectedTcp(&selection,1,frame->body,frame->length)) {
        MarcoOutboundProof *o=&p->outbound;
        if (MarcoPortAllowsSelected(&selection,r->Filter.local,p->peer,1,frame->body,frame->length) &&
            MarcoOutboundCapture(o,selection.id,frame->body,frame->length,frame->gp2Microseconds,now) &&
            o->reported)
            o->delivered=MarcoPortDeliverSelected(&r->DiscoveryLease,r->Runtime.Generation,p->peer,
                o->selection,o->reply,o->replyBytes);
        return;
    }
    if (!MarcoReadScopedTcp(r->Filter.local,p->peer,1,frame->body,frame->length,&seg)) return;
    if (MarcoTcpRememberSyn(t,&seg,now)) {
        (void)MarcoPortReceive(&r->DiscoveryLease,r->Runtime.Generation,p->peer,frame->body,frame->length);
        return;
    }
    if (MarcoTcpRememberFinal(t,&seg,frame->gp2Microseconds,now,frame->body,frame->length))
        BindProvenPeer(r,now);
}

void MarcoRadioPeerReceive(MARCO_RADIO_BOOT *r,const MarcoAwdlRxEvent *frame)
{
    MarcoPeerProof *p=&r->DiscoveryTx.Proof;
    ULONGLONG ignored,now=KeQueryInterruptTimePrecise(&ignored);
    if (!frame || frame->kind!=MarcoAwdlRxIpv6 || !frame->body || frame->length<40 ||
        frame->length>MarcoPortMtu || !TrackPeerOwner(r) ||
        memcmp(frame->source,p->peer,6) || memcmp(r->Filter.peer,p->peer,6) ||
        r->HeardPeer.generation!=r->Runtime.Generation) return;
    if (!p->bound && MarcoNeighborMessage(r->Filter.local,p->peer,frame->body,frame->length,0)) {
        if (now>=p->nextAnswer) p->answerUntil=now+2500000u;
        MarcoRefreshHeardPeerActivity(&r->HeardPeer,r->Runtime.Generation,now);
        return; /* The worker answers this solicitation once. */
    }
    if (!p->bound && p->until>now && CurrentOwner(r) && frame->gp2Microseconds!=p->probeFloorGp2 &&
        frame->gp2Microseconds-p->probeFloorGp2 < UINT32_C(0x80000000) && !memcmp(frame->destination,r->Filter.local,6) &&
        MarcoNeighborMessage(r->Filter.local,p->peer,frame->body,frame->length,1)) {
        if (!p->answered) IncrementDiscovery(&r->Runtime.SolicitedAnswers);
        p->answered=TRUE;
        BindProvenPeer(r,now);
        MarcoRefreshHeardPeerActivity(&r->HeardPeer,r->Runtime.Generation,now);
    }
    if (p->open && !p->bound && frame->body[6]==6) {
        if (!memcmp(frame->destination,r->Filter.local,6)) ReceiveBootstrapTcp(r,frame,now);
        return;
    }
    if (p->open && MarcoPortReceive(&r->DiscoveryLease,r->Runtime.Generation,p->peer,frame->body,frame->length))
        MarcoRefreshHeardPeerActivity(&r->HeardPeer,r->Runtime.Generation,now);
}

static NTSTATUS MarcoRadioPeerService(MARCO_RADIO_BOOT *r,ULONGLONG leaseUntil,ULONGLONG tick)
{
    MarcoDiscoveryRadioTx *tx=&r->DiscoveryTx;
    MarcoPeerProof *p=&tx->Proof;
    UCHAR ip[1500];
    ULONGLONG ticket=0,end,airtime;
    BOOLEAN group;
    SIZE_T bytes;
    NTSTATUS status;
    MarcoFramePurpose purpose;
    MarcoPortSelection selection;
    MarcoTcpObservation seg={0};
    if (tx->PendingTx || !TrackPeerOwner(r))
        return STATUS_SUCCESS;
    selection=MarcoPortSelected(&r->DiscoveryLease,r->Runtime.Generation,p->peer);
    bytes=p->open ? MarcoPortPeek(&r->DiscoveryLease,r->Runtime.Generation,p->peer,ip,sizeof(ip),&ticket) : 0;
    if (bytes && ticket) {
        purpose=ip[24]==0xff ? MarcoSendGroup : MarcoSendUnicast;
        if (!MarcoPortAllowsSelected(&selection,r->Filter.local,p->peer,0,ip,bytes)) {
            MarcoPortConsume(&r->DiscoveryLease,ticket); return STATUS_SUCCESS;
        }
        if (!p->bound && MarcoSelectedTcp(&selection,0,ip,bytes)) {
            if (MarcoOutboundSegment(ip,bytes,2)) purpose=MarcoSendSelectedSyn;
            else if (MarcoOutboundFinal(&p->outbound,selection.id,ip,bytes,tick)) purpose=MarcoSendSelectedAck;
            else {
                MarcoPortConsume(&r->DiscoveryLease,ticket); return STATUS_SUCCESS;
            }
        } else if (!p->bound && ip[6]==6) {
            if (!MarcoReadScopedTcp(r->Filter.local,p->peer,0,ip,bytes,&seg) ||
                !MarcoTcpMatchesSynAck(&p->tcp,&seg,tick)) {
                MarcoPortConsume(&r->DiscoveryLease,ticket);
                return STATUS_SUCCESS;
            }
            purpose=MarcoSendSynAck;
        }
    } else if (p->bound) {
        return STATUS_SUCCESS;
    } else if (p->answerUntil>tick && tick>=p->nextAnswer) {
        bytes=MarcoNeighborProbeBytes; purpose=MarcoSendNeighborAnswer;
        MarcoMakeNeighborAnswer(r->Filter.local,p->peer,ip);
    } else {
        if (tick<p->nextProbe) return STATUS_SUCCESS;
        bytes=MarcoNeighborProbeBytes;
        /* Alternate attempts, waiting at most one AW cycle for a group slot.
         * Only a solicited response to the unicast attempt can bind the port. */
        if (p->tryGroup && tick-p->nextProbe < (ULONGLONG)MarcoPeerCycleUs*10u) {
            if (!MarcoPeerWindowUntil(r,tick,TRUE)) return STATUS_SUCCESS;
            purpose=MarcoSendGroupProbe;
            MarcoMakeGroupProbe(r->Filter.local,p->peer,ip);
        } else {
            purpose=MarcoSendProbe;
            MarcoMakeNeighborProbe(r->Filter.local,p->peer,ip);
        }
    }
    group=(BOOLEAN)(purpose==MarcoSendGroup || purpose==MarcoSendGroupProbe);
    end=MarcoPeerWindowUntil(r,tick,group);
    if (end>leaseUntil) end=leaseUntil;
    airtime=MarcoMinimumExchange100ns(bytes,group);
    if (end<=tick || end-tick<=airtime) return STATUS_SUCCESS;
    end-=airtime;
    if (end>tick+20480u) end=tick+20480u;
    if (end/10u<=tick/10u) return STATUS_SUCCESS;
    if (!MarcoListenerIpv6(&tx->Grant,&tx->Radio,&selection,p->peer,ip,bytes,tx->FrameSequence,tx->DataSequence,
            r->Phy.confirmed,r->Phy.operatingClass,tick/10u,end/10u,&tx->Prepared))
        return STATUS_DEVICE_PROTOCOL_ERROR;
    status=PublishListener(r,purpose,ticket,tick,end);
    if (status==STATUS_RETRY) return STATUS_SUCCESS;
    if (status!=STATUS_SUCCESS) return status;
    tx->FrameSequence=(tx->FrameSequence+1u)&0xfffu;
    ++tx->DataSequence;
    if (purpose==MarcoSendProbe) {
        ULONGLONG sampledAt=0;
        /* The private queue was posted and its spin lock has been released.
         * A device clock read after that MMIO write excludes earlier frames
         * which the firmware delivered late. Fail closed on a lost sample. */
        p->tryGroup=TRUE; p->until=0;
        if (MarcoGen3SampleClock(r->Bar,r->BarBytes,&p->probeFloorGp2,&sampledAt)==STATUS_SUCCESS &&
            sampledAt>=tick && sampledAt-tick<5000000u)
            p->until=tick+5000000u;
        p->nextProbe=tick+10000000u;
        p->answered=p->reported=FALSE;
    } else if (purpose==MarcoSendGroupProbe) {
        p->tryGroup=FALSE; p->until=0; p->reported=p->answered=FALSE;
        p->nextProbe=tick+2500000u;
    } else if (purpose==MarcoSendNeighborAnswer) {
        p->nextAnswer=tick+2500000u; p->answerUntil=0;
    } else {
        if (purpose==MarcoSendSelectedSyn) {
            ULONGLONG sampledAt=0; ULONG gp2=0;
            memset(&p->outbound,0,sizeof(p->outbound));
            if (MarcoGen3SampleClock(r->Bar,r->BarBytes,&gp2,&sampledAt)==STATUS_SUCCESS && sampledAt>=tick)
                MarcoOutboundPostSyn(&p->outbound,selection.id,ip,gp2,sampledAt);
        }
        if (purpose==MarcoSendSynAck) {
            ULONGLONG sampledAt=0;
            ULONG gp2=0;
            p->tcp.posted=p->tcp.reported=0; p->tcp.finalBytes=0;
            if (MarcoGen3SampleClock(r->Bar,r->BarBytes,&gp2,&sampledAt)==STATUS_SUCCESS && sampledAt>=tick)
                (void)MarcoTcpSetPosted(&p->tcp,&seg,gp2,sampledAt);
        }
        MarcoPortConsume(&r->DiscoveryLease,ticket);
    }
    return STATUS_SUCCESS;
}

static int CompletePeerData(MARCO_RADIO_BOOT *r,const UCHAR *packet,SIZE_T n)
{
    MarcoDiscoveryRadioTx *tx=&r->DiscoveryTx;
    const MarcoDiscoveryGrant *g=&tx->Grant;
    const UCHAR *v;
    ULONGLONG ignored,now;
    int sent;
    if (!packet || n<8 || packet[4]!=0x1c || packet[5]>1) return 0;
    if (n!=56 || (MarcoAx101AliveLe32(packet)&0x3fffu)!=52 || (MarcoAx101AliveLe32(packet)&0x3f0000u)) return -1;
    v=packet+8;
    if (MarcoAx101AliveLe16(v+36)!=g->queue) return 0;
    /* Upstream TX_RES_GET_RA is the high nibble. Non-QoS sniff data
     * may be classified as non-QoS TID or the station's management TID. */
    if (v[0]!=1 || (v[33]>>4)!=g->stationId || v[34]!=8 ||
        MarcoAx101AliveLe16(v+44)!=g->pointer) return -1;
    tx->PendingTx=FALSE; tx->CompletionDeadline=0;
    IncrementDiscovery(&r->Runtime.DataReclaimed);
    sent=v[40]==1 || v[40]==2;
    if (sent) {
        if (tx->PendingPurpose==MarcoSendGroup || tx->PendingPurpose==MarcoSendGroupProbe)
            IncrementDiscovery(&r->Runtime.GroupReported);
        else IncrementDiscovery(&r->Runtime.UnicastReported);
    }
    if (tx->PendingPurpose==MarcoSendProbe) {
        now=KeQueryInterruptTimePrecise(&ignored);
        if (tx->Proof.until>now && CurrentOwner(r)) {
            tx->Proof.reported=(BOOLEAN)sent;
            if (sent) {
                IncrementDiscovery(&r->Runtime.ConfirmedProbes);
                BindProvenPeer(r,now);
            }
            else tx->Proof.until=now;
        }
    }
    if (tx->PendingPurpose==MarcoSendSynAck) {
        MarcoTcpProof *t=&tx->Proof.tcp;
        now=KeQueryInterruptTimePrecise(&ignored);
        if (CurrentOwner(r) && MarcoTcpSetReported(t,sent,now)) {
            IncrementDiscovery(&r->Runtime.TcpSynAckReported);
            BindProvenPeer(r,now);
        }
    }
    if (tx->PendingPurpose==MarcoSendSelectedSyn || tx->PendingPurpose==MarcoSendSelectedAck) {
        MarcoPeerProof *p=&tx->Proof;
        MarcoOutboundProof *o=&p->outbound;
        now=KeQueryInterruptTimePrecise(&ignored);
        if (now>=o->until || !CurrentOwner(r) || (!sent && tx->PendingPurpose==MarcoSendSelectedSyn))
            memset(o,0,sizeof(*o));
        else if (tx->PendingPurpose==MarcoSendSelectedSyn) {
            o->reported=TRUE;
            if (!o->delivered && o->replyBytes)
                o->delivered=MarcoPortDeliverSelected(&r->DiscoveryLease,r->Runtime.Generation,p->peer,
                    o->selection,o->reply,o->replyBytes);
        } else if (sent && !p->bound && MarcoPortProveSelected(&r->DiscoveryLease,r->Runtime.Generation,p->peer,o->selection)) {
            p->bound=TRUE; r->Runtime.PortBound=1; r->Runtime.BootstrapActive=0;
            IncrementDiscovery(&r->Runtime.PortBindings);
            IncrementDiscovery(&r->Runtime.TcpHandshakes);
        }
    }
    tx->PendingPurpose=MarcoSendAnnouncement;
    return 1;
}

/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef MARCO_DISCOVERY_MODEL
#include "../../tests/Ax101Profile/discovery_radio_test_port.h"
#else
#include "radio_boot.h"
#include "gen3_boot.h"
#endif
#include "discovery_announce.h"
#include "awdl_peer_ring.h"

void MarcoDiscoveryRadioInit(MarcoDiscoveryRadioTx *tx, const MarcoAx101FirmwareLayout *layout,
    ULONGLONG generation, const UCHAR mac[6], UCHAR chains)
{
    RtlZeroMemory(tx,sizeof(*tx));
    if (!generation || !MarcoPeerSupports(layout) || !layout->stationExplicitMfp ||
        !MarcoPeerUnicastMac(mac) || !chains || (chains & ~3u)) return;
    tx->Radio.generation=generation;
    tx->Radio.queueMask[0]=1; /* firmware q0 belongs to the control transport */
    tx->Radio.txChains=chains;
    tx->Radio.nvmRead=1;
    memcpy(tx->Radio.local,mac,6);
    tx->Qualified=TRUE;
}

int MarcoDiscoveryRadioNext(MarcoDiscoveryRadioTx *tx, const MARCO_AWDL_PEER_BUFFERS *buffers,
    UCHAR sequence, MarcoPeerCommand *cmd)
{
    MarcoPeerDmaMap dma;
    if (!tx->Qualified || !MarcoPeerBuffersView(buffers,&dma)) return 0;
    if (!tx->Grant.stage) {
        /* The caller reached the acknowledged active listener on FW link 0. */
        tx->Radio.linkReady=1;
        return MarcoDiscoveryStartVerified(&tx->Grant,&tx->Radio,MarcoDiscoveryMgmt,sequence,cmd,1) ? 1 : -1;
    }
    if (tx->Grant.stage==2)
        return MarcoDiscoveryAllocate(&tx->Grant,&tx->Radio,&dma,sequence,cmd) ? 1 : -1;
    return tx->Grant.stage==5 ? -1 : 0;
}

int MarcoDiscoveryRadioReply(MarcoDiscoveryRadioTx *tx, const UCHAR *packet, SIZE_T bytes)
{
    return MarcoDiscoveryComplete(&tx->Grant,&tx->Radio,packet,bytes);
}

static void IncrementDiscovery(ULONG *counter)
{
    if (*counter != MAXULONG) ++*counter;
}

static NTSTATUS PublishListener(MARCO_RADIO_BOOT *radio,MarcoFramePurpose purpose,
    ULONGLONG ticket,ULONGLONG tick,ULONGLONG deadline)
{
    MarcoDiscoveryRadioTx *tx=&radio->DiscoveryTx;
    MARCO_RUNTIME_OBSERVATION *obs=&radio->Runtime;
    const MARCO_AWDL_PEER_BUFFERS *b=&radio->PeerBuffers;
    MarcoPeerRingView view;
    KIRQL irql;
    NTSTATUS status;
    view.tfds=WdfCommonBufferGetAlignedVirtualAddress(b->Tfd);
    view.counts=WdfCommonBufferGetAlignedVirtualAddress(b->ByteCount);
    view.commands=WdfCommonBufferGetAlignedVirtualAddress(b->Commands);
    view.bodies=WdfCommonBufferGetAlignedVirtualAddress(b->Bodies);
    view.commandBase=(uint64_t)WdfCommonBufferGetAlignedLogicalAddress(b->Commands).QuadPart;
    view.bodyBase=(uint64_t)WdfCommonBufferGetAlignedLogicalAddress(b->Bodies).QuadPart;
    if (!MarcoWritePreparedTfd(&view,&tx->Prepared,tx->Grant.queue,MarcoMgmtRingDepth,tx->Grant.pointer))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    if (!(ticket ? MarcoPortTryBeginPublish(&radio->DiscoveryLease,obs->Generation,tx->Proof.peer,ticket,deadline,&irql) :
        MarcoDiscoveryTryBeginPublish(&radio->DiscoveryLease,obs->Generation,deadline,&irql)))
        return STATUS_RETRY;
    if ((purpose==MarcoSendProbe || purpose==MarcoSendGroupProbe || purpose==MarcoSendNeighborAnswer) &&
        radio->DiscoveryLease.PortEpoch!=tx->Proof.ownerEpoch) {
        MarcoDiscoveryEndPublish(&radio->DiscoveryLease,irql);
        return STATUS_RETRY;
    }
    status=MarcoPostDiscoveryProducer(radio,tx->Grant.queue,(USHORT)(tx->Grant.pointer+1u),deadline);
    if (status==STATUS_SUCCESS) {
        ++tx->Grant.pointer;
        tx->PendingTx=TRUE; tx->CompletionDeadline=tick+20000000u;
        tx->PendingPurpose=purpose;
        if (purpose==MarcoSendAnnouncement) {
            obs->DiscoveryState=3; IncrementDiscovery(&obs->DiscoverySubmitted);
        } else IncrementDiscovery(&obs->DataSubmitted);
    }
    MarcoDiscoveryEndPublish(&radio->DiscoveryLease,irql);
    return status;
}

#include "peer_radio_io.h"

/* The listener is the sole producer on its firmware-allocated station/TID.
 * The larger allocation covers the listener's 128-entry queue. One command
 * in flight lets the matching SCD SSN fence reuse, including after expiry. */
NTSTATUS MarcoDiscoveryRadioService(MARCO_RADIO_BOOT *radio, ULONGLONG leaseUntil100ns)
{
    MarcoDiscoveryRadioTx *tx=&radio->DiscoveryTx;
    MARCO_RUNTIME_OBSERVATION *obs=&radio->Runtime;
    uint8_t frame[MarcoLocalActionMax];
    ULONGLONG stamp, tick=KeQueryInterruptTimePrecise(&stamp), now=tick/10u, until, left;
    size_t bytes;
    int mif, reserveListen;
    UCHAR alternate, alternateOp;
    NTSTATUS status;
    if (tx->PendingTx)
        return tick >= tx->CompletionDeadline ? STATUS_IO_TIMEOUT : STATUS_SUCCESS;
    if (!tx->Qualified || leaseUntil100ns<=tick || !radio->ActivePolicy ||
        radio->Mac.phase!=MarcoMacListening || radio->Mac.waiting || obs->PowerState!=2 ||
        obs->PlatformStatus!=STATUS_SUCCESS || obs->Phase!=MarcoRuntimeListening ||
        tx->Radio.generation!=obs->Generation || radio->Mac.generation!=obs->Generation ||
        !MarcoAwdlPhyCanUseClass(&radio->Phy,&radio->Policy.active,radio->Mac.channel,radio->Mac.operatingClass)) {
        obs->DiscoveryState=0; tx->ClockStarted=FALSE;
        return STATUS_SUCCESS;
    }
    obs->DiscoveryState=1;
    if (tx->Grant.stage!=4) return STATUS_SUCCESS;
    obs->DiscoveryState=2;
    if (!tx->ClockStarted) {
        tx->HomeMifs=0;
        tx->PendingHomeMif=FALSE;
        tx->EpochUs=tx->NextMifUs=now;
        tx->NextPsfUs=now+110u*1024u;
        tx->ClockStarted=TRUE;
    }
    reserveListen=!radio->HeardPeer.generation && MarcoListenGeometry(&radio->Policy.active,
        radio->HomeChannel,radio->HomeClass,0,&alternate,&alternateOp)!=0;
    /* Quiet both while away and in the advertised unavailable home slot.
     * A late return to home never sends a frame on the previous frequency. */
    if (!radio->HeardPeer.generation && ((radio->HomeChannel &&
        (radio->Mac.channel!=radio->HomeChannel || radio->Mac.operatingClass!=radio->HomeClass)) ||
        (reserveListen && ((now-tx->EpochUs)/MarcoPeerSlotUs)%16u==15u))) return STATUS_SUCCESS;
    mif=tx->NextMifUs<=tx->NextPsfUs;
    if (now<(mif ? tx->NextMifUs : tx->NextPsfUs)) return MarcoRadioPeerService(radio,leaseUntil100ns,tick);
    left=65536u-(now-tx->EpochUs)%65536u;
    if (radio->HeardPeer.schedule.directMaster) {
        unsigned slot,remaining;
        uint16_t aw;
        ULONGLONG end;
        if (!MarcoHeardCurrent(&radio->HeardPeer,obs->Generation,tick) ||
            !MarcoHeardPosition(&radio->HeardPeer.schedule,
                (uint32_t)((tick-radio->HeardPeer.seen100ns)/10u),&slot,&remaining,&aw) ||
            radio->HeardPeer.schedule.channels[slot]!=radio->Mac.channel ||
            radio->HeardPeer.schedule.classes[slot]!=radio->Mac.operatingClass)
            return MarcoRadioPeerService(radio,leaseUntil100ns,tick);
        left=remaining;
        end=radio->HeardPeer.seen100ns+10u*MarcoPeerCycleUs;
        if (left>(end-tick)/10u) left=(end-tick)/10u;
        if (!left) return STATUS_SUCCESS;
    }
    until=now+(left<2048u ? left : 2048u);
    if (until*10u>leaseUntil100ns) return STATUS_SUCCESS;
    bytes=MarcoScheduledAction(frame,tx->Radio.local,radio->Mac.channel,radio->Mac.operatingClass,
        tx->FrameSequence,tx->EpochUs,now,mif,radio->HeardPeer.schedule.directMaster ? &radio->HeardPeer : NULL,
        radio->Filter.peer,&radio->Policy.active,tick,reserveListen);
    if (!bytes || !MarcoDiscoveryPrepare(&tx->Grant,&tx->Radio,&radio->Phy,&radio->Policy.active,
        radio->Mac.channel,radio->Mac.operatingClass,now,until,radio->Filter.peer,frame,bytes,&tx->Prepared))
        return STATUS_DEVICE_PROTOCOL_ERROR;
    status=PublishListener(radio,MarcoSendAnnouncement,0,tick,until*10u);
    if (status==STATUS_RETRY) return STATUS_SUCCESS;
    if (status!=STATUS_SUCCESS) return status;
    tx->PendingHomeMif=(BOOLEAN)(mif && !radio->HeardPeer.generation);
    tx->FrameSequence=(tx->FrameSequence+1u)&0xfffu;
    if (mif) tx->NextMifUs=now+left+32768u;
    else tx->NextPsfUs=now+110u*1024u-(now-tx->NextPsfUs)%(110u*1024u);
    return STATUS_SUCCESS;
}

int MarcoDiscoveryRadioComplete(MARCO_RADIO_BOOT *radio, const UCHAR *packet, SIZE_T bytes)
{
    MarcoDiscoveryRadioTx *tx=&radio->DiscoveryTx;
    int sent=0, matched;
    if (!tx->PendingTx || tx->Radio.generation!=radio->Runtime.Generation) return 0;
    if (tx->PendingPurpose!=MarcoSendAnnouncement) return CompletePeerData(radio,packet,bytes);
    matched=MarcoLocalActionResult(packet,bytes,tx->Grant.queue,tx->Grant.stationId,tx->Grant.pointer,&sent);
    if (matched==1) {
        tx->PendingTx=FALSE; tx->CompletionDeadline=0;
        IncrementDiscovery(&radio->Runtime.DiscoveryReclaimed);
        if (sent) {
            IncrementDiscovery(&radio->Runtime.DiscoverySuccessful);
            if (tx->PendingHomeMif && tx->HomeMifs<2) ++tx->HomeMifs;
        }
        tx->PendingHomeMif=FALSE;
        radio->Runtime.DiscoveryState=2;
    }
    return matched;
}

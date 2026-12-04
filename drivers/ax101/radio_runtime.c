/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MARCO_RUNTIME_HOST_CHECK
#include "radio_boot.h"
#include "gen3_boot.h"
#include "board_platform.h"
#endif

static void Count(ULONG *value)
{
    if (*value != MAXULONG) ++*value;
}

static ULONGLONG RadioNow(void)
{
    ULONGLONG counter;
    return KeQueryInterruptTimePrecise(&counter);
}

static void ForgetPeer(MARCO_RADIO_BOOT *radio)
{
    MarcoRadioPeerForget(radio);
    /* Start a fresh home election and announce availability before the next
     * peerless scan. Any outstanding descriptor retains its own lifetime. */
    radio->DiscoveryTx.ClockStarted=FALSE;
    radio->DiscoveryTx.PendingHomeMif=FALSE;
    radio->DiscoveryTx.HomeMifs=0;
    MarcoForgetHeardPeer(&radio->HeardPeer,&radio->Filter);
}

static int HasActivePeerPort(const MARCO_RADIO_BOOT *radio)
{
    return radio && (radio->DiscoveryTx.Proof.open || radio->DiscoveryTx.Proof.bound);
}

static void ExpirePeer(MARCO_RADIO_BOOT *radio, ULONGLONG observed)
{
    if (radio->HeardPeer.generation &&
        (!MarcoHeardPeerAlive(&radio->HeardPeer,radio->Runtime.Generation,observed,HasActivePeerPort(radio)) ||
         !MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease,radio->Runtime.Generation)))
        ForgetPeer(radio);
}

/* The NIC clock at descriptor DMA completion may already be far ahead of
 * RX_MPDU.gp2_on_air_rise. Use the fixed GP2 sample once per IRQ batch. */
static int FrameTime(MARCO_RADIO_BOOT *radio, ULONG received, ULONGLONG *when)
{
    ULONG age;
    if (!radio->ClockTried) {
        radio->ClockTried=TRUE;
        if (MarcoGen3SampleClock(radio->Bar,radio->BarBytes,&radio->ClockGp2,&radio->ClockStamp)!=STATUS_SUCCESS)
            radio->ClockStamp=0;
    }
    age=radio->ClockGp2-received;
    if (!radio->ClockStamp || age>=MarcoPeerCycleUs || radio->ClockStamp<(ULONGLONG)age*10u) return 0;
    *when=radio->ClockStamp-(ULONGLONG)age*10u;
    return 1;
}

/* Return a deadline in precise interrupt-time units, with the peer, radio
 * epoch, confirmed PHY and the entire slot window checked at submission.
 * Per Owly SPEC AWDL-16, a single-channel node sends multicast in any shared
 * slot it serves with a 3 TU guard; multi-channel nodes use slots 0/10 + 16 TU. */
ULONGLONG MarcoPeerWindowUntil(const MARCO_RADIO_BOOT *r,ULONGLONG now,BOOLEAN group)
{
    const MarcoHeardPeer *peer=&r->HeardPeer;
    int singleChannel=MarcoSingleChannelPolicy(&r->Policy.active);
    unsigned slot,left,guard=(group && !singleChannel) ? 16384u : 3072u;
    uint16_t aw;
    uint32_t elapsed;
    ULONGLONG limit,until;
    if (!MarcoHeardCurrent(peer,r->Runtime.Generation,now) ||
        !r->ActivePolicy || r->Mac.phase!=MarcoMacListening || r->Mac.waiting ||
        !MarcoAwdlPhyCanUseClass(&r->Phy,&r->Policy.active,r->Mac.channel,r->Mac.operatingClass)) return 0;
    elapsed=(uint32_t)((now-peer->seen100ns)/10u);
    if (!MarcoHeardPosition(&peer->schedule,elapsed,&slot,&left,&aw) ||
        peer->schedule.channels[slot]!=r->Mac.channel || peer->schedule.classes[slot]!=r->Mac.operatingClass ||
        (group && !singleChannel && slot!=0 && slot!=10) || left<=guard || MarcoPeerSlotUs-left<guard) return 0;
    /* Preserve the sub-microsecond part of the original host anchor. */
    until=peer->seen100ns+10u*(elapsed+left-guard);
    limit=peer->seen100ns+10u*MarcoPeerCycleUs;
    return until<limit ? until : limit;
}

void MarcoRadioFault(MARCO_RADIO_BOOT *radio, NTSTATUS reason)
{
    MarcoDiscoveryEndGeneration(&radio->DiscoveryLease);
    MarcoBoardPolicyRevoke(&radio->Policy);
    MarcoAwdlPhyInvalidate(&radio->Phy);
    MarcoAwdlMacInvalidate(&radio->Mac);
    radio->Runtime.Phase = MarcoRuntimeFault;
    radio->Runtime.Status = reason;
    radio->Runtime.AllowedSocial20 = radio->Runtime.Channel = radio->Runtime.SetupReason = 0;
    radio->Runtime.DiscoveryState = 0;
    radio->FirstDrain = FALSE;
    radio->CommandDeadline = 0;
    ForgetPeer(radio);
    RtlZeroMemory(&radio->Filter, sizeof(radio->Filter));
}

/* Acquire receive geometry from this boot's own NVM, MCC and antenna replies.
 * Prefer active-approved social channels. The wider definition must include
 * all four permitted primaries. A receive-only PHY gets no bound MAC. */
void MarcoStartRuntime(WDFDEVICE device, MARCO_RADIO_BOOT *radio, const MarcoInitState *init,
    const MarcoAx101FirmwareLayout *fw, ULONGLONG generation)
{
    static const UCHAR social[] = {44, 6, 149};
    const MarcoAwdlPhyPolicy *policy;
    unsigned i;
    UCHAR local[6], ch, op;
    radio->HomeChannel=radio->HomeClass=0; radio->FollowChange=FALSE;
    radio->Runtime.Generation = generation;
    radio->Runtime.Phase = MarcoRuntimeControl;
    radio->Runtime.PlatformStatus = STATUS_PENDING;
    MarcoDiscoveryOpenGeneration(&radio->DiscoveryLease,generation);
    radio->FirstDrain = TRUE;
    if (radio->CurrentMccStatus != STATUS_SUCCESS || init->regulatoryStale) {
        radio->Runtime.SetupReason = MarcoCurrentProfileUnavailable;
        return;
    }
    if (!MarcoAx101SupportsAwdlPhy(fw) || fw->rxMpduNotificationVersion != 5) {
        radio->Runtime.SetupReason = MarcoPhyAbiUnavailable;
        return;
    }
    if (!MarcoPowerBegin(&radio->Power,fw,generation)) {
        radio->Runtime.SetupReason = MarcoPhyAbiUnavailable;
        return;
    }
    radio->Runtime.PowerState = 1;
    radio->Runtime.PlatformStatus = MarcoCheckBoardPlatform(device);
    if (!MarcoBoardPolicyBuild(init, generation, fw->imageRxAntennas,
            radio->Runtime.PlatformStatus == STATUS_SUCCESS, &radio->Policy)) {
        radio->Runtime.SetupReason = MarcoNoUsableChannel;
        return;
    }
    for (i = 0; i < RTL_NUMBER_OF(social); ++i) {
        ch = social[i];
        if (MarcoAwdlPhyPermitted(&radio->Policy.active, ch))
            radio->Runtime.AllowedSocial20 |= ch == 6 ? 1u : ch == 44 ? 2u : 4u;
    }
    radio->ActivePolicy = radio->Runtime.AllowedSocial20 != 0;
    policy = radio->ActivePolicy ? &radio->Policy.active : &radio->Policy.receive;
    for (i = 0; i < RTL_NUMBER_OF(social); ++i) {
        ch = social[i];
        if (!MarcoAwdlPhyPermitted(policy, ch)) continue;
        op = ch >= 36 && MarcoAwdlPhyPermittedClass(policy,ch,128) ? 128 : MarcoAwdlPhy20Class(ch);
        if (!MarcoAwdlPhyBeginClass(&radio->Phy,policy,ch,op)) break;
        radio->HomeChannel=ch; radio->HomeClass=op;
        if (!radio->ActivePolicy) {
            radio->Runtime.SetupReason = radio->Runtime.PlatformStatus == STATUS_SUCCESS ?
                MarcoPassiveChannelsOnly : MarcoPlatformUnresolved;
        } else if (MarcoReadLocalAddress(radio->Bar,radio->BarBytes,local) != STATUS_SUCCESS) {
            radio->Runtime.SetupReason = MarcoAddressUnavailable;
        } else if (!MarcoAwdlMacBegin(&radio->Mac,fw,local,generation)) {
            radio->Runtime.SetupReason = MarcoListenerAbiUnavailable;
        } else {
            RtlCopyMemory(radio->Filter.local,local,sizeof(local));
            MarcoDiscoveryRadioInit(&radio->DiscoveryTx,fw,generation,local,(UCHAR)radio->Antenna.AppliedTxChains);
            radio->Runtime.SetupReason = MarcoConfiguring;
        }
        return;
    }
    radio->Runtime.SetupReason = MarcoNoUsableChannel;
}

static int MatchCommand(MARCO_RADIO_BOOT *radio, const MarcoAwdlPhyPolicy *p,
    const UCHAR *packet, SIZE_T bytes)
{
    if (radio->Power.waiting) return MarcoPowerCompleteRx(&radio->Power,radio->Runtime.Generation,packet,bytes);
    if (radio->Phy.waiting) return MarcoAwdlPhyCompleteRx(&radio->Phy,p,packet,bytes);
    if (radio->Mac.waiting) return MarcoAwdlMacCompleteRx(&radio->Mac,radio->Runtime.Generation,packet,bytes);
    return MarcoDiscoveryRadioReply(&radio->DiscoveryTx,packet,bytes);
}

static NTSTATUS RuntimePacket(void *ctx, MarcoRuntimeEvent event, const UCHAR *packet, SIZE_T bytes)
{
    MARCO_RADIO_BOOT *radio = ctx;
    MARCO_RUNTIME_OBSERVATION *r = &radio->Runtime;
    const MarcoAwdlPhyPolicy *p = radio->ActivePolicy ? &radio->Policy.active : &radio->Policy.receive;
    Count(&r->Packets);
    if (MarcoPowerCtKill(packet,bytes)) return STATUS_DEVICE_POWERED_OFF;
    switch (event) {
    case MarcoRtRegChange:
        Count(&r->RegulatoryChanges);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    case MarcoRtCommandReply:
        if (!radio->CommandDeadline || packet[6] != radio->PendingSeq) return STATUS_DEVICE_PROTOCOL_ERROR;
        if (MatchCommand(radio,p,packet,bytes) != 1 ||
            !MarcoGen3ConfirmRuntime(radio->Control,radio->PendingGroup,radio->PendingOp,radio->PendingSeq))
            return STATUS_DEVICE_PROTOCOL_ERROR;
        if (radio->Power.phase == MarcoPowerReady && radio->Power.hasTemperature) {
            r->PowerState = 2; r->TemperatureC = radio->Power.temperatureC;
        }
        if (radio->Mac.phase==MarcoMacListening && radio->Phy.confirmed && radio->Phy.phase==MarcoPhyIdle) {
            if (radio->FollowChange && radio->Mac.channel && (radio->Mac.channel!=radio->Phy.confirmed ||
                radio->Mac.operatingClass!=radio->Phy.operatingClass)) {
                Count(&r->PeerRetunes);
                if ((radio->Mac.channel<=13)!=(radio->Phy.confirmed<=13)) Count(&r->CrossBandRetunes);
            }
            radio->FollowChange=FALSE;
            radio->Mac.channel=radio->Phy.confirmed;
            radio->Mac.operatingClass=radio->Phy.operatingClass;
            r->Channel=radio->Phy.confirmed;
        }
        radio->CommandDeadline = 0;
        break;
    case MarcoRtTxReply:
        /* A device notification is observable even without an owned data
         * queue. Only a matching queue owner may reclaim a descriptor. */
        if (MarcoRuntimeTxReport(packet,bytes)) Count(&r->TxNotifications);
        if (MarcoDiscoveryRadioComplete(radio,packet,bytes) < 0) return STATUS_DEVICE_PROTOCOL_ERROR;
        break;
    case MarcoRtMpdu:
        if (radio->Mac.phase == MarcoMacListening && radio->Phy.confirmed) {
            MarcoAwdlRxEvent frame;
            MarcoAwdlRxFilter rxFilter;
            ULONGLONG observed = RadioNow(), airborne = 0;
            int hasAirTime;
            radio->Filter.channel = radio->Phy.confirmed;
            if (radio->HeardPeer.generation &&
                !MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease, r->Generation)) {
                ForgetPeer(radio);
            }
            rxFilter = radio->Filter;
            if (radio->HeardPeer.generation &&
                (!MarcoHeardPeerAlive(&radio->HeardPeer, r->Generation, observed, HasActivePeerPort(radio)) ||
                 (!radio->DiscoveryTx.Proof.bound && !MarcoHeardCurrent(&radio->HeardPeer, r->Generation, observed)))) {
                memset(rxFilter.peer, 0, sizeof(rxFilter.peer));
            }
            switch (MarcoRxReadAwdlMpdu(5,&rxFilter,packet,bytes,&frame)) {
            case MarcoAwdlRxAction:
                if (MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease,r->Generation) &&
                    FrameTime(radio,frame.gp2Microseconds,&airborne)) {
                    MarcoHeardSchedule candidate;
                    if (radio->HeardPeer.generation && memcmp(frame.source, radio->Filter.peer, 6) != 0) {
                        if ((!MarcoHeardPeerAlive(&radio->HeardPeer, r->Generation, observed, HasActivePeerPort(radio)) ||
                             (!radio->DiscoveryTx.Proof.bound && !MarcoHeardCurrent(&radio->HeardPeer, r->Generation, observed))) &&
                            frame.body[6] == 3 &&
                            MarcoHeardAction(&frame, radio->Phy.operatingClass, &candidate)) {
                            ForgetPeer(radio);
                        } else {
                            break;
                        }
                    } else if (radio->HeardPeer.generation &&
                               !MarcoHeardPeerAlive(&radio->HeardPeer, r->Generation, airborne, HasActivePeerPort(radio))) {
                        if (frame.body[6] == 3 &&
                            MarcoHeardAction(&frame, radio->Phy.operatingClass, &candidate)) {
                            ForgetPeer(radio);
                        } else {
                            break;
                        }
                    }
                    if (MarcoObserveHeardPeerAt(&radio->HeardPeer,&radio->Filter,&frame,r->Generation,
                            airborne,airborne,radio->Phy.operatingClass,HasActivePeerPort(radio)))
                        Count(&r->AwdlActions);
                }
                break;
            case MarcoAwdlRxIpv6:
                if (radio->HeardPeer.generation && !memcmp(frame.source, radio->Filter.peer, 6)) {
                    ULONG gp2Delta = frame.gp2Microseconds - radio->HeardPeer.gp2;
                    ULONGLONG prevActive = radio->HeardPeer.lastActive100ns;
                    hasAirTime = FrameTime(radio, frame.gp2Microseconds, &airborne);
                    if (MarcoHeardCurrent(&radio->HeardPeer, r->Generation, observed)) {
                        if (MarcoHeardSlotMatches(&radio->HeardPeer.schedule,
                                gp2Delta, frame.channel, radio->Phy.operatingClass)) {
                            Count(&r->AwdlIpv6);
                            MarcoRadioPeerReceive(radio,&frame);
                            if (radio->HeardPeer.lastActive100ns != prevActive) {
                                radio->HeardPeer.lastActive100ns = prevActive;
                                if (hasAirTime)
                                    MarcoRefreshHeardPeerActivity(&radio->HeardPeer, r->Generation, airborne);
                            }
                        }
                    } else if (radio->DiscoveryTx.Proof.bound &&
                        MarcoHeardPeerAlive(&radio->HeardPeer, r->Generation, observed, 1) &&
                        frame.channel == radio->Phy.confirmed &&
                        gp2Delta < (ULONG)MarcoPeerMaxUnannouncedCycles * MarcoPeerCycleUs) {
                        MarcoRadioPeerReceive(radio,&frame);
                        if (radio->HeardPeer.lastActive100ns != prevActive) {
                            radio->HeardPeer.lastActive100ns = prevActive;
                            if (hasAirTime)
                                MarcoRefreshHeardPeerActivity(&radio->HeardPeer, r->Generation, airborne);
                            Count(&r->AwdlIpv6);
                        }
                    }
                }
                break;
            default: break;
            }
        }
        break;
    default: break; /* Unrelated firmware notification, e.g. statistics. */
    }
    return STATUS_SUCCESS;
}

static NTSTATUS NextRuntimeCommand(MARCO_RADIO_BOOT *radio)
{
    const MarcoAwdlPhyPolicy *p = radio->ActivePolicy ? &radio->Policy.active : &radio->Policy.receive;
    MarcoAwdlMacCommand mac;
    MarcoAwdlPhyCommand phy;
    MarcoPowerCommand power;
    MarcoPeerCommand discovery;
    const UCHAR *wire;
    SIZE_T size;
    UCHAR sequence;
    NTSTATUS status;
    if (radio->CommandDeadline)
        return KeQueryInterruptTime() >= radio->CommandDeadline ? STATUS_IO_TIMEOUT : STATUS_SUCCESS;
    if (radio->Power.phase == MarcoPowerIdle) return STATUS_SUCCESS;
    if (radio->Power.phase != MarcoPowerReady) {
        if (!MarcoGen3NextRuntimeSequence(radio->Control,&sequence) ||
            !MarcoPowerNext(&radio->Power,sequence,&power)) return STATUS_INVALID_DEVICE_STATE;
        wire = power.wire; size = power.length;
        goto Submit;
    }
    if (radio->Phy.phase == MarcoPhyIdle) {
        if (!radio->Phy.confirmed) return STATUS_SUCCESS; /* Control-only session. */
        radio->Runtime.Channel = radio->Phy.confirmed;
        if (radio->Mac.phase == MarcoMacListening) {
            ULONGLONG until = MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease,radio->Runtime.Generation);
            ULONGLONG now=RadioNow();
            UCHAR ch=radio->HomeChannel, op=radio->HomeClass;
            unsigned slot,left;
            uint16_t aw;
            const MarcoHeardPeer *peer=&radio->HeardPeer;
            radio->Runtime.Phase = MarcoRuntimeListening;
            radio->Runtime.SetupReason = MarcoSetupNone;
            /* Linux mvm/mac80211.c:iwl_mvm_change_chanctx changes the single,
             * exclusively owned context in place. The link remains bound to PHY
             * 0. PHY v4 requires REMOVE+ADD when crossing bands, then RLC v2.
             * All RX/TX remains gated while any of those replies is pending. */
            if (until && !peer->generation && radio->DiscoveryTx.ClockStarted &&
                radio->DiscoveryTx.HomeMifs>=2 && now/10u>=radio->DiscoveryTx.EpochUs) {
                ULONGLONG elapsed=now/10u-radio->DiscoveryTx.EpochUs;
                if (elapsed%MarcoPeerCycleUs>=15u*MarcoPeerSlotUs)
                    (void)MarcoListenGeometry(p,ch,op,elapsed/MarcoPeerCycleUs,&ch,&op);
            } else if (until && !peer->schedule.directMaster && MarcoHeardCurrent(peer,radio->Runtime.Generation,now) &&
                MarcoAwdlPhyPermittedClass(p,peer->channel,peer->operatingClass)) {
                ch=peer->channel; op=peer->operatingClass;
            }
            if (until && peer->schedule.directMaster && MarcoHeardCurrent(peer,radio->Runtime.Generation,now) &&
                MarcoHeardPosition(&peer->schedule,(uint32_t)((now-peer->seen100ns)/10u),&slot,&left,&aw) &&
                MarcoSocialGeometry(peer->schedule.channels[slot],peer->schedule.classes[slot]) &&
                MarcoAwdlPhyPermittedClass(p,peer->schedule.channels[slot],peer->schedule.classes[slot])) {
                ch=peer->schedule.channels[slot]; op=peer->schedule.classes[slot];
            }
            if (ch!=radio->Phy.confirmed || op!=radio->Phy.operatingClass) {
                if (radio->DiscoveryTx.PendingTx) return MarcoDiscoveryRadioService(radio,until);
                radio->FollowChange=(BOOLEAN)(until && peer->generation);
                if (!MarcoAwdlPhyBeginClass(&radio->Phy,p,ch,op)) return STATUS_DEVICE_CONFIGURATION_ERROR;
                goto NextControl;
            }
            if (until && radio->DiscoveryTx.Qualified && radio->DiscoveryTx.Grant.stage != 4 &&
                radio->Runtime.PlatformStatus == STATUS_SUCCESS && radio->ActivePolicy) {
                int next;
                radio->Runtime.DiscoveryState = 1;
                if (!MarcoGen3NextRuntimeSequence(radio->Control,&sequence)) return STATUS_INVALID_DEVICE_STATE;
                next = MarcoDiscoveryRadioNext(&radio->DiscoveryTx,&radio->PeerBuffers,sequence,&discovery);
                if (next < 0) return STATUS_DEVICE_PROTOCOL_ERROR;
                if (next == 1) { wire = discovery.wire; size = discovery.length; goto Submit; }
            }
            return MarcoDiscoveryRadioService(radio,until);
        }
        radio->Runtime.Phase = MarcoRuntimePhy;
        if (!radio->ActivePolicy || !radio->Mac.generation) return STATUS_SUCCESS;
    }
NextControl:
    if (!MarcoGen3NextRuntimeSequence(radio->Control,&sequence)) return STATUS_INVALID_DEVICE_STATE;
    if (radio->Phy.phase != MarcoPhyIdle) {
        if (!MarcoAwdlPhyNext(&radio->Phy,p,sequence,&phy)) return STATUS_INVALID_DEVICE_STATE;
        wire = phy.bytes; size = sizeof(phy.bytes);
    } else {
        if (!MarcoAwdlMacNext(&radio->Mac,&radio->Phy,p,sequence,&mac)) return STATUS_INVALID_DEVICE_STATE;
        wire = mac.wire; size = mac.length;
    }
Submit:
    status = MarcoGen3SendRuntime(radio->Bar,radio->BarBytes,radio->Control,wire,size);
    if (status == STATUS_SUCCESS) {
        radio->PendingGroup = wire[1]; radio->PendingOp = wire[0]; radio->PendingSeq = sequence;
        radio->CommandDeadline = KeQueryInterruptTime() + 2 * 1000 * 10000;
    }
    return status;
}

NTSTATUS MarcoServiceRadio(MARCO_RADIO_BOOT *radio)
{
    NTSTATUS status;
    ULONG events = (ULONG)InterlockedExchange(&radio->Irq.Pending,0);
    if (InterlockedCompareExchange(&radio->Cancel,0,0)) return STATUS_CANCELLED;
    if (events & MarcoIrqRfKill) return STATUS_DEVICE_POWERED_OFF;
    if (events & MarcoIrqError) return STATUS_DEVICE_HARDWARE_ERROR;
    if (radio->HeardPeer.generation &&
        !MarcoDiscoveryLeaseUntil(&radio->DiscoveryLease, radio->Runtime.Generation)) {
        ForgetPeer(radio);
    }
    if (radio->CommandDeadline && KeQueryInterruptTime() >= radio->CommandDeadline) return STATUS_IO_TIMEOUT;
    if ((events & MarcoIrqRx) || radio->FirstDrain) {
        USHORT producer;
        /* The initial handoff consumes any completions coalesced with the
         * last startup reply. After that, only the real RX IRQ causes a drain. */
        radio->FirstDrain = FALSE;
        if (events & MarcoIrqRx) Count(&radio->Runtime.IrqRxBatches);
        radio->ClockTried=FALSE;
        status = MarcoRxDrainRuntime(radio->Rx,RuntimePacket,radio);
        if (status != STATUS_SUCCESS) return status;
        producer = MarcoRxProducer(radio->Rx);
        if (producer != radio->PostedRx) {
            status = MarcoGen3PostRx(radio->Bar,radio->BarBytes,producer);
            if (status != STATUS_SUCCESS) return status;
            radio->PostedRx = producer;
        }
    }
    ExpirePeer(radio,RadioNow());
    status = InterlockedCompareExchange(&radio->Cancel,0,0) ? STATUS_CANCELLED : NextRuntimeCommand(radio);
    if (status == STATUS_SUCCESS) MarcoIrqRearm(&radio->Irq);
    return status;
}

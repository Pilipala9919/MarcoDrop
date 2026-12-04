/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "awdl_peer_buffers.h"
#include "awdl_discovery_tx.h"
#include "runtime_rx.h"
#include "peer_tcp_proof.h"

struct _MARCO_RADIO_BOOT;
typedef enum MarcoFramePurpose { MarcoSendAnnouncement, MarcoSendProbe, MarcoSendGroupProbe, MarcoSendNeighborAnswer, MarcoSendSynAck, MarcoSendUnicast, MarcoSendGroup, MarcoSendSelectedSyn, MarcoSendSelectedAck } MarcoFramePurpose;
typedef struct MarcoPeerProof {
    MarcoTcpProof tcp;
    MarcoOutboundProof outbound;
    ULONGLONG ownerEpoch, until, nextProbe, nextAnswer, answerUntil;
    ULONG probeFloorGp2;
    UCHAR peer[6];
    BOOLEAN reported, answered, open, bound, tryGroup;
} MarcoPeerProof;

typedef struct MarcoDiscoveryRadioTx {
    MarcoPeerRadio Radio;
    MarcoDiscoveryGrant Grant;
    MarcoAwdlPreparedTx Prepared;
    ULONGLONG EpochUs, NextMifUs, NextPsfUs, CompletionDeadline;
    USHORT FrameSequence, DataSequence;
    MarcoFramePurpose PendingPurpose;
    MarcoPeerProof Proof;
    UCHAR HomeMifs;
    BOOLEAN PendingHomeMif;
    BOOLEAN Qualified, PendingTx, ClockStarted;
} MarcoDiscoveryRadioTx;

void MarcoDiscoveryRadioInit(MarcoDiscoveryRadioTx *tx, const MarcoAx101FirmwareLayout *layout,
    ULONGLONG generation, const UCHAR mac[6], UCHAR chains);
int MarcoDiscoveryRadioNext(MarcoDiscoveryRadioTx *tx, const MARCO_AWDL_PEER_BUFFERS *buffers,
    UCHAR sequence, MarcoPeerCommand *command);
int MarcoDiscoveryRadioReply(MarcoDiscoveryRadioTx *tx, const UCHAR *packet, SIZE_T bytes);
NTSTATUS MarcoDiscoveryRadioService(struct _MARCO_RADIO_BOOT *radio, ULONGLONG leaseUntil100ns);
int MarcoDiscoveryRadioComplete(struct _MARCO_RADIO_BOOT *radio, const UCHAR *packet, SIZE_T bytes);

void MarcoRadioPeerReceive(struct _MARCO_RADIO_BOOT *radio,const MarcoAwdlRxEvent *frame);
void MarcoRadioPeerForget(struct _MARCO_RADIO_BOOT *radio);
